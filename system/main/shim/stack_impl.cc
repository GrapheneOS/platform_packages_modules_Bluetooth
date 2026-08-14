/*
 * Copyright (C) 2019 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "bt_gd_shim"

#include "main/shim/stack_impl.h"

#include <bluetooth/log.h>
#include <bluetooth/storage/storage_module.h>
#include <bluetooth/types/string_helpers.h>
#include <com_android_bluetooth_flags.h>
#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <future>
#include <queue>
#include <string>

#include "common/stop_watch.h"
#include "main/shim/hci_layer.h"
#include "main/shim/le_advertising_manager.h"
#include "main/shim/le_scanning_manager.h"
#include "os/wakelock_manager.h"
#include "stack/include/btu_hcif.h"
#include "stack/include/main_thread.h"

using ::bluetooth::os::WakelockManager;

namespace bluetooth::shim {

StackImpl::Modules::Modules(os::Handler* handler, bluetooth::storage::StorageModule* storage)
    : snoop_logger_(handler),
      link_clocker_(),
      hci_hal_(handler, link_clocker_, &snoop_logger_),
      ranging_hal_(),
      hci_layer_(handler, &hci_hal_, storage),
      controller_(handler, &hci_layer_),
      acl_scheduler_(handler),
      remote_name_request_(handler, hci_layer_, acl_scheduler_),
      round_robin_scheduler_(handler, controller_, hci_layer_.GetAclQueueEnd()),
      acl_manager_classic_(handler, hci_layer_, acl_scheduler_, remote_name_request_,
                           round_robin_scheduler_),
      acl_manager_(handler, hci_layer_, controller_, *storage, round_robin_scheduler_,
                   acl_manager_classic_),
#ifndef TARGET_FLOSS
      distance_measurement_manager_(handler, &hci_layer_, &controller_, &acl_manager_,
                                    &ranging_hal_),
#endif
      le_scanning_manager_(handler, &hci_layer_, &controller_, acl_manager_.GetLeAddressManager(),
                           storage),
      msft_extension_manager_(handler, &hci_hal_, &hci_layer_),
      le_advertising_manager_(handler, &hci_layer_, &controller_,
                              acl_manager_.GetLeAddressManager(), &acl_manager_),
      socket_hal_(),
      gatt_hal_(),
      lpp_offload_manager_(handler, &socket_hal_, &gatt_hal_) {
}

static std::atomic<Stack*> stack_ptr{nullptr};

StackImpl::StackImpl() {
  {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    log::info("Starting Gd stack");

    stack_thread_ = new os::Thread("gd_stack_thread", os::Thread::Priority::REAL_TIME);
    stack_handler_ = new os::Handler(stack_thread_);

    WakelockManager::Get().Acquire();
  }

  modules_.emplace(stack_handler_, bluetooth::storage::GetStorage());

  {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    WakelockManager::Get().Release();

    is_running_ = true;
    log::info("Successfully toggled Gd stack");

    modules_->acl_ = new Acl(stack_handler_, GetAclInterface(), &modules_->acl_manager_classic_,
                             &modules_->acl_manager_, &modules_->controller_);

    bluetooth::shim::hci_on_reset_complete(&modules_->hci_layer_, stack_handler_);
    bluetooth::shim::init_advertising_manager(&modules_->le_advertising_manager_, stack_handler_);
    bluetooth::shim::init_scanning_manager(&modules_->le_scanning_manager_,
                                           &modules_->msft_extension_manager_);
#ifndef TARGET_FLOSS
    bluetooth::shim::init_distance_measurement_manager(&modules_->distance_measurement_manager_);
#endif
  }
}

StackImpl::~StackImpl() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  bluetooth::shim::hci_on_shutting_down();

  modules_->acl_->FinalShutdown();
  delete modules_->acl_;
  modules_->acl_ = nullptr;

  is_running_ = false;
  log::info("GD stack is not running");

  stack_handler_->ClearAndWaitUntilStopped();

  WakelockManager::Get().Acquire();
  modules_.reset();
  WakelockManager::Get().Release();
  WakelockManager::Get().CleanUp();

  delete stack_handler_;
  stack_handler_ = nullptr;

  stack_thread_->Stop();
  delete stack_thread_;
  stack_thread_ = nullptr;

  log::info("Successfully shut down Gd stack");
}

Stack* Stack::GetInstance() {
  Stack* stack_instance = stack_ptr.load();
  log::assert_that(stack_instance != nullptr, "Stack is not created");
  return stack_instance;
}

void set_stack_instance_for_testing(Stack* instance) { stack_ptr.store(instance); }

static void post_to_main(BT_HDR* p_msg) {
  if (!do_in_main_thread(base::Bind(&btu_hci_msg_process, p_msg))) {
    bluetooth::log::error("do_in_main_thread failed");
  }
}

void Stack::init() {
  const hci_t* hci = bluetooth::shim::hci_layer_get_interface();
  bluetooth::log::assert_that(hci, "could not get hci layer interface.");

  hci->set_data_cb(base::Bind(&post_to_main));
  stack_ptr.store(new StackImpl());
}

void Stack::cleanup() {
  delete stack_ptr.load();
  stack_ptr.store(nullptr);
}

bool StackImpl::IsRunning() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  return is_running_;
}

Acl* StackImpl::GetAcl() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  log::assert_that(modules_->acl_ != nullptr, "Acl shim layer has not been created");
  return modules_->acl_;
}

hal::SnoopLogger* StackImpl::GetSnoopLogger() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->snoop_logger_;
}

lpp::LppOffloadInterface* StackImpl::GetLppOffloadInterface() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->lpp_offload_manager_;
}

hci::HciInterface* StackImpl::GetHciLayer() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->hci_layer_;
}

hci::Controller* StackImpl::GetController() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->controller_;
}

hci::RemoteNameRequestModule* StackImpl::GetRemoteNameRequest() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->remote_name_request_;
}

hci::AclManagerLe* StackImpl::GetAclManagerLe() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->acl_manager_;
}

hci::acl_manager::AclManagerClassic* StackImpl::GetAclManagerClassic() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->acl_manager_classic_;
}

hci::MsftExtensionManager* StackImpl::GetMsftExtensionManager() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->msft_extension_manager_;
}

hci::LeScanningManager* StackImpl::GetLeScanningManager() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->le_scanning_manager_;
}

hci::LeAdvertisingManager* StackImpl::GetLeAdvertisingManager() const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->le_advertising_manager_;
}

hci::DistanceMeasurementManager* StackImpl::GetDistanceMeasurementManager() const {
#ifdef TARGET_FLOSS
  return nullptr;
#else
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return &modules_->distance_measurement_manager_;
#endif
}

os::Handler* StackImpl::GetHandler() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  log::assert_that(is_running_, "assert failed: is_running_");
  return stack_handler_;
}

void StackImpl::Dump(int fd, std::promise<void> promise) const {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (is_running_ && fd >= 0) {
    log::debug("Posted dump tasks to the stack handler");
    stack_handler_->Call(
            [](int fd, std::promise<void> promise) {
              bluetooth::shim::GetController()->Dump(fd);
              bluetooth::shim::GetAclManagerLe()->Dump(fd);
              bluetooth::shim::GetAdvertising()->Dump(fd);
              bluetooth::os::WakelockManager::Get().Dump(fd);
              bluetooth::shim::GetSnoopLogger()->DumpSnoozLogToFile();
              bluetooth::common::StopWatch::DumpStopWatchLog();
              promise.set_value();
            },
            fd, std::move(promise));
  } else {
    log::debug("Stack is not running, not dumping, fulfilling promise immediately");
    promise.set_value();
  }
}
}  // namespace bluetooth::shim
