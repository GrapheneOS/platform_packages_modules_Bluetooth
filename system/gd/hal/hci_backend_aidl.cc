/*
 * Copyright (C) 2024 The Android Open Source Project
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

#include <aidl/android/hardware/bluetooth/BnBluetoothHci.h>
#include <aidl/android/hardware/bluetooth/BnBluetoothHciCallbacks.h>
#include <aidl/android/hardware/bluetooth/IBluetoothHci.h>
#include <android/binder_ibinder_platform.h>
#include <android/binder_manager.h>
#include <bluetooth/log.h>
#include <com_android_bluetooth_flags.h>

#include <chrono>
#include <format>
#include <utility>

#include "common/stop_watch.h"
#include "common/watchdog.h"
#include "hal/hci_backend.h"

using namespace std::chrono_literals;

namespace {
static constexpr char kBluetoothAidlHalInterfaceName[] = "android.hardware.bluetooth.IBluetoothHci";
}

namespace bluetooth::hal {

class AidlHciCallbacks : public ::aidl::android::hardware::bluetooth::BnBluetoothHciCallbacks {
public:
  AidlHciCallbacks(std::shared_ptr<HciBackendCallbacks> callbacks)
      : callbacks_(std::move(callbacks)) {}

  using AidlStatus = ::aidl::android::hardware::bluetooth::Status;
  ::ndk::ScopedAStatus initializationComplete(AidlStatus status) override {
    log::assert_that(status == AidlStatus::SUCCESS, "status == AidlStatus::SUCCESS");
    callbacks_->initializationComplete();
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus hciEventReceived(const std::vector<uint8_t>& packet) override {
    std::unique_ptr<common::Watchdog> wd_ptr;
    if (com_android_bluetooth_flags_add_watchdog_with_timeout()) {
      wd_ptr = make_unique<common::Watchdog>(kTimeoutMs);
    }
    callbacks_->hciEventReceived(packet);
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus aclDataReceived(const std::vector<uint8_t>& packet) override {
    std::unique_ptr<common::Watchdog> wd_ptr;
    if (com_android_bluetooth_flags_add_watchdog_with_timeout()) {
      wd_ptr = make_unique<common::Watchdog>(kTimeoutMs);
    }
    callbacks_->aclDataReceived(packet);
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus scoDataReceived(const std::vector<uint8_t>& packet) override {
    std::unique_ptr<common::Watchdog> wd_ptr;
    if (com_android_bluetooth_flags_add_watchdog_with_timeout()) {
      wd_ptr = make_unique<common::Watchdog>(kTimeoutMs);
    }
    callbacks_->scoDataReceived(packet);
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus isoDataReceived(const std::vector<uint8_t>& packet) override {
    std::unique_ptr<common::Watchdog> wd_ptr;
    if (com_android_bluetooth_flags_add_watchdog_with_timeout()) {
      wd_ptr = make_unique<common::Watchdog>(kTimeoutMs);
    }
    callbacks_->isoDataReceived(packet);
    return ::ndk::ScopedAStatus::ok();
  }

protected:
  ndk::SpAIBinder createBinder() override {
    auto binder = BnBluetoothHciCallbacks::createBinder();
    if (com_android_bluetooth_flags_hci_callbacks_set_inherit_rt()) {
      log::info("HCI Callbacks set inherit RT");
      AIBinder_setInheritRt(binder.get(), true);
    }
    return binder;
  }

private:
  std::shared_ptr<HciBackendCallbacks> callbacks_;
  static inline const std::chrono::milliseconds kTimeoutMs{4000};
};

class AidlHci : public HciBackend {
public:
  AidlHci(const char* service_name) {
    log::info("Waiting for service {}", service_name);
    ::ndk::SpAIBinder binder(AServiceManager_waitForService(service_name));
    hci_ = aidl::android::hardware::bluetooth::IBluetoothHci::fromBinder(binder);
    log::assert_that(hci_ != nullptr, "Failed to retrieve AIDL interface.");

    death_recipient_ =
            ::ndk::ScopedAIBinder_DeathRecipient(AIBinder_DeathRecipient_new([](void* /* cookie*/) {
              log::error("The Bluetooth HAL service died. Dumping logs and crashing in 1 second.");
              common::StopWatch::DumpStopWatchLog();
              common::Watchdog::Dump();
              // At shutdown, sometimes the HAL service gets killed before Bluetooth.
              std::this_thread::sleep_for(1s);
              log::fatal("The Bluetooth HAL died.");
            }));

    auto death_link = AIBinder_linkToDeath(hci_->asBinder().get(), death_recipient_.get(), this);
    log::assert_that(death_link == STATUS_OK,
                     "Unable to set the death recipient for the Bluetooth HAL");
    log::info("AidlHci constructor completed service: {}", service_name);
  }

  ~AidlHci() override {
    auto death_unlink =
            AIBinder_unlinkToDeath(hci_->asBinder().get(), death_recipient_.get(), this);
    if (death_unlink != STATUS_OK) {
      log::error("Error unlinking death recipient from the Bluetooth HAL");
    }
    auto close_status = hci_->close();
    if (!close_status.isOk()) {
      log::error("Error calling close on the Bluetooth HAL");
    }
  }

  void initialize(std::shared_ptr<HciBackendCallbacks> callbacks) override {
    hci_callbacks_ = ::ndk::SharedRefBase::make<AidlHciCallbacks>(callbacks);
    hci_->initialize(hci_callbacks_);
  }

  void sendHciCommand(const std::vector<uint8_t>& command) override {
    hci_->sendHciCommand(command);
  }

  void sendAclData(const std::vector<uint8_t>& packet) override { hci_->sendAclData(packet); }

  void sendScoData(const std::vector<uint8_t>& packet) override { hci_->sendScoData(packet); }

  void sendIsoData(const std::vector<uint8_t>& packet) override { hci_->sendIsoData(packet); }

private:
  ::ndk::ScopedAIBinder_DeathRecipient death_recipient_;
  std::shared_ptr<aidl::android::hardware::bluetooth::IBluetoothHci> hci_;
  std::shared_ptr<AidlHciCallbacks> hci_callbacks_;
};

std::shared_ptr<HciBackend> HciBackend::CreateAidl() {
  return CreateAidl("");
}

std::shared_ptr<HciBackend> HciBackend::CreateAidl(const std::string& hci_instance_name) {
  const std::string bluetoothAidlHalServiceName =
          std::format("{}/{}", kBluetoothAidlHalInterfaceName,
                      hci_instance_name.empty() ? "default" : hci_instance_name);

  log::info("Attempting to subscribe to hci instance: {}", bluetoothAidlHalServiceName);

  if (AServiceManager_isDeclared(bluetoothAidlHalServiceName.data())) {
    return std::make_shared<AidlHci>(bluetoothAidlHalServiceName.data());
  }

  log::warn("Bluetooth AIDL HAL service not declared");
  return std::shared_ptr<HciBackend>();
}
}  // namespace bluetooth::hal
