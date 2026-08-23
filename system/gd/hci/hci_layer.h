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

#pragma once

#include <bluetooth/storage/storage_module.h>

#include <chrono>
#include <list>
#include <memory>
#include <string>

#include "common/bidi_queue.h"
#include "common/contextual_callback.h"
#include "hal/hci_hal.h"
#include "hci/acl_connection_interface.h"
#include "hci/address.h"
#include "hci/class_of_device.h"
#include "hci/distance_measurement_interface.h"
#include "hci/hci_interface.h"
#include "hci/hci_packets.h"
#include "hci/inquiry_interface.h"
#include "hci/le_acl_connection_interface.h"
#include "hci/le_advertising_interface.h"
#include "hci/le_iso_interface.h"
#include "hci/le_scanning_interface.h"
#include "hci/le_security_interface.h"
#include "hci/security_interface.h"
#include "os/handler.h"
#include "os/timed_mutex.h"

namespace bluetooth {
namespace hci {

class HciLayer : public HciInterface {
  // LINT.IfChange
public:
  HciLayer(os::Handler* handler, hal::HciHal* hci_hal, storage::StorageModule* storage);
  /* For tests, starts HciLayer with no dependencies */
  HciLayer(os::Handler* handler);
  HciLayer(const HciLayer&) = delete;
  HciLayer& operator=(const HciLayer&) = delete;

  ~HciLayer() override;

  void EnqueueCommand(
          std::unique_ptr<CommandBuilder> command,
          common::ContextualOnceCallback<void(const CommandCompleteView&)> on_complete) override;

  void EnqueueCommand(
          std::unique_ptr<CommandBuilder> command,
          common::ContextualOnceCallback<void(const CommandStatusView&)> on_status) override;

  void EnqueueCommand(std::unique_ptr<CommandBuilder> command,
                      common::ContextualOnceCallback<void(const CommandStatusOrCompleteView&)>
                              on_status_or_complete) override;

  common::BidiQueueEnd<AclBuilder, AclView>* GetAclQueueEnd() override;

  common::BidiQueueEnd<ScoBuilder, ScoView>* GetScoQueueEnd() override;

  common::BidiQueueEnd<IsoBuilder, IsoView>* GetIsoQueueEnd() override;

  void RegisterEventHandler(
          EventCode event_code,
          common::ContextualCallback<void(const EventView&)> event_handler) override;

  void UnregisterEventHandler(EventCode event_code) override;

  void RegisterLeEventHandler(
          SubeventCode subevent_code,
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  void UnregisterLeEventHandler(SubeventCode subevent_code) override;

  void RegisterDevelopmentEventHandler(
          DevelopmentSubeventCode subevent_code,
          common::ContextualCallback<void(const DevelopmentEventView&)> event_handler) override;

  void UnregisterDevelopmentEventHandler(DevelopmentSubeventCode subevent_code) override;

  void RegisterVendorSpecificEventHandler(
          VseSubeventCode event,
          common::ContextualCallback<void(const VendorSpecificEventView&)> handler) override;

  void UnregisterVendorSpecificEventHandler(VseSubeventCode event) override;

  void RegisterDefaultVendorSpecificEventHandler(
          common::ContextualCallback<void(const VendorSpecificEventView&)> handler) override;

  void UnregisterDefaultVendorSpecificEventHandler() override;

  void SetVendorAclHandleRange(uint16_t min, uint16_t max) override;

  void RegisterVendorSpecificAclHandler(
          common::ContextualCallback<void(uint16_t, std::vector<uint8_t>)> handler) override;

  void UnregisterVendorSpecificAclHandler() override;

  void RegisterForDisconnects(
          common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect) override;

  SecurityInterface* GetSecurityInterface(
          common::ContextualCallback<void(const EventView&)> event_handler) override;

  LeSecurityInterface* GetLeSecurityInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  AclConnectionInterface* GetAclConnectionInterface(
          common::ContextualCallback<void(const EventView&)> event_handler,
          common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect,
          common::ContextualCallback<void(Address, const ClassOfDevice&)> on_connection_request,
          common::ContextualCallback<void(hci::ErrorCode, uint16_t, uint8_t, uint16_t, uint16_t)>
                  on_read_remote_version_complete) override;
  void PutAclConnectionInterface() override;

  LeAclConnectionInterface* GetLeAclConnectionInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler,
          common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect,
          common::ContextualCallback<void(hci::ErrorCode, uint16_t, uint8_t, uint16_t, uint16_t)>
                  on_read_remote_version_complete) override;
  void PutLeAclConnectionInterface() override;

  LeAdvertisingInterface* GetLeAdvertisingInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  void ReleaseLeAdvertisingInterface() override;

  LeScanningInterface* GetLeScanningInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  void ReleaseLeScanningInterface() override;

  void RegisterForScoConnectionRequests(
          common::ContextualCallback<void(Address, const ClassOfDevice&, ConnectionRequestLinkType)>
                  on_sco_connection_request) override;

  LeIsoInterface* GetLeIsoInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  DistanceMeasurementInterface* GetDistanceMeasurementInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  void ReleaseDistanceMeasurementInterface() override;

  std::unique_ptr<InquiryInterface> GetInquiryInterface(
          common::ContextualCallback<void(const EventView&)> event_handler) override;

  void SetLeAclDataConsumer(LeAclDataConsumer* le_acl_data_consumer) override;
  void SetClassicAclDataConsumer(ClassicAclDataConsumer* classic_acl_data_consumer) override;

  static constexpr std::chrono::milliseconds kHciTimeoutMs = std::chrono::milliseconds(2000);
  static constexpr std::chrono::milliseconds kHciTimeoutRestartMs = std::chrono::milliseconds(5000);

protected:
  // LINT.ThenChange(fuzz/fuzz_hci_layer.h)

protected:
  template <typename T>
  class CommandInterfaceImpl : public CommandInterface<T> {
  public:
    explicit CommandInterfaceImpl(HciInterface* hci, base::OnceCallback<void()> cleanup)
        : hci_(hci), cleanup_(std::move(cleanup)) {}
    explicit CommandInterfaceImpl(HciInterface* hci) : hci_(hci) {
      cleanup_ = common::BindOnce([]() {});
    }
    ~CommandInterfaceImpl() override { std::move(cleanup_).Run(); }

    void EnqueueCommand(
            std::unique_ptr<T> command,
            common::ContextualOnceCallback<void(const CommandCompleteView&)> on_complete) override {
      hci_->EnqueueCommand(std::move(command), std::move(on_complete));
    }

    void EnqueueCommand(
            std::unique_ptr<T> command,
            common::ContextualOnceCallback<void(const CommandStatusView&)> on_status) override {
      hci_->EnqueueCommand(std::move(command), std::move(on_status));
    }

    void EnqueueCommand(std::unique_ptr<T> command,
                        common::ContextualOnceCallback<void(const CommandStatusOrCompleteView&)>
                                on_status_or_complete) override {
      hci_->EnqueueCommand(std::move(command), std::move(on_status_or_complete));
    }

    HciInterface* hci_;
    base::OnceCallback<void()> cleanup_;
  };

  void StartWithNoHalDependencies(os::Handler* handler);
  void StopWithNoHalDependencies();

  void LifeCycleStop();

  virtual void Disconnect(uint16_t handle, ErrorCode reason);
  virtual void ReadRemoteVersion(hci::ErrorCode hci_status, uint16_t handle, uint8_t version,
                                 uint16_t manufacturer_name, uint16_t sub_version);

  std::list<common::ContextualCallback<void(uint16_t, ErrorCode)>> disconnect_handlers_;
  std::list<common::ContextualCallback<void(hci::ErrorCode, uint16_t, uint8_t, uint16_t, uint16_t)>>
          read_remote_version_handlers_;

private:
  struct impl;
  struct hal_callbacks;
  impl* impl_;
  hal_callbacks* hal_callbacks_;

  os::TimedMutex callback_handlers_guard_;
  void on_connection_request(const EventView& event_view);
  void on_disconnection_complete(const EventView& event_view);
  void on_read_remote_version_complete(const EventView& event_view);

  common::ContextualCallback<void(Address bd_addr, const ClassOfDevice& cod)>
          on_acl_connection_request_{};
  common::ContextualCallback<void(Address bd_addr, const ClassOfDevice& cod,
                                  ConnectionRequestLinkType link_type)>
          on_sco_connection_request_{};

  // Interfaces
  CommandInterfaceImpl<AclCommandBuilder> acl_connection_manager_interface_{this};
  CommandInterfaceImpl<AclCommandBuilder> le_acl_connection_manager_interface_{this};
  CommandInterfaceImpl<SecurityCommandBuilder> security_interface{this};
  CommandInterfaceImpl<LeSecurityCommandBuilder> le_security_interface{this};
  CommandInterfaceImpl<LeAdvertisingCommandBuilder> le_advertising_interface{this};
  CommandInterfaceImpl<LeScanningCommandBuilder> le_scanning_interface{this};
  CommandInterfaceImpl<LeIsoCommandBuilder> le_iso_interface{this};
  CommandInterfaceImpl<DistanceMeasurementCommandBuilder> distance_measurement_interface{this};
};
}  // namespace hci
}  // namespace bluetooth
