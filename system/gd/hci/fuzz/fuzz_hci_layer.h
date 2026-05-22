/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include <fuzzer/FuzzedDataProvider.h>

#include <map>
#include <vector>

#include "fuzz/helpers.h"
#include "hci/class_of_device.h"
#include "hci/command_interface.h"
#include "hci/hci_layer.h"
#include "os/fuzz/dev_null_queue.h"
#include "os/fuzz/fuzz_inject_queue.h"
#include "packet/bit_inserter.h"

namespace bluetooth {
namespace hci {
namespace fuzz {

class FuzzHciLayer;

template <typename T>
class FuzzCommandInterface : public CommandInterface<T> {
public:
  explicit FuzzCommandInterface(FuzzHciLayer* hci) : hci_(hci) {}

  void EnqueueCommand(std::unique_ptr<T> command,
                      common::ContextualOnceCallback<void(const hci::CommandCompleteView&)>
                              on_complete) override;

  void EnqueueCommand(
          std::unique_ptr<T> command,
          common::ContextualOnceCallback<void(const hci::CommandStatusView&)> on_status) override;

  void EnqueueCommand(std::unique_ptr<T> command,
                      common::ContextualOnceCallback<void(const hci::CommandStatusOrCompleteView&)>
                              on_status_or_complete) override;

private:
  FuzzHciLayer* hci_;
};

class FuzzHciLayer : public HciLayer {
public:
  FuzzHciLayer(os::Handler* handler);
  ~FuzzHciLayer();

  void TurnOnAutoReply(FuzzedDataProvider* fdp) { auto_reply_fdp = fdp; }

  void TurnOffAutoReply() { auto_reply_fdp = nullptr; }

  void EnqueueCommand(std::unique_ptr<hci::CommandBuilder> command,
                      common::ContextualOnceCallback<void(const hci::CommandCompleteView&)>
                              on_complete) override {
    on_command_complete_ = std::move(on_complete);
    if (auto_reply_fdp != nullptr) {
      std::shared_ptr<std::vector<uint8_t>> bytes = std::make_shared<std::vector<uint8_t>>();
      packet::BitInserter bi(*bytes);
      command->Serialize(bi);
      auto cmd_view = CommandView::Create(packet::PacketView<packet::kLittleEndian>(bytes));
      uint16_t opcode = static_cast<uint16_t>(cmd_view.GetOpCode());

      std::vector<uint8_t> auto_reply_data(65, 0);
      auto_reply_data[3] = static_cast<uint8_t>(opcode & 0xff);
      auto_reply_data[4] = static_cast<uint8_t>((opcode >> 8) & 0xff);
      injectCommandComplete(auto_reply_data);
    }
  }

  void EnqueueCommand(
          std::unique_ptr<CommandBuilder> command,
          common::ContextualOnceCallback<void(const hci::CommandStatusView&)> on_status) override {
    on_command_status_ = std::move(on_status);
    if (auto_reply_fdp != nullptr) {
      std::shared_ptr<std::vector<uint8_t>> bytes = std::make_shared<std::vector<uint8_t>>();
      packet::BitInserter bi(*bytes);
      command->Serialize(bi);
      auto cmd_view = CommandView::Create(packet::PacketView<packet::kLittleEndian>(bytes));
      uint16_t opcode = static_cast<uint16_t>(cmd_view.GetOpCode());

      std::vector<uint8_t> auto_reply_data(65, 0);
      auto_reply_data[4] = static_cast<uint8_t>(opcode & 0xff);
      auto_reply_data[5] = static_cast<uint8_t>((opcode >> 8) & 0xff);
      injectCommandStatus(auto_reply_data);
    }
  }

  void EnqueueCommand(std::unique_ptr<CommandBuilder> command,
                      common::ContextualOnceCallback<void(const hci::CommandStatusOrCompleteView&)>
                              on_status_or_complete) override {
    on_command_status_or_complete_ = std::move(on_status_or_complete);
    if (auto_reply_fdp != nullptr) {
      std::shared_ptr<std::vector<uint8_t>> bytes = std::make_shared<std::vector<uint8_t>>();
      packet::BitInserter bi(*bytes);
      command->Serialize(bi);
      auto cmd_view = CommandView::Create(packet::PacketView<packet::kLittleEndian>(bytes));
      uint16_t opcode = static_cast<uint16_t>(cmd_view.GetOpCode());

      std::vector<uint8_t> auto_reply_data(65, 0);
      auto_reply_data[3] = static_cast<uint8_t>(opcode & 0xff);
      auto_reply_data[4] = static_cast<uint8_t>((opcode >> 8) & 0xff);
      injectCommandComplete(auto_reply_data);
    }
  }

  common::BidiQueueEnd<hci::AclBuilder, hci::AclView>* GetAclQueueEnd() override {
    return acl_queue_.GetUpEnd();
  }

  common::BidiQueueEnd<hci::IsoBuilder, hci::IsoView>* GetIsoQueueEnd() override {
    return iso_queue_.GetUpEnd();
  }

  common::BidiQueueEnd<hci::ScoBuilder, hci::ScoView>* GetScoQueueEnd() override {
    return sco_queue_.GetUpEnd();
  }

  void RegisterEventHandler(
          hci::EventCode event,
          common::ContextualCallback<void(const hci::EventView&)> handler) override {
    event_handlers_[event] = std::move(handler);
  }

  void UnregisterEventHandler(hci::EventCode event) override {
    auto it = event_handlers_.find(event);
    if (it != event_handlers_.end()) {
      event_handlers_.erase(it);
    }
  }

  void RegisterLeEventHandler(
          hci::SubeventCode event,
          common::ContextualCallback<void(const hci::LeMetaEventView&)> handler) override {
    le_event_handlers_[event] = std::move(handler);
  }

  void UnregisterLeEventHandler(hci::SubeventCode event) override {
    auto it = le_event_handlers_.find(event);
    if (it != le_event_handlers_.end()) {
      le_event_handlers_.erase(it);
    }
  }

  void SetVendorAclHandleRange(uint16_t /* min */, uint16_t /* max */) override {}

  void RegisterVendorSpecificAclHandler(
          common::ContextualCallback<void(uint16_t, std::vector<uint8_t>)> /* handler */) override {
  }

  void UnregisterVendorSpecificAclHandler() override {}

  hci::SecurityInterface* GetSecurityInterface(
          common::ContextualCallback<void(const hci::EventView&)> event_handler) override;

  hci::LeSecurityInterface* GetLeSecurityInterface(
          common::ContextualCallback<void(const hci::LeMetaEventView&)> event_handler) override;

  hci::AclConnectionInterface* GetAclConnectionInterface(
          common::ContextualCallback<void(const hci::EventView&)> event_handler,
          common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect,
          common::ContextualCallback<void(Address, const ClassOfDevice&)> on_connection_request,
          common::ContextualCallback<void(hci::ErrorCode hci_status, uint16_t, uint8_t, uint16_t,
                                          uint16_t)>
                  on_read_remote_version) override;
  void PutAclConnectionInterface() override {}

  hci::LeAclConnectionInterface* GetLeAclConnectionInterface(
          common::ContextualCallback<void(const hci::LeMetaEventView&)> event_handler,
          common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect,
          common::ContextualCallback<void(hci::ErrorCode hci_status, uint16_t, uint8_t, uint16_t,
                                          uint16_t)>
                  on_read_remote_version) override;
  void PutLeAclConnectionInterface() override {}

  hci::LeAdvertisingInterface* GetLeAdvertisingInterface(
          common::ContextualCallback<void(const hci::LeMetaEventView&)> event_handler) override;

  void ReleaseLeAdvertisingInterface() override {}

  hci::LeScanningInterface* GetLeScanningInterface(
          common::ContextualCallback<void(const hci::LeMetaEventView&)> event_handler) override;

  void ReleaseLeScanningInterface() override {}

  hci::LeIsoInterface* GetLeIsoInterface(
          common::ContextualCallback<void(const LeMetaEventView&)> event_handler) override;

  hci::DistanceMeasurementInterface* GetDistanceMeasurementInterface(
          common::ContextualCallback<void(const hci::LeMetaEventView&)> event_handler) override;

  void ReleaseDistanceMeasurementInterface() override {}

  void injectArbitrary(FuzzedDataProvider& fdp);

  void SetLeAclDataConsumer(LeAclDataConsumer*) override {}
  void SetClassicAclDataConsumer(ClassicAclDataConsumer*) override {}

private:
  void injectAclData(std::vector<uint8_t> data);

  void injectCommandComplete(std::vector<uint8_t> data);
  void injectCommandStatus(std::vector<uint8_t> data);

  void injectEvent(FuzzedDataProvider& fdp);
  void injectLeEvent(FuzzedDataProvider& fdp);

  void injectSecurityEvent(std::vector<uint8_t> data);
  void injectLeSecurityEvent(std::vector<uint8_t> data);

  void injectAclEvent(std::vector<uint8_t> data);
  void injectAclDisconnect(FuzzedDataProvider& fdp);
  void injectLeAclEvent(std::vector<uint8_t> data);
  void injectLeAclDisconnect(FuzzedDataProvider& fdp);

  void injectLeAdvertisingEvent(std::vector<uint8_t> data);

  void injectLeScanningEvent(std::vector<uint8_t> data);
  void injectLeIsoEvent(std::vector<uint8_t> data);

  FuzzedDataProvider* auto_reply_fdp;

  common::BidiQueue<hci::AclView, hci::AclBuilder> acl_queue_{3};
  common::BidiQueue<hci::ScoView, hci::ScoBuilder> sco_queue_{3};
  common::BidiQueue<hci::IsoView, hci::IsoBuilder> iso_queue_{3};
  os::fuzz::DevNullQueue<AclBuilder>* acl_dev_null_;
  os::fuzz::FuzzInjectQueue<AclView>* acl_inject_;

  FuzzCommandInterface<AclCommandBuilder> acl_connection_interface_{this};
  FuzzCommandInterface<AclCommandBuilder> le_acl_connection_interface_{this};
  FuzzCommandInterface<SecurityCommandBuilder> security_interface_{this};
  FuzzCommandInterface<LeSecurityCommandBuilder> le_security_interface_{this};
  FuzzCommandInterface<LeAdvertisingCommandBuilder> le_advertising_interface_{this};
  FuzzCommandInterface<LeScanningCommandBuilder> le_scanning_interface_{this};
  FuzzCommandInterface<LeIsoCommandBuilder> le_iso_interface_{this};
  FuzzCommandInterface<DistanceMeasurementCommandBuilder> distance_measurement_interface_{this};

  common::ContextualOnceCallback<void(const hci::CommandCompleteView&)> on_command_complete_;
  common::ContextualOnceCallback<void(const hci::CommandStatusView&)> on_command_status_;
  common::ContextualOnceCallback<void(const hci::CommandStatusOrCompleteView&)>
          on_command_status_or_complete_;

  std::map<hci::EventCode, common::ContextualCallback<void(const hci::EventView&)>> event_handlers_;
  std::map<hci::SubeventCode, common::ContextualCallback<void(const hci::LeMetaEventView&)>>
          le_event_handlers_;

  common::ContextualCallback<void(const hci::EventView&)> security_event_handler_;
  common::ContextualCallback<void(const hci::LeMetaEventView&)> le_security_event_handler_;
  common::ContextualCallback<void(const hci::EventView&)> acl_event_handler_;
  common::ContextualCallback<void(uint16_t, hci::ErrorCode)> acl_on_disconnect_;
  common::ContextualCallback<void(const hci::LeMetaEventView&)> le_acl_event_handler_;
  common::ContextualCallback<void(uint16_t, hci::ErrorCode)> le_acl_on_disconnect_;
  common::ContextualCallback<void(const hci::LeMetaEventView&)> le_advertising_event_handler_;
  common::ContextualCallback<void(const hci::LeMetaEventView&)> le_scanning_event_handler_;
  common::ContextualCallback<void(const hci::LeMetaEventView&)> le_iso_event_handler_;
};

template <typename T>
inline void FuzzCommandInterface<T>::EnqueueCommand(
        std::unique_ptr<T> command,
        common::ContextualOnceCallback<void(const hci::CommandCompleteView&)> on_complete) {
  hci_->EnqueueCommand(std::move(command), std::move(on_complete));
}

template <typename T>
inline void FuzzCommandInterface<T>::EnqueueCommand(
        std::unique_ptr<T> command,
        common::ContextualOnceCallback<void(const hci::CommandStatusView&)> on_status) {
  hci_->EnqueueCommand(std::move(command), std::move(on_status));
}

template <typename T>
inline void FuzzCommandInterface<T>::EnqueueCommand(
        std::unique_ptr<T> command,
        common::ContextualOnceCallback<void(const hci::CommandStatusOrCompleteView&)>
                on_status_or_complete) {
  hci_->EnqueueCommand(std::move(command), std::move(on_status_or_complete));
}

}  // namespace fuzz
}  // namespace hci
}  // namespace bluetooth
