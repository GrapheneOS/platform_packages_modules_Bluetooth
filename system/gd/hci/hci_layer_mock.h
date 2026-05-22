/*
 * Copyright (C) 2021 The Android Open Source Project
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

#include <gmock/gmock.h>

#include <cstdint>

#include "common/contextual_callback.h"
#include "hci/address.h"
#include "hci/hci_interface.h"
#include "hci/hci_packets.h"
#include "hci/inquiry_interface.h"

// Unit test interfaces
namespace bluetooth {
namespace hci {
namespace testing {

class MockHciLayer : public HciInterface {
public:
  MOCK_METHOD(void, EnqueueCommand,
              (std::unique_ptr<CommandBuilder>,
               common::ContextualOnceCallback<void(const CommandCompleteView&)>),
              (override));
  MOCK_METHOD(void, EnqueueCommand,
              (std::unique_ptr<CommandBuilder>,
               common::ContextualOnceCallback<void(const CommandStatusView&)>),
              (override));
  MOCK_METHOD(void, EnqueueCommand,
              (std::unique_ptr<CommandBuilder>,
               common::ContextualOnceCallback<void(const CommandStatusOrCompleteView&)>),
              (override));
  MOCK_METHOD((common::BidiQueueEnd<AclBuilder, AclView>*), GetAclQueueEnd, (), (override));
  MOCK_METHOD((common::BidiQueueEnd<ScoBuilder, ScoView>*), GetScoQueueEnd, (), (override));
  MOCK_METHOD((common::BidiQueueEnd<IsoBuilder, IsoView>*), GetIsoQueueEnd, (), (override));
  MOCK_METHOD((void), RegisterEventHandler,
              (EventCode, common::ContextualCallback<void(const EventView&)>), (override));
  MOCK_METHOD((void), UnregisterEventHandler, (EventCode), (override));
  MOCK_METHOD((void), RegisterLeEventHandler,
              (SubeventCode, common::ContextualCallback<void(const LeMetaEventView&)>), (override));
  MOCK_METHOD((void), UnregisterLeEventHandler, (SubeventCode), (override));
  MOCK_METHOD((void), RegisterDevelopmentEventHandler,
              (DevelopmentSubeventCode,
               common::ContextualCallback<void(const DevelopmentEventView&)>),
              (override));
  MOCK_METHOD((void), UnregisterDevelopmentEventHandler, (DevelopmentSubeventCode), (override));
  MOCK_METHOD((void), RegisterVendorSpecificEventHandler,
              (VseSubeventCode, common::ContextualCallback<void(const VendorSpecificEventView&)>),
              (override));
  MOCK_METHOD((void), UnregisterVendorSpecificEventHandler, (VseSubeventCode), (override));
  MOCK_METHOD((void), RegisterDefaultVendorSpecificEventHandler,
              (common::ContextualCallback<void(const VendorSpecificEventView&)>), (override));
  MOCK_METHOD((void), UnregisterDefaultVendorSpecificEventHandler, (), (override));
  MOCK_METHOD(void, SetVendorAclHandleRange, (uint16_t min, uint16_t max), (override));
  MOCK_METHOD(void, RegisterVendorSpecificAclHandler,
              (common::ContextualCallback<
                   void(uint16_t, std::vector<uint8_t>)>
                   handler),
              (override));

  MOCK_METHOD(void, UnregisterVendorSpecificAclHandler, (), (override));

  MOCK_METHOD((SecurityInterface*), GetSecurityInterface,
              (common::ContextualCallback<void(const EventView&)> event_handler), (override));

  MOCK_METHOD((void), RegisterForDisconnects,
              (common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect));

  MOCK_METHOD((LeSecurityInterface*), GetLeSecurityInterface,
              (common::ContextualCallback<void(const LeMetaEventView&)> event_handler), (override));

  MOCK_METHOD(
          (AclConnectionInterface*), GetAclConnectionInterface,
          (common::ContextualCallback<void(const EventView&)> event_handler,
           common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect,
           common::ContextualCallback<void(Address, const ClassOfDevice&)> on_connection_request,
           common::ContextualCallback<void(hci::ErrorCode, uint16_t, uint8_t, uint16_t, uint16_t)>
                   on_read_remote_version_complete),
          (override));
  MOCK_METHOD((void), PutAclConnectionInterface, (), (override));

  MOCK_METHOD(
          (LeAclConnectionInterface*), GetLeAclConnectionInterface,
          (common::ContextualCallback<void(const LeMetaEventView&)> event_handler,
           common::ContextualCallback<void(uint16_t, hci::ErrorCode)> on_disconnect,
           common::ContextualCallback<void(hci::ErrorCode, uint16_t, uint8_t, uint16_t, uint16_t)>
                   on_read_remote_version_complete),
          (override));
  MOCK_METHOD((void), PutLeAclConnectionInterface, (), (override));

  MOCK_METHOD((LeAdvertisingInterface*), GetLeAdvertisingInterface,
              (common::ContextualCallback<void(const LeMetaEventView&)> event_handler), (override));

  MOCK_METHOD((void), ReleaseLeAdvertisingInterface, (), (override));

  MOCK_METHOD((LeScanningInterface*), GetLeScanningInterface,
              (common::ContextualCallback<void(const LeMetaEventView&)> event_handler), (override));

  MOCK_METHOD((void), ReleaseLeScanningInterface, (), (override));

  MOCK_METHOD((LeIsoInterface*), GetLeIsoInterface,
              (common::ContextualCallback<void(const LeMetaEventView&)> event_handler), (override));

  MOCK_METHOD((DistanceMeasurementInterface*), GetDistanceMeasurementInterface,
              (common::ContextualCallback<void(const LeMetaEventView&)> event_handler), (override));

  MOCK_METHOD((void), ReleaseDistanceMeasurementInterface, (), (override));

  MOCK_METHOD((std::unique_ptr<InquiryInterface>), GetInquiryInterface,
              (common::ContextualCallback<void(const EventView&)> event_handler), (override));

  MOCK_METHOD(void, RegisterForScoConnectionRequests,
              (common::ContextualCallback<void(Address, const ClassOfDevice&,
                                               ConnectionRequestLinkType)>
                       on_sco_connection_request));
  MOCK_METHOD(void, SetLeAclDataConsumer, (LeAclDataConsumer*), (override));
  MOCK_METHOD(void, SetClassicAclDataConsumer, (ClassicAclDataConsumer*), (override));
};

}  // namespace testing
}  // namespace hci
}  // namespace bluetooth
