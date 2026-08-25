/*
 * Copyright (C) 2022 The Android Open Source Project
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

#include "hci/hci_layer.h"

#include <bluetooth/log.h>
#include <bluetooth/sysprop.h>
#include <gtest/gtest.h>

#include <chrono>
#include <future>
#include <memory>

#include "common/bind.h"
#include "hal/hci_hal_fake.h"
#include "hci/address.h"
#include "hci/class_of_device.h"
#include "metrics/mock/metrics_mock.h"
#include "os/fake_timer/fake_timerfd.h"
#include "os/handler.h"
#include "os/thread.h"
#include "packet/raw_builder.h"

using namespace std::chrono_literals;

namespace {
constexpr char kOurAclEventHandlerWasInvoked[] = "Our ACL event handler was invoked.";
constexpr char kOurCommandCompleteHandlerWasInvoked[] = "Our command complete handler was invoked.";
constexpr char kOurCommandStatusHandlerWasInvoked[] = "Our command status handler was invoked.";
constexpr char kOurDisconnectHandlerWasInvoked[] = "Our disconnect handler was invoked.";
constexpr char kOurEventHandlerWasInvoked[] = "Our event handler was invoked.";
constexpr char kOurLeAclEventHandlerWasInvoked[] = "Our LE ACL event handler was invoked.";
constexpr char kOurLeAdvertisementEventHandlerWasInvoked[] =
        "Our LE advertisement event handler was invoked.";
constexpr char kOurLeDisconnectHandlerWasInvoked[] = "Our LE disconnect handler was invoked.";
constexpr char kOurLeEventHandlerWasInvoked[] = "Our LE event handler was invoked.";
constexpr char kOurLeIsoEventHandlerWasInvoked[] = "Our LE ISO event handler was invoked.";
constexpr char kOurLeReadRemoteVersionHandlerWasInvoked[] =
        "Our Read Remote Version complete handler was invoked.";
constexpr char kOurLeScanningEventHandlerWasInvoked[] =
        "Our LE scanning event handler was invoked.";
constexpr char kOurReadRemoteVersionHandlerWasInvoked[] =
        "Our Read Remote Version complete handler was invoked.";
constexpr char kOurLeSecurityEventHandlerWasInvoked[] =
        "Our LE security event handler was invoked.";
constexpr char kOurSecurityEventHandlerWasInvoked[] = "Our security event handler was invoked.";
}  // namespace

namespace bluetooth {
namespace hci {

using common::BidiQueue;
using common::BidiQueueEnd;
using os::fake_timer::fake_timerfd_advance;
using packet::kLittleEndian;
using packet::PacketView;
using packet::RawBuilder;

static std::chrono::milliseconds getHciTimeoutMs() {
  static auto sHciTimeoutMs = std::chrono::milliseconds(bluetooth::os::GetSystemPropertyUint32(
          "bluetooth.hci.timeout_milliseconds", HciLayer::kHciTimeoutMs.count()));
  return sHciTimeoutMs;
}

static std::chrono::milliseconds getHciTimeoutRestartMs() {
  static auto sRestartHciTimeoutMs = std::chrono::milliseconds(
          bluetooth::os::GetSystemPropertyUint32("bluetooth.hci.restart_timeout_milliseconds",
                                                 HciLayer::kHciTimeoutRestartMs.count()));
  return sRestartHciTimeoutMs;
}

class HciLayerTest : public ::testing::Test {
protected:
  void SetUp() override {
    thread_ = new os::Thread("test_thread", os::Thread::Priority::NORMAL);
    client_handler_ = new os::Handler(thread_);

    hal_ = std::make_unique<hal::TestHciHal>();
    hci_ = std::make_unique<HciLayer>(client_handler_, hal_.get(), nullptr /* storage */);
    metrics_ = std::make_shared<metrics::MockMetrics>();
    metrics::MockMetrics::SetInstance(metrics_);
    ::testing::FLAGS_gtest_death_test_style = "threadsafe";
    sync_handler();
  }

  void TearDown() override {
    client_handler_->Synchronize(20ms);

    client_handler_->ClearAndWaitUntilStopped();

    hci_.reset();
    hal_.reset();

    delete client_handler_;
    delete thread_;
    metrics::MockMetrics::SetInstance(nullptr);
    metrics_ = nullptr;
  }

  void FakeTimerAdvance(uint64_t ms) {
    client_handler_->Post(common::BindOnce(fake_timerfd_advance, ms));
  }

  void FailIfResetNotSent() {
    (client_handler_->BindOnceOn(this, &HciLayerTest::fail_if_reset_not_sent))();
    sync_handler();
  }

  void fail_if_reset_not_sent() {
    auto sent_command = hal_->GetSentCommand();
    ASSERT_TRUE(sent_command.has_value());
    auto reset_view = ResetView::Create(CommandView::Create(*sent_command));
    ASSERT_TRUE(reset_view.IsValid());
  }

  void sync_handler() {
    log::assert_that(thread_->GetReactor()->WaitForIdle(2s),
                     "assert failed: thread_->GetReactor()->WaitForIdle(2s)");
  }

  os::Thread* thread_ = nullptr;
  os::Handler* client_handler_ = nullptr;
  std::unique_ptr<hal::TestHciHal> hal_ = nullptr;
  std::unique_ptr<HciLayer> hci_ = nullptr;
  std::shared_ptr<metrics::MockMetrics> metrics_;
};

class HciLayerDeathTest : public HciLayerTest {};

TEST_F(HciLayerTest, setup_teardown) {}

TEST_F(HciLayerTest, reset_command_sent_on_start) { FailIfResetNotSent(); }

TEST_F(HciLayerTest, controller_debug_info_requested_on_hci_timeout) {
  FailIfResetNotSent();
  FakeTimerAdvance(getHciTimeoutMs().count());

  sync_handler();

  auto sent_command = hal_->GetSentCommand();
  ASSERT_TRUE(sent_command.has_value());
  auto debug_info_view = ControllerDebugInfoView::Create(VendorCommandView::Create(*sent_command));
  ASSERT_TRUE(debug_info_view.IsValid());
}

TEST_F(HciLayerDeathTest, abort_after_hci_restart_timeout) {
  FailIfResetNotSent();
  FakeTimerAdvance(getHciTimeoutMs().count());

  auto sent_command = hal_->GetSentCommand();
  ASSERT_TRUE(sent_command.has_value());
  auto debug_info_view = ControllerDebugInfoView::Create(VendorCommandView::Create(*sent_command));
  ASSERT_TRUE(debug_info_view.IsValid());

  ASSERT_DEATH(
          {
            sync_handler();
            FakeTimerAdvance(getHciTimeoutRestartMs().count());
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest, discard_event_after_hci_timeout) {
  FailIfResetNotSent();
  FakeTimerAdvance(getHciTimeoutMs().count());

  auto sent_command = hal_->GetSentCommand();
  ASSERT_TRUE(sent_command.has_value());
  auto debug_info_view = ControllerDebugInfoView::Create(VendorCommandView::Create(*sent_command));
  ASSERT_TRUE(debug_info_view.IsValid());

  // This event should be discarded, not cause an abort.
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  sync_handler();

  ASSERT_DEATH(
          {
            FakeTimerAdvance(getHciTimeoutRestartMs().count());
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest, abort_on_root_inflammation_event) {
  FailIfResetNotSent();

  ASSERT_DEATH(
          {
            sync_handler();
            hal_->InjectEvent(BqrRootInflammationEventBuilder::Create(
                    0x01, 0x01, std::make_unique<packet::RawBuilder>()));
            FakeTimerAdvance(getHciTimeoutRestartMs().count());
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest, abort_on_hardware_error) {
  FailIfResetNotSent();

  ASSERT_DEATH(
          {
            sync_handler();
            hal_->InjectEvent(HardwareErrorBuilder::Create(0xbb));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerTest, successful_reset) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  sync_handler();
}

TEST_F(HciLayerDeathTest, abort_if_reset_complete_returns_error) {
  FailIfResetNotSent();
  ASSERT_DEATH(
          {
            hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::HARDWARE_FAILURE));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerTest, event_handler_is_invoked) {
  FailIfResetNotSent();
  hci_->RegisterEventHandler(EventCode::COMMAND_COMPLETE,
                             client_handler_->Bind([](const EventView& /* view */) {
                               log::debug("{}", kOurEventHandlerWasInvoked);
                             }));
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
}

TEST_F(HciLayerTest, le_event_handler_is_invoked) {
  FailIfResetNotSent();
  hci_->RegisterLeEventHandler(SubeventCode::ENHANCED_CONNECTION_COMPLETE,
                               client_handler_->Bind([](const LeMetaEventView& /* view */) {
                                 log::debug("{}", kOurLeEventHandlerWasInvoked);
                               }));
  hci::Address remote_address = Address::FromString("D0:05:04:03:02:01").value();
  hal_->InjectEvent(LeEnhancedConnectionCompleteBuilder::Create(
          ErrorCode::SUCCESS, 0x0041, Role::PERIPHERAL, AddressType::PUBLIC_DEVICE_ADDRESS,
          remote_address, Address::kEmpty, Address::kEmpty, 0x0024, 0x0000, 0x0011,
          ClockAccuracy::PPM_30));
}

TEST_F(HciLayerDeathTest, abort_on_second_register_event_handler) {
  FailIfResetNotSent();
  ASSERT_DEATH(
          {
            hci_->RegisterEventHandler(EventCode::SIMPLE_PAIRING_COMPLETE,
                                       client_handler_->Bind([](const EventView& /* view */) {}));
            hci_->RegisterEventHandler(EventCode::SIMPLE_PAIRING_COMPLETE,
                                       client_handler_->Bind([](const EventView& /* view */) {}));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest, abort_on_second_register_le_event_handler) {
  ASSERT_DEATH(
          {
            FailIfResetNotSent();
            hci_->RegisterLeEventHandler(
                    SubeventCode::ENHANCED_CONNECTION_COMPLETE,
                    client_handler_->Bind([](const LeMetaEventView& /* view */) {}));
            hci_->RegisterLeEventHandler(
                    SubeventCode::ENHANCED_CONNECTION_COMPLETE,
                    client_handler_->Bind([](const LeMetaEventView& /* view */) {}));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerTest, our_acl_event_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetAclConnectionInterface(
          client_handler_->Bind([](const EventView& /* view */) {
            log::debug("{}", kOurAclEventHandlerWasInvoked);
          }),
          client_handler_->Bind([](uint16_t /* handle */, ErrorCode /* reason */) {}),
          client_handler_->Bind([](Address /* bd_addr */, const ClassOfDevice& /* cod */) {}),
          client_handler_->Bind([](hci::ErrorCode /* hci_status */, uint16_t /* handle */,
                                   uint8_t /* version */, uint16_t /* manufacturer_name */,
                                   uint16_t /* sub_version */) {}));
  hal_->InjectEvent(ReadClockOffsetCompleteBuilder::Create(ErrorCode::SUCCESS, 0x0001, 0x0123));
}

TEST_F(HciLayerTest, our_disconnect_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetAclConnectionInterface(
          client_handler_->Bind([](const EventView& /* view */) {}),
          client_handler_->Bind([](uint16_t /* handle */, ErrorCode /* reason */) {
            log::debug("{}", kOurDisconnectHandlerWasInvoked);
          }),
          client_handler_->Bind([](Address /* bd_addr */, const ClassOfDevice& /* cod */) {}),
          client_handler_->Bind([](hci::ErrorCode /* hci_status */, uint16_t /* handle */,
                                   uint8_t /* version */, uint16_t /* manufacturer_name */,
                                   uint16_t /* sub_version */) {}));
  hal_->InjectEvent(DisconnectionCompleteBuilder::Create(
          ErrorCode::SUCCESS, 0x0001, ErrorCode::REMOTE_USER_TERMINATED_CONNECTION));
}

TEST_F(HciLayerTest, our_read_remote_version_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetAclConnectionInterface(
          client_handler_->Bind([](const EventView& /* view */) {}),
          client_handler_->Bind([](uint16_t /* handle */, ErrorCode /* reason */) {}),
          client_handler_->Bind([](Address /* bd_addr */, const ClassOfDevice& /* cod */) {}),
          client_handler_->Bind([](hci::ErrorCode /* hci_status */, uint16_t /* handle */,
                                   uint8_t /* version */, uint16_t /* manufacturer_name */,
                                   uint16_t /* sub_version */) {
            log::debug("{}", kOurReadRemoteVersionHandlerWasInvoked);
          }));
  hal_->InjectEvent(ReadRemoteVersionInformationCompleteBuilder::Create(ErrorCode::SUCCESS, 0x0001,
                                                                        0x0b, 0x000f, 0x0000));
}

TEST_F(HciLayerTest, our_le_acl_event_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeAclConnectionInterface(
          client_handler_->Bind([](const LeMetaEventView& /* view */) {
            log::debug("{}", kOurLeAclEventHandlerWasInvoked);
          }),
          client_handler_->Bind([](uint16_t /* handle */, ErrorCode /* reason */) {}),
          client_handler_->Bind([](hci::ErrorCode /* hci_status */, uint16_t /* handle */,
                                   uint8_t /* version */, uint16_t /* manufacturer_name */,
                                   uint16_t /* sub_version */) {}));
  hal_->InjectEvent(LeDataLengthChangeBuilder::Create(0x0001, 0x001B, 0x0148, 0x001B, 0x0148));
}

TEST_F(HciLayerTest, our_le_disconnect_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeAclConnectionInterface(
          client_handler_->Bind([](const LeMetaEventView& /* view */) {}),
          client_handler_->Bind([](uint16_t /* handle */, ErrorCode /* reason */) {
            log::debug("{}", kOurLeDisconnectHandlerWasInvoked);
          }),
          client_handler_->Bind([](hci::ErrorCode /* hci_status */, uint16_t /* handle */,
                                   uint8_t /* version */, uint16_t /* manufacturer_name */,
                                   uint16_t /* sub_version */) {}));
  hal_->InjectEvent(DisconnectionCompleteBuilder::Create(
          ErrorCode::SUCCESS, 0x0001, ErrorCode::REMOTE_USER_TERMINATED_CONNECTION));
}

TEST_F(HciLayerTest, our_le_read_remote_version_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeAclConnectionInterface(
          client_handler_->Bind([](const LeMetaEventView& /* view */) {}),
          client_handler_->Bind([](uint16_t /* handle */, ErrorCode /* reason */) {}),
          client_handler_->Bind([](hci::ErrorCode /* hci_status */, uint16_t /* handle */,
                                   uint8_t /* version */, uint16_t /* manufacturer_name */,
                                   uint16_t /* sub_version */) {
            log::debug("{}", kOurLeReadRemoteVersionHandlerWasInvoked);
          }));
  hal_->InjectEvent(ReadRemoteVersionInformationCompleteBuilder::Create(ErrorCode::SUCCESS, 0x0001,
                                                                        0x0b, 0x000f, 0x0000));
}

TEST_F(HciLayerTest, our_security_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetSecurityInterface(client_handler_->Bind([](const EventView& /* view */) {
    log::debug("{}", kOurSecurityEventHandlerWasInvoked);
  }));
  hal_->InjectEvent(EncryptionChangeBuilder::Create(ErrorCode::SUCCESS, 0x0001,
                                                    bluetooth::hci::EncryptionEnabled::ON));
}

TEST_F(HciLayerTest, our_le_security_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeSecurityInterface(client_handler_->Bind([](const LeMetaEventView& /* view */) {
    log::debug("{}", kOurLeSecurityEventHandlerWasInvoked);
  }));
  hal_->InjectEvent(LeLongTermKeyRequestBuilder::Create(0x0001, {0, 0, 0, 0, 0, 0, 0, 0}, 0));
}

TEST_F(HciLayerTest, our_le_advertising_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeAdvertisingInterface(client_handler_->Bind([](const LeMetaEventView& /* view */) {
    log::debug("{}", kOurLeAdvertisementEventHandlerWasInvoked);
  }));
  hal_->InjectEvent(
          LeAdvertisingSetTerminatedBuilder::Create(ErrorCode::SUCCESS, 0x01, 0x001, 0x01));
}

TEST_F(HciLayerTest, our_le_scanning_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeScanningInterface(client_handler_->Bind([](const LeMetaEventView& /* view */) {
    log::debug("{}", kOurLeScanningEventHandlerWasInvoked);
  }));
  hal_->InjectEvent(LeScanTimeoutBuilder::Create());
}

TEST_F(HciLayerTest, our_le_iso_callback_is_invoked) {
  FailIfResetNotSent();
  hci_->GetLeIsoInterface(client_handler_->Bind([](const LeMetaEventView& /* view */) {
    log::debug("{}", kOurLeIsoEventHandlerWasInvoked);
  }));
  hal_->InjectEvent(LeCisRequestBuilder::Create(0x0001, 0x0001, 0x01, 0x01));
}

TEST_F(HciLayerTest, our_command_complete_callback_is_invoked) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  hci_->EnqueueCommand(ResetBuilder::Create(),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {
                         log::debug("{}", kOurCommandCompleteHandlerWasInvoked);
                       }));
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
}

TEST_F(HciLayerTest, our_command_status_callback_is_invoked) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                       client_handler_->BindOnce([](const CommandStatusView& /* view */) {
                         log::debug("{}", kOurCommandStatusHandlerWasInvoked);
                       }));
  hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::SUCCESS, 1));
}

TEST_F(HciLayerTest, vendor_specific_status_instead_of_complete) {
  std::promise<OpCode> callback_promise;
  auto callback_future = callback_promise.get_future();
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  hci_->EnqueueCommand(LeGetVendorCapabilitiesBuilder::Create(),
                       client_handler_->BindOnce(
                               [](std::promise<OpCode> promise, const CommandCompleteView& v) {
                                 CommandCompleteView view = v;
                                 ASSERT_TRUE(view.IsValid());
                                 promise.set_value(view.GetCommandOpCode());
                               },
                               std::move(callback_promise)));
  hal_->InjectEvent(CommandStatusBuilder::Create(ErrorCode::UNKNOWN_HCI_COMMAND, 1,
                                                 OpCode::LE_GET_VENDOR_CAPABILITIES,
                                                 std::make_unique<RawBuilder>()));

  ASSERT_EQ(std::future_status::ready, callback_future.wait_for(1s));
  ASSERT_EQ(OpCode::LE_GET_VENDOR_CAPABILITIES, callback_future.get());
}

TEST_F(HciLayerDeathTest,
       command_complete_callback_is_invoked_with_an_opcode_that_does_not_match_command_queue) {
  ASSERT_DEATH(
          {
            FailIfResetNotSent();
            hci_->EnqueueCommand(
                    ReadClockOffsetBuilder::Create(0x001),
                    client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));
            hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::SUCCESS, 1));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest,
       command_status_callback_is_invoked_with_an_opcode_that_does_not_match_command_queue) {
  ASSERT_DEATH(
          {
            FailIfResetNotSent();
            hci_->EnqueueCommand(
                    ReadClockOffsetBuilder::Create(0x001),
                    client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
            hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::SUCCESS, 1));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest, command_complete_callback_is_invoked_but_command_queue_empty) {
  ASSERT_DEATH(
          {
            FailIfResetNotSent();
            hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
            hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerDeathTest, command_status_callback_is_invoked_but_command_queue_empty) {
  ASSERT_DEATH(
          {
            FailIfResetNotSent();
            hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
            hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::SUCCESS, 1));
            sync_handler();
          },
          "");
}

TEST_F(HciLayerTest, command_status_callback_is_invoked_with_failure_status) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                       client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
  hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::HARDWARE_FAILURE, 1));
  sync_handler();
}

TEST_F(HciLayerTest, InterceptsCommandDisallowedStatus) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  EXPECT_CALL(*metrics_, LogBluetoothControllerError(
                                 static_cast<uint16_t>(OpCode::READ_CLOCK_OFFSET),
                                 static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED), 0, 0))
          .Times(1);

  hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                       client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
  hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::COMMAND_DISALLOWED, 1));
  sync_handler();
}

TEST_F(HciLayerTest, IgnoresSuccessCommandComplete) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  EXPECT_CALL(*metrics_,
              LogBluetoothControllerError(testing::_, testing::_, testing::_, testing::_))
          .Times(0);

  hci_->EnqueueCommand(ResetBuilder::Create(),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));
  sync_handler();
}

TEST_F(HciLayerTest, InterceptsCommandErrorOnCommandComplete) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  EXPECT_CALL(*metrics_, LogBluetoothControllerError(
                                 static_cast<uint16_t>(OpCode::RESET),
                                 static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED), 0, 0))
          .Times(1);

  hci_->EnqueueCommand(ResetBuilder::Create(),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::COMMAND_DISALLOWED));
  sync_handler();
}

TEST_F(HciLayerTest, InterceptsOtherCommandStatusErrors) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  EXPECT_CALL(*metrics_,
              LogBluetoothControllerError(static_cast<uint16_t>(OpCode::READ_CLOCK_OFFSET),
                                          static_cast<uint8_t>(ErrorCode::PAGE_TIMEOUT), 0, 0))
          .Times(1);

  hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                       client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
  hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::PAGE_TIMEOUT, 1));
  sync_handler();
}

TEST_F(HciLayerTest, CachesVersionInfoAndPassesToMetrics) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  hci_->EnqueueCommand(ReadLocalVersionInformationBuilder::Create(),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));

  LocalVersionInformation local_version_information;
  local_version_information.hci_version_ = HciVersion::V_5_0;
  local_version_information.hci_revision_ = 0x1111;
  local_version_information.lmp_version_ = LmpVersion::V_5_0;
  local_version_information.manufacturer_name_ = 0x1234;
  local_version_information.lmp_subversion_ = 0x5678;

  hal_->InjectEvent(ReadLocalVersionInformationCompleteBuilder::Create(1, ErrorCode::SUCCESS,
                                                                       local_version_information));
  sync_handler();

  EXPECT_CALL(*metrics_,
              LogBluetoothControllerError(static_cast<uint16_t>(OpCode::READ_CLOCK_OFFSET),
                                          static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED),
                                          0x1234, 0x5678))
          .Times(1);

  hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                       client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
  hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::COMMAND_DISALLOWED, 1));
  sync_handler();
}

TEST_F(HciLayerTest, IgnoresVendorSpecificCommandCompleteError) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  EXPECT_CALL(*metrics_,
              LogBluetoothControllerError(testing::_, testing::_, testing::_, testing::_))
          .Times(0);

  OpCode vendor_opcode = static_cast<OpCode>(0xFC01);
  auto payload = std::make_unique<packet::RawBuilder>();
  hci_->EnqueueCommand(CommandBuilder::Create(vendor_opcode, std::move(payload)),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));

  auto return_parameters = std::make_unique<packet::RawBuilder>(std::vector<uint8_t>{0x01});
  hal_->InjectEvent(CommandCompleteBuilder::Create(1, vendor_opcode, std::move(return_parameters)));
  sync_handler();
}

TEST_F(HciLayerTest, InterceptsAllCriticalCommandStatuses) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  const std::vector<ErrorCode> critical_errors = {
          ErrorCode::UNKNOWN_HCI_COMMAND,
          ErrorCode::HARDWARE_FAILURE,
          ErrorCode::INVALID_HCI_COMMAND_PARAMETERS,
  };

  for (ErrorCode error : critical_errors) {
    EXPECT_CALL(*metrics_,
                LogBluetoothControllerError(static_cast<uint16_t>(OpCode::READ_CLOCK_OFFSET),
                                            static_cast<uint8_t>(error), 0, 0))
            .Times(1);

    hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                         client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
    hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(error, 1));
    sync_handler();
  }
}

TEST_F(HciLayerTest, DoesNotCacheVersionInfoOnReadLocalVersionInformationFailure) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  hci_->EnqueueCommand(ReadLocalVersionInformationBuilder::Create(),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));

  LocalVersionInformation local_version_information;
  local_version_information.hci_version_ = HciVersion::V_5_0;
  local_version_information.hci_revision_ = 0x1111;
  local_version_information.lmp_version_ = LmpVersion::V_5_0;
  local_version_information.manufacturer_name_ = 0x1234;
  local_version_information.lmp_subversion_ = 0x5678;

  hal_->InjectEvent(ReadLocalVersionInformationCompleteBuilder::Create(
          1, ErrorCode::HARDWARE_FAILURE, local_version_information));
  sync_handler();

  EXPECT_CALL(*metrics_, LogBluetoothControllerError(
                                 static_cast<uint16_t>(OpCode::READ_CLOCK_OFFSET),
                                 static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED), 0, 0))
          .Times(1);

  hci_->EnqueueCommand(ReadClockOffsetBuilder::Create(0x001),
                       client_handler_->BindOnce([](const CommandStatusView& /* view */) {}));
  hal_->InjectEvent(ReadClockOffsetStatusBuilder::Create(ErrorCode::COMMAND_DISALLOWED, 1));
  sync_handler();
}

TEST_F(HciLayerTest, IgnoresEmptyPayloadCommandComplete) {
  FailIfResetNotSent();
  hal_->InjectEvent(ResetCompleteBuilder::Create(1, ErrorCode::SUCCESS));

  EXPECT_CALL(*metrics_,
              LogBluetoothControllerError(testing::_, testing::_, testing::_, testing::_))
          .Times(0);

  hci_->EnqueueCommand(ResetBuilder::Create(),
                       client_handler_->BindOnce([](const CommandCompleteView& /* view */) {}));
  hal_->InjectEvent(
          CommandCompleteBuilder::Create(1, OpCode::RESET, std::make_unique<packet::RawBuilder>()));
  sync_handler();
}

TEST_F(HciLayerTest, TestGetControllerErrorTypeFromStatus) {
  // Critical errors mapped to specific statsd types
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED)),
            4);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::UNKNOWN_HCI_COMMAND)),
            5);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::HARDWARE_FAILURE)),
            3);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::INVALID_HCI_COMMAND_PARAMETERS)),
            6);

  // Success mapped to 0 (UNKNOWN)
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::SUCCESS)),
            0);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(0x00), 0);

  // Other error statuses mapped to 7 (ERROR_TYPE_OTHER)
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::PAGE_TIMEOUT)),
            7);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::CONNECTION_TIMEOUT)),
            7);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::AUTHENTICATION_FAILURE)),
            7);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::MEMORY_CAPACITY_EXCEEDED)),
            7);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE)),
            7);
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(
                    static_cast<uint8_t>(ErrorCode::UNSPECIFIED_ERROR)),
            7);

  // Raw boundary values
  EXPECT_EQ(bluetooth::metrics::GetControllerErrorTypeFromStatus(0xFF), 7);
}

}  // namespace hci
}  // namespace bluetooth
