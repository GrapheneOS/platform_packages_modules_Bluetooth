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

#include "hci/acl_manager/le_acl_connection.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <future>
#include <list>
#include <memory>
#include <mutex>
#include <queue>
#include <vector>

#include "hci/acl_manager/le_connection_management_callbacks_mock.h"
#include "hci/address_with_type.h"
#include "hci/hci_layer_fake.h"
#include "hci/hci_packets.h"
#include "hci/le_acl_connection_interface.h"
#include "os/handler.h"
#include "os/thread.h"

using namespace bluetooth;
using namespace std::chrono_literals;

template <typename T>
T CreateCommandView(std::shared_ptr<std::vector<uint8_t>> bytes) {
  return T::Create(hci::CommandView::Create(hci::PacketView<hci::kLittleEndian>(bytes)));
}

template <typename T>
T CreateAclCommandView(std::shared_ptr<std::vector<uint8_t>> bytes) {
  return T::Create(CreateCommandView<hci::AclCommandView>(bytes));
}

constexpr uint16_t kConnectionHandle = 123;
constexpr size_t kQueueSize = 10;

constexpr uint16_t kIntervalMin = 0x20;
constexpr uint16_t kIntervalMax = 0x40;
constexpr uint16_t kLatency = 0x60;
constexpr uint16_t kTimeout = 0x80;
constexpr uint16_t kContinuationNumber = 0x32;

namespace bluetooth::hci::acl_manager {

namespace {
class TestLeAclConnectionInterface : public hci::LeAclConnectionInterface {
private:
  void EnqueueCommand(
          std::unique_ptr<hci::AclCommandBuilder> command,
          common::ContextualOnceCallback<void(hci::CommandStatusView)> on_status) override {
    const std::lock_guard<std::mutex> lock(command_queue_mutex_);
    command_queue_.push(std::move(command));
    command_status_callbacks.push_back(std::move(on_status));
    if (command_promise_ != nullptr) {
      std::promise<void>* prom = command_promise_.release();
      prom->set_value();
      delete prom;
    }
  }

  void EnqueueCommand(
          std::unique_ptr<hci::AclCommandBuilder> command,
          common::ContextualOnceCallback<void(hci::CommandCompleteView)> on_complete) override {
    const std::lock_guard<std::mutex> lock(command_queue_mutex_);
    command_queue_.push(std::move(command));
    command_complete_callbacks.push_back(std::move(on_complete));
    if (command_promise_ != nullptr) {
      std::promise<void>* prom = command_promise_.release();
      prom->set_value();
      delete prom;
    }
  }

  void EnqueueCommand(
          std::unique_ptr<hci::AclCommandBuilder> /* command */,
          common::ContextualOnceCallback<
                  void(hci::CommandStatusOrCompleteView)> /* on_status_or_complete */) override {
    FAIL();
  }

public:
  virtual ~TestLeAclConnectionInterface() = default;

  std::unique_ptr<hci::CommandBuilder> DequeueCommand() {
    const std::lock_guard<std::mutex> lock(command_queue_mutex_);
    auto packet = std::move(command_queue_.front());
    command_queue_.pop();
    return packet;
  }

  std::shared_ptr<std::vector<uint8_t>> DequeueCommandBytes() {
    auto command = DequeueCommand();
    auto bytes = std::make_shared<std::vector<uint8_t>>();
    packet::BitInserter bi(*bytes);
    command->Serialize(bi);
    return bytes;
  }

  common::ContextualOnceCallback<void(hci::CommandStatusView)> DequeueStatusCallback() {
    auto on_status = std::move(command_status_callbacks.front());
    command_status_callbacks.pop_front();
    return on_status;
  }

  bool IsPacketQueueEmpty() const {
    const std::lock_guard<std::mutex> lock(command_queue_mutex_);
    return command_queue_.empty();
  }

  size_t NumberOfQueuedCommands() const {
    const std::lock_guard<std::mutex> lock(command_queue_mutex_);
    return command_queue_.size();
  }

private:
  std::list<common::ContextualOnceCallback<void(hci::CommandCompleteView)>>
          command_complete_callbacks;
  std::list<common::ContextualOnceCallback<void(hci::CommandStatusView)>> command_status_callbacks;
  std::queue<std::unique_ptr<hci::CommandBuilder>> command_queue_;
  mutable std::mutex command_queue_mutex_;
  std::unique_ptr<std::promise<void>> command_promise_;
  std::unique_ptr<std::future<void>> command_future_;
};

class LeAclConnectionTest : public ::testing::Test {
protected:
  void SetUp() override {
    thread_ = new os::Thread("thread", os::Thread::Priority::NORMAL);
    handler_ = new os::Handler(thread_);
    queue_ = std::make_shared<LeAclConnection::Queue>(kQueueSize);
    sync_handler();
    connection_ = new LeAclConnection(queue_, &le_acl_connection_interface_, kConnectionHandle,
                                      DataAsCentral{address_1}, address_2);
    connection_->RegisterCallbacks(&callbacks_, handler_);
  }

  void TearDown() override {
    if (com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
      handler_->ClearAndWaitUntilStopped();
      delete connection_;
    } else {
      handler_->Clear();
      delete connection_;
      handler_->WaitUntilStopped(2s);
    }
    delete handler_;
    delete thread_;
  }

  void sync_handler() {
    log::assert_that(thread_ != nullptr, "assert failed: thread_ != nullptr");
    log::assert_that(thread_->GetReactor()->WaitForIdle(2s),
                     "assert failed: thread_->GetReactor()->WaitForIdle(2s)");
  }

  void verify_subrate_request_and_respond(ErrorCode status_code) {
    connection_->LeSubrateRequest(kIntervalMin, kIntervalMax, kLatency, kContinuationNumber,
                                  kTimeout);

    auto command = CreateAclCommandView<LeSubrateRequestView>(
            le_acl_connection_interface_.DequeueCommandBytes());
    ASSERT_TRUE(command.IsValid());
    ASSERT_EQ(kIntervalMin, command.GetSubrateMin());
    ASSERT_EQ(kIntervalMax, command.GetSubrateMax());
    ASSERT_EQ(kLatency, command.GetMaxLatency());
    ASSERT_EQ(kContinuationNumber, command.GetContinuationNumber());
    ASSERT_EQ(kTimeout, command.GetSupervisionTimeout());

    auto status_builder = LeSubrateRequestStatusBuilder::Create(status_code, 0x01);
    hci::EventView event = hci::EventView::Create(GetPacketView(std::move(status_builder)));
    hci::CommandStatusView command_status = hci::CommandStatusView::Create(event);
    auto on_status = le_acl_connection_interface_.DequeueStatusCallback();
    on_status(std::move(command_status));
    sync_handler();
  }

  void verify_connection_update_request_and_respond(ErrorCode status_code) {

    uint16_t min_interval = 0x0020;
    uint16_t max_interval = 0x0040;
    uint16_t latency = 0x0000;
    uint16_t timeout = 0x0100;

    bool success = connection_->LeConnectionUpdate(min_interval, max_interval,
                                                   latency, timeout, 0, 0);
    ASSERT_TRUE(success);
    ASSERT_FALSE(le_acl_connection_interface_.IsPacketQueueEmpty());

    auto acl_command_view = CreateCommandView<hci::AclCommandView>(
        le_acl_connection_interface_.DequeueCommandBytes());
    auto mgmt_command_view = hci::LeConnectionManagementCommandView::Create(acl_command_view);
    auto command = hci::LeConnectionUpdateView::Create(mgmt_command_view);
    ASSERT_TRUE(command.IsValid());
    ASSERT_EQ(min_interval, command.GetConnIntervalMin());
    ASSERT_EQ(max_interval, command.GetConnIntervalMax());
    ASSERT_EQ(latency, command.GetConnLatency());
    ASSERT_EQ(timeout, command.GetSupervisionTimeout());

    auto status_builder = LeConnectionUpdateStatusBuilder::Create(status_code, 0x01);
    hci::EventView event = hci::EventView::Create(GetPacketView(std::move(status_builder)));
    hci::CommandStatusView command_status = hci::CommandStatusView::Create(event);

    auto on_status = le_acl_connection_interface_.DequeueStatusCallback();
    on_status(std::move(command_status));
    sync_handler();
  }

  AddressWithType address_1 = AddressWithType(Address{{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}},
                                              AddressType::RANDOM_DEVICE_ADDRESS);
  AddressWithType address_2 = AddressWithType(Address{{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}},
                                              AddressType::PUBLIC_DEVICE_ADDRESS);
  os::Handler* handler_{nullptr};
  os::Thread* thread_{nullptr};
  std::shared_ptr<LeAclConnection::Queue> queue_;

  TestLeAclConnectionInterface le_acl_connection_interface_;
  MockLeConnectionManagementCallbacks callbacks_;
  LeAclConnection* connection_;
};

TEST_F(LeAclConnectionTest, simple) {
  // empty
}

TEST_F(LeAclConnectionTest, LeSubrateRequest_success) {
  EXPECT_CALL(callbacks_, OnLeSubrateChange).Times(0);
  verify_subrate_request_and_respond(ErrorCode::SUCCESS);
}

TEST_F(LeAclConnectionTest, LeSubrateRequest_error) {
  EXPECT_CALL(callbacks_, OnLeSubrateChange(ErrorCode::UNKNOWN_HCI_COMMAND, 0, 0, 0, 0));
  verify_subrate_request_and_respond(ErrorCode::UNKNOWN_HCI_COMMAND);
}

TEST_F(LeAclConnectionTest, LeSubrateRequest_unknownConnectionError) {
  // Arrange
  // Expect OnLeSubrateChange to NOT be called when the error is UNKNOWN_CONNECTION.
  EXPECT_CALL(callbacks_, OnLeSubrateChange).Times(0);

  // Act & Assert
  verify_subrate_request_and_respond(ErrorCode::UNKNOWN_CONNECTION);
}

TEST_F(LeAclConnectionTest, LeConnectionUpdate_success) {
  EXPECT_CALL(callbacks_, OnConnectionUpdate).Times(0);
  verify_connection_update_request_and_respond(ErrorCode::SUCCESS);
}

TEST_F(LeAclConnectionTest, LeConnectionUpdate_error) {
  EXPECT_CALL(callbacks_, OnConnectionUpdate(ErrorCode::COMMAND_DISALLOWED, 0, 0, 0));
  verify_connection_update_request_and_respond(ErrorCode::COMMAND_DISALLOWED);
}

TEST_F(LeAclConnectionTest, LeConnectionUpdate_unknownConnectionError) {
  // Arrange
  // Expect OnConnectionUpdate to NOT be called when the error is UNKNOWN_CONNECTION.
  EXPECT_CALL(callbacks_, OnConnectionUpdate).Times(0);

  // Act & Assert
  verify_connection_update_request_and_respond(ErrorCode::UNKNOWN_CONNECTION);
}

}  // namespace
}  // namespace bluetooth::hci::acl_manager
