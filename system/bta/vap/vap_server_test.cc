/*
 * Copyright 2026 The Android Open Source Project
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

#include <com_android_bluetooth_flags.h>
#include <fcntl.h>
#include <flag_macros.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include <atomic>
#include <thread>

#include "bta/include/bta_vap_server_api.h"
#include "bta/mock/bta_gatt_api_mock.h"
#include "bta/test/common/mock_csis_client.h"
#include "bta/vap/vap_server_types.h"
#include "bta_csis_api.h"
#include "btm_api_mock.h"
#include "common/message_loop_thread.h"
#include "hardware/bt_vap_server.h"
#include "stack/include/bt_types.h"
#include "test/common/btif_storage_mock.h"

using namespace ::testing;
using namespace bluetooth::vap;

extern std::atomic<int> num_async_tasks;
extern bluetooth::common::MessageLoopThread message_loop_thread;
void init_message_loop_thread();
void cleanup_message_loop_thread();

namespace bluetooth::vap {

static uint16_t GetCharacteristicHandle(const bluetooth::Uuid& uuid) {
  if (uuid == ::vap::uuid::kVaNameCharacteristic) {
    return 0x0001;
  }
  if (uuid == ::vap::uuid::kVaUuidCharacteristic) {
    return 0x0003;
  }
  if (uuid == ::vap::uuid::kVasControlPointCharacteristic) {
    return 0x0005;
  }
  if (uuid == ::vap::uuid::kVaCcidCharacteristic) {
    return 0x0007;
  }
  if (uuid == ::vap::uuid::kVaSessionStateCharacteristic) {
    return 0x0009;
  }
  if (uuid == ::vap::uuid::kVaSupportedFeaturesCharacteristic) {
    return 0x000B;
  }
  return 0xFFFF;
}

static uint16_t GetDescriptorHandle(const bluetooth::Uuid& uuid) {
  return GetCharacteristicHandle(uuid) + 1;
}

static void UpdateTestServiceHandle(std::vector<btgatt_db_element_t>* service) {
  bluetooth::Uuid last_char_uuid;
  for (auto& element : *service) {
    if (element.type == BTGATT_DB_CHARACTERISTIC) {
      element.attribute_handle = GetCharacteristicHandle(element.uuid);
      last_char_uuid = element.uuid;
    } else if (element.type == BTGATT_DB_DESCRIPTOR) {
      if (element.uuid == ::vap::uuid::kClientCharacteristicConfiguration) {
        element.attribute_handle = GetDescriptorHandle(last_char_uuid);
      }
    }
  }
}

class MockVapServerCallbacks : public VapServerCallbacks {
public:
  MOCK_METHOD(void, OnInitialized, (), (override));
  MOCK_METHOD(void, OnStartVaSession, (const RawAddress& addr), (override));
  MOCK_METHOD(void, OnStopVaSession, (const RawAddress& addr), (override));
};

class VapServerTest : public Test {
protected:
  void SetUp() override {
    init_message_loop_thread();
    com_android_bluetooth_flags_reset_flags();
    set_com_android_bluetooth_flags_leaudio_vap_multi_device_arbitration(true);
    set_com_android_bluetooth_flags_leaudio_vap_persistent_storage(true);
    gatt::SetMockBtaGattServerInterface(&mock_gatt_server_interface_);
    bluetooth::manager::SetMockBtmInterface(&btm_interface_);
    MockCsisClient::SetMockInstanceForTesting(&mock_csis_client_);
    ON_CALL(mock_csis_client_, Get()).WillByDefault(Return(&mock_csis_client_));
    bluetooth::storage::SetMockBtifStorageInterface(&mock_btif_storage_);
    test_address_ = RawAddress::FromString("11:22:33:44:55:66").value();

    // GetVapServer() will create an instance if it's null
    EXPECT_CALL(mock_gatt_server_interface_, AppRegister(_, _, _))
            .WillOnce(DoAll(testing::SaveArg<1>(&captured_gatt_callback_), Return(1)));

    EXPECT_CALL(mock_gatt_server_interface_, AddService(_, _))
            .WillOnce([](AppId /*app_id*/,
                         std::vector<btgatt_db_element_t>* service) -> tGATT_STATUS {
              UpdateTestServiceHandle(service);
              return GATT_SERVICE_STARTED;
            });
    EXPECT_CALL(mock_callbacks_, OnInitialized());

    GetVapServer()->Initialize(&mock_callbacks_);
    SyncOnMainLoop();
    ASSERT_NE(captured_gatt_callback_, nullptr);

    // Connect a client
    captured_gatt_callback_->p_conn_cb(1, test_address_, 1, true, GATT_CONN_OK, BT_TRANSPORT_LE);
    SyncOnMainLoop();
  }

  void TearDown() override {
    captured_gatt_callback_->p_conn_cb(1, test_address_, 1, false, GATT_CONN_OK, BT_TRANSPORT_LE);
    EXPECT_CALL(mock_gatt_server_interface_, AppDeregister(1));
    GetVapServer()->Cleanup();
    SyncOnMainLoop();
    com_android_bluetooth_flags_reset_flags();
    gatt::SetMockBtaGattServerInterface(nullptr);
    bluetooth::manager::SetMockBtmInterface(nullptr);
    MockCsisClient::SetMockInstanceForTesting(nullptr);
    bluetooth::storage::SetMockBtifStorageInterface(nullptr);
    cleanup_message_loop_thread();
  }

  void SyncOnMainLoop() {
    if (message_loop_thread.IsRunningOnSameThread()) {
      return;
    }
    while (num_async_tasks > 0) {
      std::this_thread::yield();
    }
  }

  RawAddress test_address_;
  const stack::AppCallbacks* captured_gatt_callback_ = nullptr;
  gatt::MockBtaGattServerInterface mock_gatt_server_interface_;
  NiceMock<bluetooth::manager::MockBtmInterface> btm_interface_;
  NiceMock<MockCsisClient> mock_csis_client_;
  bluetooth::storage::MockBtifStorageInterface mock_btif_storage_;
  MockVapServerCallbacks mock_callbacks_;
};

TEST_F(VapServerTest, init) {
  GetVapServer()->SetVaName("TestVa");
  SyncOnMainLoop();
}

TEST_F(VapServerTest, init_start_stop_va_session) {
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Enable notifications for Control Point to allow for multiple commands
  uint16_t cp_ccc_handle = GetDescriptorHandle(::vap::uuid::kVasControlPointCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};  // Notification enabled
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, 1, GATT_SUCCESS, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, cp_ccc_handle, 0,
                                                         true, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  uint16_t cp_handle = GetCharacteristicHandle(::vap::uuid::kVasControlPointCharacteristic);
  ASSERT_NE(0, cp_handle);

  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(1, cp_handle, _)).Times(1);

  uint8_t init_req_value[] = {(uint8_t)::vap::CtpOpcode::INITIALIZE_VA_SESSION};
  captured_gatt_callback_->p_req_cb->write_characteristic_cb(
          1, 2, test_address_, cp_handle, 0, false, false, init_req_value, sizeof(init_req_value));
  SyncOnMainLoop();

  EXPECT_CALL(mock_callbacks_, OnStartVaSession(test_address_)).Times(1);

  uint8_t start_req_value[] = {(uint8_t)::vap::CtpOpcode::START_VA_SESSION};
  captured_gatt_callback_->p_req_cb->write_characteristic_cb(1, 3, test_address_, cp_handle, 0,
                                                             false, false, start_req_value,
                                                             sizeof(start_req_value));
  SyncOnMainLoop();

  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(1, cp_handle, _)).Times(1);

  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  EXPECT_CALL(mock_callbacks_, OnStopVaSession(test_address_)).Times(1);

  uint8_t stop_req_value[] = {(uint8_t)::vap::CtpOpcode::STOP_VA_SESSION};
  captured_gatt_callback_->p_req_cb->write_characteristic_cb(
          1, 4, test_address_, cp_handle, 0, false, false, stop_req_value, sizeof(stop_req_value));
  SyncOnMainLoop();

  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(1, cp_handle, _)).Times(1);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_gatt_mtu_changed) {
  uint16_t new_mtu = 512;
  captured_gatt_callback_->p_mtu_changed_cb(1, new_mtu, GATT_SUCCESS);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_read_characteristic_va_name) {
  std::string va_name = "TestVaName";
  GetVapServer()->SetVaName(va_name);
  SyncOnMainLoop();

  uint16_t handle = GetCharacteristicHandle(::vap::uuid::kVaNameCharacteristic);
  ASSERT_NE(0, handle);

  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, 1, GATT_SUCCESS, _));

  captured_gatt_callback_->p_req_cb->read_characteristic_cb(1, 1, test_address_, handle, 0, false);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_read_descriptor_ccc) {
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, _, _, _));

  captured_gatt_callback_->p_req_cb->read_descriptor_cb(1, 1, test_address_, ccc_handle, 0, false);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, notify_va_session_stopped_success) {
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Enable notifications for Session State
  uint16_t ss_ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};  // Notification enabled
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, _, _, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ss_ccc_handle, 0,
                                                         false, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  std::vector<uint8_t> active_value = {(uint8_t)::vap::VaSessionState::VA_SESSION_ACTIVE};

  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  // Expect session state notification for stop
  std::vector<uint8_t> ready_value = {(uint8_t)::vap::VaSessionState::VA_SESSION_READY};
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, notify_vasession_stopped_session_not_active) {
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();
  // Session state is not ACTIVE here.

  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, notify_vasession_stopped_session_not_active_legacy) {
  set_com_android_bluetooth_flags_leaudio_vap_multi_device_arbitration(false);
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();
  // Session state is not ACTIVE here.

  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, notify_va_session_started_ignores_disconnected_devices) {
  RawAddress disconnected_device = RawAddress::FromString("aa:bb:cc:dd:ee:ff").value();

  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // NotifyVaSessionStarted is called with only disconnected devices.
  // It shouldn't crash or send any notifications.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStarted({disconnected_device}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_gatt_connect_inherits_group_state) {
  RawAddress address2 = RawAddress::FromString("11:22:33:44:55:67").value();
  ON_CALL(mock_csis_client_, GetGroupId(test_address_, _)).WillByDefault(Return(1));
  ON_CALL(mock_csis_client_, GetGroupId(address2, _)).WillByDefault(Return(1));
  ON_CALL(mock_csis_client_, GetDeviceList(1))
          .WillByDefault(Return(std::vector<RawAddress>{test_address_, address2}));

  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // test_address_ is already connected from SetUp(). Let's make it ACTIVE.
  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  // Now connect address2 (which belongs to the same group)
  captured_gatt_callback_->p_conn_cb(1, address2, 2, true, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();

  // Verify that address2 inherited the ACTIVE state from test_address_
  uint16_t ss_handle = GetCharacteristicHandle(::vap::uuid::kVaSessionStateCharacteristic);

  std::unique_ptr<tGATTS_RSP> captured_rsp = nullptr;
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(2, 1, GATT_SUCCESS, _))
          .WillOnce(Invoke([&](tCONN_ID, uint32_t, tGATT_STATUS,
                               std::unique_ptr<tGATTS_RSP> p_msg) { captured_rsp.swap(p_msg); }));

  captured_gatt_callback_->p_req_cb->read_characteristic_cb(2, 1, address2, ss_handle, 0, false);
  SyncOnMainLoop();

  ASSERT_NE(captured_rsp, nullptr);
  ASSERT_EQ(captured_rsp->attr_value.len, 1);
  EXPECT_EQ(captured_rsp->attr_value.value[0], (uint8_t)::vap::VaSessionState::VA_SESSION_ACTIVE);

  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_gatt_disconnect_handovers_active_session_to_group_member) {
  RawAddress address2 = RawAddress::FromString("11:22:33:44:55:67").value();
  ON_CALL(mock_csis_client_, GetGroupId(test_address_, _)).WillByDefault(Return(1));
  ON_CALL(mock_csis_client_, GetGroupId(address2, _)).WillByDefault(Return(1));
  ON_CALL(mock_csis_client_, GetDeviceList(1))
          .WillByDefault(Return(std::vector<RawAddress>{test_address_, address2}));

  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  captured_gatt_callback_->p_conn_cb(1, address2, 2, true, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();

  // Set test_address_ as the active device
  GetVapServer()->NotifyVaSessionStarted({test_address_, address2}, true);
  SyncOnMainLoop();

  // test_address_ disconnects. The active session should seamlessly handover to address2.
  // Therefore, OnStopVaSession should NOT be called.
  EXPECT_CALL(mock_callbacks_, OnStopVaSession(_)).Times(0);
  captured_gatt_callback_->p_conn_cb(1, test_address_, 1, false, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();

  // Now, when address2 disconnects, since it's the last active member, OnStopVaSession
  // should be called for address2, proving the handover was successful.
  EXPECT_CALL(mock_callbacks_, OnStopVaSession(address2)).Times(1);
  captured_gatt_callback_->p_conn_cb(1, address2, 2, false, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, handle_control_point_start_from_other_group_supersedes_session) {
  RawAddress other_address = RawAddress::FromString("aa:bb:cc:dd:ee:ff").value();
  ON_CALL(mock_csis_client_, GetGroupId(test_address_, _)).WillByDefault(Return(1));
  ON_CALL(mock_csis_client_, GetGroupId(other_address, _)).WillByDefault(Return(2));

  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Setup connection and control point CCCD for other_address
  captured_gatt_callback_->p_conn_cb(1, other_address, 2, true, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();
  uint16_t cp_ccc_handle = GetDescriptorHandle(::vap::uuid::kVasControlPointCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(2, _, _, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(2, 1, other_address, cp_ccc_handle, 0,
                                                         false, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  // Initialize session on other_address to make it READY
  uint16_t cp_handle = GetCharacteristicHandle(::vap::uuid::kVasControlPointCharacteristic);
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(2, cp_handle, _)).Times(1);
  uint8_t init_req_value[] = {(uint8_t)::vap::CtpOpcode::INITIALIZE_VA_SESSION};
  captured_gatt_callback_->p_req_cb->write_characteristic_cb(
          2, 2, other_address, cp_handle, 0, false, false, init_req_value, sizeof(init_req_value));
  SyncOnMainLoop();

  // Set test_address_ to active
  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  // other_address sends START_VA_SESSION
  uint8_t start_req_value[] = {(uint8_t)::vap::CtpOpcode::START_VA_SESSION};

  // It should stop the existing session of test_address_
  EXPECT_CALL(mock_callbacks_, OnStopVaSession(test_address_)).Times(1);
  // It should send OPERATION_FALIED back to other_address to reject its START
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(2, cp_handle, _))
          .WillOnce([](tCONN_ID, uint16_t, std::vector<uint8_t> value) -> tGATT_STATUS {
            EXPECT_EQ(value[1], (uint8_t)::vap::ResponseCodeValue::OPERATION_FALIED);
            return GATT_SUCCESS;
          });

  captured_gatt_callback_->p_req_cb->write_characteristic_cb(2, 2, other_address, cp_handle, 0,
                                                             false, false, start_req_value,
                                                             sizeof(start_req_value));
  SyncOnMainLoop();
}

TEST_F(VapServerTest, handle_control_point_stop_from_other_group_rejected) {
  RawAddress other_address = RawAddress::FromString("aa:bb:cc:dd:ee:ff").value();
  ON_CALL(mock_csis_client_, GetGroupId(test_address_, _)).WillByDefault(Return(1));
  ON_CALL(mock_csis_client_, GetGroupId(other_address, _)).WillByDefault(Return(2));

  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Setup connection and control point CCCD for other_address
  captured_gatt_callback_->p_conn_cb(1, other_address, 2, true, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();
  uint16_t cp_ccc_handle = GetDescriptorHandle(::vap::uuid::kVasControlPointCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(2, _, _, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(2, 1, other_address, cp_ccc_handle, 0,
                                                         false, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  // Set test_address_ to active
  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  // other_address sends STOP_VA_SESSION
  uint16_t cp_handle = GetCharacteristicHandle(::vap::uuid::kVasControlPointCharacteristic);
  uint8_t stop_req_value[] = {(uint8_t)::vap::CtpOpcode::STOP_VA_SESSION};

  // The stop request should be completely ignored for test_address_
  EXPECT_CALL(mock_callbacks_, OnStopVaSession(_)).Times(0);
  // It should send INVALID_SESSION_STATE back to other_address to reject its STOP
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(2, cp_handle, _))
          .WillOnce([](tCONN_ID, uint16_t, std::vector<uint8_t> value) -> tGATT_STATUS {
            EXPECT_EQ(value[1], (uint8_t)::vap::ResponseCodeValue::INVALID_SESSION_STATE);
            return GATT_SUCCESS;
          });

  captured_gatt_callback_->p_req_cb->write_characteristic_cb(
          2, 2, other_address, cp_handle, 0, false, false, stop_req_value, sizeof(stop_req_value));
  SyncOnMainLoop();

  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, notify_va_session_started_picks_connected_device) {
  RawAddress disconnected_device = RawAddress::FromString("aa:bb:cc:dd:ee:ff").value();

  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Enable notifications for Session State for test_address_ (which is connected)
  uint16_t ss_ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};  // Notification enabled
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, _, _, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ss_ccc_handle, 0,
                                                         false, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  // NotifyVaSessionStarted is called with a list where the first device is not connected.
  // It should skip the disconnected device and set the active device to test_address_.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(1, _, _)).Times(1);
  GetVapServer()->NotifyVaSessionStarted({disconnected_device, test_address_}, true);
  SyncOnMainLoop();

  // If it correctly skipped disconnected_device, active_va_device_ is test_address_.
  // When stopping, we should get another notification on test_address_.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(1, _, _)).Times(1);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, debug_dump) {
  // The session must be initialized before we can set all debug values
  uint16_t cp_handle = GetCharacteristicHandle(::vap::uuid::kVasControlPointCharacteristic);
  ASSERT_NE(0, cp_handle);
  uint8_t init_req_value[] = {(uint8_t)::vap::CtpOpcode::INITIALIZE_VA_SESSION};
  captured_gatt_callback_->p_req_cb->write_characteristic_cb(
          1, 1, test_address_, cp_handle, 0, false, false, init_req_value, sizeof(init_req_value));
  SyncOnMainLoop();

  // Setup some state
  GetVapServer()->SetVaName("MyVa");
  GetVapServer()->SetCcid(12);
  SyncOnMainLoop();

  // Use a pipe to capture output
  int fds[2];
  ASSERT_EQ(0, pipe(fds));
  fcntl(fds[0], F_SETFL, O_NONBLOCK);

  GetVapServer()->DebugDump(fds[1]);
  SyncOnMainLoop();
  close(fds[1]);

  char buf[1024];
  ssize_t len = read(fds[0], buf, sizeof(buf) - 1);
  close(fds[0]);
  ASSERT_GT(len, 0);
  buf[len] = '\0';

  std::string output(buf);
  EXPECT_THAT(output, HasSubstr("VAP Server Manager:"));
  EXPECT_THAT(output, HasSubstr("VA Name: MyVa"));
  EXPECT_THAT(output, HasSubstr("VAP CCID: 12"));
  EXPECT_THAT(output, HasSubstr("Remote Client: 11:22:33:44:55:66"));
}

TEST_F(VapServerTest, on_write_descriptor_unknown_client) {
  RawAddress unknown_address = RawAddress::FromString("00:11:22:33:44:55").value();
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_value[] = {0x01, 0x00};  // Notification enabled

  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(2, 1, GATT_ILLEGAL_PARAMETER, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(2, 1, unknown_address, ccc_handle, 0,
                                                         false, false, ccc_value, 2);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_write_descriptor_ccc_success) {
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaCcidCharacteristic);
  uint8_t ccc_value[] = {0x01, 0x00};  // Notification enabled

  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, 1, GATT_SUCCESS, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ccc_handle, 0, false,
                                                         false, ccc_value, 2);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_read_descriptor_ccc_val) {
  // First, write a value to the CCC descriptor
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};  // Notification enabled

  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, 1, GATT_SUCCESS, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ccc_handle, 0, true,
                                                         false, ccc_notification_value, 2);
  SyncOnMainLoop();

  // Now, read it back
  std::unique_ptr<tGATTS_RSP> captured_rsp = nullptr;
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, 2, GATT_SUCCESS, _))
          .WillOnce(Invoke([&](tCONN_ID, uint32_t, tGATT_STATUS,
                               std::unique_ptr<tGATTS_RSP> p_msg) { captured_rsp.swap(p_msg); }));

  captured_gatt_callback_->p_req_cb->read_descriptor_cb(1, 2, test_address_, ccc_handle, 0, false);
  ASSERT_NE(captured_rsp, nullptr);
  ASSERT_EQ(captured_rsp->attr_value.len, 2);
  SyncOnMainLoop();
  uint16_t read_value;
  const uint8_t* value_ptr = captured_rsp->attr_value.value;
  STREAM_TO_UINT16(read_value, value_ptr);
  EXPECT_EQ(read_value, 0x0001);
}

TEST_F(VapServerTest, on_read_descriptor_unknown_client) {
  RawAddress unknown_address = RawAddress::FromString("00:11:22:33:44:55").value();
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);

  std::unique_ptr<tGATTS_RSP> captured_rsp = nullptr;
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(2, 1, GATT_SUCCESS, _))
          .WillOnce(Invoke([&](tCONN_ID, uint32_t, tGATT_STATUS,
                               std::unique_ptr<tGATTS_RSP> p_msg) { captured_rsp.swap(p_msg); }));

  captured_gatt_callback_->p_req_cb->read_descriptor_cb(2, 1, unknown_address, ccc_handle, 0,
                                                        false);
  ASSERT_NE(captured_rsp, nullptr);
  ASSERT_EQ(captured_rsp->attr_value.len, 2);
  SyncOnMainLoop();
  uint16_t read_value;
  const uint8_t* value_ptr = captured_rsp->attr_value.value;
  STREAM_TO_UINT16(read_value, value_ptr);
  EXPECT_EQ(read_value, 0x0000);
}

TEST_F(VapServerTest, on_write_descriptor_ccc_saves_data) {
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_value[] = {0x01, 0x00};  // Notification enabled

  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, 1, GATT_SUCCESS, _));
  EXPECT_CALL(mock_btif_storage_, SetVapServerData(test_address_, _)).Times(1);
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ccc_handle, 0, false,
                                                         false, ccc_value, 2);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_gatt_connect_restores_data) {
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  RawAddress test_address_2 = RawAddress::FromString("11:22:33:44:55:77").value();

  std::vector<uint8_t> data(16, 0);
  // Set CCC value for kVaNameCharacteristic to 1 (Notification enabled)
  data[0] = 0x01;
  data[1] = 0x00;

  EXPECT_CALL(mock_btif_storage_, GetVapServerData(test_address_2, _))
          .WillOnce(DoAll(SetArgReferee<1>(data), Return(true)));

  uint16_t name_handle = GetCharacteristicHandle(::vap::uuid::kVaNameCharacteristic);
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(2, name_handle, _)).Times(1);

  captured_gatt_callback_->p_conn_cb(1, test_address_2, 2, true, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, set_va_name_saves_data_to_persistent_storage) {
  // test_address_ is already connected in SetUp()

  EXPECT_CALL(mock_btif_storage_, SetVapServerData(test_address_, _)).Times(AtLeast(1));

  GetVapServer()->SetVaName("MyNewVaName");
  SyncOnMainLoop();
}

TEST_F(VapServerTest, on_read_descriptor_ccc_returns_restored_data) {
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  RawAddress test_address_2 = RawAddress::FromString("11:22:33:44:55:77").value();

  std::vector<uint8_t> data(16, 0);
  // Set CCC value for kVaSessionStateCharacteristic to 1 (Notification enabled)
  data[8] = 0x01;
  data[9] = 0x00;

  EXPECT_CALL(mock_btif_storage_, GetVapServerData(test_address_2, _))
          .WillOnce(DoAll(SetArgReferee<1>(data), Return(true)));

  // Allow any notifications triggered by the connection
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(2, _, _)).Times(AnyNumber());

  captured_gatt_callback_->p_conn_cb(1, test_address_2, 2, true, GATT_CONN_OK, BT_TRANSPORT_LE);
  SyncOnMainLoop();

  // Now read the CCC descriptor
  uint16_t ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);

  std::unique_ptr<tGATTS_RSP> captured_rsp = nullptr;
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(2, 1, GATT_SUCCESS, _))
          .WillOnce(Invoke([&](tCONN_ID, uint32_t, tGATT_STATUS,
                               std::unique_ptr<tGATTS_RSP> p_msg) { captured_rsp.swap(p_msg); }));

  captured_gatt_callback_->p_req_cb->read_descriptor_cb(2, 1, test_address_2, ccc_handle, 0, false);
  SyncOnMainLoop();

  ASSERT_NE(captured_rsp, nullptr);
  ASSERT_EQ(captured_rsp->attr_value.len, 2);
  uint16_t read_value;
  const uint8_t* value_ptr = captured_rsp->attr_value.value;
  STREAM_TO_UINT16(read_value, value_ptr);
  EXPECT_EQ(read_value, 0x0001);
}

TEST_F(VapServerTest, is_va_session_active_arbitration_enabled) {
  set_com_android_bluetooth_flags_leaudio_vap_multi_device_arbitration(true);
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Enable notifications for Session State
  uint16_t ss_ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};  // Notification enabled
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, _, _, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ss_ccc_handle, 0,
                                                         false, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  // 1. Session is not active initially. NotifyVaSessionStopped should return early and not send
  // notification.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();

  // 2. Start session successfully -> session becomes active
  EXPECT_CALL(mock_gatt_server_interface_,
              HandleValueNotification(
                      1, GetCharacteristicHandle(::vap::uuid::kVaSessionStateCharacteristic), _))
          .WillOnce(Return(GATT_SUCCESS));
  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  // 3. Session is now active. NotifyVaSessionStopped should proceed and send notification.
  EXPECT_CALL(mock_gatt_server_interface_,
              HandleValueNotification(
                      1, GetCharacteristicHandle(::vap::uuid::kVaSessionStateCharacteristic), _))
          .WillOnce(Return(GATT_SUCCESS));
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();

  // 4. Session is stopped. NotifyVaSessionStopped again should return early and not send
  // notification.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

TEST_F(VapServerTest, is_va_session_active_arbitration_disabled) {
  set_com_android_bluetooth_flags_leaudio_vap_multi_device_arbitration(false);
  GetVapServer()->SetVaName("MyVa");
  SyncOnMainLoop();

  // Enable notifications for Session State
  uint16_t ss_ccc_handle = GetDescriptorHandle(::vap::uuid::kVaSessionStateCharacteristic);
  uint8_t ccc_notification_value[] = {0x01, 0x00};  // Notification enabled
  EXPECT_CALL(mock_gatt_server_interface_, SendRsp(1, _, _, _));
  captured_gatt_callback_->p_req_cb->write_descriptor_cb(1, 1, test_address_, ss_ccc_handle, 0,
                                                         false, false, ccc_notification_value, 2);
  SyncOnMainLoop();

  // 1. Session is not active initially. NotifyVaSessionStopped should return early and not send
  // notification.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();

  // 2. Start session successfully -> session becomes active
  EXPECT_CALL(mock_gatt_server_interface_,
              HandleValueNotification(
                      1, GetCharacteristicHandle(::vap::uuid::kVaSessionStateCharacteristic), _))
          .WillOnce(Return(GATT_SUCCESS));
  GetVapServer()->NotifyVaSessionStarted({test_address_}, true);
  SyncOnMainLoop();

  // 3. Session is now active. NotifyVaSessionStopped should proceed and send notification.
  EXPECT_CALL(mock_gatt_server_interface_,
              HandleValueNotification(
                      1, GetCharacteristicHandle(::vap::uuid::kVaSessionStateCharacteristic), _))
          .WillOnce(Return(GATT_SUCCESS));
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();

  // 4. Session is stopped. NotifyVaSessionStopped again should return early and not send
  // notification.
  EXPECT_CALL(mock_gatt_server_interface_, HandleValueNotification(_, _, _)).Times(0);
  GetVapServer()->NotifyVaSessionStopped({test_address_}, true);
  SyncOnMainLoop();
}

}  // namespace bluetooth::vap
