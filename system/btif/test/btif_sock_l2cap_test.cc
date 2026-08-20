/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include "btif/include/btif_sock_l2cap.h"

#include <com_android_bluetooth_flags.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include "bta/include/bta_jv_api.h"
#include "btif/include/btif_uid.h"
#include "btif_sock_l2cap_test.h"
#include "btif_status.h"
#include "osi/fake/fake_osi.h"
#include "osi/include/osi.h"
#include "stack/include/btm_client_interface.h"
#include "test/common/mock_functions.h"

namespace {
const RawAddress kTestAddress("11:22:33:44:55:66");
constexpr int kChannel = 0x1001;
constexpr int kAppUid = 1000;
}  // namespace

class BtifSockL2capTest : public ::testing::Test {
protected:
  void SetUp() override {
    reset_mock_function_count_map();
    fake_osi_ = std::make_unique<test::fake::FakeOsi>();
    get_btm_client_interface().ble.BTM_SetBleDataLength = [](const RawAddress&, uint16_t, bool) {
      return tBTM_STATUS::BTM_SUCCESS;
    };
    get_btm_client_interface().peer.BTM_GetConnectedTransportAddress = [](RawAddress bd_addr) {
      return std::make_pair(bd_addr, bd_addr);
    };
    uid_set_ = uid_set_create();
    btsock_l2cap_init(0, uid_set_);
  }

  void TearDown() override {
    btsock_l2cap_cleanup();
    if (uid_set_) {
      uid_set_destroy(uid_set_);
      uid_set_ = nullptr;
    }
    get_btm_client_interface().ble.BTM_SetBleDataLength = nullptr;
    get_btm_client_interface().peer.BTM_GetConnectedTransportAddress = nullptr;
    com_android_bluetooth_flags_reset_flags();
    fake_osi_.reset();
  }

  std::unique_ptr<test::fake::FakeOsi> fake_osi_;
  uid_set_t* uid_set_ = nullptr;
};

TEST_F(BtifSockL2capTest, WriteSuccessKeepsSocketConnected) {
  int sock_fd = -1;
  BtStatus status = btsock_l2cap_connect(kTestAddress, kChannel, &sock_fd, 0, kAppUid,
                                         BTSOCK_DATA_PATH_NO_OFFLOAD, "TestL2cap", 0, 0, 0);
  ASSERT_EQ(status, BtifStatus());
  ASSERT_GE(sock_fd, 0);

  // Simulate BTA_JV_L2CAP_OPEN_EVT to establish connection
  tBTA_JV bta_jv_open = {};
  bta_jv_open.l2c_open.status = tBTA_JV_STATUS::SUCCESS;
  bta_jv_open.l2c_open.handle = 1;
  bta_jv_open.l2c_open.rem_bda = kTestAddress;
  bta_jv_open.l2c_open.tx_mtu = 672;
  bluetooth::testing::btsock_l2cap_cbk_for_test(BTA_JV_L2CAP_OPEN_EVT, &bta_jv_open,
                                                1 /* sock_id */);

  int channel = 0;
  ASSERT_EQ(read(sock_fd, &channel, sizeof(channel)), static_cast<ssize_t>(sizeof(channel)));

  sock_connect_signal_t signal = {};
  ASSERT_EQ(read(sock_fd, &signal, sizeof(signal)), static_cast<ssize_t>(sizeof(signal)));
  uint64_t socket_id = signal.socket_id;
  EXPECT_TRUE(btsock_l2cap_in_use(socket_id));

  // Simulate successful write
  tBTA_JV bta_jv_write = {};
  bta_jv_write.l2c_write.status = tBTA_JV_STATUS::SUCCESS;
  bta_jv_write.l2c_write.len = 100;
  bluetooth::testing::btsock_l2cap_cbk_for_test(BTA_JV_L2CAP_WRITE_EVT, &bta_jv_write,
                                                1 /* sock_id */);

  // Socket remains in use and connected
  EXPECT_TRUE(btsock_l2cap_in_use(socket_id));

  close(sock_fd);
}

TEST_F(BtifSockL2capTest, WriteFailureDisconnectsSocketWhenFlagEnabled) {
  set_com_android_bluetooth_flags_disconnect_l2cap_socket_on_write_failure(true);

  int sock_fd = -1;
  BtStatus status = btsock_l2cap_connect(kTestAddress, kChannel, &sock_fd, 0, kAppUid,
                                         BTSOCK_DATA_PATH_NO_OFFLOAD, "TestL2cap", 0, 0, 0);
  ASSERT_EQ(status, BtifStatus());
  ASSERT_GE(sock_fd, 0);

  // Simulate BTA_JV_L2CAP_OPEN_EVT
  tBTA_JV bta_jv_open = {};
  bta_jv_open.l2c_open.status = tBTA_JV_STATUS::SUCCESS;
  bta_jv_open.l2c_open.handle = 1;
  bta_jv_open.l2c_open.rem_bda = kTestAddress;
  bta_jv_open.l2c_open.tx_mtu = 672;
  bluetooth::testing::btsock_l2cap_cbk_for_test(BTA_JV_L2CAP_OPEN_EVT, &bta_jv_open,
                                                1 /* sock_id */);

  int channel = 0;
  ASSERT_EQ(read(sock_fd, &channel, sizeof(channel)), static_cast<ssize_t>(sizeof(channel)));

  sock_connect_signal_t signal = {};
  ASSERT_EQ(read(sock_fd, &signal, sizeof(signal)), static_cast<ssize_t>(sizeof(signal)));
  uint64_t socket_id = signal.socket_id;
  EXPECT_TRUE(btsock_l2cap_in_use(socket_id));

  // Simulate write failure
  tBTA_JV bta_jv_write = {};
  bta_jv_write.l2c_write.status = tBTA_JV_STATUS::FAILURE;
  bta_jv_write.l2c_write.len = 100;
  bluetooth::testing::btsock_l2cap_cbk_for_test(BTA_JV_L2CAP_WRITE_EVT, &bta_jv_write,
                                                1 /* sock_id */);

  // Socket must be disconnected and freed
  EXPECT_FALSE(btsock_l2cap_in_use(socket_id));

  // Set O_NONBLOCK to prevent blocking indefinitely if disconnection regressed
  int flags = fcntl(sock_fd, F_GETFL, 0);
  ASSERT_NE(flags, -1);
  ASSERT_NE(fcntl(sock_fd, F_SETFL, flags | O_NONBLOCK), -1);

  // Verify that the Unix socketpair was shut down, signaling EOF to the application
  uint8_t buf[16];
  EXPECT_EQ(read(sock_fd, buf, sizeof(buf)), 0);

  close(sock_fd);
}

TEST_F(BtifSockL2capTest, WriteFailureKeepsSocketConnectedWhenFlagDisabled) {
  set_com_android_bluetooth_flags_disconnect_l2cap_socket_on_write_failure(false);

  int sock_fd = -1;
  BtStatus status = btsock_l2cap_connect(kTestAddress, kChannel, &sock_fd, 0, kAppUid,
                                         BTSOCK_DATA_PATH_NO_OFFLOAD, "TestL2cap", 0, 0, 0);
  ASSERT_EQ(status, BtifStatus());
  ASSERT_GE(sock_fd, 0);

  // Simulate BTA_JV_L2CAP_OPEN_EVT
  tBTA_JV bta_jv_open = {};
  bta_jv_open.l2c_open.status = tBTA_JV_STATUS::SUCCESS;
  bta_jv_open.l2c_open.handle = 1;
  bta_jv_open.l2c_open.rem_bda = kTestAddress;
  bta_jv_open.l2c_open.tx_mtu = 672;
  bluetooth::testing::btsock_l2cap_cbk_for_test(BTA_JV_L2CAP_OPEN_EVT, &bta_jv_open,
                                                1 /* sock_id */);

  int channel = 0;
  ASSERT_EQ(read(sock_fd, &channel, sizeof(channel)), static_cast<ssize_t>(sizeof(channel)));

  sock_connect_signal_t signal = {};
  ASSERT_EQ(read(sock_fd, &signal, sizeof(signal)), static_cast<ssize_t>(sizeof(signal)));
  uint64_t socket_id = signal.socket_id;
  EXPECT_TRUE(btsock_l2cap_in_use(socket_id));

  // Simulate write failure
  tBTA_JV bta_jv_write = {};
  bta_jv_write.l2c_write.status = tBTA_JV_STATUS::FAILURE;
  bta_jv_write.l2c_write.len = 100;
  bluetooth::testing::btsock_l2cap_cbk_for_test(BTA_JV_L2CAP_WRITE_EVT, &bta_jv_write,
                                                1 /* sock_id */);

  // Flag disabled: socket remains in use
  EXPECT_TRUE(btsock_l2cap_in_use(socket_id));

  close(sock_fd);
}
