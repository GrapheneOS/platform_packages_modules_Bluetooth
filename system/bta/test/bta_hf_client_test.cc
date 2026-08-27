/******************************************************************************
 *
 *  Copyright 2016 The Android Open Source Project
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at:
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

#include <bluetooth/types/address.h>
#include <com_android_bluetooth_flags.h>
#include <flag_macros.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <memory>
#include <string>

#include "bta/hf_client/bta_hf_client_int.h"
#include "osi/fake/fake_osi.h"
#include "osi/include/allocator.h"
#include "stack/include/sdp_api.h"
#include "stack/include/sdp_status.h"
#include "test/common/mock_functions.h"

extern std::function<bool(RawAddress)> PORT_IsCollisionDetected_Fn;
extern int (*PORT_WriteData_Fn)(uint8_t, const char*, uint16_t, uint16_t*);
namespace {
const RawAddress bdaddr1("11:22:33:44:55:66");
const RawAddress bdaddr2("66:55:44:33:22:11");

constexpr uint8_t BTA_HF_CLIENT_INIT_ST = 0;
constexpr uint8_t BTA_HF_CLIENT_OPENING_ST = 1;
static bool s_is_sdp_cancelled_on_rfc_close = false;
using ::testing::StrEq;
}  // namespace

class BtaHfClientTest : public testing::Test {
protected:
  void SetUp() override {
    fake_osi_ = std::make_unique<test::fake::FakeOsi>();
    // Reset the memory block, this is the state on which the allocate handle
    // would start operating
    bta_hf_client_cb_arr_init();
    reset_mock_function_count_map();
    PORT_IsCollisionDetected_Fn = nullptr;
  }
  void TearDown() override {
    com_android_bluetooth_flags_reset_flags();
    // Clean up the collision timers to satisfy the memory checker
    for (int i = 0; i < HF_CLIENT_MAX_DEVICES; i++) {
      alarm_free(bta_hf_client_cb_arr.cb[i].collision_timer);
      alarm_free(bta_hf_client_cb_arr.cb[i].at_cb.resp_timer);
      alarm_free(bta_hf_client_cb_arr.cb[i].at_cb.hold_timer);
    }
    PORT_IsCollisionDetected_Fn = nullptr;

    // Restore mocked SDP functions
    auto sdp_api = const_cast<bluetooth::legacy::stack::sdp::tSdpApi*>(
            bluetooth::legacy::stack::sdp::get_legacy_stack_sdp_api());
    if (original_SDP_CancelServiceSearch) {
      sdp_api->SDP_CancelServiceSearch = original_SDP_CancelServiceSearch;
      original_SDP_CancelServiceSearch = nullptr;
    }
    if (original_SDP_ServiceSearchAttributeRequest2) {
      sdp_api->SDP_ServiceSearchAttributeRequest2 = original_SDP_ServiceSearchAttributeRequest2;
      original_SDP_ServiceSearchAttributeRequest2 = nullptr;
    }
    PORT_WriteData_Fn = nullptr;
  }

  bool (*original_SDP_CancelServiceSearch)(const tSDP_DISCOVERY_DB*) = nullptr;
  bool (*original_SDP_ServiceSearchAttributeRequest2)(
          const RawAddress&, tSDP_DISCOVERY_DB*,
          base::RepeatingCallback<tSDP_DISC_CMPL_CB> complete_callback) = nullptr;

private:
  std::unique_ptr<test::fake::FakeOsi> fake_osi_;
};

// Test that when we can allocate a device on the block and then check
// the status of the blocks
TEST_F(BtaHfClientTest, test_allocate_block_one_device) {
  uint16_t p_handle = 0;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &p_handle);

  // Allocation should succeed
  EXPECT_EQ(true, status);
  EXPECT_GT(p_handle, 0);
}

// Test that we cannot allocate the same device on two separate control blocks
TEST_F(BtaHfClientTest, test_no_allocate_block_same_device) {
  uint16_t p_handle;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &p_handle);

  // Allocation should succeed
  EXPECT_EQ(true, status);
  EXPECT_GT(p_handle, 0);

  EXPECT_TRUE(bta_hf_client_find_cb_by_bda(bdaddr1) != NULL);

  status = bta_hf_client_allocate_handle(bdaddr1, &p_handle);

  // Allocation should fail
  EXPECT_EQ(false, status);
}

// Test that we can allocate two different devices as separate control blocks
TEST_F(BtaHfClientTest, test_allocate_block_diff_device) {
  uint16_t p_handle_first;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &p_handle_first);

  // Allocation should succeed
  EXPECT_EQ(true, status);
  EXPECT_GT(p_handle_first, 0);

  EXPECT_TRUE(bta_hf_client_find_cb_by_bda(bdaddr2) == NULL);

  uint16_t p_handle_second;
  status = bta_hf_client_allocate_handle(bdaddr2, &p_handle_second);

  // Allocation should succeed
  EXPECT_EQ(true, status);
  EXPECT_GT(p_handle_second, 0);
  EXPECT_NE(p_handle_first, p_handle_second);
}

// Test collision during start open
TEST_F(BtaHfClientTest, test_start_open_collision) {
  uint16_t handle = 0;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &handle);
  ASSERT_TRUE(status);

  tBTA_HF_CLIENT_CB* client_cb = bta_hf_client_find_cb_by_handle(handle);
  ASSERT_NE(client_cb, nullptr);

  client_cb->state = BTA_HF_CLIENT_OPENING_ST;
  client_cb->role = 0;  // 0: None, 1: Initiator, 2: Accepter
  PORT_IsCollisionDetected_Fn = [](RawAddress /* addr */) { return true; };

  tBTA_HF_CLIENT_DATA data;
  data.hdr.layer_specific = handle;
  data.api_open.bd_addr = bdaddr1;

  bta_hf_client_start_open(&data);

  EXPECT_EQ(client_cb->state, BTA_HF_CLIENT_INIT_ST);
  EXPECT_EQ(client_cb->role, 0);
  EXPECT_EQ(client_cb->p_disc_db, nullptr);
}

// Test that SDP resources are properly cleaned up after RFCOMM disconnection,
// preventing stale SDP callbacks from affecting subsequent connections.
TEST_F(BtaHfClientTest, test_sdp_cleanup_on_disconnect) {
  set_com_android_bluetooth_flags_hfp_sdp_cleanup_on_rfcomm_disconnect(true);
  auto sdp_api = const_cast<bluetooth::legacy::stack::sdp::tSdpApi*>(
          bluetooth::legacy::stack::sdp::get_legacy_stack_sdp_api());

  // 1. Allocate handle for connection 1
  uint16_t handle1 = 0;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &handle1);
  ASSERT_TRUE(status);
  ASSERT_GT(handle1, 0);

  tBTA_HF_CLIENT_CB* client_cb = bta_hf_client_find_cb_by_handle(handle1);
  ASSERT_NE(nullptr, client_cb);

  // Simulate that connection 1 is in OPEN_ST
  client_cb->state = 2;  // BTA_HF_CLIENT_OPEN_ST
  client_cb->role = 1;   // BTA_HF_CLIENT_ACP

  // Simulate SDP start by allocating p_disc_db
  client_cb->p_disc_db = (tSDP_DISCOVERY_DB*)osi_malloc(BT_DEFAULT_BUFFER_SIZE);

  s_is_sdp_cancelled_on_rfc_close = false;

  // Mock SDP_CancelServiceSearch
  original_SDP_CancelServiceSearch = sdp_api->SDP_CancelServiceSearch;
  sdp_api->SDP_CancelServiceSearch = [](const tSDP_DISCOVERY_DB*) -> bool {
    tBTA_HF_CLIENT_CB* cb = &bta_hf_client_cb_arr.cb[0];
    if (cb->is_allocated) {
      s_is_sdp_cancelled_on_rfc_close = true;
    }
    return true;
  };

  // Mock SDP_ServiceSearchAttributeRequest2 to do nothing
  original_SDP_ServiceSearchAttributeRequest2 = sdp_api->SDP_ServiceSearchAttributeRequest2;
  sdp_api->SDP_ServiceSearchAttributeRequest2 =
          [](const RawAddress&, tSDP_DISCOVERY_DB*,
             base::RepeatingCallback<tSDP_DISC_CMPL_CB> /* complete_callback */) -> bool {
    return true;
  };

  // 2. Disconnect connection 1 (simulate peer disconnect)
  tBTA_HF_CLIENT_DATA close_data;
  close_data.hdr.layer_specific = handle1;
  bta_hf_client_sm_execute(BTA_HF_CLIENT_RFC_CLOSE_EVT, &close_data);

  // Assert state transitioned to INIT_ST (0)
  EXPECT_EQ(0, client_cb->state);
  EXPECT_FALSE(client_cb->is_allocated);

  // 3. Immediately Reconnect (Connection 2)
  uint16_t handle2 = 0;
  status = bta_hf_client_allocate_handle(bdaddr1, &handle2);
  ASSERT_TRUE(status);
  ASSERT_EQ(handle1, handle2);  // It reuses the same slot

  // 4. Open Connection 2 (simulating acceptor open)
  tBTA_HF_CLIENT_DATA open_data;
  open_data.rfc.port_handle = 1;
  open_data.hdr.layer_specific = handle2;
  bta_hf_client_sm_execute(BTA_HF_CLIENT_RFC_OPEN_EVT, &open_data);

  // State should be OPEN_ST (2)
  EXPECT_EQ(2, client_cb->state);
  ASSERT_NE(nullptr, client_cb->p_disc_db);

  // 5. Simulate stale callback firing (for CCB#1, but targeting the recycled slot)
  // If the fix did NOT cancel it during close, we simulate the callback firing
  // by manually sending the event to the SM.
  if (!s_is_sdp_cancelled_on_rfc_close) {
    tBTA_HF_CLIENT_DATA disc_data;
    disc_data.disc_result.status = tSDP_STATUS::SDP_CANCEL;
    disc_data.hdr.layer_specific = handle2;
    bta_hf_client_sm_execute(BTA_HF_CLIENT_DISC_ACP_RES_EVT, &disc_data);
  }

  // We assert that the active discovery DB is still valid (not freed by the stale callback).
  EXPECT_NE(nullptr, client_cb->p_disc_db);

  // Clean up if it was not freed
  if (client_cb->p_disc_db != nullptr) {
    osi_free(client_cb->p_disc_db);
    client_cb->p_disc_db = nullptr;
  }
}

// Test that SDP resources are properly cleaned up after RFCOMM connection failure,
// preventing stale SDP callbacks from affecting subsequent connections.
TEST_F(BtaHfClientTest, test_sdp_cleanup_on_rfc_fail) {
  set_com_android_bluetooth_flags_hfp_sdp_cleanup_on_rfcomm_disconnect(true);
  auto sdp_api = const_cast<bluetooth::legacy::stack::sdp::tSdpApi*>(
          bluetooth::legacy::stack::sdp::get_legacy_stack_sdp_api());

  // 1. Allocate handle for connection 1
  uint16_t handle1 = 0;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &handle1);
  ASSERT_TRUE(status);
  ASSERT_GT(handle1, 0);

  tBTA_HF_CLIENT_CB* client_cb = bta_hf_client_find_cb_by_handle(handle1);
  ASSERT_NE(nullptr, client_cb);

  // Simulate that connection 1 is in OPENING_ST
  client_cb->state = 1;  // BTA_HF_CLIENT_OPENING_ST
  client_cb->role = 1;   // BTA_HF_CLIENT_ACP

  // Simulate SDP start by allocating p_disc_db
  client_cb->p_disc_db = (tSDP_DISCOVERY_DB*)osi_malloc(BT_DEFAULT_BUFFER_SIZE);

  s_is_sdp_cancelled_on_rfc_close = false;

  // Mock SDP_CancelServiceSearch
  original_SDP_CancelServiceSearch = sdp_api->SDP_CancelServiceSearch;
  sdp_api->SDP_CancelServiceSearch = [](const tSDP_DISCOVERY_DB*) -> bool {
    tBTA_HF_CLIENT_CB* cb = &bta_hf_client_cb_arr.cb[0];
    if (cb->is_allocated) {
      s_is_sdp_cancelled_on_rfc_close = true;
    }
    return true;
  };

  // Mock SDP_ServiceSearchAttributeRequest2 to do nothing
  original_SDP_ServiceSearchAttributeRequest2 = sdp_api->SDP_ServiceSearchAttributeRequest2;
  sdp_api->SDP_ServiceSearchAttributeRequest2 =
          [](const RawAddress&, tSDP_DISCOVERY_DB*,
             base::RepeatingCallback<tSDP_DISC_CMPL_CB> /* complete_callback */) -> bool {
    return true;
  };

  // 2. Disconnect connection 1 (simulate RFCOMM connection fail)
  tBTA_HF_CLIENT_DATA fail_data;
  fail_data.hdr.layer_specific = handle1;
  bta_hf_client_sm_execute(BTA_HF_CLIENT_RFC_CLOSE_EVT, &fail_data);

  // Assert state transitioned to INIT_ST (0)
  EXPECT_EQ(0, client_cb->state);
  EXPECT_FALSE(client_cb->is_allocated);

  // 3. Immediately Reconnect (Connection 2)
  uint16_t handle2 = 0;
  status = bta_hf_client_allocate_handle(bdaddr1, &handle2);
  ASSERT_TRUE(status);
  ASSERT_EQ(handle1, handle2);  // It reuses the same slot

  // 4. Open Connection 2 (simulating acceptor open)
  tBTA_HF_CLIENT_DATA open_data;
  open_data.rfc.port_handle = 1;
  open_data.hdr.layer_specific = handle2;
  bta_hf_client_sm_execute(BTA_HF_CLIENT_RFC_OPEN_EVT, &open_data);

  // State should be OPEN_ST (2)
  EXPECT_EQ(2, client_cb->state);
  ASSERT_NE(nullptr, client_cb->p_disc_db);

  // 5. Simulate stale callback firing (for CCB#1, but targeting the recycled slot)
  if (!s_is_sdp_cancelled_on_rfc_close) {
    tBTA_HF_CLIENT_DATA disc_data;
    disc_data.disc_result.status = tSDP_STATUS::SDP_CANCEL;
    disc_data.hdr.layer_specific = handle2;
    bta_hf_client_sm_execute(BTA_HF_CLIENT_DISC_ACP_RES_EVT, &disc_data);
  }

  // We assert that the active discovery DB is still valid (not freed by the stale callback).
  EXPECT_NE(nullptr, client_cb->p_disc_db);

  // Clean up if it was not freed
  if (client_cb->p_disc_db != nullptr) {
    osi_free(client_cb->p_disc_db);
    client_cb->p_disc_db = nullptr;
  }
}

// Regression test for b/500206275
TEST_F_WITH_FLAGS(BtaHfClientTest, test_vs_command_framing,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::bluetooth::flags,
                                                      hfp_vs_command_framing_bug_fix))) {
  uint16_t handle = 0;
  bool status = bta_hf_client_allocate_handle(bdaddr1, &handle);
  ASSERT_TRUE(status);

  tBTA_HF_CLIENT_CB* client_cb = bta_hf_client_find_cb_by_handle(handle);
  ASSERT_NE(client_cb, nullptr);
  // Fill the required data
  tBTA_HF_CLIENT_DATA_VAL data = {};
  data.hdr.layer_specific = handle;
  data.hdr.event = BTA_HF_CLIENT_SEND_AT_CMD_EVT;
  data.uint8_val = BTA_HF_CLIENT_AT_CMD_VENDOR_SPECIFIC_CMD;
  char cmd[] = "+XSAT=11,Q_WB";
  osi_strlcpy(data.str, cmd, sizeof(data.str));

  // Mock PORT_WriteData_Fn
  PORT_WriteData_Fn = []([[maybe_unused]] uint8_t handle, const char* p_buf, uint16_t max_len,
                         [[maybe_unused]] uint16_t* p_len) {
    EXPECT_NE(p_buf, nullptr);
    std::string sent_command(p_buf, max_len);
    EXPECT_THAT(sent_command, StrEq("AT+XSAT=11,Q_WB\r"));
    return 0;  // PORT_SUCCESS
  };
  bta_hf_client_send_at_cmd((tBTA_HF_CLIENT_DATA*)&data);
  EXPECT_EQ(client_cb->at_cb.current_cmd, BTA_HF_CLIENT_AT_VENDOR_SPECIFIC);
  ASSERT_EQ(1, get_func_call_count("PORT_WriteData"));
}
