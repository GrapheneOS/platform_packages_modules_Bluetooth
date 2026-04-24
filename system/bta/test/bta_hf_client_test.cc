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
#include <gtest/gtest.h>

#include <memory>

#include "bta/hf_client/bta_hf_client_int.h"
#include "stack/include/port_api.h"
#include "test/common/mock_functions.h"
#include "test/fake/fake_osi.h"

extern std::function<bool(RawAddress)> PORT_IsCollisionDetected_Fn;

namespace {
const RawAddress bdaddr1("11:22:33:44:55:66");
const RawAddress bdaddr2("66:55:44:33:22:11");

constexpr uint8_t BTA_HF_CLIENT_INIT_ST = 0;
constexpr uint8_t BTA_HF_CLIENT_OPENING_ST = 1;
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
    // Clean up the collision timers to satisfy the memory checker
    for (int i = 0; i < HF_CLIENT_MAX_DEVICES; i++) {
      alarm_free(bta_hf_client_cb_arr.cb[i].collision_timer);
      alarm_free(bta_hf_client_cb_arr.cb[i].at_cb.resp_timer);
      alarm_free(bta_hf_client_cb_arr.cb[i].at_cb.hold_timer);
    }
    PORT_IsCollisionDetected_Fn = nullptr;
  }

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
  client_cb->role = 0; // 0: None, 1: Initiator, 2: Accepter
  PORT_IsCollisionDetected_Fn = [](RawAddress /* addr */) { return true; };

  tBTA_HF_CLIENT_DATA data;
  data.hdr.layer_specific = handle;
  data.api_open.bd_addr = bdaddr1;

  bta_hf_client_start_open(&data);

  EXPECT_EQ(client_cb->state, BTA_HF_CLIENT_INIT_ST);
  EXPECT_EQ(client_cb->role, 0);
  EXPECT_EQ(client_cb->p_disc_db, nullptr);
}
