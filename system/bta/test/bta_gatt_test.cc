/*
 * Copyright 2021 The Android Open Source Project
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
#include <flag_macros.h>
#include <gtest/gtest.h>
#include <string.h>

#include <cstdint>
#include <map>
#include <memory>
#include <string>

#include "bta/gatt/bta_gattc_int.h"
#include "common/message_loop_thread.h"
#include "osi/include/allocator.h"
#include "stack/gatt/gatt_int.h"
#include "stack/include/gatt_api.h"
#include "test/common/mock_functions.h"

#define TEST_BT com::android::bluetooth::flags

namespace param {
struct {
  uint16_t conn_id;
  tGATT_STATUS status;
  uint16_t handle;
  uint16_t len;
  uint8_t* value;
  void* data;
} bta_gatt_read_complete_callback;
}  // namespace param

static void bta_gatt_read_complete_callback(uint16_t conn_id, tGATT_STATUS status, uint16_t handle,
                                            uint16_t len, uint8_t* value, void* data) {
  param::bta_gatt_read_complete_callback.conn_id = conn_id;
  param::bta_gatt_read_complete_callback.status = status;
  param::bta_gatt_read_complete_callback.handle = handle;
  param::bta_gatt_read_complete_callback.len = len;
  param::bta_gatt_read_complete_callback.value = value;
  param::bta_gatt_read_complete_callback.data = data;
}

namespace param {
struct {
  uint16_t conn_id;
  tGATT_STATUS status;
  uint16_t handle;
  uint16_t len;
  const uint8_t* value;
  void* data;
} bta_gatt_write_complete_callback;
}  // namespace param

static void bta_gatt_write_complete_callback(uint16_t conn_id, tGATT_STATUS status, uint16_t handle,
                                             uint16_t len, const uint8_t* value, void* data) {
  param::bta_gatt_write_complete_callback.conn_id = conn_id;
  param::bta_gatt_write_complete_callback.status = status;
  param::bta_gatt_write_complete_callback.handle = handle;
  param::bta_gatt_write_complete_callback.len = len;
  param::bta_gatt_write_complete_callback.value = value;
  param::bta_gatt_write_complete_callback.data = data;
}

namespace param {
struct {
  uint16_t conn_id;
  tGATT_STATUS status;
  void* data;
} bta_gatt_configure_mtu_complete_callback;
}  // namespace param

static void bta_gatt_configure_mtu_complete_callback(uint16_t conn_id, tGATT_STATUS status,
                                                     void* data) {
  param::bta_gatt_configure_mtu_complete_callback.conn_id = conn_id;
  param::bta_gatt_configure_mtu_complete_callback.status = status;
  param::bta_gatt_configure_mtu_complete_callback.data = data;
}

namespace param {
struct {
  bool event_is_p_exec_cb;
  bool event_is_p_srvc_disc_done_cb;
} bta_gattc_event_complete_callback;
}  // namespace param

class BtaGattTest : public ::testing::Test {
protected:
  void SetUp() override {
    reset_mock_function_count_map();
    param::bta_gatt_read_complete_callback = {};
    param::bta_gatt_write_complete_callback = {};
    param::bta_gatt_configure_mtu_complete_callback = {};
    param::bta_gattc_event_complete_callback = {};
  }

  void TearDown() override { com_android_bluetooth_flags_reset_flags(); }

  tBTA_GATTC_RCB app_control_block = {
          .cback = {
                  .p_srvc_disc_done_cb =
                          [](const RawAddress& /*remote_bda*/) {
                            param::bta_gattc_event_complete_callback.event_is_p_srvc_disc_done_cb =
                                    true;
                          },
                  .p_exec_cb =
                          [](tCONN_ID /*conn_id*/, tGATT_STATUS /*status*/) {
                            param::bta_gattc_event_complete_callback.event_is_p_exec_cb = true;
                          },
          },
  };

  tGATT_CL_COMPLETE gatt_cl_complete = {
          .att_value =
                  {
                          .conn_id = 1,
                          .handle = 2,
                          .offset = 3,
                          .len = 4,  // length of value below
                          .auth_req = tGATT_AUTH_REQ::NONE,
                          .value = {10, 11, 12, 13},
                  },
  };

  tBTA_GATTC_SERV service_control_block = {
          .mtu = 456,
  };

  tBTA_GATTC_CLCB client_channel_control_block = {
          .bta_conn_id = 456,
          .p_rcb = &app_control_block,
          .p_srcb = &service_control_block,
          .p_q_cmd = std::nullopt,
  };
};

TEST_F(BtaGattTest, bta_gattc_op_cmpl_read) {
  client_channel_control_block.p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_READ_EVT,
                          .data = tBTA_GATTC_API_READ{
                                  .read_type = GATT_READ_BY_HANDLE,
                                  .read_param = {.by_handle = {.handle = 123}},
                                  .read_cb = bta_gatt_read_complete_callback,
                                  .read_cb_data = static_cast<void*>(this),
                          }};

  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_READ,
                          .status = GATT_OUT_OF_RANGE,
                          .cmpl = gatt_cl_complete,
                  },
  };

  bta_gattc_op_cmpl(&client_channel_control_block, data);
  ASSERT_EQ(456, param::bta_gatt_read_complete_callback.conn_id);
  ASSERT_EQ(GATT_OUT_OF_RANGE, param::bta_gatt_read_complete_callback.status);
  ASSERT_EQ(123, param::bta_gatt_read_complete_callback.handle);
  ASSERT_EQ(4, param::bta_gatt_read_complete_callback.len);
  ASSERT_EQ(10, param::bta_gatt_read_complete_callback.value[0]);
  ASSERT_EQ(this, param::bta_gatt_read_complete_callback.data);
}

TEST_F(BtaGattTest, bta_gattc_op_cmpl_write) {
  client_channel_control_block.p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_WRITE_EVT,
                          .data = tBTA_GATTC_API_WRITE{
                                  .handle = 123,
                                  .write_cb = bta_gatt_write_complete_callback,
                                  .write_cb_data = static_cast<void*>(this),
                          }};

  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_WRITE,
                          .status = GATT_OUT_OF_RANGE,
                          .cmpl = gatt_cl_complete,
                  },
  };

  bta_gattc_op_cmpl(&client_channel_control_block, data);
  ASSERT_EQ(456, param::bta_gatt_write_complete_callback.conn_id);
  ASSERT_EQ(2, param::bta_gatt_write_complete_callback.handle);
  ASSERT_EQ(GATT_OUT_OF_RANGE, param::bta_gatt_write_complete_callback.status);
  ASSERT_EQ(this, param::bta_gatt_write_complete_callback.data);
}

TEST_F(BtaGattTest, bta_gattc_op_cmpl_config) {
  client_channel_control_block.p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_CFG_MTU_EVT,
                          .data = tBTA_GATTC_API_CFG_MTU{
                                  .mtu_cb = bta_gatt_configure_mtu_complete_callback,
                                  .mtu_cb_data = static_cast<void*>(this),
                          }};

  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_CONFIG,
                          .status = GATT_PRC_IN_PROGRESS,
                  },
  };

  bta_gattc_op_cmpl(&client_channel_control_block, data);
  ASSERT_EQ(456, param::bta_gatt_configure_mtu_complete_callback.conn_id);

  ASSERT_EQ(GATT_PRC_IN_PROGRESS, param::bta_gatt_configure_mtu_complete_callback.status);
  ASSERT_EQ(this, param::bta_gatt_configure_mtu_complete_callback.data);
}

TEST_F(BtaGattTest, bta_gattc_op_cmpl_execute) {
  client_channel_control_block.p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_EXEC_EVT, .data = tBTA_GATTC_API_EXEC{}};

  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_EXE_WRITE,
                  },
  };

  bta_gattc_op_cmpl(&client_channel_control_block, data);
  ASSERT_EQ(true, param::bta_gattc_event_complete_callback.event_is_p_exec_cb);
}

TEST_F(BtaGattTest, bta_gattc_op_cmpl_read_interrupted) {
  client_channel_control_block.p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_READ_EVT,
                          .data = tBTA_GATTC_API_READ{
                                  .read_type = GATT_READ_BY_HANDLE,
                                  .read_param = {.by_handle = {.handle = 123}},
                                  .read_cb = bta_gatt_read_complete_callback,
                                  .read_cb_data = static_cast<void*>(this),
                          }};

  // Create interrupt condition
  client_channel_control_block.auto_update = BTA_GATTC_DISC_WAITING;
  client_channel_control_block.p_srcb->srvc_hdl_chg = true;

  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_READ,
                          .status = GATT_OUT_OF_RANGE,
                          .cmpl = gatt_cl_complete,
                  },
  };

  bta_gattc_op_cmpl(&client_channel_control_block, data);
  ASSERT_EQ(GATT_ERROR, param::bta_gatt_read_complete_callback.status);
}

TEST_F(BtaGattTest, bta_gattc_op_cmpl_config_multi_device) {
  // Access the global control block
  extern tBTA_GATTC_CB bta_gattc_cb;

  // Ensure the set is clear before we start
  bta_gattc_cb.clcb_set.clear();

  // 1. Setup mock server control blocks (representing different devices)
  tBTA_GATTC_SERV srcb1;
  tBTA_GATTC_SERV srcb2;

  // Local RCB with callback
  tBTA_GATTC_RCB local_rcb = {
          .cback = {.p_cfg_mtu_cb = [](tCONN_ID conn_id, tGATT_STATUS status, uint16_t /*mtu*/) {
            param::bta_gatt_configure_mtu_complete_callback.conn_id = conn_id;
            param::bta_gatt_configure_mtu_complete_callback.status = status;
          }}};

  // 2. Setup two client control blocks for different devices
  auto clcb1 = std::make_unique<tBTA_GATTC_CLCB>();
  clcb1->in_use = true;
  clcb1->bta_conn_id = 1;  // Unique connection ID
  clcb1->p_rcb = &local_rcb;
  clcb1->p_srcb = &srcb1;                       // Associated with device 1
  clcb1->reported_mtu = GATT_DEF_BLE_MTU_SIZE;  // Default MTU

  auto clcb2 = std::make_unique<tBTA_GATTC_CLCB>();
  clcb2->in_use = true;
  clcb2->bta_conn_id = 2;  // Unique connection ID
  clcb2->p_rcb = &local_rcb;
  clcb2->p_srcb = &srcb2;  // Associated with device 2 (different device)
  clcb2->reported_mtu = GATT_DEF_BLE_MTU_SIZE;

  // Add them to the global set
  bta_gattc_cb.clcb_set.emplace(std::move(clcb1));
  bta_gattc_cb.clcb_set.emplace(std::move(clcb2));

  // 3. Setup the triggering CLCB (acting as the one that initiated or is reference)
  tBTA_GATTC_CLCB trigger_clcb{};
  trigger_clcb.p_q_cmd = std::nullopt;  // Must be NULL to hit the modified code path
  trigger_clcb.p_srcb = &srcb1;         // Matches device 1

  // 4. Prepare the completion data
  tGATT_CL_COMPLETE p_cmpl = {
          .mtu = GATT_MAX_MTU_SIZE,  // New configured MTU
  };
  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_CONFIG,
                          .status = GATT_SUCCESS,
                          .cmpl = p_cmpl,
                  },
  };

  // Clear callback parameter recording
  param::bta_gatt_configure_mtu_complete_callback = {};

  // 5. Call the function under test
  bta_gattc_op_cmpl(&trigger_clcb, data);

  // 6. Verification

  // Verify that client 1 (conn_id 1) was notified
  ASSERT_EQ(1, param::bta_gatt_configure_mtu_complete_callback.conn_id);
  ASSERT_EQ(GATT_SUCCESS, param::bta_gatt_configure_mtu_complete_callback.status);

  // Verify that client 2 (conn_id 2) was NOT notified and its reported_mtu is unchanged
  for (const auto& clcb : bta_gattc_cb.clcb_set) {
    if (clcb->bta_conn_id == 2) {
      ASSERT_EQ(GATT_DEF_BLE_MTU_SIZE, clcb->reported_mtu);  // Should remain default
    }
  }

  // Cleanup
  bta_gattc_cb.clcb_set.clear();
}

TEST_F(BtaGattTest, bta_gattc_op_cmpl_config_other_command_queued) {
  // Access the global control block
  extern tBTA_GATTC_CB bta_gattc_cb;

  // Ensure the set is clear before we start
  bta_gattc_cb.clcb_set.clear();

  // 1. Setup mock server control block
  tBTA_GATTC_SERV srcb1;

  // Local RCB with callback
  tBTA_GATTC_RCB local_rcb = {
          .cback = {.p_cfg_mtu_cb = [](tCONN_ID conn_id, tGATT_STATUS status, uint16_t /*mtu*/) {
            param::bta_gatt_configure_mtu_complete_callback.conn_id = conn_id;
            param::bta_gatt_configure_mtu_complete_callback.status = status;
          }}};

  // 2. Setup a CLCB with a non-MTU command queued
  auto clcb_with_read = std::make_unique<tBTA_GATTC_CLCB>();
  clcb_with_read->in_use = true;
  clcb_with_read->bta_conn_id = 1;
  clcb_with_read->p_rcb = &local_rcb;
  clcb_with_read->p_srcb = &srcb1;
  // Set the MTU for this CLCB to something different than the completion MTU
  clcb_with_read->reported_mtu = GATT_DEF_BLE_MTU_SIZE;
  clcb_with_read->p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_READ_EVT, .data = tBTA_GATTC_API_READ{}};

  bta_gattc_cb.clcb_set.emplace(std::move(clcb_with_read));

  // 3. Setup the triggering CLCB (for the same device, but no command queued)
  tBTA_GATTC_CLCB trigger_clcb{};
  trigger_clcb.p_q_cmd = std::nullopt;  // Essential for hitting the loop
  trigger_clcb.p_srcb = &srcb1;
  trigger_clcb.in_use = true;
  trigger_clcb.bta_conn_id = 2;  // Different connection ID
  trigger_clcb.p_rcb = &local_rcb;

  // 4. Prepare the completion data
  tGATT_CL_COMPLETE p_cmpl = {.mtu = GATT_MAX_MTU_SIZE};
  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_CONFIG,
                          .status = GATT_SUCCESS,
                          .cmpl = p_cmpl,
                  },
  };

  // Clear callback parameter recording
  param::bta_gatt_configure_mtu_complete_callback = {};

  // 5. Call the function under test with the triggering CLCB
  bta_gattc_op_cmpl(&trigger_clcb, data);

  // 6. Verification

  // The queued read command in the first CLCB should still be there
  tBTA_GATTC_CLCB* tested_clcb = nullptr;
  for (const auto& clcb : bta_gattc_cb.clcb_set) {
    if (clcb->bta_conn_id == 1) {
      tested_clcb = clcb.get();
      break;
    }
  }
  ASSERT_NE(nullptr, tested_clcb);
  ASSERT_TRUE(tested_clcb->p_q_cmd.has_value());
  ASSERT_EQ(BTA_GATTC_API_READ_EVT, tested_clcb->p_q_cmd->event);

  // MTU callback SHOULD have been called for conn_id 1, as the MTU changed.
  ASSERT_EQ(1, param::bta_gatt_configure_mtu_complete_callback.conn_id);
  ASSERT_EQ(GATT_SUCCESS, param::bta_gatt_configure_mtu_complete_callback.status);

  // Cleanup
  bta_gattc_cb.clcb_set.clear();
}

TEST_F_WITH_FLAGS(BtaGattTest, bta_gattc_op_cmpl_during_discovery_write,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(TEST_BT,
                                                      gatt_op_completion_during_discovery_fix))) {
  client_channel_control_block.p_q_cmd =
          tBTA_GATTC_DATA{.event = BTA_GATTC_API_WRITE_EVT,
                          .data = tBTA_GATTC_API_WRITE{
                                  .handle = 123,
                                  .write_cb = bta_gatt_write_complete_callback,
                                  .write_cb_data = static_cast<void*>(this),
                          }};
  client_channel_control_block.request_during_discovery = BTA_GATTC_DISCOVER_REQ_NONE;

  tBTA_GATTC_DATA data = {
          .event = BTA_GATTC_OP_CMPL_EVT,
          .data =
                  tBTA_GATTC_OP_CMPL{
                          .op_code = GATTC_OPTYPE_WRITE,
                          .status = GATT_SUCCESS,
                          .cmpl = gatt_cl_complete,
                  },
  };

  bta_gattc_op_cmpl_during_discovery(&client_channel_control_block, data);
  ASSERT_EQ(456, param::bta_gatt_write_complete_callback.conn_id);
  ASSERT_EQ(2, param::bta_gatt_write_complete_callback.handle);
  ASSERT_EQ(GATT_SUCCESS, param::bta_gatt_write_complete_callback.status);
  ASSERT_EQ(this, param::bta_gatt_write_complete_callback.data);
}

TEST_F(BtaGattTest, bta_gattc_disc_cmpl_cancelled_with_flag_enabled) {
  set_com_android_bluetooth_flags_fix_service_discovery_cancel_status(true);
  set_com_android_bluetooth_flags_gatt_fix_service_discovery_done_cb(false);

  client_channel_control_block.status = GATT_CANCEL;

  bta_gattc_disc_cmpl(&client_channel_control_block, {});
  ASSERT_EQ(false, param::bta_gattc_event_complete_callback.event_is_p_srvc_disc_done_cb);
}

TEST_F(BtaGattTest, bta_gattc_disc_cmpl_cancelled_with_flag_disabled) {
  set_com_android_bluetooth_flags_fix_service_discovery_cancel_status(false);
  set_com_android_bluetooth_flags_gatt_fix_service_discovery_done_cb(false);

  client_channel_control_block.status = GATT_CANCEL;

  bta_gattc_disc_cmpl(&client_channel_control_block, {});
  ASSERT_EQ(true, param::bta_gattc_event_complete_callback.event_is_p_srvc_disc_done_cb);
}
