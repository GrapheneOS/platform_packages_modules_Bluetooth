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

#include <bluetooth/types/address.h>
#include <bluetooth/types/string_helpers.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>
#include <flag_macros.h>
#include <gtest/gtest.h>
#include <string.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <format>
#include <memory>
#include <string>
#include <vector>

#include "osi/include/alarm.h"
#include "osi/include/allocator.h"
#include "stack/eatt/eatt.h"
#include "stack/gatt/gatt_int.h"
#include "stack/include/bt_types.h"
#include "stack/include/gatt_api.h"
#include "stack/include/l2cap_types.h"
#include "stack/include/stack_app.h"
#include "stack/mock/mock_stack_l2cap_interface.h"
#include "stack/mock/mock_stack_sdp_legacy_api.h"

using namespace bluetooth;

namespace bluetooth {
namespace legacy {
namespace testing {
BT_HDR* attp_build_value_cmd(uint16_t payload_size, uint8_t op_code, uint16_t handle,
                             uint16_t offset, uint16_t len, uint8_t* p_data);
}  // namespace testing
}  // namespace legacy
}  // namespace bluetooth

class StackGattTest : public ::testing::Test {
protected:
  void SetUp() override {
    test::mock::stack_sdp_legacy::api_.SDP_CreateRecord = []() { return uint32_t(0x10000); };
    test::mock::stack_sdp_legacy::api_.SDP_AddServiceClassIdList =
            [](uint32_t /*handle*/, uint16_t /*num_services*/, uint16_t* /*p_service_uuids*/) {
              return true;
            };
    test::mock::stack_sdp_legacy::api_.SDP_AddAttribute =
            [](uint32_t /*handle*/, uint16_t /*attr_id*/, uint8_t /*attr_type*/,
               uint32_t /*attr_len*/, uint8_t* /*p_val*/) { return true; };
    test::mock::stack_sdp_legacy::api_.SDP_AddProtocolList =
            [](uint32_t /*handle*/, uint16_t /*num_elem*/, tSDP_PROTOCOL_ELEM* /*p_elem_list*/) {
              return true;
            };
    test::mock::stack_sdp_legacy::api_.SDP_AddUuidSequence =
            [](uint32_t /*handle*/, uint16_t /*attr_id*/, uint16_t /*num_uuids*/,
               uint16_t* /*p_uuids*/) { return true; };
  }
  void TearDown() override { test::mock::stack_sdp_legacy::api_ = {}; }
};

namespace {

void tGATT_DISC_RES_CB(uint16_t /*conn_id*/, tGATT_DISC_TYPE /*disc_type*/,
                       tGATT_DISC_RES* /*p_data*/) {}
void tGATT_DISC_CMPL_CB(uint16_t /*conn_id*/, tGATT_DISC_TYPE /*disc_type*/,
                        tGATT_STATUS /*status*/) {}
void tGATT_CMPL_CBACK(uint16_t /*conn_id*/, tGATTC_OPTYPE /*op*/, tGATT_STATUS /*status*/,
                      tGATT_CL_COMPLETE* /*p_data*/) {}
void tGATT_CONN_CBACK(AppId /*app_id*/, const RawAddress& /*bda*/, uint16_t /*conn_id*/,
                      bool /*connected*/, tGATT_DISCONN_REASON /*reason*/,
                      tBT_TRANSPORT /*transport*/) {}
void tGATT_CONGESTION_CBACK(uint16_t /*conn_id*/, bool /*congested*/) {}
void tGATT_ENC_CMPL_CB(AppId /*app_id*/, const RawAddress& /*bda*/) {}
void tGATT_PHY_UPDATE_CB(AppId /*app_id*/, uint16_t /*conn_id*/, uint8_t /*tx_phy*/,
                         uint8_t /*rx_phy*/, tGATT_STATUS /*status*/) {}
void tGATT_CONN_UPDATE_CB(AppId /*app_id*/, uint16_t /*conn_id*/, uint16_t /*interval*/,
                          uint16_t /*latency*/, uint16_t /*timeout*/, tGATT_STATUS /*status*/) {}

stack::AppCallbacks gatt_callbacks = {
        .p_conn_cb = tGATT_CONN_CBACK,
        .p_cmpl_cb = tGATT_CMPL_CBACK,
        .p_disc_res_cb = tGATT_DISC_RES_CB,
        .p_disc_cmpl_cb = tGATT_DISC_CMPL_CB,
        .p_req_cb = nullptr,
        .p_enc_cmpl_cb = tGATT_ENC_CMPL_CB,
        .p_congestion_cb = tGATT_CONGESTION_CBACK,
        .p_phy_update_cb = tGATT_PHY_UPDATE_CB,
        .p_conn_update_cb = tGATT_CONN_UPDATE_CB,
};

}  // namespace

TEST_F(StackGattTest, gatt_init_free) {
  gatt_init();
  gatt_free();
}

TEST_F(StackGattTest, stack_AppRegister_Deregister) {
  gatt_init();

  // Gatt db profile always takes the first slot
  AppId apps[GATT_MAX_APPS - 1];

  for (int i = 0; i < GATT_MAX_APPS - 1; i++) {
    std::string name = std::format("name{:02}", i);
    apps[i] = stack::appRegister(name, &gatt_callbacks, false);
  }

  for (int i = 0; i < GATT_MAX_APPS - 1; i++) {
    stack::appDeregister(apps[i]);
  }

  gatt_free();
}

TEST_F(StackGattTest, gatt_status_text) {
  std::vector<std::pair<tGATT_STATUS, std::string>> statuses = {
          std::make_pair(GATT_SUCCESS, "GATT_SUCCESS"),  // Also GATT_ENCRYPED_MITM
          std::make_pair(GATT_INVALID_HANDLE, "GATT_INVALID_HANDLE"),
          std::make_pair(GATT_READ_NOT_PERMIT, "GATT_READ_NOT_PERMIT"),
          std::make_pair(GATT_WRITE_NOT_PERMIT, "GATT_WRITE_NOT_PERMIT"),
          std::make_pair(GATT_INVALID_PDU, "GATT_INVALID_PDU"),
          std::make_pair(GATT_INSUF_AUTHENTICATION, "GATT_INSUF_AUTHENTICATION"),
          std::make_pair(GATT_REQ_NOT_SUPPORTED, "GATT_REQ_NOT_SUPPORTED"),
          std::make_pair(GATT_INVALID_OFFSET, "GATT_INVALID_OFFSET"),
          std::make_pair(GATT_INSUF_AUTHORIZATION, "GATT_INSUF_AUTHORIZATION"),
          std::make_pair(GATT_PREPARE_Q_FULL, "GATT_PREPARE_Q_FULL"),
          std::make_pair(GATT_NOT_FOUND, "GATT_NOT_FOUND"),
          std::make_pair(GATT_NOT_LONG, "GATT_NOT_LONG"),
          std::make_pair(GATT_INSUF_KEY_SIZE, "GATT_INSUF_KEY_SIZE"),
          std::make_pair(GATT_INVALID_ATTR_LEN, "GATT_INVALID_ATTR_LEN"),
          std::make_pair(GATT_ERR_UNLIKELY, "GATT_ERR_UNLIKELY"),
          std::make_pair(GATT_INSUF_ENCRYPTION, "GATT_INSUF_ENCRYPTION"),
          std::make_pair(GATT_UNSUPPORT_GRP_TYPE, "GATT_UNSUPPORT_GRP_TYPE"),
          std::make_pair(GATT_INSUF_RESOURCE, "GATT_INSUF_RESOURCE"),
          std::make_pair(GATT_DATABASE_OUT_OF_SYNC, "GATT_DATABASE_OUT_OF_SYNC"),
          std::make_pair(GATT_VALUE_NOT_ALLOWED, "GATT_VALUE_NOT_ALLOWED"),
          std::make_pair(GATT_ILLEGAL_PARAMETER, "GATT_ILLEGAL_PARAMETER"),
          std::make_pair(GATT_NO_RESOURCES, "GATT_NO_RESOURCES"),
          std::make_pair(GATT_INTERNAL_ERROR, "GATT_INTERNAL_ERROR"),
          std::make_pair(GATT_WRONG_STATE, "GATT_WRONG_STATE"),
          std::make_pair(GATT_DB_FULL, "GATT_DB_FULL"),
          std::make_pair(GATT_BUSY, "GATT_BUSY"),
          std::make_pair(GATT_ERROR, "GATT_ERROR"),
          std::make_pair(GATT_CMD_STARTED, "GATT_CMD_STARTED"),
          std::make_pair(GATT_PENDING, "GATT_PENDING"),
          std::make_pair(GATT_AUTH_FAIL, "GATT_AUTH_FAIL"),
          std::make_pair(GATT_INVALID_CFG, "GATT_INVALID_CFG"),
          std::make_pair(GATT_SERVICE_STARTED, "GATT_SERVICE_STARTED"),
          std::make_pair(GATT_ENCRYPED_NO_MITM, "GATT_ENCRYPED_NO_MITM"),
          std::make_pair(GATT_NOT_ENCRYPTED, "GATT_NOT_ENCRYPTED"),
          std::make_pair(GATT_CONGESTED, "GATT_CONGESTED"),
          std::make_pair(GATT_DUP_REG, "GATT_DUP_REG"),
          std::make_pair(GATT_ALREADY_OPEN, "GATT_ALREADY_OPEN"),
          std::make_pair(GATT_CANCEL, "GATT_CANCEL"),
          std::make_pair(GATT_CONNECTION_TIMEOUT, "GATT_CONNECTION_TIMEOUT"),
          std::make_pair(GATT_CCC_CFG_ERR, "GATT_CCC_CFG_ERR"),
          std::make_pair(GATT_PRC_IN_PROGRESS, "GATT_PRC_IN_PROGRESS"),
          std::make_pair(GATT_OUT_OF_RANGE, "GATT_OUT_OF_RANGE"),
  };
  for (const auto& status : statuses) {
    ASSERT_STREQ(status.second.c_str(), gatt_status_text(status.first).c_str());
  }
  // Typical max value is already classified so use arbitrary unused one.
  auto unknown = std::format("UNKNOWN[{}]", 0xfc);
  ASSERT_STREQ(unknown.c_str(), gatt_status_text(static_cast<tGATT_STATUS>(0xfc)).c_str());
}

static const std::map<uint8_t, uint16_t> gatt_min_value_cmd_size{
        {GATT_RSP_READ_BY_TYPE, 4},  // op_code (1) + pair_len (1) + handle (2)
        {GATT_RSP_READ_BLOB, 1},     // op_code (1)
        {GATT_RSP_READ, 1},
        {GATT_REQ_PREPARE_WRITE, 5},     // op_code (1) + handle (2) + offset (2)
        {GATT_REQ_READ_BY_GRP_TYPE, 3},  // op_code + handle
};

static void attp_build_value_cmd_test_with_p_data(uint16_t payload_size, uint8_t op_code,
                                                  uint16_t handle, uint16_t offset, uint16_t len,
                                                  uint8_t* p_data) {
  uint16_t min_payload_size;
  uint8_t pair_len_read;
  uint16_t offset_read = 0;
  uint16_t handle_read = 0;

  ASSERT_TRUE(gatt_min_value_cmd_size.find(op_code) != gatt_min_value_cmd_size.end());
  min_payload_size = gatt_min_value_cmd_size.at(op_code);

  ASSERT_GE(payload_size, min_payload_size);

  BT_HDR* ret = bluetooth::legacy::testing::attp_build_value_cmd(payload_size, op_code, handle,
                                                                 offset, len, p_data);

  ASSERT_NE(ret, nullptr);
  uint8_t* p = (uint8_t*)(ret + 1) + L2CAP_MIN_OFFSET;

  uint8_t op_code_read;
  STREAM_TO_UINT8(op_code_read, p);
  ASSERT_EQ(op_code_read, op_code);

  if (op_code == GATT_RSP_READ_BY_TYPE) {
    STREAM_TO_UINT8(pair_len_read, p);

    STREAM_TO_UINT16(handle_read, p);
    ASSERT_EQ(handle_read, handle);
  } else if (op_code == GATT_RSP_READ_BLOB || op_code == GATT_RSP_READ) {
  } else if (op_code == GATT_REQ_PREPARE_WRITE || op_code == GATT_RSP_PREPARE_WRITE) {
    STREAM_TO_UINT16(handle_read, p);
    ASSERT_EQ(handle_read, handle);
    STREAM_TO_UINT16(offset_read, p);
    ASSERT_EQ(offset_read, offset);
  } else {
    STREAM_TO_UINT16(handle_read, p);
    ASSERT_EQ(handle_read, handle);
  }

  uint16_t actual_payload_size;
  uint8_t pair_len;

  if (p_data != nullptr) {
    if (min_payload_size + len <= payload_size) {
      actual_payload_size = min_payload_size + len;
      pair_len = len + 2;
    } else {
      actual_payload_size = payload_size;
      pair_len = payload_size - min_payload_size + 2;
    }

    size_t cmp_size = actual_payload_size - min_payload_size;
    int ret = memcmp(p_data, p, cmp_size);
    ASSERT_EQ(ret, 0);

  } else {
    pair_len = len + 2;
    actual_payload_size = min_payload_size;
  }

  ASSERT_EQ(ret->len, actual_payload_size);

  if (op_code == GATT_RSP_READ_BY_TYPE) {
    ASSERT_EQ(pair_len_read, pair_len);
  }

  osi_free_and_reset((void**)&ret);
}

TEST_F(StackGattTest, attp_build_value_cmd_p_data_null) {
  for (auto it = gatt_min_value_cmd_size.begin(); it != gatt_min_value_cmd_size.end(); it++) {
    attp_build_value_cmd_test_with_p_data(it->second, it->first, 0x1, 0x1234, 0, nullptr);
  }
}

TEST_F(StackGattTest, attp_build_value_cmd_no_p_data) {
  for (auto it = gatt_min_value_cmd_size.begin(); it != gatt_min_value_cmd_size.end(); it++) {
    attp_build_value_cmd_test_with_p_data(it->second, it->first, 0x1, 0x1234, 3, (uint8_t*)"abc");
  }
}

TEST_F(StackGattTest, attp_build_value_cmd_partial_p_data) {
  for (auto it = gatt_min_value_cmd_size.begin(); it != gatt_min_value_cmd_size.end(); it++) {
    attp_build_value_cmd_test_with_p_data(it->second + 1, it->first, 0x1, 0x1234, 3,
                                          (uint8_t*)"abc");
  }
}

TEST_F(StackGattTest, attp_build_value_cmd_full_p_data) {
  for (auto it = gatt_min_value_cmd_size.begin(); it != gatt_min_value_cmd_size.end(); it++) {
    attp_build_value_cmd_test_with_p_data(it->second + 5, it->first, 0x1, 0x1234, 3,
                                          (uint8_t*)"abc");
  }
}

static void attp_build_value_cmd_small_payload_size(uint8_t op_code) {
  // payload size too small
  uint16_t offset_0 = 0;
  uint16_t handle = 0x1;
  uint16_t len = 0;
  uint8_t* p_data = nullptr;
  uint16_t test_payload_size = gatt_min_value_cmd_size.at(op_code) - 1;

  ASSERT_TRUE(gatt_min_value_cmd_size.find(op_code) != gatt_min_value_cmd_size.end());
  test_payload_size = gatt_min_value_cmd_size.at(op_code) - 1;

  BT_HDR* ret = bluetooth::legacy::testing::attp_build_value_cmd(test_payload_size, op_code, handle,
                                                                 offset_0, len, p_data);

  ASSERT_EQ(ret, nullptr);
}

TEST_F(StackGattTest, attp_build_value_cmd_test_payload_size_less_than_mimimal) {
  for (auto it = gatt_min_value_cmd_size.begin(); it != gatt_min_value_cmd_size.end(); it++) {
    attp_build_value_cmd_small_payload_size(it->first);
  }
}

TEST_F(StackGattTest, attp_build_value_cmd_read_by_type_test_long_data) {
  // p_data too large and does not fit in pair_len
  // only for GATT_RSP_READ_BY_TYPE
  uint16_t offset_0 = 0;
  uint16_t handle = 0x1;
  const uint8_t op_code = GATT_RSP_READ_BY_TYPE;

  constexpr int kDataSize = 255;
  uint16_t payload_size = kDataSize + 4;

  uint8_t data[kDataSize];

  for (int i = 0; i < kDataSize; i++) {
    data[i] = 'A';
  }

  BT_HDR* ret = bluetooth::legacy::testing::attp_build_value_cmd(payload_size, op_code, handle,
                                                                 offset_0, kDataSize, data);
  ASSERT_EQ(ret, nullptr);
}

// Forward declare the function to test
bool gatt_cl_send_next_cmd_inq(tGATT_TCB& tcb);

// Global mock variables to track the callback
static int gatt_cmpl_cb_call_count = 0;
static tGATT_STATUS gatt_cmpl_cb_last_status = GATT_SUCCESS;

static void test_gatt_cmpl_cback(uint16_t /*conn_id*/, tGATTC_OPTYPE /*op*/, tGATT_STATUS status,
                                 tGATT_CL_COMPLETE* /*p_data*/) {
  gatt_cmpl_cb_call_count++;
  gatt_cmpl_cb_last_status = status;
}

class GattClTest : public ::testing::Test {
protected:
  void SetUp() override {
    bluetooth::testing::stack::l2cap::set_interface(&mock_stack_l2cap_interface_);
    gatt_cmpl_cb_call_count = 0;
    gatt_cmpl_cb_last_status = GATT_SUCCESS;
    gatt_cb.cl_rcb_map.clear();
    dummy_alarm_ = alarm_new("dummy");

    // Mock L2CAP to allow EATT to start
    ON_CALL(mock_stack_l2cap_interface_,
            L2CA_RegisterLECoc(::testing::_, ::testing::_, ::testing::_, ::testing::_))
            .WillByDefault(::testing::Return(1));
    ON_CALL(mock_stack_l2cap_interface_, L2CA_LeCreditDefault())
            .WillByDefault(::testing::Return(0xffff));
    ON_CALL(mock_stack_l2cap_interface_, L2CA_LeCreditThreshold())
            .WillByDefault(::testing::Return(0x0040));

    bluetooth::eatt::EattExtension::GetInstance()->Start();
  }
  void TearDown() override {
    bluetooth::eatt::EattExtension::GetInstance()->Stop();
    alarm_free(dummy_alarm_);
    bluetooth::testing::stack::l2cap::reset_interface();
    gatt_cb.cl_rcb_map.clear();
  }
  ::testing::NiceMock<bluetooth::testing::stack::l2cap::Mock> mock_stack_l2cap_interface_;
  alarm_t* dummy_alarm_;
};

TEST_F(GattClTest, test_gatt_cl_send_next_cmd_inq_l2cap_failure) {
  // Enable the feature flag
  com_android_bluetooth_flags_reset_flags();
  set_com_android_bluetooth_flags_fix_gatt_cl_send_next_cmd_inq_l2cap_failure(true);

  // Set up tcb
  tGATT_TCB tcb{};
  tcb.att_lcid = L2CAP_ATT_CID;

  // Set up app registration so gatt_end_operation can find the callback
  AppId app_id = 1;
  std::unique_ptr<tGATT_REG> p_reg = std::make_unique<tGATT_REG>();
  p_reg->in_use = true;
  p_reg->app_id = app_id;
  p_reg->app_cb.p_cmpl_cb = test_gatt_cmpl_cback;
  gatt_cb.cl_rcb_map.emplace(app_id, std::move(p_reg));

  // Set up clcb
  tGATT_CLCB clcb(gatt_create_conn_id(0, app_id), GATTC_OPTYPE_WRITE, &tcb,
                  gatt_cb.cl_rcb_map[app_id].get(), L2CAP_ATT_CID);

  // Set up command queue
  tGATT_CMD_Q cmd{};
  cmd.to_send = true;
  cmd.cid = L2CAP_ATT_CID;
  cmd.p_cmd = (BT_HDR*)osi_malloc(sizeof(BT_HDR) +
                                  10);  // Allocate dummy buffer so it doesn't crash if freed
  cmd.p_clcb = &clcb;
  cmd.op_code = GATT_REQ_WRITE;

  tcb.cl_cmd_q.push_back(cmd);

  // Mock L2CAP to return FAILED when trying to send
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_SendFixedChnlData(L2CAP_ATT_CID, ::testing::_, ::testing::_))
          .WillOnce([](uint16_t /*fixed_cid*/, const RawAddress& /*bd_addr*/, BT_HDR* p_buf) {
            osi_free(p_buf);
            return tL2CAP_DW_RESULT::FAILED;
          });

  bool result = gatt_cl_send_next_cmd_inq(tcb);

  // Verify that the command is removed from the queue
  EXPECT_TRUE(tcb.cl_cmd_q.empty());

  // Verify that the completion callback was triggered with GATT_INTERNAL_ERROR
  EXPECT_EQ(gatt_cmpl_cb_call_count, 1);
  EXPECT_EQ(gatt_cmpl_cb_last_status, GATT_INTERNAL_ERROR);

  // Function returns false because the queue is now empty and there's no more commands to send
  EXPECT_FALSE(result);
}

namespace {
struct MtuReport {
  tCONN_ID conn_id;
  uint16_t mtu;
  tGATT_STATUS status;
};
std::vector<MtuReport> mtu_reports;
void record_mtu_changed(tCONN_ID conn_id, uint16_t mtu, tGATT_STATUS status) {
  mtu_reports.push_back({conn_id, mtu, status});
}
stack::tGATT_REQ_CBACK server_req_cb = {
        .read_characteristic_cb = stack::tGATT_REQ_CBACK::do_nothing,
        .read_descriptor_cb = stack::tGATT_REQ_CBACK::do_nothing,
        .write_characteristic_cb = stack::tGATT_REQ_CBACK::do_nothing,
        .write_descriptor_cb = stack::tGATT_REQ_CBACK::do_nothing,
        .exec_write_cb = stack::tGATT_REQ_CBACK::do_nothing,
        .conf_cb = stack::tGATT_REQ_CBACK::do_nothing,
};
}  // namespace

class GattMtuNotifyTest : public ::testing::Test {
protected:
  static constexpr AppId kServerApp = 1;
  static constexpr AppId kClientApp = 2;

  void SetUp() override {
    com_android_bluetooth_flags_reset_flags();
    bluetooth::testing::stack::l2cap::set_interface(&mock_stack_l2cap_interface_);
    gatt_cb.cl_rcb_map.clear();
    mtu_reports.clear();
    AddReg(kServerApp, &server_req_cb);
    AddReg(kClientApp, nullptr);
    tcb_.tcb_idx = 0;
    tcb_.att_lcid = L2CAP_ATT_CID;
    tcb_.transport = BT_TRANSPORT_LE;
    tcb_.payload_size = GATT_DEF_BLE_MTU_SIZE;
  }
  void TearDown() override {
    bluetooth::testing::stack::l2cap::reset_interface();
    gatt_cb.cl_rcb_map.clear();
    com_android_bluetooth_flags_reset_flags();
  }
  void AddReg(AppId app_id, stack::tGATT_REQ_CBACK* req_cb) {
    auto p_reg = std::make_unique<tGATT_REG>();
    p_reg->in_use = true;
    p_reg->app_id = app_id;
    p_reg->app_cb.p_req_cb = req_cb;
    p_reg->app_cb.p_mtu_changed_cb = record_mtu_changed;
    gatt_cb.cl_rcb_map.emplace(app_id, std::move(p_reg));
  }
  ::testing::NiceMock<bluetooth::testing::stack::l2cap::Mock> mock_stack_l2cap_interface_;
  tGATT_TCB tcb_{};
};

TEST_F(GattMtuNotifyTest, server_not_holding_link_notified_once_per_change) {
  set_com_android_bluetooth_flags_report_mtu_change_to_gatt_servers(true);
  tcb_.payload_size = 247;

  gatt_notify_mtu_changed(&tcb_, GATT_SUCCESS);
  gatt_notify_mtu_changed(&tcb_, GATT_SUCCESS);

  ASSERT_EQ(mtu_reports.size(), 1u);
  EXPECT_EQ(mtu_reports[0].conn_id, gatt_create_conn_id(0, kServerApp));
  EXPECT_EQ(mtu_reports[0].mtu, 247);
  EXPECT_EQ(mtu_reports[0].status, GATT_SUCCESS);
}

TEST_F(GattMtuNotifyTest, server_not_holding_link_not_notified_of_failure) {
  set_com_android_bluetooth_flags_report_mtu_change_to_gatt_servers(true);

  gatt_notify_mtu_changed(&tcb_, GATT_REQ_NOT_SUPPORTED);

  EXPECT_TRUE(mtu_reports.empty());
}

TEST_F(GattMtuNotifyTest, server_already_reported_not_notified_of_failure) {
  set_com_android_bluetooth_flags_report_mtu_change_to_gatt_servers(true);
  tcb_.payload_size = 247;
  gatt_notify_mtu_changed(&tcb_, GATT_SUCCESS);
  mtu_reports.clear();

  gatt_notify_mtu_changed(&tcb_, GATT_ERROR);

  EXPECT_TRUE(mtu_reports.empty());
}

TEST_F(GattMtuNotifyTest, waiting_server_notified_of_failure) {
  set_com_android_bluetooth_flags_report_mtu_change_to_gatt_servers(true);
  tcb_.reported_mtu[kServerApp] = 0;

  gatt_notify_mtu_changed(&tcb_, GATT_REQ_NOT_SUPPORTED);

  ASSERT_EQ(mtu_reports.size(), 1u);
  EXPECT_EQ(mtu_reports[0].mtu, GATT_DEF_BLE_MTU_SIZE);
  EXPECT_EQ(mtu_reports[0].status, GATT_REQ_NOT_SUPPORTED);
}

TEST_F(GattMtuNotifyTest, server_not_holding_link_not_notified_when_flag_off) {
  set_com_android_bluetooth_flags_report_mtu_change_to_gatt_servers(false);
  tcb_.payload_size = 247;

  gatt_notify_mtu_changed(&tcb_, GATT_SUCCESS);

  EXPECT_TRUE(mtu_reports.empty());
}

TEST_F(GattMtuNotifyTest, peer_mtu_request_notifies_server_but_not_idle_client) {
  set_com_android_bluetooth_flags_report_mtu_change_to_gatt_servers(true);
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_SendFixedChnlData(L2CAP_ATT_CID, ::testing::_, ::testing::_))
          .WillOnce([](uint16_t, const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return tL2CAP_DW_RESULT::SUCCESS;
          });
  uint8_t req[] = {0xf7, 0x00};

  gatt_server_handle_client_req(tcb_, L2CAP_ATT_CID, GATT_REQ_MTU, sizeof(req), req);

  EXPECT_EQ(tcb_.payload_size, 247);
  ASSERT_EQ(mtu_reports.size(), 1u);
  EXPECT_EQ(mtu_reports[0].conn_id, gatt_create_conn_id(0, kServerApp));
  EXPECT_EQ(mtu_reports[0].mtu, 247);
}
