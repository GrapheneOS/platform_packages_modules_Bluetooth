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

#include <base/functional/bind.h>
#include <base/functional/callback_helpers.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

#include "hci/controller_mock.h"
#include "stack/include/btu_hcif.h"
#include "stack/include/hcidefs.h"
#include "stack/include/hcimsgs.h"
#include "test/mock/mock_main_shim_entry.h"

using testing::_;
using testing::Return;
using testing::SaveArg;
using testing::StrictMock;

// Intercept btu_hcif_send_cmd_with_cb
class BtuHcifMock {
public:
  MOCK_METHOD(void, btu_hcif_send_cmd_with_cb,
              (uint16_t opcode, uint8_t* params, uint8_t params_len,
               base::OnceCallback<void(const bluetooth::hci::CommandCompleteView&)> cb));
};

std::unique_ptr<BtuHcifMock> g_btu_hcif_mock;

void btu_hcif_send_cmd_with_cb(
        uint16_t opcode, uint8_t* params, uint8_t params_len,
        base::OnceCallback<void(const bluetooth::hci::CommandCompleteView&)> cb) {
  if (g_btu_hcif_mock) {
    g_btu_hcif_mock->btu_hcif_send_cmd_with_cb(opcode, params, params_len, std::move(cb));
  }
}

void btu_hcif_send_cmd(uint8_t /* controller_id */, const BT_HDR* /* p_buf */) {}
void btu_hci_msg_process(BT_HDR* /* p_msg */) {}

class HciblecmdsTest : public testing::Test {
protected:
  void SetUp() override {
    bluetooth::hci::testing::mock_controller_.reset(
            new StrictMock<bluetooth::hci::testing::MockController>());
    g_btu_hcif_mock.reset(new StrictMock<BtuHcifMock>());
    set_com_android_bluetooth_flags_core_ipu_support(true);
  }

  void TearDown() override {
    g_btu_hcif_mock.reset();
    bluetooth::hci::testing::mock_controller_.reset();
    com_android_bluetooth_flags_reset_flags();
  }
};

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_add_cig_configuration) {
  uint8_t cig_id = 1;
  uint8_t config_id = 2;
  uint8_t config_group_id = 3;
  uint8_t tl_group_id = 4;
  uint32_t sdu_interval_c_to_p = 10000;
  uint32_t sdu_interval_p_to_c = 20000;
  uint8_t sca = 5;
  uint8_t packing = 6;
  uint8_t framing = 7;
  uint16_t max_trans_lat_c_to_p = 8;
  uint16_t max_trans_lat_p_to_c = 9;
  uint8_t cis_cnt = 1;
  EXT_ADD_CIS_CFG cis_cfg[1] = {{
          .cis_conn_handle = 0x0001,
          .max_sdu_size_c_to_p = 100,
          .max_sdu_size_p_to_c = 200,
          .phy_c_to_p = 1,
          .phy_p_to_c = 2,
          .rtn_c_to_p = 3,
          .rtn_p_to_c = 4,
          .coded_rates_c_to_p = 5,
          .coded_rates_p_to_c = 6,
          .hdt_rates_c_to_p = 7,
          .hdt_rates_p_to_c = 8,
          .hdt_mic_length = 9,
  }};

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_ADD_CIG_CONFIGURATION, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_add_cig_configuration(cig_id, config_id, config_group_id, tl_group_id,
                                       sdu_interval_c_to_p, sdu_interval_p_to_c, sca, packing,
                                       framing, max_trans_lat_c_to_p, max_trans_lat_p_to_c, cis_cnt,
                                       cis_cfg, base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_ADD_CIG_CONFIGURATION);
  ASSERT_EQ(captured_params.size(), 35U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, cig_id);
  ASSERT_EQ(*pp++, config_id);
  ASSERT_EQ(*pp++, config_group_id);
  ASSERT_EQ(*pp++, tl_group_id);

  uint32_t val32 = pp[0] | (pp[1] << 8) | (pp[2] << 16);
  pp += 3;
  ASSERT_EQ(val32, sdu_interval_c_to_p);
  val32 = pp[0] | (pp[1] << 8) | (pp[2] << 16);
  pp += 3;
  ASSERT_EQ(val32, sdu_interval_p_to_c);

  ASSERT_EQ(*pp++, sca);
  ASSERT_EQ(*pp++, packing);
  ASSERT_EQ(*pp++, framing);

  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, max_trans_lat_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, max_trans_lat_p_to_c);

  ASSERT_EQ(*pp++, cis_cnt);

  // CIS 0
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].cis_conn_handle);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].max_sdu_size_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].max_sdu_size_p_to_c);

  ASSERT_EQ(*pp++, cis_cfg[0].phy_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].phy_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].rtn_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].rtn_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].coded_rates_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].coded_rates_p_to_c);

  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].hdt_rates_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].hdt_rates_p_to_c);

  ASSERT_EQ(*pp++, cis_cfg[0].hdt_mic_length);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_remove_cig_configuration) {
  uint8_t cig_id = 1;
  uint8_t config_id = 2;

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_REMOVE_CIG_CONFIGURATION, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_remove_cig_configuration(cig_id, config_id,
                                          base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_REMOVE_CIG_CONFIGURATION);
  ASSERT_EQ(captured_params.size(), 2U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, cig_id);
  ASSERT_EQ(*pp++, config_id);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_set_default_cis_update_params) {
  uint16_t update_offset = 10;
  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*g_btu_hcif_mock,
              btu_hcif_send_cmd_with_cb(HCI_LE_SET_DEFAULT_CIS_UPDATE_PARAMS, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_set_default_cis_update_params(update_offset,
                                               base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_SET_DEFAULT_CIS_UPDATE_PARAMS);
  ASSERT_EQ(captured_params.size(), 2U);

  uint8_t* pp = captured_params.data();
  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, update_offset);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_update_cig) {
  uint8_t cig_id = 1;
  uint8_t role = 2;
  uint16_t conn_handle = 3;
  uint8_t config_id = 4;
  uint16_t suggested_update_offset = 5;

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_UPDATE_CIG, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_update_cig(cig_id, role, conn_handle, config_id, suggested_update_offset,
                            base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_UPDATE_CIG);
  ASSERT_EQ(captured_params.size(), 7U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, cig_id);
  ASSERT_EQ(*pp++, role);
  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, conn_handle);
  ASSERT_EQ(*pp++, config_id);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, suggested_update_offset);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_update_cig_peripheral_request_reply) {
  uint8_t cig_id = 1;
  uint8_t config_id = 2;
  uint16_t conn_handle = 3;
  uint8_t update_status = 4;
  uint16_t update_offset = 5;

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*g_btu_hcif_mock,
              btu_hcif_send_cmd_with_cb(HCI_LE_UPDATE_CIG_PERIPHERAL_REQUEST_REPLY, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_update_cig_peripheral_request_reply(cig_id, config_id, conn_handle, update_status,
                                                     update_offset,
                                                     base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_UPDATE_CIG_PERIPHERAL_REQUEST_REPLY);
  ASSERT_EQ(captured_params.size(), 7U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, cig_id);
  ASSERT_EQ(*pp++, config_id);
  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, conn_handle);
  ASSERT_EQ(*pp++, update_status);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, update_offset);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_create_cis_v2) {
  uint8_t config_id = 1;
  uint8_t num_cis = 1;
  EXT_CIS_CREATE_CFG cis_cfg[1] = {{
          .cis_conn_handle = 0x0001,
          .acl_conn_handle = 0x0002,
  }};

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*bluetooth::hci::testing::mock_controller_,
              IsSupported(bluetooth::hci::OpCode::LE_CREATE_CIS_V2))
          .WillOnce(Return(true));

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_CREATE_CIS_V2, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_create_cis(config_id, num_cis, cis_cfg, base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_CREATE_CIS_V2);
  ASSERT_EQ(captured_params.size(), 6U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, config_id);
  ASSERT_EQ(*pp++, num_cis);

  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].cis_conn_handle);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].acl_conn_handle);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_create_cis_v1_fallback) {
  uint8_t config_id = 1;
  uint8_t num_cis = 1;
  EXT_CIS_CREATE_CFG cis_cfg[1] = {{
          .cis_conn_handle = 0x0001,
          .acl_conn_handle = 0x0002,
  }};

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*bluetooth::hci::testing::mock_controller_,
              IsSupported(bluetooth::hci::OpCode::LE_CREATE_CIS_V2))
          .WillOnce(Return(false));

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_CREATE_CIS, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_create_cis(config_id, num_cis, cis_cfg, base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, HCI_LE_CREATE_CIS);
  ASSERT_EQ(captured_params.size(), 5U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, num_cis);

  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].cis_conn_handle);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].acl_conn_handle);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_set_cig_params_v2) {
  uint8_t cig_id = 1;
  uint32_t sdu_interval_c_to_p = 10000;
  uint32_t sdu_interval_p_to_c = 20000;
  uint8_t sca = 5;
  uint8_t packing = 6;
  uint8_t framing = 7;
  uint16_t max_trans_lat_c_to_p = 8;
  uint16_t max_trans_lat_p_to_c = 9;
  uint8_t cis_cnt = 1;
  EXT_CIS_CFG cis_cfg[1] = {{
          .cis_id = 2,
          .max_sdu_size_c_to_p = 100,
          .max_sdu_size_p_to_c = 200,
          .phy_c_to_p = 1,
          .phy_p_to_c = 2,
          .rtn_c_to_p = 3,
          .rtn_p_to_c = 4,
          .coded_rates_c_to_p = 5,
          .coded_rates_p_to_c = 6,
          .hdt_rates_c_to_p = 7,
          .hdt_rates_p_to_c = 8,
          .hdt_mic_length = 9,
          .hdt_packet_format = 10,
  }};

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*bluetooth::hci::testing::mock_controller_,
              IsSupported(bluetooth::hci::OpCode::LE_SET_CIG_PARAMETERS_V2))
          .WillOnce(Return(true));

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_SET_CIG_PARAMETERS_V2, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_set_cig_params(cig_id, sdu_interval_c_to_p, sdu_interval_p_to_c, sca, packing,
                                framing, max_trans_lat_c_to_p, max_trans_lat_p_to_c, cis_cnt,
                                cis_cfg, base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, (uint16_t)HCI_LE_SET_CIG_PARAMETERS_V2);
  ASSERT_EQ(captured_params.size(), 32U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, cig_id);
  uint32_t val32 = pp[0] | (pp[1] << 8) | (pp[2] << 16);
  pp += 3;
  ASSERT_EQ(val32, sdu_interval_c_to_p);
  val32 = pp[0] | (pp[1] << 8) | (pp[2] << 16);
  pp += 3;
  ASSERT_EQ(val32, sdu_interval_p_to_c);
  ASSERT_EQ(*pp++, sca);
  ASSERT_EQ(*pp++, packing);
  ASSERT_EQ(*pp++, framing);
  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, max_trans_lat_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, max_trans_lat_p_to_c);
  ASSERT_EQ(*pp++, cis_cnt);

  // CIS 0
  ASSERT_EQ(*pp++, cis_cfg[0].cis_id);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].max_sdu_size_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].max_sdu_size_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].phy_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].phy_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].rtn_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].rtn_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].coded_rates_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].coded_rates_p_to_c);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].hdt_rates_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].hdt_rates_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].hdt_mic_length);
  ASSERT_EQ(*pp++, cis_cfg[0].hdt_packet_format);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_set_cig_params_v1_fallback) {
  uint8_t cig_id = 1;
  uint32_t sdu_interval_c_to_p = 10000;
  uint32_t sdu_interval_p_to_c = 20000;
  uint8_t sca = 5;
  uint8_t packing = 6;
  uint8_t framing = 7;
  uint16_t max_trans_lat_c_to_p = 8;
  uint16_t max_trans_lat_p_to_c = 9;
  uint8_t cis_cnt = 1;
  EXT_CIS_CFG cis_cfg[1] = {{
          .cis_id = 2,
          .max_sdu_size_c_to_p = 100,
          .max_sdu_size_p_to_c = 200,
          .phy_c_to_p = 1,
          .phy_p_to_c = 2,
          .rtn_c_to_p = 3,
          .rtn_p_to_c = 4,
  }};

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*bluetooth::hci::testing::mock_controller_,
              IsSupported(bluetooth::hci::OpCode::LE_SET_CIG_PARAMETERS_V2))
          .WillOnce(Return(false));

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_SET_CIG_PARAMS, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_set_cig_params(cig_id, sdu_interval_c_to_p, sdu_interval_p_to_c, sca, packing,
                                framing, max_trans_lat_c_to_p, max_trans_lat_p_to_c, cis_cnt,
                                cis_cfg, base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, (uint16_t)HCI_LE_SET_CIG_PARAMS);
  ASSERT_EQ(captured_params.size(), 24U);

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, cig_id);
  uint32_t val32 = pp[0] | (pp[1] << 8) | (pp[2] << 16);
  pp += 3;
  ASSERT_EQ(val32, sdu_interval_c_to_p);
  val32 = pp[0] | (pp[1] << 8) | (pp[2] << 16);
  pp += 3;
  ASSERT_EQ(val32, sdu_interval_p_to_c);
  ASSERT_EQ(*pp++, sca);
  ASSERT_EQ(*pp++, packing);
  ASSERT_EQ(*pp++, framing);
  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, max_trans_lat_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, max_trans_lat_p_to_c);
  ASSERT_EQ(*pp++, cis_cnt);

  // CIS 0
  ASSERT_EQ(*pp++, cis_cfg[0].cis_id);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].max_sdu_size_c_to_p);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, cis_cfg[0].max_sdu_size_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].phy_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].phy_p_to_c);
  ASSERT_EQ(*pp++, cis_cfg[0].rtn_c_to_p);
  ASSERT_EQ(*pp++, cis_cfg[0].rtn_p_to_c);
}

TEST_F(HciblecmdsTest, test_btsnd_hcic_ble_big_create_sync) {
  uint8_t big_handle = 0x24;
  uint16_t sync_handle = 0x1235;
  uint8_t encryption = 1;
  std::array<uint8_t, 16> bcast_code = {0x01, 0x02, 0x03};
  uint8_t mse = 2;
  uint16_t sync_timeout = 100;
  std::vector<uint8_t> bis = {1, 2};

  std::vector<uint8_t> captured_params;
  uint16_t captured_opcode = 0;

  EXPECT_CALL(*g_btu_hcif_mock, btu_hcif_send_cmd_with_cb(HCI_LE_BIG_CREATE_SYNC, _, _, _))
          .WillOnce([&](uint16_t opcode, uint8_t* params, uint8_t params_len, auto) {
            captured_opcode = opcode;
            captured_params.assign(params, params + params_len);
          });

  btsnd_hcic_ble_big_create_sync(big_handle, sync_handle, encryption, bcast_code, mse, sync_timeout,
                                 bis, base::BindOnce([](uint8_t*, uint16_t) {}));

  ASSERT_EQ(captured_opcode, (uint16_t)HCI_LE_BIG_CREATE_SYNC);
  ASSERT_EQ(captured_params.size(), 24U + bis.size());

  uint8_t* pp = captured_params.data();
  ASSERT_EQ(*pp++, big_handle);
  uint16_t val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, sync_handle);
  ASSERT_EQ(*pp++, encryption);
  ASSERT_EQ(memcmp(pp, bcast_code.data(), 16), 0);
  pp += 16;
  ASSERT_EQ(*pp++, mse);
  val16 = pp[0] | (pp[1] << 8);
  pp += 2;
  ASSERT_EQ(val16, sync_timeout);
  ASSERT_EQ(*pp++, bis.size());
  ASSERT_EQ(*pp++, bis[0]);
  ASSERT_EQ(*pp++, bis[1]);
}
