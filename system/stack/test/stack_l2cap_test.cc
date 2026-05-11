/*
 * Copyright 2022 The Android Open Source Project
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

#include <bluetooth/log.h>
#include <fcntl.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <sys/socket.h>

#include <algorithm>

#include "hci/controller_mock.h"
#include "osi/include/allocator.h"
#include "stack/btm/btm_int_types.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_status.h"
#include "stack/include/l2cap_acl_interface.h"
#include "stack/include/l2cap_controller_interface.h"
#include "stack/include/l2cap_hci_link_interface.h"
#include "stack/include/l2cap_module.h"
#include "stack/include/l2cdefs.h"
#include "stack/l2cap/l2c_int.h"
#include "stack/mock/mock_stack_acl.h"
#include "stack/mock/mock_stack_btm_sec.h"
#include "test/mock/mock_main_shim_entry.h"

tBTM_CB btm_cb;
extern tL2C_CB l2cb;

using testing::_;
using testing::Return;

namespace {
constexpr uint16_t kAclBufferCountClassic = 123;
constexpr uint16_t kAclBufferCountBle = 45;
constexpr uint16_t kAclBufferSizeBle = 45;

}  // namespace

class StackL2capTest : public ::testing::Test {
protected:
  void SetUp() override {
    test::mock::stack_acl::SetInstance(&mock_stack_acl_);
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<bluetooth::hci::testing::MockController>();
    ON_CALL(*bluetooth::hci::testing::mock_controller_, GetNumAclPacketBuffers)
            .WillByDefault(Return(kAclBufferCountClassic));
    bluetooth::hci::LeBufferSize le_sizes;
    le_sizes.total_num_le_packets_ = kAclBufferCountBle;
    le_sizes.le_data_packet_length_ = kAclBufferSizeBle;
    ON_CALL(*bluetooth::hci::testing::mock_controller_, GetLeBufferSize)
            .WillByDefault(Return(le_sizes));
    ON_CALL(*bluetooth::hci::testing::mock_controller_, SupportsBle).WillByDefault(Return(true));
    ON_CALL(*bluetooth::hci::testing::mock_controller_, GetLeSuggestedDefaultDataLength)
            .WillByDefault(Return(27));
    l2c_init();
    test::mock::stack_btm_sec::btm_sec_l2cap_access_req.body =
            [](const RawAddress& bd_addr, uint16_t, bool, tBTM_SEC_CALLBACK* p_callback,
               void* p_ref_data) {
              if (p_callback) {
                (*p_callback)(bd_addr, BT_TRANSPORT_BR_EDR, p_ref_data, tBTM_STATUS::BTM_SUCCESS);
              }
              return tBTM_STATUS::BTM_SUCCESS;
            };
  }

  void TearDown() override {
    test::mock::stack_btm_sec::btm_sec_l2cap_access_req.body = {};
    l2c_free();
    bluetooth::hci::testing::mock_controller_.reset();
    test::mock::stack_acl::SetInstance(nullptr);
  }
  test::mock::stack_acl::MockStackAcl mock_stack_acl_;
};

TEST_F(StackL2capTest, l2cble_process_data_length_change_event) {
  l2cb.lcb_pool[0].tx_data_len = 0xdead;

  // ACL unknown and legal inputs
  l2cble_process_data_length_change_event(0x1234, 0x001b, 0x001b);
  ASSERT_EQ(0xdead, l2cb.lcb_pool[0].tx_data_len);

  l2cb.lcb_pool[0].in_use = true;
  l2cu_set_lcb_handle(l2cb.lcb_pool[0], 0x1234);
  ASSERT_EQ(0x1234, l2cb.lcb_pool[0].Handle());

  // ACL known and illegal inputs
  l2cble_process_data_length_change_event(0x1234, 1, 1);
  ASSERT_EQ(0xdead, l2cb.lcb_pool[0].tx_data_len);

  // ACL known and legal inputs
  l2cble_process_data_length_change_event(0x1234, 0x001b, 0x001b);
  ASSERT_EQ(0x001b, l2cb.lcb_pool[0].tx_data_len);

  // Cleanup explicitly to prevent state bleeding to other tests
  l2cb.lcb_pool[0].in_use = false;
}

TEST_F(StackL2capTest, l2cble_process_conn_update_evt_success) {
  uint16_t handle = 0x1234;
  l2cb.lcb_pool[0].in_use = true;
  l2cu_set_lcb_handle(l2cb.lcb_pool[0], handle);
  l2cb.lcb_pool[0].transport = BT_TRANSPORT_LE;

  l2cb.lcb_pool[0].SetConnInterval(0x0010);
  l2cb.lcb_pool[0].SetPeriphLatency(0x0000);
  l2cb.lcb_pool[0].SetSupervisionTimeout(0x0050);
  l2cb.lcb_pool[0].SetSubrateFactor(4);
  l2cb.lcb_pool[0].SetContNumber(5);
  l2cb.lcb_pool[0].conn_update_mask = L2C_BLE_UPDATE_PENDING;

  l2cble_process_conn_update_evt(handle, HCI_SUCCESS, 0x0020, 0x0002, 0x0100);

  ASSERT_EQ(0x0020, l2cb.lcb_pool[0].ConnInterval());
  ASSERT_EQ(0x0002, l2cb.lcb_pool[0].PeriphLatency());
  ASSERT_EQ(0x0100, l2cb.lcb_pool[0].SupervisionTimeout());
  ASSERT_EQ(1, l2cb.lcb_pool[0].SubrateFactor());
  ASSERT_EQ(0, l2cb.lcb_pool[0].ContNumber());
  ASSERT_EQ(0, l2cb.lcb_pool[0].conn_update_mask & L2C_BLE_UPDATE_PENDING);
}

TEST_F(StackL2capTest, l2cble_process_conn_update_evt_failure) {
  uint16_t handle = 0x1234;
  l2cb.lcb_pool[0].in_use = true;
  l2cu_set_lcb_handle(l2cb.lcb_pool[0], handle);
  l2cb.lcb_pool[0].transport = BT_TRANSPORT_LE;

  l2cb.lcb_pool[0].SetConnInterval(0x0010);
  l2cb.lcb_pool[0].SetPeriphLatency(0x0000);
  l2cb.lcb_pool[0].SetSupervisionTimeout(0x0050);
  l2cb.lcb_pool[0].SetSubrateFactor(4);
  l2cb.lcb_pool[0].SetContNumber(5);
  l2cb.lcb_pool[0].conn_update_mask = L2C_BLE_UPDATE_PENDING;

  l2cble_process_conn_update_evt(handle, 0x12 /* some error status */, 0x0020, 0x0002, 0x0100);

  ASSERT_EQ(0x0010, l2cb.lcb_pool[0].ConnInterval());
  ASSERT_EQ(0x0000, l2cb.lcb_pool[0].PeriphLatency());
  ASSERT_EQ(0x0050, l2cb.lcb_pool[0].SupervisionTimeout());
  ASSERT_EQ(4, l2cb.lcb_pool[0].SubrateFactor());
  ASSERT_EQ(5, l2cb.lcb_pool[0].ContNumber());
  ASSERT_EQ(0, l2cb.lcb_pool[0].conn_update_mask & L2C_BLE_UPDATE_PENDING);
}

class StackL2capChannelTest : public StackL2capTest {
protected:
  void SetUp() override { StackL2capTest::SetUp(); }

  void TearDown() override { StackL2capTest::TearDown(); }

  tL2C_CCB ccb_ = {
          .in_use = true,
          .chnl_state = CST_OPEN,  // tL2C_CHNL_STATE
          .local_conn_cfg =
                  {
                          // tL2CAP_LE_CFG_INFO
                          .result = tL2CAP_CFG_RESULT::L2CAP_CFG_OK,
                          .mtu = 100,
                          .mps = 100,
                          .credits = L2CA_LeCreditDefault(),
                          .number_of_channels = L2CAP_CREDIT_BASED_MAX_CIDS,
                  },
          .peer_conn_cfg =
                  {
                          // tL2CAP_LE_CFG_INFO
                          .result = tL2CAP_CFG_RESULT::L2CAP_CFG_OK,
                          .mtu = 100,
                          .mps = 100,
                          .credits = L2CA_LeCreditDefault(),
                          .number_of_channels = L2CAP_CREDIT_BASED_MAX_CIDS,
                  },
          .is_first_seg = false,
          .ble_sdu = nullptr,     // BT_HDR*; Buffer for storing unassembled sdu
          .ble_sdu_length = 0,    /* Length of unassembled sdu length*/
          .p_next_ccb = nullptr,  // struct t_l2c_ccb* Next CCB in the chain
          .p_prev_ccb = nullptr,  // struct t_l2c_ccb* Previous CCB in the chain
          .p_lcb = nullptr,       // struct t_l2c_linkcb* Link this CCB is assigned to
          .local_cid = 40,
          .remote_cid = 80,
          .l2c_ccb_timer = nullptr,  // alarm_t* CCB Timer Entry
          .p_rcb = nullptr,          // tL2C_RCB* Registration CB for this Channel
          .config_done = 0,          // Configuration flag word
          .remote_config_rsp_result =
                  tL2CAP_CFG_RESULT::L2CAP_CFG_OK,  // The config rsp result from remote
          .local_id = 12,                           // Transaction ID for local trans
          .remote_id = 22,                          // Transaction ID for local
          .flags = 0,
          .connection_initiator = false,
          .our_cfg = {},           // tL2CAP_CFG_INFO Our saved configuration options
          .peer_cfg = {},          // tL2CAP_CFG_INFO Peer's saved configuration options
          .xmit_hold_q = nullptr,  // fixed_queue_t*  Transmit data hold queue
          .cong_sent = false,
          .buff_quota = 0,

          .ccb_priority = L2CAP_CHNL_PRIORITY_HIGH,  // tL2CAP_CHNL_PRIORITY Channel priority
          .tx_data_rate = 0,                         // tL2CAP_CHNL_PRIORITY  Channel Tx data rate
          .rx_data_rate = 0,                         // tL2CAP_CHNL_PRIORITY  Channel Rx data rate

          .ertm_info =
                  {
                          // .tL2CAP_ERTM_INFO
                          .preferred_mode = 0,
                  },
          .fcrb =
                  {
                          // tL2C_FCRB
                          .next_tx_seq = 0,
                          .last_rx_ack = 0,
                          .next_seq_expected = 0,
                          .last_ack_sent = 0,
                          .num_tries = 0,
                          .max_held_acks = 0,
                          .remote_busy = false,
                          .rej_sent = false,
                          .srej_sent = false,
                          .wait_ack = false,
                          .rej_after_srej = false,
                          .send_f_rsp = false,
                          .rx_sdu_len = 0,
                          .p_rx_sdu = nullptr,  // BT_HDR* Buffer holding the SDU being received
                          .waiting_for_ack_q = nullptr,  // fixed_queue_t*
                          .srej_rcv_hold_q = nullptr,    // fixed_queue_t*
                          .retrans_q = nullptr,          // fixed_queue_t*
                          .ack_timer = nullptr,          // alarm_t*
                          .mon_retrans_timer = nullptr,  // alarm_t*
                  },
          .tx_mps = 0,
          .max_rx_mtu = 0,
          .fcr_cfg_tries = 0,
          .peer_cfg_already_rejected = false,
          .out_cfg_fcr_present = false,
          .is_flushable = false,
          .fixed_chnl_idle_tout = 0,
          .tx_data_len = 0,
          .remote_credit_count = 0,
          .ecoc = false,
          .reconfig_started = false,
          .metrics = {},
  };
};

TEST_F(StackL2capChannelTest, l2c_lcc_proc_pdu__FirstSegment) {
  ccb_.is_first_seg = true;

  BT_HDR* p_buf = (BT_HDR*)osi_calloc(sizeof(BT_HDR) + 32);
  p_buf->len = 32;

  l2c_lcc_proc_pdu(&ccb_, p_buf);
}

TEST_F(StackL2capChannelTest, l2c_lcc_proc_pdu__NextSegment) {
  BT_HDR* p_buf = (BT_HDR*)osi_calloc(sizeof(BT_HDR) + 32);
  p_buf->len = 32;

  l2c_lcc_proc_pdu(&ccb_, p_buf);
}

TEST_F(StackL2capChannelTest, l2c_link_init) {
  l2cb.num_lm_acl_bufs = 0;
  l2cb.controller_xmit_window = 0;
  l2c_link_init(kAclBufferCountClassic);

  ASSERT_EQ(kAclBufferCountClassic, l2cb.num_lm_acl_bufs);
  ASSERT_EQ(kAclBufferCountClassic, l2cb.controller_xmit_window);
}

TEST_F(StackL2capTest, l2cap_result_code_text) {
  std::vector<std::pair<tL2CAP_CONN, std::string>> results = {
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_OK, "tL2CAP_CONN::L2CAP_CONN_OK(0x0000)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_PENDING,
                         "tL2CAP_CONN::L2CAP_CONN_PENDING(0x0001)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_NO_PSM, "tL2CAP_CONN::L2CAP_CONN_NO_PSM(0x0002)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_SECURITY_BLOCK,
                         "tL2CAP_CONN::L2CAP_CONN_SECURITY_BLOCK(0x0003)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_NO_RESOURCES,
                         "tL2CAP_CONN::L2CAP_CONN_NO_RESOURCES(0x0004)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_TIMEOUT,
                         "tL2CAP_CONN::L2CAP_CONN_TIMEOUT(0xeeee)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_OTHER_ERROR,
                         "tL2CAP_CONN::L2CAP_CONN_OTHER_ERROR(0xf000)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_ACL_CONNECTION_FAILED,

                         "tL2CAP_CONN::L2CAP_CONN_ACL_CONNECTION_FAILED(0xf001)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_CLIENT_SECURITY_CLEARANCE_FAILED,
                         "tL2CAP_CONN::L2CAP_CONN_CLIENT_SECURITY_CLEARANCE_FAILED(0xf002)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_NO_LINK,
                         "tL2CAP_CONN::L2CAP_CONN_NO_LINK(0xf003)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_CFG_FAILED_NO_REASON,
                         "tL2CAP_CONN::L2CAP_CONN_CFG_FAILED_NO_REASON(0xf102)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_AUTHENTICATION,
                         "tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_AUTHENTICATION(0xff05)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_AUTHORIZATION,
                         "tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_AUTHORIZATION(0xff06)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_ENCRYP_KEY_SIZE,
                         "tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_ENCRYP_KEY_SIZE(0xff07)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_ENCRYP,
                         "tL2CAP_CONN::L2CAP_CONN_INSUFFICIENT_ENCRYP(0xff08)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_INVALID_SOURCE_CID,
                         "tL2CAP_CONN::L2CAP_CONN_INVALID_SOURCE_CID(0xff09)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_SOURCE_CID_ALREADY_ALLOCATED,
                         "tL2CAP_CONN::L2CAP_CONN_SOURCE_CID_ALREADY_ALLOCATED(0xff0a)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_UNACCEPTABLE_PARAMETERS,

                         "tL2CAP_CONN::L2CAP_CONN_UNACCEPTABLE_PARAMETERS(0xff0b)"),
          std::make_pair(tL2CAP_CONN::L2CAP_CONN_INVALID_PARAMETERS,
                         "tL2CAP_CONN::L2CAP_CONN_INVALID_PARAMETERS(0xff0c)"),
  };
  for (const auto& result : results) {
    ASSERT_STREQ(result.second.c_str(), l2cap_result_code_text(result.first).c_str());
  }
  std::ostringstream oss;
  oss << "Unknown tL2CAP_CONN(" << std::hex << "0x" << std::numeric_limits<std::uint16_t>::max()
      << ")";
  ASSERT_STREQ(oss.str().c_str(),
               l2cap_result_code_text(
                       static_cast<tL2CAP_CONN>(std::numeric_limits<std::uint16_t>::max()))
                       .c_str());
}

TEST_F(StackL2capTest, L2CA_Dumpsys) {
  int sv[2];
  char buf[32];
  ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
  ASSERT_EQ(0, fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL, 0) | O_NONBLOCK));

  L2CA_Dumpsys(sv[0]);
  // read would return 0 on EOF, we should stop reading after that
  // Ideally.
  while (read(sv[1], buf, sizeof(buf)) > 0) {
  }
}

TEST_F(StackL2capTest, bt_psm_text) {
  std::map<tBT_PSM, std::string> map = {
          {BT_PSM_SDP, "BT_PSM_SDP"},
          {BT_PSM_RFCOMM, "BT_PSM_RFCOMM"},
          {BT_PSM_TCS, "BT_PSM_TCS"},
          {BT_PSM_CTP, "BT_PSM_CTP"},
          {BT_PSM_BNEP, "BT_PSM_BNEP"},
          {BT_PSM_HIDC, "BT_PSM_HIDC"},
          {HID_PSM_CONTROL, "HID_PSM_CONTROL"},
          {BT_PSM_HIDI, "BT_PSM_HIDI"},
          {HID_PSM_INTERRUPT, "HID_PSM_INTERRUPT"},
          {BT_PSM_UPNP, "BT_PSM_UPNP"},
          {BT_PSM_AVCTP, "BT_PSM_AVCTP"},
          {BT_PSM_AVDTP, "BT_PSM_AVDTP"},
          {BT_PSM_AVCTP_BROWSE, "BT_PSM_AVCTP_BROWSE"},
          {BT_PSM_UDI_CP, "BT_PSM_UDI_CP"},
          {BT_PSM_ATT, "BT_PSM_ATT"},
          {BT_PSM_EATT, "BT_PSM_EATT"},
          {BRCM_RESERVED_PSM_START, "BRCM_RESERVED_PSM_START"},
          {BRCM_RESERVED_PSM_END, "BRCM_RESERVED_PSM_END"},
  };

  for (const auto& it : map) {
    bluetooth::log::info("{} {} ", bt_psm_text(it.first), it.second);
  }
}

TEST_F(StackL2capTest, test_for_max_incoming_sdp_connections) {
  // Step 1. Registering the SDP L2CAP server.
  ASSERT_EQ(L2CA_Register(BT_PSM_SDP,
                          {
                                  .pL2CA_ConnectInd_Cb = [](const RawAddress&, uint16_t, uint16_t,
                                                            uint8_t) {},
                                  .pL2CA_ConnectCfm_Cb = [](uint16_t, tL2CAP_CONN) {},
                                  .pL2CA_ConfigInd_Cb = [](uint16_t, tL2CAP_CFG_INFO*) {},
                                  .pL2CA_ConfigCfm_Cb = [](uint16_t, uint16_t, tL2CAP_CFG_INFO*) {},
                                  .pL2CA_DisconnectInd_Cb = [](uint16_t, bool) {},
                                  .pL2CA_DisconnectCfm_Cb = [](uint16_t, uint16_t) {},
                                  .pL2CA_DataInd_Cb = [](uint16_t, BT_HDR*) {},
                                  .pL2CA_CongestionStatus_Cb = [](uint16_t, bool) {},
                                  .pL2CA_TxComplete_Cb = [](uint16_t, uint16_t) {},
                                  .pL2CA_Error_Cb = [](uint16_t, uint16_t) {},
                                  .pL2CA_CreditBasedConnectInd_Cb = nullptr,
                                  .pL2CA_CreditBasedConnectCfm_Cb = nullptr,
                                  .pL2CA_CreditBasedReconfigCompleted_Cb = nullptr,
                                  .pL2CA_CreditBasedCollisionInd_Cb = nullptr,
                          },
                          false, nullptr, 0, 0, 0),
            BT_PSM_SDP);

  l2c_link_init(kAclBufferCountClassic);

  // Step 2. Configuring the context for an established BR/EDR connection.
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_sdp_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_sdp_lcb, nullptr);
  l2cu_set_lcb_handle(*p_sdp_lcb, acl_connection_handle);
  p_sdp_lcb->link_state = LST_CONNECTED;

  l2cb.controller_xmit_window = 100;

  // Template for L2CAP connection request
  uint8_t req_template[] = {
          0x23,
          0x01,  // handle (0x0123)
          0x0c,
          0x00,  // HCI length (12)
          0x08,
          0x00,  // L2CAP length (8)
          0x01,
          0x00,  // L2CAP_SIGNALLING_CID (1)
          L2CAP_CMD_CONN_REQ,
          0,  // ID
          0x04,
          0x00,  // Command length (4)
          0x01,
          0x00,  // BT_PSM_SDP (1)
          0,     // SCID
          0x00   // SCID
  };

  for (int i = 0; i < MAX_SDP_CONNECTIONS + 1; ++i) {
    bool expect_success = (i < MAX_SDP_CONNECTIONS);
    // acl_send_data_packet_br_edr() will be called twice in success
    // case (L2CAP_CMD_CONN_RSP & L2CAP_CMD_CONFIG_REQ)
    EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
            .Times(expect_success ? 2 : 1)
            .WillRepeatedly([expect_success](const RawAddress&, BT_HDR* p_buf) {
              uint8_t* p = (uint8_t*)(p_buf + 1) + p_buf->offset;
              p += 8;  // Skip HCI and L2CAP signalling headers
              uint8_t cmd_code = *p++;
              if (cmd_code == L2CAP_CMD_CONN_RSP) {
                p += 7;  // Skip ID(1), Len(2), LCID(2), RCID(2)
                uint16_t result;
                STREAM_TO_UINT16(result, p);
                tL2CAP_CONN expected_result = tL2CAP_CONN::L2CAP_CONN_OK;
                if (!expect_success) {
                  expected_result = tL2CAP_CONN::L2CAP_CONN_NO_RESOURCES;
                }
                EXPECT_EQ(static_cast<tL2CAP_CONN>(result), expected_result);
              } else {
                EXPECT_TRUE(expect_success);
              }
              osi_free(p_buf);
            });

    req_template[9] = static_cast<uint8_t>(i + 1);
    req_template[14] = static_cast<uint8_t>(0x40 + i);

    BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + sizeof(req_template));
    p_buf->len = sizeof(req_template);
    p_buf->offset = 0;
    std::copy(req_template, req_template + sizeof(req_template),
              reinterpret_cast<uint8_t*>(p_buf + 1));

    l2c_rcv_acl_data(p_buf);
    // No free of p_buf here because ownership is passed to the L2CAP stack,
    // and the mock for the send function is set up to free it.
  }
}
