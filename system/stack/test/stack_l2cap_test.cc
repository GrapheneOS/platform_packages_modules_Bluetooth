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
#include <com_android_bluetooth_flags.h>
#include <fcntl.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <sys/socket.h>

#include <algorithm>
#include <vector>

#include "btif/include/core_callbacks.h"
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
#include "stack/mock/mock_stack_btm_dev.h"
#include "stack/mock/mock_stack_btm_sec.h"
#include "stack/mock/mock_stack_security_client_interface.h"
#include "test/mock/mock_main_shim_entry.h"

tBTM_CB btm_cb;
extern tL2C_CB l2cb;
extern bluetooth::core::CoreInterface* GetInterfaceToProfiles();

using testing::_;
using testing::Return;

namespace {
constexpr uint16_t kAclBufferCountClassic = 123;
constexpr uint16_t kAclBufferCountBle = 45;
constexpr uint16_t kAclBufferSizeBle = 45;

class FixedConnCbMock {
public:
  MOCK_METHOD(void, Callback,
              (uint16_t cid, const RawAddress& bd_addr, bool connected, uint16_t reason,
               tBT_TRANSPORT transport));
};
FixedConnCbMock* g_fixed_conn_cb_mock = nullptr;
void test_fixed_conn_cb(uint16_t cid, const RawAddress& bd_addr, bool connected, uint16_t reason,
                        tBT_TRANSPORT transport) {
  if (g_fixed_conn_cb_mock) {
    g_fixed_conn_cb_mock->Callback(cid, bd_addr, connected, reason, transport);
  }
}

}  // namespace

class StackL2capTest : public ::testing::Test {
protected:
  void SetUp() override {
    test::mock::stack_acl::SetInstance(&mock_stack_acl_);
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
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
    GetInterfaceToProfiles()->profileSpecific_HACK->GetHearingAidDeviceCount = []() { return 0; };
  }

  void TearDown() override {
    com_android_bluetooth_flags_reset_flags();

    for (auto lcb : configured_lcbs_) {
      l2cu_release_lcb(lcb);
    }
    configured_lcbs_.clear();

    GetInterfaceToProfiles()->profileSpecific_HACK->GetHearingAidDeviceCount = nullptr;
    test::mock::stack_btm_sec::btm_sec_l2cap_access_req.body = {};
    l2c_free();
    bluetooth::hci::testing::mock_controller_.reset();
    test::mock::stack_acl::SetInstance(nullptr);
  }
  uint16_t RegisterAttServer() {
    return L2CA_Register(
            BT_PSM_ATT,
            {
                    .pL2CA_ConnectInd_Cb = [](const RawAddress&, uint16_t, uint16_t, uint8_t) {},
                    .pL2CA_ConnectCfm_Cb = [](uint16_t, tL2CAP_CONN) {},
                    .pL2CA_ConfigInd_Cb = [](uint16_t, tL2CAP_CFG_INFO*) {},
                    .pL2CA_ConfigCfm_Cb = [](uint16_t, uint16_t, tL2CAP_CFG_INFO*) {},
                    .pL2CA_DisconnectInd_Cb = [](uint16_t, bool) {},
                    .pL2CA_DisconnectCfm_Cb = [](uint16_t, tL2CAP_CONN) {},
                    .pL2CA_DataInd_Cb = [](uint16_t, BT_HDR*) {},
                    .pL2CA_CongestionStatus_Cb = [](uint16_t, bool) {},
                    .pL2CA_TxComplete_Cb = [](uint16_t, uint16_t) {},
                    .pL2CA_Error_Cb = [](uint16_t, tL2CAP_CONN) {},
                    .pL2CA_CreditBasedConnectInd_Cb = nullptr,
                    .pL2CA_CreditBasedConnectCfm_Cb = nullptr,
                    .pL2CA_CreditBasedReconfigCompleted_Cb = nullptr,
                    .pL2CA_CreditBasedCollisionInd_Cb = nullptr,
            },
            false, nullptr, 0, 0, 0);
  }

  BT_HDR* BuildAttConnReqPacket(uint16_t handle = 0x0123, uint8_t id = 0x01,
                                uint16_t scid = 0x0040) {
    uint8_t req_pkt[] = {
            static_cast<uint8_t>(handle & 0xff),
            static_cast<uint8_t>((handle >> 8) & 0xff),  // ACL handle
            0x0c,
            0x00,  // HCI length (12)
            0x08,
            0x00,  // L2CAP length (8)
            0x01,
            0x00,  // L2CAP_SIGNALLING_CID (1)
            L2CAP_CMD_CONN_REQ,
            id,  // Command ID
            0x04,
            0x00,  // Command length (4)
            static_cast<uint8_t>(BT_PSM_ATT & 0xff),
            static_cast<uint8_t>((BT_PSM_ATT >> 8) & 0xff),  // BT_PSM_ATT (0x001F)
            static_cast<uint8_t>(scid & 0xff),
            static_cast<uint8_t>((scid >> 8) & 0xff)  // SCID
    };

    BT_HDR* p_buf = reinterpret_cast<BT_HDR*>(osi_malloc(sizeof(BT_HDR) + sizeof(req_pkt)));
    p_buf->len = sizeof(req_pkt);
    p_buf->offset = 0;
    std::copy(req_pkt, req_pkt + sizeof(req_pkt), reinterpret_cast<uint8_t*>(p_buf + 1));
    return p_buf;
  }

  void CleanupLcbAndCcbs(tL2C_LCB* p_lcb) {
    if (!p_lcb) {
      return;
    }
    while (p_lcb->ccb_queue.p_first_ccb) {
      tL2C_CCB* p_ccb = p_lcb->ccb_queue.p_first_ccb;
      l2cu_dequeue_ccb(p_ccb);
      p_ccb->p_lcb = nullptr;
      l2cu_release_ccb(p_ccb);
    }
    l2cu_release_lcb(p_lcb);
  }

  test::mock::stack_acl::MockStackAcl mock_stack_acl_;

  std::vector<tL2C_LCB*> configured_lcbs_;

  tL2C_LCB* configure_lcb(tBT_TRANSPORT transport, tL2CAP_PRIORITY priority) {
    RawAddress bd_addr("11:22:33:44:55:66");
    tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, transport);
    EXPECT_NE(p_lcb, nullptr);

    p_lcb->link_state = LST_CONNECTED;
    p_lcb->in_use = true;
    p_lcb->acl_priority = priority;
    configured_lcbs_.push_back(p_lcb);
    return p_lcb;
  }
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

TEST_F(StackL2capChannelTest, l2c_lcc_get_next_xmit_sdu_seg__MaxSizeSdu) {
  constexpr uint16_t kSduSize = L2CAP_SDU_LENGTH_LE_MAX;
  // The last segment starts less than L2CAP_MIN_OFFSET bytes before the end of the SDU
  ccb_.peer_conn_cfg.mps = L2CAP_LE_MIN_MPS;
  ccb_.xmit_hold_q = fixed_queue_new(SIZE_MAX);

  BT_HDR* p_buf = (BT_HDR*)osi_calloc(sizeof(BT_HDR) + L2CAP_MIN_OFFSET + kSduSize);
  p_buf->offset = L2CAP_MIN_OFFSET;
  p_buf->len = kSduSize;
  std::vector<uint8_t> sdu(kSduSize);
  for (size_t i = 0; i < sdu.size(); i++) {
    sdu[i] = i % 251 + 1;
  }
  std::copy(sdu.begin(), sdu.end(), ToPacketData<uint8_t>(p_buf));
  fixed_queue_enqueue(ccb_.xmit_hold_q, p_buf);

  std::vector<uint8_t> sent;
  bool last_piece_of_sdu = false;
  while (!last_piece_of_sdu) {
    size_t header_size = L2CAP_PKT_OVERHEAD + (sent.empty() ? L2CAP_LCC_SDU_LENGTH : 0);
    BT_HDR* p_pdu = l2c_lcc_get_next_xmit_sdu_seg(&ccb_, &last_piece_of_sdu);
    const uint8_t* p = ToPacketData<uint8_t>(p_pdu);
    sent.insert(sent.end(), p + header_size, p + p_pdu->len);
    osi_free(p_pdu);
  }

  EXPECT_TRUE(sent == sdu);
  EXPECT_TRUE(fixed_queue_is_empty(ccb_.xmit_hold_q));
  fixed_queue_free(ccb_.xmit_hold_q, osi_free);
}

TEST_F(StackL2capChannelTest, l2c_link_init) {
  l2cb.num_lm_acl_bufs = 0;
  l2cb.controller_xmit_window = 0;
  l2c_link_init(kAclBufferCountClassic);

  ASSERT_EQ(kAclBufferCountClassic, l2cb.num_lm_acl_bufs);
  ASSERT_EQ(kAclBufferCountClassic, l2cb.controller_xmit_window);
}

TEST_F(StackL2capChannelTest, l2cu_send_peer_config_rej_malformed) {
  // Initialize BLE buffers to avoid hangs/loops in check_send_pkts
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  ccb_.p_lcb = p_lcb;
  ccb_.remote_id = 1;
  ccb_.remote_cid = 0x40;

  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_ble(_, _))
          .Times(testing::AnyNumber())
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .Times(testing::AnyNumber())
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });

  // Malformed L2CAP option data.
  // 1. Exactly 1 byte remaining in buffer (Issue 1)
  {
    uint8_t malformed_data[] = {L2CAP_CFG_TYPE_MTU};
    l2cu_send_peer_config_rej(&ccb_, malformed_data, sizeof(malformed_data), 10);
  }

  // 2. Known option with length field longer than remaining data (Issue 2/3)
  {
    uint8_t malformed_data[] = {L2CAP_CFG_TYPE_MTU, 10, 0x00, 0x00, 0x00};
    l2cu_send_peer_config_rej(&ccb_, malformed_data, sizeof(malformed_data), 10);
  }

  // 3. Unknown options with length extending past remaining
  {
    uint8_t malformed_data[] = {0x76, 10, 0x01, 0x02};
    l2cu_send_peer_config_rej(&ccb_, malformed_data, sizeof(malformed_data), 10);
  }

  l2cu_release_lcb(p_lcb);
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
                                  .pL2CA_DisconnectCfm_Cb = [](uint16_t, tL2CAP_CONN) {},
                                  .pL2CA_DataInd_Cb = [](uint16_t, BT_HDR*) {},
                                  .pL2CA_CongestionStatus_Cb = [](uint16_t, bool) {},
                                  .pL2CA_TxComplete_Cb = [](uint16_t, uint16_t) {},
                                  .pL2CA_Error_Cb = [](uint16_t, tL2CAP_CONN) {},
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
                tL2CAP_CONN expected_result = tL2CAP_CONN::OK;
                if (!expect_success) {
                  expected_result = tL2CAP_CONN::NO_RESOURCES;
                }
                EXPECT_EQ(static_cast<tL2CAP_CONN>(result), expected_result);
              } else {
                EXPECT_TRUE(expect_success);
              }
              osi_free(p_buf);
              return 1;  // Return 1 segment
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

TEST_F(StackL2capTest, TriggerL2capUtilsUbsanCrash) {
  // Enable the fix flag
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // Allocate a mock LE LCB
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  // Trigger link closure cleanup which calls l2cu_process_fixed_disc_cback
  l2cu_release_lcb(p_lcb);

  // Reset flags
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, L2capFixedChannelUbsanFix_CallbackCalledForHighChannel) {
  // Enable the fix flag
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // Allocate a mock LE LCB
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  // Test with a high channel ID that would cause UB and truncation in the legacy code
  const int kHighChannelIndex = 28;
  const uint16_t kHighChannelId = kHighChannelIndex + L2CAP_FIRST_FIXED_CHNL;

  // Set the bit for the high channel in peer_chnl_mask.
  p_lcb->peer_chnl_mask[kHighChannelId / 8] |= (1 << (kHighChannelId % 8));

  FixedConnCbMock mock_cb;
  g_fixed_conn_cb_mock = &mock_cb;
  l2cb.fixed_reg[kHighChannelIndex].pL2CA_FixedConn_Cb = test_fixed_conn_cb;

  EXPECT_CALL(mock_cb, Callback(kHighChannelId, _, false, _, BT_TRANSPORT_LE)).Times(1);

  // Trigger link closure cleanup which calls l2cu_process_fixed_disc_cback
  l2cu_process_fixed_disc_cback(p_lcb);

  // Verify that the mask is cleared for LE transport
  for (int i = 0; i < L2CAP_FIXED_CHNL_ARRAY_SIZE; i++) {
    EXPECT_EQ(p_lcb->peer_chnl_mask[i], 0);
  }

  // Cleanup
  l2cb.fixed_reg[kHighChannelIndex].pL2CA_FixedConn_Cb = nullptr;
  g_fixed_conn_cb_mock = nullptr;
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, L2CA_LockBleConnParamsForServiceDiscovery_AppliesPpcpOnUnlock) {
  // Enable PPCP fix flag
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // 0. Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // 1. Allocate a fake LCB for an LE link
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  p_lcb->conn_update_blocked_by_service_discovery = false;
  p_lcb->conn_update_mask = L2C_BLE_NOT_DEFAULT_PARAM | L2C_BLE_AGGRESSIVE_INITIAL_PARAM;

  // 2. Set up a fake BtmDevice containing valid PPCP connection parameters
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = 16;  // 20ms
  fake_device.ppcp.max_conn_int = 32;  // 40ms
  fake_device.ppcp.peripheral_latency = 0;
  fake_device.ppcp.supervision_tout = 500;
  fake_device.has_app_pref_conn_params = false;

  // Mock btm_find_dev and btm_find_or_alloc_dev to return our fake device
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress& addr) -> const BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body =
          [&](const RawAddress& addr) -> BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };

  // Mock BTM_IsAclConnectionUp to return true
  EXPECT_CALL(mock_stack_acl_, BTM_IsAclConnectionUp(bd_addr, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));

  // 3. Lock connection parameters for service discovery
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, true);
  ASSERT_TRUE(p_lcb->conn_update_blocked_by_service_discovery);

  // 4. Unlock connection parameters (Service discovery completed!)
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, false);
  ASSERT_FALSE(p_lcb->conn_update_blocked_by_service_discovery);

  // 5. Verify that:
  // - The connection update mask was updated to use the loaded PPCP parameters
  // - The aggressive initial parameters were cleared
  ASSERT_EQ(p_lcb->min_interval, 16);
  ASSERT_EQ(p_lcb->max_interval, 32);
  ASSERT_EQ(p_lcb->latency, 0);
  ASSERT_EQ(p_lcb->timeout, 500);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_NOT_DEFAULT_PARAM);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_NEW_CONN_PARAM);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_AGGRESSIVE_INITIAL_PARAM);

  // Clean up mock body, reset flags, and LCB
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body = [](const RawAddress&) { return nullptr; };
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, L2CA_LockBleConnParamsForServiceDiscovery_AppliesPpcpOnSkippedDiscovery) {
  // Enable PPCP fix flag
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // 0. Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // 1. Allocate a fake LCB for an LE link
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  p_lcb->conn_update_blocked_by_service_discovery = false;  // Already unlocked!
  p_lcb->conn_update_mask = L2C_BLE_NOT_DEFAULT_PARAM | L2C_BLE_AGGRESSIVE_INITIAL_PARAM;

  // 2. Set up a fake BtmDevice containing valid PPCP connection parameters
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = 16;  // 20ms
  fake_device.ppcp.max_conn_int = 32;  // 40ms
  fake_device.ppcp.peripheral_latency = 0;
  fake_device.ppcp.supervision_tout = 500;
  fake_device.has_app_pref_conn_params = false;

  // Mock btm_find_dev and btm_find_or_alloc_dev to return our fake device
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress& addr) -> const BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body =
          [&](const RawAddress& addr) -> BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };

  // Mock BTM_IsAclConnectionUp to return true
  EXPECT_CALL(mock_stack_acl_, BTM_IsAclConnectionUp(bd_addr, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));

  // 3. Unlock connection parameters directly (skipping discovery)
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, false);
  ASSERT_FALSE(p_lcb->conn_update_blocked_by_service_discovery);

  // 4. Verify that skipped discovery path triggered immediate PPCP application:
  ASSERT_EQ(p_lcb->min_interval, 16);
  ASSERT_EQ(p_lcb->max_interval, 32);
  ASSERT_EQ(p_lcb->latency, 0);
  ASSERT_EQ(p_lcb->timeout, 500);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_NOT_DEFAULT_PARAM);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_NEW_CONN_PARAM);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_AGGRESSIVE_INITIAL_PARAM);

  // Clean up mock body, reset flags, and LCB
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body = [](const RawAddress&) { return nullptr; };
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest,
       L2CA_LockBleConnParamsForServiceDiscovery_AppliesPpcpOnNonAggressiveInitialParams) {
  // Enable PPCP fix flag
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // 0. Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // 1. Allocate a fake LCB for an LE link
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  p_lcb->conn_update_blocked_by_service_discovery = false;

  // Ensure L2C_BLE_AGGRESSIVE_INITIAL_PARAM is NOT set in mask (non-aggressive initiation)
  p_lcb->conn_update_mask = L2C_BLE_NOT_DEFAULT_PARAM;

  // 2. Set up a fake BtmDevice containing valid PPCP connection parameters
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = 16;  // 20ms
  fake_device.ppcp.max_conn_int = 32;  // 40ms
  fake_device.ppcp.peripheral_latency = 0;
  fake_device.ppcp.supervision_tout = 500;
  fake_device.has_app_pref_conn_params = false;

  // Mock btm_find_dev and btm_find_or_alloc_dev to return our fake device
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress& addr) -> const BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body =
          [&](const RawAddress& addr) -> BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };

  // Mock BTM_IsAclConnectionUp to return true
  EXPECT_CALL(mock_stack_acl_, BTM_IsAclConnectionUp(bd_addr, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));

  // 3. Lock connection parameters for service discovery
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, true);
  ASSERT_TRUE(p_lcb->conn_update_blocked_by_service_discovery);

  // Simulate completion of the aggressive parameter update triggered by locking
  l2cble_process_conn_update_evt(p_lcb->Handle(), HCI_SUCCESS, 8, 0, 500);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);

  // 4. Unlock connection parameters (Service discovery completed!)
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, false);
  ASSERT_FALSE(p_lcb->conn_update_blocked_by_service_discovery);

  // 5. Verify that the cached PPCP was applied immediately upon unlock, even though
  // it was a non-aggressive connection:
  ASSERT_EQ(p_lcb->min_interval, 16);
  ASSERT_EQ(p_lcb->max_interval, 32);
  ASSERT_EQ(p_lcb->latency, 0);
  ASSERT_EQ(p_lcb->timeout, 500);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_NOT_DEFAULT_PARAM);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_NEW_CONN_PARAM);

  // Clean up mock body, reset flags, and LCB
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body = [](const RawAddress&) { return nullptr; };
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest,
       L2CA_LockBleConnParamsForServiceDiscovery_NoActionOnNonAggressiveInitialParamsWithoutPpcp) {
  // Enable PPCP fix flag
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // 0. Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // 1. Allocate a fake LCB for an LE link
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  p_lcb->conn_update_blocked_by_service_discovery = false;

  // Initialize connection parameters to non-aggressive values
  p_lcb->min_interval = 24;
  p_lcb->max_interval = 40;
  p_lcb->latency = 0;
  p_lcb->timeout = 500;

  // Ensure L2C_BLE_AGGRESSIVE_INITIAL_PARAM and L2C_BLE_NEW_CONN_PARAM are NOT set in mask
  p_lcb->conn_update_mask = L2C_BLE_NOT_DEFAULT_PARAM;

  // 2. Set up a fake BtmDevice with UNDEFINED PPCP parameters (no cached params)
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = BTM_BLE_CONN_PARAM_UNDEF;
  fake_device.ppcp.max_conn_int = BTM_BLE_CONN_PARAM_UNDEF;
  fake_device.has_app_pref_conn_params = false;

  // Mock btm_find_dev and btm_find_or_alloc_dev to return our fake device
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress& addr) -> const BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body =
          [&](const RawAddress& addr) -> BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };

  // Mock BTM_IsAclConnectionUp to return true
  EXPECT_CALL(mock_stack_acl_, BTM_IsAclConnectionUp(bd_addr, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));

  // 3. Lock connection parameters for service discovery
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, true);
  ASSERT_TRUE(p_lcb->conn_update_blocked_by_service_discovery);

  // Simulate completion of the aggressive parameter update triggered by locking
  l2cble_process_conn_update_evt(p_lcb->Handle(), HCI_SUCCESS, 8, 0, 500);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);

  // 4. Unlock connection parameters (Service discovery completed!)
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, false);
  ASSERT_FALSE(p_lcb->conn_update_blocked_by_service_discovery);

  // 5. Verify that connection parameters are restored to the initial non-aggressive values
  // since PPCP is undefined, triggering a connection parameter update.
  ASSERT_EQ(p_lcb->min_interval, 24);
  ASSERT_EQ(p_lcb->max_interval, 40);
  ASSERT_EQ(p_lcb->latency, 0);
  ASSERT_EQ(p_lcb->timeout, 500);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_NOT_DEFAULT_PARAM);

  // Clean up mock body, reset flags, and LCB
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body = [](const RawAddress&) { return nullptr; };
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, L2CA_LockBleConnParamsForServiceDiscovery_DefersPpcpWhenProfileLocked) {
  // Enable PPCP fix flag
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);
  set_com_android_bluetooth_flags_l2cap_fixed_channel_ubsan_fix(true);

  // 0. Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  // 1. Allocate a fake LCB for an LE link
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  p_lcb->conn_update_blocked_by_service_discovery = false;

  // Ensure aggressive parameter flag is active
  p_lcb->conn_update_mask = L2C_BLE_NOT_DEFAULT_PARAM | L2C_BLE_AGGRESSIVE_INITIAL_PARAM;

  // 2. Set up a fake BtmDevice containing valid PPCP connection parameters
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = 16;  // 20ms
  fake_device.ppcp.max_conn_int = 32;  // 40ms
  fake_device.ppcp.peripheral_latency = 0;
  fake_device.ppcp.supervision_tout = 500;
  fake_device.has_app_pref_conn_params = false;

  // Mock btm_find_dev and btm_find_or_alloc_dev to return our fake device
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress& addr) -> const BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body =
          [&](const RawAddress& addr) -> BtmDevice* {
    if (addr == bd_addr) {
      return &fake_device;
    }
    return nullptr;
  };

  // Mock BTM_IsAclConnectionUp to return true
  EXPECT_CALL(mock_stack_acl_, BTM_IsAclConnectionUp(bd_addr, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));

  // 3. Lock connection parameters for Audio Profile Connection FIRST!
  L2CA_LockBleConnParamsForProfileConnection(bd_addr, true);
  ASSERT_TRUE(p_lcb->conn_update_blocked_by_profile_connection);

  // 4. Lock and then UNLOCK connection parameters for Service Discovery (Service discovery
  // completes!)
  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, true);
  ASSERT_TRUE(p_lcb->conn_update_blocked_by_service_discovery);

  L2CA_LockBleConnParamsForServiceDiscovery(bd_addr, false);
  ASSERT_FALSE(p_lcb->conn_update_blocked_by_service_discovery);

  // 5. VERIFY: The PPCP parameters MUST NOT be applied OTA yet because the Profile connection
  // is still locked!
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_NOT_DEFAULT_PARAM);

  // BUT VERIFY: The parameters are successfully loaded in memory, and L2C_BLE_NEW_CONN_PARAM is
  // set!
  ASSERT_EQ(p_lcb->min_interval, 16);
  ASSERT_EQ(p_lcb->max_interval, 32);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_NEW_CONN_PARAM);

  // 6. Now, UNLOCK connection parameters for the Profile Connection!
  L2CA_LockBleConnParamsForProfileConnection(bd_addr, false);
  ASSERT_FALSE(p_lcb->conn_update_blocked_by_profile_connection);

  // 7. VERIFY: Now that all locks are released, the PPCP update must have been immediately
  // dispatched OTA!
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_UPDATE_PENDING);
  ASSERT_TRUE(p_lcb->conn_update_mask & L2C_BLE_NOT_DEFAULT_PARAM);
  ASSERT_FALSE(p_lcb->conn_update_mask & L2C_BLE_NEW_CONN_PARAM);

  // Clean up mock body, reset flags, and LCB
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  test::mock::stack_btm_dev::btm_find_or_alloc_dev.body = [](const RawAddress&) { return nullptr; };
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, L2CAP_CMD_CREDIT_BASED_CONN_RES_NullCCB) {
  // Initialize buffers to avoid infinite loop in allocation
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  // Allocate a valid CCB, register it under id=1, but with local_cid = 0x0040
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb, nullptr);
  p_ccb->local_id = 1;

  // Set pending connection parameters for a DIFFERENT local CID (0x0041)
  p_lcb->pending_ecoc_connection_cids[0] = 0x0041;
  p_lcb->pending_ecoc_conn_cnt = 1;

  // Build the L2CAP_CMD_CREDIT_BASED_CONN_RES packet
  // Payload:
  // - mtu: 100 (0x0064)
  // - mps: 100 (0x0064)
  // - initial_credits: 10 (0x000a)
  // - result: 0 (0x0000)
  // - rcid: 0x2000 (0x2000)
  uint8_t packet[] = {
          L2CAP_CMD_CREDIT_BASED_CONN_RES,
          1,  // id
          10,
          0,  // cmd_len
          0x64,
          0x00,  // mtu
          0x64,
          0x00,  // mps
          0x0a,
          0x00,  // initial_credits
          0x00,
          0x00,  // result
          0x00,
          0x20,  // rcid
  };

  // Call the function process_sig_cmd
  l2cble_process_sig_cmd(p_lcb, packet, sizeof(packet));

  // Clean up p_ccb manually to avoid mock SnoopLogger calls
  l2cu_dequeue_ccb(p_ccb);
  p_ccb->p_lcb = nullptr;
  l2cu_release_ccb(p_ccb);

  // Clean up
  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, L2CA_GetLocalLECocConfig) {
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(nullptr, 0);
  ASSERT_NE(p_ccb, nullptr);
  uint16_t test_cid = p_ccb->local_cid;

  // Setup CCB
  p_ccb->local_conn_cfg.mtu = 230;
  p_ccb->local_conn_cfg.mps = 100;
  p_ccb->local_conn_cfg.credits = 10;

  // Test success case
  tL2CAP_LE_CFG_INFO local_cfg;
  ASSERT_TRUE(L2CA_GetLocalLECocConfig(test_cid, &local_cfg));
  EXPECT_EQ(local_cfg.mtu, 230);
  EXPECT_EQ(local_cfg.mps, 100);
  EXPECT_EQ(local_cfg.credits, 10);

  // Test failure case (non-existent CID)
  EXPECT_FALSE(L2CA_GetLocalLECocConfig(test_cid + 1, &local_cfg));

  // Clean up
  l2cu_release_ccb(p_ccb);
}

TEST_F(StackL2capTest, l2cble_incoming_credit_based_conn_req_invalid_params_does_not_leak) {
  // Initialize BLE buffers to avoid infinite loop in stack allocation/checks
  l2c_link_process_ble_num_bufs(1);

  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_ble(_, _))
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  uint16_t le_psm = 0x0099;
  tL2CAP_APPL_INFO cb_info = {
          .pL2CA_ConnectInd_Cb = [](const RawAddress&, uint16_t, uint16_t, uint8_t) {},
          .pL2CA_DisconnectInd_Cb = [](uint16_t, bool) {},
          .pL2CA_DataInd_Cb = [](uint16_t, BT_HDR*) {},
          .pL2CA_CreditBasedConnectInd_Cb = [](const RawAddress&, std::vector<uint16_t>&, uint16_t,
                                               uint16_t, uint8_t) {},
  };
  ASSERT_EQ(L2CA_RegisterLECoc(le_psm, cb_info, BTM_SEC_NONE, {}), le_psm);

  // Payload: PSM=0x0099, MTU=0, MPS=0 (invalid params!), Credits=10, 2 remote CIDs: 0x0040, 0x0041
  uint8_t packet[] = {
          L2CAP_CMD_CREDIT_BASED_CONN_REQ,  // cmd_code (1 byte)
          0x01,                             // id (1 byte)
          0x0c,
          0x00,  // cmd_len = 12 (2 bytes)
          0x99,
          0x00,  // con_info.psm = 0x0099 (2 bytes)
          0x00,
          0x00,  // mtu = 0 (2 - invalid!)
          0x00,
          0x00,  // mps = 0 (2 - invalid!)
          0x0a,
          0x00,  // initial_credits = 10 (2 bytes)
          0x40,
          0x00,  // remote CID 1 = 0x0040 (2 bytes)
          0x41,
          0x00  // remote CID 2 = 0x0041 (2 bytes)
  };

  l2cble_process_sig_cmd(p_lcb, packet, sizeof(packet));

  // Verify that pending_ecoc_conn_cnt is set to 0 (no leak)
  ASSERT_EQ(0, p_lcb->pending_ecoc_conn_cnt);

  // Clean up
  L2CA_DeregisterLECoc(le_psm);
  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, l2c_csm_term_w4_sec_comp_acl_disconnect_on_sec_failure_flag_enabled) {
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(true);

  // Initialize Classic and BLE buffers to prevent hangs in check_send_pkts
  l2c_link_init(kAclBufferCountClassic);
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  uint16_t handle = 0x0123;
  l2cu_set_lcb_handle(*p_lcb, handle);

  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb, nullptr);
  tL2C_RCB rcb = {.psm = BT_PSM_SDP};
  p_ccb->p_rcb = &rcb;
  p_ccb->chnl_state = CST_TERM_W4_SEC_COMP;

  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .Times(testing::AnyNumber())
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });
  EXPECT_CALL(mock_stack_acl_, acl_disconnect_from_handle(handle, HCI_ERR_AUTH_FAILURE, _))
          .Times(1);

  tL2C_CONN_INFO conn_info = {.bd_addr = bd_addr, .hci_status = HCI_ERR_AUTH_FAILURE};
  l2c_csm_execute(p_ccb, L2CEVT_SEC_COMP_NEG, &conn_info);

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, l2c_csm_term_w4_sec_comp_no_acl_disconnect_when_flag_disabled) {
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(false);

  l2c_link_init(kAclBufferCountClassic);
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  uint16_t handle = 0x0123;
  l2cu_set_lcb_handle(*p_lcb, handle);

  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb, nullptr);
  tL2C_RCB rcb = {.psm = BT_PSM_SDP};
  p_ccb->p_rcb = &rcb;
  p_ccb->chnl_state = CST_TERM_W4_SEC_COMP;

  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .Times(testing::AnyNumber())
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });
  EXPECT_CALL(mock_stack_acl_, acl_disconnect_from_handle(_, _, _)).Times(0);

  tL2C_CONN_INFO conn_info = {.bd_addr = bd_addr, .hci_status = HCI_ERR_AUTH_FAILURE};
  l2c_csm_execute(p_ccb, L2CEVT_SEC_COMP_NEG, &conn_info);

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, l2c_csm_term_w4_sec_comp_no_acl_disconnect_when_not_last_channel) {
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(true);

  l2c_link_init(kAclBufferCountClassic);
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  uint16_t handle = 0x0123;
  l2cu_set_lcb_handle(*p_lcb, handle);

  tL2C_CCB* p_ccb1 = l2cu_allocate_ccb(p_lcb, 0);
  tL2C_CCB* p_ccb2 = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb1, nullptr);
  ASSERT_NE(p_ccb2, nullptr);
  tL2C_RCB rcb = {.psm = BT_PSM_SDP};
  p_ccb1->p_rcb = &rcb;
  p_ccb2->p_rcb = &rcb;
  p_ccb1->chnl_state = CST_TERM_W4_SEC_COMP;
  p_ccb2->chnl_state = CST_OPEN;

  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .Times(testing::AnyNumber())
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });
  EXPECT_CALL(mock_stack_acl_, acl_disconnect_from_handle(_, _, _)).Times(0);

  tL2C_CONN_INFO conn_info = {.bd_addr = bd_addr, .hci_status = HCI_ERR_AUTH_FAILURE};
  l2c_csm_execute(p_ccb1, L2CEVT_SEC_COMP_NEG, &conn_info);

  l2cu_release_ccb(p_ccb2);
  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, L2CA_ReconfigCreditBasedConnsReq_SingleChannelMpsReduction_Success) {
  // Initialize BLE buffers to avoid infinite loop in stack allocation/checks
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  tL2C_CCB* p_ccb1 = l2cu_allocate_ccb(p_lcb, 0);
  p_ccb1->local_conn_cfg.mtu = 100;
  p_ccb1->local_conn_cfg.mps = 100;

  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_ble(_, _))
          .WillRepeatedly([](const RawAddress&, BT_HDR* p_buf) {
            osi_free(p_buf);
            return 1;
          });

  tL2CAP_LE_CFG_INFO cfg;
  std::vector<uint16_t> lcids = {p_ccb1->local_cid};
  cfg.mtu = 100;
  cfg.mps = 90;

  EXPECT_TRUE(L2CA_ReconfigCreditBasedConnsReq(bd_addr, lcids, &cfg));

  l2cu_dequeue_ccb(p_ccb1);
  p_ccb1->p_lcb = nullptr;
  l2cu_release_ccb(p_ccb1);

  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, L2CA_ReconfigCreditBasedConnsReq_MultiChMpsReduction_Failure) {
  // Initialize BLE buffers to avoid infinite loop in stack allocation/checks
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  tL2C_CCB* p_ccb1 = l2cu_allocate_ccb(p_lcb, 0);
  tL2C_CCB* p_ccb2 = l2cu_allocate_ccb(p_lcb, 0);
  p_ccb1->local_conn_cfg.mtu = 100;
  p_ccb1->local_conn_cfg.mps = 100;
  p_ccb2->local_conn_cfg.mtu = 100;
  p_ccb2->local_conn_cfg.mps = 100;

  tL2CAP_LE_CFG_INFO cfg;
  std::vector<uint16_t> lcids = {p_ccb1->local_cid, p_ccb2->local_cid};
  cfg.mtu = 100;
  cfg.mps = 90;

  EXPECT_FALSE(L2CA_ReconfigCreditBasedConnsReq(bd_addr, lcids, &cfg));

  l2cu_dequeue_ccb(p_ccb1);
  p_ccb1->p_lcb = nullptr;
  l2cu_release_ccb(p_ccb1);

  l2cu_dequeue_ccb(p_ccb2);
  p_ccb2->p_lcb = nullptr;
  l2cu_release_ccb(p_ccb2);

  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, L2CA_ReconfigCreditBasedConnsReq_MtuReduction_Failure) {
  // Initialize BLE buffers to avoid infinite loop in stack allocation/checks
  l2c_link_process_ble_num_bufs(1);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;

  tL2C_CCB* p_ccb1 = l2cu_allocate_ccb(p_lcb, 0);
  p_ccb1->local_conn_cfg.mtu = 100;
  p_ccb1->local_conn_cfg.mps = 100;

  tL2CAP_LE_CFG_INFO cfg;
  std::vector<uint16_t> lcids = {p_ccb1->local_cid};
  cfg.mtu = 90;
  cfg.mps = 100;

  EXPECT_FALSE(L2CA_ReconfigCreditBasedConnsReq(bd_addr, lcids, &cfg));

  l2cu_dequeue_ccb(p_ccb1);
  p_ccb1->p_lcb = nullptr;
  l2cu_release_ccb(p_ccb1);

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, FlowControlLEImmediate) {
  // Enable the flag
  set_com_android_bluetooth_flags_fix_flow_control_logic_at_l2cap(true);

  // Initialize LE buffer info
  l2c_link_process_ble_num_bufs(kAclBufferCountBle);
  l2cb.controller_le_xmit_window = 10;

  // Allocate LCB
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // Prepare a packet to send
  // Packet size: preamble (8) + payload (100) = 108.
  // With LE packet length (kAclBufferSizeBle = 45), it should be 3 segments.
  uint16_t payload_size = 100;
  uint16_t packet_size = HCI_DATA_PREAMBLE_SIZE + payload_size;
  BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + packet_size);
  p_buf->len = packet_size;
  p_buf->offset = 0;

  // Expect acl_send_data_packet_ble to be called and return 3 (segments)
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_ble(bd_addr, p_buf))
          .WillOnce([](const RawAddress&, BT_HDR* p) {
            osi_free(p);
            return 3;  // Return 3 segments
          });

  // Record initial states
  uint16_t initial_xmit_window = l2cb.controller_le_xmit_window;
  uint16_t initial_sent_not_acked = p_lcb->sent_not_acked;

  // Trigger send
  l2c_link_check_send_pkts(p_lcb, 0, p_buf);

  // Verify states
  // - xmit window should be decremented immediately by 3
  EXPECT_EQ(l2cb.controller_le_xmit_window, initial_xmit_window - 3);
  // - sent_not_acked should increase by 3
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked + 3);

  // Trigger completion (credit arrival)
  l2c_packets_completed(acl_connection_handle, 3);

  // Verify window incremented back and sent_not_acked decremented
  EXPECT_EQ(l2cb.controller_le_xmit_window, initial_xmit_window);
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked);

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, FlowControlClassicImmediate) {
  // Enable the flag
  set_com_android_bluetooth_flags_fix_flow_control_logic_at_l2cap(true);

  // Initialize L2CAP link
  l2c_link_init(kAclBufferCountClassic);
  l2cb.controller_xmit_window = 10;

  // Mock GetAclPacketLength to return a specific size, e.g., 100
  ON_CALL(*bluetooth::hci::testing::mock_controller_, GetAclPacketLength)
          .WillByDefault(Return(100));

  // Allocate LCB
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // Prepare a packet to send
  // Packet size: preamble (8) + payload (250) = 258.
  // With ACL packet length 100, it should be 3 segments.
  uint16_t payload_size = 250;
  uint16_t packet_size = HCI_DATA_PREAMBLE_SIZE + payload_size;
  BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + packet_size);
  p_buf->len = packet_size;
  p_buf->offset = 0;

  // Expect acl_send_data_packet_br_edr to be called and return 3 (segments)
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(bd_addr, p_buf))
          .WillOnce([](const RawAddress&, BT_HDR* p) {
            osi_free(p);
            return 3;  // Return 3 segments
          });

  // Record initial states
  uint16_t initial_xmit_window = l2cb.controller_xmit_window;
  uint16_t initial_sent_not_acked = p_lcb->sent_not_acked;

  // Trigger send
  l2c_link_check_send_pkts(p_lcb, 0, p_buf);

  // Verify states
  // - xmit window should be decremented immediately by 3
  EXPECT_EQ(l2cb.controller_xmit_window, initial_xmit_window - 3);
  // - sent_not_acked should increase by 3
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked + 3);

  // Trigger completion (credit arrival)
  l2c_packets_completed(acl_connection_handle, 3);

  // Verify window incremented back and sent_not_acked decremented
  EXPECT_EQ(l2cb.controller_xmit_window, initial_xmit_window);
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked);

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, FlowControlClassicImmediateClampedWindow) {
  // Enable the flag
  set_com_android_bluetooth_flags_fix_flow_control_logic_at_l2cap(true);

  // Initialize L2CAP link
  l2c_link_init(kAclBufferCountClassic);
  // Set a small transmit window
  l2cb.controller_xmit_window = 1;

  // Mock GetAclPacketLength to return a specific size, e.g., 100
  ON_CALL(*bluetooth::hci::testing::mock_controller_, GetAclPacketLength)
          .WillByDefault(Return(100));

  // Allocate LCB
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // Prepare a packet to send
  // Packet size: preamble (8) + payload (250) = 258.
  // With ACL packet length 100, it should be 3 segments.
  uint16_t payload_size = 250;
  uint16_t packet_size = HCI_DATA_PREAMBLE_SIZE + payload_size;
  BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + packet_size);
  p_buf->len = packet_size;
  p_buf->offset = 0;

  // Expect acl_send_data_packet_br_edr to be called and return 3 (segments)
  // This is more than the current controller_xmit_window (1).
  const int segments_sent = 3;
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(bd_addr, p_buf))
          .WillOnce([](const RawAddress&, BT_HDR* p) {
            osi_free(p);
            return 3;  // Return 3 segments
          });

  // Record initial states
  int initial_xmit_window = l2cb.controller_xmit_window;    // 1
  uint16_t initial_sent_not_acked = p_lcb->sent_not_acked;  // 0

  // Trigger send
  l2c_link_check_send_pkts(p_lcb, 0, p_buf);

  // Verify states after sending:
  // - xmit window can take negative values (1 - 3 = -2)
  EXPECT_EQ(l2cb.controller_xmit_window, -2);
  // - sent_not_acked should increase by the actual number of segments sent (3).
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked + segments_sent);  // 3

  // Trigger completion (credit arrival) for 1 segment.
  l2c_packets_completed(acl_connection_handle, 1);
  // Verify states:
  // - xmit window increases from -2 to -1.
  EXPECT_EQ(l2cb.controller_xmit_window, -1);
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked + segments_sent - 1);  // 2

  // Trigger completion for the remaining 2 segments.
  l2c_packets_completed(acl_connection_handle, 2);
  // Verify states:
  // - xmit window becomes 1 (-1 + 2 = 1).
  EXPECT_EQ(l2cb.controller_xmit_window, 1);
  EXPECT_EQ(p_lcb->sent_not_acked, initial_sent_not_acked);  // 0

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(StackL2capTest, signaling_channel_invalid_cmd_len) {
  set_com_android_bluetooth_flags_l2cap_strict_signaling_length_check(true);
  l2c_link_init(kAclBufferCountClassic);

  // Setup LCB
  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // We expect NO ACL packets to be sent because invalid commands should be silently discarded.
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _)).Times(0);

  // 1. L2CAP_CMD_CONN_REQ: expected len 4, send 5
  {
    uint8_t packet[] = {
            0x23,
            0x01,  // handle
            0x0d,
            0x00,  // HCI length (13)
            0x09,
            0x00,  // L2CAP length (9)
            0x01,
            0x00,  // L2CAP_SIGNALLING_CID (1)
            L2CAP_CMD_CONN_REQ,
            1,  // ID
            0x05,
            0x00,  // Command length (5 - INVALID)
            0x01,
            0x00,  // BT_PSM_SDP (1)
            0x40,
            0x00,  // SCID (0x0040)
            0x00,  // Extra byte
    };
    BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + sizeof(packet));
    p_buf->len = sizeof(packet);
    p_buf->offset = 0;
    std::copy(packet, packet + sizeof(packet), reinterpret_cast<uint8_t*>(p_buf + 1));
    l2c_rcv_acl_data(p_buf);
  }

  // 2. L2CAP_CMD_CONN_RSP: expected len 8, send 9
  {
    uint8_t packet[] = {
            0x23,
            0x01,  // handle
            0x11,
            0x00,  // HCI length (17)
            0x0d,
            0x00,  // L2CAP length (13)
            0x01,
            0x00,  // L2CAP_SIGNALLING_CID (1)
            L2CAP_CMD_CONN_RSP,
            2,  // ID
            0x09,
            0x00,  // Command length (9 - INVALID)
            0x40,
            0x00,  // RCID
            0x40,
            0x00,  // LCID
            0x00,
            0x00,  // Result
            0x00,
            0x00,  // Status (2 bytes)
            0x00,  // Extra byte
    };
    BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + sizeof(packet));
    p_buf->len = sizeof(packet);
    p_buf->offset = 0;
    std::copy(packet, packet + sizeof(packet), reinterpret_cast<uint8_t*>(p_buf + 1));
    l2c_rcv_acl_data(p_buf);
  }

  // 3. L2CAP_CMD_DISC_REQ: expected len 4, send 5
  {
    uint8_t packet[] = {
            0x23,
            0x01,  // handle
            0x0d,
            0x00,  // HCI length (13)
            0x09,
            0x00,  // L2CAP length (9)
            0x01,
            0x00,  // L2CAP_SIGNALLING_CID (1)
            L2CAP_CMD_DISC_REQ,
            3,  // ID
            0x05,
            0x00,  // Command length (5 - INVALID)
            0x40,
            0x00,  // LCID
            0x40,
            0x00,  // RCID
            0x00,  // Extra byte
    };
    BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + sizeof(packet));
    p_buf->len = sizeof(packet);
    p_buf->offset = 0;
    std::copy(packet, packet + sizeof(packet), reinterpret_cast<uint8_t*>(p_buf + 1));
    l2c_rcv_acl_data(p_buf);
  }

  // 4. L2CAP_CMD_DISC_RSP: expected len 4, send 5
  {
    uint8_t packet[] = {
            0x23,
            0x01,  // handle
            0x0d,
            0x00,  // HCI length (13)
            0x09,
            0x00,  // L2CAP length (9)
            0x01,
            0x00,  // L2CAP_SIGNALLING_CID (1)
            L2CAP_CMD_DISC_RSP,
            4,  // ID
            0x05,
            0x00,  // Command length (5 - INVALID)
            0x40,
            0x00,  // RCID
            0x40,
            0x00,  // LCID
            0x00,  // Extra byte
    };
    BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + sizeof(packet));
    p_buf->len = sizeof(packet);
    p_buf->offset = 0;
    std::copy(packet, packet + sizeof(packet), reinterpret_cast<uint8_t*>(p_buf + 1));
    l2c_rcv_acl_data(p_buf);
  }

  // 5. L2CAP_CMD_INFO_REQ: expected len 2, send 3
  {
    uint8_t packet[] = {
            0x23,
            0x01,  // handle
            0x0b,
            0x00,  // HCI length (11)
            0x07,
            0x00,  // L2CAP length (7)
            0x01,
            0x00,  // L2CAP_SIGNALLING_CID (1)
            L2CAP_CMD_INFO_REQ,
            5,  // ID
            0x03,
            0x00,  // Command length (3 - INVALID)
            0x02,
            0x00,  // Info type (0x0002)
            0x00,  // Extra byte
    };
    BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + sizeof(packet));
    p_buf->len = sizeof(packet);
    p_buf->offset = 0;
    std::copy(packet, packet + sizeof(packet), reinterpret_cast<uint8_t*>(p_buf + 1));
    l2c_rcv_acl_data(p_buf);
  }

  l2cu_release_lcb(p_lcb);
  com_android_bluetooth_flags_reset_flags();
}

struct QuotaAllocationTestParams {
  uint16_t num_high_pri;
  uint16_t num_low_pri;
  uint16_t num_acl_bufs;
  uint16_t expected_high_quota;
  uint16_t expected_low_quota;
  uint16_t expected_round_robin_quota;
};

class L2capBrEdrQuotaAllocation : public StackL2capTest,
                                  public ::testing::WithParamInterface<QuotaAllocationTestParams> {
};

class L2capLeQuotaAllocation : public StackL2capTest,
                               public ::testing::WithParamInterface<QuotaAllocationTestParams> {};

TEST_P(L2capBrEdrQuotaAllocation, Allocate) {
  auto params = GetParam();

  l2cb.controller_xmit_window = params.num_acl_bufs;
  l2cb.num_lm_acl_bufs = params.num_acl_bufs;

  for (int i = 0; i < params.num_high_pri; i++) {
    configure_lcb(BT_TRANSPORT_BR_EDR, L2CAP_PRIORITY_HIGH);
  }
  for (int i = 0; i < params.num_low_pri; i++) {
    configure_lcb(BT_TRANSPORT_BR_EDR, L2CAP_PRIORITY_NORMAL);
  }

  l2c_link_adjust_allocation();

  for (auto lcb : configured_lcbs_) {
    if (lcb->acl_priority == L2CAP_PRIORITY_HIGH) {
      EXPECT_EQ(lcb->link_xmit_quota, params.expected_high_quota);
    } else {
      EXPECT_EQ(lcb->link_xmit_quota, params.expected_low_quota);
    }
  }
  EXPECT_EQ(l2cb.round_robin_quota, params.expected_round_robin_quota);
}

INSTANTIATE_TEST_SUITE_P(
        QuotaAllocation, L2capBrEdrQuotaAllocation,
        ::testing::Values(
                // Degraded: When more high priority links are open than available ACL data buffers
                // in the controller, verify that we fall back to aggregating high priority requests
                // evenly into the standard round-robin pool.
                QuotaAllocationTestParams{
                        .num_high_pri = 3,
                        .num_low_pri = 1,
                        .num_acl_bufs = 2,
                        .expected_high_quota = 0,
                        .expected_low_quota = 0,
                        .expected_round_robin_quota = 2,
                },
                // ConstrainedFairShare: When sufficient controller buffers exist to hand out
                // quotas, but they fall short of satisfying the L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A max
                // boundary limit, verify that the round-robin pool reserves at least 1 default
                // buffer.
                QuotaAllocationTestParams{
                        .num_high_pri = 1,
                        .num_low_pri = 1,
                        .num_acl_bufs = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A - 1,
                        .expected_high_quota = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A - 2,
                        .expected_low_quota = 1,
                        .expected_round_robin_quota = 0,
                },
                // BoundLimit: If the controller provides abundant buffers, verify that high
                // priority links are capped at L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A.
                QuotaAllocationTestParams{
                        .num_high_pri = 1,
                        .num_low_pri = 1,
                        .num_acl_bufs = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A +
                                        L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A,
                        .expected_high_quota = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A,
                        .expected_low_quota = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A,
                        .expected_round_robin_quota = 0,
                }));

TEST_P(L2capLeQuotaAllocation, Allocate) {
  auto params = GetParam();

  l2cb.controller_le_xmit_window = params.num_acl_bufs;
  l2cb.num_lm_ble_bufs = params.num_acl_bufs;

  for (int i = 0; i < params.num_high_pri; i++) {
    configure_lcb(BT_TRANSPORT_LE, L2CAP_PRIORITY_HIGH);
  }
  for (int i = 0; i < params.num_low_pri; i++) {
    configure_lcb(BT_TRANSPORT_LE, L2CAP_PRIORITY_NORMAL);
  }

  l2c_ble_link_adjust_allocation();

  for (auto lcb : configured_lcbs_) {
    if (lcb->acl_priority == L2CAP_PRIORITY_HIGH) {
      EXPECT_EQ(lcb->link_xmit_quota, params.expected_high_quota);
    } else {
      EXPECT_EQ(lcb->link_xmit_quota, params.expected_low_quota);
    }
  }
  EXPECT_EQ(l2cb.ble_round_robin_quota, params.expected_round_robin_quota);
}

INSTANTIATE_TEST_SUITE_P(QuotaAllocation, L2capLeQuotaAllocation,
                         ::testing::Values(
                                 // Degraded
                                 QuotaAllocationTestParams{
                                         .num_high_pri = 3,
                                         .num_low_pri = 1,
                                         .num_acl_bufs = 2,
                                         .expected_high_quota = 0,
                                         .expected_low_quota = 0,
                                         .expected_round_robin_quota = 2,
                                 },
                                 // ConstrainedFairShare
                                 QuotaAllocationTestParams{
                                         .num_high_pri = 1,
                                         .num_low_pri = 1,
                                         .num_acl_bufs = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A - 1,
                                         .expected_high_quota = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A - 2,
                                         .expected_low_quota = 1,
                                         .expected_round_robin_quota = 0,
                                 },
                                 // BoundLimit
                                 QuotaAllocationTestParams{
                                         .num_high_pri = 1,
                                         .num_low_pri = 1,
                                         .num_acl_bufs = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A +
                                                         L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A,
                                         .expected_high_quota = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A,
                                         .expected_low_quota = L2CAP_HIGH_PRI_MIN_XMIT_QUOTA_A,
                                         .expected_round_robin_quota = 0,
                                 }));

TEST_F(StackL2capTest, TestL2cTimeout_LePending) {
  // Verifies that when a channel in CST_TERM_W4_SEC_COMP receives L2CEVT_TIMEOUT
  // and has pending LE security, it correctly avoids disconnecting ACL.
  l2cb.num_lm_ble_bufs = 10;
  l2cb.controller_le_xmit_window = 10;

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  p_ccb->chnl_state = CST_TERM_W4_SEC_COMP;
  tL2C_RCB rcb{};
  p_ccb->p_rcb = &rcb;
  p_ccb->remote_id = 0x42;

  MockSecurityClientInterface sec_client;
  set_security_client_interface(sec_client);
  EXPECT_CALL(sec_client, BTM_SecIsLeSecurityPending(testing::_))
          .WillRepeatedly(testing::Invoke([](auto /*bd*/) { return true; }));

  // Capture and free the packet buffer to avoid memory leak.
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_ble(testing::_, testing::_))
          .WillOnce(testing::Invoke([](const RawAddress&, BT_HDR* p_buf) -> size_t {
            osi_free(p_buf);
            return 0;
          }));

  // ACL is explicitly NOT disconnected in this branch
  EXPECT_CALL(mock_stack_acl_, acl_disconnect_from_handle(testing::_, testing::_, testing::_))
          .Times(0);

  int abort_count = 0;
  test::mock::stack_btm_sec::btm_sec_abort_access_req.body =
          [&abort_count](const RawAddress& /* bd_addr */) { abort_count++; };

  l2c_csm_execute(p_ccb, L2CEVT_TIMEOUT, nullptr);

  EXPECT_FALSE(p_ccb->in_use);
  EXPECT_EQ(abort_count, 0);
  test::mock::stack_btm_sec::btm_sec_abort_access_req.body = [](const RawAddress& /* bd_addr */) {};

  reset_mock_security_client_interface();
  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, TestL2cTimeout_LeNoPending) {
  // Verifies that when a channel in CST_TERM_W4_SEC_COMP receives L2CEVT_TIMEOUT
  // but does not have pending LE security, it disconnects normally.
  l2cb.num_lm_ble_bufs = 10;
  l2cb.controller_le_xmit_window = 10;

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_LE);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  l2cu_set_lcb_handle(*p_lcb, 0x1234);
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  p_ccb->chnl_state = CST_TERM_W4_SEC_COMP;
  tL2C_RCB rcb{};
  p_ccb->p_rcb = &rcb;
  p_ccb->remote_id = 0x42;

  MockSecurityClientInterface sec_client;
  set_security_client_interface(sec_client);
  EXPECT_CALL(sec_client, BTM_SecIsLeSecurityPending(testing::_))
          .WillRepeatedly(testing::Invoke([](auto /*bd*/) { return false; }));

  // Should disconnect ACL directly without sending an active rejection response
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_ble(testing::_, testing::_)).Times(0);
  EXPECT_CALL(mock_stack_acl_, acl_disconnect_from_handle(testing::_, testing::_, testing::_))
          .WillOnce(testing::Invoke([](uint16_t, uint8_t, std::string) {}));

  int abort_count = 0;
  test::mock::stack_btm_sec::btm_sec_abort_access_req.body =
          [&abort_count](const RawAddress& /* bd_addr */) { abort_count++; };

  l2c_csm_execute(p_ccb, L2CEVT_TIMEOUT, nullptr);

  EXPECT_FALSE(p_ccb->in_use);
  EXPECT_EQ(abort_count, 0);
  test::mock::stack_btm_sec::btm_sec_abort_access_req.body = [](const RawAddress& /* bd_addr */) {};

  reset_mock_security_client_interface();
  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, TestL2cTimeout_Classic) {
  // Verifies that a Classic (BR/EDR) timeout prevents ACL disconnect, sends SECURITY_BLOCK,
  // releases the CCB and accurately aborts BTM security.
  l2cb.num_lm_acl_bufs = 10;
  l2cb.controller_xmit_window = 10;

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  p_lcb->link_state = LST_CONNECTED;
  p_lcb->in_use = true;
  l2cu_set_lcb_handle(*p_lcb, 0x1234);
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  p_ccb->chnl_state = CST_TERM_W4_SEC_COMP;
  tL2C_RCB rcb{};
  p_ccb->p_rcb = &rcb;
  p_ccb->remote_id = 0x42;

  // L2CAP sends a response packet (SECURITY_BLOCK) on Classic timeout
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(testing::_, testing::_))
          .WillOnce(testing::Invoke([](const RawAddress&, BT_HDR* p_buf) -> size_t {
            osi_free(p_buf);
            return 0;
          }));
  // ACL is explicitly NOT disconnected in this branch
  EXPECT_CALL(mock_stack_acl_, acl_disconnect_from_handle(testing::_, testing::_, testing::_))
          .Times(0);

  int abort_count = 0;
  test::mock::stack_btm_sec::btm_sec_abort_access_req.body =
          [&abort_count](const RawAddress& /* bd_addr */) { abort_count++; };

  l2c_csm_execute(p_ccb, L2CEVT_TIMEOUT, nullptr);

  EXPECT_FALSE(p_lcb->with_active_local_clients);
  EXPECT_FALSE(p_ccb->in_use);
  EXPECT_EQ(abort_count, 1);  // Should abort BTM access request exactly once on Classic

  test::mock::stack_btm_sec::btm_sec_abort_access_req.body = [](const RawAddress& /* bd_addr */) {};

  l2cu_release_lcb(p_lcb);
}

TEST_F(StackL2capTest, AttConnReq_LocalOutgoingPending_RejectsWithNoResources) {
  set_com_android_bluetooth_flags_l2cap_br_edr_collision_mitigation(true);

  ASSERT_EQ(RegisterAttServer(), BT_PSM_ATT);
  l2c_link_init(kAclBufferCountClassic);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // In-flight local outgoing connection request in CST_W4_L2CAP_CONNECT_RSP state
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb, nullptr);
  p_ccb->in_use = true;
  p_ccb->connection_initiator = L2CAP_INITIATOR_LOCAL;
  p_ccb->chnl_state = CST_W4_L2CAP_CONNECT_RSP;
  p_ccb->p_rcb = l2cu_find_rcb_by_psm(BT_PSM_ATT);

  bool conn_rsp_verified = false;
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .WillOnce([&conn_rsp_verified](const RawAddress&, BT_HDR* p_buf) {
            uint8_t* p = reinterpret_cast<uint8_t*>(p_buf + 1) + p_buf->offset;
            p += 8;  // Skip HCI and L2CAP signalling headers
            uint8_t cmd_code = *p++;
            EXPECT_EQ(cmd_code, L2CAP_CMD_CONN_RSP);
            p += 7;  // Skip ID(1), Len(2), LCID(2), RCID(2)
            uint16_t result;
            STREAM_TO_UINT16(result, p);
            EXPECT_EQ(static_cast<tL2CAP_CONN>(result), tL2CAP_CONN::NO_RESOURCES);
            conn_rsp_verified = true;
            osi_free(p_buf);
            return 1;
          });

  l2c_rcv_acl_data(BuildAttConnReqPacket(acl_connection_handle, 0x01, 0x0040));
  EXPECT_TRUE(conn_rsp_verified);

  CleanupLcbAndCcbs(p_lcb);
  L2CA_Deregister(BT_PSM_ATT);
}

TEST_F(StackL2capTest, AttConnReq_LocalOutgoingSecCompPending_RejectsWithNoResources) {
  set_com_android_bluetooth_flags_l2cap_br_edr_collision_mitigation(true);

  ASSERT_EQ(RegisterAttServer(), BT_PSM_ATT);
  l2c_link_init(kAclBufferCountClassic);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // In-flight local outgoing connection request in CST_ORIG_W4_SEC_COMP state
  tL2C_CCB* p_ccb = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb, nullptr);
  p_ccb->in_use = true;
  p_ccb->connection_initiator = L2CAP_INITIATOR_LOCAL;
  p_ccb->chnl_state = CST_ORIG_W4_SEC_COMP;
  p_ccb->p_rcb = l2cu_find_rcb_by_psm(BT_PSM_ATT);

  bool conn_rsp_verified = false;
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .WillOnce([&conn_rsp_verified](const RawAddress&, BT_HDR* p_buf) {
            uint8_t* p = reinterpret_cast<uint8_t*>(p_buf + 1) + p_buf->offset;
            p += 8;  // Skip HCI and L2CAP signalling headers
            uint8_t cmd_code = *p++;
            EXPECT_EQ(cmd_code, L2CAP_CMD_CONN_RSP);
            p += 7;  // Skip ID(1), Len(2), LCID(2), RCID(2)
            uint16_t result;
            STREAM_TO_UINT16(result, p);
            EXPECT_EQ(static_cast<tL2CAP_CONN>(result), tL2CAP_CONN::NO_RESOURCES);
            conn_rsp_verified = true;
            osi_free(p_buf);
            return 1;
          });

  l2c_rcv_acl_data(BuildAttConnReqPacket(acl_connection_handle, 0x01, 0x0040));
  EXPECT_TRUE(conn_rsp_verified);

  CleanupLcbAndCcbs(p_lcb);
  L2CA_Deregister(BT_PSM_ATT);
}

TEST_F(StackL2capTest, AttConnReq_NoLocalOutgoingPending_AcceptsConnection) {
  set_com_android_bluetooth_flags_l2cap_br_edr_collision_mitigation(true);

  ASSERT_EQ(RegisterAttServer(), BT_PSM_ATT);
  l2c_link_init(kAclBufferCountClassic);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  bool conn_rsp_verified = false;
  bool config_req_verified = false;
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .Times(2)
          .WillRepeatedly(
                  [&conn_rsp_verified, &config_req_verified](const RawAddress&, BT_HDR* p_buf) {
                    uint8_t* p = reinterpret_cast<uint8_t*>(p_buf + 1) + p_buf->offset;
                    p += 8;  // Skip HCI and L2CAP signalling headers
                    uint8_t cmd_code = *p++;
                    if (cmd_code == L2CAP_CMD_CONN_RSP) {
                      p += 7;  // Skip ID(1), Len(2), LCID(2), RCID(2)
                      uint16_t result;
                      STREAM_TO_UINT16(result, p);
                      EXPECT_EQ(static_cast<tL2CAP_CONN>(result), tL2CAP_CONN::OK);
                      conn_rsp_verified = true;
                    } else if (cmd_code == L2CAP_CMD_CONFIG_REQ) {
                      config_req_verified = true;
                    }
                    osi_free(p_buf);
                    return 1;
                  });

  l2c_rcv_acl_data(BuildAttConnReqPacket(acl_connection_handle, 0x01, 0x0040));
  EXPECT_TRUE(conn_rsp_verified);
  EXPECT_TRUE(config_req_verified);

  CleanupLcbAndCcbs(p_lcb);
  L2CA_Deregister(BT_PSM_ATT);
}

TEST_F(StackL2capTest, AttConnReq_FlagDisabledWithLocalOutgoingPending_AcceptsConnection) {
  set_com_android_bluetooth_flags_l2cap_br_edr_collision_mitigation(false);

  ASSERT_EQ(RegisterAttServer(), BT_PSM_ATT);
  l2c_link_init(kAclBufferCountClassic);

  RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  uint16_t acl_connection_handle = 0x0123;
  tL2C_LCB* p_lcb = l2cu_allocate_lcb(bd_addr, false, BT_TRANSPORT_BR_EDR);
  ASSERT_NE(p_lcb, nullptr);
  l2cu_set_lcb_handle(*p_lcb, acl_connection_handle);
  p_lcb->link_state = LST_CONNECTED;

  // In-flight local outgoing connection request in CST_W4_L2CAP_CONNECT_RSP state
  tL2C_CCB* p_ccb_local = l2cu_allocate_ccb(p_lcb, 0);
  ASSERT_NE(p_ccb_local, nullptr);
  p_ccb_local->in_use = true;
  p_ccb_local->connection_initiator = L2CAP_INITIATOR_LOCAL;
  p_ccb_local->chnl_state = CST_W4_L2CAP_CONNECT_RSP;
  p_ccb_local->p_rcb = l2cu_find_rcb_by_psm(BT_PSM_ATT);

  bool conn_rsp_verified = false;
  bool config_req_verified = false;
  EXPECT_CALL(mock_stack_acl_, acl_send_data_packet_br_edr(_, _))
          .Times(2)
          .WillRepeatedly(
                  [&conn_rsp_verified, &config_req_verified](const RawAddress&, BT_HDR* p_buf) {
                    uint8_t* p = reinterpret_cast<uint8_t*>(p_buf + 1) + p_buf->offset;
                    p += 8;  // Skip HCI and L2CAP signalling headers
                    uint8_t cmd_code = *p++;
                    if (cmd_code == L2CAP_CMD_CONN_RSP) {
                      p += 7;  // Skip ID(1), Len(2), LCID(2), RCID(2)
                      uint16_t result;
                      STREAM_TO_UINT16(result, p);
                      EXPECT_EQ(static_cast<tL2CAP_CONN>(result), tL2CAP_CONN::OK);
                      conn_rsp_verified = true;
                    } else if (cmd_code == L2CAP_CMD_CONFIG_REQ) {
                      config_req_verified = true;
                    }
                    osi_free(p_buf);
                    return 1;
                  });

  l2c_rcv_acl_data(BuildAttConnReqPacket(acl_connection_handle, 0x01, 0x0040));
  EXPECT_TRUE(conn_rsp_verified);
  EXPECT_TRUE(config_req_verified);

  CleanupLcbAndCcbs(p_lcb);
  L2CA_Deregister(BT_PSM_ATT);
}
