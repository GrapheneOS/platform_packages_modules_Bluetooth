/*
 * Copyright 2024 The Android Open Source Project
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
#include <bluetooth/log.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include <algorithm>
#include <functional>

#include "osi/fake/fake_osi.h"
#include "osi/include/allocator.h"
#include "stack/avct/avct_defs.h"
#include "stack/include/avct_api.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/bt_types.h"
#include "stack/mock/mock_stack_l2cap_interface.h"
#include "stack/mock/mock_stack_l2cap_utils.h"

using namespace bluetooth;

using ::testing::_;
using ::testing::Args;
using ::testing::DoAll;
using ::testing::SaveArg;

class StackAvctpTest;

namespace {
constexpr uint16_t kRemoteCid = 0x0123;
constexpr uint16_t kRemoteBrowseCid = 0x0456;
constexpr uint16_t kControlCid = 0x1234;
constexpr uint16_t kBrowseCid = 0x5678;
const RawAddress kRawAddress = RawAddress::FromString("11:22:33:44:55:66").value();
constexpr uint16_t kProfileId = 0x2468;
StackAvctpTest* g_active_test = nullptr;

}  // namespace

class MockAvctCallbacks {
public:
  virtual ~MockAvctCallbacks() = default;
  MOCK_METHOD(void, ControlCallback,
              (uint8_t handle, tAVCT_EVENT event, AvctResult result, const RawAddress* peer_addr));
  MOCK_METHOD(void, MessageCallback, (uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt));
  MOCK_METHOD(void, MessageBrowseCallback,
              (uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt));
};

static MockAvctCallbacks* g_mock_callbacks = nullptr;

static void static_control_callback(uint8_t handle, tAVCT_EVENT event, AvctResult result,
                                    const RawAddress* peer_addr) {
  if (g_mock_callbacks) {
    g_mock_callbacks->ControlCallback(handle, event, result, peer_addr);
  }
}

static void static_message_callback(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
  if (g_mock_callbacks) {
    g_mock_callbacks->MessageCallback(handle, label, cr, p_pkt);
  }
  osi_free(p_pkt);
}

static void static_message_browse_callback(uint8_t handle, uint8_t label, uint8_t cr,
                                           BT_HDR* p_pkt) {
  if (g_mock_callbacks) {
    g_mock_callbacks->MessageBrowseCallback(handle, label, cr, p_pkt);
  }
  osi_free(p_pkt);
}

class StackAvctpWithMocksTest : public ::testing::Test {
protected:
  void SetUp() override {
    fake_osi_ = std::make_unique<::test::fake::FakeOsi>();
    bluetooth::testing::stack::l2cap::set_interface(&mock_stack_l2cap_interface_);
    l2c_lcb_ = {};
    l2c_lcb_.peer_ext_fea |= L2CAP_EXTFEA_ENH_RETRANS;
    test::mock::stack_l2cap_utils::l2cu_find_lcb_by_bd_addr.body =
            [this](const RawAddress& /*bd_addr*/, tBT_TRANSPORT /* transport */) {
              return &l2c_lcb_;
            };
  }

  void TearDown() override {
    bluetooth::testing::stack::l2cap::set_interface(nullptr);
    test::mock::stack_l2cap_utils::l2cu_find_lcb_by_bd_addr.body = {};
  }

  bluetooth::testing::stack::l2cap::Mock mock_stack_l2cap_interface_;
  std::unique_ptr<test::fake::FakeOsi> fake_osi_;
  tL2C_LCB l2c_lcb_;
};

class StackAvctpTest : public StackAvctpWithMocksTest {
public:
  virtual void OnCtrlCback(uint8_t handle, tAVCT_EVENT event, AvctResult result,
                           const RawAddress* peer_addr) {
    if (ctrl_cback_) {
      ctrl_cback_(handle, event, result, peer_addr);
    }
  }
  virtual void OnMsgCback(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
    if (msg_cback_) {
      msg_cback_(handle, label, cr, p_pkt);
    }
  }
  virtual void OnMsgBrowseCback(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
    if (msg_browse_cback_) {
      msg_browse_cback_(handle, label, cr, p_pkt);
    }
  }

  std::function<void(uint8_t, tAVCT_EVENT, AvctResult, const RawAddress*)> ctrl_cback_ = nullptr;
  std::function<void(uint8_t, uint8_t, uint8_t, BT_HDR*)> msg_cback_ = nullptr;
  std::function<void(uint8_t, uint8_t, uint8_t, BT_HDR*)> msg_browse_cback_ = nullptr;

protected:
  void SetUp() override {
    g_active_test = this;
    StackAvctpWithMocksTest::SetUp();
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_RegisterWithSecurity(_, _, _, _, _, _, _))
            .WillRepeatedly([this](uint16_t psm, const tL2CAP_APPL_INFO& cb, bool /* c */,
                                   tL2CAP_ERTM_INFO* /*d*/, uint16_t /* e */, uint16_t /* f */,
                                   uint16_t /* g */) {
              this->callback_map_.insert(std::make_tuple(psm, cb));
              return psm;
            });
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_DisconnectReq(_)).WillRepeatedly([]() {
      return true;
    });
    AVCT_Register();
    // Make sure we have a callback for both PSMs
    ASSERT_EQ(2U, callback_map_.size());
  }

  void TearDown() override {
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_Deregister(BT_PSM_AVCTP));
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_Deregister(BT_PSM_AVCTP_BROWSE));
    AVCT_Deregister();
    StackAvctpWithMocksTest::TearDown();
    ctrl_cback_ = nullptr;
    msg_cback_ = nullptr;
    msg_browse_cback_ = nullptr;
    g_active_test = nullptr;
  }

  std::map<uint16_t, tL2CAP_APPL_INFO> callback_map_;
  int fd_{STDOUT_FILENO};

  tAVCT_CC cc;
  uint8_t handle_;
};

class StackAvctpInitiatorTest : public StackAvctpTest {
protected:
  void SetUp() override {
    StackAvctpTest::SetUp();
    EXPECT_CALL(mock_stack_l2cap_interface_,
                L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP, kRawAddress,
                                            BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
            .WillOnce(::testing::Return(kControlCid));
    cc = {
            .p_ctrl_cback =
                    [](uint8_t handle, tAVCT_EVENT event, AvctResult result,
                       const RawAddress* peer_addr) {
                      if (g_active_test) {
                        g_active_test->OnCtrlCback(handle, event, result, peer_addr);
                      }
                    },
            .p_msg_control_cback =
                    [](uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
                      if (g_active_test) {
                        g_active_test->OnMsgCback(handle, label, cr, p_pkt);
                      }
                    },
            .p_msg_browse_cback =
                    [](uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
                      if (g_active_test) {
                        g_active_test->OnMsgBrowseCback(handle, label, cr, p_pkt);
                      }
                    },
            .profile_id = kProfileId,
            .role = AVCT_ROLE_INITIATOR,
            .is_controller = false,
            .is_target = true,
    };
    // Open Control channel
    ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, cc, &handle_));

    tL2CAP_CFG_INFO l2cap_cfg{};
    callback_map_[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kControlCid, tL2CAP_CONN::OK);
    EXPECT_CALL(mock_stack_l2cap_interface_,
                L2CA_SetTxPriority(kControlCid, L2CAP_CHNL_PRIORITY_HIGH))
            .WillOnce(::testing::Return(true));
    callback_map_[BT_PSM_AVCTP].pL2CA_ConfigCfm_Cb(kControlCid, 0, &l2cap_cfg);
  }

  void TearDown() override {
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_DisconnectReq(kControlCid))
            .WillOnce(::testing::Return(true));
    ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle_));
    StackAvctpTest::TearDown();
  }
};

class StackAvctpInitiatorBrowseTest : public StackAvctpInitiatorTest {
protected:
  void SetUp() override {
    StackAvctpInitiatorTest::SetUp();
    EXPECT_CALL(mock_stack_l2cap_interface_,
                L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP_BROWSE, kRawAddress,
                                            BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
            .WillOnce(::testing::Return(kBrowseCid));
    ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateBrowse(handle_, AVCT_ROLE_INITIATOR));
    tL2CAP_CFG_INFO l2cap_cfg{};
    callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConnectCfm_Cb(kBrowseCid, tL2CAP_CONN::OK);
    callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConfigCfm_Cb(kBrowseCid, 0, &l2cap_cfg);
  }

  void TearDown() override {
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_DisconnectReq(kBrowseCid))
            .WillOnce(::testing::Return(true));
    ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveBrowse(handle_));
    StackAvctpInitiatorTest::TearDown();
  }
};

class StackAvctpAcceptorTest : public StackAvctpTest {
protected:
  void SetUp() override {
    StackAvctpTest::SetUp();
    cc = {
            .p_ctrl_cback = [](uint8_t /* handle */, tAVCT_EVENT /* event */,
                               AvctResult /* result */, const RawAddress* /* peer_addr */) {},
            .p_msg_control_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                      BT_HDR* /* p_pkt */) {},
            .p_msg_browse_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                     BT_HDR* /* p_pkt */) {},
            .profile_id = kProfileId,
            .role = AVCT_ROLE_ACCEPTOR,
            .is_controller = false,
            .is_target = true,
    };
    ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, cc, &handle_));
  }

  void TearDown() override {
    ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle_));
    StackAvctpTest::TearDown();
  }
};

TEST_F(StackAvctpTest, AVCT_Dumpsys) { AVCT_Dumpsys(fd_); }

TEST_F(StackAvctpInitiatorTest, AVCT_CreateBrowse) {
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP_BROWSE, kRawAddress,
                                          BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
          .WillOnce(::testing::Return(kBrowseCid));

  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateBrowse(handle_, AVCT_ROLE_INITIATOR));

  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveBrowse(handle_));
}

TEST_F(StackAvctpTest, AVCT_CreateBrowse_BadHandle) {
  // Verifies that passing an invalid handle returns kAvctBadHandle
  uint8_t invalid_handle = 99;
  ASSERT_EQ(AvctResult::kBadHandle, AVCT_CreateBrowse(invalid_handle, AVCT_ROLE_INITIATOR));
}

TEST_F(StackAvctpTest, AVCT_CreateBrowse_Acceptor) {
  // Verifies that creating a browse channel as an acceptor succeeds immediately
  uint8_t handle;
  tAVCT_CC cc = {
          .p_ctrl_cback = [](uint8_t /* handle */, tAVCT_EVENT /* event */, AvctResult /* result */,
                             const RawAddress* /* peer_addr */) {},
          .p_msg_control_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                    BT_HDR* /* p_pkt */) {},
          .p_msg_browse_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                   BT_HDR* /* p_pkt */) {},
          .profile_id = kProfileId,
          .role = AVCT_ROLE_ACCEPTOR,
          .is_controller = false,
          .is_target = true,
  };
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, cc, &handle));

  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateBrowse(handle, AVCT_ROLE_ACCEPTOR));

  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveBrowse(handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle));
}

TEST_F(StackAvctpTest, AVCT_CreateBrowse_NotOpen_NoLcb) {
  // Verifies that creating a browse channel as an initiator fails if the link control block (LCB)
  // is not open
  uint8_t handle;
  tAVCT_CC cc = {
          .p_ctrl_cback = [](uint8_t /* handle */, tAVCT_EVENT /* event */, AvctResult /* result */,
                             const RawAddress* /* peer_addr */) {},
          .p_msg_control_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                    BT_HDR* /* p_pkt */) {},
          .p_msg_browse_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                   BT_HDR* /* p_pkt */) {},
          .profile_id = kProfileId,
          .role = AVCT_ROLE_ACCEPTOR,  // Acceptor connection does not create an LCB
          .is_controller = false,
          .is_target = true,
  };
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, cc, &handle));

  // Attempting to create browse as initiator without an LCB should return kAvctNotOpen
  ASSERT_EQ(AvctResult::kNotOpen, AVCT_CreateBrowse(handle, AVCT_ROLE_INITIATOR));

  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle));
}

TEST_F(StackAvctpTest, AVCT_RemoteInitiatesControl) {
  // AVCT Control
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectInd_Cb(kRawAddress, kRemoteCid, BT_PSM_AVCTP, 0);
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kRemoteCid, tL2CAP_CONN::OK);
}

TEST_F(StackAvctpTest, AVCT_RemoteInitiatesBrowse) {
  // AVCT Control
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectInd_Cb(kRawAddress, kRemoteCid, BT_PSM_AVCTP, 0);
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kRemoteCid, tL2CAP_CONN::OK);

  // AVCT Browse
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConnectInd_Cb(kRawAddress, kRemoteCid,
                                                         BT_PSM_AVCTP_BROWSE, 0);
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConnectCfm_Cb(kRemoteCid, tL2CAP_CONN::OK);

  AVCT_Dumpsys(fd_);
}

TEST_F(StackAvctpTest, AVCT_ControlMsgReq_NullMsg) {
  // Verifies that passing a null message returns kAvctNoResources
  uint8_t handle = 0;
  ASSERT_EQ(AvctResult::kNoResources, AVCT_ControlMsgReq(handle, 0, 0, nullptr));
}

TEST_F(StackAvctpTest, AVCT_BrowseMsgReq_NullMsg) {
  // Verifies that passing a null message returns kAvctNoResources
  uint8_t handle = 0;
  ASSERT_EQ(AvctResult::kNoResources, AVCT_BrowseMsgReq(handle, 0, 0, nullptr));
}

TEST_F(StackAvctpTest, AVCT_ControlMsgReq_BadHandle) {
  // Verifies that passing an invalid handle returns kAvctBadHandle and frees the message
  uint8_t handle = 99;  // Invalid handle
  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR));

  ASSERT_EQ(AvctResult::kBadHandle, AVCT_ControlMsgReq(handle, 0, 0, p_msg));
}

TEST_F(StackAvctpTest, AVCT_BrowseMsgReq_BadHandle) {
  // Verifies that passing an invalid handle returns kAvctBadHandle and frees the message
  uint8_t handle = 99;  // Invalid handle
  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR));

  ASSERT_EQ(AvctResult::kBadHandle, AVCT_BrowseMsgReq(handle, 0, 0, p_msg));
}

TEST_F(StackAvctpAcceptorTest, AVCT_ControlMsgReq_NotOpen) {
  // Verifies that sending a message on an unbound channel returns kAvctNotOpen and frees the
  // message
  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR));

  ASSERT_EQ(AvctResult::kNotOpen, AVCT_ControlMsgReq(handle_, 0, 0, p_msg));
}

TEST_F(StackAvctpAcceptorTest, AVCT_BrowseMsgReq_NotOpen) {
  // Verifies that sending a message on an unbound channel returns kAvctNotOpen and frees the
  // message
  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR));

  ASSERT_EQ(AvctResult::kNotOpen, AVCT_BrowseMsgReq(handle_, 0, 0, p_msg));
}

TEST_F(StackAvctpInitiatorTest, AVCT_BrowseMsgReq_Browse_BadHandle) {
  // Verifies that sending a browse message without an open browse channel returns kAvctBadHandle
  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR));

  ASSERT_EQ(AvctResult::kBadHandle, AVCT_BrowseMsgReq(handle_, 0, 0, p_msg));
}

TEST_F(StackAvctpInitiatorBrowseTest, AVCT_BrowseMsgReq_Browse_Success) {
  // Verifies that sending a browse message on an open browse channel succeeds
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_DataWrite(kBrowseCid, _))
          .WillOnce([](uint16_t, BT_HDR* p_buf) {
            osi_free(p_buf);
            return tL2CAP_DW_RESULT::SUCCESS;
          });

  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_BROWSE_OFFSET + 10);
  p_msg->len = 10;
  p_msg->offset = AVCT_BROWSE_OFFSET;

  ASSERT_EQ(AvctResult::kSuccess, AVCT_BrowseMsgReq(handle_, 0, 0, p_msg));
}

TEST_F(StackAvctpInitiatorTest, AVCT_ControlMsgReq_Control_Success) {
  // Verifies that sending a control message on an open control channel succeeds
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_DataWrite(kControlCid, _))
          .WillOnce([](uint16_t, BT_HDR* p_buf) {
            osi_free(p_buf);
            return tL2CAP_DW_RESULT::SUCCESS;
          });

  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_MSG_OFFSET + 10);
  p_msg->len = 10;
  p_msg->offset = AVCT_MSG_OFFSET;

  ASSERT_EQ(AvctResult::kSuccess, AVCT_ControlMsgReq(handle_, 0, 0, p_msg));
}

TEST_F(StackAvctpWithMocksTest, AVCT_Lifecycle) {
  // Register the AVCT profile and capture the l2cap callbacks
  std::map<uint16_t, tL2CAP_APPL_INFO> callback_map;
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_RegisterWithSecurity(_, _, _, _, _, _, _))
          .WillRepeatedly([&callback_map](uint16_t psm, const tL2CAP_APPL_INFO& cb, bool /* c */,
                                          tL2CAP_ERTM_INFO* /*d*/, uint16_t /* e */,
                                          uint16_t /* f */, uint16_t /* g */) {
            callback_map.insert(std::make_tuple(psm, cb));
            return psm;
          });
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_DisconnectReq(_)).WillRepeatedly([]() {
    return true;
  });
  AVCT_Register();

  // Return well known l2cap channel IDs for each of the two PSMs
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_ConnectReqWithSecurity(_, _, _))
          .WillRepeatedly(
                  [](uint16_t psm, const RawAddress /* bd_addr */, uint16_t /* sec_level */) {
                    return (psm == BT_PSM_AVCTP) ? kRemoteCid : kRemoteBrowseCid;
                  });

  uint8_t handle;
  tAVCT_CC cc = {
          .p_ctrl_cback = [](uint8_t /* handle */, tAVCT_EVENT /* event */, AvctResult /* result */,
                             const RawAddress* /* peer_addr */) {},
          .p_msg_control_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                    BT_HDR* /* p_pkt */) {},
          .p_msg_browse_cback = [](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                                   BT_HDR* /* p_pkt */) {},
          .profile_id = kProfileId,
          .role = AVCT_ROLE_INITIATOR,
          .is_controller = false,
          .is_target = true,
  };

  // Initiate the creation of both control and browse AVCT connections
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, cc, &handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateBrowse(handle, AVCT_ROLE_INITIATOR));

  // Provide appropriate l2cap remote responses to open both channels
  tL2CAP_CFG_INFO l2cap_cfg{};
  callback_map[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kRemoteCid, tL2CAP_CONN::OK);
  callback_map[BT_PSM_AVCTP].pL2CA_ConfigCfm_Cb(kRemoteCid, 0, &l2cap_cfg);
  callback_map[BT_PSM_AVCTP_BROWSE].pL2CA_ConnectCfm_Cb(kRemoteBrowseCid, tL2CAP_CONN::OK);
  callback_map[BT_PSM_AVCTP_BROWSE].pL2CA_ConfigCfm_Cb(kRemoteBrowseCid, 0, &l2cap_cfg);

  // Close the profile by deregistering from l2cap
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_Deregister(BT_PSM_AVCTP));
  EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_Deregister(BT_PSM_AVCTP_BROWSE));
  AVCT_Deregister();

  // Ensure that API calls with a cached handle value or any run from a reactor
  // thread or message loop do not fail
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveBrowse(handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle));
}

TEST_F(StackAvctpInitiatorBrowseTest, BrowseReceiveFragmented) {
  // Test Case 1: Receive a Single Packet (Not Fragmented)
  bool msg_received = false;
  msg_browse_cback_ = [&](uint8_t, uint8_t, uint8_t, BT_HDR* p_pkt) {
    msg_received = true;
    osi_free(p_pkt);
  };

  uint8_t packet_data_single[] = {
          0x10,  // label=1, pkt_type=SINGLE, cr=CMD
          0x24,
          0x68,  // kProfileId (0x2468)
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00  // 10 bytes of payload
  };
  BT_HDR* p_msg =
          (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_BROWSE_OFFSET + sizeof(packet_data_single));
  p_msg->len = sizeof(packet_data_single);
  p_msg->offset = AVCT_BROWSE_OFFSET;
  uint8_t* p = (uint8_t*)(p_msg + 1) + p_msg->offset;
  memcpy(p, packet_data_single, sizeof(packet_data_single));

  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_DataInd_Cb(kBrowseCid, p_msg);

  EXPECT_TRUE(msg_received);

  // Test Case 2: Receive a Fragmented Packet (START packet)
  msg_received = false;
  msg_browse_cback_ = [&](uint8_t, uint8_t, uint8_t, BT_HDR* p_pkt) {
    msg_received = true;
    osi_free(p_pkt);
  };

  uint8_t packet_data_start[] = {
          0x14,  // label=1, pkt_type=START, cr=CMD
          0x24,
          0x68,  // kProfileId (0x2468)
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00  // 10 bytes of payload
  };
  p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_BROWSE_OFFSET + sizeof(packet_data_start));
  p_msg->len = sizeof(packet_data_start);
  p_msg->offset = AVCT_BROWSE_OFFSET;
  p = (uint8_t*)(p_msg + 1) + p_msg->offset;
  memcpy(p, packet_data_start, sizeof(packet_data_start));

  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_DataInd_Cb(kBrowseCid, p_msg);

  EXPECT_FALSE(msg_received);
}

TEST_F(StackAvctpTest, AVCT_ReceiveBrowseMessage_CallsBrowseCallback) {
  MockAvctCallbacks mock_callbacks;
  g_mock_callbacks = &mock_callbacks;

  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP, kRawAddress,
                                          BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
          .WillOnce(::testing::Return(kControlCid));
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_SetTxPriority(kControlCid, L2CAP_CHNL_PRIORITY_HIGH))
          .WillOnce(::testing::Return(true));
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP_BROWSE, kRawAddress,
                                          BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
          .WillOnce(::testing::Return(kBrowseCid));

  tAVCT_CC test_cc = {
          .p_ctrl_cback = static_control_callback,
          .p_msg_control_cback = static_message_callback,
          .p_msg_browse_cback = static_message_browse_callback,
          .profile_id = kProfileId,
          .role = AVCT_ROLE_INITIATOR,
          .is_target = true,
  };

  uint8_t handle;
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, test_cc, &handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateBrowse(handle, AVCT_ROLE_INITIATOR));

  // Open channels
  tL2CAP_CFG_INFO l2cap_cfg{};
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kControlCid, tL2CAP_CONN::OK);
  callback_map_[BT_PSM_AVCTP].pL2CA_ConfigCfm_Cb(kControlCid, 0, &l2cap_cfg);
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConnectCfm_Cb(kBrowseCid, tL2CAP_CONN::OK);
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConfigCfm_Cb(kBrowseCid, 0, &l2cap_cfg);

  // Prepare browse packet to receive
  BT_HDR* p_pkt = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_BROWSE_OFFSET + 3 + 10);
  p_pkt->len = 3 + 10;  // 3 bytes header + 10 bytes payload
  p_pkt->offset = AVCT_BROWSE_OFFSET;
  p_pkt->layer_specific = AVCT_DATA_BROWSE;

  uint8_t* p = (uint8_t*)(p_pkt + 1) + p_pkt->offset;
  uint8_t label = 1;
  // cr_ipid = AVCT_CMD (0)
  *p++ = (label << 4) | (AVCT_PKT_TYPE_SINGLE << 2) | AVCT_CMD;
  UINT16_TO_BE_STREAM(p, kProfileId);
  std::fill_n(p, 10, 0xAA);  // payload

  // We expect MessageBrowseCallback to be called, and MessageCallback NOT to be called
  EXPECT_CALL(mock_callbacks, MessageBrowseCallback(handle, label, AVCT_CMD, _))
          .WillOnce([](uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */, BT_HDR* p_pkt) {
            // Verify payload
            uint8_t* p = (uint8_t*)(p_pkt + 1) + p_pkt->offset;
            EXPECT_EQ(0xAA, p[0]);
          });
  EXPECT_CALL(mock_callbacks, MessageCallback(_, _, _, _)).Times(0);

  // Inject packet
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_DataInd_Cb(kBrowseCid, p_pkt);

  // Cleanup
  g_mock_callbacks = nullptr;
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveBrowse(handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle));
}

TEST_F(StackAvctpTest, AVCT_ReceiveBrowseMessage_NoBrowseCallback_DropsPacket) {
  MockAvctCallbacks mock_callbacks;
  g_mock_callbacks = &mock_callbacks;

  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP, kRawAddress,
                                          BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
          .WillOnce(::testing::Return(kControlCid));
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_SetTxPriority(kControlCid, L2CAP_CHNL_PRIORITY_HIGH))
          .WillOnce(::testing::Return(true));
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP_BROWSE, kRawAddress,
                                          BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
          .WillOnce(::testing::Return(kBrowseCid));

  tAVCT_CC test_cc = {
          .p_ctrl_cback = static_control_callback,
          .p_msg_control_cback = static_message_callback,
          .p_msg_browse_cback = nullptr,  // No browse callback
          .profile_id = kProfileId,
          .role = AVCT_ROLE_INITIATOR,
          .is_target = true,
  };

  uint8_t handle;
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, test_cc, &handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateBrowse(handle, AVCT_ROLE_INITIATOR));

  // Open channels
  tL2CAP_CFG_INFO l2cap_cfg{};
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kControlCid, tL2CAP_CONN::OK);
  callback_map_[BT_PSM_AVCTP].pL2CA_ConfigCfm_Cb(kControlCid, 0, &l2cap_cfg);
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConnectCfm_Cb(kBrowseCid, tL2CAP_CONN::OK);
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_ConfigCfm_Cb(kBrowseCid, 0, &l2cap_cfg);

  // Prepare browse packet to receive
  BT_HDR* p_pkt = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_BROWSE_OFFSET + 3 + 10);
  p_pkt->len = 3 + 10;
  p_pkt->offset = AVCT_BROWSE_OFFSET;
  p_pkt->layer_specific = AVCT_DATA_BROWSE;

  uint8_t* p = (uint8_t*)(p_pkt + 1) + p_pkt->offset;
  uint8_t label = 2;
  *p++ = (label << 4) | (AVCT_PKT_TYPE_SINGLE << 2) | AVCT_CMD;
  UINT16_TO_BE_STREAM(p, kProfileId);
  std::fill_n(p, 10, 0xBB);  // payload

  // We expect both callbacks NOT to be called
  EXPECT_CALL(mock_callbacks, MessageCallback(_, _, _, _)).Times(0);
  EXPECT_CALL(mock_callbacks, MessageBrowseCallback(_, _, _, _)).Times(0);

  // Inject packet
  callback_map_[BT_PSM_AVCTP_BROWSE].pL2CA_DataInd_Cb(kBrowseCid, p_pkt);

  // Cleanup
  g_mock_callbacks = nullptr;
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveBrowse(handle));
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle));
}

TEST_F(StackAvctpTest, AVCT_ReceiveControlMessage_NoControlCallback_DropsPacket) {
  MockAvctCallbacks mock_callbacks;
  g_mock_callbacks = &mock_callbacks;

  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_ConnectReqWithSecurity(BT_PSM_AVCTP, kRawAddress,
                                          BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT))
          .WillOnce(::testing::Return(kControlCid));
  EXPECT_CALL(mock_stack_l2cap_interface_,
              L2CA_SetTxPriority(kControlCid, L2CAP_CHNL_PRIORITY_HIGH))
          .WillOnce(::testing::Return(true));

  tAVCT_CC test_cc = {
          .p_ctrl_cback = static_control_callback,
          .p_msg_control_cback = nullptr,  // No control callback
          .p_msg_browse_cback = static_message_browse_callback,
          .profile_id = kProfileId,
          .role = AVCT_ROLE_INITIATOR,
          .is_target = true,
  };

  uint8_t handle;
  ASSERT_EQ(AvctResult::kSuccess, AVCT_CreateConnection(kRawAddress, test_cc, &handle));

  // Open channel
  tL2CAP_CFG_INFO l2cap_cfg{};
  callback_map_[BT_PSM_AVCTP].pL2CA_ConnectCfm_Cb(kControlCid, tL2CAP_CONN::OK);
  callback_map_[BT_PSM_AVCTP].pL2CA_ConfigCfm_Cb(kControlCid, 0, &l2cap_cfg);

  // Prepare control packet to receive
  BT_HDR* p_pkt = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + AVCT_MSG_OFFSET + 3 + 10);
  p_pkt->len = 3 + 10;
  p_pkt->offset = AVCT_MSG_OFFSET;
  p_pkt->layer_specific = AVCT_DATA_CTRL;

  uint8_t* p = (uint8_t*)(p_pkt + 1) + p_pkt->offset;
  uint8_t label = 3;
  *p++ = (label << 4) | (AVCT_PKT_TYPE_SINGLE << 2) | AVCT_CMD;
  UINT16_TO_BE_STREAM(p, kProfileId);
  std::fill_n(p, 10, 0xCC);  // payload

  // We expect both callbacks NOT to be called
  EXPECT_CALL(mock_callbacks, MessageCallback(_, _, _, _)).Times(0);
  EXPECT_CALL(mock_callbacks, MessageBrowseCallback(_, _, _, _)).Times(0);

  // Inject packet
  callback_map_[BT_PSM_AVCTP].pL2CA_DataInd_Cb(kControlCid, p_pkt);

  // Cleanup
  g_mock_callbacks = nullptr;
  ASSERT_EQ(AvctResult::kSuccess, AVCT_RemoveConnection(handle));
}
