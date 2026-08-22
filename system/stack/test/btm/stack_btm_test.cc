/*
 *  Copyright 2020 The Android Open Source Project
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
 */

#include <bluetooth/types/ble_address_with_type.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <iostream>
#include <sstream>

#include "bta/dm/bta_dm_act.h"
#include "bta/dm/bta_dm_sec_int.h"
#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_dm_acl.h"
#include "bta/sys/bta_sys.h"
#include "hci/controller_mock.h"
#include "hci/hci_layer_mock.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_int_types.h"
#include "stack/btm/btm_sco.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_security.h"
#include "stack/btm/internal/btm_api.h"
#include "stack/include/acl_api.h"
#include "stack/include/acl_hci_link_interface.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_inq.h"
#include "stack/include/inq_hci_link_interface.h"
#include "stack/include/sco_hci_link_interface.h"
#include "stack/l2cap/l2c_int.h"
#include "stack/mock/mock_stack_hcic_layer.h"
#include "stack/rnr/remote_name_request.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/common/mock_functions.h"
#include "test/mock/mock_main_shim_entry.h"

using ::testing::_;
using ::testing::Each;
using ::testing::Eq;
using ::testing::Invoke;

tL2C_CB l2cb;

const std::string kBroadcastAudioConfigOptions("mock broadcast audio config options");

// TODO: remove dependency on BTA symbols
void BTA_dm_acl_up(const AclLinkSpec&, uint16_t, bool) { inc_func_call_count(__func__); }
void BTA_dm_acl_up_failed(const AclLinkSpec&, tHCI_STATUS, bool) {}
void BTA_dm_acl_down(const AclLinkSpec&) {}
void BTA_dm_report_role_change(RawAddress, tHCI_ROLE, tHCI_STATUS) {}
void BTA_dm_notify_remote_features_complete(RawAddress) {}
void bta_dm_process_remove_device(const RawAddress&) {}
void bta_dm_remote_bond_loss(const RawAddress&, BondLossReason) {}
void bta_dm_on_encryption_change(bt_encryption_change_evt) {}
void bta_dm_remove_device(const RawAddress&) {}
void bta_gattc_continue_discovery_if_needed(const RawAddress&, uint16_t) {}
void bta_sys_notify_collision(const RawAddress&) {}

void btm_inq_remote_name_timer_timeout(void*) {}

namespace {

using testing::Return;
using testing::Test;

class StackBtmTest : public BtmWithMocksTest {
protected:
  void SetUp() override {
    BtmWithMocksTest::SetUp();
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<bluetooth::hci::testing::MockController>();
  }
  void TearDown() override {
    bluetooth::hci::testing::mock_controller_.reset();
    BtmWithMocksTest::TearDown();
  }
};

class StackBtmWithQueuesTest : public StackBtmTest {
protected:
  void SetUp() override {
    StackBtmTest::SetUp();
    up_thread_ = new bluetooth::os::Thread("up_thread", bluetooth::os::Thread::Priority::NORMAL);
    up_handler_ = new bluetooth::os::Handler(up_thread_);
    down_thread_ =
            new bluetooth::os::Thread("down_thread", bluetooth::os::Thread::Priority::NORMAL);
    down_handler_ = new bluetooth::os::Handler(down_thread_);
    bluetooth::hci::testing::mock_hci_layer_ =
            std::make_unique<bluetooth::hci::testing::MockHciLayer>();
    bluetooth::hci::testing::mock_gd_shim_handler_ = up_handler_;
    hcic::SetMockHcicInterface(&legacy_hci_mock_);
    EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, RegisterForScoConnectionRequests(_));
    EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, RegisterForDisconnects(_));
  }
  void TearDown() override {
    up_handler_->ClearAndWaitUntilStopped();
    delete up_handler_;
    delete up_thread_;
    down_handler_->ClearAndWaitUntilStopped();
    delete down_handler_;
    delete down_thread_;
    bluetooth::hci::testing::mock_hci_layer_.release();
    StackBtmTest::TearDown();
  }
  bluetooth::common::BidiQueue<bluetooth::hci::ScoView, bluetooth::hci::ScoBuilder> sco_queue_{10};
  hcic::MockHcicInterface legacy_hci_mock_;
  bluetooth::os::Thread* up_thread_;
  bluetooth::os::Handler* up_handler_;
  bluetooth::os::Thread* down_thread_;
  bluetooth::os::Handler* down_handler_;
};

class StackBtmWithInitFreeTest : public StackBtmWithQueuesTest {
protected:
  void SetUp() override {
    StackBtmWithQueuesTest::SetUp();
    EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
            .WillOnce(Return(sco_queue_.GetUpEnd()));
    btm_cb.Init();
    BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  }
  void TearDown() override {
    BtmSecurity::Get().Free();
    btm_cb.Free();
    StackBtmWithQueuesTest::TearDown();
  }
};

TEST_F(StackBtmWithQueuesTest, GlobalLifecycle) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();
  get_btm_client_interface().lifecycle.btm_free();
}

TEST_F(StackBtmTest, DynamicLifecycle) {
  auto* btm = new tBTM_CB();
  delete btm;
}

TEST_F(StackBtmWithQueuesTest, InitFree) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  btm_cb.Init();
  btm_cb.Free();
}

TEST_F(StackBtmWithQueuesTest, tSCO_CB) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  tSCO_CB* p_sco = &btm_cb.sco_cb;
  p_sco->Init();
  p_sco->Free();
}

TEST_F(StackBtmWithQueuesTest, InformClientOnConnectionSuccess) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();

  RawAddress bda("11:22:33:44:55:66");

  on_acl_br_edr_connected(bda, 2, 0, false, HCI_ROLE_CENTRAL);
  ASSERT_EQ(1, get_func_call_count("BTA_dm_acl_up"));

  get_btm_client_interface().lifecycle.btm_free();
}

TEST_F(StackBtmWithQueuesTest, RoleIsSetOnSuccessfulConnection) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();

  RawAddress bda("11:22:33:44:55:66");

  on_acl_br_edr_connected(bda, 2, 0, false, HCI_ROLE_CENTRAL);

  // Verify that the role is correctly set
  tHCI_ROLE role = HCI_ROLE_UNKNOWN;
  ASSERT_EQ(BTM_GetRole(bda, BT_TRANSPORT_BR_EDR, &role), tBTM_STATUS::BTM_SUCCESS);
  ASSERT_EQ(role, HCI_ROLE_CENTRAL);

  get_btm_client_interface().lifecycle.btm_free();
}

TEST_F(StackBtmWithQueuesTest, NoInformClientOnConnectionFail) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();

  RawAddress bda("11:22:33:44:55:66");

  on_acl_br_edr_failed(bda, HCI_ERR_NO_CONNECTION, false);
  ASSERT_EQ(0, get_func_call_count("BTA_dm_acl_up"));

  get_btm_client_interface().lifecycle.btm_free();
}

TEST_F(StackBtmWithQueuesTest, default_packet_type) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();

  btm_cb.acl_cb_.SetDefaultPacketTypeMask(0x4321);
  ASSERT_EQ(0x4321, btm_cb.acl_cb_.DefaultPacketTypes());

  get_btm_client_interface().lifecycle.btm_free();
}

TEST_F(StackBtmWithQueuesTest, change_packet_type) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();

  uint16_t handle = 0x123;

  btm_cb.acl_cb_.SetDefaultPacketTypeMask(0xffff);
  ASSERT_EQ(0xffff, btm_cb.acl_cb_.DefaultPacketTypes());

  // Create connection
  RawAddress bda("11:22:33:44:55:66");
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = bda},
                           .transport = BT_TRANSPORT_BR_EDR};
  btm_acl_created(link_spec, handle, HCI_ROLE_CENTRAL);

  uint64_t features = 0xffffffffffffffff;
  acl_process_supported_features(0x123, features);

  EXPECT_CALL(legacy_hci_mock_,
              ChangeConnectionPacketType(handle, 0x4400 | HCI_PKT_TYPES_MASK_DM1));
  EXPECT_CALL(legacy_hci_mock_, ChangeConnectionPacketType(handle, 0xcc00 | HCI_PKT_TYPES_MASK_DM1 |
                                                                           HCI_PKT_TYPES_MASK_DH1));

  btm_set_packet_types_from_address(bda, 0x55aa);
  btm_set_packet_types_from_address(bda, 0xffff);
  // Illegal mask, won't be sent.
  btm_set_packet_types_from_address(bda, 0x0);

  get_btm_client_interface().lifecycle.btm_free();
}

TEST_F(StackBtmWithQueuesTest, LeFeaturesIncomplete) {
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_, GetScoQueueEnd())
          .WillOnce(Return(sco_queue_.GetUpEnd()));
  get_btm_client_interface().lifecycle.btm_init();

  uint16_t handle = 0x123;
  RawAddress bda("11:22:33:44:55:66");
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = bda},
                           .transport = BT_TRANSPORT_LE};
  btm_acl_created(link_spec, handle, HCI_ROLE_CENTRAL);

  // Verify that all feature checks return false when peer_le_features_valid is false
  EXPECT_FALSE(BTM_IsPhy2mSupported(bda, BT_TRANSPORT_LE));
  EXPECT_FALSE(BTM_IsPhyHDTSupported(bda, BT_TRANSPORT_LE));
  EXPECT_FALSE(acl_peer_supports_ble_connection_parameters_request(bda));
  EXPECT_FALSE(acl_peer_supports_ble_connection_subrating(bda));
  EXPECT_FALSE(acl_peer_supports_ble_connection_subrating_host(bda));
  EXPECT_FALSE(acl_peer_supports_ble_packet_extension(handle));
  EXPECT_FALSE(acl_peer_supports_ble_2m_phy(handle));
  EXPECT_FALSE(acl_peer_supports_ble_hdt_phy(handle));

  // Set features to all 0s and verify they still return false
  uint8_t features[8] = {0};
  acl_set_peer_le_features_from_handle(handle, features);

  EXPECT_FALSE(BTM_IsPhy2mSupported(bda, BT_TRANSPORT_LE));
  EXPECT_FALSE(BTM_IsPhyHDTSupported(bda, BT_TRANSPORT_LE));
  EXPECT_FALSE(acl_peer_supports_ble_connection_parameters_request(bda));
  EXPECT_FALSE(acl_peer_supports_ble_connection_subrating(bda));
  EXPECT_FALSE(acl_peer_supports_ble_connection_subrating_host(bda));
  EXPECT_FALSE(acl_peer_supports_ble_packet_extension(handle));
  EXPECT_FALSE(acl_peer_supports_ble_2m_phy(handle));
  EXPECT_FALSE(acl_peer_supports_ble_hdt_phy(handle));

  // Set features to all 1s and verify they return true
  memset(features, 0xff, sizeof(features));
  acl_set_peer_le_features_from_handle(handle, features);

  EXPECT_TRUE(BTM_IsPhy2mSupported(bda, BT_TRANSPORT_LE));
  EXPECT_TRUE(BTM_IsPhyHDTSupported(bda, BT_TRANSPORT_LE));
  EXPECT_TRUE(acl_peer_supports_ble_connection_parameters_request(bda));
  EXPECT_TRUE(acl_peer_supports_ble_connection_subrating(bda));
  EXPECT_TRUE(acl_peer_supports_ble_connection_subrating_host(bda));
  EXPECT_TRUE(acl_peer_supports_ble_packet_extension(handle));
  EXPECT_TRUE(acl_peer_supports_ble_2m_phy(handle));
  EXPECT_TRUE(acl_peer_supports_ble_hdt_phy(handle));

  get_btm_client_interface().lifecycle.btm_free();
}

TEST(BtmTest, BTM_EIR_MAX_SERVICES) { ASSERT_EQ(46, BTM_EIR_MAX_SERVICES); }

}  // namespace

void btm_sec_rmt_name_request_complete(const RawAddress* p_bd_addr, const uint8_t* p_bd_name,
                                       tHCI_STATUS status);

struct {
  RawAddress bd_addr;
  BD_NAME bd_name;
} btm_test;

namespace {
void BTM_RMT_NAME_CALLBACK(const RawAddress& bd_addr, const BD_NAME& bd_name) {
  btm_test.bd_addr = bd_addr;
  memcpy(btm_test.bd_name, bd_name, BD_NAME_LEN);
}
}  // namespace

TEST_F(StackBtmWithInitFreeTest, btm_sec_rmt_name_request_complete) {
  btm_cb.rnr.p_rmt_name_callback = BTM_RMT_NAME_CALLBACK;

  RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");
  const uint8_t* p_bd_name = (const uint8_t*)"MyTestName";

  btm_test = {};
  btm_sec_rmt_name_request_complete(&bd_addr, p_bd_name, HCI_SUCCESS);

  ASSERT_THAT(btm_test.bd_name, Each(Eq(0)));
  ASSERT_EQ(btm_test.bd_addr, RawAddress::kEmpty);

  btm_test = {};
  ASSERT_TRUE(btm_find_or_alloc_dev(bd_addr) != nullptr);
  btm_sec_rmt_name_request_complete(&bd_addr, p_bd_name, HCI_SUCCESS);

  ASSERT_STREQ((const char*)p_bd_name, (const char*)btm_test.bd_name);
  ASSERT_EQ(bd_addr, btm_test.bd_addr);
}

TEST_F(StackBtmWithInitFreeTest, btm_acl_role_changed_with_unknown_address) {
  const RawAddress bd_addr = RawAddress("01:02:03:04:05:06");
  const tHCI_ROLE new_role = HCI_ROLE_CENTRAL;

  // This should not crash and just log an error because there is no active ACL
  // connection for bd_addr.
  btm_acl_role_changed(HCI_SUCCESS, bd_addr, new_role);
}

TEST_F(StackBtmTest, sco_state_text) {
  std::vector<std::pair<tSCO_STATE, std::string>> states = {
          std::make_pair(SCO_ST_UNUSED, "SCO_ST_UNUSED"),
          std::make_pair(SCO_ST_LISTENING, "SCO_ST_LISTENING"),
          std::make_pair(SCO_ST_W4_CONN_RSP, "SCO_ST_W4_CONN_RSP"),
          std::make_pair(SCO_ST_CONNECTING, "SCO_ST_CONNECTING"),
          std::make_pair(SCO_ST_CONNECTED, "SCO_ST_CONNECTED"),
          std::make_pair(SCO_ST_DISCONNECTING, "SCO_ST_DISCONNECTING"),
          std::make_pair(SCO_ST_PEND_UNSNIFF, "SCO_ST_PEND_UNSNIFF"),
          std::make_pair(SCO_ST_PEND_ROLECHANGE, "SCO_ST_PEND_ROLECHANGE"),
          std::make_pair(SCO_ST_PEND_MODECHANGE, "SCO_ST_PEND_MODECHANGE"),
          std::make_pair(SCO_ST_PEND_DISCONNECT, "SCO_ST_PEND_DISCONNECT"),
  };
  for (const auto& state : states) {
    ASSERT_STREQ(state.second.c_str(), sco_state_text(state.first).c_str());
  }
  std::ostringstream oss;
  oss << "unknown_sco_state: " << std::numeric_limits<std::uint16_t>::max();
  ASSERT_STREQ(oss.str().c_str(),
               sco_state_text(static_cast<tSCO_STATE>(std::numeric_limits<std::uint16_t>::max()))
                       .c_str());
}

TEST_F(StackBtmWithInitFreeTest, Init) { ASSERT_FALSE(btm_cb.rnr.remname_active); }

TEST_F(StackBtmWithInitFreeTest, btm_remove_sco_connecting_transitions_to_pend_disconnect) {
  set_com_android_bluetooth_flags_hfp_cleanup_orphaned_sco_on_disconnect(true);
  uint16_t sco_inx = 0;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[sco_inx];
  p_sco->state = SCO_ST_CONNECTING;
  p_sco->hci_handle = HCI_INVALID_HANDLE;

  ASSERT_EQ(tBTM_STATUS::BTM_SUCCESS, get_btm_client_interface().sco.BTM_RemoveSco(sco_inx));
  ASSERT_EQ(SCO_ST_PEND_DISCONNECT, p_sco->state);
}

TEST_F(StackBtmWithInitFreeTest, btm_remove_sco_w4_conn_rsp_transitions_to_pend_disconnect) {
  set_com_android_bluetooth_flags_hfp_cleanup_orphaned_sco_on_disconnect(true);
  uint16_t sco_inx = 0;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[sco_inx];
  p_sco->state = SCO_ST_W4_CONN_RSP;
  p_sco->hci_handle = HCI_INVALID_HANDLE;

  ASSERT_EQ(tBTM_STATUS::BTM_SUCCESS, get_btm_client_interface().sco.BTM_RemoveSco(sco_inx));
  ASSERT_EQ(SCO_ST_PEND_DISCONNECT, p_sco->state);
}

TEST_F(StackBtmWithInitFreeTest, btm_remove_sco_pend_disconnect_idempotent) {
  set_com_android_bluetooth_flags_hfp_cleanup_orphaned_sco_on_disconnect(true);
  uint16_t sco_inx = 0;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[sco_inx];
  p_sco->state = SCO_ST_PEND_DISCONNECT;
  p_sco->hci_handle = HCI_INVALID_HANDLE;

  ASSERT_EQ(tBTM_STATUS::BTM_SUCCESS, get_btm_client_interface().sco.BTM_RemoveSco(sco_inx));
  ASSERT_EQ(SCO_ST_PEND_DISCONNECT, p_sco->state);
}

TEST_F(StackBtmWithInitFreeTest, btm_create_sco_busy_when_in_pend_disconnect) {
  RawAddress bda("11:22:33:44:55:66");
  uint16_t sco_inx = 0;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[0];
  p_sco->state = SCO_ST_PEND_DISCONNECT;
  p_sco->rem_bd_known = true;
  p_sco->esco.data.bd_addr = bda;

  ASSERT_EQ(tBTM_STATUS::BTM_BUSY, get_btm_client_interface().sco.BTM_CreateSco(
                                           &bda, false, 0, &sco_inx, nullptr, nullptr));
}

TEST_F(StackBtmWithInitFreeTest, btm_sco_connected_in_pend_disconnect_disconnects) {
  set_com_android_bluetooth_flags_hfp_cleanup_orphaned_sco_on_disconnect(true);
  RawAddress bda("11:22:33:44:55:66");
  uint16_t sco_inx = 0;
  uint16_t hci_handle = 0x0042;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[sco_inx];
  p_sco->state = SCO_ST_PEND_DISCONNECT;
  p_sco->rem_bd_known = true;
  p_sco->esco.data.bd_addr = bda;

  EXPECT_CALL(legacy_hci_mock_, Disconnect(hci_handle, HCI_ERR_PEER_USER)).Times(1);

  tBTM_ESCO_DATA esco_data = {};
  esco_data.bd_addr = bda;
  btm_sco_connected(bda, hci_handle, &esco_data);

  ASSERT_EQ(SCO_ST_DISCONNECTING, p_sco->state);
  ASSERT_EQ(hci_handle, p_sco->hci_handle);
}

TEST_F(StackBtmWithInitFreeTest, btm_sco_connection_failed_in_pend_disconnect_terminates) {
  set_com_android_bluetooth_flags_hfp_cleanup_orphaned_sco_on_disconnect(true);
  RawAddress bda("11:22:33:44:55:66");
  uint16_t sco_inx = 0;
  uint16_t hci_handle = 0x0042;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[sco_inx];
  p_sco->state = SCO_ST_PEND_DISCONNECT;
  p_sco->rem_bd_known = true;
  p_sco->is_orig = true;
  p_sco->esco.data.bd_addr = bda;

  static bool disc_cb_called = false;
  static SCO_CONNECTION_FAILURES disc_reason = NO_FAILURE;
  disc_cb_called = false;
  p_sco->p_disc_cb = [](uint16_t /* sco_inx */, SCO_CONNECTION_FAILURES reason) {
    disc_cb_called = true;
    disc_reason = reason;
  };

  tBTM_ESCO_DATA esco_data = {};
  esco_data.bd_addr = bda;
  btm_sco_connection_failed(HCI_ERR_ROLE_SWITCH_PENDING, bda, hci_handle, &esco_data);

  ASSERT_TRUE(disc_cb_called);
  ASSERT_EQ(INTERNAL_ERROR, disc_reason);
  ASSERT_EQ(SCO_ST_UNUSED, p_sco->state);
  ASSERT_EQ(HCI_INVALID_HANDLE, p_sco->hci_handle);
  ASSERT_FALSE(p_sco->rem_bd_known);
}

TEST_F(StackBtmWithInitFreeTest,
       btm_sco_create_command_status_failed_in_pend_disconnect_cleans_up) {
  RawAddress bda("11:22:33:44:55:66");
  uint16_t sco_inx = 0;
  tSCO_CONN* p_sco = &btm_cb.sco_cb.sco_db[sco_inx];
  p_sco->state = SCO_ST_PEND_DISCONNECT;
  p_sco->is_orig = true;
  p_sco->esco.data.bd_addr = bda;

  static bool disc_cb_called = false;
  disc_cb_called = false;
  p_sco->p_disc_cb = [](uint16_t /* sco_inx */, SCO_CONNECTION_FAILURES /* reason */) {
    disc_cb_called = true;
  };

  btm_sco_create_command_status_failed(HCI_ERR_COMMAND_DISALLOWED);

  ASSERT_TRUE(disc_cb_called);
  ASSERT_EQ(SCO_ST_UNUSED, p_sco->state);
}

TEST_F(StackBtmWithInitFreeTest, btm_process_inq_complete_active) {
  btm_cb.btm_inq_vars.inq_active = BTM_GENERAL_INQUIRY;
  btm_cb.btm_inq_vars.inqparms.mode = BTM_GENERAL_INQUIRY;
  btm_cb.neighbor.classic_inquiry.start_time_ms = 1000;
  btm_cb.neighbor.classic_inquiry.results = 2;

  btm_process_inq_complete(HCI_SUCCESS, BTM_GENERAL_INQUIRY);
  EXPECT_EQ(btm_cb.btm_inq_vars.inq_active, BTM_INQUIRY_INACTIVE);
}

TEST_F(StackBtmWithInitFreeTest, btm_process_inq_complete_mode_mismatch) {
  btm_cb.btm_inq_vars.inq_active = BTM_GENERAL_INQUIRY | BTM_BLE_GENERAL_INQUIRY;
  btm_cb.btm_inq_vars.inqparms.mode = BTM_GENERAL_INQUIRY | BTM_BLE_GENERAL_INQUIRY;

  btm_process_inq_complete(HCI_SUCCESS, BTM_GENERAL_INQUIRY);
  EXPECT_EQ(btm_cb.btm_inq_vars.inq_active, BTM_GENERAL_INQUIRY | BTM_BLE_GENERAL_INQUIRY);
}

TEST_F(StackBtmWithInitFreeTest, btm_process_inq_complete_not_active) {
  btm_cb.btm_inq_vars.inq_active = 0;
  btm_process_inq_complete(HCI_SUCCESS, BTM_GENERAL_INQUIRY);
}

TEST_F(StackBtmWithInitFreeTest, BTM_StartInquiry_DeviceNotUp) {
  auto orig_device_up = get_btm_client_interface().local.BTM_IsDeviceUp;
  get_btm_client_interface().local.BTM_IsDeviceUp = []() { return false; };

  EXPECT_EQ(BTM_StartInquiry(nullptr, nullptr), tBTM_STATUS::BTM_WRONG_MODE);

  get_btm_client_interface().local.BTM_IsDeviceUp = orig_device_up;
}

TEST_F(StackBtmWithInitFreeTest, BTM_StartInquiry_Success_and_Busy) {
  auto orig_device_up = get_btm_client_interface().local.BTM_IsDeviceUp;
  get_btm_client_interface().local.BTM_IsDeviceUp = []() { return true; };

  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_,
              EnqueueCommand(::testing::An<std::unique_ptr<bluetooth::hci::CommandBuilder>>(),
                             ::testing::An<bluetooth::common::ContextualOnceCallback<void(
                                     const bluetooth::hci::CommandStatusView&)>>()))
          .Times(1);

  EXPECT_EQ(BTM_StartInquiry(nullptr, nullptr), tBTM_STATUS::BTM_CMD_STARTED);
  EXPECT_EQ(BTM_StartInquiry(nullptr, nullptr), tBTM_STATUS::BTM_BUSY);

  get_btm_client_interface().local.BTM_IsDeviceUp = orig_device_up;
}

using bluetooth::Uuid;

TEST(BtmEirTest, GetEirUuidList_16Bit_Complete) {
  // EIR containing Complete 16-bit UUIDs: 0x1234, 0x5678
  const std::vector<uint8_t> eir = {0x05, 0x03, 0x34, 0x12, 0x78, 0x56};
  uint8_t num_uuid = 0;
  uint8_t uuid_list[2 * Uuid::kNumBytes16];

  uint8_t type =
          BTM_GetEirUuidList(eir.data(), eir.size(), Uuid::kNumBytes16, &num_uuid, uuid_list, 2);

  EXPECT_EQ(type, static_cast<uint8_t>(HCI_EIR_COMPLETE_16BITS_UUID_TYPE));
  EXPECT_EQ(num_uuid, static_cast<uint8_t>(2));
  uint16_t* p_uuid16 = (uint16_t*)uuid_list;
  EXPECT_EQ(p_uuid16[0], 0x1234);
  EXPECT_EQ(p_uuid16[1], 0x5678);
}

TEST(BtmEirTest, GetEirUuidList_16Bit_More) {
  // EIR containing More 16-bit UUIDs: 0x1234, 0x5678
  const std::vector<uint8_t> eir = {0x05, 0x02, 0x34, 0x12, 0x78, 0x56};
  uint8_t num_uuid = 0;
  uint8_t uuid_list[2 * Uuid::kNumBytes16];

  uint8_t type =
          BTM_GetEirUuidList(eir.data(), eir.size(), Uuid::kNumBytes16, &num_uuid, uuid_list, 2);

  EXPECT_EQ(type, static_cast<uint8_t>(HCI_EIR_MORE_16BITS_UUID_TYPE));
  EXPECT_EQ(num_uuid, static_cast<uint8_t>(2));
  uint16_t* p_uuid16 = (uint16_t*)uuid_list;
  EXPECT_EQ(p_uuid16[0], 0x1234);
  EXPECT_EQ(p_uuid16[1], 0x5678);
}

TEST(BtmEirTest, GetEirUuidList_32Bit_Complete) {
  // EIR containing Complete 32-bit UUID: 0x12345678
  const std::vector<uint8_t> eir = {0x05, 0x05, 0x78, 0x56, 0x34, 0x12};
  uint8_t num_uuid = 0;
  uint8_t uuid_list[1 * Uuid::kNumBytes32];

  uint8_t type =
          BTM_GetEirUuidList(eir.data(), eir.size(), Uuid::kNumBytes32, &num_uuid, uuid_list, 1);

  EXPECT_EQ(type, static_cast<uint8_t>(HCI_EIR_COMPLETE_32BITS_UUID_TYPE));
  EXPECT_EQ(num_uuid, static_cast<uint8_t>(1));
  uint32_t* p_uuid32 = (uint32_t*)uuid_list;
  EXPECT_EQ(p_uuid32[0], 0x12345678u);
}

TEST(BtmEirTest, GetEirUuidList_128Bit_Complete) {
  // EIR containing Complete 128-bit UUID: 00112233445566778899AABBCCDDEEFF
  // Stored in little-endian in EIR
  const std::vector<uint8_t> eir = {0x11, 0x07, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99,
                                    0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00};
  uint8_t num_uuid = 0;
  uint8_t uuid_list[1 * Uuid::kNumBytes128];

  uint8_t type =
          BTM_GetEirUuidList(eir.data(), eir.size(), Uuid::kNumBytes128, &num_uuid, uuid_list, 1);

  EXPECT_EQ(type, static_cast<uint8_t>(HCI_EIR_COMPLETE_128BITS_UUID_TYPE));
  EXPECT_EQ(num_uuid, static_cast<uint8_t>(1));

  // BTM_GetEirUuidList outputs in Big Endian for 128-bit
  Uuid expected_uuid = Uuid::FromString("00112233-4455-6677-8899-aabbccddeeff").value();
  Uuid actual_uuid = Uuid::From128BitBE(uuid_list);
  EXPECT_EQ(actual_uuid, expected_uuid);
}

TEST(BtmEirTest, GetEirUuidList_NotFound) {
  // EIR empty
  const std::vector<uint8_t> eir = {};
  uint8_t num_uuid = 0;
  uint8_t uuid_list[1 * Uuid::kNumBytes16];

  uint8_t type =
          BTM_GetEirUuidList(eir.data(), eir.size(), Uuid::kNumBytes16, &num_uuid, uuid_list, 1);

  EXPECT_EQ(type, static_cast<uint8_t>(0x00));
  EXPECT_EQ(num_uuid, static_cast<uint8_t>(0));
}
