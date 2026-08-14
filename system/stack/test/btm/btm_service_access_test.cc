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

#include "stack/btm/btm_service_access.h"

#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "hci/controller_mock.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_security.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_sec_api.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/main_thread.h"
#include "stack/include/smp_api_types.h"
#include "stack/mock/mock_stack_l2cap_interface.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/common/sync_main_handler.h"
#include "test/mock/mock_main_shim_entry.h"

using namespace bluetooth;

extern tSMP_STATUS smp_pair_return_value;

namespace test {
namespace mock {
extern bool bluetooth_shim_is_gd_stack_started_up;
}
}  // namespace test

// Dummy callback definitions
static bool g_callback_called = false;
static tBTM_STATUS g_received_status = tBTM_STATUS::BTM_SUCCESS;

static void DummyCallback(RawAddress /*bd_addr*/, tBT_TRANSPORT /*transport*/, void* /*p_ref_data*/,
                          tBTM_STATUS res) {
  g_callback_called = true;
  g_received_status = res;
}

class BtmServiceAccessTest : public BtmWithMocksTest {
protected:
  void SetUp() override {
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<bluetooth::hci::testing::MockController>();
    ::testing::DefaultValue<tBTM_STATUS>::Set(tBTM_STATUS::BTM_SUCCESS);
    test::mock::bluetooth_shim_is_gd_stack_started_up = true;
    main_thread_start_up();
    BtmWithMocksTest::SetUp();

    EXPECT_CALL(mock_stack_rnr_interface_, BTM_ReadRemoteDeviceName)
            .WillRepeatedly(::testing::Return(tBTM_STATUS::BTM_CMD_STARTED));

    bluetooth::testing::stack::l2cap::set_interface(&mock_stack_l2cap_interface_);
    EXPECT_CALL(mock_stack_l2cap_interface_, L2CA_GetBleConnRole(::testing::_))
            .WillRepeatedly(::testing::Return(HCI_ROLE_CENTRAL));

    org_is_acl_up_ = get_btm_client_interface().peer.BTM_IsAclConnectionUp;
    get_btm_client_interface().peer.BTM_IsAclConnectionUp = [](const RawAddress&, tBT_TRANSPORT) {
      return true;
    };
    smp_pair_return_value = SMP_STARTED;

    BtmSecurity::Get().Init();
    BtmServiceAccess::Get().Init();
    g_callback_called = false;
    g_received_status = tBTM_STATUS::BTM_SUCCESS;
  }

  void TearDown() override {
    BtmServiceAccess::Get().Free();
    BtmSecurity::Get().Free();
    get_btm_client_interface().peer.BTM_IsAclConnectionUp = org_is_acl_up_;
    bluetooth::testing::stack::l2cap::reset_interface();
    smp_pair_return_value = SMP_SUCCESS;
    BtmWithMocksTest::TearDown();
    main_thread_shut_down();
    test::mock::bluetooth_shim_is_gd_stack_started_up = false;
    bluetooth::hci::testing::mock_controller_.reset();
    com_android_bluetooth_flags_reset_flags();
    ::testing::DefaultValue<tBTM_STATUS>::Clear();
  }

  bluetooth::testing::stack::l2cap::Mock mock_stack_l2cap_interface_;
  bool (*org_is_acl_up_)(const RawAddress&, tBT_TRANSPORT) = nullptr;
};

TEST_F(BtmServiceAccessTest, InitializeAndFree) { EXPECT_TRUE(true); }

TEST_F(BtmServiceAccessTest, AddAndRemoveService) {
  uint16_t psm = BT_PSM_RFCOMM;
  uint8_t service_id = BTM_SEC_SERVICE_RFC_MUX;
  const char* service_name = "Test_Service";

  bool added = BtmServiceAccess::Get().AddService(
          true, service_name, service_id, BTM_SEC_OUT_AUTHENTICATE, psm, BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_TRUE(added);

  SecurityServiceRecord* rec = BtmServiceAccess::Get().FindFirstServRec(true, psm);
  ASSERT_NE(rec, nullptr);
  EXPECT_EQ(rec->psm, psm);

  uint8_t removed_count = BtmServiceAccess::Get().RemoveServiceById(service_id);
  EXPECT_EQ(removed_count, 1);

  rec = BtmServiceAccess::Get().FindFirstServRec(true, psm);
  EXPECT_EQ(rec, nullptr);
}

TEST_F(BtmServiceAccessTest, AbortAccessReq) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  p_device->sec_rec.classic_link = tSECURITY_STATE::AUTHENTICATING;
  p_device->sec_rec.p_callback = DummyCallback;

  BtmServiceAccess::Get().AbortAccessReq(bd_addr);

  EXPECT_EQ(p_device->sec_rec.classic_link, tSECURITY_STATE::IDLE);
  EXPECT_EQ(p_device->sec_rec.p_callback, nullptr);
  EXPECT_FALSE(g_callback_called);
}

TEST_F(BtmServiceAccessTest, AbortAccessReq_NonIdleState) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  p_device->sec_rec.classic_link = tSECURITY_STATE::DELAY_FOR_ENC;
  p_device->sec_rec.p_callback = DummyCallback;

  BtmServiceAccess::Get().AbortAccessReq(bd_addr);

  EXPECT_EQ(p_device->sec_rec.classic_link, tSECURITY_STATE::IDLE);
  EXPECT_EQ(p_device->sec_rec.p_callback, nullptr);
  EXPECT_FALSE(g_callback_called);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_Unsupported) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = BT_PSM_RFCOMM;

  tBTM_STATUS res = BtmServiceAccess::Get().L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_BR_EDR,
                                                           DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_SDP) {
  RawAddress bd_addr("11:22:33:44:55:66");
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();
  bool added = serv_acc.AddService(true, "", 0, BTM_SEC_OUT_AUTHENTICATE, BT_PSM_SDP, 0, 1);
  EXPECT_TRUE(added);

  tBTM_STATUS res = serv_acc.L2capAccessReq(bd_addr, BT_PSM_SDP, true, BT_TRANSPORT_BR_EDR,
                                            DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_SUCCESS_NO_SECURITY);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  p_device->sec_rec.sec_flags =
          BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED | BTM_SEC_NAME_KNOWN;
  p_device->sm4 = BTM_SM4_KNOWN;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, CheckPendingReqs_empty) { BtmServiceAccess::Get().CheckPendingReqs(); }

TEST_F(BtmServiceAccessTest, RequestServiceAccess_NotEncrypted_EncryptRequired) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_NAME_KNOWN;
  p_device->sm4 = BTM_SM4_KNOWN;
  p_device->sec_rec.classic_link = tSECURITY_STATE::IDLE;
  p_device->hci_handle = 0x1234;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STARTED);
  EXPECT_EQ(p_device->sec_rec.classic_link, tSECURITY_STATE::ENCRYPTING);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_TempBond) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED |
                                BTM_SEC_NAME_KNOWN | BTM_SEC_LINK_KEY_KNOWN;
  p_device->sec_rec.persistent = false;
  p_device->sm4 = BTM_SM4_KNOWN;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, false, BTM_SEC_IN_AUTHENTICATE, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_FAILED_ON_SECURITY);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_SC_Only_Mode4Level4_NotSupported) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  p_device->remote_host_supports_secure_connections = false;
  p_device->remote_controller_supports_secure_connections = false;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, false, BTM_SEC_MODE4_LEVEL4, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Encrypted_NotBonded) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);

  p_device->sec_rec.sec_flags =
          BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED | BTM_SEC_NAME_KNOWN;
  p_device->sm4 = BTM_SM4_KNOWN;
  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_NotEncrypted_NoEncryptRequired) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);

  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_NAME_KNOWN;
  p_device->sm4 = BTM_SM4_KNOWN;
  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(bd_addr, true, BTM_SEC_NONE,
                                                                 DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, CheckPendingReqs_QueueProcessing) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  p_device->hci_handle = 0x1234;
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_NAME_KNOWN;
  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  BtmSecurity::Get().change_pairing_state(BTM_PAIR_STATE_WAIT_PIN_REQ);

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STORED);

  BtmServiceAccess::Get().CheckPendingReqs();
  EXPECT_FALSE(g_callback_called);

  BtmSecurity::Get().change_pairing_state(BTM_PAIR_STATE_IDLE);
  BtmServiceAccess::Get().CheckPendingReqs();
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Incoming_Auth_Success) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  p_device->sec_rec.sec_flags =
          BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_NAME_KNOWN;
  p_device->sec_rec.persistent = true;
  p_device->sm4 = BTM_SM4_KNOWN;
  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, false, BTM_SEC_IN_AUTHENTICATE, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Incoming_16Digit_Pin_Req) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  p_device->hci_handle = 0x1234;
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_LINK_KEY_KNOWN;
  p_device->sm4 = BTM_SM4_KNOWN;
  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SERVICE;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, false, BTM_SEC_IN_MIN_16_DIGIT_PIN, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STARTED);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Mode4Level4_P256_Success) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED |
                                BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_NAME_KNOWN;
  p_device->sec_rec.persistent = true;
  p_device->sm4 = BTM_SM4_TRUE;  // SM4 enabled
  p_device->sec_rec.link_key_type = BTM_LKEY_TYPE_AUTH_COMB_P_256;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SC;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_MODE4_LEVEL4 | BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT,
          DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Mode4Level4_P256_Upgrade) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  p_device->hci_handle = 0x1234;
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED |
                                BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_LINK_KEY_AUTHED |
                                BTM_SEC_NAME_KNOWN;
  p_device->sec_rec.persistent = true;
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.link_key_type = BTM_LKEY_TYPE_AUTH_COMB;  // Not P_256

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SC;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_MODE4_LEVEL4 | BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT,
          DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STARTED);
  EXPECT_TRUE(p_device->sm4 & BTM_SM4_UPGRADE);
  EXPECT_FALSE(p_device->sec_rec.sec_flags & BTM_SEC_LINK_KEY_KNOWN);
  EXPECT_FALSE(p_device->sec_rec.sec_flags & BTM_SEC_LINK_KEY_AUTHED);
  EXPECT_FALSE(p_device->sec_rec.sec_flags & BTM_SEC_AUTHENTICATED);
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Pairing_In_Progress) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  BtmSecurity::Get().change_pairing_state(BTM_PAIR_STATE_WAIT_PIN_REQ);

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STORED);
  BtmSecurity::Get().change_pairing_state(BTM_PAIR_STATE_IDLE);  // cleanup
}

TEST_F(BtmServiceAccessTest, RequestServiceAccess_Unknown_SM4) {
  RawAddress bd_addr("11:22:33:44:55:66");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  p_device->sm4 = 0;  // Not known
  p_device->hci_handle = 0x0001;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STARTED);
}

TEST_F(BtmServiceAccessTest, ServiceRecordMatching) {
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add service 1
  bool added1 = serv_acc.AddService(true, "Service1", 1, BTM_SEC_OUT_AUTHENTICATE, 0x1001,
                                    BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_TRUE(added1);

  // Add service 1 again (same parameters) -> should match and reuse
  bool added2 = serv_acc.AddService(true, "Service1", 1, BTM_SEC_OUT_AUTHENTICATE, 0x1001,
                                    BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_TRUE(added2);

  // Add service 1 with different security level -> should still match and reuse
  // (and update security flags)
  bool added3 = serv_acc.AddService(true, "Service1", 1, BTM_SEC_OUT_ENCRYPT, 0x1001,
                                    BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_TRUE(added3);

  // Verify it was updated and we can find it
  SecurityServiceRecord* rec = serv_acc.FindFirstServRec(true, 0x1001);
  ASSERT_NE(rec, nullptr);
  EXPECT_TRUE(rec->security_flags & BTM_SEC_IN_USE);
}

TEST_F(BtmServiceAccessTest, ServiceRecordMaxLimit) {
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Fill up the records (BTM_SEC_MAX_SERVICE_RECORDS is 32)
  for (int i = 0; i < BTM_SEC_MAX_SERVICE_RECORDS; i++) {
    std::string name = "Service_" + std::to_string(i);
    // Use different PSMs to make them distinct
    uint16_t psm = 0x1000 + i;
    uint8_t service_id = i + 1;  // 0 might mean "any" or have special meaning, let's use non-zero
    bool added = serv_acc.AddService(true, name.c_str(), service_id, BTM_SEC_OUT_AUTHENTICATE, psm,
                                     BTM_SEC_PROTO_RFCOMM, 1);
    EXPECT_TRUE(added) << "Failed to add service " << i;
  }

  // Try to add 33rd distinct service -> should fail
  bool added_33 = serv_acc.AddService(true, "Service_32", 33, BTM_SEC_OUT_AUTHENTICATE, 0x1000 + 32,
                                      BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_FALSE(added_33);

  // Try to add one of the existing services again (matching) -> should succeed because it reuses
  // Service_0 was added with service_id = 1, psm = 0x1000, name = "Service_0"
  bool added_reuse = serv_acc.AddService(true, "Service_0", 1, BTM_SEC_OUT_AUTHENTICATE, 0x1000,
                                         BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_TRUE(added_reuse);

  // Remove one service
  uint8_t removed = serv_acc.RemoveServiceById(1);  // Removes Service_0 (service_id = 1)
  EXPECT_EQ(removed, 1);

  // Now we should be able to add the 33rd service (which becomes 32nd active)
  added_33 = serv_acc.AddService(true, "Service_32", 33, BTM_SEC_OUT_AUTHENTICATE, 0x1000 + 32,
                                 BTM_SEC_PROTO_RFCOMM, 1);
  EXPECT_TRUE(added_33);
}

// SM4 Acceptor Auth Check Tests

TEST_F(BtmServiceAccessTest, L2capAccessReq_SM4_Acceptor_FlagTrue_NoDelay) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Set flag to true
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(true);

  // Add incoming service that requires encryption
  bool added = serv_acc.AddService(false, "Service", 1, BTM_SEC_IN_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record, make it SM4, but NOT encrypted/authenticated.
  // Set NAME_KNOWN to bypass name request.
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_NAME_KNOWN;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  // Mock BTM_GetHCIConnHandle to return a valid handle
  auto org_get_hci_handle = get_btm_client_interface().peer.BTM_GetHCIConnHandle;
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = [](const RawAddress&, tBT_TRANSPORT) {
    return (uint16_t)0x0001;
  };

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_BR_EDR, DummyCallback, nullptr);

  // Restore mock
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = org_get_hci_handle;

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STARTED);  // It should start security
  EXPECT_FALSE(g_callback_called);               // Callback not called immediately
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_SM4_Acceptor_FlagFalse_Delay) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Set flag to false
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(false);

  // Add incoming service that requires encryption
  bool added = serv_acc.AddService(false, "Service", 1, BTM_SEC_IN_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record, make it SM4, but NOT encrypted/authenticated
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_BR_EDR, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_TRUE(g_callback_called);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_DELAY_CHECK);
  EXPECT_EQ(p_device->sec_rec.classic_link, tSECURITY_STATE::DELAY_FOR_ENC);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_SM4_Acceptor_FlagFalse_AlreadySecure_NoDelay) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Set flag to false
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(false);

  // Add incoming service that requires encryption
  bool added = serv_acc.AddService(false, "Service", 1, BTM_SEC_IN_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record, make it SM4, and ALREADY encrypted/authenticated.
  // Set NAME_KNOWN to bypass name request.
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.sec_flags =
          BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED | BTM_SEC_NAME_KNOWN;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  // Mock BTM_GetHCIConnHandle to return a valid handle
  auto org_get_hci_handle = get_btm_client_interface().peer.BTM_GetHCIConnHandle;
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = [](const RawAddress&, tBT_TRANSPORT) {
    return (uint16_t)0x0001;
  };

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_BR_EDR, DummyCallback, nullptr);

  // Restore mock
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = org_get_hci_handle;

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_TRUE(g_callback_called);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_NE(p_device->sec_rec.classic_link, tSECURITY_STATE::DELAY_FOR_ENC);
}

// LE Security Tests

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_Incoming_NotEncrypted_EncryptRequired) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add incoming service that requires encryption
  bool added = serv_acc.AddService(false, "LE_Service", 1, BTM_SEC_IN_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record and make sure it is NOT encrypted
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_NOT_ENCRYPTED);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_Incoming_NotBonded_AuthRequired) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add incoming service that requires authentication
  bool added = serv_acc.AddService(false, "LE_Service", 1, BTM_SEC_IN_AUTHENTICATE, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record, make it encrypted but NOT bonded
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_ENCRYPTED;
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_NONE;  // Not bonded

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_NOT_AUTHENTICATED);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_NoSecurityRequired) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add service with no security requirements
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_NONE, psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_TRUE(g_callback_called);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_DetermineAction_OK) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add service with security requirements (MITM)
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM,
                              psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record and set security flags to satisfy MITM requirements
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_ENCRYPTED;
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_AUTHENTICATED;
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_AUTHED;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_TRUE(g_callback_called);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_DetermineAction_EncryptPending) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add service with security requirements
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM,
                              psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record and set le_link to AUTHENTICATING to force DISCARD
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->ble_hci_handle = 0x0001;
  p_device->sec_rec.le_link = tSECURITY_STATE::AUTHENTICATING;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  // Callback should NOT be called yet (pending)
  sync_main_handler();
  EXPECT_FALSE(g_callback_called);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_DetermineAction_EncryptNoMitm) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Service requires encryption but NO MITM
  bool added = serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_OUT_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->ble_hci_handle = 0x0001;
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;   // Not encrypted
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_NONE;  // Not bonded
  p_device->role_central = true;                          // Central

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  sync_main_handler();
  EXPECT_FALSE(g_callback_called);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_DetermineAction_EncryptMitm) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Service requires MITM
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM,
                              psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->ble_hci_handle = 0x0001;
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;        // Not encrypted
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_LINK_KEY_AUTHED;  // Not MITM authed
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_NONE;       // Not bonded
  p_device->role_central = true;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  sync_main_handler();
  EXPECT_FALSE(g_callback_called);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_LE_DetermineAction_Encrypt) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Service requires MITM
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM,
                              psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->ble_hci_handle = 0x0001;
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;          // Not encrypted
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_AUTHED;     // Authenticated key known
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_KNOWN;      // Key known
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;         // Bonded
  p_device->sec_rec.ble_keys.sec_level = SMP_SEC_AUTHENTICATED;  // Bond is authenticated
  p_device->role_central = true;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  sync_main_handler();
  EXPECT_FALSE(g_callback_called);
}

TEST_F(BtmServiceAccessTest, BTM_LeL2capAccessReq_Delegation) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add service with no security requirements
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_NONE, psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  // Call via SecurityClientInterface
  tBTM_STATUS res = get_security_client_interface().BTM_LeL2capAccessReq(bd_addr, psm, true,
                                                                         DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_TRUE(g_callback_called);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_NullCallback_Unsupported) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // No service registered

  // Call with nullptr callback, should not crash
  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_BR_EDR, nullptr, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_NullCallback_SDP) {
  RawAddress bd_addr("11:22:33:44:55:66");
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // SDP needs to be registered
  bool added = serv_acc.AddService(true, "", 0, BTM_SEC_OUT_AUTHENTICATE, BT_PSM_SDP, 0, 1);
  ASSERT_TRUE(added);

  // Call with nullptr callback, should not crash
  tBTM_STATUS res = serv_acc.L2capAccessReq(bd_addr, BT_PSM_SDP, false, BT_TRANSPORT_BR_EDR,
                                            nullptr, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_NullCallback_LE_Success) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add service with no security requirements
  bool added =
          serv_acc.AddService(true, "LE_Service", 1, BTM_SEC_NONE, psm, BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  // Call with nullptr callback, should not crash
  tBTM_STATUS res = serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_LE, nullptr, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_NullCallback_SM4_Acceptor_Delay) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Set flag to false
  set_com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req(false);

  // Add incoming service that requires encryption
  bool added = serv_acc.AddService(false, "Service", 1, BTM_SEC_IN_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record, make it SM4, but NOT encrypted/authenticated
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  // Call with nullptr callback, should not crash
  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_BR_EDR, nullptr, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
  EXPECT_EQ(p_device->sec_rec.classic_link, tSECURITY_STATE::DELAY_FOR_ENC);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_NullCallback_ImmediateSuccess) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add incoming service that requires encryption
  bool added = serv_acc.AddService(false, "Service", 1, BTM_SEC_IN_ENCRYPT, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  // Allocate device record, make it SM4, and ALREADY encrypted/authenticated.
  // Set NAME_KNOWN to bypass name request.
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.sec_flags =
          BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED | BTM_SEC_NAME_KNOWN;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  // Mock BTM_GetHCIConnHandle to return a valid handle
  auto org_get_hci_handle = get_btm_client_interface().peer.BTM_GetHCIConnHandle;
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = [](const RawAddress&, tBT_TRANSPORT) {
    return (uint16_t)0x0001;
  };

  // Call with nullptr callback, should not crash
  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, false, BT_TRANSPORT_BR_EDR, nullptr, nullptr);

  // Restore mock
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = org_get_hci_handle;

  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_ModeSC_Level4Flags) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = 0x1001;
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();

  // Add outgoing service
  bool added = serv_acc.AddService(true, "Service_SC", 1, BTM_SEC_OUT_AUTHENTICATE, psm,
                                   BTM_SEC_PROTO_RFCOMM, 1);
  ASSERT_TRUE(added);

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);
  p_device->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED |
                                BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_NAME_KNOWN;
  p_device->sm4 = BTM_SM4_TRUE;
  p_device->sec_rec.link_key_type = BTM_LKEY_TYPE_AUTH_COMB_P_256;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SC;

  tBTM_STATUS res =
          serv_acc.L2capAccessReq(bd_addr, psm, true, BT_TRANSPORT_BR_EDR, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_SUCCESS);
}

TEST_F(BtmServiceAccessTest, ScSupported_RemoteNotSupported) {
  RawAddress bd_addr("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(p_device, nullptr);

  // Remote device does not support secure connections
  p_device->remote_host_supports_secure_connections = false;
  p_device->remote_controller_supports_secure_connections = true;

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SC;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, false, BTM_SEC_MODE4_LEVEL4, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
}
