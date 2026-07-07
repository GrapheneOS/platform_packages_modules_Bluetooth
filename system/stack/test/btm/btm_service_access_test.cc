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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "hci/controller_mock.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_security.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/main_thread.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/mock/mock_main_shim_entry.h"

using namespace bluetooth;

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

    BtmSecurity::Get().Init();
    BtmServiceAccess::Get().Init();
    g_callback_called = false;
    g_received_status = tBTM_STATUS::BTM_SUCCESS;
  }

  void TearDown() override {
    BtmServiceAccess::Get().Free();
    BtmSecurity::Get().Free();
    BtmWithMocksTest::TearDown();
    main_thread_shut_down();
    test::mock::bluetooth_shim_is_gd_stack_started_up = false;
    bluetooth::hci::testing::mock_controller_.reset();
    ::testing::DefaultValue<tBTM_STATUS>::Clear();
  }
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

TEST_F(BtmServiceAccessTest, L2capAccessReq_Unsupported) {
  RawAddress bd_addr("11:22:33:44:55:66");
  uint16_t psm = BT_PSM_RFCOMM;

  tBTM_STATUS res =
          BtmServiceAccess::Get().L2capAccessReq(bd_addr, psm, true, DummyCallback, nullptr);
  EXPECT_EQ(res, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
  EXPECT_EQ(g_received_status, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
}

TEST_F(BtmServiceAccessTest, L2capAccessReq_SDP) {
  RawAddress bd_addr("11:22:33:44:55:66");
  BtmServiceAccess& serv_acc = BtmServiceAccess::Get();
  bool added = serv_acc.AddService(true, "", 0, BTM_SEC_OUT_AUTHENTICATE, BT_PSM_SDP, 0, 1);
  EXPECT_TRUE(added);

  tBTM_STATUS res = serv_acc.L2capAccessReq(bd_addr, BT_PSM_SDP, true, DummyCallback, nullptr);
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

  p_device->sec_rec.sec_flags =
          BTM_SEC_IN_USE | BTM_SEC_AUTHENTICATED | BTM_SEC_ENCRYPTED | BTM_SEC_NAME_KNOWN;
  p_device->sec_rec.bond_type = BOND_TYPE_TEMPORARY;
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
  p_device->sec_rec.bond_type = BOND_TYPE_PERSISTENT;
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
  p_device->sec_rec.bond_type = BOND_TYPE_PERSISTENT;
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

  BtmSecurity::Get().security_mode_ = BTM_SEC_MODE_SP;

  tBTM_STATUS res = BtmServiceAccess::Get().RequestServiceAccess(
          bd_addr, true, BTM_SEC_OUT_AUTHENTICATE, DummyCallback, nullptr);

  EXPECT_EQ(res, tBTM_STATUS::BTM_CMD_STARTED);
}
