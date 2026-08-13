/*
 * Copyright 2025 The Android Open Source Project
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

#include <bluetooth/types/address.h>
#include <bluetooth/types/hci_role.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "btm_status.h"
#include "hci/controller_mock.h"
#include "stack/btm/btm_ble_sec.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_security.h"
#include "stack/include/ble_hci_link_interface.h"
#include "stack/include/btm_ble_sec_api_types.h"
#include "stack/include/btm_sec_api.h"
#include "stack/include/main_thread.h"
#include "stack/include/smp_api_types.h"
#include "stack/mock/mock_stack_hcic_hciblecmds.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/common/mock_functions.h"
#include "test/mock/mock_main_shim_entry.h"

using namespace bluetooth;
using ::testing::_;
using ::testing::Return;

class MockBtmLeCallback {
public:
  MOCK_METHOD(tBTM_STATUS, Callback,
              (tBTM_LE_EVT event, const RawAddress& bda, tBTM_LE_EVT_DATA* p_data));
};

static MockBtmLeCallback* p_mock_le_callback = nullptr;

static tBTM_STATUS StaticLeCallback(tBTM_LE_EVT event, const RawAddress& bda,
                                    tBTM_LE_EVT_DATA* p_data) {
  if (p_mock_le_callback) {
    return p_mock_le_callback->Callback(event, bda, p_data);
  }
  return tBTM_STATUS::BTM_SUCCESS;
}

static tBTM_STATUS StaticPinCallback(const RawAddress&, const DEV_CLASS&, const BD_NAME&, bool,
                                     PairingAlgorithm) {
  return tBTM_STATUS::BTM_SUCCESS;
}

static tBTM_STATUS StaticLinkKeyCallback(const RawAddress&, const BD_NAME&, const LinkKey&, uint8_t,
                                         std::optional<PairingVariant>) {
  return tBTM_STATUS::BTM_SUCCESS;
}

static void StaticAuthCompleteCallback(const RawAddress&, const BD_NAME&, tHCI_REASON) {}

static void StaticBondCancelCmplCallback(tBTM_STATUS) {}

static tBTM_STATUS StaticSpCallback(tBTM_SP_EVT, tBTM_SP_EVT_DATA*) {
  return tBTM_STATUS::BTM_SUCCESS;
}

static void StaticLeKeyCallback(uint8_t, tBTM_BLE_LOCAL_KEYS*) {}

static tBTM_STATUS StaticSirkVerificationCallback(const RawAddress&) {
  return tBTM_STATUS::BTM_SUCCESS;
}

class MockBtmTakCallback {
public:
  MOCK_METHOD(void, Callback, (const RawAddress& bd_addr, TakState state, tBTM_STATUS status));
};

static MockBtmTakCallback* p_mock_tak_callback = nullptr;

static void StaticTakCallback(const RawAddress& bd_addr, TakState state, tBTM_STATUS status) {
  if (p_mock_tak_callback) {
    p_mock_tak_callback->Callback(bd_addr, state, status);
  }
}

static BtmAppReg kAppReg = {
        .pin_callback = StaticPinCallback,
        .link_key_callback = StaticLinkKeyCallback,
        .auth_complete_callback = StaticAuthCompleteCallback,
        .bond_cancel_cmpl_callback = StaticBondCancelCmplCallback,
        .sp_callback = StaticSpCallback,
        .le_callback = StaticLeCallback,
        .le_key_callback = StaticLeKeyCallback,
        .sirk_verification_callback = StaticSirkVerificationCallback,
        .tak_callback = StaticTakCallback,
};

class StackBtmBleSecTest : public BtmWithMocksTest {
protected:
  void SetUp() override {
    main_thread_start_up();
    BtmWithMocksTest::SetUp();
    get_security_client_interface().BTM_Sec_Init();
    p_mock_le_callback = &mock_le_callback_;
    p_mock_tak_callback = &mock_tak_callback_;
    BtmSecurity::Get().app_ = &kAppReg;
  }

  void TearDown() override {
    BtmSecurity::Get().app_ = nullptr;
    p_mock_tak_callback = nullptr;
    p_mock_le_callback = nullptr;
    get_security_client_interface().BTM_Sec_Free();
    BtmWithMocksTest::TearDown();
    main_thread_shut_down();
  }

  MockBtmLeCallback mock_le_callback_;
  MockBtmTakCallback mock_tak_callback_;

  void SetupDeviceForAuthReq(BtmDevice* p_device, PairingAlgorithm algo) {
    BtmSecurity::Get().link_spec_.addrt.bda = RawAddress::kAny;  // Not pairing
    p_device->role_central = false;
    p_device->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_KNOWN;
    p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;
    p_device->sec_rec.le_link = tSECURITY_STATE::AUTHENTICATING;
    p_device->sec_rec.ble_pairing_algorithm = algo;
  }
};

TEST_F(StackBtmBleSecTest, btm_ble_user_confirmation_req_pairing_state_busy_without_flag) {
  set_com_android_bluetooth_flags_prevent_btm_sec_cb_overwrite_during_pairing(false);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().pairing_state_ = BTM_PAIR_STATE_GET_REM_NAME;
  BtmSecurity::Get().pairing_flags_ = 0;

  tSMP_EVT_DATA smp_data;
  smp_data.passkey = 123456;

  EXPECT_CALL(mock_le_callback_,
              Callback(static_cast<tBTM_LE_EVT>(SMP_PASSKEY_REQ_EVT), bd_addr, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  btm_proc_smp_cback(SMP_PASSKEY_REQ_EVT, bd_addr, &smp_data);

  EXPECT_TRUE(p_device->sec_rec.sec_flags & BTM_SEC_LE_AUTHENTICATED);
  EXPECT_EQ(tSECURITY_STATE::AUTHENTICATING, p_device->sec_rec.le_link);
  EXPECT_EQ(bd_addr, BtmSecurity::Get().link_spec_.addrt.bda);
  EXPECT_EQ(BT_TRANSPORT_LE, BtmSecurity::Get().link_spec_.transport);
  EXPECT_TRUE(BtmSecurity::Get().pairing_flags_ & BTM_PAIR_FLAGS_LE_ACTIVE);
}

TEST_F(StackBtmBleSecTest, btm_ble_sec_req_pairing_state_idle) {
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().pairing_state_ = BTM_PAIR_STATE_IDLE;
  BtmSecurity::Get().pairing_flags_ = 0;

  tSMP_EVT_DATA smp_data;

  EXPECT_CALL(mock_le_callback_,
              Callback(static_cast<tBTM_LE_EVT>(SMP_SEC_REQUEST_EVT), bd_addr, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  btm_proc_smp_cback(SMP_SEC_REQUEST_EVT, bd_addr, &smp_data);

  EXPECT_EQ(tSECURITY_STATE::AUTHENTICATING, p_device->sec_rec.le_link);
  EXPECT_EQ(bd_addr, BtmSecurity::Get().link_spec_.addrt.bda);
  EXPECT_EQ(BT_TRANSPORT_LE, BtmSecurity::Get().link_spec_.transport);
  EXPECT_TRUE(BtmSecurity::Get().pairing_flags_ & BTM_PAIR_FLAGS_LE_ACTIVE);
}

TEST_F(StackBtmBleSecTest, btm_ble_sec_req_pairing_state_busy) {
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().pairing_state_ = BTM_PAIR_STATE_GET_REM_NAME;
  BtmSecurity::Get().pairing_flags_ = 0;

  tSMP_EVT_DATA smp_data;

  EXPECT_CALL(mock_le_callback_,
              Callback(static_cast<tBTM_LE_EVT>(SMP_SEC_REQUEST_EVT), bd_addr, _))
          .Times(0);

  btm_proc_smp_cback(SMP_SEC_REQUEST_EVT, bd_addr, &smp_data);

  // Ensure link_spec was NOT updated to the new device
  EXPECT_NE(tSECURITY_STATE::AUTHENTICATING, p_device->sec_rec.le_link);
  EXPECT_NE(bd_addr, BtmSecurity::Get().link_spec_.addrt.bda);
  EXPECT_FALSE(BtmSecurity::Get().pairing_flags_ & BTM_PAIR_FLAGS_LE_ACTIVE);
}

TEST_F(StackBtmBleSecTest, btm_ble_consent_req_pairing_state_busy_without_flag) {
  set_com_android_bluetooth_flags_prevent_btm_sec_cb_overwrite_during_pairing(false);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().pairing_state_ = BTM_PAIR_STATE_GET_REM_NAME;
  BtmSecurity::Get().pairing_flags_ = 0;

  tSMP_EVT_DATA smp_data;

  EXPECT_CALL(mock_le_callback_,
              Callback(static_cast<tBTM_LE_EVT>(SMP_CONSENT_REQ_EVT), bd_addr, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  btm_proc_smp_cback(SMP_CONSENT_REQ_EVT, bd_addr, &smp_data);

  EXPECT_EQ(bd_addr, BtmSecurity::Get().link_spec_.addrt.bda);
  EXPECT_EQ(BT_TRANSPORT_LE, BtmSecurity::Get().link_spec_.transport);
  EXPECT_TRUE(BtmSecurity::Get().pairing_flags_ & BTM_PAIR_FLAGS_LE_ACTIVE);
}

class StackBtmBleSecParamTest
    : public StackBtmBleSecTest,
      public ::testing::WithParamInterface<std::tuple<tBTM_PAIRING_STATE, bool, tBT_TRANSPORT>> {
protected:
  void SetUp() override {
    StackBtmBleSecTest::SetUp();
    set_com_android_bluetooth_flags_prevent_btm_sec_cb_overwrite_during_pairing(true);
  }
};

TEST_P(StackBtmBleSecParamTest, btm_ble_user_confirmation_req) {
  auto [pairing_state, is_same_addr, transport] = GetParam();

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  const RawAddress other_addr = RawAddress("66:55:44:33:22:11");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().pairing_state_ = pairing_state;
  BtmSecurity::Get().link_spec_.addrt.bda = is_same_addr ? bd_addr : other_addr;
  BtmSecurity::Get().link_spec_.transport = transport;
  BtmSecurity::Get().pairing_flags_ = 0;

  bool expect_processed = true;
  if (pairing_state != BTM_PAIR_STATE_IDLE) {
    if (!is_same_addr || transport != BT_TRANSPORT_LE) {
      expect_processed = false;
    }
  }

  tSMP_EVT_DATA smp_data;
  smp_data.passkey = 123456;

  if (expect_processed) {
    EXPECT_CALL(mock_le_callback_,
                Callback(static_cast<tBTM_LE_EVT>(SMP_PASSKEY_REQ_EVT), bd_addr, _))
            .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));
  } else {
    EXPECT_CALL(mock_le_callback_,
                Callback(static_cast<tBTM_LE_EVT>(SMP_PASSKEY_REQ_EVT), bd_addr, _))
            .Times(0);
  }

  btm_proc_smp_cback(SMP_PASSKEY_REQ_EVT, bd_addr, &smp_data);

  if (expect_processed) {
    EXPECT_TRUE(p_device->sec_rec.sec_flags & BTM_SEC_LE_AUTHENTICATED);
    EXPECT_EQ(tSECURITY_STATE::AUTHENTICATING, p_device->sec_rec.le_link);
    EXPECT_EQ(bd_addr, BtmSecurity::Get().link_spec_.addrt.bda);
    EXPECT_EQ(BT_TRANSPORT_LE, BtmSecurity::Get().link_spec_.transport);
    EXPECT_TRUE(BtmSecurity::Get().pairing_flags_ & BTM_PAIR_FLAGS_LE_ACTIVE);
  } else {
    EXPECT_FALSE(p_device->sec_rec.sec_flags & BTM_SEC_LE_AUTHENTICATED);
    EXPECT_NE(tSECURITY_STATE::AUTHENTICATING, p_device->sec_rec.le_link);
  }
}

TEST_P(StackBtmBleSecParamTest, btm_ble_consent_req) {
  auto [pairing_state, is_same_addr, transport] = GetParam();

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  const RawAddress other_addr = RawAddress("66:55:44:33:22:11");

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().pairing_state_ = pairing_state;
  BtmSecurity::Get().link_spec_.addrt.bda = is_same_addr ? bd_addr : other_addr;
  BtmSecurity::Get().link_spec_.transport = transport;
  BtmSecurity::Get().pairing_flags_ = 0;

  bool expect_processed = true;
  if (pairing_state != BTM_PAIR_STATE_IDLE) {
    if (!is_same_addr || transport != BT_TRANSPORT_LE) {
      expect_processed = false;
    }
  }

  tSMP_EVT_DATA smp_data;

  if (expect_processed) {
    EXPECT_CALL(mock_le_callback_,
                Callback(static_cast<tBTM_LE_EVT>(SMP_CONSENT_REQ_EVT), bd_addr, _))
            .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));
  } else {
    EXPECT_CALL(mock_le_callback_,
                Callback(static_cast<tBTM_LE_EVT>(SMP_CONSENT_REQ_EVT), bd_addr, _))
            .Times(0);
  }

  btm_proc_smp_cback(SMP_CONSENT_REQ_EVT, bd_addr, &smp_data);

  if (expect_processed) {
    EXPECT_EQ(bd_addr, BtmSecurity::Get().link_spec_.addrt.bda);
    EXPECT_EQ(BT_TRANSPORT_LE, BtmSecurity::Get().link_spec_.transport);
    EXPECT_TRUE(BtmSecurity::Get().pairing_flags_ & BTM_PAIR_FLAGS_LE_ACTIVE);
  } else {
    // If ignored, verify no unexpected state changes to current device logic
  }
}

INSTANTIATE_TEST_SUITE_P(
        StackBtmBleSecParamTest, StackBtmBleSecParamTest,
        ::testing::Combine(::testing::Values(BTM_PAIR_STATE_IDLE, BTM_PAIR_STATE_GET_REM_NAME),
                           ::testing::Bool(),
                           ::testing::Values(BT_TRANSPORT_LE, BT_TRANSPORT_BR_EDR)));

TEST_F(StackBtmBleSecTest, btm_ble_io_capabilities_req_sc_only_flag_true_paired_with_sc) {
  set_com_android_bluetooth_flags_use_pairing_algo_for_sc(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  SetupDeviceForAuthReq(p_device, PairingAlgorithm::SC);

  tSMP_EVT_DATA smp_data;
  smp_data.io_req.auth_req = 0;
  smp_data.io_req.oob_data = SMP_OOB_NONE;
  smp_data.io_req.io_cap = BtIoCap::NO_INPUT_NO_OUTPUT;

  EXPECT_CALL(mock_le_callback_, Callback(static_cast<tBTM_LE_EVT>(BTM_LE_IO_REQ_EVT), bd_addr, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  btm_proc_smp_cback(SMP_IO_CAP_REQ_EVT, bd_addr, &smp_data);

  // Verify that BTM_LE_AUTH_REQ_SC_ONLY is set
  EXPECT_TRUE(smp_data.io_req.auth_req & BTM_LE_AUTH_REQ_SC_ONLY);
}

TEST_F(StackBtmBleSecTest, btm_ble_io_capabilities_req_sc_only_flag_true_paired_with_legacy) {
  set_com_android_bluetooth_flags_use_pairing_algo_for_sc(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  SetupDeviceForAuthReq(p_device, PairingAlgorithm::LE_LEGACY);

  tSMP_EVT_DATA smp_data;
  smp_data.io_req.auth_req = 0;
  smp_data.io_req.oob_data = SMP_OOB_NONE;
  smp_data.io_req.io_cap = BtIoCap::NO_INPUT_NO_OUTPUT;

  EXPECT_CALL(mock_le_callback_, Callback(static_cast<tBTM_LE_EVT>(BTM_LE_IO_REQ_EVT), bd_addr, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  btm_proc_smp_cback(SMP_IO_CAP_REQ_EVT, bd_addr, &smp_data);

  // Verify that BTM_LE_AUTH_REQ_SC_ONLY is NOT set
  EXPECT_FALSE(smp_data.io_req.auth_req & BTM_LE_AUTH_REQ_SC_ONLY);
}

TEST_F(StackBtmBleSecTest, btm_ble_smp_encrypt_req_cmplt_evt) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->role_central = false;  // Peripheral

  tSMP_EVT_DATA smp_data;
  smp_data.encrypt_req_cmplt.reason = SMP_CONN_TOUT;
  smp_data.encrypt_req_cmplt.sec_level = SMP_SEC_NONE;

  EXPECT_CALL(mock_le_callback_, Callback(_, _, _)).Times(0);

  btm_proc_smp_cback(SMP_ENCRYPT_REQ_CMPLT_EVT, bd_addr, &smp_data);
}

TEST_F(StackBtmBleSecTest, btm_ble_smp_encrypt_req_cmplt_evt_success) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->role_central = false;

  tSMP_EVT_DATA smp_data;
  smp_data.encrypt_req_cmplt.reason = SMP_SUCCESS;
  smp_data.encrypt_req_cmplt.sec_level = SMP_SEC_AUTHENTICATED;

  EXPECT_CALL(mock_le_callback_, Callback(_, _, _)).Times(0);

  btm_proc_smp_cback(SMP_ENCRYPT_REQ_CMPLT_EVT, bd_addr, &smp_data);
}

TEST_F(StackBtmBleSecTest, btm_ble_smp_encrypt_req_cmplt_evt_already_enc) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_ENCRYPTED;  // is_le_device_encrypted() true
  p_device->role_central = false;

  tSMP_EVT_DATA smp_data;
  smp_data.encrypt_req_cmplt.reason = SMP_PAIR_AUTH_FAIL;
  smp_data.encrypt_req_cmplt.sec_level = SMP_SEC_NONE;

  EXPECT_CALL(mock_le_callback_, Callback(_, _, _)).Times(0);

  btm_proc_smp_cback(SMP_ENCRYPT_REQ_CMPLT_EVT, bd_addr, &smp_data);
}

TEST_F(StackBtmBleSecTest, btm_ble_smp_encrypt_req_cmplt_evt_role_central) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->role_central = true;  // Central

  tSMP_EVT_DATA smp_data;
  smp_data.encrypt_req_cmplt.reason = SMP_PAIR_AUTH_FAIL;
  smp_data.encrypt_req_cmplt.sec_level = SMP_SEC_NONE;

  EXPECT_CALL(mock_le_callback_, Callback(_, _, _)).Times(0);

  btm_proc_smp_cback(SMP_ENCRYPT_REQ_CMPLT_EVT, bd_addr, &smp_data);
}

TEST_F(StackBtmBleSecTest, btm_ble_complt_evt_ignore_central_refresh_fail) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  BtmSecurity::Get().link_spec_.addrt.bda = RawAddress("66:55:44:33:22:11");
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_KNOWN;
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_ENCRYPTED;  // is_le_device_encrypted()

  tSMP_EVT_DATA smp_data;
  smp_data.cmplt.reason = SMP_PAIR_AUTH_FAIL;
  smp_data.cmplt.smp_over_br = false;

  EXPECT_CALL(mock_le_callback_, Callback(_, _, _)).Times(0);

  btm_proc_smp_cback(SMP_COMPLT_EVT, bd_addr, &smp_data);
}

TEST_F(StackBtmBleSecTest, btm_send_start_encryption_command_helper_v2) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(true);

  // Initialize mock controller
  bluetooth::hci::testing::mock_controller_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          IsSupported(bluetooth::hci::OpCode::LE_START_ENCRYPTION_V2))
          .WillByDefault(Return(true));
  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(true));

  // Mock HciInterface EnqueueCommand for V2
  bluetooth::hci::testing::mock_hci_layer_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockHciLayer>>();
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_,
              EnqueueCommand(::testing::An<std::unique_ptr<bluetooth::hci::CommandBuilder>>(),
                             ::testing::An<bluetooth::common::ContextualOnceCallback<void(
                                     const bluetooth::hci::CommandStatusView&)>>()))
          .Times(1);

  bool start_enc_v1_called = false;
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body =
          [&start_enc_v1_called](uint16_t, Octet8, uint16_t, const Octet16&) {
            start_enc_v1_called = true;
          };

  Octet8 dummy_rand = {0};
  Octet16 dummy_ltk = {0};
  btm_send_start_encryption_command_helper(0x1234, dummy_rand, 0, dummy_ltk);

  EXPECT_FALSE(start_enc_v1_called);

  // Cleanup
  bluetooth::hci::testing::mock_controller_.reset();
  bluetooth::hci::testing::mock_hci_layer_.reset();
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body = {};
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);
}

TEST_F(StackBtmBleSecTest, btm_send_start_encryption_command_helper_v1_fallback) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);

  // Initialize mock controller
  bluetooth::hci::testing::mock_controller_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          IsSupported(bluetooth::hci::OpCode::LE_START_ENCRYPTION_V2))
          .WillByDefault(Return(false));
  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(false));

  // Mock HciInterface EnqueueCommand should not be called for V2
  bluetooth::hci::testing::mock_hci_layer_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockHciLayer>>();
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_,
              EnqueueCommand(::testing::An<std::unique_ptr<bluetooth::hci::CommandBuilder>>(),
                             ::testing::An<bluetooth::common::ContextualOnceCallback<void(
                                     const bluetooth::hci::CommandStatusView&)>>()))
          .Times(0);

  bool start_enc_v1_called = false;
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body =
          [&start_enc_v1_called](uint16_t handle, [[maybe_unused]] Octet8 rand,
                                 [[maybe_unused]] uint16_t ediv,
                                 [[maybe_unused]] const Octet16& ltk) {
            start_enc_v1_called = true;
            EXPECT_EQ(handle, 0x1234);
          };

  Octet8 dummy_rand = {0};
  Octet16 dummy_ltk = {0};
  btm_send_start_encryption_command_helper(0x1234, dummy_rand, 0, dummy_ltk);

  EXPECT_TRUE(start_enc_v1_called);

  // Cleanup
  bluetooth::hci::testing::mock_controller_.reset();
  bluetooth::hci::testing::mock_hci_layer_.reset();
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body = {};
}

TEST_F(StackBtmBleSecTest, btm_send_start_encryption_command_helper_v1_flag_disabled) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);

  // Initialize mock controller
  bluetooth::hci::testing::mock_controller_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          IsSupported(bluetooth::hci::OpCode::LE_START_ENCRYPTION_V2))
          .WillByDefault(Return(true));

  // Mock HciInterface EnqueueCommand should not be called for V2
  bluetooth::hci::testing::mock_hci_layer_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockHciLayer>>();
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_,
              EnqueueCommand(::testing::An<std::unique_ptr<bluetooth::hci::CommandBuilder>>(),
                             ::testing::An<bluetooth::common::ContextualOnceCallback<void(
                                     const bluetooth::hci::CommandStatusView&)>>()))
          .Times(0);

  bool start_enc_v1_called = false;
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body =
          [&start_enc_v1_called](uint16_t handle, [[maybe_unused]] Octet8 rand,
                                 [[maybe_unused]] uint16_t ediv,
                                 [[maybe_unused]] const Octet16& ltk) {
            start_enc_v1_called = true;
            EXPECT_EQ(handle, 0x1234);
          };

  Octet8 dummy_rand = {0};
  Octet16 dummy_ltk = {0};
  btm_send_start_encryption_command_helper(0x1234, dummy_rand, 0, dummy_ltk);

  EXPECT_TRUE(start_enc_v1_called);

  // Cleanup
  bluetooth::hci::testing::mock_controller_.reset();
  bluetooth::hci::testing::mock_hci_layer_.reset();
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body = {};
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption) {
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");

  // 1. null device
  EXPECT_EQ(tBTM_STATUS::BTM_WRONG_MODE,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT, HCI_ROLE_CENTRAL));

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  // 2. invalid mode
  EXPECT_EQ(tBTM_STATUS::BTM_WRONG_MODE,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_NONE, HCI_ROLE_CENTRAL));

  // 3. already encrypted
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_ENCRYPTED;  // is_le_device_encrypted() flag
  EXPECT_EQ(tBTM_STATUS::BTM_SUCCESS,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT, HCI_ROLE_CENTRAL));
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_smp_pair_fallback) {
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  // By default without key materials, sec_req_act will evaluate to BTM_BLE_SEC_REQ_ACT_PAIR
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;

  int initial_smp_pair_calls = get_func_call_count("SMP_Pair");
  int initial_smp_encrypt_calls = get_func_call_count("SMP_EncryptRequest");

  // Since it evaluates to PAIR, the flag doesn't bypass SMP_Pair.
  // It should fallback to SMP_Pair safely.
  set_com_android_bluetooth_flags_separate_smp_encryption_request(false);
  EXPECT_EQ(tBTM_STATUS::BTM_NO_RESOURCES,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT_NO_MITM, HCI_ROLE_PERIPHERAL));

  EXPECT_EQ(get_func_call_count("SMP_Pair"), initial_smp_pair_calls + 1);
  EXPECT_EQ(get_func_call_count("SMP_EncryptRequest"), initial_smp_encrypt_calls);
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_smp_encrypt_request) {
  const RawAddress bd_addr = RawAddress("55:44:33:22:11:00");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  // We want to force btm_ble_link_sec_check to return BTM_BLE_SEC_REQ_ACT_ENCRYPT instead of PAIR,
  // which will allow us to hit the true condition for invoking SMP_EncryptRequest.
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;
  // Satisfy bonded criteria
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;
  p_device->sec_rec.ble_keys.sec_level = SMP_SEC_AUTHENTICATED;

  int initial_smp_pair_calls = get_func_call_count("SMP_Pair");
  int initial_smp_encrypt_calls = get_func_call_count("SMP_EncryptRequest");

  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  // This will try to start encryption by either SMP_Pair or SMP_EncryptRequest if our conditions
  // hit. Because it calls SMP_EncryptRequest which returns SUCCESS instead of STARTED, we still
  // expect NO_RESOURCES.
  EXPECT_EQ(tBTM_STATUS::BTM_NO_RESOURCES,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT_NO_MITM, HCI_ROLE_PERIPHERAL));

  // Ensure we didn't fallback to Pair, and positively hit EncryptRequest!
  EXPECT_EQ(get_func_call_count("SMP_Pair"), initial_smp_pair_calls);
  EXPECT_EQ(get_func_call_count("SMP_EncryptRequest"), initial_smp_encrypt_calls + 1);
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_smp_pair_when_sec_req_act_is_pair) {
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  // By default without key materials, sec_req_act will evaluate to BTM_BLE_SEC_REQ_ACT_PAIR
  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;

  int initial_smp_pair_calls = get_func_call_count("SMP_Pair");
  int initial_smp_encrypt_calls = get_func_call_count("SMP_EncryptRequest");

  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  // Even with the flag enabled and role as peripheral, if sec_req_act is PAIR,
  // it should fallback to SMP_Pair instead of SMP_EncryptRequest.
  EXPECT_EQ(tBTM_STATUS::BTM_NO_RESOURCES,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT_NO_MITM, HCI_ROLE_PERIPHERAL));

  EXPECT_EQ(get_func_call_count("SMP_Pair"), initial_smp_pair_calls + 1);
  EXPECT_EQ(get_func_call_count("SMP_EncryptRequest"), initial_smp_encrypt_calls);
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_peripheral_no_mitm) {
  set_com_android_bluetooth_flags_le_encrypt_security_requirements(true);
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;  // not encrypted
  // Bonded but unauthenticated
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;
  p_device->sec_rec.ble_keys.sec_level = SMP_SEC_UNAUTHENTICATE;

  int initial_smp_pair_calls = get_func_call_count("SMP_Pair");
  int initial_smp_encrypt_calls = get_func_call_count("SMP_EncryptRequest");

  EXPECT_EQ(tBTM_STATUS::BTM_NO_RESOURCES,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT, HCI_ROLE_PERIPHERAL));

  // With the flag enabled, btm_ble_set_encryption should only request encryption with
  // the current security requirement (none for BTM_BLE_SEC_ENCRYPT), evaluating to
  // BTM_BLE_SEC_REQ_ACT_ENCRYPT since the device is unauthenticated-bonded.
  EXPECT_EQ(get_func_call_count("SMP_Pair"), initial_smp_pair_calls);
  EXPECT_EQ(get_func_call_count("SMP_EncryptRequest"), initial_smp_encrypt_calls + 1);
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_central_unbonded_flag_true) {
  set_com_android_bluetooth_flags_le_encrypt_security_requirements(true);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;  // not encrypted
  // Unbonded
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_NONE;

  int initial_smp_pair_calls = get_func_call_count("SMP_Pair");

  // Flag true -> BTM_BLE_SEC_REQ_ACT_PAIR evaluates -> hits SMP_Pair
  EXPECT_EQ(tBTM_STATUS::BTM_NO_RESOURCES,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT, HCI_ROLE_CENTRAL));

  EXPECT_EQ(get_func_call_count("SMP_Pair"), initial_smp_pair_calls + 1);
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_central_unbonded_flag_false) {
  set_com_android_bluetooth_flags_le_encrypt_security_requirements(false);

  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  p_device->sec_rec.sec_flags &= ~BTM_SEC_LE_ENCRYPTED;  // not encrypted
  // Unbonded
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_NONE;

  int initial_smp_pair_calls = get_func_call_count("SMP_Pair");

  // Flag false -> directly calls btm_ble_start_encrypt -> fails with KEY_MISSING
  EXPECT_EQ(tBTM_STATUS::BTM_ERR_KEY_MISSING,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT, HCI_ROLE_CENTRAL));

  EXPECT_EQ(get_func_call_count("SMP_Pair"), initial_smp_pair_calls);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_flag_disabled) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(false);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  EXPECT_CALL(mock_tak_callback_, Callback(_, _, _)).Times(0);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_peripheral_success) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  p_device->role_central = false;

  EXPECT_CALL(mock_tak_callback_, Callback(bd_addr, TAK_STATE_WAITING, tBTM_STATUS::BTM_SUCCESS))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_central_success) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  p_device->role_central = true;

  EXPECT_CALL(mock_tak_callback_,
              Callback(bd_addr, TAK_STATE_ENCRYPTING, tBTM_STATUS::BTM_CMD_STARTED))
          .Times(1);

  bluetooth::hci::testing::mock_controller_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(false));

  bool start_enc_called = false;
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body =
          [&start_enc_called](uint16_t, Octet8, uint16_t, const Octet16&) {
            start_enc_called = true;
          };

  btm_ble_start_tak(bd_addr, key);

  EXPECT_TRUE(start_enc_called);
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_start_enc.body = {};
  bluetooth::hci::testing::mock_controller_.reset();
}

TEST_F(StackBtmBleSecTest, btm_ble_set_encryption_tak_busy) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTING;

  EXPECT_EQ(tBTM_STATUS::BTM_BUSY,
            btm_ble_set_encryption(bd_addr, BTM_BLE_SEC_ENCRYPT, HCI_ROLE_CENTRAL));
}

TEST_F(StackBtmBleSecTest, btm_ble_ltk_request_peripheral_started_first) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const uint16_t handle = 0x1234;
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = handle;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_WAITING;

  bool ltk_req_reply_called = false;
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_ltk_req_reply.body =
          [&ltk_req_reply_called](uint16_t, const Octet16&) { ltk_req_reply_called = true; };

  btm_ble_ltk_request(handle, Octet8{0}, 0);

  EXPECT_TRUE(ltk_req_reply_called);
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_ltk_req_reply.body = [](uint16_t,
                                                                            const Octet16&) {};
}

TEST_F(StackBtmBleSecTest, btm_ble_ltk_request_central_started_first_causes_fail) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const uint16_t handle = 0x1234;
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = handle;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;

  bool ltk_req_neg_reply_called = false;
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_ltk_req_neg_reply.body =
          [&ltk_req_neg_reply_called](uint16_t) { ltk_req_neg_reply_called = true; };

  btm_ble_ltk_request(handle, Octet8{0}, 0);

  EXPECT_TRUE(ltk_req_neg_reply_called);
  test::mock::stack_hcic_hciblecmds::btsnd_hcic_ble_ltk_req_neg_reply.body = [](uint16_t) {};
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_already_bonded) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_KNOWN;
  p_device->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;  // Bonded

  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  EXPECT_CALL(mock_tak_callback_,
              Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_ILLEGAL_ACTION))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_pairing_in_progress) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;

  BtmSecurity::Get().pairing_state_ = BTM_PAIR_STATE_GET_REM_NAME;
  BtmSecurity::Get().link_spec_.addrt.bda = bd_addr;

  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  EXPECT_CALL(mock_tak_callback_, Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_BUSY))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_already_active_central) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  p_device->role_central = true;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTING;
  EXPECT_CALL(mock_tak_callback_, Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_BUSY))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_already_active_peripheral) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  p_device->role_central = false;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_WAITING;
  EXPECT_CALL(mock_tak_callback_, Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_BUSY))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_proc_smp_cback_tak_encrypted_rejects_pairing) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTED;

  int initial_smp_cancel_calls = get_func_call_count("SMP_PairCancel");

  tSMP_EVT_DATA smp_data = {};
  EXPECT_EQ(tBTM_STATUS::BTM_BUSY, btm_proc_smp_cback(SMP_SEC_REQUEST_EVT, bd_addr, &smp_data));

  EXPECT_EQ(get_func_call_count("SMP_PairCancel"), initial_smp_cancel_calls + 1);
}

TEST_F(StackBtmBleSecTest, btm_proc_smp_cback_tak_in_progress_aborts_tak_for_pairing) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTING;

  tSMP_EVT_DATA smp_data = {};

  EXPECT_CALL(mock_tak_callback_, Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_BUSY))
          .Times(1);

  // btm_proc_smp_cback returns SUCCESS because it allows pairing request to proceed after aborting
  // TAK
  EXPECT_EQ(tBTM_STATUS::BTM_SUCCESS, btm_proc_smp_cback(SMP_SEC_REQUEST_EVT, bd_addr, &smp_data));
  EXPECT_EQ(nullptr, p_device->sec_rec.tak_info);
}

TEST_F(StackBtmBleSecTest, btm_proc_smp_cback_tak_waiting_aborts_tak_for_pairing) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, false /* peripheral */);
  p_device->sec_rec.tak_info->state = TAK_STATE_WAITING;

  tSMP_EVT_DATA smp_data = {};

  EXPECT_CALL(mock_tak_callback_, Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_BUSY))
          .Times(1);

  EXPECT_EQ(tBTM_STATUS::BTM_SUCCESS, btm_proc_smp_cback(SMP_SEC_REQUEST_EVT, bd_addr, &smp_data));
  EXPECT_EQ(nullptr, p_device->sec_rec.tak_info);
}

TEST_F(StackBtmBleSecTest, btm_proc_smp_cback_tak_encrypted_rejects_consent_req) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTED;

  int initial_smp_cancel_calls = get_func_call_count("SMP_PairCancel");

  tSMP_EVT_DATA smp_data = {};
  EXPECT_EQ(tBTM_STATUS::BTM_BUSY, btm_proc_smp_cback(SMP_CONSENT_REQ_EVT, bd_addr, &smp_data));

  EXPECT_EQ(get_func_call_count("SMP_PairCancel"), initial_smp_cancel_calls + 1);
}

TEST_F(StackBtmBleSecTest, btm_proc_smp_cback_tak_collision_flag_disabled) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(false);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTED;

  int initial_smp_cancel_calls = get_func_call_count("SMP_PairCancel");

  tSMP_EVT_DATA smp_data = {};
  EXPECT_EQ(tBTM_STATUS::BTM_SUCCESS, btm_proc_smp_cback(SMP_SEC_REQUEST_EVT, bd_addr, &smp_data));

  // SMP_PairCancel should NOT have been called when flag is disabled
  EXPECT_EQ(get_func_call_count("SMP_PairCancel"), initial_smp_cancel_calls);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_no_link) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0xFFFF;  // HCI_INVALID_HANDLE

  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  EXPECT_CALL(mock_tak_callback_,
              Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_MODE_UNSUPPORTED))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_not_ble_device) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type &= ~BT_DEVICE_TYPE_BLE;

  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  EXPECT_CALL(mock_tak_callback_,
              Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_MODE_UNSUPPORTED))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_ble_start_tak_already_encrypted) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");
  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);
  p_device->ble_hci_handle = 0x1234;
  p_device->device_type |= BT_DEVICE_TYPE_BLE;
  p_device->sec_rec.sec_flags |= BTM_SEC_LE_ENCRYPTED;

  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  EXPECT_CALL(mock_tak_callback_,
              Callback(bd_addr, TAK_STATE_NONE, tBTM_STATUS::BTM_ILLEGAL_ACTION))
          .Times(1);

  btm_ble_start_tak(bd_addr, key);
}

TEST_F(StackBtmBleSecTest, btm_is_tak_encrypted) {
  set_com_android_bluetooth_flags_encryption_using_transient_application_key(true);
  const RawAddress bd_addr = RawAddress("11:22:33:44:55:66");

  // Unknown device returns false
  EXPECT_FALSE(btm_is_tak_encrypted(bd_addr));
  EXPECT_FALSE(get_security_client_interface().BTM_IsTakEncrypted(bd_addr));

  BtmDevice* p_device = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, p_device);

  // Device with no tak_info returns false
  EXPECT_FALSE(btm_is_tak_encrypted(bd_addr));
  EXPECT_FALSE(get_security_client_interface().BTM_IsTakEncrypted(bd_addr));

  Tak key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  p_device->sec_rec.tak_info = std::make_unique<BtmSecTakInfo>(key, p_device->role_central);

  // TAK state ENCRYPTING returns false
  EXPECT_FALSE(btm_is_tak_encrypted(bd_addr));
  EXPECT_FALSE(get_security_client_interface().BTM_IsTakEncrypted(bd_addr));

  // TAK state TAK_STATE_ENCRYPTED returns true
  p_device->sec_rec.tak_info->state = TAK_STATE_ENCRYPTED;
  EXPECT_TRUE(btm_is_tak_encrypted(bd_addr));
  EXPECT_TRUE(get_security_client_interface().BTM_IsTakEncrypted(bd_addr));
}
