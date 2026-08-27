/*
 *  Copyright 2024 The Android Open Source Project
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

#include <bluetooth/types/bt_octets.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include "crypto_toolbox/crypto_toolbox.h"
#include "hci/controller_mock.h"
#include "internal_include/bt_target.h"
#include "stack/btm/btm_ble_int.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_security.h"
#include "stack/include/acl_api.h"
#include "stack/include/btm_ble_api_types.h"
#include "stack/mock/mock_stack_hcic_layer.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/mock/mock_main_shim_entry.h"

constexpr size_t kDeviceRecordsCapacity = BtmSecurity::kBtmSecMaxDeviceRecords;

class StackBtmDevTest : public BtmWithMocksTest {
protected:
  void SetUp() override {
    BtmWithMocksTest::SetUp();
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<bluetooth::hci::testing::MockController>();
    ON_CALL(*bluetooth::hci::testing::mock_controller_, SupportsBle())
            .WillByDefault(testing::Return(true));
    hcic::SetMockHcicInterface(&mock_hcic_interface_);
  }
  void TearDown() override {
    hcic::SetMockHcicInterface(nullptr);
    bluetooth::hci::testing::mock_controller_.reset();
    com_android_bluetooth_flags_reset_flags();
    BtmWithMocksTest::TearDown();
  }

  hcic::MockHcicInterface mock_hcic_interface_;
};

TEST_F(StackBtmDevTest, btm_sec_allocate_dev_rec__no_list) {
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});
  ASSERT_EQ(nullptr, btm_sec_allocate_dev_rec(bd_addr));
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  ::BtmSecurity::Get().Free();
  ASSERT_EQ(nullptr, btm_sec_allocate_dev_rec(bd_addr));
}

TEST_F(StackBtmDevTest, btm_sec_allocate_dev_rec__with_list) {
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  ASSERT_NE(nullptr, btm_sec_allocate_dev_rec(bd_addr));
  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, DumpsysRecord) { DumpsysRecord(STDOUT_FILENO); }

TEST_F(StackBtmDevTest, btm_consolidate_dev__same_bd_addr) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Allocate first device (will act as p_device to be consolidated and removed)
  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->sec_rec.persistent = true;
  dev1->device_type = BT_DEVICE_TYPE_BREDR;
  dev1->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LINK_KEY_KNOWN;

  // Allocate second device (will act as p_target to consolidate into)
  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->sec_rec.persistent = false;
  dev2->device_type = BT_DEVICE_TYPE_BLE;
  dev2->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN;

  // Consolidate dev1 into dev2
  btm_consolidate_dev(dev2);

  // Verify dev2 preserved its persistent property
  EXPECT_TRUE(dev2->sec_rec.persistent);

  // Verify device_type and sec_flags were correctly combined (bitwise OR)
  EXPECT_EQ(BT_DEVICE_TYPE_BLE | BT_DEVICE_TYPE_BREDR, dev2->device_type);
  EXPECT_EQ(BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN | BTM_SEC_LINK_KEY_KNOWN,
            dev2->sec_rec.sec_flags);

  // Verify dev1 was wiped and removed (IsInitialized checks for BTM_SEC_IN_USE
  // flag)
  EXPECT_FALSE(dev1->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__preserve_callback) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Allocate first device (old record)
  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->sec_rec.persistent = true;
  dev1->device_type = BT_DEVICE_TYPE_BREDR;
  dev1->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LINK_KEY_KNOWN;

  // Allocate second device (new record)
  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->sec_rec.persistent = false;
  dev2->device_type = BT_DEVICE_TYPE_BLE;
  dev2->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN;

  // Set callback on dev2 (new record)
  int callback_called = 0;
  dev2->sec_rec.p_callback = [](RawAddress, tBT_TRANSPORT, void* ref, tBTM_STATUS) {
    int* count = static_cast<int*>(ref);
    (*count)++;
  };
  dev2->sec_rec.p_ref_data = &callback_called;

  // Consolidate dev1 into dev2
  btm_consolidate_dev(dev2);

  // Verify dev2 (consolidated) has the callback
  ASSERT_NE(nullptr, dev2->sec_rec.p_callback);
  EXPECT_EQ(&callback_called, dev2->sec_rec.p_ref_data);

  // Trigger the callback to verify it works
  (*dev2->sec_rec.p_callback)(bd_addr, BT_TRANSPORT_LE, dev2->sec_rec.p_ref_data,
                              tBTM_STATUS::BTM_SUCCESS);
  EXPECT_EQ(1, callback_called);

  // Verify dev1 was wiped
  EXPECT_FALSE(dev1->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__single_device) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Allocate a single device
  BtmDevice* dev = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev);
  dev->sec_rec.persistent = true;
  dev->device_type = BT_DEVICE_TYPE_BREDR;

  // Attempt to consolidate when no duplicate exists
  btm_consolidate_dev(dev);

  // Verify the device remains unchanged
  EXPECT_TRUE(dev->sec_rec.persistent);
  EXPECT_EQ(BT_DEVICE_TYPE_BREDR, dev->device_type);
  EXPECT_TRUE(dev->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__merge_fields) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Allocate first device (old record)
  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->device_type = BT_DEVICE_TYPE_BREDR;
  dev1->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LINK_KEY_KNOWN;
  dev1->sec_rec.persistent = true;

  // Set classic fields on dev1
  LinkKey link_key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  dev1->sec_rec.link_key = link_key;
  dev1->sec_rec.link_key_type = 3;  // BTM_LKEY_TYPE_COMBINATION
  dev1->sec_rec.pairing_algorithm = PairingAlgorithm::SSP;
  dev1->dev_class = {0x11, 0x22, 0x33};
  bd_name_copy(dev1->sec_bd_name, (const uint8_t*)"Test Device");
  dev1->recency.creation_index = 100;
  dev1->recency.le_conn_index = 50;
  dev1->recency.bredr_conn_index = 150;
  dev1->suggested_tx_octets = 271;
  dev1->can_read_discoverable = false;

  // Allocate second device (new record)
  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->device_type = BT_DEVICE_TYPE_BLE;
  dev2->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN;
  dev2->sec_rec.persistent = true;

  // Set LE fields on dev2
  dev2->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;
  Octet16 ltk = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
  dev2->sec_rec.ble_keys.pltk = ltk;
  dev2->sec_rec.ble_pairing_algorithm = PairingAlgorithm::SC;
  dev2->ppcp.min_conn_int = 6;
  dev2->ppcp.max_conn_int = 12;
  dev2->recency.creation_index = 200;
  dev2->recency.le_conn_index = 250;
  dev2->recency.bredr_conn_index = 80;
  dev2->suggested_tx_octets = 251;
  dev2->can_read_discoverable = true;

  // Consolidate dev1 into dev2
  btm_consolidate_dev(dev2);

  // Verify dev2 (consolidated) has both Classic and LE fields
  EXPECT_EQ(BT_DEVICE_TYPE_DUMO, dev2->device_type);  // Merged type
  EXPECT_TRUE(dev2->sec_rec.persistent);

  // Verify Classic fields merged from dev1
  EXPECT_TRUE(dev2->sec_rec.is_link_key_known());
  EXPECT_EQ(link_key, dev2->sec_rec.link_key);
  EXPECT_EQ(3, dev2->sec_rec.link_key_type);
  EXPECT_EQ(PairingAlgorithm::SSP, dev2->sec_rec.pairing_algorithm);
  DEV_CLASS expected_dev_class = {0x11, 0x22, 0x33};
  EXPECT_EQ(expected_dev_class, dev2->dev_class);
  EXPECT_STREQ("Test Device", (const char*)dev2->sec_bd_name);

  // Verify LE fields preserved from dev2
  EXPECT_TRUE(dev2->sec_rec.is_le_link_key_known());
  EXPECT_EQ(BTM_LE_KEY_PENC, dev2->sec_rec.ble_keys.key_type);
  EXPECT_EQ(ltk, dev2->sec_rec.ble_keys.pltk);
  EXPECT_EQ(PairingAlgorithm::SC, dev2->sec_rec.ble_pairing_algorithm);
  EXPECT_EQ(6, dev2->ppcp.min_conn_int);

  // Verify overlapping fields
  EXPECT_EQ(200u, dev2->recency.creation_index);    // max(100, 200)
  EXPECT_EQ(250u, dev2->recency.le_conn_index);     // max(50, 250)
  EXPECT_EQ(150u, dev2->recency.bredr_conn_index);  // max(150, 80)
  EXPECT_EQ(250u, dev2->get_recency_index());       // max(200, 250, 150)
  EXPECT_EQ(251, dev2->suggested_tx_octets);        // dev2's suggested_tx_octets preserved
  EXPECT_TRUE(dev2->can_read_discoverable);         // dev2's can_read_discoverable preserved

  // Verify dev1 was wiped
  EXPECT_FALSE(dev1->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__merge_fields_ppcp_undefined) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Allocate first device (old record)
  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->device_type = BT_DEVICE_TYPE_BLE;
  dev1->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN;
  dev1->sec_rec.persistent = true;

  // Set LE fields on dev1 (other)
  dev1->ppcp.min_conn_int = 6;
  dev1->ppcp.max_conn_int = 12;

  // Allocate second device (new record / target)
  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->device_type = BT_DEVICE_TYPE_BREDR;
  dev2->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LINK_KEY_KNOWN;
  dev2->sec_rec.persistent = true;

  // Set ppcp on dev2 (this) to undefined (simulate what btm_sec_alloc_dev does)
  dev2->ppcp.min_conn_int = BTM_BLE_CONN_PARAM_UNDEF;
  dev2->ppcp.max_conn_int = BTM_BLE_CONN_PARAM_UNDEF;
  dev2->ppcp.peripheral_latency = BTM_BLE_CONN_PARAM_UNDEF;
  dev2->ppcp.supervision_tout = BTM_BLE_CONN_PARAM_UNDEF;

  // Consolidate dev1 into dev2
  btm_consolidate_dev(dev2);

  // Verify dev2 (consolidated) PPCP fields remain unchanged under BtmDevice::Consolidate
  EXPECT_EQ(BTM_BLE_CONN_PARAM_UNDEF, dev2->ppcp.min_conn_int);
  EXPECT_EQ(BTM_BLE_CONN_PARAM_UNDEF, dev2->ppcp.max_conn_int);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__merge_ble_addr_type_target_public) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->ble.SetAddressType(BLE_ADDR_RANDOM);
  dev1->device_type = BT_DEVICE_TYPE_BLE;

  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->ble.SetAddressType(BLE_ADDR_PUBLIC);
  dev2->device_type = BT_DEVICE_TYPE_BREDR;

  btm_consolidate_dev(dev2);

  // When neither record has an active LE link, LE address fields from existing record are ignored.
  EXPECT_EQ(BLE_ADDR_PUBLIC, dev2->ble.AddressType());
  EXPECT_FALSE(dev1->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__merge_ble_addr_type_target_random) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->ble.SetAddressType(BLE_ADDR_PUBLIC);
  dev1->device_type = BT_DEVICE_TYPE_BREDR;

  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->ble.SetAddressType(BLE_ADDR_RANDOM);
  dev2->device_type = BT_DEVICE_TYPE_BLE;

  btm_consolidate_dev(dev2);

  EXPECT_EQ(BLE_ADDR_RANDOM, dev2->ble.AddressType());
  EXPECT_FALSE(dev1->IsInitialized());

  ::BtmSecurity::Get().Free();
}

static RawAddress generate_rpa(const Octet16& irk) {
  RawAddress rpa;
  rpa.address[0] = 0x40;  // Satisfies IsRpa()
  rpa.address[1] = 0x02;
  rpa.address[2] = 0x03;

  Octet16 rand{};
  rand[0] = rpa.address[2];
  rand[1] = rpa.address[1];
  rand[2] = rpa.address[0];

  Octet16 x = crypto_toolbox::aes_128(irk, rand);

  rpa.address[3] = x[2];
  rpa.address[4] = x[1];
  rpa.address[5] = x[0];

  return rpa;
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__rpa_consolidation_merges_addr_type) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);

  const RawAddress identity_addr =
          RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  BtmDevice* target = btm_sec_allocate_dev_rec(identity_addr);
  ASSERT_NE(nullptr, target);
  Octet16 irk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  target->sec_rec.ble_keys.irk = irk;
  target->sec_rec.ble_keys.key_type = BTM_LE_KEY_PID;
  target->device_type = BT_DEVICE_TYPE_BREDR | BT_DEVICE_TYPE_BLE;
  target->ble.SetAddressType(BLE_ADDR_PUBLIC);

  const RawAddress rpa_addr = generate_rpa(irk);

  BtmDevice* rpa_dev = btm_sec_allocate_dev_rec(rpa_addr);
  ASSERT_NE(nullptr, rpa_dev);
  rpa_dev->ble.SetAddressType(BLE_ADDR_RANDOM);
  rpa_dev->device_type = BT_DEVICE_TYPE_BLE;

  btm_consolidate_dev(target);

  // When neither record has an active LE link, LE address type from existing record is ignored.
  EXPECT_EQ(BLE_ADDR_PUBLIC, target->ble.AddressType());
  EXPECT_EQ(BT_DEVICE_TYPE_BLE | BT_DEVICE_TYPE_BREDR, target->device_type);
  EXPECT_EQ(rpa_addr, target->ble.pseudo_addr);
  EXPECT_FALSE(rpa_dev->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__preserve_connection_metadata) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Target device (no connection)
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->hci_handle = HCI_INVALID_HANDLE;
  target->ble_hci_handle = HCI_INVALID_HANDLE;
  target->role_central = false;
  target->outgoing = false;
  target->role_switch_pending = BtmDevice::RoleSwitchPending::kNone;

  // Other device (has connection and metadata)
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->hci_handle = 0x1234;
  other->ble_hci_handle = 0x5678;
  other->role_central = true;
  other->outgoing = true;
  other->role_switch_pending = BtmDevice::RoleSwitchPending::kAfterEnc;

  // Consolidate other into target
  btm_consolidate_dev(target);

  // Verify target adopted BR/EDR connection handle and metadata, as well as LE connection handle
  // (Priority 2)
  EXPECT_EQ(0x1234, target->hci_handle);
  EXPECT_EQ(0x5678, target->ble_hci_handle);
  EXPECT_TRUE(target->role_central);
  EXPECT_FALSE(target->outgoing);
  EXPECT_EQ(BtmDevice::RoleSwitchPending::kAfterEnc, target->role_switch_pending);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__preserve_connection_metadata_mixed) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Target device (has BLE connection)
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->hci_handle = HCI_INVALID_HANDLE;
  target->ble_hci_handle = 0x5678;
  target->role_central = true;
  target->outgoing = false;
  target->role_switch_pending = BtmDevice::RoleSwitchPending::kNone;

  // Other device (has HCI connection)
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->hci_handle = 0x1234;
  other->ble_hci_handle = HCI_INVALID_HANDLE;
  other->role_central = false;
  other->outgoing = true;
  other->role_switch_pending = BtmDevice::RoleSwitchPending::kAfterEnc;

  // Consolidate other into target
  btm_consolidate_dev(target);

  // Verify target adopted HCI connection and preserved its own LE connection and role (Priority 1)
  EXPECT_EQ(0x1234, target->hci_handle);
  EXPECT_EQ(0x5678, target->ble_hci_handle);
  EXPECT_TRUE(target->role_central);
  EXPECT_TRUE(target->outgoing);
  EXPECT_EQ(BtmDevice::RoleSwitchPending::kAfterEnc, target->role_switch_pending);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__preserve_connection_metadata_mixed_2) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Target device (has HCI connection)
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->hci_handle = 0x1234;
  target->ble_hci_handle = HCI_INVALID_HANDLE;
  target->role_central = false;
  target->outgoing = true;
  target->role_switch_pending = BtmDevice::RoleSwitchPending::kAfterEnc;

  // Other device (has BLE connection)
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->hci_handle = HCI_INVALID_HANDLE;
  other->ble_hci_handle = 0x5678;
  other->role_central = true;
  other->outgoing = false;
  other->role_switch_pending = BtmDevice::RoleSwitchPending::kNone;

  // Consolidate other into target
  btm_consolidate_dev(target);

  // Verify target preserved HCI connection handle and adopted LE connection handle (Priority 2)
  EXPECT_EQ(0x1234, target->hci_handle);
  EXPECT_EQ(0x5678, target->ble_hci_handle);
  EXPECT_TRUE(target->role_central);
  EXPECT_FALSE(target->outgoing);
  EXPECT_EQ(BtmDevice::RoleSwitchPending::kAfterEnc, target->role_switch_pending);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest,
       btm_consolidate_dev__multiple_le_connections_prioritizes_new_and_disconnects_older) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Target device (new LE connection)
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->ble_hci_handle = 0x0002;
  target->role_central = true;
  target->ppcp.min_conn_int = 10;

  // Other device (older LE connection)
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->ble_hci_handle = 0x0001;
  other->role_central = false;
  other->ppcp.min_conn_int = 20;

  tBLE_BD_ADDR ble_addr = {.type = BLE_ADDR_PUBLIC, .bda = bd_addr};
  AclLinkSpec link_spec(ble_addr);
  btm_acl_created(link_spec, 0x0001, HCI_ROLE_PERIPHERAL);

  btm_consolidate_dev(target);

  // Verify target values from new connection are prioritized
  EXPECT_EQ(0x0002, target->ble_hci_handle);
  EXPECT_TRUE(target->role_central);
  EXPECT_EQ(10, target->ppcp.min_conn_int);
  EXPECT_FALSE(other->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__pseudo_address_prioritization) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});
  const RawAddress target_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6});
  const RawAddress other_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6});

  // Target device has its own pseudo address
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->ble.pseudo_addr = target_pseudo;

  // Other device has different pseudo address
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->ble.pseudo_addr = other_pseudo;

  btm_consolidate_dev(target);

  // Target pseudo address must be prioritized
  EXPECT_EQ(target_pseudo, target->ble.pseudo_addr);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__le_security_flags_inheritance) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  // Target device has LE authentication/encryption flags (no BR/EDR link key yet)
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LE_AUTHENTICATED | BTM_SEC_LE_ENCRYPTED;

  // Other device has BR/EDR link key known, BR/EDR auth flag, and different LE security flags
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_AUTHENTICATED |
                             BTM_SEC_LE_LINK_KEY_KNOWN | BTM_SEC_LE_LINK_KEY_AUTHED;

  btm_consolidate_dev(target);

  // Verify target inherited non-LE flag BTM_SEC_AUTHENTICATED from other,
  // while LE security flags remained inherited strictly from target.
  EXPECT_TRUE(target->sec_rec.sec_flags & BTM_SEC_AUTHENTICATED);
  EXPECT_TRUE(target->sec_rec.sec_flags & BTM_SEC_LE_AUTHENTICATED);
  EXPECT_TRUE(target->sec_rec.sec_flags & BTM_SEC_LE_ENCRYPTED);
  EXPECT_FALSE(target->sec_rec.sec_flags & BTM_SEC_LE_LINK_KEY_KNOWN);
  EXPECT_FALSE(target->sec_rec.sec_flags & BTM_SEC_LE_LINK_KEY_AUTHED);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__pseudo_address_fallback) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});
  const RawAddress other_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6});

  // Target device has empty pseudo address
  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->ble.pseudo_addr = RawAddress::kEmpty;

  // Other device has a pseudo address
  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->ble.pseudo_addr = other_pseudo;

  btm_consolidate_dev(target);

  // Target should adopt pseudo address from existing record since target's was empty
  EXPECT_EQ(other_pseudo, target->ble.pseudo_addr);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__atomically_updates_pseudo_addr_and_type_on_le_link) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});
  const RawAddress target_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6});
  const RawAddress other_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6});

  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->ble.pseudo_addr = target_pseudo;
  target->ble.SetAddressType(BLE_ADDR_PUBLIC);
  target->ble_hci_handle = HCI_INVALID_HANDLE;

  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->ble.pseudo_addr = other_pseudo;
  other->ble.SetAddressType(BLE_ADDR_RANDOM);
  other->ble_hci_handle = 0x0001;

  btm_consolidate_dev(target);

  EXPECT_EQ(other_pseudo, target->ble.pseudo_addr);
  EXPECT_EQ(BLE_ADDR_RANDOM, target->ble.AddressType());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__ignores_le_fields_when_neither_has_active_link) {
  set_com_android_bluetooth_flags_btm_device_consolidation(true);
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});
  const RawAddress target_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6});
  const RawAddress other_pseudo =
          RawAddress(std::array<uint8_t, 6>{0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6});

  BtmDevice* target = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, target);
  target->ble.pseudo_addr = target_pseudo;
  target->ble.SetAddressType(BLE_ADDR_PUBLIC);
  target->ble_hci_handle = HCI_INVALID_HANDLE;

  BtmDevice* other = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, other);
  other->ble.pseudo_addr = other_pseudo;
  other->ble.SetAddressType(BLE_ADDR_RANDOM);
  other->ble_hci_handle = HCI_INVALID_HANDLE;

  btm_consolidate_dev(target);

  // When neither record has an active LE link, LE connection fields from other are ignored.
  EXPECT_EQ(target_pseudo, target->ble.pseudo_addr);
  EXPECT_EQ(BLE_ADDR_PUBLIC, target->ble.AddressType());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_set_bredr_bond_persistence_known_device) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  BtmDevice* dev = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev);
  EXPECT_FALSE(dev->sec_rec.persistent);

  EXPECT_TRUE(btm_set_bredr_bond_persistence(bd_addr, true));
  EXPECT_TRUE(dev->sec_rec.persistent);

  EXPECT_TRUE(btm_set_bredr_bond_persistence(bd_addr, false));
  EXPECT_FALSE(dev->sec_rec.persistent);

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_set_bredr_bond_persistence_unknown_device) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress unknown_addr =
          RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6});

  EXPECT_FALSE(btm_set_bredr_bond_persistence(unknown_addr, true));

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_device__get_recency_index) {
  BtmDevice dev{};
  EXPECT_EQ(0u, dev.get_recency_index());

  // creation_index is largest
  dev.recency = {.creation_index = 50, .le_conn_index = 20, .bredr_conn_index = 30};
  EXPECT_EQ(50u, dev.get_recency_index());

  // le_conn_index is largest
  dev.recency = {.creation_index = 10, .le_conn_index = 80, .bredr_conn_index = 40};
  EXPECT_EQ(80u, dev.get_recency_index());

  // bredr_conn_index is largest
  dev.recency = {.creation_index = 10, .le_conn_index = 30, .bredr_conn_index = 90};
  EXPECT_EQ(90u, dev.get_recency_index());

  // All equal
  dev.recency = {.creation_index = 42, .le_conn_index = 42, .bredr_conn_index = 42};
  EXPECT_EQ(42u, dev.get_recency_index());
}

TEST_F(StackBtmDevTest, btm_device__consolidate_recency) {
  BtmDevice target{};
  target.bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");
  target.recency = {.creation_index = 100, .le_conn_index = 10, .bredr_conn_index = 300};

  BtmDevice other{};
  other.bd_addr = target.bd_addr;
  other.recency = {.creation_index = 50, .le_conn_index = 200, .bredr_conn_index = 150};

  target.Consolidate(other);

  EXPECT_EQ(100u, target.recency.creation_index);    // max(100, 50)
  EXPECT_EQ(200u, target.recency.le_conn_index);     // max(10, 200)
  EXPECT_EQ(300u, target.recency.bredr_conn_index);  // max(300, 150)
  EXPECT_EQ(300u, target.get_recency_index());
}

TEST_F(StackBtmDevTest, btm_sec_add_device__updates_creation_recency) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");
  DEV_CLASS dev_class = {0x11, 0x22, 0x33};
  PairingType pairing_type = {.algorithm = PairingAlgorithm::SSP,
                              .variant = PairingVariant::CONSENT};
  LinkKey link_key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

  // Initial call allocates new device record
  btm_sec_add_device(bd_addr, dev_class, pairing_type, link_key, BTM_LKEY_TYPE_COMBINATION, 0);
  const BtmDevice* dev = btm_find_dev(bd_addr);
  ASSERT_NE(nullptr, dev);
  EXPECT_EQ(0u, dev->recency.creation_index);

  // Subsequent call updates existing record's creation recency
  btm_sec_add_device(bd_addr, dev_class, pairing_type, link_key, BTM_LKEY_TYPE_COMBINATION, 0);
  EXPECT_EQ(1u, dev->recency.creation_index);
  EXPECT_EQ(1u, dev->get_recency_index());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_ble_connected__updates_le_conn_recency) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");

  BtmDevice* dev = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev);
  uint32_t initial_creation_index = dev->recency.creation_index;
  EXPECT_EQ(0u, initial_creation_index);
  EXPECT_EQ(0u, dev->recency.le_conn_index);
  EXPECT_EQ(0u, dev->recency.bredr_conn_index);
  EXPECT_EQ(initial_creation_index, dev->get_recency_index());

  btm_ble_connected(bd_addr, 0x0042, 0, HCI_ROLE_CENTRAL, BLE_ADDR_PUBLIC, true);

  EXPECT_GT(dev->recency.le_conn_index, initial_creation_index);
  EXPECT_EQ(dev->recency.le_conn_index, dev->get_recency_index());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_sec_connected__updates_bredr_conn_recency) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");

  BtmDevice* dev = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev);
  uint32_t initial_creation_index = dev->recency.creation_index;
  EXPECT_EQ(0u, initial_creation_index);
  EXPECT_EQ(0u, dev->recency.le_conn_index);
  EXPECT_EQ(0u, dev->recency.bredr_conn_index);
  EXPECT_EQ(initial_creation_index, dev->get_recency_index());

  btm_sec_connected(bd_addr, 0x0043, HCI_SUCCESS, 0, true, HCI_ROLE_CENTRAL);

  EXPECT_GT(dev->recency.bredr_conn_index, initial_creation_index);
  EXPECT_EQ(dev->recency.bredr_conn_index, dev->get_recency_index());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_find_oldest_dev_rec__evicts_least_recent_unbonded_unconnected) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);

  BtmDevice* p_devices[kDeviceRecordsCapacity];
  for (size_t i = 0; i < kDeviceRecordsCapacity; i++) {
    RawAddress addr = RawAddress(std::array<uint8_t, 6>{
            0xA1, 0xA2, 0xA3, 0xA4, static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i & 0xFF)});
    p_devices[i] = btm_sec_allocate_dev_rec(addr);
    ASSERT_NE(nullptr, p_devices[i]);
  }

  // Device 0 was created first (smallest creation_index).
  // Simulate an LE connection on Device 0 that increases its recency index,
  // then disconnect it so it remains non-bonded and non-connected.
  p_devices[0]->recency.le_conn_index = BtmSecurity::Get().GetRecencyIndex();
  p_devices[0]->ble_hci_handle = HCI_INVALID_HANDLE;

  // Now Device 0 has get_recency_index() > Device 1's get_recency_index().
  EXPECT_GT(p_devices[0]->get_recency_index(), p_devices[1]->get_recency_index());

  // Allocate a new record when the table is full. Device 1 should be evicted (not Device 0).
  const RawAddress new_addr = RawAddress("DE:AD:BE:EF:00:01");
  BtmDevice* new_dev = btm_sec_allocate_dev_rec(new_addr);
  ASSERT_NE(nullptr, new_dev);

  // Device 0 is still in the database
  EXPECT_NE(nullptr, btm_find_dev(p_devices[0]->bd_addr));
  // Device 1 was evicted and replaced by new_dev
  EXPECT_EQ(nullptr,
            btm_find_dev(RawAddress(std::array<uint8_t, 6>{0xA1, 0xA2, 0xA3, 0xA4, 0x00, 0x01})));

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_find_oldest_dev_rec__evicts_least_recent_connected) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);

  BtmDevice* p_devices[kDeviceRecordsCapacity];
  for (size_t i = 0; i < kDeviceRecordsCapacity; i++) {
    RawAddress addr = RawAddress(std::array<uint8_t, 6>{
            0xB1, 0xB2, 0xB3, 0xB4, static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i & 0xFF)});
    p_devices[i] = btm_sec_allocate_dev_rec(addr);
    ASSERT_NE(nullptr, p_devices[i]);
    // Mark as connected via BR/EDR
    p_devices[i]->hci_handle = static_cast<uint16_t>(0x1000 + i);
  }

  // Update recency on device 0 via BR/EDR connection, making it more recent than device 1
  p_devices[0]->recency.bredr_conn_index = BtmSecurity::Get().GetRecencyIndex();
  EXPECT_GT(p_devices[0]->get_recency_index(), p_devices[1]->get_recency_index());

  // Allocate a new record: device 1 should be evicted since it's the oldest connected
  const RawAddress new_addr = RawAddress("DE:AD:BE:EF:00:02");
  BtmDevice* new_dev = btm_sec_allocate_dev_rec(new_addr);
  ASSERT_NE(nullptr, new_dev);

  EXPECT_NE(nullptr, btm_find_dev(p_devices[0]->bd_addr));
  EXPECT_EQ(nullptr,
            btm_find_dev(RawAddress(std::array<uint8_t, 6>{0xB1, 0xB2, 0xB3, 0xB4, 0x00, 0x01})));

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_find_oldest_dev_rec__evicts_least_recent_bonded) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);

  BtmDevice* p_devices[kDeviceRecordsCapacity];
  for (size_t i = 0; i < kDeviceRecordsCapacity; i++) {
    RawAddress addr = RawAddress(std::array<uint8_t, 6>{
            0xC1, 0xC2, 0xC3, 0xC4, static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i & 0xFF)});
    p_devices[i] = btm_sec_allocate_dev_rec(addr);
    ASSERT_NE(nullptr, p_devices[i]);
    p_devices[i]->sec_rec.persistent = true;
    p_devices[i]->sec_rec.sec_flags |= BTM_SEC_LINK_KEY_KNOWN;
  }

  // Device 0 was bonded first, but now connects via LE, updating its recency index
  p_devices[0]->recency.le_conn_index = BtmSecurity::Get().GetRecencyIndex();
  EXPECT_GT(p_devices[0]->get_recency_index(), p_devices[1]->get_recency_index());

  // Allocate a new record: device 1 is the oldest bonded device, so it should be evicted
  const RawAddress new_addr = RawAddress("DE:AD:BE:EF:00:03");
  BtmDevice* new_dev = btm_sec_allocate_dev_rec(new_addr);
  ASSERT_NE(nullptr, new_dev);

  EXPECT_NE(nullptr, btm_find_dev(p_devices[0]->bd_addr));
  EXPECT_EQ(nullptr,
            btm_find_dev(RawAddress(std::array<uint8_t, 6>{0xC1, 0xC2, 0xC3, 0xC4, 0x00, 0x01})));

  ::BtmSecurity::Get().Free();
}
