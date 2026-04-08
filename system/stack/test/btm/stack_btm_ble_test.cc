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

#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "stack/btm/btm_ble_sec.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_security.h"
#include "stack/btm/neighbor_inquiry.h"
#include "stack/include/btm_ble_api.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/mock/mock_btif_storage.h"

// Access internal function to populate inquiry DB
extern tINQ_DB_ENT* btm_inq_db_new(const RawAddress& p_bda, bool is_ble);
static const RawAddress kTestAddress("11:22:33:44:55:66");

namespace {

class StackBtmBleTest : public BtmWithMocksTest {
protected:
  void SetUp() override {
    BtmWithMocksTest::SetUp();
    BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  }

  void TearDown() override {
    BtmSecurity::Get().Free();
    BtmWithMocksTest::TearDown();
  }
};

TEST_F(StackBtmBleTest, BTM_ReadDevInfo_UnknownDevice) {
  DevInfo info = BTM_ReadDevInfo(kTestAddress);

  EXPECT_EQ(info.addr, kTestAddress);
  EXPECT_EQ(info.device_type, BT_DEVICE_TYPE_BREDR);  // "unknown device, BR/EDR assumed"
}

TEST_F(StackBtmBleTest, BTM_ReadDevInfo_InquiryOnly) {
  // Create inquiry record
  tINQ_DB_ENT* p_ent = btm_inq_db_new(kTestAddress, true);
  ASSERT_NE(p_ent, nullptr);
  p_ent->inq_info.results.device_type = BT_DEVICE_TYPE_BLE;
  p_ent->inq_info.results.ble_addr_type = BLE_ADDR_RANDOM;

  DevInfo info = BTM_ReadDevInfo(kTestAddress);

  EXPECT_EQ(info.device_type, BT_DEVICE_TYPE_BLE);
  EXPECT_EQ(info.addr_type, BLE_ADDR_RANDOM);
}

TEST_F(StackBtmBleTest, BTM_ReadDevInfo_DeviceRecordOnly) {
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;
  p_dev->ble.SetAddressType(BLE_ADDR_PUBLIC);
  // btm_sec_allocate_dev_rec sets pseudo_addr to addr

  DevInfo info = BTM_ReadDevInfo(kTestAddress);

  EXPECT_EQ(info.device_type, BT_DEVICE_TYPE_BLE);
  EXPECT_EQ(info.addr_type, BLE_ADDR_PUBLIC);
}

TEST_F(StackBtmBleTest, BTM_ReadDevInfo_UpdateFromInquiry_FlagEnabled) {
  set_com_android_bluetooth_flags_pairing_transport_selection(true);

  // Device record exists but unknown type
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_UNKNOWN;

  // Inquiry record has specific type
  tINQ_DB_ENT* p_ent = btm_inq_db_new(kTestAddress, true);
  ASSERT_NE(p_ent, nullptr);
  p_ent->inq_info.results.device_type = BT_DEVICE_TYPE_BLE;
  p_ent->inq_info.results.ble_addr_type = BLE_ADDR_RANDOM;

  DevInfo info = BTM_ReadDevInfo(kTestAddress);

  // Should update device record and return new type
  EXPECT_EQ(p_dev->device_type, BT_DEVICE_TYPE_BLE);
  EXPECT_EQ(info.device_type, BT_DEVICE_TYPE_BLE);
  EXPECT_EQ(p_dev->ble.AddressType(), BLE_ADDR_RANDOM);
}

TEST_F(StackBtmBleTest, BTM_BleSetPpcp_Bonded) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Create a bonded device
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_KNOWN;
  p_dev->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;

  bool storage_called = false;
  uint16_t conn_interval_min = 0x0010;
  uint16_t conn_interval_max = 0x0020;
  uint16_t peripheral_latency = 0x0001;
  uint16_t supervision_timeout = 0x0100;

  test::mock::btif_storage::btif_storage_set_ble_ppcp.body =
          [&storage_called, conn_interval_min, conn_interval_max, peripheral_latency,
           supervision_timeout](const RawAddress& addr, uint16_t min, uint16_t max, uint16_t lat,
                                uint16_t tout) {
            if (addr == kTestAddress && min == conn_interval_min && max == conn_interval_max &&
                lat == peripheral_latency && tout == supervision_timeout) {
              storage_called = true;
            }
            return BT_STATUS_SUCCESS;
          };

  BTM_BleSetPpcp(kTestAddress, conn_interval_min, conn_interval_max, peripheral_latency,
                 supervision_timeout);

  EXPECT_TRUE(storage_called);
}

TEST_F(StackBtmBleTest, BTM_BleSetPpcp_Unbonded) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Create an unbonded device
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->sec_rec.sec_flags = 0;  // NOT bonded

  bool storage_called = false;
  test::mock::btif_storage::btif_storage_set_ble_ppcp.body =
          [&storage_called](const RawAddress&, uint16_t, uint16_t, uint16_t, uint16_t) {
            storage_called = true;
            return BT_STATUS_SUCCESS;
          };

  BTM_BleSetPpcp(kTestAddress, 10, 20, 1, 100);

  EXPECT_FALSE(storage_called);
}

TEST_F(StackBtmBleTest, BTM_BleRestorePpcp_OnDynamicAllocForActiveSession) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Mock bonded check to return SUCCESS
  test::mock::btif_storage::btif_in_fetch_bonded_device.body = [](const std::string&) {
    return BT_STATUS_SUCCESS;
  };

  // Mock storage read to return specific PPCP values
  uint16_t cached_min = 0x0012;
  uint16_t cached_max = 0x0022;
  uint16_t cached_lat = 0x0002;
  uint16_t cached_tout = 0x0200;

  test::mock::btif_storage::btif_storage_get_ble_ppcp.body =
          [cached_min, cached_max, cached_lat, cached_tout](
                  const RawAddress&, uint16_t* min, uint16_t* max, uint16_t* lat, uint16_t* tout) {
            *min = cached_min;
            *max = cached_max;
            *lat = cached_lat;
            *tout = cached_tout;
            return BT_STATUS_SUCCESS;
          };

  // Dynamically allocate a device record (which triggers restoration)
  BtmDevice* p_dev = btm_sec_alloc_dev(kTestAddress);
  ASSERT_NE(p_dev, nullptr);

  // Verify the PPCP values are successfully restored from cache
  EXPECT_EQ(p_dev->ppcp.min_conn_int, cached_min);
  EXPECT_EQ(p_dev->ppcp.max_conn_int, cached_max);
  EXPECT_EQ(p_dev->ppcp.peripheral_latency, cached_lat);
  EXPECT_EQ(p_dev->ppcp.supervision_tout, cached_tout);
}

TEST_F(StackBtmBleTest, BTM_BleRestorePpcp_OnStartupRestoreForLeBondedDevice) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Mock bonded check to return SUCCESS
  test::mock::btif_storage::btif_in_fetch_bonded_device.body = [](const std::string&) {
    return BT_STATUS_SUCCESS;
  };

  // Mock storage read to return specific PPCP values
  uint16_t cached_min = 0x0014;
  uint16_t cached_max = 0x0024;
  uint16_t cached_lat = 0x0003;
  uint16_t cached_tout = 0x0300;

  test::mock::btif_storage::btif_storage_get_ble_ppcp.body =
          [cached_min, cached_max, cached_lat, cached_tout](
                  const RawAddress&, uint16_t* min, uint16_t* max, uint16_t* lat, uint16_t* tout) {
            *min = cached_min;
            *max = cached_max;
            *lat = cached_lat;
            *tout = cached_tout;
            return BT_STATUS_SUCCESS;
          };

  // Add a BLE device (simulates startup restoration)
  btm_sec_add_ble_device(kTestAddress, BT_DEVICE_TYPE_BLE, BLE_ADDR_PUBLIC);

  const BtmDevice* p_dev = btm_find_dev(kTestAddress);
  ASSERT_NE(p_dev, nullptr);

  // Verify the PPCP values are successfully restored from cache
  EXPECT_EQ(p_dev->ppcp.min_conn_int, cached_min);
  EXPECT_EQ(p_dev->ppcp.max_conn_int, cached_max);
  EXPECT_EQ(p_dev->ppcp.peripheral_latency, cached_lat);
  EXPECT_EQ(p_dev->ppcp.supervision_tout, cached_tout);
}

TEST_F(StackBtmBleTest, BTM_BleRestorePpcp_OnStartupRestoreForDualModeBondedDevice) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Mock storage read to return specific PPCP values
  uint16_t cached_min = 0x0016;
  uint16_t cached_max = 0x0026;
  uint16_t cached_lat = 0x0004;
  uint16_t cached_tout = 0x0400;

  test::mock::btif_storage::btif_storage_get_ble_ppcp.body =
          [cached_min, cached_max, cached_lat, cached_tout](
                  const RawAddress&, uint16_t* min, uint16_t* max, uint16_t* lat, uint16_t* tout) {
            *min = cached_min;
            *max = cached_max;
            *lat = cached_lat;
            *tout = cached_tout;
            return BT_STATUS_SUCCESS;
          };

  // Add a dual mode device (simulates startup restoration)
  LinkKey link_key = {};
  btm_sec_add_device(kTestAddress, kDevClassEmpty, {}, link_key, 0, 0);

  const BtmDevice* p_dev = btm_find_dev(kTestAddress);
  ASSERT_NE(p_dev, nullptr);

  // Verify the PPCP values are successfully restored from cache
  EXPECT_EQ(p_dev->ppcp.min_conn_int, cached_min);
  EXPECT_EQ(p_dev->ppcp.max_conn_int, cached_max);
  EXPECT_EQ(p_dev->ppcp.peripheral_latency, cached_lat);
  EXPECT_EQ(p_dev->ppcp.supervision_tout, cached_tout);
}

}  // namespace
