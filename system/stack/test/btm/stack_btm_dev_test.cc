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

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_security.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/mock/mock_main_shim_entry.h"

class StackBtmDevTest : public BtmWithMocksTest {
protected:
  void SetUp() override { BtmWithMocksTest::SetUp(); }
  void TearDown() override { BtmWithMocksTest::TearDown(); }
};

TEST_F(StackBtmDevTest, btm_sec_allocate_dev_rec__no_list) {
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");
  ASSERT_EQ(nullptr, btm_sec_allocate_dev_rec(bd_addr));
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  ::BtmSecurity::Get().Free();
  ASSERT_EQ(nullptr, btm_sec_allocate_dev_rec(bd_addr));
}

TEST_F(StackBtmDevTest, btm_sec_allocate_dev_rec__with_list) {
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  ASSERT_NE(nullptr, btm_sec_allocate_dev_rec(bd_addr));
  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, DumpsysRecord) { DumpsysRecord(STDOUT_FILENO); }

TEST_F(StackBtmDevTest, btm_consolidate_dev__same_bd_addr) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");

  // Allocate first device (will act as p_device to be consolidated and removed)
  BtmDevice* dev1 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev1);
  dev1->sec_rec.bond_type = BOND_TYPE_UNKNOWN;
  dev1->device_type = BT_DEVICE_TYPE_BLE;
  dev1->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN;

  // Allocate second device (will act as p_target to consolidate into)
  BtmDevice* dev2 = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev2);
  dev2->sec_rec.bond_type = BOND_TYPE_PERSISTENT;
  dev2->device_type = BT_DEVICE_TYPE_BREDR;
  dev2->sec_rec.sec_flags = BTM_SEC_IN_USE | BTM_SEC_LINK_KEY_KNOWN;

  // Consolidate dev1 into dev2
  btm_consolidate_dev(dev2);

  // Verify dev2 preserved its original bond_type
  EXPECT_EQ(BOND_TYPE_PERSISTENT, dev2->sec_rec.bond_type);

  // Verify device_type and sec_flags were correctly combined (bitwise OR)
  EXPECT_EQ(BT_DEVICE_TYPE_BLE | BT_DEVICE_TYPE_BREDR, dev2->device_type);
  EXPECT_EQ(BTM_SEC_IN_USE | BTM_SEC_LE_LINK_KEY_KNOWN | BTM_SEC_LINK_KEY_KNOWN,
            dev2->sec_rec.sec_flags);

  // Verify dev1 was wiped and removed (IsInitialized checks for BTM_SEC_IN_USE
  // flag)
  EXPECT_FALSE(dev1->IsInitialized());

  ::BtmSecurity::Get().Free();
}

TEST_F(StackBtmDevTest, btm_consolidate_dev__single_device) {
  ::BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
  const RawAddress bd_addr = RawAddress("A1:A2:A3:A4:A5:A6");

  // Allocate a single device
  BtmDevice* dev = btm_sec_allocate_dev_rec(bd_addr);
  ASSERT_NE(nullptr, dev);
  dev->sec_rec.bond_type = BOND_TYPE_PERSISTENT;
  dev->device_type = BT_DEVICE_TYPE_BREDR;

  // Attempt to consolidate when no duplicate exists
  btm_consolidate_dev(dev);

  // Verify the device remains unchanged
  EXPECT_EQ(BOND_TYPE_PERSISTENT, dev->sec_rec.bond_type);
  EXPECT_EQ(BT_DEVICE_TYPE_BREDR, dev->device_type);
  EXPECT_TRUE(dev->IsInitialized());

  ::BtmSecurity::Get().Free();
}
