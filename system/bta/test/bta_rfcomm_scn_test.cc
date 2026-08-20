/*
 *
 *  Copyright 2023 The Android Open Source Project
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

#include "bta_rfcomm_scn.h"

#include <gtest/gtest.h>
#include <com_android_bluetooth_flags.h>

#include "bta/jv/bta_jv_int.h"      // tBTA_JV_CB
#include "stack/include/rfcdefs.h"  // RFCOMM_MAX_SCN

using testing::Test;

class BtaRfcommScnTest : public Test {
public:
protected:
  void SetUp() override {
    tBTA_JV_DM_CBACK* p_cback = [](tBTA_JV_EVT, tBTA_JV*, uint32_t) {};
    bta_jv_enable(p_cback);
  }

  void TearDown() override {}
};

TEST_F(BtaRfcommScnTest, scn_available_after_available_index) {
  if (com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation()) {
    ASSERT_EQ(BTA_AllocateSCN(), 1);
    ASSERT_EQ(BTA_AllocateSCN(), 2);
    ASSERT_TRUE(BTA_TryAllocateSCN(3));
    ASSERT_TRUE(BTA_TryAllocateSCN(4));

    // Available index should be 2, and the next available scn is 5
    ASSERT_EQ(BTA_AllocateSCN(), 5);
  } else {
    ASSERT_EQ(BTA_AllocateSCN(), 2);
    ASSERT_EQ(BTA_AllocateSCN(), 3);
    ASSERT_TRUE(BTA_TryAllocateSCN(4));
    ASSERT_TRUE(BTA_TryAllocateSCN(5));

    // Available index should be 3, and the next available scn is 6
    ASSERT_EQ(BTA_AllocateSCN(), 6);
  }
}

TEST_F(BtaRfcommScnTest, scn_available_before_available_index) {
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  for (uint8_t scn = min_scn; scn <= RFCOMM_MAX_SCN; scn++) {
    ASSERT_TRUE(BTA_TryAllocateSCN(scn));
  }
  ASSERT_TRUE(BTA_FreeSCN(28));
  ASSERT_EQ(BTA_AllocateSCN(), 28);
  ASSERT_TRUE(BTA_FreeSCN(min_scn));

  // Available index is 28, and the available scn is min_scn
  ASSERT_EQ(BTA_AllocateSCN(), min_scn);
}

TEST_F(BtaRfcommScnTest, can_allocate_all_scns) {
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  for (uint8_t scn = min_scn; scn <= RFCOMM_MAX_SCN; scn++) {
    ASSERT_EQ(BTA_AllocateSCN(), scn);
  }
}

TEST_F(BtaRfcommScnTest, only_last_scn_available) {
  // Fill all relevant SCN except the last
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  for (uint8_t scn = min_scn; scn < RFCOMM_MAX_SCN; scn++) {
    ASSERT_EQ(BTA_AllocateSCN(), scn);
  }

  ASSERT_EQ(BTA_AllocateSCN(), RFCOMM_MAX_SCN);
}

TEST_F(BtaRfcommScnTest, no_scn_available) {
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  for (uint8_t scn = min_scn; scn <= RFCOMM_MAX_SCN; scn++) {
    ASSERT_EQ(BTA_AllocateSCN(), scn);
  }

  ASSERT_EQ(BTA_AllocateSCN(), 0);
}

TEST_F(BtaRfcommScnTest, try_allocate_scn_out_of_range) {
  ASSERT_FALSE(BTA_TryAllocateSCN(0));
  ASSERT_FALSE(BTA_TryAllocateSCN(RFCOMM_MAX_SCN + 1));
  ASSERT_FALSE(BTA_TryAllocateSCN(255));
  if (!com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation()) {
    ASSERT_FALSE(BTA_TryAllocateSCN(1));
  }
}

TEST_F(BtaRfcommScnTest, try_allocate_already_allocated_scn) {
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  ASSERT_TRUE(BTA_TryAllocateSCN(min_scn));
  ASSERT_FALSE(BTA_TryAllocateSCN(min_scn));
}

TEST_F(BtaRfcommScnTest, free_invalid_scn) {
  ASSERT_FALSE(BTA_FreeSCN(0));
  ASSERT_FALSE(BTA_FreeSCN(RFCOMM_MAX_SCN + 1));
  ASSERT_FALSE(BTA_FreeSCN(255));
  if (!com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation()) {
    ASSERT_FALSE(BTA_FreeSCN(1));
  }
}

TEST_F(BtaRfcommScnTest, free_scn_and_reallocate) {
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  ASSERT_TRUE(BTA_TryAllocateSCN(min_scn));
  ASSERT_TRUE(BTA_FreeSCN(min_scn));
  ASSERT_TRUE(BTA_TryAllocateSCN(min_scn));
}

TEST_F(BtaRfcommScnTest, allocate_scn_wrap_around) {
  uint8_t min_scn = com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation() ? 1 : 2;
  for (uint8_t scn = min_scn; scn <= RFCOMM_MAX_SCN; scn++) {
    ASSERT_EQ(BTA_AllocateSCN(), scn);
  }
  ASSERT_TRUE(BTA_FreeSCN(min_scn));
  ASSERT_EQ(BTA_AllocateSCN(), min_scn);
}

