/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include <bluetooth/sysprop.h>
#include <gtest/gtest.h>

#include "stack/gap/gap_int.h"

class GapBleTest : public ::testing::Test {};

TEST_F(GapBleTest, GapGetLocalAppearanceTest) {
  // 1. Property default / unset -> returns LE_APPEARANCE_UNKNOWN (0)
  EXPECT_EQ(gap_get_local_appearance(), LE_APPEARANCE_UNKNOWN);

  // 2. Non-zero valid value below 0xFFFF -> returns parsed value
  android::sysprop::bluetooth::Ble::gap_appearance(0x0301);
  EXPECT_EQ(gap_get_local_appearance(), 0x0301);

  // 3. Value greater than 0xFFFF -> returns LE_APPEARANCE_UNKNOWN
  android::sysprop::bluetooth::Ble::gap_appearance(70000);
  EXPECT_EQ(gap_get_local_appearance(), LE_APPEARANCE_UNKNOWN);

  // 4. Reset property back to default after test -> returns LE_APPEARANCE_UNKNOWN
  android::sysprop::bluetooth::Ble::gap_appearance(LE_APPEARANCE_UNKNOWN);
  EXPECT_EQ(gap_get_local_appearance(), LE_APPEARANCE_UNKNOWN);
}
