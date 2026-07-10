/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include "bt_status.h"

#include <gtest/gtest.h>
#include <jni.h>

#include <functional>
#include <type_traits>

#include "hci/hci_status.h"

namespace bttest {

class BtStatusTest : public ::testing::Test {
protected:
  BtStatusTest() = default;
  BtStatusTest(const BtStatusTest&) = delete;
  BtStatusTest& operator=(const BtStatusTest&) = delete;

  virtual ~BtStatusTest() = default;

  const char* kSuccessStr = "BT_SUCCESS";
  const uint32_t kSuccessInt = 0;
};

// Success by default
TEST_F(BtStatusTest, BtStatusSuccess) {
  HciStatus s;

  ASSERT_TRUE(s);
  ASSERT_EQ(s.toString(), kSuccessStr);
  ASSERT_EQ(s.toUint32(), kSuccessInt);
}

// Success from generic BtStatus object
TEST_F(BtStatusTest, BtStatusSuccessGeneric) {
  HciStatus sOriginal;
  BtStatus s = sOriginal;

  ASSERT_TRUE(s);
  ASSERT_EQ(s.toString(), kSuccessStr);
  ASSERT_EQ(s.toUint32(), kSuccessInt);
}

// Success from BtStatus copy constructor
TEST_F(BtStatusTest, BtStatusSuccessCopy) {
  HciStatus sOriginal;
  BtStatus s(sOriginal);

  ASSERT_TRUE(s);
  ASSERT_EQ(s.toString(), kSuccessStr);
  ASSERT_EQ(s.toUint32(), kSuccessInt);
}

// Equality check
TEST_F(BtStatusTest, BtStatusEquality) {
  HciStatus s1;
  HciStatus s2;

  ASSERT_TRUE(s1 == s2);
}

// Passing objects to Java layer should only pass the internal code
// to preserve functionality
TEST_F(BtStatusTest, BtStatusJInt) {
  BtStatus status = HciStatus(ErrorCode::UNKNOWN_HCI_COMMAND);
  jint expected_jint = (jint)ErrorCode::UNKNOWN_HCI_COMMAND;
  jint actual_jint = (jint)status;

  ASSERT_EQ(expected_jint, actual_jint);
}

// Verify that implicit conversion and direct assignment from raw enums/integers is forbidden
// at compile time
TEST_F(BtStatusTest, BtStatusExplicitConstructorCheck) {
  // Check that HciStatus is not implicitly convertible from ErrorCode
  static_assert(!std::is_convertible_v<ErrorCode, HciStatus>,
                "HciStatus must not allow implicit conversion from ErrorCode");
  // Check that BtStatus cannot be constructed directly from raw enums or integers
  static_assert(!std::is_constructible_v<BtStatus, ErrorCode>,
                "BtStatus must not be constructible from raw ErrorCode");
  static_assert(!std::is_constructible_v<BtStatus, int>,
                "BtStatus must not be constructible from raw int");
  // Check that BtStatus cannot be assigned directly from raw enums or integers
  static_assert(!std::is_assignable_v<BtStatus&, ErrorCode>,
                "BtStatus must not be assignable from raw ErrorCode");
  static_assert(!std::is_assignable_v<BtStatus&, int>,
                "BtStatus must not be assignable from raw int");

  // Check that BtStatus and HciStatus cannot be directly compared against raw enums or integers
  static_assert(!std::equality_comparable_with<BtStatus, ErrorCode>,
                "BtStatus must not be directly equality comparable with raw ErrorCode");
  static_assert(!std::equality_comparable_with<HciStatus, ErrorCode>,
                "HciStatus must not be directly equality comparable with raw ErrorCode");
  static_assert(!std::equality_comparable_with<BtStatus, int>,
                "BtStatus must not be directly equality comparable with raw int");
  static_assert(!std::equality_comparable_with<HciStatus, int>,
                "HciStatus must not be directly equality comparable with raw int");
}

// Verify the C++23 'Deducing this' template .equals() method across derived classes
TEST_F(BtStatusTest, BtStatusDeducingThisEqualsHelper) {
  HciStatus status(ErrorCode::UNKNOWN_HCI_COMMAND);

  // Direct derived class .equals check against enum (status.equals(code))
  ASSERT_TRUE(status.equals(ErrorCode::UNKNOWN_HCI_COMMAND));
  ASSERT_FALSE(status.equals(ErrorCode::SUCCESS));
}

}  // namespace bttest
