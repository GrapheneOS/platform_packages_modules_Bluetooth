/******************************************************************************
 *
 *  Copyright 2016 Google, Inc.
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
 ******************************************************************************/
#include "btif/include/btif_storage.h"

#include <bluetooth/types/address.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>
#include <gtest/gtest.h>

#include <map>
#include <string>
#include <vector>

#include "btif/include/btif_util.h"
#include "mock_btif_config.h"
#include "test/common/mock_functions.h"

using bluetooth::Uuid;

static const RawAddress kTestRawAddress("11:22:33:44:55:66");

class BtifStorageTest : public ::testing::Test {
protected:
  void SetUp() override {
    reset_mock_function_count_map();
    mock_config_ints_.clear();

    test::mock::btif_config::btif_config_set_int.body =
            [this](const std::string& section, const std::string& key, int value) -> bool {
      mock_config_ints_[section + "_" + key] = value;
      return true;
    };

    test::mock::btif_config::btif_config_get_int.body =
            [this](const std::string& section, const std::string& key, int* value) -> bool {
      auto it = mock_config_ints_.find(section + "_" + key);
      if (it != mock_config_ints_.end()) {
        *value = it->second;
        return true;
      }
      return false;
    };
  }

  void TearDown() override {
    mock_config_ints_.clear();
    test::mock::btif_config::btif_config_set_int.body = [](const std::string&, const std::string&,
                                                           int) { return false; };
    test::mock::btif_config::btif_config_get_int.body = [](const std::string&, const std::string&,
                                                           int*) { return false; };
  }

  std::map<std::string, int> mock_config_ints_;
};

TEST_F(BtifStorageTest, test_uuid_split_multiple) {
  const char* s1 = "e39c6285-867f-4b1d-9db0-35fbd9aebf22 e39c6285-867f-4b1d-9db0-35fbd9aebf23";
  const uint8_t u1[] = {0xe3, 0x9c, 0x62, 0x85, 0x86, 0x7f, 0x4b, 0x1d,
                        0x9d, 0xb0, 0x35, 0xfb, 0xd9, 0xae, 0xbf, 0x22};
  const uint8_t u2[] = {0xe3, 0x9c, 0x62, 0x85, 0x86, 0x7f, 0x4b, 0x1d,
                        0x9d, 0xb0, 0x35, 0xfb, 0xd9, 0xae, 0xbf, 0x23};

  Uuid uuids[2];
  size_t num_uuids = btif_split_uuids_string(s1, uuids, 2);
  EXPECT_EQ(num_uuids, 2u);
  EXPECT_EQ(0, memcmp(uuids[0].To128BitBE().data(), u1, sizeof(u1)));
  EXPECT_EQ(0, memcmp(uuids[1].To128BitBE().data(), u2, sizeof(u2)));
}

TEST_F(BtifStorageTest, test_uuid_split_partial) {
  const char* s1 = "e39c6285-867f-4b1d-9db0-35fbd9aebf22 e39c6285-867f-4b1d-9db0-35fbd9aebf23";

  Uuid uuids[2];
  size_t num_uuids = btif_split_uuids_string(s1, uuids, 1);
  EXPECT_EQ(num_uuids, 1u);
}

TEST_F(BtifStorageTest, test_uuid_split_zero_limit) {
  const char* s1 = "e39c6285-867f-4b1d-9db0-35fbd9aebf22 e39c6285-867f-4b1d-9db0-35fbd9aebf23";

  Uuid uuids[2];
  // Intentionally set all to verify they aren't overwritten when limit is 0
  const uint8_t fill[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  uuids[0] = Uuid::From128BitBE(fill);
  uuids[1] = Uuid::From128BitBE(fill);

  size_t num_uuids = btif_split_uuids_string(s1, uuids, 0);
  EXPECT_EQ(num_uuids, 0u);
  EXPECT_EQ(0, memcmp(uuids[0].To128BitBE().data(), fill, sizeof(fill)));
  EXPECT_EQ(0, memcmp(uuids[1].To128BitBE().data(), fill, sizeof(fill)));
}

TEST_F(BtifStorageTest, get_remote_addr_type_success) {
  mock_config_ints_[kTestRawAddress.ToString() + "_AddrType"] = BLE_ADDR_RANDOM;

  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  EXPECT_EQ(btif_storage_get_remote_addr_type(kTestRawAddress, &addr_type), BT_STATUS_SUCCESS);
  EXPECT_EQ(addr_type, BLE_ADDR_RANDOM);
}

TEST_F(BtifStorageTest, get_remote_addr_type_not_found_does_not_modify_output) {
  // When config does not contain the key, btif_storage_get_remote_addr_type should
  // return BT_STATUS_FAIL and leave the output variable untouched.
  tBLE_ADDR_TYPE addr_type = BLE_ADDR_RANDOM;
  EXPECT_EQ(btif_storage_get_remote_addr_type(kTestRawAddress, &addr_type), BT_STATUS_FAIL);
  EXPECT_EQ(addr_type, BLE_ADDR_RANDOM);

  addr_type = BLE_ADDR_PUBLIC_ID;
  EXPECT_EQ(btif_storage_get_remote_addr_type(kTestRawAddress, &addr_type), BT_STATUS_FAIL);
  EXPECT_EQ(addr_type, BLE_ADDR_PUBLIC_ID);
}

TEST_F(BtifStorageTest, set_and_get_remote_addr_type) {
  const std::vector<tBLE_ADDR_TYPE> test_addr_types = {
          BLE_ADDR_PUBLIC,
          BLE_ADDR_RANDOM,
          BLE_ADDR_PUBLIC_ID,
          BLE_ADDR_RANDOM_ID,
  };

  for (const auto& expected_type : test_addr_types) {
    EXPECT_EQ(btif_storage_set_remote_addr_type(kTestRawAddress, expected_type), BT_STATUS_SUCCESS);

    tBLE_ADDR_TYPE addr_type = BLE_ADDR_ANONYMOUS;
    EXPECT_EQ(btif_storage_get_remote_addr_type(kTestRawAddress, &addr_type), BT_STATUS_SUCCESS);
    EXPECT_EQ(addr_type, expected_type);
  }
}

TEST_F(BtifStorageTest, set_remote_addr_type_failure) {
  test::mock::btif_config::btif_config_set_int.body = [](const std::string&, const std::string&,
                                                         int) { return false; };

  EXPECT_EQ(btif_storage_set_remote_addr_type(kTestRawAddress, BLE_ADDR_RANDOM), BT_STATUS_FAIL);
}
