/******************************************************************************
 *
 *  Copyright 2026 The Android Open Source Project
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

#include <gtest/gtest.h>

#include <algorithm>
#include <vector>

#include "bluetooth/types/address.h"
#include "bluetooth/types/uuid.h"
#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_gatt_api.h"
#include "hardware/bt_common_types.h"
#include "osi/fake/fake_osi.h"

namespace {

static void add_primary_service(std::vector<btgatt_db_element_t>& db, uint16_t handle,
                                uint16_t end_handle, bluetooth::Uuid uuid) {
  db.push_back({.uuid = uuid,
                .type = BTGATT_DB_PRIMARY_SERVICE,
                .attribute_handle = handle,
                .start_handle = handle,
                .end_handle = end_handle});
}

static void add_secondary_service(std::vector<btgatt_db_element_t>& db, uint16_t handle,
                                  uint16_t end_handle, bluetooth::Uuid uuid) {
  db.push_back({.uuid = uuid,
                .type = BTGATT_DB_SECONDARY_SERVICE,
                .attribute_handle = handle,
                .start_handle = handle,
                .end_handle = end_handle});
}

static void add_included_service(std::vector<btgatt_db_element_t>& db, uint16_t handle,
                                 uint16_t start_handle, uint16_t end_handle, bluetooth::Uuid uuid) {
  db.push_back({.uuid = uuid,
                .type = BTGATT_DB_INCLUDED_SERVICE,
                .attribute_handle = handle,
                .start_handle = start_handle,
                .end_handle = end_handle});
}

static void add_characteristic(std::vector<btgatt_db_element_t>& db, uint16_t handle,
                               uint8_t properties, bluetooth::Uuid uuid) {
  // declaration is at handle, value is at handle + 1
  db.push_back({.uuid = uuid,
                .type = BTGATT_DB_CHARACTERISTIC,
                .attribute_handle = static_cast<uint16_t>(handle + 1),
                .start_handle = handle,
                .properties = properties});
}

static void add_descriptor(std::vector<btgatt_db_element_t>& db, uint16_t handle,
                           bluetooth::Uuid uuid, uint16_t extended_properties = 0) {
  db.push_back({.uuid = uuid,
                .type = BTGATT_DB_DESCRIPTOR,
                .attribute_handle = handle,
                .extended_properties = extended_properties});
}

}  // namespace

TEST(BtaGattcPreloadTest, PreloadHashTest) {
  test::fake::FakeOsi fake_osi;
  std::vector<btgatt_db_element_t> db_elements;

  // Replicate database from database_test.cc hash_test
  add_primary_service(db_elements, 0x0001, 0x0005, bluetooth::Uuid::From16Bit(0x1800));
  add_primary_service(db_elements, 0x0006, 0x000D, bluetooth::Uuid::From16Bit(0x1801));
  add_primary_service(db_elements, 0x000E, 0x0013, bluetooth::Uuid::From16Bit(0x1808));
  add_secondary_service(db_elements, 0x0014, 0x0016, bluetooth::Uuid::From16Bit(0x180F));

  add_characteristic(db_elements, 0x0002, 0x0A, bluetooth::Uuid::From16Bit(0x2A00));
  add_characteristic(db_elements, 0x0004, 0x02, bluetooth::Uuid::From16Bit(0x2A01));

  add_characteristic(db_elements, 0x0007, 0x20, bluetooth::Uuid::From16Bit(0x2A05));
  add_descriptor(db_elements, 0x0009, bluetooth::Uuid::From16Bit(0x2902));
  add_characteristic(db_elements, 0x000A, 0x0A, bluetooth::Uuid::From16Bit(0x2B29));
  add_characteristic(db_elements, 0x000C, 0x02, bluetooth::Uuid::From16Bit(0x2B2A));

  add_included_service(db_elements, 0x000F, 0x0014, 0x0016, bluetooth::Uuid::From16Bit(0x180F));
  add_characteristic(db_elements, 0x0010, 0xA2, bluetooth::Uuid::From16Bit(0x2A18));
  add_descriptor(db_elements, 0x0012, bluetooth::Uuid::From16Bit(0x2902));
  add_descriptor(db_elements, 0x0013, bluetooth::Uuid::From16Bit(0x2900), 0x0000);

  add_characteristic(db_elements, 0x0015, 0x02, bluetooth::Uuid::From16Bit(0x2A19));

  // Build DB using manual builder calls (same as database_test.cc)
  gatt::DatabaseBuilder builder2;
  builder2.AddService(0x0001, 0x0005, bluetooth::Uuid::From16Bit(0x1800), true);
  builder2.AddService(0x0006, 0x000D, bluetooth::Uuid::From16Bit(0x1801), true);
  builder2.AddService(0x000E, 0x0013, bluetooth::Uuid::From16Bit(0x1808), true);
  builder2.AddService(0x0014, 0x0016, bluetooth::Uuid::From16Bit(0x180F), false);

  builder2.AddCharacteristic(0x0002, 0x0003, bluetooth::Uuid::From16Bit(0x2A00), 0x0A);
  builder2.AddCharacteristic(0x0004, 0x0005, bluetooth::Uuid::From16Bit(0x2A01), 0x02);

  builder2.AddCharacteristic(0x0007, 0x0008, bluetooth::Uuid::From16Bit(0x2A05), 0x20);
  builder2.AddDescriptor(0x0009, bluetooth::Uuid::From16Bit(0x2902));
  builder2.AddCharacteristic(0x000A, 0x000B, bluetooth::Uuid::From16Bit(0x2B29), 0x0A);
  builder2.AddCharacteristic(0x000C, 0x000D, bluetooth::Uuid::From16Bit(0x2B2A), 0x02);

  builder2.AddIncludedService(0x000F, bluetooth::Uuid::From16Bit(0x180F), 0x0014, 0x0016);
  builder2.AddCharacteristic(0x0010, 0x0011, bluetooth::Uuid::From16Bit(0x2A18), 0xA2);
  builder2.AddDescriptor(0x0012, bluetooth::Uuid::From16Bit(0x2902));
  builder2.AddDescriptor(0x0013, bluetooth::Uuid::From16Bit(0x2900));

  builder2.AddCharacteristic(0x0015, 0x0016, bluetooth::Uuid::From16Bit(0x2A19), 0x02);

  // set characteristic extended properties descriptor values
  std::vector<uint16_t> descriptorValues = {0x0000};
  builder2.SetValueOfDescriptors(descriptorValues);

  gatt::Database db2 = builder2.Build();

  // Compare hashes via reconstruction API (bypassing storage)
  gatt::Database reconstructed_db = bta_gattc_reconstruct_gatt_db(db_elements);
  EXPECT_FALSE(reconstructed_db.IsEmpty());
  EXPECT_EQ(reconstructed_db.Hash(), db2.Hash());

  // Compare with hardcoded value (from Bluetooth SPEC V5.2, Vol 3, Part G, APPENDIX B)
  Octet16 hash1 = reconstructed_db.Hash();
  Octet16 expected_hash{0xF1, 0xCA, 0x2D, 0x48, 0xEC, 0xF5, 0x8B, 0xAC,
                        0x8A, 0x88, 0x30, 0xBB, 0xB9, 0xFB, 0xA9, 0x90};

  // Convert output hash from little endian to big endian
  std::reverse(hash1.begin(), hash1.end());
  EXPECT_EQ(hash1, expected_hash);
}

TEST(BtaGattcPreloadTest, PreloadHashJavaOrderTest) {
  test::fake::FakeOsi fake_osi;
  std::vector<btgatt_db_element_t> db_elements;

  add_primary_service(db_elements, 0x0001, 0x0005, bluetooth::Uuid::From16Bit(0x1800));
  add_characteristic(db_elements, 0x0002, 0x0A, bluetooth::Uuid::From16Bit(0x2A00));
  add_characteristic(db_elements, 0x0004, 0x02, bluetooth::Uuid::From16Bit(0x2A01));

  add_primary_service(db_elements, 0x0006, 0x000D, bluetooth::Uuid::From16Bit(0x1801));
  add_characteristic(db_elements, 0x0007, 0x20, bluetooth::Uuid::From16Bit(0x2A05));
  add_descriptor(db_elements, 0x0009, bluetooth::Uuid::From16Bit(0x2902));
  add_characteristic(db_elements, 0x000A, 0x0A, bluetooth::Uuid::From16Bit(0x2B29));
  add_characteristic(db_elements, 0x000C, 0x02, bluetooth::Uuid::From16Bit(0x2B2A));

  add_primary_service(db_elements, 0x000E, 0x0013, bluetooth::Uuid::From16Bit(0x1808));
  add_included_service(db_elements, 0x000F, 0x0014, 0x0016, bluetooth::Uuid::From16Bit(0x180F));
  add_characteristic(db_elements, 0x0010, 0xA2, bluetooth::Uuid::From16Bit(0x2A18));
  add_descriptor(db_elements, 0x0012, bluetooth::Uuid::From16Bit(0x2902));
  add_descriptor(db_elements, 0x0013, bluetooth::Uuid::From16Bit(0x2900), 0x0000);

  add_secondary_service(db_elements, 0x0014, 0x0016, bluetooth::Uuid::From16Bit(0x180F));
  add_characteristic(db_elements, 0x0015, 0x02, bluetooth::Uuid::From16Bit(0x2A19));

  gatt::Database reconstructed_db = bta_gattc_reconstruct_gatt_db(db_elements);
  Octet16 hash1 = reconstructed_db.Hash();
  std::reverse(hash1.begin(), hash1.end());

  Octet16 expected_hash{0xF1, 0xCA, 0x2D, 0x48, 0xEC, 0xF5, 0x8B, 0xAC,
                        0x8A, 0x88, 0x30, 0xBB, 0xB9, 0xFB, 0xA9, 0x90};
  EXPECT_EQ(hash1, expected_hash);
}

TEST(BtaGattcPreloadTest, PreloadHashWithExtendedPropertiesTest) {
  test::fake::FakeOsi fake_osi;
  std::vector<btgatt_db_element_t> db_elements;

  add_primary_service(db_elements, 0x0001, 0x0005, bluetooth::Uuid::From16Bit(0x1800));
  add_characteristic(db_elements, 0x0002, 0x0A, bluetooth::Uuid::From16Bit(0x2A00));
  // 0x2900 with value 0x0001
  add_descriptor(db_elements, 0x0004, bluetooth::Uuid::From16Bit(0x2900), 0x0001);

  // Manual build
  gatt::DatabaseBuilder builder;
  builder.AddService(0x0001, 0x0005, bluetooth::Uuid::From16Bit(0x1800), true);
  builder.AddCharacteristic(0x0002, 0x0003, bluetooth::Uuid::From16Bit(0x2A00), 0x0A);
  builder.AddDescriptor(0x0004, bluetooth::Uuid::From16Bit(0x2900));
  builder.SetValueOfDescriptors({0x0001});
  gatt::Database db = builder.Build();

  gatt::Database reconstructed_db1 = bta_gattc_reconstruct_gatt_db(db_elements);
  EXPECT_FALSE(reconstructed_db1.IsEmpty());
  EXPECT_EQ(reconstructed_db1.Hash(), db.Hash());

  // Verify that hash changes if value changes
  db_elements[2].extended_properties = 0x0002;
  gatt::Database reconstructed_db2 = bta_gattc_reconstruct_gatt_db(db_elements);
  EXPECT_FALSE(reconstructed_db2.IsEmpty());
  EXPECT_NE(reconstructed_db1.Hash(), reconstructed_db2.Hash());
}
