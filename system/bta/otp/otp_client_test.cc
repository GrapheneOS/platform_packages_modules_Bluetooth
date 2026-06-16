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

#include "otp/otp_client.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <sstream>

#include "bta/include/bta_gatt_api.h"
#include "bta/mock/bta_gatt_api_mock.h"
#include "otp/otp_types.h"
#include "stack/gatt/database_builder.h"
#include "stack/mock/mock_stack_gap_conn_interface.h"
#include "test/common/bta_gatt_queue_mock.h"
#include "test/common/mock_functions.h"

using namespace bluetooth;
using namespace bluetooth::otp;

using ::testing::_;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;

class MockOtpClientCallbacks : public OtpClientCallbacks {
public:
  // clang-format off
  MOCK_METHOD((void), OnFeaturesRead,
              (const RawAddress&, uint16_t, tGATT_STATUS, uint32_t, uint32_t), (override));
  MOCK_METHOD((void), OnObjectSelected, (const RawAddress&, OtsStatus, const ObjectMetadata&),
              (override));
  MOCK_METHOD((void), OnObjectRead,
              (const RawAddress&, OtsStatus, const ObjectMetadata&, const std::vector<uint8_t>&),
              (override));
  MOCK_METHOD((void), OnObjectAborted, (const RawAddress&, OtsStatus), (override));
  MOCK_METHOD((void), OnObjectDiscovered, (const RawAddress&, OtsStatus, const ObjectMetadata&),
              (override));
  // clang-format on
};

class DummyOtpCallbacks : public OtpClientCallbacks {
public:
  void OnFeaturesRead(const RawAddress& /*address*/, uint16_t /*service_handle*/,
                      tGATT_STATUS /*status*/, uint32_t /*oacp_features*/,
                      uint32_t /*olcp_features*/) override {}
  void OnObjectSelected(const RawAddress& /*address*/, OtsStatus /*status*/,
                        const ObjectMetadata& /*metadata*/) override {}
  void OnObjectRead(const RawAddress& /*address*/, OtsStatus /*status*/,
                    const ObjectMetadata& /*metadata*/,
                    const std::vector<uint8_t>& /*data*/) override {}
  void OnObjectAborted(const RawAddress& /*address*/, OtsStatus /*status*/) override {}
  void OnObjectDiscovered(const RawAddress& /*address*/, OtsStatus /*status*/,
                          const ObjectMetadata& /*metadata*/) override {}
};

class OtpClientTest : public ::testing::Test {
public:
  void SetUp() override {
    gatt::SetMockBtaGattInterface(&gatt_client_interface_);
    gatt::SetMockBtaGattQueue(&gatt_queue_mock_);
    bluetooth::testing::stack::gap_conn::set_interface(&gap_conn_mock_);
  }

  void TearDown() override {
    bluetooth::testing::stack::gap_conn::reset_interface();
    gatt::SetMockBtaGattQueue(nullptr);
    gatt::SetMockBtaGattInterface(nullptr);
  }

  gatt::Service BuildOtsService(const std::set<uint16_t>& missing_handles = {}) {
    gatt::DatabaseBuilder builder;
    builder.AddService(kOtsServiceStartHandle, kOtsServiceEndHandle, kObjectTransferServiceUuid,
                       false);

    auto add_char = [&](uint16_t handle, const Uuid& uuid, uint8_t properties) {
      if (missing_handles.find(handle) == missing_handles.end()) {
        builder.AddCharacteristic(handle, handle, uuid, properties);
        if (properties & (GATT_CHAR_PROP_BIT_NOTIFY | GATT_CHAR_PROP_BIT_INDICATE)) {
          builder.AddDescriptor(handle + 1, kClientCharConfigUuid);
        }
      }
    };

    add_char(kOtsFeaturesHandle, kOtsFeatureUuid, GATT_CHAR_PROP_BIT_READ);
    add_char(kOtsObjectNameHandle, kObjectNameUuid, GATT_CHAR_PROP_BIT_READ);
    add_char(kOtsObjectTypeHandle, kObjectTypeUuid, GATT_CHAR_PROP_BIT_READ);
    add_char(kOtsObjectSizeHandle, kObjectSizeUuid, GATT_CHAR_PROP_BIT_READ);
    add_char(kOtsObjectIdHandle, kObjectIdUuid, GATT_CHAR_PROP_BIT_READ);
    add_char(kOtsObjectPropertiesHandle, kObjectPropertiesUuid, GATT_CHAR_PROP_BIT_READ);
    add_char(kOtsOacpHandle, kObjectActionControlPointUuid,
             GATT_WRITE | GATT_CHAR_PROP_BIT_INDICATE);
    add_char(kOtsOlcpHandle, kObjectListControlPointUuid, GATT_WRITE | GATT_CHAR_PROP_BIT_INDICATE);
    add_char(kOtsObjectChangedHandle, kObjectChangedUuid, GATT_CHAR_PROP_BIT_INDICATE);
    add_char(kOtsFilterHandle, kObjectListFilterUuid,
             GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_WRITE_NR);
    add_char(kOtsFilterHandle + 1, kObjectListFilterUuid,
             GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_WRITE_NR);
    add_char(kOtsFilterHandle + 2, kObjectListFilterUuid,
             GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_WRITE_NR);

    auto services = builder.Build().Services();
    EXPECT_EQ(services.size(), 1u);
    return services.front();
  }

protected:
  const RawAddress kTestAddress = RawAddress("11:22:33:44:55:66");
  const uint16_t kTestConnId = 11;

  const uint16_t kOtsServiceStartHandle = 0x0050;
  const uint16_t kOtsFeaturesHandle = 0x0052;
  const uint16_t kOtsObjectNameHandle = 0x0054;
  const uint16_t kOtsObjectTypeHandle = 0x0056;
  const uint16_t kOtsObjectSizeHandle = 0x0058;
  const uint16_t kOtsObjectIdHandle = 0x005A;
  const uint16_t kOtsObjectPropertiesHandle = 0x005C;
  const uint16_t kOtsOacpHandle = 0x005E;
  const uint16_t kOtsOlcpHandle = 0x0060;
  const uint16_t kOtsObjectChangedHandle = 0x0062;
  const uint16_t kOtsFilterHandle = 0x0064;
  const uint16_t kOtsServiceEndHandle = 0x0080;

  NiceMock<gatt::MockBtaGattInterface> gatt_client_interface_;
  NiceMock<gatt::MockBtaGattQueue> gatt_queue_mock_;
  NiceMock<bluetooth::testing::stack::gap_conn::Mock> gap_conn_mock_;
  std::shared_ptr<DummyOtpCallbacks> otp_callbacks_ = std::make_shared<DummyOtpCallbacks>();
};

TEST_F(OtpClientTest, otp_client_methods) {
  gatt::Service ots_service = BuildOtsService();

  // Instantiate OtpClient
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  // Test SelectObjectById (OLCP Goto opcode 0x05, 48-bit ID)
  // Object ID = 0x123456789abc
  uint64_t object_id = 0x123456789abcULL;
  std::vector<uint8_t> expected_goto = {kOlcpOpcodeGoto, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12};
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle, expected_goto, GATT_WRITE, _, _));
  otp_client.SelectObjectById(object_id);

  // Populate Object Properties with read support (kObjectPropertyReadSupport = 0x04)
  uint8_t prop_val[] = {0x04, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // Test ReadObject (OACP Read opcode 0x05, 32-bit offset, 32-bit length)
  uint32_t offset = 0x100;
  uint32_t length = 0x200;
  std::vector<uint8_t> expected_read = {
          kOacpOpcodeRead,
          0x00,
          0x01,
          0x00,
          0x00,  // offset = 256 (0x100)
          0x00,
          0x02,
          0x00,
          0x00  // length = 512 (0x200)
  };
  tGAP_CONN_CALLBACK* gap_cb = nullptr;
  EXPECT_CALL(gap_conn_mock_, GAP_ConnOpen(_, _, _, _, _, _, _, _, _, _))
          .WillOnce(Invoke([&gap_cb](const char*, bool, const RawAddress*, uint16_t, uint16_t,
                                     const tL2CAP_CFG_INFO&, tL2CAP_ERTM_INFO*, uint16_t,
                                     tGAP_CONN_CALLBACK* cb, tBT_TRANSPORT) {
            gap_cb = cb;
            return 1;
          }));
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOacpHandle, expected_read, GATT_WRITE, _, _));
  otp_client.ReadObject(offset, length);

  ASSERT_NE(gap_cb, nullptr);
  // Trigger L2CAP connection event manually to start transmission
  gap_cb(1, GAP_EVT_CONN_OPENED, nullptr);

  // Test AbortObject (OACP Abort opcode 0x07)
  std::vector<uint8_t> expected_abort = {kOacpOpcodeAbort};
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOacpHandle, expected_abort, GATT_WRITE, _, _));
  otp_client.AbortObject();
}

TEST_F(OtpClientTest, otp_client_parsing) {
  gatt::Service ots_service = BuildOtsService();

  // Instantiate OtpClient
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  // 1. Parse OTS Features Read
  // OACP Features: 0x0000001F, OLCP Features: 0x0000007F
  otp_client.InitializeState();
  uint8_t features_val[] = {0x1F, 0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                                  features_val);
  EXPECT_EQ(otp_client.GetOacpFeatures(), 0x0000001Fu);
  EXPECT_EQ(otp_client.GetOlcpFeatures(), 0x0000007Fu);

  // Initiate OLCP selection so that OnCharacteristicRead passes the active procedure guard
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsOlcpHandle, _, _, _, _));
  otp_client.SelectFirstObject();

  // 2. Parse Object Size Read
  // Current Size: 1000 (0x000003E8), Allocated Size: 2000 (0x000007D0)
  uint8_t size_val[] = {0xE8, 0x03, 0x00, 0x00, 0xD0, 0x07, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectSizeHandle, sizeof(size_val), size_val);
  EXPECT_EQ(otp_client.GetCurrentSize(), 1000u);
  EXPECT_EQ(otp_client.GetAllocatedSize(), 2000u);

  // 3. Parse Object ID Read
  // ID: 0x123456789abc
  uint8_t id_val[] = {0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectIdHandle, sizeof(id_val), id_val);
  EXPECT_EQ(otp_client.GetObjectId(), 0x123456789abcULL);

  // 4. Parse Object Name Read
  std::string name = "TestObject";
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectNameHandle, name.length(),
                                  (uint8_t*)name.data());
  EXPECT_EQ(otp_client.GetObjectName(), "TestObject");

  // 5. Parse Object Type Read
  // UUID 16-bit: 0x2A3F
  uint8_t type16_val[] = {0x3F, 0x2A};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectTypeHandle, sizeof(type16_val),
                                  type16_val);
  EXPECT_EQ(otp_client.GetObjectType(), bluetooth::Uuid::From16Bit(0x2A3F));

  // UUID 128-bit LE
  uint8_t type128_val[] = {0xfd, 0xa5, 0x06, 0x93, 0xa4, 0xe2, 0x4f, 0xb1,
                           0xaf, 0xcf, 0xc6, 0xeb, 0x07, 0x64, 0x78, 0x25};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectTypeHandle, sizeof(type128_val),
                                  type128_val);
  EXPECT_EQ(otp_client.GetObjectType(), bluetooth::Uuid::From128BitLE(type128_val));

  // 6. Parse Object Properties Read (do this last, as it completes OLCP selection and resets the
  // active procedure) Properties: 0x00000003
  uint8_t properties_val[] = {0x03, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(properties_val),
                                  properties_val);
  EXPECT_EQ(otp_client.GetObjectProperties(), 3u);

  // 7. Parse Object Changed Notification
  // Flags 0x0B (Source Client = 1, Contents Changed = 1, Metadata Changed = 0, Created = 1, Deleted
  // = 0), Object ID 0x123456789abc
  uint8_t changed_notif[] = {0x0B, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12};
  otp_client.OnNotification(kOtsObjectChangedHandle, sizeof(changed_notif), changed_notif, true);
}

TEST_F(OtpClientTest, otp_client_parsing_empty_name) {
  gatt::Service ots_service = BuildOtsService();

  // Instantiate OtpClient
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  // Parse Object Name Read with len = 0 and value = nullptr
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectNameHandle, 0, nullptr);
  EXPECT_EQ(otp_client.GetObjectName(), "");
}

TEST_F(OtpClientTest, otp_client_debug_dump) {
  gatt::Service ots_service = BuildOtsService();

  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  // Populate mock properties
  otp_client.InitializeState();
  uint8_t features_val[] = {0x1F, 0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                                  features_val);

  std::stringstream stream;
  otp_client.DebugDump(stream);
  std::string dump_str = stream.str();

  // Verify that the dump is not empty (ensures it did not crash and outputted content)
  EXPECT_FALSE(dump_str.empty());
  EXPECT_NE(dump_str.find("Active Procedure: NONE"), std::string::npos);
}

TEST_F(OtpClientTest, otp_client_dynamic_selection_loop) {
  gatt::Service ots_service = BuildOtsService();

  ON_CALL(gatt_client_interface_, GetOwningService(_, _)).WillByDefault(Return(&ots_service));

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // Set up mock sequential read expectations on the GATT queue (Spec Ordering)!
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectNameHandle, _, _))
          .WillOnce(Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb,
                              void* cb_data) {
            std::string name = "TestObject";
            cb(conn_id, GATT_SUCCESS, handle, name.length(), (uint8_t*)name.data(), cb_data);
          }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectTypeHandle, _, _))
          .WillOnce(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t type16_val[] = {0x3F, 0x2A};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(type16_val), type16_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectSizeHandle, _, _))
          .WillOnce(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t size_val[] = {0xE8, 0x03, 0x00, 0x00, 0xD0, 0x07, 0x00, 0x00};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(size_val), size_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectIdHandle, _, _))
          .WillOnce(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t id_val[] = {0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(id_val), id_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectPropertiesHandle, _, _))
          .WillOnce(Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb,
                              void* cb_data) {
            uint8_t properties_val[] = {0x03, 0x00, 0x00, 0x00};
            cb(conn_id, GATT_SUCCESS, handle, sizeof(properties_val), properties_val, cb_data);
          }));

  // Assert that the final OnObjectSelected callback is triggered with fully parsed metadata!
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::SUCCESS, _))
          .WillOnce(Invoke([](const RawAddress&, OtsStatus, const ObjectMetadata& metadata) {
            EXPECT_EQ(metadata.object_id, 0x123456789abcULL);
            EXPECT_EQ(metadata.current_size, 1000u);
            EXPECT_EQ(metadata.allocated_size, 2000u);
            EXPECT_EQ(metadata.properties, 3u);
            EXPECT_EQ(metadata.name, "TestObject");
            EXPECT_EQ(metadata.type, bluetooth::Uuid::From16Bit(0x2A3F));
          }));

  // Kick off selection flow!
  uint64_t object_id = 0x123456789abcULL;
  std::vector<uint8_t> expected_goto = {kOlcpOpcodeGoto, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12};
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle, expected_goto, GATT_WRITE, _, _));
  otp_client.SelectObjectById(object_id);

  // Feed standard successful Goto Indication to trigger the automated read loop synchronously!
  uint8_t goto_success_ind[] = {0x70, kOlcpOpcodeGoto,
                                static_cast<uint8_t>(OlcpResultCode::SUCCESS)};
  otp_client.OnNotification(kOtsOlcpHandle, sizeof(goto_success_ind), goto_success_ind, false);
}

TEST_F(OtpClientTest, otp_client_unsupported_features_failures) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // 1. Populate OTS Features with completely empty supported bitmasks (0x00000000)
  otp_client.InitializeState();
  uint8_t empty_features_val[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  EXPECT_CALL(*mock_callbacks, OnFeaturesRead(kTestAddress, kOtsServiceStartHandle, GATT_SUCCESS,
                                              0x00000000u, 0x00000000u));
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle, sizeof(empty_features_val),
                                  empty_features_val);

  // 2. Test SelectObjectById (should fail pre-check as Goto is not supported)
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(_, _, _, _, _, _)).Times(0);
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::UNSUPPORTED_FEATURES, _))
          .WillOnce(Invoke([](const RawAddress&, OtsStatus, const ObjectMetadata& metadata) {
            EXPECT_EQ(metadata.object_id, 0u);
            EXPECT_EQ(metadata.current_size, 0u);
          }));
  otp_client.SelectObjectById(0x123456789abcULL);

  // 3. Test ReadObject (should fail pre-check as Read is not supported)
  EXPECT_CALL(*mock_callbacks, OnObjectRead(kTestAddress, OtsStatus::UNSUPPORTED_FEATURES, _, _));
  otp_client.ReadObject(0, 100);

  // 4. Test AbortObject (should fail pre-check as Abort is not supported)
  EXPECT_CALL(*mock_callbacks, OnObjectAborted(kTestAddress, OtsStatus::UNSUPPORTED_FEATURES));
  otp_client.AbortObject();

  // 5. Test ReadObject properties support validation:
  // First, populate OACP features indicating Read IS supported (0x10)
  otp_client.InitializeState();
  uint8_t read_supported_features_val[] = {0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  EXPECT_CALL(*mock_callbacks, OnFeaturesRead(kTestAddress, kOtsServiceStartHandle, GATT_SUCCESS,
                                              0x00000010u, 0x00000000u));
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle,
                                  sizeof(read_supported_features_val), read_supported_features_val);

  // Leave metadata_.properties as 0 (no read support). Expect
  // OtsStatus::UNSUPPORTED_FEATURES!
  EXPECT_CALL(*mock_callbacks, OnObjectRead(kTestAddress, OtsStatus::UNSUPPORTED_FEATURES, _, _));
  otp_client.ReadObject(0, 100);
}

TEST_F(OtpClientTest, otp_client_list_navigation) {
  // Case 1: Lacking OLCP handle should cause immediate UNSUPPORTED_FEATURES failure
  {
    auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
    gatt::Service ots_service_no_olcp = BuildOtsService({kOtsOlcpHandle});

    OtpClient client_no_olcp(kTestAddress, kTestConnId, ots_service_no_olcp, mock_callbacks);

    EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::UNSUPPORTED_FEATURES, _))
            .Times(4);
    client_no_olcp.SelectFirstObject();
    client_no_olcp.SelectLastObject();
    client_no_olcp.SelectNextObject();
    client_no_olcp.SelectPreviousObject();
  }

  // Case 2: With OLCP handle, they should unconditionally perform standard writes
  {
    auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
    gatt::Service ots_service_with_olcp = BuildOtsService();

    OtpClient client_with_olcp(kTestAddress, kTestConnId, ots_service_with_olcp, mock_callbacks);

    // Verify correct OpCode values are transmitted
    EXPECT_CALL(gatt_queue_mock_,
                WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                    std::vector<uint8_t>{kOlcpOpcodeFirst}, GATT_WRITE, _, _));
    client_with_olcp.SelectFirstObject();
    client_with_olcp.OnControlPointWriteFailed(GATT_ERROR, kOtsOlcpHandle, 0);

    EXPECT_CALL(gatt_queue_mock_,
                WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                    std::vector<uint8_t>{kOlcpOpcodeLast}, GATT_WRITE, _, _));
    client_with_olcp.SelectLastObject();
    client_with_olcp.OnControlPointWriteFailed(GATT_ERROR, kOtsOlcpHandle, 0);

    EXPECT_CALL(gatt_queue_mock_,
                WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                    std::vector<uint8_t>{kOlcpOpcodeNext}, GATT_WRITE, _, _));
    client_with_olcp.SelectNextObject();
    client_with_olcp.OnControlPointWriteFailed(GATT_ERROR, kOtsOlcpHandle, 0);

    EXPECT_CALL(gatt_queue_mock_,
                WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                    std::vector<uint8_t>{kOlcpOpcodePrevious}, GATT_WRITE, _, _));
    client_with_olcp.SelectPreviousObject();
  }
}

TEST_F(OtpClientTest, otp_client_validation_failures) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // Expected length of Object Size is 8 (kObjectSizeLen). Pass 4 bytes instead to trigger
  // validation error. The client should immediately trigger a METADATA_READ_FAILED callback instead
  // of hanging.
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::METADATA_READ_FAILED, _))
          .WillOnce(Invoke([](const RawAddress&, OtsStatus, const ObjectMetadata& metadata) {
            EXPECT_EQ(metadata.object_id, 0u);
            EXPECT_EQ(metadata.current_size, 0u);
          }));

  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                  std::vector<uint8_t>{kOlcpOpcodeFirst}, GATT_WRITE, _, _));
  otp_client.SelectFirstObject();

  uint8_t truncated_size_val[] = {0xE8, 0x03, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectSizeHandle, sizeof(truncated_size_val),
                                  truncated_size_val);
}

TEST_F(OtpClientTest, otp_client_initialization_failures) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // Case 1: Initial features read failure routes the GATT status to the callback
  otp_client.InitializeState();
  EXPECT_CALL(*mock_callbacks,
              OnFeaturesRead(kTestAddress, kOtsServiceStartHandle, GATT_ERROR, 0u, 0u));
  otp_client.OnCharacteristicRead(GATT_ERROR, kOtsFeaturesHandle, 0, nullptr);

  // Case 2: Truncated features read length routes GATT_INVALID_PDU to the callback
  otp_client.InitializeState();
  EXPECT_CALL(*mock_callbacks,
              OnFeaturesRead(kTestAddress, kOtsServiceStartHandle, GATT_INVALID_PDU, 0u, 0u));
  uint8_t truncated_features[] = {0x01, 0x02, 0x03};  // 3 bytes instead of 8
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle, sizeof(truncated_features),
                                  truncated_features);

  // Case 3: Missing mandatory Features characteristic handle during discovery routes GATT_ERROR
  {
    gatt::Service ots_service_no_feat = BuildOtsService({kOtsFeaturesHandle});
    OtpClient client_no_feat(kTestAddress, kTestConnId, ots_service_no_feat, mock_callbacks);

    EXPECT_CALL(*mock_callbacks,
                OnFeaturesRead(kTestAddress, kOtsServiceStartHandle, GATT_ERROR, 0u, 0u));
    client_no_feat.InitializeState();
  }
}

TEST_F(OtpClientTest, otp_client_write_failures) {
  gatt::Service ots_service = BuildOtsService();

  ON_CALL(gatt_client_interface_, GetOwningService(_, _)).WillByDefault(Return(&ots_service));

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // Set up mock WriteCharacteristic calls to capture the callbacks
  GATT_WRITE_OP_CB oacp_cb = nullptr;
  std::vector<uint8_t> oacp_written_value;
  GATT_WRITE_OP_CB olcp_cb = nullptr;

  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOacpHandle, _, GATT_WRITE, _, _))
          .WillOnce(Invoke(
                  [&oacp_cb, &oacp_written_value](uint16_t, uint16_t, std::vector<uint8_t> value,
                                                  tGATT_WRITE_TYPE, GATT_WRITE_OP_CB cb, void*) {
                    oacp_cb = cb;
                    oacp_written_value = std::move(value);
                  }));

  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle, _, GATT_WRITE, _, _))
          .Times(2)
          .WillRepeatedly(
                  Invoke([&olcp_cb](uint16_t, uint16_t, std::vector<uint8_t>, tGATT_WRITE_TYPE,
                                    GATT_WRITE_OP_CB cb, void*) { olcp_cb = cb; }));

  // Populate Object Properties with read support (kObjectPropertyReadSupport = 0x04)
  uint8_t prop_val[] = {0x04, 0x00, 0x00, 0x00};
  otp_client.SelectFirstObject();
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // Trigger writes
  tGAP_CONN_CALLBACK* gap_cb = nullptr;
  EXPECT_CALL(gap_conn_mock_, GAP_ConnOpen(_, _, _, _, _, _, _, _, _, _))
          .WillOnce(Invoke([&gap_cb](const char*, bool, const RawAddress*, uint16_t, uint16_t,
                                     const tL2CAP_CFG_INFO&, tL2CAP_ERTM_INFO*, uint16_t,
                                     tGAP_CONN_CALLBACK* cb, tBT_TRANSPORT) {
            gap_cb = cb;
            return 1;
          }));
  otp_client.ReadObject(0, 100);
  ASSERT_NE(gap_cb, nullptr);
  // Trigger L2CAP connection event manually to start transmission
  gap_cb(1, GAP_EVT_CONN_OPENED, nullptr);
  ASSERT_NE(oacp_cb, nullptr);

  // Verify that an OACP write error triggers OnObjectRead callback
  EXPECT_CALL(*mock_callbacks, OnObjectRead(kTestAddress, OtsStatus::READ_FAILED, _, _));
  oacp_cb(kTestConnId, GATT_ERROR, kOtsOacpHandle, oacp_written_value.size(),
          oacp_written_value.data(), nullptr);

  otp_client.SelectFirstObject();
  ASSERT_NE(olcp_cb, nullptr);

  // Verify that an OLCP write error triggers OnObjectSelected failure callback
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::SELECTION_FAILED, _));
  olcp_cb(kTestConnId, GATT_ERROR, kOtsOlcpHandle, 0, nullptr, nullptr);
}

TEST_F(OtpClientTest, otp_client_write_failures_abort) {
  gatt::Service ots_service = BuildOtsService();

  ON_CALL(gatt_client_interface_, GetOwningService(_, _)).WillByDefault(Return(&ots_service));

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  GATT_WRITE_OP_CB oacp_cb = nullptr;
  std::vector<uint8_t> oacp_written_value;

  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOacpHandle, _, GATT_WRITE, _, _))
          .WillOnce(Invoke(
                  [&oacp_cb, &oacp_written_value](uint16_t, uint16_t, std::vector<uint8_t> value,
                                                  tGATT_WRITE_TYPE, GATT_WRITE_OP_CB cb, void*) {
                    oacp_cb = cb;
                    oacp_written_value = std::move(value);
                  }));

  // Trigger AbortObject (OACP Abort opcode 0x07)
  otp_client.AbortObject();

  ASSERT_NE(oacp_cb, nullptr);

  // Verify that an OACP write error for Abort triggers OnObjectAborted callback
  EXPECT_CALL(*mock_callbacks, OnObjectAborted(kTestAddress, OtsStatus::ABORT_FAILED));
  oacp_cb(kTestConnId, GATT_ERROR, kOtsOacpHandle, oacp_written_value.size(),
          oacp_written_value.data(), nullptr);
}

TEST_F(OtpClientTest, otp_client_notifications) {
  gatt::Service ots_service = BuildOtsService();

  // Instantiate OtpClient
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  AppId app_id = 42;

  // Expected Notification/Indication values
  std::vector<uint8_t> indication_value = {0x02, 0x00};
  std::vector<uint8_t> unsubscribe_value = {0x00, 0x00};

  // 1. Test RegisterNotifications success flow
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsOacpHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOtsOacpHandle + 1, indication_value, GATT_WRITE, _, _));

  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsOlcpHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOtsOlcpHandle + 1, indication_value, GATT_WRITE, _, _));

  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsObjectChangedHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kOtsObjectChangedHandle + 1,
                                                indication_value, GATT_WRITE, _, _));

  otp_client.RegisterNotifications(app_id);

  // 2. Test DeregisterNotifications flow
  EXPECT_CALL(gatt_client_interface_,
              DeregisterForNotifications(app_id, kTestAddress, kOtsOacpHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kOtsOacpHandle + 1, unsubscribe_value,
                                                GATT_WRITE, _, _));

  EXPECT_CALL(gatt_client_interface_,
              DeregisterForNotifications(app_id, kTestAddress, kOtsOlcpHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kOtsOlcpHandle + 1, unsubscribe_value,
                                                GATT_WRITE, _, _));

  EXPECT_CALL(gatt_client_interface_,
              DeregisterForNotifications(app_id, kTestAddress, kOtsObjectChangedHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kOtsObjectChangedHandle + 1,
                                                unsubscribe_value, GATT_WRITE, _, _));

  otp_client.DeregisterNotifications(app_id);
}

TEST_F(OtpClientTest, otp_client_notifications_registration_failures) {
  gatt::Service ots_service = BuildOtsService();

  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  AppId app_id = 42;

  // Mock RegisterForNotifications to fail for OACP, causing early return (descriptor not written)
  // But registration proceeds/attempts for subsequent characteristics (OLCP & Object Changed) which
  // succeed
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsOacpHandle))
          .WillOnce(Return(GATT_ERROR));
  // OACP descriptor write should not happen
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kOtsOacpHandle + 1, _, _, _, _))
          .Times(0);

  // Subsequent characteristics are still registered and their descriptors written if their
  // registration succeeds
  std::vector<uint8_t> indication_value = {0x02, 0x00};

  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsOlcpHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOtsOlcpHandle + 1, indication_value, GATT_WRITE, _, _));

  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsObjectChangedHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kOtsObjectChangedHandle + 1,
                                                indication_value, GATT_WRITE, _, _));

  otp_client.RegisterNotifications(app_id);
}

TEST_F(OtpClientTest, otp_client_cccd_write_callback) {
  gatt::Service ots_service = BuildOtsService();

  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, otp_callbacks_);

  AppId app_id = 42;

  GATT_WRITE_OP_CB cccd_cb = nullptr;

  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsOacpHandle))
          .WillOnce(Return(GATT_SUCCESS));

  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOtsOacpHandle + 1, _, GATT_WRITE, _, _))
          .WillOnce(Invoke([&cccd_cb](uint16_t, uint16_t, std::vector<uint8_t>, tGATT_WRITE_TYPE,
                                      GATT_WRITE_OP_CB cb, void*) { cccd_cb = cb; }));

  // Allow OLCP and Object Changed registrations to go through cleanly without capturing
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsOlcpHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOtsOlcpHandle + 1, _, GATT_WRITE, _, _));

  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(app_id, kTestAddress, kOtsObjectChangedHandle))
          .WillOnce(Return(GATT_SUCCESS));
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOtsObjectChangedHandle + 1, _, GATT_WRITE, _, _));

  // Perform notification registration
  otp_client.RegisterNotifications(app_id);

  ASSERT_NE(cccd_cb, nullptr);

  // Invoke callback with SUCCESS and verify no crash / correct execution
  cccd_cb(kTestConnId, GATT_SUCCESS, kOtsOacpHandle + 1, 0, nullptr, nullptr);

  // Invoke callback with error and verify no crash / correct execution
  cccd_cb(kTestConnId, GATT_ERROR, kOtsOacpHandle + 1, 0, nullptr, nullptr);
}

TEST_F(OtpClientTest, concurrent_selection_busy_rejection) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // 1. Initiate first selection (transitions active_procedure_ to ActiveProcedure::OLCP_SELECTION)
  otp_client.SelectFirstObject();

  // 2. Attempt concurrent selections while first selection is active
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::BUSY, _)).Times(5);
  otp_client.SelectFirstObject();
  otp_client.SelectLastObject();
  otp_client.SelectNextObject();
  otp_client.SelectPreviousObject();
  otp_client.SelectObjectById(1234);
}

TEST_F(OtpClientTest, concurrent_read_busy_rejection) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  otp_client.InitializeState();
  uint8_t read_supported_features_val[] = {0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle,
                                  sizeof(read_supported_features_val), read_supported_features_val);

  uint8_t prop_val[] = {0x04, 0x00, 0x00, 0x00};
  otp_client.SelectFirstObject();
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // 1. Initiate first read (transitions active_procedure_ to ActiveProcedure::OACP_READ)
  otp_client.ReadObject(0, 100);

  // 2. Attempt concurrent read while first read is active
  EXPECT_CALL(*mock_callbacks, OnObjectRead(kTestAddress, OtsStatus::BUSY, _, _));
  otp_client.ReadObject(100, 200);
}

TEST_F(OtpClientTest, cross_operation_busy_rejection) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  otp_client.InitializeState();
  uint8_t features_val[] = {0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                                  features_val);

  uint8_t prop_val[] = {0x04, 0x00, 0x00, 0x00};
  otp_client.SelectFirstObject();
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // 1. Initiate first read (transitions active_procedure_ to ActiveProcedure::OACP_READ)
  otp_client.ReadObject(0, 100);

  // 2. Attempt concurrent selection while read is active
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(kTestAddress, OtsStatus::BUSY, _));
  otp_client.SelectFirstObject();
}

TEST_F(OtpClientTest, corrupted_notification_length_ignored) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  otp_client.InitializeState();

  // Send short OACP indication (length 2 < 3)
  uint8_t short_oacp[] = {kOacpOpcodeResponseCode, kOacpOpcodeRead};
  otp_client.OnNotification(kOtsOacpHandle, sizeof(short_oacp), short_oacp, true);

  // Send short OLCP indication (length 2 < 3)
  uint8_t short_olcp[] = {kOlcpOpcodeResponseCode, kOlcpOpcodeFirst};
  otp_client.OnNotification(kOtsOlcpHandle, sizeof(short_olcp), short_olcp, true);
}
TEST_F(OtpClientTest, set_no_filter_clears_all_instances) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle,
                                                    std::vector<uint8_t>{kObjectListFilterNoFilter},
                                                    GATT_WRITE_NO_RSP, nullptr, nullptr));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 1,
                                                    std::vector<uint8_t>{kObjectListFilterNoFilter},
                                                    GATT_WRITE_NO_RSP, nullptr, nullptr));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 2,
                                                    std::vector<uint8_t>{kObjectListFilterNoFilter},
                                                    GATT_WRITE_NO_RSP, nullptr, nullptr));

  otp_client.SetNoFilter();
}

TEST_F(OtpClientTest, otp_client_read_large_object_prevents_truncation) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  otp_client.InitializeState();
  uint8_t read_supported_features_val[] = {0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle,
                                  sizeof(read_supported_features_val), read_supported_features_val);

  uint8_t prop_val[] = {0x04, 0x00, 0x00, 0x00};
  otp_client.SelectFirstObject();
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // Initiate a large read (transitions active_procedure_ to ActiveProcedure::OACP_READ)
  uint32_t large_size = 70000;
  tGAP_CONN_CALLBACK* gap_cb = nullptr;
  EXPECT_CALL(gap_conn_mock_, GAP_ConnOpen(_, _, _, _, _, _, _, _, _, _))
          .WillOnce(Invoke([&gap_cb](const char*, bool, const RawAddress*, uint16_t, uint16_t,
                                     const tL2CAP_CFG_INFO&, tL2CAP_ERTM_INFO*, uint16_t,
                                     tGAP_CONN_CALLBACK* cb, tBT_TRANSPORT) {
            gap_cb = cb;
            return 1;
          }));

  otp_client.ReadObject(0, large_size);

  ASSERT_NE(gap_cb, nullptr);
  gap_cb(1, GAP_EVT_CONN_OPENED, nullptr);

  // Trigger OnL2capDataAvailable.
  // First read: bytes_to_read = 70000, remaining = 70000.
  // It should limit to_read to 0xFFFF (65535).
  // Mock GAP_GetRxQueueCnt to return 70000 bytes available in the L2CAP queue.
  EXPECT_CALL(gap_conn_mock_, GAP_GetRxQueueCnt(1, _))
          .WillOnce(Invoke([](uint16_t, uint32_t* p_cnt) {
            *p_cnt = 70000;
            return BT_PASS;
          }));

  // Expect GAP_ConnReadData to be called with max_len = 65535 (0xFFFF) - preventing truncation.
  // We simulate reading 65535 bytes.
  EXPECT_CALL(gap_conn_mock_, GAP_ConnReadData(1, _, 65535, _))
          .WillOnce(Invoke([](uint16_t, uint8_t*, uint16_t max_len, uint16_t* p_len) {
            *p_len = max_len;
            return BT_PASS;
          }));

  // Expect GAP_ConnReadData to be called with max_len = 4465 in the same loop execution.
  // We simulate reading the remaining 4465 bytes.
  EXPECT_CALL(gap_conn_mock_, GAP_ConnReadData(1, _, 4465, _))
          .WillOnce(Invoke([](uint16_t, uint8_t*, uint16_t max_len, uint16_t* p_len) {
            *p_len = max_len;
            return BT_PASS;
          }));

  // The read completes, so mock_callbacks->OnObjectRead should be triggered with SUCCESS
  EXPECT_CALL(*mock_callbacks, OnObjectRead(kTestAddress, OtsStatus::SUCCESS, _, _));

  auto l2cap_client = static_cast<OtpL2capClientInterface*>(&otp_client);
  l2cap_client->OnL2capDataAvailable(1);
}

TEST_F(OtpClientTest, otp_client_discover_all_objects_flow) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 1, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 2, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                  std::vector<uint8_t>{kOlcpOpcodeFirst}, GATT_WRITE, _, _));

  otp_client.DiscoverAllObjects();

  // Simulate OLCP First success indication
  uint8_t olcp_first_success[] = {kOlcpOpcodeResponseCode, kOlcpOpcodeFirst,
                                  static_cast<uint8_t>(OlcpResultCode::SUCCESS)};
  otp_client.OnNotification(kOtsOlcpHandle, sizeof(olcp_first_success), olcp_first_success, true);

  // Provide metadata reads for Object 1
  uint8_t name_val[] = {'I', 'c', 'o', 'n'};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectNameHandle, sizeof(name_val), name_val);

  uint8_t type_val[] = {0x12, 0x34};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectTypeHandle, sizeof(type_val), type_val);

  uint8_t size_val[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectSizeHandle, sizeof(size_val), size_val);

  uint8_t id_val[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectIdHandle, sizeof(id_val), id_val);

  // Before feeding Object Properties Read (which completes the object), expect OnObjectDiscovered
  // callback and expect Next Olcp command!
  EXPECT_CALL(*mock_callbacks, OnObjectDiscovered(kTestAddress, OtsStatus::SUCCESS, _));
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                  std::vector<uint8_t>{kOlcpOpcodeNext}, GATT_WRITE, _, _));

  uint8_t prop_val[] = {0x02, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // Verify that metadata is populated for the discovered object
  EXPECT_EQ(otp_client.GetObjectMetadata().object_id, 0x665544332211ULL);
  EXPECT_EQ(otp_client.GetObjectMetadata().name, "Icon");

  // Simulate OLCP Next returning Out of Bounds (no more objects)
  uint8_t olcp_next_oob[] = {kOlcpOpcodeResponseCode, kOlcpOpcodeNext,
                             static_cast<uint8_t>(OlcpResultCode::OUT_OF_BOUNDS)};

  EXPECT_CALL(*mock_callbacks, OnObjectDiscovered(kTestAddress, OtsStatus::DISCOVERY_COMPLETE, _));

  otp_client.OnNotification(kOtsOlcpHandle, sizeof(olcp_next_oob), olcp_next_oob, true);

  // Verify metadata is cleared upon completion
  EXPECT_EQ(otp_client.GetObjectMetadata().object_id, 0u);
  EXPECT_TRUE(otp_client.GetObjectMetadata().name.empty());
}

TEST_F(OtpClientTest, otp_client_discover_all_objects_error_flow) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 1, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 2, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                  std::vector<uint8_t>{kOlcpOpcodeFirst}, GATT_WRITE, _, _));

  otp_client.DiscoverAllObjects();

  // Simulate OLCP First returning actual serious error (e.g. Operation Failed)
  uint8_t olcp_first_err[] = {kOlcpOpcodeResponseCode, kOlcpOpcodeFirst,
                              static_cast<uint8_t>(OlcpResultCode::OPERATION_FAILED)};

  EXPECT_CALL(*mock_callbacks, OnObjectDiscovered(kTestAddress, OtsStatus::SELECTION_FAILED, _));

  otp_client.OnNotification(kOtsOlcpHandle, sizeof(olcp_first_err), olcp_first_err, true);

  // Verify metadata is cleared upon discovery failure
  EXPECT_EQ(otp_client.GetObjectMetadata().object_id, 0u);
  EXPECT_TRUE(otp_client.GetObjectMetadata().name.empty());
}

TEST_F(OtpClientTest, otp_client_abort_discovery_flow) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 1, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 2, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                  std::vector<uint8_t>{kOlcpOpcodeFirst}, GATT_WRITE, _, _));

  otp_client.DiscoverAllObjects();

  // Now abort discovery while it's in flight!
  EXPECT_CALL(*mock_callbacks, OnObjectDiscovered(kTestAddress, OtsStatus::DISCOVERY_ABORTED, _));

  otp_client.AbortDiscovery();

  // Verify metadata is cleared when discovery is aborted
  EXPECT_EQ(otp_client.GetObjectMetadata().object_id, 0u);
  EXPECT_TRUE(otp_client.GetObjectMetadata().name.empty());

  // Simulate late-arriving residual notification or read; expect no further mock calls or OLCP Next
  // commands.
  uint8_t olcp_first_success[] = {kOlcpOpcodeResponseCode, kOlcpOpcodeFirst,
                                  static_cast<uint8_t>(OlcpResultCode::SUCCESS)};
  otp_client.OnNotification(kOtsOlcpHandle, sizeof(olcp_first_success), olcp_first_success, true);
}

TEST_F(OtpClientTest, otp_client_late_metadata_read_ignored) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 1, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle + 2, _, _, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle,
                                  std::vector<uint8_t>{kOlcpOpcodeFirst}, GATT_WRITE, _, _));

  otp_client.DiscoverAllObjects();

  // Abort discovery while it is in flight
  EXPECT_CALL(*mock_callbacks, OnObjectDiscovered(kTestAddress, OtsStatus::DISCOVERY_ABORTED, _));
  otp_client.AbortDiscovery();

  // Now simulate a late-arriving read completion for the object name.
  // Because active_procedure_ is NONE, we expect NO further read requests (e.g. for object type).
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(_, _, _, _)).Times(0);

  std::string name = "LateObject";
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectNameHandle, name.length(),
                                  (uint8_t*)name.data());
}

TEST_F(OtpClientTest, otp_client_unsolicited_notifications_ignored) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // Send unsolicited OLCP First success notification while active_procedure_ is NONE.
  // We expect it to be ignored and NOT trigger a read for object name.
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(_, _, _, _)).Times(0);

  uint8_t olcp_first_success[] = {kOlcpOpcodeResponseCode, kOlcpOpcodeFirst,
                                  static_cast<uint8_t>(OlcpResultCode::SUCCESS)};
  otp_client.OnNotification(kOtsOlcpHandle, sizeof(olcp_first_success), olcp_first_success, true);
}

TEST_F(OtpClientTest, otp_client_unsolicited_write_failures_ignored) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  // We expect no callbacks to be called on write failure when active_procedure_ is NONE.
  EXPECT_CALL(*mock_callbacks, OnObjectRead(_, _, _, _)).Times(0);
  EXPECT_CALL(*mock_callbacks, OnObjectSelected(_, _, _)).Times(0);

  otp_client.OnControlPointWriteFailed(GATT_ERROR, kOtsOacpHandle, kOacpOpcodeRead);
  otp_client.OnControlPointWriteFailed(GATT_ERROR, kOtsOlcpHandle, kOlcpOpcodeFirst);
}

TEST_F(OtpClientTest, otp_client_cross_opcode_oacp_notifications_ignored) {
  gatt::Service ots_service = BuildOtsService();

  auto mock_callbacks = std::make_shared<NiceMock<MockOtpClientCallbacks>>();
  OtpClient otp_client(kTestAddress, kTestConnId, ots_service, mock_callbacks);

  EXPECT_CALL(*mock_callbacks, OnObjectRead(_, _, _, _)).Times(0);
  EXPECT_CALL(*mock_callbacks, OnObjectAborted(_, _)).Times(0);

  // Setup features and properties to allow ReadObject
  otp_client.InitializeState();
  uint8_t features_val[] = {0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                                  features_val);

  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(_, _, _, _, _, _)).WillRepeatedly(Return());
  otp_client.SelectFirstObject();
  uint8_t prop_val[] = {0x04, 0x00, 0x00, 0x00};
  otp_client.OnCharacteristicRead(GATT_SUCCESS, kOtsObjectPropertiesHandle, sizeof(prop_val),
                                  prop_val);

  // Put client in OACP_READ state
  otp_client.ReadObject(0, 100);

  // Send an unexpected Abort indication. Should be dropped, no OnObjectAborted callback!
  uint8_t oacp_abort_rsp[] = {kOacpOpcodeResponseCode, kOacpOpcodeAbort,
                              static_cast<uint8_t>(OacpResultCode::SUCCESS)};
  otp_client.OnNotification(kOtsOacpHandle, sizeof(oacp_abort_rsp), oacp_abort_rsp, true);

  // Now abort the read. The client is now in OACP_ABORT state.
  otp_client.AbortObject();

  // Send an unexpectedly delayed Read failure indication. Should be dropped, no OnObjectRead
  // callback!
  uint8_t oacp_read_err[] = {kOacpOpcodeResponseCode, kOacpOpcodeRead,
                             static_cast<uint8_t>(OacpResultCode::OPERATION_FAILED)};
  otp_client.OnNotification(kOtsOacpHandle, sizeof(oacp_read_err), oacp_read_err, true);
}
