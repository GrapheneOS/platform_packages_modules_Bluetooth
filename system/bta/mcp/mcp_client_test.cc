/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <base/functional/bind.h>
#include <com_android_bluetooth_flags.h>
#include <flag_macros.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <set>

#include "bta/include/bta_gatt_api.h"
#include "bta/include/bta_mcp_client_api.h"
#include "bta/mock/bta_gatt_api_mock.h"
#include "include/btif_status.h"
#include "mcp/mcp_types.h"
#include "otp/otp_client.h"
#include "otp/otp_types.h"
#include "stack/gatt/database_builder.h"
#include "stack/include/main_thread.h"
#include "stack/mock/mock_stack_btm_interface.h"
#include "stack/mock/mock_stack_security_client_interface.h"
#include "test/common/bta_gatt_queue_mock.h"
#include "test/common/btm_api_mock.h"
#include "test/common/mock_functions.h"

BtStatus do_in_main_thread(base::OnceClosure task) {
  std::move(task).Run();
  return BtifStatus();
}

using namespace bluetooth;
using namespace bluetooth::mcp;

using ::testing::_;
using ::testing::AnyNumber;
using ::testing::DoAll;
using ::testing::Invoke;
using ::testing::Mock;
using ::testing::NiceMock;
using ::testing::NotNull;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::WithArg;

class MockMcpClientCallbacks : public McpClientCallbacks {
public:
  // clang-format off
  MOCK_METHOD(void, OnConnectionState, (const RawAddress&, ConnectionState), (override));
  MOCK_METHOD(void, OnDiscovered, (const RawAddress&), (override));
  MOCK_METHOD(void, OnMediaPlayerNameChanged, (const RawAddress&, int, const std::string&),
              (override));
  MOCK_METHOD(void, OnMediaStateChanged, (const RawAddress&, int, MediaState), (override));
  MOCK_METHOD(void, OnPlayingOrderChanged, (const RawAddress&, int, PlayingOrder), (override));
  MOCK_METHOD(void, OnTrackChanged, (const RawAddress&, int), (override));
  MOCK_METHOD(void, OnTrackTitleChanged, (const RawAddress&, int, const std::string&), (override));
  MOCK_METHOD(void, OnTrackDurationChanged, (const RawAddress&, int, int32_t), (override));
  MOCK_METHOD(void, OnTrackPositionChanged, (const RawAddress&, int, int32_t), (override));
  MOCK_METHOD(void, OnPlaybackSpeedChanged, (const RawAddress&, int, int8_t), (override));
  MOCK_METHOD(void, OnSeekingSpeedChanged, (const RawAddress&, int, int8_t), (override));
  MOCK_METHOD(void, OnMediaControlResult, (const RawAddress&, int, uint8_t, MediaControlResultCode),
              (override));
  MOCK_METHOD(void, OnOpcodesSupportedChanged, (const RawAddress&, int, uint32_t), (override));
  MOCK_METHOD(void, OnPlayingOrdersSupportedChanged, (const RawAddress&, int, uint16_t),
              (override));
  MOCK_METHOD(void, OnCurrentTrackSegmentsObjectIdChanged,
              (const RawAddress&, int, uint64_t), (override));
  MOCK_METHOD(void, OnCurrentTrackObjectIdChanged,
              (const RawAddress&, int, uint64_t), (override));
  MOCK_METHOD(void, OnNextTrackObjectIdChanged,
              (const RawAddress&, int, uint64_t), (override));
  MOCK_METHOD(void, OnParentGroupObjectIdChanged,
              (const RawAddress&, int, uint64_t), (override));
  MOCK_METHOD(void, OnCurrentGroupObjectIdChanged,
              (const RawAddress&, int, uint64_t), (override));
  MOCK_METHOD(void, OnMediaPlayerIconObjectIdChanged,
              (const RawAddress&, int, uint64_t), (override));
  MOCK_METHOD(void, OnObjectDiscoveryComplete,
              (const RawAddress&, int, OtsTransferStatus, const std::vector<uint8_t>&), (override));
  MOCK_METHOD(void, OnObjectReadResult,
              (const RawAddress&, int, OtsTransferStatus, uint64_t,
               const std::string&, const bluetooth::Uuid&, uint32_t, uint32_t,
               const std::vector<uint8_t>&),
              (override));
  // clang-format on
};

class McpClientTest : public ::testing::Test {
public:
  void SetUp() override {
    com_android_bluetooth_flags_reset_flags();
    set_com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer(true);
    set_com_android_bluetooth_flags_leaudio_peripheral_mcp_ccd_configuration(true);
    set_com_android_bluetooth_flags_leaudio_peripheral_otp_features(true);

    reset_mock_function_count_map();
    mock_callbacks_ = std::make_unique<NiceMock<MockMcpClientCallbacks>>();
    bluetooth::manager::SetMockBtmInterface(&btm_interface);
    gatt::SetMockBtaGattInterface(&gatt_client_interface_);
    gatt::SetMockBtaGattQueue(&gatt_queue_mock_);

    EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(_, _, _, _, _, _)).Times(AnyNumber());

    set_security_client_interface(mock_btm_security_);

    ON_CALL(gatt_client_interface_, GetOwningService(_, _))
            .WillByDefault(
                    Invoke([this](uint16_t /*conn_id*/, uint16_t handle) -> const gatt::Service* {
                      for (auto const& service : fake_services_) {
                        if (service.handle <= handle && service.end_handle >= handle) {
                          return &service;
                        }
                      }
                      return nullptr;
                    }));

    EXPECT_CALL(gatt_client_interface_, AppRegister(_, NotNull(), _))
            .WillOnce(Invoke([&](auto, auto cb, auto) {
              gatt_callback_ = cb;
              return kTestAppId;
            }));

    McpClient::Initialize(mock_callbacks_.get());

    mcp_client_ = McpClient::Get();
    ASSERT_NE(mcp_client_, nullptr);
  }

  void TearDown() override {
    McpClient::Cleanup();
    mcp_client_ = nullptr;
    reset_mock_btm_client_interface();
    gatt::SetMockBtaGattInterface(nullptr);
    gatt::SetMockBtaGattQueue(nullptr);
    bluetooth::manager::SetMockBtmInterface(nullptr);
    mock_callbacks_.reset();
  }

  void SimulateGattConnect(const RawAddress& address, uint16_t conn_id) {
    gatt_callback_->p_open_cb(conn_id, GATT_SUCCESS, kTestAppId, address, BT_TRANSPORT_LE);
  }

  void SimulateSearchCompleteAndDiscover(const RawAddress& address, uint16_t conn_id,
                                         bool expect_cccd_writes = true) {
    fake_services_ = BuildServices({});
    EXPECT_CALL(gatt_client_interface_, GetServices(conn_id)).WillOnce(Return(&fake_services_));

    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kMediaStateHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kMcpHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kTrackChangedHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kTrackTitleHandle));
    EXPECT_CALL(gatt_client_interface_,
                RegisterForNotifications(_, address, kMediaPlayerNameHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kTrackDurationHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kTrackPositionHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kPlayingOrderHandle));
    EXPECT_CALL(gatt_client_interface_,
                RegisterForNotifications(_, address, kOpcodesSupportedHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kPlaybackSpeedHandle));
    EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, address, kSeekingSpeedHandle));
    EXPECT_CALL(gatt_client_interface_,
                RegisterForNotifications(_, address, kCurrentTrackObjIdHandle));
    EXPECT_CALL(gatt_client_interface_,
                RegisterForNotifications(_, address, kNextTrackObjIdHandle));
    EXPECT_CALL(gatt_client_interface_,
                RegisterForNotifications(_, address, kParentGroupObjIdHandle));
    EXPECT_CALL(gatt_client_interface_,
                RegisterForNotifications(_, address, kCurrentGroupObjIdHandle));

    if (expect_cccd_writes) {
      // Verify CCCD descriptor configuration writes (all use Notifications as mandated by spec)
      std::vector<uint8_t> notification_value = {0x01, 0x00};
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kMediaStateHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_,
                  WriteDescriptor(conn_id, kMcpHandle + 1, notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kTrackChangedHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kTrackTitleHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kMediaPlayerNameHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kTrackDurationHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kTrackPositionHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kPlayingOrderHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kPlaybackSpeedHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kSeekingSpeedHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kCurrentTrackObjIdHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kNextTrackObjIdHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kParentGroupObjIdHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, kCurrentGroupObjIdHandle + 1,
                                                    notification_value, GATT_WRITE, _, _));
    } else {
      EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(conn_id, _, _, _, _, _)).Times(0);
    }

    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kMediaPlayerNameHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kMediaStateHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kOpcodesSupportedHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kTrackTitleHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kTrackDurationHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kTrackPositionHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kPlayingOrdersSupportedHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kPlayingOrderHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kPlaybackSpeedHandle, _, _));
    EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(conn_id, kSeekingSpeedHandle, _, _));
    EXPECT_CALL(*mock_callbacks_, OnDiscovered(address));

    gatt_callback_->p_search_cmpl_cb(conn_id, GATT_SUCCESS);
  }

  void AddCharacteristicToBuilder(gatt::DatabaseBuilder& builder, uint16_t handle, const Uuid& uuid,
                                  uint8_t properties, const std::set<uint16_t>& missing_handles) {
    if (missing_handles.find(handle) == missing_handles.end()) {
      builder.AddCharacteristic(handle, handle, uuid, properties);
      if (properties & (GATT_CHAR_PROP_BIT_NOTIFY | GATT_CHAR_PROP_BIT_INDICATE)) {
        builder.AddDescriptor(handle + 1, Uuid::From16Bit(0x2902));
      }
    }
  }

  std::list<gatt::Service> BuildServices(const std::set<uint16_t>& missing_handles,
                                         bool include_ots = false) {
    gatt::DatabaseBuilder builder;
    builder.AddService(kGmcsServiceStartHandle, kGmcsServiceEndHandle,
                       kGenericMediaControlServiceUuid, true);
    if (include_ots) {
      builder.AddIncludedService(kIncludedServiceHandle, otp::kObjectTransferServiceUuid,
                                 kOtsServiceStartHandle, kOtsServiceEndHandle);
      builder.AddCharacteristic(kOtsFeaturesHandle, kOtsFeaturesHandle, otp::kOtsFeatureUuid,
                                GATT_CHAR_PROP_BIT_READ);
      builder.AddCharacteristic(kOtsObjectNameHandle, kOtsObjectNameHandle, otp::kObjectNameUuid,
                                GATT_CHAR_PROP_BIT_READ);
      builder.AddCharacteristic(kOtsObjectTypeHandle, kOtsObjectTypeHandle, otp::kObjectTypeUuid,
                                GATT_CHAR_PROP_BIT_READ);
      builder.AddCharacteristic(kOtsObjectSizeHandle, kOtsObjectSizeHandle, otp::kObjectSizeUuid,
                                GATT_CHAR_PROP_BIT_READ);
      builder.AddCharacteristic(kOtsObjectIdHandle, kOtsObjectIdHandle, otp::kObjectIdUuid,
                                GATT_CHAR_PROP_BIT_READ);
      builder.AddCharacteristic(kOtsObjectPropertiesHandle, kOtsObjectPropertiesHandle,
                                otp::kObjectPropertiesUuid, GATT_CHAR_PROP_BIT_READ);
      builder.AddCharacteristic(kOtsOacpHandle, kOtsOacpHandle, otp::kObjectActionControlPointUuid,
                                GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_INDICATE);
      builder.AddCharacteristic(kOtsOlcpHandle, kOtsOlcpHandle, otp::kObjectListControlPointUuid,
                                GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_INDICATE);
      builder.AddCharacteristic(kOtsObjectChangedHandle, kOtsObjectChangedHandle,
                                otp::kObjectChangedUuid, GATT_CHAR_PROP_BIT_NOTIFY);
      builder.AddCharacteristic(kOtsFilterHandle, kOtsFilterHandle, otp::kObjectListFilterUuid,
                                GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_WRITE_NR);
    }
    AddCharacteristicToBuilder(builder, kMediaStateHandle, kMediaStateUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kMcpHandle, kMediaControlPointUuid,
                               GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kOpcodesSupportedHandle,
                               kMediaControlPointOpcodesSupportedUuid, GATT_CHAR_PROP_BIT_READ,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kTrackChangedHandle, kTrackChangedUuid,
                               GATT_CHAR_PROP_BIT_NOTIFY, missing_handles);
    AddCharacteristicToBuilder(builder, kTrackTitleHandle, kTrackTitleUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kPlayingOrdersSupportedHandle, kPlayingOrderSupportedUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kMediaPlayerNameHandle, kMediaPlayerNameUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kTrackDurationHandle, kTrackDurationUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(
            builder, kTrackPositionHandle, kTrackPositionUuid,
            GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY,
            missing_handles);
    AddCharacteristicToBuilder(builder, kContentControlIdHandle, kContentControlIdUuid,
                               GATT_CHAR_PROP_BIT_READ, missing_handles);
    AddCharacteristicToBuilder(
            builder, kPlayingOrderHandle, kPlayingOrderUuid,
            GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY,
            missing_handles);
    AddCharacteristicToBuilder(
            builder, kPlaybackSpeedHandle, kPlaybackSpeedUuid,
            GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY,
            missing_handles);
    AddCharacteristicToBuilder(builder, kSeekingSpeedHandle, kSeekingSpeedUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kSegmentObjIdHandle, kSegmentObjIdUuid,
                               GATT_CHAR_PROP_BIT_READ, missing_handles);
    AddCharacteristicToBuilder(builder, kCurrentTrackObjIdHandle, kCurrentTrackObjIdUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kNextTrackObjIdHandle, kNextTrackObjIdUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kParentGroupObjIdHandle, kParentGroupObjIdUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kCurrentGroupObjIdHandle, kCurrentGroupObjIdUuid,
                               GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY,
                               missing_handles);
    AddCharacteristicToBuilder(builder, kMediaPlayerIconObjIdHandle, kMediaPlayerIconObjIdUuid,
                               GATT_CHAR_PROP_BIT_READ, missing_handles);

    return builder.Build().Services();
  }

protected:
  const RawAddress kTestAddress = RawAddress("11:22:33:44:55:66");
  const AppId kTestAppId = 6;
  const uint16_t kTestConnId = 11;
  const uint16_t kGmcsServiceStartHandle = 0x0010;
  const uint16_t kIncludedServiceHandle = 0x0011;
  const uint16_t kMediaStateHandle = 0x0012;
  const uint16_t kMcpHandle = 0x0014;
  const uint16_t kOpcodesSupportedHandle = 0x0016;
  const uint16_t kTrackChangedHandle = 0x0018;
  const uint16_t kTrackTitleHandle = 0x001A;
  const uint16_t kPlayingOrdersSupportedHandle = 0x001C;
  const uint16_t kMediaPlayerNameHandle = 0x001E;
  const uint16_t kTrackDurationHandle = 0x0020;
  const uint16_t kTrackPositionHandle = 0x0022;
  const uint16_t kContentControlIdHandle = 0x0024;
  const uint16_t kPlayingOrderHandle = 0x0026;
  const uint16_t kPlaybackSpeedHandle = 0x0028;
  const uint16_t kSeekingSpeedHandle = 0x002A;
  const uint16_t kSegmentObjIdHandle = 0x002C;
  const uint16_t kCurrentTrackObjIdHandle = 0x002E;
  const uint16_t kNextTrackObjIdHandle = 0x0030;
  const uint16_t kParentGroupObjIdHandle = 0x0032;
  const uint16_t kCurrentGroupObjIdHandle = 0x0034;
  const uint16_t kMediaPlayerIconObjIdHandle = 0x0036;
  const uint16_t kGmcsServiceEndHandle = 0x0040;

  const uint16_t kOtsServiceStartHandle = 0x0050;
  const uint16_t kOtsFeaturesHandle = 0x0052;
  const uint16_t kOtsObjectIdHandle = 0x0054;
  const uint16_t kOtsOacpHandle = 0x0056;
  const uint16_t kOtsOlcpHandle = 0x0058;
  const uint16_t kOtsObjectChangedHandle = 0x005A;
  const uint16_t kOtsObjectNameHandle = 0x005C;
  const uint16_t kOtsObjectTypeHandle = 0x005E;
  const uint16_t kOtsObjectSizeHandle = 0x0060;
  const uint16_t kOtsObjectPropertiesHandle = 0x0062;
  const uint16_t kOtsFilterHandle = 0x0064;
  const uint16_t kOtsServiceEndHandle = 0x0080;

  std::list<gatt::Service> fake_services_;
  const tBTA_GATTC_CBACK* gatt_callback_ = nullptr;

  std::unique_ptr<MockMcpClientCallbacks> mock_callbacks_;
  McpClient* mcp_client_ = nullptr;
  NiceMock<gatt::MockBtaGattInterface> gatt_client_interface_;
  NiceMock<gatt::MockBtaGattQueue> gatt_queue_mock_;
  NiceMock<bluetooth::manager::MockBtmInterface> btm_interface;
  NiceMock<MockSecurityClientInterface> mock_btm_security_;
};

TEST_F(McpClientTest, initialize_and_cleanup) { ASSERT_NE(mcp_client_, nullptr); }

TEST_F(McpClientTest, connect_and_discover_flow) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);

  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);
}

TEST_F(McpClientTest, play_command) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> expected_value = {kMcpOpcodePlay};
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kMcpHandle, expected_value,
                                                    GATT_WRITE_NO_RSP, _, _));
  mcp_client_->Play(kTestAddress, 0);
}

TEST_F(McpClientTest, media_state_notification) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> media_state_value = {0x01};  // Playing
  EXPECT_CALL(*mock_callbacks_, OnMediaStateChanged(kTestAddress, 0, MediaState::PLAYING));

  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kMediaStateHandle, media_state_value.size(),
                             media_state_value.data(), true, 0, false);
}

TEST_F(McpClientTest, media_control_point_notification) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  uint8_t opcode = kMcpOpcodePlay;
  auto result_code = MediaControlResultCode::SUCCESS;
  std::vector<uint8_t> notification_value = {opcode, static_cast<uint8_t>(result_code)};

  EXPECT_CALL(*mock_callbacks_, OnMediaControlResult(kTestAddress, 0, opcode, result_code));
  EXPECT_CALL(gatt_client_interface_, SendIndConfirm(kTestConnId, _)).Times(0);

  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kMcpHandle, notification_value.size(),
                             notification_value.data(), true, 0, false);
}

TEST_F(McpClientTest, playing_order_command) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> expected_value = {static_cast<uint8_t>(PlayingOrder::SHUFFLE_ONCE)};
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kPlayingOrderHandle,
                                                    expected_value, GATT_WRITE_NO_RSP, _, _));
  mcp_client_->SetPlayingOrder(kTestAddress, 0, PlayingOrder::SHUFFLE_ONCE);
}

TEST_F(McpClientTest, playing_order_notification) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> value = {static_cast<uint8_t>(PlayingOrder::SHUFFLE_REPEAT)};
  EXPECT_CALL(*mock_callbacks_,
              OnPlayingOrderChanged(kTestAddress, 0, PlayingOrder::SHUFFLE_REPEAT));

  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kPlayingOrderHandle, value.size(),
                             value.data(), true, 0, false);
}

TEST_F(McpClientTest, validation_failed_missing_mandatory_characteristic) {
  std::vector<uint16_t> mandatory_handles = {kMediaStateHandle,      kTrackChangedHandle,
                                             kTrackTitleHandle,      kTrackDurationHandle,
                                             kTrackPositionHandle,   kContentControlIdHandle,
                                             kMediaPlayerNameHandle, kOpcodesSupportedHandle};

  for (uint16_t missing_handle : mandatory_handles) {
    EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
            .WillOnce(Return(true));
    mcp_client_->Connect(kTestAddress);
    SimulateGattConnect(kTestAddress, kTestConnId);

    fake_services_ = BuildServices({missing_handle});
    EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

    EXPECT_CALL(gatt_client_interface_, Close(kTestConnId));
    EXPECT_CALL(*mock_callbacks_, OnDiscovered(_)).Times(0);

    gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

    gatt_callback_->p_close_cb(kTestConnId, GATT_SUCCESS, kTestAppId, kTestAddress, BT_TRANSPORT_LE,
                               GATT_CONN_TERMINATE_LOCAL_HOST);

    Mock::VerifyAndClearExpectations(&btm_interface);
    Mock::VerifyAndClearExpectations(&gatt_client_interface_);
    Mock::VerifyAndClearExpectations(mock_callbacks_.get());
  }
}

TEST_F(McpClientTest, optional_characteristics_missing_success) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);

  fake_services_ = BuildServices(
          {kMcpHandle, kOpcodesSupportedHandle, kPlaybackSpeedHandle, kSeekingSpeedHandle});
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kMediaStateHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackChangedHandle));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kTrackTitleHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kMediaPlayerNameHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackDurationHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackPositionHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kPlayingOrderHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kCurrentTrackObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kNextTrackObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kParentGroupObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kCurrentGroupObjIdHandle));

  // Verify CCCD writes for present characteristics
  std::vector<uint8_t> notification_value = {0x01, 0x00};
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kMediaStateHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackChangedHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackTitleHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kMediaPlayerNameHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackDurationHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackPositionHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kPlayingOrderHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kCurrentTrackObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kNextTrackObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kParentGroupObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kCurrentGroupObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));

  // Verify that writes to missing optional and non-notifying characteristics are never attempted
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kMcpHandle + 1, _, _, _, _)).Times(0);
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kPlaybackSpeedHandle + 1, _, _, _, _))
          .Times(0);
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kSeekingSpeedHandle + 1, _, _, _, _))
          .Times(0);
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kOpcodesSupportedHandle + 1, _, _, _, _))
          .Times(0);

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaPlayerNameHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaStateHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackTitleHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackDurationHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackPositionHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              ReadCharacteristic(kTestConnId, kPlayingOrdersSupportedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kPlayingOrderHandle, _, _));

  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);
}

TEST_F(McpClientTest, discovery_failed_gmcs_not_found) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Simulate Search Complete with ONLY MCS (no GMCS)

  // Mock GetServices to return only MCS
  std::list<gatt::Service> mcs_only_services;
  gatt::Service mcs_service;
  mcs_service.uuid = kMediaControlServiceUuid;
  mcs_service.handle = 0x0010;
  mcs_service.end_handle = 0x0020;
  mcs_only_services.push_back(mcs_service);

  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId))
          .WillOnce(Return(&mcs_only_services));

  // Expect the connection to be closed immediately
  EXPECT_CALL(gatt_client_interface_, Close(kTestConnId));

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  // Simulate the Close callback to clean up the device state
  gatt_callback_->p_close_cb(kTestConnId, GATT_SUCCESS, kTestAppId, kTestAddress, BT_TRANSPORT_LE,
                             GATT_CONN_TERMINATE_LOCAL_HOST);
}

TEST_F(McpClientTest, multiple_services_discovery_and_operation) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Service 1 (GMCS)
  fake_services_ = BuildServices({});

  // Service 2 (MCS)
  gatt::DatabaseBuilder builder2;
  builder2.AddService(0x0050, 0x0080, kMediaControlServiceUuid, true);
  uint16_t offset = 0x0040;
  AddCharacteristicToBuilder(builder2, kMediaStateHandle + offset, kMediaStateUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder2, kMcpHandle + offset, kMediaControlPointUuid,
                             GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_INDICATE, {});
  AddCharacteristicToBuilder(builder2, kOpcodesSupportedHandle + offset,
                             kMediaControlPointOpcodesSupportedUuid, GATT_CHAR_PROP_BIT_READ, {});
  AddCharacteristicToBuilder(builder2, kTrackChangedHandle + offset, kTrackChangedUuid,
                             GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder2, kTrackTitleHandle + offset, kTrackTitleUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder2, kPlayingOrdersSupportedHandle + offset,
                             kPlayingOrderSupportedUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder2, kPlayingOrderHandle + offset, kPlayingOrderUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder2, kMediaPlayerNameHandle + offset, kMediaPlayerNameUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder2, kTrackDurationHandle + offset, kTrackDurationUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder2, kTrackPositionHandle + offset, kTrackPositionUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder2, kContentControlIdHandle + offset, kContentControlIdUuid,
                             GATT_CHAR_PROP_BIT_READ, {});

  auto services2 = builder2.Build().Services();
  fake_services_.splice(fake_services_.end(), services2);

  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, _))
          .Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  // Test Operations
  std::vector<uint8_t> expected_value = {kMcpOpcodePlay};

  // Play on Service 0 (GMCS)
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kMcpHandle, expected_value,
                                                    GATT_WRITE_NO_RSP, _, _));
  mcp_client_->Play(kTestAddress, 0);

  // Play on Service 1 (MCS)
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kMcpHandle + offset,
                                                    expected_value, GATT_WRITE_NO_RSP, _, _));
  mcp_client_->Play(kTestAddress, 1);

  // Test Notifications
  // Notification on Service 0
  std::vector<uint8_t> media_state_value = {0x01};  // Playing
  EXPECT_CALL(*mock_callbacks_, OnMediaStateChanged(kTestAddress, 0, MediaState::PLAYING));

  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kMediaStateHandle, media_state_value.size(),
                             media_state_value.data(), true, 0, false);

  // Notification on Service 1
  EXPECT_CALL(*mock_callbacks_,
              OnMediaStateChanged(kTestAddress, 1, MediaState::PAUSED));  // Paused

  uint8_t paused_value[] = {0x02};
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kMediaStateHandle + offset, 1, paused_value,
                             true, 0, false);
}

TEST_F(McpClientTest, playback_speed_command) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> expected_value = {10};
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kPlaybackSpeedHandle,
                                                    expected_value, GATT_WRITE_NO_RSP, _, _));
  mcp_client_->SetPlaybackSpeed(kTestAddress, 0, 10);
}

TEST_F(McpClientTest, playback_speed_notification) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> value = {20};
  EXPECT_CALL(*mock_callbacks_, OnPlaybackSpeedChanged(kTestAddress, 0, 20));

  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kPlaybackSpeedHandle, value.size(),
                             value.data(), true, 0, false);
}

TEST_F(McpClientTest, seeking_speed_notification) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  std::vector<uint8_t> value = {5};
  EXPECT_CALL(*mock_callbacks_, OnSeekingSpeedChanged(kTestAddress, 0, 5));

  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kSeekingSpeedHandle, value.size(),
                             value.data(), true, 0, false);
}

TEST_F(McpClientTest, connect_cached_services_before_encryption) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(false));
  EXPECT_CALL(mock_btm_security_, BTM_SetEncryption(kTestAddress, BT_TRANSPORT_LE, _, _, _))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  SimulateGattConnect(kTestAddress, kTestConnId);

  fake_services_ = BuildServices({});
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, _, _)).Times(0);
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(_, _, _, _)).Times(0);

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  Mock::VerifyAndClearExpectations(&gatt_client_interface_);
  Mock::VerifyAndClearExpectations(&gatt_queue_mock_);

  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));

  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kMediaStateHandle));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kMcpHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackChangedHandle));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kTrackTitleHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kMediaPlayerNameHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackDurationHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackPositionHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kPlayingOrderHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kOpcodesSupportedHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kPlaybackSpeedHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kSeekingSpeedHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kCurrentTrackObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kNextTrackObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kParentGroupObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kCurrentGroupObjIdHandle));

  // Verify CCCD descriptor configuration writes occur strictly post-encryption
  std::vector<uint8_t> notification_value = {0x01, 0x00};
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kMediaStateHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kMcpHandle + 1, notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackChangedHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackTitleHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kMediaPlayerNameHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackDurationHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kTrackPositionHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kPlayingOrderHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kPlaybackSpeedHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kSeekingSpeedHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kCurrentTrackObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kNextTrackObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kParentGroupObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(kTestConnId, kCurrentGroupObjIdHandle + 1,
                                                notification_value, GATT_WRITE, _, _));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaPlayerNameHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaStateHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOpcodesSupportedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackTitleHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackDurationHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackPositionHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              ReadCharacteristic(kTestConnId, kPlayingOrdersSupportedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kPlayingOrderHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kPlaybackSpeedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kSeekingSpeedHandle, _, _));

  gatt_callback_->p_enc_cmpl_cb(kTestAppId, kTestAddress);

  // Verify dynamic expected writes occurred post-encryption successfully
  Mock::VerifyAndClearExpectations(&gatt_client_interface_);
  Mock::VerifyAndClearExpectations(&gatt_queue_mock_);

  // Restore wildcards to cleanly absorb teardown writes, reads, and local BTA deregistrations
  EXPECT_CALL(gatt_queue_mock_, WriteDescriptor(_, _, _, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(_, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, _, _)).Times(AnyNumber());
  EXPECT_CALL(gatt_client_interface_, DeregisterForNotifications(_, _, _)).Times(AnyNumber());
}

TEST_F(McpClientTest, add_from_storage) {
  EXPECT_CALL(gatt_client_interface_, Open(kTestAppId, kTestAddress, BTM_BLE_OPPORTUNISTIC));
  McpClient::AddFromStorage(kTestAddress);
}

TEST_F(McpClientTest, reconnect_after_disconnect) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));

  // Initial connect
  EXPECT_CALL(gatt_client_interface_, Open(kTestAppId, kTestAddress, BTM_BLE_OPPORTUNISTIC));
  mcp_client_->Connect(kTestAddress);

  // Connected
  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  // Disconnect
  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::DISCONNECTED));
  // Expect re-connect (opportunistic)
  EXPECT_CALL(gatt_client_interface_, Open(kTestAppId, kTestAddress, BTM_BLE_OPPORTUNISTIC));

  gatt_callback_->p_close_cb(kTestConnId, GATT_SUCCESS, kTestAppId, kTestAddress, BT_TRANSPORT_LE,
                             GATT_CONN_TERMINATE_PEER_USER);
}

TEST_F(McpClientTest, reconnect_after_connection_failure) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));

  // Initial connect
  EXPECT_CALL(gatt_client_interface_, Open(kTestAppId, kTestAddress, BTM_BLE_OPPORTUNISTIC));
  mcp_client_->Connect(kTestAddress);

  // Connect failure
  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::DISCONNECTED));
  // Expect re-connect (opportunistic)
  EXPECT_CALL(gatt_client_interface_, Open(kTestAppId, kTestAddress, BTM_BLE_OPPORTUNISTIC));

  gatt_callback_->p_open_cb(kTestConnId, GATT_ERROR, kTestAppId, kTestAddress, BT_TRANSPORT_LE);
}

TEST_F(McpClientTest, mcp_client_cccd_write_callback) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Setup services
  fake_services_ = BuildServices({});
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  // Capture the CCCD callback of media state handle CCCD write
  GATT_WRITE_OP_CB cccd_cb = nullptr;
  void* cccd_data = nullptr;

  EXPECT_CALL(gatt_queue_mock_,
              WriteDescriptor(kTestConnId, kMediaStateHandle + 1, _, GATT_WRITE, _, _))
          .WillOnce(Invoke([&](auto, auto, auto, auto, auto a5, auto a6) {
            cccd_cb = a5;
            cccd_data = a6;
          }))
          .RetiresOnSaturation();

  // Allow all other expected GATT stack calls to go through cleanly
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, _))
          .Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  // Trigger search complete to execute discover and registrations flow
  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  ASSERT_NE(cccd_cb, nullptr);

  // Trigger the static CCCD callback with SUCCESS
  cccd_cb(kTestConnId, GATT_SUCCESS, kMediaStateHandle + 1, 0, nullptr, cccd_data);

  // Trigger the static CCCD callback with ERROR
  cccd_cb(kTestConnId, GATT_ERROR, kMediaStateHandle + 1, 0, nullptr, cccd_data);
}

TEST_F(McpClientTest, notification_maybe_truncated_triggers_read_characteristic) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  GATT_READ_OP_CB read_cb = nullptr;
  void* read_data = nullptr;

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaPlayerNameHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            read_cb = a3;
            read_data = a4;
          }));

  EXPECT_CALL(*mock_callbacks_, OnMediaPlayerNameChanged(_, _, _)).Times(0);

  std::vector<uint8_t> truncated_name = {'T', 'r', 'u', 'n', 'c'};
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kMediaPlayerNameHandle,
                             truncated_name.size(), truncated_name.data(), true, 0,
                             true /* maybe_truncated */);

  ASSERT_TRUE(read_cb != nullptr);
  std::string complete_name_str = "Truncated Player Name Complete";
  std::vector<uint8_t> complete_name(complete_name_str.begin(), complete_name_str.end());

  EXPECT_CALL(*mock_callbacks_, OnMediaPlayerNameChanged(kTestAddress, 0, complete_name_str));

  read_cb(kTestConnId, GATT_SUCCESS, kMediaPlayerNameHandle, complete_name.size(),
          complete_name.data(), read_data);
}

TEST_F(McpClientTest, ots_integration_test) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Build service list with included OTS
  fake_services_ = BuildServices({}, true);
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  // Expect notification registrations for both MCS and OTS characteristics
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kMediaStateHandle));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kMcpHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackChangedHandle));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kTrackTitleHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kMediaPlayerNameHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackDurationHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kTrackPositionHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kPlayingOrderHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kOpcodesSupportedHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kPlaybackSpeedHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kSeekingSpeedHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kCurrentTrackObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kNextTrackObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kParentGroupObjIdHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kCurrentGroupObjIdHandle));

  // OTS notifications
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kOtsOacpHandle));
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, kOtsOlcpHandle));
  EXPECT_CALL(gatt_client_interface_,
              RegisterForNotifications(_, kTestAddress, kOtsObjectChangedHandle));

  // Expect reads on MCS initial characteristics
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaPlayerNameHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaStateHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOpcodesSupportedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackTitleHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackDurationHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kTrackPositionHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_,
              ReadCharacteristic(kTestConnId, kPlayingOrdersSupportedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kPlayingOrderHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kPlaybackSpeedHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kSeekingSpeedHandle, _, _));

  // Expect reads on OTS initial characteristics (Features)
  GATT_READ_OP_CB features_read_cb = nullptr;
  void* features_read_data = nullptr;
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsFeaturesHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            features_read_cb = a3;
            features_read_data = a4;
          }));

  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  // Trigger discovery search complete
  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  // Now verify callback routing:
  // Trigger read callback on OTS features handle and verify it routes without crash
  ASSERT_TRUE(features_read_cb != nullptr);
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaPlayerIconObjIdHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kSegmentObjIdHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kCurrentTrackObjIdHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kNextTrackObjIdHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kParentGroupObjIdHandle, _, _));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kCurrentGroupObjIdHandle, _, _));

  uint8_t features_val[] = {0x1F, 0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00};
  features_read_cb(kTestConnId, GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                   features_val, features_read_data);

  // Trigger an indication on OTS OACP handle
  uint8_t indication_val[] = {0x60, 0x01, 0x01};  // Response code, read opcode, success result
  EXPECT_CALL(gatt_client_interface_, SendIndConfirm(kTestConnId, _));
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kOtsOacpHandle, sizeof(indication_val),
                             indication_val, false, 0, false);
}

TEST_F(McpClientTest, object_id_notifications) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  SimulateSearchCompleteAndDiscover(kTestAddress, kTestConnId);

  // Object ID is 48-bit (6 bytes). Let's use 0x123456789abc
  uint64_t expected_obj_id = 0x123456789abcULL;
  std::vector<uint8_t> value = {0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12};  // Little endian 48-bit

  EXPECT_CALL(*mock_callbacks_, OnCurrentTrackObjectIdChanged(kTestAddress, 0, expected_obj_id));
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kCurrentTrackObjIdHandle, value.size(),
                             value.data(), true, 0, false);

  EXPECT_CALL(*mock_callbacks_, OnNextTrackObjectIdChanged(kTestAddress, 0, expected_obj_id));
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kNextTrackObjIdHandle, value.size(),
                             value.data(), true, 0, false);

  EXPECT_CALL(*mock_callbacks_, OnParentGroupObjectIdChanged(kTestAddress, 0, expected_obj_id));
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kParentGroupObjIdHandle, value.size(),
                             value.data(), true, 0, false);

  EXPECT_CALL(*mock_callbacks_, OnCurrentGroupObjectIdChanged(kTestAddress, 0, expected_obj_id));
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kCurrentGroupObjIdHandle, value.size(),
                             value.data(), true, 0, false);

  // Invalid notification length (less than 6 bytes) should be ignored
  std::vector<uint8_t> invalid_value = {0xbc, 0x9a, 0x78, 0x56, 0x34};
  EXPECT_CALL(*mock_callbacks_, OnCurrentTrackObjectIdChanged(_, _, _)).Times(0);
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kCurrentTrackObjIdHandle,
                             invalid_value.size(), invalid_value.data(), true, 0, false);
}

TEST_F(McpClientTest, object_id_characteristic_reads) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);

  // We want to capture the read callbacks for the object ID characteristics during discovery
  GATT_READ_OP_CB current_track_read_cb = nullptr;
  void* current_track_read_data = nullptr;
  GATT_READ_OP_CB next_track_read_cb = nullptr;
  void* next_track_read_data = nullptr;
  GATT_READ_OP_CB parent_group_read_cb = nullptr;
  void* parent_group_read_data = nullptr;
  GATT_READ_OP_CB current_group_read_cb = nullptr;
  void* current_group_read_data = nullptr;
  GATT_READ_OP_CB segment_read_cb = nullptr;
  void* segment_read_data = nullptr;

  // Mock all other expected reads to avoid expectations warning/errors
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kCurrentTrackObjIdHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            current_track_read_cb = a3;
            current_track_read_data = a4;
          }));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kNextTrackObjIdHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            next_track_read_cb = a3;
            next_track_read_data = a4;
          }));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kParentGroupObjIdHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            parent_group_read_cb = a3;
            parent_group_read_data = a4;
          }));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kCurrentGroupObjIdHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            current_group_read_cb = a3;
            current_group_read_data = a4;
          }));
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kSegmentObjIdHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            segment_read_cb = a3;
            segment_read_data = a4;
          }));

  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, _, _)).Times(AnyNumber());

  GATT_READ_OP_CB features_read_cb = nullptr;
  void* features_read_data = nullptr;
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsFeaturesHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            features_read_cb = a3;
            features_read_data = a4;
          }));

  fake_services_ = BuildServices({}, true);
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  ASSERT_NE(features_read_cb, nullptr);
  uint8_t features_val[] = {0x1F, 0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00};
  features_read_cb(kTestConnId, GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                   features_val, features_read_data);

  // Trigger read callbacks and verify the routed events
  uint64_t expected_obj_id = 0xabcdef123456ULL;
  std::vector<uint8_t> value = {0x56, 0x34, 0x12, 0xef, 0xcd, 0xab};  // Little endian

  ASSERT_NE(current_track_read_cb, nullptr);
  EXPECT_CALL(*mock_callbacks_, OnCurrentTrackObjectIdChanged(kTestAddress, 0, expected_obj_id));
  current_track_read_cb(kTestConnId, GATT_SUCCESS, kCurrentTrackObjIdHandle, value.size(),
                        value.data(), current_track_read_data);

  ASSERT_NE(next_track_read_cb, nullptr);
  EXPECT_CALL(*mock_callbacks_, OnNextTrackObjectIdChanged(kTestAddress, 0, expected_obj_id));
  next_track_read_cb(kTestConnId, GATT_SUCCESS, kNextTrackObjIdHandle, value.size(), value.data(),
                     next_track_read_data);

  ASSERT_NE(parent_group_read_cb, nullptr);
  EXPECT_CALL(*mock_callbacks_, OnParentGroupObjectIdChanged(kTestAddress, 0, expected_obj_id));
  parent_group_read_cb(kTestConnId, GATT_SUCCESS, kParentGroupObjIdHandle, value.size(),
                       value.data(), parent_group_read_data);

  ASSERT_NE(current_group_read_cb, nullptr);
  EXPECT_CALL(*mock_callbacks_, OnCurrentGroupObjectIdChanged(kTestAddress, 0, expected_obj_id));
  current_group_read_cb(kTestConnId, GATT_SUCCESS, kCurrentGroupObjIdHandle, value.size(),
                        value.data(), current_group_read_data);

  ASSERT_NE(segment_read_cb, nullptr);
  EXPECT_CALL(*mock_callbacks_,
              OnCurrentTrackSegmentsObjectIdChanged(kTestAddress, 0, expected_obj_id));
  segment_read_cb(kTestConnId, GATT_SUCCESS, kSegmentObjIdHandle, value.size(), value.data(),
                  segment_read_data);
}

TEST_F(McpClientTest, media_player_icon_object_id) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  mcp_client_->Connect(kTestAddress);
  SimulateGattConnect(kTestAddress, kTestConnId);
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, _, _)).Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());

  GATT_READ_OP_CB features_read_cb = nullptr;
  void* features_read_data = nullptr;
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsFeaturesHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            features_read_cb = a3;
            features_read_data = a4;
          }));

  GATT_READ_OP_CB icon_read_cb = nullptr;
  void* icon_read_data = nullptr;
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kMediaPlayerIconObjIdHandle, _, _))
          .WillRepeatedly(Invoke([&](auto, auto, auto a3, auto a4) {
            icon_read_cb = a3;
            icon_read_data = a4;
          }));

  fake_services_ = BuildServices({}, true);
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  ASSERT_NE(features_read_cb, nullptr);
  uint8_t features_val[] = {0x1F, 0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00};
  features_read_cb(kTestConnId, GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                   features_val, features_read_data);

  // 1. Verify that when a MediaPlayerName notification occurs, we trigger a read on
  // media_player_icon_obj_id_handle
  EXPECT_CALL(*mock_callbacks_, OnMediaPlayerNameChanged(kTestAddress, 0, "Test Player"));

  std::string name_str = "Test Player";
  std::vector<uint8_t> name_val(name_str.begin(), name_str.end());
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kMediaPlayerNameHandle, name_val.size(),
                             name_val.data(), true, 0, false);

  // Verify that the read callback was successfully captured
  ASSERT_NE(icon_read_cb, nullptr);

  // 2. Verify that when the Icon Object ID read completes, the OnMediaPlayerIconObjectIdChanged
  // callback is invoked
  uint64_t expected_obj_id = 0x112233445566ULL;
  std::vector<uint8_t> obj_id_val = {0x66, 0x55, 0x44, 0x33, 0x22, 0x11};  // Little endian 48-bit

  EXPECT_CALL(*mock_callbacks_, OnMediaPlayerIconObjectIdChanged(kTestAddress, 0, expected_obj_id));
  icon_read_cb(kTestConnId, GATT_SUCCESS, kMediaPlayerIconObjIdHandle, obj_id_val.size(),
               obj_id_val.data(), icon_read_data);

  // 3. Verify that an invalid Object ID length (less than 6 bytes) is ignored and doesn't invoke
  // the callback
  EXPECT_CALL(*mock_callbacks_, OnMediaPlayerIconObjectIdChanged(_, _, _)).Times(0);
  std::vector<uint8_t> invalid_obj_id_val = {0x66, 0x55, 0x44, 0x33, 0x22};
  icon_read_cb(kTestConnId, GATT_SUCCESS, kMediaPlayerIconObjIdHandle, invalid_obj_id_val.size(),
               invalid_obj_id_val.data(), icon_read_data);
}

TEST_F(McpClientTest, read_object_size_limit_validation) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Build service list with included OTS
  fake_services_ = BuildServices({}, true);
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  // Allow other initialization calls
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, _))
          .Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  // Expect reads on OTS initial features
  GATT_READ_OP_CB features_read_cb = nullptr;
  void* features_read_data = nullptr;
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsFeaturesHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            features_read_cb = a3;
            features_read_data = a4;
          }));

  // Trigger discovery search complete
  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  // Trigger read callback on OTS features handle so features_loaded_ becomes true
  ASSERT_TRUE(features_read_cb != nullptr);
  uint8_t features_val[] = {0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
  features_read_cb(kTestConnId, GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                   features_val, features_read_data);

  // Trigger public ReadObject call
  uint64_t object_id = 0x123456789abcULL;
  mcp_client_->ReadObject(kTestAddress, 0, object_id);

  // Simulate OLCP Goto indication success
  uint8_t goto_success_ind[] = {otp::kOlcpOpcodeResponseCode, otp::kOlcpOpcodeGoto,
                                static_cast<uint8_t>(otp::OlcpResultCode::SUCCESS)};

  // Expect reads for characteristics: name, type, size, id, properties
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectNameHandle, _, _))
          .WillOnce(Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb,
                              void* cb_data) {
            std::string name = "LargeIcon";
            cb(conn_id, GATT_SUCCESS, handle, name.length(), (uint8_t*)name.data(), cb_data);
          }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectTypeHandle, _, _))
          .WillOnce(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t type16_val[] = {0x00, 0x2A};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(type16_val), type16_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectSizeHandle, _, _))
          .WillOnce(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    // Size: current_size = 15 MB (0x00F00000), allocated_size = 15 MB (0x00F00000)
                    uint8_t size_val[] = {0x00, 0x00, 0xF0, 0x00, 0x00, 0x00, 0xF0, 0x00};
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
            uint8_t properties_val[] = {0x04, 0x00, 0x00, 0x00};  // read support
            cb(conn_id, GATT_SUCCESS, handle, sizeof(properties_val), properties_val, cb_data);
          }));

  // Expect OnObjectReadResult to be called with READ_FAILED due to exceeding size limit!
  EXPECT_CALL(*mock_callbacks_, OnObjectReadResult(kTestAddress, 0, OtsTransferStatus::READ_FAILED,
                                                   object_id, "LargeIcon", _, 0x00F00000u, _, _));

  // Trigger selection complete
  gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kOtsOlcpHandle, sizeof(goto_success_ind),
                             goto_success_ind, false, 0, false);
}

TEST_F(McpClientTest, discover_objects_limit_validation) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Build service list with included OTS
  fake_services_ = BuildServices({}, true);
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  // Allow other initialization calls
  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, _))
          .Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  // Expect reads on OTS initial features
  GATT_READ_OP_CB features_read_cb = nullptr;
  void* features_read_data = nullptr;
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsFeaturesHandle, _, _))
          .WillOnce(Invoke([&](auto, auto, auto a3, auto a4) {
            features_read_cb = a3;
            features_read_data = a4;
          }));

  // Trigger discovery search complete
  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);

  // Trigger read callback on OTS features handle so features_loaded_ becomes true
  ASSERT_TRUE(features_read_cb != nullptr);
  uint8_t features_val[] = {0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
  features_read_cb(kTestConnId, GATT_SUCCESS, kOtsFeaturesHandle, sizeof(features_val),
                   features_val, features_read_data);

  // Mock metadata reads to return success immediately
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectNameHandle, _, _))
          .WillRepeatedly(Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb,
                                    void* cb_data) {
            std::string name = "Obj";
            cb(conn_id, GATT_SUCCESS, handle, name.length(), (uint8_t*)name.data(), cb_data);
          }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectTypeHandle, _, _))
          .WillRepeatedly(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t type16_val[] = {0x00, 0x2A};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(type16_val), type16_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectSizeHandle, _, _))
          .WillRepeatedly(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t size_val[] = {0x64, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(size_val), size_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectIdHandle, _, _))
          .WillRepeatedly(
                  Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb, void* cb_data) {
                    uint8_t id_val[] = {0x01, 0x00, 0x00, 0x00, 0x00, 0x00};
                    cb(conn_id, GATT_SUCCESS, handle, sizeof(id_val), id_val, cb_data);
                  }));

  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsObjectPropertiesHandle, _, _))
          .WillRepeatedly(Invoke([](uint16_t conn_id, uint16_t handle, GATT_READ_OP_CB cb,
                                    void* cb_data) {
            uint8_t properties_val[] = {0x04, 0x00, 0x00, 0x00};
            cb(conn_id, GATT_SUCCESS, handle, sizeof(properties_val), properties_val, cb_data);
          }));

  // Capture OLCP next writes and confirm them
  int object_count = 0;
  EXPECT_CALL(gatt_queue_mock_,
              WriteCharacteristic(kTestConnId, kOtsOlcpHandle, _, GATT_WRITE, _, _))
          .WillRepeatedly(Invoke([&object_count](uint16_t conn_id, uint16_t handle,
                                                 std::vector<uint8_t> value, tGATT_WRITE_TYPE,
                                                 GATT_WRITE_OP_CB cb, void* cb_data) {
            if (cb) {
              cb(conn_id, GATT_SUCCESS, handle, value.size(), value.data(), cb_data);
            }
            object_count++;
          }));

  // Expect OnObjectDiscoveryComplete to be called with READ_FAILED when limit is exceeded
  EXPECT_CALL(*mock_callbacks_,
              OnObjectDiscoveryComplete(kTestAddress, 0, OtsTransferStatus::READ_FAILED, _));

  // Start Discovery (first OLCP write: First opcode)
  EXPECT_CALL(gatt_queue_mock_, WriteCharacteristic(kTestConnId, kOtsFilterHandle, _, _, _, _))
          .Times(AnyNumber());

  mcp_client_->DiscoverAllObjectsMetadata(kTestAddress, 0);

  // Trigger OLCP notifications sequentially in a loop to avoid stack recursion
  for (int i = 0; i <= 1000; ++i) {
    uint8_t op_code = (i == 0) ? otp::kOlcpOpcodeFirst : otp::kOlcpOpcodeNext;
    uint8_t success_ind[] = {otp::kOlcpOpcodeResponseCode, op_code,
                             static_cast<uint8_t>(otp::OlcpResultCode::SUCCESS)};
    gatt_callback_->p_notif_cb(kTestConnId, kTestAddress, kOtsOlcpHandle, sizeof(success_ind),
                               success_ind, false, 0, false);
  }

  // Verify that we stopped loop exactly when limit (1000) was reached
  EXPECT_EQ(object_count, 1001);
}

TEST_F(McpClientTest, ots_shared_client_test) {
  EXPECT_CALL(mock_btm_security_, BTM_IsBonded(kTestAddress, BT_TRANSPORT_LE))
          .WillOnce(Return(true));
  mcp_client_->Connect(kTestAddress);

  EXPECT_CALL(*mock_callbacks_, OnConnectionState(kTestAddress, ConnectionState::CONNECTED));
  EXPECT_CALL(mock_btm_security_, BTM_IsEncrypted(kTestAddress, BT_TRANSPORT_LE))
          .WillRepeatedly(Return(true));
  EXPECT_CALL(gatt_client_interface_, ServiceSearchRequest(kTestConnId));
  SimulateGattConnect(kTestAddress, kTestConnId);

  // Build database with GMCS (Service 0) and MCS (Service 1) both including the same OTS service
  gatt::DatabaseBuilder builder;
  builder.AddService(kGmcsServiceStartHandle, kGmcsServiceEndHandle,
                     kGenericMediaControlServiceUuid, true);
  builder.AddIncludedService(kIncludedServiceHandle, otp::kObjectTransferServiceUuid,
                             kOtsServiceStartHandle, kOtsServiceEndHandle);
  AddCharacteristicToBuilder(builder, kMediaPlayerNameHandle, kMediaPlayerNameUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kMediaStateHandle, kMediaStateUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kMcpHandle, kMediaControlPointUuid,
                             GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kOpcodesSupportedHandle,
                             kMediaControlPointOpcodesSupportedUuid, GATT_CHAR_PROP_BIT_READ, {});
  AddCharacteristicToBuilder(builder, kTrackChangedHandle, kTrackChangedUuid,
                             GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kTrackTitleHandle, kTrackTitleUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kTrackDurationHandle, kTrackDurationUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder, kTrackPositionHandle, kTrackPositionUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kContentControlIdHandle, kContentControlIdUuid,
                             GATT_CHAR_PROP_BIT_READ, {});
  AddCharacteristicToBuilder(builder, kPlayingOrdersSupportedHandle, kPlayingOrderSupportedUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder, kPlayingOrderHandle, kPlayingOrderUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder, kPlaybackSpeedHandle, kPlaybackSpeedUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, kSeekingSpeedHandle, kSeekingSpeedUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});

  // Add MCS service (Service 1) with start handle 0x0100 to 0x0160
  builder.AddService(0x0100, 0x0160, kMediaControlServiceUuid, true);
  builder.AddIncludedService(kIncludedServiceHandle, otp::kObjectTransferServiceUuid,
                             kOtsServiceStartHandle, kOtsServiceEndHandle);
  AddCharacteristicToBuilder(builder, 0x0105, kMediaPlayerNameUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x0108, kMediaStateUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x010A, kMediaControlPointUuid,
                             GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x010D, kMediaControlPointOpcodesSupportedUuid,
                             GATT_CHAR_PROP_BIT_READ, {});
  AddCharacteristicToBuilder(builder, 0x010E, kTrackChangedUuid, GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x0111, kTrackTitleUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x0114, kTrackDurationUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder, 0x0117, kTrackPositionUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x011A, kContentControlIdUuid, GATT_CHAR_PROP_BIT_READ, {});
  AddCharacteristicToBuilder(builder, 0x011D, kPlayingOrderSupportedUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder, 0x0120, kPlayingOrderUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(
          builder, 0x0123, kPlaybackSpeedUuid,
          GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_NOTIFY, {});
  AddCharacteristicToBuilder(builder, 0x0126, kSeekingSpeedUuid,
                             GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY, {});

  // Add the shared OTS service at kOtsServiceStartHandle
  builder.AddService(kOtsServiceStartHandle, kOtsServiceEndHandle, otp::kObjectTransferServiceUuid,
                     false);
  builder.AddCharacteristic(kOtsFeaturesHandle, kOtsFeaturesHandle, otp::kOtsFeatureUuid,
                            GATT_CHAR_PROP_BIT_READ);
  builder.AddCharacteristic(kOtsOacpHandle, kOtsOacpHandle, otp::kObjectActionControlPointUuid,
                            GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_INDICATE);
  builder.AddCharacteristic(kOtsOlcpHandle, kOtsOlcpHandle, otp::kObjectListControlPointUuid,
                            GATT_CHAR_PROP_BIT_WRITE | GATT_CHAR_PROP_BIT_INDICATE);
  builder.AddCharacteristic(kOtsObjectChangedHandle, kOtsObjectChangedHandle,
                            otp::kObjectChangedUuid, GATT_CHAR_PROP_BIT_NOTIFY);

  fake_services_ = builder.Build().Services();
  EXPECT_CALL(gatt_client_interface_, GetServices(kTestConnId)).WillOnce(Return(&fake_services_));

  EXPECT_CALL(gatt_client_interface_, RegisterForNotifications(_, kTestAddress, _))
          .Times(AnyNumber());
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, _, _, _)).Times(AnyNumber());
  EXPECT_CALL(*mock_callbacks_, OnDiscovered(kTestAddress));

  // Verify that kOtsFeaturesHandle is read EXACTLY ONCE (not twice, proving OtpClient is shared and
  // deduplicated!)
  EXPECT_CALL(gatt_queue_mock_, ReadCharacteristic(kTestConnId, kOtsFeaturesHandle, _, _)).Times(1);

  gatt_callback_->p_search_cmpl_cb(kTestConnId, GATT_SUCCESS);
}
