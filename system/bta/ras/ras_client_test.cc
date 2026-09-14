/*
 * Copyright 2025 The Android Open Source Project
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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "bta/include/bta_ras_api.h"
#include "bta/mock/bta_gatt_api_mock.h"
#include "bta/ras/ras_types.h"
#include "bta_gatt_queue_mock.h"
#include "btm_api_mock.h"
#include "include/hardware/bluetooth.h"
#include "internal_include/stack_config.h"
#include "log/include/bluetooth/log.h"
#include "osi/stub/stub_osi.h"
#include "stack/btm/btm_device_record.h"
#include "stack/include/bt_types.h"
#include "stack/include/main_thread.h"
#include "stack/mock/mock_stack_security_client_interface.h"
#include "test/mock/mock_main_shim_entry.h"

using testing::_;
using testing::AtLeast;
using testing::AtMost;
using testing::DoAll;
using testing::Invoke;
using testing::Mock;
using testing::MockFunction;
using testing::NiceMock;
using testing::NotNull;
using testing::Return;
using testing::SaveArg;
using testing::Test;
using testing::WithArg;

using namespace bluetooth::ras;
using namespace ::ras;
using namespace ::ras::uuid;
using namespace bluetooth;
extern struct fake_osi_alarm_set_on_mloop fake_osi_alarm_set_on_mloop_;

static const uint16_t kVendorSpecificCharacteristic16Bit1 = 0x5566;
static const uint16_t kVendorSpecificCharacteristic16Bit2 = 0x5567;
static constexpr bluetooth::Uuid kVendorSpecificCharacteristic1 =
        bluetooth::Uuid::From16Bit(kVendorSpecificCharacteristic16Bit1);
static constexpr bluetooth::Uuid kVendorSpecificCharacteristic2 =
        bluetooth::Uuid::From16Bit(kVendorSpecificCharacteristic16Bit2);

static uint16_t GetCharacteristicHandle(const bluetooth::Uuid& uuid) {
  switch (uuid.As16Bit()) {
    case kRasFeaturesCharacteristic16bit:
      return 0x0001;
    case kRasRealTimeRangingDataCharacteristic16bit:
      return 0x0002;
    case kRasOnDemandDataCharacteristic16bit:
      return 0x0004;
    case kRasControlPointCharacteristic16bit:
      return 0x0006;
    case kRasRangingDataReadyCharacteristic16bit:
      return 0x0008;
    case kRasRangingDataOverWrittenCharacteristic16bit:
      return 0x000a;
    case kVendorSpecificCharacteristic16Bit1:
      return 0x000c;
    case kVendorSpecificCharacteristic16Bit2:
      return 0x000d;
    default:
      bluetooth::log::warn("Unknown uuid");
      return 0xFFF0;
  }
}

gatt::Service test_ranging_service_;
std::list<gatt::Service> services_to_return_;

static uint16_t GetDescriptorHandle(const bluetooth::Uuid& uuid) {
  return GetCharacteristicHandle(uuid) + 1;
}

namespace bluetooth::ras {

class MockRasClientCallbacks : public RasClientCallbacks {
public:
  MOCK_METHOD(void, OnConnected,
              (const RawAddress& address, uint16_t att_handle,
               const std::vector<VendorSpecificCharacteristic>& vendor_specific_characteristics,
               uint16_t conn_interval),
              (override));
  MOCK_METHOD(void, OnConnIntervalUpdated, (const RawAddress& address, uint16_t conn_interval),
              (override));
  MOCK_METHOD(void, OnDisconnected,
              (const RawAddress& address, const RasDisconnectReason& ras_disconnect_reason),
              (override));
  MOCK_METHOD(void, OnWriteVendorSpecificReplyComplete, (const RawAddress& address, bool success),
              (override));
  MOCK_METHOD(void, OnRemoteData, (const RawAddress& address, const std::vector<uint8_t>& data),
              (override));
  MOCK_METHOD(void, OnRemoteDataTimeout, (const RawAddress& address), (override));
  MOCK_METHOD(void, OnMtuChangedFromClient, (const RawAddress& address, uint16_t mtu), (override));
};

class RasClientTestNoInit : public ::testing::Test {
protected:
  void SetUp() override {
    // Init test data
    InitRangingService();
    gatt::SetMockBtaGattInterface(&mock_gatt_interface_);
    bluetooth::manager::SetMockBtmInterface(&btm_interface_);
    set_security_client_interface(mock_btm_security_);
    test_address_ = RawAddress::FromString("11:22:33:44:55:66").value();
    VendorSpecificCharacteristic vendor_specific_characteristic1, vendor_specific_characteristic2;
    vendor_specific_characteristic1.characteristicUuid_ = kVendorSpecificCharacteristic1;
    vendor_specific_characteristic1.reply_value_ = {0x01, 0x02, 0x03};
    vendor_specific_characteristic2.characteristicUuid_ = kVendorSpecificCharacteristic2;
    vendor_specific_characteristic2.reply_value_ = {0x04, 0x05, 0x06};
    vendor_specific_characteristics_.push_back(vendor_specific_characteristic1);
    vendor_specific_characteristics_.push_back(vendor_specific_characteristic2);
    // Set a default behavior for all calls to ReadCharacteristic
    ON_CALL(mock_gatt_interface_, ReadCharacteristic(test_conn_id_, _, _, _, _))
            .WillByDefault(Invoke([](tCONN_ID conn_id, uint16_t handle, tGATT_AUTH_REQ /*auth_req*/,
                                     GATT_READ_OP_CB callback, void* cb_data) -> void {
              std::vector<uint8_t> value;
              switch (handle) {
                case 0x0001:  // kRasFeaturesCharacteristic
                  value.assign(4, 0xFF);
                  break;
                case 0x0008:  // kRasRangingDataReadyCharacteristic
                case 0x000a:  // kRasRangingDataOverWrittenCharacteristic
                  value.assign(2, 1);
                  break;
                case 0x000c:  // kVendorSpecificCharacteristic1
                  value.assign(4, 2);
                  break;
                case 0x000d:  // kVendorSpecificCharacteristic2
                  value.assign(3, 1);
                  break;
                default:
                  FAIL();
                  return;
              }
              callback(conn_id, GATT_SUCCESS, handle, value.size(), value.data(), cb_data);
            }));
    ON_CALL(mock_gatt_interface_, WriteCharValue(test_conn_id_, _, _, _, _, _, _))
            .WillByDefault(Invoke([](tCONN_ID conn_id, uint16_t handle,
                                     tGATT_WRITE_TYPE /* write_type */, std::vector<uint8_t> value,
                                     tGATT_AUTH_REQ /* auth_req */, GATT_WRITE_OP_CB callback,
                                     void* cb_data) -> void {
              if (callback) {
                callback(conn_id, GATT_SUCCESS, handle, value.size(), value.data(), cb_data);
              }
            }));
  }

  void TearDown() {
    gatt::SetMockBtaGattInterface(nullptr);
    bluetooth::manager::SetMockBtmInterface(nullptr);
    reset_mock_security_client_interface();
  }

  void DisconnectGatt() {
    captured_gatt_callback_->p_close_cb(test_conn_id_, GATT_SUCCESS, 0, test_address_,
                                        BT_TRANSPORT_LE, GATT_CONN_TIMEOUT);
  }

  void SimulateNotification(uint16_t handle, const std::vector<uint8_t>& value) {
    captured_gatt_callback_->p_notif_cb(test_conn_id_, test_address_, handle, value.size(),
                                        value.data(), true, 0, false);
  }

  void InitRangingService() {
    if (test_ranging_service_.characteristics.size() > 1) {
      // Prevent for duplicate init
      return;
    }

    test_ranging_service_.handle = 1;              // Or whatever the starting handle should be
    test_ranging_service_.uuid = kRangingService;  // Ranging Service UUID
    test_ranging_service_.is_primary = true;
    test_ranging_service_.end_handle = 0x000d;  // Adjust based on the last attribute handle

    // RAS Features
    gatt::Characteristic ras_features;
    ras_features.declaration_handle = GetCharacteristicHandle(kRasFeaturesCharacteristic);
    ras_features.uuid = kRasFeaturesCharacteristic;
    ras_features.value_handle = GetCharacteristicHandle(kRasFeaturesCharacteristic);
    ras_features.properties = GATT_CHAR_PROP_BIT_READ;
    test_ranging_service_.characteristics.push_back(ras_features);

    // Real-time Ranging Data
    gatt::Characteristic real_time_data;
    real_time_data.declaration_handle =
            GetCharacteristicHandle(kRasRealTimeRangingDataCharacteristic);
    real_time_data.uuid = kRasRealTimeRangingDataCharacteristic;
    real_time_data.value_handle = GetCharacteristicHandle(kRasRealTimeRangingDataCharacteristic);
    real_time_data.properties = GATT_CHAR_PROP_BIT_NOTIFY | GATT_CHAR_PROP_BIT_INDICATE;
    gatt::Descriptor ccc_descriptor;
    ccc_descriptor.handle = GetDescriptorHandle(kRasRealTimeRangingDataCharacteristic);
    ccc_descriptor.uuid = kClientCharacteristicConfiguration;
    real_time_data.descriptors.push_back(ccc_descriptor);
    test_ranging_service_.characteristics.push_back(real_time_data);

    // On-demand Ranging Data
    gatt::Characteristic on_demand_data;
    on_demand_data.declaration_handle = GetCharacteristicHandle(kRasOnDemandDataCharacteristic);
    on_demand_data.uuid = kRasOnDemandDataCharacteristic;
    on_demand_data.value_handle = GetCharacteristicHandle(kRasOnDemandDataCharacteristic);
    on_demand_data.properties = GATT_CHAR_PROP_BIT_NOTIFY | GATT_CHAR_PROP_BIT_INDICATE;
    ccc_descriptor.handle = GetDescriptorHandle(kRasOnDemandDataCharacteristic);
    on_demand_data.descriptors.push_back(ccc_descriptor);
    test_ranging_service_.characteristics.push_back(on_demand_data);

    // RAS Control Point (RAS-CP)
    gatt::Characteristic ras_control_point;
    ras_control_point.declaration_handle = GetCharacteristicHandle(kRasControlPointCharacteristic);
    ras_control_point.uuid = kRasControlPointCharacteristic;
    ras_control_point.value_handle = GetCharacteristicHandle(kRasControlPointCharacteristic);
    ras_control_point.properties = GATT_CHAR_PROP_BIT_WRITE_NR | GATT_CHAR_PROP_BIT_INDICATE;
    ccc_descriptor.handle = GetDescriptorHandle(kRasControlPointCharacteristic);
    ras_control_point.descriptors.push_back(ccc_descriptor);
    test_ranging_service_.characteristics.push_back(ras_control_point);

    // Ranging Data Ready
    gatt::Characteristic ranging_data_ready;
    ranging_data_ready.declaration_handle =
            GetCharacteristicHandle(kRasRangingDataReadyCharacteristic);
    ranging_data_ready.uuid = kRasRangingDataReadyCharacteristic;
    ranging_data_ready.value_handle = GetCharacteristicHandle(kRasRangingDataReadyCharacteristic);
    ranging_data_ready.properties =
            GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY | GATT_CHAR_PROP_BIT_INDICATE;
    ccc_descriptor.handle = GetDescriptorHandle(kRasRangingDataReadyCharacteristic);
    ranging_data_ready.descriptors.push_back(ccc_descriptor);
    test_ranging_service_.characteristics.push_back(ranging_data_ready);

    // Ranging Data Overwritten
    gatt::Characteristic ranging_data_overwritten;
    ranging_data_overwritten.declaration_handle =
            GetCharacteristicHandle(kRasRangingDataOverWrittenCharacteristic);
    ranging_data_overwritten.uuid = kRasRangingDataOverWrittenCharacteristic;
    ranging_data_overwritten.value_handle =
            GetCharacteristicHandle(kRasRangingDataOverWrittenCharacteristic);
    ranging_data_overwritten.properties =
            GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_NOTIFY | GATT_CHAR_PROP_BIT_INDICATE;
    ccc_descriptor.handle = GetDescriptorHandle(kRasRangingDataOverWrittenCharacteristic);
    ranging_data_overwritten.descriptors.push_back(ccc_descriptor);
    test_ranging_service_.characteristics.push_back(ranging_data_overwritten);

    // Vendor Specific Characteristic1 (0x5566)
    gatt::Characteristic vendor_specific_characteristic1;
    vendor_specific_characteristic1.declaration_handle =
            GetCharacteristicHandle(kVendorSpecificCharacteristic1);
    vendor_specific_characteristic1.uuid = kVendorSpecificCharacteristic1;
    vendor_specific_characteristic1.value_handle =
            GetCharacteristicHandle(kVendorSpecificCharacteristic1);
    vendor_specific_characteristic1.properties = GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE;
    test_ranging_service_.characteristics.push_back(vendor_specific_characteristic1);

    // Vendor Specific Characteristic2 (0x5567)
    gatt::Characteristic vendor_specific_characteristic2;
    vendor_specific_characteristic2.declaration_handle =
            GetCharacteristicHandle(kVendorSpecificCharacteristic2);
    vendor_specific_characteristic2.uuid = kVendorSpecificCharacteristic2;
    vendor_specific_characteristic2.value_handle =
            GetCharacteristicHandle(kVendorSpecificCharacteristic2);
    vendor_specific_characteristic2.properties = GATT_CHAR_PROP_BIT_READ | GATT_CHAR_PROP_BIT_WRITE;
    test_ranging_service_.characteristics.push_back(vendor_specific_characteristic2);

    services_to_return_.push_back(test_ranging_service_);
  }
  RawAddress test_address_;
  uint16_t test_conn_id_ = 0x0001;
  const tBTA_GATTC_CBACK* captured_gatt_callback_ = nullptr;
  NiceMock<bluetooth::manager::MockBtmInterface> btm_interface_;
  NiceMock<MockSecurityClientInterface> mock_btm_security_;
  gatt::MockBtaGattInterface mock_gatt_interface_;
  MockRasClientCallbacks mock_ras_client_callbacks_;
  std::vector<VendorSpecificCharacteristic> vendor_specific_characteristics_;
};

class RasClientTest : public RasClientTestNoInit {
  void SetUp() override {
    RasClientTestNoInit::SetUp();
    // AppRegister should be triggered when Initialize
    EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
            .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));

    GetRasClient()->Initialize();
    ASSERT_NE(captured_gatt_callback_, nullptr);
    GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

    // Open should be triggered when connect
    EXPECT_CALL(mock_gatt_interface_, Open(_, test_address_, BTM_BLE_OPPORTUNISTIC)).Times(1);
    GetRasClient()->Connect(test_address_);

    // ServiceSearchRequest should be trigger after p_open_cb
    EXPECT_CALL(mock_gatt_interface_, ServiceSearchRequest(test_conn_id_)).Times(1);
    captured_gatt_callback_->p_open_cb(test_conn_id_, GATT_SUCCESS, 0, test_address_,
                                       BT_TRANSPORT_LE);

    // GetServices should after p_search_cmpl_cb
    EXPECT_CALL(mock_gatt_interface_, GetServices(test_conn_id_))
            .WillOnce(Return(&services_to_return_));

    // ConfigureMTU should after be trigger p_open_cb
    EXPECT_CALL(mock_gatt_interface_, ConfigureMTU(test_conn_id_, _)).Times(1);
    captured_gatt_callback_->p_search_cmpl_cb(test_conn_id_, GATT_SUCCESS);

    // OnMtuChangedFromClient should be triggered after receiving p_cfg_mtu_cb
    EXPECT_CALL(mock_ras_client_callbacks_, OnMtuChangedFromClient(test_address_, 517)).Times(1);
    captured_gatt_callback_->p_cfg_mtu_cb(test_conn_id_, 517, GATT_SUCCESS);

    // OnWriteVendorSpecificReplyComplete should be triggered after all vendor specific reply sent
    EXPECT_CALL(mock_ras_client_callbacks_, OnWriteVendorSpecificReplyComplete(test_address_, true))
            .Times(1);
    GetRasClient()->SendVendorSpecificReply(test_address_, vendor_specific_characteristics_);
  }

  void TearDown() override {
    // OnDisconnected should be triggered after receiving p_close_cb
    EXPECT_CALL(mock_ras_client_callbacks_,
                OnDisconnected(test_address_, RasDisconnectReason::GATT_DISCONNECT))
            .Times(1);
    DisconnectGatt();
    RasClientTestNoInit::TearDown();
  }

protected:
};

TEST_F(RasClientTestNoInit, InitializationSuccessful) {
  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
}

TEST_F(RasClientTestNoInit, ConnectDisconnect) {
  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  // Open should be triggered when connect
  EXPECT_CALL(mock_gatt_interface_, Open(_, test_address_, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(test_address_);

  // ServiceSearchRequest should be trigger after p_open_cb
  EXPECT_CALL(mock_gatt_interface_, ServiceSearchRequest(test_conn_id_)).Times(1);
  captured_gatt_callback_->p_open_cb(test_conn_id_, GATT_SUCCESS, 0, test_address_,
                                     BT_TRANSPORT_LE);

  // GetServices should after p_search_cmpl_cb
  EXPECT_CALL(mock_gatt_interface_, GetServices(test_conn_id_))
          .WillOnce(Return(&services_to_return_));

  // ConfigureMTU should after be trigger p_open_cb
  EXPECT_CALL(mock_gatt_interface_, ConfigureMTU(test_conn_id_, _)).Times(1);
  captured_gatt_callback_->p_search_cmpl_cb(test_conn_id_, GATT_SUCCESS);

  // OnMtuChangedFromClient should be triggered after receiving p_cfg_mtu_cb
  EXPECT_CALL(mock_ras_client_callbacks_, OnMtuChangedFromClient(test_address_, 517)).Times(1);
  captured_gatt_callback_->p_cfg_mtu_cb(test_conn_id_, 517, GATT_SUCCESS);

  // OnWriteVendorSpecificReplyComplete should be triggered after all vendor specific reply sent
  EXPECT_CALL(mock_ras_client_callbacks_, OnWriteVendorSpecificReplyComplete(test_address_, true))
          .Times(1);
  GetRasClient()->SendVendorSpecificReply(test_address_, vendor_specific_characteristics_);

  // OnConnIntervalUpdated should be triggered after receiving p_conn_update_cb
  EXPECT_CALL(mock_ras_client_callbacks_, OnConnIntervalUpdated(test_address_, 0x1111)).Times(1);
  captured_gatt_callback_->p_conn_update_cb(0, test_conn_id_, 0x1111, 0, 0, GATT_SUCCESS);

  // OnDisconnected should be triggered after receiving p_close_cb
  EXPECT_CALL(mock_ras_client_callbacks_,
              OnDisconnected(test_address_, RasDisconnectReason::GATT_DISCONNECT))
          .Times(1);

  DisconnectGatt();
}

TEST_F(RasClientTestNoInit, SetFirstSegmentTimeoutInLowPowerMode) {
  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  // Open should be triggered when connect
  EXPECT_CALL(mock_gatt_interface_, Open(_, test_address_, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(test_address_);

  // ServiceSearchRequest should be trigger after p_open_cb
  EXPECT_CALL(mock_gatt_interface_, ServiceSearchRequest(test_conn_id_)).Times(1);
  captured_gatt_callback_->p_open_cb(test_conn_id_, GATT_SUCCESS, 0, test_address_,
                                     BT_TRANSPORT_LE);

  // GetServices should after p_search_cmpl_cb
  EXPECT_CALL(mock_gatt_interface_, GetServices(test_conn_id_))
          .WillOnce(Return(&services_to_return_));

  BtmDevice btm_device;
  btm_device.ppcp.peripheral_latency = 2;
  EXPECT_CALL(btm_interface_, FindDevice(_)).WillOnce(Return(&btm_device));

  captured_gatt_callback_->p_search_cmpl_cb(test_conn_id_, GATT_SUCCESS);

  EXPECT_EQ(fake_osi_alarm_set_on_mloop_.interval_ms, (uint64_t)10000);

  EXPECT_CALL(mock_ras_client_callbacks_, OnRemoteDataTimeout(test_address_));

  fake_osi_alarm_expired(fake_osi_alarm_set_on_mloop_);

  DisconnectGatt();
}

TEST_F(RasClientTestNoInit, OnGattNotification_BeforeServiceDiscovery) {
  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  // Open should be triggered when connect
  EXPECT_CALL(mock_gatt_interface_, Open(_, test_address_, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(test_address_);

  // EXPECT the ServiceSearchRequest to be called *immediately* by the p_open_cb handler.
  EXPECT_CALL(mock_gatt_interface_, ServiceSearchRequest(test_conn_id_)).Times(1);

  captured_gatt_callback_->p_open_cb(test_conn_id_, GATT_SUCCESS, 0, test_address_,
                                     BT_TRANSPORT_LE);

  // 2. Simulate the p_notif_cb (the crash-causing event)
  // This notification arrives BEFORE service discovery is complete.
  // We expect OnRemoteData to NOT be called, and the client should not crash.
  EXPECT_CALL(mock_ras_client_callbacks_, OnRemoteData(test_address_, _)).Times(0);

  std::vector<uint8_t> data = {0x01, 0x02};
  SimulateNotification(GetCharacteristicHandle(kRasRealTimeRangingDataCharacteristic), data);

  // 3. Now, simulate the (delayed) service discovery completion
  // This will assign tracker->service_
  EXPECT_CALL(mock_gatt_interface_, GetServices(test_conn_id_))
          .WillOnce(Return(&services_to_return_));
  EXPECT_CALL(mock_gatt_interface_, ConfigureMTU(test_conn_id_, _)).Times(1);

  captured_gatt_callback_->p_search_cmpl_cb(test_conn_id_, GATT_SUCCESS);

  // 4. Clean up the connection
  EXPECT_CALL(mock_ras_client_callbacks_,
              OnDisconnected(test_address_, RasDisconnectReason::GATT_DISCONNECT))
          .Times(1);
  DisconnectGatt();
}

TEST_F(RasClientTest, OnConnIntervalUpdatedInvalid) {
  EXPECT_CALL(mock_ras_client_callbacks_, OnConnIntervalUpdated(test_address_, 0x1111))
          .Times(AtMost(1));
  // conn interval was not updated
  captured_gatt_callback_->p_conn_update_cb(0, test_conn_id_, 0x1111, 0, 0, GATT_SUCCESS);
  captured_gatt_callback_->p_conn_update_cb(0, test_conn_id_, 0x1111, 0, 0, GATT_SUCCESS);
  // no ongoing measurement, skip
  captured_gatt_callback_->p_conn_update_cb(0, test_conn_id_ + 1, 0x1111, 0, 0, GATT_SUCCESS);
}

TEST_F(RasClientTest, OnGattNotification_RealTimeRangingData) {
  uint16_t handle = GetCharacteristicHandle(kRasRealTimeRangingDataCharacteristic);
  std::vector<uint8_t> data = {0x01, 0x02, 0x03, 0x04, 0x05};

  EXPECT_CALL(mock_ras_client_callbacks_, OnRemoteData(test_address_, data)).Times(1);
  SimulateNotification(handle, data);
}

TEST_F(RasClientTest, OnGattNotification_OnDemandRangingData) {
  uint16_t handle = GetCharacteristicHandle(kRasOnDemandDataCharacteristic);
  std::vector<uint8_t> data = {0x06, 0x07, 0x08, 0x09, 0x0A};

  EXPECT_CALL(mock_ras_client_callbacks_, OnRemoteData(test_address_, data)).Times(1);
  SimulateNotification(handle, data);
}

TEST_F(RasClientTest, OnRangingDataReady) {
  uint16_t handle = GetCharacteristicHandle(kRasRangingDataReadyCharacteristic);
  std::vector<uint8_t> data = {0x01, 0x02};  // Ranging counter 0x0201

  // Expect a write to the RAS Control Point to get the ranging data.
  EXPECT_CALL(mock_gatt_interface_,
              WriteCharValue(test_conn_id_, GetCharacteristicHandle(kRasControlPointCharacteristic),
                             _, _, _, _, _))
          .Times(1);
  SimulateNotification(handle, data);
}

TEST_F(RasClientTest, OnControlPointEvent_CompleteRangingDataResponse) {
  uint16_t handle = GetCharacteristicHandle(kRasControlPointCharacteristic);
  std::vector<uint8_t> data = {static_cast<uint8_t>(EventCode::COMPLETE_RANGING_DATA_RESPONSE),
                               0x01, 0x02};  // Counter 0x0201

  // Expect a write to the RAS Control Point to ACK the ranging data.
  EXPECT_CALL(mock_gatt_interface_,
              WriteCharValue(test_conn_id_, GetCharacteristicHandle(kRasControlPointCharacteristic),
                             _, _, _, _, _))
          .Times(AtLeast(1));
  SimulateNotification(handle, data);
}

TEST_F(RasClientTest, OnControlPointEvent_ResponseCode) {
  uint16_t handle = GetCharacteristicHandle(kRasControlPointCharacteristic);
  std::vector<uint8_t> data = {static_cast<uint8_t>(EventCode::RESPONSE_CODE), 0x00};

  // No expectations for writes (just logging in the implementation).
  EXPECT_CALL(mock_gatt_interface_, WriteCharValue(_, _, _, _, _, _, _)).Times(0);

  SimulateNotification(handle, data);
}

TEST_F(RasClientTestNoInit, TakEncryptedGattAuthReqNone) {
  RawAddress addr = RawAddress::FromString("11:22:33:44:55:00").value();
  EXPECT_CALL(mock_btm_security_, BTM_IsTakEncrypted(addr)).WillRepeatedly(Return(true));

  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  EXPECT_CALL(mock_gatt_interface_, Open(_, addr, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(addr);

  EXPECT_CALL(mock_gatt_interface_, ServiceSearchRequest(test_conn_id_)).Times(1);
  captured_gatt_callback_->p_open_cb(test_conn_id_, GATT_SUCCESS, 0, addr, BT_TRANSPORT_LE);

  EXPECT_CALL(mock_gatt_interface_, GetServices(test_conn_id_))
          .WillOnce(Return(&services_to_return_));
  EXPECT_CALL(mock_gatt_interface_, ConfigureMTU(test_conn_id_, _)).Times(1);

  // ReadCharacteristic should be called with tGATT_AUTH_REQ::NONE when link is TAK encrypted
  EXPECT_CALL(mock_gatt_interface_,
              ReadCharacteristic(test_conn_id_, _, tGATT_AUTH_REQ::NONE, _, _))
          .Times(AtLeast(1));

  captured_gatt_callback_->p_search_cmpl_cb(test_conn_id_, GATT_SUCCESS);

  // SendVendorSpecificReply should call WriteCharValue with tGATT_AUTH_REQ::NONE
  EXPECT_CALL(mock_gatt_interface_,
              WriteCharValue(test_conn_id_, _, _, _, tGATT_AUTH_REQ::NONE, _, _))
          .Times(AtLeast(1));
  EXPECT_CALL(mock_ras_client_callbacks_, OnWriteVendorSpecificReplyComplete(addr, true)).Times(1);
  GetRasClient()->SendVendorSpecificReply(addr, vendor_specific_characteristics_);

  EXPECT_CALL(mock_ras_client_callbacks_,
              OnDisconnected(addr, RasDisconnectReason::GATT_DISCONNECT))
          .Times(1);
  captured_gatt_callback_->p_close_cb(test_conn_id_, GATT_SUCCESS, 0, addr, BT_TRANSPORT_LE,
                                      GATT_CONN_TIMEOUT);
}

TEST_F(RasClientTestNoInit, TakNotEncryptedGattAuthReqNoMitm) {
  RawAddress addr = RawAddress::FromString("11:22:33:44:55:01").value();
  EXPECT_CALL(mock_btm_security_, BTM_IsTakEncrypted(addr)).WillRepeatedly(Return(false));

  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  EXPECT_CALL(mock_gatt_interface_, Open(_, addr, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(addr);

  EXPECT_CALL(mock_gatt_interface_, ServiceSearchRequest(test_conn_id_)).Times(1);
  captured_gatt_callback_->p_open_cb(test_conn_id_, GATT_SUCCESS, 0, addr, BT_TRANSPORT_LE);

  EXPECT_CALL(mock_gatt_interface_, GetServices(test_conn_id_))
          .WillOnce(Return(&services_to_return_));
  EXPECT_CALL(mock_gatt_interface_, ConfigureMTU(test_conn_id_, _)).Times(1);

  // ReadCharacteristic should be called with tGATT_AUTH_REQ::NO_MITM when link is NOT TAK encrypted
  EXPECT_CALL(mock_gatt_interface_,
              ReadCharacteristic(test_conn_id_, _, tGATT_AUTH_REQ::NO_MITM, _, _))
          .Times(AtLeast(1));

  captured_gatt_callback_->p_search_cmpl_cb(test_conn_id_, GATT_SUCCESS);

  // SendVendorSpecificReply should call WriteCharValue with tGATT_AUTH_REQ::NO_MITM
  EXPECT_CALL(mock_gatt_interface_,
              WriteCharValue(test_conn_id_, _, _, _, tGATT_AUTH_REQ::NO_MITM, _, _))
          .Times(AtLeast(1));
  EXPECT_CALL(mock_ras_client_callbacks_, OnWriteVendorSpecificReplyComplete(addr, true)).Times(1);
  GetRasClient()->SendVendorSpecificReply(addr, vendor_specific_characteristics_);

  EXPECT_CALL(mock_ras_client_callbacks_,
              OnDisconnected(addr, RasDisconnectReason::GATT_DISCONNECT))
          .Times(1);
  captured_gatt_callback_->p_close_cb(test_conn_id_, GATT_SUCCESS, 0, addr, BT_TRANSPORT_LE,
                                      GATT_CONN_TIMEOUT);
}

TEST_F(RasClientTestNoInit, ConnectWithPseudoAddress) {
  RawAddress identity_address = RawAddress::FromString("11:22:33:44:55:66").value();
  RawAddress pseudo_address = RawAddress::FromString("AA:BB:CC:DD:EE:FF").value();
  BtmDevice device;
  device.ble.pseudo_addr = pseudo_address;
  device.ble.SetAddressType(BLE_ADDR_RANDOM);

  EXPECT_CALL(btm_interface_, FindDevice(identity_address)).WillRepeatedly(Return(&device));

  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  // Open should be triggered with pseudo_address when connect
  EXPECT_CALL(mock_gatt_interface_, Open(_, pseudo_address, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(identity_address);

  // Clean up
  EXPECT_CALL(mock_ras_client_callbacks_,
              OnDisconnected(identity_address, RasDisconnectReason::GATT_DISCONNECT))
          .Times(1);
  captured_gatt_callback_->p_close_cb(test_conn_id_, GATT_SUCCESS, 0, pseudo_address,
                                      BT_TRANSPORT_LE, GATT_CONN_TIMEOUT);
}

TEST_F(RasClientTestNoInit, ConnectWithEmptyPseudoAddress) {
  RawAddress identity_address = RawAddress::FromString("11:22:33:44:55:66").value();
  BtmDevice device;
  device.ble.pseudo_addr = RawAddress::kEmpty;
  device.ble.SetAddressType(BLE_ADDR_PUBLIC);

  EXPECT_CALL(btm_interface_, FindDevice(identity_address)).WillRepeatedly(Return(&device));

  // AppRegister should be triggered when Initialize
  EXPECT_CALL(mock_gatt_interface_, AppRegister(_, _, _))
          .WillOnce(DoAll(SaveArg<1>(&captured_gatt_callback_), Return(5)));
  GetRasClient()->Initialize();
  ASSERT_NE(captured_gatt_callback_, nullptr);
  GetRasClient()->RegisterCallbacks(&mock_ras_client_callbacks_);

  // Open should be triggered with identity_address when pseudo_addr is empty
  EXPECT_CALL(mock_gatt_interface_, Open(_, identity_address, BTM_BLE_OPPORTUNISTIC)).Times(1);
  GetRasClient()->Connect(identity_address);

  // Clean up
  EXPECT_CALL(mock_ras_client_callbacks_,
              OnDisconnected(identity_address, RasDisconnectReason::GATT_DISCONNECT))
          .Times(1);
  captured_gatt_callback_->p_close_cb(test_conn_id_, GATT_SUCCESS, 0, identity_address,
                                      BT_TRANSPORT_LE, GATT_CONN_TIMEOUT);
}

}  // namespace bluetooth::ras
