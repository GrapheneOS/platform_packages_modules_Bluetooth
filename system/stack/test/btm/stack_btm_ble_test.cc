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

#include "ble_appearance.h"
#include "hci/controller_mock.h"
#include "stack/btm/btm_ble_int.h"
#include "stack/btm/btm_ble_sec.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_security.h"
#include "stack/btm/neighbor_inquiry.h"
#include "stack/include/acl_api.h"
#include "stack/include/ble_hci_link_interface.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/gap_api.h"
#include "stack/l2cap/l2c_int.h"
#include "stack/mock/mock_stack_l2cap_utils.h"
#include "stack/test/btm/btm_test_fixtures.h"
#include "test/mock/mock_btif_storage.h"
#include "test/mock/mock_main_shim_entry.h"

// Access internal function to populate inquiry DB
extern tINQ_DB_ENT* btm_inq_db_new(const RawAddress& p_bda, bool is_ble);
extern tGAP_BLE_CMPL_CBACK* gap_ble_read_peer_appearance_cb;
static const RawAddress kTestAddress("11:22:33:44:55:66");

namespace {

using ::testing::Return;

class StackBtmBleTest : public BtmWithMocksTest {
protected:
  void SetUp() override {
    BtmWithMocksTest::SetUp();
    BtmSecurity::Get().Init(BTM_SEC_MODE_SC);
    /* extern */ bluetooth::hci::testing::mock_controller_ =
            std::make_unique<bluetooth::hci::testing::MockController>();
    ON_CALL(*bluetooth::hci::testing::mock_controller_, SupportsBle())
            .WillByDefault(testing::Return(true));
  }

  void TearDown() override {
    bluetooth::hci::testing::mock_controller_.reset();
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

TEST_F(StackBtmBleTest, BTM_SetBleDataLength_V2_HDT_Supported) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(true);

  // Initialize mock controller
  bluetooth::hci::testing::mock_controller_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
  ON_CALL(*bluetooth::hci::testing::mock_controller_, SupportsBleDataPacketLengthExtension())
          .WillByDefault(Return(true));
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          IsSupported(bluetooth::hci::OpCode::LE_READ_MAXIMUM_DATA_LENGTH_V2))
          .WillByDefault(Return(true));
  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(true));

  bluetooth::hci::LeMaximumDataLengthV2 max_data_length_v2;
  max_data_length_v2.supported_max_tx_octets_ = 500;
  max_data_length_v2.supported_max_tx_time_ = 10000;
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          GetLeMaximumDataLengthV2(bluetooth::hci::Controller::kHdtPhy))
          .WillByDefault(Return(max_data_length_v2));
  bluetooth::hci::LocalVersionInformation local_version;
  local_version.hci_version_ = bluetooth::hci::HciVersion::V_5_0;
  ON_CALL(*bluetooth::hci::testing::mock_controller_, GetLocalVersionInformation())
          .WillByDefault(Return(local_version));

  // Mock client interfaces
  auto org_is_acl_up = get_btm_client_interface().peer.BTM_IsAclConnectionUp;
  auto org_get_hci_handle = get_btm_client_interface().peer.BTM_GetHCIConnHandle;

  get_btm_client_interface().peer.BTM_IsAclConnectionUp = [](const RawAddress&, tBT_TRANSPORT) {
    return true;
  };
  get_btm_client_interface().peer.BTM_GetHCIConnHandle =
          [](const RawAddress&, tBT_TRANSPORT) -> uint16_t { return 0x0123; };

  // Setup real ACL link record and peer stats
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = kTestAddress},
                           .transport = BT_TRANSPORT_LE};
  btm_acl_created(link_spec, 0x0123, HCI_ROLE_CENTRAL);
  uint8_t features[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  acl_set_peer_le_features_from_handle(0x0123, features);

  // Setup mock L2CAP
  tL2C_LCB* l2c_lcb = new tL2C_LCB();
  l2cu_set_lcb_handle(*l2c_lcb, 0x0123);
  l2c_lcb->set_is_datalen_set_by_privileged_client(false);
  test::mock::stack_l2cap_utils::l2cu_find_lcb_by_bd_addr.body =
          [l2c_lcb](const RawAddress&, tBT_TRANSPORT) -> tL2C_LCB* { return l2c_lcb; };

  // Allocate BtmDevice
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;

  // Mock HciLayer
  bluetooth::hci::testing::mock_hci_layer_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockHciLayer>>();
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_,
              EnqueueCommand(::testing::An<std::unique_ptr<bluetooth::hci::CommandBuilder>>(),
                             ::testing::An<bluetooth::common::ContextualOnceCallback<void(
                                     const bluetooth::hci::CommandCompleteView&)>>()))
          .Times(1);

  // Execute test API
  tBTM_STATUS status = BTM_SetBleDataLength(kTestAddress, 600, false);
  EXPECT_EQ(status, tBTM_STATUS::BTM_SUCCESS);

  // Restore mocks
  get_btm_client_interface().peer.BTM_IsAclConnectionUp = org_is_acl_up;
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = org_get_hci_handle;
  btm_acl_removed(0x0123);
  bluetooth::hci::testing::mock_controller_.reset();
  bluetooth::hci::testing::mock_hci_layer_.reset();
  delete l2c_lcb;
  test::mock::stack_l2cap_utils::l2cu_find_lcb_by_bd_addr.body = {};

  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);
}

TEST_F(StackBtmBleTest, BTM_SetBleDataLength_V2_HDT_Not_Supported) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(true);

  // Initialize mock controller
  bluetooth::hci::testing::mock_controller_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockController>>();
  ON_CALL(*bluetooth::hci::testing::mock_controller_, SupportsBleDataPacketLengthExtension())
          .WillByDefault(Return(true));
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          IsSupported(bluetooth::hci::OpCode::LE_READ_MAXIMUM_DATA_LENGTH_V2))
          .WillByDefault(Return(true));
  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(false));

  bluetooth::hci::LeMaximumDataLengthV2 max_data_length_v2;
  max_data_length_v2.supported_max_tx_octets_ = 251;
  max_data_length_v2.supported_max_tx_time_ = 2120;
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          GetLeMaximumDataLengthV2(bluetooth::hci::Controller::k1MPhy))
          .WillByDefault(Return(max_data_length_v2));
  bluetooth::hci::LocalVersionInformation local_version;
  local_version.hci_version_ = bluetooth::hci::HciVersion::V_5_0;
  ON_CALL(*bluetooth::hci::testing::mock_controller_, GetLocalVersionInformation())
          .WillByDefault(Return(local_version));

  // Mock client interfaces
  auto org_is_acl_up = get_btm_client_interface().peer.BTM_IsAclConnectionUp;
  auto org_get_hci_handle = get_btm_client_interface().peer.BTM_GetHCIConnHandle;

  get_btm_client_interface().peer.BTM_IsAclConnectionUp = [](const RawAddress&, tBT_TRANSPORT) {
    return true;
  };
  get_btm_client_interface().peer.BTM_GetHCIConnHandle =
          [](const RawAddress&, tBT_TRANSPORT) -> uint16_t { return 0x0123; };

  // Setup real ACL link record and peer stats
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = kTestAddress},
                           .transport = BT_TRANSPORT_LE};
  btm_acl_created(link_spec, 0x0123, HCI_ROLE_CENTRAL);
  uint8_t features[8] = {0};
  features[0] |= (1 << 5);  // LE Data Packet Length Extension supported, but HDT supported is false
  acl_set_peer_le_features_from_handle(0x0123, features);

  // Setup mock L2CAP
  tL2C_LCB* l2c_lcb = new tL2C_LCB();
  l2cu_set_lcb_handle(*l2c_lcb, 0x0123);
  l2c_lcb->set_is_datalen_set_by_privileged_client(false);
  test::mock::stack_l2cap_utils::l2cu_find_lcb_by_bd_addr.body =
          [l2c_lcb](const RawAddress&, tBT_TRANSPORT) -> tL2C_LCB* { return l2c_lcb; };

  // Allocate BtmDevice
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;

  // Mock HciLayer
  bluetooth::hci::testing::mock_hci_layer_ =
          std::make_unique<::testing::NiceMock<bluetooth::hci::testing::MockHciLayer>>();
  EXPECT_CALL(*bluetooth::hci::testing::mock_hci_layer_,
              EnqueueCommand(::testing::An<std::unique_ptr<bluetooth::hci::CommandBuilder>>(),
                             ::testing::An<bluetooth::common::ContextualOnceCallback<void(
                                     const bluetooth::hci::CommandCompleteView&)>>()))
          .Times(1);

  // Execute test API
  tBTM_STATUS status = BTM_SetBleDataLength(kTestAddress, 251, false);
  EXPECT_EQ(status, tBTM_STATUS::BTM_SUCCESS);

  // Restore mocks
  get_btm_client_interface().peer.BTM_IsAclConnectionUp = org_is_acl_up;
  get_btm_client_interface().peer.BTM_GetHCIConnHandle = org_get_hci_handle;
  btm_acl_removed(0x0123);
  bluetooth::hci::testing::mock_controller_.reset();
  bluetooth::hci::testing::mock_hci_layer_.reset();
  delete l2c_lcb;
  test::mock::stack_l2cap_utils::l2cu_find_lcb_by_bd_addr.body = {};

  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);
}

TEST_F(StackBtmBleTest, btm_ble_appearance_to_cod_hearing_aid_flagged) {
  std::vector<uint8_t> data = {0x03, 0x19, 0x40,
                               0x0A};  // BLE_APPEARANCE_GENERIC_HEARING_AID (0x0A40)
  // Test with flag disabled: maps to (COD_SERVICE_AUDIO | COD_SERVICE_RENDERING) and
  // (COD_MAJOR_AUDIO | COD_MAJOR_HEALTH) and COD_MAJOR_AUDIO_MINOR_WEARABLE_HEADSET
  set_com_android_bluetooth_flags_add_hearing_aid_class_of_device(false);
  DEV_CLASS cod_off = btm_ble_get_appearance_as_cod(data);
  EXPECT_THAT(cod_off, testing::ElementsAre((COD_SERVICE_AUDIO | COD_SERVICE_RENDERING) >> 8,
                                            COD_MAJOR_AUDIO | COD_MAJOR_HEALTH,
                                            COD_MAJOR_AUDIO_MINOR_WEARABLE_HEADSET));
  // Test with flag enabled: maps to COD_SERVICE_AUDIO and COD_MAJOR_AUDIO and
  // COD_MAJOR_AUDIO_MINOR_HEARING_AID
  set_com_android_bluetooth_flags_add_hearing_aid_class_of_device(true);
  DEV_CLASS cod_on = btm_ble_get_appearance_as_cod(data);
  EXPECT_THAT(cod_on, testing::ElementsAre((COD_SERVICE_AUDIO | COD_SERVICE_RENDERING) >> 8,
                                           COD_MAJOR_AUDIO, COD_MAJOR_AUDIO_MINOR_HEARING_AID));
}

TEST_F(StackBtmBleTest, BtmBleReadRemoteAppearance_Success) {
  set_com_android_bluetooth_flags_report_le_appearance_to_apps(true);

  // Allocate a device in BTM SEC database
  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;
  p_dev->dev_class = kDevClassEmpty;

  // Initiate the GAP read, which should set the callback
  EXPECT_EQ(btm_ble_read_appearance(kTestAddress), tBTM_STATUS::BTM_CMD_STARTED);
  ASSERT_NE(gap_ble_read_peer_appearance_cb, nullptr);

  // Invoke the callback with successful response
  // Appearance 0x0340 is Generic Heart Rate Sensor (0x0340 = 832)
  char appearance_data[] = {(char)0x40, (char)0x03};
  int initial_call_count = get_func_call_count("btif_dm_update_appearance");

  gap_ble_read_peer_appearance_cb(true, kTestAddress, 2, appearance_data);

  // Verify that btif_dm_update_appearance was called
  EXPECT_EQ(get_func_call_count("btif_dm_update_appearance"), initial_call_count + 1);

  // Verify that device class was updated
  EXPECT_NE(p_dev->dev_class, kDevClassEmpty);
  EXPECT_NE(p_dev->dev_class, kDevClassUnclassified);
}

TEST_F(StackBtmBleTest, BtmBleConnectionEstablished_CodKnown_AppearanceUnknown_ReadsAppearance) {
  set_com_android_bluetooth_flags_report_le_appearance_to_apps(true);

  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;
  p_dev->dev_class = {0x01, 0x02, 0x03};  // COD is known
  p_dev->sec_rec.sec_flags |= BTM_SEC_NAME_KNOWN;

  test::mock::btif_storage::btif_storage_get_appearance.body = [](const RawAddress&,
                                                                  LeAppearance* appearance) {
    *appearance = LE_APPEARANCE_UNKNOWN;
    return false;
  };

  gap_ble_read_peer_appearance_cb = nullptr;
  btm_ble_connection_established(kTestAddress);

  EXPECT_NE(gap_ble_read_peer_appearance_cb, nullptr);
  test::mock::btif_storage::btif_storage_get_appearance.body = {};
}

TEST_F(StackBtmBleTest, BtmBleConnectionEstablished_CodKnown_AppearanceKnown_NoReadAppearance) {
  set_com_android_bluetooth_flags_report_le_appearance_to_apps(true);

  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;
  p_dev->dev_class = {0x01, 0x02, 0x03};  // COD is known
  p_dev->sec_rec.sec_flags |= BTM_SEC_NAME_KNOWN;

  test::mock::btif_storage::btif_storage_get_appearance.body = [](const RawAddress&,
                                                                  LeAppearance* appearance) {
    *appearance = 0x0340;  // Known appearance (Generic Heart Rate Sensor)
    return true;
  };

  gap_ble_read_peer_appearance_cb = nullptr;
  btm_ble_connection_established(kTestAddress);

  EXPECT_EQ(gap_ble_read_peer_appearance_cb, nullptr);
  test::mock::btif_storage::btif_storage_get_appearance.body = {};
}

TEST_F(StackBtmBleTest, BtmBleConnectionEstablished_CodUnknown_AppearanceUnknown_ReadsAppearance) {
  set_com_android_bluetooth_flags_report_le_appearance_to_apps(true);

  BtmDevice* p_dev = btm_sec_allocate_dev_rec(kTestAddress);
  ASSERT_NE(p_dev, nullptr);
  p_dev->device_type = BT_DEVICE_TYPE_BLE;
  p_dev->dev_class = kDevClassEmpty;  // COD is unknown
  p_dev->sec_rec.sec_flags |= BTM_SEC_NAME_KNOWN;

  test::mock::btif_storage::btif_storage_get_appearance.body = [](const RawAddress&,
                                                                  LeAppearance* appearance) {
    *appearance = LE_APPEARANCE_UNKNOWN;
    return false;
  };

  gap_ble_read_peer_appearance_cb = nullptr;
  btm_ble_connection_established(kTestAddress);

  EXPECT_NE(gap_ble_read_peer_appearance_cb, nullptr);
  test::mock::btif_storage::btif_storage_get_appearance.body = {};
}

}  // namespace
