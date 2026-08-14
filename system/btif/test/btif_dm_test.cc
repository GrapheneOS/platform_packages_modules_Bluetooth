/*
 * Copyright 2023 The Android Open Source Project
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

#include "btif/include/btif_dm.h"

#include <bluetooth/storage/btif_config.h>
#include <bluetooth/storage/storage_module.h>
#include <bluetooth/sysprop_utils.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <com_android_bluetooth_flags.h>
#include <flag_macros.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <vector>

#include "bta/dm/bta_dm_disc.h"
#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_api_data_types.h"
#include "bta/include/bta_dm_api.h"
#include "btif/include/btif_api.h"
#include "btif/include/btif_storage.h"
#include "btif/include/mock_core_callbacks.h"
#include "btif/include/stack_manager.h"
#include "gd/hci/controller_mock.h"
#include "gd/hci/hci_layer_mock.h"
#include "hardware/bluetooth.h"
#include "hci/controller_mock.h"
#include "internal_include/stack_config.h"
#include "main/shim/acl_api.h"
#include "main/shim/entry.h"
#include "main/shim/stack.h"
#include "mock_btif_config.h"
#include "os/handler.h"
#include "osi/include/alarm.h"
#include "osi/include/config.h"
#include "stack/btm/btm_security.h"
#include "stack/include/bt_dev_class.h"
#include "stack/include/btm_ble_api_types.h"
#include "stack/include/hci_error_code.h"
#include "stack/include/main_thread.h"
#include "test/common/mock_functions.h"

#define TEST_BT com::android::bluetooth::flags

using bluetooth::core::testing::MockCoreInterface;
using ::testing::ElementsAre;

using namespace std::chrono_literals;

namespace {
const RawAddress kRawAddress("11:22:33:44:55:66");
constexpr char kBdName[] = {'k', 'B', 'd', 'N', 'a', 'm', 'e', '\0'};

RawAddress GetTestAddress(uint8_t index) {
  RawAddress address = kRawAddress;
  address.address[5] = index;
  return address;
}
}  // namespace

namespace {
constexpr tBTM_BLE_TX_TIME_MS tx_time = 0x12345678;
constexpr tBTM_BLE_RX_TIME_MS rx_time = 0x87654321;
constexpr tBTM_BLE_IDLE_TIME_MS idle_time = 0x2468acd0;
constexpr tBTM_BLE_ENERGY_USED energy_used = 0x13579bdf;
}  // namespace

static bluetooth::hci::testing::MockController* s_MockController = nullptr;
bluetooth::hci::Controller* bluetooth::shim::GetController() { return s_MockController; }

static testing::NiceMock<bluetooth::hci::testing::MockHciLayer>* s_MockHciLayer = nullptr;
bluetooth::hci::HciInterface* bluetooth::shim::GetHciLayer() { return s_MockHciLayer; }

class BtifDmWithMocksTest : public ::testing::Test {
protected:
  void SetUp() override {
    if (!s_MockController) {
      s_MockController = new testing::NiceMock<bluetooth::hci::testing::MockController>();
    }
    if (!s_MockHciLayer) {
      s_MockHciLayer = new testing::NiceMock<bluetooth::hci::testing::MockHciLayer>();
    }
  }

  void TearDown() override {
    delete s_MockController;
    s_MockController = nullptr;
    delete s_MockHciLayer;
    s_MockHciLayer = nullptr;
    alarm_cleanup();
  }
};

class BtifDmTest : public BtifDmWithMocksTest {
protected:
  void SetUp() override {
    BtifDmWithMocksTest::SetUp();
    mock_core_interface_ = std::make_unique<MockCoreInterface>();
    bluetooth::legacy::testing::set_interface_to_profiles(mock_core_interface_.get());
  }

  void TearDown() override {
    bluetooth::legacy::testing::set_interface_to_profiles(nullptr);
    mock_core_interface_.reset();
    BtifDmWithMocksTest::TearDown();
  }

  std::unique_ptr<MockCoreInterface> mock_core_interface_;
};

TEST_F(BtifDmTest, bta_energy_info_cb__with_no_uid) {
  static bool invoke_energy_info_cb_entered = false;
  bluetooth::core::testing::mock_event_callbacks.invoke_energy_info_cb =
          [](bt_activity_energy_info /* energy_info */, bt_uid_traffic_t* /* uid_data */) {
            invoke_energy_info_cb_entered = true;
          };

  bluetooth::legacy::testing::bta_energy_info_cb(tx_time, rx_time, idle_time, energy_used,
                                                 BTM_CONTRL_UNKNOWN, BTA_SUCCESS);

  ASSERT_FALSE(invoke_energy_info_cb_entered);
}

class BtifDmWithUidTest : public BtifDmTest {
protected:
  void SetUp() override {
    BtifDmTest::SetUp();
    btif_dm_init(uid_set_create());
  }

  void TearDown() override {
    btif_dm_cleanup();
    BtifDmTest::TearDown();
  }
};

TEST_F(BtifDmWithUidTest, bta_energy_info_cb__with_uid) {
  static bool invoke_energy_info_cb_entered = false;
  bluetooth::core::testing::mock_event_callbacks.invoke_energy_info_cb =
          [](bt_activity_energy_info /* energy_info */, bt_uid_traffic_t* /* uid_data */) {
            invoke_energy_info_cb_entered = true;
          };
  bluetooth::legacy::testing::bta_energy_info_cb(tx_time, rx_time, idle_time, energy_used,
                                                 BTM_CONTRL_UNKNOWN, BTA_SUCCESS);

  ASSERT_TRUE(invoke_energy_info_cb_entered);
}

static bluetooth::hci::Controller* g_controller_override = nullptr;
static bluetooth::os::Handler* s_GdShimHandler = nullptr;
bluetooth::os::Handler* bluetooth::shim::GetGdShimHandler() { return s_GdShimHandler; }
bluetooth::hci::LeAdvertisingManager* bluetooth::shim::GetAdvertising() { return nullptr; }

bluetooth::hci::RemoteNameRequestModule* bluetooth::shim::GetRemoteNameRequest() { return nullptr; }
bluetooth::hci::LeScanningManager* bluetooth::shim::GetScanning() { return nullptr; }
bluetooth::hci::DistanceMeasurementManager* bluetooth::shim::GetDistanceMeasurementManager() {
  return nullptr;
}
bluetooth::hal::SnoopLogger* bluetooth::shim::GetSnoopLogger() { return nullptr; }
bluetooth::lpp::LppOffloadInterface* bluetooth::shim::GetLppOffloadManager() { return nullptr; }
bluetooth::hci::AclManagerLe* bluetooth::shim::GetAclManagerLe() { return nullptr; }
bluetooth::hci::acl_manager::AclManagerClassic* bluetooth::shim::GetAclManagerClassic() {
  return nullptr;
}
bluetooth::hci::MsftExtensionManager* bluetooth::shim::GetMsftExtensionManager() { return nullptr; }

static bluetooth::storage::StorageModule* s_StorageModule = nullptr;
bluetooth::storage::StorageModule* bluetooth::storage::GetStorage() { return s_StorageModule; }

bool bluetooth::shim::is_gd_stack_started_up() { return s_StorageModule != nullptr; }

extern std::unique_ptr<config_t> config;
extern alarm_t* config_timer;

class BtifDmWithStackTest : public BtifDmTest {
protected:
  void SetUp() override {
    BtifDmTest::SetUp();
    bluetooth::legacy::testing::clear_pairing_cb();

    thread_ = new bluetooth::os::Thread("gd_stack_thread", bluetooth::os::Thread::Priority::NORMAL);
    handler_ = new bluetooth::os::Handler(thread_);
    s_GdShimHandler = handler_;
    storage_module_ = bluetooth::storage::StorageModule::Create(handler_).release();
    s_StorageModule = storage_module_;
    setup_mock_config();
    stack_config_init();
    config = config_new_empty();
    config_timer = alarm_new("device_iot_config.timer");
    main_thread_start_up();
  }

  void TearDown() override {
    main_thread_shut_down();
    bluetooth::legacy::testing::clear_pairing_cb();
    s_StorageModule = nullptr;
    s_GdShimHandler = nullptr;
    handler_->ClearAndWaitUntilStopped();
    delete storage_module_;
    delete handler_;
    delete thread_;
    cleanup_mock_config();
    alarm_free(config_timer);
    config_timer = nullptr;
    config.reset();
    stack_config_clean_up();
    BtifDmTest::TearDown();
  }

  bluetooth::os::Thread* thread_;
  bluetooth::os::Handler* handler_;
  bluetooth::storage::StorageModule* storage_module_;

  std::map<std::string, int> mock_config_ints_;
  std::map<std::string, std::vector<uint8_t>> mock_config_bins_;

  void setup_mock_config() {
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

    test::mock::btif_config::btif_config_set_bin.body =
            [this](const std::string& section, const std::string& key, const uint8_t* value,
                   size_t length) -> bool {
      mock_config_bins_[section + "_" + key] = std::vector<uint8_t>(value, value + length);
      return true;
    };

    test::mock::btif_config::btif_config_get_bin.body =
            [this](const std::string& section, const std::string& key, uint8_t* value,
                   size_t* length) -> bool {
      auto it = mock_config_bins_.find(section + "_" + key);
      if (it != mock_config_bins_.end()) {
        if (*length < it->second.size()) {
          return false;
        }
        *length = it->second.size();
        std::copy(it->second.begin(), it->second.end(), value);
        return true;
      }
      return false;
    };

    test::mock::btif_config::btif_config_get_bin_length.body =
            [this](const std::string& section, const std::string& key) -> size_t {
      auto it = mock_config_bins_.find(section + "_" + key);
      if (it != mock_config_bins_.end()) {
        return it->second.size();
      }
      return 0;
    };
  }

  void cleanup_mock_config() {
    mock_config_ints_.clear();
    mock_config_bins_.clear();
    test::mock::btif_config::btif_config_set_int.body = [](const std::string&, const std::string&,
                                                           int) { return false; };
    test::mock::btif_config::btif_config_get_int.body = [](const std::string&, const std::string&,
                                                           int*) { return false; };
    test::mock::btif_config::btif_config_set_bin.body =
            [](const std::string&, const std::string&, const uint8_t*, size_t) { return false; };
    test::mock::btif_config::btif_config_get_bin.body = [](const std::string&, const std::string&,
                                                           uint8_t*, size_t*) { return false; };
    test::mock::btif_config::btif_config_get_bin_length.body =
            [](const std::string&, const std::string&) -> size_t { return 0; };
  }
};

class BtifDmWithOobTest : public BtifDmWithStackTest {
protected:
  void SetUp() override { BtifDmWithStackTest::SetUp(); }

  void TearDown() override {
    tBTA_DM_SEC auth_cmpl_evt{};
    auth_cmpl_evt.auth_cmpl.bd_addr = kRawAddress;
    auth_cmpl_evt.auth_cmpl.success = false;
    auth_cmpl_evt.auth_cmpl.fail_reason = HCI_ERR_AUTH_FAILURE;
    btif_dm_sec_evt(BTA_DM_AUTH_CMPL_EVT, &auth_cmpl_evt);

    BtifDmWithStackTest::TearDown();
  }
};

TEST_F(BtifDmWithStackTest, btif_dm_search_services_evt__BTA_DM_NAME_READ_EVT) {
  static struct {
    bt_status_t status;
    RawAddress bd_addr;
    uint8_t address_type;
    int num_properties;
    std::vector<bt_property_t> properties;
  } invoke_remote_device_properties_cb{
          .status = BT_STATUS_NOT_READY,
          .bd_addr = RawAddress::kEmpty,
          .address_type = 0,
          .num_properties = -1,
          .properties = {},
  };

  bluetooth::core::testing::mock_event_callbacks.invoke_remote_device_properties_cb =
          [](bt_status_t status, RawAddress bd_addr, uint8_t address_type, int num_properties,
             bt_property_t* properties) {
            invoke_remote_device_properties_cb = {
                    .status = status,
                    .bd_addr = bd_addr,
                    .address_type = address_type,
                    .num_properties = num_properties,
                    .properties = std::vector<bt_property_t>(properties,
                                                             properties + (size_t)num_properties),
            };
          };

  BD_NAME bd_name;
  bd_name_from_char_pointer(bd_name, kBdName);

  bluetooth::legacy::testing::btif_on_name_read(kRawAddress, HCI_SUCCESS, bd_name, true);

  ASSERT_EQ(BT_STATUS_SUCCESS, invoke_remote_device_properties_cb.status);
  ASSERT_EQ(kRawAddress, invoke_remote_device_properties_cb.bd_addr);
  ASSERT_EQ(0, invoke_remote_device_properties_cb.address_type);
  ASSERT_EQ(2, invoke_remote_device_properties_cb.num_properties);
  ASSERT_EQ(BT_PROPERTY_BDNAME, invoke_remote_device_properties_cb.properties[0].type);
  ASSERT_EQ(strlen(kBdName), invoke_remote_device_properties_cb.properties[0].len);
  ASSERT_STREQ(kBdName, (const char*)invoke_remote_device_properties_cb.properties[0].val);
  ASSERT_EQ(BT_PROPERTY_REMOTE_ADDR_TYPE, invoke_remote_device_properties_cb.properties[1].type);
  ASSERT_EQ(sizeof(tBLE_ADDR_TYPE), invoke_remote_device_properties_cb.properties[1].len);
  ASSERT_EQ(BLE_ADDR_PUBLIC,
            *(tBLE_ADDR_TYPE*)invoke_remote_device_properties_cb.properties[1].val);
}

TEST_F(BtifDmWithStackTest, btif_dm_get_local_class_of_device__default) {
  DEV_CLASS dev_class = btif_dm_get_local_class_of_device();
  ASSERT_EQ(dev_class, kDevClassUnclassified);
}

char const kClassOfDeviceText[] = "1,2,3";
DEV_CLASS kClassOfDevice = {1, 2, 3};

TEST_F(BtifDmWithStackTest, btif_dm_get_local_class_of_device__with_property) {
  bluetooth::os::SetSystemProperty("bluetooth.device.class_of_device", kClassOfDeviceText);

  DEV_CLASS dev_class = btif_dm_get_local_class_of_device();
  if (dev_class != kClassOfDevice) {
    // If BAP is enabled, an extra bit gets set.
    DEV_CLASS dev_class_with_bap = kClassOfDevice;
    dev_class_with_bap[1] |= 0x01 << 6;
    ASSERT_EQ(dev_class, dev_class_with_bap);
  }
}

// Static variables to hold callback results for tests.
static bt_bond_state_t latest_bond_state;
static int bond_state_changed_cb_count;

TEST_F(BtifDmWithStackTest, auth_cmpl_evt_fails_when_bonding) {
  // This test verifies that when authentication fails during an active bonding
  // process, the bond state is correctly updated and reported.

  // Mock the bond state changed callback to capture the latest state.
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Simulate a PIN request to transition the internal state to BONDING.
  tBTA_DM_SEC sec_event_pin_req{};
  sec_event_pin_req.pin_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(sec_event_pin_req.pin_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_PIN_REQ_EVT, &sec_event_pin_req);
  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);

  // Simulate an authentication complete event with a failure status.
  tBTA_DM_SEC sec_event_auth_cmpl{};
  sec_event_auth_cmpl.auth_cmpl.bd_addr = kRawAddress;
  sec_event_auth_cmpl.auth_cmpl.success = false;
  sec_event_auth_cmpl.auth_cmpl.fail_reason = HCI_ERR_AUTH_FAILURE;
  btif_dm_sec_evt(BTA_DM_AUTH_CMPL_EVT, &sec_event_auth_cmpl);

  // Verify that the bond state transitions back to NONE.
  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_NONE);
}

TEST_F(BtifDmWithStackTest, auth_cmpl_evt_fails_when_not_bonding) {
  // This test verifies that if an authentication failure occurs when there is
  // no active bonding process, no bond state change callback is triggered.

  // Mock the bond state changed callback to count invocations.
  bond_state_changed_cb_count = 0;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t, PairingType, int,
             PairingInitiator) { bond_state_changed_cb_count++; };

  // The initial state is BT_BOND_STATE_NONE (not bonding).
  // Simulate an authentication complete event with a failure status.
  tBTA_DM_SEC sec_event_auth_cmpl{};
  sec_event_auth_cmpl.auth_cmpl.bd_addr = kRawAddress;
  sec_event_auth_cmpl.auth_cmpl.success = false;
  sec_event_auth_cmpl.auth_cmpl.fail_reason = HCI_ERR_AUTH_FAILURE;
  btif_dm_sec_evt(BTA_DM_AUTH_CMPL_EVT, &sec_event_auth_cmpl);

  // Verify that the bond state changed callback was not invoked.
  ASSERT_EQ(bond_state_changed_cb_count, 0);
}

TEST_F(BtifDmWithStackTest, auth_cmpl_evt_success_after_pin_req) {
  get_main_thread()->DoInThreadSynchronously(&bta_dm_disc_gattc_register);
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  tBTA_DM_SEC sec_event_pin_req{};
  sec_event_pin_req.pin_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(sec_event_pin_req.pin_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_PIN_REQ_EVT, &sec_event_pin_req);
  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);

  tBTA_DM_SEC sec_event_auth_cmpl{};
  sec_event_auth_cmpl.auth_cmpl.bd_addr = kRawAddress;
  sec_event_auth_cmpl.auth_cmpl.success = true;
  sec_event_auth_cmpl.auth_cmpl.key_present = true;
  btif_dm_sec_evt(BTA_DM_AUTH_CMPL_EVT, &sec_event_auth_cmpl);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDED);
}

TEST_F(BtifDmWithStackTest, test_btif_dm_reset_irk) {
  btif_storage_add_bredr_keys(kRawAddress,
                              PairingType{.algorithm = PairingAlgorithm::BREDR_LEGACY,
                                          .legacy_variant = LegacyPairingVariant::PIN},
                              SAMPLE_LTK, 0, 0);

  bt_status_t status = btif_storage_remove_bonded_device(kRawAddress);

  ASSERT_EQ(status, BT_STATUS_SUCCESS);

  auto paired_devices = btif_config_get_paired_devices();

  ASSERT_TRUE(paired_devices.empty());
  thread_->GetReactor()->WaitForIdle(2s);
}

TEST_F_WITH_FLAGS(BtifDmWithStackTest, btif_is_interesting_le_service_gmcs,
                  REQUIRES_FLAGS_ENABLED(
                          ACONFIG_FLAG(TEST_BT, leaudio_peripheral_mcp_link_abstraction_layer))) {
  auto uuid_gmcs = bluetooth::Uuid::From16Bit(0x1849);
  EXPECT_TRUE(btif_is_interesting_le_service(uuid_gmcs));

  auto uuid_le_audio = bluetooth::Uuid::From16Bit(0x184E);
  EXPECT_TRUE(btif_is_interesting_le_service(uuid_le_audio));

  auto uuid_random = bluetooth::Uuid::From16Bit(0x9999);
  EXPECT_FALSE(btif_is_interesting_le_service(uuid_random));
}

TEST_F(BtifDmWithStackTest, le_auth_cmpl_evt_ctkd_variant) {
  // Store BR/EDR pairing type in storage
  PairingType stored_bredr_pairing_type = {
          .algorithm = PairingAlgorithm::SC,
          .variant = PairingVariant::PASSKEY_NOTIFICATION,
  };
  btif_storage_add_bredr_keys(kRawAddress, stored_bredr_pairing_type, SAMPLE_LTK, 0, 0);

  // Mock the bond state callback to capture the pairing type
  static PairingType latest_pairing_type;
  latest_pairing_type = PairingType{.algorithm = PairingAlgorithm::NONE,
                                    .variant = PairingVariant::PASSKEY_CONFIRMATION};
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t, PairingType pairing_type, int,
             PairingInitiator) { latest_pairing_type = pairing_type; };

  // Simulate authentication complete event with is_ctkd = true
  tBTA_DM_SEC auth_cmpl_evt{};
  auth_cmpl_evt.auth_cmpl.bd_addr = kRawAddress;
  auth_cmpl_evt.auth_cmpl.is_ctkd = true;
  auth_cmpl_evt.auth_cmpl.key_present = true;
  auth_cmpl_evt.auth_cmpl.addr_type = BLE_ADDR_PUBLIC;

  // Success case requires more setup to be mocked. Using this specific failure circumvents that.
  auth_cmpl_evt.auth_cmpl.success = false;
  auth_cmpl_evt.auth_cmpl.fail_reason = static_cast<tHCI_REASON>(BTA_DM_AUTH_SMP_PAIR_NOT_SUPPORT);

  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_evt);

  // Assert that the pairing algorithm is SC
  ASSERT_EQ(latest_pairing_type.algorithm, PairingAlgorithm::SC);
  // Assert that the variant from BR/EDR pairing type was applied to the pairing type passed to
  // callback
  ASSERT_EQ(latest_pairing_type.variant, stored_bredr_pairing_type.variant);
}

TEST_F(BtifDmWithStackTest, test_ppcp_storage) {
  RawAddress addr = RawAddress::FromString("11:22:33:44:55:66").value();
  uint16_t conn_interval_min = 0x0010;
  uint16_t conn_interval_max = 0x0020;
  uint16_t peripheral_latency = 0x0001;
  uint16_t supervision_timeout = 0x0100;

  bt_status_t status = btif_storage_set_ble_ppcp(addr, conn_interval_min, conn_interval_max,
                                                 peripheral_latency, supervision_timeout);
  EXPECT_EQ(status, BT_STATUS_SUCCESS);

  uint16_t r_conn_interval_min, r_conn_interval_max, r_peripheral_latency, r_supervision_timeout;
  status = btif_storage_get_ble_ppcp(addr, &r_conn_interval_min, &r_conn_interval_max,
                                     &r_peripheral_latency, &r_supervision_timeout);
  EXPECT_EQ(status, BT_STATUS_SUCCESS);
  EXPECT_EQ(r_conn_interval_min, conn_interval_min);
  EXPECT_EQ(r_conn_interval_max, conn_interval_max);
  EXPECT_EQ(r_peripheral_latency, peripheral_latency);
  EXPECT_EQ(r_supervision_timeout, supervision_timeout);
}

TEST_F_WITH_FLAGS(BtifDmWithOobTest, ble_oob_req_evt_oob_variant,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(TEST_BT, add_oob_pairing_variant))) {
  bt_oob_data_t p192_data{};
  p192_data.sm_tk[0] = 1;  // Not empty
  bt_oob_data_t p256_data{};

  btif_dm_create_bond_out_of_band(kRawAddress, BT_TRANSPORT_LE, p192_data, p256_data);

  static PairingType latest_pairing_type;
  latest_pairing_type = PairingType{.algorithm = PairingAlgorithm::NONE,
                                    .variant = PairingVariant::PASSKEY_CONFIRMATION};
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t, PairingType pairing_type, int,
             PairingInitiator) { latest_pairing_type = pairing_type; };

  tBTA_DM_SEC oob_req_evt{};
  oob_req_evt.rmt_oob.bd_addr = kRawAddress;
  oob_req_evt.rmt_oob.pairing_algorithm = PairingAlgorithm::LE_LEGACY;

  btif_dm_sec_evt(BTA_DM_BLE_OOB_REQ_EVT, &oob_req_evt);

  ASSERT_EQ(latest_pairing_type.algorithm, PairingAlgorithm::LE_LEGACY);
  ASSERT_EQ(latest_pairing_type.variant, PairingVariant::OOB);
}

TEST_F_WITH_FLAGS(BtifDmWithOobTest, ble_sc_oob_req_evt_oob_variant,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(TEST_BT, add_oob_pairing_variant))) {
  bt_oob_data_t p256_data{};
  p256_data.c[0] = 1;  // Not empty
  p256_data.r[0] = 1;  // Not empty
  bt_oob_data_t p192_data{};

  btif_dm_create_bond_out_of_band(kRawAddress, BT_TRANSPORT_LE, p192_data, p256_data);

  static PairingType latest_pairing_type;
  latest_pairing_type = PairingType{.algorithm = PairingAlgorithm::NONE,
                                    .variant = PairingVariant::PASSKEY_CONFIRMATION};
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t, PairingType pairing_type, int,
             PairingInitiator) { latest_pairing_type = pairing_type; };

  tBTA_DM_SEC oob_req_evt{};
  oob_req_evt.rmt_oob.bd_addr = kRawAddress;
  oob_req_evt.rmt_oob.pairing_algorithm = PairingAlgorithm::SC;

  btif_dm_sec_evt(BTA_DM_BLE_SC_OOB_REQ_EVT, &oob_req_evt);

  ASSERT_EQ(latest_pairing_type.algorithm, PairingAlgorithm::SC);
  ASSERT_EQ(latest_pairing_type.variant, PairingVariant::OOB);
}

TEST_F(BtifDmWithStackTest, btif_dm_update_appearance) {
  RawAddress bd_addr = RawAddress::FromString("11:22:33:44:55:66").value();
  LeAppearance iter1_appearance = 0x1234;
  LeAppearance iter2_appearance = 0x5678;

  static int callback_count = 0;
  static LeAppearance recorded_appearance = 0;
  callback_count = 0;
  recorded_appearance = 0;

  bluetooth::core::testing::mock_event_callbacks.invoke_remote_device_properties_cb =
          [](bt_status_t, RawAddress, uint8_t, int num_properties, bt_property_t* properties) {
            for (int i = 0; i < num_properties; i++) {
              if (properties[i].type == BT_PROPERTY_APPEARANCE) {
                recorded_appearance = *(LeAppearance*)properties[i].val;
                callback_count++;
              }
            }
          };

  // Update appearance initially, callback should be fired
  btif_dm_update_appearance(bd_addr, iter1_appearance);
  EXPECT_EQ(callback_count, 1);
  EXPECT_EQ(recorded_appearance, iter1_appearance);

  // Update appearance with same value, callback should be skipped
  btif_dm_update_appearance(bd_addr, iter1_appearance);
  EXPECT_EQ(callback_count, 1);

  // Update with new value, callback should be fired
  btif_dm_update_appearance(bd_addr, iter2_appearance);
  EXPECT_EQ(callback_count, 2);
  EXPECT_EQ(recorded_appearance, iter2_appearance);

  bluetooth::core::testing::mock_event_callbacks.invoke_remote_device_properties_cb =
          [](bt_status_t, RawAddress, uint8_t, int, bt_property_t*) {};
}

TEST_F(BtifDmWithStackTest, btif_on_name_read_appearance_and_cod_unknown) {
  set_com_android_bluetooth_flags_report_le_appearance_to_apps(true);

  // Explicitly set COD to 0
  uint32_t cod = 0;
  bt_property_t prop_cod = {BT_PROPERTY_CLASS_OF_DEVICE, sizeof(cod), &cod};
  btif_storage_set_remote_device_property(kRawAddress, &prop_cod);

  static int device_found_count = 0;
  device_found_count = 0;

  bluetooth::core::testing::mock_event_callbacks.invoke_device_found_cb =
          [](int /* num_properties */, bt_property_t* /* properties */) { device_found_count++; };

  BD_NAME bd_name;
  bd_name_from_char_pointer(bd_name, kBdName);

  bluetooth::legacy::testing::btif_on_name_read(kRawAddress, HCI_SUCCESS, bd_name, true);

  EXPECT_EQ(device_found_count, 0);

  bluetooth::core::testing::mock_event_callbacks.invoke_device_found_cb =
          [](int /* num_properties */, bt_property_t* /* properties */) {};
}

TEST_F(BtifDmWithStackTest, btif_on_name_read_appearance) {
  set_com_android_bluetooth_flags_report_le_appearance_to_apps(true);

  static int device_found_count = 0;
  static uint16_t found_appearance = 0;
  device_found_count = 0;
  found_appearance = 0;

  bluetooth::core::testing::mock_event_callbacks.invoke_device_found_cb =
          [](int num_properties, bt_property_t* properties) {
            device_found_count++;
            for (int i = 0; i < num_properties; i++) {
              if (properties[i].type == BT_PROPERTY_APPEARANCE) {
                found_appearance = *(LeAppearance*)properties[i].val;
              }
            }
          };

  // Set the appearance via the regular API so the internal storage holds it
  btif_dm_update_appearance(kRawAddress, 0x1234);

  BD_NAME bd_name;
  bd_name_from_char_pointer(bd_name, kBdName);

  bluetooth::legacy::testing::btif_on_name_read(kRawAddress, HCI_SUCCESS, bd_name, true);

  EXPECT_EQ(device_found_count, 1);
  EXPECT_EQ(found_appearance, 0x1234);

  bluetooth::core::testing::mock_event_callbacks.invoke_device_found_cb =
          [](int /* num_properties */, bt_property_t* /* properties */) {};
}

struct SavedConfigKey {
  std::string section;
  std::string key;
};
static std::vector<SavedConfigKey>* g_saved_config_keys = nullptr;

TEST_F(BtifDmTest, sequential_pairing_clears_stale_ble_keys) {
  set_com_android_bluetooth_flags_pairing_decoupled(true);
  bta_gattc_cb = {};

  bluetooth::hci::testing::MockController mock_controller;
  ON_CALL(mock_controller, SupportsBle()).WillByDefault(testing::Return(false));
  g_controller_override = &mock_controller;

  struct Resetter {
    ~Resetter() {
      g_controller_override = nullptr;
      g_saved_config_keys = nullptr;
      test::mock::btif_config::btif_config_set_bin.body =
              [](const std::string&, const std::string&, const uint8_t*, size_t) { return false; };
    }
  } resetter;

  std::vector<SavedConfigKey> saved_config_keys;
  g_saved_config_keys = &saved_config_keys;

  test::mock::btif_config::btif_config_set_bin.body =
          [](const std::string& section, const std::string& key, const uint8_t* /* value */,
             size_t /* length */) {
            if (g_saved_config_keys) {
              g_saved_config_keys->push_back({section, key});
            }
            return true;
          };

  RawAddress dev_a = GetTestAddress(0);
  RawAddress dev_b = GetTestAddress(1);

  // 1. Device A receives all BLE keys during bonding (PID, PCSRK, LENC, LCSRK, LID)
  tBTA_DM_BLE_KEY pid_key_evt{};
  pid_key_evt.bd_addr = dev_a;
  pid_key_evt.key_type = BTM_LE_KEY_PID;
  tBTM_LE_PID_KEYS pid_keys{};
  pid_keys.identity_addr = dev_a;
  tBTM_LE_KEY_VALUE pid_key_value{};
  pid_key_value.pid_key = pid_keys;
  pid_key_evt.p_key_value = &pid_key_value;

  tBTA_DM_SEC sec_evt_a{};
  sec_evt_a.ble_key = pid_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_a);

  tBTA_DM_BLE_KEY pcsrk_key_evt{};
  pcsrk_key_evt.bd_addr = dev_a;
  pcsrk_key_evt.key_type = BTM_LE_KEY_PCSRK;
  tBTM_LE_PCSRK_KEYS pcsrk_keys{};
  tBTM_LE_KEY_VALUE pcsrk_key_value{};
  pcsrk_key_value.pcsrk_key = pcsrk_keys;
  pcsrk_key_evt.p_key_value = &pcsrk_key_value;

  tBTA_DM_SEC sec_evt_pcsrk_a{};
  sec_evt_pcsrk_a.ble_key = pcsrk_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_pcsrk_a);

  tBTA_DM_BLE_KEY lenc_key_evt{};
  lenc_key_evt.bd_addr = dev_a;
  lenc_key_evt.key_type = BTM_LE_KEY_LENC;
  tBTM_LE_LENC_KEYS lenc_keys{};
  tBTM_LE_KEY_VALUE lenc_key_value{};
  lenc_key_value.lenc_key = lenc_keys;
  lenc_key_evt.p_key_value = &lenc_key_value;

  tBTA_DM_SEC sec_evt_lenc_a{};
  sec_evt_lenc_a.ble_key = lenc_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_lenc_a);

  tBTA_DM_BLE_KEY lcsrk_key_evt{};
  lcsrk_key_evt.bd_addr = dev_a;
  lcsrk_key_evt.key_type = BTM_LE_KEY_LCSRK;
  tBTM_LE_LCSRK_KEYS lcsrk_keys{};
  tBTM_LE_KEY_VALUE lcsrk_key_value{};
  lcsrk_key_value.lcsrk_key = lcsrk_keys;
  lcsrk_key_evt.p_key_value = &lcsrk_key_value;

  tBTA_DM_SEC sec_evt_lcsrk_a{};
  sec_evt_lcsrk_a.ble_key = lcsrk_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_lcsrk_a);

  tBTA_DM_BLE_KEY lid_key_evt{};
  lid_key_evt.bd_addr = dev_a;
  lid_key_evt.key_type = BTM_LE_KEY_LID;
  tBTM_LE_KEY_VALUE lid_key_value{};
  lid_key_evt.p_key_value = &lid_key_value;

  tBTA_DM_SEC sec_evt_lid_a{};
  sec_evt_lid_a.ble_key = lid_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_lid_a);

  // Device A completes authentication
  tBTA_DM_SEC auth_cmpl_a{};
  auth_cmpl_a.auth_cmpl.bd_addr = dev_a;
  auth_cmpl_a.auth_cmpl.success = true;
  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_a);

  // Verify Device A's keys were saved in Device A's config record
  for (const std::string& key :
       {"LE_KEY_PID", "LE_KEY_PCSRK", "LE_KEY_LENC", "LE_KEY_LCSRK", "LE_KEY_LID"}) {
    EXPECT_THAT(saved_config_keys,
                testing::Contains(
                        testing::AllOf(testing::Field(&SavedConfigKey::section, dev_a.ToString()),
                                       testing::Field(&SavedConfigKey::key, key))));
  }

  // 2. Device B starts bonding (via BTA_DM_BLE_CONSENT_REQ_EVT)
  tBTA_DM_SEC sec_req_b{};
  sec_req_b.ble_req.bd_addr = dev_b;
  sec_req_b.ble_req.pairing_algorithm = PairingAlgorithm::NONE;
  btif_dm_sec_evt(BTA_DM_BLE_CONSENT_REQ_EVT, &sec_req_b);

  // 3. Device B completes authentication with PENC key only (no PID/PCSRK/LENC/LCSRK/LID key)
  tBTA_DM_BLE_KEY penc_key_evt{};
  penc_key_evt.bd_addr = dev_b;
  penc_key_evt.key_type = BTM_LE_KEY_PENC;
  tBTM_LE_PENC_KEYS penc_keys{};
  tBTM_LE_KEY_VALUE penc_key_val{};
  penc_key_val.penc_key = penc_keys;
  penc_key_evt.p_key_value = &penc_key_val;

  tBTA_DM_SEC sec_penc_b{};
  sec_penc_b.ble_key = penc_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_penc_b);

  tBTA_DM_SEC auth_cmpl_b{};
  auth_cmpl_b.auth_cmpl.bd_addr = dev_b;
  auth_cmpl_b.auth_cmpl.success = true;
  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_b);

  // Verify Device B's PENC key was saved in Device B's config record
  EXPECT_THAT(saved_config_keys, testing::Contains(testing::AllOf(
                                         testing::Field(&SavedConfigKey::section, dev_b.ToString()),
                                         testing::Field(&SavedConfigKey::key, "LE_KEY_PENC"))));

  // Verify that none of Device A's BLE keys leaked into Device B's config record
  for (const std::string& key :
       {"LE_KEY_PID", "LE_KEY_PCSRK", "LE_KEY_LENC", "LE_KEY_LCSRK", "LE_KEY_LID"}) {
    EXPECT_THAT(saved_config_keys,
                testing::Not(testing::Contains(
                        testing::AllOf(testing::Field(&SavedConfigKey::section, dev_b.ToString()),
                                       testing::Field(&SavedConfigKey::key, key)))));
  }
}

TEST_F(BtifDmTest, sequential_pairing_non_decoupled_service_discovery_clears_stale_ble_keys) {
  set_com_android_bluetooth_flags_pairing_decoupled(false);
  bta_gattc_cb = {};

  bluetooth::hci::testing::MockController mock_controller;
  ON_CALL(mock_controller, SupportsBle()).WillByDefault(testing::Return(false));
  g_controller_override = &mock_controller;

  struct Resetter {
    ~Resetter() {
      g_controller_override = nullptr;
      g_saved_config_keys = nullptr;
      test::mock::btif_config::btif_config_set_bin.body =
              [](const std::string&, const std::string&, const uint8_t*, size_t) { return false; };
    }
  } resetter;

  std::vector<SavedConfigKey> saved_config_keys;
  g_saved_config_keys = &saved_config_keys;

  test::mock::btif_config::btif_config_set_bin.body =
          [](const std::string& section, const std::string& key, const uint8_t* /* value */,
             size_t /* length */) {
            if (g_saved_config_keys) {
              g_saved_config_keys->push_back({section, key});
            }
            return true;
          };

  RawAddress dev_a = GetTestAddress(0);
  RawAddress dev_b = GetTestAddress(1);

  // 1. Device A receives all BLE keys during bonding (PID, PCSRK, LENC, LCSRK, LID)
  tBTA_DM_BLE_KEY pid_key_evt{};
  pid_key_evt.bd_addr = dev_a;
  pid_key_evt.key_type = BTM_LE_KEY_PID;
  tBTM_LE_PID_KEYS pid_keys{};
  pid_keys.identity_addr = dev_a;
  tBTM_LE_KEY_VALUE pid_key_value{};
  pid_key_value.pid_key = pid_keys;
  pid_key_evt.p_key_value = &pid_key_value;

  tBTA_DM_SEC sec_evt_a{};
  sec_evt_a.ble_key = pid_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_a);

  tBTA_DM_BLE_KEY pcsrk_key_evt{};
  pcsrk_key_evt.bd_addr = dev_a;
  pcsrk_key_evt.key_type = BTM_LE_KEY_PCSRK;
  tBTM_LE_PCSRK_KEYS pcsrk_keys{};
  tBTM_LE_KEY_VALUE pcsrk_key_value{};
  pcsrk_key_value.pcsrk_key = pcsrk_keys;
  pcsrk_key_evt.p_key_value = &pcsrk_key_value;

  tBTA_DM_SEC sec_evt_pcsrk_a{};
  sec_evt_pcsrk_a.ble_key = pcsrk_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_pcsrk_a);

  tBTA_DM_BLE_KEY lenc_key_evt{};
  lenc_key_evt.bd_addr = dev_a;
  lenc_key_evt.key_type = BTM_LE_KEY_LENC;
  tBTM_LE_LENC_KEYS lenc_keys{};
  tBTM_LE_KEY_VALUE lenc_key_value{};
  lenc_key_value.lenc_key = lenc_keys;
  lenc_key_evt.p_key_value = &lenc_key_value;

  tBTA_DM_SEC sec_evt_lenc_a{};
  sec_evt_lenc_a.ble_key = lenc_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_lenc_a);

  tBTA_DM_BLE_KEY lcsrk_key_evt{};
  lcsrk_key_evt.bd_addr = dev_a;
  lcsrk_key_evt.key_type = BTM_LE_KEY_LCSRK;
  tBTM_LE_LCSRK_KEYS lcsrk_keys{};
  tBTM_LE_KEY_VALUE lcsrk_key_value{};
  lcsrk_key_value.lcsrk_key = lcsrk_keys;
  lcsrk_key_evt.p_key_value = &lcsrk_key_value;

  tBTA_DM_SEC sec_evt_lcsrk_a{};
  sec_evt_lcsrk_a.ble_key = lcsrk_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_lcsrk_a);

  tBTA_DM_BLE_KEY lid_key_evt{};
  lid_key_evt.bd_addr = dev_a;
  lid_key_evt.key_type = BTM_LE_KEY_LID;
  tBTM_LE_KEY_VALUE lid_key_value{};
  lid_key_evt.p_key_value = &lid_key_value;

  tBTA_DM_SEC sec_evt_lid_a{};
  sec_evt_lid_a.ble_key = lid_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_evt_lid_a);

  // Pre-set gatt_over_le to SCHEDULED to simulate active service discovery when
  // pairing_decoupled=false. This bypasses calling btif_dm_get_remote_services while preventing
  // clear_pairing_cb() from being called.
  bluetooth::legacy::testing::set_pairing_cb_gatt_over_le_scheduled();

  // Device A completes authentication
  tBTA_DM_SEC auth_cmpl_a{};
  auth_cmpl_a.auth_cmpl.bd_addr = dev_a;
  auth_cmpl_a.auth_cmpl.success = true;
  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_a);

  // Verify Device A's keys were saved in Device A's config record
  for (const std::string& key :
       {"LE_KEY_PID", "LE_KEY_PCSRK", "LE_KEY_LENC", "LE_KEY_LCSRK", "LE_KEY_LID"}) {
    EXPECT_THAT(saved_config_keys,
                testing::Contains(
                        testing::AllOf(testing::Field(&SavedConfigKey::section, dev_a.ToString()),
                                       testing::Field(&SavedConfigKey::key, key))));
  }

  // 2. Device B starts bonding (via BTA_DM_BLE_CONSENT_REQ_EVT)
  tBTA_DM_SEC sec_req_b{};
  sec_req_b.ble_req.bd_addr = dev_b;
  sec_req_b.ble_req.pairing_algorithm = PairingAlgorithm::NONE;
  btif_dm_sec_evt(BTA_DM_BLE_CONSENT_REQ_EVT, &sec_req_b);

  // 3. Device B completes authentication with PENC key only (fewer keys than Device A)
  tBTA_DM_BLE_KEY penc_key_evt{};
  penc_key_evt.bd_addr = dev_b;
  penc_key_evt.key_type = BTM_LE_KEY_PENC;
  tBTM_LE_PENC_KEYS penc_keys{};
  tBTM_LE_KEY_VALUE penc_key_val{};
  penc_key_val.penc_key = penc_keys;
  penc_key_evt.p_key_value = &penc_key_val;

  tBTA_DM_SEC sec_penc_b{};
  sec_penc_b.ble_key = penc_key_evt;
  btif_dm_sec_evt(BTA_DM_BLE_KEY_EVT, &sec_penc_b);

  tBTA_DM_SEC auth_cmpl_b{};
  auth_cmpl_b.auth_cmpl.bd_addr = dev_b;
  auth_cmpl_b.auth_cmpl.success = true;
  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_b);

  // Verify Device B's PENC key was saved in Device B's config record
  EXPECT_THAT(saved_config_keys, testing::Contains(testing::AllOf(
                                         testing::Field(&SavedConfigKey::section, dev_b.ToString()),
                                         testing::Field(&SavedConfigKey::key, "LE_KEY_PENC"))));

  // Verify that none of Device A's leftover BLE keys leaked into Device B's config record
  for (const std::string& key :
       {"LE_KEY_PID", "LE_KEY_PCSRK", "LE_KEY_LENC", "LE_KEY_LCSRK", "LE_KEY_LID"}) {
    EXPECT_THAT(saved_config_keys,
                testing::Not(testing::Contains(
                        testing::AllOf(testing::Field(&SavedConfigKey::section, dev_b.ToString()),
                                       testing::Field(&SavedConfigKey::key, key)))));
  }
}

TEST_F(BtifDmWithStackTest, ssp_cfm_req_auto_accept) {
  static int invoke_ssp_request_cb_count = 0;
  invoke_ssp_request_cb_count = 0;
  bluetooth::core::testing::mock_event_callbacks.invoke_ssp_request_cb =
          [](RawAddress /* bd_addr */, int /* transport */, PairingVariant /* pairing_variant */,
             uint32_t /* pass_key */,
             int /* pairing_algorithm */) { invoke_ssp_request_cb_count++; };

  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = true;
  sec_event.cfm_req.loc_auth_req = 0;
  sec_event.cfm_req.rmt_auth_req = 0;

  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Auto-accepted, hence callback not invoked
  ASSERT_EQ(invoke_ssp_request_cb_count, 0);
}

TEST_F(BtifDmWithStackTest, ssp_cfm_req_no_auto_accept) {
  static int invoke_ssp_request_cb_count = 0;
  invoke_ssp_request_cb_count = 0;
  bluetooth::core::testing::mock_event_callbacks.invoke_ssp_request_cb =
          [](RawAddress /* bd_addr */, int /* transport */, PairingVariant /* pairing_variant */,
             uint32_t /* pass_key */,
             int /* pairing_algorithm */) { invoke_ssp_request_cb_count++; };

  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = false;
  sec_event.cfm_req.loc_auth_req = 0;
  sec_event.cfm_req.rmt_auth_req = 0;

  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Not auto-accepted, callback invoked
  ASSERT_EQ(invoke_ssp_request_cb_count, 1);
}

TEST_F(BtifDmWithStackTest, ssp_cfm_req_no_auto_accept_loc_auth_bonding) {
  static int invoke_ssp_request_cb_count = 0;
  invoke_ssp_request_cb_count = 0;
  bluetooth::core::testing::mock_event_callbacks.invoke_ssp_request_cb =
          [](RawAddress /* bd_addr */, int /* transport */, PairingVariant /* pairing_variant */,
             uint32_t /* pass_key */,
             int /* pairing_algorithm */) { invoke_ssp_request_cb_count++; };

  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = true;
  sec_event.cfm_req.loc_auth_req = BTM_AUTH_BONDS;
  sec_event.cfm_req.rmt_auth_req = 0;

  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Not auto-accepted because loc_auth_req requested bonding
  ASSERT_EQ(invoke_ssp_request_cb_count, 1);
}

TEST_F(BtifDmWithStackTest, ssp_cfm_req_no_auto_accept_rmt_auth_bonding) {
  static int invoke_ssp_request_cb_count = 0;
  invoke_ssp_request_cb_count = 0;
  bluetooth::core::testing::mock_event_callbacks.invoke_ssp_request_cb =
          [](RawAddress /* bd_addr */, int /* transport */, PairingVariant /* pairing_variant */,
             uint32_t /* pass_key */,
             int /* pairing_algorithm */) { invoke_ssp_request_cb_count++; };

  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = true;
  sec_event.cfm_req.loc_auth_req = 0;
  sec_event.cfm_req.rmt_auth_req = BTM_AUTH_BONDS;

  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Not auto-accepted because rmt_auth_req requested bonding
  ASSERT_EQ(invoke_ssp_request_cb_count, 1);
}

TEST_F(BtifDmWithStackTest, ssp_cfm_req_no_auto_accept_hid_pointing) {
  static int invoke_ssp_request_cb_count = 0;
  invoke_ssp_request_cb_count = 0;
  bluetooth::core::testing::mock_event_callbacks.invoke_ssp_request_cb =
          [](RawAddress /* bd_addr */, int /* transport */, PairingVariant /* pairing_variant */,
             uint32_t /* pass_key */,
             int /* pairing_algorithm */) { invoke_ssp_request_cb_count++; };

  mock_config_ints_[kRawAddress.ToString() + "_DevClass"] = static_cast<int>(COD_HID_POINTING);

  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = true;
  sec_event.cfm_req.loc_auth_req = 0;
  sec_event.cfm_req.rmt_auth_req = 0;

  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Not auto-accepted because COD is HID Pointing
  ASSERT_EQ(invoke_ssp_request_cb_count, 1);
}

TEST_F(BtifDmWithStackTest, auth_cmpl_evt_temporary_pairing_not_stored) {
  latest_bond_state = BT_BOND_STATE_BONDING;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Trigger auto-accepted pairing to set pairing_cb.auto_accepted = true
  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = true;
  sec_event.cfm_req.loc_auth_req = 0;
  sec_event.cfm_req.rmt_auth_req = 0;
  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Complete auth with unauthenticated combination key (temporary key)
  tBTA_DM_SEC auth_cmpl_evt{};
  auth_cmpl_evt.auth_cmpl.bd_addr = kRawAddress;
  auth_cmpl_evt.auth_cmpl.success = true;
  auth_cmpl_evt.auth_cmpl.key_present = true;
  auth_cmpl_evt.auth_cmpl.key_type = HCI_LKEY_TYPE_UNAUTH_COMB;
  btif_dm_sec_evt(BTA_DM_AUTH_CMPL_EVT, &auth_cmpl_evt);

  // Verify temporary key was NOT stored and bond state is NONE
  EXPECT_EQ(mock_config_bins_.count(kRawAddress.ToString() + "_LinkKey"), 0U);
  EXPECT_EQ(latest_bond_state, BT_BOND_STATE_NONE);
}

TEST_F(BtifDmWithStackTest, auth_cmpl_evt_fails_when_auto_accepted_not_bonding) {
  latest_bond_state = BT_BOND_STATE_BONDING;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Trigger auto-accepted pairing to set pairing_cb.auto_accepted = true
  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = true;
  sec_event.cfm_req.loc_auth_req = 0;
  sec_event.cfm_req.rmt_auth_req = 0;
  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  // Authentication fails when state != BT_BOND_STATE_BONDING
  tBTA_DM_SEC auth_cmpl_evt{};
  auth_cmpl_evt.auth_cmpl.bd_addr = kRawAddress;
  auth_cmpl_evt.auth_cmpl.success = false;
  auth_cmpl_evt.auth_cmpl.fail_reason = HCI_ERR_AUTH_FAILURE;
  btif_dm_sec_evt(BTA_DM_AUTH_CMPL_EVT, &auth_cmpl_evt);

  EXPECT_EQ(latest_bond_state, BT_BOND_STATE_NONE);
}

TEST_F(BtifDmWithStackTest, ble_auth_cmpl_evt_success_after_sec_req) {
  get_main_thread()->DoInThreadSynchronously(&bta_dm_disc_gattc_register);

  set_com_android_bluetooth_flags_gatt_prevent_reconnect_hang_during_disconnect(false);
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  tBTA_DM_SEC sec_req{};
  sec_req.ble_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(sec_req.ble_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_BLE_SEC_REQ_EVT, &sec_req);
  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);

  tBTA_DM_SEC auth_cmpl_evt{};
  auth_cmpl_evt.auth_cmpl.bd_addr = kRawAddress;
  auth_cmpl_evt.auth_cmpl.is_ctkd = false;
  auth_cmpl_evt.auth_cmpl.key_present = true;
  auth_cmpl_evt.auth_cmpl.addr_type = BLE_ADDR_PUBLIC;
  auth_cmpl_evt.auth_cmpl.success = true;
  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_evt);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDED);
}

TEST_F(BtifDmWithStackTest, ble_auth_cmpl_evt_fails_when_bonding) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  tBTA_DM_SEC sec_req{};
  sec_req.ble_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(sec_req.ble_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_BLE_SEC_REQ_EVT, &sec_req);
  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);

  tBTA_DM_SEC auth_cmpl_evt{};
  auth_cmpl_evt.auth_cmpl.bd_addr = kRawAddress;
  auth_cmpl_evt.auth_cmpl.success = false;
  auth_cmpl_evt.auth_cmpl.fail_reason = static_cast<tHCI_REASON>(BTA_DM_AUTH_SMP_PAIR_NOT_SUPPORT);
  btif_dm_sec_evt(BTA_DM_BLE_AUTH_CMPL_EVT, &auth_cmpl_evt);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_NONE);
}

TEST_F(BtifDmWithStackTest, ssp_reply_le_transport) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Trigger LE security request event
  tBTA_DM_SEC sec_req{};
  sec_req.ble_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(sec_req.ble_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_BLE_SEC_REQ_EVT, &sec_req);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));

  // Invoke SSP reply with accept = true on LE transport
  btif_dm_ssp_reply(kRawAddress, PairingVariant::CONSENT, true);

  // Pairing state should remain active until authentication completes
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));
}

TEST_F(BtifDmWithStackTest, ssp_reply_bredr_transport) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Trigger BR/EDR SSP confirmation request event
  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = false;
  sec_event.cfm_req.loc_auth_req = BTM_AUTH_BONDS;
  sec_event.cfm_req.rmt_auth_req = 0;
  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));

  // Invoke SSP reply on BR/EDR transport
  btif_dm_ssp_reply(kRawAddress, PairingVariant::PASSKEY_CONFIRMATION, true);

  // Pairing state should remain active until authentication completes
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));
}

TEST_F(BtifDmWithStackTest, pin_reply_le_transport) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Trigger LE passkey request event
  tBTA_DM_SEC passkey_req{};
  passkey_req.pin_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(passkey_req.pin_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_BLE_PASSKEY_REQ_EVT, &passkey_req);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));

  bt_pin_code_t pin_code{};
  pin_code.pin[0] = '1';
  pin_code.pin[1] = '2';
  pin_code.pin[2] = '3';
  pin_code.pin[3] = '4';
  pin_code.pin[4] = '5';
  pin_code.pin[5] = '6';

  btif_dm_pin_reply(kRawAddress, true, 6, pin_code);

  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));
}

TEST_F(BtifDmWithStackTest, pin_reply_bredr_transport) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Trigger BR/EDR PIN request event
  tBTA_DM_SEC pin_req{};
  pin_req.pin_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(pin_req.pin_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_PIN_REQ_EVT, &pin_req);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));

  bt_pin_code_t pin_code{};
  pin_code.pin[0] = '0';
  pin_code.pin[1] = '0';
  pin_code.pin[2] = '0';
  pin_code.pin[3] = '0';

  btif_dm_pin_reply(kRawAddress, true, 4, pin_code);

  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));
}

TEST_F(BtifDmWithStackTest, cancel_bond_bredr) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Initiate BR/EDR pairing state
  tBTA_DM_SEC sec_event{};
  sec_event.cfm_req.bd_addr = kRawAddress;
  sec_event.cfm_req.just_works = false;
  sec_event.cfm_req.loc_auth_req = BTM_AUTH_BONDS;
  sec_event.cfm_req.rmt_auth_req = 0;
  btif_dm_sec_evt(BTA_DM_SP_CFM_REQ_EVT, &sec_event);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));

  // Request cancel bond
  btif_dm_cancel_bond(kRawAddress);

  // Send cancel complete event and verify transition back to BT_BOND_STATE_NONE
  tBTA_DM_SEC cancel_cmpl_evt{};
  cancel_cmpl_evt.bond_cancel_cmpl.result = BTA_SUCCESS;
  btif_dm_sec_evt(BTA_DM_BOND_CANCEL_CMPL_EVT, &cancel_cmpl_evt);

  EXPECT_EQ(latest_bond_state, BT_BOND_STATE_NONE);
  EXPECT_FALSE(btif_dm_is_pairing(kRawAddress));
}

TEST_F(BtifDmWithStackTest, cancel_bond_le) {
  latest_bond_state = BT_BOND_STATE_NONE;
  bluetooth::core::testing::mock_event_callbacks.invoke_bond_state_changed_cb =
          [](bt_status_t, RawAddress, tBT_TRANSPORT, bt_bond_state_t state, PairingType, int,
             PairingInitiator) { latest_bond_state = state; };

  // Initiate LE pairing state
  tBTA_DM_SEC sec_req{};
  sec_req.ble_req.bd_addr = kRawAddress;
  bd_name_from_char_pointer(sec_req.ble_req.bd_name, kBdName);
  btif_dm_sec_evt(BTA_DM_BLE_SEC_REQ_EVT, &sec_req);

  ASSERT_EQ(latest_bond_state, BT_BOND_STATE_BONDING);
  EXPECT_TRUE(btif_dm_is_pairing(kRawAddress));

  // Request cancel bond
  btif_dm_cancel_bond(kRawAddress);

  // Send cancel complete event and verify transition back to BT_BOND_STATE_NONE
  tBTA_DM_SEC cancel_cmpl_evt{};
  cancel_cmpl_evt.bond_cancel_cmpl.result = BTA_SUCCESS;
  btif_dm_sec_evt(BTA_DM_BOND_CANCEL_CMPL_EVT, &cancel_cmpl_evt);

  EXPECT_EQ(latest_bond_state, BT_BOND_STATE_NONE);
  EXPECT_FALSE(btif_dm_is_pairing(kRawAddress));
}
