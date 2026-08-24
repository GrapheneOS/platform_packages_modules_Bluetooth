/*
 * Copyright 2021 The Android Open Source Project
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

#include <base/functional/bind.h>
#include <base/location.h>
#include <bluetooth/log.h>
#include <bluetooth/sysprop.h>
#include <com_android_bluetooth_flags.h>
#include <flag_macros.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <format>
#include <future>
#include <string>

#include "bta/dm/bta_dm_act.h"
#include "bta/dm/bta_dm_device_search.h"
#include "bta/dm/bta_dm_device_search_int.h"
#include "bta/dm/bta_dm_disc.h"
#include "bta/dm/bta_dm_disc_int.h"
#include "bta/dm/bta_dm_int.h"
#include "bta/dm/bta_dm_sec_int.h"
#include "bta/hf_client/bta_hf_client_int.h"
#include "bta/include/bta_api.h"
#include "bta/test/bta_test_fixtures.h"
#include "hci/controller_mock.h"
#include "hci/le_rand_callback.h"
#include "osi/mock/mock_osi_alarm.h"
#include "stack/include/btm_status.h"
#include "stack/mock/mock_stack_acl.h"
#include "stack/mock/mock_stack_btm_dev.h"
#include "stack/mock/mock_stack_btm_interface.h"
#include "stack/mock/mock_stack_l2cap_interface.h"
#include "test/common/mock_functions.h"
#include "test/common/sync_main_handler.h"
#include "test/mock/mock_main_shim_entry.h"

using ::testing::NiceMock;

using namespace std::chrono_literals;
using namespace bluetooth;
using ::testing::_;
using ::testing::AtLeast;
using ::testing::Return;

namespace {
constexpr uint8_t kUnusedTimer = BTA_ID_MAX;
const RawAddress kRawAddress("11:22:33:44:55:66");
const RawAddress kRawAddress2("12:34:56:78:9a:bc");
constexpr char kRemoteName[] = "TheRemoteName";

void dummy_on_gatt_results(RawAddress, std::vector<bluetooth::Uuid>&, bool) {}
void dummy_on_did_received(RawAddress, uint8_t, uint16_t, uint16_t, uint16_t) {}
void dummy_on_service_discovery_results(RawAddress, const std::vector<bluetooth::Uuid>&,
                                        tBTA_STATUS) {}
}  // namespace

class BtaDmTest : public BtaWithContextTest {
protected:
  void SetUp() override {
    BtaWithContextTest::SetUp();
    test::mock::stack_acl::SetInstance(&mock_stack_acl_);
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<NiceMock<bluetooth::hci::testing::MockController>>();
    ON_CALL(*bluetooth::hci::testing::mock_controller_, LeRand)
            .WillByDefault([](bluetooth::hci::LeRandCallback cb) { cb(0x1234); });

    BTA_dm_init();
    bluetooth::legacy::testing::bta_dm_init_cb();

    for (int i = 0; i < BTA_DM_NUM_PM_TIMER; i++) {
      for (int j = 0; j < BTA_DM_PM_MODE_TIMER_MAX; j++) {
        bta_dm_cb.pm_timer[i].srvc_id[j] = kUnusedTimer;
      }
    }
  }
  void TearDown() override {
    bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
    bluetooth::legacy::testing::bta_dm_deinit_cb();
    BtaWithContextTest::TearDown();
    bluetooth::hci::testing::mock_controller_.reset();
    test::mock::stack_acl::SetInstance(nullptr);
  }
  test::mock::stack_acl::MockStackAcl mock_stack_acl_;
};

class BtaDmCustomAlarmTest : public BtaDmTest {
protected:
  void SetUp() override {
    BtaDmTest::SetUp();
    test::mock::osi_alarm::alarm_set_on_mloop.body =
            [this](alarm_t* alarm, uint64_t /*interval_ms*/, alarm_callback_t cb, void* data) {
              ASSERT_TRUE(alarm != nullptr);
              this->alarm_callback = cb;
              this->alarm_data = data;
            };
  }
  void TearDown() override {
    test::mock::osi_alarm::alarm_set_on_mloop = {};
    BtaDmTest::TearDown();
  }
  alarm_callback_t alarm_callback;
  void* alarm_data{nullptr};
};

TEST_F(BtaDmTest, nop) {
  bool status = true;
  ASSERT_EQ(true, status);
}

TEST_F(BtaDmCustomAlarmTest, disable_no_acl_links) {
  EXPECT_CALL(mock_l2cap_interface_, L2CA_SetIdleTimeoutByBdAddr(_, _, _)).Times(2);

  bta_dm_cb.disabling = true;

  EXPECT_CALL(mock_stack_acl_, btm_remove_acl(_, _)).Times(0);
  std::promise<void> disable_promise;
  std::future<void> disable_future = disable_promise.get_future();
  bta_dm_disable(std::move(disable_promise));  // Waiting for all ACL connections to drain
  ASSERT_EQ(1, get_func_call_count("alarm_set_on_mloop"));

  // Execute timer callback
  alarm_callback(this->alarm_data);
  ASSERT_EQ(1, get_func_call_count("alarm_set_on_mloop"));
  ASSERT_EQ(0, get_func_call_count("BTIF_dm_disable"));
  ASSERT_EQ(disable_future.wait_for(0s), std::future_status::ready);
  ASSERT_TRUE(!bta_dm_cb.disabling);
}

TEST_F(BtaDmCustomAlarmTest, disable_first_pass_with_acl_links) {
  EXPECT_CALL(mock_l2cap_interface_, L2CA_SetIdleTimeoutByBdAddr(_, _, _)).Times(2);

  ON_CALL(mock_stack_acl_, BTM_GetNumAclLinks()).WillByDefault(Return(1));
  bta_dm_cb.disabling = true;
  // ACL link is open
  bta_dm_cb.link_db.count = 1;

  std::promise<void> disable_promise;
  std::future<void> disable_future = disable_promise.get_future();
  bta_dm_disable(std::move(disable_promise));  // Waiting for all ACL connections to drain
  ASSERT_EQ(1, get_func_call_count("alarm_set_on_mloop"));
  ASSERT_EQ(0, get_func_call_count("BTIF_dm_disable"));

  ON_CALL(mock_stack_acl_, BTM_GetNumAclLinks()).WillByDefault(Return(0));
  // First disable pass
  alarm_callback(this->alarm_data);
  ASSERT_EQ(1, get_func_call_count("alarm_set_on_mloop"));
  ASSERT_EQ(1, get_func_call_count("BTIF_dm_disable"));
  ASSERT_EQ(disable_future.wait_for(0s), std::future_status::ready);
  ASSERT_TRUE(!bta_dm_cb.disabling);
}

TEST_F(BtaDmCustomAlarmTest, disable_second_pass_with_acl_links) {
  EXPECT_CALL(mock_l2cap_interface_, L2CA_SetIdleTimeoutByBdAddr(_, _, _)).Times(2);

  ON_CALL(mock_stack_acl_, BTM_GetNumAclLinks()).WillByDefault(Return(1));
  bta_dm_cb.disabling = true;
  // ACL link is open
  bta_dm_cb.link_db.count = 1;

  std::promise<void> disable_promise;
  std::future<void> disable_future = disable_promise.get_future();
  bta_dm_disable(std::move(disable_promise));  // Waiting for all ACL connections to drain
  ASSERT_EQ(1, get_func_call_count("alarm_set_on_mloop"));
  ASSERT_EQ(0, get_func_call_count("BTIF_dm_disable"));

  // First disable pass
  EXPECT_CALL(mock_stack_acl_, btm_remove_acl(_, _))
          .Times(AtLeast(1))
          .WillRepeatedly(Return(tBTM_STATUS::BTM_SUCCESS));
  alarm_callback(alarm_data);
  ASSERT_EQ(2, get_func_call_count("alarm_set_on_mloop"));
  ASSERT_EQ(0, get_func_call_count("BTIF_dm_disable"));

  // Second disable pass
  alarm_callback(alarm_data);
  ASSERT_EQ(1, get_func_call_count("BTIF_dm_disable"));
  ASSERT_EQ(disable_future.wait_for(0s), std::future_status::ready);
  ASSERT_TRUE(!bta_dm_cb.disabling);
}

namespace {

struct BTA_DM_ENCRYPT_CBACK_parms {
  const RawAddress bd_addr;
  tBT_TRANSPORT transport;
  tBTA_STATUS result;
};

std::queue<BTA_DM_ENCRYPT_CBACK_parms> BTA_DM_ENCRYPT_CBACK_queue;

void BTA_DM_ENCRYPT_CBACK(const RawAddress& bd_addr, tBT_TRANSPORT transport, tBTA_STATUS result) {
  BTA_DM_ENCRYPT_CBACK_queue.push({bd_addr, transport, result});
}

}  // namespace

TEST_F(BtaDmTest, bta_dm_set_encryption) {
  const tBT_TRANSPORT transport{BT_TRANSPORT_LE};
  const tBTM_BLE_SEC_ACT sec_act{BTM_BLE_SEC_NONE};

  // Callback not provided
  bta_dm_set_encryption(kRawAddress, transport, nullptr, sec_act);

  // Device connection does not exist
  bta_dm_set_encryption(kRawAddress, transport, BTA_DM_ENCRYPT_CBACK, sec_act);

  // Setup a connected device
  BtaDmLink* p_link = bluetooth::legacy::testing::allocate_link_for(kRawAddress, transport);
  ASSERT_TRUE(p_link != nullptr);
  p_link->p_encrypt_cback = nullptr;

  // Setup a device that is busy with another encryption
  // Fake indication that the encryption is in progress with non-null callback
  p_link->p_encrypt_cback = BTA_DM_ENCRYPT_CBACK;
  bta_dm_set_encryption(kRawAddress, transport, BTA_DM_ENCRYPT_CBACK, sec_act);
  ASSERT_EQ(1UL, BTA_DM_ENCRYPT_CBACK_queue.size());
  auto params = BTA_DM_ENCRYPT_CBACK_queue.front();
  BTA_DM_ENCRYPT_CBACK_queue.pop();
  ASSERT_EQ(BTA_BUSY, params.result);
  p_link->p_encrypt_cback = nullptr;

  // Setup a device that fails encryption
  EXPECT_CALL(mock_security_client_interface_, BTM_SetEncryption(_, _, _, _, _))
          .WillOnce(::testing::Return(tBTM_STATUS::BTM_MODE_UNSUPPORTED));

  bta_dm_set_encryption(kRawAddress, transport, BTA_DM_ENCRYPT_CBACK, sec_act);
  ASSERT_EQ(0UL, BTA_DM_ENCRYPT_CBACK_queue.size());
  p_link->p_encrypt_cback = nullptr;

  // Setup a device that successfully starts encryption
  EXPECT_CALL(mock_security_client_interface_, BTM_SetEncryption(_, _, _, _, _))
          .WillOnce(::testing::Return(tBTM_STATUS::BTM_CMD_STARTED));

  bta_dm_set_encryption(kRawAddress, transport, BTA_DM_ENCRYPT_CBACK, sec_act);
  ASSERT_EQ(0UL, BTA_DM_ENCRYPT_CBACK_queue.size());
  ASSERT_NE(nullptr, p_link->p_encrypt_cback);

  BTA_DM_ENCRYPT_CBACK_queue = {};
}

TEST_F(BtaDmTest, bta_dm_encrypt_cback) {
  const tBT_TRANSPORT transport{BT_TRANSPORT_LE};

  // Setup a connected device
  BtaDmLink* p_link = bluetooth::legacy::testing::allocate_link_for(kRawAddress, transport);
  ASSERT_TRUE(p_link != nullptr);

  // Encryption with no callback set
  p_link->p_encrypt_cback = nullptr;
  bta_dm_encrypt_cback(kRawAddress, transport, nullptr, tBTM_STATUS::BTM_SUCCESS);
  ASSERT_EQ(0UL, BTA_DM_ENCRYPT_CBACK_queue.size());

  // Encryption with callback
  p_link->p_encrypt_cback = BTA_DM_ENCRYPT_CBACK;
  bta_dm_encrypt_cback(kRawAddress, transport, nullptr, tBTM_STATUS::BTM_SUCCESS);
  p_link->p_encrypt_cback = BTA_DM_ENCRYPT_CBACK;
  bta_dm_encrypt_cback(kRawAddress, transport, nullptr, tBTM_STATUS::BTM_WRONG_MODE);
  p_link->p_encrypt_cback = BTA_DM_ENCRYPT_CBACK;
  bta_dm_encrypt_cback(kRawAddress, transport, nullptr, tBTM_STATUS::BTM_NO_RESOURCES);
  p_link->p_encrypt_cback = BTA_DM_ENCRYPT_CBACK;
  bta_dm_encrypt_cback(kRawAddress, transport, nullptr, tBTM_STATUS::BTM_BUSY);
  p_link->p_encrypt_cback = BTA_DM_ENCRYPT_CBACK;
  bta_dm_encrypt_cback(kRawAddress, transport, nullptr, tBTM_STATUS::BTM_ILLEGAL_VALUE);

  ASSERT_EQ(5UL, BTA_DM_ENCRYPT_CBACK_queue.size());

  auto params_BTM_SUCCESS = BTA_DM_ENCRYPT_CBACK_queue.front();
  BTA_DM_ENCRYPT_CBACK_queue.pop();
  ASSERT_EQ(BTA_SUCCESS, params_BTM_SUCCESS.result);
  auto params_BTM_WRONG_MODE = BTA_DM_ENCRYPT_CBACK_queue.front();
  BTA_DM_ENCRYPT_CBACK_queue.pop();
  ASSERT_EQ(BTA_WRONG_MODE, params_BTM_WRONG_MODE.result);
  auto params_BTM_NO_RESOURCES = BTA_DM_ENCRYPT_CBACK_queue.front();
  BTA_DM_ENCRYPT_CBACK_queue.pop();
  ASSERT_EQ(BTA_NO_RESOURCES, params_BTM_NO_RESOURCES.result);
  auto params_BTM_BUSY = BTA_DM_ENCRYPT_CBACK_queue.front();
  BTA_DM_ENCRYPT_CBACK_queue.pop();
  ASSERT_EQ(BTA_BUSY, params_BTM_BUSY.result);
  auto params_BTM_ILLEGAL_VALUE = BTA_DM_ENCRYPT_CBACK_queue.front();
  BTA_DM_ENCRYPT_CBACK_queue.pop();
  ASSERT_EQ(BTA_FAILURE, params_BTM_ILLEGAL_VALUE.result);
}

TEST_F(BtaDmTest, bta_dm_remname_cback__typical) {
  tBTA_DM_SEARCH_CB& search_cb = bluetooth::legacy::testing::bta_dm_disc_search_cb();
  search_cb.peer_bdaddr = kRawAddress;
  search_cb.name_discover_done = false;

  tBTM_REMOTE_DEV_NAME name = {
          .bd_addr = kRawAddress,
          .remote_bd_name = {},
          .btm_status = tBTM_STATUS::BTM_SUCCESS,
          .hci_status = HCI_SUCCESS,
  };
  bd_name_from_char_pointer(name.remote_bd_name, kRemoteName);

  bluetooth::legacy::testing::bta_dm_remname_cback(&name);

  sync_main_handler();

  ASSERT_TRUE(bluetooth::legacy::testing::bta_dm_disc_search_cb().name_discover_done);
}

TEST_F(BtaDmTest, bta_dm_remname_cback__wrong_address) {
  tBTA_DM_SEARCH_CB& search_cb = bluetooth::legacy::testing::bta_dm_disc_search_cb();
  search_cb.p_device_search_cback = nullptr;
  search_cb.peer_bdaddr = kRawAddress;
  search_cb.name_discover_done = false;

  tBTM_REMOTE_DEV_NAME name = {
          .bd_addr = kRawAddress2,
          .remote_bd_name = {},
          .btm_status = tBTM_STATUS::BTM_SUCCESS,
          .hci_status = HCI_SUCCESS,
  };
  bd_name_from_char_pointer(name.remote_bd_name, kRemoteName);

  bluetooth::legacy::testing::bta_dm_remname_cback(&name);

  sync_main_handler();
}

TEST_F(BtaDmTest, bta_dm_remname_cback__HCI_ERR_CONNECTION_EXISTS) {
  tBTA_DM_SEARCH_CB& search_cb = bluetooth::legacy::testing::bta_dm_disc_search_cb();
  search_cb.peer_bdaddr = kRawAddress;
  search_cb.name_discover_done = false;

  tBTM_REMOTE_DEV_NAME name = {
          .bd_addr = RawAddress::kEmpty,
          .remote_bd_name = {},
          .btm_status = tBTM_STATUS::BTM_SUCCESS,
          .hci_status = HCI_ERR_CONNECTION_EXISTS,
  };
  bd_name_from_char_pointer(name.remote_bd_name, kRemoteName);

  bluetooth::legacy::testing::bta_dm_remname_cback(&name);

  sync_main_handler();

  ASSERT_TRUE(bluetooth::legacy::testing::bta_dm_disc_search_cb().name_discover_done);
}

TEST_F(BtaDmTest, bta_dm_determine_discovery_transport__BR_EDR) {
  EXPECT_CALL(mock_btm_client_interface_, BTM_ReadDevInfo)
          .WillOnce([](const RawAddress& remote_bda) {
            return DevInfo{.addr = remote_bda,
                           .addr_type = BLE_ADDR_PUBLIC,
                           .device_type = BT_DEVICE_TYPE_BREDR};
          });

  ASSERT_EQ(BT_TRANSPORT_BR_EDR,
            bluetooth::legacy::testing::bta_dm_determine_discovery_transport(kRawAddress));
}

TEST_F(BtaDmTest, bta_dm_determine_discovery_transport__BLE__PUBLIC) {
  EXPECT_CALL(mock_btm_client_interface_, BTM_ReadDevInfo)
          .WillOnce([](const RawAddress& remote_bda) {
            return DevInfo{.addr = remote_bda,
                           .addr_type = BLE_ADDR_PUBLIC,
                           .device_type = BT_DEVICE_TYPE_BLE};
          });

  ASSERT_EQ(BT_TRANSPORT_LE,
            bluetooth::legacy::testing::bta_dm_determine_discovery_transport(kRawAddress));
}

TEST_F(BtaDmTest, bta_dm_determine_discovery_transport__DUMO) {
  EXPECT_CALL(mock_btm_client_interface_, BTM_ReadDevInfo)
          .WillOnce([](const RawAddress& remote_bda) {
            return DevInfo{.addr = remote_bda,
                           .addr_type = BLE_ADDR_PUBLIC,
                           .device_type = BT_DEVICE_TYPE_DUMO};
          });

  ASSERT_EQ(BT_TRANSPORT_BR_EDR,
            bluetooth::legacy::testing::bta_dm_determine_discovery_transport(kRawAddress));
}

TEST_F(BtaDmTest, bta_dm_search_evt_text) {
  std::vector<std::pair<tBTA_DM_SEARCH_EVT, std::string>> events = {
          std::make_pair(BTA_DM_INQ_RES_EVT, "BTA_DM_INQ_RES_EVT"),
          std::make_pair(BTA_DM_INQ_CMPL_EVT, "BTA_DM_INQ_CMPL_EVT"),
          std::make_pair(BTA_DM_DISC_CMPL_EVT, "BTA_DM_DISC_CMPL_EVT"),
          std::make_pair(BTA_DM_SEARCH_CANCEL_CMPL_EVT, "BTA_DM_SEARCH_CANCEL_CMPL_EVT"),
          std::make_pair(BTA_DM_NAME_READ_EVT, "BTA_DM_NAME_READ_EVT"),
  };
  for (const auto& event : events) {
    ASSERT_STREQ(event.second.c_str(), bta_dm_search_evt_text(event.first).c_str());
  }
  ASSERT_STREQ(std::format("UNKNOWN[{}]", std::numeric_limits<uint8_t>::max()).c_str(),
               bta_dm_search_evt_text(
                       static_cast<tBTA_DM_SEARCH_EVT>(std::numeric_limits<uint8_t>::max()))
                       .c_str());
}

TEST_F(BtaDmTest, bta_dm_remote_name_cmpl) {
  EXPECT_CALL(mock_btm_client_interface_, BTM_InqDbRead).WillOnce(Return(nullptr));

  tBTA_DM_REMOTE_NAME remote_name_msg{
          // tBTA_DM_REMOTE_NAME
          .bd_addr = kRawAddress,
          .bd_name = {0},
          .hci_status = HCI_SUCCESS,
  };
  bluetooth::legacy::testing::bta_dm_remote_name_cmpl(remote_name_msg);
}

TEST_F(BtaDmTest, bta_dm_disc_start__true) { bta_dm_disc_start(true); }
TEST_F(BtaDmTest, bta_dm_disc_start__false) { bta_dm_disc_start(false); }

TEST_F(BtaDmTest, bta_dm_disc_stop) { bta_dm_disc_stop(); }

TEST_F(BtaDmTest, bta_dm_bond_cancel) { bta_dm_bond_cancel(kRawAddress); }

TEST_F(BtaDmCustomAlarmTest, bta_dm_sniff_cback) {
  // Setup a connected device
  const tBT_TRANSPORT transport{BT_TRANSPORT_BR_EDR};
  BtaDmLink* p_link = bluetooth::legacy::testing::allocate_link_for(kRawAddress, transport);
  ASSERT_TRUE(p_link != nullptr);

  // Trigger a sniff timer
  bta_dm_pm_start_timer(&bta_dm_cb.pm_timer[0], bta_pm_action_to_timer_idx(BTA_DM_PM_SNIFF), 10, 1,
                        BTA_DM_PM_SNIFF);
  bta_dm_cb.pm_timer[0].peer_bdaddr = kRawAddress;
  ASSERT_EQ(1, get_func_call_count("alarm_set_on_mloop"));

  // Trigger reset sniff
  bta_dm_sniff_cback(BTA_ID_JV, 1, kRawAddress);
  ASSERT_EQ(1, get_func_call_count("alarm_cancel"));
  ASSERT_EQ(2, get_func_call_count("alarm_set_on_mloop"));
}

TEST_F(BtaWithContextTest, sniff_offload_feature__test_sysprop) {
  // Expect not to trigger bta_dm_init_pm due to sysprop enabled
  // and reset the value of .srvc_id.
  bluetooth::os::SetSystemProperty("persist.bluetooth.sniff_offload.enabled", "true");

  std::promise<void> enable_promise;
  std::future<void> enable_future = enable_promise.get_future();
  do_in_main_thread(base::BindOnce(&BTA_dm_on_hw_on, "test_name", std::move(enable_promise)));
  enable_future.wait();
  EXPECT_EQ(0, bta_dm_cb.pm_timer[0].srvc_id[0]);
  BTA_dm_on_hw_off();

  // Expect to trigger bta_dm_init_pm and init the value of .srvc_id to
  // BTA_ID_MAX due to sysprop disabled.
  bluetooth::os::SetSystemProperty("persist.bluetooth.sniff_offload.enabled", "false");

  std::promise<void> enable_promise2;
  std::future<void> enable_future2 = enable_promise2.get_future();
  do_in_main_thread(base::BindOnce(&BTA_dm_on_hw_on, "test_name", std::move(enable_promise2)));
  enable_future2.wait();
  EXPECT_EQ((uint8_t)BTA_ID_MAX, bta_dm_cb.pm_timer[0].srvc_id[0]);
  BTA_dm_on_hw_off();

  // Shouldn't crash even there's no active timer when calling
  // bta_dm_disable_pm.
  bta_dm_cb.pm_timer[0].in_use = false;
  bta_dm_cb.pm_timer[0].srvc_id[0] = kUnusedTimer;
  bta_dm_disable_pm();
}

TEST_F(BtaDmTest, bta_dm_ble_set_data_length_v2_supported) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(true);

  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(true));
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          IsSupported(bluetooth::hci::OpCode::LE_READ_MAXIMUM_DATA_LENGTH_V2))
          .WillByDefault(Return(true));

  bluetooth::hci::LeMaximumDataLengthV2 max_data_length_v2;
  max_data_length_v2.supported_max_tx_octets_ = 100;
  ON_CALL(*bluetooth::hci::testing::mock_controller_,
          GetLeMaximumDataLengthV2(bluetooth::hci::Controller::kNoPhySelected))
          .WillByDefault(Return(max_data_length_v2));

  EXPECT_CALL(mock_btm_client_interface_, BTM_SetBleDataLength(kRawAddress, 100, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  bta_dm_ble_set_data_length(kRawAddress);

  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);
}

TEST_F(BtaDmTest, bta_dm_ble_set_data_length_v1_fallback) {
  set_com_android_bluetooth_flags_leaudio_hdt_control_path_improvements(false);

  ON_CALL(*bluetooth::hci::testing::mock_controller_, IsLeHdtSupported())
          .WillByDefault(Return(false));

  bluetooth::hci::LeMaximumDataLength max_data_length;
  max_data_length.supported_max_tx_octets_ = 50;
  ON_CALL(*bluetooth::hci::testing::mock_controller_, GetLeMaximumDataLength())
          .WillByDefault(Return(max_data_length));

  EXPECT_CALL(mock_btm_client_interface_, BTM_SetBleDataLength(kRawAddress, 50, _))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  bta_dm_ble_set_data_length(kRawAddress);
}

TEST_F(BtaDmTest, PPCP_Read_When_Flag_Disabled) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(false);

  // Mock btm_find_dev to return a device with valid PPCP
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = 0x0010;
  fake_device.ppcp.max_conn_int = 0x0020;
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress&) -> const BtmDevice* {
    return &fake_device;
  };

  // Override GATT performer to do nothing
  bta_dm_disc_override_gatt_performer_for_testing(base::BindRepeating([](const RawAddress&) {}));

  reset_mock_function_count_map();

  // Start service discovery
  service_discovery_callbacks cbacks = {
          .on_gatt_results = dummy_on_gatt_results,
          .on_did_received = dummy_on_did_received,
          .on_service_discovery_results = dummy_on_service_discovery_results,
  };

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    bta_dm_disc_start_service_discovery(cbacks, kRawAddress, BT_TRANSPORT_LE);
    bta_dm_gatt_finished(kRawAddress, BTA_SUCCESS);
    EXPECT_EQ(1, get_func_call_count("GAP_BleReadPeerPrefConnParams"));
    promise.set_value();
  });
  future.wait();

  // Clean up
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  bta_dm_disc_override_gatt_performer_for_testing({});
}

TEST_F(BtaDmTest, PPCP_Read_When_Flag_Enabled_And_No_Cached_Params) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Mock btm_find_dev to return nullptr (no cached params)
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) -> const BtmDevice* {
    return nullptr;
  };

  // Override GATT performer to do nothing
  bta_dm_disc_override_gatt_performer_for_testing(base::BindRepeating([](const RawAddress&) {}));

  reset_mock_function_count_map();

  // Start service discovery
  service_discovery_callbacks cbacks = {
          .on_gatt_results = dummy_on_gatt_results,
          .on_did_received = dummy_on_did_received,
          .on_service_discovery_results = dummy_on_service_discovery_results,
  };

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    bta_dm_disc_start_service_discovery(cbacks, kRawAddress, BT_TRANSPORT_LE);
    bta_dm_gatt_finished(kRawAddress, BTA_SUCCESS);
    EXPECT_EQ(1, get_func_call_count("GAP_BleReadPeerPrefConnParams"));
    promise.set_value();
  });
  future.wait();

  // Clean up
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  bta_dm_disc_override_gatt_performer_for_testing({});
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmTest, PPCP_No_Read_When_Flag_Enabled_And_Cached_Params) {
  set_com_android_bluetooth_flags_fix_ppcp_behavior(true);

  // Mock btm_find_dev to return a device with valid PPCP
  BtmDevice fake_device;
  fake_device.ppcp.min_conn_int = 0x0010;
  fake_device.ppcp.max_conn_int = 0x0020;
  test::mock::stack_btm_dev::btm_find_dev.body = [&](const RawAddress&) -> const BtmDevice* {
    return &fake_device;
  };

  // Override GATT performer to do nothing
  bta_dm_disc_override_gatt_performer_for_testing(base::BindRepeating([](const RawAddress&) {}));

  reset_mock_function_count_map();

  // Start service discovery
  service_discovery_callbacks cbacks = {
          .on_gatt_results = dummy_on_gatt_results,
          .on_did_received = dummy_on_did_received,
          .on_service_discovery_results = dummy_on_service_discovery_results,
  };

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    bta_dm_disc_start_service_discovery(cbacks, kRawAddress, BT_TRANSPORT_LE);
    bta_dm_gatt_finished(kRawAddress, BTA_SUCCESS);
    EXPECT_EQ(0, get_func_call_count("GAP_BleReadPeerPrefConnParams"));
    promise.set_value();
  });
  future.wait();

  // Clean up
  test::mock::stack_btm_dev::btm_find_dev.body = [](const RawAddress&) { return nullptr; };
  bta_dm_disc_override_gatt_performer_for_testing({});
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_force_preferred_role_flag_disabled) {
  set_com_android_bluetooth_flags_force_preferred_role(false);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // When flag is disabled, peripheral preferred role is ignored -> NO BTM_SwitchRole call
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_force_preferred_peripheral_role_when_mismatched) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Mock BTM_GetRole to return HCI_ROLE_CENTRAL
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  // Initial role CENTRAL does not match preferred role PERIPHERAL
  // -> EXPECT BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL)
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_no_switch_when_initial_role_matches_preferred_role) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, false);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Mock BTM_GetRole to return HCI_ROLE_PERIPHERAL
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  // Initial role PERIPHERAL matches preferred role PERIPHERAL
  // -> EXPECT NO BTM_SwitchRole call
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_force_central_role_when_mismatched) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(BTA_CENTRAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Mock BTM_GetRole to return HCI_ROLE_PERIPHERAL
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  // Initial role PERIPHERAL does not match preferred role CENTRAL
  // -> EXPECT BTM_SwitchRole(kRawAddress, HCI_ROLE_CENTRAL)
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_CENTRAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_single_link_any_role_no_switch) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(BTA_ANY_ROLE);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Single link with ANY_ROLE target role is HCI_ROLE_UNKNOWN
  // -> EXPECT NO BTM_SwitchRole calls
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_multiple_links_any_role_switches_to_central) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(BTA_ANY_ROLE);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec1 = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    const AclLinkSpec link_spec2 = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress2},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec1, 1, true);
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec2, 2, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // For multiple connections with ANY_ROLE, target role is CENTRAL.
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress2, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_CENTRAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress2, HCI_ROLE_CENTRAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_btm_get_role_failure_no_switch) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Mock BTM_GetRole to fail
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce(Return(tBTM_STATUS::BTM_UNKNOWN_ADDR));

  // Should NOT call BTM_SwitchRole when BTM_GetRole fails
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_dual_connection_same_device_skips_switch) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  // When preferred role is NOT peripheral, 2 links to same device (1 BR/EDR, 1 LE) skips switch
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(BTA_ANY_ROLE);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec bredr_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    const AclLinkSpec le_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_LE,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(bredr_spec, 1, true);
    bluetooth::legacy::testing::bta_dm_acl_up(le_spec, 2, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Both connections are to same device and preferred role is not peripheral -> skipped
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, acl_up_dual_connection_allows_switch_when_peripheral_only) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  // When preferred role IS peripheral, dual connection to same device does NOT skip switch
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec bredr_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    const AclLinkSpec le_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_LE,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(bredr_spec, 1, true);
    bluetooth::legacy::testing::bta_dm_acl_up(le_spec, 2, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_cancels_scheduled_timer) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Directly calling bta_dm_adjust_roles cancels the switch_delay_timer alarm and triggers switch
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_skips_inactive_links) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    bta_dm_cb.pending_removals.push_back(
            tBTA_DM_CONNECTION_INFO{.pseudo_addr = kRawAddress, .identity_addr = kRawAddress});
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // Inactive link should be skipped -> NO BTM_GetRole or BTM_SwitchRole calls
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(_, _, _)).Times(0);
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  post_on_bt_main([&]() { bta_dm_cb.pending_removals.clear(); });
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_skips_non_bredr_links) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec le_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_LE,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(le_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  // LE link should be skipped -> NO BTM_GetRole or BTM_SwitchRole calls
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(_, _, _)).Times(0);
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_btm_switch_role_returns_success) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL))
          .WillOnce(Return(tBTM_STATUS::BTM_SUCCESS));

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_btm_switch_role_returns_error_status) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  ASSERT_NE(alarm_callback, nullptr);

  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL))
          .WillOnce(Return(tBTM_STATUS::BTM_MODE_UNSUPPORTED));

  std::promise<void> timer_promise;
  std::future<void> timer_future = timer_promise.get_future();
  post_on_bt_main([&]() {
    alarm_callback(alarm_data);
    timer_promise.set_value();
  });
  timer_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_flag_disabled_calls_legacy_adjust_roles) {
  set_com_android_bluetooth_flags_force_preferred_role(false);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  // Legacy adjust_roles skips links with BTA_PERIPHERAL_ROLE_ONLY
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(_, _, _)).Times(0);
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_skips_when_target_role_is_unknown) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(BTA_ANY_ROLE);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  // Target role for single link with BTA_ANY_ROLE is HCI_ROLE_UNKNOWN -> skip
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(_, _, _)).Times(0);
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_skips_when_current_role_matches_target_role) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  // Mock current role to match target role HCI_ROLE_PERIPHERAL
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  // Since current_role == target_role, BTM_SwitchRole should NOT be called
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_skips_when_btm_get_role_fails) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec link_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(link_spec, 1, true);
    promise.set_value();
  });
  future.wait();

  // Mock BTM_GetRole to return error status
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce(Return(tBTM_STATUS::BTM_UNKNOWN_ADDR));

  // Should NOT call BTM_SwitchRole when BTM_GetRole fails
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_dual_connection_same_device_skips_switch) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(BTA_ANY_ROLE);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec bredr_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    const AclLinkSpec le_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_LE,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(bredr_spec, 1, true);
    bluetooth::legacy::testing::bta_dm_acl_up(le_spec, 2, true);
    promise.set_value();
  });
  future.wait();

  // Both connections are to same device and preferred role is not peripheral -> skipped
  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(_, _, _)).Times(0);
  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(_, _)).Times(0);

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmCustomAlarmTest, adjust_roles_dual_conn_switches_when_peripheral_only) {
  set_com_android_bluetooth_flags_force_preferred_role(true);
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(
          BTA_PERIPHERAL_ROLE_ONLY);

  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  post_on_bt_main([&]() {
    const AclLinkSpec bredr_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_BR_EDR,
    };
    const AclLinkSpec le_spec = {
            .addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
            .transport = BT_TRANSPORT_LE,
    };
    bluetooth::legacy::testing::bta_dm_acl_up(bredr_spec, 1, true);
    bluetooth::legacy::testing::bta_dm_acl_up(le_spec, 2, true);
    promise.set_value();
  });
  future.wait();

  EXPECT_CALL(mock_btm_client_interface_, BTM_GetRole(kRawAddress, BT_TRANSPORT_BR_EDR, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(mock_btm_client_interface_, BTM_SwitchRole(kRawAddress, HCI_ROLE_PERIPHERAL))
          .WillOnce(Return(tBTM_STATUS::BTM_CMD_STARTED));

  std::promise<void> adjust_promise;
  std::future<void> adjust_future = adjust_promise.get_future();
  post_on_bt_main([&]() {
    bluetooth::legacy::testing::bta_dm_adjust_roles();
    adjust_promise.set_value();
  });
  adjust_future.wait();

  // Clean up
  bluetooth::legacy::testing::bta_dm_set_default_preferred_role_for_testing(std::nullopt);
  com_android_bluetooth_flags_reset_flags();
}

TEST_F(BtaDmTest, get_target_role) {
  BtaDmLink link;

  // BTA_PERIPHERAL_ROLE_ONLY returns HCI_ROLE_PERIPHERAL regardless of link_db count
  link.pref_role = BTA_PERIPHERAL_ROLE_ONLY;
  bta_dm_cb.link_db.count = 1;
  EXPECT_EQ(HCI_ROLE_PERIPHERAL, bluetooth::legacy::testing::get_target_role(link));
  bta_dm_cb.link_db.count = 2;
  EXPECT_EQ(HCI_ROLE_PERIPHERAL, bluetooth::legacy::testing::get_target_role(link));

  // BTA_CENTRAL_ROLE_ONLY returns HCI_ROLE_CENTRAL regardless of link_db count
  link.pref_role = BTA_CENTRAL_ROLE_ONLY;
  bta_dm_cb.link_db.count = 1;
  EXPECT_EQ(HCI_ROLE_CENTRAL, bluetooth::legacy::testing::get_target_role(link));
  bta_dm_cb.link_db.count = 2;
  EXPECT_EQ(HCI_ROLE_CENTRAL, bluetooth::legacy::testing::get_target_role(link));

  // BTA_CENTRAL_ROLE_PREF returns HCI_ROLE_CENTRAL if link_db.count > 1, else HCI_ROLE_UNKNOWN
  link.pref_role = BTA_CENTRAL_ROLE_PREF;
  bta_dm_cb.link_db.count = 1;
  EXPECT_EQ(HCI_ROLE_UNKNOWN, bluetooth::legacy::testing::get_target_role(link));
  bta_dm_cb.link_db.count = 2;
  EXPECT_EQ(HCI_ROLE_CENTRAL, bluetooth::legacy::testing::get_target_role(link));

  // BTA_ANY_ROLE returns HCI_ROLE_CENTRAL if link_db.count > 1, else HCI_ROLE_UNKNOWN
  link.pref_role = BTA_ANY_ROLE;
  bta_dm_cb.link_db.count = 1;
  EXPECT_EQ(HCI_ROLE_UNKNOWN, bluetooth::legacy::testing::get_target_role(link));
  bta_dm_cb.link_db.count = 2;
  EXPECT_EQ(HCI_ROLE_CENTRAL, bluetooth::legacy::testing::get_target_role(link));

  // Default/Invalid pref_role returns HCI_ROLE_UNKNOWN
  link.pref_role = static_cast<tBTA_PREF_ROLES>(0xFF);
  bta_dm_cb.link_db.count = 1;
  EXPECT_EQ(HCI_ROLE_UNKNOWN, bluetooth::legacy::testing::get_target_role(link));
  bta_dm_cb.link_db.count = 2;
  EXPECT_EQ(HCI_ROLE_UNKNOWN, bluetooth::legacy::testing::get_target_role(link));

  bta_dm_cb.link_db.count = 0;
}
