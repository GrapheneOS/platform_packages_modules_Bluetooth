/*
 * Copyright 2024 The Android Open Source Project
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

#include <bluetooth/types/address.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>
#include <gtest/gtest.h>

#include <memory>

#include "bta/jv/bta_jv_int.h"
#include "bta_jv_api.h"
#include "osi/fake/fake_osi.h"
#include "osi/include/allocator.h"
#include "stack/include/port_api.h"
#include "stack/include/sdp_status.h"
#include "stack/mock/mock_stack_sdp_legacy_api.h"
#include "test/common/mock_functions.h"

extern std::function<int(uint16_t, uint8_t, bool, uint16_t, const RawAddress&, uint8_t*,
                         tPORT_MGMT_CALLBACK*, uint16_t, RfcommCfgInfo)>
        RFCOMM_CreateConnectionWithSecurity_Fn;
extern std::function<int(uint8_t, uint16_t*)> PORT_GetSecurityMask_Fn;

namespace {
const RawAddress kRawAddress = RawAddress("11:22:33:44:55:66");
const RawAddress kRawAddress2 = RawAddress("77:88:99:aa:bb:cc");
const bluetooth::Uuid kUuid = bluetooth::Uuid::From16Bit(0x1234);
const bluetooth::Uuid kUuid2 = bluetooth::Uuid::From16Bit(0x789a);

constexpr uint32_t kSlotId = 0x1234568;
constexpr uint8_t kScn = 123;

}  // namespace

namespace bluetooth::legacy::testing {

void bta_jv_start_discovery_cback(uint32_t rfcomm_slot_id, const RawAddress& bd_addr,
                                  tSDP_RESULT result);

}  // namespace bluetooth::legacy::testing

class FakeSdp {
public:
  FakeSdp() {
    test::mock::stack_sdp_legacy::api_ = {
            .SDP_InitDiscoveryDb = [](tSDP_DISCOVERY_DB*, uint32_t, uint16_t,
                                      const bluetooth::Uuid*, uint16_t,
                                      const uint16_t*) -> bool { return true; },
            .SDP_CancelServiceSearch = nullptr,
            .SDP_ServiceSearchRequest = nullptr,
            .SDP_ServiceSearchAttributeRequest = nullptr,
            .SDP_ServiceSearchAttributeRequest2 =
                    [](const RawAddress& /* p_bd_addr */, tSDP_DISCOVERY_DB* /* p_db */,
                       base::RepeatingCallback<tSDP_DISC_CMPL_CB> /* complete_callback */) {
                      return true;
                    },
            .SDP_FindServiceInDb = nullptr,
            .SDP_FindServiceUUIDInDb =
                    [](const tSDP_DISCOVERY_DB* /* p_db */, const bluetooth::Uuid& /* uuid */,
                       tSDP_DISC_REC* /* p_start_rec */) -> tSDP_DISC_REC* { return nullptr; },
            .SDP_FindServiceInDb_128bit = nullptr,
            .SDP_FindAttributeInRec = nullptr,
            .SDP_FindServiceUUIDInRec_128bit = nullptr,
            .SDP_FindProtocolListElemInRec =
                    [](const tSDP_DISC_REC* /* p_rec */, uint16_t /* layer_uuid */,
                       tSDP_PROTOCOL_ELEM* /* p_elem */) -> bool { return false; },
            .SDP_FindProfileVersionInRec = nullptr,
            .SDP_FindServiceUUIDInRec = nullptr,
            .SDP_CreateRecord = nullptr,
            .SDP_DeleteRecord = nullptr,
            .SDP_AddAttribute = nullptr,
            .SDP_AddSequence = nullptr,
            .SDP_AddUuidSequence = nullptr,
            .SDP_AddProtocolList = nullptr,
            .SDP_AddAdditionProtoLists = nullptr,
            .SDP_AddProfileDescriptorList = nullptr,
            .SDP_AddLanguageBaseAttrIDList = nullptr,
            .SDP_AddServiceClassIdList = nullptr,
            .SDP_SetLocalDiRecord = nullptr,
            .SDP_DiDiscover = nullptr,
            .SDP_GetNumDiRecords = nullptr,
            .SDP_GetDiRecord = nullptr,
    };
  }

  ~FakeSdp() { test::mock::stack_sdp_legacy::api_ = {}; }
};

class BtaJvMockAndFakeTest : public ::testing::Test {
protected:
  void SetUp() override {
    reset_mock_function_count_map();
    fake_osi_ = std::make_unique<test::fake::FakeOsi>();
    fake_sdp_ = std::make_unique<FakeSdp>();
  }

  void TearDown() override {}

  std::unique_ptr<test::fake::FakeOsi> fake_osi_;
  std::unique_ptr<FakeSdp> fake_sdp_;
};

class BtaJvTest : public BtaJvMockAndFakeTest {
protected:
  void SetUp() override {
    BtaJvMockAndFakeTest::SetUp();
    bta_jv_cb.sdp_cb = {};
  }

  void TearDown() override {
    bta_jv_cb.sdp_cb = {};
    BtaJvMockAndFakeTest::TearDown();
  }
};

TEST_F(BtaJvTest, bta_jv_start_discovery_cback__no_callback) {
  bta_jv_enable(nullptr);
  bluetooth::legacy::testing::bta_jv_start_discovery_cback(0x12345678, kRawAddress,
                                                           tSDP_STATUS::SDP_SUCCESS);
}

TEST_F(BtaJvTest, bta_jv_start_discovery_cback__with_callback_success_no_record) {
  // Ensure that there was an sdp active
  bta_jv_cb.sdp_cb = {
          .sdp_active = true,
          .bd_addr = kRawAddress,
          .uuid = kUuid,
  };
  bta_jv_enable([](tBTA_JV_EVT event, tBTA_JV* p_data, uint32_t id) {
    switch (event) {
      case BTA_JV_DISCOVERY_COMP_EVT:
        ASSERT_EQ(p_data->disc_comp.status, tBTA_JV_STATUS::FAILURE);
        ASSERT_EQ(kSlotId, id);
        break;

      case BTA_JV_ENABLE_EVT:
        ASSERT_EQ(p_data->disc_comp.status, tBTA_JV_STATUS::SUCCESS);
        ASSERT_EQ(0U, id);
        break;

      default:
        FAIL();
    }
  });
  bluetooth::legacy::testing::bta_jv_start_discovery_cback(kSlotId, kRawAddress,
                                                           tSDP_STATUS::SDP_SUCCESS);
}

TEST_F(BtaJvTest, bta_jv_start_discovery_cback__with_callback_success_with_record) {
  static tSDP_DISC_REC sdp_disc_rec = {
          .p_first_attr = nullptr,
          .p_next_rec = nullptr,
          .time_read = 1,
          .remote_bd_addr = RawAddress::kAny,
  };

  test::mock::stack_sdp_legacy::api_.SDP_FindServiceUUIDInDb =
          [](const tSDP_DISCOVERY_DB* /* p_db */, const bluetooth::Uuid& /* uuid */,
             tSDP_DISC_REC* /* p_start_rec */) -> tSDP_DISC_REC* { return &sdp_disc_rec; };

  test::mock::stack_sdp_legacy::api_.SDP_FindProtocolListElemInRec =
          [](const tSDP_DISC_REC* /* p_rec */, uint16_t /* layer_uuid */,
             tSDP_PROTOCOL_ELEM* p_elem) -> bool {
    p_elem->params[0] = (uint16_t)kScn;
    return true;
  };

  // Ensure that there was an sdp active
  bta_jv_cb.sdp_cb = {
          .sdp_active = true,
          .bd_addr = kRawAddress,
          .uuid = kUuid,
  };
  bta_jv_enable([](tBTA_JV_EVT event, tBTA_JV* p_data, uint32_t id) {
    switch (event) {
      case BTA_JV_DISCOVERY_COMP_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::SUCCESS, p_data->disc_comp.status);
        ASSERT_EQ(kScn, p_data->disc_comp.scn);
        ASSERT_EQ(kSlotId, id);
        break;

      case BTA_JV_ENABLE_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::SUCCESS, p_data->disc_comp.status);
        ASSERT_EQ(0U, id);
        break;

      default:
        FAIL();
    }
  });
  bluetooth::legacy::testing::bta_jv_start_discovery_cback(kSlotId, kRawAddress,
                                                           tSDP_STATUS::SDP_SUCCESS);
}

TEST_F(BtaJvTest, bta_jv_start_discovery_cback__with_callback_failure) {
  tSDP_RESULT result = tSDP_STATUS::SDP_CONN_FAILED;

  // Ensure that there was an sdp active
  bta_jv_cb.sdp_cb = {
          .sdp_active = true,
          .bd_addr = kRawAddress,
          .uuid = kUuid,
  };
  bta_jv_enable([](tBTA_JV_EVT event, tBTA_JV* p_data, uint32_t id) {
    switch (event) {
      case BTA_JV_DISCOVERY_COMP_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::FAILURE, p_data->disc_comp.status);
        ASSERT_EQ(kSlotId, id);
        break;

      case BTA_JV_ENABLE_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::SUCCESS, p_data->disc_comp.status);
        ASSERT_EQ(0U, id);
        break;

      default:
        FAIL();
    }
  });
  bluetooth::legacy::testing::bta_jv_start_discovery_cback(kSlotId, kRawAddress, result);
}

TEST_F(BtaJvTest, bta_jv_start_discovery__idle) {
  bluetooth::Uuid uuid_list[1] = {
          kUuid,
  };
  uint16_t num_uuid = (uint16_t)(sizeof(uuid_list) / sizeof(uuid_list[0]));

  bta_jv_start_discovery(kRawAddress, num_uuid, uuid_list, kSlotId);

  ASSERT_EQ(true, bta_jv_cb.sdp_cb.sdp_active);
  ASSERT_EQ(kRawAddress, bta_jv_cb.sdp_cb.bd_addr);
  ASSERT_EQ(kUuid, bta_jv_cb.sdp_cb.uuid);
}

TEST_F(BtaJvTest, bta_jv_start_discovery__idle_failed_to_start) {
  bluetooth::Uuid uuid_list[1] = {
          kUuid,
  };
  uint16_t num_uuid = (uint16_t)(sizeof(uuid_list) / sizeof(uuid_list[0]));

  test::mock::stack_sdp_legacy::api_.SDP_ServiceSearchAttributeRequest2 =
          [](const RawAddress& /* p_bd_addr */, tSDP_DISCOVERY_DB* /* p_db */,
             base::RepeatingCallback<tSDP_DISC_CMPL_CB> /* complete_callback */) { return false; };

  bta_jv_enable([](tBTA_JV_EVT event, tBTA_JV* p_data, uint32_t id) {
    switch (event) {
      case BTA_JV_DISCOVERY_COMP_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::FAILURE, p_data->disc_comp.status);
        ASSERT_EQ(kSlotId, id);
        break;

      case BTA_JV_ENABLE_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::SUCCESS, p_data->disc_comp.status);
        ASSERT_EQ(0U, id);
        break;

      default:
        FAIL();
    }
  });
  bta_jv_start_discovery(kRawAddress2, num_uuid, uuid_list, kSlotId);

  ASSERT_EQ(false, bta_jv_cb.sdp_cb.sdp_active);
  ASSERT_EQ(RawAddress::kEmpty, bta_jv_cb.sdp_cb.bd_addr);
  ASSERT_EQ(bluetooth::Uuid::kEmpty, bta_jv_cb.sdp_cb.uuid);
}

TEST_F(BtaJvTest, bta_jv_start_discovery__already_active) {
  bta_jv_cb.sdp_cb = {
          .sdp_active = true,
          .bd_addr = kRawAddress,
          .uuid = kUuid,
  };

  bluetooth::Uuid uuid_list[1] = {
          kUuid2,
  };
  uint16_t num_uuid = (uint16_t)(sizeof(uuid_list) / sizeof(uuid_list[0]));

  bta_jv_enable([](tBTA_JV_EVT event, tBTA_JV* p_data, uint32_t id) {
    switch (event) {
      case BTA_JV_DISCOVERY_COMP_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::BUSY, p_data->disc_comp.status);
        ASSERT_EQ(kSlotId, id);
        break;

      case BTA_JV_ENABLE_EVT:
        ASSERT_EQ(tBTA_JV_STATUS::SUCCESS, p_data->disc_comp.status);
        ASSERT_EQ(0U, id);
        break;

      default:
        FAIL();
    }
  });
  bta_jv_start_discovery(kRawAddress2, num_uuid, uuid_list, kSlotId);

  ASSERT_EQ(true, bta_jv_cb.sdp_cb.sdp_active);
  ASSERT_EQ(kRawAddress, bta_jv_cb.sdp_cb.bd_addr);
  ASSERT_EQ(kUuid, bta_jv_cb.sdp_cb.uuid);
}

TEST_F(BtaJvTest, bta_jv_rfcomm_start_server__persist_cfg) {
  uint8_t local_scn = 1;
  uint8_t max_session = 2;
  uint32_t rfcomm_slot_id = 0x1234;
  RfcommCfgInfo cfg = {.init_credit_present = true, .init_credit = 10};
  uint32_t app_uid = 5678;

  tPORT_MGMT_CALLBACK* captured_mgmt_cb = nullptr;
  uint8_t server_handle = 10;

  RFCOMM_CreateConnectionWithSecurity_Fn =
          [&](uint16_t /* uuid */, uint8_t scn, bool is_server, uint16_t /* mtu */,
              const RawAddress& /* bd_addr */, uint8_t* p_handle,
              tPORT_MGMT_CALLBACK* p_mgmt_callback, uint16_t /* sec_mask */, RfcommCfgInfo cfg_in) {
            EXPECT_EQ(scn, local_scn);
            EXPECT_TRUE(is_server);
            EXPECT_EQ(cfg_in.init_credit_present, cfg.init_credit_present);
            EXPECT_EQ(cfg_in.init_credit, cfg.init_credit);
            *p_handle = server_handle;
            captured_mgmt_cb = p_mgmt_callback;
            return PORT_SUCCESS;
          };

  PORT_GetSecurityMask_Fn = [](uint8_t /* handle */, uint16_t* sec_mask) {
    *sec_mask = 0;
    return PORT_SUCCESS;
  };

  bta_jv_rfcomm_start_server(
          0, local_scn, max_session,
          [](tBTA_JV_EVT event, tBTA_JV* p_data, uint32_t /* id */) {
            if (event == BTA_JV_RFCOMM_START_EVT) {
              EXPECT_EQ(p_data->rfc_start.status, tBTA_JV_STATUS::SUCCESS);
            }
            return (uint32_t)0;
          },
          rfcomm_slot_id, cfg, app_uid);

  ASSERT_NE(captured_mgmt_cb, nullptr);

  // Now simulate a connection opened to trigger bta_jv_add_rfc_port
  bool second_call_happened = false;
  uint8_t next_handle = 11;
  RFCOMM_CreateConnectionWithSecurity_Fn = [&](uint16_t /* uuid */, uint8_t scn, bool is_server,
                                               uint16_t /* mtu */, const RawAddress& /* bd_addr */,
                                               uint8_t* p_handle,
                                               tPORT_MGMT_CALLBACK* /* p_mgmt_callback */,
                                               uint16_t /* sec_mask */, RfcommCfgInfo cfg_in) {
    EXPECT_EQ(scn, local_scn);
    EXPECT_TRUE(is_server);
    // THIS IS THE KEY CHECK: it should use the persisted cfg
    EXPECT_EQ(cfg_in.init_credit_present, cfg.init_credit_present);
    EXPECT_EQ(cfg_in.init_credit, cfg.init_credit);
    *p_handle = next_handle;
    second_call_happened = true;
    return PORT_SUCCESS;
  };

  captured_mgmt_cb(PORT_SUCCESS, server_handle);

  EXPECT_TRUE(second_call_happened);

  // Cleanup
  RFCOMM_CreateConnectionWithSecurity_Fn = {};
  PORT_GetSecurityMask_Fn = {};
}

TEST_F(BtaJvTest, bta_jv_enable__scn_search_index_flag_enabled) {
  // Verifies that when the rfcomm_allow_scn_1_allocation flag is enabled,
  // bta_jv_enable initializes scn_search_index to 0, allowing SCN 1 to be dynamically allocated.
  set_com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation(true);
  bta_jv_enable(nullptr);
  EXPECT_EQ(0, bta_jv_cb.scn_search_index);
}

TEST_F(BtaJvTest, bta_jv_enable__scn_search_index_flag_disabled) {
  // Verifies that when the rfcomm_allow_scn_1_allocation flag is disabled,
  // bta_jv_enable initializes scn_search_index to 1 (reserving SCN 1).
  set_com_android_bluetooth_flags_rfcomm_allow_scn_1_allocation(false);
  bta_jv_enable(nullptr);
  EXPECT_EQ(1, bta_jv_cb.scn_search_index);
}

