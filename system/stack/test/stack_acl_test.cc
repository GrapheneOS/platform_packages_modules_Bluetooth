/*
 * Copyright 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0(the "License");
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
#include <bluetooth/types/hci_role.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>

#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_dm_acl.h"
#include "bta/sys/bta_sys.h"
#include "hci/controller_mock.h"
#include "stack/acl/acl.h"
#include "stack/btm/btm_device_record.h"
#include "stack/btm/btm_int_types.h"
#include "stack/btm/internal/btm_api.h"
#include "stack/include/acl_api.h"
#include "stack/include/acl_hci_link_interface.h"
#include "stack/include/hcidefs.h"
#include "test/common/mock_functions.h"
#include "test/mock/mock_main_shim_entry.h"

tBTM_CB btm_cb;

// TODO: remove dependency on BTA symbols
void BTA_dm_acl_up(const AclLinkSpec&, uint16_t, bool) {}
void BTA_dm_acl_up_failed(const AclLinkSpec&, tHCI_STATUS, bool) {}
void BTA_dm_acl_down(const AclLinkSpec&) {}
void BTA_dm_report_role_change(RawAddress, tHCI_ROLE, tHCI_STATUS) {}
void BTA_dm_notify_remote_features_complete(RawAddress) {}
void bta_gattc_continue_discovery_if_needed(const RawAddress&, uint16_t) {}
void bta_sys_notify_collision(const RawAddress&) {}

namespace {
const RawAddress kRawAddress = RawAddress("11:22:33:44:55:66");
}  // namespace

namespace bluetooth {
namespace testing {

std::set<const RawAddress> copy_of_connected_with_both_public_and_random_set();

}  // namespace testing
}  // namespace bluetooth

class StackAclTest : public testing::Test {
protected:
  void SetUp() override {
    reset_mock_function_count_map();
    bluetooth::hci::testing::mock_controller_ =
            std::make_unique<bluetooth::hci::testing::MockController>();
  }
  void TearDown() override { bluetooth::hci::testing::mock_controller_.reset(); }

  BtmDevice btm_device_;
};

TEST_F(StackAclTest, nop) {}

TEST_F(StackAclTest, acl_process_extended_features) {
  const uint16_t hci_handle = 0x123;
  const tBT_TRANSPORT transport = BT_TRANSPORT_LE;
  const tHCI_ROLE link_role = HCI_ROLE_CENTRAL;
  const AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
                                 .transport = transport};

  btm_acl_created(link_spec, hci_handle, link_role);
  BtmLink* link = btm_acl_for_bda(kRawAddress, transport);
  ASSERT_NE(nullptr, link);

  // Handle typical case
  {
    const uint8_t max_page = 3;
    std::fill_n(link->peer_lmp_feature_valid, HCI_EXT_FEATURES_PAGE_MAX + 1, false);
    acl_process_extended_features(hci_handle, 1, max_page, 0xf123456789abcde);
    acl_process_extended_features(hci_handle, 2, max_page, 0xef123456789abcd);
    acl_process_extended_features(hci_handle, 3, max_page, 0xdef123456789abc);

    /* page 0 is the standard feature set */
    ASSERT_FALSE(link->peer_lmp_feature_valid[0]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[1]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[2]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[3]);
  }

  // Handle extreme case
  {
    const uint8_t max_page = 255;
    std::fill_n(link->peer_lmp_feature_valid, HCI_EXT_FEATURES_PAGE_MAX + 1, false);
    for (int i = 1; i < HCI_EXT_FEATURES_PAGE_MAX + 1; i++) {
      acl_process_extended_features(hci_handle, static_cast<uint8_t>(i), max_page,
                                    0x123456789abcdef);
    }
    /* page 0 is the standard feature set */
    ASSERT_FALSE(link->peer_lmp_feature_valid[0]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[1]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[2]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[3]);
  }

  // Handle case where device returns max page of zero
  {
    std::fill_n(link->peer_lmp_feature_valid, HCI_EXT_FEATURES_PAGE_MAX + 1, false);
    acl_process_extended_features(hci_handle, 1, 0, 0xdef123456789abc);
    ASSERT_FALSE(link->peer_lmp_feature_valid[0]);
    ASSERT_TRUE(link->peer_lmp_feature_valid[1]);
    ASSERT_FALSE(link->peer_lmp_feature_valid[2]);
    ASSERT_FALSE(link->peer_lmp_feature_valid[3]);
  }

  btm_acl_removed(hci_handle);
}

TEST_F(StackAclTest, acl_peer_supports_cis_parameter_update) {
  const uint16_t hci_handle = 0x123;
  const tBT_TRANSPORT transport = BT_TRANSPORT_LE;
  const tHCI_ROLE link_role = HCI_ROLE_CENTRAL;
  const AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = kRawAddress},
                                 .transport = transport};

  // 1. ACL not found -> should return nullopt
  ASSERT_EQ(std::nullopt, acl_peer_supports_cis_parameter_update(kRawAddress));
  ASSERT_EQ(std::nullopt, acl_peer_supports_cis_transport_latency_change(kRawAddress));

  // Create ACL
  btm_acl_created(link_spec, hci_handle, link_role);

  // 2. ACL found but features not ready -> should return nullopt
  ASSERT_EQ(std::nullopt, acl_peer_supports_cis_parameter_update(kRawAddress));
  ASSERT_EQ(std::nullopt, acl_peer_supports_cis_transport_latency_change(kRawAddress));

  // Set features: both unsupported
  uint8_t features[8] = {0};
  acl_set_peer_le_features_from_handle(hci_handle, features);
  ASSERT_EQ(std::optional<bool>(false), acl_peer_supports_cis_parameter_update(kRawAddress));
  ASSERT_EQ(std::optional<bool>(false),
            acl_peer_supports_cis_transport_latency_change(kRawAddress));

  // Set features: parameter update supported (both controller and host bits)
  features[7] = 0x40 | 0x20;
  acl_set_peer_le_features_from_handle(hci_handle, features);
  ASSERT_EQ(std::optional<bool>(true), acl_peer_supports_cis_parameter_update(kRawAddress));
  ASSERT_EQ(std::optional<bool>(false),
            acl_peer_supports_cis_transport_latency_change(kRawAddress));

  // Set features: latency change supported (both bits)
  features[7] = 0;  // reset parameter update
  features[6] = 0x20 | 0x10;
  acl_set_peer_le_features_from_handle(hci_handle, features);
  ASSERT_EQ(std::optional<bool>(false), acl_peer_supports_cis_parameter_update(kRawAddress));
  ASSERT_EQ(std::optional<bool>(true), acl_peer_supports_cis_transport_latency_change(kRawAddress));

  // Set features: both supported
  features[7] = 0x40 | 0x20;
  features[6] = 0x20 | 0x10;
  acl_set_peer_le_features_from_handle(hci_handle, features);
  ASSERT_EQ(std::optional<bool>(true), acl_peer_supports_cis_parameter_update(kRawAddress));
  ASSERT_EQ(std::optional<bool>(true), acl_peer_supports_cis_transport_latency_change(kRawAddress));

  // Clean up ACL
  btm_acl_removed(hci_handle);
}
