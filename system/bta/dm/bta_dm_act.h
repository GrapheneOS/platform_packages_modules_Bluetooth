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

#pragma once

#include <optional>

#include <bluetooth/types/acl_link_spec.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/hci_role.h>

#include "bta/dm/bta_dm_int.h"

void bta_dm_process_remove_device_no_callback(const RawAddress& bd_addr);
void bta_dm_process_remove_device(const RawAddress& bd_addr);

BtaDmLink* find_link(const RawAddress& bd_addr, tBT_TRANSPORT /* transport */);

namespace bluetooth::legacy::testing {
void bta_dm_init_cb(void);
void bta_dm_acl_down(const AclLinkSpec& link_spec);
void bta_dm_acl_up(const AclLinkSpec& link_spec, uint16_t acl_handle);
BtaDmLink* allocate_link_for(const RawAddress& bd_addr, tBT_TRANSPORT transport);
void bta_dm_set_default_preferred_role_for_testing(
        std::optional<tBTA_PREF_ROLES> preferred_role);
tHCI_ROLE get_target_role(const BtaDmLink& link);
}  // namespace bluetooth::legacy::testing
