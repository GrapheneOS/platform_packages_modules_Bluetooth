/*
 * Copyright 2020 The Android Open Source Project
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

#include "stack/acl/acl.h"

#include <algorithm>
#include <iterator>

void BtmLink::Reset() {
  remote_version_received = false;
  peer_le_features = std::nullopt;
  std::fill(std::begin(peer_lmp_feature_pages), std::end(peer_lmp_feature_pages), BD_FEATURES{});
  std::fill(std::begin(peer_lmp_feature_valid), std::end(peer_lmp_feature_valid), false);
  active_addrt = {};
  link_spec = {};
  link_up_issued = false;
  flush_timeout_in_ticks = 0;
  hci_handle = 0;
  link_super_tout = 0;
  pkt_types_mask = 0;
  disconnect_reason = 0;
  encrypt_state_ = BtmAclEncryptState::kIdle;
  is_encrypted = false;
  link_role = HCI_ROLE_CENTRAL;
  switch_role_failed_attempts = 0;
  remote_version_info = {};
  rs_disc_pending = BTM_SEC_RS_NOT_PENDING;
  switch_role_state_ = BtmAclSwitchKeyState::kIdle;
  sca = 0;
}
