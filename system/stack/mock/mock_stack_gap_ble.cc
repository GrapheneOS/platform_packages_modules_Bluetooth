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

/*
 * Generated mock file from original source file
 *   Functions generated:6
 */

#include <bluetooth/types/address.h>

#include <cstdint>

#include "stack/gap/gap_int.h"
#include "stack/include/gap_api.h"
#include "test/common/mock_functions.h"

bool GAP_BleCancelReadPeerDevName(const RawAddress& /* peer_bda */) {
  inc_func_call_count(__func__);
  return false;
}
bool GAP_BleReadPeerDevName(const RawAddress& /* peer_bda */, tGAP_BLE_CMPL_CBACK* /* p_cback */) {
  inc_func_call_count(__func__);
  return false;
}
tGAP_BLE_CMPL_CBACK* gap_ble_read_peer_appearance_cb = nullptr;

bool GAP_BleReadPeerAppearance(const RawAddress& /* peer_bda */,
                               tGAP_BLE_CMPL_CBACK* p_cback) {
  inc_func_call_count(__func__);
  gap_ble_read_peer_appearance_cb = p_cback;
  return true;
}
bool GAP_BleReadPeerPrefConnParams(const RawAddress& /* peer_bda */) {
  inc_func_call_count(__func__);
  return false;
}
void GAP_BleAttrDBUpdate(uint16_t /* attr_uuid */, tGAP_BLE_ATTR_VALUE* /* p_value */) {
  inc_func_call_count(__func__);
}
void gap_attr_db_init(void) { inc_func_call_count(__func__); }
