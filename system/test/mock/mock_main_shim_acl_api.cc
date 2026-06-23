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

/*
 * Generated mock file from original source file
 *   Functions generated:5
 */

#include <bluetooth/types/address.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/bt_octets.h>

#include <cstddef>
#include <cstdint>
#include <string>

#include "main/shim/acl_api.h"
#include "stack/include/bt_hdr.h"
#include "test/common/mock_functions.h"

void bluetooth::shim::ACL_CreateClassicConnection(const RawAddress& /* raw_address */,
                                                  uint16_t /* clock_offset */) {
  inc_func_call_count(__func__);
}
void bluetooth::shim::ACL_CancelClassicConnection(const RawAddress& /* raw_address */) {
  inc_func_call_count(__func__);
}
void bluetooth::shim::ACL_ConfigureLePrivacy(bool /* is_le_privacy_enabled */) {
  inc_func_call_count(__func__);
}
size_t bluetooth::shim::ACL_WriteData(uint16_t /* handle */, BT_HDR* /* p_buf */,
                                      bool /* is_le */) {
  inc_func_call_count(__func__);
  return 0;
}
void bluetooth::shim::ACL_Flush(uint16_t /* handle */) { inc_func_call_count(__func__); }
void bluetooth::shim::ACL_Disconnect(uint16_t /* handle */, bool /* is_classic */,
                                     tHCI_STATUS /* reason */, std::string /* comment */) {
  inc_func_call_count(__func__);
}
void bluetooth::shim::ACL_ReadConnectionAddress(uint16_t /* handle */, RawAddress& /* conn_addr */,
                                                tBLE_ADDR_TYPE* /* p_addr_type */,
                                                bool /* ota_address */) {
  inc_func_call_count(__func__);
}
void bluetooth::shim::ACL_ReadPeerConnectionAddress(uint16_t /* handle */,
                                                    RawAddress& /* conn_addr */,
                                                    tBLE_ADDR_TYPE* /* p_addr_type */,
                                                    bool /* ota_address */) {
  inc_func_call_count(__func__);
}
std::optional<uint8_t> bluetooth::shim::ACL_GetAdvertisingSetConnectedTo(
        const RawAddress& /* addr */) {
  inc_func_call_count(__func__);
  return std::nullopt;
}

bool bluetooth::shim::ACL_IsLeConnectionUp(const RawAddress& /* address */) {
  inc_func_call_count(__func__);
  return false;
}

void bluetooth::shim::ACL_LeSubrateRequest(uint16_t /* hci_handle */, uint16_t /* subrate_min */,
                                           uint16_t /* subrate_max */, uint16_t /* max_latency */,
                                           uint16_t /* cont_num */, uint16_t /* sup_tout */) {
  inc_func_call_count(__func__);
}

void bluetooth::shim::ACL_LeSetDefaultSubrate(uint16_t /* subrate_min */,
                                              uint16_t /* subrate_max */,
                                              uint16_t /* max_latency */, uint16_t /* cont_num */,
                                              uint16_t /* sup_tout */) {
  inc_func_call_count(__func__);
}

void bluetooth::shim::ACL_Shutdown() { inc_func_call_count(__func__); }

void bluetooth::shim::ACL_SendConnectionParameterUpdateRequest(
        uint16_t /* hci_handle */, uint16_t /* conn_int_min */, uint16_t /* conn_int_max */,
        uint16_t /* conn_latency */, uint16_t /* conn_timeout */, uint16_t /* min_ce_len */,
        uint16_t /* max_ce_len */) {
  inc_func_call_count(__func__);
}
void bluetooth::shim::ACL_CancelRemoteNameRequest(const RawAddress& /* addr */) {
  inc_func_call_count(__func__);
}
void bluetooth::shim::ACL_RemoteNameRequest(const RawAddress& /* addr */,
                                            uint8_t /* page_scan_rep_mode */,
                                            uint8_t /* page_scan_mode */,
                                            uint16_t /* clock_offset */) {
  inc_func_call_count(__func__);
}
