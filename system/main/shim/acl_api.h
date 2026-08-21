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

#pragma once

#include <bluetooth/types/address.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/bt_octets.h>

#include <cstddef>
#include <optional>

#include "stack/include/bt_hdr.h"
#include "stack/include/hci_error_code.h"

namespace bluetooth {
namespace shim {

void ACL_CreateClassicConnection(const RawAddress& raw_address, uint16_t clock_offset);
void ACL_CancelClassicConnection(const RawAddress& raw_address);

void ACL_Disconnect(uint16_t handle, bool is_classic, tHCI_STATUS reason, std::string comment);
/**
 * Writes the ACL PDU to controller.
 *
 * Returns the number of HCI Data fragments used to send the PDU to the controller.
 */
size_t ACL_WriteData(uint16_t handle, BT_HDR* p_buf, bool is_le);
void ACL_Flush(uint16_t handle);
void ACL_ConfigureLePrivacy(bool is_le_privacy_enabled);
void ACL_Shutdown();

void ACL_ReadConnectionAddress(uint16_t handle, RawAddress& conn_addr, tBLE_ADDR_TYPE* p_addr_type,
                               bool ota_address);

void ACL_ReadPeerConnectionAddress(uint16_t handle, RawAddress& conn_addr,
                                   tBLE_ADDR_TYPE* p_addr_type, bool ota_address);

std::optional<uint8_t> ACL_GetAdvertisingSetConnectedTo(const RawAddress& addr);
bool ACL_IsLeConnectionUp(const RawAddress& address);

void ACL_ClearFilterAcceptList();
void ACL_SendConnectionParameterUpdateRequest(uint16_t handle, uint16_t conn_int_min,
                                              uint16_t conn_int_max, uint16_t conn_latency,
                                              uint16_t conn_timeout, uint16_t min_ce_len,
                                              uint16_t max_ce_len);
void ACL_LeSubrateRequest(uint16_t hci_handle, uint16_t subrate_min, uint16_t subrate_max,
                          uint16_t max_latency, uint16_t cont_num, uint16_t sup_tout);
void ACL_LeSetDefaultSubrate(uint16_t subrate_min, uint16_t subrate_max, uint16_t max_latency,
                             uint16_t cont_num, uint16_t sup_tout);

void ACL_RemoteNameRequest(const RawAddress& bd_addr, uint8_t page_scan_rep_mode,
                           uint8_t page_scan_mode, uint16_t clock_offset);
void ACL_CancelRemoteNameRequest(const RawAddress& addr);

}  // namespace shim
}  // namespace bluetooth
