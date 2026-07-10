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
 *   Functions generated:14
 */

#include <bluetooth/types/address.h>

#include "stack/avrc/avrc_int.h"
#include "stack/include/avrc_api.h"
#include "stack/include/bt_hdr.h"
#include "test/common/mock_functions.h"

bool avrcp_controller_cover_art_enabled() {
  inc_func_call_count(__func__);
  return true;
}

bool avrcp_controller_browsing_enabled() {
  inc_func_call_count(__func__);
  return true;
}

bool avrcp_controller_absolute_volume_enabled() {
  inc_func_call_count(__func__);
  return true;
}

bool avrcp_target_absolute_volume_enabled() {
  inc_func_call_count(__func__);
  return true;
}

AvctResult AVRC_Close(uint8_t /* handle */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVRC_CloseBrowse(uint8_t /* handle */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
uint16_t AVRC_GetControlProfileVersion() {
  inc_func_call_count(__func__);
  return 0;
}
uint16_t AVRC_GetProfileVersion() {
  inc_func_call_count(__func__);
  return 0;
}
AvctResult AVRC_MsgReq(uint8_t /* handle */, uint8_t /* label */, uint8_t /* ctype */,
                       BT_HDR* /* p_pkt */, bool /* vendor_header_present */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVRC_Open(uint8_t* /* p_handle */, tAVRC_CONN_CB* /* p_ccb */,
                     const RawAddress& /* peer_addr */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVRC_OpenBrowse(uint8_t /* handle */, tAVCT_ROLE /* conn_role */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
void AVRC_SaveControllerVersion(const RawAddress& /* bdaddr */, uint16_t /* version */) {
  inc_func_call_count(__func__);
}

void AVRC_UpdateCcb(RawAddress /* addr */, uint32_t /* company_id */) {
  inc_func_call_count(__func__);
}

AvctResult AVRC_PassCmd(uint8_t /* handle */, uint8_t /* label */, tAVRC_MSG_PASS* /* p_msg */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVRC_PassRsp(uint8_t /* handle */, uint8_t /* label */, tAVRC_MSG_PASS* /* p_msg */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
void avrc_flush_cmd_q(uint8_t /* handle */) { inc_func_call_count(__func__); }
void avrc_send_next_vendor_cmd(uint8_t /* handle */) { inc_func_call_count(__func__); }
