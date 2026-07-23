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
 *   Functions generated:9
 */

#include <bluetooth/types/address.h>

#include "stack/include/avct_api.h"
#include "stack/include/bt_hdr.h"
#include "test/common/mock_functions.h"

AvctResult AVCT_CreateBrowse(uint8_t /* handle */, tAVCT_ROLE /* role */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVCT_CreateConnection(const RawAddress& /* peer_addr */, const tAVCT_CC& /* cc */,
                                 uint8_t* /* p_handle */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
uint16_t AVCT_GetBrowseMtu(uint8_t /* handle */) {
  inc_func_call_count(__func__);
  return 0;
}
uint16_t AVCT_GetPeerMtu(uint8_t /* handle */) {
  inc_func_call_count(__func__);
  return 0;
}
AvctResult AVCT_ControlMsgReq(uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                              BT_HDR* /* p_msg */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVCT_BrowseMsgReq(uint8_t /* handle */, uint8_t /* label */, uint8_t /* cr */,
                             BT_HDR* /* p_msg */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVCT_RemoveBrowse(uint8_t /* handle */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
AvctResult AVCT_RemoveConnection(uint8_t /* handle */) {
  inc_func_call_count(__func__);
  return AvctResult::kSuccess;
}
void AVCT_Deregister(void) { inc_func_call_count(__func__); }
void AVCT_Register() { inc_func_call_count(__func__); }
void AVCT_Dumpsys(int /* fd */) { inc_func_call_count(__func__); }
