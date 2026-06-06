/*
 * Copyright (C) 2026 The Android Open Source Project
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

#define LOG_TAG "bluetooth-rs-sys"

#include "stack_gap.h"

#include <algorithm>

#include "osi/include/allocator.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/gap_api.h"
#include "stack/include/l2cap_types.h"
#include "stack/include/main_thread.h"

void stack_gap_sys_write(uint16_t gap_handle, uint8_t const* data, uint16_t len) {
  BT_HDR* p_msg = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + L2CAP_MIN_OFFSET + len);
  p_msg->offset = L2CAP_MIN_OFFSET;
  p_msg->len = len;

  std::copy(data, data + len, p_msg->data + L2CAP_MIN_OFFSET);

  do_in_main_thread(base::BindOnce(
          [](uint16_t gap_handle, BT_HDR* p_msg) {
            uint16_t result = GAP_ConnWriteData(gap_handle, p_msg);
            if (result != BT_PASS) {
              bluetooth::log::error("GAP_ConnWriteData failed with status {}", result);
            }
          },
          gap_handle, p_msg));
}
