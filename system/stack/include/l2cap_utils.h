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

#pragma once

#include <bluetooth/sysprop.h>

#include <algorithm>
#include <optional>

#include "hci/controller.h"
#include "main/shim/entry.h"

namespace bluetooth {
namespace stack {
namespace l2cap {

constexpr uint16_t L2CAP_LE_MAX_LOCAL_MPS = 1024;

inline uint16_t GetMaxLocalMps() {
  uint16_t raw_mps;
  auto sysprop_mps = android::sysprop::bluetooth::Ble::max_local_mps();

  if (sysprop_mps.has_value()) {
    raw_mps = static_cast<uint16_t>(*sysprop_mps);
  } else {
    raw_mps = shim::GetController()->GetLeBufferSize().le_data_packet_length_;
  }

  return std::clamp<uint16_t>(raw_mps, L2CAP_LE_MIN_MPS, L2CAP_LE_MAX_LOCAL_MPS);
}

}  // namespace l2cap
}  // namespace stack
}  // namespace bluetooth
