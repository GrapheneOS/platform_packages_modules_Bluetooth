/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include <bluetooth/log.h>
#include <bluetooth/storage/config_cache_helper.h>
#include <bluetooth/storage/device.h>

#include <unordered_set>

namespace bluetooth::storage {

const std::unordered_set<std::string_view> Device::kLinkKeyProperties = {
        "LinkKey", "LE_KEY_PENC", "LE_KEY_PID", "LE_KEY_PCSRK", "LE_KEY_LENC", "LE_KEY_LCSRK"};

Device::Device(ConfigCache* config, const hci::Address& key_address)
    : config_(config), section_(key_address.ToString()) {}

void Device::SetDeviceTypeAndAddressType(hci::DeviceType device_type,
                                         hci::AddressType address_type) {
  std::lock_guard<std::recursive_mutex> lock(config_->mutex_);
  SetDeviceType(device_type);
  SetAddressType(address_type);
}

}  // namespace bluetooth::storage
