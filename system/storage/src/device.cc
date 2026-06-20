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
#include <bluetooth/storage/le_device.h>

#include <algorithm>
#include <limits>

namespace bluetooth {
namespace storage {

using hci::DeviceType;

namespace {
// TODO(siyuanh): also defined in storage/le_device.cc
const std::string kLeIdentityAddressKey = "LeIdentityAddr";
const std::string kLeLegacyPseudoAddr = "LeLegacyPseudoAddr";

std::string GetConfigSection(ConfigCache* config, const hci::Address& key_address,
                             Device::ConfigKeyAddressType key_address_type) {
  log::assert_that(config != nullptr, "config cannot be null");
  log::assert_that(!key_address.IsEmpty(), "key_address cannot be empty");
  // assume lower case
  auto key_address_string = key_address.ToString();
  switch (key_address_type) {
    case Device::ConfigKeyAddressType::LEGACY_KEY_ADDRESS:
    case Device::ConfigKeyAddressType::CLASSIC_ADDRESS:
      return key_address_string;
    case Device::ConfigKeyAddressType::LE_IDENTITY_ADDRESS:
      for (const auto& section_and_property :
           config->GetSectionNamesWithProperty(kLeIdentityAddressKey)) {
        if (section_and_property.property == key_address_string) {
          return section_and_property.section;
        }
      }
      return key_address_string;
    case Device::ConfigKeyAddressType::LE_LEGACY_PSEUDO_ADDRESS:
      for (const auto& section_and_property :
           config->GetSectionNamesWithProperty(kLeLegacyPseudoAddr)) {
        if (section_and_property.property == key_address_string) {
          return section_and_property.section;
        }
      }
      // One cannot create a new device just using LE legacy pseudo address
      [[fallthrough]];
    default:
      log::fatal("Unknown key_address_type {}", static_cast<int>(key_address_type));
      return "";
  }
}

}  // namespace

const std::unordered_set<std::string_view> Device::kLinkKeyProperties = {
        "LinkKey", "LE_KEY_PENC", "LE_KEY_PID", "LE_KEY_PCSRK", "LE_KEY_LENC", "LE_KEY_LCSRK"};

Device::Device(ConfigCache* config, const hci::Address& key_address,
               ConfigKeyAddressType key_address_type)
    : Device(config, GetConfigSection(config, key_address, key_address_type)) {}

Device::Device(ConfigCache* config, std::string section)
    : config_(config), section_(std::move(section)) {}

LeDevice Device::Le() {
  auto device_type = GetDeviceType();
  log::assert_that(device_type.has_value(), "assert failed: device_type.has_value()");
  log::assert_that(
          device_type == DeviceType::LE || device_type == DeviceType::DUAL,
          "assert failed: device_type == DeviceType::LE || device_type == DeviceType::DUAL");
  return LeDevice(config_, section_);
}

void Device::SetDeviceTypeAndAddressType(hci::DeviceType device_type,
                                         hci::AddressType address_type) {
  std::lock_guard<std::recursive_mutex> lock(config_->mutex_);
  SetDeviceType(device_type);
  Le().SetAddressType(address_type);
}

hci::Address Device::GetAddress() const {
  // section name of a device is its address
  auto addr = hci::Address::FromString(section_);
  log::assert_that(addr.has_value(), "assert failed: addr.has_value()");
  return addr.value();
}

}  // namespace storage
}  // namespace bluetooth
