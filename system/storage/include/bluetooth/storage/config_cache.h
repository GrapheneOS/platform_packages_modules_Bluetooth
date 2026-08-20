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
#pragma once

#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <queue>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "common/list_map.h"
#include "common/lru_cache.h"
#include "hci/address.h"
#include "os/utils.h"

namespace bluetooth::storage {

// A memory operated section-key-value structured config
//
// A section can be either persistent or temporary. When a section becomes persistent, all its
// properties are written to disk.
//
// A section becomes persistent when a property that is part of persistent_property_names_ is
// written to config cache; A section becomes temporary when all properties that are part of
// persistent_property_names_ is removed
//
// The definition of persistent sections is up to the user and is defined through the
// |persistent_property_names| argument. When these properties are link key properties, then
// persistent sections is equal to bonded devices
//
// This class is thread safe
class ConfigCache {
  friend class Device;

public:
  ConfigCache(size_t temp_device_capacity,
              std::unordered_set<std::string_view> persistent_property_names);
  ConfigCache(ConfigCache&& other);
  ConfigCache(const ConfigCache&) = delete;

  ~ConfigCache() = default;

  ConfigCache& operator=(ConfigCache&& other);
  ConfigCache& operator=(const ConfigCache&) = delete;

  // observers
  bool HasSection(const std::string& section) const;
  bool HasProperty(const std::string& section, const std::string& property) const;
  // Get property, return std::nullopt if section or property does not exist
  std::optional<std::string> GetProperty(const std::string& section,
                                         const std::string& property) const;
  std::optional<bool> GetBool(const std::string& section, const std::string& property) const;
  std::optional<std::vector<uint8_t>> GetBin(const std::string& section,
                                             const std::string& property) const;

  template <std::signed_integral T>
  std::optional<T> Get(const std::string& section, const std::string& property) const;

  template <std::unsigned_integral T>
  std::optional<T> Get(const std::string& section, const std::string& property) const;

  // Returns a copy of persistent device MAC addresses
  std::vector<std::string> GetPersistentSections() const;
  // Return true if a property is part of persistent_property_names_
  bool IsPersistentProperty(const std::string& property) const;
  // Serialize to legacy config format
  std::string SerializeToLegacyFormat() const;
  // Return a copy of pair<section_name, property_value> with property
  struct SectionAndPropertyValue {
    std::string section;
    std::string property;
    bool operator==(const SectionAndPropertyValue& rhs) const {
      return section == rhs.section && property == rhs.property;
    }
    bool operator!=(const SectionAndPropertyValue& rhs) const { return !(*this == rhs); }
  };
  std::vector<SectionAndPropertyValue> GetSectionNamesWithProperty(
          const std::string& property) const;
  // Returns all property names in the specific section.
  std::vector<std::string> GetPropertyNames(const std::string& section) const;

  // modifiers
  // Commit all mutation entries in sequence while holding the config mutex
  void SetProperty(std::string section, std::string property, std::string value,
                   bool notify_change = true);
  void SetBool(const std::string& section, const std::string& property, bool value);
  void SetUint64(const std::string& section, const std::string& property, uint64_t value);
  void SetUint32(const std::string& section, const std::string& property, uint32_t value);
  void SetInt64(const std::string& section, const std::string& property, int64_t value);
  void SetInt(const std::string& section, const std::string& property, int value);
  void SetBin(const std::string& section, const std::string& property,
              const std::vector<uint8_t>& value);
  bool RemoveSection(const std::string& section);
  bool RemoveProperty(const std::string& section, const std::string& property);
  void ConvertEncryptOrDecryptKeyIfNeeded();
  // TODO: have a systematic way of doing this instead of specialized methods
  // Remove sections with |property| set
  void RemoveSectionWithProperty(const std::string& property);
  // Set a callback to notify interested party that a persistent config change has just happened
  void SetPersistentConfigChangedCallback(std::function<void()> persistent_config_changed_callback);

  // Device config specific methods
  // TODO: methods here should be moved to a device specific config cache if this config cache is
  // supposed to be generic Legacy stack has device type inconsistencies, this method is trying to
  // fix it
  bool FixDeviceTypeInconsistencies();

  // static methods
  // Check if section is formatted as a MAC address
  static bool IsDeviceSection(const std::string& section);

  // constants
  static const std::string kDefaultSectionName;

private:
  mutable std::recursive_mutex mutex_;
  // A callback to notify interested party that a persistent config change has just happened, empty
  // by default
  std::function<void()> persistent_config_changed_callback_;
  // A set of property names that if set would make a section persistent and if non of these
  // properties are set, a section would become temporary again
  std::unordered_set<std::string_view> persistent_property_names_;
  // Common section that does not relate to remote device, will be written to disk
  common::ListMap<std::string, common::ListMap<std::string, std::string>> information_sections_;
  // Information about persistent devices, normally paired, will be written to disk
  common::ListMap<std::string, common::ListMap<std::string, std::string>> persistent_devices_;
  // Information about temporary devices, normally unpaired, will not be written to disk, will be
  // evicted automatically if capacity exceeds given value during initialization
  common::LruCache<std::string, common::ListMap<std::string, std::string>> temporary_devices_;

  // Convenience method to check if the callback is valid before calling it
  inline void PersistentConfigChangedCallback() const {
    if (persistent_config_changed_callback_) {
      persistent_config_changed_callback_();
    }
  }
};

extern template std::optional<char> ConfigCache::Get<char>(const std::string&,
                                                           const std::string&) const;
extern template std::optional<int> ConfigCache::Get<int>(const std::string&,
                                                         const std::string&) const;
extern template std::optional<long> ConfigCache::Get<long>(const std::string&,
                                                           const std::string&) const;
extern template std::optional<long long> ConfigCache::Get<long long>(const std::string&,
                                                                     const std::string&) const;

extern template std::optional<unsigned char> ConfigCache::Get<unsigned char>(
        const std::string&, const std::string&) const;
extern template std::optional<unsigned short> ConfigCache::Get<unsigned short>(
        const std::string&, const std::string&) const;
extern template std::optional<unsigned int> ConfigCache::Get<unsigned int>(
        const std::string&, const std::string&) const;
extern template std::optional<unsigned long> ConfigCache::Get<unsigned long>(
        const std::string&, const std::string&) const;
extern template std::optional<unsigned long long> ConfigCache::Get<unsigned long long>(
        const std::string&, const std::string&) const;

}  // namespace bluetooth::storage
