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

#include <bluetooth/storage/config_cache.h>
#include <bluetooth/types/string_helpers.h>

#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>

#include "common/numbers.h"
#include "hci/enum_helper.h"

namespace bluetooth {
namespace storage {

// A thin wrapper around ConfigCache and implement more type supports other than std::string
//
// - all SetX methods accept value as copy and std::move() in encouraged
// - all GetX methods return std::optional<X> and std::nullopt if not exist. std::optional<> can be
// treated as bool
class ConfigCacheHelper {
public:
  static ConfigCacheHelper FromConfigCache(ConfigCache& config_cache) {
    return ConfigCacheHelper(config_cache);
  }
  explicit ConfigCacheHelper(ConfigCache& config_cache) : config_cache_(config_cache) {}
  ~ConfigCacheHelper() = default;

  void SetBool(const std::string& section, const std::string& property, bool value);
  std::optional<bool> GetBool(const std::string& section, const std::string& property) const;
  void SetUint64(const std::string& section, const std::string& property, uint64_t value);
  void SetUint32(const std::string& section, const std::string& property, uint32_t value);
  void SetInt64(const std::string& section, const std::string& property, int64_t value);
  void SetInt(const std::string& section, const std::string& property, int value);
  void SetBin(const std::string& section, const std::string& property,
              const std::vector<uint8_t>& value);
  std::optional<std::vector<uint8_t>> GetBin(const std::string& section,
                                             const std::string& property) const;

  template <std::signed_integral T>
  std::optional<T> Get(const std::string& section, const std::string& property);

  template <std::unsigned_integral T>
  std::optional<T> Get(const std::string& section, const std::string& property);

private:
  ConfigCache& config_cache_;
};

extern template std::optional<char> ConfigCacheHelper::Get<char>(const std::string&,
                                                                 const std::string&);
extern template std::optional<int> ConfigCacheHelper::Get<int>(const std::string&,
                                                               const std::string&);
extern template std::optional<long> ConfigCacheHelper::Get<long>(const std::string&,
                                                                 const std::string&);
extern template std::optional<long long> ConfigCacheHelper::Get<long long>(const std::string&,
                                                                           const std::string&);

extern template std::optional<unsigned char> ConfigCacheHelper::Get<unsigned char>(
        const std::string&, const std::string&);
extern template std::optional<unsigned short> ConfigCacheHelper::Get<unsigned short>(
        const std::string&, const std::string&);
extern template std::optional<unsigned int> ConfigCacheHelper::Get<unsigned int>(
        const std::string&, const std::string&);
extern template std::optional<unsigned long> ConfigCacheHelper::Get<unsigned long>(
        const std::string&, const std::string&);
extern template std::optional<unsigned long long> ConfigCacheHelper::Get<unsigned long long>(
        const std::string&, const std::string&);

}  // namespace storage
}  // namespace bluetooth
