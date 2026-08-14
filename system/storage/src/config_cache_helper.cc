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
#include <bluetooth/types/string_helpers.h>

#include "common/numbers.h"

namespace bluetooth {
namespace storage {

void ConfigCacheHelper::SetBool(const std::string& section, const std::string& property,
                                bool value) {
  config_cache_.SetProperty(section, property, value ? "true" : "false");
}

std::optional<bool> ConfigCacheHelper::GetBool(const std::string& section,
                                               const std::string& property) const {
  auto value_str = config_cache_.GetProperty(section, property);
  if (!value_str) {
    return std::nullopt;
  }
  if (*value_str == "true") {
    return true;
  } else if (*value_str == "false") {
    return false;
  } else {
    return std::nullopt;
  }
}

void ConfigCacheHelper::SetUint64(const std::string& section, const std::string& property,
                                  uint64_t value) {
  config_cache_.SetProperty(section, property, std::to_string(value));
}

void ConfigCacheHelper::SetUint32(const std::string& section, const std::string& property,
                                  uint32_t value) {
  config_cache_.SetProperty(section, property, std::to_string(value));
}

void ConfigCacheHelper::SetInt64(const std::string& section, const std::string& property,
                                 int64_t value) {
  config_cache_.SetProperty(section, property, std::to_string(value));
}

void ConfigCacheHelper::SetInt(const std::string& section, const std::string& property, int value) {
  config_cache_.SetProperty(section, property, std::to_string(value));
}

void ConfigCacheHelper::SetBin(const std::string& section, const std::string& property,
                               const std::vector<uint8_t>& value) {
  config_cache_.SetProperty(section, property, common::ToHexString(value));
}

std::optional<std::vector<uint8_t>> ConfigCacheHelper::GetBin(const std::string& section,
                                                              const std::string& property) const {
  auto value_str = config_cache_.GetProperty(section, property);
  if (!value_str) {
    return std::nullopt;
  }
  auto value = common::FromHexString(*value_str);
  if (!value) {
    log::warn("value_str cannot be parsed to std::vector<uint8_t>");
  }
  return value;
}

template <std::signed_integral T>
std::optional<T> ConfigCacheHelper::Get(const std::string& section, const std::string& property) {
  auto value_str = config_cache_.GetProperty(section, property);
  if (!value_str) {
    return std::nullopt;
  }
  auto value = common::Int64FromString(*value_str);
  if (!value) {
    return std::nullopt;
  }
  if (!common::IsNumberInNumericLimits<T>(*value)) {
    return std::nullopt;
  }
  return static_cast<T>(*value);
}

template std::optional<char> ConfigCacheHelper::Get<char>(const std::string&, const std::string&);
template std::optional<int> ConfigCacheHelper::Get<int>(const std::string&, const std::string&);
template std::optional<long> ConfigCacheHelper::Get<long>(const std::string&, const std::string&);
template std::optional<long long> ConfigCacheHelper::Get<long long>(const std::string&,
                                                                    const std::string&);

template <std::unsigned_integral T>
std::optional<T> ConfigCacheHelper::Get(const std::string& section, const std::string& property) {
  auto value_str = config_cache_.GetProperty(section, property);
  if (!value_str) {
    return std::nullopt;
  }
  auto value = common::Uint64FromString(*value_str);
  if (!value) {
    return std::nullopt;
  }
  if (!common::IsNumberInNumericLimits<T>(*value)) {
    return std::nullopt;
  }
  return static_cast<T>(*value);
}

template std::optional<unsigned char> ConfigCacheHelper::Get<unsigned char>(const std::string&,
                                                                            const std::string&);
template std::optional<unsigned short> ConfigCacheHelper::Get<unsigned short>(const std::string&,
                                                                              const std::string&);
template std::optional<unsigned int> ConfigCacheHelper::Get<unsigned int>(const std::string&,
                                                                          const std::string&);
template std::optional<unsigned long> ConfigCacheHelper::Get<unsigned long>(const std::string&,
                                                                            const std::string&);
template std::optional<unsigned long long> ConfigCacheHelper::Get<unsigned long long>(
        const std::string&, const std::string&);

}  // namespace storage
}  // namespace bluetooth
