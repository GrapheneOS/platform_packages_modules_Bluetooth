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

#include <bluetooth/storage/config_cache.h>
#include <bluetooth/storage/device.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "hci/address.h"
#include "os/handler.h"

namespace bluetooth::storage {

class StorageModule {
public:
  static const std::string kInfoSection;
  static const std::string kFileSourceProperty;
  static const std::string kAdapterSection;

  StorageModule() = default;
  StorageModule(const StorageModule&) = delete;
  StorageModule& operator=(const StorageModule&) = delete;

  virtual ~StorageModule() = default;

  // Methods to access the storage layer via Device abstraction
  virtual Device GetDeviceByLegacyKey(hci::Address legacy_key_address) = 0;
  virtual Device GetDeviceByClassicMacAddress(hci::Address classic_address) = 0;
  virtual Device GetDeviceByLeIdentityAddress(hci::Address le_identity_address) = 0;
  virtual std::vector<Device> GetBondedDevices() = 0;

  virtual void SetProperty(std::string section, std::string property, std::string value) = 0;

  virtual bool HasSection(const std::string& section) const = 0;
  virtual bool HasProperty(const std::string& section, const std::string& property) const = 0;

  virtual std::optional<std::string> GetProperty(const std::string& section,
                                                 const std::string& property) const = 0;

  virtual std::vector<std::string> GetPersistentSections() const = 0;

  virtual void RemoveSection(const std::string& section) = 0;
  virtual bool RemoveProperty(const std::string& section, const std::string& property) = 0;
  virtual void ConvertEncryptOrDecryptKeyIfNeeded() = 0;
  virtual void RemoveSectionWithProperty(const std::string& property) = 0;

  virtual void SetBool(const std::string& section, const std::string& property, bool value) = 0;
  virtual std::optional<bool> GetBool(const std::string& section,
                                      const std::string& property) const = 0;
  virtual void SetUint64(const std::string& section, const std::string& property,
                         uint64_t value) = 0;
  virtual std::optional<uint64_t> GetUint64(const std::string& section,
                                            const std::string& property) const = 0;
  virtual void SetUint32(const std::string& section, const std::string& property,
                         uint32_t value) = 0;
  virtual std::optional<uint32_t> GetUint32(const std::string& section,
                                            const std::string& property) const = 0;
  virtual void SetInt64(const std::string& section, const std::string& property, int64_t value) = 0;
  virtual std::optional<int64_t> GetInt64(const std::string& section,
                                          const std::string& property) const = 0;
  virtual void SetInt(const std::string& section, const std::string& property, int value) = 0;
  virtual std::optional<int> GetInt(const std::string& section,
                                    const std::string& property) const = 0;
  virtual void SetBin(const std::string& section, const std::string& property,
                      const std::vector<uint8_t>& value) = 0;
  virtual std::optional<std::vector<uint8_t>> GetBin(const std::string& section,
                                                     const std::string& property) const = 0;
};

StorageModule* GetStorage();

}  // namespace bluetooth::storage
