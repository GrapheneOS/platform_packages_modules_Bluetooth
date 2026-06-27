/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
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

#include <memory>
#include <optional>
#include <string>

#include "le_audio_types.h"

namespace bluetooth::le_audio {

class LeAudioDeviceGroup;

struct ConfigKey {
  std::string name;
  types::BidirectionalPair<uint16_t> sdu;

  bool operator==(const ConfigKey& other) const {
    return name == other.name && sdu.sink == other.sdu.sink && sdu.source == other.sdu.source;
  }

  friend std::ostream& operator<<(std::ostream& os, const ConfigKey& key) {
    os << key.name << "(sink=" << key.sdu.sink << ", source=" << key.sdu.source << ")";
    return os;
  }
};

class ConfigIdManager {
public:
  ~ConfigIdManager();
  static ConfigIdManager* GetInstance();
  void Start();
  void Stop();
  void InitDefaultConfigEntry(const LeAudioDeviceGroup* group);
  std::optional<types::ConfigIdEntry> AcquireConfigEntry(const LeAudioDeviceGroup* group);
  std::optional<types::ConfigIdEntry> AcquireAbrConfigEntry(
          const LeAudioDeviceGroup* group, types::BidirectionalPair<uint16_t> updated_sdu);
  void ResetConfigId();
  bool IsConfigIdCreated(const ConfigKey& key) const;
  void SetCisConfigIdState(const LeAudioDeviceGroup* group, uint8_t config_id,
                           types::ConfigIdState state, uint16_t connection_handle);
  types::ConfigIdState GetConfigIdState(uint8_t config_id) const;
  bool IsValidAbrUpdate(LeAudioDeviceGroup* group, uint8_t config_id,
                        types::BidirectionalPair<uint16_t> event_sdu) const;
  bool IsActiveConfigReady(LeAudioDeviceGroup* group);

private:
  ConfigIdManager();
  struct impl;
  std::unique_ptr<impl> pimpl_;
};

}  // namespace bluetooth::le_audio

namespace std {
template <>
struct formatter<bluetooth::le_audio::ConfigKey> : ostream_formatter {};
}  // namespace std
