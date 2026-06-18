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

#include "le_audio_types.h"

namespace bluetooth::le_audio {

class LeAudioDeviceGroup;

class ConfigIdManager {
public:
  ~ConfigIdManager();
  static ConfigIdManager* GetInstance();
  void Start();
  void Stop();
  void InitDefaultConfigEntry(const LeAudioDeviceGroup* group);
  std::optional<types::ConfigIdEntry> AcquireConfigEntry(const LeAudioDeviceGroup* group);
  void ResetConfigId();
  void SetCisConfigIdState(const LeAudioDeviceGroup* group, uint8_t config_id,
                           types::ConfigIdState state, uint16_t connection_handle);
  types::ConfigIdState GetConfigIdState(uint8_t config_id) const;
  bool IsActiveConfigReady(LeAudioDeviceGroup* group);

private:
  ConfigIdManager();
  struct impl;
  std::unique_ptr<impl> pimpl_;
};

}  // namespace bluetooth::le_audio
