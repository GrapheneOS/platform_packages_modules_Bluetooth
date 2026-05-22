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

#include "config_id_manager.h"

#include <bluetooth/log.h>

#include <mutex>

#include "device_groups.h"
#include "hci/controller.h"
#include "main/shim/entry.h"

namespace bluetooth::le_audio {

struct ConfigIdManager::impl {
  impl() : is_running_(false), max_cis_config_id_(0) {}

  void Start() {
    log::debug("ConfigIdManager::Start");
    is_running_ = true;
    max_cis_config_id_ = bluetooth::shim::GetController()->GetCisUpdateCapabilities();
    current_active_config_id_ = std::nullopt;
  }

  void Stop() {
    log::debug("ConfigIdManager::Stop");
    is_running_ = false;
  }

  bool IsRunning() const { return is_running_; }

  void InitDefaultConfigEntry(const LeAudioDeviceGroup* /*group*/) {}

  std::optional<types::ConfigIdEntry> AcquireConfigEntry(const LeAudioDeviceGroup* /*group*/) {
    return std::nullopt;
  }

  void ResetConfigId() {}

  void SetCisConfigIdState(const LeAudioDeviceGroup* /*group*/, uint8_t /*id*/,
                           types::ConfigIdState /*state*/, uint16_t /*connection_handle*/) {}

  types::ConfigIdState GetConfigIdState(uint8_t /*id*/) const {
    return types::ConfigIdState::UNKNOWN;
  }

  bool is_running_;
  uint8_t max_cis_config_id_;
  std::optional<uint8_t> current_active_config_id_;
  mutable std::mutex mutex_;
};

ConfigIdManager* ConfigIdManager::GetInstance() {
  static ConfigIdManager instance;
  return &instance;
}

ConfigIdManager::ConfigIdManager() : pimpl_(std::make_unique<impl>()) {}

ConfigIdManager::~ConfigIdManager() = default;

void ConfigIdManager::Start() {
  if (!LeAudioDeviceGroup::IsIpuEnabled()) {
    return;
  }
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (!pimpl_->IsRunning()) {
    pimpl_->Start();
  }
}

void ConfigIdManager::Stop() {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    pimpl_->Stop();
  }
}

void ConfigIdManager::InitDefaultConfigEntry(const LeAudioDeviceGroup* group) {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    pimpl_->InitDefaultConfigEntry(group);
  }
}

std::optional<types::ConfigIdEntry> ConfigIdManager::AcquireConfigEntry(
        const LeAudioDeviceGroup* group) {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->AcquireConfigEntry(group);
  }
  return std::nullopt;
}

void ConfigIdManager::ResetConfigId() {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    pimpl_->ResetConfigId();
  }
}

void ConfigIdManager::SetCisConfigIdState(const LeAudioDeviceGroup* group, uint8_t id,
                                          types::ConfigIdState state, uint16_t connection_handle) {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    pimpl_->SetCisConfigIdState(group, id, state, connection_handle);
  }
}

types::ConfigIdState ConfigIdManager::GetConfigIdState(uint8_t id) const {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->GetConfigIdState(id);
  }

  return types::ConfigIdState::UNKNOWN;
}

}  // namespace bluetooth::le_audio
