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
#include "le_audio_utils.h"
#include "main/shim/entry.h"

namespace bluetooth::le_audio {

namespace {
struct ConfigIdInfo {
  ConfigIdInfo()
      : config_id(types::kInvalidConfigId),
        config_group_id(types::kInvalidConfigGroupId),
        tl_group_id(types::kInvalidTlGroupId),
        state(types::ConfigIdState::UNKNOWN),
        sdu_size({.sink = 0, .source = 0}) {}
  uint8_t config_id;
  uint8_t config_group_id;
  uint8_t tl_group_id;
  types::ConfigIdState state;
  types::BidirectionalPair<uint16_t> sdu_size;
  // Maps CIS connection handle to its ConfigIdState
  std::map<uint16_t, types::ConfigIdState> cis_handle_states;
};

struct ConfigKeyHash {
  std::size_t operator()(const ConfigKey& key) const {
    std::size_t h1 = std::hash<std::string>{}(key.name);
    std::size_t h2 = std::hash<uint16_t>{}(key.sdu.sink);
    std::size_t h3 = std::hash<uint16_t>{}(key.sdu.source);
    return h1 ^ (h2 << 1) ^ (h3 << 2);
  }
};
}  // namespace

struct ConfigIdManager::impl {
  impl() : is_running_(false), max_cis_config_id_(0) {}

  void Start() {
    log::debug("ConfigIdManager::Start");
    is_running_ = true;
    max_cis_config_id_ = bluetooth::shim::GetController()->GetCisUpdateCapabilities();
    config_id_info_.resize(max_cis_config_id_);
    for (uint8_t i = 0; i < max_cis_config_id_; i++) {
      config_id_info_[i].config_id = i;
    }
    current_active_config_id_ = std::nullopt;
    used_tl_ids_mask_ = 0;
    next_config_group_id_ = 0;
  }

  void Stop() {
    log::debug("ConfigIdManager::Stop");
    is_running_ = false;
    ResetConfigId();
  }

  bool IsRunning() const { return is_running_; }

  void InitDefaultConfigEntry(const LeAudioDeviceGroup* group) {
    log::debug("group_id: {}", group->group_id_);
    // We only support single group for now, so we reset the manager when
    // initializing the default config entry.
    ResetConfigId();
    auto entry = AcquireConfigEntry(group);
    if (entry && entry->config_id) {
      SetConfigIdState(*entry->config_id, types::ConfigIdState::CREATING);
    }
  }

  std::optional<types::ConfigIdEntry> AcquireConfigEntry(
          const LeAudioDeviceGroup* group,
          std::optional<types::BidirectionalPair<uint16_t>> updated_sdu = std::nullopt) {
    auto conf = group->GetActiveConfiguration();
    if (conf == nullptr) {
      log::error("group_id: {}, active configuration is null!", group->group_id_);
      return std::nullopt;
    }
    const auto& config_name = conf->name;
    types::BidirectionalPair<uint16_t> default_sdu = conf->getDefaultSdu();

    ConfigKey key{.name = conf->name, .sdu = updated_sdu.value_or(default_sdu)};
    log::info("group_id={}, config_name={}, sdu=[sink={}, source={}], is_abr_sdu={}",
              group->group_id_, conf->name, key.sdu.sink, key.sdu.source, updated_sdu.has_value());

    if (auto entry = GetConfigId(key)) {
      log::info("Found config_id: {}, config_group_id: {}, tl_group_id: {}, state: {}",
                entry->config_id ? static_cast<int>(*entry->config_id) : -1, entry->config_group_id,
                entry->tl_group_id, entry->state);
      return entry;
    }

    uint8_t config_group_id = types::kInvalidConfigGroupId;
    if (config_name_to_config_group_id_map_.count(conf->name)) {
      config_group_id = config_name_to_config_group_id_map_.at(conf->name);
    } else {
      if (next_config_group_id_ <= types::kMaxConfigGroupId) {
        config_group_id = next_config_group_id_++;
        config_name_to_config_group_id_map_[conf->name] = config_group_id;
      } else {
        log::error("Could not assign config group id for {}, reached limit", conf->name);
        return std::nullopt;
      }
    }

    for (uint8_t i = 0; i < max_cis_config_id_; i++) {
      if (config_id_info_[i].state == types::ConfigIdState::UNKNOWN) {
        uint8_t config_id = i;
        config_id_map_[key] = config_id;
        if (group->cig.GetState() == types::CigState::CREATED &&
            config_id != types::kDefaultConfigId) {
          for (const auto& cis : group->cig.GetCises()) {
            SetCisConfigIdState(group, config_id, types::ConfigIdState::INITIAL, cis.conn_handle);
          }
        } else {
          SetConfigIdState(config_id, types::ConfigIdState::INITIAL);
        }

        auto tl_group_id = AcquireTlGroupId(group, *conf);
        if (tl_group_id == types::kInvalidTlGroupId) {
          config_id_map_.erase(key);
          config_id_info_[config_id].cis_handle_states.clear();
          SetConfigIdState(config_id, types::ConfigIdState::UNKNOWN);
          log::error(
                  "group_id: {}, config_name: {}, Could not acquire TL group ID (limit "
                  "reached: {}), returned nullopt",
                  group->group_id_, config_name, types::kMaxTlGroupCount);
          return std::nullopt;
        }
        config_id_info_[config_id].tl_group_id = tl_group_id;
        config_id_info_[config_id].config_group_id = config_group_id;
        if (updated_sdu.has_value()) {
          config_id_info_[config_id].sdu_size = updated_sdu.value();
        }

        auto entry = MakeConfigIdEntry(config_id);
        log::debug("group_id: {}, config_name: {}, config_id: {}, tl_group_id: {}, state: {}",
                   group->group_id_, config_name,
                   entry.config_id ? static_cast<int>(*entry.config_id) : -1, entry.tl_group_id,
                   entry.state);
        return entry;
      }
    }

    log::error(
            "group_id: {}, could not assign config id for {}, assigned_count: {}, "
            "max_cis_config_id: {}, returned nullopt",
            group->group_id_, key, static_cast<int>(config_id_map_.size()),
            max_cis_config_id_);
    return std::nullopt;
  }

  void ResetConfigId() {
    log::verbose("");
    config_id_map_.clear();
    config_name_to_config_group_id_map_.clear();
    tl_group_id_map_.clear();
    for (auto& info : config_id_info_) {
      info.state = types::ConfigIdState::UNKNOWN;
      info.config_group_id = types::kInvalidConfigGroupId;
      info.tl_group_id = types::kInvalidTlGroupId;
      info.cis_handle_states.clear();
    }
    current_active_config_id_ = std::nullopt;
    next_config_group_id_ = 0;
    used_tl_ids_mask_ = 0;
  }

  bool IsConfigIdCreated(const ConfigKey& key) const {
    auto it = config_id_map_.find(key);
    if (it == config_id_map_.end()) {
      return false;
    }
    uint8_t id = it->second;
    return config_id_info_[id].state >= types::ConfigIdState::CREATED;
  }

  void SetCisConfigIdState(const LeAudioDeviceGroup* group, uint8_t config_id,
                           types::ConfigIdState state, uint16_t connection_handle) {
    log::debug("config_id: {}, state: {}, connection_handle: 0x{:04x}", config_id, state,
               connection_handle);

    if (group == nullptr) {
      log::error("group is null");
      return;
    }

    if (config_id >= max_cis_config_id_) {
      log::error("Invalid config_id: {}", config_id);
      return;
    }

    if (connection_handle == kInvalidCisConnHandle) {
      log::error("Invalid connection handle for config_id: {}", config_id);
      return;
    }

    auto& info = config_id_info_[config_id];
    if (!info.cis_handle_states.contains(connection_handle)) {
      if (!((config_id == types::kDefaultConfigId && state == types::ConfigIdState::CREATED) ||
            (config_id != types::kDefaultConfigId && state == types::ConfigIdState::INITIAL))) {
        log::error(
                "Cannot add new connection handle 0x{:04x} for config_id {} with state {} "
                "(current config state: {})",
                connection_handle, config_id, state, info.state);
        return;
      }
    }

    info.cis_handle_states[connection_handle] = state;

    bool all_reached = true;
    bool any_connected = false;
    for (const auto& [handle, handle_state] : info.cis_handle_states) {
      types::CisState cis_state = types::CisState::IDLE;
      for (LeAudioDevice* device = group->GetFirstDevice(); device != nullptr;
           device = group->GetNextDevice(device)) {
        auto ases = device->GetAsesByCisConnHdl(handle);
        if (ases.sink) {
          cis_state = ases.sink->cis_state;
          break;
        }
        if (ases.source) {
          cis_state = ases.source->cis_state;
          break;
        }
      }

      if (state == types::ConfigIdState::CREATED && config_id == types::kDefaultConfigId) {
        // This is for CIG create case, cis and device might not be connected yet.
        if (handle_state != state) {
          all_reached = false;
          break;
        }
      } else if (cis_state == types::CisState::CONNECTED) {
        // For other states (like ACTIVE), we only block transition if already
        // connected CISes haven't reached the target state. This supports
        // "Late Join", allowing audio to start even if one earbud's CIS
        // connection is delayed.
        any_connected = true;
        if (handle_state != state) {
          all_reached = false;
          break;
        }
      }
    }
    if (state == types::ConfigIdState::ACTIVE && !any_connected) {
      all_reached = false;
    }

    if (all_reached) {
      info.state = state;
      if (state == types::ConfigIdState::ACTIVE) {
        SetActiveConfig(config_id);
      }
    }

    Dump();
  }

  types::ConfigIdState GetConfigIdState(uint8_t config_id) const {
    if (config_id >= max_cis_config_id_) {
      log::error("Invalid config_id: {}", config_id);
      return types::ConfigIdState::UNKNOWN;
    }
    auto state = config_id_info_[config_id].state;
    log::debug("config_id: {}, state: {}", config_id, state);
    return state;
  }
  bool IsValidAbrUpdate(LeAudioDeviceGroup* group, uint8_t config_id,
                        types::BidirectionalPair<uint16_t> event_sdu) const {
    auto state = GetConfigIdState(config_id);
    if (state < types::ConfigIdState::CREATED) {
      log::error("config_id {} is not created (state={})", config_id, common::ToString(state));
      return false;
    }
    if (current_active_config_id_ && *current_active_config_id_ == config_id) {
      log::error("config_id {} is already active", config_id);
      return false;
    }
    auto conf = group->GetActiveConfiguration();
    if (!conf) {
      log::error("No active configuration for group {}", group->group_id_);
      return false;
    }
    auto current_sdu = group->GetCurrentActiveSduOrDefault(conf.get());
    ConfigKey key{.name = conf->name, .sdu = current_sdu};
    auto entry = GetConfigId(key);
    if (!entry) {
      log::error("No config id entry for group {}, config {}", group->group_id_, key);
      return false;
    }
    if (entry->config_group_id != config_id_info_[config_id].config_group_id) {
      log::error("Config group ID mismatch: active={}, event={}", entry->config_group_id,
                 config_id_info_[config_id].config_group_id);
      return false;
    }
    const auto& stored_sdu = config_id_info_[config_id].sdu_size;
    if (event_sdu.sink != stored_sdu.sink || event_sdu.source != stored_sdu.source) {
      log::error(
              "SDU size mismatch for config_id {}: event(sink={}, source={}), stored(sink={}, "
              "source={})",
              config_id, event_sdu.sink, event_sdu.source, stored_sdu.sink, stored_sdu.source);
      return false;
    }
    return true;
  }

  bool IsActiveConfigReady(LeAudioDeviceGroup* group) {
    if (!group->IsIsoParameterUpdateSupported()) {
      return true;
    }

    auto conf = group->GetActiveConfiguration();
    if (!conf) {
      log::error("No active configuration for group {}", group->group_id_);
      return false;
    }

    auto current_sdu = group->GetCurrentActiveSdu();
    if (current_sdu.sink == 0 && current_sdu.source == 0) {
      current_sdu = conf->getDefaultSdu();
      log::debug("Current SDU is {{0, 0}}, using default SDU: sink={}, source={}", current_sdu.sink,
                 current_sdu.source);
    }
    ConfigKey key{.name = conf->name, .sdu = current_sdu};

    auto entry = GetConfigId(key);
    if (!entry) {
      log::error("No config id entry for group {}, config {}", group->group_id_, key);
      return false;
    }

    return entry->state == types::ConfigIdState::ACTIVE;
  }

  types::ConfigIdEntry MakeConfigIdEntry(uint8_t config_id) const {
    types::ConfigIdEntry entry;
    entry.config_id = config_id;
    entry.config_group_id = config_id_info_[config_id].config_group_id;
    entry.tl_group_id = config_id_info_[config_id].tl_group_id;
    entry.state = config_id_info_[config_id].state;
    return entry;
  }

  void SetConfigIdState(uint8_t id, types::ConfigIdState state) {
    log::debug("id: {}, state: {}", id, state);

    if (id >= max_cis_config_id_) {
      log::error("Invalid id: {}", id);
      return;
    }

    config_id_info_[id].state = state;

    for (auto& [_, handle_state] : config_id_info_[id].cis_handle_states) {
      handle_state = state;
    }

    if (state == types::ConfigIdState::ACTIVE) {
      SetActiveConfig(id);
    } else if (current_active_config_id_ == id) {
      log::debug("Resetting current_active_config_id_ from {} because state changed to {}", id,
                 state);
      current_active_config_id_ = std::nullopt;
    }

    Dump();
  }

  std::optional<types::ConfigIdEntry> GetConfigId(const ConfigKey& key) const {
    auto it = config_id_map_.find(key);
    if (it != config_id_map_.end()) {
      log::debug("Found config_id: {}, state: {} for {}", static_cast<int>(it->second),
                 config_id_info_[it->second].state, key);
      return MakeConfigIdEntry(it->second);
    }
    log::warn("Could not find config_id for {}", key);
    return std::nullopt;
  }

  uint8_t AcquireTlGroupId(const LeAudioDeviceGroup* group,
                           const types::AudioSetConfiguration& conf) {
    auto tl_hash = utils::GetTransportLatencyGroupHash(conf, group->GetFraming());
    auto it = tl_group_id_map_.find(tl_hash);
    if (it != tl_group_id_map_.end()) {
      return it->second;
    }

    // Find new tl_group_id
    for (uint8_t i = 0; i < types::kMaxTlGroupCount; i++) {
      if (!(used_tl_ids_mask_ & (1U << i))) {
        tl_group_id_map_[tl_hash] = i;
        used_tl_ids_mask_ |= (1U << i);
        return i;
      }
    }
    return types::kInvalidTlGroupId;
  }

  void SetActiveConfig(uint8_t new_id) {
    // We only support single group for now, which implies only one active
    // configuration globally.
    if (current_active_config_id_ && *current_active_config_id_ != new_id) {
      log::debug("Resetting previous active config {} from ACTIVE to CREATED",
                 *current_active_config_id_);
      auto& prev_info = config_id_info_[*current_active_config_id_];
      prev_info.state = types::ConfigIdState::CREATED;
      for (auto& it : prev_info.cis_handle_states) {
        it.second = types::ConfigIdState::CREATED;
      }
    }
    log::debug("Setting current_active_config_id_ to {}", new_id);
    current_active_config_id_ = new_id;
  }

  void Dump() {
    log::verbose("max_cis_config_id_: {}, current_active_config_id_: {}", max_cis_config_id_,
                 current_active_config_id_ ? static_cast<int>(*current_active_config_id_) : -1);
    for (const auto& entry : config_id_map_) {
      log::verbose("config_id_map_[{}]: {}", entry.first, entry.second);
    }
    for (const auto& entry : tl_group_id_map_) {
      log::verbose("tl_group_id_map_[{}]: {}", entry.first, entry.second);
    }
    for (size_t i = 0; i < config_id_info_.size(); ++i) {
      const auto& info = config_id_info_[i];
      log::verbose(
              "config_id_info_[{}]: id: {}, state: {}, config_group_id: {}, tl_group_id: {}, "
              "sdu_size: [sink: {}, source: {}]",
              i, info.config_id, common::ToString(info.state), info.config_group_id,
              info.tl_group_id, info.sdu_size.sink, info.sdu_size.source);
      for (const auto& handle_entry : info.cis_handle_states) {
        log::verbose("  handle: 0x{:04x}, state: {}", handle_entry.first, handle_entry.second);
      }
    }
  }

  bool is_running_;
  std::unordered_map<ConfigKey, uint8_t, ConfigKeyHash> config_id_map_;
  std::unordered_map<size_t, uint8_t> tl_group_id_map_;
  std::unordered_map<std::string, uint8_t> config_name_to_config_group_id_map_;
  std::vector<ConfigIdInfo> config_id_info_;
  uint8_t max_cis_config_id_;
  std::optional<uint8_t> current_active_config_id_;
  uint32_t used_tl_ids_mask_;
  static_assert(sizeof(used_tl_ids_mask_) * 8 >= types::kMaxTlGroupCount,
                "used_tl_ids_mask_ is too small to hold kMaxTlGroupCount bits");
  uint8_t next_config_group_id_;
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
    return pimpl_->AcquireConfigEntry(group, std::nullopt);
  }
  return std::nullopt;
}

std::optional<types::ConfigIdEntry> ConfigIdManager::AcquireAbrConfigEntry(
        const LeAudioDeviceGroup* group, types::BidirectionalPair<uint16_t> updated_sdu) {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->AcquireConfigEntry(group, updated_sdu);
  }
  return std::nullopt;
}

void ConfigIdManager::ResetConfigId() {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    pimpl_->ResetConfigId();
  }
}

void ConfigIdManager::SetCisConfigIdState(const LeAudioDeviceGroup* group, uint8_t config_id,
                                          types::ConfigIdState state, uint16_t connection_handle) {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    pimpl_->SetCisConfigIdState(group, config_id, state, connection_handle);
  }
}

bool ConfigIdManager::IsConfigIdCreated(const ConfigKey& key) const {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->IsConfigIdCreated(key);
  }
  return false;
}

types::ConfigIdState ConfigIdManager::GetConfigIdState(uint8_t config_id) const {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->GetConfigIdState(config_id);
  }

  return types::ConfigIdState::UNKNOWN;
}

bool ConfigIdManager::IsValidAbrUpdate(LeAudioDeviceGroup* group, uint8_t config_id,
                                       types::BidirectionalPair<uint16_t> event_sdu) const {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->IsValidAbrUpdate(group, config_id, event_sdu);
  }
  return false;
}

bool ConfigIdManager::IsActiveConfigReady(LeAudioDeviceGroup* group) {
  std::lock_guard<std::mutex> lock(pimpl_->mutex_);
  if (pimpl_->IsRunning()) {
    return pimpl_->IsActiveConfigReady(group);
  }

  return true;
}

}  // namespace bluetooth::le_audio
