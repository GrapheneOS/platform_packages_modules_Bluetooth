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

#define LOG_TAG "bluetooth-a2dp"

#include "stack/include/a2dp_hardware_codec_manager.h"

#include <bluetooth/log.h>
#include <string.h>

namespace bluetooth::a2dp {

HardwareCodecManager* HardwareCodecManager::GetInstance() {
  static HardwareCodecManager instance;
  return &instance;
}

std::optional<btav_a2dp_codec_index_t> HardwareCodecManager::AssignSourceCodecIndex(CodecId id) {
  switch (id) {
    case CodecId::SBC:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_SBC;
    case CodecId::AAC:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_AAC;
    case CodecId::APTX:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_APTX;
    case CodecId::APTX_HD:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_APTX_HD;
    case CodecId::LDAC:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_LDAC;
    case CodecId::OPUS:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_OPUS;
    case CodecId::LHDCV5:
      return BTAV_A2DP_CODEC_INDEX_SOURCE_LHDCV5;
    default:
      if (next_ext_source_index_ >= BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MAX) {
        log::error("unable to assign a source codec index for codecId={}",
                   static_cast<uint64_t>(id));
        return std::nullopt;
      }
      auto current_index = next_ext_source_index_;
      next_ext_source_index_ = static_cast<btav_a2dp_codec_index_t>(next_ext_source_index_ + 1);
      return current_index;
  }
}

std::optional<btav_a2dp_codec_index_t> HardwareCodecManager::AssignSinkCodecIndex(CodecId id) {
  switch (id) {
    case CodecId::SBC:
      return BTAV_A2DP_CODEC_INDEX_SINK_SBC;
    case CodecId::AAC:
      return BTAV_A2DP_CODEC_INDEX_SINK_AAC;
    case CodecId::OPUS:
      return BTAV_A2DP_CODEC_INDEX_SINK_OPUS;
    default:
      if (next_ext_sink_index_ >= BTAV_A2DP_CODEC_INDEX_SINK_EXT_MAX) {
        log::error("unable to assign a sink codec index for codecId={}", static_cast<uint64_t>(id));
        return std::nullopt;
      }
      auto current_index = next_ext_sink_index_;
      next_ext_sink_index_ = static_cast<btav_a2dp_codec_index_t>(next_ext_sink_index_ + 1);
      return current_index;
  }
}

void HardwareCodecManager::Initialize(const btav_a2dp_hal_provider_info_t& provider_info) {
  std::lock_guard<std::mutex> lock(mutex_);
  next_ext_source_index_ = BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN;
  next_ext_sink_index_ = BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN;
  source_codecs_.clear();
  sink_codecs_.clear();
  assigned_codec_infos_.clear();

  source_codecs_ = provider_info.source_codecs;
  sink_codecs_ = provider_info.sink_codecs;

  for (const auto& codec : source_codecs_) {
    auto index_opt = AssignSourceCodecIndex(codec.codec_id);
    if (!index_opt.has_value()) {
      log::error("no index assigned for source codec {}", codec.name);
      continue;
    }
    btav_a2dp_codec_info_t info = codec;
    info.codec_capabilities.codec_type = index_opt.value();
    log::info("registered hardware source codec {}, index {}", info.name,
              info.codec_capabilities.codec_type);
    assigned_codec_infos_[index_opt.value()] = info;
  }

  for (const auto& codec : sink_codecs_) {
    auto index_opt = AssignSinkCodecIndex(codec.codec_id);
    if (!index_opt.has_value()) {
      log::error("no index assigned for sink codec {}", codec.name);
      continue;
    }
    btav_a2dp_codec_info_t info = codec;
    info.codec_capabilities.codec_type = index_opt.value();
    log::info("registered hardware sink codec {}, index {}", info.name,
              info.codec_capabilities.codec_type);
    assigned_codec_infos_[index_opt.value()] = info;
  }
}

std::optional<btav_a2dp_codec_info_t> HardwareCodecManager::GetCodecInfo(
        btav_a2dp_codec_index_t codec_index) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = assigned_codec_infos_.find(codec_index);
  if (it == assigned_codec_infos_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::optional<btav_a2dp_codec_index_t> HardwareCodecManager::SourceCodecIndex(
        CodecId codec_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& [index, info] : assigned_codec_infos_) {
    if (info.codec_id == codec_id && index >= BTAV_A2DP_CODEC_INDEX_SOURCE_MIN &&
        index < BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MAX) {
      return index;
    }
  }
  return std::nullopt;
}

std::optional<btav_a2dp_codec_index_t> HardwareCodecManager::SourceCodecIndex(
        const uint8_t* codec_info) const {
  if (codec_info == nullptr) {
    return std::nullopt;
  }
  auto codec_id_opt = ParseCodecId(codec_info);
  return codec_id_opt.has_value() ? SourceCodecIndex(codec_id_opt.value()) : std::nullopt;
}

std::optional<btav_a2dp_codec_index_t> HardwareCodecManager::SinkCodecIndex(
        CodecId codec_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& [index, info] : assigned_codec_infos_) {
    if (info.codec_id == codec_id && index >= BTAV_A2DP_CODEC_INDEX_SINK_MIN &&
        index < BTAV_A2DP_CODEC_INDEX_SINK_EXT_MAX) {
      return index;
    }
  }
  return std::nullopt;
}

std::optional<btav_a2dp_codec_index_t> HardwareCodecManager::SinkCodecIndex(
        const uint8_t* codec_info) const {
  if (codec_info == nullptr) {
    return std::nullopt;
  }
  auto codec_id_opt = ParseCodecId(codec_info);
  return codec_id_opt.has_value() ? SinkCodecIndex(codec_id_opt.value()) : std::nullopt;
}

std::string HardwareCodecManager::CodecIndexStr(btav_a2dp_codec_index_t codec_index) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = assigned_codec_infos_.find(codec_index);
  return it != assigned_codec_infos_.end() ? it->second.name : "";
}

bool HardwareCodecManager::SupportsCodec(btav_a2dp_codec_index_t codec_index) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return assigned_codec_infos_.find(codec_index) != assigned_codec_infos_.end();
}

bool HardwareCodecManager::CodecCapabilities(btav_a2dp_codec_index_t codec_index, CodecId* codec_id,
                                             uint8_t* codec_info,
                                             btav_a2dp_codec_config_t* codec_config) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = assigned_codec_infos_.find(codec_index);
  if (it == assigned_codec_infos_.end()) {
    return false;
  }
  const auto& info = it->second;
  if (codec_id != nullptr) {
    *codec_id = info.codec_id;
  }
  if (codec_config != nullptr) {
    *codec_config = info.codec_capabilities;
  }
  if (codec_info != nullptr) {
    memcpy(codec_info, info.media_codec_capabilities, AVDT_CODEC_SIZE);
  }
  return true;
}

std::vector<btav_a2dp_codec_info_t> HardwareCodecManager::GetSourceCodecs() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return source_codecs_;
}

std::vector<btav_a2dp_codec_info_t> HardwareCodecManager::GetSinkCodecs() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return sink_codecs_;
}

}  // namespace bluetooth::a2dp
