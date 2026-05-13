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

#include <base/thread_annotations.h>
#include <hardware/bt_av.h>

#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "stack/include/a2dp_constants.h"

namespace bluetooth::a2dp {

class HardwareCodecManager {
public:
  static HardwareCodecManager* GetInstance();

  ~HardwareCodecManager() = default;

  // Initialize the hardware codec manager with provider info retrieved from the HAL.
  void Initialize(const btav_a2dp_hal_provider_info_t& provider_info);

  // Returns the codec info for the selected index if supported by the hardware provider.
  std::optional<btav_a2dp_codec_info_t> GetCodecInfo(btav_a2dp_codec_index_t codec_index) const;

  // Find the source codec index by codec capabilities or identifier.
  std::optional<btav_a2dp_codec_index_t> SourceCodecIndex(CodecId codec_id) const;
  std::optional<btav_a2dp_codec_index_t> SourceCodecIndex(const uint8_t* codec_info) const;

  // Find the sink codec index by codec capabilities or identifier.
  std::optional<btav_a2dp_codec_index_t> SinkCodecIndex(CodecId codec_id) const;
  std::optional<btav_a2dp_codec_index_t> SinkCodecIndex(const uint8_t* codec_info) const;

  // Return the name of the codec with the assigned input index.
  std::string CodecIndexStr(btav_a2dp_codec_index_t codec_index) const;

  // Return true if the codec is supported by the hardware provider.
  bool SupportsCodec(btav_a2dp_codec_index_t codec_index) const;

  // Return the generic A2DP capabilities for the selected codec.
  bool CodecCapabilities(btav_a2dp_codec_index_t codec_index, CodecId* codec_id,
                         uint8_t* codec_info, btav_a2dp_codec_config_t* codec_config) const;

  // Expose lists of available provider codecs.
  std::vector<btav_a2dp_codec_info_t> GetSourceCodecs() const;
  std::vector<btav_a2dp_codec_info_t> GetSinkCodecs() const;

protected:
  HardwareCodecManager() = default;

  std::optional<btav_a2dp_codec_index_t> AssignSourceCodecIndex(CodecId id)
          EXCLUSIVE_LOCKS_REQUIRED(mutex_);
  std::optional<btav_a2dp_codec_index_t> AssignSinkCodecIndex(CodecId id)
          EXCLUSIVE_LOCKS_REQUIRED(mutex_);

  mutable std::mutex mutex_;
  btav_a2dp_codec_index_t next_ext_source_index_ GUARDED_BY(mutex_){
          BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN};
  btav_a2dp_codec_index_t next_ext_sink_index_ GUARDED_BY(mutex_){
          BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN};

  std::vector<btav_a2dp_codec_info_t> source_codecs_ GUARDED_BY(mutex_);
  std::vector<btav_a2dp_codec_info_t> sink_codecs_ GUARDED_BY(mutex_);
  std::unordered_map<btav_a2dp_codec_index_t, btav_a2dp_codec_info_t> assigned_codec_infos_
          GUARDED_BY(mutex_);
};

}  // namespace bluetooth::a2dp
