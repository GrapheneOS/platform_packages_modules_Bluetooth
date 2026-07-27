/*
 * Copyright 2024 The Android Open Source Project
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

#include "broadcast_configuration_provider.h"

#include <com_android_bluetooth_flags.h>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "internal_include/stack_config.h"
#include "le_audio/broadcaster/broadcaster_types.h"
#include "le_audio/le_audio_types.h"

namespace bluetooth::le_audio {
namespace broadcaster {

const std::unordered_map<std::string, BroadcastConfiguration> kPtsBroadcastConfigs = {
        {"lc3_stereo_48_1_2", lc3_stereo_48_1_2}, {"lc3_stereo_48_2_2", lc3_stereo_48_2_2},
        {"lc3_stereo_48_3_2", lc3_stereo_48_3_2}, {"lc3_stereo_48_4_2", lc3_stereo_48_4_2},
        {"lc3_stereo_24_2_1", lc3_stereo_24_2_1}, {"lc3_mono_16_2_1", lc3_mono_16_2_1},
        {"lc3_stereo_16_2_2", lc3_stereo_16_2_2}, {"lc3_stereo_24_2_2", lc3_stereo_24_2_2},
        {"lc3_mono_16_2_2", lc3_mono_16_2_2},
};

/* Software codec configuration provider */
BroadcastConfiguration GetBroadcastConfig(
        const std::vector<std::pair<types::LeAudioContextType, uint8_t>>& subgroup_quality) {
  if (subgroup_quality.empty()) {
    return lc3_mono_16_2_2;
  }

  const std::string* options =
          stack_config_get_interface()->get_pts_broadcast_audio_config_options();
  if (options) {
    auto it_config = kPtsBroadcastConfigs.find(*options);
    if (it_config != kPtsBroadcastConfigs.end()) {
      return it_config->second;
    }
    log::error("Invalid PTS configuration: \"{}\"", options->c_str());
    return lc3_stereo_16_2_2;
  }

  auto it_non_high_quality = std::find_if(
          subgroup_quality.begin(), subgroup_quality.end(),
          [](const auto& pair) { return pair.second != bluetooth::le_audio::QUALITY_HIGH; });

  if (it_non_high_quality == subgroup_quality.end()) {
    return lc3_stereo_48_2_1;
  }

  auto it_standard_quality = std::find_if(
          subgroup_quality.begin(), subgroup_quality.end(),
          [](const auto& pair) { return pair.second == bluetooth::le_audio::QUALITY_STANDARD; });

  if (it_standard_quality == subgroup_quality.end()) {
    log::error("Lack of standard quality in subgroups");
  }

  return lc3_stereo_24_2_2;
}
}  // namespace broadcaster
}  // namespace bluetooth::le_audio
