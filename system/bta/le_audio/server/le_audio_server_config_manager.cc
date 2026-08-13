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

#include "le_audio_server_config_manager.h"

#include <bluetooth/sysprop.h>
#include <com_android_bluetooth_flags.h>

#include <map>

#include "audio_hal_interface/le_audio_software.h"
#include "bta/le_audio/le_audio_types.h"
#include "bta/le_audio/le_audio_utils.h"

namespace bluetooth {
namespace le_audio {

LeAudioServerConfigManager::LeAudioServerConfigManager() {}
LeAudioServerConfigManager::~LeAudioServerConfigManager() {}

Pacs::ServiceDescriptor LeAudioServerConfigManager::GetPacsDescriptor(
        const std::vector<::bluetooth::audio::le_audio::AudioHalCapability>& playback_capa,
        const std::vector<::bluetooth::audio::le_audio::AudioHalCapability>& recording_capa) {
  le_audio::types::BidirectionalPair<std::vector<Pacs::PacSet>> pacs;
  uint8_t pac_set_id = 0;

  // Expose the local playback capabilities to peer devices as Sink endpoint capabilities
  if (!playback_capa.empty()) {
    Pacs::PacSet sink_pac_set = {.id = pac_set_id++, .records = {}};
    for (const auto& cap : playback_capa) {
      sink_pac_set.records.push_back(
              {le_audio::types::LeAudioCodecId(cap.coding_format, cap.vendor_company_id,
                                               cap.vendor_codec_id),
               cap.codec_spec_caps, cap.metadata});
    }
    pacs.sink.push_back(sink_pac_set);
  }

  // Expose the local recording capabilities to peer devices as Source endpoint capabilities
  if (!recording_capa.empty()) {
    Pacs::PacSet source_pac_set = {.id = pac_set_id++, .records = {}};
    for (const auto& cap : recording_capa) {
      source_pac_set.records.push_back(
              {le_audio::types::LeAudioCodecId(cap.coding_format, cap.vendor_company_id,
                                               cap.vendor_codec_id),
               cap.codec_spec_caps, cap.metadata});
    }
    pacs.source.push_back(source_pac_set);
  }

  Pacs::ServiceDescriptor pacs_descriptor{
          .pac_sets = pacs,
          .audio_locations = le_audio::types::BidirectionalPair<le_audio::types::AudioLocations>(
                  le_audio::codec_spec_conf::kLeAudioLocationFrontLeft |
                          le_audio::codec_spec_conf::kLeAudioLocationFrontRight,
                  le_audio::codec_spec_conf::kLeAudioLocationMonoAudio),
          .supported_audio_contexts =
                  le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>(
                          le_audio::types::kLeAudioContextAllTypes,
                          le_audio::types::kLeAudioContextAllTypes),
  };
  return pacs_descriptor;
}

Ascs::ServiceDescriptor LeAudioServerConfigManager::GetAscsDescriptor() {
  return {
          .num_sink_ases = 2,
          .num_source_ases = 1,
  };
}

LeAudioCodecConfiguration LeAudioServerConfigManager::GetAudioSessionConfig() {
  // TODO(b/481255899): Align the stream parameters along the whole audio pipeline, to avoid
  // suboptimal audio quality conversions
  return LeAudioCodecConfiguration{
          .num_channels = 2,
          .sample_rate = audio::le_audio::kSampleRate32000,
          .bits_per_sample = audio::le_audio::kBitsPerSample16,
          .data_interval_us = LeAudioCodecConfiguration::kInterval10000Us,
  };
}

le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>
LeAudioServerConfigManager::GetAvailableAudioContexts(const RawAddress& address) {
  auto it = available_contexts_map_.find(address);
  if (it != available_contexts_map_.end()) {
    return it->second;
  }
  return le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>(
          le_audio::types::kLeAudioContextAllTypes, le_audio::types::kLeAudioContextAllTypes);
}

void LeAudioServerConfigManager::SetAvailableAudioContexts(
        const RawAddress& address,
        const le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>& contexts) {
  available_contexts_map_[address] = contexts;
}

void LeAudioServerConfigManager::EraseAvailableAudioContexts(const RawAddress& address) {
  available_contexts_map_.erase(address);
}

std::map<uint8_t, std::pair<ascs::AseCtpResponseCode, ascs::AseCtpResponseReason>>
LeAudioServerConfigManager::VerifyQosParameters(
        const std::map<uint8_t, std::tuple<types::LeAudioCodecId, std::vector<uint8_t>,
                                           ascs::AseStateQosConfiguration,
                                           std::optional<ascs::AseStateCodecConfiguration>>>&
                params) {
  std::map<uint8_t, std::pair<ascs::AseCtpResponseCode, ascs::AseCtpResponseReason>> result;

  if (!com::android::bluetooth::flags::leaudio_peripheral_use_dedicated_hal_client()) {
    for (auto const& [ase_id, _] : params) {
      result.insert_or_assign(ase_id, std::make_pair<>(ascs::AseCtpResponseCode::SUCCESS,
                                                       ascs::AseCtpResponseReason::NO_REASON));
    }
    return result;
  }
  for (auto const& [ase_id, param_tuple] : params) {
    const auto& qos = std::get<2>(param_tuple);
    const auto& cached_opt = std::get<3>(param_tuple);

    if (!cached_opt.has_value()) {
      log::warn("No cached codec configuration for ASE: {}, cannot verify QoS", ase_id);
      result.insert_or_assign(ase_id, std::make_pair<>(ascs::AseCtpResponseCode::UNSPECIFIED_ERROR,
                                                       ascs::AseCtpResponseReason::NO_REASON));
      continue;
    }

    const auto& cached = cached_opt.value();

    // 1. Verify Framing (If server does not support unframed, central cannot request unframed)
    if (cached.framing == 0x01 /* Unframed not supported */ && qos.framing == 0x00 /* Unframed */) {
      log::warn("Framing mismatch for ASE {}: qos={:#x}, cached={:#x}", ase_id, qos.framing,
                cached.framing);
      result.insert_or_assign(
              ase_id,
              std::make_pair<>(ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE,
                               ascs::AseCtpResponseReason::FRAMING));
      continue;
    }

    // 2. Verify PHY
    if (!(cached.preferred_phy & qos.phy)) {
      log::warn("PHY mismatch for ASE {}: qos={:#x}, cached_preferred={:#x}", ase_id, qos.phy,
                cached.preferred_phy);
      result.insert_or_assign(
              ase_id,
              std::make_pair<>(ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE,
                               ascs::AseCtpResponseReason::PHY));
      continue;
    }

    // 3. Verify Max Transport Latency
    if (qos.max_transport_latency > cached.max_transport_latency) {
      log::warn("Latency mismatch for ASE {}: qos={}ms, cached_max={}ms", ase_id,
                qos.max_transport_latency, cached.max_transport_latency);
      result.insert_or_assign(
              ase_id,
              std::make_pair<>(ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE,
                               ascs::AseCtpResponseReason::MAX_TRANSPORT_LATENCY));
      continue;
    }

    // 4. Verify Presentation Delay (qos.pres_delay == 0 indicates no preference)
    if (qos.pres_delay != 0 && cached.pres_delay_min != 0 &&
        qos.pres_delay < cached.pres_delay_min) {
      log::warn("Presentation delay too low for ASE {}: qos={}us, cached_min={}us", ase_id,
                qos.pres_delay, cached.pres_delay_min);
      result.insert_or_assign(
              ase_id,
              std::make_pair<>(ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE,
                               ascs::AseCtpResponseReason::PRESENTATION_DELAY));
      continue;
    }
    if (qos.pres_delay != 0 && cached.pres_delay_max != 0 &&
        qos.pres_delay > cached.pres_delay_max) {
      log::warn("Presentation delay too high for ASE {}: qos={}us, cached_max={}us", ase_id,
                qos.pres_delay, cached.pres_delay_max);
      result.insert_or_assign(
              ase_id,
              std::make_pair<>(ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE,
                               ascs::AseCtpResponseReason::PRESENTATION_DELAY));
      continue;
    }

    log::debug("QoS Configuration verified OK for ASE {}", ase_id);
    result.insert_or_assign(ase_id, std::make_pair<>(ascs::AseCtpResponseCode::SUCCESS,
                                                     ascs::AseCtpResponseReason::NO_REASON));
  }
  return result;
}

}  // namespace le_audio
}  // namespace bluetooth
