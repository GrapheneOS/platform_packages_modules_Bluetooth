/*
 * Copyright 2024 The Android Open Source Project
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

#include "le_audio_utils.h"

#include <com_android_bluetooth_flags.h>

#include <iomanip>
#include <optional>
#include <sstream>

#include "aidl/android/hardware/bluetooth/audio/ConfigurationFlags.h"
#include "aidl/android/hardware/bluetooth/audio/Phy.h"
#include "bta/le_audio/gmap_server.h"
#include "bta/le_audio/le_audio_types.h"
#include "hardware/bt_le_audio.h"

namespace bluetooth {
namespace audio {
namespace aidl {

using ::aidl::android::hardware::bluetooth::audio::ChannelMode;
using ::aidl::android::hardware::bluetooth::audio::CodecInfo;
using ::aidl::android::hardware::bluetooth::audio::ConfigurationFlags;
using ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProviderFactory;
using ::aidl::android::hardware::bluetooth::audio::Phy;

::aidl::android::hardware::bluetooth::audio::CodecId GetAidlCodecIdFromStackFormat(
        const ::bluetooth::le_audio::types::LeAudioCodecId& codec_id) {
  ::aidl::android::hardware::bluetooth::audio::CodecId codec;

  if (codec_id.coding_format == 0x06) {
    codec = ::aidl::android::hardware::bluetooth::audio::CodecId::Core::LC3;
  } else if (codec_id.coding_format == 0x02) {
    codec = ::aidl::android::hardware::bluetooth::audio::CodecId::Core::CVSD;
  } else if (codec_id.coding_format == 0x05) {
    codec = ::aidl::android::hardware::bluetooth::audio::CodecId::Core::MSBC;
  } else if (codec_id.coding_format == 0xFF) {
    auto vc = ::aidl::android::hardware::bluetooth::audio::CodecId::Vendor();
    vc.id = codec_id.vendor_company_id;
    vc.codecId = codec_id.vendor_codec_id;
    codec = vc;
  } else {
    log::error("Invalid coding format: {:02x}", codec_id.coding_format);
  }
  return codec;
}

::bluetooth::le_audio::types::LeAudioCodecId GetStackCodecIdFromAidlFormat(
        const ::aidl::android::hardware::bluetooth::audio::CodecId& codec_id) {
  ::bluetooth::le_audio::types::LeAudioCodecId codec;
  switch (codec_id.getTag()) {
    case ::aidl::android::hardware::bluetooth::audio::CodecId::core: {
      codec.vendor_codec_id = 0x00;
      codec.vendor_company_id = 0x00;

      if (codec_id == ::aidl::android::hardware::bluetooth::audio::CodecId::Core::LC3) {
        codec.coding_format = 0x06;
      } else if (codec_id == ::aidl::android::hardware::bluetooth::audio::CodecId::Core::CVSD) {
        codec.coding_format = 0x02;
      } else if (codec_id == ::aidl::android::hardware::bluetooth::audio::CodecId::Core::MSBC) {
        codec.coding_format = 0x05;
      }
    } break;
    case ::aidl::android::hardware::bluetooth::audio::CodecId::vendor: {
      auto vendor = codec_id.get<::aidl::android::hardware::bluetooth::audio::CodecId::vendor>();
      codec.coding_format = 0xFF;
      codec.vendor_company_id = vendor.id;
      codec.vendor_codec_id = vendor.codecId;
    } break;
    case ::aidl::android::hardware::bluetooth::audio::CodecId::a2dp:
      log::error("A2DP codecs are not supported here");
      break;
    default:
      break;
  }
  return codec;
}

static std::vector<::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv>
GetAidlCodecCapabilitiesFromStack(const ::bluetooth::le_audio::types::LeAudioLtvMap& in) {
  std::vector<::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv> ltvs;
  auto stack_caps = in.GetAsCoreCodecCapabilities();

  if (stack_caps.supported_sampling_frequencies) {
    /* Note: The values match exactly */
    ::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv::
            SupportedSamplingFrequencies freqs{.bitmask =
                                                       *stack_caps.supported_sampling_frequencies};
    if (freqs.bitmask) {
      ltvs.push_back(freqs);
    }
  }

  if (stack_caps.supported_frame_durations) {
    /* Note: The values match exactly */
    ::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv::
            SupportedFrameDurations durations{.bitmask = *stack_caps.supported_frame_durations};
    if (durations.bitmask) {
      ltvs.push_back(durations);
    }
  }

  if (stack_caps.supported_audio_channel_counts) {
    /* Note: The values match exactly */
    ::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv::
            SupportedAudioChannelCounts counts{.bitmask =
                                                       *stack_caps.supported_audio_channel_counts};
    if (counts.bitmask) {
      ltvs.push_back(counts);
    }
  }

  if (stack_caps.supported_min_octets_per_codec_frame &&
      stack_caps.supported_max_octets_per_codec_frame) {
    ::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv::
            SupportedOctetsPerCodecFrame octets_per_frame{
                    .min = *stack_caps.supported_min_octets_per_codec_frame,
                    .max = *stack_caps.supported_max_octets_per_codec_frame,
            };
    ltvs.push_back(octets_per_frame);
  }

  if (stack_caps.supported_max_codec_frames_per_sdu) {
    ::aidl::android::hardware::bluetooth::audio::CodecSpecificCapabilitiesLtv::
            SupportedMaxCodecFramesPerSDU codec_frames{
                    .value = *stack_caps.supported_max_codec_frames_per_sdu};
    ltvs.push_back(codec_frames);
  }

  return ltvs;
}

static std::vector<::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv>
GetAidlCodecSpecificConfigurationFromStack(
        const ::bluetooth::le_audio::types::LeAudioLtvMap& stack_ltvs) {
  std::vector<::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv> aidl_ltvs;
  auto stack_config = stack_ltvs.GetAsCoreCodecConfig();

  if (stack_config.sampling_frequency.has_value()) {
    // The frequency values match exactly
    aidl_ltvs.push_back(
            static_cast<::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::
                                SamplingFrequency>(stack_config.sampling_frequency.value()));
  }
  if (stack_config.frame_duration.has_value()) {
    // The frame duration values match exactly
    aidl_ltvs.push_back(
            static_cast<::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::
                                FrameDuration>(stack_config.frame_duration.value()));
  }
  if (stack_config.audio_channel_allocation.has_value()) {
    // The frequency values match exactly
    auto aidl_location = static_cast<int32_t>(stack_config.audio_channel_allocation.value());
    aidl_ltvs.push_back(::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::
                                AudioChannelAllocation{.bitmask = aidl_location});
  }
  if (stack_config.octets_per_codec_frame.has_value()) {
    // The octetes per codec frame values match exactly
    aidl_ltvs.push_back(
            ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::
                    OctetsPerCodecFrame{.value = stack_config.octets_per_codec_frame.value()});
  }

  if (stack_config.codec_frames_blocks_per_sdu.has_value()) {
    // The codec frame blocks per sdu values match exactly
    aidl_ltvs.push_back(::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::
                                CodecFrameBlocksPerSDU{
                                        .value = stack_config.codec_frames_blocks_per_sdu.value()});
  }

  return aidl_ltvs;
}

std::optional<std::vector<std::optional<::aidl::android::hardware::bluetooth::audio::MetadataLtv>>>
GetAidlMetadataFromStackFormat(const ::bluetooth::le_audio::types::LeAudioLtvMap& ltvs) {
  if (ltvs.Size() == 0) {
    return std::nullopt;
  }
  std::vector<std::optional<::aidl::android::hardware::bluetooth::audio::MetadataLtv>> out_ltvs;
  auto stackMetadata = ltvs.GetAsLeAudioMetadata();

  if (stackMetadata.preferred_audio_context) {
    out_ltvs.push_back(
            ::aidl::android::hardware::bluetooth::audio::MetadataLtv::PreferredAudioContexts{
                    .values = ::aidl::android::hardware::bluetooth::audio::AudioContext{
                            .bitmask = static_cast<uint16_t>(
                                    stackMetadata.preferred_audio_context.value().value())}});
  }
  if (stackMetadata.streaming_audio_context) {
    out_ltvs.push_back(
            ::aidl::android::hardware::bluetooth::audio::MetadataLtv::StreamingAudioContexts{
                    .values = ::aidl::android::hardware::bluetooth::audio::AudioContext{
                            .bitmask = static_cast<uint16_t>(
                                    stackMetadata.streaming_audio_context.value().value())}});
  }
  if (stackMetadata.vendor_specific) {
    if (stackMetadata.vendor_specific->size() >= 2) {
      out_ltvs.push_back(::aidl::android::hardware::bluetooth::audio::MetadataLtv::VendorSpecific{
              /* Two octets for the company identifier */
              stackMetadata.vendor_specific->at(0) | (stackMetadata.vendor_specific->at(1) << 8),
              /* The rest is a payload */
              .opaqueValue = std::vector<uint8_t>(stackMetadata.vendor_specific->begin() + 2,
                                                  stackMetadata.vendor_specific->end())});
    }
  }
  /* Note: stackMetadata.program_info
   *       stackMetadata.language
   *       stackMetadata.ccid_list
   *       stackMetadata.parental_rating
   *       stackMetadata.program_info_uri
   *       stackMetadata.extended_metadata
   *       stackMetadata.audio_active_state
   *       stackMetadata.broadcast_audio_immediate_rendering
   *       are not sent over the AIDL interface as they are considered as
   *       irrelevant for the configuration process.
   */
  return out_ltvs;
}

bluetooth::le_audio::types::LeAudioLtvMap GetStackMetadataFromAidlFormat(
        const std::vector<std::optional<::aidl::android::hardware::bluetooth::audio::MetadataLtv>>&
                source) {
  bluetooth::le_audio::types::LeAudioLtvMap cfg;
  (void)source;
  for (auto const& entry : source) {
    if (!entry.has_value()) {
      continue;
    }

    if (entry->getTag() ==
        ::aidl::android::hardware::bluetooth::audio::MetadataLtv::preferredAudioContexts) {
      auto aidl_contexts = entry->get<
              ::aidl::android::hardware::bluetooth::audio::MetadataLtv::preferredAudioContexts>();
      cfg.Add(bluetooth::le_audio::types::kLeAudioMetadataTypePreferredAudioContext,
              (uint16_t)aidl_contexts.values.bitmask);

    } else if (entry->getTag() ==
               ::aidl::android::hardware::bluetooth::audio::MetadataLtv::streamingAudioContexts) {
      auto aidl_contexts = entry->get<
              ::aidl::android::hardware::bluetooth::audio::MetadataLtv::streamingAudioContexts>();
      cfg.Add(bluetooth::le_audio::types::kLeAudioMetadataTypeStreamingAudioContext,
              (uint16_t)aidl_contexts.values.bitmask);

    } else if (entry->getTag() ==
               ::aidl::android::hardware::bluetooth::audio::MetadataLtv::vendorSpecific) {
      auto aidl_vendor_data = entry->get<
              ::aidl::android::hardware::bluetooth::audio::MetadataLtv::vendorSpecific>();
      cfg.Add(bluetooth::le_audio::types::kLeAudioMetadataTypeVendorSpecific,
              aidl_vendor_data.companyId, aidl_vendor_data.opaqueValue);
    }
  }
  return cfg;
}

std::optional<
        std::vector<std::optional<::aidl::android::hardware::bluetooth::audio::
                                          IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>
GetAidlLeAudioDeviceCapabilitiesFromStackFormat(
        const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>& pacs) {
  std::vector<std::optional<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                    LeAudioDeviceCapabilities>>
          caps;

  if (pacs.has_value()) {
    for (auto const& rec : pacs.value()) {
      ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
              LeAudioDeviceCapabilities cap;
      cap.codecId = GetAidlCodecIdFromStackFormat(rec.codec_id);

      cap.codecSpecificCapabilities = GetAidlCodecCapabilitiesFromStack(rec.codec_spec_caps);

      cap.vendorCodecSpecificCapabilities =
              (rec.codec_spec_caps_raw.empty()
                       ? std::nullopt
                       : std::optional<std::vector<uint8_t>>(rec.codec_spec_caps_raw));
      cap.metadata = GetAidlMetadataFromStackFormat(rec.metadata);
      caps.push_back(cap);
    }
  }
  return caps.empty() ? std::nullopt
                      : std::optional<std::vector<std::optional<
                                ::aidl::android::hardware::bluetooth::audio::
                                        IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>(caps);
}

::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration
GetAidlLeAudioAseConfigurationFromStackFormat(
        const ::bluetooth::audio::le_audio::endpoint_config_req& config_req) {
  ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration ase_config;

  ase_config.targetLatency =
          ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration::TargetLatency(
                  config_req.codec_configuration.target_latency);
  ase_config.targetPhy = static_cast<::aidl::android::hardware::bluetooth::audio::Phy>(
          config_req.codec_configuration.target_phy);
  ase_config.codecId = GetAidlCodecIdFromStackFormat(config_req.codec_configuration.codec_id);

  // For LC3 we can populate the LTV map
  if (config_req.codec_configuration.codec_id.coding_format == 0x06) {
    ::bluetooth::le_audio::types::LeAudioLtvMap ltv_map;
    if (ltv_map.Parse(config_req.codec_configuration.codec_spec_conf.data(),
                      config_req.codec_configuration.codec_spec_conf.size())) {
      ase_config.codecConfiguration = GetAidlCodecSpecificConfigurationFromStack(ltv_map);
    }
  } else {
    ase_config.vendorCodecConfiguration = config_req.codec_configuration.codec_spec_conf;
  }

  // Note: .metadata field is not used by the BAP peripheral role since metadata is known
  //       at ASE Enable request, not at ASE codec configure request.
  return ase_config;
}

::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration
GetAidlLeAudioAseConfigurationFromStackFormat(
        const ::bluetooth::le_audio::types::CodecConfigSetting& codec_config,
        uint8_t target_latency, uint8_t target_phy,
        const ::bluetooth::le_audio::types::LeAudioLtvMap& metadata) {
  ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration ase_config;

  ase_config.targetLatency =
          ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration::TargetLatency(
                  target_latency);
  ase_config.targetPhy = static_cast<Phy>(target_phy);
  ase_config.codecId = GetAidlCodecIdFromStackFormat(codec_config.id);
  ase_config.codecConfiguration = GetAidlCodecSpecificConfigurationFromStack(codec_config.params);
  ase_config.vendorCodecConfiguration = codec_config.vendor_params;
  ase_config.metadata = GetAidlMetadataFromStackFormat(metadata);
  return ase_config;
}

::bluetooth::le_audio::types::LeAudioLtvMap GetStackLeAudioLtvMapFromAidlFormat(
        const std::vector<
                ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv>&
                aidl_config_ltvs) {
  ::bluetooth::le_audio::types::LeAudioLtvMap stack_ltv;
  for (auto const& ltv : aidl_config_ltvs) {
    switch (ltv.getTag()) {
      case ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::Tag::
              codecFrameBlocksPerSDU:
        stack_ltv.Add(
                ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeCodecFrameBlocksPerSdu,
                (uint8_t)ltv
                        .get<::aidl::android::hardware::bluetooth::audio::
                                     CodecSpecificConfigurationLtv::Tag::codecFrameBlocksPerSDU>()
                        .value);
        break;
      case ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::Tag::
              samplingFrequency:
        stack_ltv.Add(
                ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeSamplingFreq,
                (uint8_t)ltv.get<::aidl::android::hardware::bluetooth::audio::
                                         CodecSpecificConfigurationLtv::Tag::samplingFrequency>());
        break;
      case ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::Tag::
              frameDuration:
        stack_ltv.Add(
                ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeFrameDuration,
                (uint8_t)ltv.get<::aidl::android::hardware::bluetooth::audio::
                                         CodecSpecificConfigurationLtv::Tag::frameDuration>());
        break;
      case ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::Tag::
              audioChannelAllocation:
        stack_ltv.Add(
                ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeAudioChannelAllocation,
                (uint32_t)ltv
                        .get<::aidl::android::hardware::bluetooth::audio::
                                     CodecSpecificConfigurationLtv::Tag::audioChannelAllocation>()
                        .bitmask);
        break;
      case ::aidl::android::hardware::bluetooth::audio::CodecSpecificConfigurationLtv::Tag::
              octetsPerCodecFrame:
        stack_ltv.Add(
                ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeOctetsPerCodecFrame,
                (uint16_t)ltv
                        .get<::aidl::android::hardware::bluetooth::audio::
                                     CodecSpecificConfigurationLtv::Tag::octetsPerCodecFrame>()
                        .value);
        break;
      default:
        break;
    }
  }
  return stack_ltv;
}

::bluetooth::le_audio::broadcaster::BroadcastSubgroupBisCodecConfig GetStackBisConfigFromAidlFormat(
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                LeAudioSubgroupBisConfiguration& aidl_cfg,
        ::bluetooth::le_audio::types::LeAudioCodecId& out_codec_id) {
  out_codec_id = GetStackCodecIdFromAidlFormat(aidl_cfg.bisConfiguration.codecId);

  // Note: Using the hardcoded value for now - the BIS allocated channel
  uint8_t bis_channel_cnt = 1;

  // Note: No support for the metadata at the BIS level in the BT stack yet.

  return ::bluetooth::le_audio::broadcaster::BroadcastSubgroupBisCodecConfig(
          aidl_cfg.numBis, bis_channel_cnt,
          GetStackLeAudioLtvMapFromAidlFormat(aidl_cfg.bisConfiguration.codecConfiguration),
          aidl_cfg.bisConfiguration.vendorCodecConfiguration.empty()
                  ? std::nullopt
                  : std::optional<std::vector<uint8_t>>(
                            aidl_cfg.bisConfiguration.vendorCodecConfiguration));
}

std::vector<::bluetooth::le_audio::broadcaster::BroadcastSubgroupCodecConfig>
GetStackSubgroupsFromAidlFormat(
        const std::vector<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                  LeAudioBroadcastSubgroupConfiguration>& aidl_subgroups) {
  std::vector<::bluetooth::le_audio::broadcaster::BroadcastSubgroupCodecConfig> vec;
  for (const auto& subgroup : aidl_subgroups) {
    std::vector<::bluetooth::le_audio::broadcaster::BroadcastSubgroupBisCodecConfig>
            bis_codec_configs;
    ::bluetooth::le_audio::types::LeAudioCodecId codec_id;
    for (auto const& bis_cfg : subgroup.bisConfigurations) {
      bis_codec_configs.push_back(GetStackBisConfigFromAidlFormat(bis_cfg, codec_id));
    }

    uint8_t bits_per_sample = 16;  // Note: Irrelevant for the offloader
    ::bluetooth::le_audio::broadcaster::BroadcastSubgroupCodecConfig stack_subgroup(
            codec_id, bis_codec_configs, bits_per_sample, subgroup.vendorCodecConfiguration);
    vec.push_back(stack_subgroup);
  }
  return vec;
}

std::optional<::bluetooth::le_audio::broadcaster::BroadcastConfiguration>
GetStackBroadcastConfigurationFromAidlFormat(
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                LeAudioBroadcastConfigurationSetting& setting) {
  ::bluetooth::le_audio::broadcaster::BroadcastConfiguration cfg{
          .subgroups = GetStackSubgroupsFromAidlFormat(setting.subgroupsConfigurations),
          .qos = ::bluetooth::le_audio::broadcaster::BroadcastQosConfig(
                  setting.retransmitionNum, setting.maxTransportLatencyMs),
          .data_path = GetStackDataPathFromAidlFormat(setting.dataPathConfiguration.value_or(
                  ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                          LeAudioDataPathConfiguration{})),
          .sduIntervalUs = (uint32_t)setting.sduIntervalUs,
          .maxSduOctets = (uint16_t)setting.maxSduOctets,
          .phy = 0,  // recomputed later on
          .packing = (uint8_t)setting.packing,
          .framing = (uint8_t)setting.framing,
  };

  for (auto phy : setting.phy) {
    cfg.phy |= static_cast<int8_t>(phy);
  }

  return std::move(cfg);
}

uint8_t GetStackPhyBitmaskFromAidl(const std::vector<Phy>& phy_array) {
  if (phy_array.empty()) {
    return 0;
  }

  uint8_t phy_bitmask = 0;
  for (const auto& phy_value : phy_array) {
    switch (phy_value) {
      case Phy::HDT:
        phy_bitmask |= bluetooth::hci::kIsoCigPhyHdt;
        break;
      case Phy::ONE_M:
        phy_bitmask |= bluetooth::hci::kIsoCigPhy1M;
        break;
      case Phy::TWO_M:
        phy_bitmask |= bluetooth::hci::kIsoCigPhy2M;
        break;
      case Phy::CODED:
        phy_bitmask |= bluetooth::hci::kIsoCigPhyC;
        break;
      default:
        log::warn("Unknown PHY value from AIDL: {}", static_cast<int>(phy_value));
        break;
    }
  }
  return phy_bitmask;
}

static ::bluetooth::le_audio::types::QosConfigSetting GetStackQosConfigSettingFromAidl(
        const std::optional<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                    LeAudioAseQosConfiguration>& aidl_qos,
        ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration::TargetLatency
                target_latency) {
  auto config = ::bluetooth::le_audio::types::QosConfigSetting();
  if (aidl_qos.has_value()) {
    config.sduIntervalUs = aidl_qos->sduIntervalUs;
    config.max_transport_latency = aidl_qos->maxTransportLatencyMs;
    config.maxSdu = aidl_qos->maxSdu;
    config.retransmission_number = aidl_qos->retransmissionNum;
    if (aidl_qos->maxSduForAbrCodec.has_value()) {
      config.max_sdu_for_abr.assign(aidl_qos->maxSduForAbrCodec->begin(),
                                    aidl_qos->maxSduForAbrCodec->end());
    }
    config.phy_bitmask = GetStackPhyBitmaskFromAidl(aidl_qos->phy);
  }
  config.target_latency = (uint8_t)target_latency;

  return config;
}

static ::bluetooth::le_audio::types::CodecConfigSetting GetCodecConfigSettingFromAidl(
        const std::optional<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>&
                ase_config) {
  auto stack_config = ::bluetooth::le_audio::types::CodecConfigSetting();
  stack_config.channel_count_per_iso_stream = 0;

  if (ase_config.has_value()) {
    if (ase_config->codecId.has_value()) {
      stack_config.id = GetStackCodecIdFromAidlFormat(ase_config->codecId.value());
    }
    if (ase_config->vendorCodecConfiguration.has_value()) {
      stack_config.vendor_params = ase_config->vendorCodecConfiguration.value();
    }

    if (!ase_config->codecConfiguration.empty()) {
      stack_config.params = GetStackLeAudioLtvMapFromAidlFormat(ase_config->codecConfiguration);
      auto cfg = stack_config.params.GetAsCoreCodecConfig();
      if (cfg.audio_channel_allocation.has_value()) {
        auto allocation_bitset = std::bitset<32>(cfg.audio_channel_allocation.value());
        // Value of 0x00000000 means MonoAudio - one channel per iso stream
        stack_config.channel_count_per_iso_stream =
                allocation_bitset.any() ? allocation_bitset.count() : 1;
      }
    }
  }

  return stack_config;
}

::bluetooth::le_audio::types::DataPathConfiguration GetStackDataPathFromAidlFormat(
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                LeAudioDataPathConfiguration& dp) {
  auto config = ::bluetooth::le_audio::types::DataPathConfiguration{
          .dataPathId = static_cast<uint8_t>(dp.dataPathId),
          .dataPathConfig = {},
          .isoDataPathConfig = {
                  .codecId = GetStackCodecIdFromAidlFormat(dp.isoDataPathConfiguration.codecId),
                  .isTransparent = dp.isoDataPathConfiguration.isTransparent,
                  .controllerDelayUs = (uint32_t)dp.isoDataPathConfiguration.controllerDelayUs,
                  .configuration = {},
          }};

  // Due to AIDL not having the Transparent codec type, it uses the boolean and
  // we should manually align the codecId.
  if (config.isoDataPathConfig.isTransparent) {
    config.isoDataPathConfig.codecId.coding_format = 0x03;  // Transparent
    config.isoDataPathConfig.codecId.vendor_codec_id = 0x00;
    config.isoDataPathConfig.codecId.vendor_company_id = 0x00;
  }

  if (dp.dataPathConfiguration.configuration) {
    config.dataPathConfig = *dp.dataPathConfiguration.configuration;
  }

  // Due to AIDL not having the Transparent codec type, it uses the boolean and
  // we should manually align the codecId.
  if (config.isoDataPathConfig.isTransparent) {
    config.isoDataPathConfig.codecId.coding_format = bluetooth::hci::kIsoCodingFormatTransparent;
    config.isoDataPathConfig.codecId.vendor_codec_id = 0x00;
    config.isoDataPathConfig.codecId.vendor_company_id = 0x00;
  }

  if (dp.isoDataPathConfiguration.configuration) {
    config.isoDataPathConfig.configuration = *dp.isoDataPathConfiguration.configuration;
  }

  return config;
}

// The number of source entries is the total count of ASEs within the group to
// be configured
static ::bluetooth::le_audio::types::AseConfiguration GetStackAseConfigurationFromAidl(
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                LeAudioAseConfigurationSetting::AseDirectionConfiguration& source) {
  auto stack_qos = GetStackQosConfigSettingFromAidl(source.qosConfiguration,
                                                    source.aseConfiguration.targetLatency);

  auto config = ::bluetooth::le_audio::types::AseConfiguration(
          GetCodecConfigSettingFromAidl(source.aseConfiguration), stack_qos);
  if (source.dataPathConfiguration.has_value()) {
    config.data_path_configuration = GetStackDataPathFromAidlFormat(*source.dataPathConfiguration);
  }
  if (source.aseConfiguration.metadata.has_value()) {
    config.metadata = GetStackMetadataFromAidlFormat(*source.aseConfiguration.metadata);
  }
  return config;
}

static std::string StackTargetLatencyToString(uint8_t target_latency) {
  switch (target_latency) {
    case ::bluetooth::le_audio::types::kTargetLatencyUndefined:
      return "TargetLatencyUndefined";
    case ::bluetooth::le_audio::types::kTargetLatencyLower:
      return "LowLatency";
    case ::bluetooth::le_audio::types::kTargetLatencyBalancedLatencyReliability:
      return "BalancedReliability";
    case ::bluetooth::le_audio::types::kTargetLatencyHigherReliability:
      return "HighReliability";
    default:
      std::stringstream str;
      str << "TargetLatencyUnknown (" << std::hex << std::setw(2) << std::setfill('0')
          << static_cast<int>(target_latency) << ")";
      return str.str();
  }
}

static std::string GenerateNameForConfig(
        const ::bluetooth::le_audio::types::AudioSetConfiguration& config) {
  auto namegen = [](const std::vector<::bluetooth::le_audio::types::AseConfiguration>& configs,
                    const char* dir_str) {
    std::stringstream cfg_str;
    if (configs.size() > 0) {
      auto current_config = configs.begin();
      while (current_config != configs.end()) {
        uint8_t cfg_multiplier = 1;
        auto last_equal_config = current_config;
        auto current_codec = current_config->codec;
        while (++last_equal_config != configs.end()) {
          // For the purpose of name generation, ignore the audio channel allocation
          auto current_codec_no_channels = current_codec;
          auto last_codec_no_channels = last_equal_config->codec;
          current_codec_no_channels.params.Add(
                  ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeAudioChannelAllocation,
                  (uint32_t)0);
          last_codec_no_channels.params.Add(
                  ::bluetooth::le_audio::codec_spec_conf::kLeAudioLtvTypeAudioChannelAllocation,
                  (uint32_t)0);

          if (current_codec_no_channels != last_codec_no_channels) {
            break;
          }
          ++cfg_multiplier;
          current_config = last_equal_config;
        }

        // Channel configuration
        cfg_str << +cfg_multiplier << "-" << +current_codec.GetChannelCountPerIsoStream() << "chan";
        cfg_str << "-" << dir_str << "Ase-";
        // Codec Id
        cfg_str << "CodecId_" << +current_codec.id.coding_format << "_"
                << +current_codec.id.vendor_company_id << "_" << +current_codec.id.vendor_codec_id
                << "-";
        // Codec parameters
        if (current_codec.id == ::bluetooth::le_audio::types::kLeAudioCodecHeadtracking) {
          cfg_str << "Headtracking";
        } else {
          cfg_str << current_codec.GetSamplingFrequencyHz() << "hz";
          if (current_codec.id.coding_format ==
              ::bluetooth::le_audio::types::kLeAudioCodingFormatLC3) {
            cfg_str << "_" << current_codec.GetOctetsPerFrame() << "oct";
            cfg_str << "_" << current_codec.GetDataIntervalUs() << "us";
          }
          // QoS
          cfg_str << "-" << StackTargetLatencyToString(current_config->qos.target_latency);
        }

        if (last_equal_config == configs.end()) {
          break;
        }

        // Check if there are some different configs left
        ++current_config;
      }
    }
    return cfg_str.str();
  };

  std::stringstream name;
  name << "AIDL";
  if (!config.confs.sink.empty()) {
    name << "-" << namegen(config.confs.sink, "Sink");
  }
  if (!config.confs.source.empty()) {
    name << "-" << namegen(config.confs.source, "Source");
  }
  return name.str();
}

static ::bluetooth::le_audio::types::AudioSetConfiguration GetStackConfigSettingFromAidl(
        ::bluetooth::le_audio::types::LeAudioContextType ctx_type,
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                LeAudioAseConfigurationSetting& aidl_ase_config) {
  /* Verify the returned audio context and report if not matching */
  if (aidl_ase_config.audioContext.bitmask != (uint16_t)ctx_type) {
    log::error("Audio Context mismatch. Expected {}, but received: {}", (int)ctx_type,
               aidl_ase_config.audioContext.bitmask);
  }

  ::bluetooth::le_audio::types::AudioSetConfiguration cig_config{
          .name = "AIDL codec provider configuration",
          .packing = (uint8_t)aidl_ase_config.packing,
          .confs = {.sink = {}, .source = {}},
  };

  if (aidl_ase_config.sinkAseConfiguration) {
    for (auto const& entry : *aidl_ase_config.sinkAseConfiguration) {
      if (entry) {
        cig_config.confs.sink.push_back(GetStackAseConfigurationFromAidl(*entry));
      }
    }
  }

  if (aidl_ase_config.sourceAseConfiguration) {
    for (auto const& entry : *aidl_ase_config.sourceAseConfiguration) {
      if (entry) {
        cig_config.confs.source.push_back(GetStackAseConfigurationFromAidl(*entry));
      }
    }
  }

  if (aidl_ase_config.flags.has_value()) {
    if (aidl_ase_config.flags->bitmask &
        ::aidl::android::hardware::bluetooth::audio::ConfigurationFlags::
                ALLOW_ASYMMETRIC_CONFIGURATIONS) {
      log::debug("Asymmetric configuration support flag set.");
    }
    if (aidl_ase_config.flags->bitmask &
        ::aidl::android::hardware::bluetooth::audio::ConfigurationFlags::LOW_LATENCY) {
      log::debug("Low latency support flag set.");
    }
  }

  if (aidl_ase_config.latencySetting.has_value()) {
    log::debug("Latency setting update along with the config.");
    ::bluetooth::le_audio::types::LeAudioUpdateLatencySetting latency_setting;
    latency_setting.default_suggested_latency_ms =
            aidl_ase_config.latencySetting->defaultSuggestedLatencyMs;

    if (aidl_ase_config.latencySetting->suggestedLatencyRules.has_value()) {
      for (auto const& rule : *aidl_ase_config.latencySetting->suggestedLatencyRules) {
        if (rule.has_value()) {
          latency_setting.suggested_latency_rules.push_back(
                  {.suggested_latency_ms = (uint32_t)rule->suggestedLatencyMs,
                   .config_change_condition_flags =
                           (uint32_t)rule->configChangeConditionFlags.bitmask});
        }
      }
    }
    cig_config.latency_setting = std::move(latency_setting);
  }

  cig_config.name = GenerateNameForConfig(cig_config);
  return cig_config;
}

std::optional<::bluetooth::le_audio::types::AudioSetConfiguration>
GetStackUnicastConfigurationFromAidlFormat(
        ::bluetooth::le_audio::types::LeAudioContextType ctx_type,
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                LeAudioAseConfigurationSetting& config) {
  auto stack_config = GetStackConfigSettingFromAidl(ctx_type, config);

  if (stack_config.confs.sink.empty() && stack_config.confs.source.empty()) {
    log::error("Unexpected empty sink and source configurations!");
    return std::nullopt;
  }
  return stack_config;
}

static void fillStackProviderInfoDetails(
        IBluetoothAudioProviderFactory::ProviderInfo const& hal_provider_info,
        bluetooth::le_audio::ProviderInfo& stack_provider_info, bool decoding) {
  std::map<::bluetooth::le_audio::types::LeAudioCodecId, uint16_t> freq;
  std::map<::bluetooth::le_audio::types::LeAudioCodecId, uint8_t> frame_dur;
  std::map<::bluetooth::le_audio::types::LeAudioCodecId, uint8_t> chan_counts;

  /* This function translates AUDIO HAL types to LE AUDIO CAPABILITIES (not conifiguration)*/
  for (auto& hal_codec_info : hal_provider_info.codecInfos) {
    if (hal_codec_info.transport.getTag() != CodecInfo::Transport::leAudio) {
      continue;
    }

    // Check if any non-mandatory (other than LC3) codec is supported
    if (hal_codec_info.id != ::aidl::android::hardware::bluetooth::audio::CodecId::Core::LC3) {
      stack_provider_info.isMulticodecSupported = true;
    }

    // Check provider info flags
    auto le_codec_info = hal_codec_info.transport.get<CodecInfo::Transport::leAudio>();

    if (le_codec_info.flags->bitmask & ConfigurationFlags::ALLOW_ASYMMETRIC_CONFIGURATIONS) {
      stack_provider_info.allowAsymmetric = true;
    }

    if (le_codec_info.flags->bitmask & ConfigurationFlags::LOW_LATENCY) {
      stack_provider_info.lowLatency = true;
    }

    auto& codec_info = decoding ? stack_provider_info.decoding_codec_configs
                                : stack_provider_info.encoding_codec_configs;

    std::vector<bluetooth::le_audio::ProviderInfo::CentralCodecInfo::configuration> configs;

    auto codec_id = GetStackCodecIdFromAidlFormat(hal_codec_info.id);
    for (auto& freq : le_codec_info.samplingFrequencyHz) {
      for (auto& dur : le_codec_info.frameDurationUs) {
        for (auto& channel : le_codec_info.channelMode) {
          uint8_t chan_count =
                  ::bluetooth::le_audio::codec_spec_caps::kLeAudioCodecChannelCountSingleChannel;
          if (channel == ::aidl::android::hardware::bluetooth::audio::ChannelMode::STEREO) {
            chan_count =
                    ::bluetooth::le_audio::codec_spec_caps::kLeAudioCodecChannelCountTwoChannel;
          }
          for (auto& bitdepth : le_codec_info.bitdepth) {
            configs.push_back({freq, dur, chan_count, bitdepth});
          }
        }
      }
    }
    codec_info.push_back({codec_id, configs});
  }
}

std::optional<bluetooth::le_audio::ProviderInfo> GetStackProviderInfoFromAidl(
        std::optional<IBluetoothAudioProviderFactory::ProviderInfo> const& encoding_provider_info,
        std::optional<IBluetoothAudioProviderFactory::ProviderInfo> const& decoding_provider_info) {
  if (!encoding_provider_info.has_value() && !decoding_provider_info.has_value()) {
    log::error("Neither the encoding or decoding provider info are correct.");
    return std::nullopt;
  }

  auto result = bluetooth::le_audio::ProviderInfo();
  if (encoding_provider_info.has_value()) {
    log::debug("Encoding: {}", encoding_provider_info->toString());
    fillStackProviderInfoDetails(encoding_provider_info.value(), result, false);
  }

  if (decoding_provider_info.has_value()) {
    log::debug("Decoding: {}", decoding_provider_info->toString());
    fillStackProviderInfoDetails(decoding_provider_info.value(), result, true);
  }

  log::debug("Stack: {}", result.toString());
  return result;
}

::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
        LeAudioBroadcastConfigurationRequirement
        GetAidlLeAudioBroadcastConfigurationRequirementFromStackFormat(
                const std::vector<std::pair<::bluetooth::le_audio::types::LeAudioContextType,
                                            uint8_t>>& subgroup_quality) {
  auto aidl_requirements = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
          LeAudioBroadcastConfigurationRequirement();

  for (auto const& [context, quality] : subgroup_quality) {
    ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
            LeAudioBroadcastSubgroupConfigurationRequirement req;
    req.audioContext.bitmask = static_cast<uint16_t>(context);

    // Note: Currently there is no equivalent of this in the stack data format
    req.bisNumPerSubgroup = 2;

    if (quality == ::bluetooth::le_audio::QUALITY_STANDARD) {
      req.quality = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
              BroadcastQuality::STANDARD;
    } else if (quality == ::bluetooth::le_audio::QUALITY_HIGH) {
      req.quality = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
              BroadcastQuality::HIGH;
    }

    aidl_requirements.subgroupConfigurationRequirements.push_back(req);
  }

  return aidl_requirements;
}

::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
        LeAudioConfigurationRequirement
        GetAidlLeAudioUnicastConfigurationRequirementsFromStackFormat(
                ::bluetooth::le_audio::types::LeAudioContextType context_type,
                const std::optional<std::vector<
                        ::bluetooth::le_audio::CodecManager::UnicastConfigurationRequirements::
                                DeviceDirectionRequirements>>& sink_reqs,
                const std::optional<std::vector<
                        ::bluetooth::le_audio::CodecManager::UnicastConfigurationRequirements::
                                DeviceDirectionRequirements>>& source_reqs,
                ::bluetooth::le_audio::CodecManager::Flags flags) {
  auto aidl_reqs = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
          LeAudioConfigurationRequirement();

  if (sink_reqs) {
    aidl_reqs.sinkAseRequirement = std::make_optional<std::vector<
            std::optional<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                  LeAudioConfigurationRequirement::AseDirectionRequirement>>>();

    for (auto const& stack_req : *sink_reqs) {
      auto aidl_req = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
              LeAudioConfigurationRequirement::AseDirectionRequirement();
      aidl_req.aseConfiguration.targetLatency = static_cast<
              ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration::TargetLatency>(
              stack_req.target_latency);
      aidl_req.aseConfiguration.targetPhy = static_cast<Phy>(stack_req.target_Phy);

      // TODO(b/341936031): Add the codec enforcement mechanism in the stack
      // aidl_req.aseConfiguration.codecId =
      // GetAidlCodecIdFromStackFormat(stack_req.codecId);
      aidl_req.aseConfiguration.codecConfiguration =
              GetAidlCodecSpecificConfigurationFromStack(stack_req.params);

      aidl_reqs.sinkAseRequirement->push_back(aidl_req);
    }
  }

  if (source_reqs) {
    aidl_reqs.sourceAseRequirement = std::make_optional<std::vector<
            std::optional<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                  LeAudioConfigurationRequirement::AseDirectionRequirement>>>();

    for (auto const& stack_req : *source_reqs) {
      auto aidl_req = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
              LeAudioConfigurationRequirement::AseDirectionRequirement();
      aidl_req.aseConfiguration.targetLatency = static_cast<
              ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration::TargetLatency>(
              stack_req.target_latency);
      aidl_req.aseConfiguration.targetPhy = static_cast<Phy>(stack_req.target_Phy);

      // TODO(b/341936031): Add the codec enforcement mechanism in the stack
      // aidl_req.aseConfiguration.codecId =
      // GetAidlCodecIdFromStackFormat(stack_req.codecId);
      aidl_req.aseConfiguration.codecConfiguration =
              GetAidlCodecSpecificConfigurationFromStack(stack_req.params);

      aidl_reqs.sourceAseRequirement->push_back(aidl_req);
    }
  }

  // Context type values match exactly
  aidl_reqs.audioContext.bitmask = (uint32_t)context_type;

  // TODO(b/341935895): Add the feature flags mechanism in the stack
  if (flags != ::bluetooth::le_audio::CodecManager::Flags::NONE) {
    aidl_reqs.flags =
            std::make_optional<::aidl::android::hardware::bluetooth::audio::ConfigurationFlags>();
    if (flags & ::bluetooth::le_audio::CodecManager::Flags::ALLOW_ASYMMETRIC) {
      aidl_reqs.flags->bitmask |= ::aidl::android::hardware::bluetooth::audio::ConfigurationFlags::
              ALLOW_ASYMMETRIC_CONFIGURATIONS;
    }

    if (flags & ::bluetooth::le_audio::CodecManager::Flags::LOW_LATENCY) {
      aidl_reqs.flags->bitmask |=
              ::aidl::android::hardware::bluetooth::audio::ConfigurationFlags::LOW_LATENCY;
    }

    if (flags & ::bluetooth::le_audio::CodecManager::Flags::SPATIAL_AUDIO) {
      aidl_reqs.flags->bitmask |=
              ::aidl::android::hardware::bluetooth::audio::ConfigurationFlags::SPATIAL_AUDIO;
    }
  }

  return aidl_reqs;
}

::bluetooth::le_audio::types::LeAudioLtvMap GetLeAudioLtvMapFromAidlPeripheralCodecCapabilities(
        const ::aidl::android::hardware::bluetooth::audio::LeAudioPeripheralCapabilities::
                CodecCapabilities& aidl_cap) {
  // This is a helper map to convert sample rate in hertz to a BAP-defined enum
  static const std::map<uint32_t, uint16_t> sample_rate_map = {
          {8000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq8000Hz},
          {11025, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq11025Hz},
          {16000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq16000Hz},
          {22050, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq22050Hz},
          {24000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq24000Hz},
          {32000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq32000Hz},
          {44100, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq44100Hz},
          {48000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq48000Hz},
          {88200, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq88200Hz},
          {96000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq96000Hz},
          {176400, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq176400Hz},
          {192000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq192000Hz},
          {384000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioSamplingFreq384000Hz},
  };

  // This is a helper map to convert frame duration in us to a BAP-defined enum
  static const std::map<uint32_t, uint8_t> frame_duration_map = {
          {7500, ::bluetooth::le_audio::codec_spec_caps::kLeAudioCodecFrameDur7500us},
          {10000, ::bluetooth::le_audio::codec_spec_caps::kLeAudioCodecFrameDur10000us},
  };

  static const std::map<ChannelMode, uint8_t> channel_counts_map = {
          {ChannelMode::UNKNOWN, 0b00000001},   // one channel
          {ChannelMode::MONO, 0b00000001},      // one channel
          {ChannelMode::STEREO, 0b00000010},    // two channels
          {ChannelMode::DUALMONO, 0b00000001},  // one channel
  };

  ::bluetooth::le_audio::types::LeAudioLtvMap map;

  // Add the sampling frequencies
  uint16_t sample_freq_bitmap = 0x0000;
  for (auto const& freq : aidl_cap.samplingFrequencyHz) {
    if (sample_rate_map.contains(freq)) {
      sample_freq_bitmap |= sample_rate_map.at(freq);
    }
  }
  if (sample_freq_bitmap) {
    map.Add(::bluetooth::le_audio::codec_spec_caps::kLeAudioLtvTypeSupportedSamplingFrequencies,
            sample_freq_bitmap);
  }

  // Add the frame durations
  uint8_t frame_duration_bitmap = 0x00;
  for (auto const& dur : aidl_cap.frameDurationUs) {
    if (frame_duration_map.contains(dur)) {
      frame_duration_bitmap |= frame_duration_map.at(dur);
    }
  }
  if (frame_duration_bitmap) {
    map.Add(::bluetooth::le_audio::codec_spec_caps::kLeAudioLtvTypeSupportedFrameDurations,
            frame_duration_bitmap);
  }

  // Add the minimum of the minimum octets per frame?
  uint16_t min_oct_per_frame = 0xFFFF;
  for (auto const& oct : aidl_cap.minOctectsPerFrame) {
    if (min_oct_per_frame > oct) {
      min_oct_per_frame = oct;
    }
  }

  // ...and the maximum of the maximum octets per frame?
  uint16_t max_oct_per_frame = 0x0000;
  for (auto const& oct : aidl_cap.maxOctectsPerFrame) {
    if (max_oct_per_frame < oct) {
      max_oct_per_frame = oct;
    }
  }

  if ((min_oct_per_frame != 0xFFFF) && (max_oct_per_frame != 0x0000)) {
    map.Add(::bluetooth::le_audio::codec_spec_caps::kLeAudioLtvTypeSupportedOctetsPerCodecFrame,
            std::vector<uint8_t>{static_cast<uint8_t>(min_oct_per_frame >> 0),
                                 static_cast<uint8_t>(min_oct_per_frame >> 8),
                                 static_cast<uint8_t>(max_oct_per_frame >> 0),
                                 static_cast<uint8_t>(max_oct_per_frame >> 8)});
  }

  // Add the channel counts
  uint8_t channel_counts = 0x00;
  for (auto const& mode : aidl_cap.channelMode) {
    if (channel_counts_map.contains(mode)) {
      channel_counts |= channel_counts_map.at(mode);
    }
  }
  if (channel_counts != 0x00) {
    map.Add(::bluetooth::le_audio::codec_spec_caps::kLeAudioLtvTypeSupportedAudioChannelCounts,
            channel_counts);
  }

  // Add the maximum of the max blocks per SDU as max codec frames per SDU
  uint8_t max_codec_frames_per_sdu = 0x00;
  for (auto const& count : aidl_cap.blocksPerSdu) {
    if (max_codec_frames_per_sdu < count) {
      max_codec_frames_per_sdu = count;
    }
  }
  if (max_codec_frames_per_sdu != 0x00) {
    map.Add(::bluetooth::le_audio::codec_spec_caps::kLeAudioLtvTypeSupportedMaxCodecFramesPerSdu,
            max_codec_frames_per_sdu);
  }

  // Note: pcmBitDepth, and description are ignored
  return map;
}

}  // namespace aidl
}  // namespace audio
}  // namespace bluetooth
