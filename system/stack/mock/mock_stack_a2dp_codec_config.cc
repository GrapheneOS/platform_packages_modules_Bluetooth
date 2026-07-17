/*
 * Copyright 2021 The Android Open Source Project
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

/*
 * Generated mock file from original source file
 *   Functions generated:67
 */

#include <string>

#include "bta/include/bta_av_api.h"
#include "stack/include/a2dp_codec_api.h"
#include "stack/include/a2dp_ext.h"
#include "stack/include/a2dp_vendor.h"
#include "stack/include/bt_hdr.h"
#include "test/common/mock_functions.h"

A2dpCodecConfig* A2dpCodecConfig::createCodec(
        btav_a2dp_codec_index_t /* codec_index */, btav_a2dp_codec_priority_t /* codec_priority */,
        btav_a2dp_codec_sample_rate_t /* supported_pcm_sample_rates */,
        std::optional<btav_a2dp_codec_info_t> /* codec_info */) {
  inc_func_call_count(__func__);
  return nullptr;
}
A2dpCodecConfig* A2dpCodecs::findSinkCodecConfig(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return nullptr;
}
A2dpCodecConfig* A2dpCodecs::findSourceCodecConfig(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return nullptr;
}
A2dpCodecConfig::A2dpCodecConfig(btav_a2dp_codec_index_t codec_index,
                                 bluetooth::a2dp::CodecId codec_id, const std::string& name,
                                 btav_a2dp_codec_priority_t codec_priority)
    : codec_index_(codec_index),
      codec_id_(codec_id),
      name_(name),
      default_codec_priority_(codec_priority) {
  inc_func_call_count(__func__);
}
A2dpCodecConfig::~A2dpCodecConfig() { inc_func_call_count(__func__); }
A2dpCodecs::A2dpCodecs(const std::vector<btav_a2dp_codec_config_t>& /* codec_priorities */)
    : current_codec_config_(nullptr) {
  inc_func_call_count(__func__);
}
A2dpCodecs::~A2dpCodecs() { inc_func_call_count(__func__); }
bool A2DP_BuildCodecHeader(const uint8_t* /* p_codec_info */, BT_HDR* /* p_buf */,
                           uint16_t /* frames_per_packet */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2DP_CodecEquals(const uint8_t* /* p_codec_info_a */, const uint8_t* /* p_codec_info_b */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2DP_CodecTypeEquals(const uint8_t* /* p_codec_info_a */,
                          const uint8_t* /* p_codec_info_b */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2DP_GetPacketTimestamp(const uint8_t* /* p_codec_info */, const uint8_t* /* p_data */,
                             uint32_t* /* p_timestamp */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2DP_InitCodecConfig(btav_a2dp_codec_index_t /* codec_index */, AvdtpSepConfig* /* p_cfg */,
                          btav_a2dp_codec_sample_rate_t /* supported_pcm_sample_rates */) {
  inc_func_call_count(__func__);
  return false;
}
int A2DP_GetEecoderEffectiveFrameSize(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
bool A2DP_IsPeerSinkCodecValid(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2DP_IsPeerSourceCodecValid(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return false;
}
tA2DP_STATUS A2DP_IsSinkCodecSupported(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return A2DP_NOT_SUPPORTED_CODEC_TYPE;
}
bool A2DP_IsSourceCodecValid(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2DP_UsesRtpHeader(bool /* content_protection_enabled */, const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecConfig::codecConfigIsValid(const btav_a2dp_codec_config_t& /* codec_config */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecConfig::copyOutOtaCodecConfig(uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecConfig::getCodecSpecificConfig(tBT_A2DP_OFFLOAD* /* p_a2dp_offload */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecConfig::isCodecConfigEmpty(const btav_a2dp_codec_config_t& /* codec_config */) {
  inc_func_call_count(__func__);
  return false;
}
tA2DP_STATUS A2dpCodecConfig::setCodecUserConfig(
        const btav_a2dp_codec_config_t& /* codec_user_config */,
        const btav_a2dp_codec_config_t& /* codec_audio_config */,
        const tA2DP_ENCODER_INIT_PEER_PARAMS* /* p_peer_params */,
        const uint8_t* /* p_peer_codec_info */, bool /* is_capability */,
        uint8_t* /* p_result_codec_config */, bool* /* p_restart_input */,
        bool* /* p_restart_output */, bool* /* p_config_updated */) {
  inc_func_call_count(__func__);
  return AVDTP_UNSUPPORTED_CONFIGURATION;
}
bool A2dpCodecs::getCodecConfigAndCapabilities(
        btav_a2dp_codec_config_t* /* p_codec_config */,
        std::vector<btav_a2dp_codec_config_t>* /* p_codecs_local_capabilities */,
        std::vector<btav_a2dp_codec_config_t>* /* p_codecs_selectable_capabilities */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::init(btav_a2dp_codec_sample_rate_t /* supported_pcm_sample_rates */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::isSupportedCodec(btav_a2dp_codec_index_t /* codec_index */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::setCodecAudioConfig(const btav_a2dp_codec_config_t& /* codec_audio_config */,
                                     const tA2DP_ENCODER_INIT_PEER_PARAMS* /* p_peer_params */,
                                     const uint8_t* /* p_peer_sink_capabilities */,
                                     uint8_t* /* p_result_codec_config */,
                                     bool* /* p_restart_output */, bool* /* p_config_updated */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::setCodecConfig(const uint8_t* /* p_peer_codec_info */, bool /* is_capability */,
                                uint8_t* /* p_result_codec_config */,
                                bool /* select_current_codec */) {
  inc_func_call_count(__func__);
  return false;
}
tA2DP_STATUS A2dpCodecs::setCodecOtaConfig(
        const uint8_t* /* p_ota_codec_config */,
        const tA2DP_ENCODER_INIT_PEER_PARAMS* /* p_peer_params */,
        uint8_t* /* p_result_codec_config */, bool* /* p_restart_input */,
        bool* /* p_restart_output */, bool* /* p_config_updated */) {
  inc_func_call_count(__func__);
  return AVDTP_UNSUPPORTED_CONFIGURATION;
}
bool A2dpCodecs::setCodecUserConfig(const btav_a2dp_codec_config_t& /* codec_user_config */,
                                    const tA2DP_ENCODER_INIT_PEER_PARAMS* /* p_peer_params */,
                                    const uint8_t* /* p_peer_sink_capabilities */,
                                    uint8_t* /* p_result_codec_config */,
                                    bool* /* p_restart_input */, bool* /* p_restart_output */,
                                    bool* /* p_config_updated */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::setPeerSinkCodecCapabilities(const uint8_t* /* p_peer_codec_capabilities */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::setPeerSourceCodecCapabilities(const uint8_t* /* p_peer_codec_capabilities */) {
  inc_func_call_count(__func__);
  return false;
}
bool A2dpCodecs::setSinkCodecConfig(const uint8_t* /* p_peer_codec_info */,
                                    bool /* is_capability */, uint8_t* /* p_result_codec_config */,
                                    bool /* select_current_codec */) {
  inc_func_call_count(__func__);
  return false;
}
btav_a2dp_codec_config_t A2dpCodecConfig::getCodecAudioConfig() {
  inc_func_call_count(__func__);
  btav_a2dp_codec_config_t config;
  return config;
}
btav_a2dp_codec_config_t A2dpCodecConfig::getCodecConfig() {
  inc_func_call_count(__func__);
  btav_a2dp_codec_config_t config;
  return config;
}
btav_a2dp_codec_config_t A2dpCodecConfig::getCodecLocalCapability() {
  inc_func_call_count(__func__);
  btav_a2dp_codec_config_t config;
  return config;
}
btav_a2dp_codec_config_t A2dpCodecConfig::getCodecSelectableCapability() {
  inc_func_call_count(__func__);
  btav_a2dp_codec_config_t config;
  return config;
}
btav_a2dp_codec_config_t A2dpCodecConfig::getCodecUserConfig() {
  inc_func_call_count(__func__);
  btav_a2dp_codec_config_t config;
  return config;
}
btav_a2dp_codec_index_t A2DP_SinkCodecIndex(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return BTAV_A2DP_CODEC_INDEX_MAX;
}
btav_a2dp_codec_index_t A2DP_SourceCodecIndex(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return BTAV_A2DP_CODEC_INDEX_MAX;
}
std::string A2DP_CodecIndexStr(btav_a2dp_codec_index_t /* codec_index */) {
  inc_func_call_count(__func__);
  return "";
}
const char* A2DP_CodecName(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return nullptr;
}
const tA2DP_DECODER_INTERFACE* A2DP_GetDecoderInterface(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return nullptr;
}
const tA2DP_ENCODER_INTERFACE* A2DP_GetEncoderInterface(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return nullptr;
}
int A2DP_GetSinkTrackChannelType(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
int A2DP_GetTrackBitsPerSample(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
int A2DP_GetTrackChannelCount(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
int A2DP_GetTrackSampleRate(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
int A2dpCodecConfig::getTrackBitRate() const {
  inc_func_call_count(__func__);
  return 0;
}
std::string A2DP_CodecInfoString(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return "";
}
std::string A2dpCodecConfig::codecBitsPerSample2Str(
        btav_a2dp_codec_bits_per_sample_t /* codec_bits_per_sample */) {
  inc_func_call_count(__func__);
  return "";
}
std::string A2dpCodecConfig::codecChannelMode2Str(
        btav_a2dp_codec_channel_mode_t /* codec_channel_mode */) {
  inc_func_call_count(__func__);
  return "";
}
std::string A2dpCodecConfig::codecConfig2Str(const btav_a2dp_codec_config_t& /* codec_config */) {
  inc_func_call_count(__func__);
  return "";
}
std::string A2dpCodecConfig::codecSampleRate2Str(
        btav_a2dp_codec_sample_rate_t /* codec_sample_rate */) {
  inc_func_call_count(__func__);
  return "";
}
tA2DP_CODEC_TYPE A2DP_GetCodecType(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return A2DP_MEDIA_CT_SBC;
}
bool A2DP_IsCodecTypeValid(tA2DP_CODEC_TYPE /* codec_type */) {
  inc_func_call_count(__func__);
  return false;
}
uint8_t A2DP_GetMediaType(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
uint8_t A2dpCodecConfig::getAudioBitsPerSample() const {
  inc_func_call_count(__func__);
  return 0;
}
void A2DP_InitDefaultCodec(uint8_t* /* p_codec_info */) { inc_func_call_count(__func__); }
void A2dpCodecConfig::debug_codec_dump(int /* fd */) { inc_func_call_count(__func__); }
int A2DP_IotGetPeerSinkCodecType(const uint8_t* /* p_codec_info */) {
  inc_func_call_count(__func__);
  return 0;
}
void A2dpCodecConfig::setCodecPriority(btav_a2dp_codec_priority_t /* codec_priority */) {
  inc_func_call_count(__func__);
}
void A2dpCodecConfig::setDefaultCodecPriority() { inc_func_call_count(__func__); }
void A2dpCodecs::debug_codec_dump(int /* fd */) { inc_func_call_count(__func__); }
void A2dpCodecConfigExt::setCodecConfig(
        btav_a2dp_codec_config_t /*codec_parameters*/,
        uint8_t const /*codec_config*/[AVDT_CODEC_SIZE],
        std::vector<uint8_t> const& /*vendor_specific_parameters*/) {
  inc_func_call_count(__func__);
}
std::optional<A2dpBitrateRange> A2DP_VendorGetBitRateRange(
        bluetooth::a2dp::CodecId /* codec_id */,
        const btav_a2dp_codec_config_t& /* codec_config */) {
  inc_func_call_count(__func__);
  return std::nullopt;
}

namespace bluetooth::a2dp {

std::optional<CodecId> ParseCodecId([[maybe_unused]] uint8_t const media_codec_capabilities[]) {
  inc_func_call_count(__func__);
  return std::nullopt;
}

std::string CodecIdToString(CodecId codec_id) {
  switch (codec_id) {
    case CodecId::SBC:
      return "SBC";
    case CodecId::AAC:
      return "AAC";
    case CodecId::APTX:
      return "APTX";
    case CodecId::APTX_HD:
      return "APTX_HD";
    case CodecId::LDAC:
      return "LDAC";
    case CodecId::OPUS:
      return "OPUS";
    default:
      if (static_cast<uint8_t>(codec_id) == A2DP_MEDIA_CT_NON_A2DP) {
        return std::format("Codec ID: 0x{:04x}, Vendor ID: 0x{:04x}",
                           static_cast<uint16_t>(static_cast<uint64_t>(codec_id) >> 24),
                           static_cast<uint16_t>(static_cast<uint64_t>(codec_id) >> 8));
      } else {
        return std::format("Invalid CodecId: {}", static_cast<uint64_t>(codec_id));
      }
  };
}

}  // namespace bluetooth::a2dp
