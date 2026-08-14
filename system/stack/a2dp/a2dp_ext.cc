/**
 * Copyright 2023 The Android Open Source Project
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

#include "stack/include/a2dp_ext.h"

#include <bluetooth/log.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

#include "audio_hal_interface/a2dp_encoding.h"
#include "hardware/bt_av.h"
#include "stack/include/a2dp_codec_api.h"
#include "stack/include/a2dp_constants.h"
#include "stack/include/a2dp_hardware_codec_manager.h"

using namespace bluetooth;

A2dpCodecConfigExt::A2dpCodecConfigExt(btav_a2dp_codec_index_t codec_index,
                                       const btav_a2dp_codec_info_t& codec_info, bool is_source)
    : A2dpCodecConfig(codec_index, codec_info.codec_id, codec_info.name,
                      BTAV_A2DP_CODEC_PRIORITY_DEFAULT),
      is_source_(is_source) {
  codec_local_capability_ = codec_info.codec_capabilities;
  ota_codec_config_ = bluetooth::a2dp::MediaCodecCapabilities(codec_info.media_codec_capabilities);
}

tA2DP_STATUS A2dpCodecConfigExt::setCodecConfig(const uint8_t* p_peer_codec_info,
                                                bool /* is_capability */,
                                                uint8_t* p_result_codec_config) {
  if (p_peer_codec_info == nullptr || p_result_codec_config == nullptr) {
    return A2DP_FAIL;
  }

  // Call get_a2dp_config to recompute best capabilities.
  // This method need to update codec_config_, and ota_codec_config_
  // using the local codec_user_config_, and input peer_codec_info.
  using namespace bluetooth::audio::a2dp;
  provider::a2dp_remote_capabilities capabilities = {
          .seid = 0,  // the SEID does not matter here.
          .capabilities = p_peer_codec_info,
  };

  // Compute the codec bitrate hint in the stack (e.g. LDAC Developer-Options
  // bit rate) so it can be forwarded to the audio HAL without codec-specific
  // logic in the HAL.
  auto user_preferences = codec_user_config_;
#if !defined(EXCLUDE_NONSTANDARD_CODECS)
  auto bitrate_range = A2DP_VendorGetBitRateRange(codec_id_, user_preferences);
  if (bitrate_range.has_value()) {
    user_preferences.min_bitrate = bitrate_range->min_bitrate;
    user_preferences.max_bitrate = bitrate_range->max_bitrate;
  }
#endif

  auto result = provider::get_a2dp_configuration(
          RawAddress::kEmpty, std::vector<provider::a2dp_remote_capabilities>{capabilities},
          user_preferences, codec_id_, is_source_);
  if (!result.has_value()) {
    log::error("Failed to set a configuration for {}", name_);
    return AVDTP_UNSUPPORTED_CONFIGURATION;
  }

  auto index_opt =
          is_source_ ? ::bluetooth::a2dp::HardwareCodecManager::GetInstance()->SourceCodecIndex(
                               result->codec_id)
                     : ::bluetooth::a2dp::HardwareCodecManager::GetInstance()->SinkCodecIndex(
                               result->codec_id);
  log::assert_that(index_opt.has_value(), "Codec index not found for provider configuration");
  result->codec_parameters.codec_type = index_opt.value();

  // Use the local capabilities for the selectable capabilities:
  // the provider AIDL HAL does not provide an interface to parse the
  // peer capabilities and the selectable capabilities cannot be
  // computed.
  codec_selectable_capability_ = codec_local_capability_;
  codec_config_ = result->codec_parameters;
  vendor_specific_parameters_ = result->vendor_specific_parameters;
  ota_codec_config_ = bluetooth::a2dp::MediaCodecCapabilities(result->codec_config);
  memcpy(p_result_codec_config, result->codec_config, AVDT_CODEC_SIZE);
  return A2DP_SUCCESS;
}

bool A2dpCodecConfigExt::setPeerCodecCapabilities(const uint8_t* p_peer_codec_capabilities) {
  // Use the local capabilities for the selectable capabilities:
  // the provider AIDL HAL does not provide an interface to parse the
  // peer capabilities and the selectable capabilities cannot be
  // computed.
  codec_selectable_capability_ = codec_local_capability_;
  ota_codec_peer_capability_ = bluetooth::a2dp::MediaCodecCapabilities(p_peer_codec_capabilities);
  return true;
}

void A2dpCodecConfigExt::setCodecConfig(btav_a2dp_codec_config_t codec_parameters,
                                        uint8_t const codec_config[AVDT_CODEC_SIZE],
                                        std::vector<uint8_t> const& vendor_specific_parameters) {
  // Use the local capabilities for the selectable capabilities:
  // the provider AIDL HAL does not provide an interface to parse the
  // peer capabilities and the selectable capabilities cannot be
  // computed.
  codec_selectable_capability_ = codec_local_capability_;
  codec_config_ = codec_parameters;
  ota_codec_config_ = bluetooth::a2dp::MediaCodecCapabilities(codec_config);
  vendor_specific_parameters_ = vendor_specific_parameters;
}

tA2DP_ENCODER_INTERFACE const a2dp_encoder_interface_ext = {
        .encoder_init = [](const tA2DP_ENCODER_INIT_PEER_PARAMS*, A2dpCodecConfig*,
                           a2dp_source_read_callback_t, a2dp_source_enqueue_callback_t) {},
        .encoder_cleanup = []() {},
        .feeding_reset = []() {},
        .feeding_flush = []() {},
        .get_encoder_interval_ms = []() { return (uint64_t)20; },
        .get_effective_frame_size = []() { return 0; },
        .send_frames = [](uint64_t) {},
        .set_transmit_queue_length = [](size_t) {},
};

const tA2DP_ENCODER_INTERFACE* A2DP_GetEncoderInterfaceExt(const uint8_t*) {
  return &a2dp_encoder_interface_ext;
}
