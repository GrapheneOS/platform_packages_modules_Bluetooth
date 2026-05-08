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

#include "a2dp_encoding_host.h"

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>

#include <memory>
#include <vector>

#include "a2dp_encoding.h"
#include "btif/include/btif_a2dp_source.h"
#include "btif/include/btif_av.h"
#include "btif/include/btif_hf.h"
#include "stack/include/avdt_api.h"

namespace bluetooth {
namespace audio {
namespace a2dp {

std::string ahal_codec_configuration::ToString() const {
  std::string result_string;
  auto out = std::back_inserter(result_string);

  std::format_to(out,
                 "ahal_codec_configuration: {{\n"
                 "  codec_id: {{ {} }}\n"
                 "  codec_config: {{ {} }}\n"
                 "  peer_mtu: {}\n"
                 "  preferred_encoding_interval_us: {}\n"
                 "  codec_bitrate: {}\n",
                 ::bluetooth::a2dp::CodecIdToString(codec_id), codec_config.ToString(), peer_mtu,
                 preferred_encoding_interval_us, codec_bitrate);

  std::format_to(out, "  codec_specific_information_elements: [\n    ");

  for (size_t i = 0; i < AVDT_CODEC_SIZE; ++i) {
    std::format_to(out, "0x{:02x}",
                   static_cast<unsigned int>(codec_specific_information_elements[i]));
    if (i < AVDT_CODEC_SIZE - 1) {
      std::format_to(out, ", ");
      if ((i + 1) % 8 == 0) {
        std::format_to(out, "\n    ");
      }
    }
  }

  std::format_to(out, "\n  ]");
  std::format_to(out, "\n}}");

  return result_string;
}

void set_remote_delay(uint16_t /*delay_report*/) {}
bool update_codec_offloading_capabilities(bool /*supports_a2dp_hw_offload_v2*/) { return false; }

bool is_hal_enabled() { return true; }
bool is_hal_offloading() { return false; }

static StreamCallbacks null_stream_callbacks_;
static StreamCallbacks const* stream_callbacks_ = &null_stream_callbacks_;

bool init([[maybe_unused]] bluetooth::common::MessageLoopThread* message_loop,
          [[maybe_unused]] StreamCallbacks const* stream_callbacks,
          [[maybe_unused]] bool offload_enabled,
          [[maybe_unused]] const std::vector<btav_a2dp_codec_config_t>& offloading_preference) {
  stream_callbacks_ = stream_callbacks;
  return true;
}

bool init_decoder([[maybe_unused]] bluetooth::audio::a2dp::StreamCallbacks const* stream_callbacks,
                  [[maybe_unused]] bool offload_enabled) {
  return false;
}

void cleanup() { stream_callbacks_ = &null_stream_callbacks_; }

// Set up the codec into BluetoothAudio HAL
bool setup_codec(const ahal_codec_configuration& /* config */) { return true; }

void start_session() {}
void end_session() {}
void set_audio_low_latency_mode_allowed(bool /*allowed*/) {}
void ack_stream_started(Status /*ack*/) {}
void ack_stream_suspended(Status /*ack*/) {}
size_t read(uint8_t* /*p_buf*/, uint32_t /*len*/) { return 0; }
void flush_source() {}

namespace provider {

std::optional<btav_a2dp_codec_index_t> sink_codec_index(const uint8_t* /*p_codec_info*/) {
  return std::nullopt;
}

std::optional<btav_a2dp_codec_index_t> source_codec_index(const uint8_t* /*p_codec_info*/) {
  return std::nullopt;
}

std::optional<const char*> codec_index_str(btav_a2dp_codec_index_t /*codec_index*/) {
  return std::nullopt;
}

bool supports_codec(btav_a2dp_codec_index_t /*codec_index*/) { return false; }

bool codec_info(btav_a2dp_codec_index_t /*codec_index*/, bluetooth::a2dp::CodecId* /*codec_id*/,
                uint8_t* /*codec_info*/, btav_a2dp_codec_config_t* /*codec_config*/) {
  return false;
}

std::optional<a2dp_configuration> get_a2dp_configuration(
        RawAddress /*peer_address*/, std::vector<a2dp_remote_capabilities> const& /*remote_seps*/,
        btav_a2dp_codec_config_t const& /*user_preferences*/,
        std::optional<::bluetooth::a2dp::CodecId> /* user_preferred_codec_id */,
        bool /* is_source */) {
  return std::nullopt;
}

tA2DP_STATUS parse_a2dp_configuration(::bluetooth::a2dp::CodecId /* codec_id */,
                                      const uint8_t* /*codec_info*/,
                                      btav_a2dp_codec_config_t* /*codec_parameters*/,
                                      std::vector<uint8_t>* /*vendor_specific_parameters*/) {
  return A2DP_FAIL;
}

}  // namespace provider

std::optional<btav_a2dp_hal_provider_info_t> get_provider_info() { return std::nullopt; }

btav_a2dp_codec_sample_rate_t get_supported_pcm_sample_rates() {
  return BTAV_A2DP_CODEC_SAMPLE_RATE_NONE;
}

}  // namespace a2dp
}  // namespace audio
}  // namespace bluetooth
