/*
 * Copyright 2019 The Android Open Source Project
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

#include <cstdint>
#include <iomanip>
#include <optional>
#include <sstream>
#include <vector>

#include "common/message_loop_thread.h"
#include "hardware/bt_av.h"
#include "stack/include/a2dp_codec_api.h"
#include "stack/include/a2dp_constants.h"
#include "stack/include/avdt_api.h"

namespace bluetooth {
namespace audio {
namespace a2dp {

/// Loosely copied after the definition from the Bluetooth Audio interface:
/// audio/aidl/android/hardware/bluetooth/audio/BluetoothAudioStatus.aidl
enum class Status {
  SUCCESS = 0,
  UNKNOWN,
  UNSUPPORTED_CODEC_CONFIGURATION,
  FAILURE,
  PENDING,
  RECONFIGURATION,
};

/// Loosely copied after the definition from the Bluetooth Audio interface:
/// audio/aidl/android/hardware/bluetooth/audio/IBluetoothAudioPort.aidl
///
/// Implements callbacks for the BT Audio HAL to start, suspend and configure
/// the audio stream. Completion of the requested operation is indicated
/// by the methods ack_stream_started, ack_stream_suspended.
///
/// The callbacks are always invoked from one of the binder threads.
class StreamCallbacks {
public:
  virtual ~StreamCallbacks() = default;
  virtual Status StartStream([[maybe_unused]] bool low_latency) const {
    log::error("unimplemented");
    return Status::FAILURE;
  }
  virtual Status SuspendStream() const {
    log::error("unimplemented");
    return Status::FAILURE;
  }
  virtual Status StopStream() const {
    log::error("unimplemented");
    return Status::FAILURE;
  }
  virtual Status SetLatencyMode([[maybe_unused]] bool low_latency) const {
    log::error("unimplemented");
    return Status::FAILURE;
  }
  virtual Status SourceMetadataChanged(
          [[maybe_unused]] btav_a2dp_codec_audio_context_t audio_context) const {
    log::error("unimplemented");
    return Status::FAILURE;
  }
  virtual Status UpdateSinkLatency([[maybe_unused]] int64_t latency_ms) const {
    log::error("unimplemented");
    return Status::FAILURE;
  }
};

struct ahal_codec_configuration {
  uint16_t peer_mtu;
  int preferred_encoding_interval_us;
  int codec_bitrate;
  uint8_t codec_specific_information_elements[AVDT_CODEC_SIZE];
  btav_a2dp_codec_config_t codec_config;
  ::bluetooth::a2dp::CodecId codec_id;

  std::string ToString() const;
};

// Initialize BluetoothAudio HAL: openProvider
bool init(bluetooth::common::MessageLoopThread* message_loop,
          StreamCallbacks const* stream_callbacks, bool offload_enabled, bool offload_v2_supported,
          const std::vector<btav_a2dp_codec_config_t>& offloading_preference);

// Initialize BluetoothAudio HAL for decoding session
bool init_decoder(StreamCallbacks const* stream_callbacks, bool offload_enabled);

// Clean up BluetoothAudio HAL
void cleanup();

enum class SetupCodecStatus {
  FAILURE = 0,
  SOFTWARE_ENCODING,
  OFFLOAD_ENCODING_V1,
  OFFLOAD_ENCODING_V2,
};

// Set up the codec into BluetoothAudio HAL.
// Returns the status indicating whether setup failed or the encoding mode configured:
// software encoding, hardware offload v1, or hardware offload v2.
SetupCodecStatus setup_codec(const ahal_codec_configuration& config);

// Set low latency buffer mode allowed or disallowed
void set_audio_low_latency_mode_allowed(bool allowed);

// Send command to the BluetoothAudio HAL: StartSession, EndSession,
// StreamStarted, StreamSuspended
void start_session();
void end_session();
void ack_stream_started(Status status);
void ack_stream_suspended(Status status);

// Read from the FMQ of BluetoothAudio HAL
size_t read(uint8_t* p_buf, uint32_t len);

// Clear the audio FMQ.
void flush_source();

// Update A2DP delay report to BluetoothAudio HAL
void set_remote_delay(uint16_t delay_report);

// Query the PCM capabilities for the software encoding data path.
btav_a2dp_codec_sample_rate_t get_supported_pcm_sample_rates();

// Definitions for A2DP hardware offload codec extensibility.
namespace provider {

struct a2dp_configuration {
  int remote_seid;
  uint8_t codec_config[AVDT_CODEC_SIZE];
  btav_a2dp_codec_config_t codec_parameters;
  std::vector<uint8_t> vendor_specific_parameters;
  ::bluetooth::a2dp::CodecId codec_id;

  inline std::string toString() const {
    std::ostringstream os;
    os << "A2dpConfiguration{";
    os << "remote_seid: " << remote_seid;
    os << ", codec_id: " << ::bluetooth::a2dp::CodecIdToString(codec_id);
    os << ", codec_index: " << codec_parameters.codec_type;
    os << ", codec_config: {";
    for (int i = 0; i < AVDT_CODEC_SIZE; i++) {
      os << "0x" << std::hex << std::setw(2) << std::setfill('0')
         << static_cast<int>(codec_config[i]);
      if (i != AVDT_CODEC_SIZE - 1) {
        os << ",";
      }
    }
    os << "}";
    os << "}";
    return os.str();
  }
};

struct a2dp_remote_capabilities {
  int seid;
  uint8_t const* capabilities;

  inline std::string toString() const {
    std::ostringstream os;
    os << "A2dpRemoteCapabilities{";
    os << "seid: " << seid;
    os << ", capabilities: {";
    if (capabilities != nullptr) {
      for (int i = 0; i < AVDT_CODEC_SIZE; i++) {
        os << "0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<int>(capabilities[i]);
        if (i != AVDT_CODEC_SIZE - 1) {
          os << ",";
        }
      }
    }
    os << "}";
    os << "}";
    return os.str();
  }
};

// Query the codec selection fromt the audio HAL.
// The HAL is expected to pick the best audio configuration based on the
// discovered remote SEPs.
std::optional<a2dp_configuration> get_a2dp_configuration(
        RawAddress peer_address, std::vector<a2dp_remote_capabilities> const& remote_seps,
        btav_a2dp_codec_config_t const& user_preferences,
        std::optional<::bluetooth::a2dp::CodecId> user_preferred_codec_id, bool is_source);

// Query the codec parameters from the audio HAL.
// The HAL is expected to parse the codec configuration
// received from the peer and decide whether accept
// the it or not.
tA2DP_STATUS parse_a2dp_configuration(::bluetooth::a2dp::CodecId codec_id,
                                      const uint8_t* codec_info,
                                      btav_a2dp_codec_config_t* codec_parameters,
                                      std::vector<uint8_t>* vendor_specific_parameters);

}  // namespace provider

std::optional<btav_a2dp_hal_provider_info_t> get_provider_info();

}  // namespace a2dp
}  // namespace audio
}  // namespace bluetooth

namespace std {
template <>
struct formatter<::bluetooth::audio::a2dp::Status>
    : enum_formatter<::bluetooth::audio::a2dp::Status> {};
template <>
struct formatter<::bluetooth::audio::a2dp::SetupCodecStatus>
    : enum_formatter<::bluetooth::audio::a2dp::SetupCodecStatus> {};
}  // namespace std
