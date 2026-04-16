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

#include "audio_hal_client/audio_hal_client_shim.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#ifdef TARGET_FLOSS
#include "audio_hal_interface/audio_linux.h"
#else
#include "hardware/audio.h"
#endif  // TARGET_FLOSS

#include <bluetooth/log.h>

#include "audio_hal_client/ffi.rs.h"
#include "bta/le_audio/le_audio_types.h"
#include "rust/cxx.h"

namespace bluetooth::le_audio {

namespace lea_ffi = ::bluetooth::le_audio::ffi;

using ::bluetooth::le_audio::types::LeAudioCodecId;

// --- Sink Callbacks ---

SinkAudioHalClientCallbacksShim::SinkAudioHalClientCallbacksShim(
        rust::Box<lea_ffi::SinkAudioHalClientCallbacksWrapper> callbacks)
    : callbacks_(std::move(callbacks)) {}

void SinkAudioHalClientCallbacksShim::OnAudioSuspend() { callbacks_->OnAudioSuspend(); }

void SinkAudioHalClientCallbacksShim::OnAudioResume() { callbacks_->OnAudioResume(); }

// TODO: b/462902001 - Implement record_track_metadata_v7 in Rust.
void SinkAudioHalClientCallbacksShim::OnAudioMetadataUpdate(
        const std::vector<record_track_metadata_v7> /*sink_metadata*/) {
  callbacks_->OnAudioMetadataUpdate();
}

// --- Source Callbacks ---

SourceAudioHalClientCallbacksShim::SourceAudioHalClientCallbacksShim(
        rust::Box<lea_ffi::SourceAudioHalClientCallbacksWrapper> callbacks)
    : callbacks_(std::move(callbacks)) {}

void SourceAudioHalClientCallbacksShim::OnAudioDataReady(const std::vector<uint8_t>& data) {
  callbacks_->OnAudioDataReady(rust::Slice<const uint8_t>(data.data(), data.size()));
}

void SourceAudioHalClientCallbacksShim::OnAudioSuspend() { callbacks_->OnAudioSuspend(); }

void SourceAudioHalClientCallbacksShim::OnAudioResume() { callbacks_->OnAudioResume(); }

// TODO: b/462902001 - Implement playback_track_metadata_v7 in Rust.
void SourceAudioHalClientCallbacksShim::OnAudioMetadataUpdate(
        const std::vector<playback_track_metadata_v7> /*source_metadata*/, DsaMode dsa_mode) {
  callbacks_->OnAudioMetadataUpdate(dsa_mode);
}

// --- SinkAudioHalClientShim ---

SinkAudioHalClientShim::SinkAudioHalClientShim(bool is_broadcast) {
  if (is_broadcast) {
    client_ = LeAudioSinkAudioHalClient::AcquireBroadcast();
  } else {
    client_ = LeAudioSinkAudioHalClient::AcquireUnicast();
  }
}

bool SinkAudioHalClientShim::Start(uint8_t num_channels, uint32_t sample_rate,
                                   uint8_t bits_per_sample, uint32_t data_interval_us,
                                   rust::Box<lea_ffi::SinkAudioHalClientCallbacksWrapper> callbacks,
                                   rust::Slice<const DsaMode> dsa_modes) {
  if (!client_) {
    return false;
  }
  callbacks_shim_ = std::make_unique<SinkAudioHalClientCallbacksShim>(std::move(callbacks));
  LeAudioCodecConfiguration config = {
          .num_channels = num_channels,
          .sample_rate = sample_rate,
          .bits_per_sample = bits_per_sample,
          .data_interval_us = data_interval_us,
  };

  std::vector<DsaMode> cpp_dsa_modes(dsa_modes.begin(), dsa_modes.end());
  if (cpp_dsa_modes.empty()) {
    cpp_dsa_modes.push_back(DsaMode::DISABLED);
  }

  return client_->Start(config, callbacks_shim_.get(), std::move(cpp_dsa_modes));
}

void SinkAudioHalClientShim::Stop() {
  if (client_) {
    client_->Stop();
  }
  callbacks_shim_.reset();
}

size_t SinkAudioHalClientShim::SendDataToHal(rust::Slice<const uint8_t> data) const {
  if (!client_) {
    return 0;
  }
  return client_->SendData(std::span<const uint8_t>(data.data(), data.size()));
}

void SinkAudioHalClientShim::ConfirmStreamingRequest() {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->ConfirmStreamingRequest();
}

void SinkAudioHalClientShim::CancelStreamingRequest() {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->CancelStreamingRequest();
}

void SinkAudioHalClientShim::UpdateRemoteDelay(uint16_t delay_ms) {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->UpdateRemoteDelay(delay_ms);
}

void SinkAudioHalClientShim::SetCodecPriority(
        const ::bluetooth::le_audio::types::LeAudioCodecId& codec_id, int32_t priority) {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->SetCodecPriority(codec_id, priority);
}

void SinkAudioHalClientShim::SuspendedForReconfiguration() {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->SuspendedForReconfiguration();
}

void SinkAudioHalClientShim::ReconfigurationComplete() {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->ReconfigurationComplete();
}

void SinkAudioHalClientShim::StreamSuspended() {
  if (!client_) {
    log::warn("sink_client is null.");
    return;
  }
  client_->StreamSuspended();
}

// --- SourceAudioHalClientShim ---

SourceAudioHalClientShim::SourceAudioHalClientShim(bool is_broadcast) {
  if (is_broadcast) {
    client_ = LeAudioSourceAudioHalClient::AcquireBroadcast();
  } else {
    client_ = LeAudioSourceAudioHalClient::AcquireUnicast();
  }
}

bool SourceAudioHalClientShim::Start(
        uint8_t num_channels, uint32_t sample_rate, uint8_t bits_per_sample,
        uint32_t data_interval_us,
        rust::Box<lea_ffi::SourceAudioHalClientCallbacksWrapper> callbacks,
        rust::Slice<const DsaMode> dsa_modes) {
  if (!client_) {
    return false;
  }
  callbacks_shim_ = std::make_unique<SourceAudioHalClientCallbacksShim>(std::move(callbacks));
  LeAudioCodecConfiguration config = {
          .num_channels = num_channels,
          .sample_rate = sample_rate,
          .bits_per_sample = bits_per_sample,
          .data_interval_us = data_interval_us,
  };

  std::vector<DsaMode> cpp_dsa_modes(dsa_modes.begin(), dsa_modes.end());
  if (cpp_dsa_modes.empty()) {
    cpp_dsa_modes.push_back(DsaMode::DISABLED);
  }

  return client_->Start(config, callbacks_shim_.get(), std::move(cpp_dsa_modes));
}

void SourceAudioHalClientShim::Stop() {
  if (client_) {
    client_->Stop();
  }
  callbacks_shim_.reset();
}

void SourceAudioHalClientShim::ConfirmStreamingRequest() {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->ConfirmStreamingRequest();
}

void SourceAudioHalClientShim::CancelStreamingRequest() {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->CancelStreamingRequest();
}

void SourceAudioHalClientShim::UpdateRemoteDelay(uint16_t delay_ms) {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->UpdateRemoteDelay(delay_ms);
}

void SourceAudioHalClientShim::SetCodecPriority(
        const ::bluetooth::le_audio::types::LeAudioCodecId& codec_id, int32_t priority) {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->SetCodecPriority(codec_id, priority);
}

void SourceAudioHalClientShim::SuspendedForReconfiguration() {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->SuspendedForReconfiguration();
}

void SourceAudioHalClientShim::ReconfigurationComplete() {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->ReconfigurationComplete();
}

void SourceAudioHalClientShim::StreamSuspended() {
  if (!client_) {
    log::warn("source_client is null.");
    return;
  }
  client_->StreamSuspended();
}

// --- Factory functions ---

std::unique_ptr<SinkAudioHalClientShim> GetBroadcastSinkClient() {
  return std::make_unique<SinkAudioHalClientShim>(true);
}

std::unique_ptr<SinkAudioHalClientShim> GetUnicastSinkClient() {
  return std::make_unique<SinkAudioHalClientShim>(false);
}

std::unique_ptr<SourceAudioHalClientShim> GetBroadcastSourceClient() {
  return std::make_unique<SourceAudioHalClientShim>(true);
}

std::unique_ptr<SourceAudioHalClientShim> GetUnicastSourceClient() {
  return std::make_unique<SourceAudioHalClientShim>(false);
}

}  // namespace bluetooth::le_audio
