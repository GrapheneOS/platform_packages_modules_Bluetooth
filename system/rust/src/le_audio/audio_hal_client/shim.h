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

#include <rust/cxx.h>

#include <cstddef>
#include <cstdint>
#include <memory>

#ifdef TARGET_FLOSS
#include "audio_hal_interface/audio_linux.h"
#else
#include "hardware/audio.h"
#endif  // TARGET_FLOSS

#include "bta/le_audio/audio_hal_client/audio_hal_client.h"
#include "bta/le_audio/le_audio_types.h"

namespace bluetooth::le_audio {
namespace ffi {
/**
 * Callbacks for the LE Audio Sink role (Remote-to-Local).
 * These are used by the Audio HAL to notify the Bluetooth stack about the status
 * of audio rendering (e.g., when remote audio is being played back locally).
 */
struct SinkAudioHalClientCallbacksWrapper;

/**
 * Callbacks for the LE Audio Source role (Local-to-Remote).
 * These are used by the Audio HAL to deliver captured audio data (e.g., from a
 * microphone) to the Bluetooth stack for transmission to a remote device.
 */
struct SourceAudioHalClientCallbacksWrapper;
}  // namespace ffi

/**
 * Shim implementation for the Sink Audio HAL Client (Remote-to-Local).
 *
 * This client is used to push audio data received from a remote Bluetooth
 * device into the local Android Audio HAL for rendering.
 */
class SinkAudioHalClientCallbacksShim : public LeAudioSinkAudioHalClient::Callbacks {
public:
  explicit SinkAudioHalClientCallbacksShim(
          rust::Box<::bluetooth::le_audio::ffi::SinkAudioHalClientCallbacksWrapper> callbacks);
  ~SinkAudioHalClientCallbacksShim() override = default;

  void OnAudioSuspend() override;
  void OnAudioResume() override;
  void OnAudioMetadataUpdate(const std::vector<record_track_metadata_v7>& sink_metadata) override;

private:
  rust::Box<::bluetooth::le_audio::ffi::SinkAudioHalClientCallbacksWrapper> callbacks_;
};

/**
 * Shim implementation for the Source Audio HAL Client (Local-to-Remote).
 *
 * This client is used to capture audio data from the local Android Audio HAL
 * (e.g., from a microphone) to be sent to a remote Bluetooth device.
 */
class SourceAudioHalClientCallbacksShim : public LeAudioSourceAudioHalClient::Callbacks {
public:
  explicit SourceAudioHalClientCallbacksShim(
          rust::Box<::bluetooth::le_audio::ffi::SourceAudioHalClientCallbacksWrapper> callbacks);
  ~SourceAudioHalClientCallbacksShim() override = default;

  void OnAudioDataReady(const std::vector<uint8_t>& data) override;
  void OnAudioSuspend() override;
  void OnAudioResume() override;
  void OnAudioMetadataUpdate(const std::vector<playback_track_metadata_v7>& source_metadata,
                             DsaMode dsa_mode) override;

private:
  rust::Box<::bluetooth::le_audio::ffi::SourceAudioHalClientCallbacksWrapper> callbacks_;
};

/**
 * Android Audio HAL Client bridge for the Sink role (Remote-to-Local).
 */
class SinkAudioHalClientShim {
public:
  explicit SinkAudioHalClientShim(bool is_broadcast);
  ~SinkAudioHalClientShim() = default;

  bool Start(uint8_t num_channels, uint32_t sample_rate, uint8_t bits_per_sample,
             uint32_t data_interval_us,
             rust::Box<::bluetooth::le_audio::ffi::SinkAudioHalClientCallbacksWrapper> callbacks,
             rust::Slice<const DsaMode> dsa_modes);
  void Stop();
  size_t SendDataToHal(rust::Slice<const uint8_t> data) const;
  void ConfirmStreamingRequest();
  void CancelStreamingRequest();
  void UpdateRemoteDelay(uint16_t delay_ms);
  void SetCodecPriority(const ::bluetooth::le_audio::types::LeAudioCodecId& codec_id,
                        int32_t priority);
  void SuspendedForReconfiguration();
  void ReconfigurationComplete();
  void StreamSuspended();

private:
  std::unique_ptr<LeAudioSinkAudioHalClient> client_;
  std::unique_ptr<SinkAudioHalClientCallbacksShim> callbacks_shim_;
};

/**
 * Android Audio HAL Client bridge for the Source role (Local-to-Remote).
 */
class SourceAudioHalClientShim {
public:
  explicit SourceAudioHalClientShim(bool is_broadcast);
  ~SourceAudioHalClientShim() = default;

  bool Start(uint8_t num_channels, uint32_t sample_rate, uint8_t bits_per_sample,
             uint32_t data_interval_us,
             rust::Box<::bluetooth::le_audio::ffi::SourceAudioHalClientCallbacksWrapper> callbacks,
             rust::Slice<const DsaMode> dsa_modes);
  void Stop();
  void ConfirmStreamingRequest();
  void CancelStreamingRequest();
  void UpdateRemoteDelay(uint16_t delay_ms);
  void SetCodecPriority(const ::bluetooth::le_audio::types::LeAudioCodecId& codec_id,
                        int32_t priority);
  void SuspendedForReconfiguration();
  void ReconfigurationComplete();
  void StreamSuspended();

private:
  std::unique_ptr<LeAudioSourceAudioHalClient> client_;
  std::unique_ptr<SourceAudioHalClientCallbacksShim> callbacks_shim_;
};

std::unique_ptr<SinkAudioHalClientShim> GetBroadcastSinkClient();
std::unique_ptr<SinkAudioHalClientShim> GetUnicastSinkClient();

std::unique_ptr<SourceAudioHalClientShim> GetBroadcastSourceClient();
std::unique_ptr<SourceAudioHalClientShim> GetUnicastSourceClient();

}  // namespace bluetooth::le_audio
