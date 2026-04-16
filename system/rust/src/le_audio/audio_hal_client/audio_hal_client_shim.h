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
};

std::unique_ptr<SinkAudioHalClientShim> GetBroadcastSinkClient();
std::unique_ptr<SinkAudioHalClientShim> GetUnicastSinkClient();

std::unique_ptr<SourceAudioHalClientShim> GetBroadcastSourceClient();
std::unique_ptr<SourceAudioHalClientShim> GetUnicastSourceClient();

}  // namespace bluetooth::le_audio
