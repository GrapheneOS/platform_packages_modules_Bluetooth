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

#include <gmock/gmock.h>

#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "le_audio/audio_hal_client/audio_hal_client.h"
#include "le_audio/broadcaster/broadcaster_types.h"
#include "le_audio/codec_manager.h"
#include "le_audio/le_audio_types.h"

namespace bluetooth::le_audio {

class MockLeAudioSinkAudioHalClient : public LeAudioSinkAudioHalClient {
public:
  // clang-format off
  MOCK_METHOD(bool, Start, (const LeAudioCodecConfiguration&, Callbacks*, DsaModes), (override));
  MOCK_METHOD(void, Stop, (), (override));
  MOCK_METHOD(size_t, SendData, (std::span<const uint8_t>), (override));
  MOCK_METHOD(void, ConfirmStreamingRequest, (), (override));
  MOCK_METHOD(void, CancelStreamingRequest, (), (override));
  MOCK_METHOD(void, UpdateRemoteDelay, (uint16_t), (override));
  MOCK_METHOD(void, UpdateAudioConfigToHal, (const ::bluetooth::le_audio::stream_config&),
              (override));
  MOCK_METHOD(void, SetCodecPriority,
              (const ::bluetooth::le_audio::types::LeAudioCodecId&, int32_t), (override));
  MOCK_METHOD(void, UpdateBroadcastAudioConfigToHal,
              (const ::bluetooth::le_audio::broadcast_offload_config&), (override));
  MOCK_METHOD(void, SuspendedForReconfiguration, (), (override));
  MOCK_METHOD(void, ReconfigurationComplete, (), (override));
  MOCK_METHOD(void, StreamSuspended, (), (override));
  MOCK_METHOD(std::optional<broadcaster::BroadcastConfiguration>, GetBroadcastConfig,
              ((const std::vector<std::pair<types::LeAudioContextType, uint8_t>>&),
               (const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>&)),
              (const, override));
  MOCK_METHOD(std::optional<::bluetooth::le_audio::types::AudioSetConfiguration>, GetUnicastConfig,
              (const CodecManager::UnicastConfigurationRequirements&), (const, override));
  MOCK_METHOD(void, NotifyNonSuspendedReconfigInitiated, (), (override));
  MOCK_METHOD(void, NotifyNonSuspendedReconfigComplete, (), (override));
  // clang-format on
};

class MockLeAudioSourceAudioHalClient : public LeAudioSourceAudioHalClient {
public:
  // clang-format off
  MOCK_METHOD(bool, Start, (const LeAudioCodecConfiguration&, Callbacks*, DsaModes), (override));
  MOCK_METHOD(void, Stop, (), (override));
  MOCK_METHOD(void, ConfirmStreamingRequest, (), (override));
  MOCK_METHOD(void, CancelStreamingRequest, (), (override));
  MOCK_METHOD(void, UpdateRemoteDelay, (uint16_t), (override));
  MOCK_METHOD(void, UpdateAudioConfigToHal, (const ::bluetooth::le_audio::stream_config&),
              (override));
  MOCK_METHOD(void, SetCodecPriority,
              (const ::bluetooth::le_audio::types::LeAudioCodecId&, int32_t), (override));
  MOCK_METHOD(void, UpdateBroadcastAudioConfigToHal,
              (const ::bluetooth::le_audio::broadcast_offload_config&), (override));
  MOCK_METHOD(void, SuspendedForReconfiguration, (), (override));
  MOCK_METHOD(void, ReconfigurationComplete, (), (override));
  MOCK_METHOD(void, StreamSuspended, (), (override));
  MOCK_METHOD(std::optional<broadcaster::BroadcastConfiguration>, GetBroadcastConfig,
              ((const std::vector<std::pair<types::LeAudioContextType, uint8_t>>&),
               (const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>&)),
              (const, override));
  MOCK_METHOD(std::optional<::bluetooth::le_audio::types::AudioSetConfiguration>, GetUnicastConfig,
              (const CodecManager::UnicastConfigurationRequirements&), (const, override));
  MOCK_METHOD(void, NotifyNonSuspendedReconfigInitiated, (), (override));
  MOCK_METHOD(void, NotifyNonSuspendedReconfigComplete, (), (override));
  // clang-format on
};

}  // namespace bluetooth::le_audio
