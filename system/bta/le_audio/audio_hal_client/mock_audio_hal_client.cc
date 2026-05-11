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

#include "le_audio/audio_hal_client/mock_audio_hal_client.h"

#include <gtest/gtest.h>

#include <memory>

#include "le_audio/audio_hal_client/audio_hal_client.h"

namespace bluetooth::le_audio {

using ::testing::NiceMock;

std::unique_ptr<LeAudioSinkAudioHalClient> LeAudioSinkAudioHalClient::AcquireUnicast() {
  return std::make_unique<NiceMock<MockLeAudioSinkAudioHalClient>>();
}

std::unique_ptr<LeAudioSinkAudioHalClient> LeAudioSinkAudioHalClient::AcquireBroadcast() {
  return std::make_unique<NiceMock<MockLeAudioSinkAudioHalClient>>();
}

void LeAudioSinkAudioHalClient::DebugDump(int /*fd*/) {}

std::unique_ptr<LeAudioSourceAudioHalClient> LeAudioSourceAudioHalClient::AcquireUnicast() {
  return std::make_unique<NiceMock<MockLeAudioSourceAudioHalClient>>();
}

std::unique_ptr<LeAudioSourceAudioHalClient> LeAudioSourceAudioHalClient::AcquireBroadcast() {
  return std::make_unique<NiceMock<MockLeAudioSourceAudioHalClient>>();
}

void LeAudioSourceAudioHalClient::DebugDump(int /*fd*/) {}

}  // namespace bluetooth::le_audio
