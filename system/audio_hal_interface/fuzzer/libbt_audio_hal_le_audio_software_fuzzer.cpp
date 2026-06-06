/*
 * Copyright (C) 2021 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

#include <bluetooth/sysprop_utils.h>
#include <fuzzer/FuzzedDataProvider.h>

#include "audio_hal_interface/le_audio_software.h"

using ::bluetooth::audio::le_audio::LeAudioClientInterface;

namespace {
constexpr int32_t kRandomStringLength = 256;

constexpr uint8_t kBitsPerSample[] = {16, 24, 32};

constexpr uint8_t kChannelCount[] = {1, 2};

constexpr uint32_t kSampleRates[] = {16000, 24000, 44100, 48000, 88200, 96000};
}  // namespace

extern "C" {
struct android_namespace_t* android_get_exported_namespace(const char*);
struct android_namespace_t* android_get_exported_namespace(const char*) { return nullptr; }
}

namespace {
bool onResume(bool) { return true; }

bool onSuspend(void) { return true; }

bool onMetadataUpdate(const source_metadata_v7_t&, bluetooth::le_audio::DsaMode) { return true; }

bool onSinkMetadataUpdate(const sink_metadata_v7_t&) { return true; }

void source_init_delayed(void) {}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  bluetooth::os::SetSystemProperty("persist.bluetooth.a2dp_offload.disabled",
                                   fdp.PickValueInArray({"true", "false"}));
  std::string name = fdp.ConsumeRandomLengthString(kRandomStringLength);
  bluetooth::common::MessageLoopThread messageLoopThread(name);
  messageLoopThread.StartUp();
  messageLoopThread.DoInThread(base::BindOnce(&source_init_delayed));

  LeAudioClientInterface* interface = LeAudioClientInterface::Get();

  bluetooth::audio::le_audio::StreamCallbacks streamCb = {onResume, onSuspend, onMetadataUpdate,
                                                          onSinkMetadataUpdate};

  if (!interface->IsUnicastSourceAcquired()) {
    LeAudioClientInterface::Source* source = interface->GetSource(streamCb, &messageLoopThread);
    if (source != nullptr) {
      uint16_t delay = fdp.ConsumeIntegral<uint16_t>();
      source->SetRemoteDelay(delay);
      LeAudioClientInterface::PcmParameters params;
      params.data_interval_us =
              fdp.ConsumeIntegralInRange<uint32_t>(1000, std::numeric_limits<uint32_t>::max());
      params.sample_rate = fdp.PickValueInArray(kSampleRates);
      params.bits_per_sample = fdp.PickValueInArray(kBitsPerSample);
      params.channels_count = fdp.PickValueInArray(kChannelCount);
      source->SetPcmParameters(params);
      source->StartSession();
      source->StopSession();
      source->Cleanup();
    }
    interface->ReleaseSource(source);
  }

  if (!interface->IsUnicastSinkAcquired()) {
    LeAudioClientInterface::Sink* sink = interface->GetSink(streamCb, &messageLoopThread, false);
    if (sink != nullptr) {
      uint16_t delay = fdp.ConsumeIntegral<uint16_t>();
      sink->SetRemoteDelay(delay);
      LeAudioClientInterface::PcmParameters params;
      params.data_interval_us =
              fdp.ConsumeIntegralInRange<uint32_t>(1000, std::numeric_limits<uint32_t>::max());
      params.sample_rate = fdp.PickValueInArray(kSampleRates);
      params.bits_per_sample = fdp.PickValueInArray(kBitsPerSample);
      params.channels_count = fdp.PickValueInArray(kChannelCount);
      sink->SetPcmParameters(params);
      sink->StartSession();
      sink->StopSession();
      sink->Cleanup();
    }
    interface->ReleaseSink(sink);
  }

  messageLoopThread.ShutDown();
  return 0;
}
