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

#include <cstdint>
#include <memory>

#include "bta/le_audio/codec_interface.h"
#include "bta/le_audio/le_audio_types.h"

namespace bluetooth::le_audio {

class CodecInterfaceShim {
public:
  explicit CodecInterfaceShim(::bluetooth::le_audio::types::LeAudioCodecId codec_id);
  ~CodecInterfaceShim() = default;

  bool InitDecoder(uint8_t codec_num_channels, uint32_t codec_sample_rate,
                   uint8_t codec_bits_per_sample, uint32_t codec_data_interval_us,
                   uint8_t pcm_num_channels, uint32_t pcm_sample_rate, uint8_t pcm_bits_per_sample,
                   uint32_t pcm_data_interval_us);

  bool InitEncoder(uint8_t pcm_num_channels, uint32_t pcm_sample_rate, uint8_t pcm_bits_per_sample,
                   uint32_t pcm_data_interval_us, uint8_t codec_num_channels,
                   uint32_t codec_sample_rate, uint8_t codec_bits_per_sample,
                   uint32_t codec_data_interval_us);

  bool Decode(const uint8_t* data, uint16_t size);

  bool Encode(const uint8_t* data, int stride, uint16_t out_size, CodecInterfaceShim* target_shim,
              uint16_t out_offset);

  bool IsReady();

  uint16_t GetNumOfSamplesPerChannel();

  uint8_t GetNumOfBytesPerSample();

  rust::Slice<const int16_t> GetOutputBuffer();

private:
  std::unique_ptr<CodecInterface> codec_interface_;
};

std::unique_ptr<CodecInterfaceShim> GetCodecInterfaceShim(
        const ::bluetooth::le_audio::types::LeAudioCodecId& codec_id);

}  // namespace bluetooth::le_audio
