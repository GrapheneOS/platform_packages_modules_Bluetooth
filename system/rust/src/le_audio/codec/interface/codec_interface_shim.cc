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

#include "codec/interface/codec_interface_shim.h"

#include <rust/cxx.h>

#include <cstdint>
#include <memory>

#include "bta/le_audio/codec_interface.h"
#include "bta/le_audio/le_audio_types.h"
#include "codec/interface/ffi.rs.h"

namespace bluetooth::le_audio {

using ::bluetooth::le_audio::types::LeAudioCodecId;

CodecInterfaceShim::CodecInterfaceShim(LeAudioCodecId codec_id) {
  codec_interface_ = CodecInterface::CreateInstance(codec_id);
}

bool CodecInterfaceShim::InitDecoder(uint8_t codec_num_channels, uint32_t codec_sample_rate,
                                     uint8_t codec_bits_per_sample, uint32_t codec_data_interval_us,
                                     uint8_t pcm_num_channels, uint32_t pcm_sample_rate,
                                     uint8_t pcm_bits_per_sample, uint32_t pcm_data_interval_us) {
  if (!codec_interface_) {
    return false;
  }
  LeAudioCodecConfiguration codec_config = {
          .num_channels = codec_num_channels,
          .sample_rate = codec_sample_rate,
          .bits_per_sample = codec_bits_per_sample,
          .data_interval_us = codec_data_interval_us,
  };
  LeAudioCodecConfiguration pcm_config = {
          .num_channels = pcm_num_channels,
          .sample_rate = pcm_sample_rate,
          .bits_per_sample = pcm_bits_per_sample,
          .data_interval_us = pcm_data_interval_us,
  };
  return codec_interface_->InitDecoder(codec_config, pcm_config) ==
         CodecInterface::Status::STATUS_OK;
}

bool CodecInterfaceShim::InitEncoder(uint8_t pcm_num_channels, uint32_t pcm_sample_rate,
                                     uint8_t pcm_bits_per_sample, uint32_t pcm_data_interval_us,
                                     uint8_t codec_num_channels, uint32_t codec_sample_rate,
                                     uint8_t codec_bits_per_sample,
                                     uint32_t codec_data_interval_us) {
  if (!codec_interface_) {
    return false;
  }
  LeAudioCodecConfiguration pcm_config = {
          .num_channels = pcm_num_channels,
          .sample_rate = pcm_sample_rate,
          .bits_per_sample = pcm_bits_per_sample,
          .data_interval_us = pcm_data_interval_us,
  };
  LeAudioCodecConfiguration codec_config = {
          .num_channels = codec_num_channels,
          .sample_rate = codec_sample_rate,
          .bits_per_sample = codec_bits_per_sample,
          .data_interval_us = codec_data_interval_us,
  };
  return codec_interface_->InitEncoder(pcm_config, codec_config) ==
         CodecInterface::Status::STATUS_OK;
}

bool CodecInterfaceShim::Decode(const uint8_t* data, uint16_t size) {
  if (!codec_interface_) {
    return false;
  }
  return codec_interface_->Decode(const_cast<uint8_t*>(data), size) ==
         CodecInterface::Status::STATUS_OK;
}

bool CodecInterfaceShim::Encode(const uint8_t* data, int stride, uint16_t out_size,
                                CodecInterfaceShim* target_shim, uint16_t out_offset) {
  if (!codec_interface_) {
    return false;
  }

  std::vector<int16_t>* out_buffer = nullptr;
  if (target_shim != nullptr && target_shim->codec_interface_ != nullptr) {
    out_buffer = &target_shim->codec_interface_->GetOutputBuffer();
  }

  return codec_interface_->Encode(data, stride, out_size, out_buffer, out_offset) ==
         CodecInterface::Status::STATUS_OK;
}

bool CodecInterfaceShim::IsReady() {
  if (!codec_interface_) {
    return false;
  }
  return codec_interface_->IsReady();
}

uint16_t CodecInterfaceShim::GetNumOfSamplesPerChannel() {
  if (!codec_interface_) {
    return 0;
  }
  return codec_interface_->GetNumOfSamplesPerChannel();
}

uint8_t CodecInterfaceShim::GetNumOfBytesPerSample() {
  if (!codec_interface_) {
    return 0;
  }
  return codec_interface_->GetNumOfBytesPerSample();
}

rust::Slice<const int16_t> CodecInterfaceShim::GetOutputBuffer() {
  if (!codec_interface_) {
    return rust::Slice<const int16_t>();
  }
  auto& samples = codec_interface_->GetOutputBuffer();
  return rust::Slice<const int16_t>(samples.data(), samples.size());
}

std::unique_ptr<CodecInterfaceShim> GetCodecInterfaceShim(LeAudioCodecId codec_id) {
  return std::make_unique<CodecInterfaceShim>(codec_id);
}

}  // namespace bluetooth::le_audio
