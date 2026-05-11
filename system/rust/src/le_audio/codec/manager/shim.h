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

#include <memory>

#include "bta/le_audio/codec_manager.h"
#include "bta/le_audio/le_audio_types.h"

namespace bluetooth::le_audio {

class CodecManagerShim {
public:
  CodecManagerShim();
  ~CodecManagerShim() = default;

  ::bluetooth::le_audio::types::CodecLocation GetCodecLocation() const;
  ::bluetooth::le_audio::types::CodecLocation GetBroadcastSinkCodecLocation() const;

private:
  CodecManager* manager_;
};

std::unique_ptr<CodecManagerShim> GetCodecManagerShim();

}  // namespace bluetooth::le_audio
