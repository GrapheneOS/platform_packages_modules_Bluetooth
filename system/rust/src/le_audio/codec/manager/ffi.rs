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

//! FFI definitions for the LE Audio codec manager.

#![allow(dead_code)]

#[cxx::bridge(namespace = "bluetooth::le_audio")]
pub mod inner_ffi {
    #[namespace = "bluetooth::le_audio"]
    unsafe extern "C++" {
        include!("bta/le_audio/le_audio_types.h");

        /// Codec Location.
        #[namespace = "bluetooth::le_audio::types"]
        type CodecLocation = crate::le_audio::types::CodecLocation;

        include!("codec/manager/shim.h");

        /// C++ CodecManagerShim class.
        type CodecManagerShim;

        /// Creates a new CodecManagerShim instance.
        #[cxx_name = "GetCodecManagerShim"]
        fn get_codec_manager_shim() -> UniquePtr<CodecManagerShim>;

        /// Gets the current codec location.
        #[cxx_name = "GetCodecLocation"]
        fn get_codec_location(self: &CodecManagerShim) -> CodecLocation;

        /// Gets the current codec location for broadcast sink.
        #[cxx_name = "GetBroadcastSinkCodecLocation"]
        fn get_broadcast_sink_codec_location(self: &CodecManagerShim) -> CodecLocation;
    }
}

// SAFETY: CodecManagerShim is an opaque C++ object that is safe to be moved
// between threads as it's owned by a UniquePtr and handled serially.
unsafe impl Send for inner_ffi::CodecManagerShim {}
// SAFETY: CodecManagerShim is a thread-safe wrapper around a C++ singleton.
unsafe impl Sync for inner_ffi::CodecManagerShim {}
