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

#![allow(dead_code)]

#[cxx::bridge(namespace = "bluetooth::le_audio")]
pub mod inner_ffi {
    #[namespace = "bluetooth::le_audio"]
    unsafe extern "C++" {
        include!("bta/le_audio/le_audio_types.h");

        // LE Audio codec ID.
        #[namespace = "bluetooth::le_audio::types"]
        type LeAudioCodecId = crate::le_audio::iso_manager::traits::CodecId;

        include!("codec/interface/codec_interface_shim.h");

        type CodecInterfaceShim;

        #[cxx_name = "GetCodecInterfaceShim"]
        fn get_codec_interface_shim(codec_id: LeAudioCodecId) -> UniquePtr<CodecInterfaceShim>;

        #[allow(clippy::too_many_arguments)]
        #[cxx_name = "InitDecoder"]
        fn init_decoder(
            self: Pin<&mut CodecInterfaceShim>,
            codec_num_channels: u8,
            codec_sample_rate: u32,
            codec_bits_per_sample: u8,
            codec_data_interval_us: u32,
            pcm_num_channels: u8,
            pcm_sample_rate: u32,
            pcm_bits_per_sample: u8,
            pcm_data_interval_us: u32,
        ) -> bool;

        #[allow(clippy::too_many_arguments)]
        #[cxx_name = "InitEncoder"]
        fn init_encoder(
            self: Pin<&mut CodecInterfaceShim>,
            pcm_num_channels: u8,
            pcm_sample_rate: u32,
            pcm_bits_per_sample: u8,
            pcm_data_interval_us: u32,
            codec_num_channels: u8,
            codec_sample_rate: u32,
            codec_bits_per_sample: u8,
            codec_data_interval_us: u32,
        ) -> bool;

        // SAFETY: The caller must ensure that `data` points to a  valid memory region of at
        // least `size` bytes.
        #[cxx_name = "Decode"]
        unsafe fn decode(self: Pin<&mut CodecInterfaceShim>, data: *const u8, size: u16) -> bool;

        // SAFETY: The caller must ensure that `data` points to a valid memory region.
        #[cxx_name = "Encode"]
        unsafe fn encode(
            self: Pin<&mut CodecInterfaceShim>,
            data: *const u8,
            stride: i32,
            out_size: u16,
            target_shim: *mut CodecInterfaceShim,
            out_offset: u16,
        ) -> bool;

        #[cxx_name = "IsReady"]
        fn is_ready(self: Pin<&mut CodecInterfaceShim>) -> bool;

        #[cxx_name = "GetNumOfSamplesPerChannel"]
        fn get_num_samples_per_channel(self: Pin<&mut CodecInterfaceShim>) -> u16;

        #[cxx_name = "GetNumOfBytesPerSample"]
        fn get_num_bytes_per_sample(self: Pin<&mut CodecInterfaceShim>) -> u8;

        #[cxx_name = "GetOutputBuffer"]
        fn get_output_buffer(self: Pin<&mut CodecInterfaceShim>) -> &[i16];
    }
}

// SAFETY: CodecInterfaceShim is an opaque C++ object that is safe to be moved
// between threads as it's owned by a UniquePtr and handled serially.
unsafe impl Send for inner_ffi::CodecInterfaceShim {}
