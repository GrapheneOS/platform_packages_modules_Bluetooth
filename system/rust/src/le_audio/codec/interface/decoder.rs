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

//! Decoder implementation for LE Audio.

use cxx::UniquePtr;
use std::any::Any;
use std::fmt;

use crate::le_audio::codec::interface::ffi::inner_ffi as codec_ffi;
use crate::le_audio::codec::traits::{AudioCodec, AudioDecoder, CodecError, Result};
use crate::le_audio::iso_manager::traits::CodecId;
use crate::le_audio::types as lea_types;

/// A handle to the LE Audio decoder instance.
pub struct Decoder {
    codec_interface: UniquePtr<codec_ffi::CodecInterfaceShim>,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder").finish()
    }
}

#[allow(dead_code)]
impl Decoder {
    /// Creates a new decoder for the specified codec ID.
    pub fn new(codec_id: CodecId) -> Result<Self> {
        let codec_interface = codec_ffi::get_codec_interface_shim(&codec_id);
        if codec_interface.is_null() {
            Err(CodecError::NotSupported)
        } else {
            Ok(Self { codec_interface })
        }
    }
}

impl AudioCodec for Decoder {
    fn get_num_samples_per_channel(&mut self) -> u16 {
        self.codec_interface.pin_mut().get_num_samples_per_channel()
    }

    fn get_num_bytes_per_sample(&mut self) -> u8 {
        self.codec_interface.pin_mut().get_num_bytes_per_sample()
    }

    fn is_ready(&mut self) -> bool {
        self.codec_interface.pin_mut().is_ready()
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send) {
        self
    }
}

impl AudioDecoder for Decoder {
    fn init(
        &mut self,
        codec_config: &lea_types::LeAudioCodecConfiguration,
        pcm_config: &lea_types::LeAudioCodecConfiguration,
    ) -> Result<()> {
        if self.codec_interface.pin_mut().init_decoder(
            codec_config.num_channels,
            codec_config.sample_rate.to_hz(),
            codec_config.bits_per_sample as u8,
            codec_config.data_interval.as_micros() as u32,
            pcm_config.num_channels,
            pcm_config.sample_rate.to_hz(),
            pcm_config.bits_per_sample as u8,
            pcm_config.data_interval.as_micros() as u32,
        ) {
            Ok(())
        } else {
            Err(CodecError::InitializationFailed)
        }
    }

    fn decode<'a>(&'a mut self, data: &[u8]) -> Result<&'a [i16]> {
        let len: u16 = data.len().try_into().map_err(|_| CodecError::DecodingFailed)?;

        // SAFETY: The data pointer is valid for the duration of the FFI call.
        if unsafe { self.codec_interface.pin_mut().decode(data.as_ptr(), len) } {
            Ok(self.codec_interface.pin_mut().get_output_buffer())
        } else {
            Err(CodecError::DecodingFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    #[googletest::test]
    fn as_any_mut_allows_downcasting_to_decoder() {
        // Verify that as_any_mut returns a reference that can be successfully downcast to Decoder.

        // Arrange
        let codec_id = lea_types::LE_AUDIO_CODEC_ID_LC3;
        let decoder_result = Decoder::new(codec_id);
        expect_that!(&decoder_result, ok(anything()));

        if let Ok(mut decoder) = decoder_result {
            let any = decoder.as_any_mut();
            expect_that!(any.downcast_mut::<Decoder>(), some(anything()));
        }
    }
}
