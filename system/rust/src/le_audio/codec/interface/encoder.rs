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

//! Encoder implementation for LE Audio.

use cxx::UniquePtr;
use std::any::Any;
use std::fmt;
use zerocopy::IntoBytes;

use crate::le_audio::codec::interface::ffi::inner_ffi as codec_ffi;
use crate::le_audio::codec::traits::{AudioCodec, AudioEncoder, CodecError, Result};
use crate::le_audio::iso_manager::traits::CodecId;
use crate::le_audio::types as lea_types;

/// A handle to the LE Audio encoder instance.
pub struct Encoder {
    codec_interface: UniquePtr<codec_ffi::CodecInterfaceShim>,
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder").finish()
    }
}

#[allow(dead_code)]
impl Encoder {
    /// Creates a new encoder for the specified codec ID.
    pub fn new(codec_id: CodecId) -> Result<Self> {
        let codec_interface = codec_ffi::get_codec_interface_shim(codec_id);
        if codec_interface.is_null() {
            Err(CodecError::NotSupported)
        } else {
            Ok(Self { codec_interface })
        }
    }
}

impl AudioCodec for Encoder {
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

impl AudioEncoder for Encoder {
    fn init(
        &mut self,
        pcm_config: &lea_types::LeAudioCodecConfiguration,
        codec_config: &lea_types::LeAudioCodecConfiguration,
    ) -> Result<()> {
        if self.codec_interface.pin_mut().init_encoder(
            pcm_config.num_channels,
            pcm_config.sample_rate.to_hz(),
            pcm_config.bits_per_sample as u8,
            pcm_config.data_interval.as_micros() as u32,
            codec_config.num_channels,
            codec_config.sample_rate.to_hz(),
            codec_config.bits_per_sample as u8,
            codec_config.data_interval.as_micros() as u32,
        ) {
            Ok(())
        } else {
            Err(CodecError::InitializationFailed)
        }
    }

    fn encode<'a>(
        &'a mut self,
        pcm_data: &[i16],
        stride: i32,
        out_size: u16,
        target_encoder: Option<&mut dyn AudioEncoder>,
        out_offset: u16,
    ) -> Result<&'a [u8]> {
        let expected_samples = self.get_num_samples_per_channel() as usize;
        if pcm_data.len() < expected_samples {
            return Err(CodecError::EncodingFailed);
        }

        let target_ptr = if let Some(t) = target_encoder {
            // Safe downcast to check if the target is another shim-based Encoder.
            if let Some(concrete_target) = t.as_any_mut().downcast_mut::<Encoder>() {
                // SAFETY: We are accessing the pointer to pass it to another C++ function
                // which expects a raw pointer to a sibling shim object.
                unsafe { concrete_target.codec_interface.pin_mut().get_unchecked_mut() as *mut _ }
            } else {
                std::ptr::null_mut()
            }
        } else {
            std::ptr::null_mut()
        };

        // SAFETY: The pcm_data is converted to bytes and passed to the FFI call.
        // If target_ptr is non-null, it points to a valid C++ shim object.
        if unsafe {
            self.codec_interface.pin_mut().encode(
                pcm_data.as_bytes().as_ptr(),
                stride,
                out_size,
                target_ptr,
                out_offset,
            )
        } {
            // Return the output buffer of the current instance.
            // Note: If 'target' was used, the encoded data resides in the target's buffer,
            // and the caller should access it from there.
            Ok(self.codec_interface.pin_mut().get_output_buffer().as_bytes())
        } else {
            Err(CodecError::EncodingFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    #[googletest::test]
    fn as_any_mut_allows_downcasting_to_encoder() {
        // Verify that as_any_mut returns a reference that can be successfully downcast to Encoder.
        // Arrange
        let codec_id = lea_types::LE_AUDIO_CODEC_ID_LC3;
        let encoder_result = Encoder::new(codec_id);
        expect_that!(&encoder_result, ok(anything()));

        if let Ok(mut encoder) = encoder_result {
            let any = encoder.as_any_mut();
            expect_that!(any.downcast_mut::<Encoder>(), some(anything()));
        }
    }
}
