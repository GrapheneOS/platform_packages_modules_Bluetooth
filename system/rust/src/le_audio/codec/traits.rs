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

//! Core traits for LE Audio codecs (Encoders and Decoders).
//!
//! This module defines the common interfaces for audio processing units within the
//! LE Audio stack. It allows for interchangeable codec implementations (e.g., LC3)
//! and provides hooks for optimized multi-channel processing.

use std::any::Any;
#[cfg(test)]
use std::ops::{Deref, DerefMut};
use std::{fmt, result};
use thiserror::Error;

use crate::le_audio::types as lea_types;

/// Errors returned by audio codec operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// The specified codec is not supported by the current implementation.
    #[error("codec not supported")]
    NotSupported,
    /// Initialization failed due to invalid configuration or resource constraints.
    #[error("codec initialization failed")]
    InitializationFailed,
    /// Decoding failed during processing of the compressed bitstream.
    #[error("decoding failed")]
    DecodingFailed,
    /// Encoding failed during processing of the PCM samples.
    #[error("encoding failed")]
    EncodingFailed,
}

/// A specialized Result type for codec operations.
pub type Result<T> = result::Result<T, CodecError>;

/// Shared interface for audio codecs (Encoders and Decoders).
pub trait AudioCodec: Send + fmt::Debug {
    /// Returns the number of samples required per channel for one codec frame.
    /// For example, LC3 at 48kHz with 10ms frame interval requires 480 samples.
    fn get_num_samples_per_channel(&mut self) -> u16;

    /// Returns the number of bytes per PCM sample.
    /// Typically returns 2 for 16-bit PCM (S16) or 4 for 24-bit PCM (S24 unpacked).
    fn get_num_bytes_per_sample(&mut self) -> u8;

    /// Checks if the codec has been initialized and is ready to process data.
    fn is_ready(&mut self) -> bool;

    /// Returns an &mut (dyn Any + Send) to allow safe downcasting for implementation optimizations.
    fn as_any_mut(&mut self) -> &mut (dyn Any + Send);
}

/// Trait specific to LE Audio Decoders.
pub trait AudioDecoder: AudioCodec {
    /// Initializes the decoder with specific codec and PCM configurations.
    ///
    /// # Arguments
    /// * `codec_config` - The configuration of the incoming compressed bitstream.
    /// * `pcm_config` - The desired output PCM configuration.
    fn init(
        &mut self,
        codec_config: &lea_types::LeAudioCodecConfiguration,
        pcm_config: &lea_types::LeAudioCodecConfiguration,
    ) -> Result<()>;

    /// Decodes encoded data and returns a reference to the resulting PCM samples.
    ///
    /// # Arguments
    /// * `data` - The encoded bitstream data (e.g., an LC3 frame).
    ///
    /// # Returns
    /// A result containing a reference to the decoded 16-bit PCM samples.
    fn decode<'a>(&'a mut self, data: &[u8]) -> Result<&'a [i16]>;
}

/// Trait specific to LE Audio Encoders.
pub trait AudioEncoder: AudioCodec {
    /// Initializes the encoder with specific PCM and codec configurations.
    ///
    /// # Arguments
    /// * `pcm_config` - The desired input PCM configuration.
    /// * `codec_config` - The configuration of the outgoing compressed bitstream.
    fn init(
        &mut self,
        pcm_config: &lea_types::LeAudioCodecConfiguration,
        codec_config: &lea_types::LeAudioCodecConfiguration,
    ) -> Result<()>;

    /// Encodes PCM samples and returns a reference to the resulting encoded data.
    ///
    /// # Arguments
    /// * `pcm_data` - The input 16-bit PCM samples to be encoded.
    /// * `stride` - The spacing between samples
    ///   (e.g., 1 for mono/non-interleaved, 2 for interleaved stereo).
    /// * `out_size` - The expected size of the encoded frame in octets (bytes).
    /// * `target_encoder` - Optional destination encoder. If provided, the encoded result is
    ///   written directly into the target_encoder's internal buffer instead of this instance's
    ///   own buffer. This is used to optimize multi-channel concatenation.
    /// * `out_offset` - The byte offset within the `target_encoder`'s buffer to start writing.
    ///
    /// # Returns
    /// A result containing a reference to the encoded bytes. Note that if `target_encoder`
    /// was used, the caller should typically access the combined result via the target's buffer.
    fn encode<'a>(
        &'a mut self,
        pcm_data: &[i16],
        stride: i32,
        out_size: u16,
        target_encoder: Option<&'a mut dyn AudioEncoder>,
        out_offset: u16,
    ) -> Result<&'a [u8]>;
}

#[cfg(test)]
mockall::mock! {
    pub AudioDecoderInner {
        pub fn get_num_samples_per_channel(&mut self) -> u16;
        pub fn get_num_bytes_per_sample(&mut self) -> u8;
        pub fn is_ready(&mut self) -> bool;
        pub fn init(
            &mut self,
            codec_config: &lea_types::LeAudioCodecConfiguration,
            pcm_config: &lea_types::LeAudioCodecConfiguration,
        ) -> Result<()>;
        pub fn decode(&mut self, data: &[u8]) -> Result<Vec<i16>>;
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MockAudioDecoder {
    pub inner: MockAudioDecoderInner,
    pub output_buffer: Vec<i16>,
}

#[cfg(test)]
impl MockAudioDecoder {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
impl Deref for MockAudioDecoder {
    type Target = MockAudioDecoderInner;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[cfg(test)]
impl DerefMut for MockAudioDecoder {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

#[cfg(test)]
impl AudioCodec for MockAudioDecoder {
    fn get_num_samples_per_channel(&mut self) -> u16 {
        self.inner.get_num_samples_per_channel()
    }
    fn get_num_bytes_per_sample(&mut self) -> u8 {
        self.inner.get_num_bytes_per_sample()
    }
    fn is_ready(&mut self) -> bool {
        self.inner.is_ready()
    }
    fn as_any_mut(&mut self) -> &mut (dyn Any + Send) {
        self
    }
}

#[cfg(test)]
impl AudioDecoder for MockAudioDecoder {
    fn init(
        &mut self,
        cc: &lea_types::LeAudioCodecConfiguration,
        pc: &lea_types::LeAudioCodecConfiguration,
    ) -> Result<()> {
        self.inner.init(cc, pc)
    }
    fn decode<'a>(&'a mut self, data: &[u8]) -> Result<&'a [i16]> {
        match self.inner.decode(data) {
            Ok(v) => {
                self.output_buffer = v;
                Ok(&self.output_buffer)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
impl fmt::Debug for MockAudioDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockAudioDecoder").finish()
    }
}

#[cfg(test)]
mockall::mock! {
    pub AudioEncoderInner {
        pub fn get_num_samples_per_channel(&mut self) -> u16;
        pub fn get_num_bytes_per_sample(&mut self) -> u8;
        pub fn is_ready(&mut self) -> bool;
        pub fn init(
            &mut self,
            pcm_config: &lea_types::LeAudioCodecConfiguration,
            codec_config: &lea_types::LeAudioCodecConfiguration,
        ) -> Result<()>;
        pub fn encode<'a>(
            &mut self,
            pcm_data: &[i16],
            stride: i32,
            out_size: u16,
            target_encoder: Option<&'a mut dyn AudioEncoder>,
            out_offset: u16,
        ) -> Result<Vec<u8>>;
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MockAudioEncoder {
    pub inner: MockAudioEncoderInner,
    pub output_buffer: Vec<u8>,
}

#[cfg(test)]
impl MockAudioEncoder {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
impl Deref for MockAudioEncoder {
    type Target = MockAudioEncoderInner;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[cfg(test)]
impl DerefMut for MockAudioEncoder {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

#[cfg(test)]
impl AudioCodec for MockAudioEncoder {
    fn get_num_samples_per_channel(&mut self) -> u16 {
        self.inner.get_num_samples_per_channel()
    }
    fn get_num_bytes_per_sample(&mut self) -> u8 {
        self.inner.get_num_bytes_per_sample()
    }
    fn is_ready(&mut self) -> bool {
        self.inner.is_ready()
    }
    fn as_any_mut(&mut self) -> &mut (dyn Any + Send) {
        self
    }
}

#[cfg(test)]
impl AudioEncoder for MockAudioEncoder {
    fn init(
        &mut self,
        pc: &lea_types::LeAudioCodecConfiguration,
        cc: &lea_types::LeAudioCodecConfiguration,
    ) -> Result<()> {
        self.inner.init(pc, cc)
    }
    fn encode<'a>(
        &'a mut self,
        pcm_data: &[i16],
        stride: i32,
        out_size: u16,
        target_encoder: Option<&'a mut dyn AudioEncoder>,
        out_offset: u16,
    ) -> Result<&'a [u8]> {
        match self.inner.encode(pcm_data, stride, out_size, target_encoder, out_offset) {
            Ok(v) => {
                self.output_buffer = v;
                Ok(&self.output_buffer)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
impl fmt::Debug for MockAudioEncoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockAudioEncoder").finish()
    }
}
