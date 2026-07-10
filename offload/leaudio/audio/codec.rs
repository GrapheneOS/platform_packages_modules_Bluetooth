// Copyright (C) 2025, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::ffi::{CCodecConfig, CCodecType};
use crate::streamer::FifoFrame;

#[cfg(feature = "lc3")]
use crate::lc3::{Lc3CConfig, Lc3Encoder};

#[cfg(feature = "opus")]
use crate::opus::{OpusCConfig, OpusEncoder};

#[derive(Clone, Copy)]
pub(crate) struct AudioConfig {
    pub bitdepth: usize,
    pub sample_rate: u32,
    pub frame_duration_us: u32,
    pub codec: CodecConfig,
}

impl AudioConfig {
    pub(crate) fn from(config: &crate::ffi::CAudioConfig) -> Self {
        Self {
            bitdepth: config.bitdepth as usize,
            sample_rate: config.sample_rate as u32,
            frame_duration_us: config.frame_duration_us as u32,
            codec: CodecConfig::from(&config.codec_type, &config.codec_config),
        }
    }

    #[cfg(test)]
    pub(crate) fn dummy_for_test() -> Self {
        Self {
            bitdepth: 16,
            sample_rate: 48000,
            frame_duration_us: 10000,
            #[cfg(feature = "lc3")]
            codec: CodecConfig::Lc3(crate::lc3::Lc3CConfig::for_test()),
            #[cfg(not(feature = "lc3"))]
            codec: CodecConfig::Opus(crate::opus::OpusCConfig::for_test()),
        }
    }
}

#[derive(Clone, Copy)]
pub enum CodecConfig {
    #[cfg(feature = "lc3")]
    Lc3(Lc3CConfig),
    #[cfg(feature = "opus")]
    Opus(OpusCConfig),
}

impl CodecConfig {
    pub fn from(ty: &CCodecType, config: &CCodecConfig) -> Self {
        match ty {
            #[cfg(feature = "lc3")]
            CCodecType::Lc3 => {
                // SAFETY: The C Code gives an LC3 configuration type according
                //         to the selected LC3 codec type.
                unsafe { CodecConfig::Lc3(config.lc3) }
            }
            #[cfg(feature = "opus")]
            CCodecType::Opus => {
                // SAFETY: The C Code gives an Opus configuration type according
                //         to the selected Opus codec type.
                unsafe { CodecConfig::Opus(config.opus) }
            }
            #[cfg(not(feature = "lc3"))]
            CCodecType::Lc3 => panic!("LC3 feature not enabled"),
            #[cfg(not(feature = "opus"))]
            CCodecType::Opus => panic!("Opus feature not enabled"),
        }
    }
}

pub fn validate_encoder(config: &AudioConfig, channels: usize) -> Result<(), String> {
    match config.codec {
        #[cfg(feature = "lc3")]
        CodecConfig::Lc3(..) => Lc3Encoder::validate(config, channels),
        #[cfg(feature = "opus")]
        CodecConfig::Opus(..) => OpusEncoder::validate(config, channels),
    }
}

pub fn new_encoder(config: &AudioConfig, channels: usize, max_enc_bytes: usize) -> Box<dyn Encode> {
    match config.codec {
        #[cfg(feature = "lc3")]
        CodecConfig::Lc3(..) => Box::new(Lc3Encoder::new(config, channels, max_enc_bytes)),
        #[cfg(feature = "opus")]
        CodecConfig::Opus(..) => Box::new(OpusEncoder::new(config, channels, max_enc_bytes)),
    }
}

pub trait Encode {
    fn encode(&self, pcm: &PcmFrame) -> Vec<u8>;
}

pub fn new_decoder(config: &AudioConfig, channels: usize) -> Box<dyn Decode> {
    match config.codec {
        #[cfg(feature = "lc3")]
        CodecConfig::Lc3(..) => Box::new(crate::lc3::Lc3Decoder::new(config, channels)),
        #[cfg(feature = "opus")]
        CodecConfig::Opus(..) => unimplemented!("Opus decoder not implemented"),
    }
}

pub trait Decode: Send + Sync {
    fn decode(&mut self, data: &[u8], channels: usize) -> Vec<f32>;
}

pub struct PcmFrame<'a> {
    channels: usize,
    bitdepth: usize,
    stride: usize,
    downmix: bool,
    data: &'a [u8],
}

impl<'a> PcmFrame<'a> {
    pub fn from_fifo(fifo: &'a FifoFrame<'a>) -> Self {
        Self {
            data: fifo.data(),
            bitdepth: fifo.bitdepth,
            channels: fifo.channels,
            stride: 1,
            downmix: false,
        }
    }

    pub fn channel(self, idx: usize) -> Self {
        assert!(idx < self.channels);
        let offset = idx * (self.bitdepth / 8);
        Self { data: &self.data[offset..], channels: 1, stride: self.channels, ..self }
    }

    pub fn downmix(self) -> Self {
        assert_eq!(self.channels, 2);
        Self { downmix: true, channels: 1, ..self }
    }

    pub fn to_vec_f32(&self) -> Vec<f32> {
        if self.downmix {
            match self.bitdepth {
                16 => Self::to_vec_f32_downmix_impl::<16usize>(self.data),
                24 => Self::to_vec_f32_downmix_impl::<24usize>(self.data),
                32 => Self::to_vec_f32_downmix_impl::<32usize>(self.data),
                _ => unimplemented!(),
            }
        } else {
            match self.bitdepth {
                16 => Self::to_vec_f32_impl::<16usize>(self.data, self.stride),
                24 => Self::to_vec_f32_impl::<24usize>(self.data, self.stride),
                32 => Self::to_vec_f32_impl::<32usize>(self.data, self.stride),
                _ => unimplemented!(),
            }
        }
    }

    fn to_vec_f32_impl<const BITDEPTH: usize>(data: &[u8], stride: usize) -> Vec<f32> {
        data.chunks(BITDEPTH / 8)
            .step_by(stride)
            .map(|bytes| {
                let it = bytes.iter().enumerate();
                let v = it.fold(0i32, |v, (i, b)| v | ((*b as i32) << (i * 8 + (32 - BITDEPTH))));
                v as f32 * (-31f32).exp2()
            })
            .collect()
    }

    fn to_vec_f32_downmix_impl<const BITDEPTH: usize>(data: &[u8]) -> Vec<f32> {
        let bytes_per_sample = BITDEPTH / 8;
        let frame_size = bytes_per_sample * 2; // Stereo frame size
        data.chunks(frame_size)
            .map(|frame| {
                if frame.len() < frame_size {
                    return 0.0;
                }
                let left_bytes = &frame[..bytes_per_sample];
                let right_bytes = &frame[bytes_per_sample..];

                let left_val = left_bytes
                    .iter()
                    .enumerate()
                    .fold(0i32, |v, (i, b)| v | ((*b as i32) << (i * 8 + (32 - BITDEPTH))));
                let right_val = right_bytes
                    .iter()
                    .enumerate()
                    .fold(0i32, |v, (i, b)| v | ((*b as i32) << (i * 8 + (32 - BITDEPTH))));

                (left_val as f32 + right_val as f32) * (-32f32).exp2()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcm_frame_downmix_16bit() {
        let input_data = vec![
            0x00, 0x10, // Left: 0x1000
            0x00, 0x30, // Right: 0x3000
        ];
        let pcm =
            PcmFrame { channels: 2, bitdepth: 16, stride: 1, downmix: false, data: &input_data }
                .downmix();

        assert_eq!(pcm.channels, 1);
        assert!(pcm.downmix);

        let samples = pcm.to_vec_f32();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0], 0.25);
    }

    #[test]
    fn test_pcm_frame_downmix_24bit() {
        let input_data = vec![
            0x00, 0x00, 0x10, // Left: 0x100000
            0x00, 0x00, 0x30, // Right: 0x300000
        ];
        let pcm =
            PcmFrame { channels: 2, bitdepth: 24, stride: 1, downmix: false, data: &input_data }
                .downmix();

        assert_eq!(pcm.channels, 1);
        assert!(pcm.downmix);

        let samples = pcm.to_vec_f32();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0], 0.25);
    }

    #[test]
    fn test_pcm_frame_downmix_32bit() {
        let input_data = vec![
            0x00, 0x00, 0x00, 0x10, // Left: 0x10000000
            0x00, 0x00, 0x00, 0x30, // Right: 0x30000000
        ];
        let pcm =
            PcmFrame { channels: 2, bitdepth: 32, stride: 1, downmix: false, data: &input_data }
                .downmix();

        assert_eq!(pcm.channels, 1);
        assert!(pcm.downmix);

        let samples = pcm.to_vec_f32();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0], 0.25);
    }
}
