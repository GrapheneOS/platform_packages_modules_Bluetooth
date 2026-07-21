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

//! All LE Audio related type definition.

use bluetooth_macros::bt_handle;
use num_derive::FromPrimitive;
use num_traits::FromPrimitive;
use pdl_runtime::Packet;
use std::ops::Deref;
use std::time::Duration;
use std::{fmt, io, result};
use thiserror::Error;

use crate::le_audio::iso_manager::traits::{
    CigId, CodecId, ConfigureDataPathParameters, DataPathDirection, DataPathId,
    SetupIsoDataPathParameters,
};
use crate::le_audio::periodic_advertising_sync::traits::AdvertisingSid;
use crate::pdl::hci::AddressType;
use crate::{Address, Uuid, pdl};

// --- Error Handling ---

/// Errors related to LE Audio data parsing and processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// Data is too short or malformed.
    #[error("Truncated data")]
    TruncatedData,
    /// The value encountered is invalid or unsupported.
    #[error("Invalid value")]
    InvalidValue,
}

/// Type alias for LE Audio results.
pub type Result<T> = result::Result<T, Error>;

// --- LTV (Length-Type-Value) Definition and helpers ---

/// Trait for LTV.
pub trait Ltv: Sized {
    /// The unique type identifier for this LTV.
    const TYPE: u8;

    /// Decodes the value from raw bytes. Returns None if data is malformed.
    fn decode(data: &[u8]) -> Option<Self>;

    /// Encodes the value into the provided writer.
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize>;
}

/// Helper to write an encoded LTV entry (Length + Type + Value) to a writer.
fn ltv_write<W: io::Write>(writer: &mut W, r#type: u8, value: &[u8]) -> io::Result<usize> {
    let len = value
        .len()
        .checked_add(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "LTV value too long"))?;

    if len > u8::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("LTV total length {} exceeds 1-byte limit", len),
        ));
    }

    writer.write_all(&[len as u8, r#type])?;
    writer.write_all(value)?;
    Ok(len + 1)
}

/// Represents a borrowed LTV entry pointing into a raw buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LtvEntry<'a> {
    /// The type of the LTV entry.
    pub r#type: u8,
    /// The value of the LTV entry (borrowed).
    pub value: &'a [u8],
}

impl<'a> LtvEntry<'a> {
    /// Returns the value as a u8 if possible (requires length 1).
    pub fn as_u8(&self) -> Option<u8> {
        if self.value.len() == 1 { Some(self.value[0]) } else { None }
    }

    /// Returns the value as a u16 (little-endian) if possible (requires length 2).
    pub fn as_le_u16(&self) -> Option<u16> {
        self.value.try_into().ok().map(u16::from_le_bytes)
    }

    /// Returns the value as a u32 (interpreting 3 bytes as little-endian u24) if possible
    /// (requires length 3).
    pub fn as_le_u24(&self) -> Option<u32> {
        if self.value.len() == 3 {
            Some(
                u32::from(self.value[0])
                    | (u32::from(self.value[1]) << 8)
                    | (u32::from(self.value[2]) << 16),
            )
        } else {
            None
        }
    }

    /// Returns the value as a u32 (little-endian) if possible (requires length 4).
    pub fn as_le_u32(&self) -> Option<u32> {
        self.value.try_into().ok().map(u32::from_le_bytes)
    }

    /// Returns the value as a string (UTF-8).
    pub fn as_string(&self) -> String {
        String::from_utf8_lossy(self.value).into_owned()
    }
}

/// Extension trait for types that can be searched for specific LTV entries.
///
/// This trait provides convenient methods to find or decode specific LTV entries
/// from a collection (like a slice of [`LtvEntry`]), without having to manually
/// iterate or handle raw byte offsets.
///
/// # Examples
///
/// ```
/// let ltvs: &[LtvEntry] = ...;
///
/// // Get a strongly-typed value
/// if let Some(freq) = ltvs.get::<SamplingFrequency>() {
///     println!("Sampling Frequency: {}", freq);
/// }
///
/// Or find a raw entry by its type ID
/// if let Some(entry) = ltvs.find(0x01) {
///     println!("Raw value length: {}", entry.value.len());
/// }
/// ```
pub trait LtvIterExt {
    /// Finds the first LTV entry of the specified type.
    fn find(&self, r#type: u8) -> Option<&LtvEntry<'_>>;

    /// Finds and decodes the first LTV entry of the specified type.
    fn get<T: Ltv>(&self) -> Option<T>;
}

impl<'a> LtvIterExt for [LtvEntry<'a>] {
    fn find(&self, r#type: u8) -> Option<&LtvEntry<'a>> {
        self.iter().find(|entry| entry.r#type == r#type)
    }

    fn get<T: Ltv>(&self) -> Option<T> {
        self.find(T::TYPE).and_then(|entry| T::decode(entry.value))
    }
}

/// Decodes all LTV entries from a raw buffer into a structured container.
///
/// This function iterates over raw LTV entries and allows a closure to fold them
/// into a provided initial configuration object.
///
/// # Examples
///
/// ```
/// // Assuming Metadata implements Default
/// let raw_data = [0x02, 0x01, 0x03, 0x05, 0x03, b'T', b'e', b's', b't'];
/// let metadata = decode_from_ltv_entries(&raw_data, Metadata::default(), |mut acc, entry| {
///     // apply entry to acc...
///     Ok(acc)
/// }).unwrap();
/// ```
pub fn decode_from_ltv_entries<T, F>(data: &[u8], config: T, mut extend: F) -> Result<T>
where
    F: FnMut(T, LtvEntry<'_>) -> Result<T>,
{
    LtvIterator::new(data).try_fold(config, |acc, entry| extend(acc, entry?))
}

/// Iterator over LTV entries in a byte slice.
struct LtvIterator<'a> {
    data: &'a [u8],
}

impl<'a> LtvIterator<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl<'a> Iterator for LtvIterator<'a> {
    type Item = Result<LtvEntry<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let [len_byte, rest @ ..] = self.data {
            let len = *len_byte as usize;
            if len == 0 {
                return None;
            }
            if rest.len() < len {
                return Some(Err(Error::TruncatedData));
            }
            let (entry_data, next_data) = rest.split_at(len);
            let entry = LtvEntry { r#type: entry_data[0], value: &entry_data[1..] };
            self.data = next_data;
            return Some(Ok(entry));
        }
        None
    }
}

bitflags::bitflags! {
    /// Audio Location Definitions (Assigned_Numbers - 6.12.1)
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct AudioLocation: u32 {
        /// Mono Audio.
        const MONO_AUDIO = 0x00000000;
        /// Front Left.
        const FRONT_LEFT = 0x00000001;
        /// Front Right.
        const FRONT_RIGHT = 0x00000002;
        /// Front Center.
        const FRONT_CENTER = 0x00000004;
        /// Low Frequency Effects 1.
        const LOW_FREQ_EFFECTS_1 = 0x00000008;
        /// Back Left.
        const BACK_LEFT = 0x00000010;
        /// Back Right.
        const BACK_RIGHT = 0x00000020;
        /// Front Left of Center.
        const FRONT_LEFT_OF_CENTER = 0x00000040;
        /// Front Right of Center.
        const FRONT_RIGHT_OF_CENTER = 0x00000080;
        /// Back Center.
        const BACK_CENTER = 0x00000100;
        /// Low Frequency Effects 2.
        const LOW_FREQ_EFFECTS_2 = 0x00000200;
        /// Side Left.
        const SIDE_LEFT = 0x00000400;
        /// Side Right.
        const SIDE_RIGHT = 0x00000800;
        /// Top Front Left.
        const TOP_FRONT_LEFT = 0x00001000;
        /// Top Front Right.
        const TOP_FRONT_RIGHT = 0x00002000;
        /// Top Front Center.
        const TOP_FRONT_CENTER = 0x00004000;
        /// Top Center.
        const TOP_CENTER = 0x00008000;
        /// Top Back Left.
        const TOP_BACK_LEFT = 0x00010000;
        /// Top Back Right.
        const TOP_BACK_RIGHT = 0x00020000;
        /// Top Side Left.
        const TOP_SIDE_LEFT = 0x00040000;
        /// Top Side Right.
        const TOP_SIDE_RIGHT = 0x00080000;
        /// Top Back Center.
        const TOP_BACK_CENTER = 0x00100000;
        /// Bottom Front Center.
        const BOTTOM_FRONT_CENTER = 0x00200000;
        /// Bottom Front Left.
        const BOTTOM_FRONT_LEFT = 0x00400000;
        /// Bottom Front Right.
        const BOTTOM_FRONT_RIGHT = 0x00800000;
        /// Front Left Wide.
        const FRONT_LEFT_WIDE = 0x01000000;
        /// Front Right Wide.
        const FRONT_RIGHT_WIDE = 0x02000000;
        /// Left Surround.
        const LEFT_SURROUND = 0x04000000;
        /// Right Surround.
        const RIGHT_SURROUND = 0x08000000;

        /// Any Left side location.
        const ANY_LEFT = Self::FRONT_LEFT.bits()
            | Self::BACK_LEFT.bits()
            | Self::FRONT_LEFT_OF_CENTER.bits()
            | Self::SIDE_LEFT.bits()
            | Self::TOP_FRONT_LEFT.bits()
            | Self::TOP_BACK_LEFT.bits()
            | Self::TOP_SIDE_LEFT.bits()
            | Self::BOTTOM_FRONT_LEFT.bits()
            | Self::FRONT_LEFT_WIDE.bits()
            | Self::LEFT_SURROUND.bits();

        /// Any Right side location.
        const ANY_RIGHT = Self::FRONT_RIGHT.bits()
            | Self::BACK_RIGHT.bits()
            | Self::FRONT_RIGHT_OF_CENTER.bits()
            | Self::SIDE_RIGHT.bits()
            | Self::TOP_FRONT_RIGHT.bits()
            | Self::TOP_BACK_RIGHT.bits()
            | Self::TOP_SIDE_RIGHT.bits()
            | Self::BOTTOM_FRONT_RIGHT.bits()
            | Self::FRONT_RIGHT_WIDE.bits()
            | Self::RIGHT_SURROUND.bits();

        /// Any Center location.
        const ANY_CENTER = Self::FRONT_CENTER.bits()
            | Self::BACK_CENTER.bits()
            | Self::TOP_FRONT_CENTER.bits()
            | Self::TOP_CENTER.bits()
            | Self::TOP_BACK_CENTER.bits()
            | Self::BOTTOM_FRONT_CENTER.bits()
            | Self::LOW_FREQ_EFFECTS_1.bits()
            | Self::LOW_FREQ_EFFECTS_2.bits();
    }
}

impl From<u32> for AudioLocation {
    fn from(value: u32) -> Self {
        Self::from_bits_retain(value)
    }
}

impl From<AudioLocation> for u32 {
    fn from(location: AudioLocation) -> Self {
        location.bits()
    }
}

impl fmt::Display for AudioLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return write!(f, "MONO_AUDIO");
        }
        self.iter_names().map(|(name, _)| name).enumerate().try_for_each(|(index, name)| {
            write!(f, "{}{}", if index > 0 { " | " } else { "" }, name)
        })
    }
}

bitflags::bitflags! {
    /// Context Type (Assigned_Numbers - 6.12.3)
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct AudioContext: u16 {
        /// Audio Context: Unspecified.
        const UNSPECIFIED = 0x0001;
        /// Audio Context: Conversational.
        const CONVERSATIONAL = 0x0002;
        /// Audio Context: Media.
        const MEDIA = 0x0004;
        /// Audio Context: Game.
        const GAME = 0x0008;
        /// Audio Context: Instructional.
        const INSTRUCTIONAL = 0x0010;
        /// Audio Context: Voice Assistants.
        const VOICE_ASSISTANTS = 0x0020;
        /// Audio Context: Live.
        const LIVE = 0x0040;
        /// Audio Context: Sound Effects.
        const SOUND_EFFECTS = 0x0080;
        /// Audio Context: Notifications.
        const NOTIFICATIONS = 0x0100;
        /// Audio Context: Ringtone.
        const RINGTONE = 0x0200;
        /// Audio Context: Alerts.
        const ALERTS = 0x0400;
        /// Audio Context: Emergency Alarm.
        const EMERGENCY_ALARM = 0x0800;
    }
}

impl From<u16> for AudioContext {
    fn from(value: u16) -> Self {
        Self::from_bits_retain(value)
    }
}

impl From<AudioContext> for u16 {
    fn from(context: AudioContext) -> Self {
        context.bits()
    }
}

impl fmt::Display for AudioContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return write!(f, "UNINITIALIZED");
        }
        self.iter_names().map(|(name, _)| name).enumerate().try_for_each(|(index, name)| {
            write!(f, "{}{}", if index > 0 { " | " } else { "" }, name)
        })
    }
}

// --- Codec_Specific_Configuration LTV (Assigned_Numbers - 6.12.5)---

/// LTV Type for Codec Specific Configuration (BAP v1.0.1, Section 5.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum CodecSpecificLtvType {
    /// Configures the audio sampling frequency in Hz (e.g., 8kHz, 16kHz, 48kHz).
    SamplingFrequency = 0x01,
    /// Configures the duration of a codec frame in microseconds (e.g., 7500us or 10000us).
    FrameDuration = 0x02,
    /// Defines the mapping of audio channels to spatial locations (e.g., Front Left).
    AudioChannelAllocation = 0x03,
    /// Specifies the number of octets in a single codec frame.
    OctetsPerCodecFrame = 0x04,
    /// Specifies the number of codec frame blocks within a single SDU.
    CodecFrameBlocksPerSdu = 0x05,
}

impl From<CodecSpecificLtvType> for u8 {
    fn from(val: CodecSpecificLtvType) -> Self {
        val as u8
    }
}

/// Selected codec sampling frequency.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum SamplingFrequency {
    /// Narrowband speech, typically used for basic telephony.
    Hz8000 = 0x01,
    /// Non-standard lower sampling rate.
    Hz11025 = 0x02,
    /// Wideband speech (HD Voice), standard for high-quality conversational audio.
    Hz16000 = 0x03,
    /// Intermediate sampling rate.
    Hz22050 = 0x04,
    /// High-quality speech and moderate-quality music.
    Hz24000 = 0x05,
    /// Ultra-wideband speech.
    Hz32000 = 0x06,
    /// High-fidelity audio, standard CD sampling rate.
    Hz44100 = 0x07,
    /// High-fidelity audio, professional studio and digital video standard.
    Hz48000 = 0x08,
    /// High-resolution audio.
    Hz88200 = 0x09,
    /// High-resolution audio, professional mastering standard.
    Hz96000 = 0x0A,
    /// Ultra-high-resolution audio.
    Hz176400 = 0x0B,
    /// Ultra-high-resolution audio.
    Hz192000 = 0x0C,
    /// Extreme-resolution audio.
    Hz384000 = 0x0D,
}

impl SamplingFrequency {
    /// Returns the sampling frequency in Hz.
    pub fn to_hz(&self) -> u32 {
        match self {
            SamplingFrequency::Hz8000 => 8000,
            SamplingFrequency::Hz11025 => 11025,
            SamplingFrequency::Hz16000 => 16000,
            SamplingFrequency::Hz22050 => 22050,
            SamplingFrequency::Hz24000 => 24000,
            SamplingFrequency::Hz32000 => 32000,
            SamplingFrequency::Hz44100 => 44100,
            SamplingFrequency::Hz48000 => 48000,
            SamplingFrequency::Hz88200 => 88200,
            SamplingFrequency::Hz96000 => 96000,
            SamplingFrequency::Hz176400 => 176400,
            SamplingFrequency::Hz192000 => 192000,
            SamplingFrequency::Hz384000 => 384000,
        }
    }
}

impl From<SamplingFrequency> for u8 {
    fn from(val: SamplingFrequency) -> Self {
        val as u8
    }
}

impl Ltv for SamplingFrequency {
    const TYPE: u8 = CodecSpecificLtvType::SamplingFrequency as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 1 {
            return None;
        }
        Self::from_u8(data[0])
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[*self as u8])
    }
}

impl fmt::Display for SamplingFrequency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}Hz", self.to_hz())
    }
}

/// Selected codec frame duration.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum FrameDuration {
    /// Optimized for lower latency, often used in gaming or real-time communications.
    Us7500 = 0x00,
    /// Standard duration for high-quality audio streaming, offering a balanced latency and
    /// processing efficiency.
    Us10000 = 0x01,
}

impl FrameDuration {
    /// Returns the frame duration in microseconds.
    pub fn to_us(&self) -> u32 {
        match self {
            FrameDuration::Us7500 => 7500,
            FrameDuration::Us10000 => 10000,
        }
    }
}

impl From<FrameDuration> for u8 {
    fn from(val: FrameDuration) -> Self {
        val as u8
    }
}

impl Ltv for FrameDuration {
    const TYPE: u8 = CodecSpecificLtvType::FrameDuration as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 1 {
            return None;
        }
        Self::from_u8(data[0])
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[*self as u8])
    }
}

impl fmt::Display for FrameDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameDuration::Us7500 => write!(f, "7.5ms"),
            FrameDuration::Us10000 => write!(f, "10ms"),
        }
    }
}

/// Audio Channel Allocation metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AudioChannelAllocation(AudioLocation);

impl From<AudioLocation> for AudioChannelAllocation {
    fn from(v: AudioLocation) -> Self {
        Self(v)
    }
}

impl From<AudioChannelAllocation> for AudioLocation {
    fn from(v: AudioChannelAllocation) -> Self {
        v.0
    }
}

impl Deref for AudioChannelAllocation {
    type Target = AudioLocation;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for AudioChannelAllocation {
    const TYPE: u8 = CodecSpecificLtvType::AudioChannelAllocation as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        let value = u32::from_le_bytes(data.try_into().ok()?);
        Some(Self(AudioLocation::from_bits_retain(value)))
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0.bits().to_le_bytes())
    }
}

impl fmt::Display for AudioChannelAllocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Number of octets used per codec frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OctetsPerCodecFrame(u16);

impl From<u16> for OctetsPerCodecFrame {
    fn from(val: u16) -> Self {
        Self(val)
    }
}

impl From<OctetsPerCodecFrame> for u16 {
    fn from(val: OctetsPerCodecFrame) -> Self {
        val.0
    }
}

impl Ltv for OctetsPerCodecFrame {
    const TYPE: u8 = CodecSpecificLtvType::OctetsPerCodecFrame as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        let val = u16::from_le_bytes(data.try_into().ok()?);
        Some(Self(val))
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0.to_le_bytes())
    }
}

impl fmt::Display for OctetsPerCodecFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Number of blocks of codec frames per SDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CodecFrameBlocksPerSdu(u16);

impl From<u16> for CodecFrameBlocksPerSdu {
    fn from(val: u16) -> Self {
        Self(val)
    }
}

impl From<CodecFrameBlocksPerSdu> for u16 {
    fn from(val: CodecFrameBlocksPerSdu) -> Self {
        val.0
    }
}

impl Ltv for CodecFrameBlocksPerSdu {
    const TYPE: u8 = CodecSpecificLtvType::CodecFrameBlocksPerSdu as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 1 {
            return None;
        }
        Some(Self(data[0] as u16))
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[(self.0 as u8)])
    }
}

impl fmt::Display for CodecFrameBlocksPerSdu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Selected bits per sample (bit depth).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, Default)]
pub enum BitsPerSample {
    /// Standard resolution, commonly used for speech and standard quality music.
    #[default]
    Bits16 = 16,
    /// High resolution, offering greater dynamic range for high-fidelity audio.
    Bits24 = 24,
    /// Extreme resolution, typically used in professional audio processing or specialized
    /// applications.
    Bits32 = 32,
}

impl BitsPerSample {
    /// Returns the number of bytes per sample.
    pub fn to_bytes(&self) -> u8 {
        match self {
            BitsPerSample::Bits16 => 2,
            BitsPerSample::Bits24 => 3,
            BitsPerSample::Bits32 => 4,
        }
    }

    /// Returns the BitsPerSample for the given number of bytes per sample.
    pub fn from_bytes(bytes: u8) -> Option<Self> {
        match bytes {
            2 => Some(BitsPerSample::Bits16),
            3 => Some(BitsPerSample::Bits24),
            4 => Some(BitsPerSample::Bits32),
            _ => None,
        }
    }
}

impl From<BitsPerSample> for u8 {
    fn from(val: BitsPerSample) -> Self {
        val as u8
    }
}

/// Structured container for Codec Specific Configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CodecSpecificConfiguration {
    /// Configures the audio sample rate for the stream.
    pub sampling_frequency: Option<SamplingFrequency>,
    /// Defines the time duration of each compressed audio frame.
    pub frame_duration: Option<FrameDuration>,
    /// Specifies the spatial allocation of audio channels (e.g., Left/Right).
    pub audio_channel_allocation: Option<AudioChannelAllocation>,
    /// The size of a single compressed codec frame in octets.
    pub octets_per_codec_frame: Option<OctetsPerCodecFrame>,
    /// Number of codec frames bundled within a single SDU.
    pub codec_frame_blocks_per_sdu: Option<CodecFrameBlocksPerSdu>,
}

impl CodecSpecificConfiguration {
    /// Parses all entries from a raw LTV buffer into a structured config.
    pub fn decode(data: &[u8]) -> Result<Self> {
        decode_from_ltv_entries(data, Self::default(), |mut acc, entry| {
            match CodecSpecificLtvType::from_u8(entry.r#type) {
                Some(CodecSpecificLtvType::SamplingFrequency) => {
                    acc.sampling_frequency = SamplingFrequency::decode(entry.value);
                }
                Some(CodecSpecificLtvType::FrameDuration) => {
                    acc.frame_duration = FrameDuration::decode(entry.value);
                }
                Some(CodecSpecificLtvType::AudioChannelAllocation) => {
                    acc.audio_channel_allocation = AudioChannelAllocation::decode(entry.value);
                }
                Some(CodecSpecificLtvType::OctetsPerCodecFrame) => {
                    acc.octets_per_codec_frame = OctetsPerCodecFrame::decode(entry.value);
                }
                Some(CodecSpecificLtvType::CodecFrameBlocksPerSdu) => {
                    acc.codec_frame_blocks_per_sdu = CodecFrameBlocksPerSdu::decode(entry.value);
                }
                None => {}
            }
            Ok(acc)
        })
    }

    /// Encodes all set fields back into a raw LTV buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(32); // Reasonable pre-allocation
        if let Some(v) = &self.sampling_frequency {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.frame_duration {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.audio_channel_allocation {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.octets_per_codec_frame {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.codec_frame_blocks_per_sdu {
            let _ = v.encode(&mut res);
        }
        res
    }
}

impl fmt::Display for CodecSpecificConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CodecSpecificConfiguration {{ ")?;
        if let Some(v) = &self.sampling_frequency {
            write!(f, "sampling_frequency: {}, ", v)?;
        }
        if let Some(v) = &self.frame_duration {
            write!(f, "frame_duration: {}, ", v)?;
        }
        if let Some(v) = &self.audio_channel_allocation {
            write!(f, "audio_channel_allocation: {}, ", v)?;
        }
        if let Some(v) = &self.octets_per_codec_frame {
            write!(f, "octets_per_codec_frame: {}, ", v)?;
        }
        if let Some(v) = &self.codec_frame_blocks_per_sdu {
            write!(f, "codec_frame_blocks_per_sdu: {}, ", v)?;
        }
        write!(f, "}}")
    }
}

// --- Metadata LTV (Assigned_Numbers - 6.12.6) ---

/// Metadata LTV Types.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum MetadataLtvType {
    /// Bitmask of audio contexts preferred by the server for this stream.
    PreferredAudioContexts = 0x01,
    /// Bitmask of audio contexts currently active on this stream.
    StreamingAudioContexts = 0x02,
    /// A UTF-8 string providing descriptive information about the audio program.
    ProgramInfo = 0x03,
    ///A 3-byte ISO 639-3 language code identifying the language used in the stream.
    Language = 0x04,
    /// A list of Content Control IDs used to associate this stream with specific content control
    /// services.
    CcidList = 0x05,
    /// Recommended minimum age or rating for the audio content.
    ParentalRating = 0x06,
    /// A URI providing additional information about the audio program.
    ProgramInfoUri = 0x07,
    /// Indicates whether audio is actively being transmitted on the stream (Inactive/Active).
    AudioActiveState = 0x08,
    /// Signals that the audio should be rendered with minimum delay.
    BroadcastAudioImmediateRenderingFlag = 0x09,
    /// Identifies the stream as an assisted listening enhancement.
    AssistedListeningStream = 0x0A,
    /// A UTF-8 string naming the broadcast source.
    BroadcastName = 0x0B,
    /// Container for future standardized metadata types.
    ExtendedMetadata = 0xFE,
    /// Proprietary metadata defined by the manufacturer.
    VendorSpecific = 0xFF,
}

impl From<MetadataLtvType> for u8 {
    fn from(val: MetadataLtvType) -> Self {
        val as u8
    }
}

/// Preferred Audio Contexts metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreferredAudioContexts(AudioContext);

impl From<AudioContext> for PreferredAudioContexts {
    fn from(v: AudioContext) -> Self {
        Self(v)
    }
}

impl From<PreferredAudioContexts> for AudioContext {
    fn from(v: PreferredAudioContexts) -> Self {
        v.0
    }
}

impl Deref for PreferredAudioContexts {
    type Target = AudioContext;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for PreferredAudioContexts {
    const TYPE: u8 = MetadataLtvType::PreferredAudioContexts as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        data.try_into()
            .ok()
            .map(u16::from_le_bytes)
            .map(|v| Self(AudioContext::from_bits_retain(v)))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0.bits().to_le_bytes())
    }
}

impl fmt::Display for PreferredAudioContexts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Streaming Audio Contexts metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamingAudioContexts(AudioContext);

impl From<AudioContext> for StreamingAudioContexts {
    fn from(v: AudioContext) -> Self {
        Self(v)
    }
}

impl From<StreamingAudioContexts> for AudioContext {
    fn from(v: StreamingAudioContexts) -> Self {
        v.0
    }
}

impl Deref for StreamingAudioContexts {
    type Target = AudioContext;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for StreamingAudioContexts {
    const TYPE: u8 = MetadataLtvType::StreamingAudioContexts as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        data.try_into()
            .ok()
            .map(u16::from_le_bytes)
            .map(|v| Self(AudioContext::from_bits_retain(v)))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0.bits().to_le_bytes())
    }
}

impl fmt::Display for StreamingAudioContexts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Program Info metadata field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProgramInfo(String);

impl From<String> for ProgramInfo {
    fn from(v: String) -> Self {
        Self(v)
    }
}

impl From<ProgramInfo> for String {
    fn from(v: ProgramInfo) -> Self {
        v.0
    }
}

impl AsRef<str> for ProgramInfo {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Deref for ProgramInfo {
    type Target = String;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for ProgramInfo {
    const TYPE: u8 = MetadataLtvType::ProgramInfo as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        Some(Self(String::from_utf8_lossy(data).into_owned()))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, self.0.as_bytes())
    }
}

impl fmt::Display for ProgramInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Language metadata field (ISO 639-3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Language(String);

impl From<String> for Language {
    fn from(v: String) -> Self {
        Self(v)
    }
}

impl From<Language> for String {
    fn from(v: Language) -> Self {
        v.0
    }
}

impl AsRef<str> for Language {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Deref for Language {
    type Target = String;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for Language {
    const TYPE: u8 = MetadataLtvType::Language as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() == 3 { String::from_utf8(data.to_vec()).ok().map(Self) } else { None }
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        if self.0.len() == 3 {
            ltv_write(writer, Self::TYPE, self.0.as_bytes())
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidInput, "Language code must be 3 bytes"))
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// CCID List metadata field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CcidList(Vec<u8>);

impl From<Vec<u8>> for CcidList {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<CcidList> for Vec<u8> {
    fn from(v: CcidList) -> Self {
        v.0
    }
}

impl AsRef<[u8]> for CcidList {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for CcidList {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for CcidList {
    const TYPE: u8 = MetadataLtvType::CcidList as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        Some(Self(data.to_vec()))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0)
    }
}

impl fmt::Display for CcidList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// Parental Rating metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParentalRating(u8);

impl ParentalRating {
    /// No minimum age recommended.
    pub const NO_RATING: u8 = 0x00;
    /// Recommended for listeners of any age.
    pub const ANY_AGE: u8 = 0x01;

    /// Returns the recommended age if applicable (Y = value + 3).
    pub fn as_age(&self) -> Option<u8> {
        match self.0 {
            Self::NO_RATING | Self::ANY_AGE => None,
            val => Some(val.saturating_add(3)),
        }
    }
}

impl From<u8> for ParentalRating {
    fn from(val: u8) -> Self {
        Self(val)
    }
}

impl From<ParentalRating> for u8 {
    fn from(val: ParentalRating) -> Self {
        val.0
    }
}

impl Ltv for ParentalRating {
    const TYPE: u8 = MetadataLtvType::ParentalRating as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        data.first().map(|&v| Self(v))
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[self.0])
    }
}

impl fmt::Display for ParentalRating {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Self::NO_RATING => write!(f, "No Rating"),
            Self::ANY_AGE => write!(f, "Any Age"),
            val => write!(f, "Age {}+", val.saturating_add(3)),
        }
    }
}

/// Program Info URI metadata field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProgramInfoUri(String);

impl From<String> for ProgramInfoUri {
    fn from(v: String) -> Self {
        Self(v)
    }
}

impl From<ProgramInfoUri> for String {
    fn from(v: ProgramInfoUri) -> Self {
        v.0
    }
}

impl AsRef<str> for ProgramInfoUri {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Deref for ProgramInfoUri {
    type Target = String;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for ProgramInfoUri {
    const TYPE: u8 = MetadataLtvType::ProgramInfoUri as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        Some(Self(String::from_utf8_lossy(data).into_owned()))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, self.0.as_bytes())
    }
}

impl fmt::Display for ProgramInfoUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Audio Active State metadata field.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, Default)]
pub enum AudioActiveState {
    /// No audio data is being transmitted.
    #[default]
    Inactive = 0x00,
    /// Audio data is being transmitted.
    Active = 0x01,
}

impl From<AudioActiveState> for u8 {
    fn from(val: AudioActiveState) -> Self {
        val as u8
    }
}

impl Ltv for AudioActiveState {
    const TYPE: u8 = MetadataLtvType::AudioActiveState as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 1 {
            return None;
        }
        Self::from_u8(data[0])
    }

    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[*self as u8])
    }
}

impl fmt::Display for AudioActiveState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inactive => write!(f, "Inactive"),
            Self::Active => write!(f, "Active"),
        }
    }
}

/// Broadcast Audio Immediate Rendering Flag metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BroadcastAudioImmediateRenderingFlag;

impl Ltv for BroadcastAudioImmediateRenderingFlag {
    const TYPE: u8 = MetadataLtvType::BroadcastAudioImmediateRenderingFlag as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        if data.is_empty() { Some(Self) } else { None }
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[])
    }
}

impl fmt::Display for BroadcastAudioImmediateRenderingFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Immediate Rendering")
    }
}

/// Assisted Listening Stream metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssistedListeningStream(u8);

impl From<u8> for AssistedListeningStream {
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<AssistedListeningStream> for u8 {
    fn from(v: AssistedListeningStream) -> Self {
        v.0
    }
}

impl Ltv for AssistedListeningStream {
    const TYPE: u8 = MetadataLtvType::AssistedListeningStream as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        data.first().map(|&v| Self(v))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &[self.0])
    }
}

impl fmt::Display for AssistedListeningStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Broadcast Name metadata field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BroadcastName(String);

impl From<String> for BroadcastName {
    fn from(v: String) -> Self {
        Self(v)
    }
}

impl From<BroadcastName> for String {
    fn from(v: BroadcastName) -> Self {
        v.0
    }
}

impl AsRef<str> for BroadcastName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Deref for BroadcastName {
    type Target = String;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for BroadcastName {
    const TYPE: u8 = MetadataLtvType::BroadcastName as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        Some(Self(String::from_utf8_lossy(data).into_owned()))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, self.0.as_bytes())
    }
}

impl fmt::Display for BroadcastName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Extended Metadata metadata field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtendedMetadata(Vec<u8>);

impl From<Vec<u8>> for ExtendedMetadata {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<ExtendedMetadata> for Vec<u8> {
    fn from(v: ExtendedMetadata) -> Self {
        v.0
    }
}

impl AsRef<[u8]> for ExtendedMetadata {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for ExtendedMetadata {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for ExtendedMetadata {
    const TYPE: u8 = MetadataLtvType::ExtendedMetadata as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        Some(Self(data.to_vec()))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0)
    }
}

impl fmt::Display for ExtendedMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Extended(len={})", self.0.len())
    }
}

/// Vendor Specific metadata field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VendorSpecific(Vec<u8>);

impl From<Vec<u8>> for VendorSpecific {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<VendorSpecific> for Vec<u8> {
    fn from(v: VendorSpecific) -> Self {
        v.0
    }
}

impl AsRef<[u8]> for VendorSpecific {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for VendorSpecific {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Ltv for VendorSpecific {
    const TYPE: u8 = MetadataLtvType::VendorSpecific as u8;
    fn decode(data: &[u8]) -> Option<Self> {
        Some(Self(data.to_vec()))
    }
    fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
        ltv_write(writer, Self::TYPE, &self.0)
    }
}

impl fmt::Display for VendorSpecific {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VendorSpecific(len={})", self.0.len())
    }
}

/// Structured container for Metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Metadata {
    /// Audio contexts preferred by the broadcaster (e.g., Media, Game).
    pub preferred_audio_contexts: Option<PreferredAudioContexts>,
    /// Currently active audio contexts on the stream.
    pub streaming_audio_contexts: Option<StreamingAudioContexts>,
    /// Optional title or description of the audio program.
    pub program_info: Option<ProgramInfo>,
    /// The language used in the stream (ISO 639-3 code).
    pub language: Option<Language>,
    /// List of Content Control IDs (CCIDs) associated with the stream.
    pub ccid_list: Option<CcidList>,
    /// Minimum recommended age or maturity rating for the content.
    pub parental_rating: Option<ParentalRating>,
    /// Link to external information regarding the audio program.
    pub program_info_uri: Option<ProgramInfoUri>,
    /// Raw bytes for any additional standardized metadata entries.
    pub extended_metadata: Option<ExtendedMetadata>,
    /// Manufacturer-specific metadata in raw byte format.
    pub vendor_specific: Option<VendorSpecific>,
    /// Indicates if the audio source is currently active or inactive.
    pub audio_active_state: Option<AudioActiveState>,
    /// Signals that the content is intended for immediate low-latency playback.
    pub broadcast_audio_immediate_rendering_flag: Option<BroadcastAudioImmediateRenderingFlag>,
    /// Identifies the stream as an enhancement for assisted listening.
    pub assisted_listening_stream: Option<AssistedListeningStream>,
    /// The human-readable name of the broadcast source.
    pub broadcast_name: Option<BroadcastName>,
}

impl Metadata {
    /// Parses all metadata entries from a raw LTV buffer into a structured container.
    pub fn decode(data: &[u8]) -> Result<Self> {
        decode_from_ltv_entries(data, Self::default(), |mut acc, entry| {
            match MetadataLtvType::from_u8(entry.r#type) {
                Some(MetadataLtvType::PreferredAudioContexts) => {
                    acc.preferred_audio_contexts = PreferredAudioContexts::decode(entry.value);
                }
                Some(MetadataLtvType::StreamingAudioContexts) => {
                    acc.streaming_audio_contexts = StreamingAudioContexts::decode(entry.value);
                }
                Some(MetadataLtvType::ProgramInfo) => {
                    acc.program_info = ProgramInfo::decode(entry.value);
                }
                Some(MetadataLtvType::Language) => {
                    acc.language = Language::decode(entry.value);
                }
                Some(MetadataLtvType::CcidList) => {
                    acc.ccid_list = CcidList::decode(entry.value);
                }
                Some(MetadataLtvType::ParentalRating) => {
                    acc.parental_rating = ParentalRating::decode(entry.value);
                }
                Some(MetadataLtvType::ProgramInfoUri) => {
                    acc.program_info_uri = ProgramInfoUri::decode(entry.value);
                }
                Some(MetadataLtvType::AudioActiveState) => {
                    acc.audio_active_state = AudioActiveState::decode(entry.value);
                }
                Some(MetadataLtvType::BroadcastAudioImmediateRenderingFlag) => {
                    acc.broadcast_audio_immediate_rendering_flag =
                        BroadcastAudioImmediateRenderingFlag::decode(entry.value);
                }
                Some(MetadataLtvType::AssistedListeningStream) => {
                    acc.assisted_listening_stream = AssistedListeningStream::decode(entry.value);
                }
                Some(MetadataLtvType::BroadcastName) => {
                    acc.broadcast_name = BroadcastName::decode(entry.value);
                }
                Some(MetadataLtvType::ExtendedMetadata) => {
                    acc.extended_metadata = ExtendedMetadata::decode(entry.value);
                }
                Some(MetadataLtvType::VendorSpecific) => {
                    acc.vendor_specific = VendorSpecific::decode(entry.value);
                }
                None => {}
            }
            Ok(acc)
        })
    }

    /// Encodes all set metadata back into a raw LTV buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(64);
        if let Some(v) = &self.preferred_audio_contexts {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.streaming_audio_contexts {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.program_info {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.language {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.ccid_list {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.parental_rating {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.program_info_uri {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.audio_active_state {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.broadcast_audio_immediate_rendering_flag {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.assisted_listening_stream {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.broadcast_name {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.extended_metadata {
            let _ = v.encode(&mut res);
        }
        if let Some(v) = &self.vendor_specific {
            let _ = v.encode(&mut res);
        }
        res
    }
}

impl fmt::Display for Metadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Metadata {{ ")?;
        if let Some(v) = &self.preferred_audio_contexts {
            write!(f, "preferred_audio_contexts: {}, ", v)?;
        }
        if let Some(v) = &self.streaming_audio_contexts {
            write!(f, "streaming_audio_contexts: {}, ", v)?;
        }
        if let Some(v) = &self.program_info {
            write!(f, "program_info: \"{}\", ", v)?;
        }
        if let Some(v) = &self.language {
            write!(f, "language: \"{}\", ", v)?;
        }
        if let Some(v) = &self.ccid_list {
            write!(f, "ccid_list: {}, ", v)?;
        }
        if let Some(v) = &self.parental_rating {
            write!(f, "parental_rating: {}, ", v)?;
        }
        if let Some(v) = &self.program_info_uri {
            write!(f, "program_info_uri: \"{}\", ", v)?;
        }
        if let Some(v) = &self.audio_active_state {
            write!(f, "audio_active_state: {}, ", v)?;
        }
        if let Some(v) = &self.broadcast_audio_immediate_rendering_flag {
            write!(f, "broadcast_audio_immediate_rendering_flag: {}, ", v)?;
        }
        if let Some(v) = &self.assisted_listening_stream {
            write!(f, "assisted_listening_stream: {}, ", v)?;
        }
        if let Some(v) = &self.broadcast_name {
            write!(f, "broadcast_name: \"{}\", ", v)?;
        }
        if let Some(v) = &self.extended_metadata {
            write!(f, "extended_metadata: {}, ", v)?;
        }
        if let Some(v) = &self.vendor_specific {
            write!(f, "vendor_specific: {}, ", v)?;
        }
        write!(f, "}}")
    }
}

/// Common Data Types (Assigned_Numbers - 2.3)

/// Service Data - 16-bit UUID
pub const AD_TYPES_SERVICE_DATA: u8 = 0x16;

// --- Service UUIDs ---

/// Basic Audio Announcement Service UUID (BAP)
pub const UUID_BASIC_AUDIO_ANNOUNCEMENT_SERVICE: Uuid = Uuid::uuid16(0x1851);

// --- BroadcastMetadata and BASE Structures (BAP_v1.0.2 - 3.7.2.2) ---

/// Represents the Broadcast Audio Source Endpoint (BASE) structure at Level 1: Group level.
///
/// Logically, a group (BIG) contains one or more subgroups. The parameters at this level
/// apply to the entire group of broadcast audio streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastAudioSourceEndpoint {
    /// Total time (in us) required to process and render audio from the broadcaster.
    /// Range: 0x000000 - 0xFFFFFF.
    pub presentation_delay: Duration,
    /// Level 2: Subgroup level configurations. A group shall have at least one subgroup.
    pub subgroups: Vec<BroadcastAudioSourceEndpointSubgroup>,
}

impl BroadcastAudioSourceEndpoint {
    /// Parses the Basic Audio Announcement data from raw BASE service data bytes.
    pub fn decode_from_base_service_data(data: &[u8]) -> Result<Self> {
        let packet = pdl::le_audio::BroadcastAudioSourceEndpoint::decode_full(data)
            .map_err(|_| Error::InvalidValue)?;

        Ok(Self {
            presentation_delay: Duration::from_micros(packet.presentation_delay as u64),
            subgroups: packet
                .subgroups
                .iter()
                .map(|subgroup| subgroup.try_into())
                .collect::<Result<Vec<_>>>()?,
        })
    }

    /// Extracts and parses BAP BASE from raw advertising data.
    pub fn decode_from_advertising_data(data: &[u8]) -> Result<Option<Self>> {
        for entry in LtvIterator::new(data) {
            let entry = entry?;
            if entry.r#type == AD_TYPES_SERVICE_DATA && entry.value.len() >= 2 {
                let uuid = u16::from_le_bytes([entry.value[0], entry.value[1]]);
                if Uuid::uuid16(uuid) == UUID_BASIC_AUDIO_ANNOUNCEMENT_SERVICE {
                    return Ok(Some(Self::decode_from_base_service_data(&entry.value[2..])?));
                }
            }
        }
        Ok(None)
    }
}

impl fmt::Display for BroadcastAudioSourceEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BroadcastAudioSourceEndpoint {{ presentation_delay: {:?}, subgroups: [",
            self.presentation_delay
        )?;
        for subgroup in &self.subgroups {
            write!(f, "{}, ", subgroup)?;
        }
        write!(f, "] }}")
    }
}

/// Represents a subgroup in the BASE structure at Level 2: Subgroup level.
///
/// A subgroup identifies a set of one or more broadcast Audio Streams (BISes) intended
/// to be decoded and presented simultaneously (e.g., a TV channel or a stereo pair).
/// Parameters defined here serve as defaults for all BISes within this subgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastAudioSourceEndpointSubgroup {
    /// Codec information for the subgroup, including coding format and identifiers.
    pub codec_id: CodecId,
    /// Common codec-specific configuration parameters for all BISes in this subgroup.
    pub codec_specific_config: CodecSpecificConfiguration,
    /// Subgroup-level metadata (series of LTV structures) providing program info, language, etc.
    pub metadata: Metadata,
    /// Level 3: Individual BIS configurations. A subgroup shall have at least one BIS.
    pub bis_configs: Vec<BroadcastAudioSourceEndpointBis>,
}

impl TryFrom<&pdl::le_audio::BroadcastAudioSourceEndpointSubgroup>
    for BroadcastAudioSourceEndpointSubgroup
{
    type Error = Error;
    fn try_from(subgroup: &pdl::le_audio::BroadcastAudioSourceEndpointSubgroup) -> Result<Self> {
        Ok(Self {
            codec_id: CodecId {
                coding_format: subgroup.codec_id.coding_format,
                company_id: subgroup.codec_id.company_id,
                vendor_specific_codec_id: subgroup.codec_id.vendor_specific_codec_id,
            },
            codec_specific_config: CodecSpecificConfiguration::decode(
                &subgroup.codec_specific_configs,
            )?,
            metadata: Metadata::decode(&subgroup.metadata)?,
            bis_configs: subgroup
                .bis_configs
                .iter()
                .map(|bis| bis.try_into())
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl fmt::Display for BroadcastAudioSourceEndpointSubgroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Subgroup {{ codec_id: {:?}, codec_specific_config: {}, metadata: {}, bis_configs: [",
            self.codec_id, self.codec_specific_config, self.metadata
        )?;
        for bis in &self.bis_configs {
            write!(f, "{}, ", bis)?;
        }
        write!(f, "] }}")
    }
}

/// Represents an individual stream in the BASE structure at Level 3: BIS level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastAudioSourceEndpointBis {
    /// The specific index (1-31) identifying this BIS within the BIG.
    pub bis_index: u8,
    /// BIS-specific codec parameters. According to BAP Rule 4, parameters at Level 3
    /// override identical parameters defined at Level 2 for this specific BIS.
    pub codec_specific_config: CodecSpecificConfiguration,
}

impl TryFrom<&pdl::le_audio::BroadcastAudioSourceEndpointBis> for BroadcastAudioSourceEndpointBis {
    type Error = Error;
    fn try_from(bis: &pdl::le_audio::BroadcastAudioSourceEndpointBis) -> Result<Self> {
        Ok(Self {
            bis_index: bis.bis_index,
            codec_specific_config: CodecSpecificConfiguration::decode(&bis.codec_specific_configs)?,
        })
    }
}

impl fmt::Display for BroadcastAudioSourceEndpointBis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BisConfig {{ index: {}, codec_specific_config: {} }}",
            self.bis_index, self.codec_specific_config
        )
    }
}

// --- Public Broadcast Announcement (PBP_v1.0.1 - 4) ---

bitflags::bitflags! {
    /// Public Broadcast Announcement features.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct PublicBroadcastAnnouncementFeatures: u8 {
        /// Bit 0: Encryption.
        const ENCRYPTION = 0x01;
        /// Bit 1: Standard Quality Public Broadcast Audio.
        const STANDARD_QUALITY = 0x02;
        /// Bit 2: High Quality Public Broadcast Audio.
        const HIGH_QUALITY = 0x04;
    }
}

impl fmt::Display for PublicBroadcastAnnouncementFeatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return write!(f, "NONE");
        }
        self.iter_names().map(|(name, _)| name).enumerate().try_for_each(|(index, name)| {
            write!(f, "{}{}", if index > 0 { " | " } else { "" }, name)
        })
    }
}

/// Represents the data for a Public Broadcast Announcement (PBP v1.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBroadcastAnnouncement {
    /// Set of features offered by the public broadcast (e.g., encryption, quality).
    pub features: PublicBroadcastAnnouncementFeatures,
    /// Metadata associated with the public announcement.
    pub metadata: Metadata,
}

impl fmt::Display for PublicBroadcastAnnouncement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicAnnouncement {{ features: {}, metadata: {} }}",
            self.features, self.metadata
        )
    }
}

/// Unique identifier for a broadcast source (24-bit value in BT spec).
#[bt_handle(mask = 0xffffff)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct BroadcastId(u32);

/// Identifier for an audio source in StreamHandler.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AudioSourceId {
    /// Broadcast audio source identified by BroadcastId.
    Broadcast(BroadcastId),
    /// Unicast audio source identified by CigId.
    Cig(CigId),
}

impl Default for AudioSourceId {
    fn default() -> Self {
        AudioSourceId::Broadcast(BroadcastId::default())
    }
}

/// The length of a Bluetooth broadcast code in bytes.
pub const BROADCAST_CODE_LENGTH: usize = 16;

/// The minimum length of a Bluetooth broadcast code input before padding.
pub const MIN_BROADCAST_CODE_LENGTH: usize = 4;

/// Represents a 16-byte Bluetooth broadcast code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct BroadcastCode([u8; BROADCAST_CODE_LENGTH]);

impl From<[u8; BROADCAST_CODE_LENGTH]> for BroadcastCode {
    fn from(val: [u8; BROADCAST_CODE_LENGTH]) -> Self {
        Self(val)
    }
}

impl From<BroadcastCode> for [u8; BROADCAST_CODE_LENGTH] {
    fn from(val: BroadcastCode) -> [u8; BROADCAST_CODE_LENGTH] {
        val.0
    }
}

impl AsRef<[u8; BROADCAST_CODE_LENGTH]> for BroadcastCode {
    fn as_ref(&self) -> &[u8; BROADCAST_CODE_LENGTH] {
        &self.0
    }
}

impl BroadcastCode {
    /// Creates a BroadcastCode from a slice, padding with zeros if shorter than 16 bytes.
    /// Returns None if length is less than MIN_BROADCAST_CODE_LENGTH or greater than
    /// BROADCAST_CODE_LENGTH.
    pub fn from_padded(data: &[u8]) -> Option<Self> {
        if data.len() >= MIN_BROADCAST_CODE_LENGTH && data.len() <= BROADCAST_CODE_LENGTH {
            let mut array = [0u8; BROADCAST_CODE_LENGTH];
            array[..data.len()].copy_from_slice(data);
            Some(Self(array))
        } else {
            None
        }
    }
}

impl fmt::Display for BroadcastCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

/// Comprehensive metadata for a broadcast source, combining PA and BIG parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastMetadata {
    /// Time interval between periodic advertising PDUs.
    pub periodic_advertising_interval: Duration,
    /// Bluetooth device address of the broadcast source.
    pub source_addr: Address,
    /// Type of the source Bluetooth device address.
    pub source_addr_type: AddressType,
    /// Advertising SID used by the source.
    pub advertising_sid: AdvertisingSid,

    /// Unique 24-bit identifier for the broadcast.
    pub broadcast_id: BroadcastId,
    /// User-friendly name of the broadcast.
    pub broadcast_name: String,
    /// Optional 16-byte code required to decrypt the broadcast.
    pub broadcast_code: Option<BroadcastCode>,

    /// Optional public announcement data (PBP).
    pub public_announcement: Option<PublicBroadcastAnnouncement>,
    /// Mandatory basic audio announcement data (BAP BASE).
    pub base: BroadcastAudioSourceEndpoint,
}

impl fmt::Display for BroadcastMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BroadcastMetadata {{ Source: {} ({:?}), SID: {}, ID: {}, name: \"{}\"",
            self.source_addr,
            self.source_addr_type,
            u8::from(self.advertising_sid),
            u32::from(self.broadcast_id),
            self.broadcast_name
        )?;
        if let Some(code) = self.broadcast_code {
            write!(f, ", code: {}", code)?;
        }
        if let Some(public) = &self.public_announcement {
            write!(f, ", public: {}", public)?;
        }
        write!(f, ", base: {} }}", self.base)
    }
}

/// Periodic Advertising (PA) synchronization state.
/// This represents the current status of the synchronization process to a broadcast
/// source's periodic advertisements.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum PeriodicAdvertisingSyncState {
    /// Not synchronized to any PA train.
    Idle = 0x00,
    /// Actively attempting to synchronize to a PA train.
    Syncing = 0x01,
    /// Successfully synchronized to a PA train and receiving metadata.
    Synced = 0x02,
}

impl fmt::Display for PeriodicAdvertisingSyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

// --- Broadcast Sink Types ---

/// Broadcast Sink BIG synchronization state.
/// This represents the current status of the synchronization process to a broadcast
/// source's Broadcast Isochronous Group (BIG), which carries the actual audio streams.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum BigSyncState {
    /// Not synchronized to any BIG.
    Idle = 0x00,
    /// Actively attempting to synchronize to a BIG.
    Syncing = 0x01,
    /// Successfully synchronized to a BIG and receiving audio data.
    Synced = 0x02,
    /// Actively terminating synchronization with a BIG.
    Leaving = 0x03,
    /// Currently updating the synchronized BIS indices within a BIG.
    Updating = 0x04,
}

impl fmt::Display for BigSyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Describes the reason for a change in the broadcast sink's status.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum BroadcastSinkStatusChangedReason {
    /// The reason for the status change is unknown.
    Unknown = 0,
    /// The status change was initiated by a local application request.
    LocalAppRequest = 1,
    /// Periodic Advertising (PA) synchronization has been established.
    PaSyncEstablished = 2,
    /// Failed to synchronize to the PA train.
    PaSyncFailed = 3,
    /// Synchronization to the PA train was lost.
    PaSyncLost = 4,
    /// Synchronization to the BIG was lost.
    BigSyncLost = 5,
    /// Successfully joined the broadcast source.
    JoinSourceComplete = 6,
    /// Failed to join the broadcast source.
    JoinSourceFailed = 7,
    /// Successfully left the broadcast source.
    LeaveSourceComplete = 8,
}

impl From<BroadcastSinkStatusChangedReason> for u8 {
    fn from(val: BroadcastSinkStatusChangedReason) -> Self {
        val as u8
    }
}

impl fmt::Display for BroadcastSinkStatusChangedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A bitmask representing a set of Broadcast Isochronous Stream (BIS) indices.
/// Bit n (0-30) represents BIS index n+1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct BisIndexMask(u32);

impl BisIndexMask {
    /// Creates a mask from raw bits.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Creates a mask from a slice of BIS indices (1-31).
    pub fn from_indices(indices: &[u8]) -> Self {
        indices.iter().fold(Self::default(), |acc, &idx| acc.with_index(idx))
    }

    /// Returns the raw bitmask.
    pub const fn bits(&self) -> u32 {
        self.0
    }

    /// Returns true if the given BIS index (1-31) is set in the mask.
    pub const fn contains(&self, index: u8) -> bool {
        if index == 0 || index > 31 {
            return false;
        }
        (self.0 & (1 << (index - 1))) != 0
    }

    /// Returns a new mask with the given BIS index (1-31) set.
    pub const fn with_index(self, index: u8) -> Self {
        if index == 0 || index > 31 {
            return self;
        }
        Self(self.0 | (1 << (index - 1)))
    }

    /// Returns an iterator over the BIS indices (1-31) set in this mask.
    pub fn indices(&self) -> impl Iterator<Item = u8> + '_ {
        (1..=31).filter(move |&i| self.contains(i))
    }

    /// Returns the number of BIS indices set in this mask.
    pub const fn count(&self) -> usize {
        self.0.count_ones() as usize
    }
}

impl From<u32> for BisIndexMask {
    fn from(bits: u32) -> Self {
        Self::from_bits(bits)
    }
}

impl From<BisIndexMask> for u32 {
    fn from(mask: BisIndexMask) -> Self {
        mask.bits()
    }
}

impl fmt::Display for BisIndexMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.indices().collect::<Vec<_>>())
    }
}

/// Represents the complete status of a broadcast sink instance.
#[derive(Clone, PartialEq, Eq)]
pub struct BroadcastSinkStatus {
    /// The unique identifier for the broadcast source.
    pub broadcast_id: BroadcastId,
    /// The reason for the most recent status change.
    pub reason: BroadcastSinkStatusChangedReason,
    /// The current PA synchronization state.
    pub pa_sync_state: PeriodicAdvertisingSyncState,
    /// The current BIG synchronization state.
    pub big_sync_state: BigSyncState,
    /// The index of the synchronized subgroup, if any.
    pub subgroup_index: Option<u8>,
    /// A bitfield representing the synchronization state of the BISes.
    pub bis_sync_state: BisIndexMask,
}

impl fmt::Display for BroadcastSinkStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Broadcast ID: {}, Reason: {}, PA: {}, BIG: {}, subgroup: {:?}, bis_sync_state: {:?}",
            u32::from(self.broadcast_id),
            self.reason,
            self.pa_sync_state,
            self.big_sync_state,
            self.subgroup_index,
            self.bis_sync_state,
        )
    }
}

impl fmt::Debug for BroadcastSinkStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// --- LE Audio Configuration ---

/// Complete configuration for an LE Audio Data Path.
/// This acts as a factory to generate HCI command parameters defined in traits.rs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeAudioDataPathConfiguration {
    /// The ID of the data path.
    pub data_path_id: DataPathId,
    /// Codec ID used for HCI layer.
    pub codec_id: CodecId,
    /// Controller delay.
    pub controller_delay: Duration,
    /// Codec-specific configuration.
    pub codec_configuration: Vec<u8>,
    /// Vendor specific data path configuration (HCI_Configure_Data_Path).
    pub vendor_specific_config: Vec<u8>,
    /// The logical audio coding format (e.g., 0x06 for LC3), used by software codecs.
    pub logical_coding_format: u8,
}

impl LeAudioDataPathConfiguration {
    /// Returns the logical CodecId (e.g., LC3) used by software encoders/decoders.
    pub fn get_logical_codec_id(&self) -> CodecId {
        CodecId {
            coding_format: self.logical_coding_format,
            company_id: 0x0000,
            vendor_specific_codec_id: 0x0000,
        }
    }

    /// Generates parameters for the HCI_Configure_Data_Path command.
    pub fn to_configure_params(
        &self,
        data_path_dir: DataPathDirection,
    ) -> ConfigureDataPathParameters {
        ConfigureDataPathParameters {
            data_path_dir,
            data_path_id: self.data_path_id,
            vendor_specific_config: self.vendor_specific_config.clone(),
        }
    }

    /// Generates parameters for the HCI_LE_Setup_ISO_Data_Path command.
    pub fn to_setup_params(&self, data_path_dir: DataPathDirection) -> SetupIsoDataPathParameters {
        SetupIsoDataPathParameters {
            data_path_dir,
            data_path_id: self.data_path_id,
            codec_id: self.codec_id,
            controller_delay: self.controller_delay,
            codec_configuration: self.codec_configuration.clone(),
        }
    }
}

/// LC3 Codec ID.
pub const LE_AUDIO_CODEC_ID_LC3: CodecId =
    CodecId { coding_format: 0x06, company_id: 0x0000, vendor_specific_codec_id: 0x0000 };

/// Transparent Codec ID. This indicates that the controller does not do any
/// transcoding or resampling.
pub const LE_AUDIO_CODEC_ID_TRANSPARENT: CodecId =
    CodecId { coding_format: 0x03, company_id: 0x0000, vendor_specific_codec_id: 0x0000 };

/// Represents configuration used to configure the local audio sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeAudioCodecConfiguration {
    /// Number of channels.
    pub num_channels: u8,
    /// Sampling rate frequency.
    pub sample_rate: SamplingFrequency,
    /// Bits per sample.
    pub bits_per_sample: BitsPerSample,
    /// Data interval.
    pub data_interval: Duration,
}

/// Codec Location.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive)]
pub enum CodecLocation {
    /// Host (Software)
    Host = 0,
    /// ADSP (Hardware Offload)
    Adsp = 1,
    /// Controller (Hardware Offload)
    Controller = 2,
}

// SAFETY: CodecLocation is a simple enum that matches the C++ definition.
unsafe impl cxx::ExternType for CodecLocation {
    type Id = cxx::type_id!("bluetooth::le_audio::types::CodecLocation");
    type Kind = cxx::kind::Trivial;
}

/// Dynamic Spatial Audio (DSA) mode.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, Default)]
pub enum DsaMode {
    /// DSA Disabled.
    #[default]
    Disabled = 0,
    /// ACL based DSA.
    Acl = 1,
    /// ISO SW based DSA.
    IsoSw = 2,
    /// ISO HW based DSA.
    IsoHw = 3,
}

// SAFETY: DsaMode is a simple enum that matches the C++ definition.
unsafe impl cxx::ExternType for DsaMode {
    type Id = cxx::type_id!("bluetooth::le_audio::DsaMode");
    type Kind = cxx::kind::Trivial;
}

/// The standard HCI timeout unit in milliseconds.
pub(crate) const HCI_TIMEOUT_UNIT_MS: u64 = 10;

/// Wrapper for `BroadcastMetadata` for pretty logging.
pub struct PrettyBroadcastMetadata<'a> {
    metadata: &'a BroadcastMetadata,
    indent: usize,
}

impl<'a> PrettyBroadcastMetadata<'a> {
    /// Creates a new `PrettyBroadcastMetadata` with default indentation.
    pub fn new(metadata: &'a BroadcastMetadata) -> Self {
        Self { metadata, indent: 0 }
    }

    /// Sets the indentation level.
    pub fn with_indent(mut self, indent: usize) -> Self {
        self.indent = indent;
        self
    }
}

impl<'a> fmt::Display for PrettyBroadcastMetadata<'a> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let metadata = self.metadata;
        let indent = self.indent;
        let pad = " ".repeat(indent);
        let field_pad = " ".repeat(indent + 2);

        writeln!(formatter, "{}BroadcastMetadata {{", pad)?;
        writeln!(
            formatter,
            "{}periodic_advertising_interval: {:?},",
            field_pad, metadata.periodic_advertising_interval
        )?;
        writeln!(
            formatter,
            "{}source_addr: {} ({:?}),",
            field_pad, metadata.source_addr, metadata.source_addr_type
        )?;
        writeln!(
            formatter,
            "{}advertising_sid: {},",
            field_pad,
            u8::from(metadata.advertising_sid)
        )?;
        writeln!(formatter, "{}broadcast_id: {},", field_pad, u32::from(metadata.broadcast_id))?;
        writeln!(formatter, "{}broadcast_name: \"{}\",", field_pad, metadata.broadcast_name)?;

        write!(formatter, "{}broadcast_code: ", field_pad)?;
        if let Some(code) = metadata.broadcast_code {
            writeln!(formatter, "{},", code)?;
        } else {
            writeln!(formatter, "None,")?;
        }

        write!(formatter, "{}public_announcement: ", field_pad)?;
        if let Some(announcement) = &metadata.public_announcement {
            writeln!(formatter, "{},", announcement)?;
        } else {
            writeln!(formatter, "None,")?;
        }

        write!(formatter, "{}base: ", field_pad)?;
        write!(
            formatter,
            "{}",
            PrettyBroadcastAudioSourceEndpoint::new(&metadata.base).with_indent(indent + 2)
        )?;
        write!(formatter, "\n{}}}", pad)
    }
}

/// Wrapper for `CodecSpecificConfiguration` for pretty logging.
pub struct PrettyCodecSpecificConfiguration<'a> {
    config: &'a CodecSpecificConfiguration,
    indent: usize,
}

impl<'a> PrettyCodecSpecificConfiguration<'a> {
    /// Creates a new `PrettyCodecSpecificConfiguration` with default indentation.
    pub fn new(config: &'a CodecSpecificConfiguration) -> Self {
        Self { config, indent: 0 }
    }

    /// Sets the indentation level.
    pub fn with_indent(mut self, indent: usize) -> Self {
        self.indent = indent;
        self
    }
}

impl<'a> fmt::Display for PrettyCodecSpecificConfiguration<'a> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let config = self.config;
        let indent = self.indent;
        let pad = " ".repeat(indent);
        let field_pad = " ".repeat(indent + 2);

        writeln!(formatter, "CodecSpecificConfiguration {{")?;
        if let Some(v) = &config.sampling_frequency {
            writeln!(formatter, "{}sampling_frequency: {},", field_pad, v)?;
        }
        if let Some(v) = &config.frame_duration {
            writeln!(formatter, "{}frame_duration: {},", field_pad, v)?;
        }
        if let Some(v) = &config.audio_channel_allocation {
            writeln!(formatter, "{}audio_channel_allocation: {},", field_pad, v)?;
        }
        if let Some(v) = &config.octets_per_codec_frame {
            writeln!(formatter, "{}octets_per_codec_frame: {},", field_pad, v)?;
        }
        if let Some(v) = &config.codec_frame_blocks_per_sdu {
            writeln!(formatter, "{}codec_frame_blocks_per_sdu: {},", field_pad, v)?;
        }
        write!(formatter, "{}}}", pad)
    }
}

/// Wrapper for `Metadata` for pretty logging.
pub struct PrettyMetadata<'a> {
    metadata: &'a Metadata,
    indent: usize,
}

impl<'a> PrettyMetadata<'a> {
    /// Creates a new `PrettyMetadata` with default indentation.
    pub fn new(metadata: &'a Metadata) -> Self {
        Self { metadata, indent: 0 }
    }

    /// Sets the indentation level.
    pub fn with_indent(mut self, indent: usize) -> Self {
        self.indent = indent;
        self
    }
}

impl<'a> fmt::Display for PrettyMetadata<'a> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let metadata = self.metadata;
        let indent = self.indent;
        let pad = " ".repeat(indent);
        let field_pad = " ".repeat(indent + 2);

        writeln!(formatter, "Metadata {{")?;
        if let Some(v) = &metadata.preferred_audio_contexts {
            writeln!(formatter, "{}preferred_audio_contexts: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.streaming_audio_contexts {
            writeln!(formatter, "{}streaming_audio_contexts: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.program_info {
            writeln!(formatter, "{}program_info: \"{}\",", field_pad, v)?;
        }
        if let Some(v) = &metadata.language {
            writeln!(formatter, "{}language: \"{}\",", field_pad, v)?;
        }
        if let Some(v) = &metadata.ccid_list {
            writeln!(formatter, "{}ccid_list: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.parental_rating {
            writeln!(formatter, "{}parental_rating: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.program_info_uri {
            writeln!(formatter, "{}program_info_uri: \"{}\",", field_pad, v)?;
        }
        if let Some(v) = &metadata.extended_metadata {
            writeln!(formatter, "{}extended_metadata: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.vendor_specific {
            writeln!(formatter, "{}vendor_specific: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.audio_active_state {
            writeln!(formatter, "{}audio_active_state: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.broadcast_audio_immediate_rendering_flag {
            writeln!(formatter, "{}broadcast_audio_immediate_rendering_flag: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.assisted_listening_stream {
            writeln!(formatter, "{}assisted_listening_stream: {},", field_pad, v)?;
        }
        if let Some(v) = &metadata.broadcast_name {
            writeln!(formatter, "{}broadcast_name: \"{}\",", field_pad, v)?;
        }
        write!(formatter, "{}}}", pad)
    }
}

/// Wrapper for `BroadcastAudioSourceEndpoint` for pretty logging.
pub struct PrettyBroadcastAudioSourceEndpoint<'a> {
    endpoint: &'a BroadcastAudioSourceEndpoint,
    indent: usize,
}

impl<'a> PrettyBroadcastAudioSourceEndpoint<'a> {
    /// Creates a new `PrettyBroadcastAudioSourceEndpoint` with default indentation.
    pub fn new(endpoint: &'a BroadcastAudioSourceEndpoint) -> Self {
        Self { endpoint, indent: 0 }
    }

    /// Sets the indentation level.
    pub fn with_indent(mut self, indent: usize) -> Self {
        self.indent = indent;
        self
    }
}

impl<'a> fmt::Display for PrettyBroadcastAudioSourceEndpoint<'a> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let endpoint = self.endpoint;
        let indent = self.indent;
        let pad = " ".repeat(indent);
        let field_pad = " ".repeat(indent + 2);
        let sub_pad = " ".repeat(indent + 4);
        let sub_field_pad = " ".repeat(indent + 6);

        writeln!(formatter, "BroadcastAudioSourceEndpoint {{")?;
        writeln!(formatter, "{}presentation_delay: {:?},", field_pad, endpoint.presentation_delay)?;
        writeln!(formatter, "{}subgroups: [", field_pad)?;
        for subgroup in &endpoint.subgroups {
            writeln!(formatter, "{}Subgroup {{", sub_pad)?;
            writeln!(formatter, "{}codec_id: {:?},", sub_field_pad, subgroup.codec_id)?;

            write!(formatter, "{}codec_specific_config: ", sub_field_pad)?;
            write!(
                formatter,
                "{}",
                PrettyCodecSpecificConfiguration::new(&subgroup.codec_specific_config)
                    .with_indent(indent + 6)
            )?;
            writeln!(formatter, ",")?;

            write!(formatter, "{}metadata: ", sub_field_pad)?;
            write!(
                formatter,
                "{}",
                PrettyMetadata::new(&subgroup.metadata).with_indent(indent + 6)
            )?;
            writeln!(formatter, ",")?;

            writeln!(formatter, "{}bis_configs: [", sub_field_pad)?;
            for bis in &subgroup.bis_configs {
                writeln!(formatter, "{}BisConfig {{", " ".repeat(indent + 8))?;
                writeln!(formatter, "{}index: {},", " ".repeat(indent + 10), bis.bis_index)?;
                write!(formatter, "{}codec_specific_config: ", " ".repeat(indent + 10))?;
                write!(
                    formatter,
                    "{}",
                    PrettyCodecSpecificConfiguration::new(&bis.codec_specific_config)
                        .with_indent(indent + 10)
                )?;
                writeln!(formatter, ",")?;
                writeln!(formatter, "{}}},", " ".repeat(indent + 8))?;
            }
            writeln!(formatter, "{}]", sub_field_pad)?;
            writeln!(formatter, "{}}},", sub_pad)?;
        }
        writeln!(formatter, "{}],", field_pad)?;
        write!(formatter, "{}}}", pad)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use googletest::prelude::*;

    #[googletest::test]
    fn from_padded_with_valid_short_code_pads_with_zeros() {
        // Verify that a short code (>= 4 bytes) is padded with zeros to 16 bytes.

        // Arrange
        let input_code = b"1234";
        let mut expected_code = [0u8; BROADCAST_CODE_LENGTH];
        expected_code[..input_code.len()].copy_from_slice(input_code);

        // Act
        let result = BroadcastCode::from_padded(input_code);
        // Assert
        expect_that!(
            matches!(result, Some(BroadcastCode(code)) if code == expected_code),
            eq(true)
        );
    }

    #[googletest::test]
    fn from_padded_with_exact_length_code_returns_unmodified() {
        // Verify that a 16-byte code is accepted without modification.

        // Arrange
        let input_code = b"1234567890123456";

        // Act
        let result = BroadcastCode::from_padded(input_code);
        // Assert
        expect_that!(matches!(result, Some(BroadcastCode(code)) if code == *input_code), eq(true));
    }

    #[googletest::test]
    fn from_padded_with_too_short_code_returns_none() {
        // Verify that a code shorter than 4 bytes is rejected.

        // Arrange
        let input_code = b"123";

        // Act
        let result = BroadcastCode::from_padded(input_code);
        // Assert
        expect_that!(result, none());
    }

    #[googletest::test]
    fn from_padded_with_too_long_code_returns_none() {
        // Verify that a code longer than 16 bytes is rejected.

        // Arrange
        let input_code = b"12345678901234567";

        // Act
        let result = BroadcastCode::from_padded(input_code);
        // Assert
        expect_that!(result, none());
    }

    #[googletest::test]
    fn from_padded_with_empty_code_returns_none() {
        // Verify that an empty code is rejected.

        // Arrange
        let input_code = b"";

        // Act
        let result = BroadcastCode::from_padded(input_code);
        // Assert
        expect_that!(result, none());
    }

    #[derive(Debug, PartialEq, Eq, Clone)]
    struct TestLtv(u8);
    impl Ltv for TestLtv {
        const TYPE: u8 = 0x01;
        fn decode(data: &[u8]) -> Option<Self> {
            data.first().map(|&v| Self(v))
        }
        fn encode<W: io::Write>(&self, writer: &mut W) -> io::Result<usize> {
            ltv_write(writer, Self::TYPE, &[self.0])
        }
    }

    #[googletest::test]
    fn ltv_encode_returns_correct_buffer() {
        // Verify that TestLtv correctly encodes into a raw LTV buffer.
        let ltv = TestLtv(0x42);
        let mut encoded = Vec::new();
        let _ = ltv.encode(&mut encoded);
        expect_that!(encoded.as_slice(), eq(&[0x02, 0x01, 0x42]));
    }

    #[googletest::test]
    fn as_u8_returns_value_for_single_byte_input() {
        // Verify that a single-byte LTV value can be correctly retrieved as a u8.
        let entry = LtvEntry { r#type: 0x01, value: &[0x42] };
        expect_that!(entry.as_u8(), some(eq(0x42)));
    }

    #[googletest::test]
    fn as_u8_returns_none_for_multi_byte_input() {
        // Verify that as_u8 returns None when the value length is not exactly 1.
        let entry = LtvEntry { r#type: 0x01, value: &[0x42, 0x43] };
        expect_that!(entry.as_u8(), none());
    }

    #[googletest::test]
    fn as_le_u16_returns_value_for_two_byte_input() {
        // Verify that a two-byte LTV value is correctly interpreted as a little-endian u16.
        let entry = LtvEntry { r#type: 0x01, value: &[0x01, 0x02] };
        expect_that!(entry.as_le_u16(), some(eq(0x0201)));
    }

    #[googletest::test]
    fn as_le_u16_returns_none_for_single_byte_input() {
        // Verify that as_le_u16 returns None when the value length is shorter than 2.
        let entry = LtvEntry { r#type: 0x01, value: &[0x01] };
        expect_that!(entry.as_le_u16(), none());
    }

    #[googletest::test]
    fn as_le_u24_returns_value_for_three_byte_input() {
        // Verify that a three-byte LTV value is correctly interpreted as a little-endian u24 (u32).
        let entry = LtvEntry { r#type: 0x01, value: &[0x01, 0x02, 0x03] };
        expect_that!(entry.as_le_u24(), some(eq(0x030201)));
    }

    #[googletest::test]
    fn as_le_u32_returns_value_for_four_byte_input() {
        // Verify that a four-byte LTV value is correctly interpreted as a little-endian u32.
        let entry = LtvEntry { r#type: 0x01, value: &[0x01, 0x02, 0x03, 0x04] };
        expect_that!(entry.as_le_u32(), some(eq(0x04030201)));
    }

    #[googletest::test]
    fn iterator_stops_at_zero_length_byte() {
        // Verify that the LTV iterator stops immediately when encountering a zero length byte,
        // which signifies the start of padding in Advertising Data.
        let data = [0x02, 0x01, 0x08, 0x00, 0x02, 0x02, 0x09];
        let mut iter = LtvIterator::new(&data);

        expect_that!(iter.next(), some(ok(anything())));
        expect_that!(iter.next(), none());
    }

    #[googletest::test]
    fn iterator_returns_error_on_truncated_data() {
        // Verify that the iterator detects and reports a TruncatedData error when an entry's
        // length byte exceeds the remaining data in the buffer.
        let data = [0x05, 0x01, 0x01];
        let mut iter = LtvIterator::new(&data);
        expect_that!(iter.next(), some(err(matches_pattern!(Error::TruncatedData))));
    }

    #[googletest::test]
    fn ltv_iter_ext_find_returns_entry_when_type_exists() {
        // Verify that LtvIterExt::find correctly locates an entry by its type ID.
        let entries =
            [LtvEntry { r#type: 0x01, value: &[0x10] }, LtvEntry { r#type: 0x02, value: &[0x20] }];
        expect_that!(LtvIterExt::find(&entries[..], 0x01), some(anything()));
    }

    #[googletest::test]
    fn ltv_iter_ext_get_decodes_ltv_into_struct() {
        // Verify that LtvIterExt::get decodes the found LTV entry into the requested
        // typed structure.
        let entries = [LtvEntry { r#type: 0x01, value: &[0x42] }];
        let val = LtvIterExt::get::<TestLtv>(&entries[..]);
        expect_that!(val, some(eq(&TestLtv(0x42))));
    }

    #[googletest::test]
    fn audio_location_display_formats_combined_flags() {
        // Verify that the Display implementation for AudioLocation correctly formats multiple
        // bitmask flags into a human-readable string with separators.
        let location = AudioLocation::FRONT_LEFT | AudioLocation::FRONT_RIGHT;
        expect_that!(format!("{}", location), eq("FRONT_LEFT | FRONT_RIGHT"));
    }

    #[googletest::test]
    fn audio_location_display_defaults_to_mono_audio() {
        // Verify that an AudioLocation with no bits set is correctly formatted as "MONO_AUDIO".
        let mono = AudioLocation::empty();
        expect_that!(format!("{}", mono), eq("MONO_AUDIO"));
    }

    #[googletest::test]
    fn audio_location_decode_returns_value_for_valid_le_input() {
        // Verify that AudioChannelAllocation can be correctly decoded from a 4-byte little-endian
        // buffer.
        let data = [0x03, 0x00, 0x00, 0x00]; // FRONT_LEFT | FRONT_RIGHT
        let allocation = AudioChannelAllocation::decode(&data);
        expect_that!(
            allocation.map(|v| *v),
            some(eq(AudioLocation::FRONT_LEFT | AudioLocation::FRONT_RIGHT))
        );
    }

    #[googletest::test]
    fn audio_location_decode_returns_error_for_truncated_input() {
        // Verify that AudioChannelAllocation::decode returns None when the input buffer is shorter
        // than 4 bytes.
        let data = [0x01, 0x00, 0x00];
        expect_that!(AudioChannelAllocation::decode(&data), none());
    }

    #[googletest::test]
    fn audio_context_display_formats_combined_flags() {
        // Verify that the Display implementation for AudioContext correctly formats multiple
        // context bitmask flags into a human-readable string with separators.
        let ctx = AudioContext::MEDIA | AudioContext::CONVERSATIONAL;
        expect_that!(format!("{}", ctx), eq("CONVERSATIONAL | MEDIA"));
    }

    #[googletest::test]
    fn audio_context_display_defaults_to_uninitialized() {
        // Verify that an AudioContext with no bits set is correctly formatted as "UNINITIALIZED".
        let uninitialized = AudioContext::empty();
        expect_that!(format!("{}", uninitialized), eq("UNINITIALIZED"));
    }

    #[googletest::test]
    fn sampling_frequency_decode_returns_value_for_valid_input() {
        // Verify that SamplingFrequency can be correctly decoded from a valid byte value.
        let data = [SamplingFrequency::Hz48000.into()];
        expect_that!(SamplingFrequency::decode(&data), some(eq(SamplingFrequency::Hz48000)));
    }

    #[googletest::test]
    fn sampling_frequency_decode_returns_none_for_truncated_input() {
        // Verify that SamplingFrequency::decode returns None when the input buffer is empty.
        expect_that!(SamplingFrequency::decode(&[]), none());
    }

    #[googletest::test]
    fn octets_per_codec_frame_decode_returns_value_for_valid_input() {
        // Verify that OctetsPerCodecFrame can be correctly decoded from a 2-byte little-endian
        // value.
        let data = (120u16).to_le_bytes();
        expect_that!(
            OctetsPerCodecFrame::decode(&data),
            some(eq(OctetsPerCodecFrame::from(120u16)))
        );
    }

    #[googletest::test]
    fn codec_specific_configuration_decode_from_bytes_populates_fields() {
        // Verify that CodecSpecificConfiguration can be fully parsed from a sequence of LTV
        // entries.
        let mut data = Vec::new();
        // Sampling Frequency (48kHz)
        data.extend([0x02, 0x01, 0x08]);
        // Frame Duration (10ms)
        data.extend([0x02, 0x02, 0x01]);
        // Octets Per Codec Frame (100)
        data.extend([0x03, 0x04, 0x64, 0x00]);

        let config = CodecSpecificConfiguration::decode(&data);
        expect_that!(
            config,
            ok(matches_pattern!(CodecSpecificConfiguration {
                sampling_frequency: some(eq(&SamplingFrequency::Hz48000)),
                frame_duration: some(eq(&FrameDuration::Us10000)),
                octets_per_codec_frame: some(eq(&OctetsPerCodecFrame::from(100u16))),
                ..
            }))
        );
    }

    #[googletest::test]
    fn codec_specific_configuration_encode_returns_correct_buffer() {
        // Verify that CodecSpecificConfiguration correctly encodes into a raw LTV buffer.
        let config = CodecSpecificConfiguration {
            sampling_frequency: Some(SamplingFrequency::Hz48000),
            frame_duration: Some(FrameDuration::Us10000),
            octets_per_codec_frame: Some(OctetsPerCodecFrame::from(100u16)),
            ..Default::default()
        };

        let encoded = config.encode();
        // Expect: SF(0x02, 0x01, 0x08), FD(0x02, 0x02, 0x01), Octets(0x03, 0x04, 0x64, 0x00)
        let expected = [0x02, 0x01, 0x08, 0x02, 0x02, 0x01, 0x03, 0x04, 0x64, 0x00];
        expect_that!(encoded.as_slice(), eq(&expected));
    }

    #[googletest::test]
    fn metadata_decode_from_bytes_populates_fields() {
        // Verify that Metadata can be fully parsed from a sequence of LTV entries.
        let mut data = Vec::new();
        // Preferred Audio Context (Media | Conversational)
        data.extend([0x03, 0x01, 0x06, 0x00]);
        // Program Info ("Test")
        data.extend([0x05, 0x03, b'T', b'e', b's', b't']);
        // Audio Active State (Active)
        data.extend([0x02, 0x08, 0x01]);
        // Immediate Rendering Flag
        data.extend([0x01, 0x09]);

        let metadata = Metadata::decode(&data);
        expect_that!(
            metadata,
            ok(matches_pattern!(Metadata {
                preferred_audio_contexts: some(eq(&PreferredAudioContexts::from(
                    AudioContext::MEDIA | AudioContext::CONVERSATIONAL
                ))),
                program_info: some(eq(&ProgramInfo::from("Test".to_string()))),
                audio_active_state: some(eq(&AudioActiveState::Active)),
                broadcast_audio_immediate_rendering_flag: some(anything()),
                ..
            }))
        );
    }

    #[googletest::test]
    fn metadata_decode_handles_language_with_strict_length() {
        // Verify that Language metadata is only parsed when it meets the 3-byte requirement.
        let invalid_data = [0x03, 0x04, b'e', b'n']; // 2 bytes instead of 3
        let metadata = Metadata::decode(&invalid_data).unwrap();
        expect_that!(metadata.language, none());

        let valid_data = [0x04, 0x04, b'e', b'n', b'g'];
        let metadata = Metadata::decode(&valid_data).unwrap();
        expect_that!(metadata.language, some(eq(&Language::from("eng".to_string()))));
    }

    #[googletest::test]
    fn metadata_encode_handles_language_with_strict_length() {
        // Verify that Language metadata is only encoded when it is exactly 3 bytes long.

        // 1. Invalid length (2 bytes)
        let metadata_invalid =
            Metadata { language: Some(Language("en".to_string())), ..Default::default() };
        expect_that!(metadata_invalid.encode().is_empty(), eq(true));

        // 2. Valid length (3 bytes)
        let metadata_valid =
            Metadata { language: Some(Language("eng".to_string())), ..Default::default() };
        let encoded = metadata_valid.encode();
        // Expect: Len(4), Type(0x04), 'e', 'n', 'g'
        let expected = [0x04, 0x04, b'e', b'n', b'g'];
        expect_that!(encoded.as_slice(), eq(&expected));
    }
    #[googletest::test]
    fn metadata_encode_returns_correct_buffer() {
        // Verify that Metadata correctly encodes back into a raw LTV buffer.
        let metadata = Metadata {
            preferred_audio_contexts: Some(PreferredAudioContexts(AudioContext::MEDIA)),
            program_info: Some(ProgramInfo("Test".to_string())),
            audio_active_state: Some(AudioActiveState::Active),
            ..Default::default()
        };

        let encoded = metadata.encode();
        // Preferred Context: 0x03, 0x01, 0x04, 0x00 (Media is bit 2 -> 0x04)
        // Program Info: 0x05, 0x03, 'T', 'e', 's', 't'
        // Active State: 0x02, 0x08, 0x01
        let expected =
            vec![0x03, 0x01, 0x04, 0x00, 0x05, 0x03, b'T', b'e', b's', b't', 0x02, 0x08, 0x01];
        expect_that!(encoded, eq(&expected));
    }

    #[googletest::test]
    fn parsing_empty_basic_audio_announcement_returns_decode_error() {
        // Verify that providing an empty buffer to the announcement parser correctly results in
        // an InvalidValue error instead of panicking.
        let data = vec![];
        let result = BroadcastAudioSourceEndpoint::decode_from_base_service_data(&data);
        expect_that!(result, err(matches_pattern!(Error::InvalidValue)));
    }

    #[googletest::test]
    fn parsing_valid_basic_audio_announcement_returns_expected_structure() {
        // Verify that a correctly formatted BASE buffer is parsed into a complete
        // BroadcastAudioSourceEndpoint structure with subgroups and BIS configurations.
        let data = vec![
            0x02, 0x01, 0x00, // Presentation Delay (LE: 0x000102)
            0x01, // Num Subgroups
            0x01, // Num BIS
            0x06, // Codec ID (LC3)
            0x00, 0x00, // Company ID
            0x00, 0x00, // Vendor Codec ID
            0x03, // Codec Config Len
            0x02, 0x01, 0x03, // LTV: Sampling Freq (16kHz)
            0x00, // Metadata Len
            0x01, // BIS Index
            0x00, // BIS Codec Config Len
        ];

        let base = BroadcastAudioSourceEndpoint::decode_from_base_service_data(&data)
            .expect("Should parse valid data");
        expect_that!(base.presentation_delay, eq(Duration::from_micros(0x000102)));
        expect_that!(base.subgroups.len(), eq(1));

        let subgroup = &base.subgroups[0];
        expect_that!(subgroup.codec_id.coding_format, eq(LE_AUDIO_CODEC_ID_LC3.coding_format));
        expect_that!(
            subgroup.codec_specific_config.sampling_frequency,
            some(eq(SamplingFrequency::Hz16000))
        );
    }

    #[googletest::test]
    fn parsing_truncated_basic_audio_announcement_returns_decode_error() {
        // Verify that a BASE buffer that ends prematurely (missing codec ID) causes a
        // decoding error.
        let data = vec![
            0x02, 0x01, 0x00, // Presentation Delay
            0x01, // Num Subgroups
            0x01, // Num BIS
        ];
        let result = BroadcastAudioSourceEndpoint::decode_from_base_service_data(&data);
        expect_that!(result, err(matches_pattern!(Error::InvalidValue)));
    }

    #[googletest::test]
    fn extraction_from_adv_data_returns_base_when_service_uuid_matches() {
        // Verify that the parser correctly locates and extracts BAP BASE data from a raw
        // advertising data stream when the correct Service Data UUID (0x1851) is present.
        let mut data = vec![
            0x02, 0x01, 0x06, // Flags structure
            0x11, 0x16, 0x51, 0x18, // BAP Service Data Header (0x16, UUID: 0x1851)
        ];
        let base_data = vec![
            0x02, 0x01, 0x00, // Presentation Delay
            0x01, // Num Subgroups
            0x01, // Num BIS
            0x06, // Codec ID
            0x00, 0x00, 0x00, 0x00, // Company and Vendor IDs
            0x00, // Codec Config Len
            0x00, // Metadata Len
            0x01, // BIS Index
            0x00, // BIS Codec Config Len
        ];
        data.extend(base_data);

        let result = BroadcastAudioSourceEndpoint::decode_from_advertising_data(&data);
        expect_that!(
            result,
            ok(some(matches_pattern!(BroadcastAudioSourceEndpoint {
                presentation_delay: eq(&Duration::from_micros(0x000102)),
                subgroups: len(eq(1)),
            })))
        );
    }

    #[googletest::test]
    fn extraction_from_adv_data_fails_when_bap_service_uuid_is_missing() {
        // Verify that the parser returns Ok(None) when the advertising data contains
        // other service data but not the required BAP Service UUID.
        let data = vec![
            0x04, 0x16, 0xAA, 0xBB, 0xCC, // Different Service Data (UUID: 0xBBAA, data: 0xCC)
        ];
        let result = BroadcastAudioSourceEndpoint::decode_from_advertising_data(&data);
        expect_that!(result, ok(none()));
    }

    #[googletest::test]
    fn extraction_from_adv_data_fails_on_malformed_structures() {
        // Verify that malformed advertising structures (length mismatch) are detected and
        // reported as a TruncatedData error.
        let data = vec![
            0xFF, 0x01, 0x02, // Structure claims 255 bytes, but only 2 follow.
        ];
        let result = BroadcastAudioSourceEndpoint::decode_from_advertising_data(&data);
        expect_that!(result, err(matches_pattern!(Error::TruncatedData)));
    }
}
