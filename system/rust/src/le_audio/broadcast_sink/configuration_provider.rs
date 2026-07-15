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

use once_cell::sync::Lazy;
use std::time::Duration;

use crate::le_audio::iso_manager::traits::DataPathId;
use crate::le_audio::types as lea_types;

#[derive(Debug, Clone, PartialEq)]
pub struct BroadcastConfiguration {
    pub name: &'static str,
    pub sampling_frequency: lea_types::SamplingFrequency,
    pub frame_duration: lea_types::FrameDuration,
    pub octets_per_frame: u16,
    pub channel_count_per_bis: u8,
    pub num_bis: u8,
    pub data_path_configuration: lea_types::LeAudioDataPathConfiguration,
}

/// Provider for broadcast configurations.
#[derive(Clone, Debug)]
pub struct BroadcastConfigurationProvider {
    priority_list: Vec<BroadcastConfiguration>,
}

impl BroadcastConfigurationProvider {
    pub fn new() -> Self {
        Self {
            priority_list: vec![
                LC3_STEREO_48_4.clone(),
                LC3_STEREO_48_2.clone(),
                LC3_STEREO_48_3.clone(),
                LC3_STEREO_48_1.clone(),
                LC3_STEREO_24_2.clone(),
                LC3_STEREO_16_2.clone(),
                LC3_MONO_48_4.clone(),
                LC3_MONO_24_2.clone(),
                LC3_MONO_16_2.clone(),
            ],
        }
    }

    /// Selects a configuration based on subgroup capabilities.
    pub fn select_config(
        &self,
        subgroup: &lea_types::BroadcastAudioSourceEndpointSubgroup,
    ) -> Option<BroadcastConfiguration> {
        self.priority_list.iter().find(|config| self.matches(subgroup, config)).cloned()
    }

    fn matches(
        &self,
        subgroup: &lea_types::BroadcastAudioSourceEndpointSubgroup,
        config: &BroadcastConfiguration,
    ) -> bool {
        let params = &subgroup.codec_specific_config;

        // Determine channel count per BIS: BIS-level overrides Subgroup-level.
        // Note: According to BAP specs, Audio_Channel_Allocation is typically defined at
        // BASE Level 3 (BIS level) to specify the location of each individual BIS.
        let allocation = subgroup
            .bis_configs
            .first()
            .and_then(|bis| bis.codec_specific_config.audio_channel_allocation)
            .or(params.audio_channel_allocation);

        let channel_count = allocation
            .map(|location| {
                let count = location.bits().count_ones() as u8;
                // If no bits are set (count == 0), the allocation is MONO_AUDIO (0x00000000),
                // which represents 1 channel.
                if count == 0 { 1 } else { count }
            })
            .unwrap_or(1);

        if params.sampling_frequency != Some(config.sampling_frequency) {
            log::debug!(
                "{}: Sampling frequency mismatch: source={:?}, config={:?}",
                config.name,
                params.sampling_frequency,
                config.sampling_frequency
            );
            return false;
        }

        if params.frame_duration != Some(config.frame_duration) {
            log::debug!(
                "{}: Frame duration mismatch: source={:?}, config={:?}",
                config.name,
                params.frame_duration,
                config.frame_duration
            );
            return false;
        }

        if params.octets_per_codec_frame.map(u16::from) != Some(config.octets_per_frame) {
            log::debug!(
                "{}: Octets per frame mismatch: source={:?}, config={:?}",
                config.name,
                params.octets_per_codec_frame,
                config.octets_per_frame
            );
            return false;
        }

        if channel_count != config.channel_count_per_bis {
            log::debug!(
                "{}: Channel count mismatch: source={}, config={}",
                config.name,
                channel_count,
                config.channel_count_per_bis
            );
            return false;
        }

        if subgroup.bis_configs.len() as u8 != config.num_bis {
            log::debug!(
                "{}: BIS count mismatch: source={}, config={}",
                config.name,
                subgroup.bis_configs.len(),
                config.num_bis
            );
            return false;
        }

        log::debug!("{}: Config matched!", config.name);
        true
    }
}

impl Default for BroadcastConfigurationProvider {
    fn default() -> Self {
        Self::new()
    }
}

// --- Default Configurations ---

static LC3_DATA_PATH: Lazy<lea_types::LeAudioDataPathConfiguration> =
    Lazy::new(|| lea_types::LeAudioDataPathConfiguration {
        data_path_id: DataPathId::Hci,
        vendor_specific_config: vec![],
        logical_coding_format: lea_types::LE_AUDIO_CODEC_ID_LC3.coding_format,
        codec_id: lea_types::LE_AUDIO_CODEC_ID_TRANSPARENT,
        controller_delay: Duration::from_micros(0),
        codec_configuration: vec![],
    });

static LC3_MONO_16_2: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_mono_16_2",
    sampling_frequency: lea_types::SamplingFrequency::Hz16000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 40,
    channel_count_per_bis: 1,
    num_bis: 1,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_MONO_48_4: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_mono_48_4",
    sampling_frequency: lea_types::SamplingFrequency::Hz48000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 120,
    channel_count_per_bis: 1,
    num_bis: 1,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_MONO_24_2: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_mono_24_2",
    sampling_frequency: lea_types::SamplingFrequency::Hz24000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 60,
    channel_count_per_bis: 1,
    num_bis: 1,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_STEREO_16_2: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_stereo_16_2",
    sampling_frequency: lea_types::SamplingFrequency::Hz16000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 40,
    channel_count_per_bis: 1,
    num_bis: 2,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_STEREO_24_2: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_stereo_24_2",
    sampling_frequency: lea_types::SamplingFrequency::Hz24000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 60,
    channel_count_per_bis: 1,
    num_bis: 2,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_STEREO_48_1: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_stereo_48_1",
    sampling_frequency: lea_types::SamplingFrequency::Hz48000,
    frame_duration: lea_types::FrameDuration::Us7500,
    octets_per_frame: 75,
    channel_count_per_bis: 1,
    num_bis: 2,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_STEREO_48_2: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_stereo_48_2",
    sampling_frequency: lea_types::SamplingFrequency::Hz48000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 100,
    channel_count_per_bis: 1,
    num_bis: 2,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_STEREO_48_3: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_stereo_48_3",
    sampling_frequency: lea_types::SamplingFrequency::Hz48000,
    frame_duration: lea_types::FrameDuration::Us7500,
    octets_per_frame: 90,
    channel_count_per_bis: 1,
    num_bis: 2,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

static LC3_STEREO_48_4: Lazy<BroadcastConfiguration> = Lazy::new(|| BroadcastConfiguration {
    name: "lc3_stereo_48_4",
    sampling_frequency: lea_types::SamplingFrequency::Hz48000,
    frame_duration: lea_types::FrameDuration::Us10000,
    octets_per_frame: 120,
    channel_count_per_bis: 1,
    num_bis: 2,
    data_path_configuration: LC3_DATA_PATH.clone(),
});

#[cfg(test)]
mod test {
    use super::*;
    use googletest::prelude::*;

    fn make_ltv(r#type: u8, value: Vec<u8>) -> Vec<u8> {
        let mut data = vec![value.len() as u8 + 1, r#type];
        data.extend(value);
        data
    }

    fn make_subgroup(
        params: Vec<u8>,
        num_bis: u8,
    ) -> lea_types::BroadcastAudioSourceEndpointSubgroup {
        lea_types::BroadcastAudioSourceEndpointSubgroup {
            codec_id: lea_types::LE_AUDIO_CODEC_ID_LC3,
            codec_specific_config: lea_types::CodecSpecificConfiguration::decode(&params).unwrap(),
            metadata: lea_types::Metadata::default(),
            bis_configs: (1..=num_bis)
                .map(|index| lea_types::BroadcastAudioSourceEndpointBis {
                    bis_index: index,
                    codec_specific_config: lea_types::CodecSpecificConfiguration::default(),
                })
                .collect(),
        }
    }

    #[googletest::test]
    fn select_config_returns_matching_stereo_config() {
        // Verify that select_config correctly matches and returns the expected broadcast
        // configuration when a subgroup with matching LTV parameters is provided.
        let provider = BroadcastConfigurationProvider::new();
        let mut params = Vec::new();
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::SamplingFrequency as u8,
            vec![lea_types::SamplingFrequency::Hz48000 as u8],
        ));
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::FrameDuration as u8,
            vec![lea_types::FrameDuration::Us10000 as u8],
        ));
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::OctetsPerCodecFrame as u8,
            (120u16).to_le_bytes().to_vec(),
        ));

        let subgroup = make_subgroup(params, 2);
        let result = provider.select_config(&subgroup);

        expect_that!(result, some(anything()));
        let config = result.unwrap();

        expect_that!(
            config,
            matches_pattern!(BroadcastConfiguration {
                name: eq(&"lc3_stereo_48_4"),
                sampling_frequency: eq(&lea_types::SamplingFrequency::Hz48000),
                frame_duration: eq(&lea_types::FrameDuration::Us10000),
                octets_per_frame: eq(&120),
                num_bis: eq(&2),
                ..
            })
        );
    }

    #[googletest::test]
    fn select_config_returns_none_for_unsupported_parameters() {
        // Verify that select_config returns None when the provided subgroup parameters
        // do not match any of the supported static configurations.
        let provider = BroadcastConfigurationProvider::new();
        let mut params = Vec::new();
        params
            .extend(make_ltv(lea_types::CodecSpecificLtvType::SamplingFrequency as u8, vec![0xFF]));
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::FrameDuration as u8,
            vec![lea_types::FrameDuration::Us10000 as u8],
        ));
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::OctetsPerCodecFrame as u8,
            (120u16).to_le_bytes().to_vec(),
        ));

        let subgroup = make_subgroup(params, 2);
        let result = provider.select_config(&subgroup);

        expect_that!(result, none());
    }

    fn make_subgroup_for_config(
        config: &BroadcastConfiguration,
    ) -> lea_types::BroadcastAudioSourceEndpointSubgroup {
        let mut params = Vec::new();
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::SamplingFrequency as u8,
            vec![config.sampling_frequency as u8],
        ));
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::FrameDuration as u8,
            vec![config.frame_duration as u8],
        ));
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::OctetsPerCodecFrame as u8,
            config.octets_per_frame.to_le_bytes().to_vec(),
        ));
        // audio_channel_allocation = MONO_AUDIO (0)
        params.extend(make_ltv(
            lea_types::CodecSpecificLtvType::AudioChannelAllocation as u8,
            (0u32).to_le_bytes().to_vec(),
        ));

        lea_types::BroadcastAudioSourceEndpointSubgroup {
            codec_id: lea_types::LE_AUDIO_CODEC_ID_LC3,
            codec_specific_config: lea_types::CodecSpecificConfiguration::decode(&params).unwrap(),
            metadata: lea_types::Metadata::default(),
            bis_configs: (1..=config.num_bis)
                .map(|index| lea_types::BroadcastAudioSourceEndpointBis {
                    bis_index: index,
                    codec_specific_config: lea_types::CodecSpecificConfiguration::default(),
                })
                .collect(),
        }
    }

    #[googletest::test]
    fn select_config_matches_all_supported_configurations() {
        // Verify that select_config successfully matches and returns the correct configuration
        // for every supported static configuration in the priority list.
        let provider = BroadcastConfigurationProvider::new();
        for expected_config in &provider.priority_list {
            let subgroup = make_subgroup_for_config(expected_config);
            let matched_config = provider.select_config(&subgroup);
            expect_that!(matched_config, some(eq(expected_config)));
        }
    }
}
