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

use jni::errors::Result;
use jni::objects::{GlobalRef, JObject, JString, JValue};
use jni::{Env, JavaVM, jni_sig, jni_str};
use log::{error, info};

use crate::Address;
use crate::jni::{describe_and_clear_exception, execute_with_jvm};
use crate::le_audio::broadcast_sink::traits::LeAudioBroadcastSinkCallbacks;
use crate::le_audio::types as lea_types;

struct LeAudioBroadcastSinkJniCallbacks {
    jvm: JavaVM,
    callback_obj: GlobalRef<JObject<'static>>,
}

impl LeAudioBroadcastSinkCallbacks for LeAudioBroadcastSinkJniCallbacks {
    fn on_source_metadata_changed(&mut self, metadata: &lea_types::BroadcastMetadata) {
        info!("on_source_metadata_changed: broadcast_id={}", metadata.broadcast_id);
        execute_with_jvm(&self.jvm, |env: &mut Env<'_>| {
            match prepare_broadcast_metadata(env, metadata) {
                Ok(j_broadcast_metadata) => {
                    if let Err(error) = env.call_method(
                        &self.callback_obj,
                        jni_str!("onSourceMetadataChanged"),
                        jni_sig!("(Landroid/bluetooth/BluetoothLeBroadcastMetadata;)V"),
                        &[JValue::Object(&j_broadcast_metadata)],
                    ) {
                        describe_and_clear_exception(env);
                        error!("Failed to call Java onSourceMetadataChanged: {error:?}");
                    }
                }
                Err(error) => {
                    describe_and_clear_exception(env);
                    error!("Failed to prepare BluetoothLeBroadcastMetadata: {error:?}");
                }
            }
        });
    }

    fn on_sync_status_changed(&mut self, status: &lea_types::BroadcastSinkStatus) {
        info!("on_sync_status_changed: {}", status);
        execute_with_jvm(&self.jvm, |env: &mut Env<'_>| match prepare_sink_status(env, status) {
            Ok(j_sink_state) => {
                if let Err(error) = env.call_method(
                    &self.callback_obj,
                    jni_str!("onSyncStatusChanged"),
                    jni_sig!("(Landroid/bluetooth/BluetoothLeBroadcastSinkSyncStatus;I)V"),
                    &[JValue::Object(&j_sink_state), JValue::Int(status.reason as i32)],
                ) {
                    describe_and_clear_exception(env);
                    error!("Failed to call Java onSyncStatusChanged: {error:?}");
                }
            }
            Err(error) => {
                describe_and_clear_exception(env);
                error!("Failed to prepare BluetoothLeBroadcastSinkSyncStatus: {error:?}");
            }
        });
    }
}

// --- JNI Object Preparation Layered Helpers ---

fn prepare_sink_status<'local>(
    env: &mut Env<'local>,
    status: &lea_types::BroadcastSinkStatus,
) -> Result<JObject<'local>> {
    let mut states = vec![0i64; status.num_bis as usize];
    for index in status.bis_sync_state.indices() {
        let idx = index as usize;
        if idx > 0 && idx <= states.len() {
            states[idx - 1] = 1;
        }
    }

    let j_bis_sync_states = env.new_long_array(states.len())?;
    env.set_long_array_region(&j_bis_sync_states, 0, &states)?;

    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeBroadcastSinkSyncStatus"),
        jni_sig!("(III[J)V"),
        &[
            JValue::Int(u32::from(status.broadcast_id) as i32),
            JValue::Int(status.pa_sync_state as i32),
            JValue::Int(status.big_sync_state as i32),
            JValue::Object(&j_bis_sync_states.into()),
        ],
    )
}

fn prepare_broadcast_metadata<'local>(
    env: &mut Env<'local>,
    broadcast_metadata: &lea_types::BroadcastMetadata,
) -> Result<JObject<'local>> {
    let j_device = prepare_bluetooth_device(
        env,
        &broadcast_metadata.source_addr,
        u8::from(broadcast_metadata.source_addr_type) as i32,
    )?;

    let j_broadcast_name = env.new_string(&broadcast_metadata.broadcast_name)?;

    let j_broadcast_code = match &broadcast_metadata.broadcast_code {
        Some(code) => {
            let array: [u8; lea_types::BROADCAST_CODE_LENGTH] = (*code).into();
            env.byte_array_from_slice(&array)?.into()
        }
        None => JObject::null(),
    };

    let j_public_content_metadata = broadcast_metadata
        .public_announcement
        .as_ref()
        .map(|announcement| prepare_content_metadata(env, &announcement.metadata))
        .transpose()?
        .unwrap_or(JObject::null());

    let j_subgroups = prepare_subgroup_list(env, &broadcast_metadata.base.subgroups)?;

    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeBroadcastMetadata"),
        jni_sig!("(ILandroid/bluetooth/BluetoothDevice;IIIZZLjava/lang/String;[BIIILandroid/bluetooth/BluetoothLeAudioContentMetadata;Ljava/util/List;)V"),
        &[
            JValue::Int(u8::from(broadcast_metadata.source_addr_type) as i32),
            JValue::Object(&j_device),
            JValue::Int(u8::from(broadcast_metadata.advertising_sid) as i32),
            JValue::Int(u32::from(broadcast_metadata.broadcast_id) as i32),
            JValue::Int(broadcast_metadata.periodic_advertising_interval.as_millis() as i32),
            JValue::Bool(broadcast_metadata.broadcast_code.is_some()),
            JValue::Bool(broadcast_metadata.public_announcement.is_some()),
            JValue::Object(&j_broadcast_name.into()),
            JValue::Object(&j_broadcast_code),
            JValue::Int(broadcast_metadata.base.presentation_delay.as_micros() as i32),
            JValue::Int(0), // audioConfigQuality
            JValue::Int(-1), // rssi
            JValue::Object(&j_public_content_metadata),
            JValue::Object(&j_subgroups),
        ],
    )
}

fn prepare_bluetooth_device<'local>(
    env: &mut Env<'local>,
    address: &Address,
    address_type: i32,
) -> Result<JObject<'local>> {
    let j_address = env.new_string(address.to_full_string())?;
    env.new_object(
        jni_str!("android/bluetooth/BluetoothDevice"),
        jni_sig!("(Ljava/lang/String;I)V"),
        &[JValue::Object(&j_address.into()), JValue::Int(address_type)],
    )
}

fn prepare_subgroup_list<'local>(
    env: &mut Env<'local>,
    subgroups: &[lea_types::BroadcastAudioSourceEndpointSubgroup],
) -> Result<JObject<'local>> {
    let j_subgroup_list = env.new_object(jni_str!("java/util/ArrayList"), jni_sig!("()V"), &[])?;

    for subgroup in subgroups {
        let j_subgroup = prepare_subgroup(env, subgroup)?;
        let _ = env.call_method(
            &j_subgroup_list,
            jni_str!("add"),
            jni_sig!("(Ljava/lang/Object;)Z"),
            &[JValue::Object(&j_subgroup)],
        )?;
    }
    Ok(j_subgroup_list)
}

fn prepare_subgroup<'local>(
    env: &mut Env<'local>,
    subgroup: &lea_types::BroadcastAudioSourceEndpointSubgroup,
) -> Result<JObject<'local>> {
    let j_codec_config_metadata =
        prepare_codec_config_metadata(env, &subgroup.codec_specific_config)?;
    let j_content_metadata = prepare_content_metadata(env, &subgroup.metadata)?;
    let j_channels = prepare_channel_list(env, &subgroup.bis_configs)?;

    let codec_id = u64::from(subgroup.codec_id) as i64;

    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeBroadcastSubgroup"),
        jni_sig!("(JLandroid/bluetooth/BluetoothLeAudioCodecConfigMetadata;Landroid/bluetooth/BluetoothLeAudioContentMetadata;Ljava/util/List;)V"),
        &[
            JValue::Long(codec_id),
            JValue::Object(&j_codec_config_metadata),
            JValue::Object(&j_content_metadata),
            JValue::Object(&j_channels),
        ],
    )
}

fn prepare_channel_list<'local>(
    env: &mut Env<'local>,
    bis_configs: &[lea_types::BroadcastAudioSourceEndpointBis],
) -> Result<JObject<'local>> {
    let j_channel_list = env.new_object(jni_str!("java/util/ArrayList"), jni_sig!("()V"), &[])?;

    for bis in bis_configs {
        let j_channel = prepare_channel(env, bis)?;
        let _ = env.call_method(
            &j_channel_list,
            jni_str!("add"),
            jni_sig!("(Ljava/lang/Object;)Z"),
            &[JValue::Object(&j_channel)],
        )?;
    }
    Ok(j_channel_list)
}

fn prepare_channel<'local>(
    env: &mut Env<'local>,
    bis: &lea_types::BroadcastAudioSourceEndpointBis,
) -> Result<JObject<'local>> {
    let j_codec_config_metadata = prepare_codec_config_metadata(env, &bis.codec_specific_config)?;

    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeBroadcastChannel"),
        jni_sig!("(ZILandroid/bluetooth/BluetoothLeAudioCodecConfigMetadata;)V"),
        &[
            JValue::Bool(false),
            JValue::Int(bis.bis_index as i32),
            JValue::Object(&j_codec_config_metadata),
        ],
    )
}

fn prepare_codec_config_metadata<'local>(
    env: &mut Env<'local>,
    codec_specific_config: &lea_types::CodecSpecificConfiguration,
) -> Result<JObject<'local>> {
    let sampling_frequency = codec_specific_config
        .sampling_frequency
        .map(|sampling_frequency| u8::from(sampling_frequency) as i32)
        .unwrap_or(0);
    let frame_duration = codec_specific_config
        .frame_duration
        .map(|frame_duration| frame_duration as i32)
        .unwrap_or(0);
    let audio_location = codec_specific_config
        .audio_channel_allocation
        .map(|audio_channel_allocation: lea_types::AudioLocation| {
            audio_channel_allocation.bits() as i64
        })
        .unwrap_or(0);
    let octets_per_frame = codec_specific_config
        .octets_per_codec_frame
        .map(|octets| u16::from(octets) as i32)
        .unwrap_or(0);

    let raw_bytes: Vec<i8> = codec_specific_config.encode().iter().map(|&val| val as i8).collect();

    let j_raw_array = env.new_byte_array(raw_bytes.len())?;
    env.set_byte_array_region(&j_raw_array, 0, &raw_bytes)?;

    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeAudioCodecConfigMetadata"),
        jni_sig!("(JIII[B)V"),
        &[
            JValue::Long(audio_location),
            JValue::Int(sampling_frequency),
            JValue::Int(frame_duration),
            JValue::Int(octets_per_frame),
            JValue::Object(&j_raw_array.into()),
        ],
    )
}

fn prepare_content_metadata<'local>(
    env: &mut Env<'local>,
    metadata: &lea_types::Metadata,
) -> Result<JObject<'local>> {
    let j_program_info = metadata
        .program_info
        .as_deref()
        .map(|info| env.new_string(info))
        .transpose()?
        .map(|str: JString<'_>| str.into())
        .unwrap_or(JObject::null());

    let j_language = metadata
        .language
        .as_deref()
        .map(|language| env.new_string(language))
        .transpose()?
        .map(|str: JString<'_>| str.into())
        .unwrap_or(JObject::null());

    let raw_bytes: Vec<i8> = metadata.encode().iter().map(|&val| val as i8).collect();
    let j_raw_array = env.new_byte_array(raw_bytes.len())?;
    env.set_byte_array_region(&j_raw_array, 0, &raw_bytes)?;

    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeAudioContentMetadata"),
        jni_sig!("(Ljava/lang/String;Ljava/lang/String;[B)V"),
        &[
            JValue::Object(&j_program_info),
            JValue::Object(&j_language),
            JValue::Object(&j_raw_array.into()),
        ],
    )
}
