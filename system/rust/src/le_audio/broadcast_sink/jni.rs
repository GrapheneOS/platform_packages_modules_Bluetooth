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

use jni::errors::{Result, ThrowRuntimeExAndDefault};
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};
use log::{error, info, warn};
use std::sync as std_sync;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};

use crate::Address;
use crate::jni::{describe_and_clear_exception, execute_with_jvm};
use crate::le_audio::broadcast_sink::handle::LeAudioBroadcastSinkHandle;
use crate::le_audio::broadcast_sink::traits::{
    BroadcastSinkBackend, LeAudioBroadcastSink, LeAudioBroadcastSinkCallbacks,
};
use crate::le_audio::broadcast_sink::worker::Worker;
use crate::le_audio::iso_manager::manager::IsoManagerImpl;
use crate::le_audio::periodic_advertising_sync::manager::PeriodicAdvertisingSyncManagerImpl;
use crate::le_audio::periodic_advertising_sync::traits::{
    PeriodicAdvertiser, PeriodicAdvertisingCreateSyncParameters,
};
use crate::le_audio::types as lea_types;
use crate::pdl::hci::AddressType;
use crate::runtime::TASK_EXECUTOR;

struct JniState {
    sink: LeAudioBroadcastSinkHandle,
}

static STATE: std_sync::Mutex<Option<JniState>> = std_sync::Mutex::new(None);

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
        execute_with_jvm(&self.jvm, |env: &mut Env<'_>| match prepare_sync_status(env, status) {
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

#[derive(Debug, Clone)]
struct LeAudioBroadcastSinkBackendImpl;

impl BroadcastSinkBackend for LeAudioBroadcastSinkBackendImpl {
    type IsoManager = Arc<IsoManagerImpl>;
    type PaSyncManager = PeriodicAdvertisingSyncManagerImpl;
    type Callbacks = LeAudioBroadcastSinkJniCallbacks;
}

/// Initializes the native broadcast sink.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_initNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    j_obj: JObject<'local>,
) {
    env.with_env(|env| -> Result<()> {
        info!("initNative");

        let mut state_guard = STATE.lock().unwrap();
        if state_guard.is_some() {
            return Ok(());
        }

        let jvm = env.get_java_vm()?;
        let (worker_message_sender, worker_message_receiver) = mpsc::channel(10);

        let callback_obj = env
            .get_field(
                &j_obj,
                jni_str!("nativeCallback"),
                jni_sig!("Lcom/android/bluetooth/profile/NativeCallback;"),
            )
            .and_then(|val| val.l())?;

        let callback_global_ref = env.new_global_ref(callback_obj)?;

        let callbacks = Arc::new(Mutex::new(LeAudioBroadcastSinkJniCallbacks {
            jvm,
            callback_obj: callback_global_ref,
        }));

        let iso_manager = Arc::new(IsoManagerImpl::new());
        let pa_sync_manager = PeriodicAdvertisingSyncManagerImpl::get_instance();

        let worker = Worker::<LeAudioBroadcastSinkBackendImpl>::new(
            worker_message_receiver,
            callbacks,
            iso_manager,
            pa_sync_manager,
        );
        TASK_EXECUTOR.spawn(worker.run());

        *state_guard =
            Some(JniState { sink: LeAudioBroadcastSinkHandle::new(worker_message_sender) });
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

/// Cleans up the native broadcast sink.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_cleanupNative<
    'local,
>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    let mut state_guard = STATE.lock().unwrap();
    if let Some(mut state) = state_guard.take() {
        state.sink.cleanup();
    }
}

/// Adds a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_syncSourceInfoNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    broadcast_id: jint,
    advertising_sid: jint,
    advertiser_addr: JString<'local>,
    advertiser_addr_type: jint,
    skip: jint,
    timeout: jint,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean> {
        let address_str: String = env.get_string(&advertiser_addr)?.into();
        let Ok(address) = address_str.parse::<Address>() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Failed to parse address"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let Ok(broadcast_id) = (broadcast_id as u32).try_into() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid broadcast_id"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let Some(advertising_sid) =
            u8::try_from(advertising_sid).ok().and_then(|val| val.try_into().ok())
        else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid advertising_sid"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let advertiser_addr_type = match advertiser_addr_type {
            0 => AddressType::PublicDeviceAddress,
            1 => AddressType::RandomDeviceAddress,
            2 => AddressType::PublicIdentityAddress,
            3 => AddressType::RandomIdentityAddress,
            _ => {
                env.throw((
                    jni_str!("java/lang/IllegalArgumentException"),
                    jni_str!("Invalid advertiser address type"),
                ))?;
                return Ok(JNI_FALSE);
            }
        };
        let params = PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid,
                advertiser_addr: address,
                advertiser_addr_type,
            },
            skip: skip as u16,
            sync_timeout: Duration::from_millis(timeout as u64),
        };

        let mut state_guard = STATE.lock().unwrap();
        let Some(state) = state_guard.as_mut() else {
            warn!("syncSourceInfoNative: LeAudioBroadcastSink native interface is not initialized");
            return Ok(JNI_FALSE);
        };

        if let Err(error) = state.sink.create_pa_sync(broadcast_id, params) {
            error!("Failed to create PA sync: {error:?}");
            return Ok(JNI_FALSE);
        }
        Ok(JNI_TRUE)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// Removes a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_unsyncSourceInfoNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    broadcast_id: jint,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean> {
        let Ok(broadcast_id) = (broadcast_id as u32).try_into() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid broadcast_id"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let mut state_guard = STATE.lock().unwrap();
        let Some(state) = state_guard.as_mut() else {
            warn!(
                "unsyncSourceInfoNative: LeAudioBroadcastSink native interface is not initialized"
            );
            return Ok(JNI_FALSE);
        };

        if let Err(error) = state.sink.terminate_pa_sync(broadcast_id) {
            error!("Failed to terminate PA sync: {error:?}");
            return Ok(JNI_FALSE);
        }
        Ok(JNI_TRUE)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// Joins a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_syncSourceStreamNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    broadcast_id: jint,
    bis_index_mask: jlong,
    broadcast_code: JByteArray<'local>,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean> {
        let Ok(broadcast_id) = (broadcast_id as u32).try_into() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid broadcast_id"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let bis_index_mask = lea_types::BisIndexMask::from(bis_index_mask as u32);
        let code_vec = env.convert_byte_array(&broadcast_code).unwrap_or_default();
        let code = lea_types::BroadcastCode::from_padded(&code_vec);
        if code.is_none() && !code_vec.is_empty() {
            warn!(
                "syncSourceStreamNative: broadcast_code length {} is invalid \
                 (expected {} to {} bytes), setting to None",
                code_vec.len(),
                lea_types::MIN_BROADCAST_CODE_LENGTH,
                lea_types::BROADCAST_CODE_LENGTH
            );
        }

        let mut state_guard = STATE.lock().unwrap();
        let Some(state) = state_guard.as_mut() else {
            warn!(
                "syncSourceStreamNative: LeAudioBroadcastSink native interface is not initialized"
            );
            return Ok(JNI_FALSE);
        };

        if let Err(error) = state.sink.join_source(broadcast_id, bis_index_mask, code) {
            error!("Failed to join source: {error:?}");
            return Ok(JNI_FALSE);
        }
        Ok(JNI_TRUE)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// Updates a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_updateSourceSettingsNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    broadcast_id: jint,
    bis_index_mask: jlong,
    broadcast_code: JByteArray<'local>,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean> {
        let Ok(broadcast_id) = (broadcast_id as u32).try_into() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid broadcast_id"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let bis_index_mask = lea_types::BisIndexMask::from(bis_index_mask as u32);
        let code_vec = env.convert_byte_array(&broadcast_code).unwrap_or_default();
        let code = lea_types::BroadcastCode::from_padded(&code_vec);
        if code.is_none() && !code_vec.is_empty() {
            warn!(
                "updateSourceSettingsNative: broadcast_code length {} is invalid \
                 (expected {} to {} bytes), setting to None",
                code_vec.len(),
                lea_types::MIN_BROADCAST_CODE_LENGTH,
                lea_types::BROADCAST_CODE_LENGTH
            );
        }

        let mut state_guard = STATE.lock().unwrap();
        let Some(state) = state_guard.as_mut() else {
            warn!(
                "updateSourceSettingsNative: LeAudioBroadcastSink native interface is not initialized"
            );
            return Ok(JNI_FALSE);
        };

        if let Err(error) = state.sink.update_source(broadcast_id, bis_index_mask, code) {
            error!("Failed to update source: {error:?}");
            return Ok(JNI_FALSE);
        }
        Ok(JNI_TRUE)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// Leaves a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_broadcastsink_LeAudioBroadcastSinkNativeInterface_unsyncSourceStreamNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    broadcast_id: jint,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean> {
        let Ok(broadcast_id) = (broadcast_id as u32).try_into() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid broadcast_id"),
            ))?;
            return Ok(JNI_FALSE);
        };
        let mut state_guard = STATE.lock().unwrap();
        let Some(state) = state_guard.as_mut() else {
            warn!(
                "unsyncSourceStreamNative: LeAudioBroadcastSink native interface is not initialized"
            );
            return Ok(JNI_FALSE);
        };

        if let Err(error) = state.sink.leave_source(broadcast_id) {
            error!("Failed to leave source: {error:?}");
            return Ok(JNI_FALSE);
        }
        Ok(JNI_TRUE)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

// --- JNI Object Preparation Layered Helpers ---

fn prepare_sync_status<'local>(
    env: &mut Env<'local>,
    status: &lea_types::BroadcastSinkStatus,
) -> Result<JObject<'local>> {
    env.new_object(
        jni_str!("android/bluetooth/BluetoothLeBroadcastSinkSyncStatus"),
        jni_sig!("(IIIJ)V"),
        &[
            JValue::Int(u32::from(status.broadcast_id) as i32),
            JValue::Int(status.pa_sync_state as i32),
            JValue::Int(status.big_sync_state as i32),
            JValue::Long(status.bis_sync_state.bits() as i64),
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
        jni_sig!(
            "(ILandroid/bluetooth/BluetoothDevice;IIIZZLjava/lang/String;[BIII\
            Landroid/bluetooth/BluetoothLeAudioContentMetadata;Ljava/util/List;)V"
        ),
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
            JValue::Int(0),  // audioConfigQuality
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
        jni_sig!(
            "(JLandroid/bluetooth/BluetoothLeAudioCodecConfigMetadata;\
            Landroid/bluetooth/BluetoothLeAudioContentMetadata;Ljava/util/List;)V"
        ),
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
        .map(|audio_channel_allocation| audio_channel_allocation.bits() as i64)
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
        .as_ref()
        .map(|info| env.new_string(info))
        .transpose()?
        .map(|str: JString<'_>| str.into())
        .unwrap_or(JObject::null());

    let j_language = metadata
        .language
        .as_ref()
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
