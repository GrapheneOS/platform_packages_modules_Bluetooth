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

use futures::StreamExt;
use jni::errors::{Result, ThrowRuntimeExAndDefault};
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint};
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};
use std::collections::HashMap;
use std::result;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::AbortHandle;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::Address;
use crate::jni::execute_with_jvm;
use crate::le_audio::periodic_advertising_sync::manager::PeriodicAdvertisingSyncManagerImpl;
use crate::le_audio::periodic_advertising_sync::traits::{
    PaSource, PeriodicAdvertiser, PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSync,
    PeriodicAdvertisingSyncError, PeriodicAdvertisingSyncEvent, PeriodicAdvertisingSyncManager,
    RegId,
};
use crate::le_audio::types::HCI_TIMEOUT_UNIT_MS;
use crate::pdl::hci::{AddressType, HciStatus};
use crate::runtime::TASK_EXECUTOR;

type PaSyncObject = Arc<
    dyn PeriodicAdvertisingSync<EventStream = UnboundedReceiverStream<PeriodicAdvertisingSyncEvent>>
        + Send
        + Sync,
>;

struct JniState {
    manager: Arc<PeriodicAdvertisingSyncManagerImpl>,
    active_syncs: HashMap<RegId, (PaSyncObject, AbortHandle)>,
    callback_obj: Arc<GlobalRef<JObject<'static>>>,
    jvm: JavaVM,
}

static STATE: Mutex<Option<JniState>> = Mutex::new(None);

/// Initializes the native PA sync interface.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_initializeNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    j_obj: JObject<'local>,
) {
    env.with_env(|env| -> Result<()> {
        log::info!("PA Sync JNI: initializeNative");

        let mut state_guard = STATE.lock().unwrap();
        if state_guard.is_some() {
            return Ok(());
        }

        let jvm = env.get_java_vm()?;
        let callback_obj = env
            .get_field(
                &j_obj,
                jni_str!("nativeCallback"),
                jni_sig!("Lcom/android/bluetooth/profile/NativeCallback;"),
            )
            .and_then(|val| val.l())?;

        let callback_global_ref = env.new_global_ref(callback_obj)?;

        *state_guard = Some(JniState {
            manager: PeriodicAdvertisingSyncManagerImpl::get_instance(),
            active_syncs: HashMap::new(),
            callback_obj: Arc::new(callback_global_ref),
            jvm,
        });
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

/// Cleans up the native PA sync interface.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_cleanupNative<
    'local,
>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    let mut state_guard = STATE.lock().unwrap();
    if let Some(mut state) = state_guard.take() {
        for (_, (_, abort_handle)) in state.active_syncs.drain() {
            abort_handle.abort();
        }
    }
}

/// Starts synchronization for a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_createSyncNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    advertising_sid: jint,
    advertiser_addr: JString<'local>,
    advertiser_addr_type: jint,
    skip: jint,
    timeout: jint,
    reg_id: jint,
) {
    env.with_env(|env| -> Result<()> {
        let address_str: String = env.get_string(&advertiser_addr)?.into();
        let Ok(address) = address_str.parse::<Address>() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Failed to parse address"),
            ))?;
            return Ok(());
        };

        let Some(advertising_sid) =
            u8::try_from(advertising_sid).ok().and_then(|val| val.try_into().ok())
        else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid advertising_sid"),
            ))?;
            return Ok(());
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
                return Ok(());
            }
        };

        if timeout <= 0 {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("timeout must be positive"),
            ))?;
            return Ok(());
        }

        let params = PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid,
                advertiser_addr_type,
                advertiser_addr: address,
            },
            skip: skip as u16,
            sync_timeout: Duration::from_millis((timeout as u64) * HCI_TIMEOUT_UNIT_MS),
        };

        let state_guard = STATE.lock().unwrap();
        if let Some(state) = state_guard.as_ref() {
            let manager = state.manager.clone();
            let jvm = state.jvm.clone();
            let callback_obj = state.callback_obj.clone();

            TASK_EXECUTOR.spawn(async move {
                let reg_id = RegId::new(reg_id);
                match manager.create_sync(reg_id, params).await {
                    Ok(pa_sync) => {
                        handle_sync_established(jvm, callback_obj, reg_id, pa_sync).await;
                    }
                    Err(error) => {
                        handle_sync_failed(jvm, callback_obj, reg_id, address, error).await;
                    }
                }
            });
        }
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

/// Stops synchronization for a broadcast source.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_terminateSyncNative<
    'local,
>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    reg_id: jint,
) {
    let mut state_guard = STATE.lock().unwrap();
    if let Some(state) = state_guard.as_mut()
        && let Some((_, abort_handle)) = state.active_syncs.remove(&RegId::new(reg_id))
    {
        abort_handle.abort();
        log::info!("PA Sync JNI: Stopped sync for reg_id={}", reg_id);
    }
}

/// Cancels a pending synchronization.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_createSyncCancelNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    advertising_sid: jint,
    advertiser_addr: JString<'local>,
    advertiser_addr_type: jint,
) {
    env.with_env(|env| -> Result<()> {
        let address_str: String = env.get_string(&advertiser_addr)?.into();
        let Ok(address) = address_str.parse::<Address>() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Failed to parse address"),
            ))?;
            return Ok(());
        };

        let Some(advertising_sid) =
            u8::try_from(advertising_sid).ok().and_then(|val| val.try_into().ok())
        else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid advertising_sid"),
            ))?;
            return Ok(());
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
                return Ok(());
            }
        };

        let state_guard = STATE.lock().unwrap();
        if let Some(state) = state_guard.as_ref() {
            let _ = state.manager.create_sync_cancel(PeriodicAdvertiser {
                advertising_sid,
                advertiser_addr_type,
                advertiser_addr: address,
            });
        }
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

/// Transfers an established synchronization to a remote device.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_syncTransferNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    advertiser_addr: JString<'local>,
    service_data: jint,
    pa_source: jint,
    reg_id: jint,
) {
    env.with_env(|env| -> Result<()> {
        let address_str: String = env.get_string(&advertiser_addr)?.into();
        let Ok(address) = address_str.parse::<Address>() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Failed to parse address"),
            ))?;
            return Ok(());
        };

        let Ok(pa_source_enum) = PaSource::try_from(pa_source) else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid periodic advertising source"),
            ))?;
            return Ok(());
        };

        let state_guard = STATE.lock().unwrap();
        if let Some((pa_sync, _)) =
            state_guard.as_ref().and_then(|state| state.active_syncs.get(&RegId::new(reg_id)))
        {
            let jvm = state_guard.as_ref().unwrap().jvm.clone();
            let manager = state_guard.as_ref().unwrap().manager.clone();
            let callback_obj = state_guard.as_ref().unwrap().callback_obj.clone();
            let handle = pa_sync.handle();

            TASK_EXECUTOR.spawn(async move {
                let result = manager
                    .sync_transfer(address, service_data as u16, handle, pa_source_enum)
                    .await;
                handle_transfer_completed(jvm, callback_obj, pa_source, address, result).await;
            });
        }
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

/// Transfers local advertising set info to a remote device.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_android_bluetooth_le_1scan_PeriodicAdvertisingSyncNativeInterface_setInfoTransferNative<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    advertiser_addr: JString<'local>,
    service_data: jint,
    advertising_handle: jint,
    pa_source: jint,
) {
    env.with_env(|env| -> Result<()> {
        let address_str: String = env.get_string(&advertiser_addr)?.into();
        let Ok(address) = address_str.parse::<Address>() else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Failed to parse address"),
            ))?;
            return Ok(());
        };

        let Ok(pa_source_enum) = PaSource::try_from(pa_source) else {
            env.throw((
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("Invalid periodic advertising source"),
            ))?;
            return Ok(());
        };

        let state_guard = STATE.lock().unwrap();
        if let Some(state) = state_guard.as_ref() {
            let manager = state.manager.clone();
            let jvm = state.jvm.clone();
            let callback_obj = state.callback_obj.clone();

            TASK_EXECUTOR.spawn(async move {
                let result = manager
                    .set_info_transfer(
                        address,
                        service_data as u16,
                        advertising_handle as u8,
                        pa_source_enum,
                    )
                    .await;
                handle_transfer_completed(jvm, callback_obj, pa_source, address, result).await;
            });
        }
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

// --- Internal Event Handlers ---

async fn handle_sync_established(
    jvm: JavaVM,
    callback_obj: Arc<GlobalRef<JObject<'static>>>,
    reg_id: RegId,
    pa_sync: PaSyncObject,
) {
    let info = pa_sync.info().clone();
    let callback_obj_for_stream = callback_obj.clone();

    // 1. Start the event listening loop.
    let mut stream = pa_sync.subscribe_events();
    let jvm_for_task = jvm.clone();

    let task = TASK_EXECUTOR.spawn(async move {
        while let Some(event) = stream.next().await {
            let is_sync_lost =
                matches!(event, PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost { .. });
            let jvm_inner = jvm_for_task.clone();
            let callback_obj_inner = callback_obj_for_stream.clone();
            execute_with_jvm(&jvm_inner, |env| {
                let j_callback = callback_obj_inner.as_obj();
                if let Err(error) = dispatch_event(env, j_callback, event) {
                    log::error!("PA Sync JNI: Failed to dispatch event: {:?}", error);
                }
            });
            if is_sync_lost {
                break;
            }
        }

        // Stream ended or Sync Lost received: Notify Java.
        let callback_obj_final = callback_obj_for_stream;
        execute_with_jvm(&jvm_for_task, |env| {
            let j_callback = callback_obj_final.as_obj();
            if let Err(error) = env.call_method(
                j_callback,
                jni_str!("onSyncLost"),
                jni_sig!("(I)V"),
                &[JValue::Int(u16::from(info.sync_handle) as i32)],
            ) {
                log::error!("PA Sync JNI: Failed to call onSyncLost: {:?}", error);
            }
        });

        // Cleanup JNI state.
        let mut guard = STATE.lock().unwrap();
        if let Some(state) = guard.as_mut() {
            state.active_syncs.remove(&reg_id);
        }
    });

    // 2. Register the active sync and its abort handle.
    {
        let mut state_guard = STATE.lock().unwrap();
        if let Some(state) = state_guard.as_mut() {
            state.active_syncs.insert(reg_id, (pa_sync.clone(), task.abort_handle()));
        }
    }

    // 3. Notify Java that sync is started with establishment info.
    execute_with_jvm(&jvm, |env| {
        let j_callback = callback_obj.as_obj();
        let j_addr = env.new_string(info.advertiser.advertiser_addr.to_full_string())?;
        if let Err(error) = env.call_method(
            j_callback,
            jni_str!("onSyncStarted"),
            jni_sig!("(IIIILjava/lang/String;III)V"),
            &[
                JValue::Int(i32::from(reg_id)),
                JValue::Int(u16::from(info.sync_handle) as i32),
                JValue::Int(u8::from(info.advertiser.advertising_sid) as i32),
                JValue::Int(info.advertiser.advertiser_addr_type as i32),
                JValue::Object(&j_addr.into()),
                JValue::Int(info.advertiser_phy as i32),
                JValue::Int(info.periodic_advertising_interval.as_millis() as i32),
                JValue::Int(HciStatus::Success as i32),
            ],
        ) {
            log::error!("PA Sync JNI: Failed to call onSyncStarted: {:?}", error);
        }
        Ok::<(), jni::errors::Error>(())
    })
    .unwrap_or_else(|error| log::error!("PA Sync JNI: JVM execution failed: {:?}", error));
}

async fn handle_sync_failed(
    jvm: JavaVM,
    callback_obj: Arc<GlobalRef<JObject<'static>>>,
    reg_id: RegId,
    address: Address,
    error: PeriodicAdvertisingSyncError,
) {
    execute_with_jvm(&jvm, |env| {
        let j_callback = callback_obj.as_obj();
        let status = match error {
            PeriodicAdvertisingSyncError::HciError(status) => status as i32,
            _ => HciStatus::UnspecifiedError as i32,
        };
        let j_addr = env.new_string(address.to_full_string())?;
        if let Err(error) = env.call_method(
            j_callback,
            jni_str!("onSyncStarted"),
            jni_sig!("(IIIILjava/lang/String;III)V"),
            &[
                JValue::Int(i32::from(reg_id)),
                JValue::Int(0), // No handle
                JValue::Int(0),
                JValue::Int(0),
                JValue::Object(j_addr.as_ref()),
                JValue::Int(0),
                JValue::Int(0),
                JValue::Int(status),
            ],
        ) {
            log::error!("PA Sync JNI: Failed to call onSyncStarted (failure): {:?}", error);
        }
        Ok::<(), jni::errors::Error>(())
    })
    .unwrap_or_else(|error| log::error!("PA Sync JNI: JVM execution failed: {:?}", error));
}

async fn handle_transfer_completed(
    jvm: JavaVM,
    callback_obj: Arc<GlobalRef<JObject<'static>>>,
    pa_source: i32,
    address: Address,
    result: result::Result<(), PeriodicAdvertisingSyncError>,
) {
    execute_with_jvm(&jvm, |env| {
        let j_callback = callback_obj.as_obj();
        let status = match result {
            Ok(_) => HciStatus::Success as i32,
            Err(PeriodicAdvertisingSyncError::HciError(status)) => status as i32,
            _ => HciStatus::UnspecifiedError as i32,
        };
        let j_addr = env.new_string(address.to_full_string())?;
        if let Err(error) = env.call_method(
            j_callback,
            jni_str!("onSyncTransferred"),
            jni_sig!("(IILjava/lang/String;)V"),
            &[JValue::Int(pa_source), JValue::Int(status), JValue::Object(&j_addr.into())],
        ) {
            log::error!("PA Sync JNI: Failed to call onSyncTransferred: {:?}", error);
        }
        Ok::<(), jni::errors::Error>(())
    })
    .unwrap_or_else(|error| log::error!("PA Sync JNI: JVM execution failed: {:?}", error));
}

fn dispatch_event(
    env: &mut Env<'_>,
    callback_obj: &JObject<'_>,
    event: PeriodicAdvertisingSyncEvent,
) -> Result<()> {
    match event {
        PeriodicAdvertisingSyncEvent::PeriodicAdvertisingReport {
            sync_handle,
            tx_power,
            rssi,
            data_status,
            data,
            ..
        } => {
            let i8_data: Vec<i8> = data.iter().map(|&val| val as i8).collect();
            let j_data = env.new_byte_array(i8_data.len())?;
            env.set_byte_array_region(&j_data, 0, &i8_data)?;
            env.call_method(
                callback_obj,
                jni_str!("onSyncReport"),
                jni_sig!("(IIII[B)V"),
                &[
                    JValue::Int(u16::from(sync_handle) as i32),
                    JValue::Int(tx_power as i32),
                    JValue::Int(rssi as i32),
                    JValue::Int(data_status as i32),
                    JValue::Object(&j_data.into()),
                ],
            )?;
        }
        PeriodicAdvertisingSyncEvent::BigInfoAdvertisingReport {
            sync_handle, encryption, ..
        } => {
            env.call_method(
                callback_obj,
                jni_str!("onBigInfoReport"),
                jni_sig!("(IZ)V"),
                &[JValue::Int(u16::from(sync_handle) as i32), JValue::Bool(encryption as jboolean)],
            )?;
        }
        _ => {} // SyncLost and Established are handled separately in the task.
    }
    Ok(())
}
