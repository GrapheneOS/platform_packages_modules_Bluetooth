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

use futures::{StreamExt, future};
use log::Level::Debug;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use tokio::task::AbortHandle;

use super::BackendContext;
use crate::le_audio::broadcast_sink::configuration_provider::{
    BroadcastConfiguration, BroadcastConfigurationProvider,
};
use crate::le_audio::broadcast_sink::traits::{
    BroadcastSinkBackend, Error as BroadcastSinkError, LeAudioBroadcastSinkCallbacks,
    Result as BroadcastSinkResult,
};
use crate::le_audio::iso_manager::traits::{
    BigCreateSyncParameters, BigSync, CodecId, DataPathDirection, IsoConnectionHandle,
    IsoDataStream, IsoManager, IsoManagerError, RemoveIsoDataPathDirection, Result as IsoResult,
};
use crate::le_audio::periodic_advertising_sync::traits::{
    PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSync, PeriodicAdvertisingSyncEvent,
    PeriodicAdvertisingSyncManager, RegId,
};
use crate::le_audio::types as lea_types;
use crate::pdl::hci::HciStatus;

type PaEventStream<B> = Pin<
    Box<
        <<<B as BroadcastSinkBackend>::PaSyncManager as PeriodicAdvertisingSyncManager>::Sync
            as PeriodicAdvertisingSync>::EventStream,
    >,
>;

const BIG_SYNC_TIMEOUT: Duration = Duration::from_secs(1);

/// Messages that can be sent to the state machine.
#[derive(Debug)]
pub enum StateMachineMessage<Backend: BroadcastSinkBackend> {
    // --- PA related ---
    CreatePaSync {
        broadcast_id: lea_types::BroadcastId,
        params: PeriodicAdvertisingCreateSyncParameters,
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    },
    TerminatePaSync {
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    },
    PaSyncEstablished(Arc<PaSyncData<Backend>>),
    PaSyncFailed,

    // --- BIG related ---
    JoinSource {
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    },
    LeaveSource {
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    },
    UpdateSource {
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    },
    JoinSourceComplete(Box<BigSyncData<Backend>>),
    JoinSourceFailed,
    LeaveSourceComplete,
    BigSyncLost(HciStatus),

    Cleanup,
    Error(String),
}

/// Events emitted by the state machine back to the worker.
#[derive(Debug)]
pub enum StateMachineEvent<Backend: BroadcastSinkBackend> {
    StreamingStarted {
        broadcast_id: lea_types::BroadcastId,
        codec_id: CodecId,
        codec_config: lea_types::LeAudioCodecConfiguration,
        pcm_config: lea_types::LeAudioCodecConfiguration,
        octets_per_frame: usize,
        big_sync: <Backend::IsoManager as IsoManager>::BigSync,
        iso_conn_handle_to_location: HashMap<IsoConnectionHandle, lea_types::AudioLocation>,
    },
    StreamingStopped {
        broadcast_id: lea_types::BroadcastId,
        bis_handles: Vec<IsoConnectionHandle>,
    },
}

/// Helper to manage the lifecycle of a single asynchronous task.
#[derive(Default, Debug)]
struct ManagedTask(Option<AbortHandle>);

impl ManagedTask {
    fn set(&mut self, handle: AbortHandle) {
        if let Some(old) = self.0.replace(handle) {
            old.abort();
        }
    }
    fn abort(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl Drop for ManagedTask {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Context for a synced Periodic Advertisement.
#[derive(Debug)]
pub struct PaSyncData<Backend: BroadcastSinkBackend> {
    pa_sync: Arc<<Backend::PaSyncManager as PeriodicAdvertisingSyncManager>::Sync>,
    broadcast_metadata: Mutex<Option<lea_types::BroadcastMetadata>>,
}

/// Internal representation of PA synchronization state.
#[derive(Debug)]
enum PaSyncState<Backend: BroadcastSinkBackend> {
    Idle,
    Syncing(ManagedTask),
    Synced(Arc<PaSyncData<Backend>>),
}

impl<Backend: BroadcastSinkBackend> From<&PaSyncState<Backend>>
    for lea_types::PeriodicAdvertisingSyncState
{
    fn from(state: &PaSyncState<Backend>) -> Self {
        match state {
            PaSyncState::Idle => Self::Idle,
            PaSyncState::Syncing(_) => Self::Syncing,
            PaSyncState::Synced(_) => Self::Synced,
        }
    }
}

/// Represents the state and configuration of a BIS connection.
#[derive(Debug, Clone)]
struct BisConnection {
    /// The BIS index.
    bis_index: u8,
    /// The audio location (e.g., Left, Right).
    audio_location: Option<lea_types::AudioLocation>,
    /// Whether the connection is established.
    is_established: bool,
}

/// Context for a synced ISO stream (BIG).
#[derive(Debug, Clone)]
pub struct BigSyncData<Backend: BroadcastSinkBackend> {
    big_sync: <Backend::IsoManager as IsoManager>::BigSync,
    bis_connections: HashMap<IsoConnectionHandle, BisConnection>,
    config: BroadcastConfiguration,
    broadcast_code: Option<lea_types::BroadcastCode>,
    subgroup_index: Option<u8>,
}

/// Internal representation of BIG synchronization state.
#[derive(Debug)]
enum BigSyncState<Backend: BroadcastSinkBackend> {
    Idle,
    Syncing(ManagedTask, Option<BigSyncData<Backend>>, bool /* pending_leave */),
    Synced(BigSyncData<Backend>, ManagedTask /* monitor task */),
    Leaving(ManagedTask),
    Updating(ManagedTask, Option<BigSyncData<Backend>>, bool /* pending_leave */),
}

impl<Backend: BroadcastSinkBackend> From<&BigSyncState<Backend>> for lea_types::BigSyncState {
    fn from(state: &BigSyncState<Backend>) -> Self {
        match state {
            BigSyncState::Idle => Self::Idle,
            BigSyncState::Syncing(_, _, _) => Self::Syncing,
            BigSyncState::Synced(_, _) => Self::Synced,
            BigSyncState::Leaving(_) => Self::Leaving,
            BigSyncState::Updating(_, _, _) => Self::Updating,
        }
    }
}

/// Context for shared resources used by the state machine.
struct StateMachineContext<Backend: BroadcastSinkBackend> {
    broadcast_id: lea_types::BroadcastId,
    backend: Arc<BackendContext<Backend>>,
    message_sender: mpsc::Sender<StateMachineMessage<Backend>>,
    event_sender: mpsc::Sender<StateMachineEvent<Backend>>,
}

/// State machine for a single broadcast sink.
pub struct StateMachine<Backend: BroadcastSinkBackend> {
    context: Arc<StateMachineContext<Backend>>,
    message_receiver: mpsc::Receiver<StateMachineMessage<Backend>>,
    config_provider: BroadcastConfigurationProvider,

    pa_sync_state: PaSyncState<Backend>,
    big_sync_state: BigSyncState<Backend>,
}

impl<Backend: BroadcastSinkBackend + fmt::Debug> fmt::Display for StateMachine<Backend> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[Broadcast ID: {}]", u32::from(self.context.broadcast_id))
    }
}

impl<Backend: BroadcastSinkBackend + fmt::Debug> StateMachine<Backend> {
    pub async fn run(
        message_sender: mpsc::Sender<StateMachineMessage<Backend>>,
        message_receiver: mpsc::Receiver<StateMachineMessage<Backend>>,
        event_sender: mpsc::Sender<StateMachineEvent<Backend>>,
        backend: Arc<BackendContext<Backend>>,
        broadcast_id: lea_types::BroadcastId,
    ) {
        let context =
            Arc::new(StateMachineContext { broadcast_id, backend, message_sender, event_sender });

        let mut state_machine = Self {
            context,
            message_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };
        state_machine.loop_main().await;
    }

    async fn loop_main(&mut self) {
        let mut pa_sync_event_stream: Option<PaEventStream<Backend>> = None;

        loop {
            tokio::select! {
                message = self.message_receiver.recv() => {
                    match message {
                        Some(message) => {
                            if !self.handle_message(message, &mut pa_sync_event_stream).await {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                Some(pa_sync_event) = async {
                    if let Some(stream) = pa_sync_event_stream.as_mut() {
                        stream.as_mut().next().await
                    } else {
                        // Keep the future pending if no stream is active.
                        future::pending().await
                    }
                } => {
                    self.handle_pa_sync_event(pa_sync_event, &mut pa_sync_event_stream).await;
                }
            }
        }
    }

    async fn handle_message(
        &mut self,
        message: StateMachineMessage<Backend>,
        pa_sync_event_stream: &mut Option<PaEventStream<Backend>>,
    ) -> bool {
        match message {
            // --- PA related ---
            StateMachineMessage::CreatePaSync { broadcast_id, params, responder } => {
                self.on_create_pa_sync(broadcast_id, params, responder).await
            }
            StateMachineMessage::TerminatePaSync { responder } => {
                *pa_sync_event_stream = None;
                self.on_terminate_pa_sync(responder).await;
            }
            StateMachineMessage::PaSyncEstablished(data) => {
                self.on_pa_sync_established(data, pa_sync_event_stream).await;
            }
            StateMachineMessage::PaSyncFailed => self.on_pa_sync_failed().await,

            // --- BIG related ---
            StateMachineMessage::JoinSource { bis_index_mask, broadcast_code, responder } => {
                self.on_join_source(bis_index_mask, broadcast_code, responder).await
            }
            StateMachineMessage::LeaveSource { responder } => self.on_leave_source(responder).await,
            StateMachineMessage::UpdateSource { bis_index_mask, broadcast_code, responder } => {
                self.on_update_source(bis_index_mask, broadcast_code, responder).await
            }
            StateMachineMessage::JoinSourceComplete(big_sync_data) => {
                self.on_join_source_complete(*big_sync_data).await
            }
            StateMachineMessage::JoinSourceFailed => self.on_join_source_failed().await,
            StateMachineMessage::LeaveSourceComplete => self.on_leave_source_complete().await,
            StateMachineMessage::BigSyncLost(reason) => self.on_big_sync_lost(reason).await,

            StateMachineMessage::Cleanup => {
                *pa_sync_event_stream = None;
                self.on_cleanup().await;
                return false;
            }
            StateMachineMessage::Error(error) => log::error!("{self}: Error: {error}"),
        }
        true
    }

    async fn handle_pa_sync_event(
        &mut self,
        event: PeriodicAdvertisingSyncEvent,
        pa_sync_event_stream: &mut Option<PaEventStream<Backend>>,
    ) {
        match event {
            PeriodicAdvertisingSyncEvent::PeriodicAdvertisingReport { data, .. } => {
                self.on_pa_sync_report(&data).await
            }
            PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost { .. } => {
                *pa_sync_event_stream = None;
                self.on_pa_sync_lost().await
            }
            PeriodicAdvertisingSyncEvent::BigInfoAdvertisingReport { encryption, .. } => {
                self.on_big_info_report(encryption).await
            }
        }
    }

    async fn notify_sync_status_changed(
        &self,
        reason: lea_types::BroadcastSinkStatusChangedReason,
    ) {
        let (subgroup_index, bis_sync_state) = match &self.big_sync_state {
            BigSyncState::Synced(data, _) => (
                data.subgroup_index,
                data.bis_connections
                    .values()
                    .filter(|bis_connection| bis_connection.is_established)
                    .fold(
                        lea_types::BisIndexMask::from_bits(0),
                        |bis_index_mask, bis_connection| {
                            bis_index_mask.with_index(bis_connection.bis_index)
                        },
                    ),
            ),
            _ => (None, lea_types::BisIndexMask::from_bits(0)),
        };

        let status = lea_types::BroadcastSinkStatus {
            broadcast_id: self.context.broadcast_id,
            reason,
            pa_sync_state: lea_types::PeriodicAdvertisingSyncState::from(&self.pa_sync_state),
            big_sync_state: lea_types::BigSyncState::from(&self.big_sync_state),
            subgroup_index,
            bis_sync_state,
        };

        log::info!("{self}: notify_status_changed: {status}");
        self.context.backend.callbacks.lock().await.on_sync_status_changed(&status);
    }

    async fn transition_pa(
        &mut self,
        new_state: PaSyncState<Backend>,
        reason: lea_types::BroadcastSinkStatusChangedReason,
    ) {
        let old_state = lea_types::PeriodicAdvertisingSyncState::from(&self.pa_sync_state);
        self.pa_sync_state = new_state;
        let new_state_type = lea_types::PeriodicAdvertisingSyncState::from(&self.pa_sync_state);
        log::info!("{self}: PA transition: {old_state} -> {new_state_type}");
        self.notify_sync_status_changed(reason).await;
    }

    async fn transition_big(
        &mut self,
        new_state: BigSyncState<Backend>,
        reason: lea_types::BroadcastSinkStatusChangedReason,
    ) {
        let old_state = lea_types::BigSyncState::from(&self.big_sync_state);
        self.big_sync_state = new_state;
        let new_state_type = lea_types::BigSyncState::from(&self.big_sync_state);
        log::info!("{self}: BIG transition: {old_state} -> {new_state_type}");
        self.notify_sync_status_changed(reason).await;
    }

    // --- Message Handler Functions ---

    async fn on_create_pa_sync(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        params: PeriodicAdvertisingCreateSyncParameters,
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    ) {
        if !matches!(self.pa_sync_state, PaSyncState::Idle) {
            log::warn!(
                "{self}: CreatePaSync ignored, state mismatch (current PA state: {:?})",
                self.pa_sync_state
            );
            let _ = responder.send(Err(BroadcastSinkError::InvalidState));
            return;
        }

        let context = self.context.clone();
        let log_prefix = self.to_string();
        let mut task = ManagedTask::default();
        task.set(
            tokio::spawn(async move {
                Self::task_create_pa_sync(context, broadcast_id, params, &log_prefix).await;
            })
            .abort_handle(),
        );

        self.transition_pa(
            PaSyncState::Syncing(task),
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;

        let _ = responder.send(Ok(()));
    }

    async fn on_terminate_pa_sync(&mut self, responder: std_mpsc::Sender<BroadcastSinkResult<()>>) {
        if matches!(self.pa_sync_state, PaSyncState::Idle) {
            let _ = responder.send(Err(BroadcastSinkError::InvalidState));
            return;
        }

        // RAII: Dropping the PaSyncData (contained in the state) will automatically
        // trigger terminate_sync_internal if it's the last lease.
        self.transition_pa(
            PaSyncState::Idle,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;

        let _ = responder.send(Ok(()));
    }

    async fn on_pa_sync_established(
        &mut self,
        pa_sync_data: Arc<PaSyncData<Backend>>,
        pa_sync_event_stream: &mut Option<PaEventStream<Backend>>,
    ) {
        if !matches!(self.pa_sync_state, PaSyncState::Syncing(_)) {
            log::warn!(
                "{self}: PaSyncEstablished received in unexpected state, stopping sync.
                (current PA state: {:?})",
                self.pa_sync_state
            );
            // RAII: pa_sync_data will be dropped here, triggering cleanup if needed.
            return;
        }

        // Automatically subscribe to handle-specific events once established.
        *pa_sync_event_stream = Some(Box::pin(pa_sync_data.pa_sync.subscribe_events()));

        self.transition_pa(
            PaSyncState::Synced(pa_sync_data),
            lea_types::BroadcastSinkStatusChangedReason::PaSyncEstablished,
        )
        .await;
    }

    async fn on_pa_sync_failed(&mut self) {
        if !matches!(self.pa_sync_state, PaSyncState::Syncing(_)) {
            log::warn!(
                "{self}: PaSyncFailed ignored, state mismatch (current PA state: {:?})",
                self.pa_sync_state
            );
            return;
        }

        self.transition_pa(
            PaSyncState::Idle,
            lea_types::BroadcastSinkStatusChangedReason::PaSyncFailed,
        )
        .await;
    }

    async fn on_pa_sync_lost(&mut self) {
        if !matches!(self.pa_sync_state, PaSyncState::Synced(_)) {
            log::warn!(
                "{self}: PaSyncLost ignored, state mismatch (current PA state: {:?})",
                self.pa_sync_state
            );
            return;
        }

        self.transition_pa(
            PaSyncState::Idle,
            lea_types::BroadcastSinkStatusChangedReason::PaSyncLost,
        )
        .await;
    }

    async fn on_pa_sync_report(&mut self, data: &[u8]) {
        let state_name = self.to_string();
        let PaSyncState::Synced(pa_sync_data) = &self.pa_sync_state else {
            return;
        };

        let Ok(Some(base)) =
            lea_types::BroadcastAudioSourceEndpoint::decode_from_advertising_data(data)
        else {
            return;
        };

        let info = pa_sync_data.pa_sync.info();
        let mut broadcast_metadata_guard = pa_sync_data.broadcast_metadata.lock().await;

        let mut changed = false;
        let broadcast_metadata: &mut lea_types::BroadcastMetadata = broadcast_metadata_guard
            .get_or_insert_with(|| {
                changed = true;
                lea_types::BroadcastMetadata {
                    broadcast_id: self.context.broadcast_id,
                    source_addr_type: info.advertiser.advertiser_addr_type,
                    source_addr: info.advertiser.advertiser_addr,
                    advertising_sid: info.advertiser.advertising_sid,
                    broadcast_code: None,
                    periodic_advertising_interval: info.periodic_advertising_interval,
                    broadcast_name: String::new(),
                    public_announcement: None,
                    base: base.clone(),
                }
            });

        if !changed && broadcast_metadata.base != base {
            broadcast_metadata.base = base;
            changed = true;
        }

        if changed {
            log::debug!("{state_name}: on_source_metadata_changed:");
            if log::log_enabled!(Debug) {
                let pretty_metadata =
                    format!("{}", lea_types::PrettyBroadcastMetadata::new(broadcast_metadata));
                for line in pretty_metadata.lines() {
                    log::debug!("{line}");
                }
            }
            let broadcast_metadata_clone: lea_types::BroadcastMetadata = broadcast_metadata.clone();
            drop(broadcast_metadata_guard);
            self.context
                .backend
                .callbacks
                .lock()
                .await
                .on_source_metadata_changed(&broadcast_metadata_clone);
        }
    }

    async fn on_big_info_report(&mut self, encrypted: bool) {
        let PaSyncState::Synced(pa_sync_data) = &self.pa_sync_state else {
            return;
        };

        let mut broadcast_metadata_guard = pa_sync_data.broadcast_metadata.lock().await;

        let changed = broadcast_metadata_guard.as_mut().is_some_and(|broadcast_metadata| {
            if broadcast_metadata.broadcast_code.is_some() != encrypted {
                broadcast_metadata.broadcast_code =
                    if encrypted { Some(lea_types::BroadcastCode::default()) } else { None };
                true
            } else {
                false
            }
        });

        if changed && let Some(broadcast_metadata) = broadcast_metadata_guard.as_ref() {
            let broadcast_metadata_clone = broadcast_metadata.clone();
            drop(broadcast_metadata_guard);
            self.context
                .backend
                .callbacks
                .lock()
                .await
                .on_source_metadata_changed(&broadcast_metadata_clone);
        }
    }

    fn validate_and_get_subgroup_index(
        broadcast_metadata: &Option<lea_types::BroadcastMetadata>,
        bis_indices: lea_types::BisIndexMask,
    ) -> Option<usize> {
        let metadata = broadcast_metadata.as_ref()?;
        if bis_indices.count() == 0 {
            return None;
        }

        metadata.base.subgroups.iter().position(|subgroup| {
            let subgroup_mask = subgroup
                .bis_configs
                .iter()
                .fold(lea_types::BisIndexMask::default(), |acc, bis| acc.with_index(bis.bis_index));
            (subgroup_mask.bits() & bis_indices.bits()) == bis_indices.bits()
        })
    }

    async fn get_pa_sync_data_and_config(
        &self,
        bis_index_mask: lea_types::BisIndexMask,
    ) -> Option<(Arc<PaSyncData<Backend>>, BroadcastConfiguration)> {
        let PaSyncState::Synced(pa_sync_data) = &self.pa_sync_state else {
            log::warn!("{self}: Operation ignored, PA not synced.");
            return None;
        };

        let broadcast_metadata_guard = pa_sync_data.broadcast_metadata.lock().await;
        Self::validate_and_get_subgroup_index(&broadcast_metadata_guard, bis_index_mask)
            .and_then(|subgroup_idx| {
                broadcast_metadata_guard
                    .as_ref()
                    .map(|broadcast_metadata| &broadcast_metadata.base.subgroups[subgroup_idx])
            })
            .and_then(|subgroup| self.config_provider.select_config(subgroup))
            .map(|config| (pa_sync_data.clone(), config))
            .or_else(|| {
                log::warn!("{self}: No supported configuration found for requested BIS indices.");
                None
            })
    }

    async fn on_join_source(
        &mut self,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    ) {
        if !matches!(self.big_sync_state, BigSyncState::Idle) {
            log::warn!(
                "{self}: JoinSource ignored, state mismatch (current BIG state: {:?})",
                self.big_sync_state
            );
            let _ = responder.send(Err(BroadcastSinkError::InvalidState));
            return;
        }

        let (pa_sync_data, config) = match self.get_pa_sync_data_and_config(bis_index_mask).await {
            Some(res) => res,
            None => {
                let _ = responder.send(Err(BroadcastSinkError::InvalidParameter(
                    "Invalid BIS indices or configuration".to_string(),
                )));
                return;
            }
        };

        let (context, log_prefix) = (self.context.clone(), self.to_string());
        let mut task = ManagedTask::default();
        task.set(
            tokio::spawn(async move {
                match Self::task_join_source(
                    context.clone(),
                    pa_sync_data,
                    bis_index_mask,
                    broadcast_code,
                    config,
                    &log_prefix,
                )
                .await
                {
                    Ok(big_sync_data) => {
                        let _ = context
                            .message_sender
                            .send(StateMachineMessage::JoinSourceComplete(Box::new(big_sync_data)))
                            .await;
                    }
                    Err(_) => {
                        let _ = context
                            .message_sender
                            .send(StateMachineMessage::JoinSourceFailed)
                            .await;
                    }
                }
            })
            .abort_handle(),
        );

        self.transition_big(
            BigSyncState::Syncing(task, None, false),
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;

        let _ = responder.send(Ok(()));
    }

    async fn on_leave_source(&mut self, responder: std_mpsc::Sender<BroadcastSinkResult<()>>) {
        let log_prefix = self.to_string();

        match &mut self.big_sync_state {
            BigSyncState::Syncing(_task, _update, pending_leave)
            | BigSyncState::Updating(_task, _update, pending_leave) => {
                log::info!(
                    "{log_prefix}: LeaveSource received while in transition state, marking pending leave."
                );
                *pending_leave = true;
                let _ = responder.send(Ok(()));
                return;
            }
            _ => {}
        }

        let BigSyncState::Synced(big_sync_data, _) = &self.big_sync_state else {
            log::warn!(
                "{log_prefix}: LeaveSource ignored, state mismatch (current BIG state: {:?})",
                self.big_sync_state
            );
            let _ = responder.send(Err(BroadcastSinkError::InvalidState));
            return;
        };

        let big_sync_data = big_sync_data.clone();
        let bis_handles: Vec<_> = big_sync_data.bis_connections.keys().cloned().collect();
        let _ = self
            .context
            .event_sender
            .send(StateMachineEvent::StreamingStopped {
                broadcast_id: self.context.broadcast_id,
                bis_handles,
            })
            .await;

        let context = self.context.clone();
        let mut task = ManagedTask::default();
        task.set(
            tokio::spawn(async move {
                let _ = Self::task_leave_source(big_sync_data, &log_prefix).await;
                let _ = context.message_sender.send(StateMachineMessage::LeaveSourceComplete).await;
            })
            .abort_handle(),
        );

        self.transition_big(
            BigSyncState::Leaving(task),
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;

        let _ = responder.send(Ok(()));
    }

    async fn on_update_source(
        &mut self,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std_mpsc::Sender<BroadcastSinkResult<()>>,
    ) {
        let log_prefix = self.to_string();

        let last_big_sync_data = {
            let BigSyncState::Synced(data, _) = &self.big_sync_state else {
                log::warn!(
                    "{self}: UpdateSource ignored, state mismatch (current BIG state: {:?})",
                    self.big_sync_state
                );
                let _ = responder.send(Err(BroadcastSinkError::InvalidState));
                return;
            };
            data
        };

        let (pa_sync_data, config) = match self.get_pa_sync_data_and_config(bis_index_mask).await {
            Some(res) => res,
            None => {
                let _ = responder.send(Err(BroadcastSinkError::InvalidParameter(
                    "Invalid BIS indices or configuration".to_string(),
                )));
                return;
            }
        };

        // Avoid update source if the target state (BIS indices, broadcast code, and config)
        // are identical.
        let current_bis: HashSet<u8> =
            last_big_sync_data.bis_connections.values().map(|conn| conn.bis_index).collect();
        let target_bis: HashSet<u8> = bis_index_mask.indices().collect();
        let is_bis_same = current_bis == target_bis;
        let is_code_same = last_big_sync_data.broadcast_code == broadcast_code;
        let is_config_same = last_big_sync_data.config == config;

        if is_bis_same && is_code_same && is_config_same {
            log::info!("{self}: UpdateSource ignored, target state is identical to current state");
            let _ = responder.send(Ok(()));
            return;
        }

        let active_big_sync_data = last_big_sync_data.clone();

        let bis_handles: Vec<_> = last_big_sync_data.bis_connections.keys().cloned().collect();
        let _ = self
            .context
            .event_sender
            .send(StateMachineEvent::StreamingStopped {
                broadcast_id: self.context.broadcast_id,
                bis_handles,
            })
            .await;

        let context = self.context.clone();
        let mut task = ManagedTask::default();
        task.set(
            tokio::spawn(async move {
                match Self::task_update_source(
                    context.clone(),
                    active_big_sync_data,
                    pa_sync_data,
                    bis_index_mask,
                    broadcast_code,
                    config,
                    &log_prefix,
                )
                .await
                {
                    Ok(big_sync_data) => {
                        let _ = context
                            .message_sender
                            .send(StateMachineMessage::JoinSourceComplete(Box::new(big_sync_data)))
                            .await;
                    }
                    Err(_) => {
                        let _ = context
                            .message_sender
                            .send(StateMachineMessage::JoinSourceFailed)
                            .await;
                    }
                }
            })
            .abort_handle(),
        );

        self.transition_big(
            BigSyncState::Updating(task, None, false),
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;

        let _ = responder.send(Ok(()));
    }

    async fn on_join_source_complete(&mut self, big_sync_data: BigSyncData<Backend>) {
        if let BigSyncState::Syncing(_, _, true /* pending_leave */)
        | BigSyncState::Updating(_, _, true /* pending_leave */) = &self.big_sync_state
        {
            log::info!(
                "{self}: JoinSourceComplete received with pending leave, terminating immediately."
            );
            let log_prefix = self.to_string();
            let context = self.context.clone();
            let mut task = ManagedTask::default();
            task.set(
                tokio::spawn(async move {
                    let _ = Self::task_leave_source(big_sync_data, &log_prefix).await;
                    let _ =
                        context.message_sender.send(StateMachineMessage::LeaveSourceComplete).await;
                })
                .abort_handle(),
            );
            self.big_sync_state = BigSyncState::Syncing(task, None, true);
            return;
        }

        if !matches!(
            self.big_sync_state,
            BigSyncState::Syncing(_, _, false) | BigSyncState::Updating(_, _, false)
        ) {
            log::warn!(
                "{self}: JoinSourceComplete received in unexpected state, terminating BIG.
             (current BIG state: {:?})",
                self.big_sync_state
            );
            let big_sync = big_sync_data.big_sync;
            tokio::spawn(async move {
                let _ = big_sync.terminate().await;
            });
            return;
        }

        let big_sync = big_sync_data.big_sync.clone();

        let context = self.context.clone();
        let mut monitor = ManagedTask::default();
        let big_sync_for_monitor = big_sync.clone();
        monitor.set(
            tokio::spawn(async move {
                let reason = big_sync_for_monitor.on_lost().await;
                let _ = context.message_sender.send(StateMachineMessage::BigSyncLost(reason)).await;
            })
            .abort_handle(),
        );

        let codec_config = lea_types::LeAudioCodecConfiguration {
            num_channels: big_sync_data.config.num_bis,
            sample_rate: big_sync_data.config.sampling_frequency,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: Duration::from_micros(big_sync_data.config.frame_duration.to_us() as u64),
        };

        let _ = self
            .context
            .event_sender
            .send(StateMachineEvent::StreamingStarted {
                broadcast_id: self.context.broadcast_id,
                codec_id: big_sync_data.config.data_path_configuration.get_logical_codec_id(),
                codec_config: codec_config.clone(),
                pcm_config: codec_config,
                octets_per_frame: big_sync_data.config.octets_per_frame as usize,
                big_sync: big_sync.clone(),
                iso_conn_handle_to_location: big_sync_data
                    .bis_connections
                    .iter()
                    .filter(|(_, bis_connection)| bis_connection.is_established)
                    .filter_map(|(&iso_conn_handle, bis_connection)| {
                        bis_connection
                            .audio_location
                            .map(|audio_location| (iso_conn_handle, audio_location))
                    })
                    .collect(),
            })
            .await;

        self.transition_big(
            BigSyncState::Synced(big_sync_data, monitor),
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceComplete,
        )
        .await;
    }

    async fn on_join_source_failed(&mut self) {
        if !matches!(
            self.big_sync_state,
            BigSyncState::Syncing(_, _, _) | BigSyncState::Updating(_, _, _)
        ) {
            log::warn!(
                "{self}: JoinSourceFailed ignored, state mismatch (current BIG state: {:?})",
                self.big_sync_state
            );
            return;
        }

        let is_pending_leave = matches!(
            self.big_sync_state,
            BigSyncState::Syncing(_, _, true) | BigSyncState::Updating(_, _, true)
        );

        self.transition_big(
            BigSyncState::Idle,
            if is_pending_leave {
                lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete
            } else {
                lea_types::BroadcastSinkStatusChangedReason::JoinSourceFailed
            },
        )
        .await;
    }

    async fn on_leave_source_complete(&mut self) {
        if !matches!(
            self.big_sync_state,
            BigSyncState::Leaving(_)
                | BigSyncState::Syncing(_, _, true)
                | BigSyncState::Updating(_, _, true)
        ) {
            log::warn!(
                "{self}: LeaveSourceComplete ignored, state mismatch (current BIG state: {:?})",
                self.big_sync_state
            );
            return;
        }

        self.transition_big(
            BigSyncState::Idle,
            lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete,
        )
        .await;
    }

    async fn on_big_sync_lost(&mut self, reason: HciStatus) {
        if !matches!(self.big_sync_state, BigSyncState::Synced(_, _)) {
            log::warn!(
                "{self}: BigSyncLost ignored, state mismatch (current BIG state: {:?})",
                self.big_sync_state
            );
            return;
        }

        log::warn!("{self}: BIG Sync Lost: {reason:?}");
        let bis_handles = if let BigSyncState::Synced(data, _) = &self.big_sync_state {
            data.bis_connections.keys().cloned().collect()
        } else {
            Vec::new()
        };
        let _ = self
            .context
            .event_sender
            .send(StateMachineEvent::StreamingStopped {
                broadcast_id: self.context.broadcast_id,
                bis_handles,
            })
            .await;
        self.transition_big(
            BigSyncState::Idle,
            lea_types::BroadcastSinkStatusChangedReason::BigSyncLost,
        )
        .await;
    }

    async fn on_cleanup(&mut self) {
        let log_prefix = self.to_string();
        if let BigSyncState::Synced(big_sync_data, _) = &self.big_sync_state {
            Self::cleanup_bis_data_paths(
                &big_sync_data.big_sync,
                &big_sync_data.bis_connections,
                &log_prefix,
            )
            .await;
            let _ = big_sync_data.big_sync.terminate().await;
        }

        // RAII: PaSyncData drop handles stopping PA sync.
        self.pa_sync_state = PaSyncState::Idle;
        self.big_sync_state = BigSyncState::Idle;
        self.notify_sync_status_changed(
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;
    }

    // --- Task Helper Functions ---

    async fn task_create_pa_sync(
        context: Arc<StateMachineContext<Backend>>,
        broadcast_id: lea_types::BroadcastId,
        params: PeriodicAdvertisingCreateSyncParameters,
        log_prefix: &str,
    ) {
        let reg_id = RegId::new(u32::from(broadcast_id) as i32);
        match context.backend.pa_sync_manager.create_sync(reg_id, params).await {
            Ok(pa_sync) => {
                let pa_sync_data =
                    Arc::new(PaSyncData { pa_sync, broadcast_metadata: Mutex::new(None) });
                let _ = context
                    .message_sender
                    .send(StateMachineMessage::PaSyncEstablished(pa_sync_data))
                    .await;
            }
            Err(error) => {
                log::error!("{log_prefix}: Create PA Sync failed: {error:?}");
                let _ = context.message_sender.send(StateMachineMessage::PaSyncFailed).await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn task_join_source(
        context: Arc<StateMachineContext<Backend>>,
        pa_sync_data: Arc<PaSyncData<Backend>>,
        bis_indices: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        config: BroadcastConfiguration,
        log_prefix: &str,
    ) -> IsoResult<BigSyncData<Backend>> {
        let params = BigCreateSyncParameters {
            sync_handle: pa_sync_data.pa_sync.handle(),
            encryption: broadcast_code.is_some(),
            broadcast_code: broadcast_code.unwrap_or_default(),
            mse: 0,
            big_sync_timeout: BIG_SYNC_TIMEOUT,
            bis_indices: bis_indices.indices().collect(),
        };

        let big_sync = context.backend.iso_manager.big_create_sync(params).await?;

        log::info!("{log_prefix}: BIG Create Sync success.");

        let bis_objects: Vec<_> = big_sync.bis_connections();

        // Resolve audio locations and subgroup index, then initialize the tracking map.
        let metadata_guard = pa_sync_data.broadcast_metadata.lock().await;
        let subgroup_index = Self::validate_and_get_subgroup_index(&metadata_guard, bis_indices)
            .map(|index| index as u8);
        let subgroup = subgroup_index
            .and_then(|index| metadata_guard.as_ref()?.base.subgroups.get(index as usize));

        let mut bis_connections = HashMap::new();
        for (bis, bis_index) in bis_objects.iter().zip(bis_indices.indices()) {
            let conn_handle = bis.conn_handle();
            let mut audio_location = None;
            if let Some(subgroup) = subgroup {
                if let Some(bis_config) =
                    subgroup.bis_configs.iter().find(|bis_config| bis_config.bis_index == bis_index)
                {
                    let location = bis_config
                        .codec_specific_config
                        .audio_channel_allocation
                        .or(subgroup.codec_specific_config.audio_channel_allocation)
                        .unwrap_or_default();
                    audio_location = Some(location.into());
                }
            }
            bis_connections.insert(
                conn_handle,
                BisConnection { bis_index, audio_location, is_established: false },
            );
        }
        drop(metadata_guard);

        let mut join_error = None;
        {
            let big_lost_future = big_sync.on_lost();
            tokio::pin!(big_lost_future);

            for bis_connection in &bis_objects {
                let conn_handle = bis_connection.conn_handle();

                let path_params =
                    config.data_path_configuration.to_setup_params(DataPathDirection::Output);

                tokio::select! {
                    res = bis_connection.setup_iso_data_path(path_params) => {
                        if let Err(error) = res {
                            log::error!(
                                "{log_prefix}: Failed to setup data path for conn_handle \
                                {conn_handle}: {error:?}"
                            );
                            join_error = Some(error);
                            break;
                        }
                        // Mark as established in our map.
                        if let Some(connection) = bis_connections.get_mut(&conn_handle) {
                            connection.is_established = true;
                        }
                    },
                    lost = &mut big_lost_future => {
                        log::warn!("{log_prefix}: BIG Lost during setup: {lost:?}");
                        join_error = Some(IsoManagerError::HciError(lost));
                        break;
                    }
                };
            }
        }

        if let Some(error) = join_error {
            Self::cleanup_bis_data_paths(&big_sync, &bis_connections, log_prefix).await;
            // Consistent cleanup path ensures host-side resources are released.
            // IsoManager prevents redundant HCI commands if already disconnected.
            let _ = big_sync.terminate().await;
            return Err(error);
        }

        let big_sync_data =
            BigSyncData { big_sync, bis_connections, config, broadcast_code, subgroup_index };

        Ok(big_sync_data)
    }

    async fn cleanup_bis_data_paths(
        big_sync: &<Backend::IsoManager as IsoManager>::BigSync,
        bis_connections: &HashMap<IsoConnectionHandle, BisConnection>,
        log_prefix: &str,
    ) {
        let removal_futures =
            bis_connections.iter().filter_map(|(&conn_handle, bis_connection)| {
                if bis_connection.is_established {
                    big_sync.get_bis_connection(conn_handle).map(|bis| async move {
                        let _ = bis.remove_iso_data_path(RemoveIsoDataPathDirection::Output).await;
                        log::info!("{log_prefix}: Removed path for conn_handle {conn_handle}.");
                    })
                } else {
                    None
                }
            });
        future::join_all(removal_futures).await;
    }

    async fn task_leave_source(
        big_sync_data: BigSyncData<Backend>,
        log_prefix: &str,
    ) -> IsoResult<()> {
        Self::cleanup_bis_data_paths(
            &big_sync_data.big_sync,
            &big_sync_data.bis_connections,
            log_prefix,
        )
        .await;
        big_sync_data.big_sync.terminate().await
    }

    #[allow(clippy::too_many_arguments)]
    async fn task_update_source(
        context: Arc<StateMachineContext<Backend>>,
        last_big_sync_data: BigSyncData<Backend>,
        pa_sync_data: Arc<PaSyncData<Backend>>,
        bis_indices: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        config: BroadcastConfiguration,
        log_prefix: &str,
    ) -> IsoResult<BigSyncData<Backend>> {
        Self::task_leave_source(last_big_sync_data, log_prefix).await?;
        Self::task_join_source(
            context,
            pa_sync_data,
            bis_indices,
            broadcast_code,
            config,
            log_prefix,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use futures::future;
    use googletest::prelude::*;
    use tokio::sync::mpsc::error::TryRecvError;
    use tokio::sync::{MutexGuard, oneshot};
    use tokio::{task, time};
    use tokio_stream::wrappers::ReceiverStream;

    use crate::Address;
    use crate::le_audio::broadcast_sink::traits::{
        MockBroadcastSinkBackend, MockLeAudioBroadcastSinkCallbacks,
    };
    use crate::le_audio::iso_manager::traits::{DataPathId, MockBigSync, MockBis, MockIsoManager};
    use crate::le_audio::periodic_advertising_sync::traits::{
        AdvertisingSid, MockPeriodicAdvertisingSync, MockPeriodicAdvertisingSyncManager,
        PeriodicAdvertiser, PeriodicAdvertisingSyncError, PeriodicAdvertisingSyncInfo, SyncHandle,
    };
    use crate::pdl::hci::AddressType;

    const TEST_BROADCAST_ID: lea_types::BroadcastId = lea_types::BroadcastId::from_masked(42);
    const MPSC_CHANNEL_BUFFER_SIZE: usize = 10;
    const SINGLE_MESSAGE_BUFFER_SIZE: usize = 1;
    const TEST_BIG_CONN_HANDLE_1: IsoConnectionHandle = IsoConnectionHandle::from_masked(1);
    const TEST_BIG_CONN_HANDLE_2: IsoConnectionHandle = IsoConnectionHandle::from_masked(2);
    const TEST_PA_SYNC_HANDLE: SyncHandle = SyncHandle::from_masked(3);
    const TEST_ADV_SID: AdvertisingSid = AdvertisingSid::from_masked(4);

    fn setup_test_components(
        iso_manager: Arc<MockIsoManager>,
        pa_sync_manager: Arc<MockPeriodicAdvertisingSyncManager>,
        callbacks: Arc<Mutex<MockLeAudioBroadcastSinkCallbacks>>,
    ) -> (
        Arc<StateMachineContext<MockBroadcastSinkBackend>>,
        mpsc::Receiver<StateMachineMessage<MockBroadcastSinkBackend>>,
        mpsc::Sender<StateMachineEvent<MockBroadcastSinkBackend>>,
        mpsc::Receiver<StateMachineEvent<MockBroadcastSinkBackend>>,
        Arc<BackendContext<MockBroadcastSinkBackend>>,
    ) {
        let (msg_sender, msg_receiver) = mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);
        let (event_sender, event_receiver) = mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);
        let backend = Arc::new(BackendContext::new(iso_manager, pa_sync_manager, callbacks));
        let context = Arc::new(StateMachineContext {
            broadcast_id: TEST_BROADCAST_ID,
            backend: backend.clone(),
            message_sender: msg_sender.clone(),
            event_sender: event_sender.clone(),
        });

        (context, msg_receiver, event_sender, event_receiver, backend)
    }

    fn setup_test_state_machine() -> (
        StateMachine<MockBroadcastSinkBackend>,
        mpsc::Sender<StateMachineMessage<MockBroadcastSinkBackend>>,
        mpsc::Sender<StateMachineEvent<MockBroadcastSinkBackend>>,
        mpsc::Receiver<StateMachineEvent<MockBroadcastSinkBackend>>,
        Arc<BackendContext<MockBroadcastSinkBackend>>,
    ) {
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, msg_receiver, event_sender, event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let state_machine = StateMachine {
            context: context.clone(),
            message_receiver: msg_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let msg_sender = context.message_sender.clone();

        (state_machine, msg_sender, event_sender, event_receiver, backend)
    }

    fn create_test_pa_sync_params() -> PeriodicAdvertisingCreateSyncParameters {
        PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid: Default::default(),
                advertiser_addr_type: AddressType::PublicDeviceAddress,
                advertiser_addr: Address::default(),
            },
            skip: 0,
            sync_timeout: Duration::from_secs(1),
        }
    }

    fn create_test_pa_sync_info() -> PeriodicAdvertisingSyncInfo {
        PeriodicAdvertisingSyncInfo {
            reg_id: RegId::new(42),
            sync_handle: TEST_PA_SYNC_HANDLE,
            advertiser: PeriodicAdvertiser {
                advertising_sid: TEST_ADV_SID,
                advertiser_addr_type: AddressType::PublicDeviceAddress,
                advertiser_addr: Address::default(),
            },
            advertiser_phy: 1,
            periodic_advertising_interval: Duration::from_millis(100),
        }
    }

    fn create_valid_adv_data() -> Vec<u8> {
        let mut data = vec![
            0x02, 0x01, 0x06, // Flags structure
            0x1b, 0x16, 0x51, 0x18, // BAP Service Data Header (0x16, UUID: 0x1851)
        ];
        let base_data = vec![
            0x02, 0x01, 0x00, // Presentation Delay
            0x01, // Num Subgroups
            0x01, // Num BIS
            0x06, 0x00, 0x00, 0x00, 0x00, // Codec ID
            0x0a, // Codec Config Len (10 bytes)
            // Codec Config LTV:
            0x02, 0x01, 0x03, // Sampling Frequency: 16kHz
            0x02, 0x02, 0x01, // Frame Duration: 10ms
            0x03, 0x04, 0x28, 0x00, // Octets Per Frame: 40
            0x00, // Metadata Len
            0x01, // BIS Index
            0x00, // BIS Codec Config Len
        ];
        data.extend(base_data);
        data
    }

    fn create_test_broadcast_metadata(
        base: lea_types::BroadcastAudioSourceEndpoint,
    ) -> lea_types::BroadcastMetadata {
        lea_types::BroadcastMetadata {
            broadcast_id: TEST_BROADCAST_ID,
            source_addr_type: AddressType::PublicDeviceAddress,
            source_addr: Address::default(),
            advertising_sid: TEST_ADV_SID,
            broadcast_code: None,
            periodic_advertising_interval: Duration::from_millis(0),
            broadcast_name: String::new(),
            public_announcement: None,
            base,
        }
    }

    fn create_test_broadcast_metadata_with_valid_base() -> lea_types::BroadcastMetadata {
        let base = lea_types::BroadcastAudioSourceEndpoint::decode_from_advertising_data(
            &create_valid_adv_data(),
        )
        .unwrap()
        .unwrap();
        create_test_broadcast_metadata(base)
    }

    fn create_test_base(
        subgroups_bis_indices: &[&[u8]],
    ) -> lea_types::BroadcastAudioSourceEndpoint {
        let subgroups = subgroups_bis_indices
            .iter()
            .map(|&bis_indices| lea_types::BroadcastAudioSourceEndpointSubgroup {
                codec_id: CodecId::default(),
                codec_specific_config: lea_types::CodecSpecificConfiguration {
                    sampling_frequency: Some(lea_types::SamplingFrequency::Hz16000),
                    frame_duration: Some(lea_types::FrameDuration::Us10000),
                    octets_per_codec_frame: Some(lea_types::OctetsPerCodecFrame::from(40)),
                    ..Default::default()
                },
                metadata: lea_types::Metadata::default(),
                bis_configs: bis_indices
                    .iter()
                    .map(|&bis_index| lea_types::BroadcastAudioSourceEndpointBis {
                        bis_index,
                        codec_specific_config: lea_types::CodecSpecificConfiguration::default(),
                    })
                    .collect(),
            })
            .collect();
        lea_types::BroadcastAudioSourceEndpoint {
            presentation_delay: Duration::from_micros(0),
            subgroups,
        }
    }

    fn create_dummy_config() -> BroadcastConfiguration {
        BroadcastConfiguration {
            name: "dummy",
            sampling_frequency: lea_types::SamplingFrequency::Hz16000,
            frame_duration: lea_types::FrameDuration::Us10000,
            octets_per_frame: 40,
            channel_count_per_bis: 1,
            num_bis: 1,
            data_path_configuration: lea_types::LeAudioDataPathConfiguration {
                data_path_id: DataPathId::Hci,
                vendor_specific_config: vec![],
                logical_coding_format: 0x06,
                codec_id: lea_types::LE_AUDIO_CODEC_ID_TRANSPARENT,
                controller_delay: Duration::from_micros(0),
                codec_configuration: vec![],
            },
        }
    }

    fn make_mock_big_sync() -> MockBigSync {
        let mut mock_big_sync = MockBigSync::default();
        mock_big_sync
            .expect_on_lost()
            .returning(move || Box::pin(async move { future::pending().await }));
        mock_big_sync.expect_clone().returning(make_mock_big_sync);
        mock_big_sync.expect_terminate().returning(|| Box::pin(async move { Ok(()) }));
        mock_big_sync
    }

    async fn expect_sync_status_changed(
        callbacks: &Arc<Mutex<MockLeAudioBroadcastSinkCallbacks>>,
        reason: lea_types::BroadcastSinkStatusChangedReason,
        pa_state: lea_types::PeriodicAdvertisingSyncState,
        big_state: lea_types::BigSyncState,
    ) {
        callbacks
            .lock()
            .await
            .expect_on_sync_status_changed()
            .withf(move |status| {
                status.reason == reason
                    && status.pa_sync_state == pa_state
                    && status.big_sync_state == big_state
            })
            .times(1)
            .returning(|_| ());
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_success_leads_to_pa_sync_established() {
        // Verify that when PA sync is successfully started, the state transitions to Synced
        // and the sync status callback is triggered with PaSyncEstablished.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());

        let mut mock_pa_sync_manager = MockPeriodicAdvertisingSyncManager::default();
        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let (_, receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        mock_pa_sync.expect_subscribe_events().return_once(move || ReceiverStream::new(receiver));

        let mock_pa_sync_arc = Arc::new(mock_pa_sync);
        let mock_pa_sync_clone = mock_pa_sync_arc.clone();

        mock_pa_sync_manager.expect_create_sync().returning(move |_, _| {
            let clone = mock_pa_sync_clone.clone();
            Box::pin(async move { Ok(clone) })
        });

        let pa_sync_manager = Arc::new(mock_pa_sync_manager);

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        // Manually construct the StateMachine so we can intercept msg_receiver.
        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Syncing,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let params = create_test_pa_sync_params();
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_create_pa_sync(TEST_BROADCAST_ID, params, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::PaSyncEstablished,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(pa_event_stream.is_some(), is_true());
        let handle = match &sm.pa_sync_state {
            PaSyncState::Synced(data) => Some(data.pa_sync.handle()),
            _ => None,
        };
        expect_that!(handle, eq(Some(TEST_PA_SYNC_HANDLE)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_when_not_idle_returns_invalid_state() {
        // Verify that starting PA sync when the state machine is not in the Idle state
        // returns an InvalidState error and does not trigger any callbacks.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Syncing(ManagedTask::default());
        let params = create_test_pa_sync_params();
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_create_pa_sync(TEST_BROADCAST_ID, params, resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(err(eq(&BroadcastSinkError::InvalidState))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_failure_leads_to_idle_state() {
        // Verify that if PA sync fails to start, the state machine transitions back to Idle
        // and the sync status callback is triggered with PaSyncFailed.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());

        let mut mock_pa_sync_manager = MockPeriodicAdvertisingSyncManager::default();
        mock_pa_sync_manager.expect_create_sync().returning(move |_, _| {
            Box::pin(async move { Err(PeriodicAdvertisingSyncError::Timeout) })
        });

        let pa_sync_manager = Arc::new(mock_pa_sync_manager);

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Syncing,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let params = create_test_pa_sync_params();
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_create_pa_sync(TEST_BROADCAST_ID, params, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::PaSyncFailed,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn stop_pa_sync_success() {
        // Verify that stopping PA sync when in Synced state transitions the state to Idle.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mock_pa_sync = MockPeriodicAdvertisingSync::default();
        let mock_pa_sync_arc = Arc::new(mock_pa_sync);
        let pa_sync_data = Arc::new(PaSyncData {
            pa_sync: mock_pa_sync_arc,
            broadcast_metadata: Mutex::new(None),
        });
        sm.pa_sync_state = PaSyncState::Synced(pa_sync_data);

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();
        sm.on_terminate_pa_sync(resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(ok(())));
        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn terminate_pa_sync_when_idle_returns_invalid_state() {
        // Verify that trying to stop PA sync when the state machine is in the Idle state
        // returns an InvalidState error.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_terminate_pa_sync(resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(err(eq(&BroadcastSinkError::InvalidState))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn terminate_pa_sync_when_syncing_transitions_to_idle() {
        // Verify that stopping PA sync when the state machine is in the Syncing state
        // successfully transitions the state machine's state back to Idle.
        let mut mock_pa_sync_manager = MockPeriodicAdvertisingSyncManager::default();

        // Return a pending future to simulate an active search.
        mock_pa_sync_manager.expect_create_sync().returning(|_, _| Box::pin(future::pending()));

        let pa_sync_manager = Arc::new(mock_pa_sync_manager);
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        // Manually construct the StateMachine so we can intercept msg_receiver.
        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        // Expect transition status changed to Syncing.
        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Syncing,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let params = create_test_pa_sync_params();
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        // 1. Initiate PA synchronization.
        sm.on_create_pa_sync(TEST_BROADCAST_ID, params, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        // Verify the state is now Syncing.
        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Syncing(_)), is_true());

        // Yield to allow background tokio spawn task to boot up and suspend at .await.
        task::yield_now().await;

        // Expect transition status changed to Idle when we terminate it.
        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let (term_sender, term_receiver) = std_mpsc::channel();

        // 2. Terminate the pending PA synchronization.
        sm.on_terminate_pa_sync(term_sender).await;
        expect_that!(term_receiver.recv(), ok(ok(())));

        // Verify state is Idle.
        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());

        // Verify that no messages (like PaSyncEstablished or PaSyncFailed) was sent to msg_receiver.
        expect_that!(msg_receiver.try_recv(), err(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_established_notification_when_not_syncing_is_ignored() {
        // Verify that receiving a PA sync established notification when the state machine
        // is not in the Syncing state is ignored and does not change the state or trigger
        // callbacks.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;
        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        let data =
            Arc::new(PaSyncData { pa_sync: mock_pa_sync, broadcast_metadata: Mutex::new(None) });

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        let mut stream = None;
        sm.on_pa_sync_established(data, &mut stream).await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_established_notification_when_synced_is_ignored() {
        // Verify that receiving a PA sync established notification when the state machine
        // is already in the Synced state is ignored and does not change the state or trigger
        // callbacks.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(SyncHandle::from_masked(100));
        let mock_pa_sync_arc = Arc::new(mock_pa_sync);
        let existing_data = Arc::new(PaSyncData {
            pa_sync: mock_pa_sync_arc.clone(),
            broadcast_metadata: Mutex::new(None),
        });
        sm.pa_sync_state = PaSyncState::Synced(existing_data);

        let mut new_mock_pa_sync = MockPeriodicAdvertisingSync::default();
        new_mock_pa_sync.expect_handle().return_const(SyncHandle::from_masked(200));
        let new_data = Arc::new(PaSyncData {
            pa_sync: Arc::new(new_mock_pa_sync),
            broadcast_metadata: Mutex::new(None),
        });

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        let mut stream = None;
        sm.on_pa_sync_established(new_data, &mut stream).await;

        let handle = match &sm.pa_sync_state {
            PaSyncState::Synced(data) => Some(data.pa_sync.handle()),
            _ => None,
        };
        expect_that!(handle, eq(Some(SyncHandle::from_masked(100))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_failed_notification_when_not_syncing_is_ignored() {
        // Verify that receiving a PA sync failed notification when the state machine
        // is not in the Syncing state is ignored and does not change the state or trigger
        // callbacks.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_pa_sync_failed().await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_failed_notification_when_synced_is_ignored() {
        // Verify that receiving a PA sync failed notification when the state machine
        // is already in the Synced state is ignored and does not change the state or trigger
        // callbacks.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(SyncHandle::from_masked(100));
        let mock_pa_sync_arc = Arc::new(mock_pa_sync);
        let existing_data = Arc::new(PaSyncData {
            pa_sync: mock_pa_sync_arc,
            broadcast_metadata: Mutex::new(None),
        });
        sm.pa_sync_state = PaSyncState::Synced(existing_data);

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_pa_sync_failed().await;

        let handle = match &sm.pa_sync_state {
            PaSyncState::Synced(data) => Some(data.pa_sync.handle()),
            _ => None,
        };
        expect_that!(handle, eq(Some(SyncHandle::from_masked(100))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_lost_notification_transitions_to_idle() {
        // Verify that receiving a PA sync lost notification when the state machine
        // is in the Synced state transitions the state back to Idle and triggers the
        // appropriate callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: mock_pa_sync,
            broadcast_metadata: Mutex::new(None),
        }));

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::PaSyncLost,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        sm.on_pa_sync_lost().await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_lost_notification_when_not_synced_is_ignored() {
        // Verify that receiving a PA sync lost notification when the state machine
        // is not in the Synced state is ignored.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_pa_sync_lost().await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_sync_lost_notification_when_syncing_is_ignored() {
        // Verify that receiving a PA sync lost notification when the state machine
        // is in the Syncing state is ignored.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Syncing(ManagedTask::default());

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_pa_sync_lost().await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Syncing(_)), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_report_when_not_synced_is_ignored() {
        // Verify that receiving a PA sync report when the state machine is not in the
        // Synced state is ignored and does not trigger the metadata callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_pa_sync_report(&[1, 2, 3]).await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_report_with_new_data_calls_metadata_callback() {
        // Verify that receiving a PA sync report with new valid advertising data when in
        // the Synced state triggers the metadata callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        let info = create_test_pa_sync_info();
        mock_pa_sync.expect_info().return_const(info);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(None),
        }));

        let adv_data = create_valid_adv_data();

        let info_clone = create_test_pa_sync_info();
        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard
                .expect_on_source_metadata_changed()
                .times(1)
                .withf(move |metadata| {
                    metadata.broadcast_id == TEST_BROADCAST_ID
                        && metadata.source_addr == info_clone.advertiser.advertiser_addr
                        && metadata.source_addr_type == info_clone.advertiser.advertiser_addr_type
                        && metadata.advertising_sid == info_clone.advertiser.advertising_sid
                        && metadata.periodic_advertising_interval
                            == info_clone.periodic_advertising_interval
                })
                .returning(|_| ());
        }

        sm.on_pa_sync_report(&adv_data).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn pa_report_with_duplicate_data_skips_metadata_callback() {
        // Verify that receiving a PA sync report with duplicate advertising data when in the
        // Synced state does not trigger the metadata callback a second time.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        let info = create_test_pa_sync_info();
        mock_pa_sync.expect_info().return_const(info);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(None),
        }));

        let adv_data = create_valid_adv_data();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_source_metadata_changed().times(1).returning(|_| ());
        }
        sm.on_pa_sync_report(&adv_data).await;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_source_metadata_changed().times(0);
        }

        sm.on_pa_sync_report(&adv_data).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_info_report_when_not_synced_is_ignored() {
        // Verify that receiving a BIG info report when the state machine is not in the
        // Synced state is ignored and does not trigger the metadata callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_big_info_report(true).await;

        expect_that!(matches!(sm.pa_sync_state, PaSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_info_report_with_new_encryption_state_calls_metadata_callback() {
        // Verify that receiving a BIG info report with a new encryption state when in the
        // Synced state triggers the metadata callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        let broadcast_metadata = create_test_broadcast_metadata_with_valid_base();

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: mock_pa_sync,
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard
                .expect_on_source_metadata_changed()
                .times(1)
                .withf(|metadata| {
                    metadata.broadcast_code == Some(lea_types::BroadcastCode::default())
                })
                .returning(|_| ());
        }

        sm.on_big_info_report(true).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_info_report_with_duplicate_encryption_state_skips_metadata_callback() {
        // Verify that receiving a BIG info report with a duplicate encryption state when in
        // the Synced state does not trigger the metadata callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        let broadcast_metadata = create_test_broadcast_metadata_with_valid_base();

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: mock_pa_sync,
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_source_metadata_changed().times(0);
        }

        sm.on_big_info_report(false).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_info_report_transition_from_encrypted_to_unencrypted_calls_metadata_callback() {
        // Verify that transition from encrypted to unencrypted state triggers the callback
        // and clears broadcast_code in metadata.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        let mut broadcast_metadata = create_test_broadcast_metadata_with_valid_base();
        broadcast_metadata.broadcast_code = Some(lea_types::BroadcastCode::default());

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: mock_pa_sync,
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard
                .expect_on_source_metadata_changed()
                .times(1)
                .withf(|metadata| metadata.broadcast_code.is_none())
                .returning(|_| ());
        }

        sm.on_big_info_report(false).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_info_report_duplicate_encrypted_reports_skip_metadata_callback() {
        // Verify that duplicate encrypted reports do not trigger the callback.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        let mut broadcast_metadata = create_test_broadcast_metadata_with_valid_base();
        broadcast_metadata.broadcast_code = Some(lea_types::BroadcastCode::default());

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: mock_pa_sync,
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_source_metadata_changed().times(0);
        }

        sm.on_big_info_report(true).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_when_big_not_idle_returns_invalid_state() {
        // Verify that trying to join a source when BIG sync is not in the Idle state (e.g.,
        // already Syncing or Synced) returns an InvalidState error.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.big_sync_state = BigSyncState::Syncing(ManagedTask::default(), None, false);
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_join_source(lea_types::BisIndexMask::from_bits(1), None, resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(err(eq(&BroadcastSinkError::InvalidState))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_when_pa_not_synced_returns_invalid_parameter() {
        // Verify that trying to join a source when PA is not synced returns an
        // InvalidParameter error.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.pa_sync_state = PaSyncState::Idle;
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_join_source(lea_types::BisIndexMask::from_bits(1), None, resp_sender).await;

        expect_that!(
            resp_receiver.recv(),
            ok(err(eq(&BroadcastSinkError::InvalidParameter(
                "Invalid BIS indices or configuration".to_string()
            ))))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_when_big_not_synced_returns_invalid_state() {
        // Verify that trying to leave a source when BIG sync is not in the Synced state
        // returns an InvalidState error.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.big_sync_state = BigSyncState::Idle;
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_leave_source(resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(err(eq(&BroadcastSinkError::InvalidState))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_when_big_not_synced_returns_invalid_state() {
        // Verify that trying to update a source when BIG sync is not in the Synced state
        // returns an InvalidState error.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        let mock_pa_sync = Arc::new(MockPeriodicAdvertisingSync::default());
        let broadcast_metadata = create_test_broadcast_metadata_with_valid_base();
        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: mock_pa_sync,
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        sm.big_sync_state = BigSyncState::Idle;
        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_update_source(lea_types::BisIndexMask::from_bits(1), None, resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(err(eq(&BroadcastSinkError::InvalidState))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_complete_when_not_syncing_or_updating_terminates_big() {
        // Verify that receiving a join source complete event when the state machine is
        // not in the Syncing or Updating state terminates the BIG sync.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.big_sync_state = BigSyncState::Idle;

        let mut mock_big_sync = MockBigSync::default();
        mock_big_sync.expect_terminate().returning(|| Box::pin(async move { Ok(()) }));

        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections: HashMap::new(),
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: None,
        };

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_join_source_complete(big_sync_data).await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_failed_when_not_syncing_or_updating_is_ignored() {
        // Verify that receiving a join source failed event when the state machine is not
        // in the Syncing or Updating state is ignored.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.big_sync_state = BigSyncState::Idle;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_join_source_failed().await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_complete_when_not_leaving_is_ignored() {
        // Verify that receiving a leave source complete event when the state machine is
        // not in the Leaving state is ignored.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();
        sm.big_sync_state = BigSyncState::Idle;

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_leave_source_complete().await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_with_invalid_bis_indices_returns_invalid_parameter() {
        // Verify that JoinSource fails with InvalidParameter when requested BIS indices span
        // across subgroups.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices1 = [1];
        let bis_indices2 = [2];
        let base = create_test_base(&[&bis_indices1, &bis_indices2]);

        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));
        sm.big_sync_state = BigSyncState::Idle;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        {
            let mut callbacks_guard = backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        // Act: Select BIS 1 and BIS 2 (bits 1 and 2) -> mask 3
        sm.on_join_source(lea_types::BisIndexMask::from_bits(3), None, resp_sender).await;

        // Assert
        expect_that!(
            resp_receiver.recv(),
            ok(err(matches_pattern!(BroadcastSinkError::InvalidParameter(_))))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_fails_when_big_create_sync_fails() {
        // Verify that JoinSource fails and transitions back to Idle when big_create_sync fails.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let mut mock_iso_manager = MockIsoManager::default();

        mock_iso_manager.expect_big_create_sync().returning(move |_| {
            Box::pin(async move { Err(IsoManagerError::HciError(HciStatus::ConnectionTimeout)) })
        });

        let iso_manager = Arc::new(mock_iso_manager);
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices = [1];
        let base = create_test_base(&[&bis_indices]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Syncing,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_join_source(lea_types::BisIndexMask::from_bits(1), None, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");
        expect_that!(matches!(msg, StateMachineMessage::JoinSourceFailed), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceFailed,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_fails_and_cleans_up_when_setup_iso_data_path_fails() {
        // Verify that JoinSource fails, cleans up established data paths, and transitions back
        // to Idle when setup_iso_data_path fails.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let mut mock_iso_manager = MockIsoManager::default();

        let mut mock_big_sync = make_mock_big_sync();

        // Create 2 mock BIS connections
        let mut mock_bis1 = MockBis::default();
        mock_bis1.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_1);
        // Mock setup to SUCCEED
        mock_bis1.expect_setup_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));
        // Mock remove to be called during cleanup
        mock_bis1.expect_remove_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));

        let mut mock_bis2 = MockBis::default();
        mock_bis2.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_2);
        // Mock setup to FAIL
        mock_bis2
            .expect_setup_iso_data_path()
            .returning(|_| Box::pin(async move { Err(IsoManagerError::ChannelClosed) }));

        mock_big_sync.expect_bis_connections().return_once(move || vec![mock_bis1, mock_bis2]);

        mock_big_sync.expect_get_bis_connection().returning(move |handle| {
            let mut mock_bis = MockBis::default();
            mock_bis.expect_conn_handle().return_const(handle);
            if handle == TEST_BIG_CONN_HANDLE_1 {
                mock_bis
                    .expect_remove_iso_data_path()
                    .returning(|_| Box::pin(async move { Ok(()) }));
                Some(mock_bis)
            } else if handle == TEST_BIG_CONN_HANDLE_2 {
                Some(mock_bis)
            } else {
                None
            }
        });

        mock_iso_manager
            .expect_big_create_sync()
            .return_once(move |_| Box::pin(async move { Ok(mock_big_sync) }));

        let iso_manager = Arc::new(mock_iso_manager);
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices = [1, 2];
        let base = create_test_base(&[&bis_indices]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Syncing,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_join_source(lea_types::BisIndexMask::from_bits(3), None, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");
        expect_that!(matches!(msg, StateMachineMessage::JoinSourceFailed), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceFailed,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_fails_and_cleans_up_when_big_lost_during_data_path_setup() {
        // Verify that JoinSource fails, cleans up established data paths, and transitions back
        // to Idle when BIG sync is lost during data path setup.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let mut mock_iso_manager = MockIsoManager::default();

        let (lost_sender, lost_receiver) = oneshot::channel();

        let mut mock_big_sync = MockBigSync::default();

        let mut mock_bis1 = MockBis::default();
        mock_bis1.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_1);
        // Mock setup to SUCCEED
        mock_bis1.expect_setup_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));
        // Mock remove to be called during cleanup
        mock_bis1.expect_remove_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));

        let mut mock_bis2 = MockBis::default();
        mock_bis2.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_2);
        // Mock setup to NEVER complete (or wait forever), but signal when it starts
        let (setup_started_sender, setup_started_receiver) = oneshot::channel();
        mock_bis2.expect_setup_iso_data_path().return_once(move |_| {
            Box::pin(async move {
                let _ = setup_started_sender.send(());
                future::pending().await
            })
        });

        mock_big_sync.expect_bis_connections().return_once(move || vec![mock_bis1, mock_bis2]);

        mock_big_sync.expect_get_bis_connection().returning(move |handle| {
            let mut mock_bis = MockBis::default();
            mock_bis.expect_conn_handle().return_const(handle);
            if handle == TEST_BIG_CONN_HANDLE_1 {
                mock_bis
                    .expect_remove_iso_data_path()
                    .returning(|_| Box::pin(async move { Ok(()) }));
                Some(mock_bis)
            } else {
                Some(mock_bis)
            }
        });

        mock_big_sync.expect_terminate().returning(|| Box::pin(async move { Ok(()) }));

        // We need to move lost_receiver into on_lost.
        let mut lost_receiver_opt = Some(lost_receiver);
        mock_big_sync.expect_on_lost().return_once(move || {
            Box::pin(async move {
                lost_receiver_opt.take().unwrap().await.unwrap();

                HciStatus::ConnectionTimeout
            })
        });

        mock_iso_manager
            .expect_big_create_sync()
            .return_once(move |_| Box::pin(async move { Ok(mock_big_sync) }));

        let iso_manager = Arc::new(mock_iso_manager);
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices = [1, 2];
        let base = create_test_base(&[&bis_indices]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Syncing,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_join_source(lea_types::BisIndexMask::from_bits(3), None, resp_sender).await;

        expect_that!(resp_receiver.recv(), ok(ok(())));

        // Wait for BIS 2 setup to start before triggering BIG loss
        setup_started_receiver.await.expect("Failed to receive setup started signal");
        lost_sender.send(()).expect("Failed to send lost signal");

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message after lost")
            .expect("Channel closed without message");
        expect_that!(matches!(msg, StateMachineMessage::JoinSourceFailed), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceFailed,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_success_transitions_to_big_synced() {
        // Verify that JoinSource success transitions to BIG Synced state and emits
        // StreamingStarted event.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let mut mock_iso_manager = MockIsoManager::default();

        let mut mock_big_sync = MockBigSync::default();

        let mut mock_bis1 = MockBis::default();
        mock_bis1.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_1);
        // Mock setup to SUCCEED
        mock_bis1.expect_setup_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));

        mock_big_sync.expect_bis_connections().return_once(move || vec![mock_bis1]);

        mock_big_sync.expect_get_bis_connection().returning(move |handle| {
            let mut mock_bis = MockBis::default();
            mock_bis.expect_conn_handle().return_const(handle);
            mock_bis.expect_remove_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));
            Some(mock_bis)
        });

        mock_big_sync.expect_clone().returning(make_mock_big_sync);

        mock_big_sync
            .expect_on_lost()
            .returning(move || Box::pin(async move { future::pending().await }));

        mock_iso_manager
            .expect_big_create_sync()
            .return_once(move |_| Box::pin(async move { Ok(mock_big_sync) }));

        let iso_manager = Arc::new(mock_iso_manager);
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, mut event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices = [1];
        let base = create_test_base(&[&bis_indices]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Syncing,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_join_source(lea_types::BisIndexMask::from_bits(1), None, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");
        expect_that!(matches!(msg, StateMachineMessage::JoinSourceComplete(_)), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Synced,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Synced(_, _)), is_true());

        let event = time::timeout(Duration::from_secs(1), event_receiver.recv())
            .await
            .expect("Timeout waiting for event")
            .expect("Channel closed without event");
        expect_that!(matches!(event, StateMachineEvent::StreamingStarted { .. }), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_success_transitions_to_idle() {
        // Verify that LeaveSource success transitions to Idle state and emits StreamingStopped
        // event.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, mut event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mock_big_sync = make_mock_big_sync();

        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections: HashMap::new(),
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: None,
        };

        let monitor = ManagedTask::default();
        sm.big_sync_state = BigSyncState::Synced(big_sync_data, monitor);

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Leaving,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_leave_source(resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = msg_receiver.recv().await.unwrap();
        expect_that!(matches!(msg, StateMachineMessage::LeaveSourceComplete), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());

        let event = event_receiver.recv().await.unwrap();
        expect_that!(matches!(event, StateMachineEvent::StreamingStopped { .. }), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_while_syncing_then_join_complete_transitions_to_idle() {
        // Verify that LeaveSource requested while Syncing marks pending leave, and upon
        // JoinSourceComplete terminates immediately without emitting StreamingStarted,
        // then transitions directly to Idle upon LeaveSourceComplete.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, mut event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Syncing(ManagedTask::default(), None, false),
        };

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        // 1. Call LeaveSource while Syncing
        sm.on_leave_source(resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));
        expect_that!(matches!(sm.big_sync_state, BigSyncState::Syncing(_, _, true)), is_true());

        // 2. JoinSourceComplete arrives
        let mock_big_sync = make_mock_big_sync();
        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections: HashMap::new(),
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: None,
        };

        let msg = StateMachineMessage::JoinSourceComplete(Box::new(big_sync_data));
        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Syncing(_, _, true)), is_true());
        // Verify NO StreamingStarted event was emitted
        expect_that!(event_receiver.try_recv(), err(anything()));

        // 3. LeaveSourceComplete arrives
        let msg = msg_receiver.recv().await.unwrap();
        expect_that!(matches!(msg, StateMachineMessage::LeaveSourceComplete), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        sm.handle_message(msg, &mut pa_event_stream).await;
        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_while_syncing_then_join_failed_transitions_to_idle() {
        // Verify that LeaveSource requested while Syncing marks pending leave, and upon
        // JoinSourceFailed transitions to Idle with LeaveSourceComplete reason.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, _msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Syncing(ManagedTask::default(), None, false),
        };

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        // 1. Call LeaveSource while Syncing
        sm.on_leave_source(resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));
        expect_that!(matches!(sm.big_sync_state, BigSyncState::Syncing(_, _, true)), is_true());

        // 2. JoinSourceFailed arrives
        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let msg = StateMachineMessage::JoinSourceFailed;
        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_while_updating_then_join_complete_transitions_to_idle() {
        // Verify that LeaveSource requested while Updating marks pending leave, and upon
        // JoinSourceComplete terminates immediately without emitting StreamingStarted,
        // then transitions directly to Idle upon LeaveSourceComplete.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, mut event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Updating(ManagedTask::default(), None, false),
        };

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        // 1. Call LeaveSource while Updating
        sm.on_leave_source(resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));
        expect_that!(matches!(sm.big_sync_state, BigSyncState::Updating(_, _, true)), is_true());

        // 2. JoinSourceComplete arrives
        let mock_big_sync = make_mock_big_sync();
        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections: HashMap::new(),
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: None,
        };

        let msg = StateMachineMessage::JoinSourceComplete(Box::new(big_sync_data));
        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Syncing(_, _, true)), is_true());
        // Verify NO StreamingStarted event was emitted
        expect_that!(event_receiver.try_recv(), err(anything()));

        // 3. LeaveSourceComplete arrives
        let msg = msg_receiver.recv().await.unwrap();
        expect_that!(matches!(msg, StateMachineMessage::LeaveSourceComplete), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        sm.handle_message(msg, &mut pa_event_stream).await;
        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_while_updating_then_join_failed_transitions_to_idle() {
        // Verify that LeaveSource requested while Updating marks pending leave, and upon
        // JoinSourceFailed transitions to Idle with LeaveSourceComplete reason.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, _msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Updating(ManagedTask::default(), None, false),
        };

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        // 1. Call LeaveSource while Updating
        sm.on_leave_source(resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));
        expect_that!(matches!(sm.big_sync_state, BigSyncState::Updating(_, _, true)), is_true());

        // 2. JoinSourceFailed arrives
        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LeaveSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let msg = StateMachineMessage::JoinSourceFailed;
        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_success_transitions_to_updating_then_synced() {
        // Verify that UpdateSource success transitions to BIG Synced state, emitting both
        // StreamingStopped and StreamingStarted events.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let mut mock_iso_manager = MockIsoManager::default();

        let mut mock_big_sync = MockBigSync::default();

        let mut mock_bis_old = MockBis::default();
        mock_bis_old.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_1);

        mock_big_sync.expect_bis_connections().return_once(move || vec![mock_bis_old]);

        mock_big_sync.expect_clone().returning(move || {
            let mut clone = MockBigSync::default();
            clone.expect_terminate().returning(|| Box::pin(async move { Ok(()) }));
            clone.expect_get_bis_connection().returning(move |handle| {
                let mut mock_bis = MockBis::default();
                mock_bis.expect_conn_handle().return_const(handle);
                mock_bis
                    .expect_remove_iso_data_path()
                    .returning(|_| Box::pin(async move { Ok(()) }));
                Some(mock_bis)
            });
            clone
        });

        mock_big_sync
            .expect_on_lost()
            .returning(move || Box::pin(async move { future::pending().await }));

        // Mock big_create_sync for the NEW BIG (Subgroup 2 / BIS 2)
        let mut mock_big_sync_new = MockBigSync::default();

        let mut mock_bis_new = MockBis::default();
        mock_bis_new.expect_conn_handle().return_const(TEST_BIG_CONN_HANDLE_2);
        mock_bis_new.expect_setup_iso_data_path().returning(|_| Box::pin(async move { Ok(()) }));

        mock_big_sync_new.expect_bis_connections().return_once(move || vec![mock_bis_new]);

        mock_big_sync_new.expect_clone().returning(make_mock_big_sync);

        mock_big_sync_new
            .expect_on_lost()
            .returning(move || Box::pin(async move { future::pending().await }));

        mock_iso_manager
            .expect_big_create_sync()
            .return_once(move |_| Box::pin(async move { Ok(mock_big_sync_new) }));

        let iso_manager = Arc::new(mock_iso_manager);
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, mut event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        // Setup two subgroups: Subgroup 1 has BIS 1, Subgroup 2 has BIS 2
        let base = create_test_base(&[&[1], &[2]]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        // Initial state is Synced to Subgroup 1 (BIS 1, TEST_BIG_CONN_HANDLE_1)
        let mut bis_connections = HashMap::new();
        bis_connections.insert(
            TEST_BIG_CONN_HANDLE_1,
            BisConnection { bis_index: 1, audio_location: None, is_established: true },
        );

        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections,
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: Some(0),
        };
        let monitor = ManagedTask::default();
        sm.big_sync_state = BigSyncState::Synced(big_sync_data, monitor);

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Updating,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        // Update source to sync to Subgroup 2 (BIS index 2)
        sm.on_update_source(lea_types::BisIndexMask::from_bits(2), None, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");

        // Extract the joined BigSyncData from JoinSourceComplete and verify it has the correct
        // new handles.
        if let StateMachineMessage::JoinSourceComplete(ref new_data) = msg {
            expect_that!(new_data.bis_connections.len(), eq(1));
            let bis_connection =
                new_data.bis_connections.get(&TEST_BIG_CONN_HANDLE_2).expect("Missing handle");
            expect_that!(bis_connection.bis_index, eq(2));
            expect_that!(bis_connection.is_established, is_true());
        } else {
            panic!("Expected StateMachineMessage::JoinSourceComplete, got {:?}", msg);
        }

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceComplete,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Synced,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Synced(_, _)), is_true());

        let event1 = time::timeout(Duration::from_secs(1), event_receiver.recv())
            .await
            .expect("Timeout waiting for event1")
            .expect("Channel closed without event1");
        expect_that!(matches!(event1, StateMachineEvent::StreamingStopped { .. }), is_true());

        let event2 = time::timeout(Duration::from_secs(1), event_receiver.recv())
            .await
            .expect("Timeout waiting for event2")
            .expect("Channel closed without event2");
        expect_that!(matches!(event2, StateMachineEvent::StreamingStarted { .. }), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_fails_when_big_create_sync_fails() {
        // Verify that if UpdateSource fails to establish a new BIG sync, it transitions
        // the BIG sync state back to Idle and triggers the appropriate callbacks.
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let mut mock_iso_manager = MockIsoManager::default();

        mock_iso_manager.expect_big_create_sync().returning(move |_| {
            Box::pin(async move { Err(IsoManagerError::HciError(HciStatus::ConnectionTimeout)) })
        });

        let iso_manager = Arc::new(mock_iso_manager);
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let (context, mut msg_receiver, _event_sender, _event_receiver, backend) =
            setup_test_components(iso_manager, pa_sync_manager, callbacks);

        let (_, dummy_receiver) = mpsc::channel(SINGLE_MESSAGE_BUFFER_SIZE);
        let mut sm = StateMachine {
            context: context.clone(),
            message_receiver: dummy_receiver,
            config_provider: BroadcastConfigurationProvider::new(),
            pa_sync_state: PaSyncState::Idle,
            big_sync_state: BigSyncState::Idle,
        };

        let mock_big_sync = make_mock_big_sync();

        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections: HashMap::new(),
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: None,
        };

        let monitor = ManagedTask::default();
        sm.big_sync_state = BigSyncState::Synced(big_sync_data, monitor);

        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices = [1];
        let base = create_test_base(&[&bis_indices]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Updating,
        )
        .await;

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        sm.on_update_source(lea_types::BisIndexMask::from_bits(1), None, resp_sender).await;
        expect_that!(resp_receiver.recv(), ok(ok(())));

        let msg = time::timeout(Duration::from_secs(1), msg_receiver.recv())
            .await
            .expect("Timeout waiting for message")
            .expect("Channel closed without message");
        expect_that!(matches!(msg, StateMachineMessage::JoinSourceFailed), is_true());

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::JoinSourceFailed,
            lea_types::PeriodicAdvertisingSyncState::Synced,
            lea_types::BigSyncState::Idle,
        )
        .await;

        let mut pa_event_stream = None;
        sm.handle_message(msg, &mut pa_event_stream).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_sync_lost_when_not_synced_is_ignored() {
        // Verify that receiving a BIG sync lost event when BIG is not synced is ignored.
        let (mut sm, _msg_sender, _event_sender, _event_receiver, backend) =
            setup_test_state_machine();

        {
            let mut callbacks_guard: MutexGuard<'_, MockLeAudioBroadcastSinkCallbacks> =
                backend.callbacks.lock().await;
            callbacks_guard.expect_on_sync_status_changed().times(0);
        }

        sm.on_big_sync_lost(HciStatus::ConnectionTimeout).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn big_sync_lost_transitions_to_idle() {
        // Verify that BigSyncLost event transitions to Idle state and emits StreamingStopped
        // event.
        let (mut sm, _msg_sender, _event_sender, mut event_receiver, backend) =
            setup_test_state_machine();

        let mock_big_sync = MockBigSync::default();

        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections: HashMap::new(),
            config: create_dummy_config(),
            broadcast_code: None,
            subgroup_index: None,
        };
        let monitor = ManagedTask::default();
        sm.big_sync_state = BigSyncState::Synced(big_sync_data, monitor);

        expect_sync_status_changed(
            &backend.callbacks,
            lea_types::BroadcastSinkStatusChangedReason::BigSyncLost,
            lea_types::PeriodicAdvertisingSyncState::Idle,
            lea_types::BigSyncState::Idle,
        )
        .await;

        sm.on_big_sync_lost(HciStatus::ConnectionTimeout).await;

        expect_that!(matches!(sm.big_sync_state, BigSyncState::Idle), is_true());

        let event = event_receiver.recv().await.unwrap();
        expect_that!(matches!(event, StateMachineEvent::StreamingStopped { .. }), is_true());
    }

    async fn assert_update_source_skip_behavior(
        initial_code: Option<lea_types::BroadcastCode>,
        initial_sampling_frequency: lea_types::SamplingFrequency,
        target_bis_bits: u32,
        target_code: Option<lea_types::BroadcastCode>,
        should_skip: bool,
    ) {
        let (mut sm, _msg_sender, _event_sender, mut event_receiver, backend) =
            setup_test_state_machine();

        let mut mock_big_sync = MockBigSync::default();
        if !should_skip {
            mock_big_sync.expect_terminate().returning(|| Box::pin(async move { Ok(()) }));
        }
        mock_big_sync
            .expect_on_lost()
            .returning(move || Box::pin(async move { future::pending().await }));
        mock_big_sync.expect_clone().returning(make_mock_big_sync);

        // Prepare Mock PA and metadata
        let mut mock_pa_sync = MockPeriodicAdvertisingSync::default();
        mock_pa_sync.expect_handle().return_const(TEST_PA_SYNC_HANDLE);

        let bis_indices = [1];
        let base = create_test_base(&[&bis_indices]);
        let broadcast_metadata = create_test_broadcast_metadata(base);

        sm.pa_sync_state = PaSyncState::Synced(Arc::new(PaSyncData {
            pa_sync: Arc::new(mock_pa_sync),
            broadcast_metadata: Mutex::new(Some(broadcast_metadata)),
        }));

        let mut bis_connections = HashMap::new();
        bis_connections.insert(
            TEST_BIG_CONN_HANDLE_1,
            BisConnection { bis_index: 1, audio_location: None, is_established: true },
        );

        let (_, mut initial_config) =
            sm.get_pa_sync_data_and_config(lea_types::BisIndexMask::from_bits(1)).await.unwrap();
        initial_config.sampling_frequency = initial_sampling_frequency;

        let big_sync_data = BigSyncData {
            big_sync: mock_big_sync,
            bis_connections,
            config: initial_config,
            broadcast_code: initial_code,
            subgroup_index: Some(0),
        };
        let monitor = ManagedTask::default();
        sm.big_sync_state = BigSyncState::Synced(big_sync_data, monitor);

        let (resp_sender, resp_receiver) = std_mpsc::channel();

        if !should_skip {
            expect_sync_status_changed(
                &backend.callbacks,
                lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
                lea_types::PeriodicAdvertisingSyncState::Synced,
                lea_types::BigSyncState::Updating,
            )
            .await;
        }

        sm.on_update_source(
            lea_types::BisIndexMask::from_bits(target_bis_bits),
            target_code,
            resp_sender,
        )
        .await;

        expect_that!(resp_receiver.recv(), ok(ok(())));

        if should_skip {
            expect_that!(matches!(sm.big_sync_state, BigSyncState::Synced(_, _)), is_true());
            expect_that!(event_receiver.try_recv(), err(eq(&TryRecvError::Empty)));
        } else {
            let event = event_receiver.recv().await.unwrap();
            expect_that!(matches!(event, StateMachineEvent::StreamingStopped { .. }), is_true());
        }
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_skipped_when_target_state_is_identical() {
        // Verify that UpdateSource is skipped when target BIS indices, passcode,
        // and configuration are identical to the current active ones.
        let initial_code = None;
        let initial_sampling_frequency = lea_types::SamplingFrequency::Hz16000;
        let target_bis_bits = 1;
        let target_code = None;
        let should_skip = true;

        assert_update_source_skip_behavior(
            initial_code,
            initial_sampling_frequency,
            target_bis_bits,
            target_code,
            should_skip,
        )
        .await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_not_skipped_when_broadcast_code_changes() {
        // Verify that UpdateSource is NOT skipped when target BIS indices and configuration
        // are identical but the broadcast code changes (re-keying).
        let initial_code = Some(lea_types::BroadcastCode::from([1; 16]));
        let initial_sampling_frequency = lea_types::SamplingFrequency::Hz16000;
        let target_bis_bits = 1;
        let target_code = Some(lea_types::BroadcastCode::from([2; 16]));
        let should_skip = false;

        assert_update_source_skip_behavior(
            initial_code,
            initial_sampling_frequency,
            target_bis_bits,
            target_code,
            should_skip,
        )
        .await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_not_skipped_when_config_changes() {
        // Verify that UpdateSource is NOT skipped when target BIS indices and passcode
        // are identical but the physical stream configuration has changed.
        let initial_code = None;
        let initial_sampling_frequency = lea_types::SamplingFrequency::Hz32000;
        let target_bis_bits = 1;
        let target_code = None;
        let should_skip = false;

        assert_update_source_skip_behavior(
            initial_code,
            initial_sampling_frequency,
            target_bis_bits,
            target_code,
            should_skip,
        )
        .await;
    }
}
