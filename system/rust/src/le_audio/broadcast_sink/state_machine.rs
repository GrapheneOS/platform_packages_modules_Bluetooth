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

use futures::StreamExt;
use log::{error, info, warn};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, future};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::{select, spawn};

use super::BackendContext;
use crate::Address;
use crate::le_audio::broadcast_sink::traits::{
    BroadcastSinkBackend, Error as BroadcastSinkError, LeAudioBroadcastSinkCallbacks,
    Result as BroadcastSinkResult,
};
use crate::le_audio::iso_manager::traits::IsoConnectionHandle;
use crate::le_audio::periodic_advertising_sync::traits::{
    AdvertisingSid, PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSyncEvent,
    PeriodicAdvertisingSyncManager, SyncHandle,
};
use crate::le_audio::types as lea_types;
use crate::pdl::hci::AddressType;

// Messages that can be sent to the state machine.
#[derive(Debug)]
pub enum StateMachineMessage {
    StartPaSync {
        params: PeriodicAdvertisingCreateSyncParameters,
        responder: std::sync::mpsc::Sender<BroadcastSinkResult<()>>,
    },
    StopPaSync {
        responder: std::sync::mpsc::Sender<BroadcastSinkResult<()>>,
    },
    PaSyncEstablished(Arc<PaSyncData>),
    PaSyncFailed,
    Error(String),
}

// Helper to manage the lifecycle of a single asynchronous task.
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

// Context for a synced Periodic Advertisement.
#[derive(Debug, Clone)]
pub struct PaSyncData {
    pub sync_handle: SyncHandle,
    pub advertiser_addr: Address,
    pub advertiser_addr_type: AddressType,
    pub advertising_sid: AdvertisingSid,
    pub broadcast_metadata: Option<lea_types::BroadcastMetadata>,
}

// Internal representation of PA synchronization state.
#[derive(Debug)]
enum PaSyncState {
    Idle,
    Syncing(ManagedTask),
    Synced(Arc<PaSyncData>),
}

impl From<&PaSyncState> for lea_types::PeriodicAdvertisingSyncState {
    fn from(state: &PaSyncState) -> Self {
        match state {
            PaSyncState::Idle => Self::Idle,
            PaSyncState::Syncing(_) => Self::Syncing,
            PaSyncState::Synced(_) => Self::Synced,
        }
    }
}

// Context for shared resources used by the state machine.
struct StateMachineContext<Backend: BroadcastSinkBackend> {
    broadcast_id: lea_types::BroadcastId,
    backend: Arc<BackendContext<Backend>>,
    message_sender: mpsc::Sender<StateMachineMessage>,
}

// State machine for a single broadcast sink.
pub struct StateMachine<Backend: BroadcastSinkBackend> {
    context: Arc<StateMachineContext<Backend>>,
    message_receiver: mpsc::Receiver<StateMachineMessage>,

    pa_sync_state: PaSyncState,
}

impl<Backend: BroadcastSinkBackend> fmt::Display for StateMachine<Backend> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[Broadcast ID: {}, PA: {}]",
            u32::from(self.context.broadcast_id),
            lea_types::PeriodicAdvertisingSyncState::from(&self.pa_sync_state),
        )
    }
}

impl<Backend: BroadcastSinkBackend> StateMachine<Backend> {
    pub async fn run(
        message_sender: mpsc::Sender<StateMachineMessage>,
        message_receiver: mpsc::Receiver<StateMachineMessage>,
        backend: Arc<BackendContext<Backend>>,
        broadcast_id: lea_types::BroadcastId,
    ) {
        let context = Arc::new(StateMachineContext { broadcast_id, backend, message_sender });

        let mut state_machine =
            Self { context, message_receiver, pa_sync_state: PaSyncState::Idle };
        state_machine.loop_main().await;
    }

    async fn loop_main(&mut self) {
        let mut pa_sync_event_stream: Option<
            Pin<Box<<Backend::PaSyncManager as PeriodicAdvertisingSyncManager>::EventStream>>,
        > = None;

        loop {
            select! {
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
        message: StateMachineMessage,
        pa_sync_event_stream: &mut Option<
            Pin<Box<<Backend::PaSyncManager as PeriodicAdvertisingSyncManager>::EventStream>>,
        >,
    ) -> bool {
        match message {
            // --- PA related ---
            StateMachineMessage::StartPaSync { params, responder } => {
                self.on_start_pa_sync(params, responder).await
            }
            StateMachineMessage::StopPaSync { responder } => {
                *pa_sync_event_stream = None;
                self.on_stop_pa_sync(responder).await;
            }
            StateMachineMessage::PaSyncEstablished(data) => {
                self.on_pa_sync_established(data, pa_sync_event_stream).await;
            }
            StateMachineMessage::PaSyncFailed => self.on_pa_sync_failed().await,

            StateMachineMessage::Error(error) => error!("{self}: Error: {error}"),
        }
        true
    }

    async fn handle_pa_sync_event(
        &mut self,
        event: PeriodicAdvertisingSyncEvent,
        pa_sync_event_stream: &mut Option<
            Pin<Box<<Backend::PaSyncManager as PeriodicAdvertisingSyncManager>::EventStream>>,
        >,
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

    fn get_synced_metadata(&self) -> Option<&lea_types::BroadcastMetadata> {
        match &self.pa_sync_state {
            PaSyncState::Synced(pa_sync_data) => pa_sync_data.broadcast_metadata.as_ref(),
            _ => None,
        }
    }

    async fn notify_sync_status_changed(
        &self,
        reason: lea_types::BroadcastSinkStatusChangedReason,
        conn_handle_to_bis_index: Option<&HashMap<IsoConnectionHandle, u8>>,
    ) {
        let (num_bis, bis_sync_state) = self
            .get_synced_metadata()
            .map(|metadata| {
                metadata.base.subgroups.iter().flat_map(|subgroup| &subgroup.bis_configs).fold(
                    (0, lea_types::BisIndexMask::from_bits(0)),
                    |(max_idx, mut mask), bis| {
                        let is_synced = conn_handle_to_bis_index
                            .is_some_and(|map| map.values().any(|&v| v == bis.bis_index));
                        if is_synced {
                            mask = mask.with_index(bis.bis_index);
                        }
                        (max_idx.max(bis.bis_index), mask)
                    },
                )
            })
            .unwrap_or_default();

        let status = lea_types::BroadcastSinkStatus {
            broadcast_id: self.context.broadcast_id,
            reason,
            pa_sync_state: lea_types::PeriodicAdvertisingSyncState::from(&self.pa_sync_state),
            big_sync_state: lea_types::BigSyncState::Idle,
            bis_sync_state,
            num_bis,
        };

        info!("{self}: notify_status_changed: {status}");
        self.context.backend.callbacks.lock().await.on_sync_status_changed(&status);
    }

    async fn transition_pa(
        &mut self,
        new_state: PaSyncState,
        reason: lea_types::BroadcastSinkStatusChangedReason,
    ) {
        self.pa_sync_state = new_state;
        self.notify_sync_status_changed(reason, None).await;
    }

    // --- Message Handler Funcions ---

    async fn on_start_pa_sync(
        &mut self,
        params: PeriodicAdvertisingCreateSyncParameters,
        responder: std::sync::mpsc::Sender<BroadcastSinkResult<()>>,
    ) {
        if !matches!(self.pa_sync_state, PaSyncState::Idle) {
            warn!(
                "{self}: StartPaSync ignored, state mismatch (current PA state: {:?})",
                self.pa_sync_state
            );
            let _ = responder.send(Err(BroadcastSinkError::InvalidState));
            return;
        }

        let context = self.context.clone();
        let state_name = format!("{self}");
        let mut task = ManagedTask::default();
        task.set(
            spawn(async move {
                Self::task_start_pa_sync(context, params, &state_name).await;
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

    async fn on_stop_pa_sync(
        &mut self,
        responder: std::sync::mpsc::Sender<BroadcastSinkResult<()>>,
    ) {
        if matches!(self.pa_sync_state, PaSyncState::Idle) {
            let _ = responder.send(Err(BroadcastSinkError::InvalidState));
            return;
        }

        if let PaSyncState::Synced(pa_sync_data) = &self.pa_sync_state {
            let sync_handle = pa_sync_data.sync_handle;
            let context = self.context.clone();
            spawn(async move {
                let _ = context.backend.pa_sync_manager.stop_sync(sync_handle).await;
            });
        }
        self.transition_pa(
            PaSyncState::Idle,
            lea_types::BroadcastSinkStatusChangedReason::LocalAppRequest,
        )
        .await;

        let _ = responder.send(Ok(()));
    }

    async fn on_pa_sync_established(
        &mut self,
        pa_sync_data: Arc<PaSyncData>,
        pa_sync_event_stream: &mut Option<
            Pin<Box<<Backend::PaSyncManager as PeriodicAdvertisingSyncManager>::EventStream>>,
        >,
    ) {
        if !matches!(self.pa_sync_state, PaSyncState::Syncing(_)) {
            warn!(
                "{self}: PaSyncEstablished received in unexpected state, stopping sync.
                (current PA state: {:?})",
                self.pa_sync_state
            );
            let sync_handle = pa_sync_data.sync_handle;
            let context = self.context.clone();
            spawn(async move {
                let _ = context.backend.pa_sync_manager.stop_sync(sync_handle).await;
            });
            return;
        }

        // Automatically subscribe to handle-specific events once established.
        *pa_sync_event_stream = Some(Box::pin(
            self.context.backend.pa_sync_manager.subscribe_events(pa_sync_data.sync_handle),
        ));

        self.transition_pa(
            PaSyncState::Synced(pa_sync_data),
            lea_types::BroadcastSinkStatusChangedReason::PaSyncEstablished,
        )
        .await;
    }

    async fn on_pa_sync_failed(&mut self) {
        if !matches!(self.pa_sync_state, PaSyncState::Syncing(_)) {
            warn!(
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
            warn!(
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
        let PaSyncState::Synced(pa_sync_data) = &mut self.pa_sync_state else {
            return;
        };

        let Ok(Some(base)) =
            lea_types::BroadcastAudioSourceEndpoint::decode_from_advertising_data(data)
        else {
            return;
        };

        let pa_sync_data_mut: &mut PaSyncData = Arc::make_mut(pa_sync_data);

        let mut changed = false;
        let broadcast_metadata = pa_sync_data_mut.broadcast_metadata.get_or_insert_with(|| {
            changed = true;
            lea_types::BroadcastMetadata {
                broadcast_id: self.context.broadcast_id,
                source_addr_type: pa_sync_data_mut.advertiser_addr_type,
                source_addr: pa_sync_data_mut.advertiser_addr,
                advertising_sid: pa_sync_data_mut.advertising_sid,
                broadcast_code: None,
                periodic_advertising_interval: Duration::from_millis(0),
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
            info!("{state_name}: on_source_metadata_changed: {broadcast_metadata}");
            self.context
                .backend
                .callbacks
                .lock()
                .await
                .on_source_metadata_changed(broadcast_metadata);
        }
    }

    async fn on_big_info_report(&mut self, encrypted: bool) {
        let PaSyncState::Synced(pa_sync_data) = &mut self.pa_sync_state else {
            return;
        };

        let pa_sync_data_mut = Arc::make_mut(pa_sync_data);

        let changed =
            pa_sync_data_mut.broadcast_metadata.as_mut().is_some_and(|broadcast_metadata| {
                if broadcast_metadata.broadcast_code.is_some() != encrypted {
                    broadcast_metadata.broadcast_code =
                        if encrypted { Some(lea_types::BroadcastCode::default()) } else { None };
                    true
                } else {
                    false
                }
            });

        if changed && let Some(metadata) = &pa_sync_data_mut.broadcast_metadata {
            self.context.backend.callbacks.lock().await.on_source_metadata_changed(metadata);
        }
    }

    // --- Task Helper Functions ---

    async fn task_start_pa_sync(
        context: Arc<StateMachineContext<Backend>>,
        params: PeriodicAdvertisingCreateSyncParameters,
        state_name: &str,
    ) {
        match context.backend.pa_sync_manager.start_sync(params).await {
            Ok(res) => {
                let pa_sync_data = Arc::new(PaSyncData {
                    sync_handle: res.sync_handle,
                    advertiser_addr: res.advertiser_addr,
                    advertiser_addr_type: res.advertiser_addr_type,
                    advertising_sid: res.advertising_sid,
                    broadcast_metadata: None,
                });
                let _ = context
                    .message_sender
                    .send(StateMachineMessage::PaSyncEstablished(pa_sync_data))
                    .await;
            }
            Err(error) => {
                error!("{state_name}: Start PA Sync failed: {error:?}");
                let _ = context.message_sender.send(StateMachineMessage::PaSyncFailed).await;
            }
        }
    }
}
