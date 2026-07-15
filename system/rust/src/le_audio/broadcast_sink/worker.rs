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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, mpsc as std_mpsc};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use super::BackendContext;
use crate::le_audio::audio_hal_client::sink::SinkAudioHalClientImpl;
use crate::le_audio::broadcast_sink::state_machine::{
    StateMachine, StateMachineEvent, StateMachineMessage,
};
use crate::le_audio::broadcast_sink::traits::{BroadcastSinkBackend, Error, Result};
use crate::le_audio::codec::stream_handler::{
    DataPathControl, DynamicStreamPayload, StreamHandler, run_data_path_task,
};
use crate::le_audio::iso_manager::traits::{BigSync, IsoDataStream, IsoManager};
use crate::le_audio::periodic_advertising_sync::traits::PeriodicAdvertisingCreateSyncParameters;
use crate::le_audio::types as lea_types;

const MPSC_CHANNEL_BUFFER_SIZE: usize = 10;

#[derive(Debug)]
pub enum WorkerMessage {
    CreatePaSync {
        broadcast_id: lea_types::BroadcastId,
        params: PeriodicAdvertisingCreateSyncParameters,
        responder: std_mpsc::Sender<Result<()>>,
    },
    TerminatePaSync {
        broadcast_id: lea_types::BroadcastId,
        responder: std_mpsc::Sender<Result<()>>,
    },
    JoinSource {
        broadcast_id: lea_types::BroadcastId,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std_mpsc::Sender<Result<()>>,
    },
    LeaveSource {
        broadcast_id: lea_types::BroadcastId,
        responder: std_mpsc::Sender<Result<()>>,
    },
    UpdateSource {
        broadcast_id: lea_types::BroadcastId,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std_mpsc::Sender<Result<()>>,
    },
    Cleanup,
}

/// Registry of active state machines.
struct SourceRegistry<Backend: BroadcastSinkBackend + fmt::Debug> {
    state_machines: HashMap<lea_types::BroadcastId, mpsc::Sender<StateMachineMessage<Backend>>>,
}

#[derive(Debug)]
struct AbortOnDropHandle {
    task: Option<JoinHandle<()>>,
}

impl AbortOnDropHandle {
    fn new(task: JoinHandle<()>) -> Self {
        Self { task: Some(task) }
    }

    fn into_inner(mut self) -> JoinHandle<()> {
        self.task.take().unwrap()
    }
}

impl Drop for AbortOnDropHandle {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Registry of active audio data paths.
#[derive(Debug)]
struct StreamRegistry<T> {
    task: Option<AbortOnDropHandle>,
    control: Option<mpsc::Sender<DataPathControl>>,
    new_streams: Option<mpsc::Sender<DynamicStreamPayload<T>>>,
}

impl<T> StreamRegistry<T> {
    async fn shutdown(&mut self) {
        if let Some(control_sender) = self.control.take() {
            let _ = control_sender.send(DataPathControl::Stop).await;
        }
        if let Some(task) = self.task.take() {
            let _ = task.into_inner().await;
        }
        self.new_streams = None;
    }
}

/// Worker that runs the broadcast sink.
pub struct Worker<Backend: BroadcastSinkBackend + fmt::Debug> {
    worker_message_receiver: mpsc::Receiver<WorkerMessage>,
    state_machine_event_receiver: mpsc::Receiver<StateMachineEvent<Backend>>,
    state_machine_event_sender: mpsc::Sender<StateMachineEvent<Backend>>,

    backend: Arc<BackendContext<Backend>>,
    sources: SourceRegistry<Backend>,
    streams: StreamRegistry<<<Backend::IsoManager as IsoManager>::BigSync as BigSync>::Bis>,
}

impl<Backend: BroadcastSinkBackend + fmt::Debug> Worker<Backend> {
    pub fn new(
        worker_message_receiver: mpsc::Receiver<WorkerMessage>,
        callbacks: Arc<Mutex<Backend::Callbacks>>,
        iso_manager: Arc<Backend::IsoManager>,
        pa_sync_manager: Arc<Backend::PaSyncManager>,
    ) -> Self {
        let (state_machine_event_sender, state_machine_event_receiver) =
            mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);

        Self {
            worker_message_receiver,
            state_machine_event_receiver,
            state_machine_event_sender,
            backend: Arc::new(BackendContext::new(iso_manager, pa_sync_manager, callbacks)),
            sources: SourceRegistry { state_machines: HashMap::new() },
            streams: StreamRegistry { task: None, control: None, new_streams: None },
        }
    }

    pub async fn run(mut self) {
        loop {
            tokio::select! {
                message = self.worker_message_receiver.recv() => {
                    match message {
                        Some(worker_message) => {
                            if !self.handle_worker_message(worker_message).await {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                state_machine_event = self.state_machine_event_receiver.recv() => {
                    match state_machine_event {
                        Some(event) => self.handle_state_machine_event(event).await,
                        None => break,
                    }
                }
            }
        }
    }

    async fn handle_worker_message(&mut self, message: WorkerMessage) -> bool {
        match message {
            WorkerMessage::CreatePaSync { broadcast_id, params, responder } => {
                let sender = self.sources.state_machines.entry(broadcast_id).or_insert_with(|| {
                    let (sender, receiver) = mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);
                    let backend = self.backend.clone();
                    let state_machine_event_sender = self.state_machine_event_sender.clone();
                    tokio::spawn(StateMachine::<Backend>::run(
                        sender.clone(),
                        receiver,
                        state_machine_event_sender,
                        backend,
                        broadcast_id,
                    ));
                    sender
                });

                let responder_clone = responder.clone();
                if let Err(error) = sender
                    .send(StateMachineMessage::CreatePaSync { broadcast_id, params, responder })
                    .await
                {
                    log::error!(
                        "Failed to send CreatePaSync to broadcast_id {broadcast_id}: {error}."
                    );
                    let _ = responder_clone.send(Err(Error::WorkerClosed));
                }
            }
            WorkerMessage::TerminatePaSync { broadcast_id, responder } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    let responder_clone = responder.clone();
                    if let Err(error) =
                        sender.send(StateMachineMessage::TerminatePaSync { responder }).await
                    {
                        log::error!("Failed to send TerminatePaSync to SM {broadcast_id}: {error}");
                        let _ = responder_clone.send(Err(Error::WorkerClosed));
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::JoinSource {
                broadcast_id,
                bis_index_mask,
                broadcast_code,
                responder,
            } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    let responder_clone = responder.clone();
                    if let Err(error) = sender
                        .send(StateMachineMessage::JoinSource {
                            bis_index_mask,
                            broadcast_code,
                            responder,
                        })
                        .await
                    {
                        log::error!("Failed to send JoinSource to SM {broadcast_id}: {error}");
                        let _ = responder_clone.send(Err(Error::WorkerClosed));
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::LeaveSource { broadcast_id, responder } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    let responder_clone = responder.clone();
                    if let Err(error) =
                        sender.send(StateMachineMessage::LeaveSource { responder }).await
                    {
                        log::error!("Failed to send LeaveSource to SM {broadcast_id}: {error}");
                        let _ = responder_clone.send(Err(Error::WorkerClosed));
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::UpdateSource {
                broadcast_id,
                bis_index_mask,
                broadcast_code,
                responder,
            } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    let responder_clone = responder.clone();
                    if let Err(error) = sender
                        .send(StateMachineMessage::UpdateSource {
                            bis_index_mask,
                            broadcast_code,
                            responder,
                        })
                        .await
                    {
                        log::error!("Failed to send UpdateSource to SM {broadcast_id}: {error}");
                        let _ = responder_clone.send(Err(Error::WorkerClosed));
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::Cleanup => {
                for sender in self.sources.state_machines.values() {
                    let _ = sender.send(StateMachineMessage::Cleanup).await;
                }
                self.streams.shutdown().await;
                return false;
            }
        }
        true
    }

    async fn handle_state_machine_event(&mut self, event: StateMachineEvent<Backend>) {
        match event {
            StateMachineEvent::StreamingStarted {
                broadcast_id,
                codec_id,
                codec_config,
                pcm_config,
                octets_per_frame,
                big_sync,
                iso_conn_handle_to_location,
            } => {
                log::info!("Starting data path for broadcast id: {broadcast_id}");

                let mut bis_objects = big_sync
                    .bis_connections()
                    .into_iter()
                    .map(|bis| (bis.conn_handle(), bis))
                    .collect::<BTreeMap<_, _>>();
                let bis_handles: Vec<_> = bis_objects.keys().copied().collect();

                // Check if task is already running.
                if let Some(new_streams_sender) = &self.streams.new_streams {
                    // Task already running, try to send new streams.
                    let data = DynamicStreamPayload {
                        streams: bis_objects,
                        codec_id,
                        locations: iso_conn_handle_to_location.clone(),
                        source_id: lea_types::AudioSourceId::Broadcast(broadcast_id),
                        codec_config: codec_config.clone(),
                        pcm_config: pcm_config.clone(),
                        octets_per_frame,
                    };
                    match new_streams_sender.send(data).await {
                        Ok(_) => return,
                        Err(error) => {
                            log::warn!(
                                "Failed to send new streams to running task \
                                 (might have exited): {:?}",
                                error
                            );
                            // Recover bis_objects from error.
                            bis_objects = error.0.streams;
                            // Fall through to create a new task.
                            self.streams.task = None;
                            self.streams.control = None;
                            self.streams.new_streams = None;
                        }
                    }
                }

                let hal_client = Arc::new(SinkAudioHalClientImpl::new_broadcast());
                let (control_sender, control_receiver) = mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);
                let (new_streams_sender, new_streams_receiver) =
                    mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);

                let mut handler = StreamHandler::<
                    <<Backend::IsoManager as IsoManager>::BigSync as BigSync>::Bis,
                >::new_sink(
                    hal_client,
                    BTreeMap::new(),
                    bis_objects,
                    true,
                    iso_conn_handle_to_location,
                    lea_types::AudioSourceId::Broadcast(broadcast_id),
                );

                if handler.setup_codecs(
                    &bis_handles,
                    codec_id,
                    &codec_config,
                    &pcm_config,
                    octets_per_frame,
                ) {
                    let task = tokio::spawn(run_data_path_task(
                        handler,
                        control_receiver,
                        new_streams_receiver,
                    ));
                    self.streams.task = Some(AbortOnDropHandle::new(task));
                    self.streams.control = Some(control_sender);
                    self.streams.new_streams = Some(new_streams_sender);
                } else {
                    log::error!(
                        "StreamingStarted: Failed to setup codecs for broadcast_id {broadcast_id}"
                    );
                }
            }
            StateMachineEvent::StreamingStopped { broadcast_id, bis_handles } => {
                log::info!("Removing streams for broadcast_id: {broadcast_id}");
                if let Some(control_sender) = &self.streams.control {
                    let _ = control_sender.send(DataPathControl::RemoveStreams(bis_handles)).await;
                }
            }
        }
    }

    async fn send_to_state_machine(
        &self,
        broadcast_id: lea_types::BroadcastId,
        message: StateMachineMessage<Backend>,
    ) {
        if let Some(sender) = self.sources.state_machines.get(&broadcast_id)
            && let Err(error) = sender.send(message).await
        {
            log::error!("Failed to send message to state machine {broadcast_id}: {error}.");
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use googletest::prelude::*;
    use std::time::Duration;
    use tokio::time;

    use crate::le_audio::broadcast_sink::traits::{
        MockBroadcastSinkBackend, MockLeAudioBroadcastSinkCallbacks,
    };
    use crate::le_audio::iso_manager::traits::{
        IsoConnectionHandle, MockBigSync, MockBis, MockIsoManager,
    };
    use crate::le_audio::periodic_advertising_sync::traits::{
        MockPeriodicAdvertisingSyncManager, PeriodicAdvertiser,
    };

    const TEST_TIMEOUT: Duration = Duration::from_millis(100);
    const CHANNEL_CAPACITY: usize = 1;
    const TEST_BROADCAST_ID: lea_types::BroadcastId = lea_types::BroadcastId::from_masked(42);

    fn create_test_pa_sync_params() -> PeriodicAdvertisingCreateSyncParameters {
        PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid: Default::default(),
                advertiser_addr_type: crate::pdl::hci::AddressType::PublicDeviceAddress,
                advertiser_addr: crate::Address::default(),
            },
            skip: 0,
            sync_timeout: Duration::from_secs(1),
        }
    }

    #[googletest::test]
    #[tokio::test]
    async fn worker_terminates_on_cleanup_message() {
        // Verify that the worker task completes successfully after receiving a Cleanup message.
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            callbacks,
            iso_manager,
            pa_sync_manager,
        );

        let handle = tokio::spawn(worker.run());
        sender.send(WorkerMessage::Cleanup).await.unwrap();

        let result = time::timeout(TEST_TIMEOUT, handle).await;
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn worker_terminates_when_channel_is_closed() {
        // Verify that the worker loop exits when the command sender is dropped and the channel
        // is closed.
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let callbacks = Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default()));
        let iso_manager = Arc::new(MockIsoManager::default());
        let pa_sync_manager = Arc::new(MockPeriodicAdvertisingSyncManager::default());

        let worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            callbacks,
            iso_manager,
            pa_sync_manager,
        );

        let handle = tokio::spawn(worker.run());
        drop(sender);

        let result = time::timeout(TEST_TIMEOUT, handle).await;
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn terminate_pa_sync_returns_error_for_unknown_broadcast_id() {
        // Verify that TerminatePaSync message returns UnknownBroadcastId error when the
        // broadcast ID is not registered in the worker.
        let (_sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let (response_sender, response_receiver) = std_mpsc::channel();

        worker
            .handle_worker_message(WorkerMessage::TerminatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                responder: response_sender,
            })
            .await;

        expect_that!(
            response_receiver.recv(),
            ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_returns_error_for_unknown_broadcast_id() {
        // Verify that JoinSource message returns UnknownBroadcastId error when the broadcast ID
        // is not registered in the worker.
        let (_sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let (response_sender, response_receiver) = std_mpsc::channel();

        worker
            .handle_worker_message(WorkerMessage::JoinSource {
                broadcast_id: TEST_BROADCAST_ID,
                bis_index_mask: lea_types::BisIndexMask::from_bits(0),
                broadcast_code: None,
                responder: response_sender,
            })
            .await;

        expect_that!(
            response_receiver.recv(),
            ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_returns_error_for_unknown_broadcast_id() {
        // Verify that LeaveSource message returns UnknownBroadcastId error when the broadcast ID
        // is not registered in the worker.
        let (_sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let (response_sender, response_receiver) = std_mpsc::channel();

        worker
            .handle_worker_message(WorkerMessage::LeaveSource {
                broadcast_id: TEST_BROADCAST_ID,
                responder: response_sender,
            })
            .await;

        expect_that!(
            response_receiver.recv(),
            ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_returns_error_for_unknown_broadcast_id() {
        // Verify that UpdateSource message returns UnknownBroadcastId error when the broadcast ID
        // is not registered in the worker.
        let (_sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let (response_sender, response_receiver) = std_mpsc::channel();

        worker
            .handle_worker_message(WorkerMessage::UpdateSource {
                broadcast_id: TEST_BROADCAST_ID,
                bis_index_mask: lea_types::BisIndexMask::from_bits(0),
                broadcast_code: None,
                responder: response_sender,
            })
            .await;

        expect_that!(
            response_receiver.recv(),
            ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_registers_new_broadcast_id() {
        // Verify that CreatePaSync message successfully registers a new state machine for a
        // previously unknown broadcast ID, enabling subsequent messages to be processed.
        let (_sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let (response_sender, _response_receiver) = std_mpsc::channel();

        worker
            .handle_worker_message(WorkerMessage::CreatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                params: create_test_pa_sync_params(),
                responder: response_sender,
            })
            .await;

        // Verify that a subsequent message for the same ID no longer returns UnknownBroadcastId
        let (response_sender2, response_receiver2) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::TerminatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                responder: response_sender2,
            })
            .await;

        // SM will likely not respond yet, but it should not be UnknownBroadcastId error from
        // Worker.
        let result = response_receiver2.try_recv();
        expect_that!(result, not(ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn handle_worker_message_returns_false_on_cleanup_message() {
        // Verify that handle_worker_message returns false when receiving a Cleanup message,
        // signaling the worker loop to terminate.
        let (_sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let result = worker.handle_worker_message(WorkerMessage::Cleanup).await;
        expect_that!(result, is_false());
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_does_not_duplicate_state_machine_for_same_id() {
        // Verify that multiple CreatePaSync requests for the same broadcast ID do not create
        // multiple state machine instances in the registry.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );
        let (resp_sender, _resp_receiver) = std_mpsc::channel();

        // Act
        for _ in 0..3 {
            worker
                .handle_worker_message(WorkerMessage::CreatePaSync {
                    broadcast_id: TEST_BROADCAST_ID,
                    params: create_test_pa_sync_params(),
                    responder: resp_sender.clone(),
                })
                .await;
        }

        // Assert
        expect_that!(worker.sources.state_machines.len(), eq(1));
    }

    #[googletest::test]
    #[tokio::test]
    async fn terminate_pa_sync_forwards_message_when_id_is_registered() {
        // Verify that TerminatePaSync is correctly forwarded to the state machine when the
        // broadcast ID is registered.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );
        let (resp_sender, _resp_receiver) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::CreatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                params: create_test_pa_sync_params(),
                responder: resp_sender,
            })
            .await;

        // Act
        let (response_sender2, response_receiver2) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::TerminatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                responder: response_sender2,
            })
            .await;

        // Assert
        // Success means it didn't return UnknownBroadcastId error immediately.
        let result = response_receiver2.try_recv();
        expect_that!(result, not(ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_forwards_message_when_id_is_registered() {
        // Verify that JoinSource is correctly forwarded to the state machine when the broadcast ID
        // is registered.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );
        let (resp_sender, _resp_receiver) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::CreatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                params: create_test_pa_sync_params(),
                responder: resp_sender,
            })
            .await;

        // Act
        let (resp_sender2, resp_receiver2) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::JoinSource {
                broadcast_id: TEST_BROADCAST_ID,
                bis_index_mask: lea_types::BisIndexMask::from_bits(0),
                broadcast_code: None,
                responder: resp_sender2,
            })
            .await;

        // Assert
        let result = resp_receiver2.try_recv();
        expect_that!(result, not(ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_forwards_message_when_id_is_registered() {
        // Verify that LeaveSource is correctly forwarded to the state machine when the broadcast ID
        // is registered.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );
        let (resp_sender, _resp_receiver) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::CreatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                params: create_test_pa_sync_params(),
                responder: resp_sender,
            })
            .await;

        // Act
        let (resp_sender2, resp_receiver2) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::LeaveSource {
                broadcast_id: TEST_BROADCAST_ID,
                responder: resp_sender2,
            })
            .await;

        // Assert
        let result = resp_receiver2.try_recv();
        expect_that!(result, not(ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_forwards_message_when_id_is_registered() {
        // Verify that UpdateSource is correctly forwarded to the state machine when the broadcast
        // ID is registered.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );
        let (resp_sender, _resp_receiver) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::CreatePaSync {
                broadcast_id: TEST_BROADCAST_ID,
                params: create_test_pa_sync_params(),
                responder: resp_sender,
            })
            .await;

        // Act
        let (resp_sender2, resp_receiver2) = std_mpsc::channel();
        worker
            .handle_worker_message(WorkerMessage::UpdateSource {
                broadcast_id: TEST_BROADCAST_ID,
                bis_index_mask: lea_types::BisIndexMask::from_bits(0),
                broadcast_code: None,
                responder: resp_sender2,
            })
            .await;

        // Assert
        let result = resp_receiver2.try_recv();
        expect_that!(result, not(ok(err(eq(&Error::UnknownBroadcastId(TEST_BROADCAST_ID))))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn streaming_stopped_is_safe_for_unknown_broadcast_id() {
        // Verify that receiving a StreamingStopped event for an unregistered broadcast ID
        // is handled safely as a no-op.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        // Act & Assert: Should not panic or return error.
        worker
            .handle_state_machine_event(StateMachineEvent::StreamingStopped {
                broadcast_id: TEST_BROADCAST_ID,
                bis_handles: Vec::new(),
            })
            .await;
    }

    #[googletest::test]
    #[tokio::test]
    async fn streaming_stopped_does_not_eagerly_clean_up_registries() {
        // Verify that receiving a StreamingStopped event for an active stream does not
        // eagerly remove its control and task entries from the internal registry.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );
        let (control_sender, _control_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mock_task = tokio::spawn(async {});
        worker.streams.control = Some(control_sender);
        worker.streams.task = Some(AbortOnDropHandle::new(mock_task));

        // Act
        worker
            .handle_state_machine_event(StateMachineEvent::StreamingStopped {
                broadcast_id: TEST_BROADCAST_ID,
                bis_handles: Vec::new(),
            })
            .await;

        // Assert
        expect_that!(worker.streams.control, some(anything()));
        expect_that!(worker.streams.task, some(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn streaming_started_registers_active_data_path() {
        // Verify that receiving a StreamingStarted event correctly initializes the data path
        // and registers the task and control handles in the registry.

        // Arrange
        let (_msg_sender, msg_receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let mut worker = Worker::<MockBroadcastSinkBackend>::new(
            msg_receiver,
            Arc::new(Mutex::new(MockLeAudioBroadcastSinkCallbacks::default())),
            Arc::new(MockIsoManager::default()),
            Arc::new(MockPeriodicAdvertisingSyncManager::default()),
        );

        let mut mock_big_sync = MockBigSync::new();
        let mut mock_bis = MockBis::new();
        mock_bis.expect_conn_handle().return_const(IsoConnectionHandle::from_masked(1));
        mock_big_sync.expect_bis_connections().return_once(move || vec![mock_bis]);

        let codec_config = lea_types::LeAudioCodecConfiguration {
            num_channels: 1,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: Duration::from_millis(10),
        };

        let event = StateMachineEvent::StreamingStarted {
            broadcast_id: TEST_BROADCAST_ID,
            codec_id: lea_types::LE_AUDIO_CODEC_ID_LC3,
            codec_config: codec_config.clone(),
            pcm_config: codec_config,
            octets_per_frame: 40,
            big_sync: mock_big_sync,
            iso_conn_handle_to_location: HashMap::new(),
        };

        // Act
        worker.handle_state_machine_event(event).await;

        // Assert
        expect_that!(worker.streams.control, some(anything()));
        expect_that!(worker.streams.task, some(anything()));
    }
}
