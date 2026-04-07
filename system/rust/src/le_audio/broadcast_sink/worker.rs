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

use log::error;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use tokio::spawn;
use tokio::sync::{Mutex, mpsc};

use super::BackendContext;
use crate::le_audio::broadcast_sink::state_machine::{StateMachine, StateMachineMessage};
use crate::le_audio::broadcast_sink::traits::{BroadcastSinkBackend, Error, Result};
use crate::le_audio::periodic_advertising_sync::traits::PeriodicAdvertisingCreateSyncParameters;
use crate::le_audio::types as lea_types;

const MPSC_CHANNEL_BUFFER_SIZE: usize = 10;

#[derive(Debug)]
pub enum WorkerMessage {
    StartPaSync {
        params: PeriodicAdvertisingCreateSyncParameters,
        responder: std::sync::mpsc::Sender<Result<()>>,
    },
    StopPaSync {
        broadcast_id: lea_types::BroadcastId,
        responder: std::sync::mpsc::Sender<Result<()>>,
    },
    JoinSource {
        broadcast_id: lea_types::BroadcastId,
        bis_indices: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std::sync::mpsc::Sender<Result<()>>,
    },
    LeaveSource {
        broadcast_id: lea_types::BroadcastId,
        responder: std::sync::mpsc::Sender<Result<()>>,
    },
    UpdateSource {
        broadcast_id: lea_types::BroadcastId,
        bis_indices: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
        responder: std::sync::mpsc::Sender<Result<()>>,
    },
    Cleanup,
}

// Registry of active state machines.
struct SourceRegistry<Backend: BroadcastSinkBackend + fmt::Debug> {
    state_machines: HashMap<lea_types::BroadcastId, mpsc::Sender<StateMachineMessage<Backend>>>,
}

// Worker that runs the broadcast sink.
pub struct Worker<Backend: BroadcastSinkBackend + fmt::Debug> {
    worker_message_receiver: mpsc::Receiver<WorkerMessage>,

    backend: Arc<BackendContext<Backend>>,
    sources: SourceRegistry<Backend>,
}

impl<Backend: BroadcastSinkBackend + fmt::Debug> Worker<Backend> {
    pub fn new(
        worker_message_receiver: mpsc::Receiver<WorkerMessage>,
        callbacks: Arc<Mutex<Backend::Callbacks>>,
        iso_manager: Arc<Backend::IsoManager>,
        pa_sync_manager: Arc<Backend::PaSyncManager>,
    ) -> Self {
        Self {
            worker_message_receiver,
            backend: Arc::new(BackendContext::new(iso_manager, pa_sync_manager, callbacks)),
            sources: SourceRegistry { state_machines: HashMap::new() },
        }
    }

    pub async fn run(mut self) {
        while let Some(worker_message) = self.worker_message_receiver.recv().await {
            if !self.handle_worker_message(worker_message).await {
                break;
            }
        }
    }

    async fn handle_worker_message(&mut self, message: WorkerMessage) -> bool {
        match message {
            WorkerMessage::StartPaSync { params, responder } => {
                let broadcast_id = params.broadcast_id;

                let sender = self.sources.state_machines.entry(broadcast_id).or_insert_with(|| {
                    let (sender, receiver) = mpsc::channel(MPSC_CHANNEL_BUFFER_SIZE);
                    let backend = self.backend.clone();
                    spawn(StateMachine::<Backend>::run(
                        sender.clone(),
                        receiver,
                        backend,
                        broadcast_id,
                    ));
                    sender
                });

                if let Err(error) =
                    sender.send(StateMachineMessage::StartPaSync { params, responder }).await
                {
                    error!("Failed to send StartPaSync to broadcast_id {broadcast_id}: {error}.");
                }
            }
            WorkerMessage::StopPaSync { broadcast_id, responder } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    if let Err(error) =
                        sender.send(StateMachineMessage::StopPaSync { responder }).await
                    {
                        error!("Failed to send StopPaSync to SM {broadcast_id}: {error}");
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::JoinSource { broadcast_id, bis_indices, broadcast_code, responder } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    if let Err(error) = sender
                        .send(StateMachineMessage::JoinSource {
                            bis_indices,
                            broadcast_code,
                            responder,
                        })
                        .await
                    {
                        error!("Failed to send JoinSource to SM {broadcast_id}: {error}");
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::LeaveSource { broadcast_id, responder } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    if let Err(error) =
                        sender.send(StateMachineMessage::LeaveSource { responder }).await
                    {
                        error!("Failed to send LeaveSource to SM {broadcast_id}: {error}");
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::UpdateSource {
                broadcast_id,
                bis_indices,
                broadcast_code,
                responder,
            } => {
                if let Some(sender) = self.sources.state_machines.get(&broadcast_id) {
                    if let Err(error) = sender
                        .send(StateMachineMessage::UpdateSource {
                            bis_indices,
                            broadcast_code,
                            responder,
                        })
                        .await
                    {
                        error!("Failed to send UpdateSource to SM {broadcast_id}: {error}");
                    }
                } else {
                    let _ = responder.send(Err(Error::UnknownBroadcastId(broadcast_id)));
                }
            }
            WorkerMessage::Cleanup => {
                for sender in self.sources.state_machines.values() {
                    let _ = sender.send(StateMachineMessage::Cleanup).await;
                }
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use googletest::prelude::*;
    use std::time::Duration;
    use tokio::time::timeout;

    use crate::le_audio::broadcast_sink::traits::{
        MockBroadcastSinkBackend, MockLeAudioBroadcastSinkCallbacks,
    };
    use crate::le_audio::iso_manager::traits::MockIsoManager;
    use crate::le_audio::periodic_advertising_sync::traits::MockPeriodicAdvertisingSyncManager;

    const TEST_TIMEOUT: Duration = Duration::from_millis(100);
    const CHANNEL_CAPACITY: usize = 1;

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

        let result = timeout(TEST_TIMEOUT, handle).await;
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

        let result = timeout(TEST_TIMEOUT, handle).await;
        expect_that!(result, ok(anything()));
    }
}
