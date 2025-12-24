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

use tokio::sync::mpsc;

use crate::le_audio::broadcast_sink::traits::Result;
use crate::le_audio::periodic_advertising_sync::traits::PeriodicAdvertisingCreateSyncParameters;
use crate::le_audio::types as lea_types;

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

// Worker that runs the broadcast sink.
pub struct Worker {
    worker_message_receiver: mpsc::Receiver<WorkerMessage>,
}

impl Worker {
    pub fn new(worker_message_receiver: mpsc::Receiver<WorkerMessage>) -> Self {
        Self { worker_message_receiver }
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
            WorkerMessage::StartPaSync { .. } => {}
            WorkerMessage::StopPaSync { .. } => {}
            WorkerMessage::JoinSource { .. } => {}
            WorkerMessage::LeaveSource { .. } => {}
            WorkerMessage::UpdateSource { .. } => {}
            WorkerMessage::Cleanup => return false,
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

    const TEST_TIMEOUT: Duration = Duration::from_millis(100);
    const CHANNEL_CAPACITY: usize = 1;

    #[googletest::test]
    #[tokio::test]
    async fn worker_terminates_on_cleanup_message() {
        // Verify that the worker task completes successfully after receiving a Cleanup message.
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let worker = Worker::new(receiver);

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
        let worker = Worker::new(receiver);

        let handle = tokio::spawn(worker.run());
        drop(sender);

        let result = timeout(TEST_TIMEOUT, handle).await;
        expect_that!(result, ok(anything()));
    }
}
