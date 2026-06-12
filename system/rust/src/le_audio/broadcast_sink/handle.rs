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

use std::sync::mpsc as sync_mpsc;
use std::time::Duration;
use tokio::sync::mpsc as async_mpsc;

use crate::le_audio::broadcast_sink::traits::{Error, LeAudioBroadcastSink, Result};
use crate::le_audio::broadcast_sink::worker::WorkerMessage;
use crate::le_audio::periodic_advertising_sync::traits::PeriodicAdvertisingCreateSyncParameters;
use crate::le_audio::types as lea_types;

const COMMAND_ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// A handle to the LeAudioBroadcastSink.
pub struct LeAudioBroadcastSinkHandle(async_mpsc::Sender<WorkerMessage>);

impl LeAudioBroadcastSinkHandle {
    pub fn new(sender: async_mpsc::Sender<WorkerMessage>) -> Self {
        Self(sender)
    }

    fn send_and_wait(
        &self,
        message: WorkerMessage,
        response_receiver: sync_mpsc::Receiver<Result<()>>,
    ) -> Result<()> {
        self.0.blocking_send(message).map_err(|_| Error::WorkerClosed)?;
        response_receiver.recv_timeout(COMMAND_ACK_TIMEOUT).map_err(|error| match error {
            sync_mpsc::RecvTimeoutError::Timeout => Error::Timeout,
            sync_mpsc::RecvTimeoutError::Disconnected => Error::WorkerClosed,
        })?
    }
}

impl LeAudioBroadcastSink for LeAudioBroadcastSinkHandle {
    fn cleanup(&mut self) {
        let _ = self.0.try_send(WorkerMessage::Cleanup);
    }

    fn create_pa_sync(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        params: PeriodicAdvertisingCreateSyncParameters,
    ) -> Result<()> {
        let (response_sender, response_receiver) = sync_mpsc::channel();
        self.send_and_wait(
            WorkerMessage::CreatePaSync { broadcast_id, params, responder: response_sender },
            response_receiver,
        )
    }

    fn terminate_pa_sync(&mut self, broadcast_id: lea_types::BroadcastId) -> Result<()> {
        let (response_sender, response_receiver) = sync_mpsc::channel();
        self.send_and_wait(
            WorkerMessage::TerminatePaSync { broadcast_id, responder: response_sender },
            response_receiver,
        )
    }

    fn join_source(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
    ) -> Result<()> {
        let (response_sender, response_receiver) = sync_mpsc::channel();
        self.send_and_wait(
            WorkerMessage::JoinSource {
                broadcast_id,
                bis_index_mask,
                broadcast_code,
                responder: response_sender,
            },
            response_receiver,
        )
    }

    fn leave_source(&mut self, broadcast_id: lea_types::BroadcastId) -> Result<()> {
        let (response_sender, response_receiver) = sync_mpsc::channel();
        self.send_and_wait(
            WorkerMessage::LeaveSource { broadcast_id, responder: response_sender },
            response_receiver,
        )
    }

    fn update_source(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
    ) -> Result<()> {
        let (response_sender, response_receiver) = sync_mpsc::channel();
        self.send_and_wait(
            WorkerMessage::UpdateSource {
                broadcast_id,
                bis_index_mask,
                broadcast_code,
                responder: response_sender,
            },
            response_receiver,
        )
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use googletest::prelude::*;
    use tokio::task;

    use crate::Address;
    use crate::le_audio::periodic_advertising_sync::traits::{AdvertisingSid, PeriodicAdvertiser};
    use crate::pdl::hci::AddressType;

    const TEST_BROADCAST_ID: lea_types::BroadcastId = lea_types::BroadcastId::from_masked(123);
    const TEST_BIS_INDICES: lea_types::BisIndexMask = lea_types::BisIndexMask::from_bits(0b111);
    const CHANNEL_CAPACITY: usize = 10;
    const TEST_SYNC_TIMEOUT: Duration = Duration::from_secs(2);
    const TEST_ADVERTISING_SID: AdvertisingSid = AdvertisingSid::from_masked(2);

    #[googletest::test]
    fn new_handle_initializes_with_open_sender() {
        // Verify that a newly created handle has an open communication channel to the worker.
        let (sender, _receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let handle = LeAudioBroadcastSinkHandle::new(sender);
        expect_that!(handle.0.is_closed(), is_false());
    }

    #[googletest::test]
    fn cleanup_sends_cleanup_message_to_worker() {
        // Verify that calling cleanup() sends the corresponding message to the worker task.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        handle.cleanup();

        expect_that!(receiver.try_recv(), ok(matches_pattern!(WorkerMessage::Cleanup)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_sends_parameters_to_worker() {
        // Verify that create_pa_sync() correctly forwards the sync parameters to the worker.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let params = PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid: TEST_ADVERTISING_SID,
                advertiser_addr: Address::default(),
                advertiser_addr_type: AddressType::PublicDeviceAddress,
            },
            skip: 0,
            sync_timeout: TEST_SYNC_TIMEOUT,
        };

        let params_clone = params.clone();
        let handle_task =
            task::spawn_blocking(move || handle.create_pa_sync(TEST_BROADCAST_ID, params_clone));

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::CreatePaSync {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                params: eq(&params),
                ..
            }))
        );

        if let Some(WorkerMessage::CreatePaSync { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn terminate_pa_sync_sends_broadcast_id_to_worker() {
        // Verify that terminate_pa_sync() sends the correct broadcast identifier to the worker.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let handle_task = task::spawn_blocking(move || handle.terminate_pa_sync(TEST_BROADCAST_ID));

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::TerminatePaSync {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                ..
            }))
        );

        if let Some(WorkerMessage::TerminatePaSync { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_sends_request_with_code_to_worker() {
        // Verify that join_source() forwards the BIS indices and broadcast code to the worker.
        let broadcast_code = lea_types::BroadcastCode::from([0x11; 16]);

        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let code_clone = Some(broadcast_code);
        let handle_task = task::spawn_blocking(move || {
            handle.join_source(TEST_BROADCAST_ID, TEST_BIS_INDICES, code_clone)
        });

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::JoinSource {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                bis_index_mask: eq(&TEST_BIS_INDICES),
                broadcast_code: some(eq(&broadcast_code)),
                ..
            }))
        );

        if let Some(WorkerMessage::JoinSource { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn join_source_sends_request_without_code_to_worker() {
        // Verify that join_source() correctly handles optional broadcast codes when missing.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let handle_task = task::spawn_blocking(move || {
            handle.join_source(TEST_BROADCAST_ID, TEST_BIS_INDICES, None)
        });

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::JoinSource {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                bis_index_mask: eq(&TEST_BIS_INDICES),
                broadcast_code: none(),
                ..
            }))
        );

        if let Some(WorkerMessage::JoinSource { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn leave_source_sends_request_to_worker() {
        // Verify that leave_source() notifies the worker to stop synchronization for a source.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let handle_task = task::spawn_blocking(move || handle.leave_source(TEST_BROADCAST_ID));

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::LeaveSource {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                ..
            }))
        );

        if let Some(WorkerMessage::LeaveSource { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_sends_updated_parameters_to_worker() {
        // Verify that update_source() forwards the new indices and code to the worker.
        let broadcast_code = lea_types::BroadcastCode::from([0x22; 16]);

        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let code_clone = Some(broadcast_code);
        let handle_task = task::spawn_blocking(move || {
            handle.update_source(TEST_BROADCAST_ID, TEST_BIS_INDICES, code_clone)
        });

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::UpdateSource {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                bis_index_mask: eq(&TEST_BIS_INDICES),
                broadcast_code: some(eq(&broadcast_code)),
                ..
            }))
        );

        if let Some(WorkerMessage::UpdateSource { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn update_source_sends_request_without_code_to_worker() {
        // Verify that update_source() correctly handles updates where no broadcast code
        // is provided.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let handle_task = task::spawn_blocking(move || {
            handle.update_source(TEST_BROADCAST_ID, TEST_BIS_INDICES, None)
        });

        let message = receiver.recv().await;
        expect_that!(
            message,
            some(matches_pattern!(WorkerMessage::UpdateSource {
                broadcast_id: eq(&TEST_BROADCAST_ID),
                bis_index_mask: eq(&TEST_BIS_INDICES),
                broadcast_code: none(),
                ..
            }))
        );

        if let Some(WorkerMessage::UpdateSource { responder, .. }) = message {
            let _ = responder.send(Ok(()));
        }

        expect_that!(handle_task.await, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn create_pa_sync_returns_timeout_error_on_worker_silence() {
        // Verify that create_pa_sync() returns a timeout error when the worker task receives
        // the command but fails to send a response within the acknowledged timeout window.
        let (sender, mut receiver) = async_mpsc::channel(CHANNEL_CAPACITY);
        let mut handle = LeAudioBroadcastSinkHandle::new(sender);

        let params = PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid: TEST_ADVERTISING_SID,
                advertiser_addr: Address::default(),
                advertiser_addr_type: AddressType::PublicDeviceAddress,
            },
            skip: 0,
            sync_timeout: TEST_SYNC_TIMEOUT,
        };

        // Spawn the handle call in a blocking task since it waits for the response.
        let handle_task =
            task::spawn_blocking(move || handle.create_pa_sync(TEST_BROADCAST_ID, params));

        // Consume the message from the worker channel but do NOT send any response back.
        let _message = receiver.recv().await;

        // The handle should eventually time out after COMMAND_ACK_TIMEOUT.
        expect_that!(handle_task.await, ok(err(eq(&Error::Timeout))));
    }
}
