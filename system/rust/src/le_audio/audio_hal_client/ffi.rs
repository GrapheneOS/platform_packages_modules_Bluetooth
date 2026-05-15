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

use std::sync::Arc;

use crate::le_audio::audio_hal_client::traits::{
    AudioBuffer, SinkAudioHalClientCallbacks, SourceAudioHalClientCallbacks,
};
use crate::le_audio::types as lea_types;
use crate::utils::Pool;

#[cxx::bridge(namespace = "bluetooth::le_audio")]
#[allow(unused_attributes)]
pub mod inner_ffi {
    #[namespace = "bluetooth::le_audio"]
    unsafe extern "C++" {
        include!("bta/le_audio/le_audio_types.h");

        // LE Audio codec ID.
        #[namespace = "bluetooth::le_audio::types"]
        type LeAudioCodecId = crate::le_audio::iso_manager::traits::CodecId;
        // Dynamic Spatial Audio (DSA) mode.
        type DsaMode = crate::le_audio::types::DsaMode;

        include!("audio_hal_client/shim.h");

        // --- Sink Client ---
        type SinkAudioHalClientShim;

        #[cxx_name = "GetBroadcastSinkClient"]
        fn get_broadcast_sink_client() -> UniquePtr<SinkAudioHalClientShim>;
        #[cxx_name = "GetUnicastSinkClient"]
        fn get_unicast_sink_client() -> UniquePtr<SinkAudioHalClientShim>;

        #[allow(clippy::too_many_arguments)]
        #[cxx_name = "Start"]
        fn start_sink_client(
            self: Pin<&mut SinkAudioHalClientShim>,
            num_channels: u8,
            sample_rate: u32,
            bits_per_sample: u8,
            data_interval_us: u32,
            callbacks: Box<SinkAudioHalClientCallbacksWrapper>,
            dsa_modes: &[DsaMode],
        ) -> bool;

        #[cxx_name = "Stop"]
        fn stop_sink_client(self: Pin<&mut SinkAudioHalClientShim>);

        #[cxx_name = "SendDataToHal"]
        fn send_data_to_hal(self: &SinkAudioHalClientShim, data: &[u8]) -> usize;

        #[cxx_name = "ConfirmStreamingRequest"]
        fn sink_confirm_streaming_request(self: Pin<&mut SinkAudioHalClientShim>);
        #[cxx_name = "CancelStreamingRequest"]
        fn sink_cancel_streaming_request(self: Pin<&mut SinkAudioHalClientShim>);
        #[cxx_name = "UpdateRemoteDelay"]
        fn sink_update_remote_delay(self: Pin<&mut SinkAudioHalClientShim>, delay_ms: u16);
        #[cxx_name = "SetCodecPriority"]
        fn sink_set_codec_priority(
            self: Pin<&mut SinkAudioHalClientShim>,
            codec_id: &LeAudioCodecId,
            priority: i32,
        );
        #[cxx_name = "SuspendedForReconfiguration"]
        fn sink_suspended_for_reconfiguration(self: Pin<&mut SinkAudioHalClientShim>);
        #[cxx_name = "ReconfigurationComplete"]
        fn sink_reconfiguration_complete(self: Pin<&mut SinkAudioHalClientShim>);
        #[cxx_name = "StreamSuspended"]
        fn sink_stream_suspended(self: Pin<&mut SinkAudioHalClientShim>);

        // --- Source Client ---
        type SourceAudioHalClientShim;

        #[cxx_name = "GetBroadcastSourceClient"]
        fn get_broadcast_source_client() -> UniquePtr<SourceAudioHalClientShim>;
        #[cxx_name = "GetUnicastSourceClient"]
        fn get_unicast_source_client() -> UniquePtr<SourceAudioHalClientShim>;

        #[allow(clippy::too_many_arguments)]
        #[cxx_name = "Start"]
        fn start_source_client(
            self: Pin<&mut SourceAudioHalClientShim>,
            num_channels: u8,
            sample_rate: u32,
            bits_per_sample: u8,
            data_interval_us: u32,
            callbacks: Box<SourceAudioHalClientCallbacksWrapper>,
            dsa_modes: &[DsaMode],
        ) -> bool;

        #[cxx_name = "Stop"]
        fn stop_source_client(self: Pin<&mut SourceAudioHalClientShim>);

        #[cxx_name = "ConfirmStreamingRequest"]
        fn source_confirm_streaming_request(self: Pin<&mut SourceAudioHalClientShim>);
        #[cxx_name = "CancelStreamingRequest"]
        fn source_cancel_streaming_request(self: Pin<&mut SourceAudioHalClientShim>);
        #[cxx_name = "UpdateRemoteDelay"]
        fn source_update_remote_delay(self: Pin<&mut SourceAudioHalClientShim>, delay_ms: u16);
        #[cxx_name = "SetCodecPriority"]
        fn source_set_codec_priority(
            self: Pin<&mut SourceAudioHalClientShim>,
            codec_id: &LeAudioCodecId,
            priority: i32,
        );
        #[cxx_name = "SuspendedForReconfiguration"]
        fn source_suspended_for_reconfiguration(self: Pin<&mut SourceAudioHalClientShim>);
        #[cxx_name = "ReconfigurationComplete"]
        fn source_reconfiguration_complete(self: Pin<&mut SourceAudioHalClientShim>);
        #[cxx_name = "StreamSuspended"]
        fn source_stream_suspended(self: Pin<&mut SourceAudioHalClientShim>);
    }

    #[namespace = "bluetooth::le_audio::ffi"]
    extern "Rust" {
        type SinkAudioHalClientCallbacksWrapper;
        #[cxx_name = "OnAudioSuspend"]
        fn on_sink_audio_suspend(self: &SinkAudioHalClientCallbacksWrapper);
        #[cxx_name = "OnAudioResume"]
        fn on_sink_audio_resume(self: &SinkAudioHalClientCallbacksWrapper);
        #[cxx_name = "OnAudioMetadataUpdate"]
        fn on_sink_audio_metadata_update(self: &SinkAudioHalClientCallbacksWrapper);

        type SourceAudioHalClientCallbacksWrapper;
        #[cxx_name = "OnAudioDataReady"]
        fn on_source_audio_data_ready(self: &SourceAudioHalClientCallbacksWrapper, data: &[u8]);
        #[cxx_name = "OnAudioSuspend"]
        fn on_source_audio_suspend(self: &SourceAudioHalClientCallbacksWrapper);
        #[cxx_name = "OnAudioResume"]
        fn on_source_audio_resume(self: &SourceAudioHalClientCallbacksWrapper);
        #[cxx_name = "OnAudioMetadataUpdate"]
        fn on_source_audio_metadata_update(
            self: &SourceAudioHalClientCallbacksWrapper,
            dsa_mode: DsaMode,
        );
    }
}

// SAFETY: SinkAudioHalClientShim is a C++ object that is managed by a UniquePtr and is thread-safe.
unsafe impl Send for inner_ffi::SinkAudioHalClientShim {}
// SAFETY: SinkAudioHalClientShim is a C++ object that is managed by a UniquePtr and is thread-safe.
unsafe impl Sync for inner_ffi::SinkAudioHalClientShim {}
// SAFETY: SourceAudioHalClientShim is a C++ object that is managed by a UniquePtr and is thread-safe.
unsafe impl Send for inner_ffi::SourceAudioHalClientShim {}
// SAFETY: SourceAudioHalClientShim is a C++ object that is managed by a UniquePtr and is thread-safe.
unsafe impl Sync for inner_ffi::SourceAudioHalClientShim {}

pub trait StreamingRequestResponder: Send + Sync {
    fn confirm(&self);
    fn cancel(&self);
}

#[cfg(test)]
mockall::mock! {
    pub StreamingRequestResponder {}

    impl StreamingRequestResponder for StreamingRequestResponder {
        fn confirm(&self);
        fn cancel(&self);
    }
}

pub struct SinkAudioHalClientCallbacksWrapper {
    callbacks: Box<dyn SinkAudioHalClientCallbacks>,
    responder: Arc<dyn StreamingRequestResponder>,
}

impl SinkAudioHalClientCallbacksWrapper {
    pub fn new(
        callbacks: Box<dyn SinkAudioHalClientCallbacks>,
        responder: Arc<dyn StreamingRequestResponder>,
    ) -> Self {
        Self { callbacks, responder }
    }

    fn on_sink_audio_suspend(&self) {
        self.callbacks.on_suspend();
    }

    fn on_sink_audio_resume(&self) {
        let responder = self.responder.clone();
        let future = self.callbacks.on_resume();
        crate::runtime::spawn(async move {
            if future.await.is_ok() {
                responder.confirm();
            } else {
                responder.cancel();
            }
        });
    }

    fn on_sink_audio_metadata_update(&self) {
        self.callbacks.on_metadata_update();
    }
}

pub struct SourceAudioHalClientCallbacksWrapper {
    callbacks: Box<dyn SourceAudioHalClientCallbacks>,
    responder: Arc<dyn StreamingRequestResponder>,
    buffer_pool: Arc<Pool<Vec<u8>>>,
}

impl SourceAudioHalClientCallbacksWrapper {
    pub fn new(
        callbacks: Box<dyn SourceAudioHalClientCallbacks>,
        responder: Arc<dyn StreamingRequestResponder>,
    ) -> Self {
        Self { callbacks, responder, buffer_pool: Pool::new() }
    }

    fn on_source_audio_data_ready(&self, data: &[u8]) {
        let mut buffer = self.buffer_pool.pull().unwrap_or_else(|| Vec::with_capacity(data.len()));

        buffer.clear();
        buffer.extend_from_slice(data);

        self.callbacks.on_data_ready(AudioBuffer::new(buffer, self.buffer_pool.clone()));
    }

    fn on_source_audio_suspend(&self) {
        self.callbacks.on_suspend();
    }

    fn on_source_audio_resume(&self) {
        let responder = self.responder.clone();
        let future = self.callbacks.on_resume();
        crate::runtime::spawn(async move {
            if future.await.is_ok() {
                responder.confirm();
            } else {
                responder.cancel();
            }
        });
    }

    fn on_source_audio_metadata_update(&self, dsa_mode: lea_types::DsaMode) {
        self.callbacks.on_metadata_update(dsa_mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use futures::future::FutureExt;
    use googletest::prelude::*;
    use mockall::predicate;
    use std::sync::mpsc;
    use std::time::Duration;

    use crate::le_audio::audio_hal_client::traits::{
        MockSinkAudioHalClientCallbacks, MockSourceAudioHalClientCallbacks,
    };

    const TEST_TIME_OUT: Duration = Duration::from_millis(200);

    #[googletest::test]
    #[tokio::test(flavor = "multi_thread")]
    async fn on_sink_audio_resume_notifies_callbacks_and_confirms_on_success() {
        // Verify that a successful resume request results in a confirmation sent to the client.

        let (resume_sender, resume_receiver) = mpsc::channel();
        let mut mock_callbacks = MockSinkAudioHalClientCallbacks::new();
        mock_callbacks.expect_on_resume().times(1).returning(move || {
            let sender = resume_sender.clone();
            async move {
                let _ = sender.send(());
                Ok(())
            }
            .boxed()
        });

        let mut mock_responder = MockStreamingRequestResponder::new();
        let (done_sender, done_receiver) = mpsc::channel();
        mock_responder.expect_confirm().times(1).returning(move || {
            let _ = done_sender.send(());
        });

        let wrapper = SinkAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(mock_responder),
        );

        wrapper.on_sink_audio_resume();

        let _ = resume_receiver.recv_timeout(TEST_TIME_OUT);
        let result = done_receiver.recv_timeout(TEST_TIME_OUT);
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test(flavor = "multi_thread")]
    async fn on_sink_audio_resume_handles_callback_error_gracefully() {
        // Verify that a failed resume request follows the error path (cancellation).

        let (resume_sender, resume_receiver) = mpsc::channel();
        let mut mock_callbacks = MockSinkAudioHalClientCallbacks::new();
        mock_callbacks.expect_on_resume().times(1).returning(move || {
            let sender = resume_sender.clone();
            async move {
                let _ = sender.send(());
                Err(crate::le_audio::audio_hal_client::traits::AudioHalError::Internal)
            }
            .boxed()
        });

        let mut mock_responder = MockStreamingRequestResponder::new();
        let (done_sender, done_receiver) = mpsc::channel();
        mock_responder.expect_cancel().times(1).returning(move || {
            let _ = done_sender.send(());
        });

        let wrapper = SinkAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(mock_responder),
        );

        wrapper.on_sink_audio_resume();

        let _ = resume_receiver.recv_timeout(TEST_TIME_OUT);
        let result = done_receiver.recv_timeout(TEST_TIME_OUT);
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    fn on_sink_audio_metadata_update_notifies_callbacks() {
        // Verify that metadata updates are passed through to the callback implementation.

        let mut mock_callbacks = MockSinkAudioHalClientCallbacks::new();
        mock_callbacks.expect_on_metadata_update().times(1).return_const(());
        let wrapper = SinkAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(MockStreamingRequestResponder::new()),
        );

        wrapper.on_sink_audio_metadata_update();
    }

    #[googletest::test]
    fn on_source_audio_data_ready_populates_buffer_and_notifies_callbacks() {
        // Verify that incoming audio data is copied into a pooled buffer before being sent to the
        // callback.

        let data_to_send = vec![1, 2, 3, 4];
        let mut mock_callbacks = MockSourceAudioHalClientCallbacks::new();
        mock_callbacks
            .expect_on_data_ready()
            .times(1)
            .withf(move |buf| **buf == [1, 2, 3, 4])
            .return_const(());
        let wrapper = SourceAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(MockStreamingRequestResponder::new()),
        );

        wrapper.on_source_audio_data_ready(&data_to_send);
    }

    #[googletest::test]
    fn on_source_audio_data_ready_handles_empty_data() {
        // Verify that receiving empty data is handled correctly and passed to the callback.

        let empty_data = vec![];
        let mut mock_callbacks = MockSourceAudioHalClientCallbacks::new();
        mock_callbacks
            .expect_on_data_ready()
            .times(1)
            .withf(move |buf| buf.is_empty())
            .return_const(());
        let wrapper = SourceAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(MockStreamingRequestResponder::new()),
        );

        wrapper.on_source_audio_data_ready(&empty_data);
    }

    #[googletest::test]
    fn on_source_audio_suspend_notifies_callbacks() {
        // Verify that the source suspend notification is correctly propagated.

        let mut mock_callbacks = MockSourceAudioHalClientCallbacks::new();
        mock_callbacks.expect_on_suspend().times(1).return_const(());
        let wrapper = SourceAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(MockStreamingRequestResponder::new()),
        );

        wrapper.on_source_audio_suspend();
    }

    #[googletest::test]
    #[tokio::test(flavor = "multi_thread")]
    async fn on_source_audio_resume_notifies_callbacks() {
        // Verify that the source resume request triggers the asynchronous callback.

        let (sender, receiver) = mpsc::channel();
        let mut mock_callbacks = MockSourceAudioHalClientCallbacks::new();
        mock_callbacks.expect_on_resume().times(1).returning(move || {
            let sender = sender.clone();
            async move {
                let _ = sender.send(());
                Ok(())
            }
            .boxed()
        });

        let mut mock_responder = MockStreamingRequestResponder::new();
        let (done_sender, done_receiver) = mpsc::channel();
        mock_responder.expect_confirm().times(1).returning(move || {
            let _ = done_sender.send(());
        });

        let wrapper = SourceAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(mock_responder),
        );

        wrapper.on_source_audio_resume();

        let _ = receiver.recv_timeout(TEST_TIME_OUT);
        let result = done_receiver.recv_timeout(TEST_TIME_OUT);
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    fn on_source_audio_metadata_update_notifies_callbacks() {
        // Verify that source metadata updates are passed through with the correct DSA mode.

        let mut mock_callbacks = MockSourceAudioHalClientCallbacks::new();
        let expected_mode = lea_types::DsaMode::Disabled;
        mock_callbacks
            .expect_on_metadata_update()
            .times(1)
            .with(predicate::eq(expected_mode))
            .return_const(());
        let wrapper = SourceAudioHalClientCallbacksWrapper::new(
            Box::new(mock_callbacks),
            Arc::new(MockStreamingRequestResponder::new()),
        );

        wrapper.on_source_audio_metadata_update(expected_mode);
    }
}
