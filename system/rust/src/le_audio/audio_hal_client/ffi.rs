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

use std::sync::{Arc, Mutex, Weak};

use crate::le_audio::audio_hal_client::sink::{SinkAudioHalClientImpl, SinkInner};
use crate::le_audio::audio_hal_client::source::{SourceAudioHalClientImpl, SourceInner};
use crate::le_audio::audio_hal_client::traits::{
    AudioBuffer, SinkAudioHalClientCallbacks, SourceAudioHalClientCallbacks,
};
use crate::le_audio::types as lea_types;
use crate::runtime::TASK_EXECUTOR;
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

        include!("audio_hal_client/audio_hal_client_shim.h");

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

pub struct SinkAudioHalClientCallbacksWrapper {
    callbacks: Box<dyn SinkAudioHalClientCallbacks>,
    weak_client: Weak<Mutex<SinkInner>>,
}

impl SinkAudioHalClientCallbacksWrapper {
    pub fn new(
        callbacks: Box<dyn SinkAudioHalClientCallbacks>,
        client: SinkAudioHalClientImpl,
    ) -> Self {
        Self { callbacks, weak_client: client.downgrade() }
    }

    fn on_sink_audio_suspend(&self) {
        self.callbacks.on_suspend();
    }

    fn on_sink_audio_resume(&self) {
        let weak_client = self.weak_client.clone();
        let future = self.callbacks.on_resume();
        TASK_EXECUTOR.spawn(async move {
            let res = future.await;
            if let Some(inner) = weak_client.upgrade() {
                let client = SinkAudioHalClientImpl::from_inner(inner);
                if res.is_ok() {
                    client.confirm_streaming_request();
                } else {
                    client.cancel_streaming_request();
                }
            }
        });
    }

    fn on_sink_audio_metadata_update(&self) {
        self.callbacks.on_metadata_update();
    }
}

pub struct SourceAudioHalClientCallbacksWrapper {
    callbacks: Box<dyn SourceAudioHalClientCallbacks>,
    weak_client: Weak<Mutex<SourceInner>>,
    buffer_pool: Arc<Pool<Vec<u8>>>,
}

impl SourceAudioHalClientCallbacksWrapper {
    pub fn new(
        callbacks: Box<dyn SourceAudioHalClientCallbacks>,
        client: SourceAudioHalClientImpl,
    ) -> Self {
        Self { callbacks, weak_client: client.downgrade(), buffer_pool: Pool::new() }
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
        let weak_client = self.weak_client.clone();
        let future = self.callbacks.on_resume();
        TASK_EXECUTOR.spawn(async move {
            let res = future.await;
            if let Some(inner) = weak_client.upgrade() {
                let client = SourceAudioHalClientImpl::from_inner(inner);
                if res.is_ok() {
                    client.confirm_streaming_request();
                } else {
                    client.cancel_streaming_request();
                }
            }
        });
    }

    fn on_source_audio_metadata_update(&self, dsa_mode: lea_types::DsaMode) {
        self.callbacks.on_metadata_update(dsa_mode);
    }
}
