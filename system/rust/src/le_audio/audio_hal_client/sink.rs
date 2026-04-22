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

//! Sink Audio HAL client implementation.
//!
//! This module provides the concrete implementation of the [`SinkAudioHalClient`] trait,
//! enabling the LE Audio stack to send (sink) audio data TO the Android Audio HAL.

#![allow(dead_code)]

use cxx::UniquePtr;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::le_audio::audio_hal_client::ffi::{
    SinkAudioHalClientCallbacksWrapper, StreamingRequestResponder, inner_ffi as ahal_ffi,
};
use crate::le_audio::audio_hal_client::traits::{
    AudioHalClient, AudioHalError, Result, SinkAudioHalClient, SinkAudioHalClientCallbacks,
};
use crate::le_audio::iso_manager::traits::CodecId;
use crate::le_audio::types as lea_types;

pub(super) struct SinkInner {
    hal_client: UniquePtr<ahal_ffi::SinkAudioHalClientShim>,
}

impl Drop for SinkInner {
    fn drop(&mut self) {
        if !self.hal_client.is_null() {
            self.hal_client.pin_mut().stop_sink_client();
        }
    }
}

/// Implementation of SinkAudioHalClient using AHAL_FFI.
#[derive(Clone)]
pub struct SinkAudioHalClientImpl(Arc<Mutex<SinkInner>>);

impl fmt::Debug for SinkAudioHalClientImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinkAudioHalClientImpl").finish()
    }
}

impl SinkAudioHalClientImpl {
    /// Creates a new SinkAudioHalClientImpl for broadcast.
    pub fn new_broadcast() -> Self {
        Self(Arc::new(Mutex::new(SinkInner { hal_client: ahal_ffi::get_broadcast_sink_client() })))
    }

    /// Creates a new SinkAudioHalClientImpl for unicast.
    pub fn new_unicast() -> Self {
        Self(Arc::new(Mutex::new(SinkInner { hal_client: ahal_ffi::get_unicast_sink_client() })))
    }

    pub(super) fn downgrade(&self) -> Weak<Mutex<SinkInner>> {
        Arc::downgrade(&self.0)
    }

    pub(super) fn from_inner(inner: Arc<Mutex<SinkInner>>) -> Self {
        Self(inner)
    }

    fn confirm_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_confirm_streaming_request();
        }
    }

    fn cancel_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_cancel_streaming_request();
        }
    }
}

struct SinkResponder(Weak<Mutex<SinkInner>>);

impl StreamingRequestResponder for SinkResponder {
    fn confirm(&self) {
        if let Some(inner) = self.0.upgrade() {
            SinkAudioHalClientImpl::from_inner(inner).confirm_streaming_request();
        }
    }

    fn cancel(&self) {
        if let Some(inner) = self.0.upgrade() {
            SinkAudioHalClientImpl::from_inner(inner).cancel_streaming_request();
        }
    }
}

impl AudioHalClient for SinkAudioHalClientImpl {
    fn stop(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().stop_sink_client();
        }
    }

    fn update_remote_delay(&self, delay: Duration) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_update_remote_delay(delay.as_millis() as u16);
        }
    }

    fn set_codec_priority(&self, codec_id: CodecId, priority: i32) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_set_codec_priority(&codec_id, priority);
        }
    }

    fn suspended_for_reconfiguration(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_suspended_for_reconfiguration();
        }
    }

    fn reconfiguration_complete(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_reconfiguration_complete();
        }
    }

    fn stream_suspended(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_stream_suspended();
        }
    }
}

impl SinkAudioHalClient for SinkAudioHalClientImpl {
    fn start(
        &self,
        config: lea_types::LeAudioCodecConfiguration,
        dsa_modes: Option<Vec<lea_types::DsaMode>>,
        callbacks: Box<dyn SinkAudioHalClientCallbacks>,
    ) -> Result<()> {
        let mut inner = self.0.lock().unwrap();
        if inner.hal_client.is_null() {
            return Err(AudioHalError::NotInitialized);
        }

        let responder = Arc::new(SinkResponder(Arc::downgrade(&self.0)));
        let callbacks_wrapper =
            Box::new(SinkAudioHalClientCallbacksWrapper::new(callbacks, responder));

        let dsa_vec = dsa_modes.unwrap_or_default();
        let success = inner.hal_client.pin_mut().start_sink_client(
            config.num_channels,
            config.sample_rate.to_hz(),
            config.bits_per_sample as u8,
            config.data_interval.as_micros() as u32,
            callbacks_wrapper,
            &dsa_vec,
        );

        if success { Ok(()) } else { Err(AudioHalError::StartFailed) }
    }

    fn send_data_to_hal(&self, data: &[u8]) -> usize {
        let inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() { inner.hal_client.send_data_to_hal(data) } else { 0 }
    }
}
