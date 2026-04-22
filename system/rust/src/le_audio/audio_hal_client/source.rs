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

//! Source Audio HAL client implementation.
//!
//! This module provides the concrete implementation of the [`SourceAudioHalClient`] trait,
//! enabling the LE Audio stack to capture (source) audio data FROM the Android Audio HAL.

#![allow(dead_code)]

use cxx::UniquePtr;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::le_audio::audio_hal_client::ffi::{
    SourceAudioHalClientCallbacksWrapper, StreamingRequestResponder, inner_ffi as ahal_ffi,
};
use crate::le_audio::audio_hal_client::traits::{
    AudioHalClient, AudioHalError, Result, SourceAudioHalClient, SourceAudioHalClientCallbacks,
};
use crate::le_audio::iso_manager::traits::CodecId;
use crate::le_audio::types as lea_types;

pub(super) struct SourceInner {
    hal_client: UniquePtr<ahal_ffi::SourceAudioHalClientShim>,
}

impl Drop for SourceInner {
    fn drop(&mut self) {
        if !self.hal_client.is_null() {
            self.hal_client.pin_mut().stop_source_client();
        }
    }
}

/// Implementation of SourceAudioHalClient using AHAL_FFI.
#[derive(Clone)]
pub struct SourceAudioHalClientImpl(Arc<Mutex<SourceInner>>);

impl fmt::Debug for SourceAudioHalClientImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceAudioHalClientImpl").finish()
    }
}

impl SourceAudioHalClientImpl {
    /// Creates a new SourceAudioHalClientImpl for broadcast.
    pub fn new_broadcast() -> Self {
        Self(Arc::new(Mutex::new(SourceInner {
            hal_client: ahal_ffi::get_broadcast_source_client(),
        })))
    }

    /// Creates a new SourceAudioHalClientImpl for unicast.
    pub fn new_unicast() -> Self {
        Self(Arc::new(Mutex::new(SourceInner {
            hal_client: ahal_ffi::get_unicast_source_client(),
        })))
    }

    pub(super) fn downgrade(&self) -> Weak<Mutex<SourceInner>> {
        Arc::downgrade(&self.0)
    }

    pub(super) fn from_inner(inner: Arc<Mutex<SourceInner>>) -> Self {
        Self(inner)
    }

    fn confirm_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_confirm_streaming_request();
        }
    }

    fn cancel_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_cancel_streaming_request();
        }
    }
}

struct SourceResponder(Weak<Mutex<SourceInner>>);

impl StreamingRequestResponder for SourceResponder {
    fn confirm(&self) {
        if let Some(inner) = self.0.upgrade() {
            SourceAudioHalClientImpl::from_inner(inner).confirm_streaming_request();
        }
    }

    fn cancel(&self) {
        if let Some(inner) = self.0.upgrade() {
            SourceAudioHalClientImpl::from_inner(inner).cancel_streaming_request();
        }
    }
}

impl AudioHalClient for SourceAudioHalClientImpl {
    fn stop(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().stop_source_client();
        }
    }

    fn update_remote_delay(&self, delay: Duration) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_update_remote_delay(delay.as_millis() as u16);
        }
    }

    fn set_codec_priority(&self, codec_id: CodecId, priority: i32) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_set_codec_priority(&codec_id, priority);
        }
    }

    fn suspended_for_reconfiguration(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_suspended_for_reconfiguration();
        }
    }

    fn reconfiguration_complete(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_reconfiguration_complete();
        }
    }

    fn stream_suspended(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_stream_suspended();
        }
    }
}

impl SourceAudioHalClient for SourceAudioHalClientImpl {
    fn start(
        &self,
        config: lea_types::LeAudioCodecConfiguration,
        dsa_modes: Option<Vec<lea_types::DsaMode>>,
        callbacks: Box<dyn SourceAudioHalClientCallbacks>,
    ) -> Result<()> {
        let mut inner = self.0.lock().unwrap();
        if inner.hal_client.is_null() {
            return Err(AudioHalError::NotInitialized);
        }

        let responder = Arc::new(SourceResponder(Arc::downgrade(&self.0)));
        let callbacks_wrapper =
            Box::new(SourceAudioHalClientCallbacksWrapper::new(callbacks, responder));

        let dsa_vec = dsa_modes.unwrap_or_default();
        let success = inner.hal_client.pin_mut().start_source_client(
            config.num_channels,
            config.sample_rate.to_hz(),
            config.bits_per_sample as u8,
            config.data_interval.as_micros() as u32,
            callbacks_wrapper,
            &dsa_vec,
        );

        if success { Ok(()) } else { Err(AudioHalError::StartFailed) }
    }
}
