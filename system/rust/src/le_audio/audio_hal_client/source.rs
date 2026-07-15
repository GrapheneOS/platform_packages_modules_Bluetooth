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
        log::debug!("Source Audio HAL: confirm_streaming_request");
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_confirm_streaming_request();
        }
    }

    fn cancel_streaming_request(&self) {
        log::debug!("Source Audio HAL: cancel_streaming_request");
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
        log::debug!("Source Audio HAL: stop");
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().stop_source_client();
        }
    }

    fn update_remote_delay(&self, delay: Duration) {
        log::debug!("Source Audio HAL: update_remote_delay: delay={delay:?}");
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_update_remote_delay(delay.as_millis() as u16);
        }
    }

    fn set_codec_priority(&self, codec_id: CodecId, priority: i32) {
        log::debug!(
            "Source Audio HAL: set_codec_priority: codec_id={codec_id:?}, priority={priority}"
        );
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_set_codec_priority(&codec_id, priority);
        }
    }

    fn suspended_for_reconfiguration(&self) {
        log::debug!("Source Audio HAL: suspended_for_reconfiguration");
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_suspended_for_reconfiguration();
        }
    }

    fn reconfiguration_complete(&self) {
        log::debug!("Source Audio HAL: reconfiguration_complete");
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_reconfiguration_complete();
        }
    }

    fn stream_suspended(&self) {
        log::debug!("Source Audio HAL: stream_suspended");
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
        log::debug!("Source Audio HAL: start: config={config:?}, dsa_modes={dsa_modes:?}");
        let mut inner = self.0.lock().unwrap();
        if inner.hal_client.is_null() {
            log::debug!("Source Audio HAL: start failed: HAL client is not initialized");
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

        if success {
            log::debug!("Source Audio HAL: start success");
            Ok(())
        } else {
            log::debug!("Source Audio HAL: start failed (start_source_client returned false)");
            Err(AudioHalError::StartFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    use crate::le_audio::audio_hal_client::traits::MockSourceAudioHalClientCallbacks;

    #[googletest::test]
    fn start_returns_error_when_hal_client_is_null() {
        // Verify that the start method fails with NotInitialized if the underlying HAL shim
        // is null.

        let client = SourceAudioHalClientImpl::new_unicast();
        {
            let mut inner = client.0.lock().unwrap();
            inner.hal_client = UniquePtr::null();
        }
        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz44100,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: Duration::from_millis(10),
        };
        let mock_callbacks = MockSourceAudioHalClientCallbacks::new();

        let result = client.start(config, None, Box::new(mock_callbacks));

        expect_that!(result, err(matches_pattern!(AudioHalError::NotInitialized)));
    }

    #[googletest::test]
    fn stop_does_not_panic_when_hal_client_is_null() {
        // Verify that calling stop on a client with a null HAL shim is a safe no-op.

        let client = SourceAudioHalClientImpl::new_unicast();
        {
            let mut inner = client.0.lock().unwrap();
            inner.hal_client = UniquePtr::null();
        }

        client.stop();
    }

    #[googletest::test]
    fn update_remote_delay_is_safe_with_null_shim() {
        // Verify that updating remote delay doesn't panic when the HAL client is uninitialized.

        let client = SourceAudioHalClientImpl::new_unicast();
        {
            let mut inner = client.0.lock().unwrap();
            inner.hal_client = UniquePtr::null();
        }

        client.update_remote_delay(Duration::from_millis(100));
        client.update_remote_delay(Duration::ZERO);
    }

    #[googletest::test]
    fn set_codec_priority_is_safe_with_null_shim() {
        // Verify that setting codec priority doesn't panic when the HAL client is uninitialized.

        let client = SourceAudioHalClientImpl::new_unicast();
        {
            let mut inner = client.0.lock().unwrap();
            inner.hal_client = UniquePtr::null();
        }
        let codec_id = lea_types::LE_AUDIO_CODEC_ID_LC3;

        client.set_codec_priority(codec_id, 100);
    }

    #[googletest::test]
    fn reconfiguration_and_suspension_methods_are_safe_with_null_shim() {
        // Verify that lifecycle notification methods handle the uninitialized state safely.

        let client = SourceAudioHalClientImpl::new_unicast();
        {
            let mut inner = client.0.lock().unwrap();
            inner.hal_client = UniquePtr::null();
        }

        client.suspended_for_reconfiguration();
        client.reconfiguration_complete();
        client.stream_suspended();
    }

    #[googletest::test]
    fn source_responder_handles_dropped_client_gracefully() {
        // Verify that the responder handles the case where the client is destroyed before
        // the response is sent.

        let client = SourceAudioHalClientImpl::new_unicast();
        let responder = SourceResponder(client.downgrade());

        drop(client);

        responder.confirm();
        responder.cancel();
    }
}
