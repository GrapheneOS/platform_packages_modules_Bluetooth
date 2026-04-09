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

#![allow(dead_code)]

use cxx::UniquePtr;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

use crate::le_audio::audio_hal_client::ffi::inner_ffi as ahal_ffi;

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
    pub(super) fn downgrade(&self) -> Weak<Mutex<SinkInner>> {
        Arc::downgrade(&self.0)
    }

    pub(super) fn from_inner(inner: Arc<Mutex<SinkInner>>) -> Self {
        Self(inner)
    }

    pub(super) fn confirm_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_confirm_streaming_request();
        }
    }

    pub(super) fn cancel_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().sink_cancel_streaming_request();
        }
    }
}
