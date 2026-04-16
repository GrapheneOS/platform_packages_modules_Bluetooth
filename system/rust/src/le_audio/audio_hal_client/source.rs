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

#![allow(dead_code)]

use cxx::UniquePtr;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

use crate::le_audio::audio_hal_client::ffi::inner_ffi as ahal_ffi;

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
    pub(super) fn downgrade(&self) -> Weak<Mutex<SourceInner>> {
        Arc::downgrade(&self.0)
    }

    pub(super) fn from_inner(inner: Arc<Mutex<SourceInner>>) -> Self {
        Self(inner)
    }

    pub(super) fn confirm_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_confirm_streaming_request();
        }
    }

    pub(super) fn cancel_streaming_request(&self) {
        let mut inner = self.0.lock().unwrap();
        if !inner.hal_client.is_null() {
            inner.hal_client.pin_mut().source_cancel_streaming_request();
        }
    }
}
