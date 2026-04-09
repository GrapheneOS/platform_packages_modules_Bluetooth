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

//! LE Audio Broadcast Sink role implementation.
//!
//! This module implements the Broadcast Sink role, handling synchronization with
//! Broadcast Sources and managing the lifecycle of Broadcast Isochronous Groups (BIG).

#![allow(dead_code)]

mod configuration_provider;
mod handle;
mod jni;
mod state_machine;
pub mod traits;
mod worker;

pub use traits::{LeAudioBroadcastSink, LeAudioBroadcastSinkCallbacks};

use traits::BroadcastSinkBackend;

use std::sync::Arc;
use tokio::sync::Mutex;

struct BackendContext<Backend: BroadcastSinkBackend> {
    pub iso_manager: Arc<Backend::IsoManager>,
    pub pa_sync_manager: Arc<Backend::PaSyncManager>,
    pub callbacks: Arc<Mutex<Backend::Callbacks>>,
}

impl<Backend: BroadcastSinkBackend> BackendContext<Backend> {
    pub fn new(
        iso_manager: Arc<Backend::IsoManager>,
        pa_sync_manager: Arc<Backend::PaSyncManager>,
        callbacks: Arc<Mutex<Backend::Callbacks>>,
    ) -> Self {
        Self { iso_manager, pa_sync_manager, callbacks }
    }
}
