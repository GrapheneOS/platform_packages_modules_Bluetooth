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

//! Audio HAL Client module for LE Audio.
//!
//! This module provides the interface and implementations for interacting with the
//! Android Audio HAL (Hardware Abstraction Layer). It handles the asynchronous bridge
//! between the Bluetooth stack's isochronous data streams and the system's audio server.
//!
//! It provides separate implementations for Sink and Source roles:
//! *   [`sink`]: Sending audio data TO the Android Audio HAL.
//! *   [`source`]: Receiving audio data FROM the Android Audio HAL.

mod ffi;
pub mod sink;
pub mod source;
pub mod traits;

pub use traits::{SinkAudioHalClient, SourceAudioHalClient};
