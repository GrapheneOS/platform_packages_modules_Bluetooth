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

//! Periodic Advertising (PA) Synchronization module.
//!
//! This module manages the synchronization with Bluetooth LE Periodic Advertisements.
//! In the context of LE Audio, this is a critical component for the Broadcast Sink,
//! enabling it to identify broadcast sources, receive high-level metadata (via the
//! BASE structure), and discover group configurations before established isochronous
//! data streams.
//!
//! ## Core Architecture
//!
//! *   [`traits`]: Interfaces and event definitions for PA synchronization.
//! *   [`manager`]: Concrete implementation that wraps the native BLE scanner interface.

mod ffi;
mod jni;
pub mod manager;
pub mod traits;

pub use traits::PeriodicAdvertisingSyncManager;
