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

//! ISO Manager module for LE Audio.
//!
//! This module provides the central management interface for Bluetooth LE Isochronous (ISO)
//! resources. It facilitates the creation and synchronization of both Unicast (CIG/CIS)
//! and Broadcast (BIG/BIS) groups, serving as the high-level factory for real-time
//! audio data transport.
//!
//! ## Core Architecture
//!
//! *   [`traits`]: High-level abstractions and handle definitions for ISO communication.
//! *   [`manager`]: Concrete implementation that interfaces with the native Bluetooth stack.

mod ffi;
pub mod manager;
pub mod traits;

pub use traits::IsoManager;
