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

//! Core abstractions for the LE Audio Broadcast Sink.
//!
//! This module defines the essential interfaces and associated types for implementing
//! a Broadcast Sink as specified in the LE Audio BAP (Basic Audio Profile). It provides
//! a clean separation between high-level service logic and the underlying platform
//! implementations (e.g., JNI, HAL, and Bluetooth controllers).
//!
//! ## Core Architecture
//!
//! The Broadcast Sink implementation is built around three primary traits:
//!
//! *   [`LeAudioBroadcastSink`]: The main control interface exposed to the service layer.
//!     It handles high-level operations like starting PA synchronization and joining BIGs.
//! *   [`LeAudioBroadcastSinkCallbacks`]: The notification interface used to deliver
//!     asynchronous events (e.g., metadata changes, state updates) back to the Java/JNI layer.
//! *   [`BroadcastSinkBackend`]: A **Trait Bundle** pattern. Instead of threading multiple
//!     generic parameters through every internal component (State Machine, Worker, etc.),
//!     all platform dependencies ([`IsoManager`], [`PaSyncManager`], and [`Callbacks`] are
//!     grouped as associated types within this single trait. This ensures type coherence
//!     and simplifies static dispatch.
//!
//! ## Synchronization Flow
//!
//! Implementing a Broadcast Sink involves a two-stage synchronization process:
//!
//! 1.  **PA Synchronization (Periodic Advertising)**: Managed via [`PaSyncManager`].
//!     The sink first identifies a broadcast source and synchronizes to its periodic
//!     advertisements to receive metadata and BIG configurations.
//! 2.  **BIG Synchronization (Broadcast Isochronous Group)**: Managed via [`IsoManager`].
//!     Once metadata is available, the sink synchronizes to the specific isochronous
//!     streams (BISes) to receive audio data.

#![allow(dead_code)]

use std::{fmt, result};
use thiserror::Error;

use crate::le_audio::iso_manager::traits::IsoManager;
#[cfg(test)]
use crate::le_audio::iso_manager::traits::MockIsoManager;
#[cfg(test)]
use crate::le_audio::periodic_advertising_sync::traits::MockPeriodicAdvertisingSyncManager;
use crate::le_audio::periodic_advertising_sync::traits::{
    PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSyncManager,
};
use crate::le_audio::types as lea_types;

/// Errors related to LE Audio Broadcast Sink operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The provided Broadcast ID is unknown or invalid.
    #[error("Unknown Broadcast ID: {0:?}")]
    UnknownBroadcastId(lea_types::BroadcastId),
    /// An operation was requested in an invalid state.
    #[error("Invalid state for the requested operation")]
    InvalidState,
    /// One or more parameters are invalid.
    #[error("Invalid parameter: {0}")]
    InvalidParameter(String),
    /// The internal worker task is no longer running.
    #[error("Internal worker communication failed")]
    WorkerClosed,
    /// The operation timed out while waiting for a response.
    #[error("Operation timed out")]
    Timeout,
}

/// Result type for Broadcast Sink operations.
pub type Result<T> = result::Result<T, Error>;

/// Trait for the LE Audio Broadcast Sink.
pub trait LeAudioBroadcastSink: Send + Sync {
    /// Cleans up the broadcast sink.
    fn cleanup(&mut self);

    /// Start to synchronize to the broadcast source's Periodic Advertising (PA).
    fn create_pa_sync(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        params: PeriodicAdvertisingCreateSyncParameters,
    ) -> Result<()>;

    /// Stop synchronizing to the broadcast source's PA.
    /// This can be called even while BIG synchronization is active.
    fn terminate_pa_sync(&mut self, broadcast_id: lea_types::BroadcastId) -> Result<()>;

    /// Joins a broadcast source (BIG).
    /// This must only be called after PA synchronization has been established.
    fn join_source(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
    ) -> Result<()>;

    /// Leaves a broadcast source.
    fn leave_source(&mut self, broadcast_id: lea_types::BroadcastId) -> Result<()>;

    /// Updates a synchronized broadcast source.
    fn update_source(
        &mut self,
        broadcast_id: lea_types::BroadcastId,
        bis_index_mask: lea_types::BisIndexMask,
        broadcast_code: Option<lea_types::BroadcastCode>,
    ) -> Result<()>;
}

/// Trait for LE Audio Broadcast Sink callbacks.
pub trait LeAudioBroadcastSinkCallbacks: Send + Sync + 'static {
    /// Called when the metadata of a broadcast source has changed.
    fn on_source_metadata_changed(&mut self, metadata: &lea_types::BroadcastMetadata);
    /// Called when the synchroniation status of the broadcast sink has changed.
    fn on_sync_status_changed(&mut self, state: &lea_types::BroadcastSinkStatus);
}

/// Underlying platform-specific implementations used by Broadcast Sink.
#[allow(dead_code)]
pub(super) trait BroadcastSinkBackend: Clone + Send + Sync + 'static {
    /// The ISO manager implementation.
    type IsoManager: IsoManager + fmt::Debug;
    /// The periodic advertising synchronization manager implementation.
    type PaSyncManager: PeriodicAdvertisingSyncManager + fmt::Debug;
    /// The callbacks implementation.
    type Callbacks: LeAudioBroadcastSinkCallbacks;
}

#[cfg(test)]
mockall::mock! {
    /// Mock implementation of LeAudioBroadcastSink.
    pub LeAudioBroadcastSink {}

    impl LeAudioBroadcastSink for LeAudioBroadcastSink {
        fn cleanup(&mut self);
        fn create_pa_sync(
            &mut self,
            broadcast_id: lea_types::BroadcastId,
            params: PeriodicAdvertisingCreateSyncParameters,
        ) -> Result<()>;
        fn terminate_pa_sync(&mut self, broadcast_id: lea_types::BroadcastId) -> Result<()>;
        fn join_source(
            &mut self,
            broadcast_id: lea_types::BroadcastId,
            bis_index_mask: lea_types::BisIndexMask,
            broadcast_code: Option<lea_types::BroadcastCode>,
        ) -> Result<()>;
        fn leave_source(&mut self, broadcast_id: lea_types::BroadcastId) -> Result<()>;
        fn update_source(
            &mut self,
            broadcast_id: lea_types::BroadcastId,
            bis_index_mask: lea_types::BisIndexMask,
            broadcast_code: Option<lea_types::BroadcastCode>,
        ) -> Result<()>;
    }
}

#[cfg(test)]
mockall::mock! {
    /// Mock implementation of LeAudioBroadcastSinkCallbacks.
    pub LeAudioBroadcastSinkCallbacks {}

    impl LeAudioBroadcastSinkCallbacks for LeAudioBroadcastSinkCallbacks {
        fn on_source_metadata_changed(&mut self, metadata: &lea_types::BroadcastMetadata);
        fn on_sync_status_changed(&mut self, state: &lea_types::BroadcastSinkStatus);
    }

    impl Clone for LeAudioBroadcastSinkCallbacks {
        fn clone(&self) -> Self;
    }
}

/// Mock implementation of BroadcastSinkBackend.
#[cfg(test)]
#[derive(Debug, Default)]
pub(super) struct MockBroadcastSinkBackend {
    pub iso_manager: MockIsoManager,
    pub pa_sync_manager: MockPeriodicAdvertisingSyncManager,
}

#[cfg(test)]
impl Clone for MockBroadcastSinkBackend {
    fn clone(&self) -> Self {
        Self::default()
    }
}

#[cfg(test)]
impl BroadcastSinkBackend for MockBroadcastSinkBackend {
    type IsoManager = MockIsoManager;
    type PaSyncManager = MockPeriodicAdvertisingSyncManager;
    type Callbacks = MockLeAudioBroadcastSinkCallbacks;
}
