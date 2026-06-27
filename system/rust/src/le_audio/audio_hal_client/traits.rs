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

//! Core traits and callback definitions for LE Audio Audio HAL client.
//!
//! This module defines the high-level asynchronous interface for interacting with the
//! Android Audio HAL in the context of LE Audio. It provides separate traits for:
//!
//! *   **Sink (Local Rendering)**: Sending audio data TO the Android Audio HAL.
//! *   **Source (Local Capture)**: Receiving audio data FROM the Android Audio HAL.
//!
//! ## Push-based Architecture
//!
//! This implementation follows a **Callback-based (Push)** architecture to handle
//! HAL lifecycle events. This model clarifies the control flow by ensuring that
//! critical state transitions (like `Resume` or `Suspend`) are handled as atomic
//! tasks.
//!
//! 1.  **Callbacks**: When starting a client, the caller provides a set of callbacks.
//! 2.  **Clarified Control Flow**: The HAL's `on_resume` returns a
//!     Future. The HAL will finalize the state transition once it receives the ack from
//!     `on_resume`. `on_suspend` is a direct notification to stop processing.
//! 3.  **Atomic Confirmation**: The completion of the `on_resume` callback Future
//!     (e.g., returning `Ok(())`) automatically signals the appropriate confirmation
//!     (Confirm/Cancel) to the Audio HAL.
//! 4.  **Resource Management**: Implementations use RAII patterns to ensure that
//!     the HAL session is properly stopped when the client object is dropped.

use futures::future::BoxFuture;
use std::time::Duration;
use std::{fmt, result};
use thiserror::Error;

use crate::le_audio::iso_manager::traits::CodecId;
use crate::le_audio::types as lea_types;
use crate::utils::Pooled;

// TODO: b/502972693 - Add more error types when C++ exposes the bluetooth audio error.
/// Errors returned by Audio HAL client operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AudioHalError {
    /// HAL is not initialized or acquired.
    #[error("HAL client not initialized")]
    NotInitialized,
    /// HAL failed to start the session.
    #[error("failed to start HAL session")]
    StartFailed,
    /// Internal error.
    #[error("internal error")]
    Internal,
}

/// A specialized Result type for Audio HAL client operations.
pub type Result<T> = result::Result<T, AudioHalError>;

/// Common interface for audio HAL clients.
pub trait AudioHalClient: Send + Sync + fmt::Debug {
    /// Stops the audio HAL client.
    fn stop(&self);

    /// Updates the remote delay.
    fn update_remote_delay(&self, delay: Duration);

    /// Sets the codec priority.
    fn set_codec_priority(&self, codec_id: CodecId, priority: i32);

    /// Notifies that the client is suspended for reconfiguration.
    ///
    /// This should be used when the HAL needs to be paused specifically to change
    /// its parameters.
    fn suspended_for_reconfiguration(&self);

    /// Notifies that reconfiguration is complete.
    fn reconfiguration_complete(&self);

    /// Notifies that the stream is suspended.
    ///
    /// This is for general stream suspensions. Do not use this for reconfiguration;
    /// use `suspended_for_reconfiguration` instead.
    fn stream_suspended(&self);
}

/// Callbacks for the LE Audio sink device HAL client.
pub trait SinkAudioHalClientCallbacks: Send + Sync {
    /// Request from the Audio HAL to resume/start the stream.
    /// Returning `Ok(())` confirms the request to the HAL.
    fn on_resume(&self) -> BoxFuture<'static, Result<()>>;

    /// Notifies that the Audio HAL is suspending the stream.
    /// Processing should stop immediately.
    fn on_suspend(&self);

    /// Notifies of an audio metadata update.
    fn on_metadata_update(&self);
}

/// Interface for the local LE Audio HAL client acting as an audio sink.
pub trait SinkAudioHalClient: AudioHalClient {
    /// Starts the local audio HAL client for rendering remote audio.
    fn start(
        &self,
        config: lea_types::LeAudioCodecConfiguration,
        dsa_modes: Option<Vec<lea_types::DsaMode>>,
        callbacks: Box<dyn SinkAudioHalClientCallbacks>,
    ) -> Result<()>;

    /// Sends received remote audio data to the local Android Audio HAL.
    fn send_data_to_hal(&self, data: &[u8]) -> usize;
}

/// A pooled audio buffer designed for high-frequency audio streaming.
pub type AudioBuffer = Pooled<Vec<u8>>;

/// Callbacks for the LE Audio source device HAL client.
pub trait SourceAudioHalClientCallbacks: Send + Sync {
    /// Notifies that audio data is ready (captured from the local system).
    fn on_data_ready(&self, data: AudioBuffer);

    /// Request from the Audio HAL to resume/start the stream.
    /// Returning `Ok(())` confirms the request to the HAL.
    fn on_resume(&self) -> BoxFuture<'static, Result<()>>;

    /// Notifies that the Audio HAL is suspending the stream.
    /// Processing should stop immediately.
    fn on_suspend(&self);

    /// Notifies of an audio metadata update.
    fn on_metadata_update(&self, dsa_mode: &lea_types::DsaMode);
}

/// Interface for the local LE Audio HAL client acting as an audio source.
pub trait SourceAudioHalClient: AudioHalClient {
    /// Starts the local audio HAL client for capturing local audio.
    fn start(
        &self,
        config: lea_types::LeAudioCodecConfiguration,
        dsa_modes: Option<Vec<lea_types::DsaMode>>,
        callbacks: Box<dyn SourceAudioHalClientCallbacks>,
    ) -> Result<()>;
}

#[cfg(test)]
mockall::mock! {
    pub SinkAudioHalClientCallbacks {}

    impl SinkAudioHalClientCallbacks for SinkAudioHalClientCallbacks {
        fn on_resume(&self) -> BoxFuture<'static, Result<()>>;
        fn on_suspend(&self);
        fn on_metadata_update(&self);
    }
}

#[cfg(test)]
mockall::mock! {
    pub SinkAudioHalClient {}

    impl AudioHalClient for SinkAudioHalClient {
        fn stop(&self);
        fn update_remote_delay(&self, delay: Duration);
        fn set_codec_priority(&self, codec_id: CodecId, priority: i32);
        fn suspended_for_reconfiguration(&self);
        fn reconfiguration_complete(&self);
        fn stream_suspended(&self);
    }

    impl SinkAudioHalClient for SinkAudioHalClient {
        fn start(
            &self,
            config: lea_types::LeAudioCodecConfiguration,
            dsa_modes: Option<Vec<lea_types::DsaMode>>,
            callbacks: Box<dyn SinkAudioHalClientCallbacks>,
        ) -> Result<()>;
        fn send_data_to_hal(&self, data: &[u8]) -> usize;
    }

    impl Clone for SinkAudioHalClient {
        fn clone(&self) -> Self;
    }

    impl fmt::Debug for SinkAudioHalClient {
        fn fmt<'a>(&self, f: &mut fmt::Formatter<'a>) -> fmt::Result;
    }
}

#[cfg(test)]
mockall::mock! {
    pub SourceAudioHalClientCallbacks {}

    impl SourceAudioHalClientCallbacks for SourceAudioHalClientCallbacks {
        fn on_data_ready(&self, data: AudioBuffer);
        fn on_resume(&self) -> BoxFuture<'static, Result<()>>;
        fn on_suspend(&self);
        fn on_metadata_update(&self, dsa_mode: &lea_types::DsaMode);
    }
}

#[cfg(test)]
mockall::mock! {
    pub SourceAudioHalClient {}

    impl AudioHalClient for SourceAudioHalClient {
        fn stop(&self);
        fn update_remote_delay(&self, delay: Duration);
        fn set_codec_priority(&self, codec_id: CodecId, priority: i32);
        fn suspended_for_reconfiguration(&self);
        fn reconfiguration_complete(&self);
        fn stream_suspended(&self);
    }

    impl SourceAudioHalClient for SourceAudioHalClient {
        fn start(
            &self,
            config: lea_types::LeAudioCodecConfiguration,
            dsa_modes: Option<Vec<lea_types::DsaMode>>,
            callbacks: Box<dyn SourceAudioHalClientCallbacks>,
        ) -> Result<()>;
    }

    impl Clone for SourceAudioHalClient {
        fn clone(&self) -> Self;
    }

    impl fmt::Debug for SourceAudioHalClient {
        fn fmt<'a>(&self, f: &mut fmt::Formatter<'a>) -> fmt::Result;
    }
}
