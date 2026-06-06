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

//! Core traits and event definitions for Periodic Advertising Synchronization.
//!
//! This module implements a **Shared PA Synchronization** architecture. It allows multiple
//! independent components (e.g., Broadcast Sink, BASS clients) to share a single periodic
//! advertising synchronization train, optimizing radio usage and preventing command conflicts.
//!
//! ## RAII Lease Model
//!
//! Synchronization is managed via a lease-based API:
//! *   [`PeriodicAdvertisingSyncManager`]: Acts as a factory that establishes or retrieves
//!     existing synchronizations.
//! *   [`PeriodicAdvertisingSync`]: Represents an active "lease" on a synchronization train.
//!     This trait uses **RAII (Resource Acquisition Is Initialization)**: when the last
//!     `Arc` reference to a sync object is dropped, the manager automatically decrements
//!     the internal reference count and terminates the physical synchronization on the radio.
//!
//! This design removes the need for manual handle management and ensures that the PA
//! synchronization remains active as long as at least one component is interested in its
//! data or metadata.

use bluetooth_macros::bt_handle;
use futures::Stream;
#[cfg(test)]
use mockall::automock;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, result};
use thiserror::Error;
#[cfg(test)]
use tokio_stream::wrappers::ReceiverStream;

use crate::Address;
use crate::pdl::hci::{AddressType, DataStatus, HciStatus};

/// Registration ID for periodic advertising synchronization clients.
#[bt_handle]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegId(i32);

/// Sync handle for periodic advertising synchronization.
#[bt_handle(mask = 0xeff)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncHandle(u16);

/// Advertising Set ID (SID).
#[bt_handle(mask = 0xf)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[repr(transparent)]
pub struct AdvertisingSid(u8);

/// Periodic Advertising Source type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum PaSource {
    /// The periodic advertising train originates from the local device.
    Local = 1,
    /// The periodic advertising train originates from a remote device.
    Remote = 2,
}

impl TryFrom<i32> for PaSource {
    type Error = ();

    fn try_from(value: i32) -> result::Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Local),
            2 => Ok(Self::Remote),
            _ => Err(()),
        }
    }
}

/// Represents a periodic advertiser source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeriodicAdvertiser {
    /// The advertising SID.
    pub advertising_sid: AdvertisingSid,
    /// The address type of the broadcaster.
    pub advertiser_addr_type: AddressType,
    /// The address of the broadcaster.
    pub advertiser_addr: Address,
}

/// Represents the parameters for starting PA sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeriodicAdvertisingCreateSyncParameters {
    /// The periodic advertiser source.
    pub advertiser: PeriodicAdvertiser,
    /// The skip interval (number of PA events that can be skipped).
    pub skip: u16,
    /// The synchronization timeout.
    /// While the underlying Bluetooth HCI layer uses 10ms intervals, the unit used here is
    /// milliseconds.
    pub sync_timeout: Duration,
}

/// Information for Periodic Sync establishment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeriodicAdvertisingSyncInfo {
    /// Registration ID.
    pub reg_id: RegId,
    /// Identify the periodic advertising train.
    pub sync_handle: SyncHandle,
    /// The periodic advertiser source.
    pub advertiser: PeriodicAdvertiser,
    /// Phy.
    pub advertiser_phy: u8,
    /// Interval.
    pub periodic_advertising_interval: Duration,
}

/// Event types for Periodic Sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeriodicAdvertisingSyncEvent {
    /// Report carries periodic advertising data.
    PeriodicAdvertisingReport {
        /// Identify the periodic advertising train.
        sync_handle: SyncHandle,
        /// TX power.
        tx_power: i8,
        /// RSSI.
        rssi: i8,
        /// Data status.
        data_status: DataStatus,
        /// Data.
        data: Vec<u8>,
    },
    /// Periodic advertising sync lost.
    PeriodicAdvertisingSyncLost {
        /// Identify the periodic advertising train.
        sync_handle: SyncHandle,
    },
    /// Report carries BIG Info advertising data.
    BigInfoAdvertisingReport {
        /// Identify the periodic advertising train.
        sync_handle: SyncHandle,
        /// Indicate whether BIG carries encrypted data.
        encryption: bool,
    },
}

impl PeriodicAdvertisingSyncEvent {
    /// Returns the sync handle associated with this event.
    pub fn sync_handle(&self) -> SyncHandle {
        match self {
            Self::PeriodicAdvertisingReport { sync_handle, .. } => *sync_handle,
            Self::PeriodicAdvertisingSyncLost { sync_handle } => *sync_handle,
            Self::BigInfoAdvertisingReport { sync_handle, .. } => *sync_handle,
        }
    }
}

/// Errors returned by PeriodicAdvertisingSyncManager operations.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum PeriodicAdvertisingSyncError {
    /// Operation timed out.
    #[error("operation timed out")]
    Timeout,
    /// A communication channel (oneshot/mpsc) was closed unexpectedly.
    #[error("channel closed")]
    ChannelClosed,
    /// A synchronization request for this source is already in progress.
    #[error("already in progress")]
    AlreadyInProgress,
    /// HCI Error status code.
    #[error("HCI error: {0:?}")]
    HciError(HciStatus),
    /// Invalid handle provided.
    #[error("invalid handle")]
    InvalidHandle,
}

/// A specialized Result type for Periodic Advertising synchronization.
pub type Result<T> = result::Result<T, PeriodicAdvertisingSyncError>;

/// Trait defining the interface for a single Periodic Advertising synchronization.
///
/// This represents a "lease" on a synchronization train. When the object is dropped,
/// the lease is released. The physical synchronization is only terminated when all
/// leases are released.
#[cfg_attr(test, automock(type EventStream = ReceiverStream<PeriodicAdvertisingSyncEvent>;))]
pub trait PeriodicAdvertisingSync: Send + Sync + fmt::Debug + 'static {
    /// The type of the stream returned by subscribe_events.
    type EventStream: Stream<Item = PeriodicAdvertisingSyncEvent> + Send + 'static;

    /// Returns the sync handle for this synchronization.
    fn handle(&self) -> SyncHandle;

    /// Returns the information for this synchronization.
    fn info(&self) -> &PeriodicAdvertisingSyncInfo;

    /// Subscribes to periodic sync events for this synchronization.
    fn subscribe_events(&self) -> Self::EventStream;
}

/// Trait defining the interface for Periodic Sync Manager.
///
/// The manager acts as a factory for `PeriodicAdvertisingSync` objects.
#[cfg_attr(test, automock(type Sync = MockPeriodicAdvertisingSync;))]
pub trait PeriodicAdvertisingSyncManager: Send + Sync + 'static {
    /// The type of the synchronization object returned by create_sync.
    type Sync: PeriodicAdvertisingSync + ?Sized + 'static;

    /// Creates synchronization with a periodic advertiser.
    /// This method is procedural: it waits for the synchronization to be physically
    /// established on the radio (triggered by the `OnPeriodicAdvertisingSyncCreated` callback
    /// with status success) or for the sync timeout to expire.
    ///
    /// If a synchronization for the same source is already active, this returns a new
    /// lease on the existing synchronization.
    fn create_sync(
        &self,
        reg_id: RegId,
        params: PeriodicAdvertisingCreateSyncParameters,
    ) -> impl Future<Output = Result<Arc<Self::Sync>>> + Send;

    /// Cancels a pending sync establishment.
    /// Used when the synchronization is not yet established (no handle exists).
    fn create_sync_cancel(&self, advertiser: PeriodicAdvertiser) -> Result<()>;

    /// Transfers an established synchronization to a remote device (PAST).
    /// This method waits for the transfer to complete on the ACL link.
    fn sync_transfer(
        &self,
        address: Address,
        service_data: u16,
        sync_handle: SyncHandle,
        pa_source: PaSource,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Transfers local advertising set information to a remote device (PAST).
    /// This method waits for the transfer to complete on the ACL link.
    fn set_info_transfer(
        &self,
        address: Address,
        service_data: u16,
        advertising_handle: u8,
        pa_source: PaSource,
    ) -> impl Future<Output = Result<()>> + Send;
}
