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

//! Periodic Advertising Sync Manager implementation.
//!
//! This module provides the concrete implementation for managing periodic advertising
//! synchronization. It interfaces with the native BLE scanner (via FFI shims) to establish,
//! track, and terminate synchronizations with broadcast sources, converting native callbacks
//! into Rust asynchronous streams for higher-level consumption.

use cxx::UniquePtr;
use log::{error, info, warn};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::le_audio::periodic_advertising_sync::ffi::{
    PeriodicAdvertisingSyncCallbacks, inner_ffi as pa_ffi,
};
use crate::le_audio::periodic_advertising_sync::traits::{
    PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSyncError,
    PeriodicAdvertisingSyncEvent, PeriodicAdvertisingSyncInfo, PeriodicAdvertisingSyncManager,
    Result, SyncHandle,
};

// Pending requests for the manager to process.
#[derive(Default)]
pub(super) struct PendingRequests {
    // Maps reg_id to sender.
    pub start_sync: HashMap<i32, oneshot::Sender<Result<PeriodicAdvertisingSyncInfo>>>,
}

// Registration information of periodic synchronization.
#[derive(Default)]
pub(super) struct SyncRegistry {
    // Ongoing PA sync requests.
    pub pending_requests: PendingRequests,
    // Currently established PA sync handles.
    pub active_handles: HashSet<SyncHandle>,
    // Active event subscribers mapped by SyncHandle.
    pub event_subscribers:
        HashMap<SyncHandle, Vec<mpsc::UnboundedSender<PeriodicAdvertisingSyncEvent>>>,
}

impl SyncRegistry {
    // Broadcasts an event to all subscribers of a specific handle.
    pub fn broadcast_event(&mut self, event: PeriodicAdvertisingSyncEvent) {
        let handle = event.sync_handle();
        if let Some(subscribers) = self.event_subscribers.get_mut(&handle) {
            subscribers.retain(|sender| match sender.send(event.clone()) {
                Ok(_) => true,
                Err(mpsc::error::SendError(_)) => false,
            });
        }
    }
}

/// Concrete implementation of PeriodicAdvertisingSyncManager using the FFI shim.
pub struct PeriodicAdvertisingSyncManagerImpl {
    shim: Mutex<UniquePtr<pa_ffi::BleScannerInterfaceShim>>,
    sync_registry: Arc<Mutex<SyncRegistry>>,
}

impl fmt::Debug for PeriodicAdvertisingSyncManagerImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeriodicAdvertisingSyncManagerImpl").finish()
    }
}

impl PeriodicAdvertisingSyncManagerImpl {
    /// Creates a new `PeriodicAdvertisingSyncManager` instance.
    pub fn new() -> Self {
        let shim = Mutex::new(pa_ffi::get_ble_scanner_interface_shim());
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));

        let callbacks = Box::new(PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone()));
        const SCANNER_CLIENT_ID_LE_AUDIO: u8 = 0x01;
        shim.lock()
            .unwrap()
            .pin_mut()
            .register_callbacks_native(callbacks, SCANNER_CLIENT_ID_LE_AUDIO);

        Self { shim, sync_registry }
    }
}

impl Default for PeriodicAdvertisingSyncManagerImpl {
    fn default() -> Self {
        Self::new()
    }
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const HCI_TIMEOUT_UNIT_MS: u128 = 10;

impl PeriodicAdvertisingSyncManager for PeriodicAdvertisingSyncManagerImpl {
    type EventStream = UnboundedReceiverStream<PeriodicAdvertisingSyncEvent>;

    async fn start_sync(
        &self,
        params: PeriodicAdvertisingCreateSyncParameters,
    ) -> Result<PeriodicAdvertisingSyncInfo> {
        // Use broadcast_id (which maps to reg_id in start_sync) for pending request tracking.
        let reg_id = u32::from(params.broadcast_id) as i32;

        info!("start_sync: reg_id: {}, addr: {}", reg_id, params.advertiser_addr);

        let (sender, receiver) = oneshot::channel();

        {
            let mut sync_registry = self.sync_registry.lock().unwrap();
            if sync_registry.pending_requests.start_sync.contains_key(&reg_id) {
                warn!("Sync request for reg_id {} is already in progress", reg_id);
                return Err(PeriodicAdvertisingSyncError::AlreadyInProgress);
            }
            sync_registry.pending_requests.start_sync.insert(reg_id, sender);
        }

        self.shim.lock().unwrap().pin_mut().start_sync(
            params.advertising_sid.into(),
            params.advertiser_addr,
            params.advertiser_addr_type.into(),
            params.skip,
            (params.sync_timeout.as_millis() / HCI_TIMEOUT_UNIT_MS) as u16,
            reg_id,
        );

        let result = match time::timeout(DEFAULT_TIMEOUT, receiver).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(PeriodicAdvertisingSyncError::ChannelClosed),
            Err(_) => Err(PeriodicAdvertisingSyncError::Timeout),
        };

        self.sync_registry.lock().unwrap().pending_requests.start_sync.remove(&reg_id);

        if let Err(error) = &result {
            error!("start_sync failed: reg_id: {}, error: {:?}", reg_id, error);
        }
        result
    }

    async fn stop_sync(&self, handle: SyncHandle) -> Result<()> {
        info!("stop_sync: handle: {}", handle);
        let mut sync_registry = self.sync_registry.lock().unwrap();
        if !sync_registry.active_handles.remove(&handle) {
            error!("stop_sync failed: invalid handle: {}", handle);
            return Err(PeriodicAdvertisingSyncError::InvalidHandle);
        }
        // Cleanup subscribers for this handle
        sync_registry.event_subscribers.remove(&handle);
        self.shim.lock().unwrap().pin_mut().stop_sync(handle.into());
        Ok(())
    }

    fn subscribe_events(&self, handle: SyncHandle) -> Self::EventStream {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.sync_registry
            .lock()
            .unwrap()
            .event_subscribers
            .entry(handle)
            .or_default()
            .push(sender);
        UnboundedReceiverStream::new(receiver)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use futures::StreamExt;
    use googletest::prelude::*;

    use crate::Address;
    use crate::le_audio::periodic_advertising_sync::traits::AdvertisingSid;
    use crate::le_audio::types::BroadcastId;
    use crate::pdl::hci::AddressType;

    const TEST_SYNC_HANDLE_1: SyncHandle = SyncHandle::from_masked(1);
    const TEST_SYNC_HANDLE_2: SyncHandle = SyncHandle::from_masked(2);
    const TEST_BROADCAST_ID: BroadcastId = BroadcastId::from_masked(1);
    const TEST_ADVERTISING_SID: AdvertisingSid = AdvertisingSid::from_masked(1);

    #[googletest::test]
    fn test_new_initializes_manager_with_valid_shim() {
        // Verify that creating a new manager correctly initializes the underlying FFI shim.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        expect_that!(manager.shim.lock().unwrap().is_null(), is_false());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_broadcast_event_reaches_relevant_subscribers_only() {
        // Verify that events are only delivered to subscribers of the specific handle.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();

        let mut stream1 = manager.subscribe_events(TEST_SYNC_HANDLE_1);
        let mut stream2 = manager.subscribe_events(TEST_SYNC_HANDLE_2);

        // Broadcast event for handle1
        let event = PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost {
            sync_handle: TEST_SYNC_HANDLE_1,
        };
        manager.sync_registry.lock().unwrap().broadcast_event(event);

        // Verify stream1 receives it, stream2 does not
        expect_that!(
            time::timeout(DEFAULT_TIMEOUT, stream1.next()).await,
            ok(some(matches_pattern!(
                &PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost {
                    sync_handle: eq(TEST_SYNC_HANDLE_1)
                }
            )))
        );
        expect_that!(
            time::timeout(Duration::from_millis(50), stream2.next()).await,
            err(anything())
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_broadcast_event_removes_dropped_subscribers() {
        // Verify that the manager automatically cleans up and removes event subscribers that have
        // been dropped.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();

        {
            let _stream = manager.subscribe_events(TEST_SYNC_HANDLE_1);
            expect_that!(
                manager
                    .sync_registry
                    .lock()
                    .unwrap()
                    .event_subscribers
                    .get(&TEST_SYNC_HANDLE_1)
                    .map(|v| v.len()),
                some(eq(1))
            );
            // _stream dropped here.
        }

        // Broadcast to trigger cleanup logic.
        manager.sync_registry.lock().unwrap().broadcast_event(
            PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost {
                sync_handle: TEST_SYNC_HANDLE_1,
            },
        );

        // Verify dead subscriber list is empty (or removed from map if empty)
        expect_that!(
            manager
                .sync_registry
                .lock()
                .unwrap()
                .event_subscribers
                .get(&TEST_SYNC_HANDLE_1)
                .map(|v| v.is_empty()),
            any!(none(), some(eq(true)))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_start_sync_removes_pending_request_on_timeout() {
        // Verify that a synchronization request that times out is properly removed from the
        // pending requests registry.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        let params = PeriodicAdvertisingCreateSyncParameters {
            broadcast_id: TEST_BROADCAST_ID,
            advertising_sid: TEST_ADVERTISING_SID,
            advertiser_addr_type: AddressType::PublicDeviceAddress,
            advertiser_addr: Address::default(),
            skip: 0,
            sync_timeout: Duration::from_millis(2000),
        };

        // This will timeout because we don't trigger the FFI callback.
        let result = time::timeout(DEFAULT_TIMEOUT, manager.start_sync(params)).await;
        expect_that!(result, ok(err(anything())));

        // Verify pending request is removed after timeout.
        expect_that!(
            manager.sync_registry.lock().unwrap().pending_requests.start_sync.is_empty(),
            is_true()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_stop_sync_removes_active_handle_on_success() {
        // Verify that stopping a synchronization with a valid handle successfully removes it from
        // the active handles set.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        manager.sync_registry.lock().unwrap().active_handles.insert(TEST_SYNC_HANDLE_1);

        let result = time::timeout(DEFAULT_TIMEOUT, manager.stop_sync(TEST_SYNC_HANDLE_1)).await;
        expect_that!(result, ok(ok(anything())));
        expect_that!(manager.sync_registry.lock().unwrap().active_handles.is_empty(), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_stop_sync_returns_error_for_unknown_handle() {
        // Verify that attempting to stop synchronization with a handle that is not active returns
        // an invalid handle error.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();

        let result = time::timeout(DEFAULT_TIMEOUT, manager.stop_sync(TEST_SYNC_HANDLE_1)).await;
        expect_that!(result, ok(err(eq(&PeriodicAdvertisingSyncError::InvalidHandle))));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_start_sync_returns_timeout_error_when_no_response() {
        // Verify that start_sync returns a timeout error if the underlying stack does not respond
        // within the expected duration.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        let params = PeriodicAdvertisingCreateSyncParameters {
            broadcast_id: TEST_BROADCAST_ID,
            advertising_sid: TEST_ADVERTISING_SID,
            advertiser_addr_type: AddressType::PublicDeviceAddress,
            advertiser_addr: Address::from_be_bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
            skip: 0,
            sync_timeout: Duration::from_secs(2),
        };

        let result = time::timeout(DEFAULT_TIMEOUT, manager.start_sync(params)).await;
        expect_that!(result, ok(err(eq(&PeriodicAdvertisingSyncError::Timeout))));
        expect_that!(
            manager.sync_registry.lock().unwrap().pending_requests.start_sync.is_empty(),
            is_true()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_start_sync_fails_when_duplicate_broadcast_id_provided() {
        // Verify that attempting to start a second synchronization with the same broadcast ID
        // while one is already in progress returns an `AlreadyInProgress` error.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let params = PeriodicAdvertisingCreateSyncParameters {
            broadcast_id: TEST_BROADCAST_ID,
            advertising_sid: TEST_ADVERTISING_SID,
            advertiser_addr_type: AddressType::PublicDeviceAddress,
            advertiser_addr: Address::from_be_bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
            skip: 0,
            sync_timeout: Duration::from_secs(2),
        };

        let manager_clone = manager.clone();
        let params_clone = params.clone();
        // Start the first sync in a background task.
        tokio::spawn(async move {
            let _ = time::timeout(DEFAULT_TIMEOUT, manager_clone.start_sync(params_clone)).await;
        });

        // Ensure the first task has enough time to acquire the lock and register.
        time::sleep(Duration::from_millis(20)).await;

        // Attempt a second sync with the same broadcast_id.
        let second_sync_result = time::timeout(DEFAULT_TIMEOUT, manager.start_sync(params)).await;

        expect_that!(
            second_sync_result,
            ok(err(eq(&PeriodicAdvertisingSyncError::AlreadyInProgress)))
        );
    }
}
