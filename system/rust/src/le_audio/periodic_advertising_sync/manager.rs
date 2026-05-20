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
use futures::future::{FutureExt, ready};
use log::{error, info};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::Address;
use crate::le_audio::periodic_advertising_sync::ffi::{
    PeriodicAdvertisingSyncCallbacks, inner_ffi as pa_ffi,
};
use crate::le_audio::periodic_advertising_sync::traits::{
    AdvertisingSid, PaSource, PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSync,
    PeriodicAdvertisingSyncError, PeriodicAdvertisingSyncEvent, PeriodicAdvertisingSyncInfo,
    PeriodicAdvertisingSyncManager, Result, SyncHandle,
};

use crate::le_audio::types::BroadcastId;

// Pending requests for the manager to process.
#[derive(Default)]
pub(super) struct PendingRequests {
    // Maps reg_id (BroadcastId) to map of request_id -> sender.
    pub create_sync:
        HashMap<i32, HashMap<u64, oneshot::Sender<Result<PeriodicAdvertisingSyncInfo>>>>,
    // Maps (peer Address, pa_source) to the sender for sync transfer operations.
    pub sync_transfer: HashMap<(Address, PaSource), oneshot::Sender<Result<()>>>,
}

// Registration information of periodic synchronization.
#[derive(Default)]
pub(super) struct SyncRegistry {
    // Ongoing PA sync requests.
    pub pending_requests: PendingRequests,
    // Currently established PA syncs by broadcast id.
    pub active_syncs: HashMap<BroadcastId, PeriodicAdvertisingSyncInfo>,
    // Reference counts for sync handles.
    pub ref_counts: HashMap<SyncHandle, usize>,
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

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(0);

static GLOBAL_MANAGER: Lazy<Arc<PeriodicAdvertisingSyncManagerImpl>> =
    Lazy::new(|| Arc::new(PeriodicAdvertisingSyncManagerImpl::new()));

impl PeriodicAdvertisingSyncManagerImpl {
    /// Returns the global instance of the manager.
    pub fn get_instance() -> Arc<Self> {
        GLOBAL_MANAGER.clone()
    }

    // Creates a new `PeriodicAdvertisingSyncManager` instance.
    fn new() -> Self {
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

    fn terminate_sync_internal(&self, handle: SyncHandle, broadcast_id: BroadcastId) -> Result<()> {
        info!("terminate_sync_internal: handle: {}, broadcast_id: {}", handle, broadcast_id);
        let mut sync_registry = self.sync_registry.lock().unwrap();

        // Check if the physical sync still exists (hasn't been lost).
        let new_count = {
            let count = match sync_registry.ref_counts.get_mut(&handle) {
                Some(c) => c,
                None => {
                    info!(
                        "terminate_sync_internal: handle {} already gone (sync lost), skipping",
                        handle
                    );
                    return Ok(());
                }
            };
            *count = count.saturating_sub(1);
            *count
        };

        if new_count > 0 {
            info!(
                "terminate_sync_internal: handle {} still has {} active leases",
                handle, new_count
            );
            return Ok(());
        }

        // Final cleanup for this handle (count is 0).
        sync_registry.ref_counts.remove(&handle);
        sync_registry.event_subscribers.remove(&handle);
        sync_registry.active_syncs.remove(&broadcast_id);

        info!(
            "terminate_sync_internal: count reached 0, calling shim.terminate_sync for {}",
            handle
        );
        self.shim.lock().unwrap().pin_mut().terminate_sync(handle.into());
        Ok(())
    }

    fn subscribe_events_internal(
        &self,
        handle: SyncHandle,
    ) -> UnboundedReceiverStream<PeriodicAdvertisingSyncEvent> {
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

impl Default for PeriodicAdvertisingSyncManagerImpl {
    fn default() -> Self {
        Self::new()
    }
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const HCI_TIMEOUT_UNIT_MS: u128 = 10;

impl PeriodicAdvertisingSyncManager for PeriodicAdvertisingSyncManagerImpl {
    type Sync = PeriodicAdvertisingSyncImpl;

    fn create_sync(
        &self,
        params: PeriodicAdvertisingCreateSyncParameters,
    ) -> impl Future<Output = Result<Arc<Self::Sync>>> + Send {
        let broadcast_id = params.broadcast_id;
        let reg_id = u32::from(broadcast_id) as i32;
        let advertising_sid = params.advertising_sid;
        let addr = params.advertiser_addr;

        info!("create_sync: reg_id: {}, addr: {}", reg_id, params.advertiser_addr);

        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);

        let receiver = {
            let mut sync_registry = self.sync_registry.lock().unwrap();

            // Check if already active.
            if let Some(info) = sync_registry.active_syncs.get(&broadcast_id).cloned() {
                info!("create_sync: returning existing sync for broadcast_id {}", broadcast_id);
                let handle = info.sync_handle;
                *sync_registry.ref_counts.entry(handle).or_insert(0) += 1;
                return ready(Ok(Arc::new(PeriodicAdvertisingSyncImpl {
                    manager: Self::get_instance(),
                    info,
                })))
                .left_future();
            }

            let (sender, receiver) = oneshot::channel();

            // Check if already in progress.
            let senders_map = sync_registry.pending_requests.create_sync.entry(reg_id).or_default();
            if !senders_map.is_empty() {
                info!("create_sync: attaching to in-progress sync for reg_id {}", reg_id);
            } else {
                self.shim.lock().unwrap().pin_mut().create_sync(
                    params.advertising_sid.into(),
                    params.advertiser_addr,
                    params.advertiser_addr_type.into(),
                    params.skip,
                    (params.sync_timeout.as_millis() / HCI_TIMEOUT_UNIT_MS) as u16,
                    reg_id,
                );
            }
            senders_map.insert(request_id, sender);
            receiver
        };

        async move {
            let local_timeout = params.sync_timeout + DEFAULT_TIMEOUT;
            let result = match time::timeout(local_timeout, receiver).await {
                Ok(Ok(Ok(info))) => Ok(Arc::new(PeriodicAdvertisingSyncImpl {
                    manager: Self::get_instance(),
                    info,
                })),

                Ok(Ok(Err(hci_err))) => Err(hci_err),
                Ok(Err(_)) => Err(PeriodicAdvertisingSyncError::ChannelClosed),
                Err(_) => {
                    let _ = self.create_sync_cancel(advertising_sid, addr);
                    Err(PeriodicAdvertisingSyncError::Timeout)
                }
            };

            // Cleanup pending requests on any exit.
            let mut registry = self.sync_registry.lock().unwrap();
            if let Some(senders_map) = registry.pending_requests.create_sync.get_mut(&reg_id) {
                senders_map.remove(&request_id);
                if senders_map.is_empty() {
                    registry.pending_requests.create_sync.remove(&reg_id);
                }
            }

            if let Err(error) = &result {
                error!(
                    "create_sync failed: reg_id: {}, addr: {}, error: {:?}",
                    reg_id, addr, error
                );
            }
            result
        }
        .right_future()
    }

    fn create_sync_cancel(
        &self,
        advertising_sid: AdvertisingSid,
        advertiser_addr: Address,
    ) -> Result<()> {
        info!(
            "create_sync_cancel: advertising_sid: {:?}, advertiser_addr: {}",
            advertising_sid, advertiser_addr
        );
        self.shim
            .lock()
            .unwrap()
            .pin_mut()
            .create_sync_cancel(advertising_sid.into(), advertiser_addr);
        Ok(())
    }

    fn sync_transfer(
        &self,
        address: Address,
        service_data: u16,
        sync_handle: SyncHandle,
        pa_source: PaSource,
    ) -> impl Future<Output = Result<()>> + Send {
        info!(
            "sync_transfer: address: {}, service_data: {}, sync_handle: {}, pa_source: {:?}",
            address, service_data, sync_handle, pa_source
        );
        let (sender, receiver) = oneshot::channel();
        let mut is_pending = false;
        {
            let mut registry = self.sync_registry.lock().unwrap();
            match registry.pending_requests.sync_transfer.entry((address, pa_source)) {
                Entry::Vacant(entry) => {
                    entry.insert(sender);
                    self.shim.lock().unwrap().pin_mut().sync_transfer(
                        address,
                        service_data,
                        sync_handle.into(),
                        pa_source as i32,
                    );
                }
                Entry::Occupied(_) => {
                    is_pending = true;
                }
            }
        }

        let sync_registry = self.sync_registry.clone();
        async move {
            if is_pending {
                return Err(PeriodicAdvertisingSyncError::AlreadyInProgress);
            }
            let result = match time::timeout(DEFAULT_TIMEOUT, receiver).await {
                Ok(Ok(res)) => res,
                Ok(Err(_)) => Err(PeriodicAdvertisingSyncError::ChannelClosed),
                Err(_) => Err(PeriodicAdvertisingSyncError::Timeout),
            };
            if let Err(error) = &result {
                error!("sync_transfer failed: address: {}, error: {:?}", address, error);
                let mut registry = sync_registry.lock().unwrap();
                registry.pending_requests.sync_transfer.remove(&(address, pa_source));
            }
            result
        }
    }

    fn set_info_transfer(
        &self,
        address: Address,
        service_data: u16,
        advertising_handle: u8,
        pa_source: PaSource,
    ) -> impl Future<Output = Result<()>> + Send {
        info!(
            "set_info_transfer: address: {}, service_data: {}, advertising_handle: {}, pa_source: {:?}",
            address, service_data, advertising_handle, pa_source
        );

        let (sender, receiver) = oneshot::channel();
        let mut is_pending = false;
        {
            let mut registry = self.sync_registry.lock().unwrap();
            match registry.pending_requests.sync_transfer.entry((address, pa_source)) {
                Entry::Vacant(entry) => {
                    entry.insert(sender);
                    self.shim.lock().unwrap().pin_mut().set_info_transfer(
                        address,
                        service_data,
                        advertising_handle,
                        pa_source as i32,
                    );
                }
                Entry::Occupied(_) => {
                    is_pending = true;
                }
            }
        }

        let sync_registry = self.sync_registry.clone();
        async move {
            if is_pending {
                return Err(PeriodicAdvertisingSyncError::AlreadyInProgress);
            }
            let result = match time::timeout(DEFAULT_TIMEOUT, receiver).await {
                Ok(Ok(res)) => res,
                Ok(Err(_)) => Err(PeriodicAdvertisingSyncError::ChannelClosed),
                Err(_) => Err(PeriodicAdvertisingSyncError::Timeout),
            };
            if let Err(error) = &result {
                error!("set_info_transfer failed: address: {}, error: {:?}", address, error);
                let mut registry = sync_registry.lock().unwrap();
                registry.pending_requests.sync_transfer.remove(&(address, pa_source));
            }
            result
        }
    }
}

/// Implementation of the PeriodicAdvertisingSync lease.
#[derive(Debug)]
pub struct PeriodicAdvertisingSyncImpl {
    manager: Arc<PeriodicAdvertisingSyncManagerImpl>,
    info: PeriodicAdvertisingSyncInfo,
}

impl PeriodicAdvertisingSync for PeriodicAdvertisingSyncImpl {
    type EventStream = UnboundedReceiverStream<PeriodicAdvertisingSyncEvent>;

    fn handle(&self) -> SyncHandle {
        self.info.sync_handle
    }

    fn info(&self) -> &PeriodicAdvertisingSyncInfo {
        &self.info
    }

    fn subscribe_events(&self) -> Self::EventStream {
        self.manager.subscribe_events_internal(self.info.sync_handle)
    }
}

impl Drop for PeriodicAdvertisingSyncImpl {
    fn drop(&mut self) {
        let broadcast_id = BroadcastId::from_masked(self.info.reg_id as u32);
        let _ = self.manager.terminate_sync_internal(self.info.sync_handle, broadcast_id);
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
    use std::time::Duration;

    const TEST_SYNC_HANDLE_1: SyncHandle = SyncHandle::from_masked(1);
    const TEST_SYNC_HANDLE_2: SyncHandle = SyncHandle::from_masked(2);
    const TEST_BROADCAST_ID: BroadcastId = BroadcastId::from_masked(1);
    const TEST_ADVERTISING_SID: AdvertisingSid = AdvertisingSid::from_masked(1);

    async fn wait_for_condition<F>(mut predicate: F) -> bool
    where
        F: FnMut() -> bool,
    {
        for _ in 0..1000 {
            if predicate() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        false
    }

    fn create_test_pa_sync_params(
        broadcast_id: BroadcastId,
    ) -> PeriodicAdvertisingCreateSyncParameters {
        PeriodicAdvertisingCreateSyncParameters {
            broadcast_id,
            advertising_sid: TEST_ADVERTISING_SID,
            advertiser_addr_type: AddressType::PublicDeviceAddress,
            advertiser_addr: Address::default(),
            skip: 0,
            sync_timeout: Duration::from_secs(2),
        }
    }

    fn create_test_info_with_id(handle: SyncHandle, reg_id: i32) -> PeriodicAdvertisingSyncInfo {
        PeriodicAdvertisingSyncInfo {
            reg_id,
            sync_handle: handle,
            advertising_sid: AdvertisingSid::from_masked(1),
            advertiser_addr_type: AddressType::PublicDeviceAddress,
            advertiser_addr: Address::default(),
            advertiser_phy: 1,
            periodic_advertising_interval: Duration::from_millis(100),
        }
    }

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

        let mut stream1 = Box::pin(manager.subscribe_events_internal(TEST_SYNC_HANDLE_1));
        let mut stream2 = Box::pin(manager.subscribe_events_internal(TEST_SYNC_HANDLE_2));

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
        expect_that!(time::timeout(DEFAULT_TIMEOUT, stream2.next()).await, err(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_broadcast_event_removes_dropped_subscribers() {
        // Verify that the manager automatically cleans up and removes event subscribers that have
        // been dropped.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();

        {
            let _stream = manager.subscribe_events_internal(TEST_SYNC_HANDLE_1);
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
    async fn test_create_sync_removes_pending_request_on_timeout() {
        // Verify that a synchronization request that times out is properly removed from the
        // pending requests registry.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        let params = create_test_pa_sync_params(TEST_BROADCAST_ID);
        let reg_id = u32::from(TEST_BROADCAST_ID) as i32;

        // This will timeout because we don't trigger the FFI callback.
        let wait_time = DEFAULT_TIMEOUT + params.sync_timeout + Duration::from_secs(1);
        let result = time::timeout(wait_time, manager.create_sync(params)).await;

        expect_that!(result, ok(err(eq(&PeriodicAdvertisingSyncError::Timeout))));
        expect_that!(
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .create_sync
                .contains_key(&reg_id),
            is_false()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_create_sync_shared_increments_ref_count() {
        // Verify that creating a sync for an already active broadcast ID returns the same info
        // and increments the reference count.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        let info =
            create_test_info_with_id(TEST_SYNC_HANDLE_1, u32::from(TEST_BROADCAST_ID) as i32);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert(TEST_BROADCAST_ID, info.clone());
            sync_registry.ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
        }

        let params = create_test_pa_sync_params(TEST_BROADCAST_ID);

        let result = manager.create_sync(params).await;
        expect_that!(result, ok(anything()));

        expect_that!(
            manager.sync_registry.lock().unwrap().ref_counts.get(&TEST_SYNC_HANDLE_1),
            some(eq(&2))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_multiple_concurrent_waiters_for_same_id_are_all_satisfied() {
        // Verify that when multiple components concurrently request synchronization for the same
        // source, they all receive a valid lease when the underlying sync is established.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let params = create_test_pa_sync_params(TEST_BROADCAST_ID);

        // Start multiple concurrent sync requests.
        let mut handlers = Vec::new();
        for _ in 0..3 {
            let m = manager.clone();
            let p = params.clone();
            handlers.push(tokio::spawn(async move { m.create_sync(p).await }));
        }

        // Wait for all requests to register themselves in the pending queue.
        let reg_id = u32::from(TEST_BROADCAST_ID) as i32;
        let registered = wait_for_condition(|| {
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .create_sync
                .get(&reg_id)
                .map_or(0, |v| v.len())
                == 3
        })
        .await;
        expect_that!(registered, is_true());

        // Trigger the FFI callback.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(manager.sync_registry.clone());
        callbacks.on_periodic_advertising_sync_created(
            reg_id,
            crate::pdl::hci::HciStatus::Success.into(),
            TEST_SYNC_HANDLE_1.into(),
            TEST_ADVERTISING_SID.into(),
            AddressType::PublicDeviceAddress.into(),
            Address::default(),
            1,
            100,
        );

        // Verify all received a valid lease for the same handle.
        for h in handlers {
            let lease = h.await.expect("Join failed").expect("Should succeed");
            expect_that!(lease.handle(), eq(TEST_SYNC_HANDLE_1));
        }

        expect_that!(
            manager.sync_registry.lock().unwrap().ref_counts.get(&TEST_SYNC_HANDLE_1),
            some(eq(&3))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_drop_and_recreate_sync_race() {
        // Verify that restarting a synchronization immediately after dropping the last lease
        // correctly manages the reference count.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info =
            create_test_info_with_id(TEST_SYNC_HANDLE_1, u32::from(TEST_BROADCAST_ID) as i32);

        // 1. Setup an active sync with 1 lease.
        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert(TEST_BROADCAST_ID, info.clone());
            sync_registry.ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
        }

        // 2. Drop the lease and wait for the background cleanup task to finish.
        let lease = PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() };
        drop(lease);
        let cleared = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            !reg.ref_counts.contains_key(&TEST_SYNC_HANDLE_1)
                && !reg.active_syncs.contains_key(&TEST_BROADCAST_ID)
        })
        .await;
        expect_that!(cleared, is_true());

        // 3. Now start sync again. It should be recognized as a fresh request (pending).
        let params = create_test_pa_sync_params(TEST_BROADCAST_ID);
        let reg_id = u32::from(TEST_BROADCAST_ID) as i32;
        let create_fut = manager.create_sync(params);

        // Wrap in timeout and verify it remains pending (waiting for FFI).
        let result = time::timeout(Duration::from_millis(100), create_fut).await;
        expect_that!(result, err(anything())); // Should timeout as it is now pending.

        expect_that!(
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .create_sync
                .contains_key(&reg_id),
            is_true()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_ref_count_manages_physical_sync_lifecycle() {
        // Verify that physical synchronization is only stopped when the last lease is dropped.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, 1);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert(TEST_BROADCAST_ID, info.clone());
            sync_registry.ref_counts.insert(TEST_SYNC_HANDLE_1, 0);
        }

        // Create two leases manually.
        let lease1 =
            Arc::new(PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() });
        *manager.sync_registry.lock().unwrap().ref_counts.get_mut(&TEST_SYNC_HANDLE_1).unwrap() +=
            1;

        let _lease2 =
            Arc::new(PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() });
        *manager.sync_registry.lock().unwrap().ref_counts.get_mut(&TEST_SYNC_HANDLE_1).unwrap() +=
            1;

        // Drop first lease and yield control.
        drop(lease1);
        let reduced = wait_for_condition(|| {
            manager.sync_registry.lock().unwrap().ref_counts.get(&TEST_SYNC_HANDLE_1).copied()
                == Some(1)
        })
        .await;
        expect_that!(reduced, is_true());

        // Drop second lease and wait for full removal.
        drop(_lease2);
        let removed = wait_for_condition(|| {
            !manager.sync_registry.lock().unwrap().ref_counts.contains_key(&TEST_SYNC_HANDLE_1)
        })
        .await;
        expect_that!(removed, is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_drop_lease_after_sync_lost_is_ignored() {
        // Verify that if synchronization is lost, dropping leases is safe.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, 1);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert(TEST_BROADCAST_ID, info.clone());
            sync_registry.ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
        }
        let lease = PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() };

        // Simulate Sync Lost.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(manager.sync_registry.clone());
        callbacks.on_periodic_advertising_sync_lost(TEST_SYNC_HANDLE_1.into());

        // Drop lease and yield.
        drop(lease);
        let consistent = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            reg.active_syncs.is_empty() && reg.ref_counts.is_empty()
        })
        .await;
        expect_that!(consistent, is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_concurrent_drop_and_sync_lost() {
        // Verify race condition stability using yielding.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, 1);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert(TEST_BROADCAST_ID, info.clone());
            sync_registry.ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
        }
        let lease = PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() };

        let callbacks = PeriodicAdvertisingSyncCallbacks::new(manager.sync_registry.clone());
        let drop_task = tokio::spawn(async move { drop(lease) });
        let lost_task = tokio::spawn(async move {
            callbacks.on_periodic_advertising_sync_lost(TEST_SYNC_HANDLE_1.into())
        });

        let _ = tokio::join!(drop_task, lost_task);

        let cleaned = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            reg.active_syncs.is_empty() && reg.ref_counts.is_empty()
        })
        .await;
        expect_that!(cleaned, is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_create_sync_cancel_is_safe() {
        // Verify that create_sync_cancel can be called safely and returns Ok.
        let manager = PeriodicAdvertisingSyncManagerImpl::new();
        let result = manager.create_sync_cancel(TEST_ADVERTISING_SID, Address::default());
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_set_info_transfer_timeout_returns_error() {
        // Verify that a set info transfer operation correctly times out if the controller fails to
        // report completion within the expected window.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let address = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);

        let result = manager.set_info_transfer(address, 0, 0, PaSource::Local).await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::Timeout)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_timeout_returns_error() {
        // Verify that a sync transfer operation correctly times out if the controller fails to
        // report completion within the expected window.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info =
            create_test_info_with_id(TEST_SYNC_HANDLE_1, u32::from(TEST_BROADCAST_ID) as i32);
        let address = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);

        let result = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local).await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::Timeout)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_success() {
        // Verify that a sync transfer operation succeeds when the FFI callback is received.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info =
            create_test_info_with_id(TEST_SYNC_HANDLE_1, u32::from(TEST_BROADCAST_ID) as i32);
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let manager_clone = manager.clone();
        let lease_handle = tokio::spawn(async move {
            manager_clone.sync_transfer(address, 0, info.sync_handle, PaSource::Local).await
        });

        // Wait for the request to register in the pending queue.
        let registered = wait_for_condition(|| {
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .sync_transfer
                .contains_key(&(address, PaSource::Local))
        })
        .await;
        expect_that!(registered, is_true());

        // Trigger the FFI callback.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(manager.sync_registry.clone());
        callbacks.on_periodic_advertising_sync_transferred(1, 0, address);

        let result = lease_handle.await.expect("Join failed");
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_already_in_progress() {
        // Verify that a duplicate sync transfer operation returns AlreadyInProgress error.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let info =
            create_test_info_with_id(TEST_SYNC_HANDLE_1, u32::from(TEST_BROADCAST_ID) as i32);
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        // Start first transfer (active).
        let _transfer_fut1 = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local);

        // Attempt second concurrent transfer to the same address and source.
        let transfer_fut2 = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local);

        // Verify that the second transfer immediately returns AlreadyInProgress.
        let result = transfer_fut2.await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::AlreadyInProgress)));

        // Verify that the first request's sender is still in the map (not corrupted/cleared).
        let registry = manager.sync_registry.lock().unwrap();
        expect_that!(
            registry.pending_requests.sync_transfer.contains_key(&(address, PaSource::Local)),
            is_true()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_set_info_transfer_already_in_progress() {
        // Verify that a duplicate set info transfer operation returns AlreadyInProgress error.
        let manager = Arc::new(PeriodicAdvertisingSyncManagerImpl::new());
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        // Start first transfer (active).
        let _transfer_fut1 = manager.set_info_transfer(address, 0, 0, PaSource::Local);

        // Attempt second concurrent transfer to the same address and source.
        let transfer_fut2 = manager.set_info_transfer(address, 0, 0, PaSource::Local);

        // Verify that the second transfer immediately returns AlreadyInProgress.
        let result = transfer_fut2.await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::AlreadyInProgress)));

        // Verify that the first request's sender is still in the map (not corrupted/cleared).
        let registry = manager.sync_registry.lock().unwrap();
        expect_that!(
            registry.pending_requests.sync_transfer.contains_key(&(address, PaSource::Local)),
            is_true()
        );
    }
}
