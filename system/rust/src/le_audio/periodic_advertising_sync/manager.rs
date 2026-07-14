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
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::Address;
use crate::le_audio::periodic_advertising_sync::ffi::{
    PeriodicAdvertisingSyncCallbacks, inner_ffi as pa_ffi,
};
use crate::le_audio::periodic_advertising_sync::traits::{
    PaSource, PeriodicAdvertiser, PeriodicAdvertisingCreateSyncParameters, PeriodicAdvertisingSync,
    PeriodicAdvertisingSyncError, PeriodicAdvertisingSyncEvent, PeriodicAdvertisingSyncInfo,
    PeriodicAdvertisingSyncManager, RegId, Result, SyncHandle,
};
use crate::le_audio::types::HCI_TIMEOUT_UNIT_MS;

// Pending requests for the manager to process.
#[derive(Default)]
pub(super) struct PendingRequests {
    /// Maps (reg_id, advertiser) to map of sync_request_token -> sender.
    pub pending_create_sync_responders: HashMap<
        (RegId, PeriodicAdvertiser),
        HashMap<u64, oneshot::Sender<Result<PeriodicAdvertisingSyncInfo>>>,
    >,
    /// Maps PeriodicAdvertiser to the list of reg_ids waiting for it.
    pub hardware_sync_waiters: HashMap<PeriodicAdvertiser, Vec<RegId>>,
    /// Maps (peer Address, pa_source) to the sender for sync transfer operations.
    pub pending_sync_transfer_responders: HashMap<(Address, PaSource), oneshot::Sender<Result<()>>>,
}

// Registration information of periodic synchronization.
#[derive(Default)]
pub(super) struct SyncRegistry {
    /// Ongoing PA sync requests.
    pub pending_requests: PendingRequests,
    /// Currently established PA syncs by registration id and handle.
    pub active_syncs: HashMap<(RegId, SyncHandle), PeriodicAdvertisingSyncInfo>,
    /// Reference counts for sync handles.
    pub physical_ref_counts: HashMap<SyncHandle, usize>,
    /// Logical reference counts for registration ids and handles.
    pub logical_ref_counts: HashMap<(RegId, SyncHandle), usize>,
    /// Active event subscribers mapped by SyncHandle.
    pub event_subscribers:
        HashMap<SyncHandle, Vec<mpsc::UnboundedSender<PeriodicAdvertisingSyncEvent>>>,
}

impl SyncRegistry {
    /// Broadcasts an event to all subscribers of a specific handle.
    pub fn broadcast_event(&mut self, event: PeriodicAdvertisingSyncEvent) {
        let handle = event.sync_handle();
        if let Some(subscribers) = self.event_subscribers.get_mut(&handle) {
            subscribers.retain(|sender| match sender.send(event.clone()) {
                Ok(_) => true,
                Err(mpsc::error::SendError(_)) => false,
            });
        }
    }

    /// Fails all pending create sync requests for a specific registration ID and optional advertiser
    /// with an error.
    pub fn fail_pending_create(
        &mut self,
        reg_id: RegId,
        advertiser: Option<PeriodicAdvertiser>,
        error: PeriodicAdvertisingSyncError,
    ) {
        if let Some(adv) = advertiser {
            let key = (reg_id, adv);
            if let Some(senders_map) =
                self.pending_requests.pending_create_sync_responders.remove(&key)
            {
                for sender in senders_map.into_values() {
                    let _ = sender.send(Err(error.clone()));
                }
            }
        } else {
            let keys_to_remove: Vec<_> = self
                .pending_requests
                .pending_create_sync_responders
                .keys()
                .filter(|(id, _)| *id == reg_id)
                .cloned()
                .collect();

            for key in keys_to_remove {
                if let Some(senders_map) =
                    self.pending_requests.pending_create_sync_responders.remove(&key)
                {
                    for sender in senders_map.into_values() {
                        let _ = sender.send(Err(error.clone()));
                    }
                }
            }
        }
    }
}

/// Concrete implementation of PeriodicAdvertisingSyncManager using the FFI shim.
pub struct PeriodicAdvertisingSyncManagerImpl {
    shim: Mutex<UniquePtr<pa_ffi::BleScannerInterfaceShim>>,
    sync_registry: Arc<Mutex<SyncRegistry>>,
    weak_self: Weak<Self>,
}

impl fmt::Debug for PeriodicAdvertisingSyncManagerImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeriodicAdvertisingSyncManagerImpl").finish()
    }
}

static NEXT_SYNC_REQUEST_TOKEN: AtomicU64 = AtomicU64::new(0);

static GLOBAL_MANAGER: Lazy<Arc<PeriodicAdvertisingSyncManagerImpl>> = Lazy::new(|| {
    Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()))
});

impl PeriodicAdvertisingSyncManagerImpl {
    /// Returns the global instance of the manager.
    pub fn get_instance() -> Arc<Self> {
        GLOBAL_MANAGER.clone()
    }

    /// Creates a new `PeriodicAdvertisingSyncManager` instance.
    fn new(weak_self: Weak<Self>) -> Self {
        let shim = Mutex::new(pa_ffi::get_ble_scanner_interface_shim());
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));

        let callbacks = Box::new(PeriodicAdvertisingSyncCallbacks::new(
            sync_registry.clone(),
            weak_self.clone(),
        ));
        const SCANNER_CLIENT_ID_LE_AUDIO: u8 = 0x01;
        shim.lock()
            .unwrap()
            .pin_mut()
            .register_callbacks_native(callbacks, SCANNER_CLIENT_ID_LE_AUDIO);

        Self { shim, sync_registry, weak_self }
    }

    fn terminate_sync_internal(&self, handle: SyncHandle, reg_id: RegId) -> Result<()> {
        log::info!("terminate_sync_internal: handle: {}, reg_id: {}", handle, reg_id);
        let mut sync_registry = self.sync_registry.lock().unwrap();

        // 1. Decrement logical reference count for this (reg_id, handle).
        let new_logical_count = {
            let count = match sync_registry.logical_ref_counts.get_mut(&(reg_id, handle)) {
                Some(c) => c,
                None => {
                    log::info!(
                        "terminate_sync_internal: (reg_id {}, handle {}) not found in \
                         logical_ref_counts",
                        reg_id,
                        handle
                    );
                    return Ok(());
                }
            };
            *count = count.saturating_sub(1);
            *count
        };

        if new_logical_count == 0 {
            log::info!(
                "terminate_sync_internal: logical count for (reg_id {}, handle {}) \
                 reached 0, removing from active_syncs",
                reg_id,
                handle
            );
            sync_registry.logical_ref_counts.remove(&(reg_id, handle));
            sync_registry.active_syncs.remove(&(reg_id, handle));
        }

        // 2. Decrement physical reference count for this handle.
        let new_physical_count = {
            let count = match sync_registry.physical_ref_counts.get_mut(&handle) {
                Some(c) => c,
                None => {
                    log::info!(
                        "terminate_sync_internal: handle {} already gone \
                         (sync lost), skipping physical termination",
                        handle
                    );
                    return Ok(());
                }
            };
            *count = count.saturating_sub(1);
            *count
        };

        if new_physical_count > 0 {
            log::info!(
                "terminate_sync_internal: handle {} still has {} active \
                 physical leases",
                handle,
                new_physical_count
            );
            return Ok(());
        }

        // 3. Final physical cleanup (physical count is 0).
        sync_registry.physical_ref_counts.remove(&handle);
        sync_registry.event_subscribers.remove(&handle);

        log::info!(
            "terminate_sync_internal: physical count reached 0, calling \
             shim.terminate_sync for {}",
            handle
        );
        self.shim.lock().unwrap().pin_mut().terminate_sync(handle.into());
        Ok(())
    }

    pub(super) fn force_terminate_sync(&self, handle: SyncHandle, reg_id: RegId) {
        log::info!("force_terminate_sync: handle: {}, reg_id: {}", handle, reg_id);
        let mut sync_registry = self.sync_registry.lock().unwrap();
        sync_registry.active_syncs.remove(&(reg_id, handle));
        sync_registry.physical_ref_counts.remove(&handle);
        sync_registry.event_subscribers.remove(&handle);
        sync_registry.logical_ref_counts.remove(&(reg_id, handle));
        self.shim.lock().unwrap().pin_mut().terminate_sync(handle.into());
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
        Self::new(Weak::new())
    }
}

struct CreateSyncGuard {
    manager: Weak<PeriodicAdvertisingSyncManagerImpl>,
    reg_id: RegId,
    sync_request_token: u64,
    advertiser: PeriodicAdvertiser,
    completed: bool,
}

impl Drop for CreateSyncGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Some(manager) = self.manager.upgrade() {
            let mut registry = manager.sync_registry.lock().unwrap();
            let key = self.advertiser;
            let create_sync_key = (self.reg_id, self.advertiser);

            // 1. Remove from pending_requests.
            let mut reg_id_source_empty = false;
            if let Some(senders_map) =
                registry.pending_requests.pending_create_sync_responders.get_mut(&create_sync_key)
            {
                senders_map.remove(&self.sync_request_token);
                if senders_map.is_empty() {
                    registry
                        .pending_requests
                        .pending_create_sync_responders
                        .remove(&create_sync_key);
                    reg_id_source_empty = true;
                }
            }

            // 2. If this reg_id has no more pending requests for this source,
            // remove it from hardware_sync_waiters.
            if reg_id_source_empty {
                let mut should_cancel = false;
                if let Some(waiters) = registry.pending_requests.hardware_sync_waiters.get_mut(&key)
                {
                    waiters.retain(|&id| id != self.reg_id);
                    if waiters.is_empty() {
                        registry.pending_requests.hardware_sync_waiters.remove(&key);
                        should_cancel = true;
                    }
                }

                if should_cancel {
                    // Last waiter dropped, cancel the sync.
                    drop(registry);
                    let _ = manager.create_sync_cancel(self.advertiser);
                }
            }
        }
    }
}

struct SyncTransferGuard {
    registry: Arc<Mutex<SyncRegistry>>,
    address: Address,
    pa_source: PaSource,
    completed: bool,
}

impl Drop for SyncTransferGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut registry = self.registry.lock().unwrap();
            registry
                .pending_requests
                .pending_sync_transfer_responders
                .remove(&(self.address, self.pa_source));
        }
    }
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

impl PeriodicAdvertisingSyncManager for PeriodicAdvertisingSyncManagerImpl {
    type Sync = PeriodicAdvertisingSyncImpl;

    fn create_sync(
        &self,
        reg_id: RegId,
        params: PeriodicAdvertisingCreateSyncParameters,
    ) -> impl Future<Output = Result<Arc<Self::Sync>>> + Send {
        let advertiser = params.advertiser;

        let sync_request_token = NEXT_SYNC_REQUEST_TOKEN.fetch_add(1, Ordering::Relaxed);

        log::info!(
            "create_sync: reg_id: {}, token: {}, advertiser: {:?}",
            reg_id,
            sync_request_token,
            advertiser
        );

        let (receiver, _guard) = {
            let mut sync_registry = self.sync_registry.lock().unwrap();

            // 1. Check if already active.
            let existing_info = sync_registry
                .active_syncs
                .values()
                .find(|info| info.advertiser == advertiser)
                .cloned();

            if let Some(info) = existing_info {
                log::info!(
                    "create_sync: token: {}, returning existing sync for reg_id {}",
                    sync_request_token,
                    reg_id
                );
                let handle = info.sync_handle;

                // Increment physical reference count.
                *sync_registry.physical_ref_counts.entry(handle).or_insert(0) += 1;

                // Increment logical reference count for THIS reg_id and handle.
                *sync_registry.logical_ref_counts.entry((reg_id, handle)).or_insert(0) += 1;

                // Resolve registration ID mismatch.
                let mut info_clone = info.clone();
                info_clone.reg_id = reg_id;
                sync_registry.active_syncs.insert((reg_id, handle), info_clone.clone());

                return ready(Ok(Arc::new(PeriodicAdvertisingSyncImpl {
                    manager: self.weak_self.upgrade().unwrap(),
                    info: info_clone,
                })))
                .left_future();
            }

            // Create a new pending request.
            let (sender, receiver) = oneshot::channel();

            // Add this sender to the (reg_id, advertiser) -> sync_request_token pending map.
            sync_registry
                .pending_requests
                .pending_create_sync_responders
                .entry((reg_id, advertiser))
                .or_default()
                .insert(sync_request_token, sender);

            // 2. Check if an FFI call is already in progress for this physical sync source.
            let mut ffi_needed = false;
            let waiters = sync_registry
                .pending_requests
                .hardware_sync_waiters
                .entry(advertiser)
                .or_insert_with(|| {
                    ffi_needed = true;
                    Vec::new()
                });

            // Append to the waiters list if not already present.
            if !waiters.contains(&reg_id) {
                waiters.push(reg_id);
            }

            if ffi_needed {
                log::info!(
                    "create_sync: token: {}, No ongoing hardware sync for {:?}, calling \
                     shim.create_sync",
                    sync_request_token,
                    advertiser
                );
                self.shim.lock().unwrap().pin_mut().create_sync(
                    advertiser.advertising_sid.into(),
                    &advertiser.advertiser_addr,
                    advertiser.advertiser_addr_type.into(),
                    params.skip,
                    (params.sync_timeout.as_millis() / (HCI_TIMEOUT_UNIT_MS as u128)) as u16,
                    i32::from(reg_id),
                );
            } else {
                log::info!(
                    "create_sync: token: {}, Attaching to ongoing hardware sync for \
                     {:?}",
                    sync_request_token,
                    advertiser
                );
            }

            // Instantiate the CreateSyncGuard.
            let guard = CreateSyncGuard {
                manager: self.weak_self.clone(),
                reg_id,
                sync_request_token,
                advertiser,
                completed: false,
            };

            (receiver, guard)
        };

        async move {
            // Capture the guard to ensure it remains alive during the future execution.
            let mut guard = _guard;
            let local_timeout = params.sync_timeout + DEFAULT_TIMEOUT;

            let result = match time::timeout(local_timeout, receiver).await {
                Ok(Ok(Ok(info))) => {
                    guard.completed = true;
                    Ok(Arc::new(PeriodicAdvertisingSyncImpl {
                        manager: self.weak_self.upgrade().unwrap(),
                        info,
                    }))
                }
                Ok(Ok(Err(hci_err))) => {
                    guard.completed = true;
                    Err(hci_err)
                }
                Ok(Err(_)) => {
                    guard.completed = true; // Channel closed is an explicit finish
                    Err(PeriodicAdvertisingSyncError::ChannelClosed)
                }
                Err(_) => {
                    // Guard will drop here and trigger CreateSyncGuard::drop
                    Err(PeriodicAdvertisingSyncError::Timeout)
                }
            };

            if let Err(error) = &result {
                log::error!(
                    "create_sync failed: reg_id: {}, advertiser: {:?}, error: {:?}",
                    reg_id,
                    advertiser,
                    error
                );
            }
            result
        }
        .right_future()
    }

    fn create_sync_cancel(&self, advertiser: PeriodicAdvertiser) -> Result<()> {
        log::info!("create_sync_cancel: advertiser: {:?}", advertiser);
        self.shim.lock().unwrap().pin_mut().create_sync_cancel(
            advertiser.advertising_sid.into(),
            &advertiser.advertiser_addr,
            advertiser.advertiser_addr_type.into(),
        );
        Ok(())
    }

    fn sync_transfer(
        &self,
        address: Address,
        service_data: u16,
        sync_handle: SyncHandle,
        pa_source: PaSource,
    ) -> impl Future<Output = Result<()>> + Send {
        log::info!(
            "sync_transfer: address: {}, service_data: {}, sync_handle: {}, \
             pa_source: {:?}",
            address,
            service_data,
            sync_handle,
            pa_source
        );
        let (sender, receiver) = oneshot::channel();
        let mut is_pending = false;
        {
            let mut registry = self.sync_registry.lock().unwrap();
            match registry
                .pending_requests
                .pending_sync_transfer_responders
                .entry((address, pa_source))
            {
                Entry::Vacant(entry) => {
                    entry.insert(sender);
                    self.shim.lock().unwrap().pin_mut().sync_transfer(
                        &address,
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

        let guard = SyncTransferGuard {
            registry: self.sync_registry.clone(),
            address,
            pa_source,
            completed: is_pending,
        };

        async move {
            let mut guard = guard;
            if is_pending {
                return Err(PeriodicAdvertisingSyncError::AlreadyInProgress);
            }
            let result = match time::timeout(DEFAULT_TIMEOUT, receiver).await {
                Ok(Ok(res)) => res,
                Ok(Err(_)) => Err(PeriodicAdvertisingSyncError::ChannelClosed),
                Err(_) => Err(PeriodicAdvertisingSyncError::Timeout),
            };
            if let Err(error) = &result {
                log::error!("sync_transfer failed: address: {}, error: {:?}", address, error);
            } else {
                guard.completed = true;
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
        log::info!(
            "set_info_transfer: address: {}, service_data: {}, \
             advertising_handle: {}, pa_source: {:?}",
            address,
            service_data,
            advertising_handle,
            pa_source
        );

        let (sender, receiver) = oneshot::channel();
        let mut is_pending = false;
        {
            let mut registry = self.sync_registry.lock().unwrap();
            match registry
                .pending_requests
                .pending_sync_transfer_responders
                .entry((address, pa_source))
            {
                Entry::Vacant(entry) => {
                    entry.insert(sender);
                    self.shim.lock().unwrap().pin_mut().set_info_transfer(
                        &address,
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

        let guard = SyncTransferGuard {
            registry: self.sync_registry.clone(),
            address,
            pa_source,
            completed: is_pending,
        };

        async move {
            let mut guard = guard;
            if is_pending {
                return Err(PeriodicAdvertisingSyncError::AlreadyInProgress);
            }
            let result = match time::timeout(DEFAULT_TIMEOUT, receiver).await {
                Ok(Ok(res)) => res,
                Ok(Err(_)) => Err(PeriodicAdvertisingSyncError::ChannelClosed),
                Err(_) => Err(PeriodicAdvertisingSyncError::Timeout),
            };
            if let Err(error) = &result {
                log::error!("set_info_transfer failed: address: {}, error: {:?}", address, error);
            } else {
                guard.completed = true;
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
        let _ = self.manager.terminate_sync_internal(self.info.sync_handle, self.info.reg_id);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use futures::StreamExt;
    use googletest::prelude::*;
    use tokio::task;

    use crate::Address;
    use crate::le_audio::periodic_advertising_sync::traits::AdvertisingSid;
    use crate::pdl::hci::{AddressType, HciStatus};
    use std::time::Duration;

    const TEST_SYNC_HANDLE_1: SyncHandle = SyncHandle::from_masked(1);
    const TEST_SYNC_HANDLE_2: SyncHandle = SyncHandle::from_masked(2);
    const TEST_REG_ID: RegId = RegId::new(1);
    const TEST_ADVERTISING_SID: AdvertisingSid = AdvertisingSid::from_masked(1);

    async fn wait_for_condition<F>(mut predicate: F) -> bool
    where
        F: FnMut() -> bool,
    {
        for _ in 0..1000 {
            if predicate() {
                return true;
            }
            task::yield_now().await;
        }
        false
    }

    fn create_test_pa_sync_params() -> PeriodicAdvertisingCreateSyncParameters {
        PeriodicAdvertisingCreateSyncParameters {
            advertiser: PeriodicAdvertiser {
                advertising_sid: TEST_ADVERTISING_SID,
                advertiser_addr_type: AddressType::PublicDeviceAddress,
                advertiser_addr: Address::default(),
            },
            skip: 0,
            sync_timeout: Duration::from_secs(2),
        }
    }

    fn create_test_info_with_id(handle: SyncHandle, reg_id: RegId) -> PeriodicAdvertisingSyncInfo {
        PeriodicAdvertisingSyncInfo {
            reg_id,
            sync_handle: handle,
            advertiser: PeriodicAdvertiser {
                advertising_sid: AdvertisingSid::from_masked(1),
                advertiser_addr_type: AddressType::PublicDeviceAddress,
                advertiser_addr: Address::default(),
            },
            advertiser_phy: 1,
            periodic_advertising_interval: Duration::from_millis(100),
        }
    }

    #[googletest::test]
    fn test_new_initializes_manager_with_valid_shim() {
        // Verify that creating a new manager correctly initializes the underlying FFI shim.
        let manager = PeriodicAdvertisingSyncManagerImpl::new(Weak::new());
        expect_that!(manager.shim.lock().unwrap().is_null(), is_false());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_broadcast_event_reaches_relevant_subscribers_only() {
        // Verify that events are only delivered to subscribers of the specific handle.
        let manager = PeriodicAdvertisingSyncManagerImpl::new(Weak::new());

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
        let manager = PeriodicAdvertisingSyncManagerImpl::new(Weak::new());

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
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let params = create_test_pa_sync_params();
        let advertiser = params.advertiser;

        // This will timeout because we don't trigger the FFI callback.
        let wait_time = DEFAULT_TIMEOUT + params.sync_timeout + Duration::from_secs(1);
        let result = time::timeout(wait_time, manager.create_sync(TEST_REG_ID, params)).await;

        expect_that!(result, ok(err(eq(&PeriodicAdvertisingSyncError::Timeout))));
        let create_sync_key = (TEST_REG_ID, advertiser);
        expect_that!(
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .pending_create_sync_responders
                .contains_key(&create_sync_key),
            is_false()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_create_sync_shared_increments_ref_count() {
        // Verify that creating a sync for an already active reg id returns the same info
        // and increments the reference count.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), info.clone());
            sync_registry.physical_ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
            sync_registry.logical_ref_counts.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), 1);
        }

        let params = create_test_pa_sync_params();

        let result = manager.create_sync(TEST_REG_ID, params).await;
        expect_that!(result, ok(anything()));

        expect_that!(
            manager.sync_registry.lock().unwrap().physical_ref_counts.get(&TEST_SYNC_HANDLE_1),
            some(eq(&2))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_multiple_concurrent_waiters_for_same_reg_id_are_all_satisfied() {
        // Verify that when multiple components concurrently request synchronization for the same
        // source, they all receive a valid lease when the underlying sync is established.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let params = create_test_pa_sync_params();
        let advertiser = params.advertiser;

        // Start multiple concurrent sync requests.
        let mut handlers = Vec::new();
        for _ in 0..3 {
            let m = manager.clone();
            let p = params.clone();
            handlers.push(tokio::spawn(async move { m.create_sync(TEST_REG_ID, p).await }));
        }

        // Wait for all requests to register themselves in the pending queue.
        let registered = wait_for_condition(|| {
            let key = (TEST_REG_ID, advertiser);
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .pending_create_sync_responders
                .get(&key)
                .map_or(0, |v| v.len())
                == 3
        })
        .await;
        expect_that!(registered, is_true());

        // Trigger the FFI callback.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );
        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            crate::pdl::hci::HciStatus::Success.into(),
            TEST_SYNC_HANDLE_1.into(),
            TEST_ADVERTISING_SID.into(),
            AddressType::PublicDeviceAddress.into(),
            &Address::default(),
            1,
            100,
        );

        // Verify all received a valid lease for the same handle.
        let mut _leases = Vec::new();
        for h in handlers {
            let lease = h.await.expect("Join failed").expect("Should succeed");
            expect_that!(lease.handle(), eq(TEST_SYNC_HANDLE_1));
            _leases.push(lease);
        }

        expect_that!(
            manager.sync_registry.lock().unwrap().physical_ref_counts.get(&TEST_SYNC_HANDLE_1),
            some(eq(&3))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_drop_and_recreate_sync_race() {
        // Verify that restarting a synchronization immediately after dropping the last lease
        // correctly manages the reference count.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);

        // 1. Setup an active sync with 1 lease.
        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), info.clone());
            sync_registry.physical_ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
            sync_registry.logical_ref_counts.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), 1);
        }

        // 2. Drop the lease and wait for the background cleanup task to finish.
        let lease = PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() };
        drop(lease);
        let cleared = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            !reg.physical_ref_counts.contains_key(&TEST_SYNC_HANDLE_1)
                && !reg.active_syncs.contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE_1))
        })
        .await;
        expect_that!(cleared, is_true());

        // 3. Now start sync again. It should be recognized as a fresh request (pending).
        let params = create_test_pa_sync_params();
        let create_fut = manager.create_sync(TEST_REG_ID, params.clone());

        // Verify it is registered in pending_requests immediately.
        let create_sync_key = (TEST_REG_ID, params.advertiser);
        expect_that!(
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .pending_create_sync_responders
                .contains_key(&create_sync_key),
            is_true()
        );

        // Wrap in timeout and verify it remains pending (waiting for FFI).
        let result = time::timeout(Duration::from_millis(100), create_fut).await;
        expect_that!(result, err(anything())); // Should timeout as it is now pending.
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_ref_count_manages_physical_sync_lifecycle() {
        // Verify that physical synchronization is only stopped when the last lease is dropped.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), info.clone());
            sync_registry.physical_ref_counts.insert(TEST_SYNC_HANDLE_1, 0);
            sync_registry.logical_ref_counts.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), 0);
        }

        // Create two leases manually.
        let lease1 =
            Arc::new(PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() });
        {
            let mut reg = manager.sync_registry.lock().unwrap();
            *reg.physical_ref_counts.get_mut(&TEST_SYNC_HANDLE_1).unwrap() += 1;
            *reg.logical_ref_counts.get_mut(&(TEST_REG_ID, TEST_SYNC_HANDLE_1)).unwrap() += 1;
        }

        let _lease2 =
            Arc::new(PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() });
        {
            let mut reg = manager.sync_registry.lock().unwrap();
            *reg.physical_ref_counts.get_mut(&TEST_SYNC_HANDLE_1).unwrap() += 1;
            *reg.logical_ref_counts.get_mut(&(TEST_REG_ID, TEST_SYNC_HANDLE_1)).unwrap() += 1;
        }

        // Drop first lease and yield control.
        drop(lease1);
        let reduced = wait_for_condition(|| {
            manager
                .sync_registry
                .lock()
                .unwrap()
                .physical_ref_counts
                .get(&TEST_SYNC_HANDLE_1)
                .copied()
                == Some(1)
        })
        .await;
        expect_that!(reduced, is_true());

        // Drop second lease and wait for full removal.
        drop(_lease2);
        let removed = wait_for_condition(|| {
            !manager
                .sync_registry
                .lock()
                .unwrap()
                .physical_ref_counts
                .contains_key(&TEST_SYNC_HANDLE_1)
        })
        .await;
        expect_that!(removed, is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_drop_lease_after_sync_lost_is_ignored() {
        // Verify that if synchronization is lost, dropping leases is safe.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), info.clone());
            sync_registry.physical_ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
            sync_registry.logical_ref_counts.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), 1);
        }
        let lease = PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() };

        // Simulate Sync Lost.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );
        callbacks.on_periodic_advertising_sync_lost(TEST_SYNC_HANDLE_1.into());

        // Drop lease and yield.
        drop(lease);
        let consistent = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            reg.active_syncs.is_empty() && reg.physical_ref_counts.is_empty()
        })
        .await;
        expect_that!(consistent, is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_concurrent_drop_and_sync_lost() {
        // Verify race condition stability using yielding.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);

        {
            let mut sync_registry = manager.sync_registry.lock().unwrap();
            sync_registry.active_syncs.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), info.clone());
            sync_registry.physical_ref_counts.insert(TEST_SYNC_HANDLE_1, 1);
            sync_registry.logical_ref_counts.insert((TEST_REG_ID, TEST_SYNC_HANDLE_1), 1);
        }
        let lease = PeriodicAdvertisingSyncImpl { manager: manager.clone(), info: info.clone() };

        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );
        let drop_task = tokio::spawn(async move { drop(lease) });
        let lost_task = tokio::spawn(async move {
            callbacks.on_periodic_advertising_sync_lost(TEST_SYNC_HANDLE_1.into())
        });

        let _ = tokio::join!(drop_task, lost_task);

        let cleaned = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            reg.active_syncs.is_empty() && reg.physical_ref_counts.is_empty()
        })
        .await;
        expect_that!(cleaned, is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_create_sync_cancel_is_safe() {
        // Verify that create_sync_cancel can be called safely and returns Ok.
        let manager = PeriodicAdvertisingSyncManagerImpl::new(Weak::new());
        let advertiser = PeriodicAdvertiser {
            advertising_sid: TEST_ADVERTISING_SID,
            advertiser_addr_type: AddressType::PublicDeviceAddress,
            advertiser_addr: Address::default(),
        };
        let result = manager.create_sync_cancel(advertiser);
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_set_info_transfer_timeout_returns_error() {
        // Verify that a set info transfer operation correctly times out if the controller fails to
        // report completion within the expected window.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let address = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);

        let result = manager.set_info_transfer(address, 0, 0, PaSource::Local).await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::Timeout)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_timeout_returns_error() {
        // Verify that a sync transfer operation correctly times out if the controller fails to
        // report completion within the expected window.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);
        let address = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);

        let result = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local).await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::Timeout)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_success() {
        // Verify that a sync transfer operation succeeds when the FFI callback is received.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);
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
                .pending_sync_transfer_responders
                .contains_key(&(address, PaSource::Local))
        })
        .await;
        expect_that!(registered, is_true());

        // Trigger the FFI callback.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );
        callbacks.on_periodic_advertising_sync_transferred(1, 0, &address);

        let result = lease_handle.await.expect("Join failed");
        expect_that!(result, ok(anything()));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_already_in_progress() {
        // Verify that a duplicate sync transfer operation returns AlreadyInProgress error.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        // Start first transfer (active).
        let _transfer_fut1 = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local);

        // Attempt second concurrent transfer to the same address and source (will be blocked).
        let transfer_fut2 = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local);

        // Drop the duplicate/blocked transfer request future without awaiting it.
        // This drops the second request's SyncTransferGuard.
        drop(transfer_fut2);

        // Verify that dropping the duplicate request's guard did NOT clear/corrupt the first
        // request's map entry.
        {
            let registry = manager.sync_registry.lock().unwrap();
            expect_that!(
                registry
                    .pending_requests
                    .pending_sync_transfer_responders
                    .contains_key(&(address, PaSource::Local)),
                is_true()
            );
        }

        // Re-attempt a third concurrent transfer, which should STILL be blocked.
        let transfer_fut3 = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local);
        let result = transfer_fut3.await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::AlreadyInProgress)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_create_sync_cancel_on_cancellation() {
        // Verify that dropping the future (cancellation) before callback
        // triggers create_sync_cancel.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let params = create_test_pa_sync_params();

        // Start a create_sync request.
        let create_fut = manager.create_sync(TEST_REG_ID, params.clone());

        // Drop it by wrapping in a very short timeout that we expect to expire.
        let result = time::timeout(Duration::from_millis(10), create_fut).await;
        expect_that!(result, err(anything())); // Expect timeout error.

        // Wait for background tasks/yield.
        task::yield_now().await;

        // Verify that the request is removed from pending_requests.
        let registry = manager.sync_registry.lock().unwrap();
        let create_sync_key = (TEST_REG_ID, params.advertiser);
        expect_that!(
            registry.pending_requests.pending_create_sync_responders.contains_key(&create_sync_key),
            is_false()
        );
        expect_that!(
            registry.pending_requests.hardware_sync_waiters.contains_key(&params.advertiser),
            is_false()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_set_info_transfer_already_in_progress() {
        // Verify that a duplicate set info transfer operation returns AlreadyInProgress error.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        // Start first transfer (active).
        let _transfer_fut1 = manager.set_info_transfer(address, 0, 0, PaSource::Local);

        // Attempt second concurrent transfer (will be blocked).
        let transfer_fut2 = manager.set_info_transfer(address, 0, 0, PaSource::Local);

        // Drop the duplicate/blocked transfer request future without awaiting it.
        // This drops the second request's SyncTransferGuard.
        drop(transfer_fut2);

        // Verify that dropping the duplicate request's guard did NOT clear/corrupt the first
        // request's map entry.
        {
            let registry = manager.sync_registry.lock().unwrap();
            expect_that!(
                registry
                    .pending_requests
                    .pending_sync_transfer_responders
                    .contains_key(&(address, PaSource::Local)),
                is_true()
            );
        }

        // Re-attempt a third concurrent transfer, which should STILL be blocked.
        let transfer_fut3 = manager.set_info_transfer(address, 0, 0, PaSource::Local);
        let result = transfer_fut3.await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::AlreadyInProgress)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_orphan_sync_is_terminated() {
        // Verify that a success callback without pending waiters triggers
        // force_terminate_sync immediately.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));

        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );

        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        // Trigger callbacks with no waiters registered in hardware_sync_waiters
        // or pending_requests.
        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            HciStatus::Success.into(),
            TEST_SYNC_HANDLE_1.into(),
            TEST_ADVERTISING_SID.into(),
            AddressType::PublicDeviceAddress.into(),
            &address,
            1,
            100,
        );

        // Since it was an orphan sync, the callbacks should have immediately
        // called manager.force_terminate_sync.
        // This removes it from active_syncs, ref_counts, logical_ref_counts, and event_subscribers.
        let registry = manager.sync_registry.lock().unwrap();
        expect_that!(
            registry.active_syncs.contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE_1)),
            is_false()
        );
        expect_that!(registry.physical_ref_counts.contains_key(&TEST_SYNC_HANDLE_1), is_false());
        expect_that!(
            registry.logical_ref_counts.contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE_1)),
            is_false()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_concurrent_create_sync_different_reg_ids_shares_ffi_request() {
        // Verify that making concurrent requests to the same physical source with different reg_ids
        // issues only one FFI request and satisfies all waiters upon callback.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let params = create_test_pa_sync_params();
        let address = params.advertiser.advertiser_addr;

        // Start first request under reg_id 1.
        let create_fut1 = manager.create_sync(RegId::new(1), params.clone());

        // Start second request under reg_id 2 (same physical source, different reg_id).
        let create_fut2 = manager.create_sync(RegId::new(2), params.clone());

        // Wait for both to be registered in pending_requests.
        let registered = wait_for_condition(|| {
            let reg = manager.sync_registry.lock().unwrap();
            let key1 = (RegId::new(1), params.advertiser);
            let key2 = (RegId::new(2), params.advertiser);
            reg.pending_requests.pending_create_sync_responders.contains_key(&key1)
                && reg.pending_requests.pending_create_sync_responders.contains_key(&key2)
                && reg.pending_requests.hardware_sync_waiters.get(&params.advertiser)
                    == Some(&vec![RegId::new(1), RegId::new(2)])
        })
        .await;
        expect_that!(registered, is_true());

        // Trigger FFI callback.
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );
        callbacks.on_periodic_advertising_sync_created(
            1, // Callback reg_id (original requesting reg_id)
            HciStatus::Success.into(),
            TEST_SYNC_HANDLE_1.into(),
            TEST_ADVERTISING_SID.into(),
            AddressType::PublicDeviceAddress.into(),
            &address,
            1,
            100,
        );

        // Both futures should resolve successfully to a valid lease.
        let lease1 = create_fut1.await.expect("Lease 1 should succeed");
        let lease2 = create_fut2.await.expect("Lease 2 should succeed");

        expect_that!(lease1.handle(), eq(TEST_SYNC_HANDLE_1));
        expect_that!(lease2.handle(), eq(TEST_SYNC_HANDLE_1));

        // Verify registration state in manager.
        let reg = manager.sync_registry.lock().unwrap();
        // Both reg_ids should be active.
        expect_that!(
            reg.active_syncs.contains_key(&(RegId::new(1), TEST_SYNC_HANDLE_1)),
            is_true()
        );
        expect_that!(
            reg.active_syncs.contains_key(&(RegId::new(2), TEST_SYNC_HANDLE_1)),
            is_true()
        );

        // Check logical ref counts.
        expect_that!(
            reg.logical_ref_counts.get(&(RegId::new(1), TEST_SYNC_HANDLE_1)),
            some(eq(&1))
        );
        expect_that!(
            reg.logical_ref_counts.get(&(RegId::new(2), TEST_SYNC_HANDLE_1)),
            some(eq(&1))
        );

        // Physical ref count should be 2 (1 from each unique future lease).
        expect_that!(reg.physical_ref_counts.get(&TEST_SYNC_HANDLE_1), some(eq(&2)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_create_sync_fails_fast_on_invalid_callback_handle() {
        // Verify that when the controller returns an invalid sync handle in callback,
        // the manager immediately fails all pending oneshot senders associated with that reg_id
        // rather than waiting for a timeout.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let params = create_test_pa_sync_params();

        let create_sync_key = (TEST_REG_ID, params.advertiser);

        // Start a create_sync request.
        let create_fut = manager.create_sync(TEST_REG_ID, params);

        // Wait for it to register in the pending queue.
        let registered = wait_for_condition(|| {
            manager
                .sync_registry
                .lock()
                .unwrap()
                .pending_requests
                .pending_create_sync_responders
                .contains_key(&create_sync_key)
        })
        .await;
        expect_that!(registered, is_true());

        // Trigger the FFI callback with an invalid sync handle (0xffff violates the mask 0xeff).
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );
        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            HciStatus::Success.into(),
            0xffff, // Invalid sync handle
            TEST_ADVERTISING_SID.into(),
            AddressType::PublicDeviceAddress.into(),
            &Address::default(),
            1,
            100,
        );

        // Verify that the future immediately resolves to Err(InvalidHandle) (fails fast).
        let result = create_fut.await;
        expect_that!(result, err(eq(&PeriodicAdvertisingSyncError::InvalidHandle)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_sync_transfer_cancellation_does_not_leak() {
        // Verify that dropping the future (cancellation) of sync_transfer before completion
        // removes the entry from pending_requests.pending_sync_transfer_responders.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let info = create_test_info_with_id(TEST_SYNC_HANDLE_1, TEST_REG_ID);
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let transfer_fut = manager.sync_transfer(address, 0, info.sync_handle, PaSource::Local);

        // Wrap it in a very short timeout to drop it.
        let result = time::timeout(Duration::from_millis(10), transfer_fut).await;
        expect_that!(result, err(anything()));

        tokio::task::yield_now().await;

        // Verify that the request is removed from pending_requests.pending_sync_transfer_responders
        let registry = manager.sync_registry.lock().unwrap();
        expect_that!(
            registry
                .pending_requests
                .pending_sync_transfer_responders
                .contains_key(&(address, PaSource::Local)),
            is_false()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_set_info_transfer_cancellation_does_not_leak() {
        // Verify that dropping the future (cancellation) of set_info_transfer before completion
        // removes the entry from pending_requests.pending_sync_transfer_responders.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let transfer_fut = manager.set_info_transfer(address, 0, 0, PaSource::Local);

        // Wrap it in a very short timeout to drop it.
        let result = time::timeout(Duration::from_millis(10), transfer_fut).await;
        expect_that!(result, err(anything()));

        tokio::task::yield_now().await;

        // Verify that the request is removed from pending_requests.pending_sync_transfer_responders
        let registry = manager.sync_registry.lock().unwrap();
        expect_that!(
            registry
                .pending_requests
                .pending_sync_transfer_responders
                .contains_key(&(address, PaSource::Local)),
            is_false()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_single_reg_id_multiple_active_syncs() {
        // Verify that a single client (RegId) can hold multiple active syncs to different sources.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));

        let params1 = create_test_pa_sync_params();
        let mut params2 = params1.clone();
        params2.advertiser.advertising_sid = AdvertisingSid::from_masked(2);
        let address2 = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x07]);
        params2.advertiser.advertiser_addr = address2;

        let create_fut1 = manager.create_sync(TEST_REG_ID, params1.clone());
        let create_fut2 = manager.create_sync(TEST_REG_ID, params2.clone());

        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );

        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            HciStatus::Success.into(),
            TEST_SYNC_HANDLE_1.into(),
            params1.advertiser.advertising_sid.into(),
            AddressType::PublicDeviceAddress.into(),
            &params1.advertiser.advertiser_addr,
            1,
            100,
        );

        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            HciStatus::Success.into(),
            TEST_SYNC_HANDLE_2.into(),
            params2.advertiser.advertising_sid.into(),
            AddressType::PublicDeviceAddress.into(),
            &params2.advertiser.advertiser_addr,
            1,
            100,
        );

        let lease1 = create_fut1.await.expect("Lease 1 should succeed");
        let lease2 = create_fut2.await.expect("Lease 2 should succeed");

        expect_that!(lease1.handle(), eq(TEST_SYNC_HANDLE_1));
        expect_that!(lease2.handle(), eq(TEST_SYNC_HANDLE_2));

        let reg = manager.sync_registry.lock().unwrap();
        expect_that!(reg.active_syncs.contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE_1)), is_true());
        expect_that!(reg.active_syncs.contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE_2)), is_true());

        expect_that!(reg.logical_ref_counts.get(&(TEST_REG_ID, TEST_SYNC_HANDLE_1)), some(eq(&1)));
        expect_that!(reg.logical_ref_counts.get(&(TEST_REG_ID, TEST_SYNC_HANDLE_2)), some(eq(&1)));

        expect_that!(reg.physical_ref_counts.get(&TEST_SYNC_HANDLE_1), some(eq(&1)));
        expect_that!(reg.physical_ref_counts.get(&TEST_SYNC_HANDLE_2), some(eq(&1)));
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_shared_sync_independent_drop() {
        // Verify that multiple clients sharing a physical sync can drop their leases independently.
        let manager =
            Arc::new_cyclic(|weak_self| PeriodicAdvertisingSyncManagerImpl::new(weak_self.clone()));
        let params = create_test_pa_sync_params();
        let address = params.advertiser.advertiser_addr;

        let create_fut1 = manager.create_sync(RegId::new(1), params.clone());
        let create_fut2 = manager.create_sync(RegId::new(2), params.clone());

        let callbacks = PeriodicAdvertisingSyncCallbacks::new(
            manager.sync_registry.clone(),
            Arc::downgrade(&manager),
        );

        callbacks.on_periodic_advertising_sync_created(
            1,
            HciStatus::Success.into(),
            TEST_SYNC_HANDLE_1.into(),
            TEST_ADVERTISING_SID.into(),
            AddressType::PublicDeviceAddress.into(),
            &address,
            1,
            100,
        );

        let lease1 = create_fut1.await.expect("Lease 1 should succeed");
        let lease2 = create_fut2.await.expect("Lease 2 should succeed");

        drop(lease1);
        task::yield_now().await;

        {
            let reg = manager.sync_registry.lock().unwrap();
            expect_that!(
                reg.active_syncs.contains_key(&(RegId::new(1), TEST_SYNC_HANDLE_1)),
                is_false()
            );
            expect_that!(
                reg.active_syncs.contains_key(&(RegId::new(2), TEST_SYNC_HANDLE_1)),
                is_true()
            );

            expect_that!(
                reg.logical_ref_counts.contains_key(&(RegId::new(1), TEST_SYNC_HANDLE_1)),
                is_false()
            );
            expect_that!(
                reg.logical_ref_counts.get(&(RegId::new(2), TEST_SYNC_HANDLE_1)),
                some(eq(&1))
            );

            expect_that!(reg.physical_ref_counts.get(&TEST_SYNC_HANDLE_1), some(eq(&1)));
        }

        drop(lease2);
        task::yield_now().await;

        {
            let reg = manager.sync_registry.lock().unwrap();
            expect_that!(
                reg.active_syncs.contains_key(&(RegId::new(2), TEST_SYNC_HANDLE_1)),
                is_false()
            );
            expect_that!(
                reg.logical_ref_counts.contains_key(&(RegId::new(2), TEST_SYNC_HANDLE_1)),
                is_false()
            );
            expect_that!(reg.physical_ref_counts.contains_key(&TEST_SYNC_HANDLE_1), is_false());
        }
    }
}
