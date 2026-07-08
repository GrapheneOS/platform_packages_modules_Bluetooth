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

#![allow(dead_code)]

use log::{error, warn};
use std::result;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::Address;
use crate::le_audio::periodic_advertising_sync::manager::{
    PeriodicAdvertisingSyncManagerImpl, SyncRegistry,
};
use crate::le_audio::periodic_advertising_sync::traits::{
    AdvertisingSid, PaSource, PeriodicAdvertiser, PeriodicAdvertisingSyncError,
    PeriodicAdvertisingSyncEvent, PeriodicAdvertisingSyncInfo, RegId, SyncHandle,
};
use crate::pdl::hci::{AddressType, DataStatus, HciStatus};

#[cxx::bridge]
#[allow(unused_attributes)]
pub mod inner_ffi {
    #[namespace = "bluetooth::shim"]
    unsafe extern "C++" {
        include!("periodic_advertising_sync/shim.h");

        /// A C++ Address (mapped from Rust).
        #[namespace = "ffi"]
        type Address = crate::types::address::Address;

        type BleScannerInterfaceShim;

        #[cxx_name = "GetBleScannerInterfaceShim"]
        fn get_ble_scanner_interface_shim() -> UniquePtr<BleScannerInterfaceShim>;

        #[cxx_name = "CreateSync"]
        fn create_sync(
            self: Pin<&mut BleScannerInterfaceShim>,
            advertising_sid: u8,
            advertiser_addr: &Address,
            advertiser_addr_type: u8,
            skip: u16,
            sync_timeout: u16,
            reg_id: i32,
        );

        #[cxx_name = "TerminateSync"]
        fn terminate_sync(self: Pin<&mut BleScannerInterfaceShim>, handle: u16);

        #[cxx_name = "CreateSyncCancel"]
        fn create_sync_cancel(
            self: Pin<&mut BleScannerInterfaceShim>,
            advertising_sid: u8,
            advertiser_addr: &Address,
            advertiser_addr_type: u8,
        );

        #[cxx_name = "SyncTransfer"]
        fn sync_transfer(
            self: Pin<&mut BleScannerInterfaceShim>,
            peer_addr: &Address,
            service_data: u16,
            sync_handle: u16,
            pa_source: i32,
        );

        #[cxx_name = "SetInfoTransfer"]
        fn set_info_transfer(
            self: Pin<&mut BleScannerInterfaceShim>,
            peer_addr: &Address,
            service_data: u16,
            advertising_handle: u8,
            pa_source: i32,
        );

        #[cxx_name = "RegisterCallbacksNative"]
        fn register_callbacks_native(
            self: Pin<&mut BleScannerInterfaceShim>,
            callbacks: Box<PeriodicAdvertisingSyncCallbacks>,
            app_id: u8,
        );
    }

    #[namespace = "bluetooth::shim::ffi"]
    extern "Rust" {
        type PeriodicAdvertisingSyncCallbacks;

        #[allow(clippy::too_many_arguments)]
        #[cxx_name = "OnPeriodicAdvertisingSyncCreated"]
        fn on_periodic_advertising_sync_created(
            self: &PeriodicAdvertisingSyncCallbacks,
            reg_id: i32,
            status: u8,
            sync_handle: u16,
            advertising_sid: u8,
            advertiser_addr_type: u8,
            advertiser_addr: &Address,
            advertiser_phy: u8,
            periodic_advertising_interval: u16,
        );

        #[cxx_name = "OnPeriodicAdvertisingReport"]
        fn on_periodic_advertising_report(
            self: &PeriodicAdvertisingSyncCallbacks,
            sync_handle: u16,
            tx_power: i8,
            rssi: i8,
            data_status: u8,
            data: &[u8],
        );

        #[cxx_name = "OnPeriodicAdvertisingSyncLost"]
        fn on_periodic_advertising_sync_lost(
            self: &PeriodicAdvertisingSyncCallbacks,
            sync_handle: u16,
        );

        #[cxx_name = "OnPeriodicAdvertisingSyncTransferred"]
        fn on_periodic_advertising_sync_transferred(
            self: &PeriodicAdvertisingSyncCallbacks,
            pa_source: i32,
            status: u8,
            peer_addr: &Address,
        );

        #[cxx_name = "OnBigInfoAdvertisingReport"]
        fn on_biginfo_advertising_report(
            self: &PeriodicAdvertisingSyncCallbacks,
            sync_handle: u16,
            encryption: bool,
        );
    }
}

// Safety: `BleScannerInterfaceShim` is safe to send between threads.
unsafe impl Send for inner_ffi::BleScannerInterfaceShim {}

pub struct PeriodicAdvertisingSyncCallbacks {
    sync_registry: Arc<Mutex<SyncRegistry>>,
    manager: Weak<PeriodicAdvertisingSyncManagerImpl>,
}

const HCI_PERIODIC_ADVERTISING_INTERVAL_UNIT_US: u64 = 1250;

impl PeriodicAdvertisingSyncCallbacks {
    pub fn new(
        sync_registry: Arc<Mutex<SyncRegistry>>,
        manager: Weak<PeriodicAdvertisingSyncManagerImpl>,
    ) -> Self {
        Self { sync_registry, manager }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_periodic_advertising_sync_created(
        &self,
        reg_id: i32,
        status_raw: u8,
        sync_handle_raw: u16,
        advertising_sid_raw: u8,
        advertiser_addr_type_raw: u8,
        advertiser_addr: &Address,
        advertiser_phy: u8,
        periodic_advertising_interval: u16,
    ) {
        let status = HciStatus::try_from(status_raw).unwrap_or(HciStatus::StatusUnknown);
        log::info!(
            "on_periodic_advertising_sync_created: reg_id: {}, status: {:?}, handle: {}, addr: {}",
            reg_id,
            status,
            sync_handle_raw,
            advertiser_addr
        );
        let reg_id = RegId::new(reg_id);

        let advertiser_addr_type = AddressType::try_from(advertiser_addr_type_raw)
            .unwrap_or(AddressType::PublicDeviceAddress);

        let advertising_sid = AdvertisingSid::try_from(advertising_sid_raw).ok();
        let advertiser = advertising_sid.map(|sid| PeriodicAdvertiser {
            advertising_sid: sid,
            advertiser_addr_type,
            advertiser_addr: *advertiser_addr,
        });

        let sync_handle = match SyncHandle::try_from(sync_handle_raw) {
            Ok(h) => h,
            Err(_) => {
                error!(
                    "on_periodic_advertising_sync_created: invalid sync handle {}",
                    sync_handle_raw
                );
                self.sync_registry.lock().unwrap().fail_pending_create(
                    reg_id,
                    advertiser,
                    PeriodicAdvertisingSyncError::InvalidHandle,
                );
                return;
            }
        };

        let advertiser = match advertiser {
            Some(adv) => adv,
            None => {
                error!(
                    "on_periodic_advertising_sync_created: invalid advertising sid {}",
                    advertising_sid_raw
                );
                self.sync_registry.lock().unwrap().fail_pending_create(
                    reg_id,
                    None,
                    PeriodicAdvertisingSyncError::InvalidHandle,
                );
                return;
            }
        };

        let mut sync_registry = self.sync_registry.lock().unwrap();

        // Retrieve all waiting reg_ids for this physical sync source.
        let waiters = sync_registry.pending_requests.hardware_sync_waiters.remove(&advertiser);

        let result = status.err_or(()).map_err(PeriodicAdvertisingSyncError::HciError);

        match result {
            Ok(_) => {
                if let Some(reg_ids) = waiters {
                    for reg_id in reg_ids {
                        let info = PeriodicAdvertisingSyncInfo {
                            reg_id,
                            sync_handle,
                            advertiser,
                            advertiser_phy,
                            periodic_advertising_interval: Duration::from_micros(
                                periodic_advertising_interval as u64
                                    * HCI_PERIODIC_ADVERTISING_INTERVAL_UNIT_US,
                            ),
                        };

                        // Add to active syncs under (reg_id, sync_handle).
                        sync_registry.active_syncs.insert((reg_id, sync_handle), info.clone());

                        // Satisfy all pending create_sync senders for this waiter's reg_id
                        // and source.
                        let create_sync_key = (reg_id, advertiser);
                        if let Some(senders_map) = sync_registry
                            .pending_requests
                            .pending_create_sync_responders
                            .remove(&create_sync_key)
                        {
                            // Physical count increments by the number of actual
                            // satisfied future instances.
                            let physical_count =
                                sync_registry.physical_ref_counts.entry(sync_handle).or_insert(0);
                            *physical_count = physical_count.saturating_add(senders_map.len());

                            // Logical count increments by the number of satisfied
                            // future instances for this reg_id and handle.
                            let logical_count = sync_registry
                                .logical_ref_counts
                                .entry((reg_id, sync_handle))
                                .or_insert(0);
                            *logical_count = logical_count.saturating_add(senders_map.len());

                            for sender in senders_map.into_values() {
                                let _ = sender.send(Ok(info.clone()));
                            }
                        }
                    }
                } else {
                    // Orphan sync. No active waiter exists for this established sync source.
                    warn!(
                        "on_periodic_advertising_sync_created: Orphan sync \
                         detected for handle {}, terminating it",
                        sync_handle
                    );
                    drop(sync_registry);
                    if let Some(manager) = self.manager.upgrade() {
                        manager.force_terminate_sync(sync_handle, reg_id);
                    }
                }
            }
            Err(err) => {
                if let Some(reg_ids) = waiters {
                    for reg_id in reg_ids {
                        let create_sync_key = (reg_id, advertiser);
                        if let Some(senders_map) = sync_registry
                            .pending_requests
                            .pending_create_sync_responders
                            .remove(&create_sync_key)
                        {
                            for sender in senders_map.into_values() {
                                let _ = sender.send(Err(err.clone()));
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn on_periodic_advertising_report(
        &self,
        sync_handle_raw: u16,
        tx_power: i8,
        rssi: i8,
        data_status_raw: u8,
        data: &[u8],
    ) {
        let sync_handle = match SyncHandle::try_from(sync_handle_raw) {
            Ok(h) => h,
            Err(_) => {
                log::warn!(
                    "on_periodic_advertising_report: invalid sync handle {:#x}",
                    sync_handle_raw
                );
                return;
            }
        };
        let data_status = DataStatus::try_from(data_status_raw).unwrap_or(DataStatus::Complete);
        let mut sync_registry = self.sync_registry.lock().unwrap();
        sync_registry.broadcast_event(PeriodicAdvertisingSyncEvent::PeriodicAdvertisingReport {
            sync_handle,
            tx_power,
            rssi,
            data_status,
            data: data.to_vec(),
        });
    }

    pub fn on_periodic_advertising_sync_lost(&self, sync_handle_raw: u16) {
        log::info!("on_periodic_advertising_sync_lost: handle: {}", sync_handle_raw);
        let sync_handle = match SyncHandle::try_from(sync_handle_raw) {
            Ok(h) => h,
            Err(_) => {
                log::warn!("on_periodic_sync_lost: invalid sync handle {:#x}", sync_handle_raw);
                return;
            }
        };
        let mut sync_registry = self.sync_registry.lock().unwrap();

        // Broadcast the loss event first while subscribers are still registered.
        sync_registry.broadcast_event(PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost {
            sync_handle,
        });

        // Cleanup all associated registration ids and the physical handle state.
        let mut lost_keys = Vec::new();
        sync_registry.active_syncs.retain(|&(reg_id, handle), _info| {
            if handle == sync_handle {
                lost_keys.push((reg_id, handle));
                false
            } else {
                true
            }
        });
        for key in lost_keys {
            sync_registry.logical_ref_counts.remove(&key);
        }
        sync_registry.physical_ref_counts.remove(&sync_handle);
        sync_registry.event_subscribers.remove(&sync_handle);
    }

    pub fn on_periodic_advertising_sync_transferred(
        &self,
        pa_source_raw: i32,
        status_raw: u8,
        peer_addr: &Address,
    ) {
        let status = HciStatus::try_from(status_raw).unwrap_or(HciStatus::StatusUnknown);
        let result: result::Result<(), PeriodicAdvertisingSyncError> =
            status.err_or(()).map_err(PeriodicAdvertisingSyncError::HciError);

        let pa_source = match PaSource::try_from(pa_source_raw) {
            Ok(src) => src,
            Err(_) => {
                log::error!(
                    "on_periodic_advertising_sync_transferred: invalid pa_source {}",
                    pa_source_raw
                );
                return;
            }
        };

        let mut sync_registry = self.sync_registry.lock().unwrap();
        if let Some(sender) = sync_registry
            .pending_requests
            .pending_sync_transfer_responders
            .remove(&(*peer_addr, pa_source))
        {
            let _ = sender.send(result);
        }
    }

    pub fn on_biginfo_advertising_report(&self, sync_handle_raw: u16, encryption: bool) {
        let sync_handle = match SyncHandle::try_from(sync_handle_raw) {
            Ok(h) => h,
            Err(_) => {
                log::warn!(
                    "on_biginfo_advertising_report: invalid sync handle {:#x}",
                    sync_handle_raw
                );
                return;
            }
        };
        let mut sync_registry = self.sync_registry.lock().unwrap();
        sync_registry.broadcast_event(PeriodicAdvertisingSyncEvent::BigInfoAdvertisingReport {
            sync_handle,
            encryption,
        });
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::collections::HashMap;

    use googletest::prelude::*;

    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};
    use tokio::time;

    const SUBSCRIBER_EVENT_BUFFER: usize = 10;
    const TEST_SYNC_HANDLE: SyncHandle = SyncHandle::from_masked(1);
    const TEST_REG_ID: RegId = RegId::new(1);
    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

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
    #[tokio::test]
    async fn test_on_sync_created_updates_registry_and_broadcasts() {
        // Verify that when periodic sync is successfully established, the manager
        // updates its active handle registry, fulfills the pending request, and
        // broadcasts a notification event.
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());
        let advertising_sid = AdvertisingSid::from_masked(2);
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let (sender, receiver) = oneshot::channel();
        let mut senders_map = HashMap::new();
        senders_map.insert(0u64, sender);

        {
            let mut reg = sync_registry.lock().unwrap();
            let advertiser = PeriodicAdvertiser {
                advertising_sid,
                advertiser_addr: address,
                advertiser_addr_type: AddressType::RandomDeviceAddress,
            };
            let create_sync_key = (TEST_REG_ID, advertiser);
            reg.pending_requests
                .pending_create_sync_responders
                .insert(create_sync_key, senders_map);
            reg.pending_requests.hardware_sync_waiters.insert(advertiser, vec![TEST_REG_ID]);
        }

        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            HciStatus::Success.into(),
            TEST_SYNC_HANDLE.into(),
            advertising_sid.into(),
            AddressType::RandomDeviceAddress.into(),
            &address,
            3, // advertiser_phy
            4, // interval
        );

        expect_that!(
            receiver.await,
            ok(ok(matches_pattern!(&PeriodicAdvertisingSyncInfo {
                reg_id: eq(TEST_REG_ID),
                sync_handle: eq(TEST_SYNC_HANDLE),
                advertiser: eq(PeriodicAdvertiser {
                    advertising_sid,
                    advertiser_addr_type: AddressType::RandomDeviceAddress,
                    advertiser_addr: address,
                }),
                advertiser_phy: eq(3),
                periodic_advertising_interval: eq(Duration::from_micros(
                    4 * HCI_PERIODIC_ADVERTISING_INTERVAL_UNIT_US,
                )),
            })))
        );
        expect_that!(
            sync_registry
                .lock()
                .unwrap()
                .active_syncs
                .contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE)),
            is_true()
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_on_periodic_advertising_sync_created_reports_error_on_failure() {
        // Verify that if periodic sync fails to start, the manager reports the HCI error to the
        // requester and broadcasts a notification event without updating the active handles.
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());
        let advertising_sid = AdvertisingSid::from_masked(0);
        let address = Address::default();

        let (sender, receiver) = oneshot::channel();
        let mut senders_map = HashMap::new();
        senders_map.insert(0u64, sender);

        {
            let mut reg = sync_registry.lock().unwrap();
            let advertiser = PeriodicAdvertiser {
                advertising_sid,
                advertiser_addr: address,
                advertiser_addr_type: AddressType::PublicDeviceAddress,
            };
            let create_sync_key = (TEST_REG_ID, advertiser);
            reg.pending_requests
                .pending_create_sync_responders
                .insert(create_sync_key, senders_map);
            reg.pending_requests.hardware_sync_waiters.insert(advertiser, vec![TEST_REG_ID]);
        }

        callbacks.on_periodic_advertising_sync_created(
            i32::from(TEST_REG_ID),
            HciStatus::UnknownHciCommand.into(), // failure
            TEST_SYNC_HANDLE.into(),
            advertising_sid.into(),
            AddressType::PublicDeviceAddress.into(),
            &address,
            0,
            0,
        );

        expect_that!(
            receiver.await,
            ok(err(matches_pattern!(&PeriodicAdvertisingSyncError::HciError(eq(
                HciStatus::UnknownHciCommand
            )))))
        );
        expect_that!(sync_registry.lock().unwrap().active_syncs.is_empty(), is_true());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_on_periodic_advertising_report_broadcasts_event_with_received_data() {
        // Verify that receiving a periodic advertising report correctly triggers a broadcast
        // event containing the report's metadata and payload.
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());

        let (subscriber_sender, mut subscriber_receiver) = mpsc::unbounded_channel();
        sync_registry
            .lock()
            .unwrap()
            .event_subscribers
            .entry(TEST_SYNC_HANDLE)
            .or_default()
            .push(subscriber_sender);

        let data = vec![1, 2, 3];
        callbacks.on_periodic_advertising_report(
            TEST_SYNC_HANDLE.into(),
            20,
            -50,
            DataStatus::Complete.into(),
            &data,
        );

        expect_that!(
            time::timeout(TEST_TIMEOUT, subscriber_receiver.recv()).await,
            ok(some(matches_pattern!(PeriodicAdvertisingSyncEvent::PeriodicAdvertisingReport {
                sync_handle: eq(&TEST_SYNC_HANDLE),
                tx_power: eq(&20),
                rssi: eq(&-50),
                data_status: eq(&DataStatus::Complete),
                data: eq(&vec![1, 2, 3]),
            })))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_on_periodic_advertising_sync_lost_removes_handle_and_broadcasts_event() {
        // Verify that when synchronization is lost, the manager broadcasts the event to
        // subscribers BEFORE removing them from the registry, ensuring they receive the
        // notification while also cleaning up all associated mappings.
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());

        let (subscriber_sender, mut subscriber_receiver) = mpsc::unbounded_channel();
        {
            let mut reg = sync_registry.lock().unwrap();
            reg.active_syncs.insert(
                (TEST_REG_ID, TEST_SYNC_HANDLE),
                create_test_info_with_id(TEST_SYNC_HANDLE, TEST_REG_ID),
            );
            reg.event_subscribers.entry(TEST_SYNC_HANDLE).or_default().push(subscriber_sender);
            reg.physical_ref_counts.insert(TEST_SYNC_HANDLE, 1);
        }

        // Trigger sync loss.
        callbacks.on_periodic_advertising_sync_lost(TEST_SYNC_HANDLE.into());

        // 1. Assert: The subscriber MUST receive the event before the channel is implicitly closed.
        expect_that!(
            time::timeout(TEST_TIMEOUT, subscriber_receiver.recv()).await,
            ok(some(matches_pattern!(
                &PeriodicAdvertisingSyncEvent::PeriodicAdvertisingSyncLost {
                    sync_handle: eq(TEST_SYNC_HANDLE)
                }
            )))
        );

        // 2. Assert: The registry MUST be cleaned up.
        let reg = sync_registry.lock().unwrap();
        expect_that!(reg.active_syncs.is_empty(), is_true());
        expect_that!(reg.event_subscribers.contains_key(&TEST_SYNC_HANDLE), is_false());
        expect_that!(reg.physical_ref_counts.contains_key(&TEST_SYNC_HANDLE), is_false());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_on_sync_lost_cleans_up_mapped_id() {
        // Verify that when a physical synchronization is lost, the manager identifies and
        // cleans up the logical reg id associated with that hardware handle.
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());
        // Simulate a reg id mapped to a hardware handle in active_syncs.
        {
            let mut reg = sync_registry.lock().unwrap();
            reg.active_syncs.insert(
                (TEST_REG_ID, TEST_SYNC_HANDLE),
                create_test_info_with_id(TEST_SYNC_HANDLE, TEST_REG_ID),
            );
        }

        // Trigger sync loss for the handle.
        callbacks.on_periodic_advertising_sync_lost(TEST_SYNC_HANDLE.into());

        // Verify the ID mapping is removed from active_syncs.
        let reg = sync_registry.lock().unwrap();
        expect_that!(reg.active_syncs.contains_key(&(TEST_REG_ID, TEST_SYNC_HANDLE)), is_false());
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_on_biginfo_advertising_report_broadcasts_event_with_encryption_status() {
        // Verify that receiving a BIG Info report correctly triggers a broadcast event with the
        // specified synchronization handle and encryption status.
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());

        let (subscriber_sender, mut subscriber_receiver) = mpsc::unbounded_channel();
        sync_registry
            .lock()
            .unwrap()
            .event_subscribers
            .entry(TEST_SYNC_HANDLE)
            .or_default()
            .push(subscriber_sender);

        callbacks.on_biginfo_advertising_report(TEST_SYNC_HANDLE.into(), true);

        expect_that!(
            time::timeout(TEST_TIMEOUT, subscriber_receiver.recv()).await,
            ok(some(matches_pattern!(&PeriodicAdvertisingSyncEvent::BigInfoAdvertisingReport {
                sync_handle: eq(TEST_SYNC_HANDLE),
                encryption: eq(true)
            })))
        );
    }

    #[googletest::test]
    #[tokio::test]
    async fn test_on_periodic_advertising_sync_transferred_fulfills_pending_request() {
        let sync_registry = Arc::new(Mutex::new(SyncRegistry::default()));
        let callbacks = PeriodicAdvertisingSyncCallbacks::new(sync_registry.clone(), Weak::new());
        let address = Address::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let (sender, receiver) = oneshot::channel();
        sync_registry
            .lock()
            .unwrap()
            .pending_requests
            .pending_sync_transfer_responders
            .insert((address, PaSource::Local), sender);

        callbacks.on_periodic_advertising_sync_transferred(1, HciStatus::Success.into(), &address);

        expect_that!(receiver.await, ok(ok(anything())));
    }
}
