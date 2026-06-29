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

//! Implementation of the gatt::Client trait over BTA GATTC APIs.
//!
//! The module creates a worker task for each connection to handle GATT client
//! requests. GATT client handles can be cloned at will, queuing of GATT
//! requests is implicit in the use of a mpsc queue for sending GATT requests.
//! The worker maintains the GATT database cache shared among all GATT client
//! instances. The worker is automatically cleaned up when all GATT clients
//! are dropped.

#![allow(dead_code)]
use crate::Uuid;
use crate::core::gatt;
#[cfg(not(test))]
use crate::sys::bta_gattc;
#[cfg(test)]
use crate::sys::bta_gattc_mock as bta_gattc;
use bta_gattc::{ConnectionId, GattEvent};
use futures::Stream;
use std::future::Future;
use std::ops::Deref;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

/// GATT client handle.
/// The handle is used to execute `gatt::Client` method calls.
#[derive(Clone)]
pub struct Client {
    conn_id: ConnectionId,
    cmd_tx: mpsc::UnboundedSender<Procedure>,
}

impl Client {
    /// Create a new GATT client instance.
    pub(super) fn new(cmd_tx: mpsc::UnboundedSender<Procedure>, conn_id: ConnectionId) -> Self {
        Client { cmd_tx, conn_id }
    }
}

/// Helper to return an internal error for unimplemented GATT operations.
fn unimplemented_future<T>() -> impl Future<Output = Result<T, gatt::Error>> {
    std::future::ready(Err(gatt::Error::InternalError(0)))
}

/// Helper to return an internal error for unimplemented GATT operations.
fn unimplemented_stream<T>() -> impl Stream<Item = Result<T, gatt::Error>> {
    futures::stream::once(unimplemented_future())
}

impl gatt::Client for Client {
    fn discover_all_primary_services(
        &mut self,
    ) -> impl Stream<Item = Result<gatt::Service, gatt::Error>> + '_ + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = self.cmd_tx.send(Procedure::DiscoverAllPrimaryServices { ret: tx });
        tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
    }

    /// See Vol 3, Part G - 4.4.2 Discover Primary Service by Service UUID
    fn discover_primary_services_by_uuid(
        &mut self,
        uuid: Uuid,
    ) -> impl Stream<Item = Result<gatt::Service, gatt::Error>> + '_ + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = self.cmd_tx.send(Procedure::DiscoverPrimaryServicesByUuid { uuid, ret: tx });
        tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
    }

    /// See Vol 3, Part G - 4.5.1 Find Included Services
    fn find_included_services(
        &mut self,
        service: &gatt::Service,
    ) -> impl Stream<Item = Result<gatt::Include, gatt::Error>> + '_ + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();

        let _ =
            self.cmd_tx.send(Procedure::FindIncludedServices { service: service.clone(), ret: tx });
        tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
    }

    /// See Vol 3, Part G - 4.6.1 Discover All Characteristics of a Service
    fn discover_all_characteristics_of_a_service(
        &mut self,
        service: &gatt::Service,
    ) -> impl Stream<Item = Result<gatt::Characteristic, gatt::Error>> + '_ + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = self.cmd_tx.send(Procedure::DiscoverAllCharacteristicsOfAService {
            service: service.clone(),
            ret: tx,
        });
        tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
    }

    /// See Vol 3, Part G - 4.6.2 Discover Characteristics by UUID
    fn discover_characteristics_by_uuid(
        &mut self,
        service: &gatt::Service,
        uuid: Uuid,
    ) -> impl Stream<Item = Result<gatt::Characteristic, gatt::Error>> + '_ + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = self.cmd_tx.send(Procedure::DiscoverCharacteristicsByUuid {
            service: service.clone(),
            uuid,
            ret: tx,
        });
        tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
    }

    /// See Vol 3, Part G - 4.7.1 Discover All Characteristic Descriptors
    fn discover_all_characteristic_descriptors(
        &mut self,
        characteristic: &gatt::Characteristic,
    ) -> impl Stream<Item = Result<gatt::Descriptor, gatt::Error>> + '_ + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = self.cmd_tx.send(Procedure::DiscoverAllCharacteristicDescriptors {
            characteristic: characteristic.clone(),
            ret: tx,
        });
        tokio_stream::wrappers::UnboundedReceiverStream::new(rx)
    }

    /// See Vol 3, Part G - 4.8.1 Read Characteristic Value
    async fn read_characteristic_value(
        &mut self,
        characteristic: &gatt::Characteristic,
    ) -> Result<Vec<u8>, gatt::Error> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(Procedure::ReadCharacteristicValue {
            characteristic: characteristic.clone(),
            ret: tx,
        });
        rx.await.unwrap_or(Err(gatt::Error::Disconnected))
    }

    /// See Vol 3, Part G - 4.8.2 Read Using Characteristic UUID
    fn read_using_characteristic_uuid(
        &mut self,
        _uuid: Uuid,
        _start_handle: gatt::AttributeHandle,
        _end_handle: gatt::AttributeHandle,
    ) -> impl Stream<Item = Result<(gatt::AttributeHandle, Vec<u8>), gatt::Error>> + '_ + Unpin
    {
        unimplemented_stream()
    }

    /// See Vol 3, Part G - 4.8.4 Read Multiple Characteristic Values
    fn read_multiple_characteristic_values<const N: usize>(
        &mut self,
        _characteristics: &[gatt::Characteristic],
    ) -> impl Future<Output = Result<Vec<[u8; N]>, gatt::Error>> {
        unimplemented_future()
    }

    /// See Vol 3, Part G - 4.8.5 Read Multiple Variable Length Characteristic Values
    fn read_multiple_variable_length_characteristic_values(
        &mut self,
        _characteristics: &[gatt::Characteristic],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, gatt::Error>> {
        unimplemented_future()
    }

    /// See Vol 3, Part G - 4.9.3 Write Characteristic Value
    /// See Vol 3, Part G - 4.9.4 Write Long Characteristic Value
    async fn write_characteristic_value(
        &mut self,
        characteristic: &gatt::Characteristic,
        value: &[u8],
    ) -> Result<(), gatt::Error> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(Procedure::WriteCharacteristicValue {
            characteristic: characteristic.clone(),
            value: value.to_vec(),
            ret: tx,
        });
        rx.await.unwrap_or(Err(gatt::Error::Disconnected))
    }

    /// See Vol 3, Part G - 4.9.5 Reliable Writes
    fn reliable_write(
        &mut self,
        _characteristic: &gatt::Characteristic,
        _value: &[u8],
    ) -> impl Future<Output = Result<(), gatt::Error>> {
        unimplemented_future()
    }

    /// See Vol 3, Part G - 4.12.1 Read Characteristic Descriptors
    /// See Vol 3, Part G - 4.12.2 Read Long Characteristic Descriptors
    async fn read_descriptor_value(
        &mut self,
        descriptor: &gatt::Descriptor,
    ) -> Result<Vec<u8>, gatt::Error> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(Procedure::ReadDescriptorValue { descriptor: descriptor.clone(), ret: tx });
        rx.await.unwrap_or(Err(gatt::Error::Disconnected))
    }

    /// See Vol 3, Part G - 4.12.3 Write Characteristic Descriptors
    /// See Vol 3, Part G - 4.12.4 Write Long Characteristic Descriptors
    async fn write_descriptor_value(
        &mut self,
        descriptor: &gatt::Descriptor,
        value: &[u8],
    ) -> Result<(), gatt::Error> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(Procedure::WriteDescriptorValue {
            descriptor: descriptor.clone(),
            value: value.to_vec(),
            ret: tx,
        });
        rx.await.unwrap_or(Err(gatt::Error::Disconnected))
    }

    /// See Vol 3, Part G - 4.10 Notifications
    /// See Vol 3, Part G - 4.11 Indications
    fn subscribe(
        &mut self,
        _characteristic: &gatt::Characteristic,
        _notification_type: gatt::NotificationType,
    ) -> impl Future<Output = Result<impl Stream<Item = Vec<u8>> + '_ + Unpin, gatt::Error>> {
        unimplemented_future::<futures::stream::Empty<Vec<u8>>>()
    }
}

/// Internal type of errors generated by the BTA GATTC interface.
#[derive(Debug, Error)]
enum Error {
    #[error("Connection Closed")]
    ConnClosed,
    #[error("Client gone")]
    ClientGone,
}

/// Context of one GATT connection worker task. Each GAP connection spawns a unique
/// worker task. Worker tasks receive BTA GATTC events from `event_rx`, and API calls from
/// `cmd_rx`.
struct Worker {
    conn_id: ConnectionId,
    /// Cache containing discovered services and characteristics. The cache is filled on the
    /// first service request, and cleared for Service Changed Indications.
    gatt_database: Option<gatt::Database>,
    event_rx: mpsc::UnboundedReceiver<GattEvent>,
    cmd_rx: mpsc::UnboundedReceiver<Procedure>,
}

/// Type of GATT procedures, for internal use.
/// Cases are directly linked to the `gatt::Client` trait methods.
pub(super) enum Procedure {
    DiscoverAllPrimaryServices {
        ret: mpsc::UnboundedSender<Result<gatt::Service, gatt::Error>>,
    },
    DiscoverPrimaryServicesByUuid {
        uuid: Uuid,
        ret: mpsc::UnboundedSender<Result<gatt::Service, gatt::Error>>,
    },
    FindIncludedServices {
        service: gatt::Service,
        ret: mpsc::UnboundedSender<Result<gatt::Include, gatt::Error>>,
    },
    DiscoverAllCharacteristicsOfAService {
        service: gatt::Service,
        ret: mpsc::UnboundedSender<Result<gatt::Characteristic, gatt::Error>>,
    },
    DiscoverCharacteristicsByUuid {
        service: gatt::Service,
        uuid: Uuid,
        ret: mpsc::UnboundedSender<Result<gatt::Characteristic, gatt::Error>>,
    },
    DiscoverAllCharacteristicDescriptors {
        characteristic: gatt::Characteristic,
        ret: mpsc::UnboundedSender<Result<gatt::Descriptor, gatt::Error>>,
    },
    ReadCharacteristicValue {
        characteristic: gatt::Characteristic,
        ret: oneshot::Sender<Result<Vec<u8>, gatt::Error>>,
    },
    WriteCharacteristicValue {
        characteristic: gatt::Characteristic,
        value: Vec<u8>,
        ret: oneshot::Sender<Result<(), gatt::Error>>,
    },
    ReadDescriptorValue {
        descriptor: gatt::Descriptor,
        ret: oneshot::Sender<Result<Vec<u8>, gatt::Error>>,
    },
    WriteDescriptorValue {
        descriptor: gatt::Descriptor,
        value: Vec<u8>,
        ret: oneshot::Sender<Result<(), gatt::Error>>,
    },
}

impl Worker {
    fn spawn(mut self) {
        tokio::task::spawn(async move {
            loop {
                if let Err(e) = self.poll().await {
                    log::warn!("{e}");
                    break;
                }
            }
        });
    }

    async fn poll(&mut self) -> Result<(), Error> {
        tokio::select! {
            event = self.event_rx.recv() => {
                match event {
                    None => Err(Error::ConnClosed),
                    Some(GattEvent::ServiceChangedIndication) => {
                        self.service_changed_indication();
                        Ok(())
                    }
                    Some(event) => {
                        log::warn!("Unexpected event: {event:?}");
                        Ok(())
                    }
                }
            }
            cmd = self.cmd_rx.recv() => {
                self.run_procedure(cmd.ok_or(Error::ClientGone)?).await
            }
        }
    }

    /// Handle a Service Changed Indication.
    /// Drops the GATT database cache and cancels all pending requests.
    fn service_changed_indication(&mut self) {
        log::info!("Received service changed indication");

        // Drop the database cache.
        self.gatt_database = None;

        // Cancel pending requests with error DatabaseOutOfSync.
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            use Procedure::*;
            match cmd {
                DiscoverAllPrimaryServices { ret, .. }
                | DiscoverPrimaryServicesByUuid { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                FindIncludedServices { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                DiscoverAllCharacteristicsOfAService { ret, .. }
                | DiscoverCharacteristicsByUuid { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                DiscoverAllCharacteristicDescriptors { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                ReadCharacteristicValue { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                WriteCharacteristicValue { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                ReadDescriptorValue { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
                WriteDescriptorValue { ret, .. } => {
                    let _ = ret.send(Err(gatt::Error::DatabaseOutOfSync));
                }
            }
        }
    }

    /// Discover the remote GATT database.
    /// The BTA Gattc APIs do not permit discrete service discovery. Instead the full database
    /// is reconstructed at device connection. This method returns the database if cached
    /// other start the discovery process.
    async fn service_search(&mut self) -> Result<Result<&gatt::Database, gatt::Error>, Error> {
        if let Some(ref database) = self.gatt_database {
            return Ok(Ok(database));
        }

        // Start a full service search. The BTA GATTC interface does not allow
        // for partial discoveries.
        log::info!("Starting service search");
        bta_gattc::service_search_request(self.conn_id);
        loop {
            match self.event_rx.recv().await {
                None => return Err(Error::ConnClosed),
                Some(GattEvent::SearchComplete { result: Ok(database) }) => {
                    log::info!("Service search complete {:?}", database);
                    self.gatt_database = Some(database);
                    return Ok(Ok(self.gatt_database.as_ref().unwrap()));
                }
                Some(GattEvent::SearchComplete { result: Err(err) }) => {
                    log::warn!("Service search failed with {:?}", err);
                    return Ok(Err(err));
                }
                Some(GattEvent::ServiceChangedIndication) => {
                    log::info!("Received service changed indication during service search");
                    self.service_changed_indication();
                    return Ok(Err(gatt::Error::DatabaseOutOfSync));
                }
                Some(event) => {
                    log::warn!("Unexpected event while waiting for completion: {event:?}");
                }
            }
        }
    }

    async fn read_characteristic_value(
        &mut self,
        characteristic: gatt::Characteristic,
    ) -> Result<Result<Vec<u8>, gatt::Error>, Error> {
        bta_gattc::read_characteristic(
            self.conn_id,
            characteristic.value_handle.into(),
            bluetooth_stack_sys::tGATT_AUTH_REQ::NONE,
        );
        loop {
            match self.event_rx.recv().await {
                None => return Err(Error::ConnClosed),
                Some(GattEvent::ReadComplete { result }) => return Ok(result),
                Some(GattEvent::ServiceChangedIndication) => {
                    log::info!("Received service changed indication during read procedure");
                    self.service_changed_indication();
                    return Ok(Err(gatt::Error::DatabaseOutOfSync));
                }
                Some(event) => {
                    log::warn!("Unexpected event while waiting for completion: {event:?}");
                }
            }
        }
    }

    async fn write_characteristic_value(
        &mut self,
        characteristic: gatt::Characteristic,
        value: Vec<u8>,
    ) -> Result<Result<(), gatt::Error>, Error> {
        bta_gattc::write_characteristic(
            self.conn_id,
            characteristic.value_handle.into(),
            2, /*GATT_WRITE*/
            &value,
            bluetooth_stack_sys::tGATT_AUTH_REQ::NONE,
        );
        loop {
            match self.event_rx.recv().await {
                None => return Err(Error::ConnClosed),
                Some(GattEvent::WriteComplete { result }) => return Ok(result),
                Some(GattEvent::ServiceChangedIndication) => {
                    log::info!("Received service changed indication during write procedure");
                    self.service_changed_indication();
                    return Ok(Err(gatt::Error::DatabaseOutOfSync));
                }
                Some(event) => {
                    log::warn!("Unexpected event while waiting for completion: {event:?}");
                }
            }
        }
    }

    async fn read_descriptor_value(
        &mut self,
        descriptor: gatt::Descriptor,
    ) -> Result<Result<Vec<u8>, gatt::Error>, Error> {
        bta_gattc::read_descriptor(
            self.conn_id,
            descriptor.attribute_handle.into(),
            bluetooth_stack_sys::tGATT_AUTH_REQ::NONE,
        );
        loop {
            match self.event_rx.recv().await {
                None => return Err(Error::ConnClosed),
                Some(GattEvent::ReadComplete { result }) => return Ok(result),
                Some(GattEvent::ServiceChangedIndication) => {
                    log::info!("Received service changed indication during read procedure");
                    self.service_changed_indication();
                    return Ok(Err(gatt::Error::DatabaseOutOfSync));
                }
                Some(event) => {
                    log::warn!("Unexpected event while waiting for completion: {event:?}");
                }
            }
        }
    }

    async fn write_descriptor_value(
        &mut self,
        descriptor: gatt::Descriptor,
        value: Vec<u8>,
    ) -> Result<Result<(), gatt::Error>, Error> {
        bta_gattc::write_descriptor(
            self.conn_id,
            descriptor.attribute_handle.into(),
            &value,
            bluetooth_stack_sys::tGATT_AUTH_REQ::NONE,
        );
        loop {
            match self.event_rx.recv().await {
                None => return Err(Error::ConnClosed),
                Some(GattEvent::WriteComplete { result }) => return Ok(result),
                Some(GattEvent::ServiceChangedIndication) => {
                    log::info!("Received service changed indication during write procedure");
                    self.service_changed_indication();
                    return Ok(Err(gatt::Error::DatabaseOutOfSync));
                }
                Some(event) => {
                    log::warn!("Unexpected event while waiting for completion: {event:?}");
                }
            }
        }
    }

    async fn run_procedure(&mut self, procedure: Procedure) -> Result<(), Error> {
        use Procedure::*;
        match procedure {
            DiscoverAllPrimaryServices { ret } => match self.service_search().await? {
                Ok(database) => {
                    for service in database.primary_services.iter() {
                        let _ = ret.send(Ok(service.deref().clone()));
                    }
                }
                Err(err) => {
                    let _ = ret.send(Err(err));
                }
            },
            DiscoverPrimaryServicesByUuid { uuid, ret } => match self.service_search().await? {
                Ok(database) => {
                    for service in database.primary_services.iter().filter(|svc| svc.uuid == uuid) {
                        let _ = ret.send(Ok(service.deref().clone()));
                    }
                }
                Err(err) => {
                    let _ = ret.send(Err(err));
                }
            },
            FindIncludedServices { service, ret } => match self.service_search().await? {
                Ok(database) => match database.find_service(service.attribute_handle) {
                    Some(service) => {
                        for included_service in service.included_services.iter() {
                            let _ = ret.send(Ok(included_service.clone()));
                        }
                    }
                    None => {
                        let _ = ret.send(Err(gatt::Error::InvalidHandle));
                    }
                },
                Err(err) => {
                    let _ = ret.send(Err(err));
                }
            },
            DiscoverAllCharacteristicsOfAService { service, ret } => {
                match self.service_search().await? {
                    Ok(database) => match database.find_service(service.attribute_handle) {
                        Some(service) => {
                            for characteristic in service.characteristics.iter() {
                                let _ = ret.send(Ok(characteristic.deref().clone()));
                            }
                        }
                        None => {
                            let _ = ret.send(Err(gatt::Error::InvalidHandle));
                        }
                    },
                    Err(err) => {
                        let _ = ret.send(Err(err));
                    }
                }
            }
            DiscoverCharacteristicsByUuid { service, uuid, ret } => {
                match self.service_search().await? {
                    Ok(database) => match database.find_service(service.attribute_handle) {
                        Some(service) => {
                            for characteristic in
                                service.characteristics.iter().filter(|c| c.uuid == uuid)
                            {
                                let _ = ret.send(Ok(characteristic.deref().clone()));
                            }
                        }
                        None => {
                            let _ = ret.send(Err(gatt::Error::InvalidHandle));
                        }
                    },
                    Err(err) => {
                        let _ = ret.send(Err(err));
                    }
                }
            }
            DiscoverAllCharacteristicDescriptors { characteristic, ret } => {
                match self.service_search().await? {
                    Ok(database) => {
                        match database.find_characteristic(characteristic.attribute_handle) {
                            Some(characteristic) => {
                                for descriptor in characteristic.descriptors.iter() {
                                    let _ = ret.send(Ok(descriptor.deref().clone()));
                                }
                            }
                            None => {
                                let _ = ret.send(Err(gatt::Error::InvalidHandle));
                            }
                        }
                    }
                    Err(err) => {
                        let _ = ret.send(Err(err));
                    }
                }
            }
            ReadCharacteristicValue { characteristic, ret } => {
                let _ = ret.send(self.read_characteristic_value(characteristic).await?);
            }
            WriteCharacteristicValue { characteristic, value, ret } => {
                let _ = ret.send(self.write_characteristic_value(characteristic, value).await?);
            }
            ReadDescriptorValue { descriptor, ret } => {
                let _ = ret.send(self.read_descriptor_value(descriptor).await?);
            }
            WriteDescriptorValue { descriptor, value, ret } => {
                let _ = ret.send(self.write_descriptor_value(descriptor, value).await?);
            }
        }
        Ok(())
    }
}

/// Start a worker to handle GATT procedures on the current connection.
pub(super) fn spawn_worker(
    conn_id: ConnectionId,
    event_rx: mpsc::UnboundedReceiver<GattEvent>,
    cmd_rx: mpsc::UnboundedReceiver<Procedure>,
) {
    Worker { conn_id, event_rx, cmd_rx, gatt_database: None }.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::gatt::{Client as _, database as db};
    use bluetooth_stack_sys::tGATT_AUTH_REQ;
    use tokio_stream::StreamExt;

    fn setup_test() -> (Client, mpsc::UnboundedSender<GattEvent>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        bta_gattc::mock_setup();
        let conn_id = ConnectionId(1);
        spawn_worker(conn_id, event_rx, cmd_rx);
        (Client::new(cmd_tx, conn_id), event_tx)
    }

    fn sample_database() -> gatt::Database {
        let secondary_service = gatt::Service {
            uuid: Uuid::uuid128(3),
            attribute_handle: 0x200.try_into().unwrap(),
            end_group_handle: 0x201.try_into().unwrap(),
        };

        let mut primary_service = db::Service::from(gatt::Service {
            uuid: Uuid::uuid128(1),
            attribute_handle: 0x100.try_into().unwrap(),
            end_group_handle: 0x105.try_into().unwrap(),
        });

        primary_service.included_services.push(gatt::Include {
            attribute_handle: 0x101.try_into().unwrap(),
            service: secondary_service.clone(),
        });

        let mut characteristic = db::Characteristic::from(gatt::Characteristic {
            uuid: Uuid::uuid128(2),
            properties: gatt::CharacteristicProperties::READ,
            attribute_handle: 0x102.try_into().unwrap(),
            value_handle: 0x103.try_into().unwrap(),
            end_handle: 0x105.try_into().unwrap(),
        });

        characteristic.descriptors.push(db::Descriptor::from(gatt::Descriptor {
            uuid: Uuid::uuid128(4),
            attribute_handle: 0x105.try_into().unwrap(),
        }));

        primary_service.characteristics.push(characteristic);

        let mut database = gatt::Database::empty();
        database.secondary_services.push(db::Service::from(secondary_service));
        database.primary_services.push(primary_service);
        database
    }

    #[tokio::test]
    async fn test_discover_all_primary_services_success() {
        let (mut client, event_tx) = setup_test();
        let mut services_stream = client.discover_all_primary_services();

        bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;

        event_tx.send(GattEvent::SearchComplete { result: Ok(sample_database()) }).unwrap();

        let service = services_stream.next().await.unwrap().unwrap();
        assert_eq!(service.uuid, Uuid::uuid128(1));
        assert!(services_stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_discover_primary_services_cached() {
        let (mut client, event_tx) = setup_test();

        // Populate the cache.
        let _ = {
            let mut services_stream = client.discover_all_primary_services();
            bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
            event_tx.send(GattEvent::SearchComplete { result: Ok(sample_database()) }).unwrap();
            services_stream.next().await.unwrap().unwrap()
        };

        // Second discovery should be immediate.
        let mut services_stream = client.discover_all_primary_services();
        let service = services_stream.next().await.unwrap().unwrap();
        assert_eq!(service.uuid, Uuid::uuid128(1));
    }

    #[tokio::test]
    async fn test_find_included_services_success() {
        let (mut client, event_tx) = setup_test();

        // Populate the cache.
        let service = {
            let mut services_stream = client.discover_all_primary_services();
            bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
            event_tx.send(GattEvent::SearchComplete { result: Ok(sample_database()) }).unwrap();
            services_stream.next().await.unwrap().unwrap()
        };

        let include = {
            let mut included_stream = client.find_included_services(&service);
            let include = included_stream.next().await.unwrap().unwrap();
            assert_eq!(include.service.uuid, Uuid::uuid128(3));
            assert!(included_stream.next().await.is_none());
            include
        };

        let mut included_stream = client.find_included_services(&include.service);
        assert!(included_stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_discover_characteristics_success() {
        let (mut client, event_tx) = setup_test();

        // Populate the cache.
        let service = {
            let mut services_stream = client.discover_all_primary_services();
            bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
            event_tx.send(GattEvent::SearchComplete { result: Ok(sample_database()) }).unwrap();
            services_stream.next().await.unwrap().unwrap()
        };

        let mut characteristics_stream = client.discover_all_characteristics_of_a_service(&service);
        let characteristic = characteristics_stream.next().await.unwrap().unwrap();
        assert_eq!(characteristic.uuid, Uuid::uuid128(2));
    }

    #[tokio::test]
    async fn test_discover_characteristics_service_not_found() {
        let (mut client, event_tx) = setup_test();

        // Populate the cache.
        let _ = {
            let mut services_stream = client.discover_all_primary_services();
            bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
            event_tx.send(GattEvent::SearchComplete { result: Ok(sample_database()) }).unwrap();
            services_stream.next().await.unwrap().unwrap()
        };

        let unknown_service = gatt::Service {
            uuid: Uuid::uuid128(999),
            attribute_handle: 999.try_into().unwrap(),
            end_group_handle: 1000.try_into().unwrap(),
        };

        let mut characteristics_stream =
            client.discover_all_characteristics_of_a_service(&unknown_service);
        let result = characteristics_stream.next().await.unwrap();
        assert_eq!(result.unwrap_err(), gatt::Error::InvalidHandle);
    }

    #[tokio::test]
    async fn test_read_characteristic_value_success() {
        let (mut client, event_tx) = setup_test();
        let characteristic = gatt::Characteristic {
            uuid: Uuid::uuid128(2),
            properties: gatt::CharacteristicProperties::READ,
            attribute_handle: 2.try_into().unwrap(),
            value_handle: 3.try_into().unwrap(),
            end_handle: 3.try_into().unwrap(),
        };

        tokio::join!(
            async {
                let result = client.read_characteristic_value(&characteristic).await;
                assert_eq!(result, Ok(vec![1, 2, 3]));
            },
            async {
                bta_gattc::expect_call(bta_gattc::Call::ReadCharacteristic {
                    conn_id: 1,
                    handle: 3,
                    auth_req: tGATT_AUTH_REQ::NONE,
                })
                .await;
                event_tx.send(GattEvent::ReadComplete { result: Ok(vec![1, 2, 3]) }).unwrap();
            }
        );
    }

    #[tokio::test]
    async fn test_write_characteristic_value_success() {
        let (mut client, event_tx) = setup_test();
        let characteristic = gatt::Characteristic {
            uuid: Uuid::uuid128(2),
            properties: gatt::CharacteristicProperties::WRITE,
            attribute_handle: 2.try_into().unwrap(),
            value_handle: 3.try_into().unwrap(),
            end_handle: 3.try_into().unwrap(),
        };

        tokio::join!(
            async {
                let result = client.write_characteristic_value(&characteristic, &[4, 5, 6]).await;
                assert_eq!(result, Ok(()));
            },
            async {
                bta_gattc::expect_call(bta_gattc::Call::WriteCharacteristic {
                    conn_id: 1,
                    handle: 3,
                    write_type: 2,
                    value: vec![4, 5, 6],
                    auth_req: tGATT_AUTH_REQ::NONE,
                })
                .await;
                event_tx.send(GattEvent::WriteComplete { result: Ok(()) }).unwrap();
            }
        );
    }

    #[tokio::test]
    async fn test_service_changed_indication_drops_cache() {
        let (mut client, event_tx) = setup_test();

        // Populate the cache.
        let _ = {
            let mut services_stream = client.discover_all_primary_services();
            bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
            event_tx.send(GattEvent::SearchComplete { result: Ok(sample_database()) }).unwrap();
            services_stream.next().await.unwrap().unwrap()
        };

        // Send ServiceChangedIndication.
        event_tx.send(GattEvent::ServiceChangedIndication).unwrap();
        tokio::task::yield_now().await;

        // Next discovery should not be immediate.
        let mut services_stream = client.discover_all_primary_services();

        bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
        event_tx.send(GattEvent::SearchComplete { result: Ok(gatt::Database::empty()) }).unwrap();
        assert!(services_stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_service_changed_indication_cancels_queued_requests() {
        let (mut client, event_tx) = setup_test();
        let characteristic = gatt::Characteristic {
            uuid: Uuid::uuid128(2),
            properties: gatt::CharacteristicProperties::READ
                | gatt::CharacteristicProperties::WRITE,
            attribute_handle: 2.try_into().unwrap(),
            value_handle: 3.try_into().unwrap(),
            end_handle: 3.try_into().unwrap(),
        };

        tokio::join!(
            async {
                // Send many requests without providing stack responses.
                let mut client2 = client.clone();
                let result1 = client.read_characteristic_value(&characteristic);
                let result2 = client2.write_characteristic_value(&characteristic, &[1, 2, 3]);

                // All should fail with DatabaseOutOfSync.
                assert_eq!(
                    tokio::join!(result1, result2),
                    (Err(gatt::Error::DatabaseOutOfSync), Err(gatt::Error::DatabaseOutOfSync))
                );
            },
            async {
                bta_gattc::next_call().await;
                event_tx.send(GattEvent::ServiceChangedIndication).unwrap();
            }
        );
    }

    #[tokio::test]
    async fn test_service_changed_indication_aborts_service_search() {
        let (mut client, event_tx) = setup_test();

        tokio::join!(
            async {
                let mut stream = client.discover_all_primary_services();
                assert_eq!(
                    stream.next().await.unwrap().unwrap_err(),
                    gatt::Error::DatabaseOutOfSync
                );
            },
            async {
                bta_gattc::expect_call(bta_gattc::Call::ServiceSearchRequest { conn_id: 1 }).await;
                event_tx.send(GattEvent::ServiceChangedIndication).unwrap();
            }
        );
    }

    #[tokio::test]
    async fn test_service_changed_indication_aborts_read_procedure() {
        let (mut client, event_tx) = setup_test();
        let characteristic = gatt::Characteristic {
            uuid: Uuid::uuid128(2),
            properties: gatt::CharacteristicProperties::READ,
            attribute_handle: 2.try_into().unwrap(),
            value_handle: 3.try_into().unwrap(),
            end_handle: 3.try_into().unwrap(),
        };

        tokio::join!(
            async {
                let result = client.read_characteristic_value(&characteristic).await;
                assert_eq!(result, Err(gatt::Error::DatabaseOutOfSync));
            },
            async {
                bta_gattc::expect_call(bta_gattc::Call::ReadCharacteristic {
                    conn_id: 1,
                    handle: 3,
                    auth_req: tGATT_AUTH_REQ::NONE,
                })
                .await;
                event_tx.send(GattEvent::ServiceChangedIndication).unwrap();
            }
        );
    }

    #[tokio::test]
    async fn test_service_changed_indication_aborts_write_procedure() {
        let (mut client, event_tx) = setup_test();
        let characteristic = gatt::Characteristic {
            uuid: Uuid::uuid128(2),
            properties: gatt::CharacteristicProperties::WRITE,
            attribute_handle: 2.try_into().unwrap(),
            value_handle: 3.try_into().unwrap(),
            end_handle: 3.try_into().unwrap(),
        };

        tokio::join!(
            async {
                let result = client.write_characteristic_value(&characteristic, &[4, 5, 6]).await;
                assert_eq!(result, Err(gatt::Error::DatabaseOutOfSync));
            },
            async {
                bta_gattc::expect_call(bta_gattc::Call::WriteCharacteristic {
                    conn_id: 1,
                    handle: 3,
                    write_type: 2,
                    value: vec![4, 5, 6],
                    auth_req: tGATT_AUTH_REQ::NONE,
                })
                .await;
                event_tx.send(GattEvent::ServiceChangedIndication).unwrap();
            }
        );
    }

    #[tokio::test]
    async fn test_worker_exit_on_disconnection() {
        let (mut client, event_tx) = setup_test();

        // Drop event_tx to simulate connection closure.
        drop(event_tx);

        // Wait a bit for the worker to exit.
        tokio::task::yield_now().await;

        // Next request's result channel will be dropped by the dead worker.
        let mut services_stream = client.discover_all_primary_services();
        assert!(services_stream.next().await.is_none());
    }
}
