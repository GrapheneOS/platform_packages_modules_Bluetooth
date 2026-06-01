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

//! FFI bindings to BTA GATT Client APIs.

use crate::core::gatt;
use crate::core::gatt::database::{Characteristic, Database, Service};
use crate::{Address, Uuid};
pub use bluetooth_stack_sys::GattStatus;
use bluetooth_stack_sys::*;
use std::fmt::{Display, Formatter};
use std::sync::Mutex;
use tokio::sync::mpsc;

/// Identifier for a GATT connection.
/// TODO: there is no protection against identifier reuse in the native stack.
/// The issue could be mitigated by appending a unique cookie to the provided
/// handle.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionId(pub u16);

impl Display for ConnectionId {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Generated BTA_GATTC callback events.
#[derive(Debug)]
pub enum Event {
    /// Application successfully registered.
    AppRegistered {
        /// The ID assigned to the application.
        app_id: u8,
    },
    /// Indicate completion of a LE connection request.
    Open {
        /// Identifier of the connection.
        conn_id: ConnectionId,
        /// Status of the connection attempt.
        status: GattStatus,
        /// The ID of the application.
        app_id: u8,
        /// Address of the remote device.
        address: Address,
        /// The transport used for the connection.
        transport: u8,
    },
    /// Indicate completion of a LE disconnection request, or spurious disconnection.
    Close {
        /// Identifier of the connection.
        conn_id: ConnectionId,
        /// Status of the disconnection.
        status: GattStatus,
        /// The ID of the application.
        app_id: u8,
        /// Address of the remote device.
        address: Address,
        /// The transport used for the connection.
        transport: u8,
        /// Reason for the disconnection.
        reason: u16,
    },
    /// GATT event received for an LE connection.
    GattEvent {
        /// Identifier of the connection.
        conn_id: ConnectionId,
        /// Received GATT event.
        event: GattEvent,
    },
    /// GAP event received for an LE connection.
    GapEvent {
        /// Identifier of the connection.
        conn_id: ConnectionId,
        /// Received GAP event.
        event: GapEvent,
    },
}

/// GATT-specific events for a connection.
#[derive(Debug)]
pub enum GattEvent {
    /// MTU configuration completed.
    ConfigureMtu {
        /// The result of the MTU configuration.
        status: GattStatus,
        /// The negotiated MTU size.
        mtu: u16,
    },
    /// Congestion status changed.
    Congestion {
        /// Whether the connection is congested.
        congested: bool,
    },
    /// Service search completed.
    SearchComplete {
        /// The discovered database or an error.
        result: Result<Database, gatt::Error>,
    },
    /// Attribute read completed.
    ReadComplete {
        /// The read value or an error.
        result: Result<Vec<u8>, gatt::Error>,
    },
    /// Attribute write completed.
    WriteComplete {
        /// The result of the write operation.
        result: Result<(), gatt::Error>,
    },
    /// Notification or indication received.
    Notification {
        /// Address of the remote device.
        address: Address,
        /// Handle of the attribute.
        handle: u16,
        /// Value of the attribute.
        value: Vec<u8>,
        /// Whether it's a notification (true) or indication (false).
        is_notify: bool,
        /// Channel ID.
        cid: u16,
    },
    /// Service changed indication received.
    ServiceChangedIndication,
}

/// GAP-specific events for a connection.
#[derive(Debug)]
pub enum GapEvent {
    /// PHY update completed.
    PhyUpdate {
        /// Transmit PHY.
        tx_phy: u8,
        /// Receive PHY.
        rx_phy: u8,
        /// Status of the update.
        status: GattStatus,
    },
    /// Connection parameters updated.
    ConnectionUpdate {
        /// Connection interval.
        interval: u16,
        /// Slave latency.
        latency: u16,
        /// Supervision timeout.
        timeout: u16,
        /// Status of the update.
        status: GattStatus,
    },
}

fn into_gatt_error(status: GattStatus) -> Result<(), gatt::Error> {
    match status {
        GattStatus::GATT_SUCCESS => Ok(()),
        GattStatus::GATT_DATABASE_OUT_OF_SYNC => Err(gatt::Error::DatabaseOutOfSync),
        GattStatus::GATT_INSUF_AUTHENTICATION => Err(gatt::Error::InsufficientAuthentication),
        GattStatus::GATT_INSUF_ENCRYPTION => Err(gatt::Error::InsufficientEncryption),
        GattStatus(0x80..=0x9f) => Err(gatt::Error::ApplicationError(status.0)),
        GattStatus(0xe0..=0xff) => Err(gatt::Error::CommonProfileAndServiceError(status.0)),
        _ => Err(gatt::Error::InternalError(status.0 as u32)),
    }
}

struct GATTCReceiver {
    sender: mpsc::UnboundedSender<Event>,
}

static GATTC: Mutex<Option<GATTCReceiver>> = Mutex::new(None);

fn send_event(event: Event) {
    if let Some(gattc) = GATTC.lock().unwrap().as_ref() {
        let _ = gattc.sender.send(event);
    }
}

fn send_gatt_event(conn_id: u16, event: GattEvent) {
    send_event(Event::GattEvent { conn_id: ConnectionId(conn_id), event })
}

fn send_gap_event(conn_id: u16, event: GapEvent) {
    send_event(Event::GapEvent { conn_id: ConnectionId(conn_id), event })
}

/// Deregister the active BTA_GATTC callback receiver.
pub fn shutdown() {
    *GATTC.lock().unwrap() = None;
}

/// Obtain a receiver for generated BTA_GATTC callback events.
/// Only one instance of the received can exist. Calling the function again invalidates the
/// previous receiver.
pub fn listen() -> mpsc::UnboundedReceiver<Event> {
    let (tx, rx) = mpsc::unbounded_channel();
    *GATTC.lock().unwrap() = Some(GATTCReceiver { sender: tx });
    rx
}

/// Invoke `BTA_GATTC_AppRegister` on the main thread.
pub fn app_register(eatt_support: bool) {
    // SAFETY: This call is safe because it only passes a boolean by value. The underlying
    // C++ function handles thread safety by dispatching the operation to the main thread.
    unsafe { bta_gattc_sys_app_register(eatt_support) }
}

/// Invoke `BTA_GATTC_AppDeregister` on the main thread.
pub fn app_deregister(app_id: u8) {
    // SAFETY: This call is safe because it only passes an app_id by value. The underlying
    // C++ function handles thread safety by dispatching the operation to the main thread.
    unsafe { bta_gattc_sys_app_deregister(app_id) }
}

/// Invoke `BTA_GATTC_Open`.
pub fn open(app_id: u8, address: &Address, direct: bool, transport: u8, opportunistic: bool) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_open(app_id, address.to_u64(), direct, transport, opportunistic) }
}

/// Invoke `BTA_GATTC_Close`.
pub fn close(conn_id: ConnectionId) {
    // SAFETY: This call is safe because it only passes a connection ID by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_close(conn_id.0) }
}

/// Invoke `BTA_GATTC_ServiceSearchRequest`.
pub fn service_search_request(conn_id: ConnectionId) {
    // SAFETY: This call is safe because it only passes a connection ID by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_service_search_request(conn_id.0) }
}

/// Invoke `BTA_GATTC_ReadCharacteristic`.
pub fn read_characteristic(conn_id: ConnectionId, handle: u16, auth_req: tGATT_AUTH_REQ) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_read_characteristic(conn_id.0, handle, auth_req) }
}

/// Invoke `BTA_GATTC_ReadCharDescr`.
pub fn read_descriptor(conn_id: ConnectionId, handle: u16, auth_req: tGATT_AUTH_REQ) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_read_descriptor(conn_id.0, handle, auth_req) }
}

/// Invoke `BTA_GATTC_WriteCharValue`.
pub fn write_characteristic(
    conn_id: ConnectionId,
    handle: u16,
    write_type: u8,
    value: &[u8],
    auth_req: tGATT_AUTH_REQ,
) {
    // SAFETY: The raw pointer and length are derived from the safe Rust slice `value`.
    // The C++ function immediately copies this data into a `std::vector` synchronously,
    // so the pointer only needs to remain valid for the duration of this call. The underlying
    // C++ function has no thread safety requirement.
    unsafe {
        bta_gattc_sys_write_characteristic(
            conn_id.0,
            handle,
            write_type,
            value.as_ptr(),
            value.len() as u16,
            auth_req,
        )
    }
}

/// Invoke `BTA_GATTC_WriteCharDescr`.
pub fn write_descriptor(
    conn_id: ConnectionId,
    handle: u16,
    value: &[u8],
    auth_req: tGATT_AUTH_REQ,
) {
    // SAFETY: The raw pointer and length are derived from the safe Rust slice `value`.
    // The C++ function immediately copies this data into a `std::vector` synchronously,
    // so the pointer only needs to remain valid for the duration of this call. The underlying
    // C++ function has no thread safety requirement.
    unsafe {
        bta_gattc_sys_write_descriptor(
            conn_id.0,
            handle,
            value.as_ptr(),
            value.len() as u16,
            auth_req,
        )
    }
}

/// Invoke `BTA_GATTC_RegisterForNotifications`.
pub fn register_for_notifications(app_id: u8, address: &Address, handle: u16) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_register_for_notifications(app_id, address.to_u64(), handle) }
}

/// Invoke `BTA_GATTC_DeregisterForNotifications`.
pub fn deregister_for_notifications(app_id: u8, address: &Address, handle: u16) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_deregister_for_notifications(app_id, address.to_u64(), handle) }
}

/// Invoke `BTA_GATTC_ConfigureMTU`.
pub fn configure_mtu(conn_id: ConnectionId, mtu: u16) {
    // SAFETY: This call is safe because it only passes basic types by value. The underlying
    // C++ function has no thread safety requirement.
    unsafe { bta_gattc_sys_configure_mtu(conn_id.0, mtu) }
}

/// Invoke `bluetooth::stack::leConnectionSetPhy` on the main thread.
pub fn set_phy(address: &Address, tx_phy: u8, rx_phy: u8, phy_options: u16) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying function
    // dispatches the operation to the main thread.
    unsafe { bta_gattc_sys_set_phy(address.to_u64(), tx_phy, rx_phy, phy_options) }
}

/// Invoke `bluetooth::stack::leConnectionUpdate` on the main thread.
pub fn set_connection_parameters(
    address: &Address,
    min_interval: u16,
    max_interval: u16,
    latency: u16,
    timeout: u16,
    min_ce_len: u16,
    max_ce_len: u16,
) {
    // SAFETY: This call is safe because it passes basic types by value. The underlying function
    // dispatches the operation to the main thread.
    unsafe {
        bta_gattc_sys_set_connection_parameters(
            address.to_u64(),
            min_interval,
            max_interval,
            latency,
            timeout,
            min_ce_len,
            max_ce_len,
        )
    }
}

/// Callback invoked when an application is registered.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_app_registered(app_id: u8) {
    send_event(Event::AppRegistered { app_id })
}

/// Callback invoked when a connection is opened.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_open(
    conn_id: u16,
    status: GattStatus,
    app_id: u8,
    address: u64,
    transport: u8,
) {
    log::info!("connection established {} {:?}", conn_id, status);
    send_event(Event::Open {
        conn_id: ConnectionId(conn_id),
        status,
        app_id,
        address: Address::from_u64(address),
        transport,
    })
}

/// Callback invoked when a connection is closed.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_close(
    conn_id: u16,
    status: GattStatus,
    app_id: u8,
    address: u64,
    transport: u8,
    reason: u16,
) {
    send_event(Event::Close {
        conn_id: ConnectionId(conn_id),
        status,
        app_id,
        address: Address::from_u64(address),
        transport,
        reason,
    })
}

/// Construct the GATT database cache from the native GATT db elements.
/// This operation is reversing the logic of the export method `bta_gattc_get_gatt_db_impl`.
fn import_database(elements: &[btgatt_db_element_t]) -> Database {
    let mut services = vec![];

    for element in elements.iter() {
        use bt_gatt_db_attribute_type_t::*;
        use gatt::database::ServiceType;

        let uuid = Uuid::from_be_bytes(element.uuid.uu.0);
        match element.type_ {
            BTGATT_DB_PRIMARY_SERVICE | BTGATT_DB_SECONDARY_SERVICE => {
                let service_type = if element.type_ == BTGATT_DB_PRIMARY_SERVICE {
                    ServiceType::Primary
                } else {
                    ServiceType::Secondary
                };
                let service = Service::from(gatt::Service {
                    uuid,
                    attribute_handle: element.start_handle.try_into().unwrap(),
                    end_group_handle: element.end_handle.try_into().unwrap(),
                });
                services.push((service_type, service))
            }
            BTGATT_DB_INCLUDED_SERVICE => {
                services.last_mut().unwrap().1.included_services.push(gatt::Include {
                    attribute_handle: element.attribute_handle.try_into().unwrap(),
                    service: gatt::Service {
                        uuid,
                        attribute_handle: element.start_handle.try_into().unwrap(),
                        end_group_handle: element.end_handle.try_into().unwrap(),
                    },
                })
            }
            BTGATT_DB_CHARACTERISTIC => services.last_mut().unwrap().1.characteristics.push(
                Characteristic::from(gatt::Characteristic {
                    uuid,
                    properties: element.properties.into(),
                    attribute_handle: (element.attribute_handle - 1).try_into().unwrap(),
                    value_handle: element.attribute_handle.try_into().unwrap(),
                    end_handle: element.end_handle.try_into().unwrap(),
                }),
            ),
            BTGATT_DB_DESCRIPTOR => {
                let characteristic =
                    services.last_mut().unwrap().1.characteristics.last_mut().unwrap();
                characteristic.descriptors.push(
                    gatt::Descriptor {
                        uuid,
                        attribute_handle: element.attribute_handle.try_into().unwrap(),
                    }
                    .into(),
                );
                characteristic.update_end_handle(element.attribute_handle.try_into().unwrap())
            }
        }
    }

    gatt::Database::from_iter(services)
}

/// Callback invoked when a service search is complete.
///
/// # Safety
///
/// - `db` must be a valid pointer to an array of `count` `btgatt_db_element_t` structs.
/// - The memory pointed to by `db` must remain valid and unmodified for the duration of this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn bta_gattc_sys_on_search_complete(
    conn_id: u16,
    status: GattStatus,
    db: *const btgatt_db_element_t,
    count: u32,
) {
    let elements = if count == 0 {
        &[]
    } else {
        // SAFETY: If `count` is non zero, then `db` is a valid pointer to an array of at
        // least `count` elements.
        unsafe { std::slice::from_raw_parts(db, count as usize) }
    };
    send_gatt_event(
        conn_id,
        GattEvent::SearchComplete {
            result: into_gatt_error(status).map(|_| import_database(elements)),
        },
    )
}

/// Callback invoked when a characteristic or descriptor read is complete.
///
/// # Safety
///
/// - `value` must be a valid pointer to a buffer of at least `len` bytes.
/// - The memory pointed to by `value` must remain valid for the duration of this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn bta_gattc_sys_on_read_complete(
    conn_id: u16,
    status: GattStatus,
    _handle: u16,
    len: u16,
    value: *const u8,
) {
    let result = into_gatt_error(status).map(|_| {
        // SAFETY: If `status` is GATT_SUCCESS, then `value` is a valid pointer to an array of at
        // least `len` bytes.
        unsafe { std::slice::from_raw_parts(value, len as usize) }.to_vec()
    });
    send_gatt_event(conn_id, GattEvent::ReadComplete { result });
}

/// Callback invoked when a characteristic or descriptor write is complete.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_write_complete(conn_id: u16, status: GattStatus, _handle: u16) {
    send_gatt_event(conn_id, GattEvent::WriteComplete { result: into_gatt_error(status) });
}

/// Callback invoked when a notification or indication is received.
///
/// # Safety
///
/// - `value` must be a valid pointer to a buffer of at least `len` bytes.
/// - The memory pointed to by `value` must remain valid for the duration of this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn bta_gattc_sys_on_notification(
    conn_id: u16,
    address: u64,
    handle: u16,
    len: u16,
    value: *const u8,
    is_notify: bool,
    cid: u16,
) {
    // SAFETY: Safe because `value` and `len` are guaranteed valid by the safety contract of this function.
    let value = unsafe { std::slice::from_raw_parts(value, len as usize) }.to_vec();
    send_gatt_event(
        conn_id,
        GattEvent::Notification {
            address: Address::from_u64(address),
            handle,
            value,
            is_notify,
            cid,
        },
    )
}

/// Callback invoked when MTU configuration is complete.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_configure_mtu(conn_id: u16, status: GattStatus, mtu: u16) {
    send_gatt_event(conn_id, GattEvent::ConfigureMtu { status, mtu })
}

/// Callback invoked when congestion status changes.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_congestion(conn_id: u16, congested: bool) {
    send_gatt_event(conn_id, GattEvent::Congestion { congested })
}

/// Callback invoked when PHY update is complete.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_phy_update(
    conn_id: u16,
    tx_phy: u8,
    rx_phy: u8,
    status: GattStatus,
) {
    send_gap_event(conn_id, GapEvent::PhyUpdate { tx_phy, rx_phy, status })
}

/// Callback invoked when connection parameters are updated.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_connection_update(
    conn_id: u16,
    interval: u16,
    latency: u16,
    timeout: u16,
    status: GattStatus,
) {
    send_gap_event(conn_id, GapEvent::ConnectionUpdate { interval, latency, timeout, status })
}

/// Callback invoked when service changed indication is received.
#[unsafe(no_mangle)]
extern "C" fn bta_gattc_sys_on_service_changed(conn_id: u16, _address: u64) {
    send_gatt_event(conn_id, GattEvent::ServiceChangedIndication)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_database() {
        use bluetooth_stack_sys::bluetooth_Uuid;

        // Example copied from Appendix A. Example ATT Server contents in the Core specification.
        let elements = vec![
            btgatt_db_element_t {
                type_: bt_gatt_db_attribute_type_t::BTGATT_DB_PRIMARY_SERVICE,
                // SAFETY: Constructing a test UUID from static raw bytes is safe.
                uuid: unsafe { bluetooth_Uuid::new(0x0101010101010101, 0x0101010101010101) },
                start_handle: 1,
                end_handle: 5,
                attribute_handle: 1,
                id: 0,
                properties: 0,
                extended_properties: 0,
                permissions: 0,
            },
            btgatt_db_element_t {
                type_: bt_gatt_db_attribute_type_t::BTGATT_DB_INCLUDED_SERVICE,
                // SAFETY: Constructing a test UUID from static raw bytes is safe.
                uuid: unsafe { bluetooth_Uuid::new(0x0202020202020202, 0x0202020202020202) },
                start_handle: 6,
                end_handle: 9,
                attribute_handle: 2,
                id: 0,
                properties: 0,
                extended_properties: 0,
                permissions: 0,
            },
            btgatt_db_element_t {
                type_: bt_gatt_db_attribute_type_t::BTGATT_DB_CHARACTERISTIC,
                // SAFETY: Constructing a test UUID from static raw bytes is safe.
                uuid: unsafe { bluetooth_Uuid::new(0x0303030303030303, 0x0303030303030303) },
                start_handle: 2,
                end_handle: 5,
                attribute_handle: 3,
                id: 0,
                properties: 0x02 | 0x08, // READ | WRITE
                extended_properties: 0,
                permissions: 0,
            },
            btgatt_db_element_t {
                type_: bt_gatt_db_attribute_type_t::BTGATT_DB_DESCRIPTOR,
                // SAFETY: Constructing a test UUID from static raw bytes is safe.
                uuid: unsafe { bluetooth_Uuid::new(0x0404040404040404, 0x0404040404040404) },
                start_handle: 4,
                end_handle: 5,
                attribute_handle: 5,
                id: 0,
                properties: 0,
                extended_properties: 0,
                permissions: 0,
            },
        ];

        let database = import_database(&elements);

        assert_eq!(database.primary_services.len(), 1);
        let service = &database.primary_services[0];
        assert_eq!(service.uuid, Uuid::from_be_bytes([1; 16]));
        assert_eq!(u16::from(service.attribute_handle), 1);
        assert_eq!(u16::from(service.end_group_handle), 5);

        assert_eq!(service.included_services.len(), 1);
        let included = &service.included_services[0];
        assert_eq!(included.service.uuid, Uuid::from_be_bytes([2; 16]));
        assert_eq!(u16::from(included.attribute_handle), 2);
        assert_eq!(u16::from(included.service.attribute_handle), 6);
        assert_eq!(u16::from(included.service.end_group_handle), 9);

        assert_eq!(service.characteristics.len(), 1);
        let characteristic = &service.characteristics[0];
        assert_eq!(characteristic.uuid, Uuid::from_be_bytes([3; 16]));
        assert_eq!(
            characteristic.properties,
            gatt::CharacteristicProperties::READ | gatt::CharacteristicProperties::WRITE
        );
        assert_eq!(u16::from(characteristic.attribute_handle), 2);
        assert_eq!(u16::from(characteristic.value_handle), 3);
        assert_eq!(u16::from(characteristic.end_handle), 5);

        assert_eq!(characteristic.descriptors.len(), 1);
        let descriptor = &characteristic.descriptors[0];
        assert_eq!(descriptor.uuid, Uuid::from_be_bytes([4; 16]));
        assert_eq!(u16::from(descriptor.attribute_handle), 5);
    }
}
