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

//! Mock implementation for BTA GATT Client APIs.

use crate::Address;
pub use crate::sys::bta_gattc::{ConnectionId, Event, GapEvent, GattEvent, GattStatus};
use bluetooth_stack_sys::tGATT_AUTH_REQ;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::timeout;

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Call {
    AppRegister {
        eatt_support: bool,
    },
    AppDeregister {
        app_id: u8,
    },
    Open {
        app_id: u8,
        address: Address,
        direct: bool,
        transport: u8,
        opportunistic: bool,
    },
    Close {
        conn_id: ConnectionId,
    },
    ServiceSearchRequest {
        conn_id: u16,
    },
    ReadCharacteristic {
        conn_id: u16,
        handle: u16,
        auth_req: tGATT_AUTH_REQ,
    },
    ReadDescriptor {
        conn_id: u16,
        handle: u16,
        auth_req: tGATT_AUTH_REQ,
    },
    WriteCharacteristic {
        conn_id: u16,
        handle: u16,
        write_type: u8,
        value: Vec<u8>,
        auth_req: tGATT_AUTH_REQ,
    },
    WriteDescriptor {
        conn_id: u16,
        handle: u16,
        value: Vec<u8>,
        auth_req: tGATT_AUTH_REQ,
    },
    SetPhy {
        address: Address,
        tx_phy: u8,
        rx_phy: u8,
        phy_options: u16,
    },
    SetConnectionParameters {
        address: Address,
        min_interval: u16,
        max_interval: u16,
        latency: u16,
        timeout: u16,
        min_ce_len: u16,
        max_ce_len: u16,
    },
}

thread_local! {
    static CALLBACK: Mutex<Option<mpsc::UnboundedSender<Call>>> = const { Mutex::new(None) };
    static CALLBACK_RX: Mutex<Option<mpsc::UnboundedReceiver<Call>>> = const { Mutex::new(None) };
    static LISTENER: Mutex<Option<mpsc::UnboundedSender<Event>>> = const { Mutex::new(None) };
}

pub fn mock_setup() {
    let (tx, rx) = mpsc::unbounded_channel();
    CALLBACK.with(|callback| {
        *callback.lock().unwrap() = Some(tx);
    });
    CALLBACK_RX.with(|callback_rx| {
        *callback_rx.lock().unwrap() = Some(rx);
    });
}

struct RxGuard {
    rx: Option<mpsc::UnboundedReceiver<Call>>,
}

impl Drop for RxGuard {
    fn drop(&mut self) {
        if let Some(rx) = self.rx.take() {
            CALLBACK_RX.with(|callback_rx| {
                *callback_rx.lock().unwrap() = Some(rx);
            });
        }
    }
}

pub async fn next_call() -> Call {
    let rx = CALLBACK_RX
        .with(|rx| rx.lock().unwrap().take())
        .expect("mock receiver not set. Did you call mock_setup()?");

    let mut guard = RxGuard { rx: Some(rx) };
    let rx_ref = guard.rx.as_mut().unwrap();

    let result = timeout(Duration::from_secs(2), rx_ref.recv()).await;

    match result {
        Ok(Some(actual)) => actual,
        Ok(None) => {
            panic!("Channel closed while waiting for call");
        }
        Err(_) => {
            panic!("Timeout waiting for call");
        }
    }
}

pub async fn expect_call(expected: Call) {
    let actual = next_call().await;
    assert_eq!(actual, expected);
}

pub fn assert_no_calls() {
    CALLBACK_RX.with(|rx| {
        if let Some(rx) = rx.lock().unwrap().as_mut() {
            match rx.try_recv() {
                Err(mpsc::error::TryRecvError::Empty) => {}
                Ok(call) => {
                    panic!("Expected no calls, but found: {:?}", call);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    panic!("Channel disconnected");
                }
            }
        } else {
            panic!("Mock receiver not set");
        }
    });
}

fn send(call: Call) {
    CALLBACK.with(|callback| {
        if let Some(tx) = callback.lock().unwrap().as_ref() {
            let _ = tx.send(call);
        }
    });
}

pub fn listen() -> mpsc::UnboundedReceiver<Event> {
    let (tx, rx) = mpsc::unbounded_channel();
    LISTENER.with(|listener| {
        *listener.lock().unwrap() = Some(tx);
    });
    rx
}

pub fn inject_event(event: Event) {
    LISTENER.with(|listener| {
        if let Some(tx) = listener.lock().unwrap().as_ref() {
            let _ = tx.send(event);
        }
    });
}

pub fn app_register(eatt_support: bool) {
    send(Call::AppRegister { eatt_support });
}

pub fn app_deregister(app_id: u8) {
    send(Call::AppDeregister { app_id });
}

pub fn open(app_id: u8, address: &Address, direct: bool, transport: u8, opportunistic: bool) {
    send(Call::Open { app_id, address: *address, direct, transport, opportunistic });
}

pub fn close(conn_id: ConnectionId) {
    send(Call::Close { conn_id });
}

pub fn set_phy(address: &Address, tx_phy: u8, rx_phy: u8, phy_options: u16) {
    send(Call::SetPhy { address: *address, tx_phy, rx_phy, phy_options });
}
pub fn set_connection_parameters(
    address: &Address,
    min_interval: u16,
    max_interval: u16,
    latency: u16,
    timeout: u16,
    min_ce_len: u16,
    max_ce_len: u16,
) {
    send(Call::SetConnectionParameters {
        address: *address,
        min_interval,
        max_interval,
        latency,
        timeout,
        min_ce_len,
        max_ce_len,
    });
}

pub fn service_search_request(conn_id: ConnectionId) {
    send(Call::ServiceSearchRequest { conn_id: conn_id.0 });
}

pub fn read_characteristic(conn_id: ConnectionId, handle: u16, auth_req: tGATT_AUTH_REQ) {
    send(Call::ReadCharacteristic { conn_id: conn_id.0, handle, auth_req });
}

pub fn read_descriptor(conn_id: ConnectionId, handle: u16, auth_req: tGATT_AUTH_REQ) {
    send(Call::ReadDescriptor { conn_id: conn_id.0, handle, auth_req });
}

pub fn write_characteristic(
    conn_id: ConnectionId,
    handle: u16,
    write_type: u8,
    value: &[u8],
    auth_req: tGATT_AUTH_REQ,
) {
    send(Call::WriteCharacteristic {
        conn_id: conn_id.0,
        handle,
        write_type,
        value: value.to_vec(),
        auth_req,
    });
}

pub fn write_descriptor(
    conn_id: ConnectionId,
    handle: u16,
    value: &[u8],
    auth_req: tGATT_AUTH_REQ,
) {
    send(Call::WriteDescriptor { conn_id: conn_id.0, handle, value: value.to_vec(), auth_req });
}
