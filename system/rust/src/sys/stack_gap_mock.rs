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

//! Mock FFI bindings to stack GAP APIs.

use crate::core::gap;
use crate::{Address, Psm};
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::sync::mpsc;
use tokio::time::timeout;

pub use crate::sys::stack_gap::{Cid, ConnError, ConnEvent, Error, Event, Handle};

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Call {
    Listen,
    Open {
        is_server: bool,
        address: Address,
        psm: Psm,
        mode: gap::ChannelMode,
        security: gap::LeSecurity,
    },
    Close {
        handle: Handle,
    },
    Write {
        handle: Handle,
        data: Vec<u8>,
    },
    Read {
        handle: Handle,
        len: usize,
    },
    GetRemoteMtuSize {
        handle: Handle,
    },
    GetRxQueueCount {
        handle: Handle,
    },
}

thread_local! {
    static CALLBACK: Mutex<Option<mpsc::UnboundedSender<Call>>> = const { Mutex::new(None) };
    static CALLBACK_RX: Mutex<Option<mpsc::UnboundedReceiver<Call>>> = const { Mutex::new(None) };
    static LISTENER: Mutex<Option<mpsc::UnboundedSender<ConnEvent>>> = const { Mutex::new(None) };

    static OPEN_RESPONSES: Mutex<VecDeque<Result<Handle, Error>>> = const { Mutex::new(VecDeque::new()) };
    static CLOSE_RESPONSES: Mutex<VecDeque<Result<(), Error>>> = const { Mutex::new(VecDeque::new()) };
    static READ_RESPONSES: Mutex<VecDeque<Result<Vec<u8>, Error>>> = const { Mutex::new(VecDeque::new()) };
    static REMOTE_MTU_RESPONSES: Mutex<VecDeque<Result<usize, Error>>> = const { Mutex::new(VecDeque::new()) };
    static RX_QUEUE_COUNT_RESPONSES: Mutex<VecDeque<Result<usize, Error>>> = const { Mutex::new(VecDeque::new()) };
}

pub fn mock_setup() {
    let (tx, rx) = mpsc::unbounded_channel();
    CALLBACK.with(|cb| *cb.lock().unwrap() = Some(tx));
    CALLBACK_RX.with(|cb_rx| *cb_rx.lock().unwrap() = Some(rx));
    LISTENER.with(|l| *l.lock().unwrap() = None);

    OPEN_RESPONSES.with(|q| q.lock().unwrap().clear());
    CLOSE_RESPONSES.with(|q| q.lock().unwrap().clear());
    READ_RESPONSES.with(|q| q.lock().unwrap().clear());
    REMOTE_MTU_RESPONSES.with(|q| q.lock().unwrap().clear());
    RX_QUEUE_COUNT_RESPONSES.with(|q| q.lock().unwrap().clear());
}

fn send(call: Call) {
    CALLBACK.with(|cb| {
        if let Some(cb) = cb.lock().unwrap().as_ref() {
            let _ = cb.send(call);
        }
    });
}

pub async fn expect_call(expected: Call) {
    let mut rx = CALLBACK_RX
        .with(|cb_rx| cb_rx.lock().unwrap().take())
        .expect("mock_setup not called or CALLBACK_RX already taken");
    let call = timeout(std::time::Duration::from_millis(500), rx.recv())
        .await
        .expect("timeout waiting for call")
        .expect("sender dropped");
    assert_eq!(call, expected);
    CALLBACK_RX.with(|cb_rx| *cb_rx.lock().unwrap() = Some(rx));
}

pub fn assert_no_calls() {
    CALLBACK_RX.with(|cb_rx| {
        let mut rx = cb_rx.lock().unwrap();
        if let Some(rx) = rx.as_mut() {
            assert!(rx.try_recv().is_err(), "unexpected call received");
        }
    });
}

pub fn inject_event(event: ConnEvent) {
    LISTENER.with(|l| {
        if let Some(l) = l.lock().unwrap().as_ref() {
            let _ = l.send(event);
        }
    });
}

// Mocked APIs

pub fn listen() -> mpsc::UnboundedReceiver<ConnEvent> {
    send(Call::Listen);
    let (tx, rx) = mpsc::unbounded_channel();
    LISTENER.with(|l| *l.lock().unwrap() = Some(tx));
    rx
}

pub async fn open(
    is_server: bool,
    address: Address,
    psm: Psm,
    mode: gap::ChannelMode,
    security: gap::LeSecurity,
) -> Result<Handle, Error> {
    send(Call::Open { is_server, address, psm, mode, security });
    OPEN_RESPONSES.with(|q| q.lock().unwrap().pop_front().expect("no mock response for open"))
}

pub async fn close(handle: Handle) -> Result<(), Error> {
    send(Call::Close { handle });
    CLOSE_RESPONSES.with(|q| q.lock().unwrap().pop_front().expect("no mock response for close"))
}

pub async fn read(handle: Handle, len: usize) -> Result<Vec<u8>, Error> {
    send(Call::Read { handle, len });
    READ_RESPONSES.with(|q| q.lock().unwrap().pop_front().expect("no mock response for read"))
}

pub fn write(handle: Handle, data: &[u8]) -> Result<(), Error> {
    send(Call::Write { handle, data: data.to_vec() });
    Ok(())
}

pub async fn get_remote_mtu_size(handle: Handle) -> Result<usize, Error> {
    send(Call::GetRemoteMtuSize { handle });
    REMOTE_MTU_RESPONSES
        .with(|q| q.lock().unwrap().pop_front().expect("no mock response for get_remote_mtu_size"))
}

pub async fn get_rx_queue_count(handle: Handle) -> Result<usize, Error> {
    send(Call::GetRxQueueCount { handle });
    RX_QUEUE_COUNT_RESPONSES
        .with(|q| q.lock().unwrap().pop_front().expect("no mock response for get_rx_queue_count"))
}

// Configuration helpers

pub fn queue_open_response(res: Result<Handle, Error>) {
    OPEN_RESPONSES.with(|q| q.lock().unwrap().push_back(res));
}

pub fn queue_close_response(res: Result<(), Error>) {
    CLOSE_RESPONSES.with(|q| q.lock().unwrap().push_back(res));
}

pub fn queue_read_response(res: Result<Vec<u8>, Error>) {
    READ_RESPONSES.with(|q| q.lock().unwrap().push_back(res));
}

pub fn queue_remote_mtu_response(res: Result<usize, Error>) {
    REMOTE_MTU_RESPONSES.with(|q| q.lock().unwrap().push_back(res));
}

pub fn queue_rx_queue_count_response(res: Result<usize, Error>) {
    RX_QUEUE_COUNT_RESPONSES.with(|q| q.lock().unwrap().push_back(res));
}
