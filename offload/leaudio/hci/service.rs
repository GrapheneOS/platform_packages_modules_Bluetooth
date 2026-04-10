// Copyright (C) 2024, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use android_hardware_bluetooth_offload_leaudio::{aidl, binder};

use crate::arbiter::Arbiter;
use aidl::android::hardware::bluetooth::offload::leaudio::DataDirection::DataDirection;
use aidl::android::hardware::bluetooth::offload::leaudio::IHciProxy::{
    BnHciProxy, BpHciProxy, IHciProxy,
};
use aidl::android::hardware::bluetooth::offload::leaudio::IHciProxyCallbacks::IHciProxyCallbacks;
use binder::{BinderFeatures, ExceptionCode, Interface, Result as BinderResult, Strong};
use bluetooth_offload_hci::IsoData;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

pub(crate) use aidl::android::hardware::bluetooth::offload::leaudio::StreamConfiguration::StreamConfiguration;

pub(crate) struct Service {
    state: Arc<Mutex<State>>,
}

static SERVICE: LazyLock<Service> = LazyLock::new(|| {
    let state = Arc::new(Mutex::new(State::default()));
    HciProxy::register(state.clone());
    Service { state }
});

#[derive(Default)]
struct State {
    arbiter: Weak<Arbiter>,
    tx_streams: HashMap<u16, StreamConfiguration>,
    rx_streams: HashMap<u16, StreamConfiguration>,
    callbacks: Option<Strong<dyn IHciProxyCallbacks>>,
}

impl Service {
    pub(crate) fn register() {
        LazyLock::force(&SERVICE);
    }

    pub(crate) fn reset() {
        let mut state = SERVICE.state.lock().unwrap();
        if let Some(callbacks) = &state.callbacks {
            for &handle in state.tx_streams.keys() {
                let _ = callbacks.stopStream(handle.into(), DataDirection::INPUT);
            }
            for &handle in state.rx_streams.keys() {
                let _ = callbacks.stopStream(handle.into(), DataDirection::OUTPUT);
            }
        }
        state.tx_streams.clear();
        state.rx_streams.clear();
    }

    pub(crate) fn set_arbiter(arbiter: Weak<Arbiter>) {
        let mut state = SERVICE.state.lock().unwrap();
        state.arbiter = arbiter;
    }

    pub(crate) fn start_stream(handle: u16, direction: DataDirection, config: StreamConfiguration) {
        let mut state = SERVICE.state.lock().unwrap();
        if let Some(callbacks) = &state.callbacks {
            let _ = callbacks.startStream(handle.into(), direction, &config);
        } else {
            log::warn!("Stream started without registered client");
        };

        match direction {
            DataDirection::INPUT => {
                state.tx_streams.insert(handle, config);
            }
            DataDirection::OUTPUT => {
                state.rx_streams.insert(handle, config);
            }
            _ => log::error!("Invalid direction"),
        }
    }

    pub(crate) fn stop_stream(handle: u16, direction: DataDirection) {
        let mut state = SERVICE.state.lock().unwrap();
        match direction {
            DataDirection::INPUT => {
                state.tx_streams.remove(&handle);
            }
            DataDirection::OUTPUT => {
                state.rx_streams.remove(&handle);
            }
            _ => log::error!("Invalid direction"),
        }
        if let Some(callbacks) = &state.callbacks {
            let _ = callbacks.stopStream(handle.into(), direction);
        };
    }

    pub(crate) fn iso_data_received(handle: u16, data: &[u8]) {
        let callbacks = SERVICE.state.lock().unwrap().callbacks.clone();
        if let Some(callbacks) = callbacks {
            let _ = callbacks.onIsoDataReceived(handle.into(), data);
        }
    }

    pub(crate) fn link_feedback(
        handle: u16,
        sequence_number: u16,
        anchor_point_delay: u16,
        sdu_input_status: u16,
    ) {
        let state = SERVICE.state.lock().unwrap();
        let Some(callbacks) = &state.callbacks else {
            return;
        };
        let _ = callbacks.linkFeedback(
            handle.into(),
            sequence_number.into(),
            anchor_point_delay.into(),
            sdu_input_status.into(),
        );
    }
}

struct HciProxy {
    state: Arc<Mutex<State>>,
}

impl Interface for HciProxy {}

impl HciProxy {
    fn register(state: Arc<Mutex<State>>) {
        binder::add_service(
            &format!("{}/default", BpHciProxy::get_descriptor()),
            BnHciProxy::new_binder(Self { state }, BinderFeatures::default()).as_binder(),
        )
        .expect("Failed to register service");
    }
}

impl IHciProxy for HciProxy {
    fn registerCallbacks(&self, callbacks: &Strong<dyn IHciProxyCallbacks>) -> BinderResult<()> {
        let mut state = self.state.lock().unwrap();
        state.callbacks = Some(callbacks.clone());
        for (handle, config) in state.tx_streams.iter() {
            let _ = callbacks.startStream((*handle).into(), DataDirection::INPUT, config);
        }
        for (handle, config) in state.rx_streams.iter() {
            let _ = callbacks.startStream((*handle).into(), DataDirection::OUTPUT, config);
        }
        Ok(())
    }

    fn sendPacket(&self, handle: i32, seqnum: i32, data: &[u8]) -> BinderResult<()> {
        let handle: u16 = handle.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let seqnum: u16 = seqnum.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;

        let state = self.state.lock().unwrap();
        match (state.arbiter.upgrade(), state.tx_streams.get(&handle)) {
            (Some(arbiter), Some(_)) => {
                assert!(
                    data.len() <= arbiter.max_buf_len(),
                    "SDU Fragmentation over HCI is not supported"
                );
                arbiter.push_audio(&IsoData::new(handle, seqnum, data));
            }
            _ => {
                log::warn!("Trashing packet received in bad state");
            }
        }

        Ok(())
    }
}
