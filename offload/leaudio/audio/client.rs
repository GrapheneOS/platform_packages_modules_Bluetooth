// Copyright (C) 2025, The Android Open Source Project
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

use crate::codec::AudioConfig;
use crate::ffi::{CAudioConfig, CCallbacks, CIsoStream, SwoffDirection};
use crate::receiver::Receiver;
use crate::streamer::{Callbacks, Streamer};
use aidl::android::hardware::bluetooth::offload::leaudio::DataDirection::DataDirection;
use aidl::android::hardware::bluetooth::offload::leaudio::IHciProxy::{BpHciProxy, IHciProxy};
use aidl::android::hardware::bluetooth::offload::leaudio::IHciProxyCallbacks::{
    BnHciProxyCallbacks, IHciProxyCallbacks,
};
use aidl::android::hardware::bluetooth::offload::leaudio::StreamConfiguration::StreamConfiguration;
use binder::{
    BinderFeatures, DeathRecipient, ExceptionCode, IBinder, Interface, Result as BinderResult,
    Strong, Weak as BinderWeak,
};
use std::cmp::min;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

struct HciClient {
    state: Arc<Mutex<State>>,
    status: Arc<Mutex<HashMap<u16, IsoStatus>>>,
}

#[derive(Default)]
struct State {
    tx_iso: HashMap<u16, IsoTxStream>,
    rx_iso: HashSet<u16>,
    tx_sessions: HashMap<u16, Arc<Streamer<StreamerEvents>>>,
    rx_sessions: HashMap<u16, Arc<Receiver<StreamerEvents>>>,
}

struct IsoTxStream {
    t0: Option<Instant>,
    iso_interval_us: u32,
    sdu_interval_us: u32,
    max_sdu_size: usize,
    clock: Option<IsoClock>,
}

#[derive(Default)]
struct IsoClock {
    state: IsoClockState,
    sn: i64,
    dt: i64,
}

enum IsoClockState {
    Probe(u8),
    Decimate(Instant),
}

impl Default for IsoClockState {
    fn default() -> Self {
        IsoClockState::Probe(0)
    }
}

#[derive(Clone)]
struct Service {
    interface: Strong<dyn IHciProxy>,
    state: Arc<Mutex<State>>,
    status: Arc<Mutex<HashMap<u16, IsoStatus>>>,
}

static SERVICE: RwLock<Option<(Service, DeathRecipient)>> = RwLock::new(None);

fn get_service() -> Service {
    if let Some((s, _)) = &*SERVICE.read().unwrap() {
        return s.clone();
    }

    let Ok(interface) = binder::wait_for_interface::<dyn IHciProxy>(&format!(
        "{}/default",
        BpHciProxy::get_descriptor()
    )) else {
        panic!("Failed to connect to HCI-Proxy service")
    };

    let state = Arc::new(Mutex::new(Default::default()));
    let status = Arc::new(Mutex::new(Default::default()));
    let binder_client = BnHciProxyCallbacks::new_binder(
        HciClient { state: state.clone(), status: status.clone() },
        BinderFeatures::default(),
    );

    let mut death_recipient = DeathRecipient::new(move || {
        log::info!("HCI Proxy has died");
        *SERVICE.write().unwrap() = None;
    });
    interface.as_binder().link_to_death(&mut death_recipient).expect("Link to death");

    interface.registerCallbacks(&binder_client).expect("Registering Callbacks");

    let service = Service { interface: interface.clone(), state, status };
    *SERVICE.write().unwrap() = Some((service.clone(), death_recipient));
    service
}

impl Interface for HciClient {}

impl IHciProxyCallbacks for HciClient {
    fn startStream(
        &self,
        handle: i32,
        direction: DataDirection,
        configuration: &StreamConfiguration,
    ) -> BinderResult<()> {
        let handle: u16 = handle.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let iso_interval_us: u32 =
            configuration.isoIntervalUs.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let sdu_interval_us: u32 =
            configuration.sduIntervalUs.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let max_sdu_size: usize =
            configuration.maxSduSize.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;

        let mut state = self.state.lock().unwrap();

        match direction {
            DataDirection::INPUT => {
                let mut sdu_interval_us = sdu_interval_us;
                if sdu_interval_us == 0 {
                    if let Some(streamer) = state.tx_sessions.get(&handle) {
                        sdu_interval_us = streamer.frame_duration_us();
                        log::info!(
                            "sdu_interval is 0, fallback to frame_duration: {}",
                            sdu_interval_us
                        );
                    }
                }
                if configuration.linkFeedbackSupported {
                    state.tx_iso.insert(
                        handle,
                        IsoTxStream {
                            t0: None,
                            iso_interval_us,
                            sdu_interval_us,
                            max_sdu_size,
                            clock: Some(IsoClock::default()),
                        },
                    );
                } else {
                    let t0 = Instant::now();
                    state.tx_iso.insert(
                        handle,
                        IsoTxStream {
                            t0: Some(t0),
                            iso_interval_us,
                            sdu_interval_us,
                            max_sdu_size,
                            clock: None,
                        },
                    );
                    if let Some(streamer) = state.tx_sessions.get(&handle) {
                        streamer.enable(handle, t0, false, sdu_interval_us, max_sdu_size);
                    } else {
                        log::info!(
                            "TX session not yet setup for handle 0x{handle:04x}. \
                            (Expected for HW offload, or pending SW offload setup)"
                        );
                    }
                }
                Ok(())
            }
            DataDirection::OUTPUT => {
                if !bluetooth_swoffload_aconfig_flags_rust::swoffload_peripheral_decoding_feature()
                {
                    log::error!("Peripheral feature is not enabled");
                    return Err(ExceptionCode::UNSUPPORTED_OPERATION.into());
                }
                state.rx_iso.insert(handle);
                if let Some(receiver) = state.rx_sessions.get(&handle) {
                    receiver.enable(handle);
                } else {
                    log::info!(
                        "RX session not yet setup for handle 0x{handle:04x}. \
                        (Expected for HW offload, or pending SW offload setup)"
                    );
                }
                Ok(())
            }
            _ => {
                log::error!("Invalid direction");
                Err(ExceptionCode::ILLEGAL_ARGUMENT.into())
            }
        }
    }

    fn stopStream(&self, handle: i32, direction: DataDirection) -> BinderResult<()> {
        let handle: u16 = handle.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;

        let mut state = self.state.lock().unwrap();
        match direction {
            DataDirection::INPUT => {
                if let Some(streamer) = state.tx_sessions.get(&handle) {
                    streamer.disable(handle);
                }
                state.tx_iso.remove(&handle);
                Ok(())
            }
            DataDirection::OUTPUT => {
                if !bluetooth_swoffload_aconfig_flags_rust::swoffload_peripheral_decoding_feature()
                {
                    log::error!("Peripheral feature is not enabled");
                    return Err(ExceptionCode::UNSUPPORTED_OPERATION.into());
                }
                if let Some(receiver) = state.rx_sessions.get(&handle) {
                    receiver.disable(handle);
                }
                state.rx_iso.remove(&handle);
                Ok(())
            }
            _ => {
                log::error!("Invalid direction");
                Err(ExceptionCode::ILLEGAL_ARGUMENT.into())
            }
        }
    }

    fn linkFeedback(
        &self,
        handle: i32,
        sequence_number: i32,
        anchor_point_delay: i32,
        sdu_input_status: i32,
    ) -> BinderResult<()> {
        let handle: u16 = handle.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let sequence_number: u16 =
            sequence_number.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let anchor_point_delay: u16 =
            anchor_point_delay.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let sdu_input_status: u16 =
            sdu_input_status.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;

        let t = Instant::now() - Duration::from_micros(anchor_point_delay.into());
        let mut state = self.state.lock().unwrap();
        let streamer = state.tx_sessions.get(&handle).cloned();

        let Some(iso) = state.tx_iso.get_mut(&handle) else {
            return Ok(());
        };

        if let Some(status) = self.status.lock().unwrap().get(&handle) {
            status.check(
                sequence_number,
                sdu_input_status,
                iso.iso_interval_us,
                iso.sdu_interval_us,
            );
        }

        let Some(clock) = iso.clock.as_mut() else {
            log::warn!("Unexpected link feedback: clock is None");
            return Ok(());
        };
        clock.sn += sequence_number.wrapping_sub(clock.sn as u16) as i64;

        let t0 = iso.t0.unwrap_or(
            t - Duration::from_micros(sequence_number as u64 * iso.sdu_interval_us as u64),
        );
        iso.t0 = Some(t0);

        clock.dt =
            min(clock.dt, (t - t0).as_micros() as i64 - clock.sn * iso.sdu_interval_us as i64);

        clock.state = match clock.state {
            IsoClockState::Probe(n) if n < 5 => IsoClockState::Probe(n + 1),
            IsoClockState::Probe(_) => {
                assert!(clock.dt <= 0);
                let t0 = t0 - Duration::from_micros(-clock.dt as u64);
                if let Some(ref streamer) = streamer {
                    streamer.enable(handle, t0, true, iso.sdu_interval_us, iso.max_sdu_size);
                }
                iso.t0 = Some(t0);
                clock.dt = i64::MAX;
                IsoClockState::Decimate(t0)
            }
            IsoClockState::Decimate(t0) if t.duration_since(t0) < Duration::from_secs(1) => {
                IsoClockState::Decimate(t0)
            }
            IsoClockState::Decimate(t0) => {
                if let Some(ref streamer) = streamer {
                    streamer.anchor(handle, clock.sn, clock.dt);
                }
                clock.dt = i64::MAX;
                IsoClockState::Decimate(t0 + Duration::from_secs(1))
            }
        };

        Ok(())
    }

    fn onIsoDataReceived(&self, handle: i32, data: &[u8]) -> BinderResult<()> {
        let handle: u16 = handle.try_into().map_err(|_| ExceptionCode::ILLEGAL_ARGUMENT)?;
        let state = self.state.lock().unwrap();
        if let Some(receiver) = state.rx_sessions.get(&handle) {
            receiver.push_iso(data);
        }
        Ok(())
    }
}

enum StreamData {
    Input(Arc<Streamer<StreamerEvents>>),
    Output(Arc<Receiver<StreamerEvents>>),
}

pub struct Stream {
    handles: Vec<u16>,
    data: StreamData,
}

impl Stream {
    pub fn new(
        iso_streams: &[CIsoStream],
        audio: &CAudioConfig,
        latency: Duration,
        ccb: &CCallbacks,
        direction: SwoffDirection,
    ) -> Result<Stream, String> {
        match direction {
            SwoffDirection::Input => Self::new_input(iso_streams, audio, latency, ccb),
            SwoffDirection::Output => Self::new_output(iso_streams, audio, ccb),
        }
    }

    fn new_input(
        iso_streams: &[CIsoStream],
        audio: &CAudioConfig,
        latency: Duration,
        ccb: &CCallbacks,
    ) -> Result<Stream, String> {
        let service = get_service();
        let mut state = service.state.lock().unwrap();

        if iso_streams.iter().any(|s| state.tx_sessions.contains_key(&s.handle)) {
            return Err("ISO Stream already used for this direction".to_string());
        }

        let callbacks = StreamerEvents::new(
            *ccb,
            Strong::downgrade(&service.interface),
            service.status.clone(),
        );
        let audio_config = AudioConfig::from(audio);

        log::info!("Create streamer");
        let streamer = Arc::new(Streamer::new(iso_streams, &audio_config, latency, callbacks)?);
        for iso_stream in iso_streams {
            state.tx_sessions.insert(iso_stream.handle, streamer.clone());
        }

        for iso_stream in iso_streams {
            if let Some(iso) = state.tx_iso.get_mut(&iso_stream.handle) {
                if iso.sdu_interval_us == 0 {
                    iso.sdu_interval_us = audio_config.frame_duration_us;
                    log::info!(
                        "Deferred fallback for sdu_interval to {} for handle 0x{:04x}",
                        iso.sdu_interval_us,
                        iso_stream.handle
                    );
                }
                if let Some(t0) = iso.t0 {
                    streamer.enable(
                        iso_stream.handle,
                        t0,
                        iso.clock.is_some(),
                        iso.sdu_interval_us,
                        iso.max_sdu_size,
                    );
                }
            }
        }

        Ok(Stream {
            handles: iso_streams.iter().map(|e| e.handle).collect(),
            data: StreamData::Input(streamer),
        })
    }

    fn new_output(
        iso_streams: &[CIsoStream],
        audio: &CAudioConfig,
        ccb: &CCallbacks,
    ) -> Result<Stream, String> {
        if !bluetooth_swoffload_aconfig_flags_rust::swoffload_peripheral_decoding_feature() {
            log::error!("Peripheral decoding feature is not enabled");
            return Err("Peripheral decoding feature is not enabled".to_string());
        }

        let service = get_service();
        let mut state = service.state.lock().unwrap();

        if iso_streams.iter().any(|s| state.rx_sessions.contains_key(&s.handle)) {
            return Err("ISO Stream already used for this direction".to_string());
        }

        let callbacks = StreamerEvents::new(
            *ccb,
            Strong::downgrade(&service.interface),
            service.status.clone(),
        );
        let audio_config = AudioConfig::from(audio);

        log::info!("Create receiver");
        let receiver = Arc::new(Receiver::new(iso_streams, &audio_config, callbacks)?);
        for iso_stream in iso_streams {
            state.rx_sessions.insert(iso_stream.handle, receiver.clone());
        }

        for &h in iso_streams.iter().filter_map(|e| state.rx_iso.get(&e.handle)) {
            receiver.enable(h);
        }

        Ok(Stream {
            handles: iso_streams.iter().map(|e| e.handle).collect(),
            data: StreamData::Output(receiver),
        })
    }

    pub fn write(&self, chunk: &[u8]) -> Result<usize, String> {
        match &self.data {
            StreamData::Input(streamer) => streamer.write(chunk),
            _ => Err("Cannot write to an RX stream".to_string()),
        }
    }

    pub fn read(&self, chunk: &mut [u8]) -> Result<usize, String> {
        match &self.data {
            StreamData::Output(receiver) => Ok(receiver.read(chunk)),
            _ => Err("Cannot read from an TX stream".to_string()),
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let service = get_service();
        let mut state = service.state.lock().unwrap();
        for h in &self.handles {
            match self.data {
                StreamData::Input(_) => {
                    state.tx_sessions.remove(h);
                }
                StreamData::Output(_) => {
                    state.rx_sessions.remove(h);
                }
            }
        }
    }
}

struct StreamerEvents {
    ccb: Mutex<CCallbacks>,
    hci: BinderWeak<dyn IHciProxy>,
    status: Arc<Mutex<HashMap<u16, IsoStatus>>>,
}

impl StreamerEvents {
    fn new(
        ccb: CCallbacks,
        hci: BinderWeak<dyn IHciProxy>,
        status: Arc<Mutex<HashMap<u16, IsoStatus>>>,
    ) -> Self {
        Self { ccb: Mutex::new(ccb), hci, status }
    }
}

impl Callbacks for StreamerEvents {
    fn start(&self) {
        self.ccb.lock().unwrap().start();
    }

    fn stop(&self) {
        self.ccb.lock().unwrap().stop();
    }

    fn send(&self, handle: u16, sequence_number: u16, data: &[u8]) {
        let Ok(hci) = self.hci.upgrade() else {
            return;
        };

        if let Err(e) = hci.sendPacket(handle.into(), sequence_number.into(), data) {
            log::error!("Cannot send packet to HCI: {e:?}");
        }

        if let Some(status) = self.status.lock().unwrap().get_mut(&handle) {
            status.update(sequence_number);
        }
    }
}

#[derive(Default)]
struct IsoStatus {
    last_sn: u16,
    history: u64,
}

impl IsoStatus {
    fn update(&mut self, sn: u16) {
        let sn_diff = sn.wrapping_sub(self.last_sn);
        self.last_sn = sn;
        self.history = 1 | if sn_diff < 64 { self.history << sn_diff } else { 0 };
    }

    fn check(&self, sn: u16, status: u16, iso_interval_us: u32, sdu_interval_us: u32) {
        if sdu_interval_us == 0 {
            return;
        }
        // The host may send multiple SDUs per ISO interval. We calculate how many SDUs
        // the host is leading relative to the controller's reported starting sequence number.
        let host_lead_sdus = self.last_sn.wrapping_sub(sn) as i16;

        for i in (0..(iso_interval_us / sdu_interval_us) as u16).rev() {
            // Map the controller's sub-SDU index `i` (representing SDU `sn + i`) to our
            // transmission history. Since `self.last_sn` is stored at bit 0, SDU `sn + i`
            // is located exactly at history bit index `self.last_sn - (sn + i)`.
            let sdu_sent = if let Some(history_bit_index) = host_lead_sdus.checked_sub(i as i16) {
                // Bits represent active transmission window. If the SDU was sent,
                // its corresponding bit in the history mask will be 1.
                if (0..64).contains(&history_bit_index) {
                    ((self.history >> history_bit_index) & 1) == 1
                } else {
                    false
                }
            } else {
                false
            };
            if sdu_sent && ((status >> i) & 1) == 0 {
                log::warn!("SDU {} late received by the controller", sn.wrapping_add(i));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hciclient_start_stop_stream_output() {
        let is_peripheral_decoding_enabled =
            bluetooth_swoffload_aconfig_flags_rust::swoffload_peripheral_decoding_feature();
        if !is_peripheral_decoding_enabled {
            return;
        }

        let state = Arc::new(Mutex::new(State::default()));
        let status = Arc::new(Mutex::new(HashMap::new()));
        let client = HciClient { state: state.clone(), status };

        let config = StreamConfiguration {
            isoIntervalUs: 10000,
            sduIntervalUs: 10000,
            maxSduSize: 120,
            linkFeedbackSupported: false,
            flushTimeout: 0,
        };

        // startStream OUTPUT
        let result = client.startStream(0x123, DataDirection::OUTPUT, &config);
        assert!(result.is_ok());

        {
            let st = state.lock().unwrap();
            assert!(st.rx_iso.contains(&0x123));
        }

        // stopStream OUTPUT
        let result = client.stopStream(0x123, DataDirection::OUTPUT);
        assert!(result.is_ok());

        {
            let st = state.lock().unwrap();
            assert!(!st.rx_iso.contains(&0x123));
        }
    }

    #[test]
    fn test_hciclient_start_stop_stream_input() {
        let state = Arc::new(Mutex::new(State::default()));
        let status = Arc::new(Mutex::new(HashMap::new()));
        let client = HciClient { state: state.clone(), status };

        let config = StreamConfiguration {
            isoIntervalUs: 10000,
            sduIntervalUs: 10000,
            maxSduSize: 120,
            linkFeedbackSupported: false,
            flushTimeout: 0,
        };

        // startStream INPUT
        let result = client.startStream(0x456, DataDirection::INPUT, &config);
        assert!(result.is_ok());

        {
            let st = state.lock().unwrap();
            assert!(st.tx_iso.contains_key(&0x456));
        }

        // stopStream INPUT
        let result = client.stopStream(0x456, DataDirection::INPUT);
        assert!(result.is_ok());

        {
            let st = state.lock().unwrap();
            assert!(!st.tx_iso.contains_key(&0x456));
        }
    }

    /// Verify that `startStream` handles both `sduIntervalUs` and `maxSduSize`
    /// being 0 by falling back to appropriate defaults, preventing crashes
    /// and ensuring correct timing.
    #[test]
    fn test_hciclient_start_stream_input_fallback() {
        // Define a dummy struct with the exact same layout as CCallbacks in ffi.rs.
        // This allows us to construct it in the test without making its fields
        // public in production.
        // SAFETY: CCallbacks is marked #[repr(C)] in ffi.rs, so its layout is guaranteed to be
        // identical to this repr(C) struct.
        #[repr(C)]
        struct DummyCCallbacks {
            handle: *const std::ffi::c_void,
            start: unsafe extern "C" fn(*const std::ffi::c_void),
            stop: unsafe extern "C" fn(*const std::ffi::c_void),
        }

        unsafe extern "C" fn dummy_start(_: *const std::ffi::c_void) {}
        unsafe extern "C" fn dummy_stop(_: *const std::ffi::c_void) {}

        let dummy_ccb =
            DummyCCallbacks { handle: std::ptr::null(), start: dummy_start, stop: dummy_stop };

        // SAFETY: We are transmuting between two repr(C) structs with identical
        // field types and order.
        // This is safe as long as the definition of CCallbacks in ffi.rs does not change.
        let ccb: crate::ffi::CCallbacks = unsafe { std::mem::transmute(dummy_ccb) };

        let state = Arc::new(Mutex::new(State::default()));
        let status = Arc::new(Mutex::new(HashMap::new()));
        let client = HciClient { state: state.clone(), status: status.clone() };

        struct DummyHciProxy;
        impl Interface for DummyHciProxy {}
        impl IHciProxy for DummyHciProxy {
            fn registerCallbacks(
                &self,
                _callbacks: &Strong<dyn IHciProxyCallbacks>,
            ) -> BinderResult<()> {
                Ok(())
            }
            fn sendPacket(&self, _handle: i32, _seqnum: i32, _data: &[u8]) -> BinderResult<()> {
                Ok(())
            }
        }

        use aidl::android::hardware::bluetooth::offload::leaudio::IHciProxy::BnHciProxy;
        let dummy_hci = BnHciProxy::new_binder(DummyHciProxy, BinderFeatures::default());
        let weak_hci = Strong::downgrade(&dummy_hci);

        let events = StreamerEvents { ccb: Mutex::new(ccb), hci: weak_hci, status: status.clone() };

        let iso_streams = vec![CIsoStream { handle: 0x456, channel_allocation: 3 }];
        let audio_config = AudioConfig::dummy_for_test();
        let streamer = Arc::new(
            Streamer::new(&iso_streams, &audio_config, Duration::from_millis(0), events).unwrap(),
        );

        {
            let mut st = state.lock().unwrap();
            st.tx_sessions.insert(0x456, streamer.clone());
        }

        let config = StreamConfiguration {
            isoIntervalUs: 10000,
            sduIntervalUs: 0, // Trigger fallback for sdu_interval
            maxSduSize: 0,    // Trigger fallback for maxSduSize
            linkFeedbackSupported: false,
            flushTimeout: 0,
        };

        // startStream INPUT
        let result = client.startStream(0x456, DataDirection::INPUT, &config);
        assert!(result.is_ok());

        // Verify sdu_interval fallback in tx_iso
        {
            let st = state.lock().unwrap();
            let iso = st.tx_iso.get(&0x456).unwrap();
            assert_eq!(iso.sdu_interval_us, audio_config.frame_duration_us);
        }
    }

    #[test]
    fn test_hciclient_on_iso_data_received() {
        let state = Arc::new(Mutex::new(State::default()));
        let status = Arc::new(Mutex::new(HashMap::new()));
        let client = HciClient { state: state.clone(), status };

        // Ensure it doesn't crash even if rx_sessions is empty
        let result = client.onIsoDataReceived(0x123, &[0, 1, 2, 3]);
        assert!(result.is_ok());
    }

    // Helper to create dummy events for testing Streamer
    fn create_dummy_events() -> StreamerEvents {
        #[repr(C)]
        struct DummyCCallbacks {
            handle: *const std::ffi::c_void,
            start: unsafe extern "C" fn(*const std::ffi::c_void),
            stop: unsafe extern "C" fn(*const std::ffi::c_void),
        }
        unsafe extern "C" fn dummy_start(_: *const std::ffi::c_void) {}
        unsafe extern "C" fn dummy_stop(_: *const std::ffi::c_void) {}
        let dummy_ccb =
            DummyCCallbacks { handle: std::ptr::null(), start: dummy_start, stop: dummy_stop };
        // SAFETY: DummyCCallbacks has the same layout as CCallbacks.
        let ccb: crate::ffi::CCallbacks = unsafe { std::mem::transmute(dummy_ccb) };

        let status = Arc::new(Mutex::new(HashMap::new()));
        struct DummyHciProxy;
        impl Interface for DummyHciProxy {}
        impl IHciProxy for DummyHciProxy {
            fn registerCallbacks(
                &self,
                _callbacks: &Strong<dyn IHciProxyCallbacks>,
            ) -> BinderResult<()> {
                Ok(())
            }
            fn sendPacket(&self, _handle: i32, _seqnum: i32, _data: &[u8]) -> BinderResult<()> {
                Ok(())
            }
        }
        use aidl::android::hardware::bluetooth::offload::leaudio::IHciProxy::BnHciProxy;
        let dummy_hci = BnHciProxy::new_binder(DummyHciProxy, BinderFeatures::default());
        let weak_hci = Strong::downgrade(&dummy_hci);
        StreamerEvents { ccb: Mutex::new(ccb), hci: weak_hci, status }
    }

    #[test]
    fn test_streamer_mono_allocation_0() {
        let events = create_dummy_events();
        let iso_streams = vec![CIsoStream { handle: 0x456, channel_allocation: 0 }];
        let audio_config = AudioConfig::dummy_for_test();

        let streamer = Streamer::new(&iso_streams, &audio_config, Duration::from_millis(0), events);
        assert!(streamer.is_ok());
        let streamer = streamer.unwrap();

        let t0 = Instant::now();
        streamer.enable(0x456, t0, false, audio_config.frame_duration_us, 120);
    }

    #[test]
    fn test_streamer_left_only() {
        let events = create_dummy_events();
        let iso_streams = vec![CIsoStream { handle: 0x456, channel_allocation: 1 }];
        let audio_config = AudioConfig::dummy_for_test();

        let streamer = Streamer::new(&iso_streams, &audio_config, Duration::from_millis(0), events);
        assert!(streamer.is_ok());
        let streamer = streamer.unwrap();

        let t0 = Instant::now();
        streamer.enable(0x456, t0, false, audio_config.frame_duration_us, 120);
    }

    #[test]
    fn test_streamer_right_only() {
        let events = create_dummy_events();
        let iso_streams = vec![CIsoStream { handle: 0x456, channel_allocation: 2 }];
        let audio_config = AudioConfig::dummy_for_test();

        let streamer = Streamer::new(&iso_streams, &audio_config, Duration::from_millis(0), events);
        assert!(streamer.is_ok());
        let streamer = streamer.unwrap();

        let t0 = Instant::now();
        streamer.enable(0x456, t0, false, audio_config.frame_duration_us, 120);
    }

    #[test]
    fn test_streamer_dual_stream_stereo() {
        let events = create_dummy_events();
        let iso_streams = vec![
            CIsoStream { handle: 0x111, channel_allocation: 1 },
            CIsoStream { handle: 0x222, channel_allocation: 2 },
        ];
        let audio_config = AudioConfig::dummy_for_test();

        let streamer = Streamer::new(&iso_streams, &audio_config, Duration::from_millis(0), events);
        assert!(streamer.is_ok());
        let streamer = streamer.unwrap();

        let t0 = Instant::now();
        // Enable both streams
        streamer.enable(0x111, t0, false, audio_config.frame_duration_us, 120);
        streamer.enable(0x222, t0, false, audio_config.frame_duration_us, 120);
    }

    #[test]
    fn test_isostatus_check_sdu_alignment() {
        let mut isostatus = IsoStatus::default();

        // 1. Single SDU per ISO Interval (ISO: 20ms, SDU: 20ms -> 1 SDU)
        // Host sends SDU 100
        isostatus.update(100);
        // Controller reports status for interval starting at 100. SDU 100 is OK (status bit 0 = 1).
        // This should NOT log any warnings.
        isostatus.check(100, 0x01, 20000, 20000);

        // 2. Multi SDU per ISO Interval (ISO: 20ms, SDU: 10ms -> 2 SDUs)
        // Host sends SDU 101 and 102
        isostatus.update(101);
        isostatus.update(102);
        // Controller reports status for interval starting at 101.
        // SDU 101 is received on time (status bit 0 = 1).
        // SDU 102 is LATE (status bit 1 = 0).
        // Should successfully map SDU 102 to host history bit 0 (sent status)
        // and identify that it was sent but late-received, triggering a warning.
        isostatus.check(101, 0x01, 20000, 10000);
    }

    #[test]
    fn test_isostatus_check_overflow_underflow() {
        let mut isostatus = IsoStatus::default();
        isostatus.update(100);

        // 1. Divide by zero protection
        isostatus.check(100, 0x01, 20000, 0); // Must not panic!

        // 2. Subtraction underflow protection (when host_lead_sdus is extreme)
        // If last_sn = 100 and sn = 32868, sn_diff = 32768 (which is i16::MIN as i16).
        // host_lead_sdus = -32768.
        // Subtracting i (e.g. 1) will underflow i16.
        isostatus.last_sn = 100;
        isostatus.check(32868, 0x01, 40000, 10000); // i goes from 0 to 3. -32768 - 1 underflows! Must not panic!
    }
}
