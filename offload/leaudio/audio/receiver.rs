// Copyright (C) 2026, The Android Open Source Project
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

use crate::codec::{self, AudioConfig, Decode};
use crate::ffi::CIsoStream;
use crate::streamer::Callbacks;
use bluetooth_offload_hci::{IsoData, IsoSduFragment, IsoSduHeader};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const AUDIO_READ_TIMEOUT: Duration = Duration::from_millis(20);

const MAX_INPUT_QUEUE_LEN: usize = 100;
const MAX_REASSEMBLY_BUFFER_LEN: usize = 4096;

// Pre-allocation sizes for performance.
// 320 bytes covers typical high-quality LC3 stereo frames (e.g., 48kHz, 10ms at ~128kbps
// per channel).
const INITIAL_REASSEMBLY_BUFFER_CAPACITY: usize = 320;
// Buffer a small number of frames (e.g., 40ms of audio at 10ms/frame) to handle minor thread
// scheduling jitter.
const INITIAL_DECODED_FRAMES_CAPACITY: usize = 4;
// Limit buffer size to ~160ms (16 frames at 10ms interval) to prevent OOM
const MAX_BUFFERED_FRAMES: usize = 16;

const MAX_PLC_GAP_DURATION_US: u32 = 100_000; // 100ms

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
enum PacketStatus {
    Valid = 0b00,
    PossiblyInvalid = 0b01,
    LostData = 0b10,
    Reserved = 0b11,
}

impl From<u16> for PacketStatus {
    fn from(v: u16) -> Self {
        match v & 0b11 {
            0b00 => PacketStatus::Valid,
            0b01 => PacketStatus::PossiblyInvalid,
            0b10 => PacketStatus::LostData,
            0b11 => PacketStatus::Reserved,
            _ => unreachable!(),
        }
    }
}

pub struct Receiver<Cb: Callbacks> {
    state: Arc<Mutex<RxState>>,
    iso: Arc<IsoState>,
    audio: AudioConfig,
    callbacks: Arc<Cb>,
    input_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    input_cvar: Arc<Condvar>,
    output_cvar: Arc<Condvar>,
    worker: Mutex<Option<Worker>>,
}

#[derive(Default)]
struct RxState {
    iso_streams: HashMap<u16, Arc<Mutex<IsoRxStream>>>,
    pcm_buffer: VecDeque<u8>,
}

enum ReassemblyResult {
    Incomplete,
    Complete(Vec<u8>),
    Corrupted,
}

struct IsoReassembler {
    buffer: Vec<u8>,
    sdu_len: usize,
}

impl IsoReassembler {
    pub fn new() -> Self {
        Self { buffer: Vec::with_capacity(INITIAL_REASSEMBLY_BUFFER_CAPACITY), sdu_len: 0 }
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    pub fn push(&mut self, fragment: IsoSduFragment, payload: &[u8]) -> ReassemblyResult {
        match fragment {
            IsoSduFragment::First { hdr, is_last: true } => {
                self.buffer.clear();
                if payload.len() != hdr.sdu_length as usize {
                    log::warn!(
                        "SDU Length Mismatch: Header {}, Actual {}",
                        hdr.sdu_length,
                        payload.len()
                    );
                    return ReassemblyResult::Corrupted;
                }
                ReassemblyResult::Complete(payload.to_vec())
            }
            IsoSduFragment::First { hdr, is_last: false } => {
                self.buffer.clear();
                self.buffer.extend_from_slice(payload);
                self.sdu_len = hdr.sdu_length as usize;
                ReassemblyResult::Incomplete
            }
            IsoSduFragment::Continue { is_last } => {
                if self.buffer.is_empty() {
                    log::warn!("Received Continue fragment without First fragment");
                    return ReassemblyResult::Incomplete;
                }

                // Prevent malicious/buggy controller from causing unbounded growth (OOM)
                if self.buffer.len() + payload.len() <= MAX_REASSEMBLY_BUFFER_LEN {
                    self.buffer.extend_from_slice(payload);
                } else {
                    log::warn!("Reassembly buffer exceeded limit. Dropping fragment payload.");
                }

                if is_last {
                    let data = std::mem::take(&mut self.buffer);
                    if data.len() != self.sdu_len {
                        log::warn!(
                            "SDU Length Mismatch: Header {}, Actual {}",
                            self.sdu_len,
                            data.len()
                        );
                        return ReassemblyResult::Corrupted;
                    }
                    return ReassemblyResult::Complete(data);
                }
                ReassemblyResult::Incomplete
            }
        }
    }
}

struct IsoRxStream {
    reassembler: IsoReassembler,
    next_seq_num: Option<u16>,
    current_timestamp: Option<u32>,
    max_plc_frames: i16,
    decoder: Box<dyn Decode>,
    decoded_frames: BoundedFrameQueue,
    channels: usize,
}

impl IsoRxStream {
    fn decode_and_push(&mut self, data: &[u8], seq_num: u16, timestamp: Option<u32>) {
        let pcm = self.decoder.decode(data, self.channels);
        self.decoded_frames.push(DecodedFrame { seq_num, timestamp, samples: pcm });
    }

    pub fn process_packet(
        &mut self,
        iso_data: IsoData,
        output_cvar: &Condvar,
        frame_duration_us: u32,
    ) {
        // 1. Handle sequence gaps and status for First fragments
        if let IsoSduFragment::First { ref hdr, .. } = iso_data.sdu_fragment {
            // Check if we are aborting a previous SDU (Matches original logic)
            if !self.reassembler.is_empty() {
                log::warn!("Buffer not empty on First fragment. Aborting previous SDU.");
                self.reassembler.clear();
                // Decrement next_seq_num to let handle_sequence_gap handle it as a gap
                self.next_seq_num = Some(self.next_seq_num.unwrap().wrapping_sub(1));
            }

            let next_seq = hdr.sequence_number.wrapping_add(1);
            let res = self.handle_sequence_gap(hdr, output_cvar, frame_duration_us);
            // Update next_seq_num to allow resync on failure
            self.next_seq_num = Some(next_seq);
            if res.is_err() {
                return;
            }

            match PacketStatus::from(hdr.status) {
                PacketStatus::Valid => {
                    self.current_timestamp = hdr.timestamp;
                }
                PacketStatus::PossiblyInvalid | PacketStatus::LostData | PacketStatus::Reserved => {
                    // Treated as Lost (PLC)
                    log::warn!("Controller reported lost/invalid/reserved packet status...");
                    self.decode_and_push(&[], hdr.sequence_number, hdr.timestamp);
                    output_cvar.notify_one();
                    return;
                }
            }
        }

        // 2. Handle reassembly
        let event = self.reassembler.push(iso_data.sdu_fragment, iso_data.payload);

        // 3. Act on reassembly event
        match event {
            ReassemblyResult::Complete(sdu) => {
                let seq_num = self.next_seq_num.unwrap().wrapping_sub(1);
                self.decode_and_push(&sdu, seq_num, self.current_timestamp);
                output_cvar.notify_one();
            }
            ReassemblyResult::Corrupted => {
                let seq_num = self.next_seq_num.unwrap().wrapping_sub(1);
                self.decode_and_push(&[], seq_num, self.current_timestamp);
                output_cvar.notify_one();
            }
            ReassemblyResult::Incomplete => {}
        }
    }

    /// Checks for sequence number gaps and handles late packets.
    ///
    /// In a fully compliant system, Controller fills all gaps with reports,
    /// so `diff < 0` and `diff > 0` should theoretically never happen.
    /// This is defensive programming to handle non-compliant hardware.
    fn handle_sequence_gap(
        &mut self,
        hdr: &IsoSduHeader,
        output_cvar: &Condvar,
        frame_duration_us: u32,
    ) -> Result<(), ()> {
        let expected_sn = self.next_seq_num.unwrap_or(hdr.sequence_number);
        let diff = hdr.sequence_number.wrapping_sub(expected_sn) as i16;

        if diff < 0 {
            // Late packet (diff < 0)
            // In a compliant system, Controller won't send this after reporting Lost.
            // This handles non-compliant Controllers sending packets out of order.
            log::warn!(
                "Dropping late packet: Expected SN {}, Got {}",
                expected_sn,
                hdr.sequence_number
            );
            return Err(());
        }

        if diff > 0 {
            // Transport Gap / Packet Loss (diff > 0)
            // In a compliant system, Controller must send Lost reports, so no gaps.
            // This handles non-compliant Controllers staying silent on packet loss.
            log::warn!(
                "Transport Gap detected: Expected SN {}, Got {}, Diff {}",
                expected_sn,
                hdr.sequence_number,
                diff
            );

            // Gap Filling PLC
            if diff < self.max_plc_frames {
                for i in 0..diff {
                    let sn = expected_sn.wrapping_add(i as u16);
                    // TODO: Support multiple frames per SDU.
                    // Currently we assume 1 SDU = 1 Frame.
                    let timestamp = hdr
                        .timestamp
                        .map(|ts| ts.wrapping_sub(frame_duration_us * (diff - i) as u32));
                    self.decode_and_push(&[], sn, timestamp);
                }
                output_cvar.notify_one();
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct IsoState {
    streams: [IsoStream; 2],
    output_channel_count: usize,
}

#[derive(Clone, Copy, Default)]
struct IsoStream {
    handle: u16,
    channel_count: usize,
    channel_allocation: u32,
}

struct Worker {
    thread: Option<JoinHandle<()>>,
    halt: Arc<AtomicBool>,
    input_cvar: Arc<Condvar>,
}

impl Worker {
    pub fn spawn<Cb: Callbacks>(
        state: Arc<Mutex<RxState>>,
        input_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
        input_cvar: Arc<Condvar>,
        output_cvar: Arc<Condvar>,
        frame_duration_us: u32,
    ) -> Self {
        let halt = Arc::new(AtomicBool::new(false));
        let halt_clone = halt.clone();
        let input_cvar_clone = input_cvar.clone();

        let thread = thread::Builder::new()
            .name("lea_swoff_rx".to_owned())
            .spawn(move || {
                #[cfg(not(target_env = "musl"))]
                {
                    // Configure the thread scheduling to be SCHED_FIFO with priority 1.
                    // SAFETY: sched_param is passed by reference and thus is a valid pointer.
                    unsafe {
                        let sched_param = libc::sched_param { sched_priority: 1 };
                        let ret = libc::sched_setscheduler(0, libc::SCHED_FIFO, &sched_param);
                        if ret != 0 {
                            log::warn!("Failed to set SCHED_FIFO priority for rx worker thread");
                        }
                    }
                }

                log::info!("RX Streaming started");

                while !halt_clone.load(Ordering::Relaxed) {
                    let packet = {
                        let mut queue = input_queue.lock().unwrap();
                        while queue.is_empty() && !halt_clone.load(Ordering::Relaxed) {
                            queue = input_cvar_clone.wait(queue).unwrap();
                        }
                        if halt_clone.load(Ordering::Relaxed) {
                            break;
                        }
                        queue.pop_front()
                    };

                    if let Some(data) = packet {
                        Receiver::<Cb>::process_packet(
                            &state,
                            &data,
                            &output_cvar,
                            frame_duration_us,
                        );
                    }
                }
                log::info!("RX Streaming stopped");
            })
            .expect("failed to spawn rx worker thread");

        Self { thread: Some(thread), halt, input_cvar }
    }
}

impl<Cb: Callbacks> Receiver<Cb> {
    pub fn new(
        iso_streams: &[CIsoStream],
        audio: &AudioConfig,
        callbacks: Cb,
    ) -> Result<Self, String> {
        let iso = Arc::new(IsoState::from(iso_streams)?);

        let state = Arc::new(Mutex::new(RxState::default()));
        let input_queue = Arc::new(Mutex::new(VecDeque::new()));
        let input_cvar = Arc::new(Condvar::new());
        let output_cvar = Arc::new(Condvar::new());

        let receiver = Self {
            state,
            iso,
            audio: *audio,
            callbacks: Arc::new(callbacks),
            input_queue,
            input_cvar,
            output_cvar,
            worker: Mutex::new(None),
        };

        receiver.start_worker();
        Ok(receiver)
    }

    fn start_worker(&self) {
        let worker = Worker::spawn::<Cb>(
            self.state.clone(),
            self.input_queue.clone(),
            self.input_cvar.clone(),
            self.output_cvar.clone(),
            self.audio.frame_duration_us,
        );
        *self.worker.lock().unwrap() = Some(worker);
    }

    /// Enables the reception and decoding of audio data for the specified ISO stream handle.
    ///
    /// This operation is typically invoked when an Isochronous stream (CIS or BIS) has been
    /// established and the data path is configured for the RX direction. It initializes the
    /// audio decoder, prepares packet reassembly buffers, and configures Packet Loss
    /// Concealment (PLC) parameters for this specific handle.
    ///
    /// If this is the first stream being enabled, it also triggers the `start` callback to
    /// notify the hardware or upper layers that the receiver is transitioning to an active state.
    pub fn enable(&self, handle: u16) {
        let channels = self.iso.streams.iter().find(|s| s.handle == handle).unwrap().channel_count;

        let decoder = codec::new_decoder(&self.audio, channels);
        let mut state = self.state.lock().unwrap();
        if state.iso_streams.is_empty() {
            self.callbacks.start();
        }

        let max_plc_frames = (MAX_PLC_GAP_DURATION_US / self.audio.frame_duration_us) as i16;
        state.iso_streams.insert(
            handle,
            Arc::new(Mutex::new(IsoRxStream {
                reassembler: IsoReassembler::new(),
                next_seq_num: None,
                current_timestamp: None,
                max_plc_frames,
                decoder,
                decoded_frames: BoundedFrameQueue::new(INITIAL_DECODED_FRAMES_CAPACITY),
                channels,
            })),
        );
    }

    pub fn disable(&self, handle: u16) {
        let mut state = self.state.lock().unwrap();
        state.iso_streams.remove(&handle);

        if state.iso_streams.is_empty() {
            self.callbacks.stop();
        }
        self.output_cvar.notify_all();
    }

    pub fn push_iso(&self, data: &[u8]) {
        let mut queue = self.input_queue.lock().unwrap();
        if queue.len() >= MAX_INPUT_QUEUE_LEN {
            log::warn!("Input queue full, dropping all buffered ISO packets to recover latency");
            queue.clear();
        }

        queue.push_back(data.to_vec());
        self.input_cvar.notify_one();
    }

    fn process_packet(
        state: &Mutex<RxState>,
        data: &[u8],
        output_cvar: &Condvar,
        frame_duration_us: u32,
    ) {
        let Some(iso_data) = IsoData::from_bytes(data) else {
            log::error!("Failed to parse ISO packet");
            return;
        };

        let Some(stream_arc) =
            state.lock().unwrap().iso_streams.get(&iso_data.connection_handle).cloned()
        else {
            log::error!("Received ISO data for unknown handle: {}", iso_data.connection_handle);
            return;
        };

        let mut stream = stream_arc.lock().unwrap();
        stream.process_packet(iso_data, output_cvar, frame_duration_us);
    }

    pub fn read(&self, buffer: &mut [u8]) -> usize {
        let mut total_read = 0;
        let iso = *self.iso;
        let mut sorted_iso = Vec::with_capacity(2);
        let mut frames = Vec::with_capacity(2);

        while total_read < buffer.len() {
            let (active_streams, enabled_handles) = {
                let mut state = self.state.lock().unwrap();

                // 1. Serve from pcm_buffer if available
                if !state.pcm_buffer.is_empty() {
                    let n = state.pcm_buffer.read(&mut buffer[total_read..]).unwrap_or(0);
                    total_read += n;
                    if total_read >= buffer.len() {
                        break;
                    }
                }

                // 2. Identify enabled streams directly from state
                let handles: Vec<u16> = state.iso_streams.keys().copied().collect();

                if handles.is_empty() {
                    break;
                }

                // 3. Check readiness
                let all_ready = handles.iter().all(|h| {
                    state.iso_streams.get(h).is_some_and(|stream_arc| {
                        !stream_arc.lock().unwrap().decoded_frames.is_empty()
                    })
                });

                if !all_ready {
                    let (_new_state, timeout_res) =
                        self.output_cvar.wait_timeout(state, AUDIO_READ_TIMEOUT).unwrap();
                    if timeout_res.timed_out() {
                        log::trace!("Audio read wait timeout");
                        break;
                    }
                    continue;
                }

                (state.iso_streams.clone(), handles)
            }; // Lock dropped here!

            // 4 & 5 & 6. Synchronize streams, align, and extract frames
            let frames_extracted = Self::sync_and_extract_frames(
                &active_streams,
                &iso,
                &enabled_handles,
                &mut sorted_iso,
                &mut frames,
            );

            if !frames_extracted {
                continue;
            }

            // Re-acquire state lock to write to pcm_buffer
            let mut state = self.state.lock().unwrap();

            let channel_count = if bluetooth_swoffload_aconfig_flags_rust::swoffload_mono_downmix()
            {
                iso.output_channel_count()
            } else {
                iso.total_channel_count()
            };
            let frames_per_sdu = frames
                .iter()
                .zip(sorted_iso.iter())
                .map(|(f, &(_, _, ch))| f.len() / ch)
                .min()
                .unwrap_or(0);

            if frames_per_sdu > 0 {
                Self::extract_and_format_frames(
                    &mut state.pcm_buffer,
                    &frames,
                    &sorted_iso,
                    frames_per_sdu,
                    channel_count,
                    self.audio.bitdepth,
                );
            }
        }

        total_read
    }

    fn sync_and_extract_frames(
        iso_streams: &HashMap<u16, Arc<Mutex<IsoRxStream>>>,
        iso: &IsoState,
        enabled_handles: &[u16],
        sorted_iso: &mut Vec<(u16, u32, usize)>,
        frames: &mut Vec<Vec<f32>>,
    ) -> bool {
        // Check if all streams have timestamps
        let use_timestamp = enabled_handles.iter().all(|h| {
            let stream = iso_streams.get(h).unwrap().lock().unwrap();
            stream.decoded_frames.front().is_some_and(|f| f.timestamp.is_some())
        });

        if use_timestamp {
            // 1. Find Target TS
            let mut target_ts: Option<u32> = None;
            for h in enabled_handles {
                let stream_arc = iso_streams.get(h).unwrap();
                let stream = stream_arc.lock().unwrap();
                let head = stream.decoded_frames.front().unwrap();
                let ts = head.timestamp.unwrap();
                match target_ts {
                    None => target_ts = Some(ts),
                    Some(current_max) => {
                        let diff = ts.wrapping_sub(current_max) as i32;
                        if diff > 0 {
                            target_ts = Some(ts);
                        }
                    }
                }
            }
            let target_ts = target_ts.unwrap();

            // 2. Align Streams (Drop older frames)
            for h in enabled_handles {
                let stream_arc = iso_streams.get(h).unwrap();
                let mut stream = stream_arc.lock().unwrap();

                while let Some(head) = stream.decoded_frames.front() {
                    let ts = head.timestamp.unwrap();
                    let diff = target_ts.wrapping_sub(ts) as i32;
                    if diff > 0 {
                        log::warn!("Stream 0x{h:04x} lagging, dropping frame TS {}", ts);
                        stream.decoded_frames.pop_front();
                    } else {
                        break;
                    }
                }

                if stream.decoded_frames.is_empty() {
                    return false; // Missing data to align, abort extraction
                }
            }
        } else {
            // Fallback: Sequence Number based sync (Original logic)
            let mut target_sn: Option<u16> = None;
            for h in enabled_handles {
                let stream_arc = iso_streams.get(h).unwrap();
                let stream = stream_arc.lock().unwrap();
                let head = stream.decoded_frames.front().unwrap();
                match target_sn {
                    None => target_sn = Some(head.seq_num),
                    Some(current_max) => {
                        let diff = head.seq_num.wrapping_sub(current_max) as i16;
                        if diff > 0 {
                            target_sn = Some(head.seq_num);
                        }
                    }
                }
            }
            let target_sn = target_sn.unwrap();

            // Align Streams
            for h in enabled_handles {
                let stream_arc = iso_streams.get(h).unwrap();
                let mut stream = stream_arc.lock().unwrap();

                while let Some(head) = stream.decoded_frames.front() {
                    let diff = target_sn.wrapping_sub(head.seq_num) as i16;
                    if diff > 0 {
                        log::warn!("Stream 0x{h:04x} lagging, dropping frame SN {}", head.seq_num);
                        stream.decoded_frames.pop_front();
                    } else {
                        break;
                    }
                }

                if stream.decoded_frames.is_empty() {
                    return false; // Missing data to align, abort extraction
                }
            }
        }

        // 3. Extract frames sorted by channel allocation
        sorted_iso.clear();
        sorted_iso.extend(
            iso.streams
                .iter()
                .filter(|s| enabled_handles.contains(&s.handle))
                .map(|s| (s.handle, s.channel_allocation, s.channel_count)),
        );
        sorted_iso.sort_by_key(|k| k.1.trailing_zeros());

        frames.clear();
        for (h, _, _) in sorted_iso.iter() {
            let stream_arc = iso_streams.get(h).unwrap();
            let mut stream = stream_arc.lock().unwrap();
            let frame = stream.decoded_frames.pop_front().unwrap();
            frames.push(frame.samples);
        }

        true
    }

    fn extract_and_format_frames(
        pcm_buffer: &mut VecDeque<u8>,
        frames: &[Vec<f32>],
        sorted_iso: &[(u16, u32, usize)],
        frames_per_sdu: usize,
        channel_count: usize,
        bitdepth: usize,
    ) {
        let bytes_per_sample = bitdepth / 8;
        pcm_buffer.reserve(frames_per_sdu * channel_count * bytes_per_sample);

        let mut channel_map: [Option<(usize, usize, usize)>; 2] = [None, None];
        if channel_count == 1 {
            let ch_count = sorted_iso[0].2;
            channel_map[0] = Some((0, 0, ch_count));
        } else {
            for (stream_idx, &(_, alloc, ch)) in sorted_iso.iter().enumerate() {
                let ch_count = ch;
                let mut src_offset = 0;
                if alloc & 0b01 != 0 {
                    channel_map[0] = Some((stream_idx, src_offset, ch_count));
                    src_offset += 1;
                }
                if alloc & 0b10 != 0 {
                    channel_map[1] = Some((stream_idx, src_offset, ch_count));
                }
            }
        }

        macro_rules! format_loop {
            ($type:ty, $multiplier:expr, $bytes:expr) => {
                for i in 0..frames_per_sdu {
                    for ch in 0..channel_count {
                        let sample = match channel_map[ch] {
                            Some((stream_idx, src_offset, ch_count)) => {
                                frames[stream_idx][i * ch_count + src_offset]
                            }
                            None => 0.0,
                        };
                        let val = (sample.clamp(-1.0, 1.0) * $multiplier) as $type;
                        pcm_buffer.extend(val.to_le_bytes()[..$bytes].iter().copied());
                    }
                }
            };
        }

        match bitdepth {
            16 => format_loop!(i16, 32767.0, 2),
            24 => format_loop!(i32, 8388607.0, 3),
            32 => format_loop!(i32, 2147483647.0, 4),
            _ => {}
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.halt.store(true, Ordering::Relaxed);
        self.input_cvar.notify_all();
        if let Some(thread) = self.thread.take() {
            thread.join().expect("End of thread loop");
        }
    }
}

impl IsoState {
    fn from(src: &[CIsoStream]) -> Result<Self, String> {
        if !matches!(src.len(), 1..=2) {
            return Err(format!("Invalid stream count: {}", src.len()));
        }

        if src.len() == 1 && src[0].channel_allocation == 0 {
            let mut streams = [Default::default(); 2];
            streams[0] =
                IsoStream { handle: src[0].handle, channel_count: 1, channel_allocation: 0 };
            return Ok(Self { streams, output_channel_count: 1 });
        }

        let mut streams = [Default::default(); 2];
        let mut channels_mask = 0;

        for s in src.iter() {
            let ch_count = s.channel_allocation.count_ones() as usize;

            let idx = s.channel_allocation.trailing_zeros() as usize;
            if idx >= 2 || channels_mask & s.channel_allocation != 0 {
                return Err("Invalid channel allocation definition".to_string());
            }
            channels_mask |= s.channel_allocation;

            streams[idx] = IsoStream {
                handle: s.handle,
                channel_count: ch_count,
                channel_allocation: s.channel_allocation,
            }
        }

        if channels_mask == 0 {
            return Err("Missing channel allocation".to_string());
        }

        // Enforce that only Left and/or Right channels are configured for stereo sessions.
        assert_eq!(
            channels_mask & !0b11,
            0,
            "Invalid channel allocation for stereo session: {:#b}",
            channels_mask
        );

        Ok(Self { streams, output_channel_count: 2 })
    }

    fn output_channel_count(&self) -> usize {
        self.output_channel_count
    }

    fn total_channel_count(&self) -> usize {
        self.streams.iter().map(|s| s.channel_count).sum()
    }
}

struct DecodedFrame {
    seq_num: u16,
    timestamp: Option<u32>,
    samples: Vec<f32>,
}

struct BoundedFrameQueue(VecDeque<DecodedFrame>);

impl BoundedFrameQueue {
    fn new(capacity: usize) -> Self {
        Self(VecDeque::with_capacity(capacity))
    }

    fn push(&mut self, frame: DecodedFrame) {
        if self.0.len() >= MAX_BUFFERED_FRAMES {
            self.0.pop_front();
        }
        self.0.push_back(frame);
    }

    fn pop_front(&mut self) -> Option<DecodedFrame> {
        self.0.pop_front()
    }
}

impl std::ops::Deref for BoundedFrameQueue {
    type Target = VecDeque<DecodedFrame>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mockall::mock! {
        pub Callbacks {}
        impl Callbacks for Callbacks {
            fn start(&self);
            fn stop(&self);
            fn send(&self, handle: u16, sequence_number: u16, data: &[u8]);
        }
    }

    #[test]
    fn test_receiver_creation() {
        let iso_streams = vec![CIsoStream { handle: 0x222, channel_allocation: 1 }];
        let audio_config = AudioConfig::dummy_for_test();
        let mut callbacks = MockCallbacks::new();
        callbacks.expect_start().times(1).returning(|| ());

        let receiver = Receiver::new(&iso_streams, &audio_config, callbacks);

        assert!(receiver.is_ok(), "Failed to create receiver");
        let receiver = receiver.unwrap();

        receiver.enable(0x222);

        // Push dummy data to trigger decoding and make it ready
        let mut iso = IsoData::new(0x222, 0, &[0; 120]);
        if let IsoSduFragment::First { ref mut hdr, .. } = iso.sdu_fragment {
            hdr.timestamp = Some(1000);
        }
        receiver.push_iso(&iso.to_bytes());

        // Give some time for worker thread to process
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Test read succeeds
        let mut read_buf = vec![0xFF; 10];
        let read_res = receiver.read(&mut read_buf);
        assert!(read_res > 0); // Should read something
    }

    #[test]
    fn test_receiver_sync() {
        let iso_streams = vec![
            CIsoStream { handle: 0x111, channel_allocation: 1 },
            CIsoStream { handle: 0x222, channel_allocation: 2 },
        ];
        let mut audio_config = AudioConfig::dummy_for_test();
        audio_config.frame_duration_us = 10000; // 10ms
        let mut callbacks = MockCallbacks::new();
        callbacks.expect_start().times(1).returning(|| ());

        let receiver = Receiver::new(&iso_streams, &audio_config, callbacks).unwrap();

        receiver.enable(0x111);
        receiver.enable(0x222);

        // Push ISO data for stream 1 (TS=1000)
        let mut iso1 = IsoData::new(0x111, 100, &[0xAA]);
        if let IsoSduFragment::First { ref mut hdr, .. } = iso1.sdu_fragment {
            hdr.timestamp = Some(1000);
        }
        receiver.push_iso(&iso1.to_bytes());

        // Push ISO data for stream 2 (TS=1010)
        let mut iso2 = IsoData::new(0x222, 100, &[0xBB]);
        if let IsoSduFragment::First { ref mut hdr, .. } = iso2.sdu_fragment {
            hdr.timestamp = Some(1010);
        }
        receiver.push_iso(&iso2.to_bytes());

        // Push ISO data for stream 1 (TS=1010) to allow alignment
        let mut iso1_2 = IsoData::new(0x111, 101, &[0xCC]);
        if let IsoSduFragment::First { ref mut hdr, .. } = iso1_2.sdu_fragment {
            hdr.timestamp = Some(1010);
        }
        receiver.push_iso(&iso1_2.to_bytes());

        // Read should now align on TS=1010 and drop TS=1000 for stream 1
        let mut read_buf = vec![0; 20];
        let read_res = receiver.read(&mut read_buf);

        // We expect it to read something if decoding works.
        assert!(read_res > 0);
    }

    #[test]
    fn test_receiver_mono() {
        let iso_streams = vec![CIsoStream { handle: 0x111, channel_allocation: 0 }]; // Mono
        let audio_config = AudioConfig::dummy_for_test();
        let mut callbacks = MockCallbacks::new();
        callbacks.expect_start().times(1).returning(|| ());

        let receiver = Receiver::new(&iso_streams, &audio_config, callbacks).unwrap();

        receiver.enable(0x111);

        // Push dummy data to trigger decoding and make it ready
        let mut iso = IsoData::new(0x111, 0, &[0; 120]);
        if let IsoSduFragment::First { ref mut hdr, .. } = iso.sdu_fragment {
            hdr.timestamp = Some(1000);
        }
        receiver.push_iso(&iso.to_bytes());

        // Give some time for worker thread to process
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Test read succeeds
        let mut read_buf = vec![0xFF; 10];
        let read_res = receiver.read(&mut read_buf);
        assert!(read_res > 0); // Should read something
    }
}
