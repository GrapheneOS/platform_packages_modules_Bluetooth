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

//! Audio data stream handler for LE Audio.
//!
//! This module implements the core data routing and processing logic for LE Audio streams.
//! It acts as the bridge between the Bluetooth Isochronous (ISO) transport layer and the
//! Android Audio HAL (Hardware Abstraction Layer).
//!
//! ## Core Responsibility
//!
//! The [`StreamHandler`] is responsible for:
//! *   **Lifecycle Management**: Starting and stopping the audio data path based on HAL requests.
//! *   **Data Routing**:
//!     *   **Sink (Remote-to-Local)**: Receiving compressed audio packets from ISO streams,
//!         decoding them (in Host mode), mixing multiple channels for each source if necessary,
//!         and buffering them into source-specific jitter buffers. A dedicated sender task then
//!         periodically pulls PCM frames from active buffers, mixes different sources together,
//!         and pushes the final mixed stream to the Audio HAL Sink.
//!     *   **Source (Local-to-Remote)**: Receiving PCM data from the Audio HAL Source,
//!         encoding it (in Host mode), and distributing it to the appropriate ISO streams.
//! *   **Mixing and De-interleaving**: Handling multi-channel audio by mapping ISO handles
//!     to specific HAL channels based on their `AudioLocation` (e.g., Left/Right) or downmixing
//!     multiple ISO streams into appropriate HAL channels.
//!
//! ## Execution Model
//!
//! The data path primarily runs in a dedicated asynchronous task ([`run_data_path_task`]).
//!
//! Depending on the streaming mode, the execution model differs:
//!
//! *   **Sink Mode (Host Decoding)**:
//!     *   The main event loop in [`run_data_path_task`] processes incoming ISO packets
//!         from the transport, decodes them, and pushes the mixed PCM frames into source-specific
//!         Jitter Buffers (keyed by [`AudioSourceId`]).
//!     *   A separate, dedicated asynchronous task (`sender_task`) is spawned. This task
//!         ticks periodically at the stream's frame interval (e.g., 10ms) to pull PCM
//!         frames from all active source Jitter Buffers, mixes the sources together, and
//!         writes the final PCM data to the Audio HAL Sink. This decouples the timing of
//!         radio reception from the Audio HAL consumption and supports concurrent audio sources.
//! *   **Source Mode (Host Encoding)**:
//!     *   The main event loop directly handles PCM data triggers from the Audio HAL (Source)
//!         received via callbacks. It encodes the PCM frames and immediately writes
//!         the encoded packets to the ISO transport streams.
//!
//! ## Codec Locations
//!
//! The handler supports two primary codec locations:
//! *   **Host Mode**: Software encoding and decoding is performed within the Bluetooth stack
//!     using the [`Decoder`] and [`Encoder`] interfaces.
//! *   **Offloaded Mode**: Encoding/decoding is offloaded to specialized hardware (e.g., ADSP).
//!     In this mode, the handler primarily manages the HAL lifecycle while the hardware
//!     handles the data transport directly.
//!
//! ## Performance Optimizations
//!
//! To support high-frequency audio streaming (e.g., 10ms intervals) with minimal latency and
//! jitter, the handler utilizes:
//! *   **Buffer Pooling**: Recycles PCM buffers ([`Pool`]/[`Pooled`]) to avoid frequent
//!     memory allocations.
//! *   **Zero-copy Traits**: Uses `zerocopy` for safe and efficient conversion between byte
//!     slices and typed samples.
//! *   **Asynchronous I/O**: Leverages `tokio` for non-blocking communication with the transport
//!     and HAL layers.

#![allow(dead_code)]

use futures::StreamExt;
use futures::future::BoxFuture;
use std::cmp;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time;
use tokio::time::MissedTickBehavior;
use tokio_stream::StreamMap;
use zerocopy::{FromBytes, IntoBytes};

use crate::le_audio::audio_hal_client::traits::{
    AudioBuffer, AudioHalError, Result, SinkAudioHalClient, SinkAudioHalClientCallbacks,
    SourceAudioHalClient, SourceAudioHalClientCallbacks,
};
use crate::le_audio::codec::interface::{Decoder, Encoder};
use crate::le_audio::codec::manager::CodecManager;
use crate::le_audio::codec::traits::{AudioCodec, AudioDecoder, AudioEncoder};
use crate::le_audio::iso_manager::traits::{CodecId, IsoConnectionHandle, IsoDataStream};
use crate::le_audio::types as lea_types;

use crate::utils::{Pool, Pooled};

/// Maximum number of sequence numbers to cache for mixing before dropping old ones.
const MAX_MIXING_CACHE_SIZE: usize = 32;
/// Minimum number of frames to accumulate before starting playback.
const MIN_FRAMES_TO_START: usize = 5;
/// Maximum number of frames to store in Jitter Buffer before dropping old ones.
const MAX_JITTER_BUFFER_SIZE: usize = 32;
/// Interval (in dropped frames) at which to log jitter buffer overflow warnings.
const OVERFLOW_LOG_INTERVAL: usize = 128;

const CHANNELS_MONO: u8 = 1;
const CHANNELS_STEREO: u8 = 2;
const STEREO_INDEX_LEFT: usize = 0;
const STEREO_INDEX_RIGHT: usize = 1;

/// Control commands for the data path task.
#[derive(Debug)]
pub enum DataPathControl {
    /// Stop the data path task.
    Stop,
    /// Request to confirm a streaming resume.
    ResumeRequest(oneshot::Sender<Result<()>>),
    /// Request to acknowledge a streaming suspend.
    SuspendRequest,
    /// Request to remove streams dynamically.
    RemoveStreams(Vec<IsoConnectionHandle>),
}

/// Unified event source for the data path task loop.
enum DataPathEvent {
    /// Audio data received from ISO (Incoming).
    IsoData { conn_handle: IsoConnectionHandle, seq_nb: u16, data: Vec<u8> },
    /// Audio data pushed from HAL (Outgoing).
    HalData(AudioBuffer),
    /// Control command or HAL lifecycle callback.
    Control(DataPathControl),
}

/// Bridge between HAL callbacks and the data path task loop.
struct DataPathCallbacks {
    event_sender: mpsc::UnboundedSender<DataPathEvent>,
}

impl SinkAudioHalClientCallbacks for DataPathCallbacks {
    fn on_resume(&self) -> BoxFuture<'static, Result<()>> {
        log::info!("HAL Callback: Sink on_resume requested");
        let (sender, receiver) = oneshot::channel();
        let event_sender = self.event_sender.clone();
        Box::pin(async move {
            event_sender
                .send(DataPathEvent::Control(DataPathControl::ResumeRequest(sender)))
                .map_err(|_| AudioHalError::Internal)?;
            receiver.await.map_err(|_| AudioHalError::Internal)?
        })
    }

    fn on_suspend(&self) {
        log::info!("HAL Callback: Sink on_suspend requested");
        let _ = self.event_sender.send(DataPathEvent::Control(DataPathControl::SuspendRequest));
    }

    fn on_metadata_update(&self) {
        log::info!("Sink HAL metadata update received.");
    }
}

impl SourceAudioHalClientCallbacks for DataPathCallbacks {
    fn on_data_ready(&self, data: AudioBuffer) {
        let _ = self.event_sender.send(DataPathEvent::HalData(data));
    }

    fn on_resume(&self) -> BoxFuture<'static, Result<()>> {
        log::info!("HAL Callback: Source on_resume requested");
        let (sender, receiver) = oneshot::channel();
        let event_sender = self.event_sender.clone();
        Box::pin(async move {
            event_sender
                .send(DataPathEvent::Control(DataPathControl::ResumeRequest(sender)))
                .map_err(|_| AudioHalError::Internal)?;
            receiver.await.map_err(|_| AudioHalError::Internal)?
        })
    }

    fn on_suspend(&self) {
        log::info!("HAL Callback: Source on_suspend requested");
        let _ = self.event_sender.send(DataPathEvent::Control(DataPathControl::SuspendRequest));
    }

    fn on_metadata_update(&self, _dsa_mode: &lea_types::DsaMode) {
        log::info!("Source HAL metadata update received.");
    }
}

/// Represents the streaming mode of the handler (Sink, Source, or Offloaded variants).
enum StreamMode {
    /// Host decoding mode for Sink (Remote to Local).
    Sink {
        /// HAL client to send decoded data.
        client: Option<Arc<dyn SinkAudioHalClient>>,
        /// Decoders mapping from connection handles.
        decoders: BTreeMap<IsoConnectionHandle, Box<dyn AudioDecoder>>,
        /// Cache to mix incoming SDU sequence numbers, per source.
        mixing_cache: HashMap<
            lea_types::AudioSourceId,
            BTreeMap<u16, BTreeMap<IsoConnectionHandle, Pooled<Vec<i16>>>>,
        >,
        /// Jitter buffers for each source, storing decoded frames.
        jitter_buffers: Arc<Mutex<HashMap<lea_types::AudioSourceId, VecDeque<Pooled<Vec<i16>>>>>>,
        /// Pool for recycling PCM buffers.
        pcm_pool: Arc<Pool<Vec<i16>>>,
        /// Minimum number of frames to accumulate before starting playback.
        min_frames_to_start: usize,
    },
    /// Host encoding mode for Source (Local to Remote).
    Source {
        /// HAL client to receive data to be encoded.
        client: Arc<dyn SourceAudioHalClient>,
        /// Encoders mapping from connection handles.
        encoders: BTreeMap<IsoConnectionHandle, Box<dyn AudioEncoder>>,
        /// Preallocated scratch buffers for PCM data de-interleaving.
        scratch_buffers: BTreeMap<IsoConnectionHandle, Vec<i16>>,
    },
    /// Offloaded mode for Sink.
    OffloadSink {
        /// HAL client interface for offload control.
        client: Option<Arc<dyn SinkAudioHalClient>>,
    },
    /// Offloaded mode for Source.
    OffloadSource {
        /// HAL client interface for offload control.
        client: Arc<dyn SourceAudioHalClient>,
    },
}

/// Encapsulates ISO transport interfaces.
struct IsoTransport<T> {
    /// Senders mapping from connection handles to ISO data streams.
    senders: BTreeMap<IsoConnectionHandle, T>,
    /// Receivers mapping from connection handles to ISO data streams.
    receivers: BTreeMap<IsoConnectionHandle, T>,
}

/// Audio and codec related parameters, this is primarily used for software encoding and decoding.
#[derive(Clone, Debug)]
struct AudioParams {
    /// Selected codec configuration.
    codec_config: lea_types::LeAudioCodecConfiguration,
    /// Negotiated PCM configuration.
    pcm_config: lea_types::LeAudioCodecConfiguration,
    /// Expected number of PCM samples per frame.
    samples_per_frame: usize,
    /// Expected bits per PCM sample.
    bits_per_sample: lea_types::BitsPerSample,
    /// Number of octets per compressed frame.
    octets_per_frame: usize,
}

/// Handles the lifecycle and data routing of an LE Audio stream.
pub struct StreamHandler<T>
where
    T: IsoDataStream,
{
    /// ISO transport layer.
    transport: IsoTransport<T>,
    /// Current audio parameters, present only if codecs are set up.
    params: Option<AudioParams>,
    /// Mode of the handler (e.g. Sink, Source).
    mode: StreamMode,
    /// Indicates if the stream is currently streaming data.
    is_streaming: bool,
    /// Indicates if the Audio HAL client has been started.
    is_hal_started: bool,
    /// Mapping from ISO handle to Audio Location.
    iso_conn_handle_to_location: HashMap<IsoConnectionHandle, lea_types::AudioLocation>,
    /// Mapping from ISO handle to Audio Source ID.
    iso_conn_handle_to_source_id: HashMap<IsoConnectionHandle, lea_types::AudioSourceId>,
    /// Counters to rate-limit overflow log messages.
    overflow_log_counters: HashMap<lea_types::AudioSourceId, usize>,
}

impl<T> StreamHandler<T>
where
    T: IsoDataStream,
{
    /// Creates a new `StreamHandler` configured as a Sink.
    pub fn new_sink(
        hal_client: Arc<dyn SinkAudioHalClient>,
        senders: BTreeMap<IsoConnectionHandle, T>,
        receivers: BTreeMap<IsoConnectionHandle, T>,
        is_broadcast: bool,
        iso_conn_handle_to_location: HashMap<IsoConnectionHandle, lea_types::AudioLocation>,
        source_id: lea_types::AudioSourceId,
    ) -> Self {
        let codec_manager = CodecManager::new();
        let location = if is_broadcast {
            codec_manager.get_broadcast_sink_location()
        } else {
            codec_manager.get_location()
        };

        let mode = if location == lea_types::CodecLocation::Host {
            StreamMode::Sink {
                client: Some(hal_client),
                decoders: BTreeMap::new(),
                mixing_cache: HashMap::new(),
                jitter_buffers: Arc::new(Mutex::new(HashMap::new())),
                pcm_pool: Pool::new(),
                min_frames_to_start: MIN_FRAMES_TO_START,
            }
        } else {
            StreamMode::OffloadSink { client: Some(hal_client) }
        };
        let mut iso_conn_handle_to_source_id = HashMap::new();
        for handle in receivers.keys() {
            iso_conn_handle_to_source_id.insert(*handle, source_id);
        }
        Self {
            transport: IsoTransport { senders, receivers },
            params: None,
            mode,
            is_streaming: false,
            is_hal_started: false,
            iso_conn_handle_to_location,
            iso_conn_handle_to_source_id,
            overflow_log_counters: HashMap::new(),
        }
    }

    /// Creates a new `StreamHandler` configured as a Source.
    pub fn new_source(
        hal_client: Arc<dyn SourceAudioHalClient>,
        senders: BTreeMap<IsoConnectionHandle, T>,
        receivers: BTreeMap<IsoConnectionHandle, T>,
    ) -> Self {
        let mode = if CodecManager::new().get_location() == lea_types::CodecLocation::Host {
            StreamMode::Source {
                client: hal_client,
                encoders: BTreeMap::new(),
                scratch_buffers: BTreeMap::new(),
            }
        } else {
            StreamMode::OffloadSource { client: hal_client }
        };
        Self {
            transport: IsoTransport { senders, receivers },
            params: None,
            mode,
            is_streaming: false,
            is_hal_started: false,
            iso_conn_handle_to_location: HashMap::new(),
            iso_conn_handle_to_source_id: HashMap::new(),
            overflow_log_counters: HashMap::new(),
        }
    }

    /// Initializes internal codecs based on the negotiated configuration.
    pub fn setup_codecs(
        &mut self,
        handles: &[IsoConnectionHandle],
        codec_id: CodecId,
        codec_config: &lea_types::LeAudioCodecConfiguration,
        pcm_config: &lea_types::LeAudioCodecConfiguration,
        octets_per_frame: usize,
    ) -> bool {
        self.transport.senders.retain(|key, _| handles.contains(key));
        self.transport.receivers.retain(|key, _| handles.contains(key));

        match &self.mode {
            StreamMode::Sink { .. } => {
                if self.transport.receivers.is_empty() {
                    log::error!("setup_codecs: receivers is empty for Host Sink mode");
                    return false;
                }
            }
            StreamMode::Source { .. } => {
                if self.transport.senders.is_empty() {
                    log::error!("setup_codecs: senders is empty for Host Source mode");
                    return false;
                }
            }
            _ => {}
        }

        let mut samples_per_frame = 0;
        let mut bits_per_sample = lea_types::BitsPerSample::Bits16;

        match &mut self.mode {
            StreamMode::Sink { decoders, .. } => {
                for &conn_handle in self.transport.receivers.keys() {
                    let mut decoder = match Decoder::new(codec_id) {
                        Ok(decoder) => decoder,
                        Err(error) => {
                            log::error!("setup_codecs: failed to create decoder: {:?}", error);
                            return false;
                        }
                    };
                    if let Err(error) = decoder.init(codec_config, pcm_config) {
                        log::error!(
                            "setup_codecs: failed to initialize decoder for handle {:?}: {:?}",
                            conn_handle,
                            error
                        );
                        return false;
                    }
                    samples_per_frame = decoder.get_num_samples_per_channel() as usize;
                    bits_per_sample = match lea_types::BitsPerSample::from_bytes(
                        decoder.get_num_bytes_per_sample(),
                    ) {
                        Some(val) => val,
                        None => {
                            log::error!(
                                "setup_codecs: decoder returned unsupported bit depth: {}",
                                decoder.get_num_bytes_per_sample()
                            );
                            return false;
                        }
                    };
                    decoders.insert(conn_handle, Box::new(decoder));
                }
            }
            StreamMode::Source { encoders, scratch_buffers, .. } => {
                scratch_buffers.clear();
                for &conn_handle in self.transport.senders.keys() {
                    let mut encoder = match Encoder::new(codec_id) {
                        Ok(encoder) => encoder,
                        Err(error) => {
                            log::error!("setup_codecs: failed to create encoder: {:?}", error);
                            return false;
                        }
                    };
                    if let Err(error) = encoder.init(pcm_config, codec_config) {
                        log::error!(
                            "setup_codecs: failed to initialize encoder for handle {:?}: {:?}",
                            conn_handle,
                            error
                        );
                        return false;
                    }
                    samples_per_frame = encoder.get_num_samples_per_channel() as usize;
                    bits_per_sample = match lea_types::BitsPerSample::from_bytes(
                        encoder.get_num_bytes_per_sample(),
                    ) {
                        Some(val) => val,
                        None => {
                            log::error!(
                                "setup_codecs: encoder returned unsupported bit depth: {}",
                                encoder.get_num_bytes_per_sample()
                            );
                            return false;
                        }
                    };
                    encoders.insert(conn_handle, Box::new(encoder));
                    scratch_buffers.insert(conn_handle, vec![0i16; samples_per_frame]);
                }
            }
            _ => {}
        }

        self.params = Some(AudioParams {
            codec_config: codec_config.clone(),
            pcm_config: pcm_config.clone(),
            samples_per_frame,
            bits_per_sample,
            octets_per_frame,
        });

        log::info!(
            "StreamHandler: setup_codecs success: handles={:?}, codec_id={:?}, \
             samples_per_frame={}, bits_per_sample={:?}, octets_per_frame={}",
            handles,
            codec_id,
            samples_per_frame,
            bits_per_sample,
            octets_per_frame
        );

        true
    }

    fn process_incoming_from_iso(
        &mut self,
        conn_handle: IsoConnectionHandle,
        seq_nb: u16,
        data: &[u8],
    ) {
        let Some(params) = &self.params else { return };
        if !self.is_streaming || params.bits_per_sample != lea_types::BitsPerSample::Bits16 {
            return;
        }

        let pcm_channels = params.pcm_config.num_channels;

        let Some(source_id) = self.iso_conn_handle_to_source_id.get(&conn_handle).cloned() else {
            log::error!("process_incoming_from_iso: Unknown connection handle: {:?}", conn_handle);
            return;
        };
        // TODO: b/518575318 - Pre-calculate this count outside the hot path
        // as it is relatively static.
        let num_handles_for_source =
            self.iso_conn_handle_to_source_id.values().filter(|&&id| id == source_id).count();

        if let StreamMode::Sink { decoders, mixing_cache, jitter_buffers, pcm_pool, .. } =
            &mut self.mode
        {
            let handle_to_samples_map = decoders
                .get_mut(&conn_handle)
                .and_then(|decoder| {
                    // TODO: b/483518040 - Support blocks_per_sdu > 1 by decoding multiple frames.
                    decoder.decode(data).ok().map(|samples| {
                        let source_cache =
                            mixing_cache.entry(source_id).or_insert_with(BTreeMap::new);
                        let entry = source_cache.entry(seq_nb).or_insert_with(BTreeMap::new);

                        let mut pooled_data =
                            pcm_pool.pull().unwrap_or_else(|| Vec::with_capacity(samples.len()));
                        if pooled_data.capacity() < samples.len() {
                            pooled_data = Vec::with_capacity(samples.len());
                        }
                        pooled_data.clear();
                        pooled_data.extend_from_slice(samples);

                        entry.insert(conn_handle, Pooled::new(pooled_data, pcm_pool.clone()));

                        if entry.len() >= num_handles_for_source {
                            source_cache.remove(&seq_nb)
                        } else {
                            if source_cache.len() > MAX_MIXING_CACHE_SIZE {
                                source_cache.pop_first();
                            }
                            None
                        }
                    })
                })
                .flatten();

            if let Some(handle_to_samples_map) = handle_to_samples_map {
                let frame_size = params.samples_per_frame * pcm_channels as usize;
                let mut pooled_frame =
                    pcm_pool.pull().unwrap_or_else(|| Vec::with_capacity(frame_size));
                if pooled_frame.capacity() < frame_size {
                    pooled_frame = Vec::with_capacity(frame_size);
                }
                pooled_frame.clear();
                pooled_frame.resize(frame_size, 0);

                Self::map_incoming_pcm_into_buffer(
                    &mut pooled_frame,
                    handle_to_samples_map,
                    pcm_channels,
                    params.samples_per_frame,
                    &self.iso_conn_handle_to_location,
                );

                // Push to jitter buffer.
                let mut buffers = jitter_buffers.lock().unwrap();
                let queue = buffers.entry(source_id).or_default();
                queue.push_back(Pooled::new(pooled_frame, pcm_pool.clone()));

                // Limit queue size to prevent buffer bloat.
                if queue.len() > MAX_JITTER_BUFFER_SIZE {
                    queue.pop_front();
                    let count = self.overflow_log_counters.entry(source_id).or_default();
                    *count = count.wrapping_add(1);
                    if *count % OVERFLOW_LOG_INTERVAL == 1 {
                        log::warn!(
                            "Jitter buffer overflow for source {:?}! Dropped oldest frame. \
                             Active queue size: {}. Occurrences: {}",
                            source_id,
                            queue.len(),
                            *count
                        );
                    }
                }
            }
        }
    }

    fn map_incoming_pcm_into_buffer(
        output: &mut [i16],
        handle_to_samples_map: BTreeMap<IsoConnectionHandle, Pooled<Vec<i16>>>,
        pcm_channels: u8,
        samples_per_frame: usize,
        iso_conn_handle_to_location: &HashMap<IsoConnectionHandle, lea_types::AudioLocation>,
    ) {
        let num_handles = handle_to_samples_map.len();

        struct PreparedStream<'a> {
            samples: &'a [i16],
            is_left: bool,
            is_right: bool,
        }

        let mut prepared_streams = Vec::with_capacity(num_handles);
        if pcm_channels == CHANNELS_STEREO {
            let has_location_info = handle_to_samples_map
                .keys()
                .any(|handle| iso_conn_handle_to_location.contains_key(handle));

            if has_location_info {
                for (handle, samples) in &handle_to_samples_map {
                    let location = iso_conn_handle_to_location.get(handle).cloned();
                    let (is_left, is_right) = match location {
                        None => {
                            // Unknown location: treat as Center (both) to avoid audio loss
                            (true, true)
                        }
                        Some(location_value) => {
                            if location_value.is_empty() {
                                // Explicit Mono: treat as Center (both)
                                (true, true)
                            } else {
                                let is_left = location_value
                                    .intersects(lea_types::AudioLocation::ANY_LEFT)
                                    || location_value
                                        .intersects(lea_types::AudioLocation::ANY_CENTER);
                                let is_right = location_value
                                    .intersects(lea_types::AudioLocation::ANY_RIGHT)
                                    || location_value
                                        .intersects(lea_types::AudioLocation::ANY_CENTER);
                                (is_left, is_right)
                            }
                        }
                    };
                    prepared_streams.push(PreparedStream {
                        samples: samples.as_slice(),
                        is_left,
                        is_right,
                    });
                }
            } else {
                // Fallback: sequential mapping for up to 2 streams when no location info
                // is available
                for (channel_index, samples) in
                    handle_to_samples_map.values().take(CHANNELS_STEREO as usize).enumerate()
                {
                    let is_left = channel_index == STEREO_INDEX_LEFT;
                    let is_right = channel_index == STEREO_INDEX_RIGHT;
                    prepared_streams.push(PreparedStream {
                        samples: samples.as_slice(),
                        is_left,
                        is_right,
                    });
                }
            }
        }

        for sample_index in 0..samples_per_frame {
            if pcm_channels == CHANNELS_MONO && num_handles > 1 {
                // TODO: b/483518040 - Support weighted mixing.
                // Mono output: Average all channels.
                let sum: i32 = handle_to_samples_map.values().fold(0, |acc, samples| {
                    acc + samples
                        .get(sample_index)
                        .map(|&sample_value| sample_value as i32)
                        .unwrap_or(0)
                });
                if let Some(out_sample) = output.get_mut(sample_index) {
                    *out_sample = (sum / num_handles as i32) as i16;
                }
            } else if pcm_channels == CHANNELS_STEREO {
                let mut left_sum = 0i32;
                let mut left_count = 0;
                let mut right_sum = 0i32;
                let mut right_count = 0;

                for stream in &prepared_streams {
                    let sample = stream
                        .samples
                        .get(sample_index)
                        .map(|&sample_value| sample_value as i32)
                        .unwrap_or(0);
                    if stream.is_left {
                        left_sum += sample;
                        left_count += 1;
                    }
                    if stream.is_right {
                        right_sum += sample;
                        right_count += 1;
                    }
                }

                if let Some(left_out) =
                    output.get_mut(sample_index * CHANNELS_STEREO as usize + STEREO_INDEX_LEFT)
                {
                    *left_out = if left_count > 0 { (left_sum / left_count) as i16 } else { 0 };
                }
                if let Some(right_out) =
                    output.get_mut(sample_index * CHANNELS_STEREO as usize + STEREO_INDEX_RIGHT)
                {
                    *right_out = if right_count > 0 { (right_sum / right_count) as i16 } else { 0 };
                }
            } else {
                // Fallback for other channel counts: Map sequentially.
                for (channel_index, samples) in handle_to_samples_map.values().enumerate() {
                    let output_index = sample_index * pcm_channels as usize + channel_index;
                    if let Some(out_sample) = output.get_mut(output_index) {
                        *out_sample = samples.get(sample_index).cloned().unwrap_or(0);
                    }
                }
                let pad_count = (pcm_channels as usize).saturating_sub(num_handles);
                for pad_index in 0..pad_count {
                    let output_index =
                        sample_index * pcm_channels as usize + num_handles + pad_index;
                    if let Some(out_sample) = output.get_mut(output_index) {
                        *out_sample = 0;
                    }
                }
            }
        }
    }

    fn process_outgoing_from_hal(&mut self, data: &[u8]) {
        let Some(params) = &self.params else { return };
        if !self.is_streaming || params.bits_per_sample != lea_types::BitsPerSample::Bits16 {
            return;
        }

        let pcm_channels = params.pcm_config.num_channels;
        let samples_per_frame = params.samples_per_frame;
        let octets_per_frame = params.octets_per_frame;

        if let StreamMode::Source { encoders, scratch_buffers, .. } = &mut self.mode {
            let pcm_samples = match <[i16]>::ref_from_bytes(data) {
                Ok(samples) => samples,
                Err(_) => {
                    log::error!("HAL data is not correctly aligned for i16");
                    return;
                }
            };

            // TODO: b/483518040 - Support blocks_per_sdu > 1 by concatenating multiple encoded
            // frames.
            for (chan_idx, (&conn_handle, encoder)) in encoders.iter_mut().enumerate() {
                let Some(frame_pcm) = scratch_buffers.get_mut(&conn_handle) else {
                    continue;
                };

                if pcm_channels == CHANNELS_MONO {
                    // TODO: b/483518040 - Verify if mirroring is always desired for all scenarios.
                    let end = cmp::min(samples_per_frame, pcm_samples.len());
                    frame_pcm[..end].copy_from_slice(&pcm_samples[..end]);
                    if end < samples_per_frame {
                        frame_pcm[end..].fill(0);
                    }
                } else if chan_idx < pcm_channels as usize {
                    // TODO: b/483518040 - Map ISO handles to specific Audio Locations properly
                    // based on LTV.
                    for (i, pcm_sample) in frame_pcm.iter_mut().enumerate().take(samples_per_frame)
                    {
                        let sample_idx = i * pcm_channels as usize + chan_idx;
                        *pcm_sample = pcm_samples.get(sample_idx).cloned().unwrap_or(0);
                    }
                } else {
                    frame_pcm.fill(0);
                }

                if let Ok(encoded_data) =
                    encoder.encode(frame_pcm.as_slice(), 1, octets_per_frame as u16, None, 0)
                    && let Some(sender) = self.transport.senders.get(&conn_handle)
                {
                    sender.write(encoded_data);
                }
            }
        }
    }

    fn stop_streaming(&mut self) {
        log::info!("StreamHandler: stop_streaming: is_hal_started={}", self.is_hal_started);
        self.is_streaming = false;
        if self.is_hal_started {
            match &mut self.mode {
                StreamMode::Sink { client, mixing_cache, .. } => {
                    if let Some(hal_client) = client {
                        hal_client.stop();
                    }
                    mixing_cache.clear();
                }
                StreamMode::OffloadSink { client } => {
                    if let Some(hal_client) = client {
                        hal_client.stop();
                    }
                }
                StreamMode::Source { client, .. } | StreamMode::OffloadSource { client } => {
                    client.stop();
                }
            }
            self.is_hal_started = false;
        }
    }
}

struct SenderTaskGuard(Option<JoinHandle<()>>);

impl Drop for SenderTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

/// Payload for dynamically adding new streams to the data path task.
#[derive(Debug)]
pub struct DynamicStreamPayload<T> {
    /// The map of ISO connection handles to their corresponding data streams.
    pub streams: BTreeMap<IsoConnectionHandle, T>,
    /// The codec identifier used by these streams.
    pub codec_id: CodecId,
    /// The mapping from connection handles to their respective audio locations.
    pub locations: HashMap<IsoConnectionHandle, lea_types::AudioLocation>,
    /// The audio source identifier associated with this stream payload.
    pub source_id: lea_types::AudioSourceId,
    /// The codec configuration used by these streams.
    pub codec_config: lea_types::LeAudioCodecConfiguration,
    /// The pcm configuration used by these streams.
    pub pcm_config: lea_types::LeAudioCodecConfiguration,
    /// The number of octets per compressed frame for these streams.
    pub octets_per_frame: usize,
}

/// Runs a dedicated async task for the audio data path.
pub async fn run_data_path_task<T>(
    mut handler: StreamHandler<T>,
    mut control_receiver: mpsc::Receiver<DataPathControl>,
    mut new_streams_receiver: mpsc::Receiver<DynamicStreamPayload<T>>,
) where
    T: IsoDataStream + 'static,
{
    // Create a central event channel for HAL callbacks to talk to this loop.
    let (event_sender, mut event_receiver) = mpsc::unbounded_channel::<DataPathEvent>();

    // Initial start attempt with callbacks.
    let callbacks = Box::new(DataPathCallbacks { event_sender });

    match &mut handler.mode {
        StreamMode::Sink { client, .. } | StreamMode::OffloadSink { client } => {
            if let Some(params) = &handler.params {
                if let Some(hal_client) = client.as_mut() {
                    match hal_client.start(params.codec_config.clone(), None, callbacks) {
                        Ok(_) => {
                            log::info!("HAL client started successfully");
                            handler.is_hal_started = true;
                        }
                        Err(error) => {
                            log::error!("Failed to start HAL client: {:?}", error);
                        }
                    }
                }
            }
        }
        StreamMode::Source { client, .. } | StreamMode::OffloadSource { client } => {
            if let Some(params) = &handler.params {
                match client.start(params.codec_config.clone(), None, callbacks) {
                    Ok(_) => {
                        log::info!("HAL client started successfully");
                        handler.is_hal_started = true;
                    }
                    Err(error) => {
                        log::error!("Failed to start HAL client: {:?}", error);
                    }
                }
            }
        }
    }
    let mut sender_task = SenderTaskGuard(None);
    let is_running = Arc::new(AtomicBool::new(true));
    let is_running_clone = is_running.clone();
    let is_streaming = Arc::new(AtomicBool::new(handler.is_streaming));
    let is_streaming_clone = is_streaming.clone();

    if handler.is_hal_started {
        if let StreamMode::Sink { client, jitter_buffers, min_frames_to_start, .. } =
            &mut handler.mode
        {
            if let Some(hal_client) = client.as_ref().cloned() {
                let jitter_buffers_clone = jitter_buffers.clone();
                let min_frames = *min_frames_to_start;
                let mut mixed_pcm_buffer = Vec::new();
                const DEFAULT_DATA_INTERVAL: Duration = Duration::from_millis(10);
                const DEFAULT_CHANNEL_COUNT: u8 = 2;

                let data_interval = handler
                    .params
                    .as_ref()
                    .map(|params| params.codec_config.data_interval)
                    .unwrap_or(DEFAULT_DATA_INTERVAL);
                let pcm_channels = handler
                    .params
                    .as_ref()
                    .map(|params| params.pcm_config.num_channels)
                    .unwrap_or(DEFAULT_CHANNEL_COUNT) as usize;
                let samples_per_frame =
                    handler.params.as_ref().map(|params| params.samples_per_frame).unwrap_or(0);
                let frame_size = samples_per_frame * pcm_channels;

                mixed_pcm_buffer.resize(frame_size, 0);

                let mut mixed_frame = vec![0i32; frame_size];
                sender_task.0 = Some(tokio::spawn(async move {
                    let mut interval = time::interval(data_interval);
                    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                    log::info!("Sender task started with interval {:?}", data_interval);

                    let silence = vec![0i16; frame_size];
                    const INITIAL_SOURCES_CAPACITY: usize = 8;
                    let mut started_sources = HashSet::with_capacity(INITIAL_SOURCES_CAPACITY);
                    loop {
                        interval.tick().await;
                        if !is_running_clone.load(Ordering::Relaxed) {
                            log::info!("Sender task stopping");
                            break;
                        }
                        if !is_streaming_clone.load(Ordering::Relaxed) {
                            continue;
                        }

                        let mut buffers_guard = jitter_buffers_clone.lock().unwrap();
                        let buffers: &mut HashMap<
                            lea_types::AudioSourceId,
                            VecDeque<Pooled<Vec<i16>>>,
                        > = &mut buffers_guard;

                        // Clean up started_sources that are no longer active
                        // in the Jitter Buffers map.
                        started_sources.retain(|source_id| buffers.contains_key(source_id));

                        mixed_frame.fill(0);
                        let mut active_sources = 0;

                        for (source_id, queue) in buffers.iter_mut() {
                            // Check if we have enough frames to start for this source.
                            if !started_sources.contains(source_id) {
                                if queue.len() >= min_frames {
                                    started_sources.insert(*source_id);
                                    log::info!(
                                        "Source {:?} buffered {} frames, starting playback",
                                        source_id,
                                        queue.len()
                                    );
                                } else {
                                    // Not enough frames yet for this source.
                                    continue;
                                }
                            }

                            // Pop one frame.
                            if let Some(frame) = queue.pop_front() {
                                active_sources += 1;
                                for (sample_index, &sample) in frame.iter().enumerate() {
                                    if let Some(mixed_sample) = mixed_frame.get_mut(sample_index) {
                                        *mixed_sample += sample as i32;
                                    }
                                }
                            } else if started_sources.remove(source_id) {
                                // Source is in started_sources but its queue is empty (underflow)
                                log::warn!(
                                    "Sender task: source {:?} underflowed, stopping playback \
                                     to re-buffer",
                                    source_id
                                );
                            }
                        }

                        // If we have active sources, send the mixed frame.
                        if active_sources > 0 {
                            for (sample_index, &sample) in mixed_frame.iter().enumerate() {
                                if let Some(out_sample) = mixed_pcm_buffer.get_mut(sample_index) {
                                    // TODO: b/518575748 - Avoid volume pumping.
                                    // Use started_sources.len() instead of active_sources.
                                    *out_sample = (sample / active_sources) as i16;
                                }
                            }
                            hal_client.send_data_to_hal(mixed_pcm_buffer.as_bytes());
                        } else {
                            // No active sources ready, send silence.
                            hal_client.send_data_to_hal(silence.as_bytes());
                        }
                    }
                    log::info!("Sender task finished");
                }));
            }
        }
    }

    // Prepare ISO receivers using StreamMap to support dynamic addition.
    let mut iso_data_packets = StreamMap::new();
    for (&handle, receiver) in handler.transport.receivers.iter_mut() {
        iso_data_packets.insert(handle, Box::pin(receiver.read()));
    }

    loop {
        let event = tokio::select! {
            Some(command) = control_receiver.recv() => DataPathEvent::Control(command),
            Some((conn_handle, packet)) = iso_data_packets.next() => {
                DataPathEvent::IsoData {
                    conn_handle,
                    seq_nb: packet.seq_nb,
                    data: packet.data,
                }
            }
            Some(hal_event) = event_receiver.recv() => hal_event,
            Some(payload) = new_streams_receiver.recv() => {
                log::info!(
                    "StreamHandler Loop: new streams added: \
                     locations={:?}, streams_count={}, source_id={:?}",
                    payload.locations,
                    payload.streams.len(),
                    payload.source_id
                );
                let Some(params) = &handler.params else {
                    log::error!("New streams added but handler parameters are not configured.");
                    continue;
                };
                if payload.codec_config != params.codec_config
                    || payload.pcm_config != params.pcm_config
                    || payload.octets_per_frame != params.octets_per_frame
                {
                    log::error!(
                        "New streams config mismatch: expected \
                         codec={:?}, pcm={:?}, octets={}; \
                         got codec={:?}, pcm={:?}, octets={}",
                        params.codec_config,
                        params.pcm_config,
                        params.octets_per_frame,
                        payload.codec_config,
                        payload.pcm_config,
                        payload.octets_per_frame
                    );
                    continue;
                }
                for (handle, receiver) in payload.streams {
                    let mut decoder_instance = None;
                    // TODO: b/483518040 - Support dynamic additions for Source mode
                    // (initializing encoders).
                    if let StreamMode::Sink { .. } = &handler.mode {
                        if handler.params.is_some() {
                            let mut decoder = match Decoder::new(payload.codec_id) {
                                Ok(d) => d,
                                Err(error) => {
                                    log::error!("Failed to create decoder: {:?}", error);
                                    continue;
                                }
                            };
                            if let Err(error) = decoder.init(
                                &payload.codec_config,
                                &payload.pcm_config,
                            ) {
                                log::error!("Failed to init decoder: {:?}", error);
                                continue;
                            }
                            decoder_instance = Some(decoder);
                        }
                    }

                    // Success state: insert into all maps safely
                    if let Some(location) = payload.locations.get(&handle) {
                        handler.iso_conn_handle_to_location.insert(handle, *location);
                    }
                    handler.iso_conn_handle_to_source_id.insert(
                        handle,
                        payload.source_id,
                    );
                    iso_data_packets.insert(handle, Box::pin(receiver.read()));

                    if let Some(decoder) = decoder_instance {
                        if let StreamMode::Sink { decoders, .. } = &mut handler.mode {
                            decoders.insert(handle, Box::new(decoder));
                        }
                    }
                }
                continue;
            }
            else => break,
        };

        match event {
            DataPathEvent::IsoData { conn_handle, seq_nb, data } => {
                handler.process_incoming_from_iso(conn_handle, seq_nb, &data);
            }
            DataPathEvent::HalData(data) => {
                handler.process_outgoing_from_hal(&data);
            }
            DataPathEvent::Control(command) => match command {
                DataPathControl::Stop => {
                    log::info!("StreamHandler Loop: Stop control command received, exiting loop");
                    break;
                }
                DataPathControl::ResumeRequest(responder) => {
                    log::info!("StreamHandler Loop: ResumeRequest received, starting stream paths");
                    handler.is_streaming = true;
                    is_streaming.store(true, Ordering::Relaxed);
                    let _ = responder.send(Ok(()));
                }
                DataPathControl::SuspendRequest => {
                    log::info!("StreamHandler Loop: SuspendRequest received, pausing stream paths");
                    handler.is_streaming = false;
                    is_streaming.store(false, Ordering::Relaxed);
                }
                DataPathControl::RemoveStreams(handles) => {
                    log::info!("StreamHandler Loop: RemoveStreams: handles={handles:?}");
                    let mut source_ids_to_clear = HashSet::new();
                    for handle in &handles {
                        if let Some(id) = handler.iso_conn_handle_to_source_id.get(handle) {
                            source_ids_to_clear.insert(*id);
                        }
                        iso_data_packets.remove(handle);
                        handler.iso_conn_handle_to_source_id.remove(handle);
                        handler.iso_conn_handle_to_location.remove(handle);
                    }

                    match &mut handler.mode {
                        StreamMode::Sink { decoders, jitter_buffers, .. } => {
                            let mut buffers = jitter_buffers.lock().unwrap();
                            for id in &source_ids_to_clear {
                                buffers.remove(id);
                                handler.overflow_log_counters.remove(id);
                            }
                            for handle in &handles {
                                decoders.remove(handle);
                            }
                        }
                        StreamMode::Source { encoders, scratch_buffers, .. } => {
                            for handle in &handles {
                                encoders.remove(handle);
                                scratch_buffers.remove(handle);
                            }
                        }
                        _ => {}
                    }

                    if iso_data_packets.is_empty() {
                        log::info!("RemoveStreams: all streams removed, exiting");
                        break;
                    }
                }
            },
        }
    }

    // Stop the HAL client first to unblock any pending FFI writes in the sender thread.
    handler.stop_streaming();
    is_running.store(false, Ordering::Relaxed);

    if let Some(task) = sender_task.0.take() {
        let _ = task.await;
    }
    log::info!("run_data_path_task: task finished, handler will be dropped now");
}

#[cfg(test)]
mod test {
    use super::*;

    use googletest::prelude::*;
    use std::time::Duration;
    use tokio_stream::wrappers::ReceiverStream;

    use crate::le_audio::audio_hal_client::traits::{
        MockSinkAudioHalClient, MockSourceAudioHalClient,
    };
    use crate::le_audio::codec::traits::{MockAudioDecoder, MockAudioEncoder};
    use crate::le_audio::iso_manager::traits::{IsoDataPacket, MockCis};

    // These flag stubs are required to satisfy the linker during rust_test execution.
    // In production, these are provided by the bluetooth_flags_c_lib. In the
    // rust_test environment, linking against bluetooth_flags_c_lib or even
    // bluetooth_flags_c_lib_for_test can lead to symbol conflicts (e.g., duplicate
    // Rust std). Providing these #[no_mangle] stubs allows the test binary to link
    // successfully without those libraries.
    //
    // TODO: b/502940759 - Remove these flag definitions and the dependency on
    // libbluetooth_le_audio_rs_test_mocks. These manual definitions exist only
    // because the current Rust tests transitively link to C++ implementation files
    // (like le_audio_utils.cc) that depend on C++ flag symbols.
    // The long-term fix is to decouple the Rust tests from the C++ shim layer
    // during testing, ensuring that the test binary does not have any
    // unresolved C++ dependencies.

    #[unsafe(no_mangle)]
    extern "C" fn com_android_bluetooth_flags_leaudio_always_use_group_size_to_check_audio_config()
    -> bool {
        false
    }

    const TEST_DATA_INTERVAL: Duration = Duration::from_micros(10000);
    const TEST_SAMPLES_PER_FRAME: usize = 160;
    const TEST_BITS_PER_SAMPLE: lea_types::BitsPerSample = lea_types::BitsPerSample::Bits16;
    const TEST_OCTETS_PER_FRAME: usize = 40;
    const TEST_ISO_CONN_HANDLE_10: IsoConnectionHandle = IsoConnectionHandle::from_masked(10);
    const TEST_ISO_CONN_HANDLE_11: IsoConnectionHandle = IsoConnectionHandle::from_masked(11);
    const TEST_ISO_CONN_HANDLE_12: IsoConnectionHandle = IsoConnectionHandle::from_masked(12);
    const TEST_ISO_CONN_HANDLE_13: IsoConnectionHandle = IsoConnectionHandle::from_masked(13);
    const TEST_BUFFER_SIZE: usize = 10;

    #[googletest::test]
    fn sink_process_multi_channel_iso_to_mono_hal_mixes_channels() {
        // Verify that multiple incoming ISO streams are mixed correctly when the HAL output
        // is mono.
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_send_data_to_hal().returning(move |data| data.len());

        let handles = [TEST_ISO_CONN_HANDLE_10, TEST_ISO_CONN_HANDLE_11];
        let mut receivers = BTreeMap::new();
        for &handle in &handles {
            receivers.insert(handle, MockCis::new());
        }

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            receivers,
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 1, // Mono HAL.
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        // Setup two ISO handles with different decoded content.
        let samples = [0x1010i16, 0x2020i16];
        for (i, &handle) in handles.iter().enumerate() {
            let mut mock_decoder = MockAudioDecoder::new();
            mock_decoder
                .expect_get_num_samples_per_channel()
                .return_const(TEST_SAMPLES_PER_FRAME as u16);
            mock_decoder
                .expect_get_num_bytes_per_sample()
                .return_const(TEST_BITS_PER_SAMPLE.to_bytes());
            let val = samples[i];
            mock_decoder.expect_decode().returning(move |_| Ok(vec![val; TEST_SAMPLES_PER_FRAME]));

            if let StreamMode::Sink { decoders, .. } = &mut handler.mode {
                decoders.insert(handle, Box::new(mock_decoder));
            }
        }

        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_streaming = true;

        handler.process_incoming_from_iso(TEST_ISO_CONN_HANDLE_10, 100, &[0x10]);
        handler.process_incoming_from_iso(TEST_ISO_CONN_HANDLE_11, 100, &[0x20]);

        // Check jitter buffer content.
        if let StreamMode::Sink { jitter_buffers, .. } = &handler.mode {
            let buffers = jitter_buffers.lock().unwrap();
            let buffer = buffers.get(&lea_types::AudioSourceId::default());
            expect_that!(buffer, some(anything()));
            if let Some(b) = buffer {
                expect_that!(b.len(), eq(1));
                let frame = b.front();
                expect_that!(frame, some(anything()));
                if let Some(f) = frame {
                    // (0x1010 + 0x2020) / 2 = 0x1818
                    expect_that!(f.first().copied(), eq(Some(0x1818)));
                }
            }
        }
    }

    #[googletest::test]
    fn sink_process_multi_channel_iso_to_multi_channel_hal_maps_correctly() {
        // Verify that multiple ISO streams are mapped to separate HAL channels in a stereo
        // configuration.
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_send_data_to_hal().returning(move |data| data.len());

        let handles = [TEST_ISO_CONN_HANDLE_10, TEST_ISO_CONN_HANDLE_11];
        let mut receivers = BTreeMap::new();
        for &handle in &handles {
            receivers.insert(handle, MockCis::new());
        }

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            receivers,
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2, // Stereo HAL.
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        let samples = [0x1010i16, 0x2020i16];
        for (i, &handle) in handles.iter().enumerate() {
            let mut mock_decoder = MockAudioDecoder::new();
            mock_decoder
                .expect_get_num_samples_per_channel()
                .return_const(TEST_SAMPLES_PER_FRAME as u16);
            mock_decoder
                .expect_get_num_bytes_per_sample()
                .return_const(TEST_BITS_PER_SAMPLE.to_bytes());
            let val = samples[i];
            mock_decoder.expect_decode().returning(move |_| Ok(vec![val; TEST_SAMPLES_PER_FRAME]));

            if let StreamMode::Sink { decoders, .. } = &mut handler.mode {
                decoders.insert(handle, Box::new(mock_decoder));
            }
        }

        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_streaming = true;

        handler.process_incoming_from_iso(TEST_ISO_CONN_HANDLE_10, 100, &[0x10]);
        handler.process_incoming_from_iso(TEST_ISO_CONN_HANDLE_11, 100, &[0x20]);

        // Check jitter buffer content.
        if let StreamMode::Sink { jitter_buffers, .. } = &handler.mode {
            let buffers = jitter_buffers.lock().unwrap();
            let buffer = buffers.get(&lea_types::AudioSourceId::default());
            expect_that!(buffer, some(anything()));
            if let Some(b) = buffer {
                expect_that!(b.len(), eq(1));
                let frame = b.front();
                expect_that!(frame, some(anything()));
                if let Some(f) = frame {
                    // L channel from first handle.
                    expect_that!(f.first().copied(), eq(Some(0x1010)));
                    // R channel from second handle.
                    expect_that!(f.get(1).copied(), eq(Some(0x2020)));
                }
            }
        }
    }

    #[googletest::test]
    fn sink_process_mono_iso_to_stereo_hal_pads_with_zeros() {
        // Verify that when only one ISO stream is present for a stereo HAL, the second channel is
        // padded with zeros.
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_send_data_to_hal().returning(move |data| data.len());

        let handle = TEST_ISO_CONN_HANDLE_10;
        let mut receivers = BTreeMap::new();
        receivers.insert(handle, MockCis::new());

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            receivers,
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2, // Stereo HAL.
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        let mut mock_decoder = MockAudioDecoder::new();
        mock_decoder
            .expect_get_num_samples_per_channel()
            .return_const(TEST_SAMPLES_PER_FRAME as u16);
        mock_decoder
            .expect_get_num_bytes_per_sample()
            .return_const(TEST_BITS_PER_SAMPLE.to_bytes());
        mock_decoder.expect_decode().returning(|_| Ok(vec![0x1010; TEST_SAMPLES_PER_FRAME]));

        if let StreamMode::Sink { decoders, .. } = &mut handler.mode {
            decoders.insert(handle, Box::new(mock_decoder));
        }

        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_streaming = true;

        handler.process_incoming_from_iso(TEST_ISO_CONN_HANDLE_10, 100, &[0x10]);

        // Check jitter buffer content.
        if let StreamMode::Sink { jitter_buffers, .. } = &handler.mode {
            let buffers = jitter_buffers.lock().unwrap();
            let buffer = buffers.get(&lea_types::AudioSourceId::default());
            expect_that!(buffer, some(anything()));
            if let Some(b) = buffer {
                expect_that!(b.len(), eq(1));
                let frame = b.front();
                expect_that!(frame, some(anything()));
                if let Some(f) = frame {
                    expect_that!(f.first().copied(), eq(Some(0x1010))); // L channel data.
                    expect_that!(f.get(1).copied(), eq(Some(0))); // R channel padding.
                }
            }
        }
    }

    #[googletest::test]
    #[tokio::test]
    async fn source_process_mono_hal_to_multi_iso_mirrors_channels() {
        // Verify that mono HAL data is mirrored (sent to all) outgoing ISO streams.
        let mock_hal_client = MockSourceAudioHalClient::new();
        let (iso_command_sender, mut iso_command_receiver) = mpsc::unbounded_channel();
        let handles = [TEST_ISO_CONN_HANDLE_10, TEST_ISO_CONN_HANDLE_11];

        let mut senders = BTreeMap::new();
        for &handle in &handles {
            let mut mock_cis = MockCis::new();
            let sender_clone = iso_command_sender.clone();
            mock_cis.expect_write().returning(move |data| {
                let _ = sender_clone.send((handle, data.to_vec()));
            });
            senders.insert(handle, mock_cis);
        }

        let mut handler = StreamHandler::<MockCis>::new_source(
            Arc::new(mock_hal_client),
            senders,
            BTreeMap::new(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 1, // Mono HAL.
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        for &handle in &handles {
            let mut mock_encoder = MockAudioEncoder::new();
            mock_encoder
                .expect_get_num_samples_per_channel()
                .return_const(TEST_SAMPLES_PER_FRAME as u16);
            mock_encoder
                .expect_get_num_bytes_per_sample()
                .return_const(TEST_BITS_PER_SAMPLE.to_bytes());
            mock_encoder.expect_encode().returning(|pcm_data: &[i16], _, out_size, _, _| {
                let fill_val = if !pcm_data.is_empty() { (pcm_data[0] & 0xFF) as u8 } else { 0 };
                Ok(vec![fill_val; out_size as usize])
            });

            if let StreamMode::Source { encoders, scratch_buffers, .. } = &mut handler.mode {
                encoders.insert(handle, Box::new(mock_encoder));
                scratch_buffers.insert(handle, vec![0i16; TEST_SAMPLES_PER_FRAME]);
            }
        }

        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_streaming = true;

        let test_pcm = vec![
            0xCCu8;
            TEST_SAMPLES_PER_FRAME
                * config.num_channels as usize
                * TEST_BITS_PER_SAMPLE.to_bytes() as usize
        ];
        handler.process_outgoing_from_hal(&test_pcm);

        for _ in 0..2 {
            let (_, data) = iso_command_receiver.recv().await.expect("ISO should receive data");
            expect_that!(data[0], eq(0xCC));
        }
    }

    #[googletest::test]
    #[tokio::test]
    async fn source_process_multi_channel_hal_to_multi_iso_deinterleaves_correctly() {
        // Verify that stereo HAL data is correctly de-interleaved into separate ISO streams.
        let mock_hal_client = MockSourceAudioHalClient::new();
        let (iso_command_sender, mut iso_command_receiver) = mpsc::unbounded_channel();
        let handles = [TEST_ISO_CONN_HANDLE_10, TEST_ISO_CONN_HANDLE_11];

        let mut senders = BTreeMap::new();
        for &handle in &handles {
            let mut mock_cis = MockCis::new();
            let sender_clone = iso_command_sender.clone();
            mock_cis.expect_write().returning(move |data| {
                let _ = sender_clone.send((handle, data.to_vec()));
            });
            senders.insert(handle, mock_cis);
        }

        let mut handler = StreamHandler::<MockCis>::new_source(
            Arc::new(mock_hal_client),
            senders,
            BTreeMap::new(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2, // Stereo HAL.
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        for &handle in &handles {
            let mut mock_encoder = MockAudioEncoder::new();
            mock_encoder
                .expect_get_num_samples_per_channel()
                .return_const(TEST_SAMPLES_PER_FRAME as u16);
            mock_encoder
                .expect_get_num_bytes_per_sample()
                .return_const(TEST_BITS_PER_SAMPLE.to_bytes());
            mock_encoder.expect_encode().returning(|pcm_data: &[i16], _, out_size, _, _| {
                let fill_val = if !pcm_data.is_empty() { (pcm_data[0] & 0xFF) as u8 } else { 0 };
                Ok(vec![fill_val; out_size as usize])
            });

            if let StreamMode::Source { encoders, scratch_buffers, .. } = &mut handler.mode {
                encoders.insert(handle, Box::new(mock_encoder));
                scratch_buffers.insert(handle, vec![0i16; TEST_SAMPLES_PER_FRAME]);
            }
        }

        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_streaming = true;

        // Stereo interleaved: L=0xDD, R=0xEE.
        let mut test_pcm = Vec::with_capacity(
            TEST_SAMPLES_PER_FRAME
                * config.num_channels as usize
                * TEST_BITS_PER_SAMPLE.to_bytes() as usize,
        );
        for _ in 0..TEST_SAMPLES_PER_FRAME {
            test_pcm.extend_from_slice(&[0xDD, 0x00, 0xEE, 0x00]);
        }

        handler.process_outgoing_from_hal(&test_pcm);

        let mut data_map = HashMap::new();
        for _ in 0..2 {
            let (handle, data) =
                iso_command_receiver.recv().await.expect("ISO should receive data");
            data_map.insert(handle, data);
        }

        expect_that!(data_map.get(&TEST_ISO_CONN_HANDLE_10).map(|data| data[0]), some(eq(0xDD)));
        expect_that!(data_map.get(&TEST_ISO_CONN_HANDLE_11).map(|data| data[0]), some(eq(0xEE)));
    }

    #[googletest::test]
    fn stop_streaming_does_not_call_hal_stop_if_not_started() {
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_stop().times(0);

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        handler.stop_streaming();
    }

    #[googletest::test]
    fn stop_streaming_calls_hal_stop_if_started() {
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_stop().times(1).returning(|| ());

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        handler.is_hal_started = true;
        handler.stop_streaming();

        expect_that!(handler.is_hal_started, is_false());
    }

    #[googletest::test]
    fn setup_codecs_fails_for_host_sink_with_empty_receivers() {
        // Verify that setup_codecs fails when the stream mode is Host Sink
        // and the transport list of receivers is empty.
        let mock_hal_client = MockSinkAudioHalClient::new();
        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );
        handler.mode = StreamMode::Sink {
            client: Some(Arc::new(MockSinkAudioHalClient::new())),
            decoders: BTreeMap::new(),
            mixing_cache: HashMap::new(),
            jitter_buffers: Arc::new(Mutex::new(HashMap::new())),
            pcm_pool: Pool::new(),
            min_frames_to_start: MIN_FRAMES_TO_START,
        };

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        let result =
            handler.setup_codecs(&[], CodecId::default(), &config, &config, TEST_OCTETS_PER_FRAME);
        expect_that!(result, is_false());
    }

    #[googletest::test]
    fn setup_codecs_fails_for_host_source_with_empty_senders() {
        // Verify that setup_codecs fails when the stream mode is Host Source
        // and the transport list of senders is empty.
        let mock_hal_client = MockSourceAudioHalClient::new();
        let mut handler = StreamHandler::<MockCis>::new_source(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        handler.mode = StreamMode::Source {
            client: Arc::new(MockSourceAudioHalClient::new()),
            encoders: BTreeMap::new(),
            scratch_buffers: BTreeMap::new(),
        };

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        let result =
            handler.setup_codecs(&[], CodecId::default(), &config, &config, TEST_OCTETS_PER_FRAME);
        expect_that!(result, is_false());
    }

    #[googletest::test]
    fn setup_codecs_succeeds_for_offload_sink_with_empty_receivers() {
        // Verify that setup_codecs succeeds when the stream mode is Offload Sink
        // even if the transport list of receivers is empty.
        let mock_hal_client = MockSinkAudioHalClient::new();
        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );
        handler.mode =
            StreamMode::OffloadSink { client: Some(Arc::new(MockSinkAudioHalClient::new())) };

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        let result =
            handler.setup_codecs(&[], CodecId::default(), &config, &config, TEST_OCTETS_PER_FRAME);
        expect_that!(result, is_true());
    }

    #[googletest::test]
    fn sink_process_multi_channel_iso_to_stereo_hal_blends_channels() {
        // Verify that multiple incoming ISO streams mapped to the same location
        // are blended (averaged) together in the stereo HAL output.
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_send_data_to_hal().returning(move |data| data.len());

        // Setup 4 ISO handles: 2 Left, 2 Right.
        let handles = [
            TEST_ISO_CONN_HANDLE_10,
            TEST_ISO_CONN_HANDLE_11,
            TEST_ISO_CONN_HANDLE_12,
            TEST_ISO_CONN_HANDLE_13,
        ];
        let mut receivers = BTreeMap::new();
        for &handle in &handles {
            receivers.insert(handle, MockCis::new());
        }

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            receivers,
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2, // Stereo HAL.
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };

        let samples = [0x1010i16, 0x2020i16, 0x3030i16, 0x4040i16];

        // Set locations: 10, 11 are Left; 12, 13 are Right.
        handler
            .iso_conn_handle_to_location
            .insert(handles[0], lea_types::AudioLocation::FRONT_LEFT);
        handler.iso_conn_handle_to_location.insert(handles[1], lea_types::AudioLocation::BACK_LEFT);
        handler
            .iso_conn_handle_to_location
            .insert(handles[2], lea_types::AudioLocation::FRONT_RIGHT);
        handler
            .iso_conn_handle_to_location
            .insert(handles[3], lea_types::AudioLocation::BACK_RIGHT);

        for (handle_index, &handle) in handles.iter().enumerate() {
            let mut mock_decoder = MockAudioDecoder::new();
            mock_decoder
                .expect_get_num_samples_per_channel()
                .return_const(TEST_SAMPLES_PER_FRAME as u16);
            mock_decoder
                .expect_get_num_bytes_per_sample()
                .return_const(TEST_BITS_PER_SAMPLE.to_bytes());
            let val = *samples.get(handle_index).unwrap_or(&0);
            mock_decoder.expect_decode().returning(move |_| Ok(vec![val; TEST_SAMPLES_PER_FRAME]));

            if let StreamMode::Sink { decoders, .. } = &mut handler.mode {
                decoders.insert(handle, Box::new(mock_decoder));
            }
        }

        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_streaming = true;

        // Send data for all 4 handles with the same sequence number.
        for &handle in &handles {
            handler.process_incoming_from_iso(handle, 100, &[0x10]);
        }

        // Check jitter buffer content.
        if let StreamMode::Sink { jitter_buffers, .. } = &handler.mode {
            let buffers = jitter_buffers.lock().unwrap();
            let source_id = lea_types::AudioSourceId::default();
            let buffer = buffers.get(&source_id);
            expect_that!(buffer, some(anything()));
            if let Some(buffer_queue) = buffer {
                expect_that!(buffer_queue.len(), eq(1));
                let frame = buffer_queue.front();
                expect_that!(frame, some(anything()));
                if let Some(frame_data) = frame {
                    expect_that!(frame_data.first().copied(), eq(Some(0x1818)));
                    expect_that!(frame_data.get(1).copied(), eq(Some(0x3838)));
                }
            }
        }
    }

    #[googletest::test]
    #[tokio::test]
    async fn run_data_path_task_dynamic_stream_addition_and_removal() {
        // Verify that the data path task loop can dynamically support the
        // addition of new audio streams, process their incoming packets, and
        // support the subsequent dynamic removal of the streams via control
        // commands, exiting the task loop cleanly.
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_stop().times(1).returning(|| ());
        mock_hal_client.expect_start().times(1).returning(|_, _, _| Ok(()));

        let (hal_sent_notifier, hal_sent_waiter) = oneshot::channel();
        let hal_sent_notifier = Arc::new(Mutex::new(Some(hal_sent_notifier)));
        mock_hal_client.expect_send_data_to_hal().returning(move |data: &[u8]| {
            if let Some(notifier) = hal_sent_notifier.lock().unwrap().take() {
                let _ = notifier.send(());
            }
            data.len()
        });

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };
        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_hal_started = true;
        handler.is_streaming = true;

        let (control_sender, control_receiver) = mpsc::channel(TEST_BUFFER_SIZE);
        let (new_streams_sender, new_streams_receiver) = mpsc::channel(TEST_BUFFER_SIZE);

        let task_handle = tokio::spawn(async move {
            run_data_path_task(handler, control_receiver, new_streams_receiver).await;
        });

        let (packet_sender, packet_receiver) = mpsc::channel(TEST_BUFFER_SIZE);
        let mut mock_cis = MockCis::new();
        let handle = TEST_ISO_CONN_HANDLE_10;
        mock_cis.expect_conn_handle().return_const(handle);
        mock_cis.expect_read().return_once(move || ReceiverStream::new(packet_receiver));

        let mut streams = BTreeMap::new();
        streams.insert(handle, mock_cis);

        let payload = DynamicStreamPayload {
            streams,
            codec_id: lea_types::LE_AUDIO_CODEC_ID_LC3,
            locations: HashMap::new(),
            source_id: lea_types::AudioSourceId::default(),
            codec_config: config.clone(),
            pcm_config: config.clone(),
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        };

        new_streams_sender.send(payload).await.unwrap();

        let packet = IsoDataPacket { time_stamp: None, seq_nb: 1, data: vec![0x01, 0x02] };
        packet_sender.send(packet).await.unwrap();

        // Wait deterministically for the packet to be processed and sent to the HAL.
        hal_sent_waiter.await.unwrap();

        control_sender.send(DataPathControl::RemoveStreams(vec![handle])).await.unwrap();

        let result = time::timeout(Duration::from_secs(1), task_handle).await;
        expect_that!(result, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn run_data_path_task_dynamic_stream_addition_config_mismatch() {
        // Verify that dynamic stream addition fails (is ignored) if the configuration
        // in the payload does not match the handler parameters.
        let (tick_sender, mut tick_receiver) = mpsc::channel(TEST_BUFFER_SIZE);
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_stop().times(1).returning(|| ());
        mock_hal_client.expect_start().times(1).returning(|_, _, _| Ok(()));
        mock_hal_client.expect_send_data_to_hal().returning(move |data: &[u8]| {
            let expected_silence = vec![0u8; data.len()];
            expect_that!(data, eq(&expected_silence[..]));
            let _ = tick_sender.try_send(());
            data.len()
        });

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };
        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_hal_started = true;
        handler.is_streaming = true;

        let (control_sender, control_receiver) = mpsc::channel(TEST_BUFFER_SIZE);
        let (new_streams_sender, new_streams_receiver) = mpsc::channel(TEST_BUFFER_SIZE);

        let task_handle = tokio::spawn(async move {
            run_data_path_task(handler, control_receiver, new_streams_receiver).await;
        });

        let mut mock_cis = MockCis::new();
        let handle = TEST_ISO_CONN_HANDLE_10;
        mock_cis.expect_conn_handle().return_const(handle);
        // The stream configuration mismatches, so it should be ignored and never read.
        mock_cis.expect_read().never();

        let mut streams = BTreeMap::new();
        streams.insert(handle, mock_cis);

        // Mismatched configuration: num_channels is 1 instead of 2.
        let mismatched_config =
            lea_types::LeAudioCodecConfiguration { num_channels: 1, ..config.clone() };

        let payload = DynamicStreamPayload {
            streams,
            codec_id: lea_types::LE_AUDIO_CODEC_ID_LC3,
            locations: HashMap::new(),
            source_id: lea_types::AudioSourceId::default(),
            codec_config: mismatched_config.clone(),
            pcm_config: config.clone(),
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        };

        new_streams_sender.send(payload).await.unwrap();

        // Wait deterministically for at least 3 ticks of silence to ensure the payload is processed
        // and the mismatch is handled.
        for _ in 0..3 {
            tick_receiver.recv().await.unwrap();
        }

        control_sender.send(DataPathControl::Stop).await.unwrap();

        let result = time::timeout(Duration::from_secs(1), task_handle).await;
        expect_that!(result, ok(ok(anything())));
    }

    #[googletest::test]
    #[tokio::test]
    async fn run_data_path_task_suspend_and_resume() {
        let mut mock_hal_client = MockSinkAudioHalClient::new();
        mock_hal_client.expect_stop().times(1).returning(|| ());
        mock_hal_client.expect_start().times(1).returning(|_, _, _| Ok(()));

        let (hal_send_sender, mut hal_send_receiver) = mpsc::channel(TEST_BUFFER_SIZE);
        mock_hal_client.expect_send_data_to_hal().returning(move |data: &[u8]| {
            let _ = hal_send_sender.try_send(());
            data.len()
        });

        let mut handler = StreamHandler::<MockCis>::new_sink(
            Arc::new(mock_hal_client),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
            HashMap::new(),
            lea_types::AudioSourceId::default(),
        );

        let config = lea_types::LeAudioCodecConfiguration {
            num_channels: 2,
            sample_rate: lea_types::SamplingFrequency::Hz16000,
            bits_per_sample: lea_types::BitsPerSample::Bits16,
            data_interval: TEST_DATA_INTERVAL,
        };
        handler.params = Some(AudioParams {
            codec_config: config.clone(),
            pcm_config: config.clone(),
            samples_per_frame: TEST_SAMPLES_PER_FRAME,
            bits_per_sample: TEST_BITS_PER_SAMPLE,
            octets_per_frame: TEST_OCTETS_PER_FRAME,
        });
        handler.is_hal_started = true;
        handler.is_streaming = true;

        let (control_sender, control_receiver) = mpsc::channel(TEST_BUFFER_SIZE);
        let (_new_streams_sender, new_streams_receiver) = mpsc::channel(TEST_BUFFER_SIZE);

        let task_handle = tokio::spawn(async move {
            run_data_path_task(handler, control_receiver, new_streams_receiver).await;
        });

        let test_timeout = Duration::from_secs(1);

        // Verify that the loop starts ticking and sending data to the HAL.
        let result = time::timeout(test_timeout, hal_send_receiver.recv()).await;
        expect_that!(result, ok(some(anything())));

        // Suspend the streaming.
        control_sender.send(DataPathControl::SuspendRequest).await.unwrap();

        // Clear any pending sent notifications from before suspend.
        while hal_send_receiver.try_recv().is_ok() {}

        // Verify that sending halts (we expect a timeout on further sends).
        let result = time::timeout(test_timeout, hal_send_receiver.recv()).await;
        expect_that!(result, err(anything()));

        // Resume the streaming.
        let (resume_responder, resume_waiter) = oneshot::channel();
        control_sender.send(DataPathControl::ResumeRequest(resume_responder)).await.unwrap();
        resume_waiter.await.unwrap().unwrap();

        // Verify that sending resumes.
        let result = time::timeout(test_timeout, hal_send_receiver.recv()).await;
        expect_that!(result, ok(some(anything())));

        // Cleanup
        control_sender.send(DataPathControl::Stop).await.unwrap();
        let result = time::timeout(test_timeout, task_handle).await;
        expect_that!(result, ok(ok(anything())));
    }
}
