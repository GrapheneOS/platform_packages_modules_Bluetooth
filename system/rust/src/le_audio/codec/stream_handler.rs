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

#![allow(dead_code)]

use futures::future::BoxFuture;
use futures::{StreamExt, stream};
use log::{error, info};
use std::cmp;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::select;
use tokio::sync::{mpsc, oneshot};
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

// Maximum number of sequence numbers to cache for mixing before dropping old ones.
const MAX_MIXING_CACHE_SIZE: usize = 10;

/// Control commands for the data path task.
#[derive(Debug)]
pub enum DataPathControl {
    /// Stop the data path task.
    Stop,
    /// Request to confirm a streaming resume.
    ResumeRequest(oneshot::Sender<Result<()>>),
    /// Request to acknowledge a streaming suspend.
    SuspendRequest,
}

// Unified event source for the data path task loop.
enum DataPathEvent {
    // Audio data received from ISO (Incoming).
    IsoData { conn_handle: IsoConnectionHandle, seq_nb: u16, data: Vec<u8> },
    // Audio data pushed from HAL (Outgoing).
    HalData(AudioBuffer),
    // Control command or HAL lifecycle callback.
    Control(DataPathControl),
}

/// Bridge between HAL callbacks and the data path task loop.
struct DataPathCallbacks {
    event_sender: mpsc::UnboundedSender<DataPathEvent>,
}

impl SinkAudioHalClientCallbacks for DataPathCallbacks {
    fn on_resume(&self) -> BoxFuture<'static, Result<()>> {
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
        let _ = self.event_sender.send(DataPathEvent::Control(DataPathControl::SuspendRequest));
    }

    fn on_metadata_update(&self) {
        info!("Sink HAL metadata update received.");
    }
}

impl SourceAudioHalClientCallbacks for DataPathCallbacks {
    fn on_data_ready(&self, data: AudioBuffer) {
        let _ = self.event_sender.send(DataPathEvent::HalData(data));
    }

    fn on_resume(&self) -> BoxFuture<'static, Result<()>> {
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
        let _ = self.event_sender.send(DataPathEvent::Control(DataPathControl::SuspendRequest));
    }

    fn on_metadata_update(&self, _dsa_mode: lea_types::DsaMode) {
        info!("Source HAL metadata update received.");
    }
}

// Represents the streaming mode of the handler (Sink, Source, or Offloaded variants).
enum StreamMode {
    // Host decoding mode for Sink (Remote to Local).
    Sink {
        // HAL client to send decoded data.
        client: Box<dyn SinkAudioHalClient>,
        // Decoders mapping from connection handles.
        decoders: BTreeMap<IsoConnectionHandle, Box<dyn AudioDecoder>>,
        // Cache to mix incoming SDU sequence numbers.
        mixing_cache: BTreeMap<u16, BTreeMap<IsoConnectionHandle, Pooled<Vec<i16>>>>,
        // Preallocated buffer for the final mixed PCM data sent to HAL.
        mixed_pcm: Vec<i16>,
        // Pool for recycling PCM buffers.
        pcm_pool: Arc<Pool<Vec<i16>>>,
    },
    // Host encoding mode for Source (Local to Remote).
    Source {
        // HAL client to receive data to be encoded.
        client: Box<dyn SourceAudioHalClient>,
        // Encoders mapping from connection handles.
        encoders: BTreeMap<IsoConnectionHandle, Box<dyn AudioEncoder>>,
        // Preallocated scratch buffers for PCM data de-interleaving.
        scratch_buffers: BTreeMap<IsoConnectionHandle, Vec<i16>>,
    },
    // Offloaded mode for Sink.
    OffloadSink {
        // HAL client interface for offload control.
        client: Box<dyn SinkAudioHalClient>,
    },
    // Offloaded mode for Source.
    OffloadSource {
        // HAL client interface for offload control.
        client: Box<dyn SourceAudioHalClient>,
    },
}

/// Encapsulates ISO transport interfaces.
struct IsoTransport<T> {
    /// Senders mapping from connection handles to ISO data streams.
    senders: BTreeMap<IsoConnectionHandle, T>,
    /// Receivers mapping from connection handles to ISO data streams.
    receivers: BTreeMap<IsoConnectionHandle, T>,
}

// Audio and codec related parameters, this is primarily used for software encoding and decoding.
#[derive(Clone, Debug)]
struct AudioParams {
    // Selected codec configuration.
    codec_config: lea_types::LeAudioCodecConfiguration,
    // Negotiated PCM configuration.
    pcm_config: lea_types::LeAudioCodecConfiguration,
    // Expected number of PCM samples per frame.
    samples_per_frame: usize,
    // Expected number of bytes per PCM sample.
    bytes_per_sample: usize,
    // Number of octets per compressed frame.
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
}

impl<T> StreamHandler<T>
where
    T: IsoDataStream,
{
    /// Creates a new `StreamHandler` configured as a Sink.
    pub fn new_sink(
        hal_client: Box<dyn SinkAudioHalClient>,
        senders: BTreeMap<IsoConnectionHandle, T>,
        receivers: BTreeMap<IsoConnectionHandle, T>,
    ) -> Self {
        let mode = if CodecManager::new().get_location() == lea_types::CodecLocation::Host {
            StreamMode::Sink {
                client: hal_client,
                decoders: BTreeMap::new(),
                mixing_cache: BTreeMap::new(),
                mixed_pcm: Vec::new(),
                pcm_pool: Pool::new(),
            }
        } else {
            StreamMode::OffloadSink { client: hal_client }
        };
        Self {
            transport: IsoTransport { senders, receivers },
            params: None,
            mode,
            is_streaming: false,
        }
    }

    /// Creates a new `StreamHandler` configured as a Source.
    pub fn new_source(
        hal_client: Box<dyn SourceAudioHalClient>,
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

        let mut samples_per_frame = 0;
        let mut bytes_per_sample = 2;

        match &mut self.mode {
            StreamMode::Sink { decoders, mixed_pcm, .. } => {
                for &conn_handle in self.transport.receivers.keys() {
                    let mut decoder = match Decoder::new(codec_id) {
                        Ok(decoder) => decoder,
                        Err(error) => {
                            error!("setup_codecs: failed to create decoder: {:?}", error);
                            return false;
                        }
                    };
                    if let Err(error) = decoder.init(codec_config, pcm_config) {
                        error!(
                            "setup_codecs: failed to initialize decoder for handle {:?}: {:?}",
                            conn_handle, error
                        );
                        return false;
                    }
                    samples_per_frame = decoder.get_num_samples_per_channel() as usize;
                    bytes_per_sample = decoder.get_num_bytes_per_sample() as usize;
                    decoders.insert(conn_handle, Box::new(decoder));
                }
                let pcm_channels = pcm_config.num_channels;
                *mixed_pcm = vec![0i16; samples_per_frame * pcm_channels as usize];
            }
            StreamMode::Source { encoders, scratch_buffers, .. } => {
                scratch_buffers.clear();
                for &conn_handle in self.transport.senders.keys() {
                    let mut encoder = match Encoder::new(codec_id) {
                        Ok(encoder) => encoder,
                        Err(error) => {
                            error!("setup_codecs: failed to create encoder: {:?}", error);
                            return false;
                        }
                    };
                    if let Err(error) = encoder.init(pcm_config, codec_config) {
                        error!(
                            "setup_codecs: failed to initialize encoder for handle {:?}: {:?}",
                            conn_handle, error
                        );
                        return false;
                    }
                    samples_per_frame = encoder.get_num_samples_per_channel() as usize;
                    bytes_per_sample = encoder.get_num_bytes_per_sample() as usize;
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
            bytes_per_sample,
            octets_per_frame,
        });

        true
    }

    fn process_incoming_from_iso(
        &mut self,
        conn_handle: IsoConnectionHandle,
        seq_nb: u16,
        data: &[u8],
    ) {
        let Some(params) = &self.params else { return };
        if !self.is_streaming || params.bytes_per_sample != 2 {
            return;
        }

        let pcm_channels = params.pcm_config.num_channels;

        if let StreamMode::Sink { client, decoders, mixing_cache, mixed_pcm, pcm_pool } =
            &mut self.mode
        {
            let num_iso_handles = decoders.len();
            let handle_to_samples_map = decoders
                .get_mut(&conn_handle)
                .and_then(|decoder| {
                    // TODO: b/483518040 - Support blocks_per_sdu > 1 by decoding multiple frames.
                    decoder.decode(data).ok().map(|samples| {
                        let entry = mixing_cache.entry(seq_nb).or_insert_with(BTreeMap::new);

                        let mut pooled_data =
                            pcm_pool.pull().unwrap_or_else(|| Vec::with_capacity(samples.len()));
                        if pooled_data.capacity() < samples.len() {
                            pooled_data = Vec::with_capacity(samples.len());
                        }
                        pooled_data.clear();
                        pooled_data.extend_from_slice(samples);

                        entry.insert(conn_handle, Pooled::new(pooled_data, pcm_pool.clone()));

                        if entry.len() >= num_iso_handles {
                            mixing_cache.remove(&seq_nb)
                        } else {
                            if mixing_cache.len() > MAX_MIXING_CACHE_SIZE {
                                mixing_cache.pop_first();
                            }
                            None
                        }
                    })
                })
                .flatten();

            if let Some(handle_to_samples_map) = handle_to_samples_map {
                Self::map_incoming_pcm_into_buffer(
                    mixed_pcm,
                    handle_to_samples_map,
                    pcm_channels,
                    params.samples_per_frame,
                );
                client.send_data_to_hal(mixed_pcm.as_bytes());
            }
        }
    }

    fn map_incoming_pcm_into_buffer(
        output: &mut [i16],
        handle_to_samples_map: BTreeMap<IsoConnectionHandle, Pooled<Vec<i16>>>,
        pcm_channels: u8,
        samples_per_frame: usize,
    ) {
        let num_handles = handle_to_samples_map.len();

        for i in 0..samples_per_frame {
            if pcm_channels == 1 && num_handles > 1 {
                // TODO: b/483518040 - Support weighted mixing.
                let sum: i32 = handle_to_samples_map
                    .values()
                    .fold(0, |acc, samples| acc + samples.get(i).map(|&v| v as i32).unwrap_or(0));
                output[i] = (sum / num_handles as i32) as i16;
            } else {
                // TODO: b/483518040 - Map ISO handles based on Audio Location LTV instead of handle order.
                for (chan_idx, samples) in handle_to_samples_map.values().enumerate() {
                    let out_idx = i * pcm_channels as usize + chan_idx;
                    if out_idx < output.len() {
                        output[out_idx] = samples.get(i).cloned().unwrap_or(0);
                    }
                }
                let pad_count = (pcm_channels as usize).saturating_sub(num_handles);
                for pad_idx in 0..pad_count {
                    let out_idx = i * pcm_channels as usize + num_handles + pad_idx;
                    if out_idx < output.len() {
                        output[out_idx] = 0;
                    }
                }
            }
        }
    }

    fn process_outgoing_from_hal(&mut self, data: &[u8]) {
        let Some(params) = &self.params else { return };
        if !self.is_streaming || params.bytes_per_sample != 2 {
            return;
        }

        let pcm_channels = params.pcm_config.num_channels;
        let samples_per_frame = params.samples_per_frame;
        let octets_per_frame = params.octets_per_frame;

        if let StreamMode::Source { encoders, scratch_buffers, .. } = &mut self.mode {
            let pcm_samples = match <[i16]>::ref_from_bytes(data) {
                Ok(samples) => samples,
                Err(_) => {
                    error!("HAL data is not correctly aligned for i16");
                    return;
                }
            };

            // TODO: b/483518040 - Support blocks_per_sdu > 1 by concatenating multiple encoded frames.
            for (chan_idx, (&conn_handle, encoder)) in encoders.iter_mut().enumerate() {
                let Some(frame_pcm) = scratch_buffers.get_mut(&conn_handle) else {
                    continue;
                };

                if pcm_channels == 1 {
                    // TODO: b/483518040 - Verify if mirroring is always desired for all scenarios.
                    let end = cmp::min(samples_per_frame, pcm_samples.len());
                    frame_pcm[..end].copy_from_slice(&pcm_samples[..end]);
                    if end < samples_per_frame {
                        frame_pcm[end..].fill(0);
                    }
                } else if chan_idx < pcm_channels as usize {
                    // TODO: b/483518040 - Map ISO handles to specific Audio Locations properly based on LTV.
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
        self.is_streaming = false;
        match &mut self.mode {
            StreamMode::Sink { client, mixing_cache, .. } => {
                client.stop();
                mixing_cache.clear();
            }
            StreamMode::OffloadSink { client } => {
                client.stop();
            }
            StreamMode::Source { client, .. } | StreamMode::OffloadSource { client } => {
                client.stop();
            }
        }
    }
}

/// Runs a dedicated async task for the audio data path.
pub async fn run_data_path_task<T>(
    mut handler: StreamHandler<T>,
    mut control_receiver: mpsc::Receiver<DataPathControl>,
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
                let _ = client.start(params.codec_config.clone(), None, callbacks);
            }
        }
        StreamMode::Source { client, .. } | StreamMode::OffloadSource { client } => {
            if let Some(params) = &handler.params {
                let _ = client.start(params.codec_config.clone(), None, callbacks);
            }
        }
    }

    // Prepare ISO receivers.
    let streams = handler.transport.receivers.iter_mut().map(|(&handle, receiver)| {
        Box::pin(StreamExt::map(receiver.read(), move |packet| (handle, packet)))
    });
    let mut iso_data_packets = stream::select_all(streams);

    loop {
        let event = select! {
            Some(command) = control_receiver.recv() => DataPathEvent::Control(command),
            Some((conn_handle, packet)) = iso_data_packets.next() => {
                DataPathEvent::IsoData {
                    conn_handle,
                    seq_nb: packet.seq_nb,
                    data: packet.data,
                }
            }
            Some(hal_event) = event_receiver.recv() => hal_event,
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
                DataPathControl::Stop => break,
                DataPathControl::ResumeRequest(responder) => {
                    handler.is_streaming = true;
                    let _ = responder.send(Ok(()));
                }
                DataPathControl::SuspendRequest => {
                    handler.is_streaming = false;
                }
            },
        }
    }

    handler.stop_streaming();
    info!("run_data_path_task: task finished, handler will be dropped now");
}
