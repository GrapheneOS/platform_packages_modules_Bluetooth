/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com. Represented by EHIMA -
 * www.ehima.com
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

#include "audio_hal_interface/le_audio_software_host.h"

#include <bluetooth/log.h>
#include <errno.h>
#include <grp.h>
#include <sys/stat.h>

#include "audio_hal_interface/le_audio_software.h"
#include "audio_hal_interface/le_audio_software_host_transport.h"
#include "bta/include/bta_le_audio_api.h"
#include "bta/le_audio/codec_manager.h"
#include "udrv/include/uipc.h"

#define LEA_DATA_READ_POLL_MS 10
#define LEA_HOST_DATA_PATH "/var/run/bluetooth/audio/.lea_data"
// TODO(b/198260375): Make LEA data owner group configurable.
#define LEA_HOST_DATA_GROUP "bluetooth-audio"

using namespace bluetooth;

namespace {

std::unique_ptr<tUIPC_STATE> lea_uipc = nullptr;

void lea_data_cb(tUIPC_CH_ID, tUIPC_EVENT event) {
  switch (event) {
    case UIPC_OPEN_EVT:
      log::info("UIPC_OPEN_EVT");
      /*
       * Read directly from media task from here on (keep callback for
       * connection events.
       */
      UIPC_Ioctl(*lea_uipc, UIPC_CH_ID_AV_AUDIO, UIPC_REG_REMOVE_ACTIVE_READSET, NULL);
      UIPC_Ioctl(*lea_uipc, UIPC_CH_ID_AV_AUDIO, UIPC_SET_READ_POLL_TMO,
                 reinterpret_cast<void*>(LEA_DATA_READ_POLL_MS));
      break;
    case UIPC_CLOSE_EVT:
      log::info("UIPC_CLOSE_EVT");
      break;
    default:
      break;
  }
}

static void lea_data_path_open() {
  UIPC_Open(*lea_uipc, UIPC_CH_ID_AV_AUDIO, lea_data_cb, LEA_HOST_DATA_PATH);
  struct group* grp = getgrnam(LEA_HOST_DATA_GROUP);
  chmod(LEA_HOST_DATA_PATH, 0770);
  if (grp) {
    int res = chown(LEA_HOST_DATA_PATH, -1, grp->gr_gid);
    if (res == -1) {
      log::error("failed: {}", strerror(errno));
    }
  }
}

}  // namespace

namespace bluetooth {
namespace audio {

namespace le_audio {

// Invoked by audio server when it has audio data to stream.
bool HostStartRequest() {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return false;
  }

  host::le_audio::LeAudioSinkTransport::stream_started = btle_stream_started_status::IDLE;
  host::le_audio::LeAudioSinkTransport::instance->ResetPresentationPosition();
  return host::le_audio::LeAudioSinkTransport::instance->StartRequest();
}

void HostStopRequest() {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return;
  }

  host::le_audio::LeAudioSinkTransport::instance->StopRequest();
}

btle_pcm_parameters GetHostPcmConfig() {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return {};
  }

  auto pcm_params =
          host::le_audio::LeAudioSinkTransport::instance->LeAudioGetSelectedHalPcmConfig();

  btle_pcm_parameters pcm_config = {
          .data_interval_us = pcm_params.data_interval_us,
          .sample_rate = pcm_params.sample_rate,
          .bits_per_sample = pcm_params.bits_per_sample,
          .channels_count = pcm_params.channels_count,
  };

  return pcm_config;
}

// Invoked by audio server to request audio data streamed from the peer.
bool PeerStartRequest() {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return false;
  }

  host::le_audio::LeAudioSourceTransport::stream_started = btle_stream_started_status::IDLE;
  host::le_audio::LeAudioSourceTransport::instance->ResetPresentationPosition();
  return host::le_audio::LeAudioSourceTransport::instance->StartRequest();
}

void PeerStopRequest() {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return;
  }

  host::le_audio::LeAudioSourceTransport::instance->StopRequest();
}

btle_pcm_parameters GetPeerPcmConfig() {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return {};
  }

  auto pcm_params =
          host::le_audio::LeAudioSourceTransport::instance->LeAudioGetSelectedHalPcmConfig();

  btle_pcm_parameters pcm_config = {
          .data_interval_us = pcm_params.data_interval_us,
          .sample_rate = pcm_params.sample_rate,
          .bits_per_sample = pcm_params.bits_per_sample,
          .channels_count = pcm_params.channels_count,
  };

  return pcm_config;
}

btle_stream_started_status GetHostStreamStarted() {
  return host::le_audio::LeAudioSinkTransport::stream_started;
}

btle_stream_started_status GetPeerStreamStarted() {
  return host::le_audio::LeAudioSourceTransport::stream_started;
}

void SourceMetadataChanged(const source_metadata_v7_t& metadata) {
  if (host::le_audio::LeAudioSourceTransport::instance) {
    host::le_audio::LeAudioSourceTransport::instance->SourceMetadataChanged(metadata);
  }

  if (host::le_audio::LeAudioSinkTransport::instance) {
    host::le_audio::LeAudioSinkTransport::instance->SourceMetadataChanged(metadata);
  }
}

void SinkMetadataChanged(const sink_metadata_v7_t& metadata) {
  if (host::le_audio::LeAudioSourceTransport::instance) {
    host::le_audio::LeAudioSourceTransport::instance->SinkMetadataChanged(metadata);
  }

  if (host::le_audio::LeAudioSinkTransport::instance) {
    host::le_audio::LeAudioSinkTransport::instance->SinkMetadataChanged(metadata);
  }
}

OffloadCapabilities get_offload_capabilities() {
  return {std::vector<bluetooth::le_audio::types::AudioSetConfiguration>(0),
          std::vector<bluetooth::le_audio::types::AudioSetConfiguration>(0)};
}

void LeAudioClientInterface::Sink::Cleanup() {
  log::info("");

  StopSession();

  delete host::le_audio::LeAudioSinkTransport::instance;
  host::le_audio::LeAudioSinkTransport::instance = nullptr;
}

void LeAudioClientInterface::Sink::SetPcmParameters(const PcmParameters& params) {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("sample_rate={}, bits_per_sample={}, channels_count={}, data_interval_us={}",
            params.sample_rate, params.bits_per_sample, params.channels_count,
            params.data_interval_us);

  host::le_audio::LeAudioSinkTransport::instance->LeAudioSetSelectedHalPcmConfig(
          params.sample_rate, params.bits_per_sample, params.channels_count,
          params.data_interval_us);
}

void LeAudioClientInterface::Sink::SetRemoteDelay(uint16_t delay_report_ms) {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("delay_report_ms={} msec", delay_report_ms);

  host::le_audio::LeAudioSinkTransport::instance->SetRemoteDelay(delay_report_ms);
}

void LeAudioClientInterface::Sink::StartSession() { log::info(""); }

void LeAudioClientInterface::Sink::StopSession() {
  log::info("");

  if (host::le_audio::LeAudioSinkTransport::instance) {
    host::le_audio::LeAudioSinkTransport::instance->ClearBluetoothRequestState(
            BluetoothRequest::RESUME);
  }

  host::le_audio::LeAudioSinkTransport::stream_started = btle_stream_started_status::IDLE;
}

void LeAudioClientInterface::Sink::NotifyNonSuspendedReconfigInitiated() {}
void LeAudioClientInterface::Sink::NotifyNonSuspendedReconfigComplete() {}

void LeAudioClientInterface::Sink::ConfirmStreamingRequest() {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("");

  auto instance = host::le_audio::LeAudioSinkTransport::instance;
  auto start_request_state = instance->GetBluetoothRequestState(BluetoothRequest::RESUME);

  switch (start_request_state) {
    case BluetoothRequestState::IDLE:
      log::warn(", no pending start stream request");
      return;
    case BluetoothRequestState::PENDING_BEFORE_REQUEST:
      log::info("Response before sending PENDING to audio HAL");
      instance->SetBluetoothRequestState(BluetoothRequest::RESUME,
                                         BluetoothRequestState::CONFIRMED);
      lea_data_path_open();
      return;
    case BluetoothRequestState::PENDING_AFTER_REQUEST:
      log::info("Response after sending PENDING to audio HAL");
      instance->ClearBluetoothRequestState(BluetoothRequest::RESUME);
      lea_data_path_open();
      host::le_audio::LeAudioSinkTransport::stream_started = btle_stream_started_status::STARTED;
      return;
    case BluetoothRequestState::CONFIRMED:
    case BluetoothRequestState::CANCELED:
      log::error("Invalid state, start stream already confirmed");
      return;
  }
}

void LeAudioClientInterface::Sink::CancelStreamingRequest() {
  if (!host::le_audio::LeAudioSinkTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("");

  auto instance = host::le_audio::LeAudioSinkTransport::instance;
  auto start_request_state = instance->GetBluetoothRequestState(BluetoothRequest::RESUME);

  switch (start_request_state) {
    case BluetoothRequestState::IDLE:
      log::warn(", no pending start stream request");
      return;
    case BluetoothRequestState::PENDING_BEFORE_REQUEST:
      log::info("Response before sending PENDING to audio HAL");
      instance->SetBluetoothRequestState(BluetoothRequest::RESUME, BluetoothRequestState::CANCELED);
      return;
    case BluetoothRequestState::PENDING_AFTER_REQUEST:
      log::info("Response after sending PENDING to audio HAL");
      instance->ClearBluetoothRequestState(BluetoothRequest::RESUME);
      host::le_audio::LeAudioSinkTransport::stream_started = btle_stream_started_status::CANCELED;
      return;
    case BluetoothRequestState::CONFIRMED:
    case BluetoothRequestState::CANCELED:
      log::error("Invalid state, start stream already confirmed");
      break;
  }
}

void LeAudioClientInterface::Sink::UpdateAudioConfigToHal(
        const ::le_audio::stream_config& /*offload_config*/) {}

void LeAudioClientInterface::Sink::SetCodecPriority(
        const ::bluetooth::le_audio::types::LeAudioCodecId& /*codecId*/, int32_t /*priority*/) {
  log::info("");
}

void LeAudioClientInterface::Sink::UpdateBroadcastAudioConfigToHal(
        ::le_audio::broadcast_offload_config const& /*config*/) {}

void LeAudioClientInterface::Sink::SuspendedForReconfiguration() {
  log::info("");
  // TODO
}

void LeAudioClientInterface::Sink::ReconfigurationComplete() { log::info(""); }

void LeAudioClientInterface::Sink::StreamSuspended() { log::info(""); }

size_t LeAudioClientInterface::Sink::Read(uint8_t* p_buf, uint32_t len) {
  uint32_t bytes_read = 0;
  bytes_read = UIPC_Read(*lea_uipc, UIPC_CH_ID_AV_AUDIO, p_buf, len);

  // TODO(b/317682986): grab meaningful statistics for logs and metrics
  log::verbose("Read {} bytes", bytes_read);

  return bytes_read;
}

std::optional<::bluetooth::le_audio::types::AudioSetConfiguration>
LeAudioClientInterface::Sink::GetUnicastConfig(
        const ::bluetooth::le_audio::CodecManager::
                UnicastConfigurationRequirements& /*requirements*/) const {
  return std::nullopt;
}

std::optional<::bluetooth::le_audio::broadcaster::BroadcastConfiguration>
LeAudioClientInterface::Sink::GetBroadcastConfig(
        const std::vector<std::pair<::bluetooth::le_audio::types::LeAudioContextType,
                                    uint8_t>>& /*subgroup_quality*/,
        const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>& /*pacs*/)
        const {
  return std::nullopt;
}

void LeAudioClientInterface::Source::Cleanup() {
  log::info("");

  StopSession();

  delete host::le_audio::LeAudioSourceTransport::instance;
  host::le_audio::LeAudioSourceTransport::instance = nullptr;
}

void LeAudioClientInterface::Source::SetPcmParameters(const PcmParameters& params) {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("sample_rate={}, bits_per_sample={}, channels_count={}, data_interval_us={}",
            params.sample_rate, params.bits_per_sample, params.channels_count,
            params.data_interval_us);

  host::le_audio::LeAudioSourceTransport::instance->LeAudioSetSelectedHalPcmConfig(
          params.sample_rate, params.bits_per_sample, params.channels_count,
          params.data_interval_us);
}

void LeAudioClientInterface::Source::SetRemoteDelay(uint16_t delay_report_ms) {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("delay_report_ms={} msec", delay_report_ms);

  host::le_audio::LeAudioSourceTransport::instance->SetRemoteDelay(delay_report_ms);
}

void LeAudioClientInterface::Source::StartSession() { log::info(""); }

void LeAudioClientInterface::Source::StopSession() {
  log::info("");

  if (host::le_audio::LeAudioSourceTransport::instance) {
    host::le_audio::LeAudioSourceTransport::instance->ClearBluetoothRequestState(
            BluetoothRequest::RESUME);
  }

  host::le_audio::LeAudioSourceTransport::stream_started = btle_stream_started_status::IDLE;
}

void LeAudioClientInterface::Source::NotifyNonSuspendedReconfigInitiated() {}
void LeAudioClientInterface::Source::NotifyNonSuspendedReconfigComplete() {}

void LeAudioClientInterface::Source::ConfirmStreamingRequest() {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("");

  auto instance = host::le_audio::LeAudioSourceTransport::instance;
  auto start_request_state = instance->GetBluetoothRequestState(BluetoothRequest::RESUME);

  switch (start_request_state) {
    case BluetoothRequestState::IDLE:
      log::warn(", no pending start stream request");
      return;
    case BluetoothRequestState::PENDING_BEFORE_REQUEST:
      log::info("Response before sending PENDING to audio HAL");
      instance->SetBluetoothRequestState(BluetoothRequest::RESUME,
                                         BluetoothRequestState::CONFIRMED);
      lea_data_path_open();
      return;
    case BluetoothRequestState::PENDING_AFTER_REQUEST:
      log::info("Response after sending PENDING to audio HAL");
      instance->ClearBluetoothRequestState(BluetoothRequest::RESUME);
      lea_data_path_open();
      host::le_audio::LeAudioSourceTransport::stream_started = btle_stream_started_status::STARTED;
      return;
    case BluetoothRequestState::CONFIRMED:
    case BluetoothRequestState::CANCELED:
      log::error("Invalid state, start stream already confirmed");
      return;
  }
}

void LeAudioClientInterface::Source::CancelStreamingRequest() {
  if (!host::le_audio::LeAudioSourceTransport::instance) {
    log::warn("instance is null");
    return;
  }

  log::info("");

  auto instance = host::le_audio::LeAudioSourceTransport::instance;
  auto start_request_state = instance->GetBluetoothRequestState(BluetoothRequest::RESUME);

  switch (start_request_state) {
    case BluetoothRequestState::IDLE:
      log::warn(", no pending start stream request");
      return;
    case BluetoothRequestState::PENDING_BEFORE_REQUEST:
      log::info("Response before sending PENDING to audio HAL");
      instance->SetBluetoothRequestState(BluetoothRequest::RESUME, BluetoothRequestState::CANCELED);
      return;
    case BluetoothRequestState::PENDING_AFTER_REQUEST:
      log::info("Response after sending PENDING to audio HAL");
      instance->ClearBluetoothRequestState(BluetoothRequest::RESUME);
      host::le_audio::LeAudioSourceTransport::stream_started = btle_stream_started_status::CANCELED;
      return;
    case BluetoothRequestState::CANCELED:
    case BluetoothRequestState::CONFIRMED:
      log::error("Invalid state, start stream already confirmed");
      break;
  }
}

void LeAudioClientInterface::Source::UpdateAudioConfigToHal(
        const ::le_audio::stream_config& /*offload_config*/) {}

void LeAudioClientInterface::Source::SetCodecPriority(
        const ::bluetooth::le_audio::types::LeAudioCodecId& /*codecId*/, int32_t /*priority*/) {
  log::info("");
}

void LeAudioClientInterface::Source::UpdateBroadcastAudioConfigToHal(
        ::le_audio::broadcast_offload_config const& /*config*/) {}

void LeAudioClientInterface::Source::SuspendedForReconfiguration() {
  log::info("");
  // TODO
}

void LeAudioClientInterface::Source::ReconfigurationComplete() { log::info(""); }
void LeAudioClientInterface::Source::StreamSuspended() { log::info(""); }

std::optional<::bluetooth::le_audio::broadcaster::BroadcastConfiguration>
LeAudioClientInterface::Source::GetBroadcastConfig(
        const std::vector<std::pair<::bluetooth::le_audio::types::LeAudioContextType,
                                    uint8_t>>& /*subgroup_quality*/,
        const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>& /*pacs*/)
        const {
  return std::nullopt;
}

size_t LeAudioClientInterface::Source::Write(const uint8_t* p_buf, uint32_t len) {
  bool ok = UIPC_Send(*lea_uipc, UIPC_CH_ID_AV_AUDIO, 0, p_buf, len);
  return ok ? len : 0;
}

LeAudioClientInterface::Sink* LeAudioClientInterface::GetSink(
        const StreamCallbacks& stream_cb, bluetooth::common::MessageLoopThread* /*message_loop*/,
        bool is_broadcasting_session_type) {
  if (is_broadcasting_session_type && !LeAudioHalVerifier::SupportsLeAudioBroadcast()) {
    log::warn("No support for broadcasting Le Audio");
    return nullptr;
  }

  Sink* sink = is_broadcasting_session_type ? broadcast_sink_ : unicast_sink_;
  if (sink == nullptr) {
    sink = new Sink(is_broadcasting_session_type);
    (is_broadcasting_session_type ? broadcast_sink_ : unicast_sink_) = sink;
  } else {
    log::warn("Sink is already acquired");
    return nullptr;
  }

  host::le_audio::LeAudioSinkTransport::instance =
          new host::le_audio::LeAudioSinkTransport(std::move(stream_cb));

  return sink;
}

bool LeAudioClientInterface::IsUnicastSinkAcquired() { return unicast_sink_ != nullptr; }

bool LeAudioClientInterface::IsBroadcastSinkAcquired() { return broadcast_sink_ != nullptr; }

bool LeAudioClientInterface::ReleaseSink(LeAudioClientInterface::Sink* sink) {
  if (sink != unicast_sink_ && sink != broadcast_sink_) {
    log::warn("Can't release not acquired sink");
    return false;
  }

  sink->Cleanup();

  if (sink == unicast_sink_) {
    delete (unicast_sink_);
    unicast_sink_ = nullptr;
  } else if (sink == broadcast_sink_) {
    delete (broadcast_sink_);
    broadcast_sink_ = nullptr;
  }

  return true;
}

LeAudioClientInterface::Source* LeAudioClientInterface::GetSource(
        const StreamCallbacks& stream_cb, bluetooth::common::MessageLoopThread* /*message_loop*/,
        bool is_broadcasting_session_type) {
  if (is_broadcasting_session_type && !LeAudioHalVerifier::SupportsLeAudioBroadcast()) {
    log::warn("No support for broadcasting Le Audio");
    return nullptr;
  }

  Source* source = is_broadcasting_session_type ? broadcast_source_ : unicast_source_;
  if (source == nullptr) {
    source = new Source(is_broadcasting_session_type);
    (is_broadcasting_session_type ? broadcast_source_ : unicast_source_) = source;
  } else {
    log::warn("Source is already acquired");
    return nullptr;
  }

  host::le_audio::LeAudioSourceTransport::instance =
          new host::le_audio::LeAudioSourceTransport(std::move(stream_cb));

  return source;
}

bool LeAudioClientInterface::IsUnicastSourceAcquired() { return unicast_source_ != nullptr; }

bool LeAudioClientInterface::IsBroadcastSourceAcquired() { return broadcast_source_ != nullptr; }

bool LeAudioClientInterface::ReleaseSource(LeAudioClientInterface::Source* source) {
  if (source != unicast_source_ && source != broadcast_source_) {
    log::warn("Can't release not acquired source");
    return false;
  }

  source->Cleanup();

  if (source == unicast_source_) {
    delete (unicast_source_);
    unicast_source_ = nullptr;
  } else if (source == broadcast_source_) {
    delete (broadcast_source_);
    broadcast_source_ = nullptr;
  }

  return true;
}

LeAudioClientInterface* LeAudioClientInterface::interface = nullptr;

LeAudioClientInterface* LeAudioClientInterface::Get() {
  // TODO: check flag

  if (LeAudioClientInterface::interface == nullptr) {
    lea_uipc = UIPC_Init();

    LeAudioClientInterface::interface = new LeAudioClientInterface();
  }

  return LeAudioClientInterface::interface;
}

void LeAudioClientInterface::SetAllowedDsaModes(const DsaModes& /*dsa_modes*/) { return; }

std::optional<bluetooth::le_audio::ProviderInfo> LeAudioClientInterface::GetCodecConfigProviderInfo(
        void) const {
  return std::nullopt;
}

}  // namespace le_audio
}  // namespace audio
}  // namespace bluetooth
