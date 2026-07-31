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

#include "le_audio_peripheral_impl.h"

#include <aidl/android/hardware/bluetooth/audio/LeAudioConfiguration.h>
#include <bluetooth/log.h>

#include "aidl/audio_ctrl_ack.h"
#include "aidl/client_interface_aidl.h"
#include "aidl/le_audio_software_aidl.h"
#include "aidl/le_audio_utils.h"
#include "aidl/transport_instance.h"
#include "bta/le_audio/le_audio_types.h"
#include "stack/include/btm_iso_api_types.h"

using aidl::android::hardware::bluetooth::audio::AudioConfiguration;
using aidl::android::hardware::bluetooth::audio::ChannelMode;
using aidl::android::hardware::bluetooth::audio::IBluetoothAudioPort;
using aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider;
using aidl::android::hardware::bluetooth::audio::LeAudioConfiguration;
using aidl::android::hardware::bluetooth::audio::SessionType;

using bluetooth::audio::aidl::BluetoothAudioCtrlAck;
using bluetooth::audio::aidl::BluetoothAudioSinkClientInterface;
using bluetooth::audio::aidl::BluetoothAudioSourceClientInterface;
using bluetooth::audio::aidl::IBluetoothSinkTransportInstance;
using bluetooth::audio::aidl::IBluetoothSourceTransportInstance;

namespace bluetooth::audio::le_audio {

static BluetoothAudioCtrlAck BluetoothAudioStatusToHalAck(BluetoothAudioStatus status) {
  switch (status) {
    case BluetoothAudioStatus::SUCCESS:
      return BluetoothAudioCtrlAck::SUCCESS_FINISHED;
    case BluetoothAudioStatus::PENDING:
      return BluetoothAudioCtrlAck::PENDING;
    case BluetoothAudioStatus::FAILURE:
      return BluetoothAudioCtrlAck::FAILURE;
  }
}

// NOTE: PeripheralAudioOutImpl must inherit from IBluetoothSourceTransportInstance
// in le_audio_peripheral_impl.h
//
// IBluetoothSourceTransportInstance implementation
BluetoothAudioCtrlAck PeripheralAudioOutImpl::StartRequest(bool /*is_low_latency*/) {
  // This is called from the HAL, Audio framework is ready to start
  if (callbacks_.OnStartRequest) {
    return BluetoothAudioStatusToHalAck(callbacks_.OnStartRequest());
  }
  return BluetoothAudioCtrlAck::FAILURE;
}

BluetoothAudioCtrlAck PeripheralAudioOutImpl::SuspendRequest() {
  // This is called from the HAL, Audio framework is stopping
  if (callbacks_.OnSuspendRequest) {
    return BluetoothAudioStatusToHalAck(callbacks_.OnSuspendRequest());
  }
  return BluetoothAudioCtrlAck::FAILURE;
}

void PeripheralAudioOutImpl::StopRequest() {
  // This is called from the HAL, Audio framework is closing
  if (callbacks_.OnSuspendRequest) {
    callbacks_.OnSuspendRequest();
  }
}

void PeripheralAudioOutImpl::SetLatencyMode(
        ::aidl::android::hardware::bluetooth::audio::LatencyMode latency_mode) {
  log::warn("Latency mode: {}. Latency mode change not supported.",
            ::aidl::android::hardware::bluetooth::audio::toString(latency_mode));
}

bool PeripheralAudioOutImpl::GetPresentationPosition(uint64_t* remote_delay_report_ns,
                                                     uint64_t* total_bytes_written,
                                                     timespec* data_position) {
  {
    std::lock_guard<std::mutex> lock(presentation_mutex_);
    if (remote_delay_report_ns) {
      *remote_delay_report_ns = static_cast<uint64_t>(remote_delay_ms_) * 1000000;
    }
    if (total_bytes_written) {
      *total_bytes_written = total_bytes_written_;
    }
  }
  if (data_position) {
    if (clock_gettime(CLOCK_MONOTONIC, data_position) == -1) {
      log::error("clock_gettime failed: {}", strerror(errno));
      return false;
    }
  }
  return true;
}

void PeripheralAudioOutImpl::LogBytesWritten(size_t bytes_written) {
  std::lock_guard<std::mutex> lock(presentation_mutex_);
  total_bytes_written_ += bytes_written;
}

void PeripheralAudioOutImpl::ResetPresentationPosition() {
  std::lock_guard<std::mutex> lock(presentation_mutex_);
  total_bytes_written_ = 0;
  remote_delay_ms_ = 0;
}

void PeripheralAudioOutImpl::SinkMetadataChanged(const sink_metadata_v7_t& sink_metadata) {
  if (callbacks_.OnRecordingMetadataUpdate) {
    callbacks_.OnRecordingMetadataUpdate(sink_metadata);
  }
}

void PeripheralAudioOutImpl::SourceMetadataChanged(const source_metadata_v7_t& source_metadata) {
  if (callbacks_.OnPlaybackMetadataUpdate) {
    callbacks_.OnPlaybackMetadataUpdate(source_metadata);
  }
}
// END IBluetoothSourceTransportInstance implementation

namespace {
AudioConfiguration GetInitialAudioConfig() {
  AudioConfiguration audio_config;
  audio_config.set<AudioConfiguration::leAudioConfig>(LeAudioConfiguration{});
  return audio_config;
}
}  // namespace

PeripheralAudioOutImpl::PeripheralAudioOutImpl(const PeripheralStreamCallbacks& callbacks,
                                               common::MessageLoopThread* message_loop)
    : bluetooth::audio::aidl::IBluetoothSourceTransportInstance(
              SessionType::LE_AUDIO_PERIPHERAL_OFFLOAD_DECODING_DATAPATH, GetInitialAudioConfig()),
      callbacks_(callbacks),
      message_loop_(message_loop) {
  log::info("");
  client_interface_ = std::make_unique<BluetoothAudioSourceClientInterface>(this, message_loop_);
}

PeripheralAudioOutImpl::~PeripheralAudioOutImpl() {
  if (client_interface_) {
    client_interface_->EndSession();
  }
}

size_t PeripheralAudioOutImpl::Write(const uint8_t* buffer, uint32_t bytes) {
  if (!client_interface_) {
    return 0;
  }
  return client_interface_->WriteAudioData(buffer, bytes);
}

void PeripheralAudioOutImpl::Start() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StartSession();
}

void PeripheralAudioOutImpl::Stop() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StreamSuspended(BluetoothAudioCtrlAck::PENDING);
}

void PeripheralAudioOutImpl::UpdateAudioConfigToHal(
        const ::bluetooth::le_audio::stream_config& config) {
  if (!client_interface_) {
    return;
  }

  auto audio_config = aidl::le_audio::stream_config_to_hal_audio_config(config);
  log::info("audio_config={}", audio_config.toString());
  client_interface_->UpdateAudioConfig(audio_config);

  log::info("remote delay={} ms", config.peer_delay_ms);

  std::lock_guard<std::mutex> lock(presentation_mutex_);
  remote_delay_ms_ = config.peer_delay_ms;
}

void PeripheralAudioOutImpl::ConfirmStreamingRequest() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StreamStarted(BluetoothAudioCtrlAck::SUCCESS_FINISHED);
}

void PeripheralAudioOutImpl::CancelStreamingRequest() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StreamSuspended(BluetoothAudioCtrlAck::SUCCESS_FINISHED);
}

static ::bluetooth::le_audio::ascs::AseCtpResponseCode StackAseResponseCodeFromAidl(
        IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode const&
                response_code) {
  static const std::map<IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode,
                        ::bluetooth::le_audio::ascs::AseCtpResponseCode>
          response_code_map = {
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           SUCCESS,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::SUCCESS},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           UNSUPPORTED_CAPABILITIES,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::UNSUPPORTED_AUDIO_CAPABILITIES},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           INSUFFICIENT_RESOURCES,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::INSUFFICIENT_RESOURCES},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           UNSUPPORTED_CONFIGURATION_PARAM,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::
                           UNSUPPORTED_CONFIGURATION_PARAMETER_VALUE},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           REJECTED_CONFIGURATION_PARAM,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::
                           REJECTED_CONFIGURATION_PARAMETER_VALUE},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           INVALID_CONFIGURATION_PARAM_VALUE,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::
                           INVALID_CONFIGURATION_PARAMETER_VALUE},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::ResponseCode::
                           UNSPECIFIED_ERROR,
                   ::bluetooth::le_audio::ascs::AseCtpResponseCode::UNSPECIFIED_ERROR},
          };

  auto it = response_code_map.find(response_code);
  return it != response_code_map.end()
                 ? it->second
                 : ::bluetooth::le_audio::ascs::AseCtpResponseCode::UNSPECIFIED_ERROR;
}

static ::bluetooth::le_audio::ascs::AseCtpResponseReason StackAseResponseReasonFromAidl(
        const IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason& reason) {
  static const std::map<IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason,
                        ::bluetooth::le_audio::ascs::AseCtpResponseReason>
          reason_code_map = {
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::NO_REASON,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::NO_REASON},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::CODEC_ID,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::CODEC_ID},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::
                           CODEC_SPECIFIC_CONFIGURATION,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::CODEC_SPECIFIC_CONFIGURATION},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::
                           SDU_INTERVAL,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::SDU_INTERVAL},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::FRAMING,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::FRAMING},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::PHY,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::PHY},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::
                           MAX_SDU_SIZE,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::MAXIMUM_SDU_SIZE},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::RTN,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::RETRANSMISSION_NUMBER},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::
                           MAX_TRANSPORT_LATENCY,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::MAX_TRANSPORT_LATENCY},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason::
                           PRESENTATION_DELAY,
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::PRESENTATION_DELAY},
                  {IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters::Reason(0x0A),
                   ::bluetooth::le_audio::ascs::AseCtpResponseReason::INVALID_ASE_CIS_MAPPING},
          };

  auto it = reason_code_map.find(reason);
  return it != reason_code_map.end() ? it->second
                                     : ::bluetooth::le_audio::ascs::AseCtpResponseReason::NO_REASON;
}

static uint8_t getStackFramingFromAidl(
        const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::Framing&
                framing) {
  switch (framing) {
    case ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::Framing::UNFRAMED:
      return bluetooth::le_audio::types::kFramingUnframedPduSupported;
    case ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::Framing::FRAMED:
      return bluetooth::le_audio::types::kFramingUnframedPduUnsupported;
    default:
      return bluetooth::le_audio::types::kFramingUnframedPduSupported;
  }
}

static uint8_t getStackPreferredPhyFromAidl(
        std::vector<::aidl::android::hardware::bluetooth::audio::Phy> phys) {
  uint8_t preferred_phy = 0x00;
  static const std::map<::aidl::android::hardware::bluetooth::audio::Phy, uint8_t> phy_map = {
          {::aidl::android::hardware::bluetooth::audio::Phy::CODED, bluetooth::hci::kIsoCigPhyC},
          {::aidl::android::hardware::bluetooth::audio::Phy::ONE_M, bluetooth::hci::kIsoCigPhy1M},
          {::aidl::android::hardware::bluetooth::audio::Phy::TWO_M, bluetooth::hci::kIsoCigPhy2M},
          // TODO: Extend with others when spec is published
  };

  for (auto const& phy : phys) {
    if (phy_map.contains(phy)) {
      preferred_phy |= static_cast<uint8_t>(phy_map.at(phy));
    }
  }
  return preferred_phy;
}

static std::variant<std::pair<::bluetooth::le_audio::ascs::AseStateCodecConfiguration,
                              ::bluetooth::le_audio::ascs::DataPathConfiguration>,
                    std::pair<::bluetooth::le_audio::ascs::AseCtpResponseCode,
                              ::bluetooth::le_audio::ascs::AseCtpResponseReason>>
BuildAseConfig(const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                       LeAudioAseCodecConfiguredParameters& status,
               const ::bluetooth::le_audio::ascs::CodecConfigurationReq& req) {
  auto response_code = StackAseResponseCodeFromAidl(status.responseCode);
  if (response_code != ::bluetooth::le_audio::ascs::AseCtpResponseCode::SUCCESS) {
    // Report error
    auto reason = StackAseResponseReasonFromAidl(status.reason);
    return std::make_pair(response_code, reason);
  }
  ::bluetooth::le_audio::ascs::AseStateCodecConfiguration ase_config;

  ase_config.framing = getStackFramingFromAidl(status.framing);
  ase_config.preferred_phy = getStackPreferredPhyFromAidl(status.preferredPhy);
  ase_config.preferred_retrans_nb =
          (status.preferredRetransmissionNum > 0) ? status.preferredRetransmissionNum : 2;
  ase_config.max_transport_latency =
          (status.maxTransportLatencyMs > 0) ? status.maxTransportLatencyMs : 40;
  uint32_t pres_delay = (status.presentationDelayMinUs > 0) ? status.presentationDelayMinUs : 40000;
  ase_config.pres_delay_min = pres_delay;
  ase_config.pres_delay_max =
          (status.presentationDelayMaxUs > 0) ? status.presentationDelayMaxUs : pres_delay;
  ase_config.preferred_pres_delay_min = (status.preferredPresentationDelayMinUs > 0)
                                                ? status.preferredPresentationDelayMinUs
                                                : pres_delay;
  ase_config.preferred_pres_delay_max = (status.preferredPresentationDelayMaxUs > 0)
                                                ? status.preferredPresentationDelayMaxUs
                                                : pres_delay;

  // Mirror the request codec parameters into the response
  ase_config.codec_id = req.codec_id;
  ase_config.codec_spec_conf = req.codec_spec_conf;

  ::bluetooth::le_audio::ascs::DataPathConfiguration datapath;
  if (!status.dataPathConfiguration.has_value()) {
    log::error("No valid audio data path configuration received!");
  } else {
    datapath = aidl::GetStackDataPathFromAidlFormat(status.dataPathConfiguration.value());
  }

  return std::make_pair(ase_config, datapath);
}

endpoint_config_rsp PeripheralAudioOutImpl::RequestAseConfigurations(
        const std::vector<endpoint_config_req>& sink_configs,
        const std::vector<endpoint_config_req>& source_configs) const {
  endpoint_config_rsp rsp;

  if (!client_interface_) {
    return rsp;
  }

  std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>
          aidl_sink_configs;
  for (const auto& req : sink_configs) {
    aidl_sink_configs.push_back(aidl::GetAidlLeAudioAseConfigurationFromStackFormat(req));
  }

  std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>
          aidl_source_configs;
  for (const auto& req : source_configs) {
    aidl_source_configs.push_back(aidl::GetAidlLeAudioAseConfigurationFromStackFormat(req));
  }

  auto response = client_interface_->getLeAudioAseCodecConfiguredParameters(aidl_sink_configs,
                                                                            aidl_source_configs);
  if (response.has_value()) {
    // Builds the ASE config in stack format, from the AIDL result
    if (response->sinkAseCodecConfiguredParams.has_value() &&
        (response->sinkAseCodecConfiguredParams->size() == sink_configs.size())) {
      for (size_t i = 0; i < response->sinkAseCodecConfiguredParams->size(); ++i) {
        const auto ase_id = sink_configs.at(i).ase_id;
        const auto& ase_codec_config = sink_configs.at(i).codec_configuration;
        const auto& sink_ase_status = (response->sinkAseCodecConfiguredParams.value())[i];

        // Translate ASE config to stack format
        if (sink_ase_status.has_value()) {
          rsp[ase_id] = BuildAseConfig(sink_ase_status.value(), ase_codec_config);
        }
      }
    } else if (sink_configs.size()) {
      log::error("Received only {} SINK configurations in response, while {} was expected.",
                 response->sinkAseCodecConfiguredParams.has_value()
                         ? response->sinkAseCodecConfiguredParams->size()
                         : 0,
                 sink_configs.size());
    }

    if (response->sourceAseCodecConfiguredParams.has_value() &&
        (response->sourceAseCodecConfiguredParams->size() == source_configs.size())) {
      for (size_t i = 0; i < response->sourceAseCodecConfiguredParams->size(); ++i) {
        const auto ase_id = source_configs.at(i).ase_id;
        const auto& ase_codec_config = source_configs.at(i).codec_configuration;
        const auto& ase_status = (response->sourceAseCodecConfiguredParams.value())[i];

        // Translate ASE config to stack format
        if (ase_status.has_value()) {
          rsp[ase_id] = BuildAseConfig(ase_status.value(), ase_codec_config);
        }
      }
    } else if (source_configs.size()) {
      log::error("Received only {} SOURCE configurations in response, while {} was expected.",
                 response->sourceAseCodecConfiguredParams.has_value()
                         ? response->sourceAseCodecConfiguredParams->size()
                         : 0,
                 source_configs.size());
    }
  }

  return rsp;
}

// NOTE: PeripheralAudioInImpl must inherit from IBluetoothSinkTransportInstance
// in le_audio_peripheral_impl.h
//
// IBluetoothSinkTransportInstance implementation
BluetoothAudioCtrlAck PeripheralAudioInImpl::StartRequest(bool /*is_low_latency*/) {
  // This is called from the HAL, Audio framework is ready to start
  if (callbacks_.OnStartRequest) {
    return BluetoothAudioStatusToHalAck(callbacks_.OnStartRequest());
  }
  return BluetoothAudioCtrlAck::FAILURE;
}

BluetoothAudioCtrlAck PeripheralAudioInImpl::SuspendRequest() {
  // This is called from the HAL, Audio framework is stopping
  if (callbacks_.OnSuspendRequest) {
    return BluetoothAudioStatusToHalAck(callbacks_.OnSuspendRequest());
  }
  return BluetoothAudioCtrlAck::FAILURE;
}

void PeripheralAudioInImpl::StopRequest() {
  // This is called from the HAL, Audio framework is closing
  if (callbacks_.OnSuspendRequest) {
    callbacks_.OnSuspendRequest();
  }
}

void PeripheralAudioInImpl::SetLatencyMode(
        ::aidl::android::hardware::bluetooth::audio::LatencyMode latency_mode) {
  log::warn("Latency mode: {}. Latency mode change not supported.",
            ::aidl::android::hardware::bluetooth::audio::toString(latency_mode));
}

bool PeripheralAudioInImpl::GetPresentationPosition(uint64_t* remote_delay_report_ns,
                                                    uint64_t* total_bytes_read,
                                                    timespec* data_position) {
  {
    std::lock_guard<std::mutex> lock(presentation_mutex_);
    if (remote_delay_report_ns) {
      *remote_delay_report_ns = static_cast<uint64_t>(remote_delay_ms_) * 1000000;
    }
    if (total_bytes_read) {
      *total_bytes_read = total_bytes_read_;
    }
  }
  if (data_position) {
    if (clock_gettime(CLOCK_MONOTONIC, data_position) == -1) {
      log::error("clock_gettime failed: {}", strerror(errno));
      return false;
    }
  }
  return true;
}

void PeripheralAudioInImpl::LogBytesRead(size_t bytes_read) {
  std::lock_guard<std::mutex> lock(presentation_mutex_);
  total_bytes_read_ += bytes_read;
}

void PeripheralAudioInImpl::ResetPresentationPosition() {
  std::lock_guard<std::mutex> lock(presentation_mutex_);
  total_bytes_read_ = 0;
  remote_delay_ms_ = 0;
}

void PeripheralAudioInImpl::SinkMetadataChanged(const sink_metadata_v7_t& sink_metadata) {
  if (callbacks_.OnRecordingMetadataUpdate) {
    callbacks_.OnRecordingMetadataUpdate(sink_metadata);
  }
}

void PeripheralAudioInImpl::SourceMetadataChanged(const source_metadata_v7_t& source_metadata) {
  if (callbacks_.OnPlaybackMetadataUpdate) {
    callbacks_.OnPlaybackMetadataUpdate(source_metadata);
  }
}
// END IBluetoothSinkTransportInstance implementation

PeripheralAudioInImpl::PeripheralAudioInImpl(const PeripheralStreamCallbacks& callbacks,
                                             common::MessageLoopThread* message_loop)
    : bluetooth::audio::aidl::IBluetoothSinkTransportInstance(
              SessionType::LE_AUDIO_PERIPHERAL_OFFLOAD_ENCODING_DATAPATH, GetInitialAudioConfig()),
      callbacks_(callbacks),
      message_loop_(message_loop) {
  log::info("");
  client_interface_ = std::make_unique<BluetoothAudioSinkClientInterface>(this, message_loop_);
}

PeripheralAudioInImpl::~PeripheralAudioInImpl() {
  if (client_interface_) {
    client_interface_->EndSession();
  }
}

size_t PeripheralAudioInImpl::Read(uint8_t* buffer, uint32_t bytes) {
  if (!client_interface_) {
    return 0;
  }
  return client_interface_->ReadAudioData(buffer, bytes);
}

void PeripheralAudioInImpl::Start() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StartSession();
}

void PeripheralAudioInImpl::Stop() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StreamSuspended(BluetoothAudioCtrlAck::PENDING);
}

void PeripheralAudioInImpl::UpdateAudioConfigToHal(
        const ::bluetooth::le_audio::stream_config& config) {
  if (!client_interface_) {
    return;
  }

  auto audio_config = aidl::le_audio::stream_config_to_hal_audio_config(config);
  log::info("audio_config={}", audio_config.toString());
  client_interface_->UpdateAudioConfig(audio_config);

  log::info("remote delay={} ms", config.peer_delay_ms);

  std::lock_guard<std::mutex> lock(presentation_mutex_);
  remote_delay_ms_ = config.peer_delay_ms;
}

void PeripheralAudioInImpl::ConfirmStreamingRequest() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StreamStarted(BluetoothAudioCtrlAck::SUCCESS_FINISHED);
}

void PeripheralAudioInImpl::CancelStreamingRequest() {
  if (!client_interface_) {
    return;
  }
  client_interface_->StreamSuspended(BluetoothAudioCtrlAck::SUCCESS_FINISHED);
}

endpoint_config_rsp PeripheralAudioInImpl::RequestAseConfigurations(
        const std::vector<endpoint_config_req>& sink_configs,
        const std::vector<endpoint_config_req>& source_configs) const {
  endpoint_config_rsp rsp;

  if (!client_interface_) {
    return rsp;
  }

  std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>
          aidl_sink_configs;
  for (const auto& req : sink_configs) {
    aidl_sink_configs.push_back(aidl::GetAidlLeAudioAseConfigurationFromStackFormat(req));
  }

  std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>
          aidl_source_configs;
  for (const auto& req : source_configs) {
    aidl_source_configs.push_back(aidl::GetAidlLeAudioAseConfigurationFromStackFormat(req));
  }

  auto response = client_interface_->getLeAudioAseCodecConfiguredParameters(aidl_sink_configs,
                                                                            aidl_source_configs);
  if (response.has_value()) {
    // Builds the ASE config in stack format, from the AIDL result
    if (response->sinkAseCodecConfiguredParams.has_value() &&
        (response->sinkAseCodecConfiguredParams->size() == sink_configs.size())) {
      for (size_t i = 0; i < response->sinkAseCodecConfiguredParams->size(); ++i) {
        const auto ase_id = sink_configs.at(i).ase_id;
        const auto& ase_codec_config = sink_configs.at(i).codec_configuration;
        const auto& sink_ase_status = (response->sinkAseCodecConfiguredParams.value())[i];

        // Translate ASE config to stack format
        if (sink_ase_status.has_value()) {
          rsp[ase_id] = BuildAseConfig(sink_ase_status.value(), ase_codec_config);
        }
      }
    } else if (sink_configs.size()) {
      log::error("Received only {} SINK configurations in response, while {} was expected.",
                 response->sinkAseCodecConfiguredParams.has_value()
                         ? response->sinkAseCodecConfiguredParams->size()
                         : 0,
                 sink_configs.size());
    }

    if (response->sourceAseCodecConfiguredParams.has_value() &&
        (response->sourceAseCodecConfiguredParams->size() == source_configs.size())) {
      for (size_t i = 0; i < response->sourceAseCodecConfiguredParams->size(); ++i) {
        const auto ase_id = source_configs.at(i).ase_id;
        const auto& ase_codec_config = source_configs.at(i).codec_configuration;
        const auto& ase_status = (response->sourceAseCodecConfiguredParams.value())[i];

        // Translate ASE config to stack format
        if (ase_status.has_value()) {
          rsp[ase_id] = BuildAseConfig(ase_status.value(), ase_codec_config);
        }
      }
    } else if (source_configs.size()) {
      log::error("Received only {} SOURCE configurations in response, while {} was expected.",
                 response->sourceAseCodecConfiguredParams.has_value()
                         ? response->sourceAseCodecConfiguredParams->size()
                         : 0,
                 source_configs.size());
    }
  }

  return rsp;
}

PeripheralAudioProviderImpl::PeripheralAudioProviderImpl(bool is_playback) {
  session_type_ = is_playback ? SessionType::LE_AUDIO_PERIPHERAL_OFFLOAD_DECODING_DATAPATH
                              : SessionType::LE_AUDIO_PERIPHERAL_OFFLOAD_ENCODING_DATAPATH;
}

static std::vector<AudioHalCapability> GetStackProviderInfoFromAidl(
        std::optional<aidl::IBluetoothAudioProviderFactory::ProviderInfo> const& provider_info) {
  std::vector<AudioHalCapability> result;

  if (!provider_info.has_value()) {
    log::error("Provider info is missing.");
    return result;
  }

  log::debug("Provider Info: {}", provider_info->toString());

  for (auto& hal_codec_info : provider_info->codecInfos) {
    // Note: here we iterate over the PAC sets, where each set is for a specific CodecId
    if (hal_codec_info.transport.getTag() != aidl::CodecInfo::Transport::leAudioPeripheral) {
      continue;
    }

    log::debug("Codec Info: {}", hal_codec_info.toString());

    auto codec_id = bluetooth::audio::aidl::GetStackCodecIdFromAidlFormat(hal_codec_info.id);
    auto codec_info = hal_codec_info.transport.get<aidl::CodecInfo::Transport::leAudioPeripheral>();

    for (auto const& aidl_cap : codec_info.codecCapabilities) {
      // Note: Here we iterate over PAC records in a single codec PAC set
      AudioHalCapability cap = {
              .coding_format = codec_id.coding_format,
              .vendor_company_id = codec_id.vendor_company_id,
              .vendor_codec_id = codec_id.vendor_codec_id,
              .codec_spec_caps = aidl::GetLeAudioLtvMapFromAidlPeripheralCodecCapabilities(
                                         aidl_cap.codecCapabilities)
                                         .RawPacket(),
              .vendor_codec_spec_caps = {},
              .metadata = {},
      };

      // Add the optional metadata
      if (aidl_cap.metadata.has_value()) {
        cap.metadata = aidl::GetStackMetadataFromAidlFormat(aidl_cap.metadata.value()).RawPacket();
      }

      // Add the optional vendor capabilities
      if (aidl_cap.vendorCapabilities.has_value()) {
        cap.vendor_codec_spec_caps = aidl_cap.vendorCapabilities->vendorCodecSpecificCapabilities;
      }

      log::debug("Stack capability: {}", cap.toString());
      result.push_back(std::move(cap));
    }
  }

  return result;
}

std::vector<AudioHalCapability> PeripheralAudioProviderImpl::GetProviderCapabilities() {
  auto provider_info = aidl::BluetoothAudioClientInterface::GetProviderInfo(session_type_, nullptr);
  return GetStackProviderInfoFromAidl(provider_info);
}

}  // namespace bluetooth::audio::le_audio
