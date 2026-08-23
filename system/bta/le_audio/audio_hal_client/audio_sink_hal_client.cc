/******************************************************************************
 *
 * Copyright 2019 HIMSA II K/S - www.himsa.com.Represented by EHIMA -
 * www.ehima.com
 * Copyright (c) 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ******************************************************************************/

#include <bluetooth/log.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "audio_hal_client.h"
#include "audio_hal_interface/le_audio_software.h"
#include "bta/le_audio/codec_manager.h"
#include "bta_le_audio_api.h"
#include "hardware/bluetooth.h"
#include "le_audio/le_audio_types.h"
#include "stack/include/main_thread.h"

namespace bluetooth::le_audio {
namespace {
class SinkImpl : public LeAudioSinkAudioHalClient {
public:
  // Interface implementation
  bool Start(const LeAudioCodecConfiguration& codecConfiguration,
             LeAudioSinkAudioHalClient::Callbacks* audioReceiver, DsaModes dsa_modes) override;
  void Stop() override;
  size_t SendData(std::span<const uint8_t> data) override;
  void NotifyNonSuspendedReconfigInitiated() override;
  void NotifyNonSuspendedReconfigComplete() override;
  void ConfirmStreamingRequest() override;
  void CancelStreamingRequest() override;
  void SetCodecPriority(const ::bluetooth::le_audio::types::LeAudioCodecId& codecId,
                        int32_t priority) override;
  void UpdateRemoteDelay(uint16_t remote_delay_ms) override;
  void UpdateAudioConfigToHal(const ::bluetooth::le_audio::stream_config& config) override;
  std::optional<broadcaster::BroadcastConfiguration> GetBroadcastConfig(
          const std::vector<std::pair<types::LeAudioContextType, uint8_t>>& subgroup_quality,
          const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>& pacs)
          const override;
  std::optional<::bluetooth::le_audio::types::AudioSetConfiguration> GetUnicastConfig(
          const CodecManager::UnicastConfigurationRequirements& requirements) const override;
  void UpdateBroadcastAudioConfigToHal(
          const ::bluetooth::le_audio::broadcast_offload_config& config) override;
  void SuspendedForReconfiguration() override;
  void ReconfigurationComplete() override;
  void StreamSuspended() override;

  // Internal functionality
  SinkImpl(bool is_broadcast_sink = false)
      : is_broadcast_sink_(is_broadcast_sink),
        le_audio_source_hal_state_(AudioHalState::HAL_UNINITIALIZED) {}
  ~SinkImpl() override {
    if (le_audio_source_hal_state_ != AudioHalState::HAL_UNINITIALIZED) {
      Release();
    }
  }

  bool OnResumeReq(bool start_media_task);
  bool OnSuspendReq();
  bool OnMetadataUpdateReq(const sink_metadata_v7_t& sink_metadata);
  bool Acquire();
  void Release();

  bool is_broadcast_sink_;

  bluetooth::audio::le_audio::LeAudioClientInterface::Source* halSourceInterface_ = nullptr;
  LeAudioSinkAudioHalClient::Callbacks* audioSinkCallbacks_ = nullptr;

private:
  enum class AudioHalState {
    HAL_UNINITIALIZED,
    HAL_STOPPED,
    HAL_STARTED,
  };
  AudioHalState le_audio_source_hal_state_;
};

bool SinkImpl::Acquire() {
  auto source_stream_cb = bluetooth::audio::le_audio::StreamCallbacks{
          .on_resume_ = [this](bool v) { return OnResumeReq(v); },
          .on_suspend_ = [this]() { return OnSuspendReq(); },
          .on_sink_metadata_update_ =
                  [this](const sink_metadata_v7_t& v) { return OnMetadataUpdateReq(v); },
  };

  auto halInterface = audio::le_audio::LeAudioClientInterface::Get();
  if (halInterface == nullptr) {
    log::error("Can't get LE Audio HAL interface");
    return false;
  }

  halSourceInterface_ =
          halInterface->GetSource(source_stream_cb, get_main_thread(), is_broadcast_sink_);

  if (halSourceInterface_ == nullptr) {
    log::error("Can't get Audio HAL Audio source interface");
    return false;
  }

  log::debug("");
  le_audio_source_hal_state_ = AudioHalState::HAL_STOPPED;
  return true;
}

void SinkImpl::Release() {
  if (le_audio_source_hal_state_ == AudioHalState::HAL_UNINITIALIZED) {
    log::warn("Audio HAL Audio source is not running");
    return;
  }

  log::debug("");
  if (halSourceInterface_) {
    if (le_audio_source_hal_state_ == AudioHalState::HAL_STARTED) {
      halSourceInterface_->StopSession();
      le_audio_source_hal_state_ = AudioHalState::HAL_STOPPED;
    }

    halSourceInterface_->Cleanup();

    auto halInterface = audio::le_audio::LeAudioClientInterface::Get();
    if (halInterface != nullptr) {
      halInterface->ReleaseSource(halSourceInterface_);
    } else {
      log::error("Can't get LE Audio HAL interface");
    }

    le_audio_source_hal_state_ = AudioHalState::HAL_UNINITIALIZED;
    halSourceInterface_ = nullptr;
  }
}

bool SinkImpl::OnResumeReq(bool /*start_media_task*/) {
  if (audioSinkCallbacks_ == nullptr) {
    log::error("audioSinkCallbacks_ not set");
    return false;
  }

  BtStatus status =
          do_in_main_thread(base::BindOnce(&LeAudioSinkAudioHalClient::Callbacks::OnAudioResume,
                                           audioSinkCallbacks_->weak_factory_.GetWeakPtr()));
  if (status) {
    return true;
  }

  log::error("do_in_main_thread err={}", status);
  return false;
}

bool SinkImpl::OnSuspendReq() {
  if (audioSinkCallbacks_ == nullptr) {
    log::error("audioSinkCallbacks_ not set");
    return false;
  }

  BtStatus status =
          do_in_main_thread(base::BindOnce(&LeAudioSinkAudioHalClient::Callbacks::OnAudioSuspend,
                                           audioSinkCallbacks_->weak_factory_.GetWeakPtr()));
  if (status) {
    return true;
  }

  log::error("do_in_main_thread err={}", status);
  return false;
}

bool SinkImpl::OnMetadataUpdateReq(const sink_metadata_v7_t& sink_metadata) {
  if (audioSinkCallbacks_ == nullptr) {
    log::error("audioSinkCallbacks_ not set");
    return false;
  }

  std::vector<struct record_track_metadata_v7> metadata(
          sink_metadata.tracks, sink_metadata.tracks + sink_metadata.track_count);

  BtStatus status = do_in_main_thread(
          base::BindOnce(&LeAudioSinkAudioHalClient::Callbacks::OnAudioMetadataUpdate,
                         audioSinkCallbacks_->weak_factory_.GetWeakPtr(), std::move(metadata)));
  if (status) {
    return true;
  }

  log::error("do_in_main_thread err={}", status);
  return false;
}

bool SinkImpl::Start(const LeAudioCodecConfiguration& codec_configuration,
                     LeAudioSinkAudioHalClient::Callbacks* audioReceiver, DsaModes dsa_modes) {
  if (!halSourceInterface_) {
    log::error("Audio HAL Audio source interface not acquired");
    return false;
  }

  if (le_audio_source_hal_state_ == AudioHalState::HAL_STARTED) {
    log::error("Audio HAL Audio source is already in use");
    return false;
  }

  log::debug("bit rate: {}, num channels: {}, sample rate: {}, data interval: {}",
             codec_configuration.bits_per_sample, codec_configuration.num_channels,
             codec_configuration.sample_rate, codec_configuration.data_interval_us);

  audio::le_audio::LeAudioClientInterface::PcmParameters pcmParameters = {
          .data_interval_us = codec_configuration.data_interval_us,
          .sample_rate = codec_configuration.sample_rate,
          .bits_per_sample = codec_configuration.bits_per_sample,
          .channels_count = codec_configuration.num_channels};

  halSourceInterface_->SetPcmParameters(pcmParameters);
  audio::le_audio::LeAudioClientInterface::Get()->SetAllowedDsaModes(dsa_modes);
  halSourceInterface_->StartSession();

  audioSinkCallbacks_ = audioReceiver;
  le_audio_source_hal_state_ = AudioHalState::HAL_STARTED;
  return true;
}

void SinkImpl::Stop() {
  if (!halSourceInterface_) {
    log::error("Audio HAL Audio source interface already stopped");
    return;
  }

  if (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");

  halSourceInterface_->StopSession();
  le_audio_source_hal_state_ = AudioHalState::HAL_STOPPED;
  audioSinkCallbacks_ = nullptr;
}

size_t SinkImpl::SendData(std::span<const uint8_t> data) {
  size_t bytes_written;
  if (!halSourceInterface_) {
    log::error("Audio HAL Audio source interface not initialized");
    return 0;
  }

  if (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED) {
    log::error("Audio HAL Audio source was not started!");
    return 0;
  }

  /* TODO: What to do if not all data is written ? */
  bytes_written = halSourceInterface_->Write(data.data(), data.size());
  if (bytes_written != data.size()) {
    log::error("Not all data is written to source HAL. Bytes written: {}, total: {}", bytes_written,
               data.size());
  }

  return bytes_written;
}

void SinkImpl::NotifyNonSuspendedReconfigInitiated() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }
  halSourceInterface_->NotifyNonSuspendedReconfigInitiated();
}

void SinkImpl::NotifyNonSuspendedReconfigComplete() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }
  halSourceInterface_->NotifyNonSuspendedReconfigComplete();
}

void SinkImpl::ConfirmStreamingRequest() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }
  log::debug("");
  halSourceInterface_->ConfirmStreamingRequest();
}

void SinkImpl::SuspendedForReconfiguration() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->SuspendedForReconfiguration();
}

void SinkImpl::ReconfigurationComplete() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->ReconfigurationComplete();
}

void SinkImpl::StreamSuspended() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->StreamSuspended();
}

void SinkImpl::CancelStreamingRequest() {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->CancelStreamingRequest();
}

void SinkImpl::SetCodecPriority(const ::bluetooth::le_audio::types::LeAudioCodecId& codecId,
                                int32_t priority) {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->SetCodecPriority(codecId, priority);
}

void SinkImpl::UpdateRemoteDelay(uint16_t remote_delay_ms) {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->SetRemoteDelay(remote_delay_ms);
}

void SinkImpl::UpdateAudioConfigToHal(const ::bluetooth::le_audio::stream_config& config) {
  if ((halSourceInterface_ == nullptr) ||
      (le_audio_source_hal_state_ != AudioHalState::HAL_STARTED)) {
    log::error("Audio HAL Audio source was not started!");
    return;
  }

  log::debug("");
  halSourceInterface_->UpdateAudioConfigToHal(config);
}

std::optional<broadcaster::BroadcastConfiguration> SinkImpl::GetBroadcastConfig(
        const std::vector<std::pair<types::LeAudioContextType, uint8_t>>& subgroup_quality,
        const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>& pacs) const {
  if (halSourceInterface_ == nullptr) {
    log::error("Audio HAL Audio source interface not acquired");
    return std::nullopt;
  }

  log::debug("");
  return halSourceInterface_->GetBroadcastConfig(subgroup_quality, pacs);
}

std::optional<::bluetooth::le_audio::types::AudioSetConfiguration> SinkImpl::GetUnicastConfig(
        const CodecManager::UnicastConfigurationRequirements& /* requirements */) const {
  log::error("GetUnicastConfig() is not supported for sink direction.");
  return std::nullopt;
}

void SinkImpl::UpdateBroadcastAudioConfigToHal(
        const ::bluetooth::le_audio::broadcast_offload_config& config) {
  if (halSourceInterface_ == nullptr) {
    log::error("Audio HAL Audio source interface not acquired");
    return;
  }

  log::debug("");
  halSourceInterface_->UpdateBroadcastAudioConfigToHal(config);
}
}  // namespace

std::unique_ptr<LeAudioSinkAudioHalClient> LeAudioSinkAudioHalClient::AcquireUnicast() {
  std::unique_ptr<SinkImpl> impl(new SinkImpl(false));
  if (!impl->Acquire()) {
    log::error("Could not acquire Unicast Sink on LE Audio HAL enpoint");
    impl.reset();
    return nullptr;
  }

  log::debug("");
  return std::move(impl);
}

std::unique_ptr<LeAudioSinkAudioHalClient> LeAudioSinkAudioHalClient::AcquireBroadcast() {
  std::unique_ptr<SinkImpl> impl(new SinkImpl(true));
  if (!impl->Acquire()) {
    log::error("Could not acquire Broadcast Sink on LE Audio HAL endpoint");
    impl.reset();
    return nullptr;
  }

  log::debug("");
  return std::move(impl);
}

void LeAudioSinkAudioHalClient::DebugDump(int /*fd*/) {
  /* TODO: Add some statistic for LeAudioSink Audio HAL interface */
}
}  // namespace bluetooth::le_audio
