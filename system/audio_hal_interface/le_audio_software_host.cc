/*
 * Copyright 2024 The Android Open Source Project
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

#include <optional>
#include <vector>

#include "audio_hal_interface/le_audio_software.h"

namespace bluetooth {
namespace audio {
namespace le_audio {

bool HostStartRequest() { return false; }
void HostStopRequest() {}
btle_stream_started_status GetHostStreamStarted() { return btle_stream_started_status::IDLE; }
btle_pcm_parameters GetHostPcmConfig() { return {0, 0, 0, 0}; }
void SourceMetadataChanged(const source_metadata_v7_t& /*metadata*/) {}
bool PeerStartRequest() { return false; }
void PeerStopRequest() {}
btle_stream_started_status GetPeerStreamStarted() { return btle_stream_started_status::IDLE; }
btle_pcm_parameters GetPeerPcmConfig() { return {0, 0, 0, 0}; }
void SinkMetadataChanged(const sink_metadata_v7_t& /*metadata*/) {}

OffloadCapabilities get_offload_capabilities() {
  return {std::vector<bluetooth::le_audio::types::AudioSetConfiguration>(0),
          std::vector<bluetooth::le_audio::types::AudioSetConfiguration>(0)};
}

void LeAudioClientInterface::Sink::Cleanup() {}
void LeAudioClientInterface::Sink::SetPcmParameters(const PcmParameters& /*params*/) {}
void LeAudioClientInterface::Sink::SetRemoteDelay(uint16_t /*delay_report_ms*/) {}
void LeAudioClientInterface::Sink::StartSession() {}
void LeAudioClientInterface::Sink::StopSession() {}
void LeAudioClientInterface::Sink::NotifyNonSuspendedReconfigInitiated() {}
void LeAudioClientInterface::Sink::NotifyNonSuspendedReconfigComplete() {}
void LeAudioClientInterface::Sink::ConfirmStreamingRequest() {}
void LeAudioClientInterface::Sink::CancelStreamingRequest() {}
void LeAudioClientInterface::Sink::UpdateAudioConfigToHal(
        const ::bluetooth::le_audio::stream_config& /*offload_config*/) {}
void LeAudioClientInterface::Sink::SetCodecPriority(
        const ::bluetooth::le_audio::types::LeAudioCodecId& /*codecId*/, int32_t /*priority*/) {}
void LeAudioClientInterface::Sink::UpdateBroadcastAudioConfigToHal(
        ::bluetooth::le_audio::broadcast_offload_config const& /*config*/) {}
void LeAudioClientInterface::Sink::SuspendedForReconfiguration() {}
void LeAudioClientInterface::Sink::ReconfigurationComplete() {}
void LeAudioClientInterface::Sink::StreamSuspended() {}
size_t LeAudioClientInterface::Sink::Read(uint8_t* /*p_buf*/, uint32_t /*len*/) { return 0; }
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

void LeAudioClientInterface::Source::Cleanup() {}
void LeAudioClientInterface::Source::SetPcmParameters(const PcmParameters& /*params*/) {}
void LeAudioClientInterface::Source::SetRemoteDelay(uint16_t /*delay_report_ms*/) {}
void LeAudioClientInterface::Source::StartSession() {}
void LeAudioClientInterface::Source::StopSession() {}
void LeAudioClientInterface::Source::NotifyNonSuspendedReconfigInitiated() {}
void LeAudioClientInterface::Source::NotifyNonSuspendedReconfigComplete() {}
void LeAudioClientInterface::Source::ConfirmStreamingRequest() {}
void LeAudioClientInterface::Source::CancelStreamingRequest() {}
void LeAudioClientInterface::Source::UpdateAudioConfigToHal(
        const ::bluetooth::le_audio::stream_config& /*offload_config*/) {}
void LeAudioClientInterface::Source::SetCodecPriority(
        const ::bluetooth::le_audio::types::LeAudioCodecId& /*codecId*/, int32_t /*priority*/) {}
void LeAudioClientInterface::Source::UpdateBroadcastAudioConfigToHal(
        ::bluetooth::le_audio::broadcast_offload_config const& /*config*/) {}
void LeAudioClientInterface::Source::SuspendedForReconfiguration() {}
void LeAudioClientInterface::Source::ReconfigurationComplete() {}
void LeAudioClientInterface::Source::StreamSuspended() {}
std::optional<::bluetooth::le_audio::broadcaster::BroadcastConfiguration>
LeAudioClientInterface::Source::GetBroadcastConfig(
        const std::vector<std::pair<::bluetooth::le_audio::types::LeAudioContextType,
                                    uint8_t>>& /*subgroup_quality*/,
        const std::optional<std::vector<::bluetooth::le_audio::types::acs_ac_record>>& /*pacs*/)
        const {
  return std::nullopt;
}
size_t LeAudioClientInterface::Source::Write(const uint8_t* /*p_buf*/, uint32_t /*len*/) {
  return 0;
}

LeAudioClientInterface::Sink* LeAudioClientInterface::GetSink(
        const StreamCallbacks& /*stream_cb*/,
        bluetooth::common::MessageLoopThread* /*message_loop*/, bool is_broadcasting_session_type) {
  return is_broadcasting_session_type ? broadcast_sink_ : unicast_sink_;
}
bool LeAudioClientInterface::IsUnicastSinkAcquired() { return unicast_sink_ != nullptr; }
bool LeAudioClientInterface::IsBroadcastSinkAcquired() { return broadcast_sink_ != nullptr; }
bool LeAudioClientInterface::ReleaseSink(LeAudioClientInterface::Sink* sink) {
  return sink == unicast_sink_ || sink == broadcast_sink_;
}
LeAudioClientInterface::Source* LeAudioClientInterface::GetSource(
        const StreamCallbacks& /*stream_cb*/,
        bluetooth::common::MessageLoopThread* /*message_loop*/, bool is_broadcasting_session_type) {
  return is_broadcasting_session_type ? broadcast_source_ : unicast_source_;
}
bool LeAudioClientInterface::IsUnicastSourceAcquired() { return unicast_source_ != nullptr; }
bool LeAudioClientInterface::IsBroadcastSourceAcquired() { return broadcast_source_ != nullptr; }
bool LeAudioClientInterface::ReleaseSource(LeAudioClientInterface::Source* source) {
  return source == unicast_source_ || source == broadcast_source_;
}
LeAudioClientInterface* LeAudioClientInterface::Get() {
  if (LeAudioClientInterface::interface == nullptr) {
    LeAudioClientInterface::interface = new LeAudioClientInterface();
  }

  return LeAudioClientInterface::interface;
}
void LeAudioClientInterface::SetAllowedDsaModes(const DsaModes& /*dsa_modes*/) {}
std::optional<bluetooth::le_audio::ProviderInfo> LeAudioClientInterface::GetCodecConfigProviderInfo(
        void) const {
  return std::nullopt;
}

LeAudioClientInterface* LeAudioClientInterface::interface = nullptr;

}  // namespace le_audio
}  // namespace audio
}  // namespace bluetooth
