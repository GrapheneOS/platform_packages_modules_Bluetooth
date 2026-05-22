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

#pragma once

#include <aidl/android/hardware/bluetooth/audio/IBluetoothAudioProvider.h>

#include <mutex>

#include "aidl/android/hardware/bluetooth/audio/SessionType.h"
#include "aidl/client_interface_aidl.h"
#include "common/message_loop_thread.h"
#include "le_audio_peripheral.h"

namespace bluetooth::audio::le_audio {

/**
 * Peripheral audio playback session (e.g. BT speaker).
 */
class PeripheralAudioOutImpl : public IPeripheralAudioOut,
                               public bluetooth::audio::aidl::IBluetoothSourceTransportInstance {
public:
  PeripheralAudioOutImpl(const PeripheralStreamCallbacks& callbacks,
                         common::MessageLoopThread* message_loop);
  ~PeripheralAudioOutImpl() override;

  // IPeripheralAudioOut implementation
  size_t Write(const uint8_t* buffer, uint32_t bytes) override;
  void Start() override;
  void Stop() override;
  void UpdateAudioConfigToHal(const ::bluetooth::le_audio::stream_config& config) override;
  void ConfirmStreamingRequest() override;
  void CancelStreamingRequest() override;
  endpoint_config_rsp RequestAseConfigurations(
          const std::vector<endpoint_config_req>& sink_configs,
          const std::vector<endpoint_config_req>& source_configs) const override;

  // IBluetoothSourceTransportInstance implementation
  ::bluetooth::audio::aidl::BluetoothAudioCtrlAck StartRequest(bool is_low_latency) override;
  ::bluetooth::audio::aidl::BluetoothAudioCtrlAck SuspendRequest() override;
  void StopRequest() override;
  void SetLatencyMode(
          ::aidl::android::hardware::bluetooth::audio::LatencyMode latency_mode) override;
  bool GetPresentationPosition(uint64_t* remote_delay_report_ns, uint64_t* total_bytes_written,
                               timespec* data_position) override;
  void SinkMetadataChanged(const sink_metadata_v7_t& sink_metadata) override;
  void SourceMetadataChanged(const source_metadata_v7_t& source_metadata) override;
  void LogBytesWritten(size_t bytes_written) override;
  void ResetPresentationPosition() override;

private:
  PeripheralStreamCallbacks callbacks_;
  bluetooth::common::MessageLoopThread* message_loop_;
  std::unique_ptr<bluetooth::audio::aidl::BluetoothAudioSourceClientInterface> client_interface_;

  std::mutex presentation_mutex_;
  uint16_t remote_delay_ms_ = 0;
  uint64_t total_bytes_written_ = 0;
};

/**
 * Peripheral audio recording session (e.g. BT microphone).
 */
class PeripheralAudioInImpl : public IPeripheralAudioIn,
                              public bluetooth::audio::aidl::IBluetoothSinkTransportInstance {
public:
  PeripheralAudioInImpl(const PeripheralStreamCallbacks& callbacks,
                        common::MessageLoopThread* message_loop);
  ~PeripheralAudioInImpl() override;

  // IPeripheralAudioIn implementation
  size_t Read(uint8_t* buffer, uint32_t bytes) override;
  void Start() override;
  void Stop() override;
  void UpdateAudioConfigToHal(const ::bluetooth::le_audio::stream_config& config) override;
  void ConfirmStreamingRequest() override;
  void CancelStreamingRequest() override;
  endpoint_config_rsp RequestAseConfigurations(
          const std::vector<endpoint_config_req>& sink_configs,
          const std::vector<endpoint_config_req>& source_configs) const override;

  // IBluetoothSinkTransportInstance implementation
  ::bluetooth::audio::aidl::BluetoothAudioCtrlAck StartRequest(bool is_low_latency) override;
  ::bluetooth::audio::aidl::BluetoothAudioCtrlAck SuspendRequest() override;
  void StopRequest() override;
  void SetLatencyMode(
          ::aidl::android::hardware::bluetooth::audio::LatencyMode latency_mode) override;
  bool GetPresentationPosition(uint64_t* remote_delay_report_ns, uint64_t* total_bytes_read,
                               timespec* data_position) override;
  void SinkMetadataChanged(const sink_metadata_v7_t& sink_metadata) override;
  void SourceMetadataChanged(const source_metadata_v7_t& source_metadata) override;
  void LogBytesRead(size_t bytes_read) override;
  void ResetPresentationPosition() override;

private:
  PeripheralStreamCallbacks callbacks_;
  bluetooth::common::MessageLoopThread* message_loop_;
  std::unique_ptr<bluetooth::audio::aidl::BluetoothAudioSinkClientInterface> client_interface_;

  std::mutex presentation_mutex_;
  uint16_t remote_delay_ms_ = 0;
  uint64_t total_bytes_read_ = 0;
};

class PeripheralAudioProviderImpl : public IPeripheralAudioProvider {
public:
  PeripheralAudioProviderImpl(bool is_playback);
  ~PeripheralAudioProviderImpl() override = default;

  std::vector<AudioHalCapability> GetProviderCapabilities() override;

private:
  aidl::SessionType session_type_;
};

}  // namespace bluetooth::audio::le_audio
