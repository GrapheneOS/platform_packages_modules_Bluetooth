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

#include "audio_hal_interface/le_audio_peripheral.h"

#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "aidl/android/hardware/bluetooth/audio/IBluetoothAudioProvider.h"
#include "aidl/client_interface_aidl.h"
#include "audio_hal_interface/hal_version_manager.h"
#include "audio_hal_interface/le_audio_peripheral_impl.h"
#include "bta/le_audio/audio_hal_client/peripheral_audio_hal_client.h"
#include "common/message_loop_thread.h"

using namespace ::testing;

// MOCKS
namespace {
class MockHalVersionManager {
public:
  MockHalVersionManager() = default;
  MOCK_METHOD((bluetooth::audio::BluetoothAudioHalVersion), GetHalVersion, ());
  MOCK_METHOD((bluetooth::audio::BluetoothAudioHalTransport), GetHalTransport, ());

  static void SetInstance(MockHalVersionManager* ptr) { MockHalVersionManager::instance_ptr = ptr; }

  static MockHalVersionManager* GetInstance() { return instance_ptr; }

private:
  static MockHalVersionManager* instance_ptr;
};
MockHalVersionManager* MockHalVersionManager::instance_ptr = nullptr;

class MockBluetoothAudioClientInterfaceBidirEndpoint {
public:
  MOCK_METHOD((size_t), WriteAudioData, (const uint8_t* /*p_buf*/, uint32_t /*len*/), ());
  MOCK_METHOD((size_t), ReadAudioData, (uint8_t* /*p_buf*/, uint32_t /*len*/), ());
};

class MockBluetoothAudioClientInterfaceAidl {
public:
  MockBluetoothAudioClientInterfaceBidirEndpoint endpoint;

  MOCK_METHOD((bool), IsValid, (), (const));
  MOCK_METHOD((bool), SetAllowedLatencyModes,
              (std::vector<bluetooth::audio::aidl::LatencyMode> /*latency_modes*/));
  MOCK_METHOD((void), FlushAudioData, ());
  MOCK_METHOD((bool), UpdateAudioConfig,
              (const bluetooth::audio::aidl::AudioConfiguration& /*audio_config*/));
  MOCK_METHOD((int), StartSession, ());
  MOCK_METHOD((void), StreamStarted,
              (const bluetooth::audio::aidl::BluetoothAudioCtrlAck& /*ack*/));
  MOCK_METHOD((int), EndSession, ());
  MOCK_METHOD((void), StreamSuspended,
              (const bluetooth::audio::aidl::BluetoothAudioCtrlAck& /*ack*/));
  MOCK_METHOD((std::vector<bluetooth::audio::aidl::AudioCapabilities>), GetAudioCapabilities,
              (bluetooth::audio::aidl::SessionType /*session_type*/));
  MOCK_METHOD((std::vector<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                   LeAudioAseConfigurationSetting>),
              getLeAudioAseConfiguration,
              (std::optional<std::vector<
                       std::optional<::aidl::android::hardware::bluetooth::audio::
                                             IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>&,
               std::optional<std::vector<
                       std::optional<::aidl::android::hardware::bluetooth::audio::
                                             IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>&,
               std::vector<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                   LeAudioConfigurationRequirement>&));
  MOCK_METHOD(::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                      LeAudioBroadcastConfigurationSetting,
              getLeAudioBroadcastConfiguration,
              (const std::optional<std::vector<
                       std::optional<::aidl::android::hardware::bluetooth::audio::
                                             IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>&,
               const ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                       LeAudioBroadcastConfigurationRequirement&));
  MOCK_METHOD(std::optional<bluetooth::audio::aidl::IBluetoothAudioProviderFactory::ProviderInfo>,
              GetProviderInfo,
              (bluetooth::audio::aidl::SessionType,
               std::shared_ptr<bluetooth::audio::aidl::IBluetoothAudioProviderFactory>));
  MOCK_METHOD(
          std::optional<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                                LeAudioAseCodecConfiguredResponse>,
          getLeAudioAseCodecConfiguredParameters,
          (const std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>&
                   in_sinkAseConfiguration,
           const std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>&
                   in_sourceAseConfiguration),
          (const));

  static void SetInstance(MockBluetoothAudioClientInterfaceAidl* ptr) { instance_ptr = ptr; }

  static MockBluetoothAudioClientInterfaceAidl* GetInstance() { return instance_ptr; }

private:
  static MockBluetoothAudioClientInterfaceAidl* instance_ptr;
};
MockBluetoothAudioClientInterfaceAidl* MockBluetoothAudioClientInterfaceAidl::instance_ptr =
        nullptr;

class MockStreamCallbacks {
public:
  MOCK_METHOD((bluetooth::audio::le_audio::BluetoothAudioStatus), OnStartRequest, ());
  MOCK_METHOD((bluetooth::audio::le_audio::BluetoothAudioStatus), OnSuspendRequest, ());
  MOCK_METHOD((void), OnPlaybackMetadataUpdate, (const source_metadata_v7_t&));
  MOCK_METHOD((void), OnRecordingMetadataUpdate, (const sink_metadata_v7_t&));
};
}  // namespace

namespace bluetooth::audio {
const BluetoothAudioHalVersion BluetoothAudioHalVersion::VERSION_UNAVAILABLE =
        BluetoothAudioHalVersion();
const BluetoothAudioHalVersion BluetoothAudioHalVersion::VERSION_AIDL_V6 =
        BluetoothAudioHalVersion(BluetoothAudioHalTransport::AIDL, 6, 0);

BluetoothAudioHalTransport HalVersionManager::GetHalTransport() {
  auto instance = MockHalVersionManager::GetInstance();
  if (instance) {
    return instance->GetHalTransport();
  }
  return BluetoothAudioHalTransport::UNKNOWN;
}

std::string toString(BluetoothAudioHalTransport /*transport*/) { return "UNIT_TEST_TRANSPORT"; }

BluetoothAudioHalVersion HalVersionManager::GetHalVersion() {
  auto instance = MockHalVersionManager::GetInstance();
  if (instance) {
    return instance->GetHalVersion();
  }
  return BluetoothAudioHalVersion::VERSION_UNAVAILABLE;
}

namespace aidl {
BluetoothAudioClientInterface::BluetoothAudioClientInterface(
        IBluetoothTransportInstance* instance, bluetooth::common::MessageLoopThread* message_loop)
    : death_handler_thread_(message_loop),
      provider_(nullptr),
      provider_factory_(nullptr),
      session_started_(false),
      data_mq_(nullptr),
      transport_(instance),
      latency_modes_({LatencyMode::FREE}) {}

BluetoothAudioSinkClientInterface::BluetoothAudioSinkClientInterface(
        IBluetoothSinkTransportInstance* sink, bluetooth::common::MessageLoopThread* message_loop)
    : BluetoothAudioClientInterface{sink, message_loop}, sink_(sink) {}
BluetoothAudioSinkClientInterface::~BluetoothAudioSinkClientInterface() {}

size_t BluetoothAudioSinkClientInterface::ReadAudioData(uint8_t* p_buf, uint32_t len) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->endpoint.ReadAudioData(p_buf, len);
  }
  return 0;
}

std::optional<::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
                      LeAudioAseCodecConfiguredResponse>
BluetoothAudioClientInterface::getLeAudioAseCodecConfiguredParameters(
        const std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>&
                in_sinkAseConfiguration,
        const std::vector<::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration>&
                in_sourceAseConfiguration) const {
  (void)in_sinkAseConfiguration;
  (void)in_sourceAseConfiguration;
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->getLeAudioAseCodecConfiguredParameters(in_sinkAseConfiguration,
                                                            in_sourceAseConfiguration);
  }
  return std::nullopt;
}

void BluetoothAudioClientInterface::SetCodecPriority(CodecId /*codec_id*/, int32_t /*priority*/) {}

BluetoothAudioSourceClientInterface::BluetoothAudioSourceClientInterface(
        IBluetoothSourceTransportInstance* source,
        bluetooth::common::MessageLoopThread* message_loop)
    : BluetoothAudioClientInterface{source, message_loop}, source_(source) {}
BluetoothAudioSourceClientInterface::~BluetoothAudioSourceClientInterface() {}

size_t BluetoothAudioSourceClientInterface::WriteAudioData(const uint8_t* p_buf, uint32_t len) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->endpoint.WriteAudioData(p_buf, len);
  }
  return 0;
}

bool BluetoothAudioClientInterface::IsValid() const {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->IsValid();
  }
  return false;
}

bool BluetoothAudioClientInterface::SetAllowedLatencyModes(std::vector<LatencyMode> latency_modes) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->SetAllowedLatencyModes(latency_modes);
  }
  return false;
}

void BluetoothAudioClientInterface::FlushAudioData() {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    instance->FlushAudioData();
  }
}

bool BluetoothAudioClientInterface::UpdateAudioConfig(const AudioConfiguration& audio_config) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->UpdateAudioConfig(audio_config);
  }
  return false;
}

int BluetoothAudioClientInterface::StartSession() {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->StartSession();
  }
  return -EINVAL;
}

void BluetoothAudioClientInterface::StreamStarted(const BluetoothAudioCtrlAck& ack) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    instance->StreamStarted(ack);
  }
}

int BluetoothAudioClientInterface::EndSession() {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->EndSession();
  }
  return -EINVAL;
}

void BluetoothAudioClientInterface::StreamSuspended(const BluetoothAudioCtrlAck& ack) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    instance->StreamSuspended(ack);
  }
}

std::vector<AudioCapabilities> BluetoothAudioClientInterface::GetAudioCapabilities(
        SessionType session_type) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->GetAudioCapabilities(session_type);
  }
  return std::vector<AudioCapabilities>(0);
}

std::optional<bluetooth::audio::aidl::IBluetoothAudioProviderFactory::ProviderInfo>
BluetoothAudioClientInterface::GetProviderInfo(
        bluetooth::audio::aidl::SessionType session_type,
        std::shared_ptr<bluetooth::audio::aidl::IBluetoothAudioProviderFactory> provider_factory) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->GetProviderInfo(session_type, provider_factory);
  }
  return std::nullopt;
}

std::vector<IBluetoothAudioProvider::LeAudioAseConfigurationSetting>
BluetoothAudioClientInterface::GetLeAudioAseConfiguration(
        std::optional<
                std::vector<std::optional<IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>&
                remoteSinkAudioCapabilities,
        std::optional<
                std::vector<std::optional<IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>&
                remoteSourceAudioCapabilities,
        std::vector<IBluetoothAudioProvider::LeAudioConfigurationRequirement>& requirements) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->getLeAudioAseConfiguration(remoteSinkAudioCapabilities,
                                                remoteSourceAudioCapabilities, requirements);
  }
  return std::vector<IBluetoothAudioProvider::LeAudioAseConfigurationSetting>();
}

IBluetoothAudioProvider::LeAudioBroadcastConfigurationSetting
BluetoothAudioClientInterface::getLeAudioBroadcastConfiguration(
        const std::optional<
                std::vector<std::optional<IBluetoothAudioProvider::LeAudioDeviceCapabilities>>>&
                remoteSinkAudioCapabilities,
        const IBluetoothAudioProvider::LeAudioBroadcastConfigurationRequirement& requirement) {
  auto instance = MockBluetoothAudioClientInterfaceAidl::GetInstance();
  if (instance) {
    return instance->getLeAudioBroadcastConfiguration(remoteSinkAudioCapabilities, requirement);
  }

  return IBluetoothAudioProvider::LeAudioBroadcastConfigurationSetting();
}

std::ostream& operator<<(std::ostream& os, const BluetoothAudioCtrlAck& ack) {
  switch (ack) {
    case BluetoothAudioCtrlAck::SUCCESS_FINISHED:
      os << "SUCCESS_FINISHED";
      break;
    case BluetoothAudioCtrlAck::SUCCESS_RECONFIGURATION:
      os << "SUCCESS_RECONFIGURATION";
      break;
    case BluetoothAudioCtrlAck::PENDING:
      os << "PENDING";
      break;
    case BluetoothAudioCtrlAck::FAILURE_UNSUPPORTED:
      os << "FAILURE_UNSUPPORTED";
      break;
    case BluetoothAudioCtrlAck::FAILURE_BUSY:
      os << "FAILURE_BUSY";
      break;
    case BluetoothAudioCtrlAck::FAILURE_DISCONNECTING:
      os << "FAILURE_DISCONNECTING";
      break;
    case BluetoothAudioCtrlAck::FAILURE:
      os << "FAILURE";
      break;
    default:
      os << "UNKNOWN";
      break;
  };
  return os;
}
}  // namespace aidl
}  // namespace bluetooth::audio

using namespace bluetooth::bta::le_audio;
using namespace bluetooth::audio::le_audio;

class LeAudioPeripheralImplTest : public Test {
protected:
  void SetUp() override {
    message_loop_thread_ = new bluetooth::common::MessageLoopThread("test_thread");
    com_android_bluetooth_flags_reset_flags();
    set_com_android_bluetooth_flags_leaudio_peripheral_use_dedicated_hal_client(true);
    MockBluetoothAudioClientInterfaceAidl::SetInstance(&audio_client_interface_);
    ON_CALL(audio_client_interface_, IsValid()).WillByDefault(Return(true));
  }

  void TearDown() override {
    delete message_loop_thread_;
    MockBluetoothAudioClientInterfaceAidl::SetInstance(nullptr);
  }

  MockBluetoothAudioClientInterfaceAidl audio_client_interface_;
  bluetooth::common::MessageLoopThread* message_loop_thread_;
  StrictMock<MockStreamCallbacks> mock_stream_callbacks_;
  PeripheralStreamCallbacks callbacks_{
          .OnStartRequest = [this]() { return mock_stream_callbacks_.OnStartRequest(); },
          .OnSuspendRequest = [this]() { return mock_stream_callbacks_.OnSuspendRequest(); },
          .OnPlaybackMetadataUpdate =
                  [this](const source_metadata_v7_t& metadata) {
                    mock_stream_callbacks_.OnPlaybackMetadataUpdate(metadata);
                  },
          .OnRecordingMetadataUpdate =
                  [this](const sink_metadata_v7_t& metadata) {
                    mock_stream_callbacks_.OnRecordingMetadataUpdate(metadata);
                  },
  };
};

TEST_F(LeAudioPeripheralImplTest, PlaybackSession) {
  PeripheralAudioOutImpl session(callbacks_, message_loop_thread_);

  EXPECT_CALL(audio_client_interface_, StartSession).Times(1);
  session.Start();

  EXPECT_CALL(audio_client_interface_,
              StreamSuspended(bluetooth::audio::aidl::BluetoothAudioCtrlAck::PENDING))
          .Times(1);
  session.Stop();

  const uint8_t buf[1] = {0};
  EXPECT_CALL(audio_client_interface_.endpoint, WriteAudioData(buf, 1)).Times(1);
  session.Write(buf, 1);

  EXPECT_CALL(audio_client_interface_,
              StreamStarted(bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED))
          .Times(1);
  session.ConfirmStreamingRequest();

  EXPECT_CALL(audio_client_interface_,
              StreamSuspended(bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED))
          .Times(1);
  session.CancelStreamingRequest();

  EXPECT_CALL(mock_stream_callbacks_, OnStartRequest)
          .WillOnce(Return(bluetooth::audio::le_audio::BluetoothAudioStatus::SUCCESS));
  EXPECT_EQ(session.StartRequest(false),
            bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED);

  EXPECT_CALL(mock_stream_callbacks_, OnSuspendRequest)
          .WillOnce(Return(bluetooth::audio::le_audio::BluetoothAudioStatus::SUCCESS));
  EXPECT_EQ(session.SuspendRequest(),
            bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED);

  EXPECT_CALL(mock_stream_callbacks_, OnSuspendRequest)
          .WillOnce(Return(bluetooth::audio::le_audio::BluetoothAudioStatus::SUCCESS));
  session.StopRequest();
}

TEST_F(LeAudioPeripheralImplTest, RecordingSession) {
  PeripheralAudioInImpl session(callbacks_, message_loop_thread_);

  EXPECT_CALL(audio_client_interface_, StartSession).Times(1);
  session.Start();

  EXPECT_CALL(audio_client_interface_,
              StreamSuspended(bluetooth::audio::aidl::BluetoothAudioCtrlAck::PENDING))
          .Times(1);
  session.Stop();

  uint8_t buf[1] = {0};
  EXPECT_CALL(audio_client_interface_.endpoint, ReadAudioData(buf, 1)).Times(1);
  session.Read(buf, 1);

  EXPECT_CALL(audio_client_interface_,
              StreamStarted(bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED))
          .Times(1);
  session.ConfirmStreamingRequest();

  EXPECT_CALL(audio_client_interface_,
              StreamSuspended(bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED))
          .Times(1);
  session.CancelStreamingRequest();

  EXPECT_CALL(mock_stream_callbacks_, OnStartRequest)
          .WillOnce(Return(bluetooth::audio::le_audio::BluetoothAudioStatus::SUCCESS));
  EXPECT_EQ(session.StartRequest(false),
            bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED);

  EXPECT_CALL(mock_stream_callbacks_, OnSuspendRequest)
          .WillOnce(Return(bluetooth::audio::le_audio::BluetoothAudioStatus::SUCCESS));
  EXPECT_EQ(session.SuspendRequest(),
            bluetooth::audio::aidl::BluetoothAudioCtrlAck::SUCCESS_FINISHED);

  EXPECT_CALL(mock_stream_callbacks_, OnSuspendRequest)
          .WillOnce(Return(bluetooth::audio::le_audio::BluetoothAudioStatus::SUCCESS));
  session.StopRequest();
}

TEST_F(LeAudioPeripheralImplTest, PlaybackProvider) {
  PeripheralAudioProviderImpl provider(true);
  auto capabilities = provider.GetProviderCapabilities();
  EXPECT_TRUE(capabilities.empty());
}

TEST_F(LeAudioPeripheralImplTest, RecordingProvider) {
  PeripheralAudioProviderImpl provider(false);
  auto capabilities = provider.GetProviderCapabilities();
  EXPECT_TRUE(capabilities.empty());
}

TEST_F(LeAudioPeripheralImplTest, PresentationPositionPlayback) {
  PeripheralAudioOutImpl session(callbacks_, message_loop_thread_);
  uint64_t remote_delay_report_ns;
  uint64_t total_bytes_written;
  timespec data_position;

  // Initial state
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_written, &data_position);
  ASSERT_EQ(total_bytes_written, 0u);
  ASSERT_EQ(remote_delay_report_ns, 0u);

  // Log some bytes
  session.LogBytesWritten(100);
  session.LogBytesWritten(50);
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_written, &data_position);
  ASSERT_EQ(total_bytes_written, 150u);

  // Reset
  session.ResetPresentationPosition();
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_written, &data_position);
  ASSERT_EQ(total_bytes_written, 0u);

  // Delay reporting
  bluetooth::le_audio::stream_config config = {.peer_delay_ms = 40};
  EXPECT_CALL(audio_client_interface_, UpdateAudioConfig);
  session.UpdateAudioConfigToHal(config);
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_written, &data_position);
  ASSERT_EQ(remote_delay_report_ns, 40 * 1000000u);
}

TEST_F(LeAudioPeripheralImplTest, PresentationPositionRecording) {
  PeripheralAudioInImpl session(callbacks_, message_loop_thread_);
  uint64_t remote_delay_report_ns;
  uint64_t total_bytes_read;
  timespec data_position;

  // Initial state
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_read, &data_position);
  ASSERT_EQ(total_bytes_read, 0u);
  ASSERT_EQ(remote_delay_report_ns, 0u);

  // Log some bytes
  session.LogBytesRead(200);
  session.LogBytesRead(150);
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_read, &data_position);
  ASSERT_EQ(total_bytes_read, 350u);

  // Reset
  session.ResetPresentationPosition();
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_read, &data_position);
  ASSERT_EQ(total_bytes_read, 0u);

  // Delay reporting
  bluetooth::le_audio::stream_config config = {.peer_delay_ms = 55};
  EXPECT_CALL(audio_client_interface_, UpdateAudioConfig);
  session.UpdateAudioConfigToHal(config);
  session.GetPresentationPosition(&remote_delay_report_ns, &total_bytes_read, &data_position);
  ASSERT_EQ(remote_delay_report_ns, 55 * 1000000u);
}

TEST_F(LeAudioPeripheralImplTest, MetadataAndConfigPlayback) {
  PeripheralAudioOutImpl session(callbacks_, message_loop_thread_);

  // Metadata
  EXPECT_CALL(mock_stream_callbacks_, OnPlaybackMetadataUpdate).Times(1);
  session.SourceMetadataChanged({});
  EXPECT_CALL(mock_stream_callbacks_, OnRecordingMetadataUpdate).Times(1);
  session.SinkMetadataChanged({});

  // Config
  bluetooth::le_audio::stream_config config = {.peer_delay_ms = 40};
  EXPECT_CALL(audio_client_interface_, UpdateAudioConfig).Times(1);
  session.UpdateAudioConfigToHal(config);

  // Latency mode
  session.SetLatencyMode(::aidl::android::hardware::bluetooth::audio::LatencyMode::LOW_LATENCY);
}

TEST_F(LeAudioPeripheralImplTest, MetadataAndConfigRecording) {
  PeripheralAudioInImpl session(callbacks_, message_loop_thread_);

  // Metadata
  EXPECT_CALL(mock_stream_callbacks_, OnPlaybackMetadataUpdate).Times(1);
  session.SourceMetadataChanged({});
  EXPECT_CALL(mock_stream_callbacks_, OnRecordingMetadataUpdate).Times(1);
  session.SinkMetadataChanged({});

  // Config
  bluetooth::le_audio::stream_config config = {.peer_delay_ms = 55};
  EXPECT_CALL(audio_client_interface_, UpdateAudioConfig).Times(1);
  session.UpdateAudioConfigToHal(config);

  // Latency mode
  session.SetLatencyMode(::aidl::android::hardware::bluetooth::audio::LatencyMode::LOW_LATENCY);
}

namespace {
using LeAudioAseConfiguration =
        ::aidl::android::hardware::bluetooth::audio::LeAudioAseConfiguration;
using LeAudioAseCodecConfiguredParameters = ::aidl::android::hardware::bluetooth::audio::
        IBluetoothAudioProvider::LeAudioAseCodecConfiguredParameters;
using LeAudioAseCodecConfiguredResponse = ::aidl::android::hardware::bluetooth::audio::
        IBluetoothAudioProvider::LeAudioAseCodecConfiguredResponse;

LeAudioAseCodecConfiguredParameters get_valid_ase_config_params() {
  LeAudioAseCodecConfiguredParameters params;
  params.responseCode = LeAudioAseCodecConfiguredParameters::ResponseCode::SUCCESS;
  params.framing =
          ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::Framing::UNFRAMED;
  params.preferredPhy = {::aidl::android::hardware::bluetooth::audio::Phy::TWO_M};
  params.preferredRetransmissionNum = 2;
  params.maxTransportLatencyMs = 20;
  params.presentationDelayMinUs = 10000;
  params.presentationDelayMaxUs = 15000;
  params.preferredPresentationDelayMinUs = 11000;
  params.preferredPresentationDelayMaxUs = 14000;
  params.dataPathConfiguration = ::aidl::android::hardware::bluetooth::audio::
          IBluetoothAudioProvider::LeAudioDataPathConfiguration();
  return params;
}
}  // namespace

TEST_F(LeAudioPeripheralImplTest, AseConfigurationPlayback) {
  PeripheralAudioOutImpl session(callbacks_, message_loop_thread_);
  std::vector<endpoint_config_req> sink_reqs = {
          {.ase_id = 1,
           .codec_configuration = {.codec_id = ::bluetooth::le_audio::types::LeAudioCodecIdLc3}}};
  std::vector<endpoint_config_req> source_reqs = {
          {.ase_id = 2,
           .codec_configuration = {.codec_id = ::bluetooth::le_audio::types::LeAudioCodecIdLc3}}};

  // Success case
  auto valid_params = get_valid_ase_config_params();
  LeAudioAseCodecConfiguredResponse success_response;
  success_response.sinkAseCodecConfiguredParams = {valid_params};
  success_response.sourceAseCodecConfiguredParams = {valid_params};

  EXPECT_CALL(audio_client_interface_, getLeAudioAseCodecConfiguredParameters)
          .WillOnce(Return(success_response));
  auto rsp = session.RequestAseConfigurations(sink_reqs, source_reqs);
  ASSERT_EQ(rsp.size(), 2u);
  ASSERT_TRUE(rsp.count(1));
  ASSERT_TRUE(rsp.count(2));
  ASSERT_TRUE(
          (std::holds_alternative<std::pair<bluetooth::le_audio::ascs::AseStateCodecConfiguration,
                                            bluetooth::le_audio::ascs::DataPathConfiguration>>(
                  rsp.at(1))));
  ASSERT_TRUE(
          (std::holds_alternative<std::pair<bluetooth::le_audio::ascs::AseStateCodecConfiguration,
                                            bluetooth::le_audio::ascs::DataPathConfiguration>>(
                  rsp.at(2))));

  // Error case
  LeAudioAseCodecConfiguredParameters error_params;
  error_params.responseCode =
          LeAudioAseCodecConfiguredParameters::ResponseCode::UNSUPPORTED_CAPABILITIES;
  LeAudioAseCodecConfiguredResponse error_response;
  error_response.sinkAseCodecConfiguredParams = {error_params};
  EXPECT_CALL(audio_client_interface_, getLeAudioAseCodecConfiguredParameters)
          .WillOnce(Return(error_response));
  rsp = session.RequestAseConfigurations(sink_reqs, {});
  ASSERT_EQ(rsp.size(), 1u);
  ASSERT_TRUE(rsp.count(1));
  ASSERT_TRUE((std::holds_alternative<std::pair<bluetooth::le_audio::ascs::AseCtpResponseCode,
                                                bluetooth::le_audio::ascs::AseCtpResponseReason>>(
          rsp.at(1))));
}

TEST_F(LeAudioPeripheralImplTest, AseConfigurationRecording) {
  PeripheralAudioInImpl session(callbacks_, message_loop_thread_);
  std::vector<endpoint_config_req> sink_reqs = {
          {.ase_id = 1,
           .codec_configuration = {.codec_id = ::bluetooth::le_audio::types::LeAudioCodecIdLc3}}};
  std::vector<endpoint_config_req> source_reqs = {
          {.ase_id = 2,
           .codec_configuration = {.codec_id = ::bluetooth::le_audio::types::LeAudioCodecIdLc3}}};

  // Success case
  auto valid_params = get_valid_ase_config_params();
  LeAudioAseCodecConfiguredResponse success_response;
  success_response.sinkAseCodecConfiguredParams = {valid_params};
  success_response.sourceAseCodecConfiguredParams = {valid_params};
  EXPECT_CALL(audio_client_interface_, getLeAudioAseCodecConfiguredParameters)
          .WillOnce(Return(success_response));

  auto rsp = session.RequestAseConfigurations(sink_reqs, source_reqs);
  ASSERT_EQ(rsp.size(), 2u);
  ASSERT_TRUE(rsp.count(1));
  ASSERT_TRUE(rsp.count(2));
  ASSERT_TRUE(
          (std::holds_alternative<std::pair<bluetooth::le_audio::ascs::AseStateCodecConfiguration,
                                            bluetooth::le_audio::ascs::DataPathConfiguration>>(
                  rsp.at(1))));
  ASSERT_TRUE(
          (std::holds_alternative<std::pair<bluetooth::le_audio::ascs::AseStateCodecConfiguration,
                                            bluetooth::le_audio::ascs::DataPathConfiguration>>(
                  rsp.at(2))));
}

namespace {
using ProviderInfo = bluetooth::audio::aidl::IBluetoothAudioProviderFactory::ProviderInfo;
using CodecInfo = aidl::android::hardware::bluetooth::audio::CodecInfo;
using LeAudioPeripheralCapabilities =
        aidl::android::hardware::bluetooth::audio::LeAudioPeripheralCapabilities;

ProviderInfo get_valid_provider_info() {
  ProviderInfo provider_info;
  CodecInfo codec_info;
  LeAudioPeripheralCapabilities le_audio_caps;
  ::aidl::android::hardware::bluetooth::audio::CodecInfo::LeAudioPeripheral
          le_audio_peripheral_info;
  le_audio_peripheral_info.codecCapabilities.push_back(le_audio_caps);
  codec_info.transport = le_audio_peripheral_info;
  provider_info.codecInfos = {codec_info};
  return provider_info;
}
}  // namespace

TEST_F(LeAudioPeripheralImplTest, ProviderCapabilitiesParsing) {
  PeripheralAudioProviderImpl provider(true);
  auto provider_info = get_valid_provider_info();
  EXPECT_CALL(audio_client_interface_, GetProviderInfo).WillOnce(Return(provider_info));

  auto capabilities = provider.GetProviderCapabilities();
  ASSERT_FALSE(capabilities.empty());
  ASSERT_EQ(capabilities.size(), 1u);
}

#include "le_audio_peripheral_impl.cc"

class LeAudioPeripheralImplStaticTest : public Test {};

TEST_F(LeAudioPeripheralImplStaticTest, StackAseResponseCodeFromAidlConversion) {
  using AidlResponseCode = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
          LeAudioAseCodecConfiguredParameters::ResponseCode;
  using StackResponseCode = ::bluetooth::le_audio::ascs::AseCtpResponseCode;

  ASSERT_EQ(StackResponseCode::SUCCESS, StackAseResponseCodeFromAidl(AidlResponseCode::SUCCESS));
  ASSERT_EQ(StackResponseCode::UNSUPPORTED_AUDIO_CAPABILITIES,
            StackAseResponseCodeFromAidl(AidlResponseCode::UNSUPPORTED_CAPABILITIES));
  ASSERT_EQ(StackResponseCode::UNSUPPORTED_CONFIGURATION_PARAMETER_VALUE,
            StackAseResponseCodeFromAidl(AidlResponseCode::UNSUPPORTED_CONFIGURATION_PARAM));
  ASSERT_EQ(StackResponseCode::REJECTED_CONFIGURATION_PARAMETER_VALUE,
            StackAseResponseCodeFromAidl(AidlResponseCode::REJECTED_CONFIGURATION_PARAM));
  ASSERT_EQ(StackResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE,
            StackAseResponseCodeFromAidl(AidlResponseCode::INVALID_CONFIGURATION_PARAM_VALUE));
  ASSERT_EQ(StackResponseCode::UNSPECIFIED_ERROR,
            StackAseResponseCodeFromAidl(AidlResponseCode::UNSPECIFIED_ERROR));
  ASSERT_EQ(StackResponseCode::UNSPECIFIED_ERROR,
            StackAseResponseCodeFromAidl((AidlResponseCode)123 /* invalid value */));
}

TEST_F(LeAudioPeripheralImplStaticTest, StackAseResponseReasonFromAidlConversion) {
  using AidlReason = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::
          LeAudioAseCodecConfiguredParameters::Reason;
  using StackReason = ::bluetooth::le_audio::ascs::AseCtpResponseReason;

  ASSERT_EQ(StackReason::NO_REASON, StackAseResponseReasonFromAidl(AidlReason::NO_REASON));
  ASSERT_EQ(StackReason::CODEC_ID, StackAseResponseReasonFromAidl(AidlReason::CODEC_ID));
  ASSERT_EQ(StackReason::CODEC_SPECIFIC_CONFIGURATION,
            StackAseResponseReasonFromAidl(AidlReason::CODEC_SPECIFIC_CONFIGURATION));
  ASSERT_EQ(StackReason::SDU_INTERVAL, StackAseResponseReasonFromAidl(AidlReason::SDU_INTERVAL));
  ASSERT_EQ(StackReason::FRAMING, StackAseResponseReasonFromAidl(AidlReason::FRAMING));
  ASSERT_EQ(StackReason::PHY, StackAseResponseReasonFromAidl(AidlReason::PHY));
  ASSERT_EQ(StackReason::RETRANSMISSION_NUMBER, StackAseResponseReasonFromAidl(AidlReason::RTN));
  ASSERT_EQ(StackReason::MAX_TRANSPORT_LATENCY,
            StackAseResponseReasonFromAidl(AidlReason::MAX_TRANSPORT_LATENCY));
  ASSERT_EQ(StackReason::PRESENTATION_DELAY,
            StackAseResponseReasonFromAidl(AidlReason::PRESENTATION_DELAY));
  ASSERT_EQ(StackReason::INVALID_ASE_CIS_MAPPING, StackAseResponseReasonFromAidl((AidlReason)0x0A));
  ASSERT_EQ(StackReason::NO_REASON,
            StackAseResponseReasonFromAidl((AidlReason)123 /* invalid value */));
}

TEST_F(LeAudioPeripheralImplStaticTest, StackFramingFromAidlConversion) {
  using AidlFraming = ::aidl::android::hardware::bluetooth::audio::IBluetoothAudioProvider::Framing;
  ASSERT_EQ(0x00, getStackFramingFromAidl(AidlFraming::UNFRAMED));
  ASSERT_EQ(0x01, getStackFramingFromAidl(AidlFraming::FRAMED));
  ASSERT_EQ(0x00, getStackFramingFromAidl((AidlFraming)123 /* invalid value */));
}

TEST_F(LeAudioPeripheralImplStaticTest, StackPreferredPhyFromAidlConversion) {
  using AidlPhy = ::aidl::android::hardware::bluetooth::audio::Phy;
  ASSERT_EQ(1 << 0, getStackPreferredPhyFromAidl({AidlPhy::ONE_M}));
  ASSERT_EQ(1 << 1, getStackPreferredPhyFromAidl({AidlPhy::TWO_M}));
  ASSERT_EQ(1 << 2, getStackPreferredPhyFromAidl({AidlPhy::CODED}));
  ASSERT_EQ((1 << 0) | (1 << 1) | (1 << 2),
            getStackPreferredPhyFromAidl({AidlPhy::ONE_M, AidlPhy::TWO_M, AidlPhy::CODED}));
  ASSERT_EQ(0x00, getStackPreferredPhyFromAidl({(AidlPhy)123}));
}

TEST_F(LeAudioPeripheralImplTest, Destructor) {
  EXPECT_CALL(audio_client_interface_, EndSession).Times(2);

  {
    PeripheralAudioOutImpl session(callbacks_, message_loop_thread_);
  }  // Destructor called here

  {
    PeripheralAudioInImpl session(callbacks_, message_loop_thread_);
  }  // Destructor called here
}
