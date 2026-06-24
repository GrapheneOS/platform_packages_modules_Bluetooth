/*
 * Copyright 2026 The Android Open Source Project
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

#include "iso_update_policy.h"

#include <android-base/properties.h>
#include <com_android_bluetooth_flags.h>
#include <gtest/gtest.h>

#include "audio_context_type_manager.h"
#include "device_groups.h"
#include "hci/controller_mock.h"
#include "mock_codec_manager.h"
#include "test/common/btm_api_mock.h"
#include "test/common/mock_csis_client.h"
#include "test/mock/mock_main_shim_entry.h"

namespace bluetooth::le_audio {
namespace {

using ::testing::_;
using ::testing::DoAll;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::SetArgPointee;
using ::testing::Test;

static RawAddress GetTestAddress(uint8_t index) {
  EXPECT_LT(index, UINT8_MAX);
  std::array<uint8_t, 6> bytes{0xC0, 0xDE, 0xC0, 0xDE, 0x00, index};
  return RawAddress(bytes);
}

class LeAudioIsoUpdatePolicyTest : public Test {
protected:
  void SetUp() override {
    // Reset and enable IPU flag for this test suite
    com_android_bluetooth_flags_reset_flags();
    set_com_android_bluetooth_flags_core_ipu_support(true);
    android::base::SetProperty("bluetooth.le_audio.ipu.enabled", "true");

    // Initialize Mock Controller
    hci::testing::mock_controller_ = std::make_unique<NiceMock<hci::testing::MockController>>();

    // Initialize Mock Codec Manager
    std::vector<bluetooth::le_audio::btle_audio_codec_config_t> offloading_preference;
    CodecManager::GetInstance()->Start(offloading_preference);

    // Initialize Mock BTM
    bluetooth::manager::SetMockBtmInterface(&mock_btm_interface_);

    // Initialize Mock CSIS Client
    MockCsisClient::SetMockInstanceForTesting(&mock_csis_client_);
    ON_CALL(mock_csis_client_, IsCsisClientRunning()).WillByDefault(Return(true));
    ON_CALL(mock_csis_client_, GetDesiredSize(_)).WillByDefault(Return(1));
  }

  void TearDown() override {
    bluetooth::manager::SetMockBtmInterface(nullptr);
    MockCsisClient::SetMockInstanceForTesting(nullptr);
    CodecManager::GetInstance()->Stop();
    hci::testing::mock_controller_.reset();
    AudioContextTypeManager::Cleanup();
    android::base::SetProperty("bluetooth.le_audio.ipu.enabled", "false");
    com_android_bluetooth_flags_reset_flags();
  }

  void SetIpuSupport(std::shared_ptr<LeAudioDevice> device, bool support) {
    ON_CALL(mock_controller(), GetCisUpdateCapabilities()).WillByDefault(Return(support ? 2 : 0));
    ON_CALL(mock_controller(), SupportsCisTransportLatencyChange()).WillByDefault(Return(support));
    ON_CALL(mock_controller(), SupportsCisParameterUpdate()).WillByDefault(Return(support));
    ON_CALL(mock_btm_interface_, AclPeerSupportsCisParameterUpdate(device->address_))
            .WillByDefault(Return(support));
    ON_CALL(mock_btm_interface_, AclPeerSupportsCisTransportLatencyChange(device->address_))
            .WillByDefault(Return(support));

    device->SetConnectionState(DeviceConnectState::CONNECTED);
  }

  hci::testing::MockController& mock_controller() {
    return *static_cast<hci::testing::MockController*>(hci::testing::mock_controller_.get());
  }

  NiceMock<bluetooth::manager::MockBtmInterface> mock_btm_interface_;
  NiceMock<MockCsisClient> mock_csis_client_;
};

std::shared_ptr<LeAudioDevice> AddDummyDevice(LeAudioDeviceGroup* group, const RawAddress& addr,
                                              types::AudioContexts supported_contexts) {
  auto device = std::make_shared<LeAudioDevice>(addr, DeviceConnectState::CONNECTING_BY_USER);

  // Set audio locations
  device->audio_locations_.sink.emplace(types::hdl_pair(0, 0),
                                        codec_spec_conf::kLeAudioLocationFrontLeft);
  device->audio_locations_.source.emplace(types::hdl_pair(0, 0),
                                          codec_spec_conf::kLeAudioLocationFrontLeft);

  // Set supported and available contexts
  types::BidirectionalPair<types::AudioContexts> contexts = {supported_contexts,
                                                             supported_contexts};
  device->SetSupportedContexts(contexts);
  device->SetAvailableContexts(contexts);

  // Add raw inactive ASEs (1 Sink, 1 Source)
  device->ases_.push_back(types::ase(0x0011, 0x0012, types::kLeAudioDirectionSink, 1));
  device->ases_.push_back(types::ase(0x0021, 0x0022, types::kLeAudioDirectionSource, 2));

  // Add dummy PACs (so GetAudioSetConfigurationRequirements doesn't skip)
  types::PublishedAudioCapabilities pacs;
  types::hdl_pair hdls(0, 0);
  std::vector<types::acs_ac_record> records;
  records.push_back(types::acs_ac_record{});
  pacs.push_back(std::make_tuple(hdls, records));

  device->snk_pacs_ = pacs;
  device->src_pacs_ = pacs;

  group->AddNode(device);
  return device;
}

std::unique_ptr<types::AudioSetConfiguration> CreateConfig(const std::string& name,
                                                           uint8_t sink_sf_flag,
                                                           uint8_t source_sf_flag) {
  auto config = std::make_unique<types::AudioSetConfiguration>();
  config->name = name;
  config->packing = bluetooth::hci::kIsoCigPackingSequential;

  if (sink_sf_flag != 0) {
    types::CodecConfigSetting codec;
    codec.params.Add(codec_spec_conf::kLeAudioLtvTypeSamplingFreq, sink_sf_flag);
    types::AseConfiguration sink_ase(codec);
    config->confs.sink.push_back(sink_ase);
  }

  if (source_sf_flag != 0) {
    types::CodecConfigSetting codec;
    codec.params.Add(codec_spec_conf::kLeAudioLtvTypeSamplingFreq, source_sf_flag);
    types::AseConfiguration source_ase(codec);
    config->confs.source.push_back(source_ase);
  }

  return config;
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_IpuNotSupported) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, false);

  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_NoPendingConfig) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  group.ClearPendingConfiguration();
  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_HasPendingConfig) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  group.SetPendingConfiguration();
  EXPECT_FALSE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_HasPendingConfigTargetIdle) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  group.SetPendingConfiguration();
  group.SetState(types::AseState::BTA_LE_AUDIO_ASE_STATE_STREAMING);
  group.SetTargetState(types::AseState::BTA_LE_AUDIO_ASE_STATE_IDLE);
  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_IpuNotSupported) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, false);

  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_DirectionChange) {
  LeAudioDeviceGroup group(1);
  // Support MEDIA context (must be bidirectional in supported_contexts to test
  // direction change to bidir)
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  // Setup current stream config as SINK only
  auto current_config = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.stream_conf.conf = std::move(current_config);

  // Setup target context as MEDIA (which is SINK only by default, but we will override it to bidir)
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::AudioContexts media_context(types::LeAudioContextType::MEDIA);
  types::BidirectionalPair<types::AudioContexts> context_pair = {media_context,
                                                                 media_context};  // Bidir!
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Setup target config as SINK + SOURCE (Bidir)
  auto target_config = CreateConfig("Target", codec_spec_conf::kLeAudioSamplingFreq16000Hz,
                                    codec_spec_conf::kLeAudioSamplingFreq16000Hz);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(target_config))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);

  // Current configured directions (based on stream_conf.conf) is SINK only.
  // Target direction (based on remote contexts) is SINK + SOURCE.
  // Direction changes, so suspension is required.
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_SamplingRateChange) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  // Setup current stream config as SINK 16kHz
  auto current_config = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.stream_conf.conf = std::move(current_config);

  // Setup target context as MEDIA (SINK only)
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::AudioContexts media_context(types::LeAudioContextType::MEDIA);
  types::BidirectionalPair<types::AudioContexts> context_pair = {types::AudioContexts(0),
                                                                 media_context};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Setup target config as SINK 48kHz (Sampling rate changes!)
  auto target_config = CreateConfig("Target", codec_spec_conf::kLeAudioSamplingFreq48000Hz, 0);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(target_config))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);

  // Directions match (both SINK only), but sampling rate changes, so suspension is required.
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_FalseWhenNoConfigurationChange) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  // Setup current stream config as SINK 16kHz
  auto current_config = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.stream_conf.conf = std::move(current_config);

  // Setup target context as MEDIA (SINK only)
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::AudioContexts media_context(types::LeAudioContextType::MEDIA);
  types::BidirectionalPair<types::AudioContexts> context_pair = {types::AudioContexts(0),
                                                                 media_context};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Setup target config as SINK 16kHz (Same sampling rate, same directions!)
  auto target_config = CreateConfig("Target", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(target_config))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);

  // No changes that require suspension.
  EXPECT_FALSE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_TargetConfigNull) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  // Setup current stream config as SINK 16kHz
  auto current_config = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.stream_conf.conf = std::move(current_config);

  // Setup target context as MEDIA (SINK only)
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::AudioContexts media_context(types::LeAudioContextType::MEDIA);
  types::BidirectionalPair<types::AudioContexts> context_pair = {types::AudioContexts(0),
                                                                 media_context};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Setup target config as null
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(nullptr)));

  // Target config is null, current config is not null, suspension is required.
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_CurrentConfigNull) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  // Setup current stream config as null
  group.stream_conf.conf = nullptr;

  // Setup target context as UNINITIALIZED (so expected_remote_context_types is empty to match
  // current_direction)
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  audio_context_type_manager->SetInCall(true);
  types::BidirectionalPair<types::AudioContexts> context_pair = {types::AudioContexts(0),
                                                                 types::AudioContexts(0)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Setup target config as non-null (for CONVERSATIONAL)
  auto target_config = CreateConfig("Target", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(target_config))));

  // Target config is not null, current config is null, suspension is required.
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_BothConfigsNull) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  // Setup current stream config as null
  group.stream_conf.conf = nullptr;

  // Setup target context as UNINITIALIZED (so expected_remote_context_types is empty to match
  // current_direction)
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  audio_context_type_manager->SetInCall(true);
  types::BidirectionalPair<types::AudioContexts> context_pair = {types::AudioContexts(0),
                                                                 types::AudioContexts(0)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Setup target config as null (for CONVERSATIONAL)
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(nullptr)));

  // Both target and current configs are null, suspension is not required.
  EXPECT_FALSE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTargetSequenceReached_Uninitialized) {
  LeAudioDeviceGroup group(1);
  group.SetTargetUpdatePacketSequenceNumber(
          kUpdatePacketSequenceNumberUninitialized);

  EXPECT_FALSE(IsoUpdatePolicy::IsTargetUpdatePacketSequenceNumberReached(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTargetSequenceReached_EmptyStreamMap) {
  LeAudioDeviceGroup group(1);
  group.SetTargetUpdatePacketSequenceNumber(100);
  group.stream_conf.stream_params.sink.stream_config.stream_map.clear();

  EXPECT_FALSE(IsoUpdatePolicy::IsTargetUpdatePacketSequenceNumberReached(group));
}

}  // namespace
}  // namespace bluetooth::le_audio
