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
#include "stack/mock/mock_stack_btm_iso.h"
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
    AudioContextTypeManager::Cleanup();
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

std::shared_ptr<LeAudioDevice> AddDummyDevice(
        LeAudioDeviceGroup* group, const RawAddress& addr, types::AudioContexts sink_contexts,
        types::AudioContexts source_contexts = types::AudioContexts()) {
  auto device = std::make_shared<LeAudioDevice>(addr, DeviceConnectState::CONNECTING_BY_USER);

  // Set audio locations
  device->audio_locations_.sink.emplace(types::hdl_pair(0, 0),
                                        codec_spec_conf::kLeAudioLocationFrontLeft);
  device->audio_locations_.source.emplace(types::hdl_pair(0, 0),
                                          codec_spec_conf::kLeAudioLocationFrontLeft);

  // Set supported and available contexts
  types::BidirectionalPair<types::AudioContexts> contexts = {sink_contexts, source_contexts};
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
  auto device = AddDummyDevice(
          &group, GetTestAddress(0),
          types::LeAudioContextType::MEDIA | types::LeAudioContextType::GAME);
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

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
                               types::AudioContexts(types::LeAudioContextType::MEDIA),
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
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);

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
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);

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
                               types::AudioContexts(types::LeAudioContextType::GAME));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::GAME);

  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(
                  CreateConfig("Target", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::GAME);

  // Setup current stream config as null
  group.stream_conf.conf = nullptr;

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Target config is not null, current config is null, suspension is required.
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_BothConfigsNull) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::GAME));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::GAME);

  // Setup current stream config as null
  group.stream_conf.conf = nullptr;

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Both target and current configs are null, suspension is required.
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_RemoteContextNotAvailable) {
  LeAudioDeviceGroup group(1);
  // Device only supports MEDIA
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf =
          CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  // Target is GAME
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  group.SetPendingConfiguration();
  // Remote doesn't support GAME, so teardown is required (fallback to non-IPU)
  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsSuspensionRequired_RemoteContextNotAvailable) {
  LeAudioDeviceGroup group(1);
  // Device only supports MEDIA
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf =
          CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  // Target is GAME
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  // Remote doesn't support GAME, so suspension is required (fallback to non-IPU)
  EXPECT_TRUE(IsoUpdatePolicy::IsSuspensionRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsContextSwitchSupported_MediaToGame) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(
          &group, GetTestAddress(0),
          types::LeAudioContextType::MEDIA | types::LeAudioContextType::GAME);
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.SetPendingConfiguration();

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  ASSERT_NE(audio_context_type_manager, nullptr);

  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  EXPECT_FALSE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest,
       IsContextSwitchSupported_MediaToConversational_RequiresTeardown) {
  LeAudioDeviceGroup group(1);
  auto sink_contexts = types::LeAudioContextType::MEDIA |
                       types::LeAudioContextType::CONVERSATIONAL;
  auto device = AddDummyDevice(
          &group, GetTestAddress(0), sink_contexts,
          types::AudioContexts(types::LeAudioContextType::CONVERSATIONAL));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  ASSERT_NE(audio_context_type_manager, nullptr);

  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(types::LeAudioContextType::CONVERSATIONAL),
          types::AudioContexts(types::LeAudioContextType::CONVERSATIONAL)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest,
       IsContextSwitchSupported_MediaToGame_BidirectionalTarget_RequiresTeardown) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  ASSERT_NE(audio_context_type_manager, nullptr);

  // Target has GAME in both sink and source (bidirectional target)
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(types::LeAudioContextType::GAME),
          types::AudioContexts(types::LeAudioContextType::GAME)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest,
       IsContextSwitchSupported_MediaToGame_BidirectionalCurrent_RequiresTeardown) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  // Current config is bidirectional
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz,
                                        codec_spec_conf::kLeAudioSamplingFreq16000Hz);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  ASSERT_NE(audio_context_type_manager, nullptr);

  // Target is sink-only GAME
  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(types::LeAudioContextType::GAME), types::AudioContexts()};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest,
       IsContextSwitchSupported_MediaToGame_SourceOnlyTarget_RequiresTeardown) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA),
                               types::AudioContexts(types::LeAudioContextType::MEDIA |
                                                    types::LeAudioContextType::GAME));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz,
                                        codec_spec_conf::kLeAudioSamplingFreq16000Hz);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  ASSERT_NE(audio_context_type_manager, nullptr);

  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(types::LeAudioContextType::GAME), types::AudioContexts()};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  group.SetPendingConfiguration();
  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsContextSwitchSupported_GameToMedia_SinkOnly_Supported) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA |
                                                    types::LeAudioContextType::GAME));
  SetIpuSupport(device, true);
  group.SetConfigurationContextType(types::LeAudioContextType::GAME);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  ASSERT_NE(audio_context_type_manager, nullptr);

  types::BidirectionalPair<types::AudioContexts> context_pair = {
          types::AudioContexts(), types::AudioContexts(types::LeAudioContextType::MEDIA)};
  audio_context_type_manager->OverrideContextTypes(context_pair);

  group.SetPendingConfiguration();
  EXPECT_FALSE(IsoUpdatePolicy::IsTeardownCisRequired(group));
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

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_UninitializedTarget) {
  LeAudioDeviceGroup group(1);
  group.SetTargetUpdatePacketSequenceNumber(kUpdatePacketSequenceNumberUninitialized);

  EXPECT_FALSE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_Downscaling) {
  LeAudioDeviceGroup group(1);
  group.SetTargetUpdatePacketSequenceNumber(100);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  // Downscaling: current SDU <= last SDU
  group.SetCurrentActiveSdu({.sink = 40, .source = 40});
  group.SetLastActiveSdu({.sink = 120, .source = 120});

  EXPECT_TRUE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_Upscaling_TargetNotReached) {
  bluetooth::hci::IsoManager::GetInstance()->Start();
  MockIsoManager* mock_iso_manager = MockIsoManager::GetInstance();

  LeAudioDeviceGroup group(1);
  uint16_t target_upsn = 100;
  group.SetTargetUpdatePacketSequenceNumber(target_upsn);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  // Upscaling: current SDU > last SDU
  group.SetCurrentActiveSdu({.sink = 120, .source = 120});
  group.SetLastActiveSdu({.sink = 40, .source = 40});

  // Setup stream map so we have a handle
  uint16_t stream_handle = 0x0011;
  group.stream_conf.stream_params.sink.stream_config.stream_map.push_back(
          {stream_handle, codec_spec_conf::kLeAudioLocationFrontLeft, true});

  // Mock next sequence number to be less than target
  EXPECT_CALL(*mock_iso_manager, GetTxNextSeqNb(stream_handle)).WillOnce(Return(50));

  EXPECT_FALSE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));

  bluetooth::hci::IsoManager::GetInstance()->Stop();
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_Upscaling_TargetReached) {
  bluetooth::hci::IsoManager::GetInstance()->Start();
  MockIsoManager* mock_iso_manager = MockIsoManager::GetInstance();

  LeAudioDeviceGroup group(1);
  uint16_t target_upsn = 100;
  group.SetTargetUpdatePacketSequenceNumber(target_upsn);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  // Upscaling: current SDU > last SDU
  group.SetCurrentActiveSdu({.sink = 120, .source = 120});
  group.SetLastActiveSdu({.sink = 40, .source = 40});

  // Setup stream map so we have a handle
  uint16_t stream_handle = 0x0011;
  group.stream_conf.stream_params.sink.stream_config.stream_map.push_back(
          {stream_handle, codec_spec_conf::kLeAudioLocationFrontLeft, true});

  // Mock next sequence number to be equal to target
  EXPECT_CALL(*mock_iso_manager, GetTxNextSeqNb(stream_handle)).WillOnce(Return(target_upsn));

  EXPECT_TRUE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));

  bluetooth::hci::IsoManager::GetInstance()->Stop();
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_NotSinkOnly) {
  LeAudioDeviceGroup group(1);
  group.SetTargetUpdatePacketSequenceNumber(100);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz,
                                        codec_spec_conf::kLeAudioSamplingFreq16000Hz);

  // Downscaling: current SDU <= last SDU
  group.SetCurrentActiveSdu({.sink = 40, .source = 40});
  group.SetLastActiveSdu({.sink = 120, .source = 120});

  EXPECT_FALSE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_Downscaling_AbrPending) {
  LeAudioDeviceGroup group(1);
  group.SetTargetUpdatePacketSequenceNumber(100);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  // Downscaling: current SDU <= last SDU
  group.SetCurrentActiveSdu({.sink = 40, .source = 40});
  group.SetLastActiveSdu({.sink = 120, .source = 120});

  group.SetAbrPending();

  EXPECT_FALSE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsAbrSduUpdateAllowed_Upscaling_TargetReached_AbrPending) {
  bluetooth::hci::IsoManager::GetInstance()->Start();
  MockIsoManager* mock_iso_manager = MockIsoManager::GetInstance();

  LeAudioDeviceGroup group(1);
  uint16_t target_upsn = 100;
  group.SetTargetUpdatePacketSequenceNumber(target_upsn);
  group.stream_conf.conf = CreateConfig("Current", codec_spec_conf::kLeAudioSamplingFreq16000Hz, 0);

  // Upscaling: current SDU > last SDU
  group.SetCurrentActiveSdu({.sink = 120, .source = 120});
  group.SetLastActiveSdu({.sink = 40, .source = 40});

  // Setup stream map so we have a handle
  uint16_t stream_handle = 0x0011;
  group.stream_conf.stream_params.sink.stream_config.stream_map.push_back(
          {stream_handle, codec_spec_conf::kLeAudioLocationFrontLeft, true});

  // Since AbrPending is true, it should return early and NOT call GetTxNextSeqNb
  EXPECT_CALL(*mock_iso_manager, GetTxNextSeqNb(stream_handle)).Times(0);

  group.SetAbrPending();

  EXPECT_FALSE(IsoUpdatePolicy::IsAbrSduUpdateAllowed(group));

  bluetooth::hci::IsoManager::GetInstance()->Stop();
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_AbrPending) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  group.SetAbrPending();
  EXPECT_FALSE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

TEST_F(LeAudioIsoUpdatePolicyTest, IsTeardownCisRequired_AbrPendingTargetIdle) {
  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, GetTestAddress(0),
                               types::AudioContexts(types::LeAudioContextType::MEDIA));
  SetIpuSupport(device, true);

  group.SetAbrPending();
  group.SetState(types::AseState::BTA_LE_AUDIO_ASE_STATE_STREAMING);
  group.SetTargetState(types::AseState::BTA_LE_AUDIO_ASE_STATE_IDLE);
  EXPECT_TRUE(IsoUpdatePolicy::IsTeardownCisRequired(group));
}

}  // namespace
}  // namespace bluetooth::le_audio
