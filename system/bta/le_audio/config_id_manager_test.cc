/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "config_id_manager.h"

#include <bluetooth/log.h>
#include <bluetooth/sysprop.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <log/log.h>

#include "device_groups.h"
#include "hci/controller_mock.h"
#include "le_audio_types.h"
#include "mock_codec_manager.h"
#include "test/common/btm_api_mock.h"
#include "test/common/mock_csis_client.h"
#include "test/mock/mock_main_shim_entry.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::SetArgPointee;

namespace bluetooth::le_audio {
namespace {

class ConfigIdManagerTest : public ::testing::Test {
protected:
  void SetUp() override {
    __android_log_set_minimum_priority(ANDROID_LOG_VERBOSE);
    com_android_bluetooth_flags_reset_flags();
    set_com_android_bluetooth_flags_core_ipu_support(true);
    bluetooth::os::SetSystemProperty("bluetooth.le_audio.ipu.enabled", "true");
    LeAudioDeviceGroup::ClearIsIpuEnabledCacheForTest();

    // Initialize Mock Controller
    hci::testing::mock_controller_ = std::make_unique<NiceMock<hci::testing::MockController>>();

    // Initialize Mock Codec Manager
    std::vector<bluetooth::le_audio::btle_audio_codec_config_t> offloading_preference;
    CodecManager::GetInstance()->Start(offloading_preference);

    bluetooth::manager::SetMockBtmInterface(&mock_btm_interface_);
    ON_CALL(mock_btm_interface_, AclPeerSupportsCisParameterUpdate(_)).WillByDefault(Return(true));

    // Initialize Mock CSIS Client
    MockCsisClient::SetMockInstanceForTesting(&mock_csis_client_);
    ON_CALL(mock_csis_client_, IsCsisClientRunning()).WillByDefault(Return(true));
    ON_CALL(mock_csis_client_, GetDesiredSize(_)).WillByDefault(Return(1));
    ON_CALL(mock_csis_client_, Get()).WillByDefault(Return(&mock_csis_client_));
  }

  void TearDown() override {
    bluetooth::manager::SetMockBtmInterface(nullptr);
    MockCsisClient::SetMockInstanceForTesting(nullptr);
    ConfigIdManager::GetInstance()->Stop();
    CodecManager::GetInstance()->Stop();
    hci::testing::mock_controller_.reset();
  }

  NiceMock<bluetooth::manager::MockBtmInterface> mock_btm_interface_;
  NiceMock<MockCsisClient> mock_csis_client_;
};

// Helper to create a dummy configuration
std::unique_ptr<types::AudioSetConfiguration> CreateDummyConfig(const std::string& name,
                                                                uint32_t sdu_interval = 0,
                                                                uint8_t target_latency = 0) {
  auto config = std::make_unique<types::AudioSetConfiguration>();
  config->name = name;
  config->packing = bluetooth::hci::kIsoCigPackingSequential;

  types::AseConfiguration sink_ase(types::CodecConfigSetting{});
  sink_ase.qos.sduIntervalUs = sdu_interval;
  sink_ase.qos.target_latency = target_latency;
  config->confs.sink.push_back(sink_ase);

  return config;
}

std::shared_ptr<LeAudioDevice> AddDummyDevice(LeAudioDeviceGroup* group,
                                              const RawAddress& addr = RawAddress::kAny) {
  auto device = std::make_shared<LeAudioDevice>(addr, DeviceConnectState::CONNECTED);
  device->audio_locations_.sink = types::hdl_pair_wrapper<types::AudioLocations>{
          .handles = {},
          .value = types::AudioLocations(codec_spec_conf::kLeAudioLocationFrontLeft)};
  device->audio_locations_.source = types::hdl_pair_wrapper<types::AudioLocations>{
          .handles = {},
          .value = types::AudioLocations(codec_spec_conf::kLeAudioLocationFrontLeft)};

  types::ase sink_ase(0, 0, types::kLeAudioDirectionSink);
  sink_ase.active = true;
  device->ases_.push_back(sink_ase);

  types::ase source_ase(0, 0, types::kLeAudioDirectionSource);
  source_ase.active = true;
  device->ases_.push_back(source_ase);

  types::PublishedAudioCapabilities pacs;
  pacs.push_back(std::make_tuple(types::hdl_pair{},
                                 std::vector<types::acs_ac_record>{types::acs_ac_record{}}));
  device->snk_pacs_ = pacs;
  device->src_pacs_ = pacs;

  group->AddNode(device);
  group->ReloadAudioLocations();
  return device;
}

TEST_F(ConfigIdManagerTest, StartStop) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(4));

  ConfigIdManager::GetInstance()->Start();
  ConfigIdManager::GetInstance()->Stop();
}

TEST_F(ConfigIdManagerTest, Start_MultipleTimes_CallGetCisUpdateCapabilitiesOnce) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(4));

  ConfigIdManager::GetInstance()->Start();
  // Second start should be a no-op due to is_running_ guard
  ConfigIdManager::GetInstance()->Start();

  ConfigIdManager::GetInstance()->Stop();
}

TEST_F(ConfigIdManagerTest, IpuDisabled) {
  set_com_android_bluetooth_flags_core_ipu_support(false);
  bluetooth::os::SetSystemProperty("bluetooth.le_audio.ipu.enabled", "false");
  LeAudioDeviceGroup::ClearIsIpuEnabledCacheForTest();

  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).Times(0);

  ConfigIdManager::GetInstance()->Start();
}

TEST_F(ConfigIdManagerTest, AcquireConfigEntry_Success) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);
  auto config1 = CreateDummyConfig("Config1", 10000, 1);  // 10ms, low latency
  auto config1_copy = CreateDummyConfig("Config1", 10000, 1);
  auto config2 = CreateDummyConfig("Config2", 20000, 2);  // 20ms, balanced

  // 1. Acquire for Config1 (First time)
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));

  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(*entry1->config_id, 0);
  EXPECT_EQ(entry1->tl_group_id, 0);
  EXPECT_EQ(entry1->state, types::ConfigIdState::INITIAL);

  // 2. Acquire for Config1 again (should return same entry)
  // We need to simulate that the cache still has it.
  // UpdateAudioSetConfigurationCache will return false if config hasn't changed.
  // But we need to mock GetCodecConfig to return the same config again if it is called.
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1_copy))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

  auto entry1_again = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1_again.has_value());
  EXPECT_EQ(*entry1_again->config_id, 0);
  EXPECT_EQ(entry1_again->tl_group_id, 0);

  // 3. Acquire for Config2 (New config)
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config2))));

  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);

  auto entry2 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry2.has_value());
  EXPECT_EQ(*entry2->config_id, 1);
  EXPECT_EQ(entry2->tl_group_id, 1);  // Different TL parameters, different TL group ID
}

TEST_F(ConfigIdManagerTest, AcquireConfigEntry_Limits) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);
  auto config1 = CreateDummyConfig("Config1", 10000, 1);
  auto config2 = CreateDummyConfig("Config2", 20000, 2);
  auto config3 = CreateDummyConfig("Config3", 30000, 3);

  // Acquire Config1 -> ID 0
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(*entry1->config_id, 0);

  // Acquire Config2 -> ID 1
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config2))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);
  auto entry2 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry2.has_value());
  EXPECT_EQ(*entry2->config_id, 1);

  // Acquire Config3 -> Should fail (limit is 2)
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config3))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::GAME);
  group.SetConfigurationContextType(types::LeAudioContextType::GAME);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::GAME);
  auto entry3 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  EXPECT_FALSE(entry3.has_value());
}

TEST_F(ConfigIdManagerTest, AcquireConfigEntry_SameTlGroup) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);

  // Both configs have same TL parameters (10ms, low latency)
  auto config1 = CreateDummyConfig("Config1", 10000, 1);
  auto config2 = CreateDummyConfig("Config2", 10000, 1);

  // Acquire Config1 -> ID 0, TL Group 0
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(entry1->config_id, 0);
  EXPECT_EQ(entry1->tl_group_id, 0);

  // Acquire Config2 -> ID 1, TL Group 0 (Same TL Group!)
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config2))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);
  auto entry2 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry2.has_value());
  EXPECT_EQ(entry2->config_id, 1);
  EXPECT_EQ(entry2->tl_group_id, 0);
}
TEST_F(ConfigIdManagerTest, AcquireConfigEntry_TlGroupLimits) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(33));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);

  for (int i = 0; i < 32; i++) {
    auto config_name = "Config" + std::to_string(i);
    auto config = CreateDummyConfig(config_name, 10000 + i * 1000, 1);
    EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
            .WillOnce(Return(::testing::ByMove(std::move(config))));
    group.InvalidateCachedConfigurations();
    group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
    group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
    group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

    auto entry = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
    ASSERT_TRUE(entry.has_value());
    EXPECT_EQ(entry->config_id, i);
    EXPECT_EQ(entry->tl_group_id, i);
  }

  auto config33 = CreateDummyConfig("Config33", 50000, 1);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config33))));
  group.InvalidateCachedConfigurations();
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

  auto entry33 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  EXPECT_FALSE(entry33.has_value());
}

TEST_F(ConfigIdManagerTest, Reset) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);
  auto config1 = CreateDummyConfig("Config1", 10000, 1);

  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(*entry1->config_id, 0);

  // Reset
  ConfigIdManager::GetInstance()->ResetConfigId();

  // Acquire same config again -> should get ID 0 again (it was cleared)
  auto config1_retry = CreateDummyConfig("Config1", 10000, 1);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1_retry))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  auto entry1_retry = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1_retry.has_value());
  EXPECT_EQ(*entry1_retry->config_id, 0);
}

TEST_F(ConfigIdManagerTest, AcquireConfigEntry_NullConfig) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);

  // Do not populate configuration cache (so GetActiveConfiguration returns nullptr)
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);

  auto entry = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  EXPECT_FALSE(entry.has_value());
}

TEST_F(ConfigIdManagerTest, SetCisConfigIdState_Mono_TransitionsToCreatedOnCisCreated) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);

  // Allocate ID 0 (default configuration) first.
  auto config0 = CreateDummyConfig("Config0", 10000, 1);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config0))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);

  // Configure CIG and device ASEs to allow generating a CIS handle (0x0041).
  auto config1 = CreateDummyConfig("Config1", 20000, 2);
  group.cig.SetState(types::CigState::CREATED);
  ON_CALL(*MockCodecManager::GetInstance(), GetCodecLocation())
          .WillByDefault(Return(types::CodecLocation::HOST));

  // Configure device ASEs
  uint8_t active_ase_cnt = 0;
  types::AudioLocations group_audio_locations = 0;
  dummy_device->ConfigureAses(config1.get(), 1, bluetooth::le_audio::types::kLeAudioDirectionSink,
                              types::LeAudioContextType::MEDIA, &active_ase_cnt,
                              group_audio_locations,
                              types::AudioContexts(types::LeAudioContextType::MEDIA), {}, false);

  // Now GenerateCisIds should find the ASE and generate a CIS.
  group.cig.GenerateCisIds(types::LeAudioContextType::MEDIA);
  EXPECT_EQ(group.cig.GetCises().size(), 1u);  // Should have 1 CIS

  group.cig.AssignCisIds(dummy_device.get());

  // Now assign connection handle to the CIS
  std::vector<uint16_t> conn_handles = {0x0041};
  group.cig.AssignCisConnHandles(conn_handles);
  EXPECT_EQ(group.cig.GetCises().at(0).conn_handle, 0x0041);

  group.AssignCisConnHandlesToAses();

  // Now CIG state is CREATED, and we have a CIS with handle 0x0041.
  // Acquire Config1 -> should get ID 1 (since ID 0 is taken).
  // It should populate cis_handle_states with 0x0041 -> INITIAL.
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);

  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(*entry1->config_id, 1);
  EXPECT_EQ(entry1->state, types::ConfigIdState::INITIAL);

  // Verify GetConfigIdState is INITIAL
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(1), types::ConfigIdState::INITIAL);

  // Now set CIS state to CREATED
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 1, types::ConfigIdState::CREATED,
                                                      0x0041);

  // Since there is only one CIS, the overall state should transition to CREATED
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(1), types::ConfigIdState::CREATED);
}

TEST_F(ConfigIdManagerTest,
       SetCisConfigIdState_StereoLateJoin_TransitionsToActiveOnFirstCisConnection) {
  EXPECT_CALL(mock_csis_client_, GetDesiredSize(_)).WillRepeatedly(Return(2));
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto device1 = AddDummyDevice(&group, RawAddress::FromString("00:11:22:33:44:55").value());
  auto device2 = AddDummyDevice(&group, RawAddress::FromString("00:11:22:33:44:66").value());
  device2->audio_locations_.sink = types::hdl_pair_wrapper<types::AudioLocations>{
          .handles = {},
          .value = types::AudioLocations(codec_spec_conf::kLeAudioLocationFrontRight)};
  device2->audio_locations_.source = types::hdl_pair_wrapper<types::AudioLocations>{
          .handles = {},
          .value = types::AudioLocations(codec_spec_conf::kLeAudioLocationFrontRight)};
  group.ReloadAudioLocations();

  // Allocate ID 0 (default configuration) first.
  auto config0 = CreateDummyConfig("Config0", 10000, 1);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config0))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);

  // Configure CIG and device ASEs to allow generating 2 CIS handles (0x0041, 0x0042).
  auto config1 = CreateDummyConfig("Config1", 20000, 2);
  group.cig.SetState(types::CigState::CREATED);
  ON_CALL(*MockCodecManager::GetInstance(), GetCodecLocation())
          .WillByDefault(Return(types::CodecLocation::HOST));

  // Configure device 1 ASE (Sink)
  uint8_t active_ase_cnt = 0;
  types::AudioLocations group_audio_locations = 0;
  device1->ConfigureAses(config1.get(), 1, bluetooth::le_audio::types::kLeAudioDirectionSink,
                         types::LeAudioContextType::MEDIA, &active_ase_cnt, group_audio_locations,
                         types::AudioContexts(types::LeAudioContextType::MEDIA), {}, false);

  // Configure device 2 ASE (Sink)
  device2->ConfigureAses(config1.get(), 1, bluetooth::le_audio::types::kLeAudioDirectionSink,
                         types::LeAudioContextType::MEDIA, &active_ase_cnt, group_audio_locations,
                         types::AudioContexts(types::LeAudioContextType::MEDIA), {}, false);

  // Now GenerateCisIds should find the ASEs and generate 2 CISes.
  group.cig.GenerateCisIds(types::LeAudioContextType::MEDIA);
  EXPECT_EQ(group.cig.GetCises().size(), 2u);  // Should have 2 CISes

  group.cig.AssignCisIds(device1.get());
  group.cig.AssignCisIds(device2.get());

  // Now assign connection handles
  std::vector<uint16_t> conn_handles = {0x0041, 0x0042};
  group.cig.AssignCisConnHandles(conn_handles);
  EXPECT_EQ(group.cig.GetCises().at(0).conn_handle, 0x0041);
  EXPECT_EQ(group.cig.GetCises().at(1).conn_handle, 0x0042);

  group.AssignCisConnHandlesToAses();

  // Acquire Config1 -> should get ID 1.
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);

  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(*entry1->config_id, 1);
  EXPECT_EQ(entry1->state, types::ConfigIdState::INITIAL);

  // Set CIS 1 (0x0041) to ACTIVE.
  // Since it is ACTIVE state, we check cis_state.
  device1->ases_.at(0).cis_state = types::CisState::CONNECTED;
  device2->ases_.at(0).cis_state = types::CisState::IDLE;

  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 1, types::ConfigIdState::ACTIVE,
                                                      0x0041);

  // Due to "late join" design, we skip non-connected CISes (CIS 2).
  // So overall state should transition to ACTIVE when CIS 1 is ACTIVE.
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(1), types::ConfigIdState::ACTIVE);

  // Now set CIS 2 (0x0042) to ACTIVE.
  device2->ases_.at(0).cis_state = types::CisState::CONNECTED;
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 1, types::ConfigIdState::ACTIVE,
                                                      0x0042);
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(1), types::ConfigIdState::ACTIVE);
}

TEST_F(ConfigIdManagerTest,
       SetCisConfigIdState_StereoUpdate_TransitionsToPendingUpdateWhenOtherCisDisconnects) {
  EXPECT_CALL(mock_csis_client_, GetDesiredSize(_)).WillRepeatedly(Return(2));
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto device1 = AddDummyDevice(&group, RawAddress::FromString("00:11:22:33:44:55").value());
  auto device2 = AddDummyDevice(&group, RawAddress::FromString("00:11:22:33:44:66").value());
  device2->audio_locations_.sink = types::hdl_pair_wrapper<types::AudioLocations>{
          .handles = {},
          .value = types::AudioLocations(codec_spec_conf::kLeAudioLocationFrontRight)};
  device2->audio_locations_.source = types::hdl_pair_wrapper<types::AudioLocations>{
          .handles = {},
          .value = types::AudioLocations(codec_spec_conf::kLeAudioLocationFrontRight)};
  group.ReloadAudioLocations();

  // Allocate ID 0 (default configuration) first.
  auto config0 = CreateDummyConfig("Config0", 10000, 1);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config0))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);

  // Configure CIG and device ASEs to allow generating 2 CIS handles (0x0041, 0x0042).
  auto config1 = CreateDummyConfig("Config1", 20000, 2);
  group.cig.SetState(types::CigState::CREATED);
  ON_CALL(*MockCodecManager::GetInstance(), GetCodecLocation())
          .WillByDefault(Return(types::CodecLocation::HOST));

  // Configure device 1 ASE (Sink)
  uint8_t active_ase_cnt = 0;
  types::AudioLocations group_audio_locations = 0;
  device1->ConfigureAses(config1.get(), 1, bluetooth::le_audio::types::kLeAudioDirectionSink,
                         types::LeAudioContextType::MEDIA, &active_ase_cnt, group_audio_locations,
                         types::AudioContexts(types::LeAudioContextType::MEDIA), {}, false);

  // Configure device 2 ASE (Sink)
  device2->ConfigureAses(config1.get(), 1, bluetooth::le_audio::types::kLeAudioDirectionSink,
                         types::LeAudioContextType::MEDIA, &active_ase_cnt, group_audio_locations,
                         types::AudioContexts(types::LeAudioContextType::MEDIA), {}, false);

  // Now GenerateCisIds should find the ASEs and generate 2 CISes.
  group.cig.GenerateCisIds(types::LeAudioContextType::MEDIA);
  group.cig.AssignCisIds(device1.get());
  group.cig.AssignCisIds(device2.get());
  group.cig.AssignCisConnHandles({0x0041, 0x0042});
  group.AssignCisConnHandlesToAses();

  // Acquire Config1 -> should get ID 1.
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);

  auto entry1 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1.has_value());
  EXPECT_EQ(entry1->state, types::ConfigIdState::INITIAL);

  // Set CIS states to CONNECTED (since update is for active stream)
  device1->ases_.at(0).cis_state = types::CisState::CONNECTED;
  device2->ases_.at(0).cis_state = types::CisState::CONNECTED;

  // Set CIS 1 (0x0041) to PENDING_UPDATE.
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 1,
                                                      types::ConfigIdState::PENDING_UPDATE, 0x0041);

  // Since device 2 is still connected and its CIS state is not PENDING_UPDATE,
  // the overall state should remain INITIAL.
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(1), types::ConfigIdState::INITIAL);

  // Now simulate device 2 disconnecting.
  device2->connection_state_ = DeviceConnectState::DISCONNECTED;
  device2->ases_.at(0).cis_state = types::CisState::IDLE;

  // Trigger state check again by updating CIS 1 (or just calling it again).
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 1,
                                                      types::ConfigIdState::PENDING_UPDATE, 0x0041);

  // Since device 2 is disconnected, it should be skipped in the else block.
  // The overall state should transition to PENDING_UPDATE.
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(1),
            types::ConfigIdState::PENDING_UPDATE);
}

TEST_F(ConfigIdManagerTest, SetCisConfigIdState_NullGroup_NoCrash) {
  ConfigIdManager::GetInstance()->Start();
  ConfigIdManager::GetInstance()->SetCisConfigIdState(nullptr, 0, types::ConfigIdState::CREATED,
                                                      0x0001);
}

TEST_F(ConfigIdManagerTest, SetCisConfigIdState_InvalidConfigId_NoCrash) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();
  LeAudioDeviceGroup group(1);
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 2, types::ConfigIdState::CREATED,
                                                      0x0001);
}

TEST_F(ConfigIdManagerTest, SetCisConfigIdState_InvalidConnectionHandle_NoCrash) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();
  LeAudioDeviceGroup group(1);
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 0, types::ConfigIdState::CREATED,
                                                      kInvalidCisConnHandle);
}

TEST_F(ConfigIdManagerTest, SetCisConfigIdState_AddHandleWithInvalidState_Rejected) {
  EXPECT_CALL(mock_csis_client_, GetDesiredSize(_)).WillRepeatedly(Return(1));
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto device = AddDummyDevice(&group, RawAddress::FromString("00:11:22:33:44:55").value());
  auto config0 = CreateDummyConfig("Config0", 10000, 1);
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config0))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);
  auto entry = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry.has_value());
  EXPECT_EQ(*entry->config_id, 0);
  EXPECT_EQ(entry->state, types::ConfigIdState::INITIAL);

  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 0, types::ConfigIdState::ACTIVE,
                                                      0x0001);
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(0), types::ConfigIdState::INITIAL);
}

TEST_F(ConfigIdManagerTest, GetConfigIdState_InvalidConfigId_ReturnsUnknown) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(2));
  ConfigIdManager::GetInstance()->Start();
  EXPECT_EQ(ConfigIdManager::GetInstance()->GetConfigIdState(2), types::ConfigIdState::UNKNOWN);
}

TEST_F(ConfigIdManagerTest, AcquireAbrConfigEntry_SameGroup) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(4));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);
  auto config1 = CreateDummyConfig("Config1", 10000, 1);

  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

  // 1. Acquire default config -> should get group ID 0
  auto entry_default = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry_default.has_value());
  EXPECT_EQ(entry_default->tl_group_id, 0);

  // 2. Acquire ABR config 1 (SDU 155) -> should get group ID 0 (same group!)
  types::BidirectionalPair<uint16_t> abr_sdu_1 = {.sink = 155, .source = 0};
  auto entry_abr1 = ConfigIdManager::GetInstance()->AcquireAbrConfigEntry(&group, abr_sdu_1);
  ASSERT_TRUE(entry_abr1.has_value());
  EXPECT_EQ(entry_abr1->tl_group_id, 0);

  // 3. Acquire ABR config 2 (SDU 100) -> should get group ID 0 (same group!)
  types::BidirectionalPair<uint16_t> abr_sdu_2 = {.sink = 100, .source = 0};
  auto entry_abr2 = ConfigIdManager::GetInstance()->AcquireAbrConfigEntry(&group, abr_sdu_2);
  ASSERT_TRUE(entry_abr2.has_value());
  EXPECT_EQ(entry_abr2->tl_group_id, 0);
}

TEST_F(ConfigIdManagerTest, IsValidAbrUpdate_BackToDefault) {
  EXPECT_CALL(*hci::testing::mock_controller_, GetCisUpdateCapabilities()).WillOnce(Return(4));
  ConfigIdManager::GetInstance()->Start();

  LeAudioDeviceGroup group(1);
  auto dummy_device = AddDummyDevice(&group);

  // 1. Initialize default config (ID 0)
  auto config0 = CreateDummyConfig("Config0", 10000, 1);
  config0->confs.sink[0].qos.maxSdu = 120;  // Default SDU: sink=120, source=0

  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config0))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.SetConfigurationContextType(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

  ConfigIdManager::GetInstance()->InitDefaultConfigEntry(&group);

  // Transition config_id 0 to CREATED (required for IsValidAbrUpdate)
  ConfigIdManager::GetInstance()->SetCisConfigIdState(&group, 0, types::ConfigIdState::CREATED,
                                                      0x0041);

  // 2. Acquire ABR config (ID 1) with SDU 100
  types::BidirectionalPair<uint16_t> abr_sdu = {.sink = 100, .source = 0};
  auto entry_abr = ConfigIdManager::GetInstance()->AcquireAbrConfigEntry(&group, abr_sdu);
  ASSERT_TRUE(entry_abr.has_value());
  EXPECT_EQ(*entry_abr->config_id, 1);

  // Update group's active SDU
  group.SetCurrentActiveSdu(abr_sdu);

  // 3. Validate update back to default config (ID 0) with SDU 120
  types::BidirectionalPair<uint16_t> event_sdu = {.sink = 120, .source = 0};

  // With the fix, this should be true because config_id 0 stored SDU is (120, 0)
  EXPECT_TRUE(ConfigIdManager::GetInstance()->IsValidAbrUpdate(&group, 0, event_sdu));

  // Validation with wrong SDU should still fail
  types::BidirectionalPair<uint16_t> wrong_sdu = {.sink = 99, .source = 0};
  EXPECT_FALSE(ConfigIdManager::GetInstance()->IsValidAbrUpdate(&group, 0, wrong_sdu));
}

}  // namespace
}  // namespace bluetooth::le_audio
