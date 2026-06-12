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
#include "test/mock/mock_main_shim_entry.h"

using ::testing::_;
using ::testing::NiceMock;
using ::testing::Return;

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
    hci::testing::mock_controller_ = std::make_unique<NiceMock<hci::testing::MockController>>();
    std::vector<bluetooth::le_audio::btle_audio_codec_config_t> offloading_preference;
    CodecManager::GetInstance()->Start(offloading_preference);

    bluetooth::manager::SetMockBtmInterface(&mock_btm_interface_);
    ON_CALL(mock_btm_interface_, AclPeerSupportsCisParameterUpdate(_)).WillByDefault(Return(true));
  }

  void TearDown() override {
    bluetooth::manager::SetMockBtmInterface(nullptr);
    ConfigIdManager::GetInstance()->Stop();
    CodecManager::GetInstance()->Stop();
    hci::testing::mock_controller_.reset();
  }

  NiceMock<bluetooth::manager::MockBtmInterface> mock_btm_interface_;
};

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
  auto config1 = CreateDummyConfig("Config1", 10000, 1);
  auto config1_copy = CreateDummyConfig("Config1", 10000, 1);
  auto config2 = CreateDummyConfig("Config2", 20000, 2);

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

  // 2. Acquire for Config1 again
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config1_copy))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::MEDIA);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::MEDIA);

  auto entry1_again = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry1_again.has_value());
  EXPECT_EQ(*entry1_again->config_id, 0);
  EXPECT_EQ(entry1_again->tl_group_id, 0);

  // 3. Acquire for Config2
  EXPECT_CALL(*MockCodecManager::GetInstance(), GetCodecConfig(_, _))
          .WillOnce(Return(::testing::ByMove(std::move(config2))));
  group.UpdateAudioSetConfigurationCache(types::LeAudioContextType::CONVERSATIONAL);
  group.SetConfigurationContextType(types::LeAudioContextType::CONVERSATIONAL);
  group.stream_conf.conf = group.GetConfiguration(types::LeAudioContextType::CONVERSATIONAL);

  auto entry2 = ConfigIdManager::GetInstance()->AcquireConfigEntry(&group);
  ASSERT_TRUE(entry2.has_value());
  EXPECT_EQ(*entry2->config_id, 1);
  EXPECT_EQ(entry2->tl_group_id, 1);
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

  // Acquire Config3 -> Should fail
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

  ConfigIdManager::GetInstance()->ResetConfigId();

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

}  // namespace
}  // namespace bluetooth::le_audio
