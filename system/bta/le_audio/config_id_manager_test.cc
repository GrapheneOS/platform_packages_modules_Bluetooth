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
#include "mock_codec_manager.h"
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
  }

  void TearDown() override {
    ConfigIdManager::GetInstance()->Stop();
    CodecManager::GetInstance()->Stop();
    hci::testing::mock_controller_.reset();
  }
};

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

}  // namespace
}  // namespace bluetooth::le_audio
