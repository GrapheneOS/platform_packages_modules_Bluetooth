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

#include "stack/include/a2dp_hardware_codec_manager.h"

#include <gtest/gtest.h>
#include <string.h>

#include "a2dp_constants.h"

using namespace bluetooth;
using namespace bluetooth::a2dp;

namespace {

class TestHardwareCodecManager : public HardwareCodecManager {
public:
  TestHardwareCodecManager() = default;

  std::optional<btav_a2dp_codec_index_t> AssignSourceCodecIndexForTest(CodecId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return AssignSourceCodecIndex(id);
  }

  std::optional<btav_a2dp_codec_index_t> AssignSinkCodecIndexForTest(CodecId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return AssignSinkCodecIndex(id);
  }

  btav_a2dp_codec_index_t GetNextExtSourceIndex() {
    std::lock_guard<std::mutex> lock(mutex_);
    return next_ext_source_index_;
  }

  btav_a2dp_codec_index_t GetNextExtSinkIndex() {
    std::lock_guard<std::mutex> lock(mutex_);
    return next_ext_sink_index_;
  }

  void SetNextExtSourceIndex(btav_a2dp_codec_index_t idx) {
    std::lock_guard<std::mutex> lock(mutex_);
    next_ext_source_index_ = idx;
  }

  void SetNextExtSinkIndex(btav_a2dp_codec_index_t idx) {
    std::lock_guard<std::mutex> lock(mutex_);
    next_ext_sink_index_ = idx;
  }
};

class HardwareCodecManagerTest : public ::testing::Test {
protected:
  void SetUp() override {}

  btav_a2dp_codec_info_t MakeCodecInfo(CodecId id, const std::string& name) {
    btav_a2dp_codec_info_t info = {
            .codec_id = id,
            .media_codec_capabilities = {10},
            .codec_capabilities =
                    {
                            .sample_rate = BTAV_A2DP_CODEC_SAMPLE_RATE_44100,
                            .bits_per_sample = BTAV_A2DP_CODEC_BITS_PER_SAMPLE_16,
                            .channel_mode = BTAV_A2DP_CODEC_CHANNEL_MODE_STEREO,
                    },
    };
    info.name = name;
    return info;
  }

  TestHardwareCodecManager manager_;
};

}  // namespace

TEST_F(HardwareCodecManagerTest, InitialStateIsEmpty) {
  EXPECT_FALSE(manager_.HasSourceCodecs());
  EXPECT_FALSE(manager_.HasSinkCodecs());
  EXPECT_FALSE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC));
}

TEST_F(HardwareCodecManagerTest, InitializeStandardCodecsCorrectly) {
  btav_a2dp_hal_provider_info_t hal_info;
  hal_info.source_codecs.push_back(MakeCodecInfo(CodecId::SBC, "SBC"));
  hal_info.source_codecs.push_back(MakeCodecInfo(CodecId::AAC, "AAC"));
  hal_info.source_codecs.push_back(MakeCodecInfo(CodecId::LHDCV5, "LHDCv5"));

  hal_info.sink_codecs.push_back(MakeCodecInfo(CodecId::SBC, "SBC_SINK"));

  manager_.Initialize(hal_info);

  EXPECT_TRUE(manager_.HasSourceCodecs());
  EXPECT_TRUE(manager_.HasSinkCodecs());
  EXPECT_TRUE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC));
  EXPECT_TRUE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC));
  EXPECT_TRUE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_LHDCV5));
  EXPECT_TRUE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SINK_SBC));

  auto index_opt = manager_.SourceCodecIndex(CodecId::LHDCV5);
  ASSERT_TRUE(index_opt.has_value());
  EXPECT_EQ(index_opt.value(), BTAV_A2DP_CODEC_INDEX_SOURCE_LHDCV5);
}

TEST_F(HardwareCodecManagerTest, DynamicExtensionIndicesAssignedWithoutCollisions) {
  btav_a2dp_hal_provider_info_t hal_info;
  // Using distinct custom CodecId values to trigger unassigned dynamic mapping
  auto custom_id_1 = static_cast<CodecId>(VendorCodecId(0x0011, 0x2233));
  auto custom_id_2 = static_cast<CodecId>(VendorCodecId(0x0011, 0x4455));

  hal_info.source_codecs.push_back(MakeCodecInfo(custom_id_1, "VendorCustom1"));
  hal_info.source_codecs.push_back(MakeCodecInfo(custom_id_2, "VendorCustom2"));

  manager_.Initialize(hal_info);

  auto idx1 = manager_.SourceCodecIndex(custom_id_1);
  auto idx2 = manager_.SourceCodecIndex(custom_id_2);

  ASSERT_TRUE(idx1.has_value());
  ASSERT_TRUE(idx2.has_value());

  // Assert post-increment fixed index assignments map deterministically
  EXPECT_EQ(idx1.value(), BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN);
  EXPECT_EQ(idx2.value(),
            static_cast<btav_a2dp_codec_index_t>(BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN + 1));
  EXPECT_NE(idx1.value(), idx2.value());
}

TEST_F(HardwareCodecManagerTest, CodecCapabilitiesAreRetrievedSafely) {
  btav_a2dp_hal_provider_info_t hal_info;
  hal_info.source_codecs.push_back(MakeCodecInfo(CodecId::AAC, "AAC"));
  manager_.Initialize(hal_info);

  CodecId retrieved_id;
  btav_a2dp_codec_config_t retrieved_config;
  uint8_t retrieved_buf[AVDT_CODEC_SIZE];

  EXPECT_TRUE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC, &retrieved_id,
                                         retrieved_buf, &retrieved_config));
  EXPECT_EQ(retrieved_id, CodecId::AAC);
  EXPECT_EQ(retrieved_config.sample_rate, BTAV_A2DP_CODEC_SAMPLE_RATE_44100);
}

TEST_F(HardwareCodecManagerTest, SinkDynamicExtensionIndicesAssignedWithoutCollisions) {
  btav_a2dp_hal_provider_info_t hal_info;
  auto custom_id_1 = static_cast<CodecId>(VendorCodecId(0x0012, 0x3344));
  auto custom_id_2 = static_cast<CodecId>(VendorCodecId(0x0012, 0x5566));

  hal_info.sink_codecs.push_back(MakeCodecInfo(custom_id_1, "VendorSinkCustom1"));
  hal_info.sink_codecs.push_back(MakeCodecInfo(custom_id_2, "VendorSinkCustom2"));

  manager_.Initialize(hal_info);

  auto idx1 = manager_.SinkCodecIndex(custom_id_1);
  auto idx2 = manager_.SinkCodecIndex(custom_id_2);

  ASSERT_TRUE(idx1.has_value());
  ASSERT_TRUE(idx2.has_value());

  EXPECT_EQ(idx1.value(), BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN);
  EXPECT_EQ(idx2.value(),
            static_cast<btav_a2dp_codec_index_t>(BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN + 1));
  EXPECT_NE(idx1.value(), idx2.value());
}

TEST_F(HardwareCodecManagerTest, CodecCapabilitiesResilientToPartialNullPointers) {
  btav_a2dp_hal_provider_info_t hal_info;
  hal_info.source_codecs.push_back(MakeCodecInfo(CodecId::SBC, "SBC"));
  manager_.Initialize(hal_info);

  // Assert retrieving capabilities passing only a subset of output pointers
  EXPECT_TRUE(
          manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC, nullptr, nullptr, nullptr));

  CodecId retrieved_id;
  EXPECT_TRUE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC, &retrieved_id, nullptr,
                                         nullptr));
  EXPECT_EQ(retrieved_id, CodecId::SBC);
}

TEST_F(HardwareCodecManagerTest, MultipleSequentialInitializeCallsSafelyReassignScope) {
  btav_a2dp_hal_provider_info_t hal_info_1;
  hal_info_1.source_codecs.push_back(MakeCodecInfo(CodecId::SBC, "SBC"));
  manager_.Initialize(hal_info_1);
  EXPECT_TRUE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC));

  // Re-initialize with a completely different set of capabilities
  btav_a2dp_hal_provider_info_t hal_info_2;
  hal_info_2.source_codecs.push_back(MakeCodecInfo(CodecId::AAC, "AAC"));
  manager_.Initialize(hal_info_2);

  EXPECT_FALSE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC));
  EXPECT_TRUE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC));
}

TEST_F(HardwareCodecManagerTest, GracefullyRejectsOutOfBoundsAndUnknownQueries) {
  EXPECT_FALSE(manager_.SupportsCodec(BTAV_A2DP_CODEC_INDEX_MAX));
  EXPECT_FALSE(manager_.GetCodecInfo(BTAV_A2DP_CODEC_INDEX_MAX).has_value());
  EXPECT_FALSE(manager_.SourceCodecIndex(nullptr).has_value());
  EXPECT_FALSE(manager_.SinkCodecIndex(nullptr).has_value());
  EXPECT_EQ(manager_.CodecIndexStr(BTAV_A2DP_CODEC_INDEX_MAX), "");
}

TEST_F(HardwareCodecManagerTest, CodecCapabilitiesPopulateOutParametersAndMemcpy) {
  btav_a2dp_hal_provider_info_t hal_info;
  btav_a2dp_codec_info_t custom_info = MakeCodecInfo(CodecId::AAC, "AAC");
  for (int i = 0; i < AVDT_CODEC_SIZE; ++i) {
    custom_info.media_codec_capabilities[i] = static_cast<uint8_t>(0x10 + i);
  }
  custom_info.codec_capabilities.codec_priority = BTAV_A2DP_CODEC_PRIORITY_HIGHEST;
  custom_info.codec_capabilities.codec_specific_1 = 42;
  custom_info.codec_capabilities.codec_specific_2 = 100;
  custom_info.codec_capabilities.codec_specific_3 = 200;
  custom_info.codec_capabilities.codec_specific_4 = 300;
  custom_info.codec_capabilities.audio_context = BTAV_A2DP_CODEC_AUDIO_CONTEXT_MEDIA;

  hal_info.source_codecs.push_back(custom_info);
  manager_.Initialize(hal_info);

  CodecId retrieved_id = CodecId::SBC;
  btav_a2dp_codec_config_t retrieved_config{};
  uint8_t retrieved_buf[AVDT_CODEC_SIZE] = {0};

  EXPECT_TRUE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC, &retrieved_id,
                                         retrieved_buf, &retrieved_config));

  EXPECT_EQ(retrieved_id, CodecId::AAC);
  EXPECT_EQ(retrieved_config.codec_type, BTAV_A2DP_CODEC_INDEX_SOURCE_AAC);
  EXPECT_EQ(retrieved_config.codec_priority, BTAV_A2DP_CODEC_PRIORITY_HIGHEST);
  EXPECT_EQ(retrieved_config.sample_rate, BTAV_A2DP_CODEC_SAMPLE_RATE_44100);
  EXPECT_EQ(retrieved_config.bits_per_sample, BTAV_A2DP_CODEC_BITS_PER_SAMPLE_16);
  EXPECT_EQ(retrieved_config.channel_mode, BTAV_A2DP_CODEC_CHANNEL_MODE_STEREO);
  EXPECT_EQ(retrieved_config.codec_specific_1, 42);
  EXPECT_EQ(retrieved_config.codec_specific_2, 100);
  EXPECT_EQ(retrieved_config.codec_specific_3, 200);
  EXPECT_EQ(retrieved_config.codec_specific_4, 300);
  EXPECT_EQ(retrieved_config.audio_context, BTAV_A2DP_CODEC_AUDIO_CONTEXT_MEDIA);

  for (int i = 0; i < AVDT_CODEC_SIZE; ++i) {
    EXPECT_EQ(retrieved_buf[i], static_cast<uint8_t>(0x10 + i));
  }
}

TEST_F(HardwareCodecManagerTest, Initialize_SourceCodecOverflow) {
  btav_a2dp_hal_provider_info_t hal_info;

  std::vector<CodecId> custom_source_ids;
  for (int i = 0; i < 5; ++i) {
    custom_source_ids.push_back(
            static_cast<CodecId>(VendorCodecId(0x0011, static_cast<uint16_t>(0x1000 + i))));
    hal_info.source_codecs.push_back(
            MakeCodecInfo(custom_source_ids[i], "VendorSourceCustom" + std::to_string(i)));
  }

  manager_.Initialize(hal_info);

  for (int i = 0; i < 4; ++i) {
    auto idx = manager_.SourceCodecIndex(custom_source_ids[i]);
    ASSERT_TRUE(idx.has_value());
    EXPECT_EQ(idx.value(),
              static_cast<btav_a2dp_codec_index_t>(BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN + i));
    EXPECT_TRUE(manager_.SupportsCodec(idx.value()));
  }

  auto idx_source_5 = manager_.SourceCodecIndex(custom_source_ids[4]);
  EXPECT_FALSE(idx_source_5.has_value());
}

TEST_F(HardwareCodecManagerTest, Initialize_SinkCodecOverflow) {
  btav_a2dp_hal_provider_info_t hal_info;

  std::vector<CodecId> custom_sink_ids;
  for (int i = 0; i < 5; ++i) {
    custom_sink_ids.push_back(
            static_cast<CodecId>(VendorCodecId(0x0012, static_cast<uint16_t>(0x2000 + i))));
    hal_info.sink_codecs.push_back(
            MakeCodecInfo(custom_sink_ids[i], "VendorSinkCustom" + std::to_string(i)));
  }

  manager_.Initialize(hal_info);

  for (int i = 0; i < 4; ++i) {
    auto idx = manager_.SinkCodecIndex(custom_sink_ids[i]);
    ASSERT_TRUE(idx.has_value());
    EXPECT_EQ(idx.value(),
              static_cast<btav_a2dp_codec_index_t>(BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN + i));
    EXPECT_TRUE(manager_.SupportsCodec(idx.value()));
  }

  auto idx_sink_5 = manager_.SinkCodecIndex(custom_sink_ids[4]);
  EXPECT_FALSE(idx_sink_5.has_value());
}

TEST_F(HardwareCodecManagerTest, AssignSourceCodecIndex_StaticAndDynamicMapping) {
  // Test static source codec mappings
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::SBC), BTAV_A2DP_CODEC_INDEX_SOURCE_SBC);
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::AAC), BTAV_A2DP_CODEC_INDEX_SOURCE_AAC);
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::APTX),
            BTAV_A2DP_CODEC_INDEX_SOURCE_APTX);
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::APTX_HD),
            BTAV_A2DP_CODEC_INDEX_SOURCE_APTX_HD);
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::LDAC),
            BTAV_A2DP_CODEC_INDEX_SOURCE_LDAC);
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::OPUS),
            BTAV_A2DP_CODEC_INDEX_SOURCE_OPUS);
  EXPECT_EQ(manager_.AssignSourceCodecIndexForTest(CodecId::LHDCV5),
            BTAV_A2DP_CODEC_INDEX_SOURCE_LHDCV5);

  // Test dynamic mappings and post-increment
  auto custom_id_1 = static_cast<CodecId>(VendorCodecId(0x0011, 0x0001));
  auto custom_id_2 = static_cast<CodecId>(VendorCodecId(0x0011, 0x0002));

  EXPECT_EQ(manager_.GetNextExtSourceIndex(), BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN);

  auto res1 = manager_.AssignSourceCodecIndexForTest(custom_id_1);
  ASSERT_TRUE(res1.has_value());
  EXPECT_EQ(res1.value(), BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN);
  EXPECT_EQ(manager_.GetNextExtSourceIndex(), BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN + 1);

  auto res2 = manager_.AssignSourceCodecIndexForTest(custom_id_2);
  ASSERT_TRUE(res2.has_value());
  EXPECT_EQ(res2.value(), BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN + 1);
  EXPECT_EQ(manager_.GetNextExtSourceIndex(), BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MIN + 2);

  // Verify out-of-bounds boundary
  manager_.SetNextExtSourceIndex(BTAV_A2DP_CODEC_INDEX_SOURCE_EXT_MAX);
  EXPECT_FALSE(manager_.AssignSourceCodecIndexForTest(custom_id_1).has_value());
}

TEST_F(HardwareCodecManagerTest, AssignSinkCodecIndex_StaticAndDynamicMapping) {
  // Test static sink codec mappings
  EXPECT_EQ(manager_.AssignSinkCodecIndexForTest(CodecId::SBC), BTAV_A2DP_CODEC_INDEX_SINK_SBC);
  EXPECT_EQ(manager_.AssignSinkCodecIndexForTest(CodecId::AAC), BTAV_A2DP_CODEC_INDEX_SINK_AAC);
  EXPECT_EQ(manager_.AssignSinkCodecIndexForTest(CodecId::OPUS), BTAV_A2DP_CODEC_INDEX_SINK_OPUS);

  // Test dynamic mappings and post-increment
  auto custom_id_1 = static_cast<CodecId>(VendorCodecId(0x0012, 0x0001));
  auto custom_id_2 = static_cast<CodecId>(VendorCodecId(0x0012, 0x0002));

  EXPECT_EQ(manager_.GetNextExtSinkIndex(), BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN);

  auto res1 = manager_.AssignSinkCodecIndexForTest(custom_id_1);
  ASSERT_TRUE(res1.has_value());
  EXPECT_EQ(res1.value(), BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN);
  EXPECT_EQ(manager_.GetNextExtSinkIndex(), BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN + 1);

  auto res2 = manager_.AssignSinkCodecIndexForTest(custom_id_2);
  ASSERT_TRUE(res2.has_value());
  EXPECT_EQ(res2.value(), BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN + 1);
  EXPECT_EQ(manager_.GetNextExtSinkIndex(), BTAV_A2DP_CODEC_INDEX_SINK_EXT_MIN + 2);

  // Verify out-of-bounds boundary
  manager_.SetNextExtSinkIndex(BTAV_A2DP_CODEC_INDEX_SINK_EXT_MAX);
  EXPECT_FALSE(manager_.AssignSinkCodecIndexForTest(custom_id_1).has_value());
}

TEST_F(HardwareCodecManagerTest, CodecCapabilities_InvalidIndexAndValidation) {
  // Query with out-of-bounds index
  EXPECT_FALSE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_MAX, nullptr, nullptr, nullptr));

  // Initialize with capabilities
  btav_a2dp_hal_provider_info_t hal_info;
  btav_a2dp_codec_info_t aac_info = MakeCodecInfo(CodecId::AAC, "AAC");
  for (int i = 0; i < AVDT_CODEC_SIZE; ++i) {
    aac_info.media_codec_capabilities[i] = static_cast<uint8_t>(0xA0 + i);
  }
  hal_info.source_codecs.push_back(aac_info);
  manager_.Initialize(hal_info);

  // Test that invalid index returns false
  EXPECT_FALSE(
          manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_SBC, nullptr, nullptr, nullptr));

  // Null pointers handled safely (already partly tested, but test all null options combined)
  EXPECT_TRUE(
          manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC, nullptr, nullptr, nullptr));

  // Populate only id
  CodecId retrieved_id = CodecId::SBC;
  EXPECT_TRUE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC, &retrieved_id, nullptr,
                                         nullptr));
  EXPECT_EQ(retrieved_id, CodecId::AAC);

  // Populate only buffer (memcpy check)
  uint8_t retrieved_buf[AVDT_CODEC_SIZE] = {0};
  EXPECT_TRUE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC, nullptr, retrieved_buf,
                                         nullptr));
  for (int i = 0; i < AVDT_CODEC_SIZE; ++i) {
    EXPECT_EQ(retrieved_buf[i], static_cast<uint8_t>(0xA0 + i));
  }

  // Populate only config
  btav_a2dp_codec_config_t retrieved_config{};
  EXPECT_TRUE(manager_.CodecCapabilities(BTAV_A2DP_CODEC_INDEX_SOURCE_AAC, nullptr, nullptr,
                                         &retrieved_config));
  EXPECT_EQ(retrieved_config.sample_rate, BTAV_A2DP_CODEC_SAMPLE_RATE_44100);
}
