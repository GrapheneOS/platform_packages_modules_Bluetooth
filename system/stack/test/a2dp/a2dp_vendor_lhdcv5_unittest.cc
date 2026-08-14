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

#include "stack/include/a2dp_vendor_lhdcv5.h"

#include <gtest/gtest.h>

#include "stack/include/a2dp_vendor_lhdcv5_constants.h"

namespace bluetooth {
namespace {

// Helper to construct codec_specific_1 with quality magic number and quality mode
constexpr int64_t MakeLhdcQualityMode(uint8_t mode) { return A2DP_LHDC_QUALITY_MAGIC_NUM | mode; }

TEST(A2dpLhdcV5BitRateRangeTest, ConstantBitrateModes) {
  // HIGH1 (1000k) is valid for >= 96kHz sample rates
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH1), 96000),
            (A2dpBitrateRange{1000000, 1000000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH), 48000),
            (A2dpBitrateRange{900000, 900000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_MID), 48000),
            (A2dpBitrateRange{500000, 500000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW), 48000),
            (A2dpBitrateRange{400000, 400000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW4), 48000),
            (A2dpBitrateRange{320000, 320000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW3), 48000),
            (A2dpBitrateRange{256000, 256000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW2), 48000),
            (A2dpBitrateRange{192000, 192000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW1), 48000),
            (A2dpBitrateRange{160000, 160000}));

  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW0), 48000),
            (A2dpBitrateRange{64000, 64000}));
}

struct LhdcCbrTestConfig {
  int64_t mode;
  int sample_rate;
};

class A2dpLhdcV5CbrMinEqualsMaxTest : public ::testing::TestWithParam<LhdcCbrTestConfig> {};

TEST_P(A2dpLhdcV5CbrMinEqualsMaxTest, ConstantBitrateMinEqualsMax) {
  const auto& param = GetParam();
  auto range = A2DP_VendorGetBitRateRangeLhdcV5(param.mode, param.sample_rate);
  EXPECT_EQ(range.min_bitrate, range.max_bitrate);
}

INSTANTIATE_TEST_SUITE_P(
        A2dpLhdcV5BitRateRangeTest, A2dpLhdcV5CbrMinEqualsMaxTest,
        ::testing::Values(LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH1), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_MID), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW4), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW3), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW2), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW1), 48000},
                          LhdcCbrTestConfig{MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW0), 48000}));

TEST(A2dpLhdcV5BitRateRangeTest, AbrQualityMode) {
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_ABR), 48000),
            (A2dpBitrateRange{64000, 1000000}));
}

TEST(A2dpLhdcV5BitRateRangeTest, SampleRateClampingRules) {
  // Rule 1: <= 48kHz clamps HIGH1 (1000k) down to HIGH (900k)
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH1), 44100),
            (A2dpBitrateRange{900000, 900000}));
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH1), 48000),
            (A2dpBitrateRange{900000, 900000}));

  // At >= 96kHz, HIGH1 is allowed (1000k)
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH1), 96000),
            (A2dpBitrateRange{1000000, 1000000}));
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_HIGH1), 192000),
            (A2dpBitrateRange{1000000, 1000000}));

  // Rule 2: >= 96kHz clamps modes lower than LOW3 (256k) up to LOW3 (256k)
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW0), 96000),
            (A2dpBitrateRange{256000, 256000}));
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW1), 96000),
            (A2dpBitrateRange{256000, 256000}));
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW2), 96000),
            (A2dpBitrateRange{256000, 256000}));

  // At <= 48kHz, LOW0/1/2 remain unchanged
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW0), 48000),
            (A2dpBitrateRange{64000, 64000}));
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW1), 48000),
            (A2dpBitrateRange{160000, 160000}));
  EXPECT_EQ(A2DP_VendorGetBitRateRangeLhdcV5(MakeLhdcQualityMode(A2DP_LHDC_QUALITY_LOW2), 48000),
            (A2dpBitrateRange{192000, 192000}));
}

}  // namespace
}  // namespace bluetooth
