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

#include <bluetooth/log.h>
#include <gtest/gtest.h>

namespace {

class TestLogger : public ::testing::EmptyTestEventListener {
public:
  void OnTestStart(const ::testing::TestInfo& test_info) override {
    bluetooth::log::info("[ GTEST_LOG ] Starting test: {}.{}", test_info.test_suite_name(),
                         test_info.name());
  }

  void OnTestEnd(const ::testing::TestInfo& test_info) override {
    bluetooth::log::info("[ GTEST_LOG ] Ending test: {}.{}", test_info.test_suite_name(),
                         test_info.name());
  }
};

class LoggerEnvironment : public ::testing::Environment {
public:
  void SetUp() override {
    ::testing::UnitTest::GetInstance()->listeners().Append(new TestLogger());
  }
};

// Register the environment. Google Test takes ownership.
[[maybe_unused]] ::testing::Environment* const gtest_logger_env =
        ::testing::AddGlobalTestEnvironment(new LoggerEnvironment());

}  // namespace
