/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include <chrono>
#include <mutex>
#include <string>

namespace bluetooth {
namespace common {

static const int LOG_BUFFER_LENGTH = 10;

struct StopWatchLog {
  std::chrono::system_clock::time_point timestamp;
  struct timespec start_boottime{}, end_boottime{};
  struct timespec start_monotonic_time{}, end_monotonic_time{};
  const char* func_name{nullptr};
  // Actual packet length.
  size_t packet_len{0};
  // Captures up to 5 octets of the packet data.
  std::array<uint8_t, 5> prefix{};

  std::string ToString() const;
  uint64_t GetElapsedBoottimeUs() const;
  uint64_t GetElapsedMonotonicUs() const;
};

class StopWatchBuffer {
public:
  StopWatchBuffer(std::string buffer_name)
      : buffer_name_(std::move(buffer_name)), current_buffer_index_(0) {}
  void RecordLog(StopWatchLog log);
  void Dump();

private:
  std::string buffer_name_;
  std::array<StopWatchLog, LOG_BUFFER_LENGTH> stopwatch_logs_;
  int current_buffer_index_;
  std::recursive_mutex stopwatch_log_mutex_;
};

class StopWatch {
public:
  static void DumpStopWatchLog(void);
  StopWatch(StopWatchBuffer& buffer, const char* func_name, size_t len = 0,
            const uint8_t* data = nullptr);
  ~StopWatch();

  // Buffer for HciHalTx and HciCallbackRx
  static StopWatchBuffer hciHalTxBuffer_;
  static StopWatchBuffer hciHalRxBuffer_;

private:
  StopWatchBuffer& buffer_;
  StopWatchLog log_;
};

}  // namespace common
}  // namespace bluetooth
