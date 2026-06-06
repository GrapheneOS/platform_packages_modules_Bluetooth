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

#define LOG_TAG "BtStopWatch"

#include "common/stop_watch.h"

#include <bluetooth/log.h>
#include <bluetooth/types/string_helpers.h>
#include <time.h>

#include <algorithm>
#include <array>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <utility>

namespace bluetooth {
namespace common {

StopWatchBuffer StopWatch::hciHalTxBuffer_("HciHalTx");
StopWatchBuffer StopWatch::hciHalRxBuffer_("HciHalRx");

std::string StopWatchLog::ToString() const {
  return std::format(
          "{}: len {}, 1st 5 bytes '{}'", func_name, packet_len,
          common::ToHexString(prefix.begin(), prefix.begin() + std::min(packet_len, size_t(5))));
}

uint64_t StopWatchLog::GetElapsedBoottimeUs() const {
  return (end_boottime.tv_sec - start_boottime.tv_sec) * 1000000ULL +
         (end_boottime.tv_nsec - start_boottime.tv_nsec) / 1000ULL;
}

uint64_t StopWatchLog::GetElapsedMonotonicUs() const {
  return (end_monotonic_time.tv_sec - start_monotonic_time.tv_sec) * 1000000ULL +
         (end_monotonic_time.tv_nsec - start_monotonic_time.tv_nsec) / 1000ULL;
}

void StopWatchBuffer::RecordLog(StopWatchLog log) {
  std::unique_lock<std::recursive_mutex> lock(stopwatch_log_mutex_, std::defer_lock);

  if (!lock.try_lock()) {
    log::info("try_lock fail. content: {}, monotonic took {} us, boottime took {} us",
              log.ToString(), log.GetElapsedMonotonicUs(), log.GetElapsedBoottimeUs());
    return;
  }

  // Update the input `log` to the respective stopwatch_logs buffer
  stopwatch_logs_[current_buffer_index_] = std::move(log);
  current_buffer_index_ = (current_buffer_index_ + 1) % LOG_BUFFER_LENGTH;
  lock.unlock();
}

void StopWatchBuffer::Dump() {
  std::lock_guard<std::recursive_mutex> lock(stopwatch_log_mutex_);
  log::info("=-----------------------------------=");
  log::info("Bluetooth stopwatch log history for {}:", buffer_name_);
  int current_buffer_index = current_buffer_index_;
  for (int i = 0; i < LOG_BUFFER_LENGTH; i++) {
    // Start dumping the logs
    if (stopwatch_logs_[current_buffer_index].func_name == nullptr) {
      current_buffer_index = (current_buffer_index + 1) % LOG_BUFFER_LENGTH;
      continue;
    }
    std::stringstream ss;
    auto now = stopwatch_logs_[current_buffer_index].timestamp;
    auto millis =
            std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    auto now_time_t = std::chrono::system_clock::to_time_t(now);
    ss << std::put_time(std::localtime(&now_time_t), "%Y-%m-%d %H:%M:%S");
    ss << '.' << std::setfill('0') << std::setw(3) << millis.count();
    std::string start_timestamp = ss.str();

    log::info("{}: {}: monotonic took {} us, boottime took {} us", start_timestamp,
              stopwatch_logs_[current_buffer_index].ToString(),
              stopwatch_logs_[current_buffer_index].GetElapsedMonotonicUs(),
              stopwatch_logs_[current_buffer_index].GetElapsedBoottimeUs());
    current_buffer_index = (current_buffer_index + 1) % LOG_BUFFER_LENGTH;
  }
  log::info("=-----------------------------------=");
}

void StopWatch::DumpStopWatchLog() {
  StopWatch::hciHalTxBuffer_.Dump();
  StopWatch::hciHalRxBuffer_.Dump();
}

StopWatch::StopWatch(StopWatchBuffer& buffer, const char* func_name, size_t len,
                     const uint8_t* data)
    : buffer_(buffer),
      log_({
              .timestamp = std::chrono::system_clock::now(),
              .func_name = func_name,
              .packet_len = len,
      }) {
  clock_gettime(CLOCK_BOOTTIME, &log_.start_boottime);
  clock_gettime(CLOCK_MONOTONIC, &log_.start_monotonic_time);
  std::copy_n(data, std::min(len, size_t(5)), log_.prefix.begin());
  log::assert_that(
          &buffer_ == &StopWatch::hciHalTxBuffer_ || &buffer_ == &StopWatch::hciHalRxBuffer_,
          "buffer_ is not hciHalTxBuffer or hciHalRxBuffer");
}

StopWatch::~StopWatch() {
  clock_gettime(CLOCK_MONOTONIC, &log_.end_monotonic_time);
  clock_gettime(CLOCK_BOOTTIME, &log_.end_boottime);
  buffer_.RecordLog(log_);
}

}  // namespace common
}  // namespace bluetooth
