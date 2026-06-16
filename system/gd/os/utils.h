/*
 * Copyright (C) 2019 The Android Open Source Project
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
#include <cerrno>
#include <mutex>
#include <set>

namespace bluetooth {
namespace os {

// A thread-safe container to track blocked threads.
class BlockedThreads {
public:
  void unblock(pid_t thread_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    blocked_.erase(thread_id);
  }

  bool blocked(pid_t thread_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return blocked_.contains(thread_id);
  }

  bool testAndBlock(pid_t thread_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (blocked_.contains(thread_id)) {
      return true;
    }
    blocked_.insert(thread_id);
    return false;
  }

  // Returns true if either the caller or target thread is already blocked.
  // Otherwise, blocks the caller thread and returns false.
  bool testAndBlock(pid_t caller_thread_id, pid_t target_thread_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (blocked_.contains(target_thread_id) || blocked_.contains(caller_thread_id)) {
      return true;
    }

    blocked_.insert(caller_thread_id);
    return false;
  }

private:
  std::set<pid_t> blocked_;
  std::mutex mutex_;
};

}  // namespace os
}  // namespace bluetooth

// A macro to re-try a syscall when it receives EINTR
#ifndef RUN_NO_INTR
#define RUN_NO_INTR(fn) \
  do {                  \
  } while ((fn) == -1 && errno == EINTR)
#endif
