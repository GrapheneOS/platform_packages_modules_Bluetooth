/*
 * Copyright 2018 The Android Open Source Project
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

#include "message_loop_thread.h"

#include <base/functional/callback.h>
#include <base/location.h>
#include <base/time/time.h>
#include <bluetooth/log.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <chrono>
#include <format>
#include <future>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>

#include "common/postable_context.h"
#include "os/handler.h"

namespace bluetooth {
namespace common {

os::BlockedThreads MessageLoopThread::blocked_threads_;
int MessageLoopThread::sync_task_posted_count_ = 0;

MessageLoopThread::MessageLoopThread(const std::string& thread_name)
    : MessageLoopThread(thread_name, os::Thread::Priority::NORMAL) {}

MessageLoopThread::MessageLoopThread(const std::string& thread_name,
                                     os::Thread::Priority handler_thread_priority)
    : thread_name_(thread_name),
      handler_thread_(nullptr),
      handler_(nullptr),
      handler_thread_priority_(handler_thread_priority) {
  // Thread and Handler will be initiated in StartUp().
}

MessageLoopThread::~MessageLoopThread() { ShutDown(); }

void MessageLoopThread::StartUp() {
  std::promise<void> start_up_promise;
  std::future<void> start_up_future = start_up_promise.get_future();

  {
    std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
    if (handler_thread_ != nullptr) {
      log::warn("handler_thread_ {} is already started", *this);
      return;
    }

    handler_thread_ =
            new os::Thread(thread_name_, handler_thread_priority_, std::move(start_up_promise));
    handler_ = new os::Handler(handler_thread_);
  }

  start_up_future.wait();
  log::info("MessageLoopThread {} started", thread_name_);
}

bool MessageLoopThread::DoInThread(base::OnceClosure task) {
  return DoInThreadElseReturn(std::move(task)) == std::nullopt;
}

bool MessageLoopThread::DoInThreadDelayed(base::OnceClosure task, std::chrono::microseconds delay) {
  return DoInThreadDelayedElseReturn(std::move(task), delay) == std::nullopt;
}

std::optional<base::OnceClosure> MessageLoopThread::DoInThreadElseReturn(base::OnceClosure task) {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  if (handler_ == nullptr) {
    log::error("handler is null for thread {}", *this);
    return std::move(task);
  }

  return handler_->Post(std::move(task));
}

std::optional<base::OnceClosure> MessageLoopThread::DoInThreadDelayedElseReturn(
        base::OnceClosure task, std::chrono::microseconds delay) {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  if (handler_ == nullptr) {
    log::error("handler is null for thread {}", *this);
    return std::move(task);
  }

  return handler_->PostWithDelay(std::move(task),
                                 std::chrono::duration_cast<std::chrono::milliseconds>(delay));
}

void MessageLoopThread::Suspend(os::Handler* caller_handler) {
  os::Handler* temp_handler;
  std::future<void> future;
  {
    std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
    /**
     * Temporarily set the handler to nullptr to prevent any further tasks from being posted, and
     * also avoiding dup Suspend and ShutDown calls.
     */
    temp_handler = caller_handler;
    if (temp_handler == nullptr) {
      temp_handler =
              handler_;  // If caller_handler is not provided, suspend the instance's handler_.
      handler_ = nullptr;
    }

    if (temp_handler == nullptr) {  // or (handler_thread_ == nullptr)
      log::error("handler is already stopped for thread {}", *this);
      return;
    }

    /**
     * Waiting for the handler to be idle.
     * This replicates QuitWhenIdle() functionality.
     */
    future = temp_handler->NotifyWhenIdle();
  }

  // Let this thread finish with `api_mutex_` released.
  log::assert_that(future.wait_for(kHandlerStopTimeout) == std::future_status::ready,
                   "assert failed: Thread {} is not idle after waiting for {} ms",
                   handler_thread_->GetThreadName(), kHandlerStopTimeout.count());

  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  temp_handler->ClearAndWaitUntilStopped(kHandlerStopTimeout);

  if (caller_handler == nullptr) {
    // Restore only if caller_handler is not provided, otherwise caller (ShutDown()) will manage.
    handler_ = temp_handler;
  }
}

void MessageLoopThread::ShutDown() {
  os::Handler* temp_handler;
  {
    std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
    /**
     * Temporarily set the handler to nullptr to prevent any further tasks from being posted, and
     * also avoiding dup Suspend and ShutDown calls.
     */
    temp_handler = handler_;
    handler_ = nullptr;

    if (temp_handler == nullptr) {  // or (handler_thread_ == nullptr)
      log::error("handler is already stopped for thread {}", *this);
      return;
    }
  }

  if (!temp_handler->IsCleared()) {
    log::info("MessageLoopThread was not previously suspended");
    Suspend(temp_handler);
  }

  {
    std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
    log::info("MessageLoopThread {}, is getting stopped.", GetName());
    delete temp_handler;
    delete handler_thread_;
    // The destructor of os::Thread will stop and join the thread.

    handler_thread_ = nullptr;
  }
}

bool MessageLoopThread::IsRunningOnSameThread() const {
  return handler_thread_ != nullptr && handler_thread_->IsSameThread();
}

os::Handler* MessageLoopThread::GetHandler() const {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  return handler_;
}

std::string MessageLoopThread::GetName() const { return thread_name_; }

std::string MessageLoopThread::ToString() const {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  // TODO: In C++23, std::thread::id will have a formatter, use that instead.
  std::string thread_id = (handler_thread_ != nullptr)
                                  ? (std::stringstream{} << handler_thread_->GetThreadId()).str()
                                  : "null";
  return std::format("{} (thread_id: {})", thread_name_, thread_id);
}

bool MessageLoopThread::IsRunning() const {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  return handler_thread_ != nullptr;
}

bool MessageLoopThread::EnableRealTimeScheduling() {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);

  if (!IsRunning()) {
    log::error("thread {} is not running", *this);
    return false;
  }

  return handler_thread_->GetPriority() == os::Thread::Priority::REAL_TIME;
}

std::optional<base::OnceClosure> MessageLoopThread::Post(base::OnceClosure closure) {
  return DoInThreadElseReturn(std::move(closure));
}

PostableContext* MessageLoopThread::Postable() {
  std::lock_guard<std::recursive_mutex> api_lock(api_mutex_);
  return handler_;
}

pid_t MessageLoopThread::GetLinuxThreadId(MessageLoopThread* context) {
  if (context == nullptr) {
    return static_cast<pid_t>(syscall(SYS_gettid));
  }

  // If handler_thread_ is stopped, return -1 (invalid tid)
  return (context->handler_thread_ == nullptr) ? -1 : context->handler_thread_->GetLinuxTid();
}

}  // namespace common
}  // namespace bluetooth
