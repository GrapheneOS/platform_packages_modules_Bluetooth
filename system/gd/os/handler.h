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

#include <base/functional/bind.h>
#include <base/functional/callback.h>
#include <base/thread_annotations.h>
#include <bluetooth/log.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>

#include "common/postable_context.h"
#include "os/alarm.h"
#include "os/boottime_clock.h"
#include "os/thread.h"
#include "os/utils.h"

namespace bluetooth {
// Timeout for waiting for a handler to stop, used in Handler::WaitUntilStopped()
constexpr std::chrono::milliseconds kHandlerStopTimeout = std::chrono::milliseconds(2000);
using TimePoint = os::boottime_clock::time_point;
using DelayedTask = std::pair<TimePoint, base::OnceClosure>;

// Define the lambda comparator
inline auto compare_task_by_time = [](const DelayedTask& a, const DelayedTask& b) {
  // For a min-heap of time_points (earliest time has highest priority),
  // this returns true if 'a' should come after 'b' (i.e., 'a' has a later time).
  return a.first > b.first;
};

// Priority queue of delayed tasks, the minimum to maximum priority.
// Note: `time_point` delay is absolute time in the future, and will be compared against the
// current time.
using DelayedTaskQueue =
        std::priority_queue<DelayedTask, std::vector<DelayedTask>, decltype(compare_task_by_time)>;

namespace os {

// A message-queue style handler for reactor-based thread to handle incoming events from different
// threads. When it's constructed, it will register a reactable on the specified thread; when it's
// destroyed, it will unregister itself from the thread.
class Handler : public common::PostableContext {
public:
  // Create and register a handler on given thread
  explicit Handler(Thread* thread);

  Handler(const Handler&) = delete;
  Handler& operator=(const Handler&) = delete;

  // Unregister this handler from the thread and release resource. Unhandled events will be
  // discarded and not executed.
  virtual ~Handler();

  // Enqueue a closure to the queue of this handler
  virtual std::optional<base::OnceClosure> Post(base::OnceClosure closure) override;

  // Remove all pending events from the queue of this handler, and wait synchronously
  void ClearAndWaitUntilStopped(std::chrono::milliseconds timeout = kHandlerStopTimeout);

  template <typename Functor, typename... Args>
  void Call(Functor&& functor, Args&&... args) {
    Post(base::BindOnce(std::forward<Functor>(functor), std::forward<Args>(args)...));
  }

  template <typename T, typename Functor, typename... Args>
  void CallOn(T* obj, Functor&& functor, Args&&... args) {
    Post(base::BindOnce(std::forward<Functor>(functor), base::Unretained(obj),
                        std::forward<Args>(args)...));
  }

  // Posts a task to run on this thread and waits for the task to complete. If the target thread is
  // already blocked, or the handler is cleared, the functor will not be executed and this
  // function will return false.
  //
  // @param functor the function to run
  // @param args the arguments to pass to the function
  // @return true if the task completed, false if the target thread is blocked or the handler is
  // cleared.
  template <typename Functor, typename... Args,
            typename = std::enable_if_t<std::is_invocable_v<Functor, Args...>>>
  bool CallSynchronously(Functor&& functor, Args&&... args) {
    using FunctorReturnType = std::invoke_result_t<Functor, Args...>;
    static_assert(
            std::is_void_v<FunctorReturnType>,
            "Functors returning a value must capture the result using an out_result pointer.");
    return CallSynchronouslyInternal([functor = std::forward<Functor>(functor),
                                      ... args = std::forward<Args>(args)]() mutable {
      std::invoke(std::move(functor), std::move(args)...);
    });
  }

  // Overload of @ref CallSynchronously(Functor&&, Args&&...) that captures the return value of the
  // functor in out_result.
  //
  // @param out_result pointer to the result of the function
  // @param functor the function to run
  // @param args the arguments to pass to the function
  // @return true if the task completed, false if the target thread is blocked or the handler is
  // cleared.
  template <typename ResultType, typename Functor, typename... Args,
            typename = std::enable_if_t<std::is_invocable_v<Functor, Args...>>>
  bool CallSynchronously(ResultType* out_result, Functor&& functor, Args&&... args) {
    using FunctorReturnType = std::invoke_result_t<Functor, Args...>;
    static_assert(!std::is_void_v<FunctorReturnType>,
                  "Cannot pass an out_result pointer to a function returning void.");
    static_assert(std::is_assignable_v<ResultType&, FunctorReturnType> ||
                          std::is_convertible_v<FunctorReturnType, ResultType>,
                  "Functor return type must be assignable to ResultType* target");
    return CallSynchronouslyInternal([out_result, functor = std::forward<Functor>(functor),
                                      ... args = std::forward<Args>(args)]() mutable {
      if (out_result != nullptr) {
        *out_result = std::invoke(std::move(functor), std::move(args)...);
      } else {
        std::invoke(std::move(functor), std::move(args)...);
      }
    });
  }

  template <typename T, typename Functor, typename... Args,
            typename = std::enable_if_t<std::is_invocable_v<Functor, T*, Args...>>>
  bool CallOnSynchronously(T* obj, Functor&& functor, Args&&... args) {
    using FunctorReturnType = std::invoke_result_t<Functor, T*, Args...>;
    static_assert(
            std::is_void_v<FunctorReturnType>,
            "Functors returning a value must capture the result using an out_result pointer.");
    return CallSynchronously([obj, functor = std::forward<Functor>(functor),
                              ... args = std::forward<Args>(args)]() mutable {
      std::invoke(std::move(functor), obj, std::move(args)...);
    });
  }

  template <typename ResultType, typename T, typename Functor, typename... Args,
            typename = std::enable_if_t<std::is_invocable_v<Functor, T*, Args...>>>
  bool CallOnSynchronously(ResultType* out_result, T* obj, Functor&& functor, Args&&... args) {
    using FunctorReturnType = std::invoke_result_t<Functor, T*, Args...>;
    static_assert(!std::is_void_v<FunctorReturnType>,
                  "Cannot pass an out_result pointer to a function returning void.");
    static_assert(std::is_assignable_v<ResultType&, FunctorReturnType> ||
                          std::is_convertible_v<FunctorReturnType, ResultType>,
                  "Functor return type must be assignable to ResultType* target");
    return CallSynchronously(out_result, [obj, functor = std::forward<Functor>(functor),
                                          ... args = std::forward<Args>(args)]() mutable {
      return std::invoke(std::move(functor), obj, std::move(args)...);
    });
  }

  Thread& thread() const { return *thread_; }

  // Returns true if `Clear` has been called, but the handler could still be running (see
  // WaitUntilStopped).
  bool IsCleared() const LOCKS_EXCLUDED(mutex_) {
    std::lock_guard<std::mutex> lock(mutex_);
    return reactable_ == nullptr;
  }

  bool Synchronize(std::chrono::milliseconds timeout) {
    std::promise<void> promise;
    auto future = promise.get_future();
    Post(base::BindOnce(&std::promise<void>::set_value, base::Unretained(&promise)));
    return future.wait_for(timeout) == std::future_status::ready;
  }

  common::PostableContext* GetPostableContext() { return this; }

  std::optional<base::OnceClosure> PostWithDelay(base::OnceClosure closure,
                                                 std::chrono::milliseconds delay);

  std::future<void> NotifyWhenIdle();

  template <typename T>
  friend class Queue;

  friend class Alarm;

  friend class RepeatingAlarm;

private:
  template <typename TaskFunctor>
  bool CallSynchronouslyInternal(TaskFunctor&& task_functor) {
    auto promise = std::make_shared<std::promise<void>>();
    std::future<void> future = promise->get_future();

    auto target_thread_id = thread_ != nullptr ? thread_->GetLinuxTid() : -1;
    auto caller_thread_id = static_cast<pid_t>(syscall(SYS_gettid));
    int task_number = ++sync_task_posted_count_;

    if (thread_ == nullptr) {
      log::warn("Handler thread is null, indicating block status to caller");
      return false;
    }

    if (thread_->IsSameThread()) {
      std::move(task_functor)();
      return true;
    }

    if (blocked_threads_.testAndBlock(caller_thread_id, target_thread_id)) {
      log::warn("Target thread: {}(tid: {}) is blocked, indicating block status to caller",
                thread_->GetThreadName(), target_thread_id);
      return false;
    }

    auto task = [](TaskFunctor&& func, std::shared_ptr<std::promise<void>> p, Handler* self,
                   int task_num) {
      log::verbose("Task#: {} started on thread: {}", task_num, self->thread().GetThreadName());
      std::move(func)();
      p->set_value();
    };
    log::verbose("Blocked current_thread id: {}, on the target thread: {}({}), for task#: {}",
                 caller_thread_id, target_thread_id, thread_->GetThreadName(), task_number);
    std::optional<base::OnceClosure> posted_task = Post(base::BindOnce(
            task, std::forward<TaskFunctor>(task_functor), std::move(promise), this, task_number));
    if (!posted_task.has_value()) {
      auto result = future.wait_for(kHandlerStopTimeout);
      blocked_threads_.unblock(caller_thread_id);
      log::assert_that(result == std::future_status::ready,
                       "assert failed: Thread: {}, is not idle after waiting for: {} ms",
                       thread_->GetThreadName(), kHandlerStopTimeout.count());
      return true;
    }
    blocked_threads_.unblock(caller_thread_id);
    log::warn("Failed to post task#: {} on thread: {}", task_number, thread_->GetThreadName());
    return false;
  }

  static BlockedThreads blocked_threads_;
  static std::atomic<int> sync_task_posted_count_;

  inline bool was_cleared() const EXCLUSIVE_LOCKS_REQUIRED(mutex_) {
    return tasks_ == nullptr || delayed_tasks_ == nullptr;
  }
  std::queue<base::OnceClosure>* tasks_ GUARDED_BY(mutex_);
  // Flag to track whether this handler is currently draining tasks on its thread.
  // This is used to avoid redundant eventfd notifications when new tasks are posted
  // while the handler is already in its dispatch loop.
  bool is_active_ GUARDED_BY(mutex_){false};

  Thread* thread_;
  std::unique_ptr<Reactor::Event> event_;
  Reactor::Reactable* reactable_ GUARDED_BY(mutex_);
  mutable std::mutex mutex_;
  std::optional<std::promise<void>> promise_to_quit_when_idle_ GUARDED_BY(mutex_);

  // A priority queue (minimum priority to maximum priority) of delayed tasks, once the delayed task
  // timer expires, the task will be Post()ed to the handler.
  DelayedTaskQueue* delayed_tasks_ GUARDED_BY(mutex_);

  // The alarm used to schedule delayed tasks.
  Alarm* alarm_ GUARDED_BY(mutex_);

  void handle_all_queued_events();
  void handle_delayed_event();
  void reschedule_delayed_tasks();

  // Notify the promise if the handler is idle (no tasks and no delayed tasks).
  inline void notify_promise_if_idle() EXCLUSIVE_LOCKS_REQUIRED(mutex_) {
    if ((promise_to_quit_when_idle_.has_value()) && tasks_->empty()) {
      promise_to_quit_when_idle_.value().set_value();
      promise_to_quit_when_idle_ = std::nullopt;
    }
  }
};

}  // namespace os
}  // namespace bluetooth
