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

#include "os/handler.h"

#include <base/functional/callback.h>
#include <com_android_bluetooth_flags.h>

#include <future>
#include <thread>

#include "common/bind.h"
#include "gtest/gtest.h"

using namespace std::chrono_literals;

namespace bluetooth {
namespace os {
namespace {

class HandlerTest : public ::testing::Test {
protected:
  void SetUp() override {
    thread_ = new Thread("test_thread", Thread::Priority::NORMAL);
    handler_ = new Handler(thread_);
  }
  void TearDown() override {
    if (com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
      if (handler_) {
        handler_->ClearAndWaitUntilStopped();
        delete handler_;
      }
    } else {
      handler_->WaitUntilStopped(2s);
      delete handler_;
    }
    delete thread_;
  }

  Handler* handler_;
  Thread* thread_;
};

TEST_F(HandlerTest, empty) {
  if (!com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    handler_->Clear();
  }
}

TEST_F(HandlerTest, post_task_invoked) {
  int val = 0;
  std::promise<void> closure_ran;
  auto future = closure_ran.get_future();
  base::OnceClosure closure = common::BindOnce(
          [](int* val, std::promise<void> closure_ran) {
            *val = *val + 1;
            closure_ran.set_value();
          },
          common::Unretained(&val), std::move(closure_ran));
  handler_->Post(std::move(closure));
  future.wait();
  ASSERT_EQ(val, 1);
  if (!com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    handler_->Clear();
  }
}

TEST_F(HandlerTest, post_task_cleared) {
  int val = 0;
  std::promise<void> closure_started;
  auto closure_started_future = closure_started.get_future();
  std::promise<void> closure_can_continue;
  auto can_continue_future = closure_can_continue.get_future();
  handler_->Post(common::BindOnce(
          [](int* val, std::promise<void> closure_started, std::future<void> can_continue_future) {
            closure_started.set_value();
            *val = 1;
            can_continue_future.wait();
          },
          common::Unretained(&val), std::move(closure_started), std::move(can_continue_future)));
  handler_->Post(common::BindOnce([]() { FAIL(); }));

  closure_started_future.wait();  // Wait for the first task to start and hold the handler thread

  if (com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    // Call ClearAndWaitUntilStopped in a separate thread to avoid deadlock
    std::thread clear_thread([&]() {
      handler_->ClearAndWaitUntilStopped();
      delete handler_;
      handler_ = nullptr;
    });

    // Deterministically wait for ClearAndWaitUntilStopped to clear the task queue.
    // Handler::Post returns the closure (has_value() == true) if the handler has been cleared.
    while (!handler_->Post(common::BindOnce([] {})).has_value()) {
      std::this_thread::sleep_for(1ms);
    }

    // Now that the task queue is cleared (and our FAIL task is dropped),
    // allow the first task to finish.
    closure_can_continue.set_value();
    clear_thread.join();
    ASSERT_EQ(val, 1);
    return;
  }
  handler_->Clear();
  closure_can_continue.set_value();
  ASSERT_EQ(val, 1);
  handler_->WaitUntilStopped(10ms);
}

void check_int(std::unique_ptr<int> number, std::shared_ptr<int> to_change) {
  *to_change = *number;
}

TEST_F(HandlerTest, once_callback) {
  auto number = std::make_unique<int>(1);
  auto to_change = std::make_shared<int>(0);
  auto once_callback = common::BindOnce(&check_int, std::move(number), to_change);
  std::move(once_callback).Run();
  EXPECT_EQ(*to_change, 1);
  if (!com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    handler_->Clear();
  }
}

TEST_F(HandlerTest, callback_with_promise) {
  std::promise<void> promise;
  auto future = promise.get_future();
  auto once_callback =
          common::BindOnce(&std::promise<void>::set_value, common::Unretained(&promise));
  std::move(once_callback).Run();
  future.wait();
  if (!com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    handler_->Clear();
  }
}

// Check that the handler is correctly notified when a task is pushed while the thread is active
// handling a different handler loop on the same thread (the same scenario would be reproduced
// by using an Alarm instead).
TEST_F(HandlerTest, regression_489590494) {
  Handler* other_handler = new Handler(thread_);
  std::promise<int> value_promise;
  std::future<int> value_future = value_promise.get_future();

  other_handler->Post(base::BindOnce(
          [](Handler* handler, std::promise<int> value_promise) {
            // Posting on the same thread, but a different handler.
            handler->Post(base::BindOnce(
                    [](std::promise<int> value_promise) { value_promise.set_value(42); },
                    std::move(value_promise)));
          },
          handler_, std::move(value_promise)));

  // The task posted on the original handler should execute within a reasonable delay.
  EXPECT_EQ(value_future.wait_for(10ms), std::future_status::ready);

  if (com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    other_handler->ClearAndWaitUntilStopped();
  } else {
    other_handler->Clear();
    handler_->Clear();
    other_handler->WaitUntilStopped(2s);
  }
  delete other_handler;
}

// For Death tests, all the threading needs to be done in the ASSERT_DEATH call
class HandlerDeathTest : public ::testing::Test {};

TEST_F(HandlerDeathTest, clear_after_handler_cleared) {
  Thread* thread_ = new Thread("test_thread", Thread::Priority::NORMAL);
  Handler* handler = new Handler(thread_);
  if (com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    handler->ClearAndWaitUntilStopped();

    ASSERT_DEATH(handler->ClearAndWaitUntilStopped(), "Handlers must only be cleared once");
  } else {
    handler->Clear();

    ASSERT_DEATH(handler->Clear(), "Handlers must only be cleared once");

    handler->WaitUntilStopped(2s);
  }
  delete handler;
  delete thread_;
}

TEST_F(HandlerDeathTest, not_cleared_before_destruction) {
  Thread* thread_ = new Thread("test_thread", Thread::Priority::NORMAL);
  Handler* handler = new Handler(thread_);

  ASSERT_DEATH({ delete handler; }, "Handlers must be cleared");

  if (com_android_bluetooth_flags_threading_clear_and_wait_for_handler()) {
    handler->ClearAndWaitUntilStopped();
  } else {
    handler->Clear();
    handler->WaitUntilStopped(2s);
  }
  delete handler;
  delete thread_;
}

}  // namespace
}  // namespace os
}  // namespace bluetooth
