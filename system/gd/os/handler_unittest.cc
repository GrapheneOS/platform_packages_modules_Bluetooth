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
    if (handler_) {
      handler_->ClearAndWaitUntilStopped();
      delete handler_;
    }
    delete thread_;
  }

  Handler* handler_;
  Thread* thread_;
};

TEST_F(HandlerTest, empty) {}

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
}

TEST_F(HandlerTest, post_task_cleared) {
  int val = 0;
  std::promise<void> closure_started;
  auto closure_started_future = closure_started.get_future();
  std::promise<void> closure_can_continue;
  auto can_continue_future = closure_can_continue.get_future();
  handler_->Post(common::BindOnce(
          [](int* val, std::promise<void> closure_started, std::future<void> can_continue_future) {
            *val = 1;
            closure_started.set_value();
            can_continue_future.wait();
          },
          common::Unretained(&val), std::move(closure_started), std::move(can_continue_future)));
  handler_->Post(common::BindOnce([]() { FAIL(); }));

  closure_started_future.wait();  // Wait for the first task to start and hold the handler thread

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
}

TEST_F(HandlerTest, callback_with_promise) {
  std::promise<void> promise;
  auto future = promise.get_future();
  auto once_callback =
          common::BindOnce(&std::promise<void>::set_value, common::Unretained(&promise));
  std::move(once_callback).Run();
  future.wait();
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

  other_handler->ClearAndWaitUntilStopped();
  delete other_handler;
}

class DummyClass {
public:
  void VoidMethod(int* x) { *x = 10; }
  int IntMethod(int x) { return x + 5; }
};

TEST_F(HandlerTest, call_synchronously_void) {
  int x = 0;
  auto success = handler_->CallSynchronously([](int* x_ptr) { *x_ptr = 42; }, &x);
  EXPECT_FALSE(success.has_value());
  EXPECT_EQ(x, 42);
}

TEST_F(HandlerTest, call_synchronously_non_void) {
  int result = 0;
  auto success = handler_->CallSynchronously(&result, []() { return 100; });
  EXPECT_FALSE(success.has_value());
  EXPECT_EQ(result, 100);
}

TEST_F(HandlerTest, call_on_synchronously_void) {
  DummyClass dummy;
  int x = 0;
  auto success = handler_->CallOnSynchronously(&dummy, &DummyClass::VoidMethod, &x);
  EXPECT_FALSE(success.has_value());
  EXPECT_EQ(x, 10);
}

TEST_F(HandlerTest, call_on_synchronously_non_void) {
  DummyClass dummy;
  int result = 0;
  auto success = handler_->CallOnSynchronously(&result, &dummy, &DummyClass::IntMethod, 10);
  EXPECT_FALSE(success.has_value());
  EXPECT_EQ(result, 15);
}

TEST_F(HandlerTest, circular_blocking_deadlock_detection) {
  Thread* thread2 = new Thread("test_thread_2", Thread::Priority::NORMAL);
  Handler* handler2 = new Handler(thread2);

  std::promise<void> t1_started;
  auto t1_future = t1_started.get_future();

  std::promise<bool> t2_call_status;
  auto t2_future = t2_call_status.get_future();

  std::promise<void> t1_finished;
  auto t1_finished_future = t1_finished.get_future();

  handler_->Post(common::BindOnce(
          [](Handler* h1, Handler* h2, std::promise<void>* t1_started,
             std::promise<bool>* t2_call_status, std::promise<void>* t1_finished) {
            t1_started->set_value();
            auto success = h2->CallSynchronously(
                    [](Handler* h1_ptr, std::promise<bool>* t2_call_status_ptr) {
                      auto val = h1_ptr->CallSynchronously([]() {
                        // This should not run
                      });
                      t2_call_status_ptr->set_value(!val.has_value());
                    },
                    h1, t2_call_status);
            EXPECT_FALSE(success.has_value());
            t1_finished->set_value();
          },
          common::Unretained(handler_), common::Unretained(handler2),
          common::Unretained(&t1_started), common::Unretained(&t2_call_status),
          common::Unretained(&t1_finished)));

  t1_future.wait();
  t2_future.wait();
  EXPECT_FALSE(t2_future.get());

  t1_finished_future.wait();

  handler2->ClearAndWaitUntilStopped();
  delete handler2;
  delete thread2;
}

TEST_F(HandlerTest, call_synchronously_fallback_execution) {
  Thread* thread2 = new Thread("test_thread_2", Thread::Priority::NORMAL);
  Handler* handler2 = new Handler(thread2);

  std::promise<void> t1_started;
  auto t1_future = t1_started.get_future();

  std::promise<void> t2_executed;
  auto t2_future = t2_executed.get_future();

  std::promise<void> t1_finished;
  auto t1_finished_future = t1_finished.get_future();

  int target_value = 0;

  handler_->Post(common::BindOnce(
          [](Handler* h1, Handler* h2, std::promise<void>* t1_started,
             std::promise<void>* t2_executed, int* val, std::promise<void>* t1_finished) {
            t1_started->set_value();

            // This will fail because h1 is blocked (waiting for h2)
            auto val_closure = h2->CallSynchronously(
                    [](Handler* h1_ptr, std::promise<void>* t2_executed_ptr, int* val_ptr) {
                      auto failed_closure = h1_ptr->CallSynchronously(
                              [](int* v_ptr) {
                                *v_ptr = 42;  // This won't run on h1
                              },
                              val_ptr);
                      EXPECT_TRUE(failed_closure.has_value());

                      // Execute the returned closure synchronously on this thread (h2)
                      std::move(failed_closure.value()).Run();
                      EXPECT_EQ(*val_ptr, 42);
                      t2_executed_ptr->set_value();
                    },
                    h1, t2_executed, val);
            EXPECT_FALSE(val_closure.has_value());
            t1_finished->set_value();
          },
          common::Unretained(handler_), common::Unretained(handler2),
          common::Unretained(&t1_started), common::Unretained(&t2_executed),
          common::Unretained(&target_value), common::Unretained(&t1_finished)));

  t1_future.wait();
  t2_future.wait();

  // Validate that the closure was successfully executed on the fallback thread (h2)
  EXPECT_EQ(target_value, 42);

  t1_finished_future.wait();

  handler2->ClearAndWaitUntilStopped();
  delete handler2;
  delete thread2;
}

// For Death tests, all the threading needs to be done in the ASSERT_DEATH call
class HandlerDeathTest : public ::testing::Test {};

TEST_F(HandlerDeathTest, call_synchronously_timeout_crash) {
  ASSERT_DEATH(
          {
            Thread* thread = new Thread("test_thread", Thread::Priority::NORMAL);
            Handler* handler = new Handler(thread);

            std::promise<void> thread_blocked;
            auto blocked_future = thread_blocked.get_future();
            std::promise<void> terminate_promise;

            handler->Post(common::BindOnce(
                    [](std::promise<void> thread_blocked,
                       std::shared_ptr<std::promise<void>> terminate_promise) {
                      thread_blocked.set_value();
                      terminate_promise->get_future().wait();
                    },
                    std::move(thread_blocked),
                    std::make_shared<std::promise<void>>(std::move(terminate_promise))));

            blocked_future.wait();

            auto status = handler->CallSynchronously([]() {
              // This will not run due to target thread being blocked
            });
            EXPECT_TRUE(status.has_value());
          },
          "assert failed: Thread: test_thread, is not idle after waiting for: 2000 ms");
}

TEST_F(HandlerDeathTest, clear_after_handler_cleared) {
  Thread* thread_ = new Thread("test_thread", Thread::Priority::NORMAL);
  Handler* handler = new Handler(thread_);
  handler->ClearAndWaitUntilStopped();

  ASSERT_DEATH(handler->ClearAndWaitUntilStopped(), "Handlers must only be cleared once");
  delete handler;
  delete thread_;
}

TEST_F(HandlerDeathTest, not_cleared_before_destruction) {
  Thread* thread_ = new Thread("test_thread", Thread::Priority::NORMAL);
  Handler* handler = new Handler(thread_);

  ASSERT_DEATH({ delete handler; }, "Handlers must be cleared");

  handler->ClearAndWaitUntilStopped();
  delete handler;
  delete thread_;
}

}  // namespace
}  // namespace os
}  // namespace bluetooth
