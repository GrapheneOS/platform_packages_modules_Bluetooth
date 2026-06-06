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

#include "stack_closure.h"

#include "common/message_loop_thread.h"
#include "main_thread.h"

extern "C" {
void bluetooth_rs_call_once_closure(void* closure);
void bluetooth_rs_destroy_once_closure(void* closure);
}

OnceRustClosure::OnceRustClosure(OnceRustClosure&& other) {
  bluetooth_rs_destroy_once_closure(rust_closure);
  rust_closure = other.rust_closure;
  other.rust_closure = nullptr;
}

void OnceRustClosure::operator()() {
  bluetooth_rs_call_once_closure(rust_closure);
  rust_closure = nullptr;
}

OnceRustClosure::~OnceRustClosure() { bluetooth_rs_destroy_once_closure(rust_closure); }

void bluetooth_rs_do_on_main_thread(void* rust_closure) {
  do_in_main_thread(base::BindOnce([](OnceRustClosure&& closure) { closure(); },
                                   OnceRustClosure(rust_closure)));
}
