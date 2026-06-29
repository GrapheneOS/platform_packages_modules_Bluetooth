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

//! FFI definitions and bindings to the native stack.

pub mod bta_gattc;
#[cfg(test)]
pub mod bta_gattc_mock;
pub mod stack_gap;
#[cfg(test)]
pub mod stack_gap_mock;

type ForeignClosure = Box<Box<dyn FnOnce()>>;

#[unsafe(no_mangle)]
extern "C" fn bluetooth_rs_call_once_closure(closure: ForeignClosure) {
    closure()
}

#[unsafe(no_mangle)]
extern "C" fn bluetooth_rs_destroy_once_closure(_closure: Option<ForeignClosure>) {}

fn run_in_main_thread_with_result<T: 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> tokio::sync::oneshot::Receiver<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let closure: ForeignClosure = Box::new(Box::new(move || {
        let _ = tx.send(f());
    }));
    // SAFETY: bluetooth_rs_do_on_main_thread will take the pointer and pass it to one of the two
    // above functions on the main thread - its requirement is that it receives a `ForeignClosure`.
    unsafe {
        bluetooth_stack_sys::bluetooth_rs_do_on_main_thread(Box::into_raw(closure) as _);
    }
    rx
}

// bindgen doesn't currently have an `--allowlist-method` flag, and many methods in the scanned
// headers are not actually usable, so we do this manually instead.
impl crate::Address {
    fn raw(&self) -> bluetooth_stack_sys::RawAddress {
        // SAFETY: Transmute implicitly checks the size, and the primary interior value of
        // RawAddress is a [u8; 6]. If the size matches, it should be fine.
        unsafe { std::mem::transmute(self.to_be_bytes()) }
    }
}
