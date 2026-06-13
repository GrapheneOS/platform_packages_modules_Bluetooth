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

//! JNI helper utilities for Bluetooth Rust code.
//!
//! This module provides wrappers and helpers to safely manage JNIEnv across threads
//! and handle Java exceptions when calling back into the JVM.

#![allow(dead_code)]

use jni::errors::Error;
use jni::objects::JString;
use jni::{Env, JavaVM, jni_sig, jni_str};

/// Executes a closure with a JNIEnv from a specific JavaVM instance.
///
/// This helper handles the "AttachCurrentThread" logic required when a Native (Rust) thread
/// needs to call into Java. It ensures that the thread is attached to the JVM and provides
/// a valid `Env` reference to the closure.
pub fn execute_with_jvm<R>(jvm: &JavaVM, f: impl for<'a> FnOnce(&mut Env<'a>) -> R) -> R {
    jvm.attach_current_thread::<_, R, Error>(|env| Ok(f(env))).expect("failed to attach or execute")
}

/// Helper to describe and clear pending JNI exceptions.
///
/// In JNI, if a Java method throws an exception, the JNI environment enters a "pending exception"
/// state. In this state, most subsequent JNI calls will fail or cause a crash.
///
/// This helper:
/// 1. Checks if an exception is pending.
/// 2. Prints the full Java stack trace to Logcat.
/// 3. Extracts the exception message for Rust logging.
/// 4. Clears the exception state so further JNI calls can proceed.
pub fn describe_and_clear_exception(env: &mut Env) {
    if !env.exception_check() {
        return;
    }

    // Print stack trace to Logcat
    env.exception_describe();

    let exception = match env.exception_occurred() {
        Some(exception) => exception,
        None => return,
    };

    // Must clear the exception before making further JNI calls like call_method.
    env.exception_clear();

    let message: String = env
        .call_method(&exception, jni_str!("toString"), jni_sig!("()Ljava/lang/String;"), &[])
        .and_then(|v| v.l())
        .and_then(|obj| {
            let jstr = env.cast_local::<JString>(obj)?;
            Ok(env.get_string(&jstr)?.to_string())
        })
        .unwrap_or_else(|_| "Could not extract exception message".to_string());

    log::error!("caught java exception: {}", message);
}
