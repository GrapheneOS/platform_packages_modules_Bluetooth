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

#![allow(dead_code)]

use once_cell::sync::Lazy;
use tokio::runtime::{Builder, Runtime};

/// Shared Tokio runtime executor for profiles.
pub static TASK_EXECUTOR: Lazy<Runtime> = Lazy::new(|| {
    const RUNTIME_WORKER_THREADS: usize = 1;
    Builder::new_multi_thread()
        .worker_threads(RUNTIME_WORKER_THREADS)
        .enable_all()
        .build()
        .expect("Failed to create shared Tokio runtime executor")
});

/// Spawns a task on the current Tokio runtime if available, otherwise on the shared TASK_EXECUTOR.
pub fn spawn<F>(future: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future);
    } else {
        TASK_EXECUTOR.spawn(future);
    }
}
