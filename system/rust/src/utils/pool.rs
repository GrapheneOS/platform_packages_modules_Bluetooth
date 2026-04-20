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

//! Generic object pool implementation.
//!
//! Provides `Pool<T>` for recycling objects and `Pooled<T>` for automatic return
//! to the pool via RAII. Useful for reducing allocations in high-frequency
//! scenarios like audio streaming.
//!
//! ### Example
//! ```rust
//! let pool = Pool::<Vec<u8>>::new();
//! let data = pool.pull().unwrap_or_default();
//! let pooled = Pooled::new(data, pool);
//! // `pooled` returns to the pool automatically when dropped.
//! ```

#![allow(dead_code)]

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};

// A simple thread-safe object pool.
pub struct Pool<T> {
    // TODO: b/504464274 - Use libbcrossbeam_queue to get rid of mutex once it supports bluetooth.
    queue: Mutex<Vec<T>>,
}

impl<T> Pool<T> {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { queue: Mutex::new(Vec::new()) })
    }

    /// Pulls an item from the pool, or None if the pool is empty.
    pub fn pull(&self) -> Option<T> {
        self.queue.lock().unwrap().pop()
    }

    /// Returns an item to the pool.
    pub fn push(&self, item: T) {
        self.queue.lock().unwrap().push(item);
    }
}

// A wrapper that automatically returns the inner item to a pool when dropped.
pub struct Pooled<T> {
    data: Option<T>,
    pool: Arc<Pool<T>>,
}

impl<T> Pooled<T> {
    pub fn new(data: T, pool: Arc<Pool<T>>) -> Self {
        Self { data: Some(data), pool }
    }
}

impl<T> Deref for Pooled<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        self.data.as_ref().unwrap()
    }
}

impl<T> DerefMut for Pooled<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.data.as_mut().unwrap()
    }
}

impl<T> Drop for Pooled<T> {
    fn drop(&mut self) {
        if let Some(item) = self.data.take() {
            self.pool.push(item);
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Pooled<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pooled").field("data", &self.data).finish()
    }
}
