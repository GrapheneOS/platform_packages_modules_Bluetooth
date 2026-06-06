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

//! Codec Manager for LE Audio.

#![allow(dead_code)]

mod ffi;

use cxx::UniquePtr;
use std::fmt;
use std::sync::Arc;

use crate::le_audio::codec::manager::ffi::inner_ffi as codec_manager_ffi;
use crate::le_audio::types as lea_types;

struct CodecManagerInner {
    shim: UniquePtr<codec_manager_ffi::CodecManagerShim>,
}

/// Provides access to the system-wide CodecManager.
#[derive(Clone)]
pub struct CodecManager(Arc<CodecManagerInner>);

impl fmt::Debug for CodecManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodecManager").finish()
    }
}

impl CodecManager {
    /// Creates a new instance of the CodecManager.
    pub fn new() -> Self {
        let shim = codec_manager_ffi::get_codec_manager_shim();
        Self(Arc::new(CodecManagerInner { shim }))
    }

    /// Returns the current codec location (HOST or ADSP) from the C++ singleton.
    pub fn get_location(&self) -> lea_types::CodecLocation {
        if self.0.shim.is_null() {
            lea_types::CodecLocation::Host
        } else {
            self.0.shim.get_codec_location()
        }
    }

    /// Returns the current codec location for broadcast sink.
    pub fn get_broadcast_sink_location(&self) -> lea_types::CodecLocation {
        if self.0.shim.is_null() {
            lea_types::CodecLocation::Host
        } else {
            self.0.shim.get_broadcast_sink_codec_location()
        }
    }
}

impl Default for CodecManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    #[googletest::test]
    fn get_location_returns_host_when_shim_is_null() {
        // Verify that get_location defaults to Host mode when the underlying FFI shim is null.

        let manager = CodecManager(Arc::new(CodecManagerInner { shim: UniquePtr::null() }));
        let location = manager.get_location();
        expect_that!(location, eq(lea_types::CodecLocation::Host));
    }
}
