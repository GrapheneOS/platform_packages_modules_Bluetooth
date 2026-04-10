// Copyright (C) 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::codec::AudioConfig;
use crate::ffi::CIsoStream;
use crate::streamer::Callbacks;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

#[allow(dead_code)]
pub struct Receiver<Cb: Callbacks> {
    callbacks: Arc<Cb>,
    audio: AudioConfig,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    _handles: HashSet<u16>,
}

impl<Cb: Callbacks> Receiver<Cb> {
    pub fn new(
        _iso_streams: &[CIsoStream],
        audio_config: &AudioConfig,
        callbacks: Cb,
    ) -> Result<Self, String> {
        // TODO
        Ok(Self {
            callbacks: Arc::new(callbacks),
            audio: *audio_config,
            state: Mutex::new(State::default()),
        })
    }

    pub fn enable(&self, _handle: u16) {
        todo!();
    }

    pub fn disable(&self, _handle: u16) {
        todo!();
    }

    pub fn push_iso(&self, _data: &[u8]) {
        todo!();
    }

    pub fn read(&self, buffer: &mut [u8]) -> usize {
        // TODO
        buffer.fill(0);
        buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mockall::mock! {
        pub Callbacks {}
        impl Callbacks for Callbacks {
            fn start(&self);
            fn stop(&self);
            fn send(&self, handle: u16, sequence_number: u16, data: &[u8]);
        }
    }

    #[test]
    fn test_receiver_creation() {
        let iso_streams = vec![CIsoStream { handle: 0x222, channel_allocation: 1 }];
        let audio_config = AudioConfig::dummy_for_test();
        let callbacks = MockCallbacks::new();

        let receiver = Receiver::new(&iso_streams, &audio_config, callbacks);

        assert!(receiver.is_ok(), "Failed to create receiver");
        let receiver = receiver.unwrap();

        // Test read succeeds (returns 0 or valid bytes according to the shell implementation)
        let mut read_buf = vec![0xFF; 10];
        let read_res = receiver.read(&mut read_buf);
        assert_eq!(read_res, 10);
        assert_eq!(read_buf, vec![0u8; 10]); // Receiver read returns filled 0 array for now
    }
}
