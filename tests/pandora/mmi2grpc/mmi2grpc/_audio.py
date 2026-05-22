# Copyright (C) 2024 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Audio tools."""

import itertools
from threading import Thread
from typing import Any, Callable, Iterable, Iterator, Optional

import numpy as np

SINE_FREQUENCY = 440
SINE_DURATION = 1.


class AudioSignal:
    """Audio signal generator."""

    def __init__(self, transport: Callable[[Iterable[bytes]], None], amplitude: float,
                 fs: int) -> None:
        """Init AudioSignal class.

        Args:
            transport: function to send the generated audio data to.
            amplitude: amplitude of the signal to generate.
            fs: sampling rate of the signal to generate.
        """
        self.transport: Callable[[Iterable[bytes]], None] = transport
        self.amplitude: float = amplitude
        self.fs: int = fs
        self.thread: Optional[Thread] = None

    def start(self, duration_s: float = 8.0) -> None:
        """Generates the audio signal and send it to the transport."""
        self.thread = Thread(target=self._run, args=(duration_s,))
        self.thread.start()

    def _run(self, duration_s: float) -> None:
        sine = self._generate_sine(SINE_FREQUENCY, SINE_DURATION)

        # Interleaved audio.
        stereo = np.zeros(sine.size * 2, dtype=sine.dtype)
        stereo[0::2] = sine

        # Send the requested audio.
        audio = itertools.repeat(stereo.tobytes(), int(duration_s / SINE_DURATION))

        self.transport(audio)

    def _generate_sine(self, f: float, duration: float) -> np.ndarray:
        sine = self.amplitude * \
            np.sin(2 * np.pi * np.arange(self.fs * duration) * (f / self.fs))
        s16le = (sine * 32767).astype('<i2')
        return s16le

    def wait_complete(self) -> None:
        """Waits until the audio signal is generated and sent."""
        assert self.thread is not None
        self.thread.join()
