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
import math
import struct
from collections.abc import Callable, Iterable
from threading import Thread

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
        self.thread: Thread | None = None

    def start(self, duration_s: float = 8.0) -> None:
        """Generates the audio signal and send it to the transport."""
        self.thread = Thread(target=self._run, args=(duration_s,), daemon=True)
        self.thread.start()

    def _run(self, duration_s: float) -> None:
        stereo_bytes = self._generate_stereo_sine(SINE_FREQUENCY, SINE_DURATION)

        # Send the requested audio.
        audio = itertools.repeat(stereo_bytes, int(duration_s / SINE_DURATION))

        self.transport(audio)

    def _generate_stereo_sine(self, f: float, duration: float) -> bytes:
        num_samples = int(self.fs * duration)
        pack_format = f"<{num_samples * 2}h"
        data = []
        for i in range(num_samples):
            val = self.amplitude * math.sin(2 * math.pi * i * (f / self.fs))
            val_int = int(val * 32767)
            val_int = max(-32768, min(32767, val_int))
            data.append(val_int)
            data.append(0)
        return struct.pack(pack_format, *data)

    def wait_complete(self) -> None:
        """Waits until the audio signal is generated and sent."""
        assert self.thread is not None
        self.thread.join()
