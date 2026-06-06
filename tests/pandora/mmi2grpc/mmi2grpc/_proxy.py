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
"""Profile proxy base module."""

from typing import Any

import grpc
from pandora.os_grpc import Os

from mmi2grpc._helpers import format_function


class ProfileProxy:
    """Profile proxy base class."""

    def __init__(self, channel: grpc.Channel) -> None:
        self.os: Os = Os(channel)

    def interact(self, test: str, mmi_name: str, mmi_description: str, pts_addr: bytes) -> Any:
        """Translate a MMI call to its corresponding implementation.

        Args:
            test: PTS test id.
            mmi_name: MMI name.
            mmi_description: MMI description.
            pts_addr: Bluetooth MAC address of the PTS in bytes.

        Raises:
            AttributeError: the MMI is not implemented.
        """
        try:
            if not mmi_name.isidentifier():
                mmi_name = "_mmi_" + mmi_name
            self.log(f"starting MMI {mmi_name}")
            out = getattr(self, mmi_name)(test=test, description=mmi_description, pts_addr=pts_addr)
            self.log(f"finishing MMI {mmi_name}")
            return out
        except AttributeError:
            code = format_function(mmi_name, mmi_description)
            assert False, f'Unhandled mmi {mmi_name}\n{code}'

    def log(self, text: str = "") -> None:
        self.os.Log(text=text)

    def test_started(self, test: str, *args: Any, **kwargs: Any) -> str:
        return "OK"
