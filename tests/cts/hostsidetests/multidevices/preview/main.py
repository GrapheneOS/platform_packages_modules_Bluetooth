# Copyright 2026 The Android Open Source Project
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

"""Test suite for CTS Verifier Bluetooth Multi-Device Preview tests."""

import sys
from mobly import suite_runner

import gatt_client_test
import gatt_server_test
import rfcomm_test


if __name__ == "__main__":
  # Take test args after '--'
  if "--" in sys.argv:
    index = sys.argv.index("--")
    sys.argv = sys.argv[:1] + sys.argv[index + 1:]
  suite_runner.run_suite([
      gatt_client_test.GattClientTest,
      gatt_server_test.GattServerTest,
      rfcomm_test.RfcommTest,
  ])
