#  Copyright (C) 2026 The Android Open Source Project
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

"""Test suite for CTS Verifier Bluetooth automation tests."""

import ble_advertising_set_test
import ble_coc_insecure_client_server_test
import ble_coc_secure_client_server_test
import ble_insecure_client_server_test
import ble_insecure_connection_priority_client_server_test
import ble_secure_client_server_test
import ble_secure_connection_priority_client_server_test
import ble_tx_power_level_test
import bt_classic_rfcomm_insecure_test
import bt_classic_rfcomm_secure_test
import bt_hid_test
import bt_toggle_test
from mobly import suite_runner


if __name__ == '__main__':
  suite_runner.run_suite([
      bt_toggle_test.BtToggleTest,
      bt_hid_test.BtHidTest,
      bt_classic_rfcomm_secure_test.BtClassicRfcommSecureTest,
      bt_classic_rfcomm_insecure_test.BtClassicRfcommInsecureTest,
      ble_insecure_client_server_test.BleInsecureClientServerTest,
      ble_secure_client_server_test.BleSecureClientServerTest,
      ble_insecure_connection_priority_client_server_test.BleInsecureConnectionPriorityClientServerTest,
      ble_secure_connection_priority_client_server_test.BleSecureConnectionPriorityClientServerTest,
      ble_coc_insecure_client_server_test.BleCocInsecureClientServerTest,
      ble_coc_secure_client_server_test.BleCocSecureClientServerTest,
      ble_tx_power_level_test.BleTxPowerLevelTest,
      ble_advertising_set_test.BleAdvertisingSetTest,
  ])
