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

"""Bluetooth LE Tx Power Level Test."""

import base64
import datetime
import sys
import time

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device


_TIMEOUT = datetime.timedelta(seconds=5)
_SCAN_DURATION_SEC = 5
_UUID = "00008888-0000-1000-8000-00805f9b34fb"


class BleTxPowerLevelTest(base_test.BaseTestClass):
  """Test class for Bluetooth LE Tx Power Level Test."""

  def setup_class(self):
    super().setup_class()
    # Register two Android devices.
    self.ads = self.register_controller(android_device, min_number=2)
    self.ads = self.ads[:2]
    self.dut = self.ads[0]  # Advertiser
    self.ref = self.ads[1]  # Scanner
    cts_bluetooth_utils.setup_devices(self.ads, self.user_params)

  def setup_test(self):
    super().setup_test()
    for ad in self.ads:
      cts_bluetooth_utils.reset_bt_state(ad)

  def teardown_test(self):
    # Collect logcat excerpt
    for ad in [self.dut, self.ref]:
      ad.services.create_output_excerpts_all(self.current_test_info)

    # Collect dumpsys if failed, before disabling BT
    exc_type, _, _ = sys.exc_info()
    if exc_type is not None and exc_type not in (
        signals.TestPass,
        signals.TestSkip,
    ):
      for ad, prefix in [(self.dut, "dut"), (self.ref, "ref")]:
        cts_bluetooth_utils.collect_dumpsys_bt_manager_log(
            ad, prefix, self.log_path
        )

    # Disable Bluetooth after test
    for ad in [self.dut, self.ref]:
      cts_bluetooth_utils.clear_bonded_devices(ad)
      cts_bluetooth_utils.disable_bluetooth(ad)

    # Pull snoop logs after disabling BT
    for ad, prefix in [(self.dut, "dut"), (self.ref, "ref")]:
      cts_bluetooth_utils.collect_snoop_log(ad, prefix, self.log_path)

    super().teardown_test()

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_ble_tx_power_level(self):
    """Verifies BLE Tx power levels.

    Steps:
      1. Start advertising on DUT with different power levels concurrently
         (ULTRA_LOW, LOW, MEDIUM, HIGH) containing a unique identifier in
         service data.
      2. Start scanning on REF to scan and collect advertisements.
      3. Extract RSSI and Tx Power levels from the scan results for each power
         level.
      4. Verify that average RSSI values follow the expected order:
         ULTRA_LOW < LOW < MEDIUM < HIGH.
      5. Verify that the recorded Tx Power Levels in the advertisements match
      the
         expected power levels for each setting.
    """
    # Check if DUT supports multiple advertisement
    asserts.skip_if(
        not self.dut.bt.btIsMultipleAdvertisementSupported(),
        "DUT does not support multiple advertisement",
    )

    levels = ["ULTRA_LOW", "LOW", "MEDIUM", "HIGH"]
    handlers = {}

    # Step 1: Start advertising on DUT with different power levels concurrently
    for i, level in enumerate(levels):
      settings = {
          "AdvertiseMode": "ADVERTISE_MODE_LOW_LATENCY",
          "TxPowerLevel": f"ADVERTISE_TX_POWER_{level}",
          "Connectable": False,
      }
      # CTS-V uses 15 bytes: [0x01, 0x05, 0, 0, 0, ..., i]
      service_data_bytes = bytes([0x01, 0x05] + [0] * 12 + [i])
      data_str = base64.b64encode(service_data_bytes).decode("utf-8")
      data = {
          "ServiceData": [{"UUID": _UUID, "Data": data_str}],
          "ManufacturerData": {
              "ManufacturerId": 7,
              "ManufacturerSpecificData": base64.b64encode(b"").decode("utf-8"),
          },
          "IncludeTxPowerLevel": True,
      }
      handlers[level] = self.dut.bt.bleStartAdvertising(settings, data)

    # Verify all advertisements started successfully
    for level, handler in handlers.items():
      event = handler.waitAndGet("onStartSuccess", _TIMEOUT.total_seconds())
      asserts.assert_true(
          event, f"Failed to start advertising for level {level}"
      )

    # Step 2: Scan on REF and collect RSSI values
    scan_filters = [{"ServiceUuid": _UUID}]
    scan_settings = {"ScanMode": "SCAN_MODE_LOW_LATENCY"}
    scanner_handler = self.ref.bt.bleStartScan(scan_filters, scan_settings)

    self.ref.log.info(f"Scanning for {_SCAN_DURATION_SEC} seconds...")
    time.sleep(_SCAN_DURATION_SEC)
    self.ref.bt.bleStopScan(scanner_handler.callback_id)

    # Step 3: Process scan results
    events = scanner_handler.getAll("onScanResult")
    rssi_by_level = {0: [], 1: [], 2: [], 3: []}
    tx_power_by_level = {0: [], 1: [], 2: [], 3: []}
    mac_by_level = {0: set(), 1: set(), 2: set(), 3: set()}

    for event in events:
      result = event.data["result"]
      scan_record = result["ScanRecord"]
      services = scan_record.get("Services", [])
      for service in services:
        if service["UUID"].lower() == _UUID.lower():
          data_bytes = base64.b64decode(service["Data"])
          if len(data_bytes) == 15:
            level_index = data_bytes[14]
            rssi = result["Rssi"]
            if level_index in rssi_by_level:
              rssi_by_level[level_index].append(rssi)
              tx_power = scan_record.get("TxPowerLevel")
              if tx_power is not None and tx_power != -2147483648:
                tx_power_by_level[level_index].append(tx_power)
              device = result.get("Device", {}) or {}
              mac = device.get("Address") or device.get("address") or ""
              if mac:
                mac_by_level[level_index].add(mac)

    # Stop advertising on DUT
    for handler in handlers.values():
      self.dut.bt.bleStopAdvertising(handler.callback_id)

    # Verify that a MAC address was collected for each power level
    for level_index in range(4):
      self.ref.log.info(
          f"MACs collected for {levels[level_index]}:"
          f" {mac_by_level[level_index]}"
      )
      asserts.assert_true(
          len(mac_by_level[level_index]) > 0,
          f"Missing MAC address for power level {levels[level_index]}. Spec"
          " requires 'All power level receive a mac address.'",
      )

    # Step 4: Verify RSSI values
    for level_index in range(4):
      asserts.assert_true(
          len(rssi_by_level[level_index]) > 0,
          f"No packets received for power level {levels[level_index]}",
      )

    avg_rssi = {}
    for level_index in range(4):
      avg_rssi[level_index] = sum(rssi_by_level[level_index]) / len(
          rssi_by_level[level_index]
      )
      self.ref.log.info(
          f"Average RSSI for {levels[level_index]}: {avg_rssi[level_index]}"
      )

    # Verify RSSI order: ULTRA_LOW < LOW < MEDIUM < HIGH
    # Since RSSI is negative, higher power means less negative (larger value)
    # e.g., -80 < -70 < -60 < -50
    asserts.assert_true(
        avg_rssi[0] < avg_rssi[1],
        f"RSSI ULTRA_LOW ({avg_rssi[0]}) should be less than LOW"
        f" ({avg_rssi[1]})",
    )
    asserts.assert_true(
        avg_rssi[1] < avg_rssi[2],
        f"RSSI LOW ({avg_rssi[1]}) should be less than MEDIUM ({avg_rssi[2]})",
    )
    asserts.assert_true(
        avg_rssi[2] < avg_rssi[3],
        f"RSSI MEDIUM ({avg_rssi[2]}) should be less than HIGH ({avg_rssi[3]})",
    )

    # Step 5: Verify Tx Power Levels
    expected_power_dbm = {
        0: -21,  # ULTRA_LOW
        1: -15,  # LOW
        2: -7,   # MEDIUM
        3: 1,    # HIGH
    }
    allowance = 5

    for level_index in range(4):
      level_name = levels[level_index]
      recorded_powers = tx_power_by_level[level_index]
      asserts.assert_true(
          len(recorded_powers) > 0,
          f"No Tx Power Level recorded in packets for level {level_name}"
      )
      expected = expected_power_dbm[level_index]
      for power in recorded_powers:
        asserts.assert_true(
            expected - allowance <= power <= expected,
            f"Tx Power Level mismatch for {level_name}: expected in "
            f"[{expected - allowance}, {expected}], got {power}"
        )


if __name__ == "__main__":
  test_runner.main()
