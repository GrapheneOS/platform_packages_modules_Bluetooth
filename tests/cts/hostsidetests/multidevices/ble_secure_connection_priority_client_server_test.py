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

"""Bluetooth LE Secure Connection Priority Client/Server Test."""

import base64
import datetime
import sys
import threading
import time

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device


_TIMEOUT = datetime.timedelta(seconds=15)

SERVICE_UUID = "00009999-0000-1000-8000-00805f9b34fb"
CHAR_READ_WRITE = "00009998-0000-1000-8000-00805f9b34fb"

SERVER_SERVICES = [{
    "UUID": SERVICE_UUID,
    "Type": "SERVICE_TYPE_PRIMARY",
    "Characteristics": [{
        "UUID": CHAR_READ_WRITE,
        "Properties": "PROPERTY_READ|PROPERTY_WRITE",
        "Permissions": "PERMISSION_READ|PERMISSION_WRITE",
        "Data": base64.b64encode(b"Hello").decode("utf-8"),
    }],
}]

CONNECTION_PRIORITY_BALANCED = 0
CONNECTION_PRIORITY_HIGH = 1
CONNECTION_PRIORITY_LOW_POWER = 2


class BleSecureConnectionPriorityClientServerTest(base_test.BaseTestClass):
  """Test class for Bluetooth LE Secure Connection Priority Test."""

  dut: android_device.AndroidDevice
  ref: android_device.AndroidDevice
  _keepalive_stop_event: threading.Event | None = None
  _keepalive_thread: threading.Thread | None = None

  def setup_class(self):
    super().setup_class()
    self.ads = self.register_controller(android_device)
    self.dut = self.ads[0]  # Server (DUT)
    self.ref = self.ads[1]  # Client (REF)
    cts_bluetooth_utils.setup_devices(self.ads, self.user_params)

  def setup_test(self):
    super().setup_test()
    for ad in [self.dut, self.ref]:
      if not ad.bt.btIsEnabled():
        ad.log.info("Enabling Bluetooth")
        ad.bt.btEnable()
      # Ensure they are unpaired at start of secure test
      cts_bluetooth_utils.clear_bonded_devices(ad)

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

    # Disable Bluetooth and unpair after test
    for ad in [self.dut, self.ref]:
      cts_bluetooth_utils.clear_bonded_devices(ad)
      if ad.bt.btIsEnabled():
        ad.log.info("Disabling Bluetooth")
        cts_bluetooth_utils.disable_bluetooth(ad)

    # Pull snoop logs after disabling BT
    for ad, prefix in [(self.dut, "dut"), (self.ref, "ref")]:
      cts_bluetooth_utils.collect_snoop_log(ad, prefix, self.log_path)

    super().teardown_test()

  def _start_keepalive_daemon(self):
    """Starts a daemon thread to send dummy reads to keep LE link alive."""
    self._keepalive_stop_event = threading.Event()

    def keepalive_loop():
      while (
          self._keepalive_stop_event and not self._keepalive_stop_event.is_set()
      ):
        try:
          self.ref.log.info("Sending dummy read to keep LE link alive")
          self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_READ_WRITE)
        except Exception as e:  # pylint: disable=broad-except
          self.ref.log.warning(f"Keepalive read failed: {e}")
        time.sleep(1.0)

    self._keepalive_thread = threading.Thread(
        target=keepalive_loop, daemon=True
    )
    self._keepalive_thread.start()

  def _stop_keepalive_daemon(self, handler):
    """Stops the keepalive thread and discards accumulated read events."""
    if self._keepalive_stop_event:
      self._keepalive_stop_event.set()
    if self._keepalive_thread:
      self._keepalive_thread.join(timeout=2.0)
    # Discard all accumulated keepalive read events
    handler.getAll("onCharacteristicRead")

  def test_ble_secure_connection_priority(self):
    """Verifies BLE Secure Connection Priority changes (Bonded GATT connection).

    Steps:
      1. Start BLE GATT server and start advertising on DUT.
      2. Start scanning on REF and locate the DUT's address.
      3. Pair and bond client (REF) and server (DUT).
      4. Connect client to server securely and discover services.
      5. Perform baseline GATT operations (read/write) at default connection
         priority.
      6. Request LOW_POWER connection priority, verify the connection interval
         increases, and perform GATT operations.
      7. Request BALANCED connection priority, verify the connection interval
         decreases to a medium range, and perform GATT operations.
      8. Request HIGH connection priority, verify the connection interval
         decreases to a minimum range, and perform GATT operations.
      9. Disconnect client and server.
    """

    # 1. Start Server on DUT
    server_handler = self.dut.bt.bleStartServer(SERVER_SERVICES)

    # Start Advertising on DUT
    adv_settings = {
        "AdvertiseMode": "ADVERTISE_MODE_LOW_LATENCY",
        "Connectable": True,
    }
    adv_data = {"ServiceData": [{"UUID": SERVICE_UUID}]}
    adv_handler = self.dut.bt.bleStartAdvertising(adv_settings, adv_data)
    adv_event = adv_handler.waitAndGet(
        "onStartSuccess", _TIMEOUT.total_seconds()
    )
    asserts.assert_true(adv_event, "Failed to start advertising on DUT")

    # 2. Scan on REF
    scan_filters = [{"ServiceUuid": SERVICE_UUID}]
    scan_settings = {"ScanMode": "SCAN_MODE_LOW_LATENCY"}
    scanner_handler = self.ref.bt.bleStartScan(scan_filters, scan_settings)

    scan_event = scanner_handler.waitAndGet("onScanResult", timeout=10)
    self.ref.bt.bleStopScan(scanner_handler.callback_id)

    dut_address = scan_event.data["result"]["Device"]["Address"]
    self.ref.log.info(f"Found DUT address: {dut_address}")

    # Get client address from REF to verify bonding status
    client_address = self.ref.bt.btGetAddress()

    # 3. Pair Devices
    self.dut.log.info("Starting auto-accept pairing on Server")
    self.dut.bt.btStartAutoAcceptIncomingPairRequest()
    self.ref.log.info("Starting auto-accept pairing on Client")
    self.ref.bt.btStartAutoAcceptIncomingPairRequest()

    # Wait for previous connections to disconnect before pairing
    cts_bluetooth_utils.wait_for_disconnection(self.ref, dut_address)
    cts_bluetooth_utils.wait_for_disconnection(self.dut, client_address)

    paired = False
    for attempt in range(3):
      try:
        self.ref.log.info(
            f"Initiating pairing to DUT: {dut_address} (Attempt {attempt + 1})"
        )
        self.ref.bt.btPairDevice(dut_address)

        self.dut.log.info("Verifying devices are bonded")
        cts_bluetooth_utils.assert_device_bonded_via_address(
            self.ref, dut_address
        )
        cts_bluetooth_utils.assert_device_bonded_via_address(
            self.dut, client_address
        )
        paired = True
        break
      except Exception as e:  # pylint: disable=broad-except
        self.ref.log.warning(f"Pairing attempt {attempt + 1} failed: {e}")
        if attempt < 2:
          self.ref.log.info("Resetting Bluetooth states for retry...")
          # Unpair & Reset Bluetooth on both sides
          for ad in [self.ref, self.dut]:
            cts_bluetooth_utils.clear_bonded_devices(ad)
            if ad.bt.btIsEnabled():
              cts_bluetooth_utils.disable_bluetooth(ad)
            ad.bt.btEnable()

          # Restart GATT Server on DUT
          self.dut.log.info("Re-starting GATT Server on DUT for retry")
          server_handler = self.dut.bt.bleStartServer(SERVER_SERVICES)

          # Re-advertise on DUT
          self.dut.log.info("Re-advertising on Server for retry")
          adv_handler = self.dut.bt.bleStartAdvertising(adv_settings, adv_data)
          adv_event = adv_handler.waitAndGet(
              "onStartSuccess", _TIMEOUT.total_seconds()
          )
          if not adv_event:
            self.dut.log.warning("Failed to re-start advertising on DUT")

          # Re-scan on REF to populate BLE device cache
          self.ref.log.info("Re-scanning on Client to populate BLE cache")
          scanner_handler = self.ref.bt.bleStartScan(
              scan_filters, scan_settings
          )
          try:
            scanner_handler.waitAndGet("onScanResult", timeout=10)
          except Exception as scan_err:  # pylint: disable=broad-exception-caught
            self.ref.log.warning(
                f"Failed to scan and find DUT for retry: {scan_err}"
            )
          finally:
            self.ref.bt.bleStopScan(scanner_handler.callback_id)

          self.dut.bt.btStartAutoAcceptIncomingPairRequest()
          self.ref.bt.btStartAutoAcceptIncomingPairRequest()

    asserts.assert_true(
        paired, "Failed to pair and bond devices after 3 attempts"
    )

    self.dut.log.info("Stopping auto-accept pairing")
    self.dut.bt.btStopAutoAcceptIncomingPairRequest()
    self.ref.bt.btStopAutoAcceptIncomingPairRequest()

    # 4. Connect from REF to DUT (Secure because they are bonded)
    connected = False
    for attempt in range(3):
      self.ref.log.info(f"Connection attempt {attempt + 1}")
      client_handler = self.ref.bt.bleConnectGatt(dut_address)
      try:
        client_connect_event = client_handler.waitAndGet(
            "onConnectionStateChange", _TIMEOUT.total_seconds()
        )
        if client_connect_event.data["newState"] == "STATE_CONNECTED":
          server_connect_event = server_handler.waitAndGet(
              "onConnectionStateChange", _TIMEOUT.total_seconds()
          )
          if server_connect_event.data["newState"] == "STATE_CONNECTED":
            connected = True
            break
          else:
            self.ref.log.warning(
                f"Server did not connect on attempt {attempt + 1}:"
                f" {server_connect_event.data['newState']}"
            )
        else:
          self.ref.log.warning(
              f"Client did not connect on attempt {attempt + 1}:"
              f" {client_connect_event.data['newState']}"
          )
      except Exception as e:  # pylint: disable=broad-except
        self.ref.log.warning(
            f"Attempt {attempt + 1} failed with exception: {e}"
        )

      # Clean up before retry
      self.ref.bt.bleDisconnect()
      server_handler.getAll("onConnectionStateChange")

    asserts.assert_true(
        connected, "Failed to connect client/server after 3 attempts"
    )

    # Stop advertising now that we are connected
    self.dut.bt.bleStopAdvertising(adv_handler.callback_id)

    # Discover services on client
    self.ref.bt.bleDiscoverServices()
    discover_event = client_handler.waitAndGet(
        "onServiceDiscovered", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        discover_event.data["status"],
        "GATT_SUCCESS",
        "Service discovery failed",
    )

    # Perform baseline GATT operation (Default priority)
    self._perform_gatt_op_and_verify(
        "Baseline",
        b"Hello",
        b"World1",
        server_handler,
        client_handler,
    )

    # --- Test Priority: LOW_POWER ---
    client_handler.getAll("onConnectionUpdated")
    self.ref.log.info("Requesting CONNECTION_PRIORITY_LOW_POWER")
    success = self.ref.bt.bleRequestConnectionPriority(
        CONNECTION_PRIORITY_LOW_POWER
    )
    asserts.assert_true(success, "Request connection priority LOW_POWER failed")

    # Use keepalive because transitioning to a larger interval (LOW_POWER)
    # can be slow, risking supervision timeout if the link is idle.
    self._start_keepalive_daemon()
    try:
      update_event = client_handler.waitAndGet(
          "onConnectionUpdated", _TIMEOUT.total_seconds()
      )
    finally:
      self._stop_keepalive_daemon(client_handler)
    asserts.assert_equal(
        update_event.data["status"],
        "GATT_SUCCESS",
        "Connection update to LOW_POWER failed",
    )
    interval_low = update_event.data["interval"]
    self.ref.log.info(f"Interval after LOW_POWER request: {interval_low}")

    # Verify interval is large (typically >= 80, which is 100ms)
    asserts.assert_true(
        interval_low >= 80, f"Expected interval_low >= 80, got {interval_low}"
    )

    self._perform_gatt_op_and_verify(
        "Priority LOW_POWER",
        b"World1",
        b"World2",
        server_handler,
        client_handler,
    )

    # --- Test Priority: BALANCED ---
    client_handler.getAll("onConnectionUpdated")
    self.ref.log.info("Requesting CONNECTION_PRIORITY_BALANCED")
    success = self.ref.bt.bleRequestConnectionPriority(
        CONNECTION_PRIORITY_BALANCED
    )
    asserts.assert_true(success, "Request connection priority BALANCED failed")

    # Use keepalive because we are transitioning FROM LOW_POWER (large interval,
    # fragile connection) which is slow (~5s) and prone to timeout if idle.
    self._start_keepalive_daemon()
    try:
      update_event = client_handler.waitAndGet(
          "onConnectionUpdated", _TIMEOUT.total_seconds()
      )
    finally:
      self._stop_keepalive_daemon(client_handler)
    asserts.assert_equal(
        update_event.data["status"],
        "GATT_SUCCESS",
        "Connection update to BALANCED failed",
    )
    interval_balanced = update_event.data["interval"]
    self.ref.log.info(f"Interval after BALANCED request: {interval_balanced}")

    # Verify interval is medium (typically 24 to 40, which is 30ms to 50ms)
    asserts.assert_true(
        24 <= interval_balanced <= 40,
        f"Expected 24 <= interval_balanced <= 40, got {interval_balanced}",
    )
    asserts.assert_true(
        interval_balanced < interval_low,
        f"Expected interval_balanced ({interval_balanced}) < interval_low"
        f" ({interval_low})",
    )

    self._perform_gatt_op_and_verify(
        "Priority BALANCED",
        b"World2",
        b"World3",
        server_handler,
        client_handler,
    )

    # --- Test Priority: HIGH ---
    client_handler.getAll("onConnectionUpdated")
    self.ref.log.info("Requesting CONNECTION_PRIORITY_HIGH")
    success = self.ref.bt.bleRequestConnectionPriority(CONNECTION_PRIORITY_HIGH)
    asserts.assert_true(success, "Request connection priority HIGH failed")

    update_event = client_handler.waitAndGet(
        "onConnectionUpdated", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        update_event.data["status"],
        "GATT_SUCCESS",
        "Connection update to HIGH failed",
    )
    interval_high = update_event.data["interval"]
    self.ref.log.info(f"Interval after HIGH request: {interval_high}")

    # Verify interval is small (typically <= 12, which is 15ms)
    asserts.assert_true(
        interval_high <= 12,
        f"Expected interval_high <= 12, got {interval_high}",
    )
    asserts.assert_true(
        interval_high < interval_balanced,
        f"Expected interval_high ({interval_high}) < interval_balanced"
        f" ({interval_balanced})",
    )

    self._perform_gatt_op_and_verify(
        "Priority HIGH",
        b"World3",
        b"World4",
        server_handler,
        client_handler,
    )

    # Disconnect
    self.ref.bt.bleDisconnect()
    client_disconnect_event = client_handler.waitAndGet(
        "onConnectionStateChange", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        client_disconnect_event.data["newState"],
        "STATE_DISCONNECTED",
        "Failed to disconnect client",
    )

  def _perform_gatt_op_and_verify(
      self,
      stage,
      expected_read,
      write_value,
      server_handler,
      client_handler,
  ):
    """Helper to perform GATT write and read, verifying success."""
    self.ref.log.info(f"[{stage}] Performing GATT operations")

    # Discard any pending read events from keepalive
    client_handler.getAll("onCharacteristicRead")

    # Read initial and verify
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_READ_WRITE)
    read_event = client_handler.waitAndGet(
        "onCharacteristicRead", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        read_event.data["status"],
        "GATT_SUCCESS",
        f"[{stage}] Initial read failed",
    )
    read_val = base64.b64decode(read_event.data["Data"])
    asserts.assert_equal(
        read_val,
        expected_read,
        f"[{stage}] Initial read value mismatch. Expected {expected_read}, got"
        f" {read_val}",
    )

    # Write
    write_data_b64 = base64.b64encode(write_value).decode("utf-8")
    success = self.ref.bt.bleWriteOperation(
        SERVICE_UUID, CHAR_READ_WRITE, write_data_b64
    )
    asserts.assert_true(
        success, f"[{stage}] Write operation failed (returned false)"
    )

    # Wait for write request on server
    write_req_event = server_handler.waitAndGet(
        "onCharacteristicWriteRequest", _TIMEOUT.total_seconds()
    )
    server_written_data = base64.b64decode(write_req_event.data["Data"])
    asserts.assert_equal(
        server_written_data,
        write_value,
        f"[{stage}] Server received unexpected write data. "
        f"Expected {write_value}, got {server_written_data}",
    )

    # Wait for write confirmation on client to prevent GATT busy race conditions
    write_confirm_event = client_handler.waitAndGet(
        "onCharacteristicWrite", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        write_confirm_event.data["status"],
        "GATT_SUCCESS",
        f"[{stage}] Client write failed",
    )

    # Read back and verify
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_READ_WRITE)
    read_event = client_handler.waitAndGet(
        "onCharacteristicRead", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        read_event.data["status"],
        "GATT_SUCCESS",
        f"[{stage}] Read back failed",
    )
    read_val = base64.b64decode(read_event.data["Data"])
    asserts.assert_equal(
        read_val,
        write_value,
        f"[{stage}] Read back value mismatch. Expected {write_value}, got"
        f" {read_val}",
    )


if __name__ == "__main__":
  test_runner.main()
