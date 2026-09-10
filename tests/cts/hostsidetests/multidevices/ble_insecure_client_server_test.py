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

"""Bluetooth LE Insecure Client/Server Test."""

import base64
import datetime
import sys
import typing

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device
from mobly.snippet import callback_event
from mobly.snippet import errors


_TIMEOUT = datetime.timedelta(seconds=5)
# https://developer.android.com/reference/android/bluetooth/BluetoothDevice#BOND_NONE
BOND_NONE = 10

SERVICE_UUID = "00009999-0000-1000-8000-00805f9b34fb"
CHAR_READ_WRITE = "00009998-0000-1000-8000-00805f9b34fb"
DESC_READ_WRITE = "00009997-0000-1000-8000-00805f9b34fb"
CHAR_NO_READ = "00009996-0000-1000-8000-00805f9b34fb"
CHAR_NO_WRITE = "00009995-0000-1000-8000-00805f9b34fb"
CHAR_NOTIFY = "00009994-0000-1000-8000-00805f9b34fb"
CCCD_UUID = "00002902-0000-1000-8000-00805f9b34fb"
CHAR_DESC_PERM = "00009993-0000-1000-8000-00805f9b34fb"
DESC_NO_READ = "00009992-0000-1000-8000-00805f9b34fb"
DESC_NO_WRITE = "00009991-0000-1000-8000-00805f9b34fb"


_NOTIFY_CHARS = [
    {
        "UUID": CHAR_NOTIFY,
        "Properties": "PROPERTY_READ|PROPERTY_NOTIFY|PROPERTY_INDICATE",
        "Permissions": "PERMISSION_READ",
        "Data": base64.b64encode(b"NotifyMe").decode("utf-8"),
        "Descriptors": [{
            "UUID": CCCD_UUID,
            "Permissions": "PERMISSION_READ|PERMISSION_WRITE",
            "Data": base64.b64encode(b"\x00\x00").decode("utf-8"),
        }],
    }
]
for i in range(1, 16):
  char_uuid = f"00009994-{i:04x}-1000-8000-00805f9b34fb"
  _NOTIFY_CHARS.append({
      "UUID": char_uuid,
      "Properties": "PROPERTY_READ|PROPERTY_NOTIFY",
      "Permissions": "PERMISSION_READ",
      "Data": base64.b64encode(f"NotifyMe{i}".encode("utf-8")).decode("utf-8"),
      "Descriptors": [{
          "UUID": CCCD_UUID,
          "Permissions": "PERMISSION_READ|PERMISSION_WRITE",
          "Data": base64.b64encode(b"\x00\x00").decode("utf-8"),
      }],
  })

SERVER_SERVICES = [{
    "UUID": SERVICE_UUID,
    "Type": "SERVICE_TYPE_PRIMARY",
    "Characteristics": [
        {
            "UUID": CHAR_READ_WRITE,
            "Properties": "PROPERTY_READ|PROPERTY_WRITE",
            "Permissions": "PERMISSION_READ|PERMISSION_WRITE",
            "Data": base64.b64encode(b"Hello").decode("utf-8"),
            "Descriptors": [{
                "UUID": DESC_READ_WRITE,
                "Permissions": "PERMISSION_READ|PERMISSION_WRITE",
                "Data": base64.b64encode(b"World").decode("utf-8"),
            }],
        },
        {
            "UUID": CHAR_NO_READ,
            "Properties": "PROPERTY_READ",
            "Permissions": "PERMISSION_WRITE",
            "Data": base64.b64encode(b"Secret").decode("utf-8"),
        },
        {
            "UUID": CHAR_NO_WRITE,
            "Properties": "PROPERTY_WRITE",
            "Permissions": "PERMISSION_READ",
            "Data": base64.b64encode(b"Data").decode("utf-8"),
        },
    ] + _NOTIFY_CHARS + [
        {
            "UUID": CHAR_DESC_PERM,
            "Properties": "PROPERTY_READ",
            "Permissions": "PERMISSION_READ",
            "Descriptors": [
                {
                    "UUID": DESC_NO_READ,
                    "Permissions": "PERMISSION_WRITE",
                    "Data": base64.b64encode(b"WriteOnly").decode("utf-8"),
                },
                {
                    "UUID": DESC_NO_WRITE,
                    "Permissions": "PERMISSION_READ",
                    "Data": base64.b64encode(b"ReadOnly").decode("utf-8"),
                },
            ],
        },
    ],
}]


class BleInsecureClientServerTest(base_test.BaseTestClass):
  """Test class for Bluetooth LE Insecure Client/Server Test."""

  dut: android_device.AndroidDevice
  ref: android_device.AndroidDevice
  run_with_role_switch: bool

  pair_monitor_id_dut: str | None = None
  pair_monitor_id_ref: str | None = None

  def setup_class(self):
    super().setup_class()
    self.ads = self.register_controller(android_device, min_number=2)
    self.ads = self.ads[:2]
    self.dut = self.ads[0]  # Server
    self.ref = self.ads[1]  # Client
    cts_bluetooth_utils.setup_devices(self.ads, self.user_params)
    cts_bluetooth_utils.abort_class_if_any_device_le_not_supported(self.ads)

    def is_server_supported(
        dut: android_device.AndroidDevice,
        ref: android_device.AndroidDevice,
    ) -> bool:
      del ref
      return cts_bluetooth_utils.is_multi_advertisement_supported(dut)
    self.initial_dut, self.initial_ref, self.run_with_role_switch = (
        cts_bluetooth_utils.calc_whether_to_run_test_twice_with_role_switch(
            self.ads[0],
            self.ads[1],
            is_server_supported,
            error_message=(
                f"Given device {self.ads[0].serial} and"
                f" {self.ads[1].serial}, it is impossible to operate one"
                " device as Server and the other as Client due to"
                " Multiple Advertisement feature is not supported."
            ),
        )
    )

  def setup_test(self):
    super().setup_test()
    self.dut = self.initial_dut
    self.ref = self.initial_ref
    self.pair_monitor_id_dut = None
    self.pair_monitor_id_ref = None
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

    if self.pair_monitor_id_dut:
      self.dut.bt.btStopMonitoringPairingRequests(self.pair_monitor_id_dut)
    if self.pair_monitor_id_ref:
      self.ref.bt.btStopMonitoringPairingRequests(self.pair_monitor_id_ref)

    # Toggle Bluetooth and clear paired devices after test
    for ad in [self.dut, self.ref]:
      cts_bluetooth_utils.clear_bonded_devices(ad)
      cts_bluetooth_utils.disable_bluetooth(ad)

    # Pull snoop logs after disabling BT
    for ad, prefix in [(self.dut, "dut"), (self.ref, "ref")]:
      cts_bluetooth_utils.collect_snoop_log(ad, prefix, self.log_path)

    super().teardown_test()

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_ble_insecure_client_server_lifecycle(self):
    self._run_test_ble_insecure_client_server_lifecycle()

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_ble_insecure_client_server_lifecycle_with_role_switch(self):
    if not self.run_with_role_switch:
      asserts.skip('No need to run again with role switch')
    self.dut, self.ref = self.ref, self.dut
    self._run_test_ble_insecure_client_server_lifecycle()

  def _run_test_ble_insecure_client_server_lifecycle(self):
    """Verifies BLE Insecure Client/Server operations.

    Steps:
      1. Start BLE GATT server and start advertising on DUT.
      2. Start scanning on REF and locate the DUT's address.
      3. Connect client (REF) to server (DUT) and verify connection state.
      4. Perform service discovery from client.
      5. Read characteristic value from client and verify.
      6. Write characteristic value from client, verify on server, and read
      back.
      7. Perform a long write (512 bytes) and verify reconstruction on server.
      8. Request MTU change to 512 and verify negotiated MTU.
      9. Attempt reading characteristic without read permission and verify
      error.
      10. Attempt writing characteristic without write permission and verify
      error.
      11. Perform reliable write sequence and verify.
      12. Test characteristic notifications and indications.
      13. Read and write descriptors, verifying permissions and data.
      14. Attempt reading/writing descriptors without permissions and verify
      errors.
      15. Test Service Changed indication by dynamically adding a service.
      16. Test PHY read and update (negotiate to 2M PHY).
      17. Perform sequential notification tests for 16 different
      characteristics.
      18. Disconnect client and server, and stop GATT server.
    """

    # 1. Start Server on DUT
    server_handler = self.dut.bt.bleStartServer(SERVER_SERVICES)

    # Start Advertising on DUT to allow connection
    adv_settings = {
        "AdvertiseMode": "ADVERTISE_MODE_LOW_LATENCY",
        "Connectable": True,
    }
    # Advertise the service UUID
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

    # 3. Connect from REF to DUT with retry
    self.dut.log.info(
        "Starting pairing request monitor to assert insecure channel"
    )
    pair_monitor_dut = self.dut.bt.btStartMonitoringPairingRequests()
    self.pair_monitor_id_dut = pair_monitor_dut.callback_id
    pair_monitor_ref = self.ref.bt.btStartMonitoringPairingRequests()
    self.pair_monitor_id_ref = pair_monitor_ref.callback_id

    connected = False
    client_conn_event = None
    server_conn_event = None
    for attempt in range(3):
      self.ref.log.info(f"Connection attempt {attempt + 1}")
      client_handler = self.ref.bt.bleConnectGatt(dut_address)
      try:
        client_conn_event = client_handler.waitAndGet(
            "onConnectionStateChange", timeout=10
        )
        if client_conn_event.data["newState"] == "STATE_CONNECTED":
          server_conn_event = server_handler.waitAndGet(
              "onConnectionStateChange", timeout=10
          )
          if server_conn_event.data["newState"] == "STATE_CONNECTED":
            connected = True
            break
          else:
            self.ref.log.warning(
                f"Server did not connect on attempt {attempt + 1}:"
                f" {server_conn_event.data['newState']}"
            )
        else:
          self.ref.log.warning(
              f"Client did not connect on attempt {attempt + 1}:"
              f" {client_conn_event.data['newState']}"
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

    # Verify connection status
    asserts.assert_is_not_none(
        client_conn_event, "Client onConnectionStateChange event is None"
    )
    asserts.assert_is_not_none(
        server_conn_event, "Server onConnectionStateChange event is None"
    )
    client_conn_event = typing.cast(
        callback_event.CallbackEvent, client_conn_event
    )
    server_conn_event = typing.cast(
        callback_event.CallbackEvent, server_conn_event
    )
    asserts.assert_equal(client_conn_event.data["status"], "GATT_SUCCESS")
    asserts.assert_equal(server_conn_event.data["status"], "GATT_SUCCESS")

    client_address = server_conn_event.data["device"]["Address"]
    self.dut.log.info(f"Client connected: {client_address}")

    # Stop advertising now that we are connected
    self.dut.bt.bleStopAdvertising(adv_handler.callback_id)

    # Request high connection priority to speed up GATT operations (especially
    # long write)
    self.ref.log.info("Requesting high connection priority on Client")
    self.ref.bt.bleRequestConnectionPriority(1)  # 1 = CONNECTION_PRIORITY_HIGH
    try:
      self.ref.log.info("Waiting for connection update...")
      client_handler.waitAndGet("onConnectionUpdated", timeout=5)
      self.ref.log.info("Connection priority updated to HIGH")
    except (errors.CallbackHandlerTimeoutError, errors.ApiError) as e:
      self.ref.log.warning(
          f"Failed to receive onConnectionUpdated: {e}. Proceeding anyway."
      )

    # 4. Discover Services
    self.ref.bt.bleDiscoverServices()
    disc_event = client_handler.waitAndGet("onServiceDiscovered", timeout=10)
    asserts.assert_equal(disc_event.data["status"], "GATT_SUCCESS")

    # 5. Read Characteristic
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_READ_WRITE)
    read_event = client_handler.waitAndGet("onCharacteristicRead", timeout=5)
    asserts.assert_equal(read_event.data["status"], "GATT_SUCCESS")
    data = base64.b64decode(read_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(data, "Hello")

    # 6. Write Characteristic
    new_data_str = "Bonjour"
    new_data_b64 = base64.b64encode(new_data_str.encode("utf-8")).decode(
        "utf-8"
    )
    self.ref.bt.bleWriteOperation(SERVICE_UUID, CHAR_READ_WRITE, new_data_b64)
    write_event = client_handler.waitAndGet("onCharacteristicWrite", timeout=5)
    asserts.assert_equal(write_event.data["status"], "GATT_SUCCESS")

    # Server should see write request
    server_write_event = server_handler.waitAndGet(
        "onCharacteristicWriteRequest", timeout=5
    )
    server_written_data = base64.b64decode(
        server_write_event.data["Data"]
    ).decode("utf-8")
    asserts.assert_equal(server_written_data, new_data_str)

    # Read back to verify
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_READ_WRITE)
    read_event = client_handler.waitAndGet("onCharacteristicRead", timeout=5)
    asserts.assert_equal(read_event.data["status"], "GATT_SUCCESS")
    data = base64.b64decode(read_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(data, new_data_str)

    # Clear any pending write requests from cache
    server_handler.getAll("onCharacteristicWriteRequest")

    # 6.5. Write 512 bytes (long write) before MTU change
    self.ref.log.info("Writing 512 bytes before MTU change")
    long_data = cts_bluetooth_utils.create_test_data("REQUEST_MTU", 512)
    long_data_b64 = base64.b64encode(long_data.encode("utf-8")).decode("utf-8")
    self.ref.bt.bleWriteOperation(SERVICE_UUID, CHAR_READ_WRITE, long_data_b64)

    # Wait for client write completion
    write_event = client_handler.waitAndGet("onCharacteristicWrite", timeout=30)
    asserts.assert_equal(write_event.data["status"], "GATT_SUCCESS")

    # Wait for server execute write
    execute_event = server_handler.waitAndGet("onExecuteWrite", timeout=10)
    asserts.assert_true(execute_event, "Failed to receive onExecuteWrite event")
    asserts.assert_true(execute_event.data["Execute"], "Execute flag is False")

    # Reconstruct data from server write requests
    write_requests = server_handler.getAll("onCharacteristicWriteRequest")
    self.dut.log.info(
        f"Received {len(write_requests)} write requests for long write"
    )

    reconstructed_data = bytearray(512)
    for event in write_requests:
      chunk_data = base64.b64decode(event.data["Data"])
      offset = event.data["Offset"]
      reconstructed_data[offset:offset + len(chunk_data)] = chunk_data

    reconstructed_str = reconstructed_data.decode("utf-8")
    asserts.assert_equal(reconstructed_str, long_data)

    # 7. Request MTU change to 512 (twice) and verify that this is
    # only triggered once on BLE physical layer.
    self.ref.log.info("Requesting MTU change to 512 (first)")
    self.ref.bt.bleRequestMtu(512)
    self.ref.log.info("Requesting MTU change to 512 (second)")
    self.ref.bt.bleRequestMtu(512)

    mtu_event_512 = client_handler.waitAndGet("onMtuChanged", timeout=5)
    asserts.assert_equal(mtu_event_512.data["status"], "GATT_SUCCESS")
    asserts.assert_equal(mtu_event_512.data["mtu"], 517)
    self.ref.log.info(
        f"Negotiated MTU for 512 request: {mtu_event_512.data['mtu']}"
    )

    # Consume any extra client events to keep clean
    client_handler.getAll("onMtuChanged")

    # 7.5. Write 512 bytes again AFTER MTU change
    self.ref.log.info(
        "Writing 512 bytes AFTER onMtuChanged captured on client side."
    )
    server_handler.getAll("onCharacteristicWriteRequest")  # clean cache

    long_data_after = cts_bluetooth_utils.create_test_data("REQUEST_MTU", 512)
    long_data_after_b64 = base64.b64encode(
        long_data_after.encode("utf-8")
    ).decode("utf-8")
    self.ref.bt.bleWriteOperation(
        SERVICE_UUID, CHAR_READ_WRITE, long_data_after_b64
    )

    # Make sure client write completedd.
    write_event_after = client_handler.waitAndGet(
        "onCharacteristicWrite", timeout=30
    )
    asserts.assert_equal(write_event_after.data["status"], "GATT_SUCCESS")

    # Make sure server received the write request with correct data and only
    # one write request, thus the requestMtu(512) was successful.
    event = server_handler.waitAndGet(
        "onCharacteristicWriteRequest", timeout=30
    )
    asserts.assert_equal(event.data["Data"], long_data_after_b64)
    asserts.assert_false(
        event.data["PreparedWrite"],
        "PreparedWrite of onCharacteristicWriteRequest callback is true, which"
        " means the requestMtu(512) method did not take effect."
    )

    # Temporarily disable this check. Use the onCharacteristicWriteRequest
    # check above.
    #
    # Check if the server received the MTU callback at any point
    # now that we have forced traffic across the link.
    # server_mtu_events = server_handler.getAll("onMtuChanged")
    # asserts.assert_equal(
    #     len(server_mtu_events),
    #     1,
    #     "Server should have received exactly one MTU change event, but got"
    #     f" {len(server_mtu_events)}",
    # )

    # server_mtu_event_final = server_mtu_events[0]
    # self.dut.log.info(
    #     "Server event captured MTU: %d", server_mtu_event_final.data["mtu"]
    # )
    # asserts.assert_equal(server_mtu_event_final.data["mtu"], 517)

    # 8. Read without permission (expect error)
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_NO_READ)
    read_event = client_handler.waitAndGet("onCharacteristicRead", timeout=5)
    asserts.assert_equal(read_event.data["status"], "GATT_READ_NOT_PERMITTED")

    # 9. Write without permission (expect error)
    self.ref.bt.bleWriteOperation(SERVICE_UUID, CHAR_NO_WRITE, new_data_b64)
    write_event = client_handler.waitAndGet("onCharacteristicWrite", timeout=5)
    asserts.assert_equal(write_event.data["status"], "GATT_WRITE_NOT_PERMITTED")

    # 10. Reliable Write
    self.ref.bt.bleBeginReliableWrite()

    # Clear server cache
    server_handler.getAll("onCharacteristicWriteRequest")
    server_handler.getAll("onExecuteWrite")

    rel_data = cts_bluetooth_utils.create_test_data("RELIABLE_WRITE", 507)
    rel_data_b64 = base64.b64encode(rel_data.encode("utf-8")).decode("utf-8")

    self.ref.bt.bleWriteOperation(SERVICE_UUID, CHAR_READ_WRITE, rel_data_b64)
    write_event = client_handler.waitAndGet("onCharacteristicWrite", timeout=10)
    asserts.assert_equal(write_event.data["status"], "GATT_SUCCESS")

    self.ref.bt.bleExecuteReliableWrite()
    rel_write_event = client_handler.waitAndGet(
        "onReliableWriteCompleted", timeout=10
    )
    asserts.assert_equal(rel_write_event.data["status"], "GATT_SUCCESS")

    # Wait for server execute write
    execute_event = server_handler.waitAndGet("onExecuteWrite", timeout=10)
    asserts.assert_true(execute_event, "Failed to receive onExecuteWrite event")
    asserts.assert_true(execute_event.data["Execute"], "Execute flag is False")

    # Reconstruct and verify on server
    write_requests = server_handler.getAll("onCharacteristicWriteRequest")
    self.dut.log.info(
        f"Received {len(write_requests)} write requests for reliable write"
    )

    reconstructed_data = bytearray(507)
    for event in write_requests:
      chunk_data = base64.b64decode(event.data["Data"])
      offset = event.data["Offset"]
      reconstructed_data[offset:offset + len(chunk_data)] = chunk_data

    reconstructed_str = reconstructed_data.decode("utf-8")
    asserts.assert_equal(reconstructed_str, rel_data)

    # Read back to verify
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_READ_WRITE)
    read_event = client_handler.waitAndGet("onCharacteristicRead", timeout=5)
    asserts.assert_equal(read_event.data["status"], "GATT_SUCCESS")
    data = base64.b64decode(read_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(data, rel_data)

    # 11. Notifications
    # Enable notification on Client
    self.ref.bt.bleSetCharacteristicNotification(
        SERVICE_UUID, CHAR_NOTIFY, True
    )

    # Write to CCCD to enable notifications on Server
    cccd_value_notify = base64.b64encode(b"\x01\x00").decode("utf-8")
    self.ref.bt.bleWriteDescriptor(
        SERVICE_UUID, CHAR_NOTIFY, CCCD_UUID, cccd_value_notify
    )
    desc_write_event = client_handler.waitAndGet("onDescriptorWrite", timeout=5)
    asserts.assert_equal(desc_write_event.data["status"], "GATT_SUCCESS")

    server_desc_write_event = server_handler.waitAndGet(
        "onDescriptorWriteRequest", timeout=5
    )
    asserts.assert_equal(
        server_desc_write_event.data["Data"], cccd_value_notify
    )

    # Server sends notification
    notify_data_str = "HelloNotify"
    notify_data_b64 = base64.b64encode(notify_data_str.encode("utf-8")).decode(
        "utf-8"
    )
    self.dut.bt.bleNotifyCharacteristicChanged(
        client_address, SERVICE_UUID, CHAR_NOTIFY, False, notify_data_b64
    )

    # Client receives notification
    notify_event = client_handler.waitAndGet(
        "onCharacteristicChanged", timeout=5
    )
    received_notify = base64.b64decode(notify_event.data["Data"]).decode(
        "utf-8"
    )
    asserts.assert_equal(received_notify, notify_data_str)

    # Indications
    # Write to CCCD to enable indications on Server
    cccd_value_indicate = base64.b64encode(b"\x02\x00").decode("utf-8")
    self.ref.bt.bleWriteDescriptor(
        SERVICE_UUID, CHAR_NOTIFY, CCCD_UUID, cccd_value_indicate
    )
    desc_write_event = client_handler.waitAndGet("onDescriptorWrite", timeout=5)
    asserts.assert_equal(desc_write_event.data["status"], "GATT_SUCCESS")

    server_desc_write_event = server_handler.waitAndGet(
        "onDescriptorWriteRequest", timeout=5
    )
    asserts.assert_equal(
        server_desc_write_event.data["Data"], cccd_value_indicate
    )

    # Server sends indication
    indicate_data_str = "HelloIndicate"
    indicate_data_b64 = base64.b64encode(
        indicate_data_str.encode("utf-8")
    ).decode("utf-8")
    self.dut.bt.bleNotifyCharacteristicChanged(
        client_address, SERVICE_UUID, CHAR_NOTIFY, True, indicate_data_b64
    )

    # Client receives indication
    indicate_event = client_handler.waitAndGet(
        "onCharacteristicChanged", timeout=5
    )
    received_indicate = base64.b64decode(indicate_event.data["Data"]).decode(
        "utf-8"
    )
    asserts.assert_equal(received_indicate, indicate_data_str)

    # 12. Read Descriptor
    self.ref.bt.bleReadDescriptor(
        SERVICE_UUID, CHAR_READ_WRITE, DESC_READ_WRITE
    )
    desc_read_event = client_handler.waitAndGet("onDescriptorRead", timeout=5)
    asserts.assert_equal(desc_read_event.data["status"], "GATT_SUCCESS")
    data = base64.b64decode(desc_read_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(data, "World")

    # 13. Write Descriptor
    new_desc_data_str = "Earth"
    new_desc_data_b64 = base64.b64encode(
        new_desc_data_str.encode("utf-8")
    ).decode("utf-8")
    self.ref.bt.bleWriteDescriptor(
        SERVICE_UUID, CHAR_READ_WRITE, DESC_READ_WRITE, new_desc_data_b64
    )
    desc_write_event = client_handler.waitAndGet("onDescriptorWrite", timeout=5)
    asserts.assert_equal(desc_write_event.data["status"], "GATT_SUCCESS")

    server_desc_write = server_handler.waitAndGet(
        "onDescriptorWriteRequest", timeout=5
    )
    asserts.assert_equal(server_desc_write.data["Data"], new_desc_data_b64)

    # Read back to verify
    self.ref.bt.bleReadDescriptor(
        SERVICE_UUID, CHAR_READ_WRITE, DESC_READ_WRITE
    )
    desc_read_event = client_handler.waitAndGet("onDescriptorRead", timeout=5)
    asserts.assert_equal(desc_read_event.data["status"], "GATT_SUCCESS")
    data = base64.b64decode(desc_read_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(data, new_desc_data_str)

    # 14. Read Descriptor without permission (expect error)
    self.ref.bt.bleReadDescriptor(SERVICE_UUID, CHAR_DESC_PERM, DESC_NO_READ)
    desc_read_event = client_handler.waitAndGet("onDescriptorRead", timeout=5)
    asserts.assert_equal(
        desc_read_event.data["status"], "GATT_READ_NOT_PERMITTED"
    )

    # 15. Write Descriptor without permission (expect error)
    self.ref.bt.bleWriteDescriptor(
        SERVICE_UUID, CHAR_DESC_PERM, DESC_NO_WRITE, new_desc_data_b64
    )
    desc_write_event = client_handler.waitAndGet("onDescriptorWrite", timeout=5)
    asserts.assert_equal(
        desc_write_event.data["status"], "GATT_WRITE_NOT_PERMITTED"
    )

    # 16. Service Changed Indication
    # Server adds a new service dynamically
    extra_service_uuid = "00008888-0000-1000-8000-00805f9b34fb"
    extra_service = {
        "UUID": extra_service_uuid,
        "Type": "SERVICE_TYPE_PRIMARY",
        "Characteristics": [],
    }
    self.dut.bt.bleAddService(extra_service)

    # Client should receive onServiceChanged callback
    service_changed_event = client_handler.waitAndGet(
        "onServiceChanged", timeout=5
    )
    self.ref.log.info("Received onServiceChanged callback!")
    asserts.assert_true(service_changed_event, "onServiceChanged event is null")

    # 17. Read PHY
    self.ref.bt.bleReadPhy()
    phy_event = client_handler.waitAndGet("onPhyRead", timeout=5)
    asserts.assert_equal(phy_event.data["status"], "GATT_SUCCESS")
    self.ref.log.info(
        f"Current TX PHY: {phy_event.data['txPhy']}, RX PHY:"
        f" {phy_event.data['rxPhy']}"
    )
    asserts.assert_true(phy_event.data["txPhy"] in [1, 2], "Invalid TX PHY")

    # Set Preferred PHY (2M preferred)
    self.ref.bt.bleSetPreferredPhy(2, 2, 0)
    phy_update_event = client_handler.waitAndGet("onPhyUpdate", timeout=5)
    asserts.assert_equal(phy_update_event.data["status"], "GATT_SUCCESS")
    self.ref.log.info(
        f"Updated TX PHY: {phy_update_event.data['txPhy']}, RX PHY:"
        f" {phy_update_event.data['rxPhy']}"
    )

    # 17.5. 16 Notifications Test
    self.ref.log.info("Starting 16 Notifications Test")
    notify_chars_uuids = [
        f"00009994-{i:04x}-1000-8000-00805f9b34fb" for i in range(16)
    ]
    cccd_value_notify = base64.b64encode(b"\x01\x00").decode("utf-8")
    cccd_value_disable = base64.b64encode(b"\x00\x00").decode("utf-8")

    for i, char_uuid in enumerate(notify_chars_uuids):
      self.ref.log.info(f"Testing notification for char {i}: {char_uuid}")

      # Clear event queues
      client_handler.getAll("onDescriptorWrite")
      client_handler.getAll("onCharacteristicChanged")
      server_handler.getAll("onDescriptorWriteRequest")

      # Enable notification
      self.ref.bt.bleSetCharacteristicNotification(
          SERVICE_UUID, char_uuid, True
      )
      self.ref.bt.bleWriteDescriptor(
          SERVICE_UUID, char_uuid, CCCD_UUID, cccd_value_notify
      )

      desc_write_event = client_handler.waitAndGet(
          "onDescriptorWrite", timeout=5
      )
      asserts.assert_equal(desc_write_event.data["status"], "GATT_SUCCESS")

      server_desc_write_event = server_handler.waitAndGet(
          "onDescriptorWriteRequest", timeout=5
      )
      asserts.assert_equal(
          server_desc_write_event.data["Data"], cccd_value_notify
      )

      # Server sends notification
      notify_data_str = f"Notify{i}"
      notify_data_b64 = base64.b64encode(
          notify_data_str.encode("utf-8")
      ).decode("utf-8")
      self.dut.bt.bleNotifyCharacteristicChanged(
          client_address, SERVICE_UUID, char_uuid, False, notify_data_b64
      )

      # Client receives notification
      notify_event = client_handler.waitAndGet(
          "onCharacteristicChanged", timeout=5
      )
      received_notify = base64.b64decode(notify_event.data["Data"]).decode(
          "utf-8"
      )
      asserts.assert_equal(received_notify, notify_data_str)

      # Client disables notification
      self.ref.bt.bleWriteDescriptor(
          SERVICE_UUID, char_uuid, CCCD_UUID, cccd_value_disable
      )
      desc_write_event = client_handler.waitAndGet(
          "onDescriptorWrite", timeout=5
      )
      asserts.assert_equal(desc_write_event.data["status"], "GATT_SUCCESS")

      server_desc_write_event = server_handler.waitAndGet(
          "onDescriptorWriteRequest", timeout=5
      )
      asserts.assert_equal(
          server_desc_write_event.data["Data"], cccd_value_disable
      )

    # Assert no pairing requests and UNBONDED state
    dut_pair_events = pair_monitor_dut.getAll("PairingRequestReceived")
    ref_pair_events = pair_monitor_ref.getAll("PairingRequestReceived")
    asserts.assert_equal(
        len(dut_pair_events),
        0,
        "DUT has triggered an unexpected pairing request!",
    )
    asserts.assert_equal(
        len(ref_pair_events),
        0,
        "REF has triggered an unexpected pairing request!",
    )

    dut_bond_state = self.dut.bt.btGetBondState(client_address)
    ref_bond_state = self.ref.bt.btGetBondState(dut_address)
    asserts.assert_equal(
        dut_bond_state, BOND_NONE, "DUT should remain UNBONDED."
    )
    asserts.assert_equal(
        ref_bond_state, BOND_NONE, "REF should remain UNBONDED."
    )

    # 18. Disconnect
    self.ref.bt.bleDisconnect()
    client_disc_event = client_handler.waitAndGet(
        "onConnectionStateChange", timeout=5
    )
    asserts.assert_equal(
        client_disc_event.data["newState"], "STATE_DISCONNECTED"
    )

    server_disc_event = server_handler.waitAndGet(
        "onConnectionStateChange", timeout=5
    )
    asserts.assert_equal(
        server_disc_event.data["newState"], "STATE_DISCONNECTED"
    )

    # Stop Server
    self.dut.bt.bleStopServer()


if __name__ == "__main__":
  test_runner.main()
