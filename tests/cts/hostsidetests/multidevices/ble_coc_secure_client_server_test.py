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

"""Bluetooth LE CoC Secure Client/Server Test."""

import base64
import datetime
import sys

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device


_TIMEOUT = datetime.timedelta(seconds=5)
# Service UUID for advertising to discover the device
SERVICE_UUID = "00003334-0000-1000-8000-00805f9b34fb"

# https://developer.android.com/reference/android/bluetooth/BluetoothSocket#TYPE_L2CAP
TYPE_L2CAP = 3


class BleCocSecureClientServerTest(base_test.BaseTestClass):
  """Test class for Bluetooth LE CoC Secure Client/Server Test."""

  dut: android_device.AndroidDevice
  ref: android_device.AndroidDevice
  run_with_role_switch: bool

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

    # Disable Bluetooth and unpair after test
    for ad in [self.dut, self.ref]:
      cts_bluetooth_utils.clear_bonded_devices(ad)
      cts_bluetooth_utils.disable_bluetooth(ad)

    # Pull snoop logs after disabling BT
    for ad, prefix in [(self.dut, "dut"), (self.ref, "ref")]:
      cts_bluetooth_utils.collect_snoop_log(ad, prefix, self.log_path)

    super().teardown_test()

  def test_ble_coc_secure_client_server(self):
    self._run_test_ble_coc_secure_client_server()

  def test_ble_coc_secure_client_server_with_role_switch(self):
    if not self.run_with_role_switch:
      asserts.skip('No need to run again with role switch')
    self.dut, self.ref = self.ref, self.dut
    self._run_test_ble_coc_secure_client_server()

  def _run_test_ble_coc_secure_client_server(self):
    """Verifies BLE CoC Secure Client/Server data transfer and security enforcement.

    Steps:
      1. Start BLE L2CAP secure server and start advertising on DUT.
      2. Start scanning on REF and locate the DUT's address.
      3. Verify that an insecure connection attempt to the secure server fails.
      4. Perform pairing/bonding between client and server.
      5. Connect client (REF) to server (DUT) using secure L2CAP CoC.
      6. Start asynchronous read loops on both client and server sockets.
      7. Send a small data payload (8 bytes) from client to server and verify.
      8. Send a small data payload (8 bytes) from server to client and verify.
      9. Send a large data payload (8192 bytes) in both directions and verify.
      10. Close client and server sockets, and stop L2CAP server listener.
    """

    # 1. Start secure L2CAP Server on DUT
    self.dut.log.info("Starting secure L2CAP Server on DUT")
    server_info = self.dut.bt.btListenUsingL2capChannel()
    server_id = server_info["Id"]
    psm = server_info["Psm"]
    self.dut.log.info(f"L2CAP Server started with ID {server_id}, PSM {psm}")

    # Start Advertising on DUT to allow discovery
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

    # 2. Scan on REF to find DUT address
    self.ref.log.info("Scanning for DUT")
    scan_filters = [{"ServiceUuid": SERVICE_UUID}]
    scan_settings = {"ScanMode": "SCAN_MODE_LOW_LATENCY"}
    scanner_handler = self.ref.bt.bleStartScan(scan_filters, scan_settings)

    scan_event = scanner_handler.waitAndGet("onScanResult", timeout=10)
    self.ref.bt.bleStopScan(scanner_handler.callback_id)

    dut_address = scan_event.data["result"]["Device"]["Address"]
    self.ref.log.info(f"Found DUT address: {dut_address}")

    # 2.5. Verify insecure connection to secure server fails (mismatch)
    self.ref.log.info("Verifying insecure connection to secure server fails")
    self.dut.log.info("Accepting connection on Server (expecting failure)")
    mismatch_accept_handler = self.dut.bt.btServerSocketAccept(server_id)

    self.ref.log.info(f"Connecting insecurely to secure L2CAP CoC, PSM: {psm}")
    mismatch_connect_handler = self.ref.bt.btL2capConnect(
        dut_address, psm, False  # secure = False
    )

    # We expect connection to fail on client
    mismatch_connect_event = mismatch_connect_handler.waitAndGet(
        "onConnectFailed", timeout=10
    )
    self.ref.log.info(
        "Insecure connection failed as expected: "
        f"{mismatch_connect_event.data['Error']}"
    )

    # Verify server did NOT accept connection
    mismatch_accept_events = mismatch_accept_handler.getAll(
        "onConnectionAccepted"
    )
    asserts.assert_equal(
        len(mismatch_accept_events),
        0,
        "Server should not have accepted connection, but got: "
        f"{mismatch_accept_events}",
    )

    # Cancel the pending accept by closing server socket
    self.dut.bt.btServerSocketClose(server_id)

    # Re-start L2CAP Server for the actual secure test
    self.dut.log.info("Re-starting secure L2CAP Server on DUT")
    server_info = self.dut.bt.btListenUsingL2capChannel()
    server_id = server_info["Id"]
    psm = server_info["Psm"]
    self.dut.log.info(f"L2CAP Server restarted with ID {server_id}, PSM {psm}")

    # Get client address from REF to verify bonding status on DUT.
    client_address = self.ref.bt.btGetAddress()

    # 3. Pair Devices
    self.dut.log.info("Starting auto-accept pairing on Server")
    self.dut.bt.btStartAutoAcceptIncomingPairRequest()
    self.ref.log.info("Starting auto-accept pairing on Client")
    self.ref.bt.btStartAutoAcceptIncomingPairRequest()

    # Wait for previous connections to disconnect before pairing
    cts_bluetooth_utils.wait_for_disconnection(self.ref, dut_address)
    cts_bluetooth_utils.wait_for_disconnection(self.dut, client_address)

    self.ref.log.info(f"Initiating pairing to DUT: {dut_address}")
    self.ref.bt.btPairDevice(dut_address)

    self.ref.log.info("Verifying client is bonded to DUT")
    cts_bluetooth_utils.assert_device_bonded_via_address(self.ref, dut_address)
    self.dut.log.info(f"Verifying DUT is bonded to Client: {client_address}")
    cts_bluetooth_utils.assert_device_bonded_via_address(
        self.dut, client_address
    )

    self.dut.log.info("Stopping auto-accept pairing")
    self.dut.bt.btStopAutoAcceptIncomingPairRequest()
    self.ref.bt.btStopAutoAcceptIncomingPairRequest()

    # 4. Accept on Server, Connect from Client (Secure)
    self.dut.log.info("Accepting connection on Server")
    accept_handler = self.dut.bt.btServerSocketAccept(server_id)

    self.ref.log.info(f"Connecting to DUT secure L2CAP CoC, PSM: {psm}")
    connect_handler = self.ref.bt.btL2capConnect(
        dut_address, psm, True  # secure = True
    )

    # Verify connection on Client
    self.ref.log.info("Waiting for client connection success")
    connect_event = connect_handler.waitAndGet("onConnectSuccess", timeout=10)
    client_socket_id = connect_event.data["SocketId"]
    self.ref.log.info(f"Client connected, socket ID: {client_socket_id}")

    # Verify connection on Server
    self.dut.log.info("Waiting for server accept success")
    accept_event = accept_handler.waitAndGet("onConnectionAccepted", timeout=10)
    server_socket_id = accept_event.data["SocketId"]
    self.dut.log.info(f"Server accepted, socket ID: {server_socket_id}")

    # Verify connection type is TYPE_L2CAP
    client_conn_type = self.ref.bt.btSocketGetConnectionType(client_socket_id)
    server_conn_type = self.dut.bt.btSocketGetConnectionType(server_socket_id)
    asserts.assert_equal(
        client_conn_type, TYPE_L2CAP, "Client socket is not TYPE_L2CAP"
    )
    asserts.assert_equal(
        server_conn_type, TYPE_L2CAP, "Server socket is not TYPE_L2CAP"
    )

    self.dut.bt.bleStopAdvertising(adv_handler.callback_id)

    # 5. Start Read Loops
    self.ref.log.info("Starting read loop on Client")
    client_read_handler = self.ref.bt.btSocketStartReadLoop(client_socket_id)
    self.dut.log.info("Starting read loop on Server")
    server_read_handler = self.dut.bt.btSocketStartReadLoop(server_socket_id)

    # 6. Send Data: Client -> Server (8 bytes)
    data_8bytes = cts_bluetooth_utils.generate_coc_data(8)
    data_8bytes_b64 = base64.b64encode(data_8bytes).decode("utf-8")
    self.ref.log.info("Client writing 8 bytes")
    self.ref.bt.btSocketWrite(client_socket_id, data_8bytes_b64)

    self.dut.log.info("Server waiting for 8 bytes")
    received_8bytes_server = (
        cts_bluetooth_utils.wait_and_get_accumulated_socket_data(
            server_read_handler, 8, timeout=5
        )
    )
    asserts.assert_equal(received_8bytes_server, data_8bytes)

    # 7. Send Response: Server -> Client (8 bytes)
    self.dut.log.info("Server writing 8 bytes")
    self.dut.bt.btSocketWrite(server_socket_id, data_8bytes_b64)

    self.ref.log.info("Client waiting for 8 bytes")
    received_8bytes_client = (
        cts_bluetooth_utils.wait_and_get_accumulated_socket_data(
            client_read_handler, 8, timeout=5
        )
    )
    asserts.assert_equal(received_8bytes_client, data_8bytes)

    # Clear event queues before large buffer test
    server_read_handler.getAll("onSocketEvent")
    client_read_handler.getAll("onSocketEvent")

    # 7.5. Large Buffer Test (8192 bytes)
    large_data = cts_bluetooth_utils.generate_coc_data(8192)
    large_data_b64 = base64.b64encode(large_data).decode("utf-8")

    self.ref.log.info("Client writing 8192 bytes")
    self.ref.bt.btSocketWrite(client_socket_id, large_data_b64)

    self.dut.log.info("Server waiting for 8192 bytes")
    received_large_server = (
        cts_bluetooth_utils.wait_and_get_accumulated_socket_data(
            server_read_handler, 8192, timeout=10
        )
    )
    asserts.assert_equal(received_large_server, large_data)

    self.dut.log.info("Server writing 8192 bytes")
    self.dut.bt.btSocketWrite(server_socket_id, large_data_b64)

    self.ref.log.info("Client waiting for 8192 bytes")
    received_large_client = (
        cts_bluetooth_utils.wait_and_get_accumulated_socket_data(
            client_read_handler, 8192, timeout=10
        )
    )
    asserts.assert_equal(received_large_client, large_data)

    # 8. Cleanup
    self.ref.log.info("Closing Client socket")
    self.ref.bt.btSocketClose(client_socket_id)
    self.dut.log.info("Closing Server socket")
    self.dut.bt.btSocketClose(server_socket_id)
    self.dut.log.info("Closing Server socket listener")
    self.dut.bt.btServerSocketClose(server_id)


if __name__ == "__main__":
  test_runner.main()
