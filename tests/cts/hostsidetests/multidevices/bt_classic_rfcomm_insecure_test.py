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

"""Bluetooth Classic RFCOMM Insecure Client/Server Test."""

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
# Custom UUID for RFCOMM test
RFCOMM_UUID = "301c214f-91a2-43bf-a795-09d1198a81a7"
RFCOMM_NAME = "RfcommInsecureTest"
# https://developer.android.com/reference/android/bluetooth/BluetoothDevice#BOND_NONE
BOND_NONE = 10


class BtClassicRfcommInsecureTest(base_test.BaseTestClass):
  """Test class for Bluetooth Classic RFCOMM Insecure Client/Server Test."""

  pair_monitor_id_dut: str | None = None
  pair_monitor_id_ref: str | None = None

  def setup_class(self):
    super().setup_class()
    self.ads = self.register_controller(android_device, min_number=2)
    self.ads = self.ads[:2]
    self.dut = self.ads[0]  # Server
    self.ref = self.ads[1]  # Client
    cts_bluetooth_utils.setup_devices(self.ads, self.user_params)

  def setup_test(self):
    super().setup_test()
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

    # Disable Bluetooth and unpair after test
    for ad in [self.dut, self.ref]:
      cts_bluetooth_utils.clear_bonded_devices(ad)
      cts_bluetooth_utils.disable_bluetooth(ad)

    # Pull snoop logs after disabling BT
    for ad, prefix in [(self.dut, "dut"), (self.ref, "ref")]:
      cts_bluetooth_utils.collect_snoop_log(ad, prefix, self.log_path)

    super().teardown_test()

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_rfcomm_insecure_client_server(self):
    """Verifies Classic RFCOMM Insecure Client/Server data transfer.

    Steps:
      1. Start insecure RFCOMM server on DUT and obtain DUT's address.
      2. Accept connection on server (DUT) and connect from client (REF) using
         insecure RFCOMM.
      3. Start asynchronous read loops on both client and server sockets.
      4. Perform 11 rounds of ping-pong message exchange between client and
         server, verifying data integrity in each round.
      5. Close client and server sockets, and stop RFCOMM server listener.
    """

    # 1. Start RFCOMM Server on DUT
    self.dut.log.info("Starting RFCOMM Server on DUT")
    server_info = self.dut.bt.btListenUsingInsecureRfcommWithServiceRecord(
        RFCOMM_NAME, RFCOMM_UUID
    )
    server_id = server_info["Id"]
    self.dut.log.info(f"RFCOMM Server started with ID {server_id}")

    # 2. Get DUT address
    dut_address = self.dut.bt.btGetAddress()
    self.ref.log.info(f"DUT address: {dut_address}")

    # 3. Accept on Server, Connect from Client
    self.dut.log.info(
        "Starting pairing request monitor to assert insecure channel"
    )
    pair_monitor_dut = self.dut.bt.btStartMonitoringPairingRequests()
    self.pair_monitor_id_dut = pair_monitor_dut.callback_id
    pair_monitor_ref = self.ref.bt.btStartMonitoringPairingRequests()
    self.pair_monitor_id_ref = pair_monitor_ref.callback_id

    self.dut.log.info("Accepting connection on Server")
    accept_handler = self.dut.bt.btServerSocketAccept(server_id)

    self.ref.log.info(f"Connecting to DUT RFCOMM, UUID: {RFCOMM_UUID}")
    connect_handler = self.ref.bt.btRfcommConnect(
        dut_address, RFCOMM_UUID, False  # secure = False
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

    # 4. Start Read Loops
    self.ref.log.info("Starting read loop on Client")
    client_read_handler = self.ref.bt.btSocketStartReadLoop(client_socket_id)
    self.dut.log.info("Starting read loop on Server")
    server_read_handler = self.dut.bt.btSocketStartReadLoop(server_socket_id)

    # 5. Ping-Pong Message Exchange (11 rounds)
    server_name = self.dut.bt.btGetName()
    client_name = self.ref.bt.btGetName()

    # Clear event queues
    server_read_handler.getAll("onSocketEvent")
    client_read_handler.getAll("onSocketEvent")

    # Client starts by sending Message 0
    client_msg = f"Message 0 to {server_name}\n"
    client_msg_b64 = base64.b64encode(
        client_msg.encode("utf-8")
    ).decode("utf-8")
    self.ref.log.info(f"Client sending: {client_msg.strip()}")
    self.ref.bt.btSocketWrite(client_socket_id, client_msg_b64)

    for i in range(6):
      # Server receives Message 2*i
      expected_server_msg = f"Message {2*i} to {server_name}\n"
      self.dut.log.info(f"Server waiting for: {expected_server_msg.strip()}")
      received_server_bytes = (
          cts_bluetooth_utils.wait_and_get_accumulated_socket_data(
              server_read_handler, len(expected_server_msg), timeout=5
          )
      )
      received_server_msg = received_server_bytes.decode("utf-8")
      self.dut.log.info(f"Server received: {received_server_msg.strip()}")
      asserts.assert_equal(received_server_msg, expected_server_msg)

      # Server sends Message 2*i + 1
      server_msg = f"Message {2*i + 1} to {client_name}\n"
      server_msg_b64 = base64.b64encode(
          server_msg.encode("utf-8")
      ).decode("utf-8")
      self.dut.log.info(f"Server sending: {server_msg.strip()}")
      self.dut.bt.btSocketWrite(server_socket_id, server_msg_b64)

      # Client receives Message 2*i + 1
      expected_client_msg = f"Message {2*i + 1} to {client_name}\n"
      self.ref.log.info(f"Client waiting for: {expected_client_msg.strip()}")
      received_client_bytes = (
          cts_bluetooth_utils.wait_and_get_accumulated_socket_data(
              client_read_handler, len(expected_client_msg), timeout=5
          )
      )
      received_client_msg = received_client_bytes.decode("utf-8")
      self.ref.log.info(f"Client received: {received_client_msg.strip()}")
      asserts.assert_equal(received_client_msg, expected_client_msg)

      # Client sends Message 2*i + 2 (only if 2*i < 10)
      if 2*i < 10:
        next_client_msg = f"Message {2*i + 2} to {server_name}\n"
        next_client_msg_b64 = base64.b64encode(
            next_client_msg.encode("utf-8")
        ).decode("utf-8")
        self.ref.log.info(f"Client sending: {next_client_msg.strip()}")
        self.ref.bt.btSocketWrite(client_socket_id, next_client_msg_b64)

    # 7. Assert no pairing requests and UNBONDED state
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

    dut_bond_state = self.dut.bt.btGetBondState(self.ref.bt.btGetAddress())
    ref_bond_state = self.ref.bt.btGetBondState(self.dut.bt.btGetAddress())
    asserts.assert_equal(
        dut_bond_state, BOND_NONE, "DUT should remain UNBONDED."
    )
    asserts.assert_equal(
        ref_bond_state, BOND_NONE, "REF should remain UNBONDED."
    )

    # 8. Cleanup
    self.ref.log.info("Closing Client socket")
    self.ref.bt.btSocketClose(client_socket_id)
    self.dut.log.info("Closing Server socket")
    self.dut.bt.btSocketClose(server_socket_id)
    self.dut.log.info("Closing Server socket listener")
    self.dut.bt.btServerSocketClose(server_id)


if __name__ == "__main__":
  test_runner.main()
