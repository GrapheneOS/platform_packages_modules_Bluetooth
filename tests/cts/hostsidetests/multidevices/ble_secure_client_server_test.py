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

"""Bluetooth LE Secure Client/Server Test."""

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

SERVICE_UUID = "00008888-0000-1000-8000-00805f9b34fb"
CHAR_SECURE_READ_WRITE = "00008887-0000-1000-8000-00805f9b34fb"
DESC_SECURE_READ_WRITE = "00008886-0000-1000-8000-00805f9b34fb"

SERVER_SERVICES = [{
    "UUID": SERVICE_UUID,
    "Type": "SERVICE_TYPE_PRIMARY",
    "Characteristics": [
        {
            "UUID": CHAR_SECURE_READ_WRITE,
            "Properties": "PROPERTY_READ|PROPERTY_WRITE",
            "Permissions": (
                "PERMISSION_READ_ENCRYPTED|PERMISSION_WRITE_ENCRYPTED"
            ),
            "Data": base64.b64encode(b"SecureHello").decode("utf-8"),
            "Descriptors": [{
                "UUID": DESC_SECURE_READ_WRITE,
                "Permissions": (
                    "PERMISSION_READ_ENCRYPTED|PERMISSION_WRITE_ENCRYPTED"
                ),
                "Data": base64.b64encode(b"SecureWorld").decode("utf-8"),
            }],
        },
    ],
}]


class BleSecureClientServerTest(base_test.BaseTestClass):
  """Test class for Bluetooth LE Secure Client/Server Test."""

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

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_ble_secure_client_server_lifecycle(self):
    self._run_test_ble_secure_client_server_lifecycle()

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_ble_secure_client_server_lifecycle_with_role_switch(self):
    if not self.run_with_role_switch:
      asserts.skip('No need to run again with role switch')
    self.dut, self.ref = self.ref, self.dut
    self._run_test_ble_secure_client_server_lifecycle()

  def _run_test_ble_secure_client_server_lifecycle(self):
    """Verifies BLE Secure Client/Server operations (Encrypted GATT operations).

    Steps:
      1. Start BLE GATT server and start advertising on DUT.
      2. Start scanning on REF and locate the DUT's address.
      3. Connect client (REF) to server (DUT).
      4. Perform pairing/bonding between client and server.
      5. Perform service discovery from client.
      6. Read encrypted characteristic value from client and verify.
      7. Write encrypted characteristic value from client and verify.
      8. Read encrypted descriptor value from client and verify.
      9. Write encrypted descriptor value from client and verify.
      10. Disconnect client and server.
    """

    # 1. Start Server on DUT
    server_handler = self.dut.bt.bleStartServer(SERVER_SERVICES)

    # Start Advertising on DUT to allow connection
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

    self.dut.log.info("Verifying devices are bonded")
    cts_bluetooth_utils.assert_device_bonded_via_address(
        self.ref, dut_address
    )
    cts_bluetooth_utils.assert_device_bonded_via_address(
        self.dut, client_address
    )

    self.dut.log.info("Stopping auto-accept pairing")
    self.dut.bt.btStopAutoAcceptIncomingPairRequest()
    self.ref.bt.btStopAutoAcceptIncomingPairRequest()

    # 4. Connect from REF to DUT (Secure because they are bonded)
    self.ref.log.info("Connecting GATT from REF to DUT")
    client_handler = self.ref.bt.bleConnectGatt(dut_address)

    # Verify connection on Client
    client_conn_event = client_handler.waitAndGet(
        "onConnectionStateChange", timeout=10
    )
    asserts.assert_equal(client_conn_event.data["newState"], "STATE_CONNECTED")
    asserts.assert_equal(client_conn_event.data["status"], "GATT_SUCCESS")

    # Verify connection on Server
    server_conn_event = server_handler.waitAndGet(
        "onConnectionStateChange", timeout=10
    )
    asserts.assert_equal(server_conn_event.data["newState"], "STATE_CONNECTED")
    asserts.assert_equal(server_conn_event.data["status"], "GATT_SUCCESS")

    # Stop advertising now that we are connected
    self.dut.bt.bleStopAdvertising(adv_handler.callback_id)

    # 5. Discover Services
    self.ref.bt.bleDiscoverServices()
    disc_event = client_handler.waitAndGet("onServiceDiscovered", timeout=10)
    asserts.assert_equal(disc_event.data["status"], "GATT_SUCCESS")

    # 6. Read Encrypted Characteristic
    self.ref.bt.bleReadOperation(SERVICE_UUID, CHAR_SECURE_READ_WRITE)
    read_event = client_handler.waitAndGet("onCharacteristicRead", timeout=5)
    asserts.assert_equal(read_event.data["status"], "GATT_SUCCESS")
    data = base64.b64decode(read_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(data, "SecureHello")

    # Server should see read request (because link is now encrypted/authorized)
    server_read_event = server_handler.waitAndGet(
        "onCharacteristicReadRequest", timeout=5
    )
    asserts.assert_equal(
        server_read_event.data["characteristic"]["UUID"].lower(),
        CHAR_SECURE_READ_WRITE.lower(),
    )

    # 7. Write Encrypted Characteristic
    new_data_str = "SecureBonjour"
    new_data_b64 = base64.b64encode(new_data_str.encode("utf-8")).decode(
        "utf-8"
    )
    self.ref.bt.bleWriteOperation(
        SERVICE_UUID, CHAR_SECURE_READ_WRITE, new_data_b64
    )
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

    # 8. Read Encrypted Descriptor
    self.ref.bt.bleReadDescriptor(
        SERVICE_UUID, CHAR_SECURE_READ_WRITE, DESC_SECURE_READ_WRITE
    )
    read_desc_event = client_handler.waitAndGet("onDescriptorRead", timeout=5)
    asserts.assert_equal(read_desc_event.data["status"], "GATT_SUCCESS")
    desc_data = base64.b64decode(read_desc_event.data["Data"]).decode("utf-8")
    asserts.assert_equal(desc_data, "SecureWorld")

    # Server should see read request
    server_read_desc_event = server_handler.waitAndGet(
        "onDescriptorReadRequest", timeout=5
    )
    asserts.assert_equal(
        server_read_desc_event.data["descriptor"]["UUID"].lower(),
        DESC_SECURE_READ_WRITE.lower(),
    )

    # 9. Write Encrypted Descriptor
    new_desc_data_str = "SecureUniverse"
    new_desc_data_b64 = base64.b64encode(
        new_desc_data_str.encode("utf-8")
    ).decode("utf-8")
    self.ref.bt.bleWriteDescriptor(
        SERVICE_UUID,
        CHAR_SECURE_READ_WRITE,
        DESC_SECURE_READ_WRITE,
        new_desc_data_b64,
    )
    write_desc_event = client_handler.waitAndGet("onDescriptorWrite", timeout=5)
    asserts.assert_equal(write_desc_event.data["status"], "GATT_SUCCESS")

    # Server should see write request
    server_write_desc_event = server_handler.waitAndGet(
        "onDescriptorWriteRequest", timeout=5
    )
    server_written_desc_data = base64.b64decode(
        server_write_desc_event.data["Data"]
    ).decode("utf-8")
    asserts.assert_equal(server_written_desc_data, new_desc_data_str)

    # 10. Disconnect
    self.ref.bt.bleDisconnect()
    client_disc_event = client_handler.waitAndGet(
        "onConnectionStateChange", timeout=10
    )
    asserts.assert_equal(
        client_disc_event.data["newState"], "STATE_DISCONNECTED"
    )

    server_disc_event = server_handler.waitAndGet(
        "onConnectionStateChange", timeout=10
    )
    asserts.assert_equal(
        server_disc_event.data["newState"], "STATE_DISCONNECTED"
    )

    self.dut.bt.bleStopServer()


if __name__ == "__main__":
  test_runner.main()
