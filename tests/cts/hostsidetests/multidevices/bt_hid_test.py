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

"""Test module for Bluetooth HID Host and Device APIs."""

from collections.abc import Sequence
import logging
import sys
import time

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device
from mobly.snippet import callback_handler_base
from mobly.snippet import errors as snippet_errors


SNIPPET_PACKAGE = 'com.google.snippet.bluetooth'


def clear_saved_devices(
    ad: android_device.AndroidDevice,
    bt_devices_addresses: Sequence[str] = (),
) -> None:
  """Clears the saved Bluetooth devices on the Android device.

  This function unpairs Bluetooth devices from the given Android device.
  If `bt_devices_addresses` is provided and the device is paired, it will unpair
  the devices with the given addresses. Then it will unpair all other paired
  Bluetooth devices.

  Args:
    ad: The Android device.
    bt_devices_addresses: A sequence of Bluetooth addresses to unpair.
  """
  for device in ad.bt.btGetPairedDevices():
    if device['Address'] in bt_devices_addresses:
      ad.bt.btUnpairDevice(device['Address'])
      time.sleep(3)
  while devices := ad.bt.btGetPairedDevices():
    ad.bt.btUnpairDevice(devices[0]['Address'])
    time.sleep(3)


class BtHidTest(base_test.BaseTestClass):
  """Test class for Bluetooth HID Host and Device APIs."""

  ads: Sequence[android_device.AndroidDevice]
  hid_host: android_device.AndroidDevice
  hid_device: android_device.AndroidDevice
  hid_event_cb: callback_handler_base.CallbackHandlerBase | None

  def setup_class(self):
    self.ads = self.register_controller(android_device, min_number=2)
    self.hid_host = self.ads[0]  # HID Host
    self.hid_host.debug_tag = f'{self.hid_host.serial}-HID-Host'
    self.hid_device = self.ads[1]  # HID Device
    self.hid_device.debug_tag = f'{self.hid_device.serial}-HID-Device'

    cts_bluetooth_utils.setup_devices(self.ads, self.user_params)

    for ad in self.ads:
      ad.bt.btEnable()
      clear_saved_devices(ad)

    self.hid_event_cb = None

  def test_bt_hid(self):
    """Test full interaction cycle between a Bluetooth HID Host and HID Device.

    Steps:
      1. Initialize Bluetooth HID Device profile on one Android device and
         Bluetooth HID Host profile on the other device.
      2. Register the HID Device Application.
      3. Make the HID Device Discoverable.
      4. Scan for the HID Device from the HID Host.
      5. Pair and Connect HID Host to HID Device.
      6. Test sendReport API / Keystroke Transmission (Device -> Host).
      7. Test replyReport API and verify it returns true.
      8. Test reportError API and verify it returns true.
    """
    # Step 1. Initialize Bluetooth HID Device profile on one Android device and
    # Bluetooth HID Host profile on the other device.
    proxy_cb = self.hid_device.bt.btHidInitProxy()
    proxy_event = proxy_cb.waitAndGet('onHidProxyConnected', timeout=10)
    asserts.assert_true(
        proxy_event, 'Failed to connect to HID Device Profile Proxy'
    )

    ref_proxy_cb = self.hid_host.bt.btHidHostInitProxy()
    ref_proxy_cb.waitAndGet('onHidHostProxyConnected', timeout=10)

    # Step 2. Register the HID Device Application.
    hid_event_cb = self.hid_device.bt.btHidRegisterApp()
    app_status_event = hid_event_cb.waitAndGet('onAppStatusChanged', timeout=10)
    asserts.assert_true(
        app_status_event.data['registered'], 'HID App failed to register'
    )

    # Step 3. Make the HID Device Discoverable.
    self.hid_device.bt.btBecomeDiscoverable(120)
    hid_device_name = self.hid_device.bt.btGetName()

    # Step 4. Scan for the HID Device from the HID Host.
    self.hid_host.log.info(
        f'HID Host searching for HID Device: {hid_device_name}'
    )
    found_devices = self.hid_host.bt.btDiscoverAndGetResults()
    hid_device_address = None
    for dev in found_devices:
      if dev.get('Name') and hid_device_name in dev['Name']:
        hid_device_address = dev['Address']
        break
    asserts.assert_true(
        hid_device_address,
        f'HID Host failed to find HID Device {hid_device_name}',
    )

    # Step 5. Pair and Connect HID Host to HID Device.
    self.hid_host.log.info(
        f'HID Host initiating bond with {hid_device_address}'
    )
    self.hid_host.bt.btStartAutoAcceptIncomingPairRequest()
    self.hid_device.bt.btStartAutoAcceptIncomingPairRequest()
    try:
      self.hid_host.bt.btPairDevice(hid_device_address)
    except snippet_errors.ApiError as e:
      self.hid_host.log.warning(f'btPairDevice raised exception: {e}')

    self.hid_host.log.info(f'HID Host explicit connect to {hid_device_address}')

    # Verify getConnectedDevices includes the HID Host
    hid_host_address = self.hid_host.bt.btGetAddress()
    connected = False
    for _ in range(6):
      connected_devices = self.hid_device.bt.hidDeviceGetConnectedDevices()
      host_in_connected = any(
          dev['address'].upper() == hid_host_address.upper()
          for dev in connected_devices
      )
      if host_in_connected:
        connected = True
        break
      time.sleep(5)
    asserts.assert_true(
        connected,
        f'HID Host ({hid_host_address}) is not in the connected devices list:'
        f' {connected_devices}',
    )

    # Step 6. Test Send Report / Keystroke Transmission (Device -> Host).

    # The word "bluetooth" in USB HID Keycodes
    # b: 0x05, l: 0x0F, u: 0x18, o: 0x12, t: 0x17, h: 0x0B, e: 0x08
    keystrokes = [0x05, 0x0F, 0x18, 0x08, 0x17, 0x12, 0x12, 0x17, 0x0B]
    for key in keystrokes:
      # Send Key Press and Release (locally on device to avoid network latency)
      try:
        self.hid_device.bt.hidDeviceSendKeyPress(hid_host_address, key, 50)
      except snippet_errors.ApiError as e:
        asserts.fail(f'Failed to send key press. Error trace: {e}')

    # Verify the received text on the Host side
    received_text = self.hid_host.bt.utilityGetInputBoxText()
    asserts.assert_equal(
        received_text, 'bluetooth', 'Host did not receive correct keystrokes'
    )

    # Step 7. Test replyReport API and verify it returns true.
    reply_data = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    try:
      reply_success = self.hid_device.bt.hidDeviceReplyReport(
          hid_host_address, 0, 0, reply_data
      )
      asserts.assert_true(reply_success, 'Failed to send reply report')
    except snippet_errors.ApiError as e:
      asserts.fail(
          'Can not find the specified address in connected devices. Error'
          f' trace: {e}'
      )

    # Step 8. Test reportError API and verify it returns true.
    self.hid_device.log.info('Sending protocol error report...')
    try:
      error_success = self.hid_device.bt.hidReportError(hid_host_address, 1)
      asserts.assert_true(error_success, 'Failed to send HID report error')
    except snippet_errors.ApiError as e:
      asserts.fail(
          'Can not find the specified address in connected devices. Error'
          f' trace: {e}'
      )

    # Store the hid_event_cb for teardown validation
    self.hid_event_cb = hid_event_cb

  def teardown_test(self):
    try:
      self.hid_device.bt.btStopAutoAcceptIncomingPairRequest()
    except snippet_errors.ApiError as e:
      logging.debug(
          'Ignoring teardown_test error from'
          ' btStopAutoAcceptIncomingPairRequest: %s',
          e,
      )

    self.hid_device.bt.btHidUnregisterApp()
    if hid_event_cb := getattr(self, 'hid_event_cb', None):
      app_status_event = hid_event_cb.waitAndGet(
          'onAppStatusChanged', timeout=10
      )
      asserts.assert_false(
          app_status_event.data['registered'], 'HID App failed to unregister'
      )
      self.hid_event_cb = None

    try:
      self.hid_device.bt.btHidCloseProxy()
    except snippet_errors.ApiError as e:
      logging.debug('Failed to close HID device proxy: %s', e)

    try:
      self.hid_host.bt.btHidHostCloseProxy()
    except snippet_errors.ApiError as e:
      logging.debug('Failed to close HID host proxy: %s', e)

    # Clear paired devices
    for ad in self.ads:
      for dev in ad.bt.btGetPairedDevices():
        ad.bt.btUnpairDevice(dev['Address'])

    # Collect logcat
    self.hid_device.services.create_output_excerpts_all(self.current_test_info)
    self.hid_host.services.create_output_excerpts_all(self.current_test_info)

    # Collect btsnoop logs
    cts_bluetooth_utils.collect_snoop_log(
        self.hid_device, 'hid_device', self.current_test_info.output_path
    )
    cts_bluetooth_utils.collect_snoop_log(
        self.hid_host, 'hid_host', self.current_test_info.output_path
    )

    # Collect dumpsys if failed
    exc_type, _, _ = sys.exc_info()
    if exc_type is not None and exc_type not in (
        signals.TestPass,
        signals.TestSkip,
    ):
      cts_bluetooth_utils.collect_dumpsys_bt_manager_log(
          self.hid_device, 'hid_device', self.current_test_info.output_path
      )
      cts_bluetooth_utils.collect_dumpsys_bt_manager_log(
          self.hid_host, 'hid_host', self.current_test_info.output_path
      )

    # Disable Bluetooth (to flush snoop logs)
    for ad in self.ads:
      if ad.bt.btIsEnabled():
        ad.log.info('Disabling Bluetooth')
        cts_bluetooth_utils.disable_bluetooth(ad)

  def on_fail(self, record):
    android_device.take_bug_reports(
        self.ads, destination=self.current_test_info.output_path
    )


if __name__ == '__main__':
  test_runner.main()
