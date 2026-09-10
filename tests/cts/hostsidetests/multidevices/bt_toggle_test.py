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

"""Bluetooth Toggle Test."""

import sys
import time

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device
from mobly.snippet import errors


# Bluetooth states
_STATE_OFF = 10
_STATE_TURNING_ON = 11
_STATE_ON = 12
_STATE_TURNING_OFF = 13

_WAIT_BT_TOGGLE_TIMEOUT_SEC = 30

_ACTION_REQUEST_ENABLE = "android.bluetooth.adapter.action.REQUEST_ENABLE"
_ACTION_REQUEST_DISABLE = "android.bluetooth.adapter.action.REQUEST_DISABLE"


class BtToggleTest(base_test.BaseTestClass):
  """Test class for Bluetooth Toggle Test."""

  def setup_class(self):
    super().setup_class()
    # Register Android devices.
    self.ads = self.register_controller(android_device, min_number=1)
    self.ads = self.ads[:1]
    self.dut = self.ads[0]

    cts_bluetooth_utils.setup_device(self.dut, self.user_params)

  def teardown_class(self):
    if not self.dut.bt.btIsEnabled():
      self.dut.log.info("Restoring Bluetooth to ON for subsequent tests.")
      self.dut.bt.btEnable()

  def setup_test(self):
    super().setup_test()
    self.state_monitor_id = None

  def teardown_test(self):
    if self.state_monitor_id:
      self.dut.bt.btStopMonitoringStateChanges(self.state_monitor_id)
      self.state_monitor_id = None

    # Collect logcat excerpt
    self.dut.services.create_output_excerpts_all(self.current_test_info)

    # Collect dumpsys if failed, before disabling BT
    exc_type, _, _ = sys.exc_info()
    if exc_type is not None and exc_type not in (
        signals.TestPass,
        signals.TestSkip,
    ):
      cts_bluetooth_utils.collect_dumpsys_bt_manager_log(
          self.dut, "dut", self.log_path
      )

    # Disable Bluetooth after test
    if self.dut.bt.btIsEnabled():
      self.dut.log.info("Disabling Bluetooth")
      cts_bluetooth_utils.disable_bluetooth(self.dut)

    # Pull snoop logs after disabling BT
    cts_bluetooth_utils.collect_snoop_log(self.dut, "dut", self.log_path)

    super().teardown_test()

  def _test_turn_on_bt(self):
    self.dut.log.info("Test turning on Bluetooth.")

    self.dut.log.info("Start monitoring Bluetooth state changes")
    handler = self.dut.bt.btStartMonitoringStateChanges()
    self.state_monitor_id = handler.callback_id

    self.dut.log.info("Sending ACTION_REQUEST_ENABLE intent")
    self.dut.bt.btSendIntent(_ACTION_REQUEST_ENABLE)

    self.dut.log.info("Handling BT toggle UI")
    handle_ui_result = self.dut.bt.btHandleBtToggleUi()
    self.dut.log.info(
        "Whether a dialog pop-up was handled: %s", handle_ui_result
    )

    def _is_bt_on(event):
      return event.data["state"] == _STATE_ON and (
          event.data["prevState"] == _STATE_TURNING_ON
          or event.data["prevState"] == _STATE_OFF
      )

    try:
      handler.waitForEvent(
          "BluetoothStateChanged",
          _is_bt_on,
          timeout=_WAIT_BT_TOGGLE_TIMEOUT_SEC,
      )
    except errors.CallbackHandlerTimeoutError:
      asserts.fail(
          "Did not find expected state indicating BT state changed to ON"
      )

  def _test_turn_off_bt(self):
    self.dut.log.info("Test turning off Bluetooth.")

    self.dut.log.info("Start monitoring Bluetooth state changes")
    handler = self.dut.bt.btStartMonitoringStateChanges()
    self.state_monitor_id = handler.callback_id

    self.dut.log.info("Sending ACTION_REQUEST_DISABLE intent")
    self.dut.bt.btSendIntent(_ACTION_REQUEST_DISABLE)

    self.dut.log.info("Handling BT toggle UI")
    handle_ui_result = self.dut.bt.btHandleBtToggleUi()
    self.dut.log.info(
        "Whether a dialog pop-up was handled: %s", handle_ui_result
    )

    def _is_bt_off(event):
      return event.data["state"] == _STATE_OFF and (
          event.data["prevState"] == _STATE_TURNING_OFF
          or event.data["prevState"] == _STATE_ON
      )

    try:
      handler.waitForEvent(
          "BluetoothStateChanged",
          _is_bt_off,
          timeout=_WAIT_BT_TOGGLE_TIMEOUT_SEC,
      )
    except errors.CallbackHandlerTimeoutError:
      asserts.fail(
          "Did not find expected state indicating BT state changed to OFF"
      )

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_bt_toggle(self):
    """Verifies Bluetooth can be enabled and disabled, and ACTION_STATE_CHANGED is received.

    Steps:
      1. If BT is enabled, testing turning Blueetooth off first and then
         test turning Bluetooth on. Vice versa.
      Test turning Bluetooth on:
      1. Start monitoring Bluetooth adapter state changes.
      2. Send an intent ACTION_REQUEST_ENABLE.
      3. Handle the BT UI pop-up if it appears.
      4.  Verify that the BT state changed to ON.

      Test turning Bluetooth off:
      1. Start monitoring Bluetooth adapter state changes.
      2. Send an intent ACTION_REQUEST_DISABLE
      3. Handle the BT UI pop-up if it appears.
      4. Verify that the BT state changed to OFF.
    """
    if self.dut.bt.btIsEnabled():
      self._test_turn_off_bt()
      self._test_turn_on_bt()
    else:
      self._test_turn_on_bt()
      self._test_turn_off_bt()


if __name__ == "__main__":
  test_runner.main()
