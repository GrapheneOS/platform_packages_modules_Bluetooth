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

"""Bluetooth LE Advertiser/Scanner Set Test."""

import datetime
import sys

import cts_bluetooth_utils
from mobly import asserts
from mobly import base_test
from mobly import signals
from mobly import test_runner
from mobly.controllers import android_device


_TIMEOUT = datetime.timedelta(seconds=5)


class BleAdvertisingSetTest(base_test.BaseTestClass):
  """Test class for Bluetooth LE Advertiser/Scanner Set Test."""

  def setup_class(self):
    super().setup_class()
    # Register Android devices.
    self.ads = self.register_controller(android_device, min_number=1)
    self.ads = self.ads[:1]
    self.ad = self.ads[0]
    cts_bluetooth_utils.setup_device(self.ad, self.user_params)

  def setup_test(self):
    super().setup_test()
    cts_bluetooth_utils.reset_bt_state(self.ad)

  def teardown_test(self):
    # Collect logcat excerpt
    self.ad.services.create_output_excerpts_all(self.current_test_info)

    # Collect dumpsys if failed, before disabling BT
    exc_type, _, _ = sys.exc_info()
    if exc_type is not None and exc_type not in (
        signals.TestPass,
        signals.TestSkip,
    ):
      cts_bluetooth_utils.collect_dumpsys_bt_manager_log(
          self.ad, "dut", self.log_path
      )

    # Disable Bluetooth after test to leave device in clean state
    cts_bluetooth_utils.disable_bluetooth(self.ad)

    # Pull snoop logs after disabling BT
    cts_bluetooth_utils.collect_snoop_log(self.ad, "dut", self.log_path)

    super().teardown_test()

  @cts_bluetooth_utils.retry(max_retries=5)
  def test_ble_advertising_set_lifecycle(self):
    """Verifies BLE Advertising Set lifecycle APIs.

    Steps:
      1. Start an Advertising Set and verify it started successfully.
      2. Enable and then disable the Advertising Set, verifying callbacks.
      3. Set advertising data for the Advertising Set.
      4. Update advertising parameters for the Advertising Set.
      5. If Periodic Advertising is supported:
         - Set periodic advertising parameters.
         - Enable regular and periodic advertising.
         - Set periodic advertising data.
         - Disable periodic and regular advertising.
      6. Set scan response data for the Advertising Set.
      7. Stop the Advertising Set.
    """

    parameters = {"IsLegacy": True}

    # Step 1: Starting Advertising Set
    handler = self.ad.bt.bleStartAdvertisingSet(
        parameters,
        None,  # advertiseData
        None,  # scanResponse
        None,  # periodicParameters
        None,  # periodicData
    )
    callback_id = handler.callback_id

    event = handler.waitAndGet(
        "onAdvertisingSetStarted", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        event.data["status"], 0, "Failed to start advertising set"
    )

    # Step 2: Enabling/Disabling Set
    self.ad.bt.bleAdvertisingSetEnable(callback_id, True, 0, 0)
    event = handler.waitAndGet("onAdvertisingEnabled", _TIMEOUT.total_seconds())
    asserts.assert_equal(
        event.data["status"], 0, "Failed to enable advertising"
    )
    asserts.assert_true(
        event.data["enable"], "Expected advertising to be enabled"
    )

    self.ad.bt.bleAdvertisingSetEnable(callback_id, False, 0, 0)
    event = handler.waitAndGet("onAdvertisingEnabled", _TIMEOUT.total_seconds())
    asserts.assert_equal(
        event.data["status"], 0, "Failed to disable advertising"
    )
    asserts.assert_false(
        event.data["enable"], "Expected advertising to be disabled"
    )

    # Step 3: Setting Advertising Data
    self.ad.bt.bleAdvertisingSetSetAdvertisingData(callback_id, {})
    event = handler.waitAndGet("onAdvertisingDataSet", _TIMEOUT.total_seconds())
    asserts.assert_equal(
        event.data["status"], 0, "Failed to set advertising data"
    )

    # Step 4: Set Advertising Parameters
    self.ad.bt.bleAdvertisingSetSetAdvertisingParameters(
        callback_id, {"IsLegacy": True, "Scannable": False}
    )
    event = handler.waitAndGet(
        "onAdvertisingParametersUpdated", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        event.data["status"], 0, "Failed to update advertising parameters"
    )

    # Step 5: Test Periodic Advertising
    if self.ad.bt.btIsLePeriodicAdvertisingSupported():
      # Note: Periodic advertising requires non-legacy parameters
      self.ad.bt.bleAdvertisingSetSetAdvertisingParameters(
          callback_id, {"IsLegacy": False, "Scannable": False}
      )
      event = handler.waitAndGet(
          "onAdvertisingParametersUpdated",
          _TIMEOUT.total_seconds(),
      )
      asserts.assert_equal(
          event.data["status"], 0, "Failed to reset advertising parameters"
      )

      self.ad.bt.bleAdvertisingSetSetPeriodicAdvertisingParameters(
          callback_id, {}
      )
      event = handler.waitAndGet(
          "onPeriodicAdvertisingParametersUpdated",
          _TIMEOUT.total_seconds(),
      )
      asserts.assert_equal(
          event.data["status"],
          0,
          "Failed to set periodic advertising parameters",
      )

      self.ad.bt.bleAdvertisingSetEnable(callback_id, True, 0, 0)
      event = handler.waitAndGet(
          "onAdvertisingEnabled", _TIMEOUT.total_seconds()
      )
      asserts.assert_equal(
          event.data["status"], 0, "Failed to enable advertising for periodic"
      )

      self.ad.bt.bleAdvertisingSetSetPeriodicAdvertisingEnabled(
          callback_id, True
      )
      event = handler.waitAndGet(
          "onPeriodicAdvertisingEnabled", _TIMEOUT.total_seconds()
      )
      asserts.assert_equal(
          event.data["status"], 0, "Failed to enable periodic advertising"
      )
      asserts.assert_true(
          event.data["enable"], "Expected periodic advertising to be enabled"
      )

      self.ad.bt.bleAdvertisingSetSetPeriodicAdvertisingData(callback_id, {})
      event = handler.waitAndGet(
          "onPeriodicAdvertisingDataSet", _TIMEOUT.total_seconds()
      )
      asserts.assert_equal(
          event.data["status"], 0, "Failed to set periodic advertising data"
      )

      self.ad.bt.bleAdvertisingSetSetPeriodicAdvertisingEnabled(
          callback_id, False
      )
      event = handler.waitAndGet(
          "onPeriodicAdvertisingEnabled", _TIMEOUT.total_seconds()
      )
      asserts.assert_equal(
          event.data["status"], 0, "Failed to disable periodic advertising"
      )
      asserts.assert_false(
          event.data["enable"], "Expected periodic advertising to be disabled"
      )

      self.ad.bt.bleAdvertisingSetEnable(callback_id, False, 0, 0)
      event = handler.waitAndGet(
          "onAdvertisingEnabled", _TIMEOUT.total_seconds()
      )
      asserts.assert_equal(
          event.data["status"],
          0,
          "Failed to disable advertising after periodic",
      )
    else:
      self.ad.log.info(
          "Periodic advertising not supported, skipping related steps"
      )

    # Step 6: Set Scan Response Data
    self.ad.bt.bleAdvertisingSetSetScanResponseData(callback_id, {})
    event = handler.waitAndGet(
        "onScanResponseDataSet", _TIMEOUT.total_seconds()
    )
    asserts.assert_equal(
        event.data["status"], 0, "Failed to set scan response data"
    )

    # Step 7: Stop Advertising Set
    self.ad.bt.bleStopAdvertisingSet(callback_id)
    handler.waitAndGet("onAdvertisingSetStopped", _TIMEOUT.total_seconds())


if __name__ == "__main__":
  test_runner.main()
