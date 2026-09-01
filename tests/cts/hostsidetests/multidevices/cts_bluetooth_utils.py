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

"""Shared utilities for Bluetooth CTS Mobly tests."""

import base64
from collections.abc import Sequence
import copy
import datetime
import functools
import logging
import os
import time
from typing import Any, Callable

from mobly import asserts
from mobly import signals
from mobly import utils
from mobly.controllers import android_device
from mobly.controllers.android_device_lib import adb
from mobly.controllers.android_device_lib import apk_utils
from mobly.snippet import errors


_SNIPPET_APP_PACKAGE = "com.google.snippet.bluetooth"
_BLUETOOTH_OPERATION_TIME = datetime.timedelta(seconds=20)
_HID_HOST_ENABLED = "bluetooth.profile.hid.host.enabled"
_HID_DEVICE_ENABLED = "bluetooth.profile.hid.device.enabled"

# https://developer.android.com/reference/android/bluetooth/BluetoothAdapter#STATE_OFF
BLUETOOTH_ADAPTER_STATE_OFF = 10

_RETRYABLE_EXCEPTIONS = (
    errors.ApiError,
    errors.CallbackHandlerTimeoutError,
    signals.TestFailure,
    AssertionError,
)


def _assert_wait_condition_true(
    condition_func,
    timeout: datetime.timedelta = _BLUETOOTH_OPERATION_TIME,
    fail_message: str = "Condition not met",
):
  """Asserts that the condition function returns true within the timeout."""
  start_time = time.time()
  while time.time() - start_time < timeout.total_seconds():
    if condition_func():
      return
    time.sleep(0.5)
  asserts.fail(fail_message)


def assert_device_bonded_via_address(
    ad: android_device.AndroidDevice,
    address: str,
    timeout: datetime.timedelta = _BLUETOOTH_OPERATION_TIME,
    fail_message: str = "Pairing failed",
) -> None:
  """Asserts if the paired device exists in the Android paired devices list."""

  def check_device_bonded() -> bool:
    paired_devices = ad.bt.btGetPairedDevices()
    ad.log.info("Paired devices: %s", paired_devices)
    for device in paired_devices:
      if device["Address"].upper() == address.upper():
        return True
      if (
          device.get("IdentityAddress")
          and device["IdentityAddress"].upper() == address.upper()
      ):
        return True
    return False

  _assert_wait_condition_true(
      check_device_bonded, timeout, fail_message=fail_message
  )


def clear_bonded_devices(ad: android_device.AndroidDevice) -> None:
  """Unpairs all paired devices."""
  try:
    paired_devices = ad.bt.btGetPairedDevices()
    for device in paired_devices:
      address = device["Address"]
      ad.log.info(f"Unpairing {address}")
      ad.bt.btUnpairDevice(address)
  except errors.ApiError as e:
    ad.log.error(f"Failed to clear bonded devices: {e}")


def wait_for_disconnection(
    ad: android_device.AndroidDevice,
    address: str,
    timeout: datetime.timedelta = datetime.timedelta(seconds=5),
) -> bool:
  """Waits for a device to disconnect at ACL level."""
  ad.log.info(f"Waiting for device {address} to disconnect...")
  start_time = time.time()
  while time.time() - start_time < timeout.total_seconds():
    if not ad.bt.btIsDeviceConnected(address):
      ad.log.info(f"Device {address} disconnected.")
      return True
    time.sleep(0.1)
  ad.log.warning(f"Timed out waiting for device {address} to disconnect.")
  return False


def enable_btsnoop(ad: android_device.AndroidDevice):
  """Enables BTSnoop log and restarts Bluetooth if it was enabled."""
  if not ad.is_adb_root:
    ad.log.info("Device is not rooted, skipping btsnoop enable")
    return

  try:
    current_mode = ad.adb.shell("getprop persist.bluetooth.btsnooplogmode")
    if isinstance(current_mode, bytes):
      current_mode = current_mode.decode("utf-8")
    current_mode = current_mode.strip()
    if current_mode == "full":
      ad.log.info(
          "btsnoop log is already enabled (mode=full), skipping restart"
      )
      return
  except adb.AdbError as e:
    ad.log.warning(f"Failed to check btsnoop mode: {e}")

  try:
    full_mode = ad.bt.btGetSnoopModeConstant("BT_SNOOP_LOG_MODE_FULL")
    ad.log.info(f"Enabling btsnoop log (mode={full_mode})")
    ad.bt.btSetBluetoothHciSnoopLoggingMode(full_mode)

    # Restart BT to apply
    if ad.bt.btIsEnabled():
      ad.log.info("Restarting Bluetooth to apply btsnoop settings")
      handler = ad.bt.btRegisterBleStateReceiver()
      disable_bluetooth(ad)

      # Wait for BluetoothAdapter.ACTION_BLE_STATE_CHANGED become OFF
      while True:
        event = handler.waitAndGet("BleStateChanged", timeout=30)
        if event.data["state"] == BLUETOOTH_ADAPTER_STATE_OFF:
          break

      ad.bt.btUnregisterBleStateReceiver()
      ad.bt.btEnable()
  except (errors.ApiError, errors.CallbackHandlerTimeoutError) as e:
    ad.log.error(f"Failed to enable btsnoop: {e}")


def collect_dumpsys_bt_manager_log(
    ad: android_device.AndroidDevice,
    prefix: str,
    log_path: str,
):
  """Collects logcat excerpts and dumpsys bluetooth_manager."""
  # Dumpsys bluetooth_manager
  try:
    ad.log.info("Collecting dumpsys bluetooth_manager")
    dumpsys_output = ad.adb.shell("dumpsys bluetooth_manager")
    dumpsys_file = os.path.join(
        log_path, f"{prefix}_dumpsys_bluetooth_manager.txt"
    )
    with open(dumpsys_file, "wb") as f:
      f.write(
          dumpsys_output if isinstance(dumpsys_output, bytes)
          else dumpsys_output.encode("utf-8")
      )
  except Exception as e:  # pylint: disable=broad-except
    ad.log.error(f"Failed to collect dumpsys: {e}")


def collect_snoop_log(
    ad: android_device.AndroidDevice, prefix: str, log_path: str
):
  """Pulls btsnoop log from device and tries to parse it."""
  if not ad.is_adb_root:
    ad.log.info("Device is not rooted, skipping btsnoop log collection")
    return

  # Try to pull btsnoop_hci.log
  remote_path = "/data/misc/bluetooth/logs/btsnoop_hci.log"
  local_path = os.path.join(log_path, f"{prefix}_btsnoop_hci.log")
  try:
    ad.adb.pull([remote_path, local_path])
    ad.log.info(f"Pulled btsnoop log to {local_path}")
  except adb.AdbError as e:
    ad.log.error(f"Failed to pull btsnoop log: {e}")

  # Also try to pull btsnoop_hci.log.last
  remote_path_last = "/data/misc/bluetooth/logs/btsnoop_hci.log.last"
  local_path_last = os.path.join(log_path, f"{prefix}_btsnoop_hci.log.last")
  try:
    ad.adb.pull(remote_path_last, local_path_last)
    ad.log.info(f"Pulled btsnoop log last to {local_path_last}")
  except adb.AdbError as e:
    ad.log.debug(f"Failed to pull btsnoop log last: {e}")


def install_snippet_apk(ad: android_device.AndroidDevice, user_params: dict):
  """Installs the bundled snippet APK from runfiles if available."""
  if getattr(ad, "snippet_installed", False):
    ad.log.info("Snippet APK already installed in this run, skipping")
    return

  files = user_params.get("files", {})
  if not files:
    files = user_params.get('mh_files', {})
  # The key is "build_apk" when triggered from xTS runner
  apk_paths = files.get("build_apk", [])
  if not apk_paths:
    # They key is "CtsBluetoothSnippet" when triggered atest
    apk_paths = files.get("CtsBluetoothSnippet", [])

  apk_path = None
  if apk_paths:
    apk_path = apk_paths[0]

  if apk_path and os.path.exists(apk_path):
    ad.log.info("Uninnstalling existing snippet APK if any")
    apk_utils.uninstall(ad, _SNIPPET_APP_PACKAGE)

    ad.log.info(f"Installing snippet APK from {apk_path}")
    apk_utils.install(ad, apk_path)
    ad.snippet_installed = True
  else:
    ad.log.warning(f"Snippet APK not found at {apk_path}")


def create_test_data(prefix: str, length: int) -> str:
  """Creates test data with prefix and padded with numbers."""
  data = prefix
  remaining = length - len(prefix)
  for i in range(remaining):
    data += str(i % 10)
  return data


def generate_coc_data(length: int) -> bytes:
  """Generates a bytes sequence matching AOSP BleCoc*Service.java logic."""
  return bytes([(i + 1) % 256 for i in range(length)])


def wait_and_get_accumulated_socket_data(
    read_handler, expected_len: int, timeout: float = 10.0
) -> bytes:
  """Accumulates data from onSocketEvent events until expected length is met."""
  accumulated_data = bytearray()
  start_time = time.time()
  while len(accumulated_data) < expected_len:
    remaining_timeout = timeout - (time.time() - start_time)
    if remaining_timeout <= 0:
      asserts.fail(
          f"Timed out waiting for socket data. Expected {expected_len} bytes,"
          f" got {len(accumulated_data)}"
      )

    event = read_handler.waitAndGet("onSocketEvent", timeout=remaining_timeout)
    if not event:
      asserts.fail(
          "Timed out waiting for onSocketEvent event. Expected"
          f" {expected_len} bytes, got {len(accumulated_data)}"
      )

    event_type = event.data["Type"]
    if event_type == "Closed":
      asserts.fail(
          "Socket closed prematurely. Expected"
          f" {expected_len} bytes, got {len(accumulated_data)}"
      )
    elif event_type == "Error":
      asserts.fail(
          f"Socket read error: {event.data['Error']}. Expected"
          f" {expected_len} bytes, got {len(accumulated_data)}"
      )
    elif event_type == "Data":
      chunk = base64.b64decode(event.data["Data"])
      accumulated_data.extend(chunk)
    else:
      asserts.fail(f"Unknown socket event type: {event_type}")

  return bytes(accumulated_data)


def unlock_device(ad: android_device.AndroidDevice) -> None:
  """Wakes up the screen and dismisses keyguard."""
  ad.log.info("Waking up screen and dismissing keyguard")
  ad.adb.shell("input keyevent KEYCODE_WAKEUP")
  ad.adb.shell("wm dismiss-keyguard")
  ad.adb.shell("svc power stayon true")


def setup_devices(
    ads: Sequence[android_device.AndroidDevice], user_params: dict[str, Any]
) -> None:
  """Sets up devices with basic initializations for BT testing."""
  utils.concurrent_exec(
      setup_device,
      param_list=[[ad, user_params] for ad in ads],
      raise_on_exception=True,
  )


def setup_device(
    ad: android_device.AndroidDevice, user_params: dict[str, Any]
) -> None:
  """Sets up single device with basic initializations for BT testing."""
  # Set screen always on before snippet loading, since some OEMs have more
  # strict permission controlling when screen is off.
  unlock_device(ad)

  install_snippet_apk(ad, user_params)
  ad.load_snippet("bt", _SNIPPET_APP_PACKAGE)

  # There might be pop-up windows on the screen left from previous tests,
  # which does not disappear even we disabled BT. Starting a new activity
  # will not dismiss them, just hide them in the background. Returning to the
  # home screen can dismiss them.
  ad.adb.shell(
      "am start -a android.intent.action.MAIN -c android.intent.category.HOME"
      " -W"
  )

  # Start a new activity with an input box to
  # 1. Make sure the test app is running in the foreground, otherwise the
  #    snippet might be killed by OEM customized system optimization. This MUST
  #    be done right after snippet is loaded.
  # 2. Some tests requires UI element in the Main activity, e.g. BtHidTest
  #    utilizes the input box for word sent from HID device to the HID host.
  ad.bt.utilityStartAnActivityWithInputBox()

  # Enable BTSnoop log if it is supported.
  enable_btsnoop(ad)

  # Enable BT.
  ad.bt.btEnable()


def reset_bt_state(ad: android_device.AndroidDevice) -> None:
  """Resets Bluetooth state on the device."""
  disable_bluetooth(ad)
  ad.bt.btEnable()
  clear_bonded_devices(ad)


def disable_bluetooth(ad: android_device.AndroidDevice) -> None:
  """Disables Bluetooth on the device, handling failure with an ADB shell command."""
  try:
    ad.bt.btDisable()
  except errors.ApiError as e:
    # btDisable does not work for some OEM devices.
    ad.log.debug(
        "btDisable failed, calling adb shell cmd bluetooth_manager disable."
        " Error: %s",
        str(e),
    )
    ad.adb.shell("cmd bluetooth_manager disable")
    ad.adb.shell(
        "cmd bluetooth_manager wait-for-state:STATE_OFF", timeout=30
    )


def recover_device(ad: android_device.AndroidDevice) -> None:
  """Recovers a single device by resetting Bluetooth and reloading the snippet."""
  ad.log.info("Recovering device: Disabling Bluetooth")
  disable_bluetooth(ad)

  ad.log.info("Recovering device: Unloading snippet 'bt'")
  try:
    ad.unload_snippet("bt")
  except Exception as e:  # pylint: disable=broad-except
    ad.log.warning("Failed to unload snippet 'bt': %s", e)

  ad.log.info("Recovering device: Loading snippet 'bt'")
  ad.load_snippet("bt", _SNIPPET_APP_PACKAGE)

  try:
    ad.adb.shell(
        "am start -a android.intent.action.MAIN -c android.intent.category.HOME"
        " -W"
    )
    ad.bt.utilityStartAnActivityWithInputBox()
  except Exception as e:  # pylint: disable=broad-except
    ad.log.warning("Failed to start activity with input box: %s", e)

  ad.log.info("Recovering device: Enabling Bluetooth")
  ad.bt.btEnable()

  ad.log.info("Recovering device: Clearing bonded devices")
  clear_bonded_devices(ad)


def recover_devices(ads: Sequence[android_device.AndroidDevice] | None) -> None:
  """Recovers all devices in sequence."""
  if not ads:
    return
  for ad in ads:
    recover_device(ad)


def retry(
    func: Callable[..., Any] | None = None,
    *,
    max_retries: int = 5,
):
  """Decorator that retries a test method upon retryable failures.

  If a test failed due to ApiError, CallbackHandlerTimeoutError, or assertion
  failure, Bluetooth is disabled, the snippet is unloaded and reloaded,
  Bluetooth is enabled, and bonded devices are cleared before retrying.

  Args:
    func: The test method to decorate.
    max_retries: Number of retries to attempt.

  Returns:
    Decorated test method.
  """

  def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:

    @functools.wraps(fn)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
      saved_state = copy.copy(self.__dict__)

      for attempt in range(max_retries + 1):
        try:
          return fn(self, *args, **kwargs)
        except _RETRYABLE_EXCEPTIONS as e:
          if attempt == max_retries:
            getattr(self, "log", logging).error(
                "Test %s failed after %d retries. Last error: %s",
                getattr(fn, '__name__', '<unknown>'),
                max_retries,
                e,
            )
            raise

          getattr(self, "log", logging).warning(
              "Test %s failed on attempt %d with %s: %s. Retrying (%d/%d)...",
              getattr(fn, '__name__', '<unknown>'),
              attempt + 1,
              type(e).__name__,
              e,
              attempt + 1,
              max_retries,
          )

          recover_devices(getattr(self, "ads", None))

          self.__dict__.clear()
          self.__dict__.update(saved_state)

    return wrapper

  if func is not None:
    return decorator(func)
  return decorator


def abort_class_if_le_not_supported(ad: android_device.AndroidDevice) -> None:
  """Aborts the test class if BLE is not supported on the device."""
  asserts.abort_class_if(
      not ad.bt.btIsLeSupported(),
      f"BLE is not supported on device {ad.serial}",
  )


def abort_class_if_any_device_le_not_supported(
    ads: Sequence[android_device.AndroidDevice],
) -> None:
  """Aborts the test class if BLE is not supported on any of the devices."""
  for ad in ads:
    abort_class_if_le_not_supported(ad)


def is_multi_advertisement_supported(ad: android_device.AndroidDevice) -> bool:
  """Returns True if the device is a multi-profile device."""
  return ad.bt.btIsMultipleAdvertisementSupported()


def is_hid_host_profile_enabled(ad: android_device.AndroidDevice) -> bool:
  """Returns True if the HID host profile is enabled on the device."""
  return ad.adb.getprop(_HID_HOST_ENABLED).strip().lower() in ("true", "1")


def is_hid_device_profile_enabled(ad: android_device.AndroidDevice) -> bool:
  """Returns True if the HID device profile is enabled on the device."""
  return ad.adb.getprop(_HID_DEVICE_ENABLED).strip().lower() in ("true", "1")


def abort_class_if_offloaded_filtering_not_supported(
    ad: android_device.AndroidDevice,
) -> None:
  """Aborts the test class if offloaded filtering is not supported on the device."""
  asserts.abort_class_if(
      not ad.bt.btIsOffloadedFilteringSupported(),
      f"Offloaded filtering is not supported on device {ad.serial}",
  )


def abort_class_if_any_device_offloaded_filtering_not_supported(
    ads: Sequence[android_device.AndroidDevice],
) -> None:
  """Aborts the test class if offloaded filtering is not supported on any of the devices."""
  for ad in ads:
    abort_class_if_offloaded_filtering_not_supported(ad)


def get_fingerprint(
    ad: android_device.AndroidDevice,
) -> str:
  """Returns the ro.build.fingerprint of the device."""
  return ad.adb.getprop("ro.build.fingerprint")


def calc_whether_to_run_test_twice_with_role_switch(
    host: android_device.AndroidDevice,
    device: android_device.AndroidDevice,
    can_run_with_current_role: Callable[[
        android_device.AndroidDevice, android_device.AndroidDevice
    ], bool],
    error_message: str,
) -> tuple[android_device.AndroidDevice, android_device.AndroidDevice, bool]:
  """Calculates whether a test needs to be run twice by reversing the roles.

  When testing two heterogeneous devices (e.g., different fingerprints),
  running a test in both directions (A as host / B as device, and B as host / A
  as device) is required for test result report generation. If the devices are
  homogeneous, running in both directions is redundant.

  At the same time, whether to run twice should also consider the device
  capabilities.

  Args:
    host: The initially assigned host device.
    device: The initially assigned target device.
    can_run_with_current_role: A callable that takes (host, device) and returns
      True if they can fulfill their respective assigned roles for the test.
    error_message: The error message to abort the test class with if the devices
      cannot fulfill the required roles in either direction.

  Returns:
    A tuple containing:
      - The device to be used as host/server for the first test run.
      - The device to be used as device/client for the first test run.
      - A boolean indicating whether the test should be run a second time with
        the roles swapped.
  """
  fingerprint_same = (get_fingerprint(host) == get_fingerprint(device))

  if fingerprint_same:
    if not can_run_with_current_role(host, device):
      asserts.abort_class(error_message)
    return host, device, False

  if can_run_with_current_role(host, device):
    return host, device, can_run_with_current_role(device, host)

  # Can not run with current role, thus switch role.
  host, device = device, host
  if can_run_with_current_role(host, device):
    return host, device, False

  asserts.abort_class(error_message)
