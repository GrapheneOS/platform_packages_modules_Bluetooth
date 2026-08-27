"""Test suite for CTS Verifier Bluetooth automation tests."""

from mobly import base_suite
from mobly import suite_runner

import ble_advertising_set_test
import ble_coc_insecure_client_server_test
import ble_coc_secure_client_server_test
import ble_insecure_client_server_test
import ble_insecure_connection_priority_client_server_test
import ble_secure_client_server_test
import ble_secure_connection_priority_client_server_test
import ble_tx_power_level_test
import bt_classic_rfcomm_insecure_test
import bt_classic_rfcomm_secure_test
import bt_hid_test
import bt_toggle_test


class BtTestSuite(base_suite.BaseSuite):

  def setup_suite(self, config):
    """Sets up the test suite."""
    self.add_test_class(bt_toggle_test.BtToggleTest)
    self.add_test_class(bt_hid_test.BtHidTest)
    self.add_test_class(bt_classic_rfcomm_secure_test.BtClassicRfcommSecureTest)
    self.add_test_class(
        bt_classic_rfcomm_insecure_test.BtClassicRfcommInsecureTest
    )
    self.add_test_class(
        ble_insecure_client_server_test.BleInsecureClientServerTest
    )
    self.add_test_class(ble_secure_client_server_test.BleSecureClientServerTest)
    self.add_test_class(
        ble_insecure_connection_priority_client_server_test.BleInsecureConnectionPriorityClientServerTest
    )
    # Disable this test since the corresponding manual CTS-V test case has been
    # disabled since 2022 due to b/235763737. We still keep this test since this
    # the corresponding CTS-V test case is not removed.
    # self.add_test_class(
    #     ble_secure_connection_priority_client_server_test.BleSecureConnectionPriorityClientServerTest
    # )
    self.add_test_class(
        ble_coc_insecure_client_server_test.BleCocInsecureClientServerTest
    )
    self.add_test_class(
        ble_coc_secure_client_server_test.BleCocSecureClientServerTest
    )
    self.add_test_class(ble_tx_power_level_test.BleTxPowerLevelTest)
    self.add_test_class(ble_advertising_set_test.BleAdvertisingSetTest)


if __name__ == '__main__':
  suite_runner.run_suite_class()
