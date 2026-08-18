# CTS Bluetooth Multi-Device Preview Tests

This directory contains preview automated multi-device tests for CTS-V Bluetooth profiles (RFCOMM and GATT).

## Overview

The preview suite includes:
- **RFCOMM Profile Tests**:
  - `rfcomm_test.py`: Tests for RFCOMM Profile in Client and Server roles.
- **GATT Profile Tests**:
  - `gatt_client_test.py`
  - `gatt_server_test.py`

## Testbed Configuration Options

The test suite uses `crown_driver` to adapt different reference device backends:

### 1. Android DUT + PTS USB Dongle

Connect an Android DUT via ADB and a PTS USB Bluetooth dongle (or standard Bluetooth USB controller) to the host machine.

In `config.yml`:
```yaml
TestBeds:
- Name: cts_with_pts_dongle
  Controllers:
    AndroidDevice:
    - serial: '*' # specify the serial number of your DUT
      label: DUT
  TestParams:
    max_retry_count: 2
    crown_driver: passthrough
    crown_driver_specs:
    - usb:8087:0036 # corresponds to the Vendor/Product ID of the Intel BE200
```

### 2. Cuttlefish (Virtual Environment)

For local virtualized testing on Cuttlefish with RootCanal / Netsim:

```yaml
TestBeds:
- Name: cuttlefish
  Controllers:
    AndroidDevice: '*'
  TestParams:
    crown_driver: cf_rootcanal
    max_retry_count: 2
```

## How to Build

Build the test host binary and the required Bluetooth snippet APK:

```bash
m CtsBluetoothMultiDevicePreviewTests
```

## How to Run

### Running via ATest / TradeFed

Run the test with our default testbed `cts_with_pts_dongle`
```bash
atest CtsBluetoothMultiDevicePreviewTests
```

To run a specific test:
```bash
atest CtsBluetoothMultiDevicePreviewTests:rfcomm_client_test#RfcommClientTest
```

To run with another testbed
```bash
atest CtsBluetoothMultiDevicePreviewTests -- --test-arg com.android.tradefed.testtype.mobly.MoblyBinaryHostTest:test-bed:cuttlefish
```

### Running in cts-v-host

Please read https://source.android.com/docs/compatibility/cts/ctsv-multidevice-bt#run-multitest.

In the CTS-V host console, run the following command:
```bash
run cts-v-host -m CtsBluetoothMultiDevicePreviewTests
```

### Running Standalone via Python Executable

1. Build the module:
   ```bash
   m CtsBluetoothMultiDevicePreviewTests
   ```
2. Locate the generated executable in `$ANDROID_HOST_OUT/testcases/CtsBluetoothMultiDevicePreviewTests/`, e.g. `$ANDROID_HOST_OUT/testcases/CtsBluetoothMultiDevicePreviewTests/x86_64/CtsBluetoothMultiDevicePreviewTest`.
3. Run with `config.yml`:
   ```bash
   ./CtsBluetoothMultiDevicePreviewTests -c config.yml -tb cts_with_pts_dongle
   ```
