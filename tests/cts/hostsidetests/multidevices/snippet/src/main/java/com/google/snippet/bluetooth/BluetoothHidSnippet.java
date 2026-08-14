/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.google.snippet.bluetooth;

import android.annotation.SuppressLint;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHidDevice;
import android.bluetooth.BluetoothHidDeviceAppQosSettings;
import android.bluetooth.BluetoothHidDeviceAppSdpSettings;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.Until;
import com.google.android.mobly.snippet.Snippet;
import com.google.android.mobly.snippet.event.EventCache;
import com.google.android.mobly.snippet.event.SnippetEvent;
import com.google.android.mobly.snippet.rpc.AsyncRpc;
import com.google.android.mobly.snippet.rpc.Rpc;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONException;

/** Snippet class exposing Android APIs for Bluetooth HID. */
@SuppressLint({"NewApi", "HardwareIds", "UnprotectedReceiver"})
public class BluetoothHidSnippet implements Snippet {
  private static final String TAG = "BluetoothHidSnippet";
  private static final long UI_TIMEOUT_MS = 5000;
  private static final Pattern DIALOG_TEXT_PATTERN =
      Pattern.compile("(?i)(allow|allow once|ok|permit|pair|connect)");
  private final Context mContext;
  private final UiDevice mDevice;
  private final BluetoothAdapter mBluetoothAdapter;
  private final Executor mExecutor = Executors.newSingleThreadExecutor();
  private BluetoothHidDevice mHidDeviceProxy = null;
  private BluetoothProfile mHidHost = null;
  private BroadcastReceiver mBleStateReceiver = null;
  private static final int PROFILE_HID_HOST = 4;
  private static final int QOS_TOKEN_RATE = 800; // 9 bytes * 1000000 us / 11250 us
  private static final int QOS_TOKEN_BUCKET_SIZE = 9;
  private static final int QOS_PEAK_BANDWIDTH = 0;
  private static final int QOS_LATENCY = 11250;

  public static final byte ID_KEYBOARD = 1;
  public static final byte ID_MOUSE = 2;
  public static final byte[] HIDD_REPORT_DESC = {
    (byte) 0x05,
    (byte) 0x01, // Usage page (Generic Desktop)
    (byte) 0x09,
    (byte) 0x06, // Usage (Keyboard)
    (byte) 0xA1,
    (byte) 0x01, // Collection (Application)
    (byte) 0x85,
    ID_KEYBOARD, //    Report ID
    (byte) 0x05,
    (byte) 0x07, //       Usage page (Key Codes)
    (byte) 0x19,
    (byte) 0xE0, //       Usage minimum (224)
    (byte) 0x29,
    (byte) 0xE7, //       Usage maximum (231)
    (byte) 0x15,
    (byte) 0x00, //       Logical minimum (0)
    (byte) 0x25,
    (byte) 0x01, //       Logical maximum (1)
    (byte) 0x75,
    (byte) 0x01, //       Report size (1)
    (byte) 0x95,
    (byte) 0x08, //       Report count (8)
    (byte) 0x81,
    (byte) 0x02, //       Input (Data, Variable, Absolute) ; Modifier byte
    (byte) 0x75,
    (byte) 0x08, //       Report size (8)
    (byte) 0x95,
    (byte) 0x01, //       Report count (1)
    (byte) 0x81,
    (byte) 0x01, //       Input (Constant)                 ; Reserved byte
    (byte) 0x75,
    (byte) 0x08, //       Report size (8)
    (byte) 0x95,
    (byte) 0x06, //       Report count (6)
    (byte) 0x15,
    (byte) 0x00, //       Logical Minimum (0)
    (byte) 0x25,
    (byte) 0x65, //       Logical Maximum (101)
    (byte) 0x05,
    (byte) 0x07, //       Usage page (Key Codes)
    (byte) 0x19,
    (byte) 0x00, //       Usage Minimum (0)
    (byte) 0x29,
    (byte) 0x65, //       Usage Maximum (101)
    (byte) 0x81,
    (byte) 0x00, //       Input (Data, Array)              ; Key array (6 keys)
    (byte) 0xC0, // End Collection
    (byte) 0x05,
    (byte) 0x01, // Usage Page (Generic Desktop)
    (byte) 0x09,
    (byte) 0x02, // Usage (Mouse)
    (byte) 0xA1,
    (byte) 0x01, // Collection (Application)
    (byte) 0x85,
    ID_MOUSE, //    Report ID
    (byte) 0x09,
    (byte) 0x01, //    Usage (Pointer)
    (byte) 0xA1,
    (byte) 0x00, //    Collection (Physical)
    (byte) 0x05,
    (byte) 0x09, //       Usage Page (Buttons)
    (byte) 0x19,
    (byte) 0x01, //       Usage minimum (1)
    (byte) 0x29,
    (byte) 0x03, //       Usage maximum (3)
    (byte) 0x15,
    (byte) 0x00, //       Logical minimum (0)
    (byte) 0x25,
    (byte) 0x01, //       Logical maximum (1)
    (byte) 0x75,
    (byte) 0x01, //       Report size (1)
    (byte) 0x95,
    (byte) 0x03, //       Report count (3)
    (byte) 0x81,
    (byte) 0x02, //       Input (Data, Variable, Absolute)
    (byte) 0x75,
    (byte) 0x05, //       Report size (5)
    (byte) 0x95,
    (byte) 0x01, //       Report count (1)
    (byte) 0x81,
    (byte) 0x01, //       Input (constant)                 ; 5 bit padding
    (byte) 0x05,
    (byte) 0x01, //       Usage page (Generic Desktop)
    (byte) 0x09,
    (byte) 0x30, //       Usage (X)
    (byte) 0x09,
    (byte) 0x31, //       Usage (Y)
    (byte) 0x09,
    (byte) 0x38, //       Usage (Wheel)
    (byte) 0x15,
    (byte) 0x81, //       Logical minimum (-127)
    (byte) 0x25,
    (byte) 0x7F, //       Logical maximum (127)
    (byte) 0x75,
    (byte) 0x08, //       Report size (8)
    (byte) 0x95,
    (byte) 0x03, //       Report count (3)
    (byte) 0x81,
    (byte) 0x06, //       Input (Data, Variable, Relative)
    (byte) 0xC0, //    End Collection
    (byte) 0xC0 // End Collection
  };

  public BluetoothHidSnippet() {
    mContext = ApplicationProvider.getApplicationContext();
    BluetoothManager bluetoothManager =
        (BluetoothManager) mContext.getSystemService(Context.BLUETOOTH_SERVICE);
    mBluetoothAdapter = bluetoothManager.getAdapter();
    mDevice = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
  }

  @AsyncRpc(description = "Initialize HID Proxy")
  public void btHidInitProxy(String callbackId) {
    mBluetoothAdapter.getProfileProxy(
        mContext,
        new BluetoothProfile.ServiceListener() {
          @Override
          public void onServiceConnected(int profile, BluetoothProfile proxy) {
            if (profile == BluetoothProfile.HID_DEVICE) {
              mHidDeviceProxy = (BluetoothHidDevice) proxy;
              EventCache.getInstance()
                  .postEvent(new SnippetEvent(callbackId, "onHidProxyConnected"));
            }
          }

          @Override
          public void onServiceDisconnected(int profile) {
            mHidDeviceProxy = null;
          }
        },
        BluetoothProfile.HID_DEVICE);
  }

  @Rpc(description = "Close HID Proxy")
  public void btHidCloseProxy() {
    if (mHidDeviceProxy != null) {
      mBluetoothAdapter.closeProfileProxy(BluetoothProfile.HID_DEVICE, mHidDeviceProxy);
      mHidDeviceProxy = null;
    }
  }

  @AsyncRpc(description = "Register HID App and monitor callbacks")
  public void btHidRegisterApp(String callbackId) {
    BluetoothHidDeviceAppSdpSettings sdp =
        new BluetoothHidDeviceAppSdpSettings(
            "CtsVerifier",
            "CtsVerifier HID Device test",
            "Android",
            BluetoothHidDevice.SUBCLASS1_COMBO,
            HIDD_REPORT_DESC);

    BluetoothHidDeviceAppQosSettings mOutQos =
        new BluetoothHidDeviceAppQosSettings(
            BluetoothHidDeviceAppQosSettings.SERVICE_BEST_EFFORT,
            QOS_TOKEN_RATE,
            QOS_TOKEN_BUCKET_SIZE,
            QOS_PEAK_BANDWIDTH,
            QOS_LATENCY,
            BluetoothHidDeviceAppQosSettings.MAX);

    mHidDeviceProxy.registerApp(
        sdp,
        null,
        mOutQos,
        mExecutor,
        new BluetoothHidDevice.Callback() {
          @Override
          public void onAppStatusChanged(BluetoothDevice pluggedDevice, boolean registered) {
            super.onAppStatusChanged(pluggedDevice, registered);
            SnippetEvent event = new SnippetEvent(callbackId, "onAppStatusChanged");
            event.getData().putBoolean("registered", registered);
            EventCache.getInstance().postEvent(event);
          }

          @Override
          public void onConnectionStateChanged(BluetoothDevice device, int state) {
            super.onConnectionStateChanged(device, state);
            SnippetEvent event = new SnippetEvent(callbackId, "onConnectionStateChanged");
            event.getData().putString("device", device.getAddress());
            event.getData().putInt("state", state);
            EventCache.getInstance().postEvent(event);
          }

          @Override
          public void onGetReport(BluetoothDevice device, byte type, byte id, int bufferSize) {
            super.onGetReport(device, type, id, bufferSize);
            SnippetEvent event = new SnippetEvent(callbackId, "onGetReportRequest");
            event.getData().putString("device", device.getAddress());
            event.getData().putInt("type", (int) type);
            event.getData().putInt("id", (int) id);
            event.getData().putInt("bufferSize", bufferSize);
            EventCache.getInstance().postEvent(event);
          }
        });
  }

  @Rpc(description = "Reply to a GET_REPORT request")
  public boolean hidDeviceReplyReport(String address, int type, int id, JSONArray data)
      throws JSONException {
    if (mHidDeviceProxy == null) {
      return false;
    }
    if (mHidDeviceProxy.getConnectedDevices().isEmpty()) {
      throw new IllegalStateException(
          "Trying to reply report to device " + address + " while no device is connected.");
    }
    BluetoothDevice device = mHidDeviceProxy.getConnectedDevices().get(0);
    if (!device.getAddress().equals(address)) {
      throw new IllegalStateException(
          "Trying to reply report to device "
              + address
              + " while is connected to "
              + device.getAddress());
    }
    byte[] report = new byte[data.length()];
    for (int i = 0; i < data.length(); i++) {
      report[i] = (byte) data.getInt(i);
    }
    return mHidDeviceProxy.replyReport(device, (byte) type, (byte) id, report);
  }

  @Rpc(description = "Send HID report")
  public boolean hidDeviceSendReport(String address, int id, JSONArray data) throws JSONException {
    if (mHidDeviceProxy == null) {
      return false;
    }
    if (mHidDeviceProxy.getConnectedDevices().isEmpty()) {
      throw new IllegalStateException(
          "Trying to send report to device " + address + " while no device is connected.");
    }
    BluetoothDevice device = mHidDeviceProxy.getConnectedDevices().get(0);
    if (!device.getAddress().equals(address)) {
      throw new IllegalStateException(
          "Trying to send report to device "
              + address
              + " while is connected to "
              + device.getAddress());
    }
    byte[] report = new byte[data.length()];
    for (int i = 0; i < data.length(); i++) {
      report[i] = (byte) data.getInt(i);
    }
    return mHidDeviceProxy.sendReport(device, id, report);
  }

  @Rpc(description = "Send HID keyboard key press and release with delay")
  @SuppressWarnings("ApiWithNumericTimeUnit") // Mobly RPC requires primitive parameters.
  public boolean hidDeviceSendKeyPress(String address, int key, int delayMs)
      throws InterruptedException {
    if (mHidDeviceProxy == null) {
      return false;
    }
    if (mHidDeviceProxy.getConnectedDevices().isEmpty()) {
      throw new IllegalStateException(
          "Trying to send key press to device " + address + " while no device is connected.");
    }
    BluetoothDevice device = mHidDeviceProxy.getConnectedDevices().get(0);
    if (!device.getAddress().equals(address)) {
      throw new IllegalStateException(
          "Trying to send key press to device "
              + address
              + " while is connected to "
              + device.getAddress());
    }
    byte[] pressReport = new byte[] {0, 0, (byte) key, 0, 0, 0, 0, 0};
    byte[] releaseReport = new byte[] {0, 0, 0, 0, 0, 0, 0, 0};

    boolean success = mHidDeviceProxy.sendReport(device, ID_KEYBOARD, pressReport);
    if (!success) {
      return false;
    }
    if (delayMs > 0) {
      Thread.sleep(delayMs);
    }
    return mHidDeviceProxy.sendReport(device, ID_KEYBOARD, releaseReport);
  }

  @Rpc(description = "Report Error")
  public boolean hidReportError(String address, int error) {
    if (mHidDeviceProxy == null) {
      return false;
    }
    if (mHidDeviceProxy.getConnectedDevices().isEmpty()) {
      throw new IllegalStateException(
          "Trying to report error to device " + address + " while no device is connected.");
    }
    BluetoothDevice device = mHidDeviceProxy.getConnectedDevices().get(0);
    if (!device.getAddress().equals(address)) {
      throw new IllegalStateException(
          "Trying to report error to device "
              + address
              + " while is connected to "
              + device.getAddress());
    }
    return mHidDeviceProxy.reportError(device, (byte) error);
  }

  @Rpc(description = "Handle Dialogs")
  public boolean btHandleAllDialogs() {
    if (mDevice.wait(Until.hasObject(By.text(DIALOG_TEXT_PATTERN)), UI_TIMEOUT_MS)) {
      mDevice.findObject(By.text(DIALOG_TEXT_PATTERN)).click();
      return true;
    }
    return false;
  }

  @AsyncRpc(description = "Initialize HID Host Proxy")
  public void btHidHostInitProxy(String callbackId) {
    mBluetoothAdapter.getProfileProxy(
        mContext,
        new BluetoothProfile.ServiceListener() {
          @Override
          public void onServiceConnected(int profile, BluetoothProfile proxy) {
            if (profile == PROFILE_HID_HOST) {
              mHidHost = proxy;
              EventCache.getInstance()
                  .postEvent(new SnippetEvent(callbackId, "onHidHostProxyConnected"));
            }
          }

          @Override
          public void onServiceDisconnected(int profile) {
            mHidHost = null;
          }
        },
        PROFILE_HID_HOST);
  }

  @Rpc(description = "Close HID Host Proxy")
  public void btHidHostCloseProxy() {
    if (mHidHost != null) {
      mBluetoothAdapter.closeProfileProxy(PROFILE_HID_HOST, mHidHost);
      mHidHost = null;
    }
  }

  @Rpc(description = "Host: Get report")
  public boolean hidHostGetReport(String address, int type, int id, int bufferSize) {
    if (mHidHost == null) {
      return false;
    }
    BluetoothDevice device = mBluetoothAdapter.getRemoteDevice(address);
    try {
      Method m =
          mHidHost
              .getClass()
              .getMethod("getReport", BluetoothDevice.class, byte.class, byte.class, int.class);
      return (boolean) m.invoke(mHidHost, device, (byte) type, (byte) id, bufferSize);
    } catch (Exception e) {
      Log.e(TAG, "Reflection failed for getReport", e);
      return false;
    }
  }

  @Rpc(description = "Host: Connect")
  public boolean hidHostConnect(String address) {
    if (mHidHost == null) {
      return false;
    }
    BluetoothDevice device = mBluetoothAdapter.getRemoteDevice(address);
    try {
      Method m = mHidHost.getClass().getMethod("connect", BluetoothDevice.class);
      return (boolean) m.invoke(mHidHost, device);
    } catch (Exception e) {
      Log.e(TAG, "Reflection failed for connect", e);
      return false;
    }
  }

  @Rpc(description = "Host: Set Connection Policy")
  public boolean hidHostSetConnectionPolicy(String address, int connectionPolicy) {
    if (mHidHost == null) {
      return false;
    }
    BluetoothDevice device = mBluetoothAdapter.getRemoteDevice(address);
    try {
      Method m =
          mHidHost.getClass().getMethod("setConnectionPolicy", BluetoothDevice.class, int.class);
      return (boolean) m.invoke(mHidHost, device, connectionPolicy);
    } catch (Exception e) {
      Log.e(TAG, "Reflection failed for setConnectionPolicy", e);
      return false;
    }
  }

  @Rpc(description = "Clear all paired devices")
  public void btClearPairedDevices() {
    Set<BluetoothDevice> bondedDevices = mBluetoothAdapter.getBondedDevices();
    for (BluetoothDevice device : bondedDevices) {
      try {
        Method m = device.getClass().getMethod("removeBond");
        m.invoke(device);
      } catch (Exception e) {
        Log.e(TAG, "Failed to remove bond for device " + device.getAddress(), e);
      }
    }
  }

  @Rpc(description = "Get connected devices")
  public List<Bundle> hidDeviceGetConnectedDevices() {
    final List<Bundle> results = new ArrayList<>();
    if (mHidDeviceProxy == null) {
      return results;
    }
    List<BluetoothDevice> devices = mHidDeviceProxy.getConnectedDevices();
    for (BluetoothDevice device : devices) {
      Bundle b = new Bundle();
      b.putString("name", device.getName() != null ? device.getName() : "Unknown");
      b.putString("address", device.getAddress());
      results.add(b);
    }
    return results;
  }

  @Rpc(description = "Unregister HID App")
  public void btHidUnregisterApp() {
    if (mHidDeviceProxy != null) {
      mHidDeviceProxy.unregisterApp();
    }
  }

  @AsyncRpc(description = "Register BLE state receiver")
  public void btRegisterBleStateReceiver(String callbackId) {
    if (mBleStateReceiver != null) {
      mContext.unregisterReceiver(mBleStateReceiver);
      mBleStateReceiver = null;
    }
    mBleStateReceiver = new BroadcastReceiver() {
      @Override
      public void onReceive(Context context, Intent intent) {
        if ("android.bluetooth.adapter.action.BLE_STATE_CHANGED".equals(intent.getAction())) {
          int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR);
          Log.d(TAG, "BLE state changed to " + state);
          SnippetEvent event = new SnippetEvent(callbackId, "BleStateChanged");
          event.getData().putInt("state", state);
          EventCache.getInstance().postEvent(event);
        }
      }
    };
    IntentFilter filter = new IntentFilter("android.bluetooth.adapter.action.BLE_STATE_CHANGED");
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(mBleStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
    } else {
      mContext.registerReceiver(mBleStateReceiver, filter);
    }
  }

  @Rpc(description = "Unregister BLE state receiver")
  public void btUnregisterBleStateReceiver() {
    if (mBleStateReceiver != null) {
      mContext.unregisterReceiver(mBleStateReceiver);
      mBleStateReceiver = null;
    }
  }
}
