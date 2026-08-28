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
import android.bluetooth.BluetoothStatusCodes;
import android.bluetooth.BluetoothManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;
import java.util.Objects;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.BySelector;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.UiObjectNotFoundException;
import androidx.test.uiautomator.UiSelector;
import androidx.test.uiautomator.Until;
import com.google.android.mobly.snippet.Snippet;
import com.google.android.mobly.snippet.bundled.bluetooth.PairingBroadcastReceiver;
import com.google.android.mobly.snippet.bundled.utils.Utils;
import com.google.android.mobly.snippet.event.EventCache;
import com.google.android.mobly.snippet.event.SnippetEvent;
import com.google.android.mobly.snippet.rpc.AsyncRpc;
import com.google.android.mobly.snippet.rpc.Rpc;
import com.google.android.mobly.snippet.rpc.RpcMinSdk;
import com.google.android.mobly.snippet.rpc.RpcOptional;
import com.google.android.mobly.snippet.util.Log;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.json.JSONException;

/** Snippet class exposing Android APIs in BluetoothAdapter. */
public class BluetoothAdapterSnippet implements Snippet {

  /** Exception thrown by BluetoothAdapterSnippet. */
  public static class BluetoothAdapterSnippetException extends Exception {

    private static final long serialVersionUID = 1;

    public BluetoothAdapterSnippetException(String msg) {
      super(msg);
    }

    public BluetoothAdapterSnippetException(String msg, Throwable err) {
      super(msg, err);
    }
  }

  // Timeout to measure consistent BT state.
  private static final int BT_MATCHING_STATE_INTERVAL_SEC = 5;
  // Default timeout in seconds.
  private static final int TIMEOUT_TOGGLE_STATE_SEC = 60;
  // Default timeout in milliseconds for UI update.
  private static final long TIMEOUT_UI_UPDATE_MS = 5000;
  // Default timeout for dismissing pairing dialogs.
  private static final int DISMISS_DIALOG_TIMEOUT_MS = 30000;
  private final Context mContext;
  private final PackageManager mPackageManager;
  @NonNull
  private final BluetoothAdapter mBluetoothAdapter;
  private static final EventCache EVENT_CACHE = EventCache.getInstance();
  private final JsonSerializer mJsonSerializer = new JsonSerializer();
  private static final ConcurrentHashMap<String, BluetoothDevice> mDiscoveryResults =
      new ConcurrentHashMap<>();
  private volatile boolean mIsDiscoveryFinished = false;
  private final Map<String, BroadcastReceiver> mReceivers;

  public BluetoothAdapterSnippet() throws Throwable {
    mContext = ApplicationProvider.getApplicationContext();
    // Use a synchronized map to avoid racing problems
    mReceivers = Collections.synchronizedMap(new HashMap<String, BroadcastReceiver>());
    Utils.adaptShellPermissionIfRequired(mContext);
    mPackageManager = mContext.getPackageManager();
    BluetoothManager bluetoothManager = mContext.getSystemService(BluetoothManager.class);
    Objects.requireNonNull(bluetoothManager, "Bluetooth manager is null but required by test");
    mBluetoothAdapter = Objects.requireNonNull(bluetoothManager.getAdapter(),
        "Bluetooth adapter is null but required by test");
  }

  /**
   * Gets a {@link BluetoothDevice} that has either been paired or discovered.
   *
   * @param deviceAddress
   * @return
   */
  public BluetoothDevice getKnownDeviceByAddress(String deviceAddress) {
    BluetoothDevice pairedDevice = getPairedDeviceByAddress(deviceAddress);
    if (pairedDevice != null) {
      return pairedDevice;
    }
    BluetoothDevice discoveredDevice = mDiscoveryResults.get(deviceAddress);
    if (discoveredDevice != null) {
      return discoveredDevice;
    }
    throw new NoSuchElementException(
        "No device with address "
            + deviceAddress
            + " is paired or has been discovered. Cannot proceed.");
  }

  private BluetoothDevice getPairedDeviceByAddress(String deviceAddress) {
    for (BluetoothDevice device : mBluetoothAdapter.getBondedDevices()) {
      if (device.getAddress().equalsIgnoreCase(deviceAddress)) {
        return device;
      }
    }
    return null;
  }

  /* Gets the UiDevice instance for UI operations. */
  private static UiDevice getUiDevice() throws BluetoothAdapterSnippetException {
    try {
      return UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
    } catch (IllegalStateException e) {
      throw new BluetoothAdapterSnippetException(
          "Failed to get UiDevice. Please ensure that "
              + "no other UiAutomation service is running.",
          e);
    }
  }

  @Rpc(description = "Set Bluetooth HCI snoop logging mode.")
  public void btSetBluetoothHciSnoopLoggingMode(Integer mode) throws Throwable {
    java.lang.reflect.Method method =
        mBluetoothAdapter
            .getClass()
            .getDeclaredMethod("setBluetoothHciSnoopLoggingMode", int.class);
    method.setAccessible(true);
    method.invoke(mBluetoothAdapter, mode);
  }

  @Rpc(description = "Get Bluetooth HCI snoop logging mode constant value.")
  public Integer btGetSnoopModeConstant(String constantName) throws Throwable {
    java.lang.reflect.Field field = BluetoothAdapter.class.getField(constantName);
    return field.getInt(null);
  }

  @Rpc(description = "Send an intent.")
  public void btSendIntent(String intentAction) throws Throwable {
    Intent enableIntent = new Intent(intentAction);
    enableIntent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    mContext.startActivity(enableIntent);
    Log.d("Started activity with intent action: " + intentAction);
  }

  @Rpc(description = "Handle Bluetooth toggle UI.")
  public boolean btHandleBtToggleUi() throws Throwable {
    // Clicks the "ALLOW" button.
    UiDevice uiDevice = getUiDevice();
    BySelector allowButtonSelector = By.text(TEXT_PATTERN_ALLOW).clickable(true);
    Log.d("Waiting for allow button");
    UiObject2 allowButton =
        uiDevice.wait(Until.findObject(allowButtonSelector), TIMEOUT_UI_UPDATE_MS);
    Log.d("Allow button found: " + (allowButton != null));
    if (allowButton != null) {
      allowButton.click();
      Log.d("Clicked allow button");
      return true;
    } else {
      Log.d("Allow button not found!");
      return false;
    }
  }

  @Rpc(description = "Enable bluetooth with a 30s timeout.")
  public void btEnable() throws BluetoothAdapterSnippetException, InterruptedException {
    if (mBluetoothAdapter.getState() == BluetoothAdapter.STATE_ON) {
      return;
    }
    waitForStableBtState();

    if (!mBluetoothAdapter.enable()) {
      if (Build.VERSION.SDK_INT < 33) {
        throw new BluetoothAdapterSnippetException("Failed to start enabling bluetooth.");
      }
      // For SDK version 33 and above, fallback to using an intent to enable Bluetooth.
      Log.d("SDK version >= 33, fall back to using intent to enable Bluetooth");
      UiDevice uiDevice = getUiDevice();
      Intent enableIntent = new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE);
      enableIntent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
      // Triggers the system UI popup to ask for explicit permission.
      mContext.startActivity(enableIntent);
      Log.d("Started RequestPermissionActivity");
      // Clicks the "ALLOW" button.
      BySelector allowButtonSelector = By.text(TEXT_PATTERN_ALLOW).clickable(true);
      Log.d("Waiting for allow button");
      UiObject2 allowButton =
          uiDevice.wait(Until.findObject(allowButtonSelector), TIMEOUT_UI_UPDATE_MS);
      Log.d("Allow button found: " + (allowButton != null));
      if (allowButton != null) {
        allowButton.click();
        Log.d("Clicked allow button");
      } else {
        Log.e("Allow button not found!");
      }
    }
    if (!Utils.waitUntil(
        () -> mBluetoothAdapter.getState() == BluetoothAdapter.STATE_ON,
        TIMEOUT_TOGGLE_STATE_SEC)) {
      throw new BluetoothAdapterSnippetException(
          String.format("Bluetooth did not turn on within %ss.", TIMEOUT_TOGGLE_STATE_SEC));
    }
  }

  @Rpc(description = "Disable bluetooth with a 30s timeout.")
  public void btDisable() throws BluetoothAdapterSnippetException, InterruptedException {
    waitForStableBtState();
    if (mBluetoothAdapter.getState() == BluetoothAdapter.STATE_OFF) {
      Log.d("Bluetooth is already off, directly returning.");
      return;
    }
    if (!mBluetoothAdapter.disable()) {
      throw new BluetoothAdapterSnippetException("Failed to start disabling bluetooth.");
    }
    if (!Utils.waitUntil(
        () -> mBluetoothAdapter.getState() == BluetoothAdapter.STATE_OFF,
        TIMEOUT_TOGGLE_STATE_SEC)) {
      throw new BluetoothAdapterSnippetException(
          String.format("Bluetooth did not turn off within %ss.", TIMEOUT_TOGGLE_STATE_SEC));
    }
  }

  @Rpc(description = "Return true if Bluetooth is enabled, false otherwise.")
  public boolean btIsEnabled() {
    return mBluetoothAdapter.isEnabled();
  }

  @Rpc(
      description =
          "Get bluetooth discovery results, which is a list of serialized BluetoothDevice objects.")
  public ArrayList<Bundle> btGetCachedScanResults() {
    return mJsonSerializer.serializeBluetoothDeviceList(mDiscoveryResults.values());
  }

  @Rpc(description = "Set the friendly Bluetooth name of the local Bluetooth adapter.")
  public void btSetName(String name) throws BluetoothAdapterSnippetException {
    if (!btIsEnabled()) {
      throw new BluetoothAdapterSnippetException(
          "Bluetooth is not enabled, cannot set Bluetooth name.");
    }
    if (!mBluetoothAdapter.setName(name)) {
      throw new BluetoothAdapterSnippetException("Failed to set local Bluetooth name to " + name);
    }
  }

  @Rpc(description = "Get the friendly Bluetooth name of the local Bluetooth adapter.")
  public String btGetName() {
    return mBluetoothAdapter.getName();
  }

  @Rpc(description = "Get bond state of a specific device.")
  public int btGetBondState(String deviceAddress) {
    BluetoothDevice device = mBluetoothAdapter.getRemoteDevice(deviceAddress);
    return device.getBondState();
  }

  @SuppressLint("UnprotectedReceiver")
  @AsyncRpc(description = "Start monitoring pairing requests.")
  public void btStartMonitoringPairingRequests(String callbackId) {
    BroadcastReceiver receiver =
        new BroadcastReceiver() {
          @Override
          public void onReceive(Context context, Intent intent) {
            if (BluetoothDevice.ACTION_PAIRING_REQUEST.equals(intent.getAction())) {
              BluetoothDevice device = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
              SnippetEvent event = new SnippetEvent(callbackId, "PairingRequestReceived");
              event.getData().putString("deviceAddress", device.getAddress());
              EVENT_CACHE.postEvent(event);
            }
          }
        };
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(
          receiver,
          new IntentFilter(BluetoothDevice.ACTION_PAIRING_REQUEST),
          Context.RECEIVER_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, new IntentFilter(BluetoothDevice.ACTION_PAIRING_REQUEST));
    }
    mReceivers.put("PairingMonitor_" + callbackId, receiver);
  }

  @Rpc(description = "Stop monitoring pairing requests.")
  public void btStopMonitoringPairingRequests(String callbackId) throws IllegalArgumentException {
    BroadcastReceiver receiver = mReceivers.remove("PairingMonitor_" + callbackId);
    if (receiver != null) {
        mContext.unregisterReceiver(receiver);
        Log.d("Receiver unregistered.");
    }
  }

  @SuppressLint("UnprotectedReceiver")
  @Rpc(description = "Automatically confirm the incoming BT pairing request.")
  public void btStartAutoAcceptIncomingPairRequest() throws Throwable {
    BroadcastReceiver receiver = new PairingBroadcastReceiver(mContext);
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(
          receiver, PairingBroadcastReceiver.filter, Context.RECEIVER_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, PairingBroadcastReceiver.filter);
    }
    mReceivers.put("AutoAcceptIncomingPairReceiver", receiver);
  }

  @Rpc(description = "Stop the incoming BT pairing request.")
  public void btStopAutoAcceptIncomingPairRequest() throws Throwable {
    BroadcastReceiver receiver = mReceivers.remove("AutoAcceptIncomingPairReceiver");
    if (receiver != null) {
      try {
        mContext.unregisterReceiver(receiver);
      } catch (IllegalArgumentException e) {
        Log.d("Receiver was already unregistered: " + e.getMessage());
      }
    }
  }

  @SuppressLint("UnprotectedReceiver")
  @Rpc(description = "Automatically reject the incoming BT pairing request.")
  public void btStartAutoRejectIncomingPairRequest() throws Throwable {
    BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (Objects.equals(intent.getAction(), BluetoothDevice.ACTION_PAIRING_REQUEST)) {
                BluetoothDevice device = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
                Log.d("Rejecting pairing with device: " + device.getAddress());
                try {
                    device.setPairingConfirmation(false);
                } catch (SecurityException e) {
                    Log.e("Failed to reject pairing: " + e.getMessage());
                }
                mContext.unregisterReceiver(this);
                mReceivers.remove("AutoRejectIncomingPairReceiver");
            }
        }
    };
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(
          receiver,
          new IntentFilter(BluetoothDevice.ACTION_PAIRING_REQUEST),
          Context.RECEIVER_EXPORTED);
    } else {
      mContext.registerReceiver(
          receiver, new IntentFilter(BluetoothDevice.ACTION_PAIRING_REQUEST));
    }
    mReceivers.put("AutoRejectIncomingPairReceiver", receiver);
  }

  @Rpc(description = "Stop auto-rejecting pairing requests.")
  public void btStopAutoRejectIncomingPairRequest() throws Throwable {
    BroadcastReceiver receiver = mReceivers.remove("AutoRejectIncomingPairReceiver");
    if (receiver != null) {
      try {
        mContext.unregisterReceiver(receiver);
      } catch (IllegalArgumentException e) {
        Log.d("Receiver was already unregistered: " + e.getMessage());
      }
    }
  }

  @SuppressLint("UnprotectedReceiver")
  @AsyncRpc(description = "Start monitoring Bluetooth state changes.")
  public void btStartMonitoringStateChanges(String callbackId) {
    BroadcastReceiver receiver =
        new BroadcastReceiver() {
          @Override
          public void onReceive(Context context, Intent intent) {
            if (Objects.equals(intent.getAction(), BluetoothAdapter.ACTION_STATE_CHANGED)) {
              int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1);
              int prevState = intent.getIntExtra(BluetoothAdapter.EXTRA_PREVIOUS_STATE, -1);
              SnippetEvent event = new SnippetEvent(callbackId, "BluetoothStateChanged");
              event.getData().putInt("state", state);
              event.getData().putInt("prevState", prevState);
              EVENT_CACHE.postEvent(event);
            }
          }
        };
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(
          receiver,
          new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
          Context.RECEIVER_NOT_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED));
    }
    mReceivers.put("StateReceiver_" + callbackId, receiver);
  }

  @Rpc(description = "Stop monitoring Bluetooth state changes.")
  public void btStopMonitoringStateChanges(String callbackId) {
    BroadcastReceiver receiver = mReceivers.remove("StateReceiver_" + callbackId);
    if (receiver != null) {
      try {
        mContext.unregisterReceiver(receiver);
      } catch (IllegalArgumentException e) {
        Log.d("Receiver was already unregistered: " + e.getMessage());
      }
    }
  }

  @SuppressLint("HardwareIds")
  @Rpc(description = "Returns the hardware address of the local Bluetooth adapter.")
  public String btGetAddress() {
    return mBluetoothAdapter.getAddress();
  }

  @SuppressLint("UnprotectedReceiver")
  @Rpc(
      description =
          "Start discovery, wait for discovery to complete, and return results, which is a list of "
              + "serialized BluetoothDevice objects.")
  public List<Bundle> btDiscoverAndGetResults()
      throws InterruptedException, BluetoothAdapterSnippetException {
    IntentFilter filter = new IntentFilter(BluetoothDevice.ACTION_FOUND);
    filter.addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED);
    if (mBluetoothAdapter.isDiscovering()) {
      mBluetoothAdapter.cancelDiscovery();
    }
    mDiscoveryResults.clear();
    mIsDiscoveryFinished = false;
    BroadcastReceiver receiver = new BluetoothScanReceiver();
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, filter);
    }
    try {
      if (!mBluetoothAdapter.startDiscovery()) {
        throw new BluetoothAdapterSnippetException("Failed to initiate Bluetooth Discovery.");
      }
      if (!Utils.waitUntil(() -> mIsDiscoveryFinished, 120)) {
        throw new BluetoothAdapterSnippetException(
            "Failed to get discovery results after 2 mins, timeout!");
      }
    } finally {
      mContext.unregisterReceiver(receiver);
    }
    return btGetCachedScanResults();
  }

  @Rpc(description = "Become discoverable in Bluetooth.")
  public void btBecomeDiscoverable(Integer duration) throws Throwable {
    if (!btIsEnabled()) {
      throw new BluetoothAdapterSnippetException(
          "Bluetooth is not enabled, cannot become discoverable.");
    }
    if (Build.VERSION.SDK_INT >= 31) {
      // BluetoothAdapter#setScanMode is removed from public SDK for 31 and above, so uses an
      // intent instead.
      UiDevice uiDevice = getUiDevice();
      Intent discoverableIntent = new Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE);
      discoverableIntent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
      discoverableIntent.putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, duration);
      // Triggers the system UI popup to ask for explicit permission.
      mContext.startActivity(discoverableIntent);

      if (mPackageManager.hasSystemFeature(PackageManager.FEATURE_WATCH)) {
        // Clicks the "OK" button.
        BySelector okButtonSelector = By.desc(TEXT_PATTERN_OK).clickable(true);
        uiDevice.wait(Until.findObject(okButtonSelector), TIMEOUT_UI_UPDATE_MS);
        UiObject2 okButton = uiDevice.findObject(okButtonSelector);
        if (okButton == null) {
          throw new BluetoothAdapterSnippetException("Failed to find the OK button.");
        }
        okButton.click();
      } else {
        // Clicks the "ALLOW" button.
        BySelector allowButtonSelector = By.text(TEXT_PATTERN_ALLOW).clickable(true);
        uiDevice.wait(Until.findObject(allowButtonSelector), TIMEOUT_UI_UPDATE_MS);
        UiObject2 allowButton = uiDevice.findObject(allowButtonSelector);
        if (allowButton == null) {
          throw new BluetoothAdapterSnippetException("Failed to find the allow button.");
        }
        allowButton.click();
      }
    } else if (Build.VERSION.SDK_INT == 30) {
      if (!(boolean)
          Utils.invokeByReflection(
              mBluetoothAdapter,
              "setScanMode",
              BluetoothAdapter.SCAN_MODE_CONNECTABLE_DISCOVERABLE)) {
        throw new BluetoothAdapterSnippetException("Failed to become discoverable.");
      }
    } else {
      throw new UnsupportedOperationException(
          "Not support set device to be discoverable on SDK version:" + Build.VERSION.SDK_INT);
    }
  }

  private static final Pattern TEXT_PATTERN_ALLOW =
      Pattern.compile("allow", Pattern.CASE_INSENSITIVE);
  private static final Pattern TEXT_PATTERN_OK = Pattern.compile("ok", Pattern.CASE_INSENSITIVE);

  @SuppressLint("UnprotectedReceiver")
  @Rpc(description = "Cancel ongoing bluetooth discovery.")
  public void btCancelDiscovery() throws BluetoothAdapterSnippetException {
    if (!mBluetoothAdapter.isDiscovering()) {
      Log.d("No ongoing bluetooth discovery.");
      return;
    }
    IntentFilter filter = new IntentFilter(BluetoothAdapter.ACTION_DISCOVERY_FINISHED);
    mIsDiscoveryFinished = false;
    BroadcastReceiver receiver = new BluetoothScanReceiver();
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, filter);
    }
    try {
      if (!mBluetoothAdapter.cancelDiscovery()) {
        throw new BluetoothAdapterSnippetException(
            "Failed to initiate to cancel bluetooth discovery.");
      }
      if (!Utils.waitUntil(() -> mIsDiscoveryFinished, 120)) {
        throw new BluetoothAdapterSnippetException(
            "Failed to get discovery results after 2 mins, timeout!");
      }
    } finally {
      mContext.unregisterReceiver(receiver);
    }
  }

  @Rpc(description = "Stop being discoverable in Bluetooth.")
  public void btStopBeingDiscoverable() throws Throwable {
    if (!(boolean)
        Utils.invokeByReflection(
            mBluetoothAdapter,
            "setScanMode",
            BluetoothAdapter.SCAN_MODE_NONE,
            0 /* duration is not used for this */)) {
      throw new BluetoothAdapterSnippetException("Failed to stop being discoverable.");
    }
  }

  @Rpc(description = "Get the list of paired bluetooth devices.")
  public List<Bundle> btGetPairedDevices()
      throws BluetoothAdapterSnippetException, InterruptedException, JSONException {
    ArrayList<Bundle> pairedDevices = new ArrayList<>();
    for (BluetoothDevice device : mBluetoothAdapter.getBondedDevices()) {
      pairedDevices.add(JsonSerializer.serializeBluetoothDevice(device));
    }
    return pairedDevices;
  }

  @SuppressLint("UnprotectedReceiver")
  @Rpc(description = "Pair with a bluetooth device.")
  public void btPairDevice(String deviceAddress) throws Throwable {
    BluetoothDevice device = mDiscoveryResults.get(deviceAddress);
    final BluetoothDevice finalDevice =
        device != null ? device : mBluetoothAdapter.getRemoteDevice(deviceAddress);
    BroadcastReceiver receiver = new PairingBroadcastReceiver(mContext);
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(
          receiver, PairingBroadcastReceiver.filter, Context.RECEIVER_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, PairingBroadcastReceiver.filter);
    }
    try {
      if (!(boolean) Utils.invokeByReflection(finalDevice, "createBond")) {
        throw new BluetoothAdapterSnippetException(
            "Failed to initiate the pairing process to device: " + deviceAddress);
      }
      if (!Utils.waitUntil(() -> finalDevice.getBondState() == BluetoothDevice.BOND_BONDED, 120)) {
        throw new BluetoothAdapterSnippetException(
            "Failed to pair with device " + deviceAddress + " after 2min.");
      }
    } finally {
      try {
        mContext.unregisterReceiver(receiver);
      } catch (IllegalArgumentException e) {
        Log.d("Receiver was already unregistered: " + e.getMessage());
      }
    }
  }

  @SuppressLint("UnprotectedReceiver")
  @AsyncRpc(description = "Start listening for UUIDs of a device.")
  public void btStartListeningForUuids(String callbackId, String deviceAddress) throws Throwable {
    BroadcastReceiver receiver =
        new BroadcastReceiver() {
          @Override
          public void onReceive(Context context, Intent intent) {
            Log.d("onReceive action: " + intent.getAction());
            if (Objects.equals(intent.getAction(), BluetoothDevice.ACTION_UUID)) {
              BluetoothDevice dev = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
              if (dev != null && dev.getAddress().equalsIgnoreCase(deviceAddress)) {
                Log.d("Received ACTION_UUID for " + deviceAddress);
                SnippetEvent event = new SnippetEvent(callbackId, "onUuidsDiscovered");
                EVENT_CACHE.postEvent(event);
                try {
                  mContext.unregisterReceiver(this);
                  mReceivers.remove("UuidsReceiver_" + callbackId);
                } catch (IllegalArgumentException e) {
                  // already unregistered
                }
              }
            }
          }
        };
    IntentFilter filter = new IntentFilter(BluetoothDevice.ACTION_UUID);
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      mContext.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED);
    } else {
      mContext.registerReceiver(receiver, filter);
    }
    mReceivers.put("UuidsReceiver_" + callbackId, receiver);
  }

  @Rpc(description = "Stop listening for UUIDs of a device.")
  public void btStopListeningForUuids(String callbackId) {
    BroadcastReceiver receiver = mReceivers.remove("UuidsReceiver_" + callbackId);
    if (receiver != null) {
      try {
        mContext.unregisterReceiver(receiver);
      } catch (IllegalArgumentException e) {
        // already unregistered
      }
    }
  }

  @SuppressLint("UnprotectedReceiver")
  @AsyncRpc(description = "Fetch UUIDs with SDP and wait for completion.")
  public void btFetchUuidsWithSdp(String callbackId, String deviceAddress) throws Throwable {
    btStartListeningForUuids(callbackId, deviceAddress);
    BluetoothDevice device = mBluetoothAdapter.getRemoteDevice(deviceAddress);
    Log.d("Calling fetchUuidsWithSdp for " + deviceAddress);
    if (!device.fetchUuidsWithSdp()) {
      Log.w("fetchUuidsWithSdp returned false");
      if (device.getUuids() != null && device.getUuids().length > 0) {
        Log.i("UUIDs already present, returning success");
        SnippetEvent event = new SnippetEvent(callbackId, "onUuidsDiscovered");
        EVENT_CACHE.postEvent(event);
        btStopListeningForUuids(callbackId);
      } else {
        btStopListeningForUuids(callbackId);
        throw new BluetoothAdapterSnippetException(
            "Failed to start fetchUuidsWithSdp and no cached UUIDs");
      }
    }
  }

  @Rpc(description = "Check if a device is connected at ACL level.")
  public boolean btIsDeviceConnected(String deviceAddress) throws Throwable {
    BluetoothDevice device = mBluetoothAdapter.getRemoteDevice(deviceAddress);
    return (boolean) Utils.invokeByReflection(device, "isConnected");
  }

  @Rpc(description = "Un-pair a bluetooth device.")
  public void btUnpairDevice(String deviceAddress) throws Throwable {
    for (BluetoothDevice device : mBluetoothAdapter.getBondedDevices()) {
      if (device.getAddress().equalsIgnoreCase(deviceAddress)) {
        if (!(boolean) Utils.invokeByReflection(device, "removeBond")) {
          throw new BluetoothAdapterSnippetException(
              "Failed to initiate the un-pairing process for device: " + deviceAddress);
        }
        if (!Utils.waitUntil(() -> device.getBondState() == BluetoothDevice.BOND_NONE, 30)) {
          throw new BluetoothAdapterSnippetException(
              "Failed to un-pair device " + deviceAddress + " after 30s.");
        }
        return;
      }
    }
    throw new NoSuchElementException("No device with address " + deviceAddress + " is paired.");
  }

  @RequiresApi(Build.VERSION_CODES.TIRAMISU)
  @RpcMinSdk(Build.VERSION_CODES.TIRAMISU)
  @Rpc(description = "Returns true if LE audio is supported, false otherwise.")
  public boolean btIsLeAudioSupported() {
    return mBluetoothAdapter.isLeAudioSupported() == BluetoothStatusCodes.FEATURE_SUPPORTED;
  }

  @Override
  public void shutdown() {
    for (Map.Entry<String, BroadcastReceiver> entry : mReceivers.entrySet()) {
      mContext.unregisterReceiver(entry.getValue());
    }
    mReceivers.clear();
  }

  private class BluetoothScanReceiver extends BroadcastReceiver {

    /**
     * The receiver gets an ACTION_FOUND intent whenever a new device is found.
     * ACTION_DISCOVERY_FINISHED intent is received when the discovery process ends.
     */
    @Override
    public void onReceive(Context context, Intent intent) {
      String action = intent.getAction();
      if (BluetoothAdapter.ACTION_DISCOVERY_FINISHED.equals(action)) {
        mIsDiscoveryFinished = true;
      } else if (BluetoothDevice.ACTION_FOUND.equals(action)) {
        BluetoothDevice device =
            (BluetoothDevice) intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
        mDiscoveryResults.put(device.getAddress(), device);
      }
    }
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Returns true if LE Periodic Advertising is supported.")
  public boolean btIsLePeriodicAdvertisingSupported() {
    return mBluetoothAdapter.isLePeriodicAdvertisingSupported();
  }

  @Rpc(description = "Returns true if BLE is supported on the device.")
  public boolean btIsLeSupported() {
    return mPackageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE);
  }

  @RpcMinSdk(Build.VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Returns true if offloaded filtering is supported.")
  public boolean btIsOffloadedFilteringSupported() {
    return mBluetoothAdapter.isOffloadedFilteringSupported();
  }

  @RpcMinSdk(Build.VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Returns true if multi-advertisement is supported.")
  public boolean btIsMultipleAdvertisementSupported() {
    return mBluetoothAdapter.isMultipleAdvertisementSupported();
  }

  /**
   * Waits until the bluetooth adapter state has stabilized. We consider BT state stabilized if it
   * hasn't changed within 5 sec.
   */
  private void waitForStableBtState() throws BluetoothAdapterSnippetException {
    long timeoutMs = System.currentTimeMillis() + TIMEOUT_TOGGLE_STATE_SEC * 1000;
    long continuousStateIntervalMs =
        System.currentTimeMillis() + BT_MATCHING_STATE_INTERVAL_SEC * 1000;
    int prevState = mBluetoothAdapter.getState();
    while (System.currentTimeMillis() < timeoutMs) {
      // Delay.
      Utils.waitUntil(() -> false, /* timeout= */ 1);

      int currentState = mBluetoothAdapter.getState();
      if (currentState != prevState) {
        continuousStateIntervalMs =
            System.currentTimeMillis() + BT_MATCHING_STATE_INTERVAL_SEC * 1000;
      }
      if (continuousStateIntervalMs <= System.currentTimeMillis()) {
        return;
      }
      prevState = currentState;
    }
    throw new BluetoothAdapterSnippetException(
        String.format(
            "Failed to reach a stable Bluetooth state within %d s", TIMEOUT_TOGGLE_STATE_SEC));
  }
}
