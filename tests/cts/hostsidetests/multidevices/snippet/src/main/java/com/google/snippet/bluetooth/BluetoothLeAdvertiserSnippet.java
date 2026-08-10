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

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.AdvertisingSet;
import android.bluetooth.le.AdvertisingSetCallback;
import android.bluetooth.le.AdvertisingSetParameters;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.PeriodicAdvertisingParameters;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelUuid;
import androidx.annotation.RequiresApi;
import com.google.android.mobly.snippet.Snippet;
import com.google.android.mobly.snippet.bundled.utils.RpcEnum;
import com.google.android.mobly.snippet.event.EventCache;
import com.google.android.mobly.snippet.event.SnippetEvent;
import com.google.android.mobly.snippet.rpc.AsyncRpc;
import com.google.android.mobly.snippet.rpc.Rpc;
import com.google.android.mobly.snippet.rpc.RpcMinSdk;
import com.google.android.mobly.snippet.rpc.RpcOptional;
import com.google.android.mobly.snippet.util.Log;
import java.util.HashMap;
import org.json.JSONException;
import org.json.JSONObject;

/** Snippet class exposing Android APIs in BluetoothLeAdvertiser. */
public class BluetoothLeAdvertiserSnippet implements Snippet {
  /** Exception thrown by BluetoothLeAdvertiserSnippet. */
  public static class BluetoothLeAdvertiserSnippetException extends Exception {
    private static final long serialVersionUID = 1;

    public BluetoothLeAdvertiserSnippetException(String msg) {
      super(msg);
    }
  }

  private final BluetoothLeAdvertiser advertiser;
  private static final EventCache eventCache = EventCache.getInstance();

  private final HashMap<String, AdvertiseCallback> advertiseCallbacks = new HashMap<>();
  private final HashMap<String, AdvertisingSet> advertisingSets = new HashMap<>();
  private final HashMap<String, AdvertisingSetCallback> advertisingSetCallbacks = new HashMap<>();

  public BluetoothLeAdvertiserSnippet() {
    advertiser = BluetoothAdapter.getDefaultAdapter().getBluetoothLeAdvertiser();
  }

  /**
   * Start Bluetooth LE advertising.
   *
   * <p>This can be called multiple times, and each call is associated with a {@link
   * AdvertiseCallback} object, which is used to stop the advertising.
   *
   * @param callbackId The ID of the callback.
   * @param advertiseSettings A JSONObject representing a {@link AdvertiseSettings object}. E.g.
   *     <pre>
   *          {
   *            "AdvertiseMode": "ADVERTISE_MODE_BALANCED",
   *            "Timeout": (int, milliseconds),
   *            "Connectable": (bool),
   *            "TxPowerLevel": "ADVERTISE_TX_POWER_LOW"
   *          }
   *     </pre>
   *
   * @param advertiseData A JSONObject representing a {@link AdvertiseData} object will be broadcast
   *     if the operation succeeds. E.g.
   *     <pre>
   *          {
   *            "IncludeDeviceName": (bool),
   *            # JSON list, each element representing a set of service data, which is composed of
   *            # a UUID, and an optional string.
   *            "ServiceData": [
   *                      {
   *                        "UUID": (A string representation of {@link ParcelUuid}),
   *                        "Data": (Optional, The string representation of what you want to
   *                                 advertise, base64 encoded)
   *                        # If you want to add a UUID without data, simply omit the "Data"
   *                        # field.
   *                      }
   *                ]
   *          }
   *     </pre>
   *
   * @param scanResponse A JSONObject representing a {@link AdvertiseData} object which will
   *     response the data to the scanning device. E.g.
   *     <pre>
   *          {
   *            "IncludeDeviceName": (bool),
   *            # JSON list, each element representing a set of service data, which is composed of
   *            # a UUID, and an optional string.
   *            "ServiceData": [
   *                      {
   *                        "UUID": (A string representation of {@link ParcelUuid}),
   *                        "Data": (Optional, The string representation of what you want to
   *                                 advertise, base64 encoded)
   *                        # If you want to add a UUID without data, simply omit the "Data"
   *                        # field.
   *                      }
   *                ]
   *          }
   *     </pre>
   *
   * @throws BluetoothLeAdvertiserSnippetException if advertising fails to start
   * @throws JSONException if JSON parsing fails
   */
  @RpcMinSdk(Build.VERSION_CODES.LOLLIPOP_MR1)
  @AsyncRpc(description = "Start BLE advertising.")
  public void bleStartAdvertising(
      String callbackId,
      JSONObject advertiseSettings,
      JSONObject advertiseData,
      @RpcOptional JSONObject scanResponse)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    if (!BluetoothAdapter.getDefaultAdapter().isEnabled()) {
      throw new BluetoothLeAdvertiserSnippetException(
          "Bluetooth is disabled, cannot start BLE advertising.");
    }
    AdvertiseSettings settings = JsonDeserializer.jsonToBleAdvertiseSettings(advertiseSettings);
    AdvertiseData data = JsonDeserializer.jsonToBleAdvertiseData(advertiseData);
    AdvertiseCallback advertiseCallback = new DefaultAdvertiseCallback(callbackId);
    if (scanResponse == null) {
      advertiser.startAdvertising(settings, data, advertiseCallback);
    } else {
      AdvertiseData response = JsonDeserializer.jsonToBleAdvertiseData(scanResponse);
      advertiser.startAdvertising(settings, data, response, advertiseCallback);
    }
    advertiseCallbacks.put(callbackId, advertiseCallback);
  }

  /**
   * Stop a BLE advertising.
   *
   * @param callbackId The callbackId corresponding to the {@link
   *     BluetoothLeAdvertiserSnippet#bleStartAdvertising} call that started the advertising.
   * @throws BluetoothLeAdvertiserSnippetException if the advertising session is not found
   */
  @RpcMinSdk(Build.VERSION_CODES.LOLLIPOP_MR1)
  @Rpc(description = "Stop BLE advertising.")
  public void bleStopAdvertising(String callbackId) throws BluetoothLeAdvertiserSnippetException {
    AdvertiseCallback callback = advertiseCallbacks.remove(callbackId);
    if (callback == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising session found for ID " + callbackId);
    }
    advertiser.stopAdvertising(callback);
  }

  private static class DefaultAdvertiseCallback extends AdvertiseCallback {
    private final String callbackId;
    private static final RpcEnum ADVERTISE_FAILURE_ERROR_CODE =
        new RpcEnum.Builder()
            .add("ADVERTISE_FAILED_ALREADY_STARTED", ADVERTISE_FAILED_ALREADY_STARTED)
            .add("ADVERTISE_FAILED_DATA_TOO_LARGE", ADVERTISE_FAILED_DATA_TOO_LARGE)
            .add("ADVERTISE_FAILED_FEATURE_UNSUPPORTED", ADVERTISE_FAILED_FEATURE_UNSUPPORTED)
            .add("ADVERTISE_FAILED_INTERNAL_ERROR", ADVERTISE_FAILED_INTERNAL_ERROR)
            .add("ADVERTISE_FAILED_TOO_MANY_ADVERTISERS", ADVERTISE_FAILED_TOO_MANY_ADVERTISERS)
            .build();

    DefaultAdvertiseCallback(String callbackId) {
      this.callbackId = callbackId;
    }

    @Override
    public void onStartSuccess(AdvertiseSettings settingsInEffect) {
      Log.e("Bluetooth LE advertising started with settings: " + settingsInEffect);
      SnippetEvent event = new SnippetEvent(callbackId, "onStartSuccess");
      Bundle advertiseSettings = JsonSerializer.serializeBleAdvertisingSettings(settingsInEffect);
      event.getData().putBundle("SettingsInEffect", advertiseSettings);
      eventCache.postEvent(event);
    }

    @Override
    public void onStartFailure(int errorCode) {
      Log.e("Bluetooth LE advertising failed to start with error code: " + errorCode);
      SnippetEvent event = new SnippetEvent(callbackId, "onStartFailure");
      final String errorCodeString = ADVERTISE_FAILURE_ERROR_CODE.getString(errorCode);
      event.getData().putString("ErrorCode", errorCodeString);
      eventCache.postEvent(event);
    }
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @AsyncRpc(description = "Start BLE advertising set.")
  public void bleStartAdvertisingSet(
      String callbackId,
      JSONObject parameters,
      @RpcOptional JSONObject advertiseData,
      @RpcOptional JSONObject scanResponse,
      @RpcOptional JSONObject periodicParameters,
      @RpcOptional JSONObject periodicData)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    if (!BluetoothAdapter.getDefaultAdapter().isEnabled()) {
      throw new BluetoothLeAdvertiserSnippetException(
          "Bluetooth is disabled, cannot start BLE advertising set.");
    }
    if (advertiser == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "BLE advertising is not supported on this device.");
    }
    AdvertisingSetParameters params = JsonDeserializer.jsonToAdvertisingSetParameters(parameters);
    AdvertiseData data =
        advertiseData != null ? JsonDeserializer.jsonToBleAdvertiseData(advertiseData) : null;
    AdvertiseData response =
        scanResponse != null ? JsonDeserializer.jsonToBleAdvertiseData(scanResponse) : null;
    PeriodicAdvertisingParameters periodicParams =
        periodicParameters != null
            ? JsonDeserializer.jsonToPeriodicAdvertisingParameters(periodicParameters)
            : null;
    AdvertiseData periodicDataObj =
        periodicData != null ? JsonDeserializer.jsonToBleAdvertiseData(periodicData) : null;

    AdvertisingSetCallback callback = new MoblyAdvertisingSetCallback(callbackId);
    advertiser.startAdvertisingSet(
        params, data, response, periodicParams, periodicDataObj, callback);
    advertisingSetCallbacks.put(callbackId, callback);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @SuppressWarnings("GoodTime") // Mobly RPC requires primitive types
  @Rpc(description = "Enable or disable BLE advertising set.")
  public void bleAdvertisingSetEnable(
      String callbackId, boolean enable, int durationMillis, int maxExtendedAdvertisingEvents)
      throws BluetoothLeAdvertiserSnippetException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    // duration in AdvertisingSet.enableAdvertising is in 10 ms units.
    int durationInTenMs = durationMillis / 10;
    advertisingSet.enableAdvertising(enable, durationInTenMs, maxExtendedAdvertisingEvents);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Set advertising data for BLE advertising set.")
  public void bleAdvertisingSetSetAdvertisingData(String callbackId, JSONObject advertiseData)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    AdvertiseData data = JsonDeserializer.jsonToBleAdvertiseData(advertiseData);
    advertisingSet.setAdvertisingData(data);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Set scan response data for BLE advertising set.")
  public void bleAdvertisingSetSetScanResponseData(String callbackId, JSONObject scanResponse)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    AdvertiseData response = JsonDeserializer.jsonToBleAdvertiseData(scanResponse);
    advertisingSet.setScanResponseData(response);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Set advertising parameters for BLE advertising set.")
  public void bleAdvertisingSetSetAdvertisingParameters(String callbackId, JSONObject parameters)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    AdvertisingSetParameters params = JsonDeserializer.jsonToAdvertisingSetParameters(parameters);
    advertisingSet.setAdvertisingParameters(params);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Set periodic advertising parameters for BLE advertising set.")
  public void bleAdvertisingSetSetPeriodicAdvertisingParameters(
      String callbackId, JSONObject periodicParameters)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    PeriodicAdvertisingParameters periodicParams =
        JsonDeserializer.jsonToPeriodicAdvertisingParameters(periodicParameters);
    advertisingSet.setPeriodicAdvertisingParameters(periodicParams);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Enable or disable periodic advertising for BLE advertising set.")
  public void bleAdvertisingSetSetPeriodicAdvertisingEnabled(String callbackId, boolean enable)
      throws BluetoothLeAdvertiserSnippetException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    advertisingSet.setPeriodicAdvertisingEnabled(enable);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Set periodic advertising data for BLE advertising set.")
  public void bleAdvertisingSetSetPeriodicAdvertisingData(
      String callbackId, JSONObject periodicData)
      throws BluetoothLeAdvertiserSnippetException, JSONException {
    AdvertisingSet advertisingSet = advertisingSets.get(callbackId);
    if (advertisingSet == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set found for ID " + callbackId);
    }
    AdvertiseData data = JsonDeserializer.jsonToBleAdvertiseData(periodicData);
    advertisingSet.setPeriodicAdvertisingData(data);
  }

  @RequiresApi(Build.VERSION_CODES.O)
  @RpcMinSdk(Build.VERSION_CODES.O)
  @Rpc(description = "Stop BLE advertising set.")
  public void bleStopAdvertisingSet(String callbackId)
      throws BluetoothLeAdvertiserSnippetException {
    AdvertisingSetCallback callback = advertisingSetCallbacks.remove(callbackId);
    if (callback == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "No advertising set callback found for ID " + callbackId);
    }
    if (advertiser == null) {
      throw new BluetoothLeAdvertiserSnippetException(
          "BLE advertising is not supported on this device.");
    }
    advertiser.stopAdvertisingSet(callback);
  }

  @Override
  public void shutdown() {
    if (advertiser != null) {
      for (AdvertiseCallback callback : advertiseCallbacks.values()) {
        advertiser.stopAdvertising(callback);
      }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        for (AdvertisingSetCallback callback : advertisingSetCallbacks.values()) {
          advertiser.stopAdvertisingSet(callback);
        }
      }
    }
    advertiseCallbacks.clear();
    advertisingSetCallbacks.clear();
    advertisingSets.clear();
  }

  @RequiresApi(Build.VERSION_CODES.O)
  private class MoblyAdvertisingSetCallback extends AdvertisingSetCallback {
    private final String callbackId;

    MoblyAdvertisingSetCallback(String callbackId) {
      this.callbackId = callbackId;
    }

    @Override
    public void onAdvertisingSetStarted(AdvertisingSet advertisingSet, int txPower, int status) {
      Log.d("onAdvertisingSetStarted: status=" + status);
      if (status == ADVERTISE_SUCCESS) {
        advertisingSets.put(callbackId, advertisingSet);
      }
      SnippetEvent event = new SnippetEvent(callbackId, "onAdvertisingSetStarted");
      event.getData().putInt("status", status);
      event.getData().putInt("txPower", txPower);
      eventCache.postEvent(event);
    }

    @Override
    public void onAdvertisingEnabled(AdvertisingSet advertisingSet, boolean enable, int status) {
      Log.d("onAdvertisingEnabled: enable=" + enable + ", status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onAdvertisingEnabled");
      event.getData().putBoolean("enable", enable);
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onAdvertisingParametersUpdated(
        AdvertisingSet advertisingSet, int txPower, int status) {
      Log.d("onAdvertisingParametersUpdated: status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onAdvertisingParametersUpdated");
      event.getData().putInt("txPower", txPower);
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onAdvertisingDataSet(AdvertisingSet advertisingSet, int status) {
      Log.d("onAdvertisingDataSet: status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onAdvertisingDataSet");
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onScanResponseDataSet(AdvertisingSet advertisingSet, int status) {
      Log.d("onScanResponseDataSet: status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onScanResponseDataSet");
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onPeriodicAdvertisingParametersUpdated(AdvertisingSet advertisingSet, int status) {
      Log.d("onPeriodicAdvertisingParametersUpdated: status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onPeriodicAdvertisingParametersUpdated");
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onPeriodicAdvertisingDataSet(AdvertisingSet advertisingSet, int status) {
      Log.d("onPeriodicAdvertisingDataSet: status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onPeriodicAdvertisingDataSet");
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onPeriodicAdvertisingEnabled(
        AdvertisingSet advertisingSet, boolean enable, int status) {
      Log.d("onPeriodicAdvertisingEnabled: enable=" + enable + ", status=" + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onPeriodicAdvertisingEnabled");
      event.getData().putBoolean("enable", enable);
      event.getData().putInt("status", status);
      eventCache.postEvent(event);
    }

    @Override
    public void onAdvertisingSetStopped(AdvertisingSet advertisingSet) {
      Log.d("onAdvertisingSetStopped");
      advertisingSets.remove(callbackId);
      SnippetEvent event = new SnippetEvent(callbackId, "onAdvertisingSetStopped");
      eventCache.postEvent(event);
    }
  }
}
