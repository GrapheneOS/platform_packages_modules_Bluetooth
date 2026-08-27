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
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCallback;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothProfile;
import android.content.Context;
import android.os.Build.VERSION_CODES;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import androidx.annotation.RequiresApi;
import androidx.test.platform.app.InstrumentationRegistry;
import com.google.android.mobly.snippet.Snippet;
import com.google.android.mobly.snippet.event.EventCache;
import com.google.android.mobly.snippet.event.SnippetEvent;
import com.google.android.mobly.snippet.rpc.AsyncRpc;
import com.google.android.mobly.snippet.rpc.Rpc;
import com.google.android.mobly.snippet.rpc.RpcMinSdk;
import com.google.android.mobly.snippet.util.Log;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.UUID;
import org.json.JSONException;

/** Snippet class exposing Android APIs in BluetoothGatt. */
@SuppressWarnings("GoodTime") // Mobly RPC and Android callbacks require primitive types
public class BluetoothGattClientSnippet implements Snippet {
  /** Exception thrown by BluetoothGattClientSnippet. */
  public static class BluetoothGattClientSnippetException extends Exception {
    private static final long serialVersionUID = 1;

    BluetoothGattClientSnippetException(String msg) {
      super(msg);
    }
  }

  private final Context context;
  private final EventCache eventCache;
  private final HashMap<String, HashMap<String, BluetoothGattCharacteristic>> characteristicHashMap;

  private BluetoothGatt bluetoothGattClient;

  private long connectionStartTime = 0;
  private long connectionEndTime = 0;

  public BluetoothGattClientSnippet() {
    context = InstrumentationRegistry.getInstrumentation().getContext();
    eventCache = EventCache.getInstance();
    characteristicHashMap = new HashMap<>();
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @AsyncRpc(description = "Start BLE client.")
  public void bleConnectGatt(String callbackId, String deviceAddress) throws JSONException {
    BluetoothDevice remoteDevice =
        BluetoothAdapter.getDefaultAdapter().getRemoteDevice(deviceAddress);
    BluetoothGattCallback gattCallback = new DefaultBluetoothGattCallback(callbackId);
    connectionStartTime = System.currentTimeMillis();
    bluetoothGattClient = remoteDevice.connectGatt(context, false, gattCallback);
    Log.d("Connection start time is " + connectionStartTime);
    connectionEndTime = 0;
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Start BLE service discovery")
  public long bleDiscoverServices() throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    long discoverServicesStartTime = SystemClock.elapsedRealtimeNanos();
    Log.d("Discover services start time is " + discoverServicesStartTime);
    boolean result = bluetoothGattClient.discoverServices();
    if (!result) {
      throw new BluetoothGattClientSnippetException("Discover services returned false.");
    }
    return discoverServicesStartTime;
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Stop BLE client.")
  public void bleDisconnect() throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    bluetoothGattClient.disconnect();
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "BLE read operation.")
  public boolean bleReadOperation(String serviceUuid, String characteristicUuid)
      throws JSONException, BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    boolean result =
        bluetoothGattClient.readCharacteristic(
            characteristicHashMap.get(serviceUuid).get(characteristicUuid));
    Log.d("Read operation returned result " + result);
    return result;
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "BLE write operation.")
  public boolean bleWriteOperation(String serviceUuid, String characteristicUuid, String data)
      throws JSONException, BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    BluetoothGattCharacteristic characteristic =
        characteristicHashMap.get(serviceUuid).get(characteristicUuid);
    characteristic.setValue(Base64.decode(data, Base64.NO_WRAP));
    boolean result = bluetoothGattClient.writeCharacteristic(characteristic);
    Log.d("Write operation returned result " + result);
    return result;
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Change MTU.")
  public void bleRequestMtu(int mtu) {
    bluetoothGattClient.requestMtu(mtu);
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Request connection priority.")
  public boolean bleRequestConnectionPriority(int priority)
      throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    return bluetoothGattClient.requestConnectionPriority(priority);
  }

  private BluetoothGattDescriptor getDescriptor(
      String serviceUuid, String characteristicUuid, String descriptorUuid)
      throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    HashMap<String, BluetoothGattCharacteristic> characteristics =
        characteristicHashMap.get(serviceUuid);
    if (characteristics == null) {
      throw new BluetoothGattClientSnippetException("Service not found: " + serviceUuid);
    }
    BluetoothGattCharacteristic characteristic = characteristics.get(characteristicUuid);
    if (characteristic == null) {
      throw new BluetoothGattClientSnippetException(
          "Characteristic not found: " + characteristicUuid);
    }
    BluetoothGattDescriptor descriptor =
        characteristic.getDescriptor(UUID.fromString(descriptorUuid));
    if (descriptor == null) {
      throw new BluetoothGattClientSnippetException("Descriptor not found: " + descriptorUuid);
    }
    return descriptor;
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Read a descriptor.")
  public boolean bleReadDescriptor(
      String serviceUuid, String characteristicUuid, String descriptorUuid)
      throws BluetoothGattClientSnippetException {
    BluetoothGattDescriptor descriptor =
        getDescriptor(serviceUuid, characteristicUuid, descriptorUuid);
    return bluetoothGattClient.readDescriptor(descriptor);
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Write a descriptor.")
  public boolean bleWriteDescriptor(
      String serviceUuid, String characteristicUuid, String descriptorUuid, String data)
      throws BluetoothGattClientSnippetException {
    BluetoothGattDescriptor descriptor =
        getDescriptor(serviceUuid, characteristicUuid, descriptorUuid);
    descriptor.setValue(Base64.decode(data, Base64.NO_WRAP));
    return bluetoothGattClient.writeDescriptor(descriptor);
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Begin reliable write.")
  public void bleBeginReliableWrite() throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    bluetoothGattClient.beginReliableWrite();
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Execute reliable write.")
  public void bleExecuteReliableWrite() throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    bluetoothGattClient.executeReliableWrite();
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Abort reliable write.")
  public void bleAbortReliableWrite() throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    bluetoothGattClient.abortReliableWrite();
  }

  @RpcMinSdk(VERSION_CODES.LOLLIPOP)
  @Rpc(description = "Enable or disable characteristic notification.")
  public boolean bleSetCharacteristicNotification(
      String serviceUuid, String characteristicUuid, boolean enable)
      throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    HashMap<String, BluetoothGattCharacteristic> characteristics =
        characteristicHashMap.get(serviceUuid);
    if (characteristics == null) {
      throw new BluetoothGattClientSnippetException("Service not found: " + serviceUuid);
    }
    BluetoothGattCharacteristic characteristic = characteristics.get(characteristicUuid);
    if (characteristic == null) {
      throw new BluetoothGattClientSnippetException(
          "Characteristic not found: " + characteristicUuid);
    }
    return bluetoothGattClient.setCharacteristicNotification(characteristic, enable);
  }

  @RequiresApi(VERSION_CODES.O)
  @RpcMinSdk(VERSION_CODES.O)
  @Rpc(description = "Read current PHY.")
  public void bleReadPhy() throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    bluetoothGattClient.readPhy();
  }

  @RequiresApi(VERSION_CODES.O)
  @RpcMinSdk(VERSION_CODES.O)
  @Rpc(description = "Set preferred PHY.")
  public void bleSetPreferredPhy(int txPhy, int rxPhy, int phyOptions)
      throws BluetoothGattClientSnippetException {
    if (bluetoothGattClient == null) {
      throw new BluetoothGattClientSnippetException("BLE client is not initialized.");
    }
    bluetoothGattClient.setPreferredPhy(txPhy, rxPhy, phyOptions);
  }

  /** Default callback for BluetoothGatt operations. */
  public class DefaultBluetoothGattCallback extends BluetoothGattCallback {
    private final String callbackId;

    DefaultBluetoothGattCallback(String callbackId) {
      this.callbackId = callbackId;
    }

    @Override
    public void onConnectionStateChange(BluetoothGatt gatt, int status, int newState) {
      SnippetEvent event = new SnippetEvent(callbackId, "onConnectionStateChange");
      if (newState == BluetoothProfile.STATE_CONNECTED) {
        connectionEndTime = System.currentTimeMillis();
        event.getData().putLong("gattConnectionTimeMs", connectionEndTime - connectionStartTime);
        Log.d("Connection end time is " + connectionEndTime);
      }
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putString("newState", MbsEnums.BLE_CONNECT_STATUS.getString(newState));
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onServicesDiscovered(BluetoothGatt gatt, int status) {
      long discoverServicesEndTime = SystemClock.elapsedRealtimeNanos();
      Log.d("Discover services end time is " + discoverServicesEndTime);
      SnippetEvent event = new SnippetEvent(callbackId, "onServiceDiscovered");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      ArrayList<Bundle> services = new ArrayList<>();
      for (BluetoothGattService service : gatt.getServices()) {
        HashMap<String, BluetoothGattCharacteristic> characteristics = new HashMap<>();
        for (BluetoothGattCharacteristic characteristic : service.getCharacteristics()) {
          characteristics.put(characteristic.getUuid().toString(), characteristic);
        }
        characteristicHashMap.put(service.getUuid().toString(), characteristics);
        services.add(JsonSerializer.serializeBluetoothGattService(service));
      }
      // TODO(66740428): Should not return services directly
      event.getData().putParcelableArrayList("Services", services);
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      event.getData().putLong("discoveryServicesEndTime", discoverServicesEndTime);
      eventCache.postEvent(event);
    }

    @Override
    public void onCharacteristicRead(
        BluetoothGatt gatt, BluetoothGattCharacteristic characteristic, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onCharacteristicRead");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      // TODO(66740428): Should return the characteristic instead of value
      byte[] value = characteristic.getValue();
      if (value != null) {
        event.getData().putString("Data", Base64.encodeToString(value, Base64.NO_WRAP));
      }
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onCharacteristicWrite(
        BluetoothGatt gatt, BluetoothGattCharacteristic characteristic, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onCharacteristicWrite");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      // TODO(66740428): Should return the characteristic instead of value
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onCharacteristicChanged(
        BluetoothGatt gatt, BluetoothGattCharacteristic characteristic) {
      SnippetEvent event = new SnippetEvent(callbackId, "onCharacteristicChanged");
      byte[] value = characteristic.getValue();
      if (value != null) {
        event.getData().putString("Data", Base64.encodeToString(value, Base64.NO_WRAP));
      }
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onDescriptorRead(
        BluetoothGatt gatt, BluetoothGattDescriptor descriptor, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onDescriptorRead");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      byte[] value = descriptor.getValue();
      if (value != null) {
        event.getData().putString("Data", Base64.encodeToString(value, Base64.NO_WRAP));
      }
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onDescriptorWrite(
        BluetoothGatt gatt, BluetoothGattDescriptor descriptor, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onDescriptorWrite");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onServiceChanged(BluetoothGatt gatt) {
      SnippetEvent event = new SnippetEvent(callbackId, "onServiceChanged");
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onReliableWriteCompleted(BluetoothGatt gatt, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onReliableWriteCompleted");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onMtuChanged(BluetoothGatt gatt, int mtu, int status) {
      Log.d(
          "Got onMtuChanged callback: device = "
              + gatt.getDevice()
              + ", mtu = "
              + mtu
              + ", status = "
              + status);
      SnippetEvent event = new SnippetEvent(callbackId, "onMtuChanged");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putInt("mtu", mtu);
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onPhyRead(BluetoothGatt gatt, int txPhy, int rxPhy, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onPhyRead");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putInt("txPhy", txPhy);
      event.getData().putInt("rxPhy", rxPhy);
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @Override
    public void onPhyUpdate(BluetoothGatt gatt, int txPhy, int rxPhy, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onPhyUpdate");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putInt("txPhy", txPhy);
      event.getData().putInt("rxPhy", rxPhy);
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }

    @SuppressWarnings("unused")
    @Override
    public void onConnectionUpdated(
        BluetoothGatt gatt, int interval, int latency, int timeout, int status) {
      SnippetEvent event = new SnippetEvent(callbackId, "onConnectionUpdated");
      event.getData().putString("status", MbsEnums.BLE_STATUS_TYPE.getString(status));
      event.getData().putInt("interval", interval);
      event.getData().putInt("latency", latency);
      event.getData().putInt("timeout", timeout);
      event.getData().putBundle("gatt", JsonSerializer.serializeBluetoothGatt(gatt));
      eventCache.postEvent(event);
    }
  }

  @Override
  public void shutdown() {
    if (bluetoothGattClient != null) {
      bluetoothGattClient.close();
    }
  }
}
