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

package android.bluetooth;

import android.bluetooth.BluetoothDevice;

/** Callback definitions for interacting with LE Connection */
@JavaPassthrough(annotation="@android.annotation.Hide")
oneway interface ILeConnectionCallback {
    void onConnectionState(in int status, in boolean connected, in BluetoothDevice device);
    void onPhyUpdate(in BluetoothDevice device, in int txPhy, in int rxPhy, in int status);
    void onPhyRead(in BluetoothDevice device, in int txPhy, in int rxPhy, in int status);
    void onConnectionUpdated(in BluetoothDevice device, in int interval, in int latency,
                             in int timeout, in int status);
    void onSubrateChange(in BluetoothDevice device, in int subrateMode, in int status);
    void onReadRemoteRssi(in BluetoothDevice device, in int rssi, in int status);
}
