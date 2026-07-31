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

package com.android.bluetooth.ccp

import android.bluetooth.BluetoothDevice
import com.android.bluetooth.Util
import com.android.bluetooth.profile.NativeInterface
import com.android.internal.annotations.VisibleForTesting

/** Native interface to the Call Control Profile (CCP) Client API. */
class CcpClientNativeInterface(nativeCallback: CcpClientNativeCallback) :
    NativeInterface<CcpClientNativeCallback>(nativeCallback) {

    fun init() = initNative()

    override fun cleanup() = cleanupNative()

    fun connect(device: BluetoothDevice?) = connectNative(getByteAddress(device))

    fun disconnect(device: BluetoothDevice?) = disconnectNative(getByteAddress(device))

    fun acceptCall(device: BluetoothDevice?, callIndex: Int) =
        acceptCallNative(getByteAddress(device), callIndex)

    fun terminateCall(device: BluetoothDevice?, callIndex: Int) =
        terminateCallNative(getByteAddress(device), callIndex)

    fun holdCall(device: BluetoothDevice?, callIndex: Int) =
        holdCallNative(getByteAddress(device), callIndex)

    fun retrieveCall(device: BluetoothDevice?, callIndex: Int) =
        retrieveCallNative(getByteAddress(device), callIndex)

    fun placeCall(device: BluetoothDevice?, uri: String) =
        placeCallNative(getByteAddress(device), uri)

    fun joinCalls(device: BluetoothDevice?, callIndexes: IntArray) =
        joinCallsNative(getByteAddress(device), callIndexes)

    @VisibleForTesting
    fun getByteAddress(device: BluetoothDevice?): ByteArray {
        if (device == null || device.address == null) {
            return Util.getBytesFromAddress("00:00:00:00:00:00")
        }
        return Util.getBytesFromAddress(device.address)
    }

    private external fun initNative()

    private external fun cleanupNative()

    private external fun connectNative(address: ByteArray)

    private external fun disconnectNative(address: ByteArray)

    private external fun acceptCallNative(address: ByteArray, callIndex: Int)

    private external fun terminateCallNative(address: ByteArray, callIndex: Int)

    private external fun holdCallNative(address: ByteArray, callIndex: Int)

    private external fun retrieveCallNative(address: ByteArray, callIndex: Int)

    private external fun placeCallNative(address: ByteArray, uri: String)

    private external fun joinCallsNative(address: ByteArray, callIndexes: IntArray)
}
