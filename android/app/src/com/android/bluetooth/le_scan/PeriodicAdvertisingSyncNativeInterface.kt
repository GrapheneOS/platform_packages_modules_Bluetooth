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

package com.android.bluetooth.le_scan

import android.bluetooth.BluetoothDevice
import com.android.bluetooth.profile.NativeInterface

class PeriodicAdvertisingSyncNativeInterface(
    nativeCallback: PeriodicAdvertisingSyncNativeCallback
) : NativeInterface<PeriodicAdvertisingSyncNativeCallback>(nativeCallback) {

    fun init() = initializeNative()

    override fun cleanup() = cleanupNative()

    fun createSync(
        sid: Int,
        address: String,
        addressType: Int,
        skip: Int,
        timeout: Int,
        regId: Int,
    ) = createSyncNative(sid, address, addressType, skip, timeout, regId)

    fun terminateSync(regId: Int) = terminateSyncNative(regId)

    fun createSyncCancel(sid: Int, address: String, addressType: Int) =
        createSyncCancelNative(sid, address, addressType)

    fun syncTransfer(device: BluetoothDevice, serviceData: Int, paSource: Int, regId: Int) =
        syncTransferNative(device.address, serviceData, paSource, regId)

    fun setInfoTransfer(device: BluetoothDevice, serviceData: Int, advHandle: Int, paSource: Int) =
        setInfoTransferNative(device.address, serviceData, advHandle, paSource)

    private external fun initializeNative()

    private external fun cleanupNative()

    private external fun createSyncNative(
        sid: Int,
        address: String,
        addressType: Int,
        skip: Int,
        timeout: Int,
        regId: Int,
    )

    private external fun terminateSyncNative(regId: Int)

    private external fun createSyncCancelNative(sid: Int, address: String, addressType: Int)

    private external fun syncTransferNative(
        address: String,
        serviceData: Int,
        paSource: Int,
        regId: Int,
    )

    private external fun setInfoTransferNative(
        address: String,
        serviceData: Int,
        advHandle: Int,
        paSource: Int,
    )
}
