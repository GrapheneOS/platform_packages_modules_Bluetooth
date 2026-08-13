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

package com.android.bluetooth.gatt

import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.PeriodicAdvertisingParameters
import com.android.bluetooth.profile.NativeInterface

class AdvertiseManagerNativeInterface(nativeCallback: AdvertiseManagerNativeCallback) :
    NativeInterface<AdvertiseManagerNativeCallback>(nativeCallback) {

    fun init() = initializeNative()

    override fun cleanup() = cleanupNative()

    fun startAdvertisingSet(
        parameters: AdvertisingSetParameters?,
        advertiseDataBytes: ByteArray?,
        scanResponseBytes: ByteArray?,
        periodicParameters: PeriodicAdvertisingParameters?,
        periodicDataBytes: ByteArray?,
        duration: Int,
        maxExtAdvEvents: Int,
        cbId: Int,
        serverIf: Int,
    ) =
        startAdvertisingSetNative(
            parameters,
            advertiseDataBytes,
            scanResponseBytes,
            periodicParameters,
            periodicDataBytes,
            duration,
            maxExtAdvEvents,
            cbId,
            serverIf,
        )

    fun stopAdvertisingSet(advertiserId: Int) = stopAdvertisingSetNative(advertiserId)

    fun getOwnAddress(advertiserId: Int) = getOwnAddressNative(advertiserId)

    fun enableAdvertisingSet(
        advertiserId: Int,
        enable: Boolean,
        duration: Int,
        maxExtAdvEvents: Int,
    ) = enableAdvertisingSetNative(advertiserId, enable, duration, maxExtAdvEvents)

    fun setAdvertisingData(advertiserId: Int, advertiseDataBytes: ByteArray?) =
        setAdvertisingDataNative(advertiserId, advertiseDataBytes)

    fun setScanResponseData(advertiserId: Int, advertiseDataBytes: ByteArray?) =
        setScanResponseDataNative(advertiserId, advertiseDataBytes)

    fun setAdvertisingParameters(advertiserId: Int, parameters: AdvertisingSetParameters?) =
        setAdvertisingParametersNative(advertiserId, parameters)

    fun setPeriodicAdvertisingParameters(
        advertiserId: Int,
        parameters: PeriodicAdvertisingParameters?,
    ) = setPeriodicAdvertisingParametersNative(advertiserId, parameters)

    fun setPeriodicAdvertisingData(advertiserId: Int, advertiseDataBytes: ByteArray?) =
        setPeriodicAdvertisingDataNative(advertiserId, advertiseDataBytes)

    fun setPeriodicAdvertisingEnable(advertiserId: Int, enable: Boolean) =
        setPeriodicAdvertisingEnableNative(advertiserId, enable)

    private external fun initializeNative()

    private external fun cleanupNative()

    private external fun startAdvertisingSetNative(
        parameters: AdvertisingSetParameters?,
        advertiseData: ByteArray?,
        scanResponse: ByteArray?,
        periodicParameters: PeriodicAdvertisingParameters?,
        periodicData: ByteArray?,
        duration: Int,
        maxExtAdvEvents: Int,
        regId: Int,
        serverIf: Int,
    )

    private external fun stopAdvertisingSetNative(advertiserId: Int)

    private external fun getOwnAddressNative(advertiserId: Int)

    private external fun enableAdvertisingSetNative(
        advertiserId: Int,
        enable: Boolean,
        duration: Int,
        maxExtAdvEvents: Int,
    )

    private external fun setAdvertisingDataNative(advertiserId: Int, data: ByteArray?)

    private external fun setScanResponseDataNative(advertiserId: Int, data: ByteArray?)

    private external fun setAdvertisingParametersNative(
        advertiserId: Int,
        parameters: AdvertisingSetParameters?,
    )

    private external fun setPeriodicAdvertisingParametersNative(
        advertiserId: Int,
        parameters: PeriodicAdvertisingParameters?,
    )

    private external fun setPeriodicAdvertisingDataNative(advertiserId: Int, data: ByteArray?)

    private external fun setPeriodicAdvertisingEnableNative(advertiserId: Int, enable: Boolean)
}
