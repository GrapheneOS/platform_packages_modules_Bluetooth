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

package com.android.bluetooth.pan

import android.bluetooth.BluetoothPan
import com.android.bluetooth.profile.NativeInterface

/** Provides Bluetooth Pan native interface for the Pan service */
class PanNativeInterface(nativeCallback: PanNativeCallback) :
    NativeInterface<PanNativeCallback>(nativeCallback) {

    fun init() = initializeNative()

    override fun cleanup() = cleanupNative()

    fun connect(identityAddress: ByteArray) =
        connectPanNative(
            identityAddress,
            BluetoothPan.LOCAL_PANU_ROLE,
            BluetoothPan.REMOTE_NAP_ROLE,
        )

    fun disconnect(identityAddress: ByteArray) = disconnectPanNative(identityAddress)

    private external fun initializeNative()

    private external fun cleanupNative()

    private external fun connectPanNative(
        btAddress: ByteArray,
        localRole: Int,
        remoteRole: Int,
    ): Boolean

    private external fun disconnectPanNative(btAddress: ByteArray): Boolean
}
