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

package com.android.bluetooth.broadcastsink

import android.bluetooth.BluetoothLeBroadcastSinkSettings
import android.util.Log
import com.android.bluetooth.profile.NativeInterface

/** LE Audio Broadcast Sink Native Interface to/from JNI. */
class LeAudioBroadcastSinkNativeInterface
internal constructor(nativeCallback: LeAudioBroadcastSinkNativeCallback) :
    NativeInterface<LeAudioBroadcastSinkNativeCallback>(nativeCallback) {

    fun init() {
        initNative()
    }

    override fun cleanup() {
        cleanupNative()
    }

    fun syncSourceInfo(
        broadcastId: Int,
        sid: Int,
        address: String,
        addrType: Int,
        skip: Int,
        timeout: Int,
    ): Boolean {
        return syncSourceInfoNative(broadcastId, sid, address, addrType, skip, timeout)
    }

    fun unsyncSourceInfo(broadcastId: Int): Boolean {
        return unsyncSourceInfoNative(broadcastId)
    }

    fun syncSourceStream(settings: BluetoothLeBroadcastSinkSettings): Boolean {
        return syncSourceStreamNative(
            settings.broadcastId,
            settings.selectedChannels,
            settings.broadcastCode,
        )
    }

    fun updateSourceSettings(settings: BluetoothLeBroadcastSinkSettings): Boolean {
        return updateSourceSettingsNative(
            settings.broadcastId,
            settings.selectedChannels,
            settings.broadcastCode,
        )
    }

    fun unsyncSourceStream(broadcastId: Int): Boolean {
        Log.i(TAG, "leave broadcast id: $broadcastId")
        return unsyncSourceStreamNative(broadcastId)
    }

    // Native methods that call into the JNI interface.
    private external fun initNative()

    private external fun cleanupNative()

    private external fun syncSourceInfoNative(
        broadcastId: Int,
        sid: Int,
        address: String,
        addrType: Int,
        skip: Int,
        timeout: Int,
    ): Boolean

    private external fun unsyncSourceInfoNative(broadcastId: Int): Boolean

    private external fun syncSourceStreamNative(
        broadcastId: Int,
        selectedChannels: Long,
        broadcastCode: ByteArray?,
    ): Boolean

    private external fun updateSourceSettingsNative(
        broadcastId: Int,
        selectedChannels: Long,
        broadcastCode: ByteArray?,
    ): Boolean

    private external fun unsyncSourceStreamNative(broadcastId: Int): Boolean

    companion object {
        private val TAG = LeAudioBroadcastSinkNativeInterface::class.java.simpleName
    }
}
