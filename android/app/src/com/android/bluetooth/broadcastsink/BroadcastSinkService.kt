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

import android.bluetooth.BluetoothLeBroadcastMetadata
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus
import android.bluetooth.BluetoothProfile
import android.os.Looper
import android.os.SystemProperties
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.ScanController
import com.android.bluetooth.profile.ProfileService

/**
 * Provides Bluetooth LE Broadcast Sink profile, as a service. This service enables the device to
 * act as a Broadcast Sink, allowing it to scan for, synchronize with, and receive audio from LE
 * Audio Broadcast Sources.
 */
class BroadcastSinkService(
    private val btAdapterService: AdapterService,
    private val scanController: ScanController,
    looper: Looper? = null,
) : ProfileService(BluetoothProfile.LE_AUDIO_BROADCAST_SINK, btAdapterService) {

    constructor(
        btAdapterService: AdapterService,
        scanController: ScanController,
    ) : this(btAdapterService, scanController, null)

    override fun initBinder(): IProfileServiceBinder? {
        return null
    }

    override fun cleanup() {
        Log.d(TAG, "cleanup()")
    }

    fun notifySourceMetadataChanged(metadata: BluetoothLeBroadcastMetadata) {}

    fun notifySyncStatusChanged(state: BluetoothLeBroadcastSinkSyncStatus, reason: Int) {}

    companion object {
        private val TAG = BroadcastSinkService::class.java.simpleName

        @JvmStatic
        fun isEnabled(): Boolean {
            return Flags.leaudioBroadcastSinkFeature() &&
                SystemProperties.getBoolean(
                    "bluetooth.profile.tmap.broadcast_media_receiver.enabled",
                    false,
                )
        }
    }
}
