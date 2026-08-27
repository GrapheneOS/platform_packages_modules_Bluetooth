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

package com.android.bluetooth.le_audio

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.util.Log
import com.android.bluetooth.btservice.AdapterService

/** Utility functions for LE Audio Service. */
object LeAudioUtils {
    private const val TAG = "LeAudioUtils"

    const val ATTRIBUTION_TAG = "LeAudio"

    /**
     * Checks whether the local and remote device support a connection for duplex audio (input and
     * output) over HFP or LE Audio.
     *
     * @param adapterService To check if the profile is supported
     * @param leAudio the instance of LeAudioService
     * @param groupDevices the devices in the CSIP group
     * @return `true` if duplex is supported on the remote device, `false` otherwise
     */
    @JvmStatic
    fun isDuplexAudioSupported(
        adapterService: AdapterService,
        leAudio: LeAudioService,
        groupDevices: List<BluetoothDevice>,
    ): Boolean = groupDevices.any { device ->
        adapterService.isProfileSupported(device, BluetoothProfile.HEADSET) ||
            (adapterService.isProfileSupported(device, BluetoothProfile.LE_AUDIO) &&
                leAudio.isLeAudioDuplexSupported(device))
    }

    /**
     * Checks whether the local and remote device support a connection for output only audio over
     * A2DP or LE Audio.
     *
     * @param adapterService To check if the profile is supported
     * @param leAudio the instance of LeAudioService
     * @param groupDevices the devices in the CSIP group
     * @return `true` if output only is supported, `false` otherwise
     */
    @JvmStatic
    fun isOutputOnlyAudioSupported(
        adapterService: AdapterService,
        leAudio: LeAudioService,
        groupDevices: List<BluetoothDevice>,
    ): Boolean = groupDevices.any { device ->
        adapterService.isProfileSupported(device, BluetoothProfile.A2DP) ||
            (adapterService.isProfileSupported(device, BluetoothProfile.LE_AUDIO) &&
                leAudio.isLeAudioOutputSupported(device))
    }

    /**
     * Parse the broadcast ID from the raw bytes.
     *
     * @param broadcastIdBytes the raw bytes
     * @return the broadcast ID
     */
    @JvmStatic
    fun parseBroadcastId(broadcastIdBytes: ByteArray): Int {
        var broadcastId = (0x00FF0000 and (broadcastIdBytes[2].toInt() shl 16))
        broadcastId = broadcastId or (0x0000FF00 and (broadcastIdBytes[1].toInt() shl 8))
        broadcastId = broadcastId or (0x000000FF and broadcastIdBytes[0].toInt())
        return broadcastId
    }

    /**
     * Get the broadcast ID from the scan result.
     *
     * @param scanResult the scan result
     * @return the broadcast ID
     */
    @JvmStatic
    fun getBroadcastId(scanResult: ScanResult?): Int {
        if (scanResult == null) {
            Log.v(TAG, "Null scan result")
            return LeAudioConstants.INVALID_BROADCAST_ID
        }
        return getBroadcastId(scanResult.scanRecord)
    }

    /**
     * Get the broadcast ID from the scan record.
     *
     * @param scanRecord the scan record
     * @return the broadcast ID
     */
    @JvmStatic
    fun getBroadcastId(scanRecord: ScanRecord?): Int {
        if (scanRecord == null) {
            Log.v(TAG, "Null scan record")
            return LeAudioConstants.INVALID_BROADCAST_ID
        }

        val serviceData = scanRecord.serviceData
        if (serviceData == null) {
            Log.v(TAG, "Null service data")
            return LeAudioConstants.INVALID_BROADCAST_ID
        }

        return if (serviceData.containsKey(LeAudioConstants.BAAS_UUID)) {
            val bId = serviceData[LeAudioConstants.BAAS_UUID]
            if (bId != null) parseBroadcastId(bId) else LeAudioConstants.INVALID_BROADCAST_ID
        } else {
            Log.v(TAG, "No broadcast Id in service data")
            LeAudioConstants.INVALID_BROADCAST_ID
        }
    }
}
