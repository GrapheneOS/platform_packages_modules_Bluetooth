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
import android.util.Log
import com.android.bluetooth.profile.NativeCallback

class LeAudioBroadcastSinkNativeCallback(private val service: BroadcastSinkService) :
    NativeCallback(service.adapterService) {

    fun onSourceMetadataChanged(metadata: BluetoothLeBroadcastMetadata) {
        Log.d(TAG, "onSourceMetadataChanged: broadcastId=${metadata.broadcastId}")
        if (!service.isAvailable) {
            Log.d(TAG, "onSourceMetadataChanged: Ignored because service is not available")
            return
        }
        service.callbacks.post { service.notifySourceMetadataChanged(metadata) }
    }

    fun onSyncStatusChanged(state: BluetoothLeBroadcastSinkSyncStatus, reason: Int) {
        Log.d(TAG, "onSyncStatusChanged: state=$state, reason=$reason")
        if (!service.isAvailable) {
            Log.d(TAG, "onSyncStatusChanged: Ignored because service is not available")
            return
        }
        service.callbacks.post { service.notifySyncStatusChanged(state, reason) }
    }

    companion object {
        private val TAG = LeAudioBroadcastSinkNativeCallback::class.java.simpleName
    }
}
