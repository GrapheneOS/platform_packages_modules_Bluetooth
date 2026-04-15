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

import android.util.Log
import com.android.bluetooth.btservice.AdapterService

internal class LeAudioPeripheralNativeCallback(
    private val adapterService: AdapterService,
    private val service: LeAudioPeripheralService,
) {

    fun onInitialized() {
        Log.v(TAG, "onInitialized")
        service.post { it.handleNativeEventNativeInitialized() }
    }

    fun onConnectionStateChanged(address: ByteArray, state: Int) {
        val device = adapterService.getDeviceFromByte(address)
        Log.v(
            TAG,
            "onConnectionStateChanged: state=${connectionStateToString(state)}, device=$device",
        )
        service.post { it.onConnectionStateChanged(device, state) }
    }

    fun onDeviceRemoved(address: ByteArray) {
        val device = adapterService.getDeviceFromByte(address)
        Log.d(TAG, "onDeviceRemoved: device=$device")
        service.post { it.onDeviceRemoved(device) }
    }

    fun onStreamStartRequest(address: ByteArray, requests: List<StreamStartRequestInfo>) {
        val device = adapterService.getDeviceFromByte(address)
        Log.v(TAG, "onStreamEnableRequest: device=$device, requests=$requests")
        service.post { service.onStreamEnableRequest(device, requests) }
    }

    fun onStreamStarted(address: ByteArray, streamId: Int, audioContextType: Int) {
        Log.v(TAG, "onStreamStarted")
        val device = adapterService.getDeviceFromByte(address)
        service.post { it.onStreamStarted(device, streamId, audioContextType) }
    }

    fun onStreamMetadataUpdated(address: ByteArray, streamId: Int, audioContextType: Int) {
        Log.v(TAG, "onStreamMetadataUpdated")
        val device = adapterService.getDeviceFromByte(address)
        service.post { it.onStreamMetadataUpdated(device, streamId, audioContextType) }
    }

    fun onSinkStreamReady(address: ByteArray) {
        Log.v(TAG, "onSinkStreamReady")
        val device = adapterService.getDeviceFromByte(address)
        service.post { it.onSinkStreamReady(device) }
    }

    fun onSourceStreamReady(address: ByteArray) {
        Log.v(TAG, "onSourceStreamReady")
        val device = adapterService.getDeviceFromByte(address)
        service.post { it.onSourceStreamReady(device) }
    }

    fun onStreamStopped(address: ByteArray, streamId: Int) {
        Log.v(TAG, "onStreamStopped")
        val device = adapterService.getDeviceFromByte(address)
        service.post { it.onStreamStopped(device, streamId) }
    }

    fun onRestoreAvailableAudioContexts(
        address: ByteArray,
        sinkContextType: Int,
        sourceContextType: Int,
    ) {
        Log.d(TAG, "onRestoreAvailableAudioContexts")
        val device = adapterService.getDeviceFromByte(address)
        service.post {
            it.onRestoreAvailableAudioContexts(device, sinkContextType, sourceContextType)
        }
    }

    private fun connectionStateToString(state: Int): String =
        when (state) {
            CONNECTION_STATE_DISCONNECTED -> "CONNECTION_STATE_DISCONNECTED"
            CONNECTION_STATE_CONNECTED -> "CONNECTION_STATE_CONNECTED"
            else -> "UNKNOWN"
        }

    companion object {
        // Do not modify without updating the HAL bt_le_server_audio.h files.
        const val CONNECTION_STATE_DISCONNECTED = 0
        const val CONNECTION_STATE_CONNECTED = 1
        private val TAG = LeAudioPeripheralNativeCallback::class.java.simpleName
    }
}
