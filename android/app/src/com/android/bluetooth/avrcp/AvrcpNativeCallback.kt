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

package com.android.bluetooth.avrcp

import android.util.Log
import com.android.bluetooth.audio_util.Metadata
import com.android.bluetooth.audio_util.PlayStatus
import com.android.bluetooth.audio_util.PlayerInfo
import com.android.bluetooth.beta.flags.Flags
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.profile.NativeCallback

class AvrcpNativeCallback(
    adapterService: AdapterService,
    private val avrcpService: AvrcpTargetService,
    private val avrcpLazyInitialization: Boolean = Flags.avrcpLazyInitialization(),
) : NativeCallback(adapterService) {

    private val TAG = "AvrcpNativeCallback"

    private fun <T> execute(action: () -> T): T {
        if (avrcpLazyInitialization) {
            var result: Any? = null
            avrcpService.postAndWait { result = action() }
            @Suppress("UNCHECKED_CAST")
            return result as T
        }
        return action()
    }

    private fun executeVoid(action: () -> Unit) {
        if (avrcpLazyInitialization) {
            avrcpService.postRunnable { action() }
        } else {
            action()
        }
    }

    fun getSongInfo(mediaId: String): Metadata? {
        Log.v(TAG, "getSongInfo: mediaId=$mediaId")
        return execute { avrcpService.getSongInfo(mediaId) }
    }

    fun getPlayStatus(): PlayStatus? {
        Log.v(TAG, "getPlayStatus")
        return execute { avrcpService.getPlayState() }
    }

    fun sendMediaKeyEvent(bdaddr: String, keyEvent: Int, pushed: Boolean) {
        Log.v(TAG, "sendMediaKeyEvent: keyEvent=$keyEvent pushed=$pushed")
        val device = getDevice(bdaddr)
        executeVoid { avrcpService.sendMediaKeyEvent(device, keyEvent, pushed) }
    }

    fun getCurrentMediaId(): String? {
        Log.v(TAG, "getCurrentMediaId")
        return execute { avrcpService.getCurrentMediaId() }
    }

    fun getNowPlayingList(): List<Metadata>? {
        Log.v(TAG, "getNowPlayingList")
        return execute { avrcpService.getNowPlayingList() }
    }

    fun getCurrentPlayerId(): Int {
        Log.v(TAG, "getCurrentPlayerId")
        return execute { avrcpService.getCurrentPlayerId() }
    }

    fun getMediaPlayerList(): List<PlayerInfo>? {
        Log.v(TAG, "getMediaPlayerList")
        return execute { avrcpService.getMediaPlayerList() }
    }

    fun setBrowsedPlayer(playerId: Int, currentPath: String) {
        Log.v(TAG, "setBrowsedPlayer: playerId=$playerId, currentPath=$currentPath")
        executeVoid { avrcpService.setBrowsedPlayer(playerId, currentPath) }
    }

    fun setAddressedPlayer(playerId: Int): Int {
        Log.v(TAG, "setAddressedPlayer: playerId=$playerId")
        return execute { avrcpService.setAddressedPlayer(playerId) }
    }

    fun getFolderItemsRequest(playerId: Int, mediaId: String) {
        Log.v(TAG, "getFolderItemsRequest: playerId=$playerId mediaId=$mediaId")
        executeVoid { avrcpService.getFolderItemsRequest(playerId, mediaId) }
    }

    fun playItem(playerId: Int, nowPlaying: Boolean, mediaId: String) {
        Log.v(TAG, "playItem: playerId=$playerId nowPlaying=$nowPlaying mediaId=$mediaId")
        executeVoid { avrcpService.playItem(playerId, nowPlaying, mediaId) }
    }

    fun setActiveDevice(bdaddr: String) {
        val device = getDevice(bdaddr)
        Log.v(TAG, "setActiveDevice: device=$device")
        executeVoid { avrcpService.setActiveDevice(device) }
    }

    fun deviceConnected(bdaddr: String, absoluteVolume: Boolean) {
        val device = getDevice(bdaddr)
        Log.v(TAG, "deviceConnected: device=$device absoluteVolume=$absoluteVolume")
        executeVoid { avrcpService.deviceConnected(device, absoluteVolume) }
    }

    fun deviceDisconnected(bdaddr: String) {
        val device = getDevice(bdaddr)
        Log.v(TAG, "deviceDisconnected: device=$device")
        executeVoid { avrcpService.deviceDisconnected(device) }
    }

    fun setVolume(volume: Int) {
        Log.v(TAG, "setVolume: volume=$volume")
        executeVoid { avrcpService.setVolume(volume) }
    }

    fun listPlayerSettingsRequest() {
        Log.v(TAG, "listPlayerSettingsRequest")
        executeVoid { avrcpService.listPlayerSettingsRequest() }
    }

    fun listPlayerSettingValuesRequest(settingRequest: Byte) {
        Log.v(TAG, "listPlayerSettingValuesRequest: settingRequest=$settingRequest")
        executeVoid { avrcpService.listPlayerSettingValuesRequest(settingRequest) }
    }

    fun getCurrentPlayerSettingValuesRequest(settingsRequest: ByteArray) {
        Log.v(TAG, "getCurrentPlayerSettingValuesRequest")
        executeVoid { avrcpService.getCurrentPlayerSettingValuesRequest(settingsRequest) }
    }

    fun setPlayerSettingsRequest(settingsRequest: ByteArray, valuesRequest: ByteArray) {
        Log.v(TAG, "setPlayerSettingsRequest")
        executeVoid { avrcpService.setPlayerSettingsRequest(settingsRequest, valuesRequest) }
    }
}
