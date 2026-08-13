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

package com.android.bluetooth.mcp

import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.profile.NativeCallback

/**
 * Callback interface for the MCP Client Native Interface. These methods are called from the native
 * layer.
 */
class McpClientNativeCallback(
    adapterService: AdapterService,
    private val service: McpClientService,
) : NativeCallback(adapterService) {

    fun onConnectionStateChanged(address: ByteArray, state: Int) {
        val device = getDevice(address)
        service.post { service.onConnectionStateChanged(device, state) }
    }

    fun onDiscovered(address: ByteArray) {
        val device = getDevice(address)
        val event = McpStackEvent.Discovered(device)
        service.post { service.messageFromNative(event) }
    }

    fun onMediaPlayerNameChanged(address: ByteArray, mediaControllerId: Int, name: String) {
        val device = getDevice(address)
        val event = McpStackEvent.MediaPlayerNameChanged(device, mediaControllerId, name)
        service.post { service.messageFromNative(event) }
    }

    fun onTrackChanged(address: ByteArray, mediaControllerId: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.TrackChanged(device, mediaControllerId)
        service.post { service.messageFromNative(event) }
    }

    fun onTrackTitleChanged(address: ByteArray, mediaControllerId: Int, title: String) {
        val device = getDevice(address)
        val event = McpStackEvent.TrackTitleChanged(device, mediaControllerId, title)
        service.post { service.messageFromNative(event) }
    }

    fun onTrackDurationChanged(address: ByteArray, mediaControllerId: Int, duration: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.TrackDurationChanged(device, mediaControllerId, duration)
        service.post { service.messageFromNative(event) }
    }

    fun onTrackPositionChanged(address: ByteArray, mediaControllerId: Int, position: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.TrackPositionChanged(device, mediaControllerId, position)
        service.post { service.messageFromNative(event) }
    }

    fun onPlaybackSpeedChanged(address: ByteArray, mediaControllerId: Int, speed: Byte) {
        val device = getDevice(address)
        val event = McpStackEvent.PlaybackSpeedChanged(device, mediaControllerId, speed.toInt())
        service.post { service.messageFromNative(event) }
    }

    fun onPlayingOrderChanged(address: ByteArray, mediaControllerId: Int, playingOrder: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.PlayingOrderChanged(device, mediaControllerId, playingOrder)
        service.post { service.messageFromNative(event) }
    }

    fun onPlayingOrdersSupportedChanged(
        address: ByteArray,
        mediaControllerId: Int,
        playingOrders: Int,
    ) {
        val device = getDevice(address)
        val event =
            McpStackEvent.PlayingOrdersSupportedChanged(device, mediaControllerId, playingOrders)
        service.post { service.messageFromNative(event) }
    }

    fun onSeekingSpeedChanged(address: ByteArray, mediaControllerId: Int, speed: Byte) {
        val device = getDevice(address)
        val event = McpStackEvent.SeekingSpeedChanged(device, mediaControllerId, speed.toInt())
        service.post { service.messageFromNative(event) }
    }

    fun onMediaStateChanged(address: ByteArray, mediaControllerId: Int, state: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.MediaStateChanged(device, mediaControllerId, state)
        service.post { service.messageFromNative(event) }
    }

    fun onMediaControlResult(address: ByteArray, mediaControllerId: Int, opcode: Int, result: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.MediaControlResult(device, mediaControllerId, opcode, result)
        service.post { service.messageFromNative(event) }
    }

    fun onOpcodesSupportedChanged(address: ByteArray, mediaControllerId: Int, opcodes: Int) {
        val device = getDevice(address)
        val event = McpStackEvent.OpcodesSupportedChanged(device, mediaControllerId, opcodes)
        service.post { service.messageFromNative(event) }
    }

    fun onCurrentTrackSegmentsObjectIdChanged(
        address: ByteArray,
        mediaControllerId: Int,
        objectId: Long,
    ) {
        val device = getDevice(address)
        val event =
            McpStackEvent.CurrentTrackSegmentsObjectIdChanged(device, mediaControllerId, objectId)
        service.post { service.messageFromNative(event) }
    }

    fun onCurrentTrackObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val device = getDevice(address)
        val event = McpStackEvent.CurrentTrackObjectIdChanged(device, mediaControllerId, objectId)
        service.post { service.messageFromNative(event) }
    }

    fun onNextTrackObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val device = getDevice(address)
        val event = McpStackEvent.NextTrackObjectIdChanged(device, mediaControllerId, objectId)
        service.post { service.messageFromNative(event) }
    }

    fun onParentGroupObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val device = getDevice(address)
        val event = McpStackEvent.ParentGroupObjectIdChanged(device, mediaControllerId, objectId)
        service.post { service.messageFromNative(event) }
    }

    fun onCurrentGroupObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val device = getDevice(address)
        val event = McpStackEvent.CurrentGroupObjectIdChanged(device, mediaControllerId, objectId)
        service.post { service.messageFromNative(event) }
    }

    fun onMediaPlayerIconObjectIdChanged(
        address: ByteArray,
        mediaControllerId: Int,
        objectId: Long,
    ) {
        val device = getDevice(address)
        val event =
            McpStackEvent.MediaPlayerIconObjectIdChanged(device, mediaControllerId, objectId)
        service.post { service.messageFromNative(event) }
    }

    fun onObjectDiscoveryComplete(
        address: ByteArray,
        mediaControllerId: Int,
        status: Int,
        flatMetadata: ByteArray?,
    ) {
        val device = getDevice(address)
        val event =
            McpStackEvent.ObjectDiscoveryComplete(device, mediaControllerId, status, flatMetadata)
        service.post { service.messageFromNative(event) }
    }

    fun onObjectReadResult(
        address: ByteArray,
        mediaControllerId: Int,
        status: Int,
        objectId: Long,
        name: String?,
        typeUuidBytes: ByteArray?,
        currentSize: Int,
        properties: Int,
        data: ByteArray?,
    ) {
        val device = getDevice(address)
        val typeUuid =
            if (typeUuidBytes != null && typeUuidBytes.size == 16) {
                val buffer = java.nio.ByteBuffer.wrap(typeUuidBytes)
                val mostSig = buffer.long
                val leastSig = buffer.long
                java.util.UUID(mostSig, leastSig)
            } else {
                null
            }
        val event =
            McpStackEvent.ObjectReadResult(
                device,
                mediaControllerId,
                status,
                objectId,
                name,
                typeUuid,
                currentSize,
                properties,
                data,
            )
        service.post { service.messageFromNative(event) }
    }
}
