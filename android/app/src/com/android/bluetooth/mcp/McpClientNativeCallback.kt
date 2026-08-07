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
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_DISCOVERED)
        event.device = getDevice(address)
        service.post { service.messageFromNative(event) }
    }

    fun onMediaPlayerNameChanged(address: ByteArray, mediaControllerId: Int, name: String) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_MEDIA_PLAYER_NAME_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueString1 = name
        service.post { service.messageFromNative(event) }
    }

    fun onTrackChanged(address: ByteArray, mediaControllerId: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_TRACK_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        service.post { service.messageFromNative(event) }
    }

    fun onTrackTitleChanged(address: ByteArray, mediaControllerId: Int, title: String) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_TRACK_TITLE_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueString1 = title
        service.post { service.messageFromNative(event) }
    }

    fun onTrackDurationChanged(address: ByteArray, mediaControllerId: Int, duration: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_TRACK_DURATION_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = duration
        service.post { service.messageFromNative(event) }
    }

    fun onTrackPositionChanged(address: ByteArray, mediaControllerId: Int, position: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_TRACK_POSITION_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = position
        service.post { service.messageFromNative(event) }
    }

    fun onPlaybackSpeedChanged(address: ByteArray, mediaControllerId: Int, speed: Byte) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_PLAYBACK_SPEED_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = speed.toInt()
        service.post { service.messageFromNative(event) }
    }

    fun onPlayingOrderChanged(address: ByteArray, mediaControllerId: Int, playingOrder: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_PLAYING_ORDER_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = playingOrder
        service.post { service.messageFromNative(event) }
    }

    fun onPlayingOrdersSupportedChanged(
        address: ByteArray,
        mediaControllerId: Int,
        playingOrders: Int,
    ) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_PLAYING_ORDERS_SUPPORTED_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = playingOrders
        service.post { service.messageFromNative(event) }
    }

    fun onSeekingSpeedChanged(address: ByteArray, mediaControllerId: Int, speed: Byte) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_SEEKING_SPEED_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = speed.toInt()
        service.post { service.messageFromNative(event) }
    }

    fun onMediaStateChanged(address: ByteArray, mediaControllerId: Int, state: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_MEDIA_STATE_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = state
        service.post { service.messageFromNative(event) }
    }

    fun onMediaControlResult(address: ByteArray, mediaControllerId: Int, opcode: Int, result: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_MEDIA_CONTROL_RESULT)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = opcode
        event.valueInt3 = result
        service.post { service.messageFromNative(event) }
    }

    fun onOpcodesSupportedChanged(address: ByteArray, mediaControllerId: Int, opcodes: Int) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_OPCODES_SUPPORTED_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = opcodes
        service.post { service.messageFromNative(event) }
    }

    fun onCurrentTrackSegmentsObjectIdChanged(
        address: ByteArray,
        mediaControllerId: Int,
        objectId: Long,
    ) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_CURRENT_TRACK_SEGMENTS_OBJECT_ID_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueLong1 = objectId
        service.post { service.messageFromNative(event) }
    }

    fun onCurrentTrackObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_CURRENT_TRACK_OBJECT_ID_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueLong1 = objectId
        service.post { service.messageFromNative(event) }
    }

    fun onNextTrackObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_NEXT_TRACK_OBJECT_ID_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueLong1 = objectId
        service.post { service.messageFromNative(event) }
    }

    fun onParentGroupObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_PARENT_GROUP_OBJECT_ID_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueLong1 = objectId
        service.post { service.messageFromNative(event) }
    }

    fun onCurrentGroupObjectIdChanged(address: ByteArray, mediaControllerId: Int, objectId: Long) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_CURRENT_GROUP_OBJECT_ID_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueLong1 = objectId
        service.post { service.messageFromNative(event) }
    }

    fun onMediaPlayerIconObjectIdChanged(
        address: ByteArray,
        mediaControllerId: Int,
        objectId: Long,
    ) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_MEDIA_PLAYER_ICON_OBJECT_ID_CHANGED)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueLong1 = objectId
        service.post { service.messageFromNative(event) }
    }

    fun onObjectDiscoveryComplete(
        address: ByteArray,
        mediaControllerId: Int,
        status: Int,
        flatMetadata: ByteArray?,
    ) {
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_OBJECT_DISCOVERY_COMPLETE)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = status
        event.valueByteArray1 = flatMetadata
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
        val event = McpStackEvent(McpStackEvent.EVENT_TYPE_OBJECT_READ_RESULT)
        event.device = getDevice(address)
        event.valueInt1 = mediaControllerId
        event.valueInt2 = status
        event.valueLong1 = objectId
        event.valueString1 = name
        event.valueUuid1 =
            if (typeUuidBytes != null && typeUuidBytes.size == 16) {
                val buffer = java.nio.ByteBuffer.wrap(typeUuidBytes)
                val mostSig = buffer.long
                val leastSig = buffer.long
                java.util.UUID(mostSig, leastSig)
            } else {
                null
            }
        event.valueInt3 = currentSize
        event.valueInt4 = properties
        event.valueByteArray1 = data
        service.post { service.messageFromNative(event) }
    }
}
