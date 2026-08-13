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

import android.bluetooth.BluetoothDevice
import java.util.UUID

sealed interface McpStackEvent {
    val device: BluetoothDevice

    data class Discovered(override val device: BluetoothDevice) : McpStackEvent

    sealed interface PlayerEvent : McpStackEvent {
        val mediaControllerId: Int
    }

    data class MediaPlayerNameChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val name: String,
    ) : PlayerEvent

    data class TrackChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
    ) : PlayerEvent

    data class TrackTitleChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val title: String,
    ) : PlayerEvent

    data class TrackDurationChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val duration: Int,
    ) : PlayerEvent

    data class TrackPositionChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val position: Int,
    ) : PlayerEvent

    data class PlaybackSpeedChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val speed: Int,
    ) : PlayerEvent

    data class PlayingOrderChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val playingOrder: Int,
    ) : PlayerEvent

    data class PlayingOrdersSupportedChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val playingOrders: Int,
    ) : PlayerEvent

    data class SeekingSpeedChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val speed: Int,
    ) : PlayerEvent

    data class MediaStateChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val state: Int,
    ) : PlayerEvent

    data class MediaControlResult(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val opcode: Int,
        val result: Int,
    ) : PlayerEvent

    data class OpcodesSupportedChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val opcodes: Int,
    ) : PlayerEvent

    data class CurrentTrackSegmentsObjectIdChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val objectId: Long,
    ) : PlayerEvent

    data class CurrentTrackObjectIdChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val objectId: Long,
    ) : PlayerEvent

    data class NextTrackObjectIdChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val objectId: Long,
    ) : PlayerEvent

    data class ParentGroupObjectIdChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val objectId: Long,
    ) : PlayerEvent

    data class CurrentGroupObjectIdChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val objectId: Long,
    ) : PlayerEvent

    data class MediaPlayerIconObjectIdChanged(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val objectId: Long,
    ) : PlayerEvent

    data class ObjectDiscoveryComplete(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val status: Int,
        val flatMetadata: ByteArray?,
    ) : PlayerEvent {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as ObjectDiscoveryComplete

            if (device != other.device) return false
            if (mediaControllerId != other.mediaControllerId) return false
            if (status != other.status) return false
            if (!flatMetadata.contentEquals(other.flatMetadata)) return false

            return true
        }

        override fun hashCode(): Int {
            var result = device.hashCode()
            result = 31 * result + mediaControllerId
            result = 31 * result + status
            result = 31 * result + (flatMetadata?.contentHashCode() ?: 0)
            return result
        }
    }

    data class ObjectReadResult(
        override val device: BluetoothDevice,
        override val mediaControllerId: Int,
        val status: Int,
        val objectId: Long,
        val name: String?,
        val typeUuid: UUID?,
        val currentSize: Int,
        val properties: Int,
        val data: ByteArray?,
    ) : PlayerEvent {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as ObjectReadResult

            if (device != other.device) return false
            if (mediaControllerId != other.mediaControllerId) return false
            if (status != other.status) return false
            if (objectId != other.objectId) return false
            if (name != other.name) return false
            if (typeUuid != other.typeUuid) return false
            if (currentSize != other.currentSize) return false
            if (properties != other.properties) return false
            if (!data.contentEquals(other.data)) return false

            return true
        }

        override fun hashCode(): Int {
            var result = device.hashCode()
            result = 31 * result + mediaControllerId
            result = 31 * result + status
            result = 31 * result + objectId.hashCode()
            result = 31 * result + (name?.hashCode() ?: 0)
            result = 31 * result + (typeUuid?.hashCode() ?: 0)
            result = 31 * result + currentSize
            result = 31 * result + properties
            result = 31 * result + (data?.contentHashCode() ?: 0)
            return result
        }
    }
}
