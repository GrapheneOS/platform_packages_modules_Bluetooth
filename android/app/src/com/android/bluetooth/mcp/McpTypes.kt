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

const val GMCS_ID = 0
const val PROVIDER_AUTHORITY = "com.android.bluetooth.mcp.provider"
const val SHARED_IMAGES_DIR = "mcp_client_shared_images"

enum class MediaState(val value: Int) {
    INACTIVE(0x00),
    PLAYING(0x01),
    PAUSED(0x02),
    SEEKING(0x03);

    companion object {
        @JvmField val STATE_MIN = INACTIVE
        @JvmField val STATE_MAX = SEEKING

        @JvmStatic
        fun fromInt(value: Int): MediaState {
            return entries.firstOrNull { it.value == value } ?: INACTIVE
        }

        @JvmStatic
        fun toString(value: Int): String {
            return when (value) {
                0x00 -> "INACTIVE(0x00)"
                0x01 -> "PLAYING(0x01)"
                0x02 -> "PAUSED(0x02)"
                0x03 -> "SEEKING(0x03)"
                else -> "UNKNOWN(0x" + Integer.toHexString(value) + ")"
            }
        }
    }
}

enum class PlayingOrder(val value: Int) {
    SINGLE_ONCE(0x01),
    SINGLE_REPEAT(0x02),
    IN_ORDER_ONCE(0x03),
    IN_ORDER_REPEAT(0x04),
    OLDEST_ONCE(0x05),
    OLDEST_REPEAT(0x06),
    NEWEST_ONCE(0x07),
    NEWEST_REPEAT(0x08),
    SHUFFLE_ONCE(0x09),
    SHUFFLE_REPEAT(0x0A);

    companion object {
        @JvmStatic
        fun fromInt(value: Int): PlayingOrder? {
            return entries.firstOrNull { it.value == value }
        }
    }
}

enum class MediaControlResult(val value: Int) {
    SUCCESS(0x01),
    OPCODE_NOT_SUPPORTED(0x02),
    MEDIA_PLAYER_INACTIVE(0x03),
    COMMAND_CANNOT_BE_COMPLETED(0x04);

    companion object {
        @JvmStatic
        fun fromInt(value: Int): MediaControlResult? {
            return entries.firstOrNull { it.value == value }
        }
    }
}

enum class McpOpcode(val value: Int, val supportedOpcodeBit: Int) {
    PLAY(0x01, 0),
    PAUSE(0x02, 1),
    FAST_REWIND(0x03, 2),
    FAST_FORWARD(0x04, 3),
    STOP(0x05, 4),
    MOVE_RELATIVE(0x10, 5),
    PREVIOUS_SEGMENT(0x20, 6),
    NEXT_SEGMENT(0x21, 7),
    FIRST_SEGMENT(0x22, 8),
    LAST_SEGMENT(0x23, 9),
    GOTO_SEGMENT(0x24, 10),
    PREVIOUS_TRACK(0x30, 11),
    NEXT_TRACK(0x31, 12),
    FIRST_TRACK(0x32, 13),
    LAST_TRACK(0x33, 14),
    GOTO_TRACK(0x34, 15),
    PREVIOUS_GROUP(0x40, 16),
    NEXT_GROUP(0x41, 17),
    FIRST_GROUP(0x42, 18),
    LAST_GROUP(0x43, 19),
    GOTO_GROUP(0x44, 20),
}

enum class ServiceStatus {
    OK,
    INVALID_FEATURE_FLAGS,
    SERVICE_UNAVAILABLE,
    UNKNOWN_ERROR,
}

enum class PlayerStateField {
    PLAYBACK_STATE,
    PLAYBACK_SPEED,
    SEEKING_SPEED,
    PLAYING_ORDER,
    TRACK_POSITION,
    PLAYER_NAME,
    ICON_URL,
    ICON_OBJ_ID,
    PLAYING_ORDER_SUPPORTED,
    OPCODES_SUPPORTED,
    TRACK_TITLE,
    TRACK_DURATION,
}

enum class OtsTransferStatus(val value: Int) {
    SUCCESS(0x00),
    UNSUPPORTED_FEATURES(0x01),
    BUSY(0x02),
    READ_FAILED(0x03);

    companion object {
        @JvmStatic
        fun fromInt(value: Int): OtsTransferStatus {
            return entries.firstOrNull { it.value == value } ?: READ_FAILED
        }
    }
}

enum class OtsObjectType(val value: Int) {
    TRACK(0x00),
    GROUP(0x01);

    companion object {
        @JvmStatic
        fun fromInt(value: Int): OtsObjectType {
            return entries.firstOrNull { it.value == value } ?: TRACK
        }
    }
}

val UUID_UNSPECIFIED_OBJECT_TYPE = java.util.UUID.fromString("00002ACA-0000-1000-8000-00805F9B34FB")
val UUID_DIRECTORY_LISTING_OBJECT_TYPE =
    java.util.UUID.fromString("00002ACB-0000-1000-8000-00805F9B34FB")
val UUID_MEDIA_PLAYER_ICON_OBJECT_TYPE =
    java.util.UUID.fromString("00002BA9-0000-1000-8000-00805F9B34FB")
val UUID_TRACK_SEGMENT_OBJECT_TYPE =
    java.util.UUID.fromString("00002BAA-0000-1000-8000-00805F9B34FB")
val UUID_TRACK_OBJECT_TYPE = java.util.UUID.fromString("00002BAB-0000-1000-8000-00805F9B34FB")
val UUID_GROUP_OBJECT_TYPE = java.util.UUID.fromString("00002BAC-0000-1000-8000-00805F9B34FB")
