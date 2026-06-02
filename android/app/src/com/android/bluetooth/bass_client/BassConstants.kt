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

package com.android.bluetooth.bass_client

import android.os.ParcelUuid
import java.util.UUID

/** Broadcast Audio Scan Service constants class */
object BassConstants {
    @JvmField val BASS_UUID = UUID.fromString("0000184F-0000-1000-8000-00805F9B34FB")
    @JvmField
    val BASS_BCAST_AUDIO_SCAN_CTRL_POINT = UUID.fromString("00002BC7-0000-1000-8000-00805F9B34FB")
    @JvmField
    val BASS_BCAST_RECEIVER_STATE = UUID.fromString("00002BC8-0000-1000-8000-00805F9B34FB")
    @JvmField
    val CLIENT_CHARACTERISTIC_CONFIG = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    @JvmField val BASIC_AUDIO_UUID = ParcelUuid.fromString("00001851-0000-1000-8000-00805F9B34FB")
    @JvmField
    val PUBLIC_BROADCAST_UUID = ParcelUuid.fromString("00001856-0000-1000-8000-00805F9B34FB")

    const val INVALID_SYNC_HANDLE = -1
    const val PENDING_SYNC_HANDLE = -2
    const val INVALID_ADV_SID = -1
    const val INVALID_ADV_ADDRESS_TYPE = -1
    const val INVALID_ADV_INTERVAL = -1
    const val BROADCAST_ASSIST_ADDRESS_TYPE_PUBLIC = 0
    const val INVALID_SOURCE_ID = -1
    const val INVALID_PA_SYNC_VALUE = -1
    const val ADV_ADDRESS_DONT_MATCHES_EXT_ADV_ADDRESS = 0x00000001
    const val ADV_ADDRESS_DONT_MATCHES_SOURCE_ADV_ADDRESS = 0x00000002

    // types of command for select and add Broadcast source operations
    const val AUTO = 1
    const val USER = 2
    const val BASS_MAX_BYTES = 100

    // broadcast receiver state indices
    const val BCAST_RCVR_STATE_SRC_ID_IDX = 0
    const val BCAST_RCVR_STATE_SRC_ADDR_TYPE_IDX = 1
    const val BCAST_RCVR_STATE_SRC_ADDR_START_IDX = 2
    const val BCAST_RCVR_STATE_SRC_BCAST_ID_START_IDX = 9
    const val BCAST_RCVR_STATE_SRC_ADDR_SIZE = 6
    const val BCAST_RCVR_STATE_SRC_ADV_SID_IDX = 8
    const val BCAST_RCVR_STATE_PA_SYNC_IDX = 12
    const val BCAST_RCVR_STATE_ENC_STATUS_IDX = 13
    const val BCAST_RCVR_STATE_BADCODE_START_IDX = 14
    const val BCAST_RCVR_STATE_BADCODE_SIZE = 16
    const val BCAST_RCVR_STATE_BIS_SYNC_SIZE = 4

    // BIS_Sync State value
    const val BCAST_RCVR_STATE_BIS_SYNC_NOT_SYNC_TO_BIS = 0x00000000L
    const val BCAST_RCVR_STATE_BIS_SYNC_FAILED_SYNC_TO_BIG = 0xFFFFFFFFL

    // 30 secs time out for all gatt writes
    const val GATT_TXN_TIMEOUT_MS = 30000
    const val SOURCE_OPERATION_TIMEOUT_MS = 3000

    // 2 secs time out achieving psync
    const val PSYNC_TIMEOUT = 200
    const val PIN_CODE_CMD_LEN = 18
    const val CONNECT_TIMEOUT_MS = 30000

    // broadcast name AD type and length
    const val BCAST_NAME_AD_TYPE = 0x30
    const val BCAST_NAME_LEN_MIN = 4
    const val BCAST_NAME_LEN_MAX = 32

    // PA_Sync parameter value in BASS operations
    const val PA_SYNC_DO_NOT_SYNC = 0x00
    const val PA_SYNC_PAST_AVAILABLE = 0x01
    const val PA_SYNC_PAST_NOT_AVAILABLE = 0x02

    // BIS_Sync parameter value in BASS operations
    const val BIS_SYNC_DO_NOT_SYNC_TO_BIS = 0x00000000L
    const val BIS_SYNC_NO_PREFERENCE = 0xFFFFFFFFL

    const val FLAG_SYNC_PA = 1 shl 0
    const val FLAG_SYNC_BIS_CHANNEL_PREFERENCE = 1 shl 1

    // Encryption state
    const val ENCRYPTED = 1
    const val NOT_ENCRYPTED = 2
}
