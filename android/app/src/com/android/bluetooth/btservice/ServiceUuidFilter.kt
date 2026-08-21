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

package com.android.bluetooth.btservice

import android.bluetooth.BluetoothUuid
import android.os.ParcelUuid
import com.android.bluetooth.hid.HidHostService
import java.util.UUID

/**
 * Filter for Bluetooth Service UUIDs discovered during service discovery.
 *
 * Replicates the native UUID filtering logic from btif_dm.cc:
 * - LE service discovery results are filtered by [isInterestingLe], matching
 *   [btif_is_interesting_le_service].
 * - BR/EDR service discovery results are filtered by [isInterestingBrEdr], matching
 *   [btif_on_service_discovery_results].
 */
object ServiceUuidFilter {
    private val ZERO_UUID = UUID(0L, 0L)

    private val LE_MIDI = ParcelUuid.fromString("03B80E5A-EDE8-4B33-A751-6CE34EC4C700")

    /**
     * Standard LE profile services to expose. Replicates the native btif_is_interesting_le_service
     * filter in btif_dm.cc (assuming all feature flags are enabled).
     */
    private val INTERESTING_LE_SERVICES: Set<ParcelUuid> =
        setOf(
            // Input / HID
            BluetoothUuid.HOGP,
            HidHostService.ANDROID_HEADTRACKER_UUID,
            // Hearing Aid / Access
            BluetoothUuid.HEARING_AID,
            BluetoothUuid.HAS,
            // LE Audio & Profiles
            BluetoothUuid.LE_AUDIO,
            BluetoothUuid.VOLUME_CONTROL,
            BluetoothUuid.COORDINATED_SET,
            BluetoothUuid.GENERIC_MEDIA_CONTROL,
            BluetoothUuid.BATTERY,
            BluetoothUuid.BASS,
            BluetoothUuid.GMAP,
            LE_MIDI,
        )

    private fun isIgnored(uuid: ParcelUuid): Boolean {
        return uuid == BluetoothUuid.BASE_UUID || uuid.uuid == ZERO_UUID
    }

    /**
     * Checks if a UUID discovered over BR/EDR (SDP) is valid to be exposed.
     *
     * In the legacy native stack (btif_on_service_discovery_results), all non-empty and non-base
     * UUIDs (including standard profiles and custom 128-bit vendor SDP records) are kept.
     */
    fun isInterestingBrEdr(uuid: ParcelUuid): Boolean {
        return !isIgnored(uuid)
    }

    /**
     * Checks if a UUID discovered over LE (GATT) is considered an interesting service UUID.
     *
     * In the legacy native stack (btif_is_interesting_le_service), only standard platform LE
     * profile services are kept; generic GATT services (GAP, GATT, DIS) and arbitrary vendor GATT
     * services are dropped.
     */
    fun isInterestingLe(uuid: ParcelUuid): Boolean {
        if (isIgnored(uuid)) {
            return false
        }
        return INTERESTING_LE_SERVICES.contains(uuid)
    }
}
