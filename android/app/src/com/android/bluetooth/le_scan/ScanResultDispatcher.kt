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

package com.android.bluetooth.le_scan

import android.bluetooth.BluetoothDevice
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.net.MacAddress
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import kotlin.time.Duration.Companion.milliseconds

private const val TAG = ScanUtil.TAG_PREFIX + "ScanResultDispatcher"

/** Tracks reasons why scan results were filtered out for specific clients. */
data class ScanResultValidator(
    val scanTypeMismatch: MutableList<ScanClient> = mutableListOf(),
    val legacyScanNonLegacyResult: MutableList<ScanClient> = mutableListOf(),
    val locationDenyList: MutableList<ScanClient> = mutableListOf(),
    val noPermission: MutableList<ScanClient> = mutableListOf(),
    val noFilterMatched: MutableList<ScanClient> = mutableListOf(),
    val notAllMatches: MutableList<ScanClient> = mutableListOf(),
) {
    fun logIfPresent(tag: String) {
        if (scanTypeMismatch.isNotEmpty()) {
            Log.v(tag, "Scan type mismatch for $scanTypeMismatch; Skip")
        }
        if (legacyScanNonLegacyResult.isNotEmpty()) {
            Log.v(tag, "Legacy scan, non legacy result for $legacyScanNonLegacyResult; Skip")
        }
        if (locationDenyList.isNotEmpty()) {
            Log.i(tag, "Location deny list for $locationDenyList; Skip")
        }
        if (noPermission.isNotEmpty()) {
            Log.v(tag, "No permission for $noPermission; Skip")
        }
        if (noFilterMatched.isNotEmpty()) {
            Log.v(tag, "No filter match for $noFilterMatched; Skip")
        }
        if (notAllMatches.isNotEmpty()) {
            Log.v(tag, "Not CALLBACK_TYPE_ALL_MATCHES for $notAllMatches; Skip")
        }
    }

    /** Checks if the scan type (active/passive) matches the advertisement properties. */
    fun checkScanTypeMismatch(
        client: ScanClient,
        isScanResponse: Boolean,
        requiresScanResponse: Boolean,
    ): Boolean {
        val settings = client.settings
        if (
            (settings.scanType == ScanSettings.SCAN_TYPE_ACTIVE && requiresScanResponse) ||
                (settings.scanType == ScanSettings.SCAN_TYPE_PASSIVE && isScanResponse)
        ) {
            scanTypeMismatch.add(client)
            return true
        }
        return false
    }

    /** Checks if the scan is legacy but the result is non-legacy. */
    fun checkLegacyMismatch(client: ScanClient, eventType: Int): Boolean {
        val settings = client.settings
        if (settings.legacy && (eventType and ScanResultDispatcher.ET_LEGACY_MASK) == 0) {
            legacyScanNonLegacyResult.add(client)
            return true
        }
        return false
    }

    /** Checks if the client has location disavowed and the result is in the location deny list. */
    fun checkLocationDenyList(
        adapterService: AdapterService,
        client: ScanClient,
        scanResult: ScanResult,
    ): Boolean {
        if (client.hasDisavowedLocation && isLocationDenyListed(adapterService, scanResult)) {
            locationDenyList.add(client)
            return true
        }
        return false
    }

    companion object {
        fun isLocationDenyListed(adapterService: AdapterService, scanResult: ScanResult): Boolean {
            val parsedAddress = MacAddress.fromString(scanResult.device.address)
            if (adapterService.locationDenylistMac.test(parsedAddress.toByteArray())) {
                Log.v(TAG, "Skipping device matching denylist: ${scanResult.device}")
                return true
            }
            val scanRecord = scanResult.scanRecord
            if (
                scanRecord != null &&
                    scanRecord.matchesAnyField(adapterService.locationDenylistAdvertisingData)
            ) {
                Log.v(TAG, "Skipping data matching denylist: $scanRecord")
                return true
            }
            return false
        }
    }
}

// TODO(b/519571327): Remove ArrayInDataClass suppression
@Suppress("ArrayInDataClass")
data class RawScanResult(
    val eventType: Int,
    val addressType: Int,
    val address: String,
    val primaryPhy: Int,
    val secondaryPhy: Int,
    val advertisingSid: Int,
    val txPower: Int,
    val rssi: Int,
    val periodicAdvInt: Int,
    val advData: ByteArray,
    val originalAddress: String,
    val timestampMs: Long,
    val isDeferred: Boolean = false,
) {
    private val legacyScanRecord: ScanRecord by lazy {
        ScanRecord.parseFromBytes(advData.copyOf(62))
    }

    private val fullScanRecord: ScanRecord by lazy { ScanRecord.parseFromBytes(advData) }

    val isScanResponse: Boolean
        get() = (eventType and ScanResultDispatcher.ET_SCAN_RESPONSE_MASK) != 0

    // Wrapper class to enable content-based equality for ByteArray in Map keys
    data class Key(val advData: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Key) return false
            return advData.contentEquals(other.advData)
        }

        override fun hashCode(): Int = advData.contentHashCode()
    }

    val key: Key
        get() = Key(advData)

    /**
     * Reconstructs a ScanResult based on the client settings (legacy vs non-legacy). Parsed
     * ScanRecord is cached to avoid expensive re-parsing.
     */
    fun toScanResult(
        adapterService: AdapterService,
        client: ScanClient,
        isMsftAdvMonitorEnabled: Boolean,
        validator: ScanResultValidator,
    ): ScanResult? {
        val isScanResponseOrDeferred = isScanResponse || isDeferred
        val requiresScanResponse =
            ScanResultDispatcher.requiresScanResponse(
                eventType,
                isScanResponseOrDeferred,
                isMsftAdvMonitorEnabled,
            )

        if (
            validator.checkScanTypeMismatch(client, isScanResponseOrDeferred, requiresScanResponse)
        ) {
            return null
        }

        if (validator.checkLegacyMismatch(client, eventType)) {
            return null
        }

        val device = adapterService.getRemoteDevice(address, addressType)

        return ScanResult(
            device,
            eventType,
            primaryPhy,
            secondaryPhy,
            advertisingSid,
            txPower,
            rssi,
            periodicAdvInt,
            if (client.settings.legacy) legacyScanRecord else fullScanRecord,
            timestampMs.milliseconds.inWholeNanoseconds,
        )
    }
}

object ScanResultDispatcher {
    const val ET_SCANNABLE_MASK = 0x02
    const val ET_SCAN_RESPONSE_MASK = 0x08
    const val ET_LEGACY_MASK = 0x10

    fun isAssociatedDevice(client: ScanClient, device: BluetoothDevice): Boolean {
        return client.associatedDevices.any { it.equals(device.address, ignoreCase = true) }
    }

    fun checkPermissionAndSanitize(
        adapterService: AdapterService,
        client: ScanClient,
        scanResult: ScanResult,
    ): ScanResult? {
        val hasPermission =
            ScanUtil.hasScanResultPermission(adapterService, client) ||
                isAssociatedDevice(client, scanResult.device)
        if (hasPermission) {
            return scanResult
        }
        if (client.isEligibleForSanitizedExposureNotification) {
            val scanRecord = scanResult.scanRecord
            if (scanRecord != null) {
                val sanitized =
                    ScanUtil.getSanitizedExposureNotification(scanRecord, scanResult.rssi)
                if (sanitized != null) {
                    return sanitized
                }
            }
        }
        return null
    }

    fun requiresScanResponse(
        eventType: Int,
        isScanResponse: Boolean,
        isMsftAdvMonitorEnabled: Boolean,
    ): Boolean {
        return (eventType and ET_SCANNABLE_MASK) != 0 && !isScanResponse && !isMsftAdvMonitorEnabled
    }
}
