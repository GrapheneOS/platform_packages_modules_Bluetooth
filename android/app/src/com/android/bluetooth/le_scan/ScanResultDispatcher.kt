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
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH
import android.net.MacAddress
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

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

    /** Checks if the scan is not all matches or all matches auto batch scan. */
    fun checkNotAllMatches(callbackType: Int, client: ScanClient): Boolean {
        if (
            !(callbackType == CALLBACK_TYPE_ALL_MATCHES ||
                callbackType == CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH)
        ) {
            notAllMatches.add(client)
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
    data class Key(val advData: ByteArray, val eventType: Int) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Key) return false
            if (eventType != other.eventType) return false
            return advData.contentEquals(other.advData)
        }

        override fun hashCode(): Int {
            var result = advData.contentHashCode()
            result = 31 * result + eventType
            return result
        }
    }

    val key: Key
        get() = Key(advData, eventType)

    /**
     * Reconstructs a ScanResult based on the client settings (legacy vs non-legacy). Parsed
     * ScanRecord is cached to avoid expensive reparsing.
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

class ScanResultDispatcher(private val adapterService: AdapterService) {
    // Registry of buffers, indexed by device address.
    private val scanResultBufferRegistry =
        mutableMapOf<String, LinkedHashMap<RawScanResult.Key, RawScanResult>>()

    fun cleanup() {
        scanResultBufferRegistry.clear()
    }

    /**
     * Records a new raw scan result.
     *
     * @return true if this device is considered "newly" discovered (not seen in recent threshold).
     */
    fun recordRawScanResult(result: RawScanResult) {
        val freshnessLimit = result.timestampMs.milliseconds - SCAN_RESULT_FRESHNESS
        val address = result.address

        val activeBuffer = scanResultBufferRegistry.getOrPut(address) { LinkedHashMap() }

        // Prune stale results for this specific device before adding the new one
        pruneStaleResultsForDevice(activeBuffer, freshnessLimit)

        // Deduplication: remove existing item with same key (advData)
        activeBuffer.remove(result.key)

        if (activeBuffer.size >= MAX_BUFFER_SIZE) {
            val firstKey = activeBuffer.keys.first()
            activeBuffer.remove(firstKey)
        }
        activeBuffer[result.key] = result
    }

    fun getIsNewDevice(result: RawScanResult): Boolean {
        val activeBuffer = scanResultBufferRegistry[result.address] ?: return true
        val activeBufferIterator = activeBuffer.reversed().values.iterator()
        val mostRecentResult =
            if (activeBufferIterator.hasNext()) activeBufferIterator.next() else null

        // A SCAN_RSP is part of the same discovery event as its preceding ADV_IND.
        // If the immediate previous result is the accompanying ADV_IND, we want to
        // skip it to evaluate the true historical record prior to this discovery.
        val isAccompanyingAdvInd =
            mostRecentResult != null &&
                !mostRecentResult.isScanResponse &&
                (result.timestampMs - mostRecentResult.timestampMs).milliseconds <=
                    MAX_SCAN_RESPONSE_GAP

        val lastHistoricalResult =
            if (result.isScanResponse && isAccompanyingAdvInd) {
                if (activeBufferIterator.hasNext()) activeBufferIterator.next() else null
            } else {
                mostRecentResult
            }

        val knownDeviceThreshold = result.timestampMs.milliseconds - KNOWN_DEVICE_THRESHOLD
        return lastHistoricalResult == null ||
            lastHistoricalResult.timestampMs.milliseconds < knownDeviceThreshold
    }

    private fun pruneStaleResultsForDevice(
        deviceBuffer: LinkedHashMap<RawScanResult.Key, RawScanResult>,
        freshnessLimit: Duration,
    ) {
        val it = deviceBuffer.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (entry.value.timestampMs.milliseconds < freshnessLimit) {
                it.remove()
            } else {
                break
            }
        }
    }

    /** Dispatches pending intents for the client with back-off mechanism. */
    fun dispatchPendingIntentsWithBackOff(
        client: ScanClient,
        currentTime: Duration,
        isNewDiscovery: Boolean,
        isMsftAdvMonitorEnabled: Boolean,
        isScreenOn: Boolean,
        validator: ScanResultValidator,
        sendResultsByPendingIntent: (List<ScanResult>) -> Unit,
    ) {
        val triggerBackOff = client.triggerBackOff
        val previousSendTime = client.previousSendTime
        val nextDispatchAllowedAt = previousSendTime + triggerBackOff

        // Only dispatch if it is a new discovery, the screen is on, or the back-off period has
        // passed
        if (!isNewDiscovery && !isScreenOn && currentTime < nextDispatchAllowedAt) {
            return
        }

        // Clean up registry globally before collecting results
        removeStaleResults(currentTime - SCAN_RESULT_FRESHNESS)

        val matchedResults = mutableListOf<ScanResult>()

        for (deviceBuffer in scanResultBufferRegistry.values) {
            val deviceBufferIterator = deviceBuffer.reversed().values.iterator()
            while (deviceBufferIterator.hasNext()) {
                val rawResult = deviceBufferIterator.next()
                if (rawResult.timestampMs.milliseconds <= previousSendTime) break

                val processedResult =
                    getProcessedResultForClient(
                        client,
                        rawResult,
                        isMsftAdvMonitorEnabled,
                        validator,
                    ) ?: continue

                // Insert at index 0 and push the newest elements back since we reverse traverse
                // the device buffer
                matchedResults.add(0, processedResult)
            }
        }

        client.previousSendTime = currentTime
        if (matchedResults.isNotEmpty()) {
            sendResultsByPendingIntent(matchedResults)
            if (isNewDiscovery) {
                client.triggerBackOff = TRIGGER_BACKOFF_1ST
            }
            if (!isScreenOn) {
                client.triggerBackOff = calculateNextBackOff(client.triggerBackOff, currentTime)
            }
            Log.d(
                TAG,
                "Dispatching ${matchedResults.size} PI results for $client uid=${client.appUid} " +
                    "(isNewDiscovery=$isNewDiscovery, backoff=${client.triggerBackOff})",
            )
        }
    }

    private fun getProcessedResultForClient(
        client: ScanClient,
        rawResult: RawScanResult,
        isMsftAdvMonitorEnabled: Boolean,
        validator: ScanResultValidator,
    ): ScanResult? {
        val scanResult =
            rawResult.toScanResult(adapterService, client, isMsftAdvMonitorEnabled, validator)
                ?: return null

        if (validator.checkLocationDenyList(adapterService, client, scanResult)) {
            return null
        }

        val permittedResult =
            checkPermissionAndSanitize(adapterService, client, scanResult)
                ?: run {
                    validator.noPermission.add(client)
                    return null
                }

        return if (matchesFilters(client, permittedResult, rawResult.originalAddress)) {
            permittedResult
        } else {
            validator.noFilterMatched.add(client)
            null
        }
    }

    private fun removeStaleResults(freshnessLimit: Duration) {
        val it = scanResultBufferRegistry.values.iterator()
        while (it.hasNext()) {
            val buffer = it.next()
            pruneStaleResultsForDevice(buffer, freshnessLimit)
            if (buffer.isEmpty()) it.remove()
        }
    }

    private fun calculateNextBackOff(currentBackOff: Duration, currentTime: Duration): Duration {
        if (currentBackOff == TRIGGER_BACKOFF_1ST) {
            return TRIGGER_BACKOFF_2ND
        }
        if (currentBackOff == TRIGGER_BACKOFF_2ND) {
            return TRIGGER_BACKOFF_3RD
        }
        // For TRIGGER_BACKOFF_3RD or any dynamically calculated minute-alignment values,
        // we align to the next whole-minute boundary.
        val currentMs = currentTime.inWholeMilliseconds
        val nextMinuteMs = (currentMs / 60_000L + 1) * 60_000L
        return (nextMinuteMs - currentMs).milliseconds
    }

    companion object {
        private const val MAX_BUFFER_SIZE = 100

        val TRIGGER_BACKOFF_1ST = Duration.ZERO
        val TRIGGER_BACKOFF_2ND = 15.seconds
        val TRIGGER_BACKOFF_3RD = 30.seconds
        val SCAN_RESULT_FRESHNESS = 2.minutes
        val KNOWN_DEVICE_THRESHOLD = 30.seconds
        val MAX_SCAN_RESPONSE_GAP = 1.seconds

        const val ET_LEGACY_MASK = 0x10
        const val ET_SCANNABLE_MASK = 0x02
        const val ET_SCAN_RESPONSE_MASK = 0x08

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
            return (eventType and ET_SCANNABLE_MASK) != 0 &&
                !isScanResponse &&
                !isMsftAdvMonitorEnabled
        }

        // Check if a scan record matches a specific filters or original address (defaults to
        // `null`)
        fun matchesFilters(
            client: ScanClient,
            scanResult: ScanResult,
            originalAddress: String? = null,
        ): Boolean {
            val settings = client.settings
            if (scanResult.rssi < settings.rssiThreshold) {
                return false
            }
            if (!client.isFiltered) {
                // TODO: Do we really wanna return true here?
                return true
            }
            for (filter in client.filters) {
                // Need to check the filter matches, and the originalAddress without changing the
                // API
                if (filter.matches(scanResult)) {
                    return true
                }
                if (
                    originalAddress != null &&
                        originalAddress.equals(filter.deviceAddress, ignoreCase = true) &&
                        filter.matchesWithoutAddress(scanResult)
                ) {
                    return true
                }
            }
            return false
        }

        private fun isAssociatedDevice(client: ScanClient, device: BluetoothDevice) =
            client.associatedDevices.any { it.equals(device.address, ignoreCase = true) }
    }
}
