/*
 * Copyright (C) 2025 The Android Open Source Project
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

import android.bluetooth.le.ScanSettings
import android.bluetooth.le.ScanSettings.SCAN_MODE_OPPORTUNISTIC
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.ScanUtil.toBuilder
import java.util.Objects

/** Helper class identifying a client that has requested LE scan results. */
class ScanClient(private val app: ScannerApp, val isInternal: Boolean = false) {
    val appScanStats = app.appScanStats
    val appUid = app.uid
    val scannerId = app.scannerId
    val requestedScanMode = app.settings.scanMode
    val filters = app.filters
    val userHandle = app.userHandle
    val hasLocationPermission = app.hasLocationPermission
    val isEligibleForSanitizedExposureNotification = app.eligibleForSanitizedExposureNotification
    val hasNetworkSettingsPermission = app.hasNetworkSettingsPermission
    val hasNetworkSetupWizardPermission = app.hasNetworkSetupWizardPermission
    val hasScanWithoutLocationPermission = app.hasScanWithoutLocationPermission
    val hasDisavowedLocation = app.hasDisavowedLocation
    val associatedDevices = app.associatedDevices

    var adjustedSettings = app.settings // TODO: Remove in favor of a simple int: `assignedScanMode`

    val isFiltered: Boolean
        get() =
            if (Flags.treatEmptyFiltersAsUnfiltered()) hasNonEmptyFilters else filters.isNotEmpty()

    // TODO(b/461650493) inline within the above `val isFiltered` on flag cleanup
    // A valid filter need at least one field not empty
    val hasNonEmptyFilters = filters.any { !it.isAllFieldsEmpty }

    var started = false
    var appDied = false
    var startUseAllowanceTimestamp: Long? = null

    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other !is ScanClient) {
            return false
        }
        return scannerId == other.scannerId
    }

    override fun hashCode(): Int {
        return Objects.hash(scannerId)
    }

    override fun toString() =
        "ScanClient(${appScanStats.name}, $scannerId, mode[${ScanMode(requestedScanMode)}" +
            ", used=${ScanMode(adjustedSettings.scanMode)}])"

    /**
     * Update scan settings with the new scan mode.
     *
     * @return true if scan settings are updated, false otherwise.
     */
    fun updateScanMode(newScanMode: Int): Boolean {
        if (adjustedSettings.scanMode == newScanMode) {
            return false
        }

        adjustedSettings = adjustedSettings.toBuilder().setScanMode(newScanMode).build()
        return true
    }

    val isPendingIntentScan: Boolean
        get() = app.type is ScannerApp.Type.PendingIntent

    val isAllMatchesAutoBatch: Boolean
        get() = adjustedSettings.callbackType == ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH

    val isBatch: Boolean
        get() = adjustedSettings.isBatchScan()

    val isFirstMatch: Boolean
        get() = (adjustedSettings.callbackType and ScanSettings.CALLBACK_TYPE_FIRST_MATCH) != 0

    val isOpportunistic: Boolean
        get() = adjustedSettings.scanMode == SCAN_MODE_OPPORTUNISTIC
}
