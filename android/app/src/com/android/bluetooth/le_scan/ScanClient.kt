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
import java.util.Objects
import kotlin.time.Duration

/** Helper class identifying a client that has requested LE scan results. */
class ScanClient(val app: ScannerApp.Registered) {
    val appScanStats = app.appScanStats
    val appUid = app.uid
    val scannerId = app.scannerId
    val settings = app.settings
    val requestedScanMode = settings.scanMode
    val filters = app.filters
    val userHandle = app.userHandle
    val hasLocationPermission = app.hasLocationPermission
    val isEligibleForSanitizedExposureNotification = app.eligibleForSanitizedExposureNotification
    val hasNetworkSettingsPermission = app.hasNetworkSettingsPermission
    val hasNetworkSetupWizardPermission = app.hasNetworkSetupWizardPermission
    val hasScanWithoutLocationPermission = app.hasScanWithoutLocationPermission
    val hasDisavowedLocation = app.hasDisavowedLocation
    val associatedDevices = app.associatedDevices

    var adjustedScanMode = settings.scanMode

    /**
     * Determines if the scan qualifies for "Filtered" status.
     *
     * Hierarchy of Enforcement:
     * 1. TODO(b/507764599): anyEmptyFilterMeansUnfiltered: Strict policy. If a single filter is
     *    empty, the whole scan is unfiltered; Preventing apps from bypassing restrictions
     * 2. TODO(b/461650493): treatEmptyFiltersAsUnfiltered: Moderate policy. Scan is filtered if at
     *    least one valid filter exists.
     * 3. Legacy: Scan is filtered if the list is not empty.
     */
    val isFiltered: Boolean
        get() =
            when {
                Flags.anyEmptyFilterMeansUnfiltered() -> {
                    filters.isNotEmpty() && !hasAnEmptyFilter
                }
                else -> {
                    if (Flags.treatEmptyFiltersAsUnfiltered()) {
                        hasNonEmptyFilters
                    } else {
                        filters.isNotEmpty()
                    }
                }
            }

    // TODO(b/461650493) inline within the above `val isFiltered` on flag cleanup
    // A valid filter need at least one field not empty
    val hasNonEmptyFilters = filters.any { !it.isAllFieldsEmpty }

    // TODO(b/507764599) inline within the above `val isFiltered` on flag cleanup
    val hasAnEmptyFilter: Boolean
        get() = filters.any { it.isAllFieldsEmpty }

    var started = false
    var appDied = false
    var startUseAllowanceTimestamp: Long? = null

    var triggerBackOff = Duration.ZERO
    var previousSendTime = Duration.ZERO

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
        "Client(${appScanStats.name}, $scannerId, mode[${ScanMode(requestedScanMode)}" +
            ", used=${ScanMode(adjustedScanMode)}])"

    /**
     * Update scan settings with the new scan mode.
     *
     * @return true if scan settings are updated, false otherwise.
     */
    fun updateScanMode(newScanMode: Int): Boolean {
        if (adjustedScanMode == newScanMode) {
            return false
        }

        adjustedScanMode = newScanMode
        return true
    }

    val isInternal: Boolean
        get() = app.type is ScannerApp.Type.Callback.Internal

    val isPendingIntentScan: Boolean
        get() = app.type is ScannerApp.Type.PendingIntent

    val isBatch: Boolean
        get() = settings.isBatchScan()

    val isFirstMatch: Boolean
        get() = (settings.callbackType and ScanSettings.CALLBACK_TYPE_FIRST_MATCH) != 0

    val isMatchLost: Boolean
        get() = (settings.callbackType and ScanSettings.CALLBACK_TYPE_MATCH_LOST) != 0

    val isAllMatchesAutoBatch: Boolean
        get() = settings.callbackType == ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH

    val isOpportunistic: Boolean
        get() = adjustedScanMode == SCAN_MODE_OPPORTUNISTIC
}
