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

import android.app.PendingIntent
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.os.BatteryStatsManager
import android.os.UserHandle
import android.os.WorkSource
import com.android.bluetooth.Util.appNameOrUnknown
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.util.Column
import com.android.bluetooth.util.TimeProvider
import com.android.bluetooth.util.WorkSourceUtil
import com.android.bluetooth.util.indent
import com.android.bluetooth.util.toTable
import java.util.UUID

private const val TAG = ScanUtil.TAG_PREFIX + "ScannerMap"

/** List of our registered scanners. */
class ScannerMap(
    private val adapterService: AdapterService,
    private val batteryStatsManager: BatteryStatsManager,
) {

    /** Internal map to keep track of logging information by app uid */
    private val appScanStatsMap = mutableMapOf<Int, AppScanStats>()

    private val apps = ArrayDeque<ScannerApp>()

    fun add(
        typeCallback: ScannerApp.Type.Callback,
        uid: Int,
        pid: Int,
        workSource: WorkSource?,
        attributionTag: String?,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        userHandle: UserHandle,
        hasLocationPermission: Boolean = false,
        hasNetworkSettingsPermission: Boolean = false,
        hasNetworkSetupWizardPermission: Boolean = false,
        hasScanWithoutLocationPermission: Boolean = false,
        hasDisavowedLocation: Boolean = false,
        eligibleForSanitizedExposureNotification: Boolean = false,
        associatedDevices: List<String> = emptyList(),
    ): ScannerApp {
        val appScanStats = getOrCreateAppScanStats(uid, pid, workSource)
        val app =
            ScannerApp(
                typeCallback,
                appScanStats,
                UUID.randomUUID(),
                userHandle,
                attributionTag,
                settings,
                filters,
                hasLocationPermission,
                hasNetworkSettingsPermission,
                hasNetworkSetupWizardPermission,
                hasScanWithoutLocationPermission,
                hasDisavowedLocation,
                eligibleForSanitizedExposureNotification,
                associatedDevices,
            )
        apps.add(app)
        appScanStats.isRegistered = true
        return app
    }

    fun add(
        typePendingIntent: ScannerApp.Type.PendingIntent,
        uid: Int,
        pid: Int,
        attributionTag: String?,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        hasLocationPermission: Boolean = false,
        hasNetworkSettingsPermission: Boolean = false,
        hasNetworkSetupWizardPermission: Boolean = false,
        hasScanWithoutLocationPermission: Boolean = false,
        hasDisavowedLocation: Boolean = false,
        eligibleForSanitizedExposureNotification: Boolean = false,
        associatedDevices: List<String> = emptyList(),
    ): ScannerApp {
        val appScanStats = getOrCreateAppScanStats(uid, pid, workSource = null)
        val app =
            ScannerApp(
                typePendingIntent,
                appScanStats,
                UUID.randomUUID(),
                UserHandle.getUserHandleForUid(uid),
                attributionTag,
                settings,
                filters,
                hasLocationPermission,
                hasNetworkSettingsPermission,
                hasNetworkSetupWizardPermission,
                hasScanWithoutLocationPermission,
                hasDisavowedLocation,
                eligibleForSanitizedExposureNotification,
                associatedDevices,
            )
        apps.add(app)
        appScanStats.isRegistered = true
        return app
    }

    fun clear() {
        apps.forEach(ScannerApp::cleanup)
        apps.clear()
    }

    fun findAppAwaitingRegistration(uuid: UUID) = apps.find { it.uuid == uuid }

    fun removeAppAwaitingRegistration(uuid: UUID) {
        findAppAwaitingRegistration(uuid)?.let { app ->
            app.cleanup()
            apps.remove(app)
        }
    }

    fun findApp(scannerId: ScannerId) = apps.firstOrNull { it.scannerId == scannerId }

    fun findApp(callback: IScannerCallback) = apps.firstOrNull {
        it.type is ScannerApp.Type.Callback && it.type.callback.asBinder() == callback.asBinder()
    }

    fun findApp(pendingIntent: PendingIntent) = apps.firstOrNull {
        it.type is ScannerApp.Type.PendingIntent && it.type.intent == pendingIntent
    }

    fun removeApp(scannerId: ScannerId) {
        val app = apps.find { it.scannerId == scannerId }
        if (app != null) {
            app.cleanup()
            apps.remove(app)
        }
    }

    fun findAppScanStats(scannerId: ScannerId) = findApp(scannerId)?.appScanStats

    fun findAppScanStats(uid: Int) = appScanStatsMap[uid]

    fun dump(sb: StringBuilder) {
        sb.appendLine("LE Scanner:")
        if (apps.isNotEmpty()) {
            val columns =
                mutableListOf<Column<ScannerApp>>(
                    Column("UID", width = 5) { it.uid },
                    Column("PID", width = 5) { it.pid },
                    Column("SCANNER_ID", width = 10) { it.scannerId.value },
                    Column("PACKAGE") { it.name },
                )

            if (apps.any { !it.attributionTag.isNullOrEmpty() }) {
                columns.add(Column("TAG") { it.attributionTag ?: "" })
            }

            sb.appendLine(apps.toTable(columns).indent("  "))
        }
        sb.appendLine()

        sb.appendLine("LE Scanner Map:")
        val entriesSize = appScanStatsMap.size
        sb.appendLine("  Entries: $entriesSize")
        appScanStatsMap.values.forEachIndexed { index, appScanStats ->
            val scannerApps = apps.filter { it.name == appScanStats.name }
            sb.appendLine(appScanStats.dump("${index + 1}/$entriesSize", scannerApps).indent("  "))
        }
    }

    private fun getOrCreateAppScanStats(uid: Int, pid: Int, workSource: WorkSource?) =
        appScanStatsMap.getOrPut(uid) {
            val appName = adapterService.appNameOrUnknown(uid)
            // Bill the caller uid if the work source isn't passed through
            val finalWorkSource = workSource ?: WorkSource(uid, appName)
            val workSourceUtil = WorkSourceUtil(finalWorkSource)
            AppScanStats(
                uid,
                pid,
                appName,
                workSourceUtil,
                adapterService,
                ScanMetricsReporter(finalWorkSource, workSourceUtil, batteryStatsManager),
                TimeProvider.systemClock,
            )
        }
}
