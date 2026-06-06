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

/** List of our registered scanners. */
class ScannerMap(
    private val adapterService: AdapterService,
    private val batteryStatsManager: BatteryStatsManager,
) {

    /** Internal map to keep track of logging information by app uid */
    private val appScanStatsMap = mutableMapOf<Int, AppScanStats>()

    private val pendingApps = mutableListOf<ScannerApp.Pending>()
    private val registeredApps = mutableMapOf<ScannerId, ScannerApp.Registered>()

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
    ): ScannerApp.Pending {
        val appScanStats = getOrCreateAppScanStats(uid, pid, workSource)
        val app =
            ScannerApp.Pending(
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
        pendingApps.add(app)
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
    ): ScannerApp.Pending {
        val appScanStats = getOrCreateAppScanStats(uid, pid, workSource = null)
        val app =
            ScannerApp.Pending(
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
        pendingApps.add(app)
        appScanStats.isRegistered = true
        return app
    }

    fun clear() {
        pendingApps.forEach(ScannerApp::cleanup)
        pendingApps.clear()
        registeredApps.values.forEach(ScannerApp::cleanup)
        registeredApps.clear()
    }

    fun findAppScanStats(uid: Int) = appScanStatsMap[uid]

    fun findPendingApp(uuid: UUID) = pendingApps.find { it.uuid == uuid }

    fun findPendingApp(callback: IScannerCallback) = pendingApps.firstOrNull {
        it.type is ScannerApp.Type.Callback && it.type.callback.asBinder() == callback.asBinder()
    }

    fun findPendingApp(pendingIntent: PendingIntent) = pendingApps.firstOrNull {
        it.type is ScannerApp.Type.PendingIntent && it.type.intent == pendingIntent
    }

    fun removePendingApp(uuid: UUID) {
        findPendingApp(uuid)?.let { app ->
            app.cleanup()
            pendingApps.remove(app)
        }
    }

    fun register(pending: ScannerApp.Pending, scannerId: ScannerId): ScannerApp.Registered {
        pendingApps.remove(pending)
        val registered = ScannerApp.Registered(scannerId, pending)
        registeredApps[scannerId] = registered
        return registered
    }

    fun findRegisteredApp(scannerId: ScannerId) = registeredApps[scannerId]

    fun findRegisteredApp(callback: IScannerCallback): ScannerApp.Registered? =
        registeredApps.values.firstOrNull {
            it.type is ScannerApp.Type.Callback &&
                it.type.callback.asBinder() == callback.asBinder()
        }

    fun findRegisteredApp(pendingIntent: PendingIntent): ScannerApp.Registered? =
        registeredApps.values.firstOrNull {
            it.type is ScannerApp.Type.PendingIntent && it.type.intent == pendingIntent
        }

    fun removeRegisteredApp(scannerId: ScannerId) = registeredApps.remove(scannerId)?.cleanup()

    fun dump(sb: StringBuilder) {
        sb.appendLine("LE Scanner:")
        val allApps: List<ScannerApp> = pendingApps + registeredApps.values
        if (allApps.isNotEmpty()) {
            val columns =
                mutableListOf<Column<ScannerApp>>(
                    Column("UID", width = 5) { it.uid },
                    Column("PID", width = 5) { it.pid },
                    Column("SCANNER_ID", width = 10) {
                        when (it) {
                            is ScannerApp.Registered -> it.scannerId.value
                            is ScannerApp.Pending -> ScannerId.UNSET.value
                        }
                    },
                    Column("PACKAGE") { it.name },
                )

            if (allApps.any { !it.attributionTag.isNullOrEmpty() }) {
                columns.add(Column("TAG") { it.attributionTag ?: "" })
            }

            sb.appendLine(allApps.toTable(columns).indent("  "))
        }
        sb.appendLine()

        sb.appendLine("LE Scanner Map:")
        val entriesSize = appScanStatsMap.size
        sb.appendLine("  Entries: $entriesSize")
        appScanStatsMap.values.forEachIndexed { index, appScanStats ->
            val scannerApps = allApps.filter { it.name == appScanStats.name }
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
