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

import android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED
import android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES
import android.bluetooth.le.ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY
import android.bluetooth.le.ScanSettings.SCAN_MODE_BALANCED
import android.bluetooth.le.ScanSettings.SCAN_MODE_LOW_LATENCY
import android.bluetooth.le.ScanSettings.SCAN_MODE_LOW_POWER
import android.bluetooth.le.ScanSettings.SCAN_MODE_OPPORTUNISTIC
import com.android.bluetooth.Util
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.le_scan.ScanThrottler.ScanAllowanceLedger
import com.android.bluetooth.le_scan.ScanUtil.WEIGHT_AMBIENT_DISCOVERY
import com.android.bluetooth.le_scan.ScanUtil.WEIGHT_BALANCED
import com.android.bluetooth.le_scan.ScanUtil.WEIGHT_LOW_LATENCY
import com.android.bluetooth.le_scan.ScanUtil.WEIGHT_LOW_POWER
import com.android.bluetooth.le_scan.ScanUtil.WEIGHT_OPPORTUNISTIC
import com.android.bluetooth.le_scan.ScanUtil.toStringWithoutNullParam
import com.android.bluetooth.util.Column
import com.android.bluetooth.util.TimeProvider
import com.android.bluetooth.util.WorkSourceUtil
import com.android.bluetooth.util.indent
import com.android.bluetooth.util.toElapsedString
import com.android.bluetooth.util.toTable
import com.android.internal.annotations.VisibleForTesting
import java.time.Duration
import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration.Companion.milliseconds

/**
 * Helps keep track of all scan-related information on a per-application basis.
 *
 * This class is the central owner of an application's identity ([uid], [name]) and all its
 * associated scanning statistics. It maintains a list of currently [ongoingScans] (keyed by
 * scannerId) and a historical log of [lastScans] (up to a system-defined limit).
 *
 * Key responsibilities:
 * - Recording scan starts ([recordScanStart]) and stops ([recordScanStop])
 * - Tracking scan suspensions ([recordScanSuspend]) and resumes ([recordScanResume])
 * - Aggregating total scan time, active time, and time spent in each scan mode (e.g. `oppScanTime`)
 * - Counting scan results received while the screen is on vs. off ([addResults])
 * - Enforcing scan quotas by checking [isScanningTooFrequently] and [isScanningTooLong]
 * - Reporting scan activity and results to [ScanMetricsReporter]
 * - Storing application state like [appImportance] and [isRegistered]
 */
class AppScanStats(
    val uid: Int,
    val pid: Int,
    val name: String,
    val workSourceUtil: WorkSourceUtil,
    private val adapterService: AdapterService,
    private val scanMetricsReporter: ScanMetricsReporter,
    private val timeProvider: TimeProvider,
) {

    class LastScan(
        internal val startTimestamp: Long,
        internal var endTimestamp: Long = 0,
        internal val scannerId: ScannerId,
        internal val settings: ScanSettings,
        internal val scanMode: ScanMode,
        internal val callbackType: CallbackType,
        internal val reportDelayMillis: Long,
        internal val isBackgroundScan: Boolean,
        internal val isBatchScan: Boolean,
        internal val isCallbackScan: Boolean,
        internal val isFilterScan: Boolean,
        internal val isOpportunisticScan: Boolean,
        internal val appImportanceOnStart: Int,
        internal val attributionTag: String?,
        internal val filterStringBuilder: StringBuilder = StringBuilder(),
        internal var suspendDuration: Long = 0L,
        internal var suspendStartTime: Long = 0L,
        internal var isSuspended: Boolean = false,
        internal var isTimeout: Boolean = false,
        internal var isDowngraded: Boolean = false,
        internal var isAutoBatchScan: Boolean = false,
        internal var resultsScreenOn: Int = 0,
        internal var resultsScreenOff: Int = 0,
    ) {
        internal val resultsTotal: Int
            get() = resultsScreenOn + resultsScreenOff
    }

    private val lastScans = mutableListOf<LastScan>()
    private val ongoingScans = mutableMapOf<ScannerId, LastScan>()

    private val maxLastScans: Int
        get() =
            if (name == ScanUtil.GMS_PACKAGE_NAME) {
                maxOf(ScanUtil.GMS_MAX_LAST_SCANS_COUNT, adapterService.scanQuotaCount)
            } else {
                adapterService.scanQuotaCount
            }

    private val consumptionStats = AppCurrentConsumptionStats(timeProvider)

    private val isScanning: Boolean
        get() = ongoingScans.isNotEmpty()

    val scanAllowanceLedger = ScanAllowanceLedger(timeProvider.elapsedRealtime())

    var isAppDead = false
    var isRegistered = false
    var appImportance = IMPORTANCE_CACHED

    private var scansStarted = 0
    private var scansStopped = 0
    private var scanStartTimestamp = 0L
    private var totalActiveTime = 0L
    private var totalSuspendTime = 0L
    private var totalScanTime = 0L
    private var oppScanTime = 0L
    private var lowPowerScanTime = 0L
    private var balancedScanTime = 0L
    private var lowLatencyScanTime = 0L
    private var ambientDiscoveryScanTime = 0L
    private var oppScan = 0
    private var lowPowerScan = 0
    private var balancedScan = 0
    private var lowLatencyScan = 0
    private var ambientDiscoveryScan = 0
    private var resultsScreenOn = 0
    private var resultsScreenOff = 0
    private var scheduledBatchAlarmCount = 0

    @VisibleForTesting val resultsScreenOnPerType = mutableMapOf(CALLBACK_TYPE_ALL_MATCHES to 0)
    @VisibleForTesting val resultsScreenOffPerType = mutableMapOf(CALLBACK_TYPE_ALL_MATCHES to 0)

    @VisibleForTesting
    val results: Int
        get() = resultsScreenOn + resultsScreenOff

    override fun toString() = "AppScanStats(uid=$uid, name=$name)"

    fun getScanFromScannerId(scannerId: ScannerId) = ongoingScans[scannerId]

    fun addResults(
        scannerId: ScannerId,
        numberOfNewResults: Int,
        callbackType: Int,
        isBatch: Boolean,
    ) {
        // Track cumulative historical results for this app's lifecycle, split by screen state
        val isScreenOn = sIsScreenOn.get()
        if (isScreenOn) {
            resultsScreenOn += numberOfNewResults
            resultsScreenOnPerType[callbackType] =
                resultsScreenOnPerType.getOrDefault(callbackType, 0) + numberOfNewResults
        } else {
            resultsScreenOff += numberOfNewResults
            resultsScreenOffPerType[callbackType] =
                resultsScreenOffPerType.getOrDefault(callbackType, 0) + numberOfNewResults
        }

        // Attribute results to the specific, active scan session tied to this ScannerId
        val scan = getScanFromScannerId(scannerId) ?: return
        val resultsBeforeUpdate = scan.resultsTotal
        if (isScreenOn) {
            scan.resultsScreenOn += numberOfNewResults
        } else {
            scan.resultsScreenOff += numberOfNewResults
        }

        // Only update battery stats every 100 results to lower the high-cost of binder transactions
        if (scan.resultsTotal / 100 > resultsBeforeUpdate / 100) {
            scanMetricsReporter.reportScanResults(100)
        }

        consumptionStats.addScanResults(numberOfNewResults, isScreenOn)
        // Check threshold violations every 40 results to be efficient and align with thresholds
        if (scan.resultsTotal / 40 > resultsBeforeUpdate / 40) {
            consumptionStats.checkThresholdViolation(name)
        }

        scanMetricsReporter.reportLeScanResult(
            isBatch,
            numberOfNewResults,
            isScreenOn,
            getAttributionTagFromScannerId(scannerId),
            scan,
        )
    }

    fun isScanTimeout(scannerId: ScannerId) = getScanFromScannerId(scannerId)?.isTimeout ?: false

    fun isScanDowngraded(scannerId: ScannerId) =
        getScanFromScannerId(scannerId)?.isDowngraded ?: false

    fun isAutoBatchScan(scannerId: ScannerId) =
        getScanFromScannerId(scannerId)?.isAutoBatchScan ?: false

    fun recordScanStart(
        settings: ScanSettings,
        filters: List<ScanFilter>,
        isFilterScan: Boolean,
        isCallbackScan: Boolean,
        scannerId: ScannerId,
        attributionTag: String?,
    ) {
        val existingScan = getScanFromScannerId(scannerId)
        if (existingScan != null) return
        scansStarted++
        val startTimestamp = timeProvider.elapsedRealtime()
        val scan =
            LastScan(
                startTimestamp = startTimestamp,
                scannerId = scannerId,
                settings = settings,
                scanMode = ScanMode(settings.scanMode),
                callbackType = CallbackType(settings.callbackType),
                reportDelayMillis = settings.reportDelayMillis,
                isBackgroundScan = settings.isBackgroundScan(),
                isBatchScan = settings.isBatchScan(),
                isCallbackScan = isCallbackScan,
                isFilterScan = isFilterScan,
                isOpportunisticScan = settings.scanMode == SCAN_MODE_OPPORTUNISTIC,
                appImportanceOnStart = appImportance,
                attributionTag = attributionTag,
            )
        when (scan.scanMode.value) {
            SCAN_MODE_OPPORTUNISTIC -> oppScan++
            SCAN_MODE_LOW_POWER -> lowPowerScan++
            SCAN_MODE_BALANCED -> balancedScan++
            SCAN_MODE_LOW_LATENCY -> lowLatencyScan++
            SCAN_MODE_AMBIENT_DISCOVERY -> ambientDiscoveryScan++
        }

        if (isFilterScan) {
            filters.forEach { scan.filterStringBuilder.appendLine(it.toStringWithoutNullParam()) }
        }

        if (!isScanning) {
            scanStartTimestamp = startTimestamp
        }

        scanMetricsReporter.recordScanStart(
            scan,
            ongoingScans.size,
            sIsScreenOn.get(),
            isAppDead,
            appImportance,
        )

        ongoingScans[scannerId] = scan
    }

    fun recordScanStop(scannerId: ScannerId) {
        val scan = getScanFromScannerId(scannerId) ?: return
        scansStopped++
        val stopTime = timeProvider.elapsedRealtime()
        scan.endTimestamp = stopTime
        if (scan.isSuspended) {
            val suspendDuration = stopTime - scan.suspendStartTime
            scan.suspendDuration += suspendDuration
            totalSuspendTime += suspendDuration
        }
        ongoingScans.remove(scannerId)
        if (lastScans.size >= maxLastScans) {
            lastScans.removeFirst()
        }
        lastScans.add(scan)

        val scanDuration = scan.endTimestamp - scan.startTimestamp
        totalScanTime += scanDuration
        val activeDuration = scanDuration - scan.suspendDuration
        totalActiveTime += activeDuration
        when (scan.scanMode.value) {
            SCAN_MODE_OPPORTUNISTIC -> oppScanTime += activeDuration
            SCAN_MODE_LOW_POWER -> lowPowerScanTime += activeDuration
            SCAN_MODE_BALANCED -> balancedScanTime += activeDuration
            SCAN_MODE_LOW_LATENCY -> lowLatencyScanTime += activeDuration
            SCAN_MODE_AMBIENT_DISCOVERY -> ambientDiscoveryScanTime += activeDuration
        }

        scanMetricsReporter.recordScanStop(
            scan,
            scanDuration,
            ongoingScans.size,
            sIsScreenOn.get(),
            isAppDead,
            appImportance,
        )
    }

    fun recordScanTimeoutCountMetrics(scannerId: ScannerId, scanTimeoutMillis: Long) {
        val scan = getScanFromScannerId(scannerId)
        scanMetricsReporter.recordScanTimeoutCount(scan, scanTimeoutMillis)
    }

    fun recordHwFilterNotAvailableCountMetrics(scannerId: ScannerId, numOfFilterSupported: Long) {
        val scan = getScanFromScannerId(scannerId)
        scanMetricsReporter.recordHwFilterNotAvailableCount(scan, numOfFilterSupported)
    }

    fun recordScanSuspend(scannerId: ScannerId) {
        val scan = getScanFromScannerId(scannerId)
        if (scan == null || scan.isSuspended) {
            return
        }
        scan.suspendStartTime = timeProvider.elapsedRealtime()
        scan.isSuspended = true
    }

    fun recordScanResume(scannerId: ScannerId) {
        val scan = getScanFromScannerId(scannerId)
        if (scan == null || !scan.isSuspended) {
            return
        }
        scan.isSuspended = false
        val stopTime = timeProvider.elapsedRealtime()
        val suspendDuration = stopTime - scan.suspendStartTime
        scan.suspendDuration += suspendDuration
        totalSuspendTime += suspendDuration
    }

    fun setScanTimeout(scannerId: ScannerId) {
        if (!isScanning) {
            return
        }
        getScanFromScannerId(scannerId)?.isTimeout = true
    }

    fun setScanDowngrade(scannerId: ScannerId, isDowngrade: Boolean) {
        if (!isScanning) {
            return
        }
        getScanFromScannerId(scannerId)?.isDowngraded = isDowngrade
    }

    fun setAutoBatchScan(scannerId: ScannerId, isBatchScan: Boolean) {
        getScanFromScannerId(scannerId)?.isAutoBatchScan = isBatchScan
    }

    fun isScanningTooFrequently(): Boolean {
        if (lastScans.size < adapterService.scanQuotaCount) {
            return false
        }
        val oldestLastScanStartTimestamp =
            lastScans[lastScans.size - adapterService.scanQuotaCount].startTimestamp
        return Duration.ofMillis(timeProvider.elapsedRealtime() - oldestLastScanStartTimestamp) <
            adapterService.scanQuotaWindow
    }

    fun isScanningTooLong(): Boolean {
        if (!isScanning) {
            return false
        }
        return Duration.ofMillis(timeProvider.elapsedRealtime() - scanStartTimestamp) >=
            adapterService.scanTimeout
    }

    fun hasRecentScan(): Boolean {
        if (!isScanning || lastScans.isEmpty()) {
            return false
        }
        val lastScan = lastScans.last()
        return (timeProvider.elapsedRealtime() - lastScan.endTimestamp) < LARGE_SCAN_TIME_GAP_MS
    }

    fun recordBatchAlarmScheduled() {
        scheduledBatchAlarmCount++
    }

    fun getAttributionTagFromScannerId(scannerId: ScannerId): String =
        getScanFromScannerId(scannerId)?.attributionTag ?: ""

    fun dump(indexLabel: String, apps: List<ScannerApp>) = buildString {
        val currentTime = System.currentTimeMillis()
        val elapsedTime = timeProvider.elapsedRealtime()
        val opportunisticScan = oppScan
        val lowPowerScan = lowPowerScan
        val balancedScan = balancedScan
        val lowLatencyScan = lowLatencyScan
        val ambientDiscoveryScan = ambientDiscoveryScan
        var opportunisticScanTime = oppScanTime
        var lowPowerScanTime = lowPowerScanTime
        var balancedScanTime = balancedScanTime
        var lowLatencyScanTime = lowLatencyScanTime
        var ambientDiscoveryScanTime = ambientDiscoveryScanTime
        var totalActiveTime = totalActiveTime
        var totalSuspendTime = totalSuspendTime
        var totalScanTime = totalScanTime

        val ongoingScans = ongoingScans.values
        for (ongoingScan in ongoingScans) {
            val scanDuration = elapsedTime - ongoingScan.startTimestamp
            val suspendDuration =
                if (ongoingScan.isSuspended) {
                    elapsedTime - ongoingScan.suspendStartTime
                } else {
                    0
                }
            val activeDuration = scanDuration - ongoingScan.suspendDuration - suspendDuration
            totalScanTime += scanDuration
            totalSuspendTime += suspendDuration
            totalActiveTime += activeDuration
            when (ongoingScan.scanMode.value) {
                SCAN_MODE_OPPORTUNISTIC -> opportunisticScanTime += activeDuration
                SCAN_MODE_LOW_POWER -> lowPowerScanTime += activeDuration
                SCAN_MODE_BALANCED -> balancedScanTime += activeDuration
                SCAN_MODE_LOW_LATENCY -> lowLatencyScanTime += activeDuration
                SCAN_MODE_AMBIENT_DISCOVERY -> ambientDiscoveryScanTime += activeDuration
            }
        }

        val score =
            (opportunisticScanTime * WEIGHT_OPPORTUNISTIC +
                lowPowerScanTime * WEIGHT_LOW_POWER +
                balancedScanTime * WEIGHT_BALANCED +
                lowLatencyScanTime * WEIGHT_LOW_LATENCY +
                ambientDiscoveryScanTime * WEIGHT_AMBIENT_DISCOVERY) / 100

        appendLine("[$indexLabel] $name${if (isRegistered) " (Registered):" else ":"}")

        if (isRegistered) {
            for (app in apps) {
                val scannerId = (app as? ScannerApp.Registered)?.scannerId ?: ScannerId.UNSET
                val tag = app.attributionTag?.let { ", Tag: $it" } ?: ""
                appendLine("  Scanner ID: $scannerId, UUID: ${app.uuid}$tag")
            }
        }

        appendLine("  Scans:")
        val scans =
            listOf(
                listOf(
                    "$scansStarted",
                    "$scansStopped",
                    "${totalActiveTime.milliseconds.toElapsedString()} (${totalActiveTime}ms)",
                    "${totalSuspendTime.milliseconds.toElapsedString()} (${totalSuspendTime}ms)",
                    "${totalScanTime.milliseconds.toElapsedString()} (${totalScanTime}ms)",
                    "$score",
                )
            )
        val scansTable =
            scans.toTable(
                columns =
                    listOf(
                        Column("STARTED") { it[0] },
                        Column("STOPPED") { it[1] },
                        Column("ACTIVE") { it[2] },
                        Column("SUSPEND") { it[3] },
                        Column("TOTAL") { it[4] },
                        Column("WEIGHTED_TOTAL_COST") { it[5] },
                    )
            )
        appendLine(scansTable.indent("    "))

        appendLine("  Scans per mode:")
        val scansPerMode =
            listOf(
                "COUNTER" to
                    listOf(
                        opportunisticScan,
                        lowPowerScan,
                        balancedScan,
                        lowLatencyScan,
                        ambientDiscoveryScan,
                    ),
                "DURATION" to
                    listOf(
                        "${opportunisticScanTime.milliseconds.toElapsedString()} (${opportunisticScanTime}ms)",
                        "${lowPowerScanTime.milliseconds.toElapsedString()} (${lowPowerScanTime}ms)",
                        "${balancedScanTime.milliseconds.toElapsedString()} (${balancedScanTime}ms)",
                        "${lowLatencyScanTime.milliseconds.toElapsedString()} (${lowLatencyScanTime}ms)",
                        "${ambientDiscoveryScanTime.milliseconds.toElapsedString()} (${ambientDiscoveryScanTime}ms)",
                    ),
            )
        val scansPerModeTable =
            scansPerMode.toTable(
                columns =
                    listOf(
                        Column("OPPORTUNISTIC") { it.second[0] },
                        Column("LOW_POWER") { it.second[1] },
                        Column("BALANCED") { it.second[2] },
                        Column("LOW_LATENCY") { it.second[3] },
                        Column("AMBIENT_DISCOVERY") { it.second[4] },
                    ),
                rowHeader = { it.first },
            )
        appendLine(scansPerModeTable.indent("    "))

        appendLine("  Number of results:")
        val resultsPerCallbackType =
            (resultsScreenOffPerType.keys + resultsScreenOnPerType.keys).toSortedSet().map { type ->
                val screenOff = resultsScreenOffPerType.getOrDefault(type, 0)
                val screenOn = resultsScreenOnPerType.getOrDefault(type, 0)
                listOf(
                    CallbackType(type).toString(),
                    "$screenOff",
                    "$screenOn",
                    "${screenOff + screenOn}",
                )
            }

        // Avoid showing a redundant footer if there is only a single type of CallbackType
        val resultsTotalFooter =
            if (resultsPerCallbackType.size == 1) {
                null
            } else {
                listOf("TOTAL", "$resultsScreenOff", "$resultsScreenOn", "$results")
            }

        val resultsTable =
            resultsPerCallbackType.toTable(
                columns =
                    listOf(
                        Column("CALLBACK_TYPE") { it[0] },
                        Column("SCREEN_OFF") { it[1] },
                        Column("SCREEN_ON") { it[2] },
                        Column("TOTAL") { it[3] },
                    ),
                footer = resultsTotalFooter,
            )
        appendLine(resultsTable.indent("    "))

        if (scheduledBatchAlarmCount > 0) {
            append("  Number of batch alarms scheduled                                         ")
                .appendLine("  : $scheduledBatchAlarmCount")
        }

        appendLine(consumptionStats.dump().indent("  "))

        if (lastScans.isNotEmpty()) {
            appendLine("  Last ${lastScans.size} scans:")
            lastScans.forEach {
                appendLine(it.details(currentTime, elapsedTime, false).indent("    "))
            }
        }

        if (ongoingScans.isNotEmpty()) {
            appendLine("  Ongoing ${ongoingScans.size} scans:")
            ongoingScans.forEach {
                appendLine(it.details(currentTime, elapsedTime, true).indent("    "))
            }
        }
    }

    private fun LastScan.details(currTime: Long, elapsedTime: Long, active: Boolean) = buildString {
        val bootEpochMs = currTime - elapsedTime

        val start = Util.formatInstant(Instant.ofEpochMilli(bootEpochMs + startTimestamp))
        val end =
            if (active) ""
            else " --> ${Util.formatInstant(Instant.ofEpochMilli(bootEpochMs + endTimestamp))}"
        append("[$start$end] ")

        val duration =
            if (active) {
                elapsedTime - startTimestamp
            } else {
                endTimestamp - startTimestamp
            }

        val elapsed = duration.milliseconds.toElapsedString()
        val label = if (active) "Elapsed" else "Duration"
        appendLine("$label: $elapsed (${duration}ms)")

        append("  └ Info: ")

        if (isOpportunisticScan) append("(Opp) ")
        if (isBackgroundScan) append("(Back) ")
        if (isTimeout) append("(Forced) ")
        if (isFilterScan) append("(Filter) ")
        if (active && isSuspended) append("(Suspended) ")

        val results = resultsScreenOff + resultsScreenOn
        append("Results: ($resultsScreenOff / $resultsScreenOn / $results) | $scannerId | ")

        attributionTag?.let { append("[$it] | ") }

        append(if (isCallbackScan) "CB " else "PI ")
        when {
            isBatchScan -> appendLine("Batch Scan")
            isAutoBatchScan -> appendLine("Auto Batch Scan")
            else -> appendLine("Regular Scan")
        }

        if (!active) {
            val importanceText =
                when {
                    appImportanceOnStart < IMPORTANCE_FOREGROUND_SERVICE -> " Higher than"
                    appImportanceOnStart > IMPORTANCE_FOREGROUND_SERVICE -> " Lower than"
                    else -> ""
                }
            appendLine("  └ App Importance:$importanceText Foreground Service")
        }

        if (suspendStartTime != 0L) {
            val suspendDuration =
                if (active && isSuspended) {
                    (elapsedTime - suspendStartTime) + suspendDuration
                } else {
                    suspendDuration
                }
            val activeDuration = duration - suspendDuration

            appendLine("  └ Active Time: ${activeDuration}ms, Suspended Time: ${suspendDuration}ms")
        }

        val settingsTable =
            listOf(settings)
                .toTable(
                    Column("SCAN_MODE") { ScanMode(it.scanMode) },
                    Column("CALLBACK_TYPE") { CallbackType(it.callbackType) },
                    Column("RESULT_TYPE") { ResultType(it.scanResultType) },
                    Column("DELAY_MS") { it.reportDelayMillis },
                    Column("MATCH_MODE") { MatchMode(it.matchMode) },
                    Column("NUM_MATCHES") { NumberOfMatches(it.numOfMatches) },
                    Column("LEGACY") { it.legacy },
                    Column("PHY") { Phy(it.phy) },
                    Column("RSSI") { it.rssiThreshold },
                    Column("SCAN_TYPE") { Type(it.scanType) },
                )
        appendLine(settingsTable.indent("    "))

        if (isFilterScan) append(filterStringBuilder.toString().indent("  └ "))
    }

    companion object {
        private const val LARGE_SCAN_TIME_GAP_MS = 24000
        private val sIsScreenOn = AtomicBoolean(false)

        fun setScreenState(isScreenOn: Boolean) {
            sIsScreenOn.set(isScreenOn)
        }
    }
}
