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

import android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_FIRST_MATCH
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_MATCH_LOST
import androidx.test.filters.SmallTest
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.util.TimeProvider
import com.android.bluetooth.util.WorkSourceUtil
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import java.util.UUID
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

/** Test cases for [AppScanStats]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class AppScanStatsTest {

    private val adapterService =
        mock<AdapterService> { on { scanQuotaCount } doReturn ScanUtil.DEFAULT_SCAN_QUOTA_COUNT }
    private val metricsReporter = mock<ScanMetricsReporter>()
    private val timeProvider = mock<TimeProvider>()
    private val workSourceUtil = mock<WorkSourceUtil>()

    @Test
    fun constructor() {
        val name = "appName"
        val uid = 1234
        val pid = 5678
        val appScanStats =
            AppScanStats(
                uid,
                pid,
                name,
                workSourceUtil,
                adapterService,
                metricsReporter,
                timeProvider,
            )
        assertThat(appScanStats.uid).isEqualTo(uid)
        assertThat(appScanStats.pid).isEqualTo(pid)
        assertThat(appScanStats.name).isEqualTo(name)
        assertThat(appScanStats.isRegistered).isFalse()
        assertThat(appScanStats.isAppDead).isFalse()
        assertThat(appScanStats.results).isEqualTo(0)
    }

    @Test
    fun addResults_tracksPerCallbackTypeAndScreenState() {
        val appScanStats =
            AppScanStats(
                1234,
                5678,
                "appName",
                workSourceUtil,
                adapterService,
                metricsReporter,
                timeProvider,
            )

        val scannerId = ScannerId(1)
        val settings = ScanSettings.Builder().build()

        appScanStats.recordScanStart(
            settings = settings,
            filters = emptyList(),
            isFilterScan = false,
            isCallbackScan = true,
            scannerId = scannerId,
            attributionTag = "test_tag",
        )

        AppScanStats.setScreenState(true)
        appScanStats.addResults(scannerId, 15, CALLBACK_TYPE_ALL_MATCHES, false)
        appScanStats.addResults(scannerId, 25, CALLBACK_TYPE_FIRST_MATCH, false)
        appScanStats.addResults(scannerId, 10, CALLBACK_TYPE_ALL_MATCHES, false)

        AppScanStats.setScreenState(false)
        appScanStats.addResults(scannerId, 40, CALLBACK_TYPE_MATCH_LOST, false)
        appScanStats.addResults(scannerId, 50, CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH, false)
        appScanStats.addResults(scannerId, 5, CALLBACK_TYPE_MATCH_LOST, false)

        assertThat(appScanStats.resultsScreenOnPerType[CALLBACK_TYPE_ALL_MATCHES]).isEqualTo(25)
        assertThat(appScanStats.resultsScreenOnPerType[CALLBACK_TYPE_FIRST_MATCH]).isEqualTo(25)
        assertThat(appScanStats.resultsScreenOnPerType[CALLBACK_TYPE_MATCH_LOST]).isNull()

        assertThat(appScanStats.resultsScreenOffPerType[CALLBACK_TYPE_MATCH_LOST]).isEqualTo(45)
        assertThat(appScanStats.resultsScreenOffPerType[CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH])
            .isEqualTo(50)
        assertThat(appScanStats.resultsScreenOffPerType[CALLBACK_TYPE_FIRST_MATCH]).isNull()
    }

    @Test
    fun dump_doesNotCrash() {
        val name = "appName"
        val uid = 1234
        val pid = 5678
        val appScanStats =
            AppScanStats(
                uid,
                pid,
                name,
                workSourceUtil,
                adapterService,
                metricsReporter,
                timeProvider,
            )

        val app1 = mock<ScannerApp.Registered>()
        doReturn(101).whenever(app1).scannerId
        doReturn(UUID.randomUUID()).whenever(app1).uuid
        doReturn("appTag1").whenever(app1).attributionTag

        val app2 = mock<ScannerApp.Registered>()
        doReturn(102).whenever(app2).scannerId
        doReturn(UUID.randomUUID()).whenever(app2).uuid
        doReturn(null).whenever(app2).attributionTag

        AppScanStats.setScreenState(true)
        appScanStats.isRegistered = true
        appScanStats.recordBatchAlarmScheduled()

        // Scan 1: Ongoing, Suspended, Filtered, Opp, Callback, Timeout, High Importance
        val settings1 =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_OPPORTUNISTIC).build()
        val filters1 = listOf(ScanFilter.Builder().setDeviceName("TestName").build())
        appScanStats.appImportance = IMPORTANCE_FOREGROUND_SERVICE - 1
        val scannerId1 = ScannerId(1)
        appScanStats.recordScanStart(
            settings = settings1,
            filters = filters1,
            isFilterScan = true,
            isCallbackScan = true,
            scannerId = scannerId1,
            attributionTag = "tag1",
        )
        appScanStats.recordScanSuspend(scannerId1)
        appScanStats.setScanTimeout(scannerId1)

        // Scan 2: Completed, Batch, Low Power, PI, Normal Importance
        val settings2 =
            ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
                .setReportDelay(5000) // Makes it a batch scan
                .build()
        val scannerId2 = ScannerId(2)
        appScanStats.appImportance = IMPORTANCE_FOREGROUND_SERVICE
        appScanStats.recordScanStart(
            settings = settings2,
            filters = emptyList(),
            isFilterScan = false,
            isCallbackScan = false,
            scannerId = scannerId2,
            attributionTag = null,
        )
        appScanStats.recordScanStop(scannerId2)

        // Scan 3: Ongoing, Active, AutoBatch, Balanced, CB, Low Importance
        val settings3 = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_BALANCED).build()
        val scannerId3 = ScannerId(3)
        appScanStats.appImportance = IMPORTANCE_FOREGROUND_SERVICE + 1
        appScanStats.recordScanStart(
            settings = settings3,
            filters = emptyList(),
            isFilterScan = false,
            isCallbackScan = true,
            scannerId = scannerId3,
            attributionTag = "tag3",
        )
        appScanStats.setAutoBatchScan(scannerId3, true)

        // Scan 4: Completed, Suspended/Resumed, Low Latency
        val settings4 =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        val scannerId4 = ScannerId(4)
        appScanStats.appImportance = IMPORTANCE_FOREGROUND_SERVICE + 1
        appScanStats.recordScanStart(
            settings = settings4,
            filters = emptyList(),
            isFilterScan = false,
            isCallbackScan = true,
            scannerId = scannerId4,
            attributionTag = "tag4",
        )
        appScanStats.recordScanSuspend(scannerId4)
        appScanStats.recordScanResume(scannerId4)
        appScanStats.recordScanStop(scannerId4)

        // Scan 5: Ongoing, Ambient Discovery
        val settings5 =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY).build()
        val scannerId5 = ScannerId(5)
        appScanStats.recordScanStart(
            settings = settings5,
            filters = emptyList(),
            isFilterScan = false,
            isCallbackScan = true,
            scannerId = scannerId5,
            attributionTag = "tag5",
        )

        appScanStats.addResults(scannerId1, 50, CALLBACK_TYPE_ALL_MATCHES, true)
        AppScanStats.setScreenState(false)
        appScanStats.addResults(scannerId2, 60, CALLBACK_TYPE_ALL_MATCHES, true)
        appScanStats.addResults(scannerId1, 70, CALLBACK_TYPE_ALL_MATCHES, true)
        AppScanStats.setScreenState(true)

        appScanStats.dump(indexLabel = "1/1", apps = listOf(app1, app2))
    }

    @Test
    fun recordScanStop_maxLastScans_cappedAtFiveForRegularApps() {
        val appScanStats =
            AppScanStats(
                1234,
                5678,
                "other.app",
                workSourceUtil,
                adapterService,
                metricsReporter,
                timeProvider,
            )

        val settings = ScanSettings.Builder().build()
        for (i in 1..7) {
            val scannerId = ScannerId(i)
            appScanStats.recordScanStart(
                settings,
                emptyList(),
                isFilterScan = false,
                isCallbackScan = true,
                scannerId = scannerId,
                attributionTag = null,
            )
            appScanStats.recordScanStop(scannerId)
        }

        val dumpOutput = appScanStats.dump("1/1", emptyList())
        assertThat(dumpOutput).contains("Last 5 scans:")
    }

    @Test
    fun recordScanStop_maxLastScans_cappedAtTenForGms() {
        val appScanStats =
            AppScanStats(
                1234,
                5678,
                ScanUtil.GMS_PACKAGE_NAME,
                workSourceUtil,
                adapterService,
                metricsReporter,
                timeProvider,
            )

        val settings = ScanSettings.Builder().build()
        for (i in 1..12) {
            val scannerId = ScannerId(i)
            appScanStats.recordScanStart(
                settings,
                emptyList(),
                isFilterScan = false,
                isCallbackScan = true,
                scannerId = scannerId,
                attributionTag = null,
            )
            appScanStats.recordScanStop(scannerId)
        }

        val dumpOutput = appScanStats.dump("1/1", emptyList())
        assertThat(dumpOutput).contains("Last 10 scans:")
    }
}
