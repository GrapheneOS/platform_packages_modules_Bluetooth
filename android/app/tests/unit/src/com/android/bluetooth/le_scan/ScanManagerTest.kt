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

import android.app.ActivityManager
import android.app.AlarmManager
import android.app.PendingIntent
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProtoEnums
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.content.AttributionSource
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.BatteryStatsManager
import android.os.Binder
import android.os.Bundle
import android.os.Handler
import android.os.ParcelUuid
import android.os.SystemProperties
import android.os.UserHandle
import android.os.WorkSource
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.provider.Settings
import android.test.mock.MockContentProvider
import android.test.mock.MockContentResolver
import android.util.Log
import android.util.SparseIntArray
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.BluetoothStatsLog
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils.mockSystemPropertyGet
import com.android.bluetooth.Util
import com.android.bluetooth.anyScannerId
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.DisplayListener
import com.android.bluetooth.eqValueClass
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.ScanMetricsReporter.Companion.convertScanMode
import com.android.bluetooth.le_scan.ScanThrottler.Companion.ALLOWANCE_REFILL_WINDOW
import com.android.bluetooth.le_scan.ScanUtil.DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING
import com.android.bluetooth.le_scan.ScanUtil.DEFAULT_SCAN_TIMEOUT
import com.android.bluetooth.le_scan.ScanUtil.DEFAULT_SCAN_UPGRADE_DURATION
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_BALANCED_INTERVAL_MS
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_BALANCED_WINDOW_MS
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_LOW_LATENCY_INTERVAL_MS
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_LOW_LATENCY_WINDOW_MS
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_LOW_POWER_INTERVAL_MS
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_LOW_POWER_WINDOW_MS
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_SCREEN_OFF_BALANCED_INTERVAL
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_SCREEN_OFF_BALANCED_WINDOW
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_SCREEN_OFF_LOW_POWER_INTERVAL
import com.android.bluetooth.le_scan.ScanUtil.SCAN_MODE_SCREEN_OFF_LOW_POWER_WINDOW
import com.android.bluetooth.le_scan.ScanUtil.convertAllowanceToRemainingTime
import com.android.bluetooth.le_scan.ScanUtil.convertRealTimeToAllowance
import com.android.bluetooth.le_scan.ScanUtil.getScanAllowance
import com.android.bluetooth.metrics.MetricsLogger
import com.android.bluetooth.mockGetSystemService
import com.android.bluetooth.mockPackageManager
import com.android.bluetooth.mockPrivilegedPermission
import com.android.bluetooth.mockResources
import com.android.bluetooth.util.WorkSourceUtil
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FakeTimeProvider
import com.android.tests.bluetooth.staticMockitoRule
import com.google.common.truth.Truth.assertThat
import com.google.testing.junit.testparameterinjector.TestParameter
import java.time.Duration
import java.util.UUID
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.ExperimentalTime
import kotlin.time.toJavaDuration
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.InOrder
import org.mockito.Mock
import org.mockito.Mockito
import org.mockito.Mockito.atLeastOnce
import org.mockito.Mockito.clearInvocations
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.spy
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

private const val TAG = "ScanManagerTest"

/** Test cases for [ScanManager]. */
@OptIn(ExperimentalTime::class)
@SmallTest
@RunWith(BluetoothTestRunner::class)
class ScanManagerTest {
    @get:Rule val mockitoRule = staticMockitoRule<SystemProperties>()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var displayListener: DisplayListener
    @Mock private lateinit var locationManager: LocationManager
    @Mock private lateinit var alarmManager: AlarmManager
    @Mock private lateinit var packageManager: PackageManager
    @Mock private lateinit var batteryStatsManager: BatteryStatsManager
    @Mock private lateinit var metricsLogger: MetricsLogger
    @Mock private lateinit var nativeCallback: ScanNativeCallback
    @Mock private lateinit var nativeInterface: ScanNativeInterface
    @Mock private lateinit var scanController: ScanController

    private val timeProvider = FakeTimeProvider()
    private val scanRadioStats = ScanRadioStats(timeProvider)

    private lateinit var appScanStats: AppScanStats
    private lateinit var scanManager: ScanManager
    private lateinit var looper: TestLooper
    private lateinit var inOrder: InOrder

    private var scanReportDelay = 0L
    private var scannerIdCounter = 0

    @Before
    fun setUp() {
        doReturn(displayListener).whenever(adapterService).displayListener
        doReturn(DEFAULT_SCAN_TIMEOUT).whenever(adapterService).scanTimeout
        doReturn(DEFAULT_NUM_OFFLOAD_SCAN_FILTER)
            .whenever(adapterService)
            .numOfOffloadedScanFilterSupported
        doReturn(DEFAULT_BYTES_OFFLOAD_SCAN_RESULT_STORAGE)
            .whenever(adapterService)
            .offloadedScanResultStorage
        doReturn(TEST_SCAN_QUOTA_COUNT).whenever(adapterService).scanQuotaCount
        doReturn(SCAN_MODE_SCREEN_OFF_LOW_POWER_WINDOW)
            .whenever(adapterService)
            .screenOffLowPowerWindow
        doReturn(SCAN_MODE_SCREEN_OFF_BALANCED_WINDOW)
            .whenever(adapterService)
            .screenOffBalancedWindow
        doReturn(SCAN_MODE_SCREEN_OFF_LOW_POWER_INTERVAL)
            .whenever(adapterService)
            .screenOffLowPowerInterval
        doReturn(SCAN_MODE_SCREEN_OFF_BALANCED_INTERVAL)
            .whenever(adapterService)
            .screenOffBalancedInterval
        doReturn(DEFAULT_TOTAL_NUM_OF_TRACKABLE_ADVERTISEMENTS)
            .whenever(adapterService)
            .totalNumOfTrackableAdvertisements

        adapterService.mockGetSystemService<LocationManager>(locationManager)
        doReturn(true).whenever(locationManager).isLocationEnabled
        adapterService.mockGetSystemService<BatteryStatsManager>(batteryStatsManager)
        adapterService.mockGetSystemService(alarmManager)
        adapterService.mockPackageManager(packageManager)

        val context = InstrumentationRegistry.getInstrumentation().context
        adapterService.mockResources(context.resources)
        val mockContentResolver = MockContentResolver(context)
        mockContentResolver.addProvider(
            Settings.AUTHORITY,
            object : MockContentProvider() {
                override fun call(method: String, request: String?, args: Bundle?): Bundle? {
                    return Bundle.EMPTY
                }
            },
        )
        doReturn(mockContentResolver).whenever(adapterService).contentResolver
        // Needed to mock Native call/callback when hw offload scan filter is enabled
        simulateIsOffloadFilteringSupported(true)

        MetricsLogger.setInstanceForTesting(metricsLogger)
        inOrder = Mockito.inOrder(metricsLogger)

        doReturn(context.user).whenever(adapterService).user
        doReturn(context.packageName).whenever(adapterService).packageName
        adapterService.mockPrivilegedPermission(granted = false)

        scannerIdCounter = 0
        looper = TestLooper()
        scanManager =
            ScanManager(
                adapterService,
                scanController,
                nativeInterface,
                scanRadioStats,
                looper.looper,
                timeProvider,
                nativeCallback,
            )

        scanReportDelay = DEFAULT_BATCH_SCAN_REPORT_DELAY_MS.toLong()
        val appUid = 1234
        val appPid = 5678
        val workSource = WorkSource(appUid, TEST_PACKAGE_NAME)
        val workSourceUtil = WorkSourceUtil(workSource)
        val metricsReporter = ScanMetricsReporter(workSource, workSourceUtil, batteryStatsManager)
        appScanStats =
            spy(
                AppScanStats(
                    appUid,
                    appPid,
                    TEST_APP_NAME,
                    workSourceUtil,
                    adapterService,
                    metricsReporter,
                    timeProvider,
                )
            )
    }

    @After
    fun tearDown() {
        MetricsLogger.setInstanceForTesting(null)
        MetricsLogger.getInstance()
    }

    @Test
    fun testScreenOffStartUnfilteredScan() {
        // Set filtered scan flag
        val isFiltered = false

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testScreenOffStartFilteredScan() {
        // Set filtered scan flag
        val isFiltered = true
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_SCREEN_OFF)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testScreenOffStartEmptyFilterScan() {
        // Set filtered scan flag
        val isFiltered = true
        val isEmptyFilter = true

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client = createScanClient(isFiltered, scanMode, isEmptyFilter = isEmptyFilter)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testScreenOnStartUnfilteredScan() {
        // Set filtered scan flag
        val isFiltered = false

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testScreenOnStartFilteredScan() {
        // Set filtered scan flag
        val isFiltered = true

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testResumeUnfilteredScanAfterScreenOn() {
        // Set filtered scan flag
        val isFiltered = false
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_SCREEN_OFF)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testResumeFilteredScanAfterScreenOn() {
        // Set filtered scan flag
        val isFiltered = true
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_SCREEN_OFF)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testUnfilteredScanTimeout() {
        // Set filtered scan flag
        val isFiltered = false
        // Set a small 2 mins timeout so it does not run out of allowance
        doReturn(2.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val callback = mock<IScannerCallback>()

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_OPPORTUNISTIC
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode, callback = callback)
            // Start scan
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Wait for scan timeout
            advanceTime(2.minutes)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            assertThat(client.appScanStats.isScanTimeout(client.scannerId)).isTrue()
            // Turn off screen
            setScreenOffAndAdvanceTime()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Turn on screen
            setScreenOn(true)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as background app
            setAppBackgroundAndAdvanceTime(Binder.getCallingUid())
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testFilteredScanTimeout() {
        // Set filtered scan flag
        val isFiltered = true
        // Set a small 2 mins timeout so it does not run out of allowance
        doReturn(2.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val callback = mock<IScannerCallback>()

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode, callback = callback)
            // Start scan, this sends scan timeout message with delay
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Move time forward so scan timeout message can be dispatched
            advanceTime(2.minutes)
            // Since we are using a TestLooper, need to mock AppScanStats.isScanningTooLong
            // to return true because no real time is elapsed
            doReturn(true).whenever(appScanStats).isScanningTooLong()
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            assertThat(client.appScanStats.isScanTimeout(client.scannerId)).isTrue()
            // Turn off screen
            setScreenOffAndAdvanceTime()
            assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_SCREEN_OFF)
            // Set as background app
            setAppBackgroundAndAdvanceTime(Binder.getCallingUid())
            assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_SCREEN_OFF)
            // Turn on screen
            setScreenOn(true)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testScanTimeoutResetForNewScan() {
        // Set filtered scan flag
        val isFiltered = false
        val callback = mock<IScannerCallback>()
        // Turn on screen
        setScreenOn(true)
        // Create scan client
        val client =
            createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_POWER, callback = callback)

        // Put a timeout runnable in the map to emulate the scan being started already
        val fakeTimeoutRunnable = Runnable {}
        scanManager.scanTimeoutRunnables[client] = fakeTimeoutRunnable
        scanManager.handler.postDelayed(
            fakeTimeoutRunnable,
            DEFAULT_SCAN_TIMEOUT.dividedBy(2).toMillis(),
        )
        // Start the scan. This should remove the fake runnable and post a new one.
        startScan(client)

        // Verify that only the new, real runnable is in the map.
        assertThat(scanManager.scanTimeoutRunnables).hasSize(1)

        advanceTime(DEFAULT_SCAN_TIMEOUT.dividedBy(2))
        // After restarting the scan, we can check that the initial timeout message is not triggered
        assertThat(looper.dispatchAll()).isEqualTo(0)

        // After timeout, the next message that is run should be a timeout message
        advanceTime(DEFAULT_SCAN_TIMEOUT.dividedBy(2))

        // Dispatching should now execute the real timeout.
        looper.dispatchAll()
        // Verify the client was moved to opportunistic mode, proving the timeout logic ran.
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_OPPORTUNISTIC)
        assertThat(client.appScanStats.isScanTimeout(client.scannerId)).isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testFilteredScanOutOfAllowance(@TestParameter isFiltered: Boolean) {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            )
        scanModeMap.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan, this sends scan allowance check message with delay
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Move time forward so scan allowance check message can be dispatched
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance >= getScanAllowance()
                )
                .isTrue()
            // Turn off screen
            setScreenOffAndAdvanceTime()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as background app
            setAppBackgroundAndAdvanceTime(Binder.getCallingUid())
            // Filtered scans downgrade to SCAN_MODE_SCREEN_OFF when the screen is off.
            // Unfiltered scans are safely suspended instead, retaining their prior expectedScanMode
            // (LOW_POWER).
            assertThat(client.adjustedScanMode)
                .isEqualTo(if (isFiltered) ScanSettings.SCAN_MODE_SCREEN_OFF else expectedScanMode)
            // Turn on screen
            setScreenOn(true)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Move time forward to clear any pending refill job
            advanceTime(
                ALLOWANCE_REFILL_WINDOW -
                    (timeProvider.elapsedRealtime() -
                            client.appScanStats.scanAllowanceLedger.refillTimestamp)
                        .milliseconds
            )
            this@ScanManagerTest.looper.dispatchAll()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_connectingStateChange_recordUsage(@TestParameter isBatch: Boolean) {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_BALANCED
        var expectedSpentAllowance = kotlin.time.Duration.ZERO
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, isBatch = isBatch)
        startScan(client)

        // Slightly advance time and set as connecting
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance += getScanAllowance() / 10
        setConnectingState(true)
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)

        // Advance time to trigger clear connecting state
        advanceTime(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
        expectedSpentAllowance +=
            convertRealTimeToAllowance(
                client,
                DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING.toMillis(),
                scanMode,
            )
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_startStopSecondScan_recordUsage(@TestParameter isBatch: Boolean) {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_BALANCED
        var expectedSpentAllowance = kotlin.time.Duration.ZERO
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, isBatch = isBatch)
        startScan(client)

        // Slightly advance time and start a second scan
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance += getScanAllowance() / 10
        val second_client = createScanClient(isFiltered, scanMode, isBatch = isBatch)
        startScan(second_client)
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
        // There should be two record usage jobs when two scans are running
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(2)

        // Slightly advance time and stop the second scan
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance += getScanAllowance() / 10
        stopScan(second_client)
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_screenOffOn_recordUsage(@TestParameter isBatch: Boolean) {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_BALANCED
        var expectedSpentAllowance = kotlin.time.Duration.ZERO
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, isBatch = isBatch)
        startScan(client)

        // Slightly advance time and turn off screen
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance +=
            getScanAllowance() / 10 +
                convertRealTimeToAllowance(
                    client,
                    ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY.toMillis(),
                    scanMode,
                )
        setScreenOn(false)
        // Advance time to trigger regular scan delayed screen off throttling
        advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
        // Scans with priority strictly greater than LOW_POWER (priority 2), such as
        // SCREEN_OFF_BALANCED (priority 3), continue to aggressively consume allowance.
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)

        // Slightly advance time and turn on screen
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance += getScanAllowance() / 10
        setScreenOn(true)
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_appImportanceChange_recordUsage(@TestParameter isBatch: Boolean) {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_BALANCED
        var expectedSpentAllowance = kotlin.time.Duration.ZERO
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, isBatch = isBatch)
        startScan(client)

        // Slightly advance time and set as background app
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance +=
            getScanAllowance() / 10 +
                convertRealTimeToAllowance(
                    client,
                    ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY.toMillis(),
                    scanMode,
                )
        setAppImportance(false, Binder.getCallingUid())
        // Advance time to trigger regular scan delayed background throttling
        advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)

        // When the app is in the background, regular scans are downgraded to SCAN_MODE_LOW_POWER.
        // LOW_POWER scans do not consume scan allowance.
        // However, batch scans are not downgraded, so they remain in BALANCED mode and continue to
        // consume allowance.
        if (isBatch) {
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)
        } else {
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
        }

        // Advance time slightly before bringing the app back to the foreground.
        // (During this background period, regular scans did not consume any allowance).
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        if (isBatch) {
            expectedSpentAllowance += getScanAllowance() / 10
        }
        setAppImportance(true, Binder.getCallingUid())
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)

        // Slightly advance time and set as foreground UI, there should be no record usage jobs
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        expectedSpentAllowance += getScanAllowance() / 10
        setAppImportance(
            ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            Binder.getCallingUid(),
        )
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)

        // Slightly advance time and set as foreground app, this should bring back the record
        // usage job
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 10)
        setAppImportance(true, Binder.getCallingUid())
        // Allowance usage does not increase
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_timeout_recordUsage() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        doReturn(5.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val isFiltered = true
        // Only callback scan has timeout job
        val callback = mock<IScannerCallback>()
        val scanMode = ScanSettings.SCAN_MODE_BALANCED
        var expectedSpentAllowance = kotlin.time.Duration.ZERO
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, callback = callback)
        startScan(client)

        // Advance time to trigger timeout
        advanceTime(5.minutes)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        expectedSpentAllowance +=
            convertRealTimeToAllowance(client, 5.minutes.inWholeMilliseconds, scanMode)
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_recordUsage_timeout() {
        // Set a small allowance (2 mins) vs the 5 min timeout
        val allowanceMins = 2
        mockSystemPropertyGet(ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY, allowanceMins * 60)
        doReturn(5.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        var expectedSpentAllowance = kotlin.time.Duration.ZERO
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, callback = callback)
        startScan(client)

        // Advance 2 minutes (Allowance should hit first)
        advanceTime(allowanceMins.minutes)
        expectedSpentAllowance +=
            convertRealTimeToAllowance(client, allowanceMins.minutes.inWholeMilliseconds, scanMode)
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
        assertThat(client.appScanStats.isScanTimeout(client.scannerId)).isFalse()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)

        // Advance to 3 minutes (Timeout should trigger now)
        advanceTime(3.minutes)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        this@ScanManagerTest.looper.dispatchAll()
        // Mode remains SCREEN_OFF (the more restrictive state), but timeout is now recorded
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
        assertThat(client.appScanStats.isScanTimeout(client.scannerId)).isTrue()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance)
            .isEqualTo(expectedSpentAllowance)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowanceForNewScan() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        // Set filtered scan flag
        val isFiltered = true
        // Turn on screen
        setScreenOn(true)
        // Create scan client
        val scanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        val client = createScanClient(isFiltered, scanMode)

        // Put a record usage runnable in the map to emulate the scan being started already
        val fakeStepDownRunnable = Runnable {}
        scanManager.scanThrottler.recordUsageRunnables[client] = fakeStepDownRunnable
        scanManager.handler.postDelayed(
            fakeStepDownRunnable,
            (convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 2)
                .inWholeMilliseconds,
        )
        // Start the scan. This should remove the fake runnable and post a new one.
        startScan(client)

        // Verify that the new, real record usage runnable is in the map.
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)

        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 2)
        // After restarting the scan, we can check that the initial record allowace usage message is
        // not triggered
        assertThat(looper.dispatchAll()).isEqualTo(0)

        // The next job should record allowance usage
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 2)

        // Dispatching should now record allowance usage.
        looper.dispatchAll()
        // Verify the client was moved to SCAN_MODE_LOW_POWER mode
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance >= getScanAllowance())
            .isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowanceSkipped_scanModeScreenOff() {
        // Set filtered scan flag
        val isFiltered = true
        // Turn on screen
        setScreenOn(true)
        // Create scan client
        val scanMode = ScanSettings.SCAN_MODE_SCREEN_OFF
        val client = createScanClient(isFiltered, scanMode)

        // Start the scan.
        startScan(client)

        // Verify that there is no record usage runnable in the map.
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)

        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_SCREEN_OFF)
        assertThat(
                client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                    kotlin.time.Duration.ZERO
            )
            .isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowanceRefill_recordUsageNotScheduled_noRefillJobScheduled() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        // Set filtered scan flag
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_SCREEN_OFF
        // Turn on screen
        setScreenOn(true)
        // Create scan client
        val client = createScanClient(isFiltered, scanMode)
        startScan(client)
        assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        // Verify that there is no record usage runnable in the map.
        assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
        // Verify that there is no refill runnable in the map.
        assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowanceRefill_recordUsageNotRun_noRefillJobScheduled() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        scanModesConsumingAllowance.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            scannerCount += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan, this sends scan allowance check message with delay
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Verify that the record usage runnable is in the map.
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(scannerCount)
            // Verify that there is no refill runnable in the map.
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        kotlin.time.Duration.ZERO
                )
                .isTrue()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowanceRefill_refillJobRun() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            )
        scanModeMap.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            scannerIdCounter += 1
            scannerCount += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan, this sends scan allowance check message with delay
            startScan(client)
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(scannerCount)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Move time forward so record usage message can be dispatched
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(1)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance >= getScanAllowance()
                )
                .isTrue()
            // Move time forward so refill message can be dispatched
            advanceTime(
                ALLOWANCE_REFILL_WINDOW -
                    (timeProvider.elapsedRealtime() -
                            client.appScanStats.scanAllowanceLedger.refillTimestamp)
                        .milliseconds
            )
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(scannerCount)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        kotlin.time.Duration.ZERO
                )
                .isTrue()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testStopScan_removesRecordUsageRunnable() {
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode)

        startScan(client)

        assertThat(scanManager.scanThrottler.recordUsageRunnables).containsKey(client)

        stopScan(client)

        assertThat(scanManager.scanThrottler.recordUsageRunnables).doesNotContainKey(client)
    }

    @Test
    fun testStopScan_removesTimeoutRunnable() {
        val isFiltered = false
        val scanMode = ScanSettings.SCAN_MODE_LOW_POWER
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, callback = callback)

        startScan(client)

        assertThat(scanManager.scanTimeoutRunnables).containsKey(client)

        stopScan(client)

        assertThat(scanManager.scanTimeoutRunnables).doesNotContainKey(client)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanWithLargeAllowance(@TestParameter isFiltered: Boolean) {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            24.hours.inWholeSeconds.toInt(),
        )
        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Move time forward to clear any pending refill job
            advanceTime(
                ALLOWANCE_REFILL_WINDOW -
                    (timeProvider.elapsedRealtime() -
                            client.appScanStats.scanAllowanceLedger.refillTimestamp)
                        .milliseconds
            )
            this@ScanManagerTest.looper.dispatchAll()
            // Start scan, this sends scan allowance check message with delay
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Move time forward so scan allowance check message can be dispatched
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Allowance is refilled right after record allowance usage
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        kotlin.time.Duration.ZERO
                )
                .isTrue()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanWithPrivilegedPermission_skipAllowanceCheck(@TestParameter isFiltered: Boolean) {
        adapterService.mockPrivilegedPermission(granted = true)
        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
            // Move time forward to assert there is no scheduled jobs on the handler thread
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        kotlin.time.Duration.ZERO
                )
                .isTrue()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanWithForegroundUi_skipAllowanceCheck(@TestParameter isFiltered: Boolean) {
        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Move uid to foreground UI
            setAppImportance(
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
                Binder.getCallingUid(),
            )
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
            // Move time forward to assert there is no scheduled jobs on the handler thread
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        kotlin.time.Duration.ZERO
                )
                .isTrue()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testDelayedScreenOffThrottle_throttleJobRun() {
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_LOW_POWER to ScanSettings.SCAN_MODE_SCREEN_OFF,
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to
                    ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
            )
        scanModeMap.forEach { (scanMode, throttledScanMode) ->
            scannerIdCounter += 1
            scannerCount += 1
            Log.d(TAG, "ScanMode: $scanMode throttledScanMode: $throttledScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            startScan(client)
            // Turn off screen, this schedules screen off throttle job with delay
            setScreenOn(false)
            assertThat(scanManager.handler.hasCallbacks(scanManager.screenOffTask)).isTrue()
            // Scan mode is not throttled yet
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Move time forward so delayed screen off throttle job can run
            advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.handler.hasCallbacks(scanManager.screenOffTask)).isFalse()
            assertThat(client.adjustedScanMode).isEqualTo(throttledScanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testDelayedScreenOffThrottle_screenOn_cancelPendingJob() {
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_LOW_POWER to ScanSettings.SCAN_MODE_SCREEN_OFF,
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to
                    ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
            )
        scanModeMap.forEach { (scanMode, throttledScanMode) ->
            scannerIdCounter += 1
            scannerCount += 1
            Log.d(TAG, "ScanMode: $scanMode throttledScanMode: $throttledScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            startScan(client)
            // Turn off screen, this schedules screen off throttle job with delay
            setScreenOn(false)
            assertThat(scanManager.handler.hasCallbacks(scanManager.screenOffTask)).isTrue()
            // Scan mode is not throttled yet
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Turn on screen, this cancel any pending delayed screen off throttle job
            setScreenOn(true)
            assertThat(scanManager.handler.hasCallbacks(scanManager.screenOffTask)).isFalse()
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testDelayedBackgroundUidThrottle_throttleJobRun() {
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_LOW_POWER to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_LOW_POWER,
            )
        scanModeMap.forEach { (scanMode, throttledScanMode) ->
            scannerIdCounter += 1
            scannerCount += 1
            Log.d(TAG, "ScanMode: $scanMode throttledScanMode: $throttledScanMode")
            // Turn on screen and set as foreground app
            setScreenOn(true)
            setAppImportance(true, Binder.getCallingUid())
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            startScan(client)
            // Set as background app, this schedules background uid throttle job with delay
            setAppImportance(false, Binder.getCallingUid())
            assertThat(scanManager.backgroundUidThrottleRunnables).hasSize(1)
            // Scan mode is not throttled yet
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Move time forward so delayed background uid throttle job can run
            advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.backgroundUidThrottleRunnables).hasSize(0)
            assertThat(client.adjustedScanMode).isEqualTo(throttledScanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testDelayedBackgroundUidThrottle_changeToForeground_cancelPendingJob() {
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_LOW_POWER to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_LOW_POWER,
            )
        scanModeMap.forEach { (scanMode, throttledScanMode) ->
            scannerIdCounter += 1
            scannerCount += 1
            Log.d(TAG, "ScanMode: $scanMode throttledScanMode: $throttledScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            startScan(client)
            // Set as background app, this schedules background uid throttle job with delay
            setAppImportance(false, Binder.getCallingUid())
            assertThat(scanManager.backgroundUidThrottleRunnables).hasSize(1)
            // Scan mode is not throttled yet
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Set as foreground app, this cancel any pending delayed background uid throttle job
            setAppImportance(true, Binder.getCallingUid())
            assertThat(scanManager.backgroundUidThrottleRunnables).hasSize(0)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testSwitchForeBackgroundUnfilteredScan() {
        // Set filtered scan flag
        val isFiltered = false

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Set as background app
            setAppBackgroundAndAdvanceTime(Binder.getCallingUid())
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testSwitchForeBackgroundFilteredScan() {
        // Set filtered scan flag
        val isFiltered = true

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Set as background app
            setAppBackgroundAndAdvanceTime(Binder.getCallingUid())
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testUpgradeStartScan() {
        // Set filtered scan flag
        val isFiltered = true
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_LOW_LATENCY,
        )
        doReturn(DEFAULT_SCAN_UPGRADE_DURATION).whenever(adapterService).scanUpgradeDuration

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Wait for upgrade duration
            advanceTime(DEFAULT_SCAN_UPGRADE_DURATION)
            looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testUpDowngradeStartScanForConcurrency() {
        doReturn(DEFAULT_SCAN_UPGRADE_DURATION).whenever(adapterService).scanUpgradeDuration
        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration

        // Set filtered scan flag
        val isFiltered = true

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_BALANCED
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            // Set connecting state
            setConnectingState(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Wait for upgrade and downgrade duration
            val maxDuration: Duration =
                if (
                    DEFAULT_SCAN_UPGRADE_DURATION.compareTo(
                        DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING
                    ) > 0
                )
                    DEFAULT_SCAN_UPGRADE_DURATION
                else DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING
            advanceTime(maxDuration)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testDowngradeDuringScanForConcurrency() {
        // Set filtered scan flag
        val isFiltered = true
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_BALANCED)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
        )

        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Set connecting state
            setConnectingState(true)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Wait for downgrade duration
            advanceTime(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            looper.dispatchAll()
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
        }
    }

    @Test
    fun testDowngradeDuringScanForConcurrencyScreenOff() {
        // Set filtered scan flag
        val isFiltered = true
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_SCREEN_OFF)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED,
        )

        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Set connecting state
            setConnectingState(true)
            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Move time forward so that stop connecting action can be dispatched
            advanceTime(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            looper.dispatchAll()
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testDowngradeDuringScanForConcurrencyBackground() {
        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration

        // Set filtered scan flag
        val isFiltered = true

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            // Set connecting state
            setConnectingState(true)
            // Set as background app
            setAppBackgroundAndAdvanceTime(Binder.getCallingUid())
            // Wait for downgrade duration
            advanceTime(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testDowngradeDuringScanForConcurrencyOutOfAllowance() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration

        // Set filtered scan flag
        val isFiltered = true

        val scanModeMap =
            mapOf(
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            )
        scanModeMap.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_LOW_POWER
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")
            // Turn on screen
            setScreenOn(true)
            // Set as foreground app
            setAppImportance(true, Binder.getCallingUid())
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            // Move time forward so record allowance usage message can be dispatched
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance >= getScanAllowance()
                )
                .isTrue()
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
            // Set connecting state
            setConnectingState(true)
            // Wait for downgrade duration
            advanceTime(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(client.adjustedScanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testStartUnfilteredBatchScan() {
        // Set filtered and batch scan flag
        val isFiltered = false
        val isBatch = true
        val isAutoBatch = false
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_LOW_LATENCY,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client =
                createScanClient(isFiltered, scanMode, isBatch = isBatch, isAutoBatch = isAutoBatch)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            assertThat(scanManager.batchScanQueue).doesNotContain(client)
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).contains(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testStartFilteredBatchScan() {
        // Set filtered and batch scan flag
        val isFiltered = true
        val isBatch = true
        val isAutoBatch = false
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_LOW_LATENCY,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client =
                createScanClient(isFiltered, scanMode, isBatch = isBatch, isAutoBatch = isAutoBatch)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).contains(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_BatchScan() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        val isFiltered = true
        val isBatch = true
        val isAutoBatch = false
        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_LATENCY)
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            ScanSettings.SCAN_MODE_LOW_LATENCY,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)

            // Create scan client
            val client =
                createScanClient(isFiltered, scanMode, isBatch = isBatch, isAutoBatch = isAutoBatch)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
            // Move time forward so scan allowance check message can be dispatched
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode))
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).contains(client)
            // Allowance is refilled immediately except for SCAN_MODE_LOW_LATENCY, so scan mode
            // does not change. For SCAN_MODE_LOW_LATENCY,
            // allowance refill job is scheduled and scan mode is lowered to SCAN_MODE_LOW_POWER
            // due to out of allowance
            assertThat(scanManager.batchScanParams?.scanMode)
                .isEqualTo(
                    if (scanMode == ScanSettings.SCAN_MODE_LOW_LATENCY)
                        ScanSettings.SCAN_MODE_LOW_POWER
                    else expectedScanMode
                )
            // Move time forward so refill message can be dispatched
            advanceTime(ALLOWANCE_REFILL_WINDOW)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_BatchScanOutOfAllowance() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        val isFiltered = true
        val isBatch = true
        val isAutoBatch = false
        val previousScanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        val client =
            createScanClient(
                isFiltered,
                previousScanMode,
                isBatch = isBatch,
                isAutoBatch = isAutoBatch,
            )
        startScan(client)
        // Move time forward so scan allowance check message can be dispatched
        advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), previousScanMode))
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.appScanStats.scanAllowanceLedger.spentScanAllowance >= getScanAllowance())
            .isTrue()

        // Set scan mode map {original scan mode (ScanMode) : expected scan mode (expectedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanSettings.SCAN_MODE_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY, ScanSettings.SCAN_MODE_LOW_POWER)

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val expectedScanMode = scanModeMap.get(scanMode)
            // Create scan client
            val client =
                createScanClient(isFiltered, scanMode, isBatch = isBatch, isAutoBatch = isAutoBatch)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_stopStartScan_recordUsage() {
        mockSystemPropertyGet(
            ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY,
            6.minutes.inWholeSeconds.toInt(),
        )
        // Set filtered scan flag
        val isFiltered = true
        var scannerCount = 0
        val scanModes =
            listOf(
                ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
                ScanSettings.SCAN_MODE_LOW_LATENCY,
            )
        scanModes.forEach { scanMode ->
            scannerIdCounter += 1
            scannerCount += 1
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan, this sends scan allowance check message with delay
            startScan(client)
            // There is no usage record
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        kotlin.time.Duration.ZERO
                )
                .isTrue()
            // Move time forward half way and stop scan early
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 2)
            this@ScanManagerTest.looper.dispatchAll()
            stopScan(client)
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(0)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance ==
                        getScanAllowance() / 2
                )
                .isTrue()
            // Move time forward half way to mimic idle between scan
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 2)
            // Start scan
            startScan(client)
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(1)
            // Move time forward half way to trigger record usage job
            advanceTime(convertAllowanceToRemainingTime(client, getScanAllowance(), scanMode) / 2)
            this@ScanManagerTest.looper.dispatchAll()
            assertThat(scanManager.scanThrottler.recordUsageRunnables).hasSize(0)
            assertThat(scanManager.scanThrottler.refillRunnables).hasSize(1)
            assertThat(
                    client.appScanStats.scanAllowanceLedger.spentScanAllowance == getScanAllowance()
                )
                .isTrue()
            // Move time forward to clear any pending refill job
            advanceTime(
                ALLOWANCE_REFILL_WINDOW -
                    (timeProvider.elapsedRealtime() -
                            client.appScanStats.scanAllowanceLedger.refillTimestamp)
                        .milliseconds
            )
            this@ScanManagerTest.looper.dispatchAll()
            stopScan(client)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_timeout_recordUsage_refillsAllowance() {
        // Setup: 6 mins allowance, 5 mins timeout
        mockSystemPropertyGet(ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY, 6 * 60)
        doReturn(5.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val isFiltered = true
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        val client =
            createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_LATENCY, callback = callback)
        startScan(client)

        // Fast-forward 5 mins -> Hits Timeout
        advanceTime(5.minutes)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)

        // Slightly advance time, record usage job should not be triggered
        advanceTime(1.minutes)
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)

        // Fast-forward another 9 mins -> Hits Allowance Exhaustion
        advanceTime(9.minutes)
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)

        // Trigger Refill (1 hour later)
        advanceTime(ALLOWANCE_REFILL_WINDOW)
        this@ScanManagerTest.looper.dispatchAll()
        // Upgrades to LOW_POWER (Timeout level), NOT LOW_LATENCY (Original level)
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanAllowance_timeout_appRestart_retainsAllowanceUsage() {
        // Setup: 6 min allowance
        mockSystemPropertyGet(ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY, 6 * 60)
        doReturn(5.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val isFiltered = true
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        // First Scan Session
        var client =
            createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_LATENCY, callback = callback)
        startScan(client)

        // Fast-forward 5 mins -> Timeout hits
        advanceTime(5.minutes)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)

        // Restart Scan
        stopScan(client)
        client =
            createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_LATENCY, callback = callback)
        startScan(client)
        // New session starts at LL because Timeout reset
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_LATENCY)

        // Fast-forward 1 minute
        advanceTime(1.minutes)
        this@ScanManagerTest.looper.dispatchAll()
        // Allowance hits (5 previous + 1 current = 6 total)
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testSimultaneousTriggerTimeoutAllowanceExhaustion() {
        // Allowance set exactly to 5 minutes
        mockSystemPropertyGet(ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY, 5 * 60)
        doReturn(5.minutes.toJavaDuration()).whenever(adapterService).scanTimeout
        val isFiltered = true
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        val client =
            createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_LATENCY, callback = callback)

        startScan(client)
        // Advance 5 minutes so both Allowance and Timeout trigger at once
        advanceTime(5.minutes)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        this@ScanManagerTest.looper.dispatchAll()
        // Ensure we are in the most restrictive mode (Allowance wins as it's SCREEN_OFF)
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanWithForegroundUi_timeoutJobRun() {
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, callback = callback)
        startScan(client)

        // Move app to Foreground UI (skip allowance check)
        setAppImportance(
            ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            Binder.getCallingUid(),
        )

        // Hit the timeout
        advanceTime(DEFAULT_SCAN_TIMEOUT)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        this@ScanManagerTest.looper.dispatchAll()
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testScanWithPrivilegedPermission_timeoutJobRun() {
        // Setup: Grant privileged permission and set a small allowance (2 mins)
        adapterService.mockPrivilegedPermission(granted = true)
        val allowanceMins = 2
        mockSystemPropertyGet(ScanUtil.SCAN_ALLOWANCE_SECONDS_PROPERTY, allowanceMins * 60)

        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        val callback = mock<IScannerCallback>()
        setScreenOn(true)

        val client = createScanClient(isFiltered, scanMode, callback = callback)
        startScan(client)

        // Hit the timeout
        advanceTime(DEFAULT_SCAN_TIMEOUT)
        doReturn(true).whenever(appScanStats).isScanningTooLong()
        this@ScanManagerTest.looper.dispatchAll()

        // Verify privileged apps are only subjected to the 5-minute timeout penalty
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
        assertThat(client.appScanStats.isScanTimeout(client.scannerId)).isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_ALLOWANCE_THROTTLING_ENABLED)
    fun testCleanupOnStopScan_removesTimeoutAndAllowanceJobs() {
        val isFiltered = true
        val scanMode = ScanSettings.SCAN_MODE_LOW_LATENCY
        val callback = mock<IScannerCallback>()
        setScreenOn(true)
        val client = createScanClient(isFiltered, scanMode, callback = callback)
        startScan(client)
        assertThat(scanManager.scanTimeoutRunnables).containsKey(client)
        assertThat(scanManager.scanThrottler.recordUsageRunnables).containsKey(client)
        stopScan(client)
        assertThat(scanManager.scanTimeoutRunnables).doesNotContainKey(client)
        assertThat(scanManager.scanThrottler.recordUsageRunnables).doesNotContainKey(client)
    }

    @Test
    fun testUnfilteredAutoBatchScan() {
        // Set filtered and batch scan flag
        val isFiltered = false
        val isBatch = true
        val isAutoBatch = true
        // Set report delay for auto batch scan callback type
        scanReportDelay = ScanSettings.AUTO_BATCH_MIN_REPORT_DELAY_MILLIS

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_SCREEN_OFF
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client =
                createScanClient(isFiltered, scanMode, isBatch = isBatch, isAutoBatch = isAutoBatch)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            assertThat(scanManager.batchScanQueue).doesNotContain(client)
            assertThat(scanManager.batchScanParams).isNull()
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).doesNotContain(client)
            assertThat(scanManager.batchScanParams).isNull()
            // Turn off screen
            setScreenOffAndAdvanceTime()
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            assertThat(scanManager.batchScanQueue).doesNotContain(client)
            assertThat(scanManager.batchScanParams).isNull()
        }
    }

    @Test
    fun testFilteredAutoBatchScan() {
        // Set filtered and batch scan flag
        val isFiltered = true
        val isBatch = true
        val isAutoBatch = true
        // Set report delay for auto batch scan callback type
        scanReportDelay = ScanSettings.AUTO_BATCH_MIN_REPORT_DELAY_MILLIS

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            var expectedScanMode = expectedScanMode
            scannerIdCounter += 1
            expectedScanMode = ScanSettings.SCAN_MODE_SCREEN_OFF
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn off screen
            setScreenOffAndAdvanceTime()
            // Create scan client
            val client =
                createScanClient(isFiltered, scanMode, isBatch = isBatch, isAutoBatch = isAutoBatch)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).contains(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(client.adjustedScanMode).isEqualTo(scanMode)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).doesNotContain(client)
            assertThat(scanManager.batchScanParams).isNull()
            // Turn off screen
            setScreenOffAndAdvanceTime()
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            assertThat(scanManager.batchScanQueue).contains(client)
            assertThat(scanManager.batchScanParams?.scanMode).isEqualTo(expectedScanMode)
        }
    }

    @Test
    fun testLocationAndScreenOnOffResumeUnfilteredScan() {
        // Set filtered scan flag
        val isFiltered = false
        // Set scan mode array
        val scanModeArr =
            intArrayOf(
                ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            )

        for (i in scanModeArr.indices) {
            val scanMode = scanModeArr[i]
            Log.d(TAG, "ScanMode: $scanMode")
            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
            // Turn off location
            doReturn(false).whenever(locationManager).isLocationEnabled
            setLocationOn(false)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            // Turn off screen
            setScreenOffAndAdvanceTime()
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            // Turn on screen
            setScreenOn(true)
            assertThat(scanManager.regularScanQueue).doesNotContain(client)
            assertThat(scanManager.suspendedScanClients).contains(client)
            // Turn on location
            doReturn(true).whenever(locationManager).isLocationEnabled
            setLocationOn(true)
            assertThat(scanManager.regularScanQueue).contains(client)
            assertThat(scanManager.suspendedScanClients).doesNotContain(client)
        }
    }

    @Test
    fun testMetricsAppScanScreenOn() {
        // Set filtered scan flag
        val isFiltered = true
        val scanTestDuration: Long = 100
        // Turn on screen
        setScreenOn(true)

        // Set scan mode map {original scan mode (ScanMode) : logged scan mode (loggedScanMode)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(
            ScanSettings.SCAN_MODE_LOW_POWER,
            BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_LOW_POWER,
        )
        scanModeMap.put(
            ScanSettings.SCAN_MODE_BALANCED,
            BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_BALANCED,
        )
        scanModeMap.put(
            ScanSettings.SCAN_MODE_LOW_LATENCY,
            BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_LOW_LATENCY,
        )
        scanModeMap.put(
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_AMBIENT_DISCOVERY,
        )

        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val loggedScanMode = scanModeMap.get(scanMode)

            // Create workSource for the app
            val APP_NAME = TEST_APP_NAME + i
            val UID = 10000 + i
            val appPid = 5678
            val PACKAGE_NAME = TEST_PACKAGE_NAME + i
            val workSource = WorkSource(UID, PACKAGE_NAME)
            val workSourceUtil = WorkSourceUtil(workSource)
            val metricsReporter =
                ScanMetricsReporter(workSource, workSourceUtil, batteryStatsManager)
            val appScanStatsSpy =
                spy(
                    AppScanStats(
                        UID,
                        appPid,
                        APP_NAME,
                        workSourceUtil,
                        adapterService,
                        metricsReporter,
                        timeProvider,
                    )
                )
            // Set app importance as Foreground Service for the stats
            appScanStatsSpy.appImportance =
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
            // Create scan client for the app, which also records scan start
            val client =
                createScanClient(isFiltered, scanMode, uid = UID, appScanStatsPar = appScanStatsSpy)
            // Verify that the app scan start is logged
            inOrder
                .verify(metricsLogger)
                .logAppScanStateChanged(
                    intArrayOf(UID),
                    arrayOf(PACKAGE_NAME),
                    true,
                    true,
                    false,
                    BluetoothStatsLog
                        .LE_APP_SCAN_STATE_CHANGED__SCAN_CALLBACK_TYPE__TYPE_ALL_MATCHES,
                    BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR,
                    loggedScanMode,
                    DEFAULT_REGULAR_SCAN_REPORT_DELAY_MS.toLong(),
                    0,
                    0,
                    true,
                    false,
                    ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE,
                    "",
                )

            advanceTime(scanTestDuration)
            // Record scan stop
            client.appScanStats.recordScanStop(ScannerId(scannerIdCounter))
            // Verify that the app scan stop is logged
            inOrder
                .verify(metricsLogger)
                .logAppScanStateChanged(
                    eq(intArrayOf(UID)),
                    eq(arrayOf(PACKAGE_NAME)),
                    eq(false),
                    eq(true),
                    eq(false),
                    eq(
                        BluetoothStatsLog
                            .LE_APP_SCAN_STATE_CHANGED__SCAN_CALLBACK_TYPE__TYPE_ALL_MATCHES
                    ),
                    eq(
                        BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR
                    ),
                    eq(loggedScanMode),
                    eq(DEFAULT_REGULAR_SCAN_REPORT_DELAY_MS.toLong()),
                    eq(scanTestDuration),
                    eq(0),
                    eq(true),
                    eq(false),
                    eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                    eq(""),
                )
        }
    }

    @Test
    fun testMetricsRadioScanScreenOnOffMultiScan() {
        // Set filtered scan flag
        val isFiltered = true
        val scanTestDuration: Long = 100
        // Turn on screen
        setScreenOn(true)

        // Create workSource for the first app
        val uid1 = 10001
        val appName1 = TEST_APP_NAME + uid1
        val packageName1 = TEST_PACKAGE_NAME + uid1
        val appPid1 = 5678
        val workSource1 = WorkSource(uid1, packageName1)
        val workSourceUtil1 = WorkSourceUtil(workSource1)
        val metricsReporter1 =
            ScanMetricsReporter(workSource1, workSourceUtil1, batteryStatsManager)
        val appScanStats1 =
            spy(
                AppScanStats(
                    uid1,
                    appPid1,
                    appName1,
                    workSourceUtil1,
                    adapterService,
                    metricsReporter1,
                    timeProvider,
                )
            )
        // Set app importance as Foreground Service for the stats
        appScanStats1.appImportance =
            ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
        // Create scan client for the first app
        val client1 =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_LOW_POWER,
                uid = uid1,
                appScanStatsPar = appScanStats1,
            )
        // Start scan with lower duty cycle for the first app
        startScan(client1)
        advanceTime(scanTestDuration)

        // Create workSource for the second app
        val uid2 = 10002
        val appName2 = TEST_APP_NAME + uid2
        val packageName2 = TEST_PACKAGE_NAME + uid2
        val appPid2 = 56782
        val workSource2 = WorkSource(uid2, packageName2)
        val workSourceUtil2 = WorkSourceUtil(workSource2)
        val metricsReporter2 =
            ScanMetricsReporter(workSource2, workSourceUtil2, batteryStatsManager)
        val appScanStats2 =
            spy(
                AppScanStats(
                    uid2,
                    appPid2,
                    appName2,
                    workSourceUtil2,
                    adapterService,
                    metricsReporter2,
                    timeProvider,
                )
            )
        // Set app importance as Foreground Service for the stats
        appScanStats2.appImportance =
            ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
        // Create scan client for the second app
        val client2 =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_BALANCED,
                uid = uid2,
                appScanStatsPar = appScanStats2,
            )
        // Start scan with higher duty cycle for the second app
        startScan(client2)
        // Verify radio scan stop is logged with the first app
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(uid1)),
                eq(arrayOf(packageName1)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_LOW_POWER),
                eq(SCAN_MODE_LOW_POWER_INTERVAL_MS.toLong()),
                eq(SCAN_MODE_LOW_POWER_WINDOW_MS.toLong()),
                eq(true),
                eq(scanTestDuration),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Create workSource for the third app
        val uid3 = 10003
        val appName3 = TEST_APP_NAME + uid3
        val packageName3 = TEST_PACKAGE_NAME + uid3
        val appPid3 = 56783
        val workSource3 = WorkSource(uid3, packageName3)
        val workSourceUtil3 = WorkSourceUtil(workSource3)
        val metricsReporter3 =
            ScanMetricsReporter(workSource3, workSourceUtil3, batteryStatsManager)
        val appScanStats3 =
            spy(
                AppScanStats(
                    uid3,
                    appPid3,
                    appName3,
                    workSourceUtil3,
                    adapterService,
                    metricsReporter3,
                    timeProvider,
                )
            )
        // Set app importance as Foreground Service for the stats
        appScanStats3.appImportance =
            ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
        // Create scan client for the third app
        val client3 =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_LOW_LATENCY,
                uid = uid3,
                appScanStatsPar = appScanStats3,
            )
        // Start scan with highest duty cycle for the third app
        startScan(client3)
        // Verify radio scan stop is logged with the second app
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(uid2)),
                eq(arrayOf(packageName2)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_BALANCED),
                eq(SCAN_MODE_BALANCED_INTERVAL_MS.toLong()),
                eq(SCAN_MODE_BALANCED_WINDOW_MS.toLong()),
                eq(true),
                eq(scanTestDuration),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Create workSource for the fourth app
        val uid4 = 10004
        val appName4 = TEST_APP_NAME + uid4
        val packageName4 = TEST_PACKAGE_NAME + uid4
        val appPid4 = 56784
        val workSource4 = WorkSource(uid4, packageName4)
        val workSourceUtil4 = WorkSourceUtil(workSource4)
        val metricsReporter4 =
            ScanMetricsReporter(workSource4, workSourceUtil4, batteryStatsManager)
        val appScanStats4 =
            spy(
                AppScanStats(
                    uid4,
                    appPid4,
                    appName4,
                    workSourceUtil4,
                    adapterService,
                    metricsReporter4,
                    timeProvider,
                )
            )
        // Set app importance as Foreground Service for the stats
        appScanStats4.appImportance =
            ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
        // Create scan client for the fourth app
        val client4 =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
                uid = uid4,
                appScanStatsPar = appScanStats4,
            )
        // Start scan with lower duty cycle for the fourth app
        startScan(client4)
        // Verify radio scan stop is not logged with the third app since there is no change in radio
        // scan
        inOrder
            .verify(metricsLogger, never())
            .logRadioScanStopped(
                eq(intArrayOf(uid3)),
                eq(arrayOf(packageName3)),
                any<Int>(),
                any<Int>(),
                any<Long>(),
                any<Long>(),
                any<Boolean>(),
                any<Long>(),
                any<Int>(),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Set as background app
        setAppImportance(false, uid1)
        setAppImportance(false, uid2)
        setAppImportance(false, uid3)
        setAppImportance(false, uid4)
        // Turn off screen
        setScreenOn(false)
        // 'scan_allowance_throttling_enabled' flag is used to gate delayed background / screen off
        // throttling
        if (scanManager.scanThrottler.isScanAllowanceThrottlingEnabled()) {
            advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
            this@ScanManagerTest.looper.dispatchAll()
        }
        // Verify radio scan stop is logged with the third app when screen turns off
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(uid3)),
                eq(arrayOf(packageName3)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(
                    BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_LOW_LATENCY
                ),
                eq(SCAN_MODE_LOW_LATENCY_INTERVAL_MS.toLong()),
                eq(SCAN_MODE_LOW_LATENCY_WINDOW_MS.toLong()),
                eq(true),
                eq(scanTestDuration * 2),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Get the most aggressive scan client when screen is off
        // Since all the clients are updated to SCAN_MODE_SCREEN_OFF when screen is off and
        // app is in background mode, get the first client in the iterator
        val scanClients = scanManager.regularScanQueue
        val mostAggressiveClient = scanClients.iterator().next()

        // Turn on screen
        setScreenOn(true)
        // Set as foreground app
        setAppImportance(true, uid1)
        setAppImportance(true, uid2)
        setAppImportance(true, uid3)
        setAppImportance(true, uid4)
        // Verify radio scan stop is logged with the third app when screen turns on
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(mostAggressiveClient.appUid)),
                eq(arrayOf(TEST_PACKAGE_NAME + mostAggressiveClient.appUid)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(convertScanMode(mostAggressiveClient.requestedScanMode)),
                eq(SCAN_MODE_SCREEN_OFF_LOW_POWER_INTERVAL.toMillis()),
                eq(SCAN_MODE_SCREEN_OFF_LOW_POWER_WINDOW.toMillis()),
                eq(false),
                eq(scanTestDuration),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE + 1),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Stop scan for the fourth app
        stopScan(client4)
        // Verify radio scan stop is not logged with the third app since there is no change in radio
        // scan
        inOrder
            .verify(metricsLogger, never())
            .logRadioScanStopped(
                eq(intArrayOf(uid3)),
                eq(arrayOf(packageName3)),
                any<Int>(),
                any<Int>(),
                any<Long>(),
                any<Long>(),
                any<Boolean>(),
                any<Long>(),
                any<Int>(),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Stop scan for the third app
        stopScan(client3)
        // Verify radio scan stop is logged with the third app
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(uid3)),
                eq(arrayOf(packageName3)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(
                    BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_LOW_LATENCY
                ),
                eq(SCAN_MODE_LOW_LATENCY_INTERVAL_MS.toLong()),
                eq(SCAN_MODE_LOW_LATENCY_WINDOW_MS.toLong()),
                eq(true),
                eq(scanTestDuration * 2),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Stop scan for the second app
        stopScan(client2)
        // Verify radio scan stop is logged with the second app
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(uid2)),
                eq(arrayOf(packageName2)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_BALANCED),
                eq(SCAN_MODE_BALANCED_INTERVAL_MS.toLong()),
                eq(SCAN_MODE_BALANCED_WINDOW_MS.toLong()),
                eq(true),
                eq(scanTestDuration),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                eq(""),
            )
        advanceTime(scanTestDuration)

        // Stop scan for the first app
        stopScan(client1)
        // Verify radio scan stop is logged with the first app
        inOrder
            .verify(metricsLogger)
            .logRadioScanStopped(
                eq(intArrayOf(uid1)),
                eq(arrayOf(packageName1)),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_TYPE__SCAN_TYPE_REGULAR),
                eq(BluetoothStatsLog.LE_APP_SCAN_STATE_CHANGED__LE_SCAN_MODE__SCAN_MODE_LOW_POWER),
                eq(SCAN_MODE_LOW_POWER_INTERVAL_MS.toLong()),
                eq(SCAN_MODE_LOW_POWER_WINDOW_MS.toLong()),
                eq(true),
                eq(scanTestDuration),
                eq(ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE),
                eq(""),
            )
    }

    @Test
    fun testMetricsScanRadioDurationScreenOn() {
        // Set filtered scan flag
        val isFiltered = true
        // Turn on screen
        setScreenOn(true)
        clearInvocations(metricsLogger)
        // Create scan client
        val client = createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_POWER)
        // Start scan
        startScan(client)
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
        advanceTime(50)
        // Stop scan
        stopScan(client)
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
    }

    @Test
    fun testMetricsScanRadioDurationScreenOnOff() {
        // Set filtered scan flag
        val isFiltered = true
        // Turn on screen
        setScreenOn(true)
        clearInvocations(metricsLogger)
        // Create scan client
        val client = createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_POWER)
        // Start scan
        startScan(client)
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
        advanceTime(50)
        // Turn off screen
        setScreenOffAndAdvanceTime()
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
        advanceTime(50)
        // Turn on screen
        setScreenOn(true)
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger)
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
        advanceTime(50)
        // Stop scan
        stopScan(client)
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
    }

    @Test
    fun testMetricsScanRadioDurationMultiScan() {
        // Set filtered scan flag
        val isFiltered = true
        // Turn on screen
        setScreenOn(true)
        clearInvocations(metricsLogger)
        // Create scan clients with different duty cycles
        val client = createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_POWER)
        val client2 = createScanClient(isFiltered, ScanSettings.SCAN_MODE_BALANCED)
        // Start scan with lower duty cycle
        startScan(client)
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
        advanceTime(50)
        // Start scan with higher duty cycle
        startScan(client2)
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
        advanceTime(50)
        // Stop scan with lower duty cycle
        stopScan(client)
        inOrder.verify(metricsLogger, never()).cacheCount(any<Int>(), any<Long>())
        // Stop scan with higher duty cycle
        stopScan(client2)
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_ON),
                any<Long>(),
            )
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(
                eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR_SCREEN_OFF),
                any<Long>(),
            )
    }

    @Test
    fun testMetricsScanRadioWeightedDuration() {
        // Set filtered scan flag
        val isFiltered = true
        val scanTestDuration: Long = 100
        // Set scan mode map {scan mode (ScanMode) : scan weight (ScanWeight)}
        val scanModeMap = SparseIntArray()
        scanModeMap.put(ScanSettings.SCAN_MODE_SCREEN_OFF, ScanUtil.WEIGHT_SCREEN_OFF_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_POWER, ScanUtil.WEIGHT_LOW_POWER)
        scanModeMap.put(ScanSettings.SCAN_MODE_BALANCED, ScanUtil.WEIGHT_BALANCED)
        scanModeMap.put(ScanSettings.SCAN_MODE_LOW_LATENCY, ScanUtil.WEIGHT_LOW_LATENCY)
        scanModeMap.put(ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY, ScanUtil.WEIGHT_AMBIENT_DISCOVERY)

        // Turn on screen
        setScreenOn(true)
        for (i in 0..<scanModeMap.size()) {
            val scanMode = scanModeMap.keyAt(i)
            val weightedScanDuration =
                (scanTestDuration * scanModeMap.get(scanMode) * 0.01).toLong()
            Log.d(TAG, "ScanMode: $scanMode weightedScanDuration: $weightedScanDuration")

            // Create scan client
            val client = createScanClient(isFiltered, scanMode)
            // Start scan
            startScan(client)
            // Wait for scan test duration
            advanceTime(Duration.ofMillis(scanTestDuration))
            // Stop scan
            stopScan(client)
            inOrder
                .verify(metricsLogger)
                .cacheCount(
                    eq(BluetoothProtoEnums.LE_SCAN_RADIO_DURATION_REGULAR),
                    eq(weightedScanDuration),
                )
        }
    }

    @Test
    fun testMetricsScreenOnOff() {
        // Turn off screen initially
        setScreenOffAndAdvanceTime()
        clearInvocations(metricsLogger)
        // Turn on screen
        setScreenOn(true)
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(eq(BluetoothProtoEnums.SCREEN_OFF_EVENT), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.SCREEN_ON_EVENT), any<Long>())
        // Turn off screen
        setScreenOffAndAdvanceTime()
        inOrder
            .verify(metricsLogger, never())
            .cacheCount(eq(BluetoothProtoEnums.SCREEN_ON_EVENT), any<Long>())
        inOrder
            .verify(metricsLogger)
            .cacheCount(eq(BluetoothProtoEnums.SCREEN_OFF_EVENT), any<Long>())
    }

    @Test
    fun testDowngradeWithNonNullClientAppScanStats() {
        // Set filtered scan flag
        val isFiltered = true

        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration

        // Turn off screen
        setScreenOffAndAdvanceTime()
        // Create scan client
        val client = createScanClient(isFiltered, ScanSettings.SCAN_MODE_LOW_LATENCY)
        // Start Scan
        startScan(client)
        assertThat(scanManager.regularScanQueue).contains(client)
        assertThat(scanManager.suspendedScanClients).doesNotContain(client)
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_LATENCY)
        // Set connecting state
        setConnectingState(true)
        // SCAN_MODE_LOW_LATENCY is now downgraded to SCAN_MODE_BALANCED
        assertThat(client.adjustedScanMode).isEqualTo(ScanSettings.SCAN_MODE_BALANCED)
    }

    @Test
    fun profileConnectionStateChanged_sendStartConnectionMessage() {
        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration
        assertThat(scanManager.isConnecting).isFalse()

        scanManager.profileConnectionStateChanged(
            BluetoothProfile.A2DP,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTING,
        )

        looper.dispatchAll()
        assertThat(scanManager.isConnecting).isTrue()
    }

    @Test
    fun multipleProfileConnectionStateChanged_updateCountersCorrectly() {
        doReturn(DEFAULT_SCAN_DOWNGRADE_DURATION_BT_CONNECTING)
            .whenever(adapterService)
            .scanDowngradeDuration
        assertThat(scanManager.isConnecting).isFalse()

        scanManager.profileConnectionStateChanged(
            BluetoothProfile.HEADSET,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTING,
        )
        scanManager.profileConnectionStateChanged(
            BluetoothProfile.A2DP,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTING,
        )
        scanManager.profileConnectionStateChanged(
            BluetoothProfile.HID_HOST,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTING,
        )
        looper.dispatchAll()
        assertThat(scanManager.profilesConnecting).isEqualTo(3)
    }

    @Test
    fun getNumOfTrackingAdvertisements_withMaxTrackableAdvertisement() {
        val scanSettings: ScanSettings?
        scanSettings =
            ScanSettings.Builder().setNumOfMatches(ScanSettings.MATCH_NUM_MAX_ADVERTISEMENT).build()

        assertThat(scanManager.getNumOfTrackingAdvertisements(scanSettings))
            .isEqualTo(DEFAULT_TOTAL_NUM_OF_TRACKABLE_ADVERTISEMENTS / 4)
    }

    @Test
    fun startScan_withPhy1M() {
        verifyPhyScanForAllScanModes(
            BluetoothDevice.PHY_LE_1M,
            expectedPhyMask = BluetoothDevice.PHY_LE_1M_MASK,
            expect1m = true,
            expectCoded = false,
        )
    }

    @Test
    fun startScan_withPhyCoded() {
        verifyPhyScanForAllScanModes(
            BluetoothDevice.PHY_LE_CODED,
            expectedPhyMask = BluetoothDevice.PHY_LE_CODED_MASK,
            expect1m = false,
            expectCoded = true,
        )
    }

    @Test
    fun startScan_withAllSupportedPhys() {
        verifyPhyScanForAllScanModes(
            ScanSettings.PHY_LE_ALL_SUPPORTED,
            expectedPhyMask = BluetoothDevice.PHY_LE_1M_MASK or BluetoothDevice.PHY_LE_CODED_MASK,
            expect1m = true,
            expectCoded = true,
        )
    }

    // PHY_LE_1M: 1, PHY_LE_CODED: 3, PHY_LE_ALL_SUPPORTED: 255
    private fun verifyPhyScanForAllScanModes(
        phy: Int,
        expectedPhyMask: Int,
        expect1m: Boolean,
        expectCoded: Boolean,
    ) {
        val isFiltered = false
        val isEmptyFilter = false

        defaultScanMode.forEach { (scanMode, expectedScanMode) ->
            scannerIdCounter += 1
            Log.d(TAG, "ScanMode: $scanMode expectedScanMode: $expectedScanMode")

            // Turn on screen
            setScreenOn(true)
            // Create scan client
            val scannerId = ScannerId(scannerIdCounter)
            val client =
                createScanClient(
                    isFiltered,
                    scanMode,
                    isEmptyFilter,
                    scannerId = scannerId,
                    phy = phy,
                )
            startScan(client)

            assertThat(client.settings.phy).isEqualTo(phy)

            verify(nativeInterface)
                .setScanParameters(
                    eqValueClass(if (expect1m) scannerId else ScannerId(0)) { it.value },
                    any<Int>(),
                    any<Int>(),
                    eqValueClass(if (expectCoded) scannerId else ScannerId(0)) { it.value },
                    any<Int>(),
                    any<Int>(),
                    eq(expectedPhyMask),
                )

            // Stop scan
            stopScan(client)
        }
    }

    @Test
    fun startScan_phyTestMultiplexing() {
        val scannerId1m = ScannerId(++scannerIdCounter)
        val scannerIdCoded = ScannerId(++scannerIdCounter)

        // Turn on screen
        setScreenOn(true)

        // Create 1m scan client
        val client1m =
            createScanClient(
                true,
                ScanSettings.SCAN_MODE_LOW_LATENCY,
                false,
                scannerId = scannerId1m,
                phy = BluetoothDevice.PHY_LE_1M,
            )

        // Start scan on 1m
        startScan(client1m)

        assertThat(client1m.settings.phy).isEqualTo(BluetoothDevice.PHY_LE_1M)
        verify(nativeInterface)
            .setScanParameters(
                eqValueClass(scannerId1m) { it.value },
                eq(Util.millsToUnit(SCAN_MODE_LOW_LATENCY_INTERVAL_MS)),
                eq(Util.millsToUnit(SCAN_MODE_LOW_LATENCY_WINDOW_MS)),
                eqValueClass(ScannerId(0)) { it.value },
                any<Int>(),
                any<Int>(),
                eq(BluetoothDevice.PHY_LE_1M_MASK),
            )

        // Create coded scan client
        val clientCoded =
            createScanClient(
                true,
                ScanSettings.SCAN_MODE_BALANCED,
                false,
                scannerId = scannerIdCoded,
                phy = BluetoothDevice.PHY_LE_CODED,
            )

        // Start scan on coded
        startScan(clientCoded)

        assertThat(clientCoded.settings.phy).isEqualTo(BluetoothDevice.PHY_LE_CODED)
        verify(nativeInterface)
            .setScanParameters(
                eqValueClass(scannerId1m) { it.value },
                eq(Util.millsToUnit(SCAN_MODE_LOW_LATENCY_INTERVAL_MS)),
                eq(Util.millsToUnit(SCAN_MODE_LOW_LATENCY_WINDOW_MS)),
                eqValueClass(scannerIdCoded) { it.value },
                eq(Util.millsToUnit(SCAN_MODE_BALANCED_INTERVAL_MS)),
                eq(Util.millsToUnit(SCAN_MODE_BALANCED_WINDOW_MS)),
                eq(BluetoothDevice.PHY_LE_1M_MASK or BluetoothDevice.PHY_LE_CODED_MASK),
            )

        // Stop scan on 1m
        stopScan(client1m)

        verify(nativeInterface)
            .setScanParameters(
                eqValueClass(ScannerId(0)) { it.value },
                any<Int>(),
                any<Int>(),
                eqValueClass(scannerIdCoded) { it.value },
                eq(Util.millsToUnit(SCAN_MODE_BALANCED_INTERVAL_MS)),
                eq(Util.millsToUnit(SCAN_MODE_BALANCED_WINDOW_MS)),
                eq(BluetoothDevice.PHY_LE_CODED_MASK),
            )

        // Stop scan on coded
        stopScan(clientCoded)

        verify(nativeInterface, atLeastOnce()).scan(eq(false), any<String>())
        verify(nativeInterface, never())
            .setScanParameters(
                anyScannerId(),
                any<Int>(),
                any<Int>(),
                anyScannerId(),
                any<Int>(),
                any<Int>(),
                eq(0),
            )
    }

    @Test
    fun testMsftScan() {
        doReturn(true).whenever(nativeInterface).isMsftSupported()
        simulateIsOffloadFilteringSupported(false)

        val isFiltered = true
        val serviceUuid = ParcelUuid(UUID.fromString("12345678-90AB-CDEF-1234-567890ABCDEF"))
        val serviceData = byteArrayOf(0x01, 0x02, 0x03)

        // Create new ScanManager since sysprop and MSFT support are only checked when
        // ScanManager is created
        scanManager =
            ScanManager(
                adapterService,
                scanController,
                nativeInterface,
                scanRadioStats,
                looper.looper,
                timeProvider,
                nativeCallback,
            )

        // Turn on screen
        setScreenOn(true)
        // Create scan client with service data
        val scanFilterList =
            listOf(ScanFilter.Builder().setServiceData(serviceUuid, serviceData).build())
        val client =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = false,
                isAutoBatch = false,
                uid = Binder.getCallingUid(),
                appScanStatsPar = appScanStats,
                filterList = scanFilterList,
            )
        // Start scan
        startScan(client)

        // Create another scan client with the same service data
        val anotherClient =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = false,
                isAutoBatch = false,
                uid = Binder.getCallingUid(),
                appScanStatsPar = appScanStats,
                filterList = scanFilterList,
            )
        // Start scan
        startScan(anotherClient)

        // Verify MSFT APIs are only called once
        verify(nativeInterface)
            .msftAdvMonitorAdd(
                any<MsftAdvMonitor.Monitor>(),
                any<Array<MsftAdvMonitor.Pattern>>(),
                any<MsftAdvMonitor.Uuid>(),
                any<MsftAdvMonitor.Address>(),
                any<Int>(),
            )
        verify(nativeInterface).msftAdvMonitorEnable(eq(true))
    }

    @Test
    fun testPreferApcfOverMsftScan() {
        doReturn(true).whenever(nativeInterface).isMsftSupported()
        simulateIsOffloadFilteringSupported(true)

        val isFiltered = true
        val serviceUuid = ParcelUuid(UUID.fromString("12345678-90AB-CDEF-1234-567890ABCDEF"))
        val serviceData = byteArrayOf(0x01, 0x02, 0x03)

        // Create new ScanManager since sysprop and MSFT support are only on ScanManager creation
        scanManager =
            ScanManager(
                adapterService,
                scanController,
                nativeInterface,
                scanRadioStats,
                looper.looper,
                timeProvider,
                nativeCallback,
            )

        // Turn on screen
        setScreenOn(true)
        // Create scan client with service data
        val scanFilterList =
            listOf(ScanFilter.Builder().setServiceData(serviceUuid, serviceData).build())
        val scannerId = ScannerId(1)
        val client =
            createScanClient(
                isFiltered,
                ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = false,
                isAutoBatch = false,
                uid = Binder.getCallingUid(),
                appScanStatsPar = appScanStats,
                filterList = scanFilterList,
                scannerId = scannerId,
            )
        // Start scan
        startScan(client)

        // Verify APCF APIs are called
        verify(nativeInterface).scanFilterParamAdd(any<FilterParams>())

        // Verify MSFT APIs are never called
        verify(nativeInterface, never())
            .msftAdvMonitorAdd(
                any<MsftAdvMonitor.Monitor>(),
                any<Array<MsftAdvMonitor.Pattern>>(),
                any<MsftAdvMonitor.Uuid>(),
                any<MsftAdvMonitor.Address>(),
                any<Int>(),
            )
        verify(nativeInterface, never()).msftAdvMonitorEnable(any<Boolean>())

        // Stop scan
        stopScan(client)

        // Verify APCF APIs are called
        verify(nativeInterface)
            .scanFilterParamDelete(eqValueClass(scannerId) { it.value }, any<Int>())

        // Verify MSFT APIs are never called
        verify(nativeInterface, never()).msftAdvMonitorRemove(any<Int>(), any<Int>())
        verify(nativeInterface, never()).msftAdvMonitorEnable(any<Boolean>())
    }

    @Test
    fun testRestartScan_noRegularClients() {
        // Verifies that when there are no regular scan clients, the scan is only stopped
        // and not started again.
        scanManager.restartScan("testCaller")

        verify(nativeInterface).scan(false, "testCaller")
        verify(nativeInterface, never()).scan(eq(true), any())
    }

    @Test
    fun testRestartScan_withRegularClients() {
        // Turn on screen to allow regular scan to start
        setScreenOn(true)

        // Create and start a regular scan client
        val client =
            createScanClient(isFiltered = false, scanMode = ScanSettings.SCAN_MODE_LOW_POWER)
        startScan(client)

        // Clear invocations from the initial startScan call
        clearInvocations(nativeInterface)

        // Verifies that when there are regular scan clients, the scan is stopped and then started
        // again.
        scanManager.restartScan("testCaller")

        verify(nativeInterface).scan(false, "testCaller")
        verify(nativeInterface).scan(true, "testCaller")
    }

    @Test
    @DisableFlags(Flags.FLAG_BATCH_SCAN_USES_ON_ALARM_LISTENER)
    fun testBatchScanAlarm_withFlagOff_usesPendingIntent() {
        val client =
            createScanClient(
                isFiltered = true,
                scanMode = ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = true,
            )
        startScan(client)

        verify(alarmManager)
            .setWindow(
                eq(AlarmManager.ELAPSED_REALTIME_WAKEUP),
                any<Long>(),
                any<Long>(),
                any<PendingIntent>(),
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_BATCH_SCAN_USES_ON_ALARM_LISTENER)
    fun testBatchScanAlarm_usesListener() {
        val client =
            createScanClient(
                isFiltered = true,
                scanMode = ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = true,
            )
        startScan(client)

        verify(alarmManager)
            .setWindow(
                eq(AlarmManager.ELAPSED_REALTIME_WAKEUP),
                any<Long>(),
                any<Long>(),
                eq(BatchScanUtil.ALARM_TAG),
                any<AlarmManager.OnAlarmListener>(),
                any<Handler>(),
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_BATCH_SCAN_USES_ON_ALARM_LISTENER)
    fun testBatchScanAlarm_triggerListener_flushesResults() {
        val scannerId = ScannerId(1)
        val client =
            createScanClient(
                isFiltered = true,
                scanMode = ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = true,
                scannerId = scannerId,
            )
        val listenerCaptor = argumentCaptor<AlarmManager.OnAlarmListener>()
        startScan(client)

        verify(alarmManager).setWindow(any(), any(), any(), any(), listenerCaptor.capture(), any())
        listenerCaptor.firstValue.onAlarm()
        looper.dispatchAll()
        verify(nativeInterface).readScanReports(scannerId, ScanUtil.SCAN_RESULT_TYPE_FULL)
    }

    @Test
    @EnableFlags(Flags.FLAG_BATCH_SCAN_USES_ON_ALARM_LISTENER)
    fun testBatchScanCleanup_cancelsListener() {
        val client =
            createScanClient(
                isFiltered = true,
                scanMode = ScanSettings.SCAN_MODE_LOW_POWER,
                isBatch = true,
            )
        val listenerCaptor = argumentCaptor<AlarmManager.OnAlarmListener>()
        startScan(client)

        verify(alarmManager).setWindow(any(), any(), any(), any(), listenerCaptor.capture(), any())
        scanManager.cleanup()
        verify(alarmManager, times(2)).cancel(eq(listenerCaptor.firstValue))
    }

    private fun createScanClient(
        isFiltered: Boolean,
        scanMode: Int,
        isEmptyFilter: Boolean = false,
        isBatch: Boolean = false,
        isAutoBatch: Boolean = false,
        uid: Int = Binder.getCallingUid(),
        appScanStatsPar: AppScanStats = this@ScanManagerTest.appScanStats,
        scannerId: ScannerId? = null,
        phy: Int? = null,
        filterList: List<ScanFilter>? = null,
        callback: IScannerCallback? = null,
    ): ScanClient {
        val settings =
            ScanSettings.Builder()
                .apply {
                    setScanMode(scanMode)
                    if (isBatch) {
                        setReportDelay(scanReportDelay)
                        if (isAutoBatch) {
                            setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH)
                        }
                    }
                    phy?.let { setPhy(it) }
                }
                .build()
        val filters =
            filterList
                ?: if (isFiltered) {
                    if (isEmptyFilter) {
                        listOf(ScanFilter.Builder().build())
                    } else {
                        listOf(ScanFilter.Builder().setDeviceName("TestName").build())
                    }
                } else {
                    emptyList()
                }
        val scannerIdForClient = scannerId ?: ScannerId(++scannerIdCounter)
        return ScanClient(
                mock<ScannerApp.Registered> {
                    doReturn(scannerIdForClient).whenever(it).scannerId
                    doReturn(uid).whenever(it).uid
                    doReturn(settings).whenever(it).settings
                    doReturn(filters).whenever(it).filters
                    doReturn(mock<UserHandle>()).whenever(it).userHandle
                    doReturn(appScanStatsPar).whenever(it).appScanStats
                    if (callback != null) {
                        doReturn(ScannerApp.Type.Callback(source, callback)).whenever(it).type
                    } else {
                        doReturn(ScannerApp.Type.PendingIntent(mock<PendingIntent>()))
                            .whenever(it)
                            .type
                    }
                }
            )
            .apply {
                appScanStats.recordScanStart(
                    settings,
                    filters,
                    isFiltered,
                    false,
                    scannerIdForClient,
                    null,
                )
            }
    }

    private fun advanceTime(amountToAdvance: Duration) {
        looper.moveTimeForward(amountToAdvance.toMillis())
        timeProvider.advanceTime(amountToAdvance)
    }

    private fun advanceTime(amountToAdvanceMillis: Long) {
        looper.moveTimeForward(amountToAdvanceMillis)
        timeProvider.advanceTime(Duration.ofMillis(amountToAdvanceMillis))
    }

    private fun advanceTime(amountToAdvance: kotlin.time.Duration) {
        looper.moveTimeForward(amountToAdvance.inWholeMilliseconds)
        timeProvider.advanceTime(amountToAdvance)
    }

    private fun startScan(client: ScanClient) {
        scanManager.startScan(client)
    }

    private fun stopScan(client: ScanClient) = executeSync {
        scanManager.stopScan(client.scannerId)
    }

    private fun setScreenOn(isScreenOn: Boolean) = executeSync {
        AppScanStats.setScreenState(isScreenOn)
        scanRadioStats.setScreenState(isScreenOn)
        if (isScreenOn) {
            scanManager.screenOn()
        } else {
            scanManager.screenOff()
        }
    }

    private fun setScreenOffAndAdvanceTime() {
        setScreenOn(false)
        // Advance time to trigger delayed screen off throttling
        if (scanManager.scanThrottler.isScanAllowanceThrottlingEnabled()) {
            advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
            this@ScanManagerTest.looper.dispatchAll()
        }
    }

    private fun setLocationOn(isLocationOn: Boolean) = executeSync {
        if (isLocationOn) scanManager.resumeScans() else scanManager.suspendScans()
    }

    private fun setAppImportance(isForeground: Boolean, uid: Int) {
        val importance =
            if (isForeground) ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
            else ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE + 1
        val uidImportance = ScanManager.UidImportance(uid, importance)
        executeSync { scanManager.onImportanceChange(uidImportance) }
    }

    private fun setAppImportance(importance: Int, uid: Int) {
        val uidImportance = ScanManager.UidImportance(uid, importance)
        executeSync { scanManager.onImportanceChange(uidImportance) }
    }

    private fun setAppBackgroundAndAdvanceTime(uid: Int) {
        val importance = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE + 1
        val uidImportance = ScanManager.UidImportance(uid, importance)
        executeSync { scanManager.onImportanceChange(uidImportance) }
        // Advance time to trigger delayed background throttling
        if (scanManager.scanThrottler.isScanAllowanceThrottlingEnabled()) {
            advanceTime(ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY)
            this@ScanManagerTest.looper.dispatchAll()
        }
    }

    private fun setConnectingState(isConnecting: Boolean) = executeSync {
        if (isConnecting) scanManager.connectingState() else scanManager.clearConnectingState()
    }

    private fun executeSync(r: Runnable) {
        scanManager.handler.post(r)
        assertThat(looper.dispatchAll()).isEqualTo(1)
    }

    private fun simulateIsOffloadFilteringSupported(supported: Boolean) {
        val filterCount = if (supported) ScanUtil.MIN_OFFLOADED_FILTERS else 0
        doReturn(filterCount).whenever(adapterService).numOfOffloadedScanFilterSupported
    }

    companion object {
        private const val DEFAULT_REGULAR_SCAN_REPORT_DELAY_MS = 0
        private const val DEFAULT_BATCH_SCAN_REPORT_DELAY_MS = 100
        private const val DEFAULT_NUM_OFFLOAD_SCAN_FILTER = 16
        private const val DEFAULT_BYTES_OFFLOAD_SCAN_RESULT_STORAGE = 4096
        private const val DEFAULT_TOTAL_NUM_OF_TRACKABLE_ADVERTISEMENTS = 32
        private const val TEST_SCAN_QUOTA_COUNT = 5
        private const val TEST_APP_NAME = "Test"
        private const val TEST_PACKAGE_NAME = "com.test.package"
        private const val TEST_PRIVILEGED_PACKAGE_NAME = "com.test.privileged.package"

        private val defaultScanMode =
            mapOf(
                ScanSettings.SCAN_MODE_LOW_POWER to ScanSettings.SCAN_MODE_LOW_POWER,
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            )

        private val scanModesConsumingAllowance =
            mapOf(
                ScanSettings.SCAN_MODE_BALANCED to ScanSettings.SCAN_MODE_BALANCED,
                ScanSettings.SCAN_MODE_LOW_LATENCY to ScanSettings.SCAN_MODE_LOW_LATENCY,
                ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY,
            )
    }
}
