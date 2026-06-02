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

package com.android.bluetooth.broadcastsink

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.IBluetoothLeBroadcastSinkCallback
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.AttributionSource
import android.os.Binder
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.android.bluetooth.TestLooper
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.le_audio.LeAudioConstants
import com.android.bluetooth.le_scan.ScanController
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.anyInt
import org.mockito.Mockito.clearInvocations
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.capture
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever

/** Unit tests for [BroadcastSinkService] */
@RunWith(AndroidJUnit4::class)
@EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
class BroadcastSinkServiceTest {

    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var scanController: ScanController
    @Mock private lateinit var bluetoothManager: BluetoothManager
    @Mock private lateinit var bluetoothAdapter: BluetoothAdapter
    @Mock private lateinit var sinkCallback: IBluetoothLeBroadcastSinkCallback
    @Mock private lateinit var nativeInterface: LeAudioBroadcastSinkNativeInterface
    @Mock private lateinit var binder: Binder
    @Mock private lateinit var attributionSource: AttributionSource

    private val scannerCallbackCaptor = argumentCaptor<IScannerCallback>()
    private val scanFilterListCaptor = argumentCaptor<List<ScanFilter>>()
    private val scanSettingsCaptor = argumentCaptor<ScanSettings>()

    private lateinit var service: BroadcastSinkService
    private lateinit var testLooper: TestLooper
    private lateinit var defaultDevice: BluetoothDevice

    // Helper to simulate a successful scan start
    private fun simulateScanStarted() {
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)
        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()
        clearInvocations(sinkCallback)
    }

    // Helper to get the captured IScannerCallback
    private fun getCapturedScannerCallback(): IScannerCallback {
        // Expect only one registration call per test setup
        verify(scanController, times(1))
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                scannerCallbackCaptor.capture(),
                any<ScanSettings>(),
                any<List<ScanFilter>>(),
            )
        return scannerCallbackCaptor.lastValue
    }

    @Before
    fun setUp() {
        testLooper = TestLooper()
        defaultDevice = getTestDevice("00:11:22:33:44:11", BluetoothDevice.ADDRESS_TYPE_RANDOM)
        doReturn(bluetoothManager)
            .whenever(adapterService)
            .getSystemService(BluetoothManager::class.java)
        doReturn(bluetoothAdapter).whenever(bluetoothManager).adapter
        doReturn(attributionSource).whenever(adapterService).getAttributionSource()
        doReturn(1234).whenever(attributionSource).getUid()
        doReturn(5678).whenever(attributionSource).getPid()
        doReturn("test_tag").whenever(attributionSource).getAttributionTag()
        // Mock post to execute immediately for testing
        doAnswer { invocation ->
                val block = invocation.getArgument<ScanController.() -> Unit>(0)
                scanController.block()
                null
            }
            .whenever(scanController)
            .post(any<ScanController.() -> Unit>())

        service =
            BroadcastSinkService(adapterService, scanController, testLooper.looper, nativeInterface)
        doReturn(binder).whenever(sinkCallback).asBinder()
        service.registerCallback(sinkCallback)
    }

    @After
    fun tearDown() {
        if (::service.isInitialized) {
            service.unregisterCallback(sinkCallback)
            service.cleanup()
        }
    }

    @Test
    fun constructor_withoutLooper_createsHandlerThread() {
        // Instantiate using the constructor that does not take a looper
        val serviceWithDefaultLooper =
            BroadcastSinkService(adapterService, scanController, null, nativeInterface)

        // Verify that the service is created successfully
        assertThat(serviceWithDefaultLooper).isNotNull()

        // Prevent JNI calls during cleanup by mocking the nativeInterface
        serviceWithDefaultLooper.nativeInterface = nativeInterface

        // Cleanup to stop the created thread and prevent thread leaks
        serviceWithDefaultLooper.cleanup()
    }

    @Test
    fun startSearchingForSources_emptyFiltersAndNullSettings_startsScanWithDefaults() {
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)

        // Verify registerAndStartScanInternal was called
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                scannerCallbackCaptor.capture(),
                scanSettingsCaptor.capture(),
                scanFilterListCaptor.capture(),
            )

        // Check default settings
        val settings = scanSettingsCaptor.lastValue
        assertThat(settings.scanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_LATENCY)

        // Check that BAAS filter was added
        val filters = scanFilterListCaptor.lastValue
        assertThat(filters.size).isEqualTo(1)
        assertThat(filters[0].serviceDataUuid).isEqualTo(LeAudioConstants.BAAS_UUID)

        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()
    }

    @Test
    fun startSearchingForSources_withCustomFilters_startsScan() {
        val customFilter = ScanFilter.Builder().setDeviceName("MyDevice").build()
        val filterList = listOf(customFilter)

        service.startSearchingForSources(filterList, null, attributionSource)

        // Verify registerAndStartScanInternal was called
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                scanFilterListCaptor.capture(),
            )

        // Check that BAAS filter was added along with the custom one
        val filters = scanFilterListCaptor.lastValue
        assertThat(filters.size).isEqualTo(2)
        assertThat(filters).contains(customFilter)
        assertThat(filters.any { it.serviceDataUuid == LeAudioConstants.BAAS_UUID }).isTrue()
    }

    @Test
    fun startSearchingForSources_withCustomSettings_startsScan() {
        val customSettings =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_BALANCED).build()

        service.startSearchingForSources(
            preferredScanSettings = customSettings,
            source = attributionSource,
        )

        // Verify registerAndStartScanInternal was called
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                scanSettingsCaptor.capture(),
                any<List<ScanFilter>>(),
            )

        // Check custom settings were used
        val settings = scanSettingsCaptor.lastValue
        assertThat(settings.scanMode).isEqualTo(ScanSettings.SCAN_MODE_BALANCED)
    }

    @Test
    fun startSearchingForSources_alreadySearching_notifiesFail() {
        // First call to start
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)

        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()
        clearInvocations(sinkCallback)

        // Try starting again
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)
        testLooper.dispatchAll()

        // Verify scan controller was only called ONCE for registration
        verify(scanController, times(1))
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                any<List<ScanFilter>>(),
            )

        // Verify failure sinkCallback for the second attempt
        verify(sinkCallback).onSearchStartFailed(BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE)
        verify(sinkCallback, never()).onSearchStarted()
    }

    @Test
    fun startSearchingForSources_baasFilterProvided_doesNotAddAgain() {
        val baasFilter =
            ScanFilter.Builder()
                .setServiceData(LeAudioConstants.BAAS_UUID, byteArrayOf(0), byteArrayOf(0))
                .build()
        val filterList = listOf(baasFilter)

        service.startSearchingForSources(filterList, null, attributionSource)

        // Verify registerAndStartScanInternal was called
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                scanFilterListCaptor.capture(),
            )

        // Check that only the provided BAAS filter is present
        val filters = scanFilterListCaptor.lastValue
        assertThat(filters.size).isEqualTo(1)
        assertThat(filters[0]).isEqualTo(baasFilter)
    }

    @Test
    fun startSearchingForSources_success_notifiesStarted() {
        // Simulate scan start
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)

        // Verify that the scan controller is called to start the scan
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                any<List<ScanFilter>>(),
            )
        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()
    }

    @Test
    fun startSearchingForSources_onError_notifiesStopped() {
        // Simulate scan start
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)

        // Simulate error
        getCapturedScannerCallback().onError(ScanCallback.SCAN_FAILED_INTERNAL_ERROR)
        testLooper.dispatchAll()

        // Verify failure sinkCallback
        verify(sinkCallback).onSearchStopped(BluetoothStatusCodes.ERROR_UNKNOWN)
        assertThat(service.isAnySearchInProgress()).isFalse()
    }

    @Test
    fun startSearchingForSources_foregroundScanRequestDuringActiveBackgroundScan_upgradesScanMode() {
        // Given a background scan successfully started in low-power mode
        val backgroundFilters = listOf<ScanFilter>()
        val backgroundSettings =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build()
        service.startSearchingForSourcesInternal(
            backgroundFilters,
            backgroundSettings,
            foreground = false,
        )
        testLooper.dispatchAll()

        // Verify scanner was set up and started in LOW_POWER
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                scannerCallbackCaptor.capture(),
                scanSettingsCaptor.capture(),
                any<List<ScanFilter>>(),
            )
        assertThat(scanSettingsCaptor.lastValue.scanMode)
            .isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
        val backgroundCallback = scannerCallbackCaptor.lastValue
        clearInvocations(scanController)

        // When a user foreground scan request is triggered (default to LOW_LATENCY)
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)
        testLooper.dispatchAll()

        // Then the low-power scanner is stopped, and scanner is upgraded and restarted in
        // LOW_LATENCY
        val inOrder = inOrder(scanController)
        inOrder.verify(scanController).stopScanAndUnregister(backgroundCallback)
        inOrder
            .verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                scanSettingsCaptor.capture(),
                any<List<ScanFilter>>(),
            )
        assertThat(scanSettingsCaptor.lastValue.scanMode)
            .isEqualTo(ScanSettings.SCAN_MODE_LOW_LATENCY)
    }

    @Test
    fun startSearchingForSources_backgroundScanRequestDuringActiveForegroundScan_keepsLowLatencyScanner() {
        // Given that a foreground scan is already running in Low Latency mode
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)
        testLooper.dispatchAll()

        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                scanSettingsCaptor.capture(),
                any<List<ScanFilter>>(),
            )
        assertThat(scanSettingsCaptor.lastValue.scanMode)
            .isEqualTo(ScanSettings.SCAN_MODE_LOW_LATENCY)
        clearInvocations(scanController)

        // When a background scan request is triggered (default to low-power)
        service.startSearchingForSourcesInternal(emptyList(), null, foreground = false)
        testLooper.dispatchAll()

        // Then the service retains the running low-latency scanner (passive co-existence, no
        // stop/restart)
        verify(scanController, never()).stopScanAndUnregister(any<IScannerCallback>())
        verify(scanController, never())
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                any<List<ScanFilter>>(),
            )
    }

    @Test
    fun stopSearchingForSources_success() {
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)

        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()

        // Stop the search
        service.stopSearchingForSources(attributionSource)
        testLooper.dispatchAll()

        // Verify that the scan controller is called to stop and unregister the scan, and the
        // sinkCallback is called with the correct reason
        val inOrder = inOrder(scanController, sinkCallback)
        val scannerCallback = getCapturedScannerCallback()
        // Verify start sequence
        inOrder.verify(sinkCallback).onSearchStarted()
        // Verify stop sequence
        inOrder.verify(scanController).stopScanAndUnregister(scannerCallback)
        inOrder.verify(sinkCallback).onSearchStopped(BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST)

        assertThat(service.isAnySearchInProgress()).isFalse()
    }

    @Test
    fun stopSearchingForSources_notStarted() {
        assertThat(service.isAnySearchInProgress()).isFalse()

        // Stop the search
        service.stopSearchingForSources(attributionSource)
        testLooper.dispatchAll()

        // Verify that the sinkCallback is called with the correct failure reason
        verify(sinkCallback).onSearchStopFailed(BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE)
        assertThat(service.isAnySearchInProgress()).isFalse()
    }

    @Test
    fun stopSearchingForSources_foregroundScanStoppedWithBackgroundScanActive_retainsPhysicalScanner() {
        // Given both foreground and background scans are active
        // 1. Start background scan (low power)
        service.startSearchingForSourcesInternal(emptyList(), null, foreground = false)
        testLooper.dispatchAll()
        val scannerCallback = getCapturedScannerCallback()
        clearInvocations(scanController)

        // 2. Start foreground scan (upgrades scanner callback to low latency)
        service.startSearchingForSources(preferredScanSettings = null, source = attributionSource)
        testLooper.dispatchAll()
        clearInvocations(scanController)

        // When the foreground scan is stopped (e.g., user stopped it)
        service.stopSearchingForSources(attributionSource)
        testLooper.dispatchAll()

        // Then the client is notified stopped, and the physical scanner is downgraded to LOW_POWER
        // mode
        verify(sinkCallback).onSearchStopped(BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST)
        verify(scanController)
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                scanSettingsCaptor.capture(),
                any<List<ScanFilter>>(),
            )
        val settings = scanSettingsCaptor.lastValue
        assertThat(settings.scanMode).isEqualTo(ScanSettings.SCAN_MODE_LOW_POWER)
    }

    @Test
    fun onScanResult_invalidBroadcastId_doesNothing() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(INVALID_BROADCAST_ID)

        // Simulate a scan result with an invalid broadcast ID.
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        verify(nativeInterface, never()).syncSourceInfo(anyInt(), any(), any(), any(), any(), any())
    }

    @Test
    fun onScanResult_newSourceFound_dispatchesPaSyncRequest() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Given a scan started, when a new source scan result is received
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Then JNI PA sync request is successfully dispatched to Fluoride native layer
        verify(nativeInterface)
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun onScanResult_afterScanTimeoutExpiry_subsequentScanTriggersSync() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // 1. Initial sighting triggers JNI sync
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())

        // Transition to SYNCED and then IDLE to cleanly clear active sync state without retrying
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusLost, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        // Given that we advance time beyond the scan-lost expiry limit (10s)
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS)
        testLooper.dispatchAll()

        // When another scan result for the same source is received (treated as a new rediscovery)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Then JNI PA sync request is triggered once again
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun onScanResult_withinScanTimeoutLimit_subsequentScanDoesNotTriggerSync() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // 1. Initial sighting triggers JNI sync
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
        clearInvocations(nativeInterface)

        // Given that we advance time by 5s (halfway to expiration)
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS / 2)
        testLooper.dispatchAll()

        // When another scan result is received (resets the cache timer to 10s)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Assert JNI is NOT called on this redundant sighting
        verify(nativeInterface, never()).syncSourceInfo(anyInt(), any(), any(), any(), any(), any())

        // Given we advance past the *original* 10s expiration mark (e.g. 6s further, totaling 11s
        // since start)
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS / 2 + 1)
        testLooper.dispatchAll()

        // When another scan result is received (since the timer was reset and kept alive, it is NOT
        // evicted yet)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Then JNI sync remains bypassed (redundant scan result successfully did not recall JNI)
        verify(nativeInterface, never()).syncSourceInfo(anyInt(), any(), any(), any(), any(), any())
    }

    @Test
    fun onScanResult_stopScanCancelsTimeout() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Source found. Timeout scheduled.
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        verify(nativeInterface)
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())

        // Stop the scan while the sync request is in-flight (preserving it in cache)
        service.stopSearchingForSources(attributionSource)
        testLooper.dispatchAll()

        // Advance time beyond the original timeout
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS)
        testLooper.dispatchAll()

        // The source must still be in the cache because the timeout got cancelled
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNotNull()
    }

    @Test
    fun onScanResult_multipleSourcesTimeouts() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult1 = createScanResult(VALID_BROADCAST_ID)
        val scanResult2 = createScanResult(VALID_BROADCAST_ID_2)

        // Source 1 found
        scanCallback.onScanResult(scanResult1)
        testLooper.dispatchAll()
        verify(nativeInterface)
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())

        // Advance time slightly
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS / 2)

        // Source 2 found
        scanCallback.onScanResult(scanResult2)
        testLooper.dispatchAll()
        verify(nativeInterface)
            .syncSourceInfo(eq(VALID_BROADCAST_ID_2), any(), any(), any(), any(), any())

        // Advance time so Source 1 times out
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS / 2)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNull()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID_2)).isNotNull()

        // Advance time so Source 2 times out
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS / 2)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID_2)).isNull()
    }

    @Test
    fun isAnySearchInProgress_success() {
        assertThat(service.isAnySearchInProgress()).isFalse()

        // Start a search
        simulateScanStarted()
        assertThat(service.isAnySearchInProgress()).isTrue()

        // Stop the search
        service.stopSearchingForSources(attributionSource)
        testLooper.dispatchAll()
        assertThat(service.isAnySearchInProgress()).isFalse()
    }

    @Test
    fun onScanResult_duplicatePackets_triggersSyncOnlyOnce() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Given a scan start, when multiple scan results arrive with the same ID
        scanCallback.onScanResult(scanResult)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Then JNI sync is only triggered once (on the initial discovery)
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun syncSourceInfo_jniPaSyncingSourcesGuardActive_preventsDuplicateCalls() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Given that the source is currently in flight to JNI (awaiting native callback)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        // When another sync request for the same ID is made before the callback arrives
        service.syncSourceInfo(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then the duplicate sync is ignored and not sent to the native JNI layer again
        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun clearStaleFoundSources_preservesJniPaSyncingSources() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Given a source scanned and currently in flight to JNI (awaiting sync status callback)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // When the search is stopped (triggering clearStaleFoundSources)
        service.stopSearchingForSources(attributionSource)
        testLooper.dispatchAll()

        // Then the in-flight source is NOT cleared from cached scanned sources
        val scanRes = service.getCachedScanResultForTesting(VALID_BROADCAST_ID)
        assertThat(scanRes).isNotNull()
    }

    private fun establishActiveSync(broadcastId: Int) {
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(broadcastId)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        // Transition IDLE -> SYNCING
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        // Transition SYNCING -> SYNCED
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
    }

    @Test
    fun syncSourceInfo_activeLimitReached_queuesRequest() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        // Given that we establish 4 distinct active PA sync sources (limit: 4)
        establishActiveSync(broadcastId = 1)
        establishActiveSync(broadcastId = 2)
        establishActiveSync(broadcastId = 3)
        establishActiveSync(broadcastId = 4)
        clearInvocations(nativeInterface)

        // When a sync request for a 5th source is triggered (a new discovery)
        val scanResult5 = createScanResult(VALID_BROADCAST_ID)
        scanCallback.onScanResult(scanResult5)
        testLooper.dispatchAll()

        // Then JNI sync is NOT triggered immediately for the 5th source (as it should be queued)
        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())

        // When one of the active sources gets lost (freed)
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                1,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusLost, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Then the queued 5th source is automatically polled and JNI sync is triggered
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun notifySyncStatusChanged_paIdleToSyncing_addsToActiveAndClearsJniPaSyncing() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Given a scan result is process (JNI is called and VALID_BROADCAST_ID is in in-flight set)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        // Validate the transient guard is active: sending duplicate scan result does not call JNI
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        verify(nativeInterface, never()).syncSourceInfo(anyInt(), any(), any(), any(), any(), any())

        // When the native callback transitions it IDLE -> SYNCING
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatus, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Transition SYNCING -> SYNCED first to fully establish active sync state safely
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Then transition to IDLE (representing lost connection) without triggering retry
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusLost, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        service.syncSourceInfo(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun notifySyncStatusChanged_paSyncingToSynced_clearsFailures() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Given a source fails 2 times (Failure count is 2)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )

        // First failure
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        // Second failure
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        // Now transition to SYNCED (representing successful connection)
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // When it fails again after a successful connection
        clearInvocations(nativeInterface)
        // Transition back to SYNCING first, then IDLE to trigger the retry on failure logic
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        // Then its failure counter is verified reset (JNI retry 1 starts over instead of exhausting
        // immediately)
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun notifySyncStatusChanged_paSyncingToIdle_failsMaxRetries_givesUpAndPolls() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Prepare a pending queued request to poll upon failure exhaustion
        establishActiveSync(broadcastId = 1)
        establishActiveSync(broadcastId = 2)
        establishActiveSync(broadcastId = 3)

        // VALID_BROADCAST_ID is the 4th active source (start syncing and transition to take 4th
        // slot)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // VALID_BROADCAST_ID_2 will be the 5th source (now it will be queued since all 4 slots
        // taken)
        val scanResult2 = createScanResult(VALID_BROADCAST_ID_2)
        scanCallback.onScanResult(scanResult2)
        testLooper.dispatchAll()

        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )

        // Given that we trigger 3 consecutive failures for VALID_BROADCAST_ID
        // First failure
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        // Second failure
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        clearInvocations(nativeInterface)

        // Third failure (Exhausted!)
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        // Then JNI sync for VALID_BROADCAST_ID is NOT retried, and queued VALID_BROADCAST_ID_2 is
        // triggered
        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID_2), any(), any(), any(), any(), any())
    }

    @Test
    fun notifySyncStatusChanged_paSyncedToIdle_removesAndPolls() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        // Fill active slots with 4 synced sources
        establishActiveSync(broadcastId = 1)
        establishActiveSync(broadcastId = 2)
        establishActiveSync(broadcastId = 3)

        // VALID_BROADCAST_ID is the 4th active source (fully transition through SYNCED to take 4th
        // slot)
        val scanResult = createScanResult(VALID_BROADCAST_ID)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSyncing, BluetoothStatusCodes.SUCCESS)
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // VALID_BROADCAST_ID_2 will be the 5th source queued (since all 4 slots taken)
        val scanResult2 = createScanResult(VALID_BROADCAST_ID_2)
        scanCallback.onScanResult(scanResult2)
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        // When the established sync is lost (SYNCED -> IDLE)
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Then client is notified lost, and the queued VALID_BROADCAST_ID_2 is automatically polled
        // and triggered
        verify(sinkCallback).onSourceLost(eq(VALID_BROADCAST_ID))
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID_2), any(), any(), any(), any(), any())
    }

    @Test
    fun pendingPaSyncRequestQueue_skipInvalidScanResult() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        // 1. Fill active slots with 4 synced sources
        establishActiveSync(broadcastId = 1)
        establishActiveSync(broadcastId = 2)
        establishActiveSync(broadcastId = 3)
        establishActiveSync(broadcastId = 4)

        // 2. VALID_BROADCAST_ID will be queued because limit is reached
        val scanResult1 = createScanResult(VALID_BROADCAST_ID)
        scanCallback.onScanResult(scanResult1)
        testLooper.dispatchAll()

        // 3. Evict VALID_BROADCAST_ID from source cache by triggering its timeout
        testLooper.moveTimeForward(BROADCAST_SOURCE_LOST_TIMEOUT_MS)
        testLooper.dispatchAll()

        // 4. VALID_BROADCAST_ID_2 is the next queued source
        val scanResult2 = createScanResult(VALID_BROADCAST_ID_2)
        scanCallback.onScanResult(scanResult2)
        testLooper.dispatchAll()

        clearInvocations(nativeInterface)

        // 5. When an active source is lost (freeing one slot)
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                1,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusLost, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Then the invalid/evicted source is skipped, and the next valid pending source
        // (VALID_BROADCAST_ID_2) is synced
        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID_2), any(), any(), any(), any(), any())
    }

    @Test
    fun startSearchingForSources_foregroundFalseAndBackgroundAlreadyActive_returnsEarly() {
        // Start background scan
        service.startSearchingForSourcesInternal(preferredScanSettings = null, foreground = false)
        testLooper.dispatchAll()

        // Verify scan controller initiated background scan once
        verify(scanController, times(1))
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                any<List<ScanFilter>>(),
            )

        clearInvocations(scanController)

        // Try to start background scan again
        service.startSearchingForSourcesInternal(preferredScanSettings = null, foreground = false)
        testLooper.dispatchAll()

        // Verify scan controller registerAndStartScanInternal was not called again
        verify(scanController, never())
            .registerAndStartScanInternal(
                anyInt(),
                anyInt(),
                any<String>(),
                any<IScannerCallback>(),
                any<ScanSettings>(),
                any<List<ScanFilter>>(),
            )
    }

    @Test
    fun notifySyncStatusChanged_bothPaAndBigIdle_removesFromSourceStatesAndMetadata() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        // 1. Sighting a source and establishing sync to populate maps
        establishActiveSync(VALID_BROADCAST_ID)

        // 2. Verify that sourceStates has the status
        assertThat(service.getSourceStateForTesting(VALID_BROADCAST_ID)).isNotNull()

        // 3. Manually populate sourceMetadata to simulate having metadata
        val mockMetadata = mock(android.bluetooth.BluetoothLeBroadcastMetadata::class.java)
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).getBroadcastId()
        service.notifySourceMetadataChanged(mockMetadata)
        assertThat(service.getSourceMetadataForTesting(VALID_BROADCAST_ID)).isNotNull()

        // 4. Transition both PA and BIG to IDLE
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // 5. Verify both sourceStates and sourceMetadata are cleared of the entry
        assertThat(service.getSourceStateForTesting(VALID_BROADCAST_ID)).isNull()
        assertThat(service.getSourceMetadataForTesting(VALID_BROADCAST_ID)).isNull()
    }

    // Create a scan result with the given broadcast ID
    private fun createScanResult(broadcastId: Int): ScanResult {
        val scanRecordBytes = getScanRecordBytes(broadcastId)
        val scanRecord = ScanRecord.parseFromBytes(scanRecordBytes)
        return ScanResult(
            defaultDevice,
            0, // eventType
            0, // primaryPhy
            0, // secondaryPhy
            0, // advertisingSid
            0, // txPower
            TEST_RSSI, // rssi
            0, // periodicAdvertisingInterval
            scanRecord!!, // scanRecord
            TEST_TIMESTAMP_NANOS, // timestampNanos
        )
    }

    private companion object {
        const val VALID_BROADCAST_ID = 0x123456
        const val VALID_BROADCAST_ID_2 = 0x654321
        const val INVALID_BROADCAST_ID = LeAudioConstants.INVALID_BROADCAST_ID
        const val BROADCAST_SOURCE_LOST_TIMEOUT_MS: Long = 10000
        const val TEST_RSSI = -60
        const val TEST_TIMESTAMP_NANOS = 1234567890L
        val BAAS_UUID_BYTES = byteArrayOf(0x52.toByte(), 0x18.toByte())

        fun getScanRecordBytes(broadcastId: Int): ByteArray {
            val baseBytes =
                byteArrayOf(
                    0x02, // (Flags) Length = 2 bytes.
                    0x01, // Type = "Flags".
                    0x1A, // Value (binary 00011010). Indicates LE General Discoverable and BR/EDR
                    // Not
                    // Supported.
                    0x05, // (Service Class UUIDs) Length = 5 bytes.
                    0x02, // AD Type.
                    0x52, // UUID 0x1852 (Broadcast Audio Scan Service - BASS).
                    0x18, // UUID 0x1852 (Broadcast Audio Scan Service - BASS).
                    0x0A, // UUID 0x110A (A/V Remote Control).
                    0x11, // UUID 0x110A (A/V Remote Control).
                    0x04, // (Local Name) Length = 4 bytes.
                    0x09, // AD Type.
                    0x50, // Name: "P"
                    0x65, // Name: "e"
                    0x64, // Name: "d"
                    0x02, // (Tx Power Level) Length = 2 bytes.
                    0x0A, // AD Type.
                    0xEC.toByte(), // Tx Power Level = -20 dBm.
                    0x05, // (Broadcast Name) Length = 5 bytes.
                    0x30, // AD Type.
                    0x54, // Name: "T"
                    0x65, // Name: "e"
                    0x73, // Name: "s"
                    0x74, // Name: "t"
                )

            val serviceDataBytes =
                if (broadcastId != INVALID_BROADCAST_ID) {
                    byteArrayOf(
                        0x06, // (Service Data - BASS Broadcast ID) Length = 6 bytes.
                        0x16, // AD Type.
                        0x52, // UUID 0x1852 (Broadcast Audio Scan Service - BASS).
                        0x18, // UUID 0x1852 (Broadcast Audio Scan Service - BASS).
                        broadcastId.toByte(), // 3-byte Broadcast ID
                        (broadcastId shr 8).toByte(), // 3-byte Broadcast ID
                        (broadcastId shr 16).toByte(), // 3-byte Broadcast ID
                    )
                } else {
                    byteArrayOf()
                }

            val remainingBytes =
                byteArrayOf(
                    0x08, // (Service Data - Public Broadcast Announcement) Length = 8 bytes.
                    0x16, // AD Type.
                    0x56, // UUID 0x1856 (Public Broadcast Announcement).
                    0x18, // UUID 0x1856 (Public Broadcast Announcement).
                    0x07, // Feature - 0x7
                    0x03, // Metadata length - 0x3
                    0x06, // Metadata
                    0x07, // Metadata
                    0x08, // Metadata
                    0x05, // (Manufacturer specific data) length - 0x5
                    0xFF.toByte(), // AD Type.
                    0xE0.toByte(), // Manufacturer ID
                    0x00, // Manufacturer ID
                    0x02, // manufacturer specific data
                    0x15, // manufacturer specific data
                    0x03, // (Unknown data type) Length = 3 bytes.
                    0x50, // AD Type.
                    0x01, // unknown data
                    0x02, // unknown data
                )
            return baseBytes + serviceDataBytes + remainingBytes
        }
    }
}
