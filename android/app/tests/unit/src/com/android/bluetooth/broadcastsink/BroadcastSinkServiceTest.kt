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
import android.bluetooth.BluetoothLeBroadcastMetadata
import android.bluetooth.BluetoothLeBroadcastSinkSettings
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_LEAVING
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_SYNCED
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_SYNCING
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING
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
import android.content.Context
import android.media.AudioDeviceCallback
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.HwAudioSource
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
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.capture
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doNothing
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.isNull
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

/** Unit tests for [BroadcastSinkService] */
@RunWith(AndroidJUnit4::class)
@EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
class BroadcastSinkServiceTest {

    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var audioManager: AudioManager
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
    private val settingsCaptor = argumentCaptor<BluetoothLeBroadcastSinkSettings>()

    private lateinit var service: BroadcastSinkService
    private lateinit var testLooper: TestLooper
    private lateinit var defaultDevice: BluetoothDevice
    private lateinit var audioDeviceCallback: AudioDeviceCallback
    private lateinit var broadcastSinkDevice: BluetoothDevice
    private val audioDeviceCallbackCaptor = argumentCaptor<AudioDeviceCallback>()

    // Helper to simulate a successful scan start
    private fun simulateScanStarted() {
        service.startSearchingForSources(preferredScanSettings = null)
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

    // Helper to inject a source state into the service
    private fun injectSourceState(
        broadcastId: Int,
        paSyncState: Int = SINK_PA_STATE_IDLE,
        bigSyncState: Int = SINK_BIG_STATE_IDLE,
        channelSyncStates: Long = 0,
    ) {
        service.injectSourceStateForTesting(
            broadcastId,
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                paSyncState,
                bigSyncState,
                channelSyncStates,
            ),
        )
    }

    @Before
    fun setUp() {
        testLooper = TestLooper()
        defaultDevice = getTestDevice("00:11:22:33:44:11", BluetoothDevice.ADDRESS_TYPE_RANDOM)
        doReturn(bluetoothManager)
            .whenever(adapterService)
            .getSystemService(BluetoothManager::class.java)
        doReturn(Context.AUDIO_SERVICE)
            .whenever(adapterService)
            .getSystemServiceName(AudioManager::class.java)
        doReturn(audioManager).whenever(adapterService).getSystemService(Context.AUDIO_SERVICE)
        doReturn(bluetoothAdapter).whenever(bluetoothManager).adapter
        doReturn(attributionSource).whenever(adapterService).getAttributionSource()
        doReturn(1234).whenever(attributionSource).getUid()
        doReturn(5678).whenever(attributionSource).getPid()
        doReturn("test_tag").whenever(attributionSource).getAttributionTag()

        broadcastSinkDevice =
            getTestDevice(TEST_BROADCAST_SINK_DEVICE_ADDRESS, BluetoothDevice.ADDRESS_TYPE_RANDOM)
        doReturn(broadcastSinkDevice).whenever(adapterService).getDeviceFromByte(any())
        // Mock post to execute immediately for testing
        doAnswer { invocation ->
                val block = invocation.getArgument<ScanController.() -> Unit>(0)
                scanController.block()
                null
            }
            .whenever(scanController)
            .post(any<ScanController.() -> Unit>())

        doNothing()
            .whenever(audioManager)
            .handleBluetoothActiveDeviceChanged(anyOrNull(), anyOrNull(), any())

        doReturn(true)
            .whenever(nativeInterface)
            .syncSourceInfo(any(), any(), any(), any(), any(), any())
        doReturn(true).whenever(nativeInterface).unsyncSourceInfo(any())
        doReturn(true).whenever(nativeInterface).syncSourceStream(any())
        doReturn(true).whenever(nativeInterface).unsyncSourceStream(any())

        service =
            BroadcastSinkService(adapterService, scanController, testLooper.looper, nativeInterface)
        service.isAvailable = true
        verify(audioManager).registerAudioDeviceCallback(audioDeviceCallbackCaptor.capture(), any())
        audioDeviceCallback = audioDeviceCallbackCaptor.lastValue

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

        // Cleanup to stop the created thread and prevent thread leaks
        serviceWithDefaultLooper.cleanup()

        // Wait for the background HandlerThread to finish processing cleanup and terminate
        // to avoid race conditions with Mockito's clearInlineMocks()
        val thread =
            Thread.getAllStackTraces().keys.firstOrNull { it.name == "BroadcastSinkService.Looper" }
        thread?.join(THREAD_JOIN_TIMEOUT_MS)
    }

    @Test
    fun startSearchingForSources_emptyFiltersAndNullSettings_startsScanWithDefaults() {
        service.startSearchingForSources(preferredScanSettings = null)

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
        assertThat(settings.scanType).isEqualTo(ScanSettings.SCAN_TYPE_PASSIVE)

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

        service.startSearchingForSources(filterList, null)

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

        service.startSearchingForSources(preferredScanSettings = customSettings)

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
        assertThat(settings.scanType).isEqualTo(ScanSettings.SCAN_TYPE_PASSIVE)
    }

    @Test
    fun startSearchingForSources_alreadySearching_fails() {
        // First call to start
        val startResult = service.startSearchingForSources(preferredScanSettings = null)
        assertThat(startResult).isEqualTo(BluetoothStatusCodes.SUCCESS)

        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()
        clearInvocations(sinkCallback)

        // Try starting again
        val secondResult = service.startSearchingForSources(preferredScanSettings = null)
        assertThat(secondResult).isEqualTo(BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE)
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

        verify(sinkCallback, never()).onSearchStarted()
    }

    @Test
    fun startSearchingForSources_baasFilterProvided_doesNotAddAgain() {
        val baasFilter =
            ScanFilter.Builder()
                .setServiceData(LeAudioConstants.BAAS_UUID, byteArrayOf(0), byteArrayOf(0))
                .build()
        val filterList = listOf(baasFilter)

        service.startSearchingForSources(filterList, null)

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
        service.startSearchingForSources(preferredScanSettings = null)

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
        service.startSearchingForSources(preferredScanSettings = null)

        // Simulate error
        getCapturedScannerCallback().onError(ScanCallback.SCAN_FAILED_INTERNAL_ERROR)
        testLooper.dispatchAll()

        // Verify failure sinkCallback
        verify(sinkCallback).onSearchStopped(BluetoothStatusCodes.ERROR_UNKNOWN)
        assertThat(service.isSearchInProgress()).isFalse()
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
        assertThat(scanSettingsCaptor.lastValue.scanType).isEqualTo(ScanSettings.SCAN_TYPE_PASSIVE)
        val backgroundCallback = scannerCallbackCaptor.lastValue
        clearInvocations(scanController)

        // When a user foreground scan request is triggered (default to LOW_LATENCY)
        service.startSearchingForSources(preferredScanSettings = null)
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
        assertThat(scanSettingsCaptor.lastValue.scanType).isEqualTo(ScanSettings.SCAN_TYPE_PASSIVE)
    }

    @Test
    fun startSearchingForSources_backgroundScanRequestDuringActiveForegroundScan_keepsLowLatencyScanner() {
        // Given that a foreground scan is already running in Low Latency mode
        service.startSearchingForSources(preferredScanSettings = null)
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
        assertThat(scanSettingsCaptor.lastValue.scanType).isEqualTo(ScanSettings.SCAN_TYPE_PASSIVE)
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
        service.startSearchingForSources(preferredScanSettings = null)

        testLooper.dispatchAll()
        verify(sinkCallback).onSearchStarted()

        // Stop the search
        service.stopSearchingForSources()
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

        assertThat(service.isSearchInProgress()).isFalse()
    }

    @Test
    fun stopSearchingForSources_notStarted() {
        assertThat(service.isSearchInProgress()).isFalse()

        // Stop the search
        val result = service.stopSearchingForSources()
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE)
        testLooper.dispatchAll()

        assertThat(service.isSearchInProgress()).isFalse()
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
        service.startSearchingForSources(preferredScanSettings = null)
        testLooper.dispatchAll()
        clearInvocations(scanController)

        // When the foreground scan is stopped (e.g., user stopped it)
        service.stopSearchingForSources()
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
        assertThat(settings.scanType).isEqualTo(ScanSettings.SCAN_TYPE_PASSIVE)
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
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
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
        service.stopSearchingForSources()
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
    fun isSearchInProgress_success() {
        assertThat(service.isSearchInProgress()).isFalse()

        // Start a search
        simulateScanStarted()
        assertThat(service.isSearchInProgress()).isTrue()

        // Stop the search
        service.stopSearchingForSources()
        testLooper.dispatchAll()
        assertThat(service.isSearchInProgress()).isFalse()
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
    fun syncSourceInfo_jniPaUnsyncingSourcesGuardActive_preventsSyncCalls() {
        // Given we have a cached scan result
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // PA is synced, BIG is idle
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )

        // Start unsyncing (triggers JNI unsyncSourceInfo and sets jniPaUnsyncingSources)
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        // When scan result arrives while unsync is in-progress
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Then: JNI syncSourceInfo is NOT called because jniPaUnsyncingSources contains
        // VALID_BROADCAST_ID
        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), anyInt(), any(), anyInt(), anyInt(), anyInt())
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
        service.stopSearchingForSources()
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
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        // Transition SYNCING -> SYNCED
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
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
            BluetoothLeBroadcastSinkSyncStatus(1, SINK_PA_STATE_IDLE, SINK_BIG_STATE_IDLE, 0L)
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Then the queued 5th source is automatically polled and JNI sync is triggered
        verify(nativeInterface, times(1))
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun syncSourceInfo_activeLimitReached_queuesRequestAndStopSearchClearsIt() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        // Given that we establish 4 distinct active PA sync sources (limit: 4)
        establishActiveSync(broadcastId = 1)
        establishActiveSync(broadcastId = 2)
        establishActiveSync(broadcastId = 3)
        establishActiveSync(broadcastId = 4)
        clearInvocations(nativeInterface)

        // When a sync request for a 5th source is triggered (placed in queue)
        val scanResult5 = createScanResult(VALID_BROADCAST_ID)
        scanCallback.onScanResult(scanResult5)
        testLooper.dispatchAll()

        // Verify not synced immediately
        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())

        // When stopSearchingForSources is called
        service.stopSearchingForSources()
        testLooper.dispatchAll()

        // When one of the active sources gets lost (freeing one slot)
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(1, SINK_PA_STATE_IDLE, SINK_BIG_STATE_IDLE, 0L)
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Then the queued 5th source is NOT triggered because stopSearchingForSources cleared it
        verify(nativeInterface, never())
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
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()

        // Transition SYNCING -> SYNCED first to fully establish active sync state safely
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // Then transition to IDLE (representing lost connection) without triggering retry
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()
        clearInvocations(nativeInterface)

        // Simulate scanResult arrival to populate scanner cache and trigger sync again
        scanCallback.onScanResult(scanResult)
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
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )

        // First failure
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Second failure
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Now transition to SYNCED (representing successful connection)
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // When it fails again after a successful connection
        clearInvocations(nativeInterface)
        // Transition back to SYNCING first, then IDLE to trigger the retry on failure logic
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.UNKNOWN.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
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
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()

        // VALID_BROADCAST_ID_2 will be the 5th source (now it will be queued since all 4 slots
        // taken)
        val scanResult2 = createScanResult(VALID_BROADCAST_ID_2)
        scanCallback.onScanResult(scanResult2)
        testLooper.dispatchAll()

        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )

        // Given that we trigger 3 consecutive failures for VALID_BROADCAST_ID
        // First failure
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Second failure
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        clearInvocations(nativeInterface)

        // Third failure (Exhausted!)
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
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
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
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
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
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
            BluetoothLeBroadcastSinkSyncStatus(1, SINK_PA_STATE_IDLE, SINK_BIG_STATE_IDLE, 0L)
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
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
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.LEAVE_SOURCE_COMPLETE.value,
        )
        testLooper.dispatchAll()

        // 5. Verify both sourceStates and sourceMetadata are cleared of the entry
        assertThat(service.getSourceStateForTesting(VALID_BROADCAST_ID)).isNull()
        assertThat(service.getSourceMetadataForTesting(VALID_BROADCAST_ID)).isNull()
    }

    @Test
    fun syncSourceStream_success() {
        // Given PA is synced, BIG is idle
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then JNI is called
        verify(nativeInterface).syncSourceStream(settings)
    }

    @Test
    fun syncSourceStream_jniCallFails_triggersSyncFailed() {
        // Given PA is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // Mock JNI syncSourceStream call to fail
        doReturn(false).whenever(nativeInterface).syncSourceStream(any())

        // When
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then fails with generic error
        verify(sinkCallback)
            .onSourceStreamSyncFailed(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
            )
    }

    @Test
    fun syncSourceStream_alreadyBigSynced_fails() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_alreadyBigSyncing_fails() {
        // Given BIG is syncing
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCING,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then
        assertThat(result)
            .isEqualTo(BluetoothStatusCodes.ERROR_LE_BROADCAST_DUPLICATE_SYNC_STREAM_REQUEST)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_activeBigDifferentSource_fails() {
        // Given another different source (VALID_BROADCAST_ID_2) is already BIG synced
        injectSourceState(
            VALID_BROADCAST_ID_2,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )
        // And this source (VALID_BROADCAST_ID) wants to sync stream
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then fails with ERROR_ANOTHER_ACTIVE_REQUEST
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_activeBigSyncingDifferentSource_fails() {
        // Given another different source (VALID_BROADCAST_ID_2) is already BIG syncing
        injectSourceState(
            VALID_BROADCAST_ID_2,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCING,
        )
        // And this source (VALID_BROADCAST_ID) wants to sync stream
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then fails with ERROR_ANOTHER_ACTIVE_REQUEST
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_paIdle_fails() {
        // Given PA is IDLE
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_IDLE,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_LE_BROADCAST_INVALID_BROADCAST_ID)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_paIdleWithScanResult_startsPaSyncAndQueuesRequest() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Inject the ScanResult into the scanner cache
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Transition VALID_BROADCAST_ID back to SINK_PA_STATE_SYNCED to clear JNI in-flight guard
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // Transition PA sync state to IDLE so that the source is represented as idle and not synced
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.LEAVE_SOURCE_COMPLETE.value,
        )
        testLooper.dispatchAll()

        // Clear nativeInterface invocations from initial auto-sync attempt
        clearInvocations(nativeInterface)

        // Simulate scanResult arrival to populate scanner cache and trigger PA sync automatically
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When stream sync is called
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then stream sync returns SUCCESS, PA JNI sync status is active, and stream sync is
        // deferred
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
        verify(nativeInterface)
            .syncSourceInfo(eq(VALID_BROADCAST_ID), anyInt(), any(), anyInt(), anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_paTransitionsToIdle_clearsScanCacheAndFailsSync() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // 1. Inject the ScanResult into the scanner cache
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNotNull()

        // 2. Transition through SINK_PA_STATE_SYNCING
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()

        // 3. Transition through SINK_PA_STATE_SYNCED
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // 4. Transition PA sync state to IDLE (simulating sync lost/terminated)
        val syncStatusLost =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusLost,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // 5. Verify that the scan result cache is cleared
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNull()

        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // 6. Calling syncSourceStream now should fail since the scan cache is empty
        val resultInitiallyFailed = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()
        assertThat(resultInitiallyFailed)
            .isEqualTo(BluetoothStatusCodes.ERROR_LE_BROADCAST_INVALID_BROADCAST_ID)

        // 7. Simulating a new scan updates the scan cache
        clearInvocations(nativeInterface)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNotNull()

        // 8. Calling syncSourceStream now should succeed
        val resultSecSucceeded = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()
        assertThat(resultSecSucceeded).isEqualTo(BluetoothStatusCodes.SUCCESS)
        verify(nativeInterface)
            .syncSourceInfo(eq(VALID_BROADCAST_ID), anyInt(), any(), anyInt(), anyInt(), anyInt())
    }

    @Test
    fun syncSourceStream_anotherRequestPending_fails() {
        // Queue pending request for VALID_BROADCAST_ID first
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings1 =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()
        service.syncSourceStream(settings1.parcel)
        testLooper.dispatchAll()

        // Attempting to sync context for another different source VALID_BROADCAST_ID_2
        injectSourceState(
            VALID_BROADCAST_ID_2,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings2 =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID_2)
                .setSelectedChannels(1L)
                .build()

        // When
        val result = service.syncSourceStream(settings2.parcel)
        testLooper.dispatchAll()

        // Then fails with ERROR_ANOTHER_ACTIVE_REQUEST
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_bigUnsyncingActive_preventsSyncCalls() {
        // Given source 1 is SYNCED
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // When unsync is called on source 1 (sets jniBigUnsyncingSource = VALID_BROADCAST_ID)
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Attempting to sync context for another different source VALID_BROADCAST_ID_2
        injectSourceState(
            VALID_BROADCAST_ID_2,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID_2)
                .setSelectedChannels(1L)
                .build()

        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then fails with ERROR_ANOTHER_ACTIVE_REQUEST because VALID_BROADCAST_ID is in-flight
        // unsyncing
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST)
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_duplicateRequestPending_fails() {
        // Queue pending request for VALID_BROADCAST_ID first
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // When duplicating the exact request
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then fails with ERROR_LE_BROADCAST_DUPLICATE_SYNC_STREAM_REQUEST
        assertThat(result)
            .isEqualTo(BluetoothStatusCodes.ERROR_LE_BROADCAST_DUPLICATE_SYNC_STREAM_REQUEST)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_paSyncing_queuesRequest() {
        // Given PA is SYNCING
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then request is queued
        verify(nativeInterface, never()).syncSourceStream(any())

        // Transition to SYNCED does not execute queued request immediately
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // Verify native sync stream not triggered yet
        verify(nativeInterface, never()).syncSourceStream(any())

        // Delivering metadata triggers the queued request
        val mockMetadata = mock(BluetoothLeBroadcastMetadata::class.java)
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        service.notifySourceMetadataChanged(mockMetadata)
        testLooper.dispatchAll()

        // Verify native sync stream triggered
        verify(nativeInterface).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_paSyncing_queuesRequest_paSyncFailed_triggersCallback() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        val scanResult = createScanResult(VALID_BROADCAST_ID)
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Given PA is SYNCING
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When stream sync is requested
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then request is queued
        verify(nativeInterface, never()).syncSourceStream(any())

        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )

        // First failure
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_FAILED.value,
        )
        testLooper.dispatchAll()

        // Second failure
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_FAILED.value,
        )
        testLooper.dispatchAll()

        // Third failure (Exhausted!)
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_FAILED.value,
        )
        testLooper.dispatchAll()

        // Verify native sync stream was not called
        verify(nativeInterface, never()).syncSourceStream(any())

        // Verify onSourceStreamSyncFailed is correctly notified
        verify(sinkCallback)
            .onSourceStreamSyncFailed(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
            )
    }

    @Test
    fun syncSourceStream_paSyncing_queuesRequestAndUnsyncClearsIt() {
        // Given PA is SYNCING
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When stream is synced, request is queued
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()
        verify(nativeInterface, never()).syncSourceStream(any())

        // When unsyncSourceStream is called
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then it should report success callback immediately
        verify(sinkCallback)
            .onSourceStreamUnsynced(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
            )

        // Then transition to PA_SYNCED does NOT execute the cleared request
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // Verify native sync stream was NEVER triggered
        verify(nativeInterface, never()).syncSourceStream(any())

        // Delivering metadata also does NOT execute the cleared request
        val mockMetadata = mock(BluetoothLeBroadcastMetadata::class.java)
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        service.notifySourceMetadataChanged(mockMetadata)
        testLooper.dispatchAll()

        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_encryptedButNoBroadcastCode_fails() {
        // Ensure PA synced (must be set before notifying metadata)
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )

        // Given metadata is encrypted
        val mockMetadata: BluetoothLeBroadcastMetadata = mock()
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).broadcastId
        doReturn(true).whenever(mockMetadata).isEncrypted

        service.notifySourceMetadataChanged(mockMetadata)
        testLooper.dispatchAll()

        // Settings with null broadcast code
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .setBroadcastCode(null)
                .build()

        // When
        val result = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Then fails with code required
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_LE_BROADCAST_CODE_REQUIRED)
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun syncSourceStream_inFlight_duplicateRequest_fails() {
        // Given PA is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When: call syncSourceStream first time. JNI call is posted but not executed yet.
        val firstCallResult = service.syncSourceStream(settings.parcel)

        // Then: call syncSourceStream second time immediately (before looper runs)
        val secondCallResult = service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Verify that the second call failed.
        assertThat(firstCallResult).isEqualTo(BluetoothStatusCodes.SUCCESS)
        assertThat(secondCallResult)
            .isEqualTo(BluetoothStatusCodes.ERROR_LE_BROADCAST_DUPLICATE_SYNC_STREAM_REQUEST)
        // Verify that the second call did NOT trigger an asynchronous failure callback
        verify(sinkCallback, never()).onSourceStreamSyncFailed(anyInt(), anyInt())
        // Verify that native JNI sync was only called once
        verify(nativeInterface, times(1)).syncSourceStream(settings)
    }

    @Test
    fun syncSourceStream_queued_encryptedButNoBroadcastCode_fails() {
        // Given PA is SYNCING
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCING,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .setBroadcastCode(null)
                .build()

        // When stream sync is requested (queued)
        service.syncSourceStream(settings.parcel)
        testLooper.dispatchAll()

        // Transition to PA synced
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(syncStatus, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Notify metadata is encrypted
        val mockMetadata = mock(BluetoothLeBroadcastMetadata::class.java)
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).broadcastId
        doReturn(true).whenever(mockMetadata).isEncrypted
        service.notifySourceMetadataChanged(mockMetadata)
        testLooper.dispatchAll()

        // Verify fails with code required
        verify(sinkCallback)
            .onSourceStreamSyncFailed(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.ERROR_LE_BROADCAST_CODE_REQUIRED,
            )
        verify(nativeInterface, never()).syncSourceStream(any())
    }

    @Test
    fun unsyncSourceStream_success() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // When
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then JNI is called
        verify(nativeInterface).unsyncSourceStream(VALID_BROADCAST_ID)
    }

    @Test
    fun unsyncSourceStream_inFlight_success() {
        // Given PA is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )
        val settings =
            BluetoothLeBroadcastSinkSettings.Builder()
                .setBroadcastId(VALID_BROADCAST_ID)
                .setSelectedChannels(1L)
                .build()

        // When: call syncSourceStream. JNI call is posted.
        service.syncSourceStream(settings.parcel)

        // Call unsyncSourceStream immediately before looper runs.
        // It should bypass the IDLE check because JNI sync is in-flight.
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Verify that native JNI unsync was called
        verify(nativeInterface).unsyncSourceStream(VALID_BROADCAST_ID)
    }

    @Test
    fun unsyncSourceStream_jniCallFails_triggersUnsyncFailed() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // Mock JNI unsyncSourceStream call to fail
        doReturn(false).whenever(nativeInterface).unsyncSourceStream(anyInt())

        // When
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then fails with generic error
        verify(sinkCallback)
            .onSourceStreamUnsyncFailed(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
            )
    }

    @Test
    fun unsyncSourceStream_idle_fails() {
        // Given both BIG and PA are IDLE
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_IDLE,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )

        // When
        val result = service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE)
        verify(sinkCallback, never()).onSourceStreamUnsyncFailed(anyInt(), anyInt())
        verify(nativeInterface, never()).unsyncSourceStream(anyInt())
    }

    @Test
    fun unsyncSourceStream_bigIdlePaSynced_unsyncsPa() {
        // Given BIG is IDLE, but PA is SYNCED
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )

        // When
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then it proceeds to unsync the PA
        verify(nativeInterface).unsyncSourceInfo(VALID_BROADCAST_ID)
        verify(sinkCallback)
            .onSourceStreamUnsynced(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
            )
    }

    @Test
    fun unsyncSourceStream_clearsFromCachedFoundSources() {
        // Given a scanned source is found
        val scanResult = createScanResult(VALID_BROADCAST_ID)
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNotNull()

        // Transition PA state to SYNCED and notify metadata to trigger onSourceFound callback
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        val metadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(VALID_BROADCAST_ID).whenever(metadata).broadcastId
        service.notifySourceMetadataChanged(metadata)
        testLooper.dispatchAll()

        // Verify that the initial scan result triggers the onSourceFound callback
        verify(sinkCallback).onSourceFound(any())

        // When unsyncSourceStream is called
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Simulating the native reply that PA is idle
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.LEAVE_SOURCE_COMPLETE.value,
        )
        testLooper.dispatchAll()

        // Then it is cleared from the cached scan results
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNull()

        // When another scan result is received for the same broadcast ID
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        // Transition PA state to SYNCED and notify metadata to trigger onSourceFound callback again
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        service.notifySourceMetadataChanged(metadata)
        testLooper.dispatchAll()

        // Then it can be discovered again, re-triggering onSourceFound
        verify(sinkCallback, times(2)).onSourceFound(any())
    }

    @Test
    fun unsyncSourceStream_syncing_success() {
        // Given BIG is Syncing
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCING,
        )

        // When
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then native interface unsync is triggered to abort the syncing progress
        verify(nativeInterface).unsyncSourceStream(VALID_BROADCAST_ID)
    }

    @Test
    fun unsyncSourceInfo_triggeredOnBigUnsyncSuccess() {
        // Given PA synced, BIG leaving
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_LEAVING,
        )

        // When BIG sync state transitions to IDLE (intentional unsync successful)
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.LEAVE_SOURCE_COMPLETE.value,
        )
        testLooper.dispatchAll()

        // Then native PA unsync IS triggered
        verify(nativeInterface).unsyncSourceInfo(VALID_BROADCAST_ID)
    }

    @Test
    fun unsyncSourceStream_duplicateCall_rejected() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // When: call unsyncSourceStream the first time
        val firstResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(firstResult).isEqualTo(BluetoothStatusCodes.SUCCESS)

        // Then: calling unsyncSourceStream again immediately (before JNI completes) is rejected
        val secondResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(secondResult).isEqualTo(BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST)

        testLooper.dispatchAll()

        // Verify native JNI unsync was only called once
        verify(nativeInterface, times(1)).unsyncSourceStream(VALID_BROADCAST_ID)
    }

    @Test
    fun unsyncSourceStream_jniCallFails_clearsInFlightState() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // Mock JNI unsyncSourceStream call to fail
        doReturn(false).whenever(nativeInterface).unsyncSourceStream(anyInt())

        // When: call unsyncSourceStream
        val firstResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(firstResult).isEqualTo(BluetoothStatusCodes.SUCCESS)

        // Run the looper so the failure callback completes and clears the flag
        testLooper.dispatchAll()

        // Reset native interface mocks to allow subsequent calls to succeed
        doReturn(true).whenever(nativeInterface).unsyncSourceStream(anyInt())

        // Then: calling unsyncSourceStream again should be allowed (returns SUCCESS instead of
        // duplicate error)
        val secondResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(secondResult).isEqualTo(BluetoothStatusCodes.SUCCESS)
    }

    @Test
    fun unsyncSourceStream_transitionCompleted_clearsInFlightState() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // When: call unsyncSourceStream
        val firstResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(firstResult).isEqualTo(BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Simulate BIG transition to IDLE (successful unsync)
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.LEAVE_SOURCE_COMPLETE.value,
        )
        testLooper.dispatchAll()

        // Re-inject state as SYNCED to allow calling unsyncSourceStream again
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // Then: calling unsyncSourceStream again should succeed and not be blocked by the previous
        // request
        val secondResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(secondResult).isEqualTo(BluetoothStatusCodes.SUCCESS)
    }

    @Test
    fun unsyncSourceInfo_duplicateCall_ignored() {
        // Given BIG is IDLE, but PA is SYNCED
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )

        // When: Call unsyncSourceStream (triggers unsyncSourceInfo) twice immediately
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then: JNI unsyncSourceInfo was only called once
        verify(nativeInterface, times(1)).unsyncSourceInfo(VALID_BROADCAST_ID)
        verify(sinkCallback, times(1))
            .onSourceStreamUnsynced(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
            )
    }

    @Test
    fun unsyncSourceInfo_jniCallFails_clearsInFlightState() {
        // Given BIG is IDLE, but PA is SYNCED
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_IDLE,
        )

        // Mock JNI unsyncSourceInfo call to fail
        doReturn(false).whenever(nativeInterface).unsyncSourceInfo(anyInt())

        // When: Call unsyncSourceStream (triggers unsyncSourceInfo)
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Reset JNI mock to succeed for the next call
        doReturn(true).whenever(nativeInterface).unsyncSourceInfo(anyInt())

        // Call again. Since the flag was cleared on JNI failure, it should call JNI again.
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Then JNI was called twice (once failed, once succeeded)
        verify(nativeInterface, times(2)).unsyncSourceInfo(VALID_BROADCAST_ID)
    }

    @Test
    fun unsyncSourceStream_transitionFailed_clearsInFlightState() {
        // Given BIG is synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // When: call unsyncSourceStream to start unsyncing
        service.unsyncSourceStream(VALID_BROADCAST_ID)
        testLooper.dispatchAll()

        // Transition from SYNCED to LEAVING (accepted by native layer)
        val leavingSyncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_LEAVING,
                0L,
            )
        service.notifySyncStatusChanged(leavingSyncStatus, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Simulate BIG transition from LEAVING to SYNCED (unsync failed in native layer)
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0L,
            )
        service.notifySyncStatusChanged(syncStatus, BluetoothStatusCodes.ERROR_UNKNOWN)
        testLooper.dispatchAll()

        // Verify that callback notifySourceStreamUnsyncFailed was called
        verify(sinkCallback)
            .onSourceStreamUnsyncFailed(VALID_BROADCAST_ID, BluetoothStatusCodes.ERROR_UNKNOWN)

        // Then: calling unsyncSourceStream again should succeed (not blocked by previous request)
        val secondResult = service.unsyncSourceStream(VALID_BROADCAST_ID)
        assertThat(secondResult).isEqualTo(BluetoothStatusCodes.SUCCESS)
    }

    @Test
    fun unsyncSourceInfo_notTriggeredOnBigLoss() {
        // Given PA synced, BIG synced
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCED,
        )

        // When BIG sync state transitions to IDLE (passive stream loss)
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.BIG_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Then native PA unsync IS NOT triggered
        verify(nativeInterface, never()).unsyncSourceInfo(VALID_BROADCAST_ID)
    }

    @Test
    fun notifySyncStatusChanged_bigSyncingToIdle_withAppRequestReason_triggersUnsynced() {
        // Given PA synced, BIG syncing
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCING,
        )

        // When BIG sync state transitions to IDLE due to active user cancel abort
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        // MSG_SOURCE_STREAM_UNSYNCED (mapped from NATIVE_REASON_LOCAL_APP_REQUEST = 1)
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()

        // Verify onSourceStreamUnsynced is notified (rather than onSourceStreamSyncFailed)
        verify(sinkCallback)
            .onSourceStreamUnsynced(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
            )
    }

    @Test
    fun notifySyncStatusChanged_bigSyncingToIdle_withFailureReason_triggersSyncFailed() {
        // Given PA synced, BIG syncing
        injectSourceState(
            VALID_BROADCAST_ID,
            paSyncState = SINK_PA_STATE_SYNCED,
            bigSyncState = SINK_BIG_STATE_SYNCING,
        )

        // When BIG sync state transitions to IDLE due to actual stack join failure
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        // MSG_SOURCE_STREAM_SYNC_FAILED (mapped from NATIVE_REASON_JOIN_SOURCE_FAILED = 7)
        service.notifySyncStatusChanged(
            syncStatus,
            BroadcastSinkService.NativeReason.JOIN_SOURCE_FAILED.value,
        )
        testLooper.dispatchAll()

        // Verify onSourceStreamSyncFailed is correctly notified
        verify(sinkCallback)
            .onSourceStreamSyncFailed(
                VALID_BROADCAST_ID,
                BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
            )
    }

    @Test
    fun notifySyncStatusChanged_identicalState_returnsEarly() {
        val broadcastId = 1
        injectSourceState(broadcastId, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_SYNCED)

        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0,
            )

        // Trigger identical state transition (SYNCED to SYNCED)
        service.notifySyncStatusChanged(syncStatus, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Verify that callbacks are not invoked
        verify(sinkCallback, never()).onSourceStreamSynced(any(), any())
    }

    @Test
    fun notifySyncStatusChanged_bigSynced_setsActiveDevice() {
        val broadcastId = 1
        injectSourceState(broadcastId, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_SYNCING)

        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0,
            )

        // Trigger BIG synced status
        service.notifySyncStatusChanged(syncStatus, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Verify active device is set in AudioManager
        val deviceCaptor = argumentCaptor<BluetoothDevice>()
        verify(audioManager)
            .handleBluetoothActiveDeviceChanged(deviceCaptor.capture(), anyOrNull(), any())
        assertThat(deviceCaptor.lastValue.address).isEqualTo(TEST_BROADCAST_SINK_DEVICE_ADDRESS)
    }

    @Test
    fun checkAndStopPlayer_noOtherActiveBig_stopsPlayerAndUnsetsActiveDevice() {
        val broadcastId = 1
        // 1. First trigger BIG synced to set active device to non-null
        injectSourceState(broadcastId, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_SYNCING)
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Verify it was set
        verify(audioManager)
            .handleBluetoothActiveDeviceChanged(eq(broadcastSinkDevice), anyOrNull(), any())
        clearInvocations(audioManager)

        // 2. Trigger BIG stream loss / unsynced status
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0,
            )
        service.notifySyncStatusChanged(syncStatusIdle, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Verify active device is unset (null) in AudioManager
        verify(audioManager)
            .handleBluetoothActiveDeviceChanged(isNull(), eq(broadcastSinkDevice), any())
    }

    @Test
    fun onAudioDevicesAdded_withMatchingActiveDevice_startsPlayer() {
        val mockPlayer = mock(HwAudioSource::class.java)
        service.playerFactory = { mockPlayer }

        val broadcastId = 1
        // 1. Inject SINK_BIG_STATE_SYNCING state into cache so transition callback is not ignored
        injectSourceState(broadcastId, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_SYNCING)

        // 2. Transition SINK_BIG_STATE_SYNCING -> SINK_BIG_STATE_SYNCED
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                broadcastId,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0,
            )
        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        // Verify active device is set in AudioManager
        verify(audioManager)
            .handleBluetoothActiveDeviceChanged(eq(broadcastSinkDevice), anyOrNull(), any())

        // Trigger audio device addition callback
        val mockDeviceInfo = mock(AudioDeviceInfo::class.java)
        doReturn(AudioDeviceInfo.TYPE_BLE_CENTRAL_BROADCAST).whenever(mockDeviceInfo).type
        doReturn(TEST_BROADCAST_SINK_DEVICE_ADDRESS).whenever(mockDeviceInfo).address

        audioDeviceCallback.onAudioDevicesAdded(arrayOf(mockDeviceInfo))
        testLooper.dispatchAll()

        // Verify player is constructed and started
        verify(mockPlayer).start()
    }

    @Test
    fun onAudioDevicesRemoved_triggersUnsyncForActiveBroadcasts() {
        val broadcastId = 1
        injectSourceState(broadcastId, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_SYNCED)

        // Trigger audio device removal callback
        val mockDeviceInfo = mock(AudioDeviceInfo::class.java)
        doReturn(AudioDeviceInfo.TYPE_BLE_CENTRAL_BROADCAST).whenever(mockDeviceInfo).type
        doReturn(TEST_BROADCAST_SINK_DEVICE_ADDRESS).whenever(mockDeviceInfo).address

        audioDeviceCallback.onAudioDevicesRemoved(arrayOf(mockDeviceInfo))
        testLooper.dispatchAll()

        // Verify it triggers native BIG unsync
        verify(nativeInterface).unsyncSourceStream(eq(broadcastId))
    }

    @Test
    fun notifySourceMetadataChanged_whenNotAvailable_ignored() {
        service.isAvailable = false
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).broadcastId

        service.notifySourceMetadataChanged(mockMetadata)
        testLooper.dispatchAll()

        assertThat(service.getSourceMetadataForTesting(VALID_BROADCAST_ID)).isNull()
        verify(sinkCallback, never()).onSourceMetadataChanged(anyInt(), any())
    }

    @Test
    fun notifySyncStatusChanged_whenNotAvailable_ignored() {
        service.isAvailable = false
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0x01L,
            )

        service.notifySyncStatusChanged(syncStatusSynced, BluetoothStatusCodes.SUCCESS)
        testLooper.dispatchAll()

        verify(audioManager, never())
            .handleBluetoothActiveDeviceChanged(anyOrNull(), anyOrNull(), any())
        assertThat(service.getSourceStateForTesting(VALID_BROADCAST_ID)).isNull()
    }

    @Test
    fun onAudioDevicesAdded_whenNotAvailable_ignored() {
        service.isAvailable = false
        val mockPlayer = mock<HwAudioSource>()
        service.playerFactory = { mockPlayer }

        val mockDeviceInfo = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_BLE_CENTRAL_BROADCAST).whenever(mockDeviceInfo).type
        doReturn(TEST_BROADCAST_SINK_DEVICE_ADDRESS).whenever(mockDeviceInfo).address

        audioDeviceCallback.onAudioDevicesAdded(arrayOf(mockDeviceInfo))
        testLooper.dispatchAll()

        verify(mockPlayer, never()).start()
    }

    @Test
    fun onAudioDevicesRemoved_whenNotAvailable_ignored() {
        service.isAvailable = false
        val broadcastId = 1
        injectSourceState(broadcastId, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_SYNCED)

        val mockDeviceInfo = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_BLE_CENTRAL_BROADCAST).whenever(mockDeviceInfo).type
        doReturn(TEST_BROADCAST_SINK_DEVICE_ADDRESS).whenever(mockDeviceInfo).address

        audioDeviceCallback.onAudioDevicesRemoved(arrayOf(mockDeviceInfo))
        testLooper.dispatchAll()

        verify(nativeInterface, never()).unsyncSourceStream(eq(broadcastId))
    }

    @Test
    fun onScanResult_whenNotAvailable_ignored() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        service.isAvailable = false
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()

        verify(nativeInterface, never())
            .syncSourceInfo(eq(VALID_BROADCAST_ID), any(), any(), any(), any(), any())
    }

    @Test
    fun onScanCallbackError_whenNotAvailable_ignored() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()

        service.isAvailable = false
        scanCallback.onError(ScanCallback.SCAN_FAILED_INTERNAL_ERROR)
        testLooper.dispatchAll()

        verify(sinkCallback, never()).onSearchStopped(anyInt())
    }

    @Test
    fun nativeCallback_onSourceMetadataChanged_whenNotAvailable_ignored() {
        val nativeCallback = LeAudioBroadcastSinkNativeCallback(service)
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(VALID_BROADCAST_ID).whenever(mockMetadata).broadcastId

        service.isAvailable = false
        nativeCallback.onSourceMetadataChanged(mockMetadata)
        testLooper.dispatchAll()

        assertThat(service.getSourceMetadataForTesting(VALID_BROADCAST_ID)).isNull()
        verify(sinkCallback, never()).onSourceMetadataChanged(anyInt(), any())
    }

    @Test
    fun nativeCallback_onSyncStatusChanged_whenNotAvailable_ignored() {
        val nativeCallback = LeAudioBroadcastSinkNativeCallback(service)
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_SYNCED,
                0x01L,
            )

        service.isAvailable = false
        nativeCallback.onSyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        verify(audioManager, never())
            .handleBluetoothActiveDeviceChanged(anyOrNull(), anyOrNull(), any())
        assertThat(service.getSourceStateForTesting(VALID_BROADCAST_ID)).isNull()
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

    @Test
    fun getSyncedSources_withEmptyStates_returnsEmptyList() {
        val result = service.getSyncedSources()
        assertThat(result).isEmpty()
    }

    @Test
    fun getSyncedSources_withIdleStates_returnsEmptyList() {
        injectSourceState(VALID_BROADCAST_ID, SINK_PA_STATE_IDLE, SINK_BIG_STATE_IDLE)
        val result = service.getSyncedSources()
        assertThat(result).isEmpty()
    }

    @Test
    fun getSyncedSources_withNonIdleStates_returnsNonEmptyList() {
        injectSourceState(VALID_BROADCAST_ID, SINK_PA_STATE_SYNCED, SINK_BIG_STATE_IDLE)
        injectSourceState(VALID_BROADCAST_ID_2, SINK_PA_STATE_IDLE, SINK_BIG_STATE_SYNCING)
        injectSourceState(0x999999, SINK_PA_STATE_IDLE, SINK_BIG_STATE_IDLE)

        val result = service.getSyncedSources()
        assertThat(result).hasSize(2)

        val ids = result.map { status -> status.broadcastId }
        assertThat(ids).containsExactly(VALID_BROADCAST_ID, VALID_BROADCAST_ID_2)
    }

    @Test
    fun getSourceMetadata_withEmptyMetadata_returnsNull() {
        val result = service.getSourceMetadata(VALID_BROADCAST_ID)
        assertThat(result).isNull()
    }

    @Test
    fun getSourceMetadata_withInjectedMetadata_returnsMetadata() {
        val metadata = mock<BluetoothLeBroadcastMetadata>()
        service.injectSourceMetadataForTesting(VALID_BROADCAST_ID, metadata)

        val result = service.getSourceMetadata(VALID_BROADCAST_ID)
        assertThat(result).isEqualTo(metadata)
    }

    @Test
    fun notifySyncStatusChanged_paSyncingToIdle_maxRetriesReached_removesFromCachedFoundSources() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Find/discover the source so it's placed in cached scan results
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNotNull()

        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )

        // Limit is MAX_PA_SYNC_RETRIES (3)
        // Failure 1
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Failure 2
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Failure 3 (Exhausted!)
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Verify that the cached scan result is removed
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNull()
    }

    @Test
    fun notifySyncStatusChanged_paSyncedToIdle_clearsFromCachedFoundSources() {
        simulateScanStarted()
        val scanCallback = getCapturedScannerCallback()
        val scanResult = createScanResult(VALID_BROADCAST_ID)

        // Find/discover the source so it's placed in cached scan results
        scanCallback.onScanResult(scanResult)
        testLooper.dispatchAll()
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNotNull()

        // Transition from IDLE to SYNCING
        val syncStatusSyncing =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCING,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSyncing,
            BroadcastSinkService.NativeReason.LOCAL_APP_REQUEST.value,
        )
        testLooper.dispatchAll()

        // Transition from SYNCING to SYNCED
        val syncStatusSynced =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_SYNCED,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusSynced,
            BroadcastSinkService.NativeReason.PA_SYNC_ESTABLISHED.value,
        )
        testLooper.dispatchAll()

        // Transition from SYNCED to IDLE (Sync lost)
        val syncStatusIdle =
            BluetoothLeBroadcastSinkSyncStatus(
                VALID_BROADCAST_ID,
                SINK_PA_STATE_IDLE,
                SINK_BIG_STATE_IDLE,
                0L,
            )
        service.notifySyncStatusChanged(
            syncStatusIdle,
            BroadcastSinkService.NativeReason.PA_SYNC_LOST.value,
        )
        testLooper.dispatchAll()

        // Verify that the cached scan result is removed
        assertThat(service.getCachedScanResultForTesting(VALID_BROADCAST_ID)).isNull()
    }

    private companion object {
        const val TEST_BROADCAST_SINK_DEVICE_ADDRESS = "11:11:11:11:11:11"
        const val VALID_BROADCAST_ID = 0x123456
        const val VALID_BROADCAST_ID_2 = 0x654321
        const val INVALID_BROADCAST_ID = LeAudioConstants.INVALID_BROADCAST_ID
        const val BROADCAST_SOURCE_LOST_TIMEOUT_MS: Long = 10000
        const val THREAD_JOIN_TIMEOUT_MS: Long = 5000
        const val TEST_RSSI = -60
        const val TEST_TIMESTAMP_NANOS = 1234567890L
        val BAAS_UUID_BYTES = byteArrayOf(0x52.toByte(), 0x18.toByte())

        fun getScanRecordBytes(broadcastId: Int): ByteArray {
            val baseBytes =
                byteArrayOf(
                    0x02, // (Flags) Length = 2 bytes.
                    0x01, // Type = "Flags".
                    0x1A, // Value (binary 00011010). Indicates LE General Discoverable and BR/EDR
                    // not supported.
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
