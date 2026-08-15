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

import android.app.AppOpsManager
import android.app.PendingIntent
import android.bluetooth.BluetoothDevice.ADDRESS_TYPE_PUBLIC
import android.bluetooth.BluetoothDevice.ADDRESS_TYPE_RANDOM
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanCallback.NO_ERROR
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_FIRST_MATCH
import android.companion.CompanionDeviceManager
import android.content.AttributionSource
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.BatteryStatsManager
import android.os.IBinder
import android.os.RemoteException
import android.os.UserHandle
import android.os.WorkSource
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.bluetooth.R
import com.android.bluetooth.TestLooper
import com.android.bluetooth.anyScannerId
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.DisplayListener
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.le_scan.BatchScanUtil.DEFAULT_REPORT_DELAY_FLOOR_MS
import com.android.bluetooth.le_scan.BatchScanUtil.enforceReportDelayFloor
import com.android.bluetooth.le_scan.BatchScanUtil.parseTimestampNanos
import com.android.bluetooth.mockGetRemoteDevice
import com.android.bluetooth.mockGetSystemService
import com.android.bluetooth.mockPackageManager
import com.android.bluetooth.mockResources
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FakeTimeProvider
import com.android.tests.bluetooth.FlagsWrapper
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import com.google.protobuf.ByteString
import java.time.Duration
import java.util.function.Predicate
import kotlin.time.ExperimentalTime
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.doCallRealMethod
import org.mockito.kotlin.any
import org.mockito.kotlin.argThat
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import platform.test.runner.parameterized.Parameters

/** Test cases for [ScanController]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
@OptIn(ExperimentalTime::class)
class ScanControllerTest(flags: FlagsWrapper) {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var batteryStatsManager: BatteryStatsManager
    @Mock private lateinit var locationManager: LocationManager
    @Mock private lateinit var scanManager: ScanManager
    @Mock private lateinit var scanNativeInterface: ScanNativeInterface
    @Mock private lateinit var periodicScanManager: PeriodicScanManager
    @Mock private lateinit var legacyPeriodicScanNativeInterface: PeriodicScanNativeInterface
    @Mock private lateinit var paSyncNativeInterface: PeriodicAdvertisingSyncNativeInterface
    @Mock private lateinit var companionDeviceManager: CompanionDeviceManager
    private val timeProvider = FakeTimeProvider()

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val device = getTestDevice(TEST_ADDRESS)
    private val source = AttributionSource.myAttributionSource()

    private lateinit var scanController: ScanController
    private lateinit var testLooper: TestLooper

    @Before
    fun setUp() {
        adapterService.mockResources()
        adapterService.mockPackageManager(context.packageManager)
        doReturn(context.getString(R.string.exposure_notification_package))
            .whenever(adapterService)
            .getString(R.string.exposure_notification_package)
        adapterService.mockGetRemoteDevice(device)
        adapterService.mockGetSystemService<LocationManager>(locationManager)
        adapterService.mockGetSystemService<AppOpsManager>()
        doReturn(adapterService)
            .whenever(adapterService)
            .createPackageContextAsUser(any(), any(), any())
        doReturn(context.getSharedPreferences("ScanControllerTest", Context.MODE_PRIVATE))
            .whenever(adapterService)
            .getSharedPreferences(any<String>(), any<Int>())
        doCallRealMethod().whenever(adapterService).getBrEdrAddress(any<String>())

        val mockDisplayListener = mock<DisplayListener>()
        doReturn(true).whenever(mockDisplayListener).isScreenOn()
        doReturn(mockDisplayListener).whenever(adapterService).displayListener

        testLooper = TestLooper()

        scanController =
            ScanController(
                adapterService,
                scanNativeInterface,
                legacyPeriodicScanNativeInterface,
                paSyncNativeInterface,
                batteryStatsManager,
                companionDeviceManager,
                scanManager,
                periodicScanManager,
                testLooper.looper,
                timeProvider,
                mock<PermissionListener>(),
            )
    }

    @After
    fun tearDown() {
        scanController.cleanup()
    }

    @Test
    fun onScannerRegistered() {
        val callback = mock<IScannerCallback> { doReturn(mock<IBinder>()).whenever(it).asBinder() }
        val app = addScannerApp(callback = callback)
        scanController.onScannerRegistered(NO_ERROR, TEST_SCANNER_ID, app.uuid)

        assertThat(app.scannerId).isEqualTo(TEST_SCANNER_ID)
        verify(callback, never()).onError(any())
        verify(scanManager, never()).unregisterScanner(eq(TEST_SCANNER_ID))
    }

    @Test
    fun onScannerRegistered_setupDeathRecipient() {
        val binder = mock<IBinder>()
        val callback = mock<IScannerCallback>()
        doReturn(binder).whenever(callback).asBinder()
        val app =
            scanController
                .getScannerMap()
                .add(
                    ScannerApp.Type.Callback(source, callback),
                    UID,
                    PID,
                    workSource = null,
                    APP_TAG,
                    createSettings(),
                    listOf(ScanFilter.Builder().build()),
                    mock<UserHandle>(),
                )
        scanController.onScannerRegistered(NO_ERROR, TEST_SCANNER_ID, app.uuid)

        verify(binder).linkToDeath(any<ActionOnDeathRecipient>(), eq(0))
        val callbackType = app.type as ScannerApp.Type.Callback
        assertThat(callbackType.deathRecipient).isNotNull()
    }

    @Test
    fun onScannerRegistered_error_cleansUpState() {
        val errorCode = ScanCallback.SCAN_FAILED_INTERNAL_ERROR
        val callback = mock<IScannerCallback>()
        doReturn(mock<IBinder>()).whenever(callback).asBinder()
        val app =
            scanController
                .getScannerMap()
                .add(
                    ScannerApp.Type.Callback(source, callback),
                    UID,
                    PID,
                    workSource = null,
                    APP_TAG,
                    createSettings(),
                    listOf(ScanFilter.Builder().build()),
                    mock<UserHandle>(),
                )
        scanController.onScannerRegistered(errorCode, INVALID_SCANNER_ID, app.uuid)

        assertThat(scanController.getScannerMap().findPendingApp(app.uuid)).isNull()
        verify(callback).onError(ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)

        assertThat(scanController.getScannerMap().findRegisteredApp(INVALID_SCANNER_ID)).isNull()
        verify(scanManager).unregisterScanner(INVALID_SCANNER_ID)
    }

    @Test
    fun notifyProfileConnectionStateChange_notify_scanManager() {
        scanController.notifyProfileConnectionStateChange(
            BluetoothProfile.A2DP,
            BluetoothProfile.STATE_CONNECTING,
            BluetoothProfile.STATE_CONNECTED,
        )
        verify(scanManager)
            .profileConnectionStateChanged(
                BluetoothProfile.A2DP,
                BluetoothProfile.STATE_CONNECTING,
                BluetoothProfile.STATE_CONNECTED,
            )
    }

    @Test
    fun onScanResult_remoteException_clientDied() {
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings = createSettings(legacy = false),
                hasNetworkSettingsPermission = true,
            )
        val client = ScanClient(app)
        doReturn(TEST_ADDRESS).whenever(adapterService).getIdentityAddress(any<String>())
        doReturn(setOf(client)).whenever(scanManager).regularScanQueue

        // Simulate remote client crash
        doThrow(RemoteException()).whenever(callback).onScanResult(any())

        scanController.onScanResult(
            /* eventType = */ 0x0A, // scannable and scan response
            /* addressType = */ 0,
            /* address = */ TEST_ADDRESS,
            /* primaryPhy = */ 0,
            /* secondaryPhy = */ 0,
            /* advertisingSid = */ 0,
            /* txPower = */ 0,
            /* rssi = */ 0,
            /* periodicAdvInt = */ 0,
            /* advData = */ ByteArray(0),
            /* originalAddress = */ TEST_ADDRESS,
        )

        assertThat(client.appDied).isTrue()
        verify(scanManager).stopScan(client.scannerId)
    }

    @Test
    fun onScanResult_multipleClients_oneMatchesFilter() {
        val bluetoothDevice = getTestDevice(0xAA)
        val deviceAddress = bluetoothDevice.address
        adapterService.mockGetRemoteDevice(bluetoothDevice)

        // Create a scan record for a device named "TestDevice"
        val scanRecordBytes =
            byteArrayOf(
                0x02,
                0x01,
                0x06, // AD Flags
                0x0B,
                0x09,
                'T'.code.toByte(),
                'e'.code.toByte(),
                's'.code.toByte(),
                't'.code.toByte(),
                'D'.code.toByte(),
                'e'.code.toByte(),
                'v'.code.toByte(),
                'i'.code.toByte(),
                'c'.code.toByte(),
                'e'.code.toByte(), // Complete Local Name
            )

        // Setup matching client
        val matchingCallback = mock<IScannerCallback>()
        val matchingClient =
            ScanClient(
                addScannerApp(
                    callback = matchingCallback,
                    filters = listOf(ScanFilter.Builder().setDeviceName("TestDevice").build()),
                    scannerId = ScannerId(1),
                    hasNetworkSettingsPermission = true,
                )
            )

        // Setup non-matching client
        val nonMatchingCallback = mock<IScannerCallback>()
        val nonMatchingClient =
            ScanClient(
                addScannerApp(
                    source = mock<AttributionSource>(),
                    callback = nonMatchingCallback,
                    filters = listOf(ScanFilter.Builder().setDeviceName("OtherDevice").build()),
                    scannerId = ScannerId(2), // Different from above
                    uid = UID_2,
                    pid = PID_2,
                    tag = APP_TAG_2,
                    hasNetworkSettingsPermission = true,
                )
            )

        doReturn(setOf(matchingClient, nonMatchingClient)).whenever(scanManager).regularScanQueue
        doReturn(deviceAddress).whenever(adapterService).getIdentityAddress(any<String>())

        scanController.onScanResult(
            /* eventType = */ 0x1B, // Connectable and scannable legacy advertising PDU
            /* addressType = */ 0,
            /* address = */ deviceAddress,
            /* primaryPhy = */ 1,
            /* secondaryPhy = */ 0,
            /* advertisingSid = */ 0xFF,
            /* txPower = */ 127,
            /* rssi = */ -50,
            /* periodicAdvInt = */ 0,
            /* advData = */ scanRecordBytes,
            /* originalAddress = */ deviceAddress,
        )

        // Verify that only the matching client received the scan result
        verify(matchingCallback).onScanResult(any<ScanResult>())
        assertThat(matchingClient.appScanStats.results).isEqualTo(1)

        // Verify that the non-matching client did not receive the scan result
        verify(nonMatchingCallback, never()).onScanResult(any<ScanResult>())
        assertThat(nonMatchingClient.appScanStats.results).isEqualTo(0)
    }

    @Test
    fun onBatchScanReportsInternal_deliverTruncatedBatchScan_expectResults() {
        verifyOnBatchScanReportsInternal(expectResults = true, isTruncated = true)
    }

    @Test
    fun onBatchScanReportsInternal_deliverTruncatedBatchScan_noResults() {
        verifyOnBatchScanReportsInternal(expectResults = false, isTruncated = true)
    }

    @Test
    fun onBatchScanReportsInternal_deliverFullBatchScan_expectResults() {
        verifyOnBatchScanReportsInternal(expectResults = true, isTruncated = false)
    }

    @Test
    fun onBatchScanReportsInternal_deliverFullBatchScan_noResults() {
        verifyOnBatchScanReportsInternal(expectResults = false, isTruncated = false)
    }

    @Test
    fun onBatchScanReportsInternal_deliverFullBatchScan_locationDenylistDropped() {
        val reportType = ScanUtil.SCAN_RESULT_TYPE_FULL
        val numRecords = 1
        val recordData =
            byteArrayOf(
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x02,
                0x03,
                0x08,
                0x09,
                0x00,
                0x00,
                0x00,
                0x00,
            )

        adapterService.mockGetRemoteDevice(getTestDevice("02:00:00:00:00:00", ADDRESS_TYPE_RANDOM))
        doReturn(Predicate<ByteArray> { true }).whenever(adapterService).locationDenylistMac

        val callback = mock<IScannerCallback>()
        val app = addScannerApp(callback = callback, hasDisavowedLocation = true)
        doReturn(setOf(ScanClient(app))).whenever(scanManager).getFullBatchScanQueue()

        scanController.onBatchScanReportsInternal(
            NO_ERROR,
            TEST_SCANNER_ID,
            reportType,
            numRecords,
            recordData,
        )

        verify(callback, never()).onBatchScanResults(any())
    }

    @Test
    fun onBatchScanReportsInternal_truncatedScanClientNotFound() {
        val reportType = ScanUtil.SCAN_RESULT_TYPE_TRUNCATED
        val numRecords = 1
        val recordData =
            byteArrayOf(
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x02,
                0x06,
                0x04,
                0x02,
                0x02,
                0x00,
                0x00,
                0x02,
            )

        // Setup so that no client is found
        doReturn(setOf<ScanClient>()).whenever(scanManager).batchScanQueue

        scanController.onBatchScanReportsInternal(
            NO_ERROR,
            TEST_SCANNER_ID,
            reportType,
            numRecords,
            recordData,
        )
    }

    @Test
    fun onBatchScanReportsInternal_fullBatchScanNoClients() {
        val addressType = ADDRESS_TYPE_PUBLIC
        val reportType = ScanUtil.SCAN_RESULT_TYPE_FULL
        val numRecords = 1
        val recordData =
            byteArrayOf(
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x02,
                addressType.toByte(),
                0x08,
                0x09,
                0x00,
                0x00,
                0x00,
                0x00,
            )

        adapterService.mockGetRemoteDevice(getTestDevice("02:00:00:00:00:00", addressType))
        doReturn(setOf<ScanClient>()).whenever(scanManager).getFullBatchScanQueue()

        scanController.onBatchScanReportsInternal(
            NO_ERROR,
            TEST_SCANNER_ID,
            reportType,
            numRecords,
            recordData,
        )

        assertThat(scanController.getScannerMap().findRegisteredApp(TEST_SCANNER_ID)).isNull()
    }

    private fun verifyOnBatchScanReportsInternal(expectResults: Boolean, isTruncated: Boolean) {
        val reportType =
            if (isTruncated) ScanUtil.SCAN_RESULT_TYPE_TRUNCATED else ScanUtil.SCAN_RESULT_TYPE_FULL
        val numRecords = 1
        val recordData: ByteArray

        val addressTypeFromScanRecord: Byte = 0x03 // AddressType::RANDOM_IDENTITY_ADDRESS
        val expectedConvertedAddressType = ADDRESS_TYPE_RANDOM

        if (isTruncated) {
            recordData =
                byteArrayOf(
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x02,
                    0x06,
                    0x04,
                    0x02,
                    0x02,
                    0x00,
                    0x00,
                    0x02,
                )
        } else {
            recordData =
                byteArrayOf(
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x02,
                    addressTypeFromScanRecord,
                    0x08,
                    0x09,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                )
        }

        adapterService.mockGetRemoteDevice(
            getTestDevice("02:00:00:00:00:00", expectedConvertedAddressType)
        )
        val associatedDevices =
            if (expectResults && isTruncated) listOf("02:00:00:00:00:00") else emptyList()
        val hasScanWithoutLocationPermission = expectResults && isTruncated.not()
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                hasScanWithoutLocationPermission = hasScanWithoutLocationPermission,
                associatedDevices = associatedDevices,
            )
        if (isTruncated) {
            doReturn(setOf(ScanClient(app))).whenever(scanManager).batchScanQueue
        } else {
            doReturn(setOf(ScanClient(app))).whenever(scanManager).getFullBatchScanQueue()
        }

        scanController.onBatchScanReportsInternal(
            NO_ERROR,
            TEST_SCANNER_ID,
            reportType,
            numRecords,
            recordData,
        )
        if (expectResults) {
            verify(callback).onBatchScanResults(any())
        } else {
            verify(callback, never()).onBatchScanResults(any())
        }
    }

    @Test
    fun parseTimestampNanos() {
        val timestampNanos = parseTimestampNanos(byteArrayOf(-54, 7))
        assertThat(timestampNanos).isEqualTo(99700000000L)
    }

    @Test
    fun onTrackAdvFoundLost() {
        val addrType = ADDRESS_TYPE_RANDOM
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings = createSettings(callbackType = CALLBACK_TYPE_FIRST_MATCH, legacy = false),
                hasNetworkSettingsPermission = true,
            )
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue
        doReturn(addrType).whenever(device).addressType
        doReturn(device).whenever(adapterService).getRemoteDevice(TEST_ADDRESS, addrType)

        scanController.onTrackAdvFoundLost(createTrackAdvInfo())

        val resultCaptor = argumentCaptor<ScanResult>()
        verify(callback).onFoundOrLost(eq(true), resultCaptor.capture())
        assertThat(resultCaptor.firstValue.device).isNotNull()
        assertThat(resultCaptor.firstValue.device.address).isEqualTo(TEST_ADDRESS)
        assertThat(resultCaptor.firstValue.device.addressType).isEqualTo(addrType)
    }

    @Test
    fun onTrackAdvFoundLost_clientNotFound_resultDropped() {
        val callback = mock<IScannerCallback>()
        addScannerApp(
            callback = callback,
            settings = createSettings(callbackType = CALLBACK_TYPE_FIRST_MATCH),
            hasNetworkSettingsPermission = true,
        )
        // App is added to scannerMap but is NOT in the regularScanQueue (e.g. it was suspended)
        doReturn(emptySet<ScanClient>()).whenever(scanManager).regularScanQueue

        scanController.onTrackAdvFoundLost(createTrackAdvInfo())

        verify(callback, never()).onFoundOrLost(any(), any())
    }

    @Test
    fun onTrackAdvFoundLost_noPermission_resultDropped() {
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings = createSettings(callbackType = CALLBACK_TYPE_FIRST_MATCH),
                hasNetworkSettingsPermission = false,
                hasScanWithoutLocationPermission = false,
            )
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue
        doReturn(device).whenever(adapterService).getRemoteDevice(TEST_ADDRESS, ADDRESS_TYPE_RANDOM)

        scanController.onTrackAdvFoundLost(createTrackAdvInfo())

        verify(callback, never()).onFoundOrLost(any(), any())
    }

    @Test
    fun onTrackAdvFoundLost_noPermission_associatedDevice_resultDelivered() {
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings = createSettings(callbackType = CALLBACK_TYPE_FIRST_MATCH),
                hasNetworkSettingsPermission = false,
                hasScanWithoutLocationPermission = false,
                associatedDevices = listOf(TEST_ADDRESS),
            )
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue
        doReturn(device).whenever(adapterService).getRemoteDevice(TEST_ADDRESS, ADDRESS_TYPE_RANDOM)

        scanController.onTrackAdvFoundLost(createTrackAdvInfo())

        verify(callback).onFoundOrLost(eq(true), any())
    }

    @Test
    fun onTrackAdvFoundLost_withLocationPermission_resultDelivered() {
        doReturn(true).whenever(locationManager).isLocationEnabledForUser(any())
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings = createSettings(callbackType = CALLBACK_TYPE_FIRST_MATCH),
                hasLocationPermission = true,
            )
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue
        doReturn(device).whenever(adapterService).getRemoteDevice(TEST_ADDRESS, ADDRESS_TYPE_RANDOM)

        scanController.onTrackAdvFoundLost(createTrackAdvInfo())

        verify(callback).onFoundOrLost(eq(true), any())
    }

    @Test
    fun onTrackAdvFoundLost_locationPermissionDenied_resultDropped() {
        doReturn(true).whenever(locationManager).isLocationEnabledForUser(any())
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings = createSettings(callbackType = CALLBACK_TYPE_FIRST_MATCH),
                hasLocationPermission = false,
            )
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue
        doReturn(device).whenever(adapterService).getRemoteDevice(TEST_ADDRESS, ADDRESS_TYPE_RANDOM)

        val info = createTrackAdvInfo()
        scanController.onTrackAdvFoundLost(info)

        verify(callback, never()).onFoundOrLost(any(), any())
    }

    @Test
    fun registerAndStartScan() {
        scanController.registerAndStartScan(
            source,
            mock<IScannerCallback>(),
            listOf(ScanFilter.Builder().build()),
            createSettings(),
            mock<WorkSource>(),
            false,
        )
        assertThat(scanController.getScannerMap().findAppScanStats(source.uid)).isNotNull()
        verify(scanManager).registerScanner(any())
    }

    @Test
    fun registerAndStartScanInternal() {
        scanController.registerAndStartScanInternal(
            UID,
            PID,
            APP_TAG,
            mock<IScannerCallback>(),
            createSettings(),
            listOf(ScanFilter.Builder().build()),
        )

        assertThat(scanController.getScannerMap().findAppScanStats(UID)).isNotNull()
        verify(scanManager).registerScanner(any())
    }

    @Test
    fun stopScanAndUnregister_beforeOnScannerRegistered_removedFromAwaitingRegistration() {
        val callback = mock<IScannerCallback>()
        val app =
            scanController
                .getScannerMap()
                .add(
                    ScannerApp.Type.Callback(mock<AttributionSource>(), callback),
                    UID,
                    PID,
                    null,
                    APP_TAG,
                    createSettings(),
                    listOf(ScanFilter.Builder().build()),
                    UserHandle.SYSTEM,
                )

        scanController.stopScanAndUnregister(callback)

        assertThat(scanController.getScannerMap().findPendingApp(app.uuid)).isNull()
    }

    @Test
    fun stopScanAndUnregister_pendingIntent_beforeOnScannerRegistered_removesPending() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val appPI =
            scanController
                .getScannerMap()
                .add(
                    ScannerApp.Type.PendingIntent(intent),
                    UID,
                    PID,
                    APP_TAG,
                    createSettings(),
                    listOf(ScanFilter.Builder().build()),
                )

        scanController.stopScanForIntent(intent)

        assertThat(scanController.getScannerMap().findPendingApp(appPI.uuid)).isNull()

        verify(scanManager, never()).stopScan(ScannerId(0))
        verify(scanManager, never()).unregisterScanner(ScannerId(0))
    }

    @Test
    fun unregisterScanner() {
        scanController.unregisterScanner(TEST_SCANNER_ID)
        assertThat(scanController.getScannerMap().findRegisteredApp(TEST_SCANNER_ID)).isNull()
        verify(scanManager).stopScan(TEST_SCANNER_ID)
        verify(scanManager).unregisterScanner(TEST_SCANNER_ID)
    }

    @Test
    fun dispatchPendingIntentStartScanCheckUid() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val app =
            scanController
                .getScannerMap()
                .add(
                    ScannerApp.Type.PendingIntent(intent),
                    UID,
                    PID,
                    APP_TAG,
                    createSettings(),
                    listOf(ScanFilter.Builder().build()),
                )
        // The following will call dispatchPendingIntentStartScan as the app has a pendingIntent
        scanController.onScannerRegistered(NO_ERROR, TEST_SCANNER_ID, app.uuid)
        verify(scanManager).startScan(argThat { client -> app.uid == client.appUid })
    }

    @Test
    fun flushPendingBatchResults() {
        val callback = mock<IScannerCallback>()
        val app = addScannerApp(callback = callback)

        scanController.flushPendingBatchResults(callback)
        verify(scanManager).flushBatchScanResults(app.scannerId)
    }

    @Test
    fun flushPendingBatchResults_clientNotFound() {
        scanController.flushPendingBatchResults(mock<IScannerCallback>())
        verify(scanManager, never()).flushBatchScanResults(anyScannerId())
    }

    @Test
    fun registerSync() {
        val sid = 123
        val skip = 1
        val timeout = 2
        val callback = mock<IPeriodicAdvertisingCallback>()

        scanController.registerSync(device, sid, skip, timeout, callback)
        verify(periodicScanManager).startSync(device, sid, skip, timeout, callback)
    }

    @Test
    fun registerSyncScanResult() {
        val scanResult = ScanResult(device, 1, 2, 3, 4, 5, 6, 7, null, 8)
        val skip = 1
        val timeout = 2
        val callback = mock<IPeriodicAdvertisingCallback>()

        scanController.registerSync(scanResult, skip, timeout, callback)
        verify(periodicScanManager).startSync(scanResult, skip, timeout, callback)
    }

    @Test
    fun unregisterSync() {
        val callback = mock<IPeriodicAdvertisingCallback>()

        scanController.unregisterSync(callback)
        verify(periodicScanManager).stopSync(callback)
    }

    @Test
    fun transferSync() {
        val serviceData = 1
        val syncHandle = 2

        scanController.transferSync(device, serviceData, syncHandle)
        verify(periodicScanManager).transferSync(device, serviceData, syncHandle)
    }

    @Test
    fun transferSetInfo() {
        val serviceData = 1
        val advHandle = 2
        val callback = mock<IPeriodicAdvertisingCallback>()

        scanController.transferSetInfo(device, serviceData, advHandle, callback)
        verify(periodicScanManager).transferSetInfo(device, serviceData, advHandle, callback)
    }

    @Test
    fun enforceReportDelayFloor() {
        val reportDelayFloorHigher = DEFAULT_REPORT_DELAY_FLOOR_MS + 1
        val scanSettings = ScanSettings.Builder().setReportDelay(reportDelayFloorHigher).build()
        val newScanSettings = enforceReportDelayFloor(scanSettings)

        assertThat(newScanSettings.reportDelayMillis).isEqualTo(scanSettings.reportDelayMillis)

        val scanSettingsFloor = ScanSettings.Builder().setReportDelay(1).build()
        val newScanSettingsFloor = enforceReportDelayFloor(scanSettingsFloor)

        assertThat(newScanSettingsFloor.reportDelayMillis).isEqualTo(DEFAULT_REPORT_DELAY_FLOOR_MS)
    }

    @Test
    fun matchesFilters_rssiThreshold() {
        val rssiAboveThreshold = -40
        val rssiBelowThreshold = -60
        val app = addScannerApp(settings = ScanSettings.Builder().setRssiThreshold(-50).build())
        val client = ScanClient(app)

        val resultAboveThreshold =
            ScanResult(device, 0, 0, 0, 0, 0, rssiAboveThreshold, 0, mock<ScanRecord>(), 0)
        assertThat(ScanResultDispatcher.matchesFilters(client, resultAboveThreshold)).isTrue()

        val resultBelowThreshold =
            ScanResult(device, 0, 0, 0, 0, 0, rssiBelowThreshold, 0, mock<ScanRecord>(), 0)
        assertThat(ScanResultDispatcher.matchesFilters(client, resultBelowThreshold)).isFalse()
    }

    @Test
    fun matchesFilters_originalAddress() {
        // This address is different from device.getAddress()
        val originalAddress = "00:11:22:33:CC:DD"
        val mockScanRecord = mock<ScanRecord>()
        val filter = ScanFilter.Builder().setDeviceAddress(originalAddress).build()
        val app = addScannerApp(filters = listOf(filter))
        val client = ScanClient(app)
        val scanResult = ScanResult(device, 0, 0, 0, 0, 0, 0, 0, mockScanRecord, 0)

        assertThat(ScanResultDispatcher.matchesFilters(client, scanResult, originalAddress))
            .isTrue()
    }

    @Test
    fun dump_doesNotCrash() {
        val sb = StringBuilder()
        scanController.dump(sb)
        assertThat(sb.toString()).isNotNull()
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_RESULT_WITHOUT_SCAN_RESPONSE)
    fun onScanResult_scannable_dispatchedAfterTimeout() {
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings =
                    ScanSettings.Builder().setScanType(ScanSettings.SCAN_TYPE_ACTIVE).build(),
                filters = listOf(ScanFilter.Builder().setDeviceAddress(TEST_ADDRESS).build()),
                hasNetworkSettingsPermission = true,
            )
        doReturn(TEST_ADDRESS).whenever(adapterService).getIdentityAddress(any<String>())
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue

        // 1. Receive scannable ADV (0x13: legacy, connectable, scannable)
        scanController.onScanResult(
            0x13,
            0,
            TEST_ADDRESS,
            1,
            0,
            0xFF,
            127,
            -50,
            0,
            ByteArray(0),
            TEST_ADDRESS,
        )
        verify(callback, never()).onScanResult(any())

        // 2. Advance time beyond SCAN_RESPONSE_TIMEOUT_MS
        timeProvider.advanceTime(Duration.ofMillis(ScanController.SCAN_RESPONSE_TIMEOUT_MS + 100))

        // 3. Trigger deferred results cleanup/dispatch
        scanController.processDeferredScanResults()

        // 4. Verify original scannable ADV was dispatched
        val captor = argumentCaptor<ScanResult>()
        verify(callback).onScanResult(captor.capture())
        assertThat(captor.firstValue.device.address).isEqualTo(TEST_ADDRESS)
    }

    @Test
    @EnableFlags(Flags.FLAG_SCAN_RESULT_WITHOUT_SCAN_RESPONSE)
    fun onScanResult_scannable_dispatchedWhenResponseReceived() {
        val callback = mock<IScannerCallback>()
        val app =
            addScannerApp(
                callback = callback,
                settings =
                    ScanSettings.Builder().setScanType(ScanSettings.SCAN_TYPE_ACTIVE).build(),
                hasNetworkSettingsPermission = true,
            )
        doReturn(TEST_ADDRESS).whenever(adapterService).getIdentityAddress(any<String>())
        doReturn(setOf(ScanClient(app))).whenever(scanManager).regularScanQueue

        // 1. Receive scannable ADV (0x13: legacy, connectable, scannable)
        scanController.onScanResult(
            0x13,
            0,
            TEST_ADDRESS,
            1,
            0,
            0xFF,
            127,
            -50,
            0,
            ByteArray(0),
            TEST_ADDRESS,
        )
        verify(callback, never()).onScanResult(any())

        // 2. Receive scan response for the same device (0x1B: legacy, connectable, scannable, scan
        // response)
        scanController.onScanResult(
            0x1B,
            0,
            TEST_ADDRESS,
            1,
            0,
            0xFF,
            127,
            -50,
            0,
            byteArrayOf(0x01), // some data
            TEST_ADDRESS,
        )

        // 3. Verify it was dispatched (by onScanResultInternal called for the scan response)
        verify(callback).onScanResult(any())
    }

    private fun createSettings(
        callbackType: Int = ScanSettings.CALLBACK_TYPE_ALL_MATCHES,
        legacy: Boolean = true,
    ) = ScanSettings.Builder().setCallbackType(callbackType).setLegacy(legacy).build()

    private fun addScannerApp(
        source: AttributionSource = this@ScanControllerTest.source,
        callback: IScannerCallback = mock<IScannerCallback>(),
        settings: ScanSettings = createSettings(),
        filters: List<ScanFilter> = listOf(ScanFilter.Builder().build()),
        scannerId: ScannerId = TEST_SCANNER_ID,
        uid: Int = UID,
        pid: Int = PID,
        tag: String = APP_TAG,
        hasLocationPermission: Boolean = false,
        hasNetworkSettingsPermission: Boolean = false,
        hasScanWithoutLocationPermission: Boolean = false,
        hasDisavowedLocation: Boolean = false,
        associatedDevices: List<String> = emptyList(),
    ): ScannerApp.Registered {
        val pending =
            scanController
                .getScannerMap()
                .add(
                    ScannerApp.Type.Callback(source, callback),
                    uid,
                    pid,
                    workSource = null,
                    tag,
                    settings,
                    filters,
                    mock<UserHandle>(),
                    hasLocationPermission = hasLocationPermission,
                    hasNetworkSettingsPermission = hasNetworkSettingsPermission,
                    hasScanWithoutLocationPermission = hasScanWithoutLocationPermission,
                    hasDisavowedLocation = hasDisavowedLocation,
                    associatedDevices = associatedDevices,
                )
        return scanController.getScannerMap().register(pending, scannerId)
    }

    private fun createTrackAdvInfo() =
        AdvtFilterOnFoundOnLostInfo(
            scannerId = TEST_SCANNER_ID.value,
            advPacketLen = 1,
            advPacket = ByteString.copyFrom(byteArrayOf(0x02)),
            scanResponseLen = 3,
            scanResponse = ByteString.copyFrom(byteArrayOf(0x04)),
            filtIndex = 5,
            advState = ScanUtil.ADVT_STATE_ONFOUND,
            advInfoPresent = 7,
            address = TEST_ADDRESS,
            addressType = ADDRESS_TYPE_RANDOM,
            txPower = 9,
            rssiValue = 10,
            timeStamp = 11,
        )

    @Test
    @EnableFlags(Flags.FLAG_SCAN_PI_OPTIMIZATION_ENABLED)
    fun testPendingIntentScanStoppedOnPermissionRevoked() {
        // Register a pending intent scan in the ScannerMap
        doReturn(5).whenever(adapterService).scanQuotaCount
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val pendingApp =
            scanController
                .getScannerMap()
                .add(
                    typePendingIntent = ScannerApp.Type.PendingIntent(intent),
                    uid = source.uid,
                    pid = source.pid,
                    attributionTag = APP_TAG,
                    settings = createSettings(),
                    filters = listOf(ScanFilter.Builder().build()),
                )
        scanController.onScannerRegistered(NO_ERROR, TEST_SCANNER_ID, pendingApp.uuid)
        val app = scanController.getScannerMap().findRegisteredApp(TEST_SCANNER_ID)!!

        // Mock scanManager.regularScanQueue so the scanController finds our pending intent
        val client = ScanClient(app)
        val mockQueue = setOf(client)
        doReturn(mockQueue).whenever(scanManager).regularScanQueue

        // Simulate permission revoked for the uid of our pending intent
        doReturn(PackageManager.PERMISSION_DENIED)
            .whenever(adapterService)
            .checkPermission(android.Manifest.permission.BLUETOOTH_SCAN, -1, source.uid)

        // Trigger the permissions changed listener
        scanController.onPermissionChanged(source.uid)

        // Dispatch messages posted to the handler thread
        testLooper.dispatchAll()

        // Verify that the pending intent scan was stopped due to the revoked permission
        verify(scanManager, org.mockito.Mockito.atLeastOnce()).stopScan(TEST_SCANNER_ID)
    }

    companion object {
        private val INVALID_SCANNER_ID = ScannerId(0)
        private val TEST_SCANNER_ID = ScannerId(1)
        private const val TEST_ADDRESS = "00:11:22:33:FF:EE"
        private const val UID = 12345
        private const val PID = 19435
        private const val APP_TAG = "what-a-tag"
        private const val UID_2 = 98765
        private const val PID_2 = 91675
        private const val APP_TAG_2 = "what-a-tag-2"

        @JvmStatic @Parameters(name = "{0}") fun getParams() = FlagsWrapper.progressionOf()
    }
}
