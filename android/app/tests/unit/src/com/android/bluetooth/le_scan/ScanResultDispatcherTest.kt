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

package com.android.bluetooth.le_scan

import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.location.LocationManager
import android.os.UserHandle
import androidx.test.filters.SmallTest
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mockGetRemoteDevice
import com.android.bluetooth.mockGetSystemService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.ExperimentalTime
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for ScanResultDispatcher. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
@OptIn(ExperimentalTime::class)
class ScanResultDispatcherTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var scannerMap: ScannerMap
    @Mock private lateinit var locationManager: LocationManager

    private lateinit var dispatcher: ScanResultDispatcher
    private lateinit var validator: ScanResultValidator
    private val sendAction = mock<(List<ScanResult>) -> Unit>()

    @Before
    fun setUp() {
        dispatcher = ScanResultDispatcher(adapterService)
        validator = ScanResultValidator()

        adapterService.mockGetSystemService(locationManager)
        doReturn(true).whenever(locationManager).isLocationEnabledForUser(any())
        // Mock a default device to avoid NPE in toScanResult()
        adapterService.mockGetRemoteDevice(getTestDevice(TEST_DEVICE_ADDRESS))
    }

    @Test
    fun testExponentialBackoffPolicy_FirstTriggerImmediate() {
        val client = createMockClient()
        val time = 1.milliseconds
        val rawResult = createRawScanResult(timestampMs = time.inWholeMilliseconds)
        val isNewDiscovery = dispatcher.getIsNewDevice(rawResult)
        dispatcher.recordRawScanResult(rawResult)
        assertThat(isNewDiscovery).isTrue()

        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            time,
            isNewDiscovery,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    @Test
    fun testExponentialBackoffPolicy_SecondTrigger15sDelay() {
        val client = createMockClient()

        // 1st trigger (Immediate)
        val t1 = 1.milliseconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t1.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t1,
            true,
            false,
            false,
            validator,
            sendAction,
        )
        // Clear previous dispatch history so we only verify new intents in the next step
        clearInvocations(sendAction)

        // 2nd trigger at 10s (Blocked by 15s backoff)
        val t2 = t1 + 10.seconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t2.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t2,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction, never()).invoke(any())

        // Verify delivery occurs at 15s boundary
        val t3 = t1 + ScanResultDispatcher.TRIGGER_BACKOFF_2ND
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t3,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    @Test
    fun testExponentialBackoffPolicy_ThirdTrigger30sDelay() {
        val client = createMockClient()

        // 1st trigger
        val t1 = 1.milliseconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t1.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t1,
            true,
            false,
            false,
            validator,
            sendAction,
        )

        // 2nd trigger at 15s
        val t2 = t1 + ScanResultDispatcher.TRIGGER_BACKOFF_2ND
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t2.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t2,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        // Clear previous dispatch history so we only verify new intents in the next step
        clearInvocations(sendAction)

        // 3rd trigger at 40s (Blocked: needs 30s delay from last dispatch at 15s)
        val t3 = t2 + 25.seconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t3.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t3,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction, never()).invoke(any())

        // Verify delivery occurs at 45s boundary
        val t4 = t2 + ScanResultDispatcher.TRIGGER_BACKOFF_3RD
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t4,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    @Test
    fun testExponentialBackoffPolicy_SubsequentTriggers1MinDelay() {
        val client = createMockClient()

        // Establish the first three triggers (0s, 15s, 45s)
        val t1 = 1.milliseconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t1.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t1,
            true,
            false,
            false,
            validator,
            sendAction,
        )

        val t2 = t1 + ScanResultDispatcher.TRIGGER_BACKOFF_2ND
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t2.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t2,
            false,
            false,
            false,
            validator,
            sendAction,
        )

        val t3 = t2 + ScanResultDispatcher.TRIGGER_BACKOFF_3RD
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t3.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t3,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        // Clear previous dispatch history so we only verify new intents in the next step
        clearInvocations(sendAction)

        // 4th trigger at 55s (Blocked: should align forward to 60s)
        val t4 = t1 + 55.seconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t4.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t4,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction, never()).invoke(any())

        // Verify delivery at 60s boundary
        val t5 = t1 + 60.seconds
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t5,
            false,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    @Test
    fun testBypassingBackoff_NewDevice() {
        val client = createMockClient()
        val addressA = TEST_DEVICE_ADDRESS
        val addressB = TEST_DEVICE_ADDRESS_B
        adapterService.mockGetRemoteDevice(getTestDevice(addressA), getTestDevice(addressB))

        // Device A sighting puts client into backoff
        val t1 = 1.milliseconds
        dispatcher.recordRawScanResult(
            createRawScanResult(address = addressA, timestampMs = t1.inWholeMilliseconds)
        )
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t1,
            true,
            false,
            false,
            validator,
            sendAction,
        )
        // Clear previous dispatch history so we only verify new intents in the next step
        clearInvocations(sendAction)

        // sighting new Device B at 5s should bypass backoff
        val t2 = t1 + 5.seconds
        val rawResultB =
            createRawScanResult(address = addressB, timestampMs = t2.inWholeMilliseconds)
        val isNewDiscovery = dispatcher.getIsNewDevice(rawResultB)
        dispatcher.recordRawScanResult(rawResultB)
        assertThat(isNewDiscovery).isTrue()

        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t2,
            isNewDiscovery,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    @Test
    fun testBypassingBackoff_NewScan() {
        val clientA = createMockClient(scannerId = 1)
        val clientB = createMockClient(scannerId = 2)

        // establish backoff for client A
        val t1 = 1.milliseconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t1.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            clientA,
            t1,
            true,
            false,
            false,
            validator,
            sendAction,
        )
        // Clear previous dispatch history so we only verify new intents in the next step
        clearInvocations(sendAction)

        // new sighting at 10s should trigger Scan B immediately but keep Scan A throttled
        val t2 = t1 + 10.seconds
        val rawResult_t2 = createRawScanResult(timestampMs = t2.inWholeMilliseconds)
        val isNew = dispatcher.getIsNewDevice(rawResult_t2)
        dispatcher.recordRawScanResult(rawResult_t2)

        dispatcher.dispatchPendingIntentsWithBackOff(
            clientB,
            t2,
            isNew,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())

        clearInvocations(sendAction)
        dispatcher.dispatchPendingIntentsWithBackOff(
            clientA,
            t2,
            isNew,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction, never()).invoke(any())
    }

    @Test
    fun testDeduplication() {
        val client = createMockClient()
        val data = ByteArray(62) { 1 }

        // sighting 2 identical packets rapidly
        dispatcher.recordRawScanResult(createRawScanResult(advData = data, timestampMs = 1))
        dispatcher.recordRawScanResult(createRawScanResult(advData = data, timestampMs = 100))

        // verify only one result is dispatched
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            101.milliseconds,
            false,
            false,
            false,
            validator,
            sendAction,
        )

        val captor = argumentCaptor<List<ScanResult>>()
        verify(sendAction).invoke(captor.capture())
        assertThat(captor.firstValue).hasSize(1)
    }

    @Test
    fun testFreshness() {
        val client = createMockClient()
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = 1))
        // Advance past freshness threshold
        val time = 1.milliseconds + ScanResultDispatcher.SCAN_RESULT_FRESHNESS + 1.milliseconds
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            time,
            false,
            false,
            false,
            validator,
            sendAction,
        )

        verify(sendAction, never()).invoke(any())
    }

    @Test
    fun testBypassingBackoff_ScreenOn() {
        val client = createMockClient()
        // 1st trigger puts client into backoff
        val t1 = 1.milliseconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t1.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t1,
            true,
            false,
            false,
            validator,
            sendAction,
        )
        clearInvocations(sendAction)
        // 2nd trigger during backoff, but screen is on
        val t2 = t1 + 5.seconds
        dispatcher.recordRawScanResult(createRawScanResult(timestampMs = t2.inWholeMilliseconds))
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            t2,
            false, // isNewDiscovery
            false, // isMsftAdvMonitorEnabled
            true, // isScreenOn -> SHOULD BYPASS BACKOFF
            validator,
            sendAction,
        )

        // verify dispatched because screen is on
        verify(sendAction).invoke(any())
    }

    @Test
    fun testToScanResult_withValidData_returnsScanResult() {
        val client = createMockClient(legacy = true, scanType = ScanSettings.SCAN_TYPE_ACTIVE)

        val rawScanResult =
            createRawScanResult(
                eventType = 0x1A, // Scannable, Legacy
                isDeferred = false,
            )

        val scanResult =
            rawScanResult.toScanResult(
                adapterService,
                client,
                isMsftAdvMonitorEnabled = false,
                validator,
            )

        assertThat(scanResult).isNotNull()
        val result = scanResult!!
        assertThat(result.device).isEqualTo(adapterService.getRemoteDevice(TEST_DEVICE_ADDRESS))
        assertThat(result.isLegacy).isTrue()
        assertThat(result.txPower).isEqualTo(0)
        assertThat(result.rssi).isEqualTo(TEST_RSSI)
        assertThat(result.periodicAdvertisingInterval).isEqualTo(0)
    }

    @Test
    fun testToScanResult_withTypeMismatch_returnsNull() {
        val client = createMockClient(legacy = true, scanType = ScanSettings.SCAN_TYPE_PASSIVE)

        // Passive scan drops overheard scan responses
        val internalScanResponse =
            createRawScanResult(
                eventType = 0x1B, // Legacy, Scan Response
                isDeferred = false,
            )

        val scanResult =
            internalScanResponse.toScanResult(
                adapterService,
                client,
                isMsftAdvMonitorEnabled = false,
                validator,
            )

        assertThat(scanResult).isNull()
        assertThat(validator.scanTypeMismatch).contains(client)
    }

    @Test
    fun testToScanResult_withLegacyMismatch_returnsNull() {
        val client = createMockClient(legacy = true, scanType = ScanSettings.SCAN_TYPE_ACTIVE)

        val rawScanResult =
            createRawScanResult(
                eventType = 0x01, // Non-legacy
                isDeferred = false,
            )

        val scanResult =
            rawScanResult.toScanResult(
                adapterService,
                client,
                isMsftAdvMonitorEnabled = false,
                validator,
            )

        assertThat(scanResult).isNull()
        assertThat(validator.legacyScanNonLegacyResult).contains(client)
    }

    @Test
    fun testRawScanResultKey_equalsAndHashCode() {
        val advData1 = byteArrayOf(1, 2, 3)
        val advData2 = byteArrayOf(1, 2, 3)
        val advData3 = byteArrayOf(4, 5, 6)

        val result1 = createRawScanResult(advData = advData1, eventType = 19)
        val result2 = createRawScanResult(advData = advData2, eventType = 19)
        val result3 = createRawScanResult(advData = advData3, eventType = 19)
        val result4 = createRawScanResult(advData = advData1, eventType = 27)

        assertThat(result1.key).isEqualTo(result2.key)
        assertThat(result1.key.hashCode()).isEqualTo(result2.key.hashCode())
        assertThat(result1.key).isNotEqualTo(result3.key)
        assertThat(result1.key).isNotEqualTo(result4.key)
    }

    @Test
    fun testDispatch_matchedResultsAreChronologicallyOrdered() {
        val client = createMockClient()
        val app = client.app

        val t1 = 100L
        val t2 = 200L
        val t3 = 300L

        dispatcher.recordRawScanResult(
            createRawScanResult(timestampMs = t1, advData = byteArrayOf(1))
        )
        dispatcher.recordRawScanResult(
            createRawScanResult(timestampMs = t2, advData = byteArrayOf(2))
        )
        dispatcher.recordRawScanResult(
            createRawScanResult(timestampMs = t3, advData = byteArrayOf(3))
        )

        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            400.milliseconds,
            true,
            // isNewDiscovery
            false,
            false,
            // isScreenOn
            validator,
            sendAction,
        )

        val captor = argumentCaptor<List<ScanResult>>()
        verify(sendAction).invoke(captor.capture())

        val results = captor.firstValue
        assertThat(results).hasSize(3)
        // Verify chronological ordering
        assertThat(results[0].timestampNanos).isEqualTo(t1.milliseconds.inWholeNanoseconds)
        assertThat(results[1].timestampNanos).isEqualTo(t2.milliseconds.inWholeNanoseconds)
        assertThat(results[2].timestampNanos).isEqualTo(t3.milliseconds.inWholeNanoseconds)
    }

    @Test
    fun testDispatchWithNewDevice_passiveScan_dispatchesAdvInd() {
        // Given existing results in device buffer
        val client = createMockClient(scanType = ScanSettings.SCAN_TYPE_PASSIVE)
        var time = 1.seconds
        val existingScanResult =
            createRawScanResult(
                timestampMs = time.inWholeMilliseconds,
                eventType = 0x13, // Legacy, Connectable and Scannable
            )
        dispatcher.recordRawScanResult(existingScanResult)
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            time,
            true,
            false,
            false,
            validator,
            sendAction,
        )
        clearInvocations(sendAction)

        // AdvInd dispatches as known device with backoff
        time = 5.seconds
        val rawScanResult =
            createRawScanResult(
                timestampMs = time.inWholeMilliseconds,
                eventType = 0x13, // Legacy, Connectable and Scannable
            )
        val isNewDiscovery = dispatcher.getIsNewDevice(rawScanResult)
        dispatcher.recordRawScanResult(rawScanResult)
        assertThat(isNewDiscovery).isFalse()
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            time,
            isNewDiscovery,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction, never()).invoke(any())

        // AdvInd beyond KNOWN_DEVICE_THRESHOLD=30s dispatches as new device
        time = 40.seconds
        val rawScanResult2 =
            createRawScanResult(
                timestampMs = time.inWholeMilliseconds,
                eventType = 0x13, // Legacy, Connectable and Scannable
            )
        val isNewDiscovery2 = dispatcher.getIsNewDevice(rawScanResult2)
        dispatcher.recordRawScanResult(rawScanResult2)
        assertThat(isNewDiscovery2).isTrue()
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            time,
            isNewDiscovery2,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    @Test
    fun testDispatchWithNewDevice_activeScan_dispatchesScanResponse() {
        // Given existing results in device buffer
        val client = createMockClient(scanType = ScanSettings.SCAN_TYPE_ACTIVE)
        var time = 0.seconds
        var rawScanResult =
            createRawScanResult(
                timestampMs = time.inWholeMilliseconds,
                eventType = 0x1B, // Legacy, Scan Response
            )
        dispatcher.recordRawScanResult(rawScanResult)
        time = 35.seconds
        rawScanResult =
            createRawScanResult(
                timestampMs = time.inWholeMilliseconds,
                eventType = 0x13, // Legacy, Connectable and Scannable
            )
        dispatcher.recordRawScanResult(rawScanResult)

        // The Scan Response at 35.5s belongs to the same discovery event as the ADV_IND at 35s.
        // Therefore, we skip the 35s result to evaluate the true historical record at 0s.
        // Since 0s is beyond the 30s KNOWN_DEVICE_THRESHOLD, it is a new device.
        time = 35.5.seconds
        rawScanResult =
            createRawScanResult(
                timestampMs = time.inWholeMilliseconds,
                eventType = 0x1B, // Legacy, Scan Response
            )
        val isNewDiscovery = dispatcher.getIsNewDevice(rawScanResult)
        assertThat(isNewDiscovery).isTrue()
        dispatcher.recordRawScanResult(rawScanResult)
        dispatcher.dispatchPendingIntentsWithBackOff(
            client,
            time,
            isNewDiscovery,
            false,
            false,
            validator,
            sendAction,
        )
        verify(sendAction).invoke(any())
    }

    private fun createRawScanResult(
        address: String = TEST_DEVICE_ADDRESS,
        advData: ByteArray = ByteArray(62),
        timestampMs: Long = 1L,
        eventType: Int = TEST_EVENT_TYPE,
        isDeferred: Boolean = false,
    ) =
        RawScanResult(
            eventType = eventType,
            addressType = 0,
            address = address,
            primaryPhy = TEST_PRIMARY_PHY,
            secondaryPhy = 0,
            advertisingSid = 0,
            txPower = 0,
            rssi = TEST_RSSI,
            periodicAdvInt = 0,
            advData = advData,
            originalAddress = address,
            timestampMs = timestampMs,
            isDeferred = isDeferred,
        )

    private fun createMockClient(
        appUid: Int = TEST_APP_UID,
        scannerId: Int = TEST_SCANNER_ID,
        callbackType: Int = ScanSettings.CALLBACK_TYPE_ALL_MATCHES,
        scanMode: Int = ScanSettings.SCAN_MODE_LOW_POWER,
        legacy: Boolean = true,
        scanType: Int = ScanSettings.SCAN_TYPE_ACTIVE,
        filters: List<ScanFilter> = emptyList(),
    ): ScanClient {
        val appScanStats = mock<AppScanStats>()
        doReturn(TEST_APP_NAME).whenever(appScanStats).name
        doReturn(appUid).whenever(appScanStats).uid

        val settings =
            ScanSettings.Builder()
                .setScanMode(scanMode)
                .setCallbackType(callbackType)
                .setLegacy(legacy)
                .setScanType(scanType)
                .build()

        return ScanClient(
            mock<ScannerApp.Registered> {
                doReturn(scannerId).whenever(it).scannerId
                doReturn(appUid).whenever(it).uid
                doReturn(settings).whenever(it).settings
                doReturn(mock<UserHandle>()).whenever(it).userHandle
                doReturn(appScanStats).whenever(it).appScanStats
                doReturn(emptyList<String>()).whenever(it).associatedDevices
                doReturn(filters).whenever(it).filters
                doReturn(true).whenever(it).hasLocationPermission
            }
        )
    }

    companion object {
        private const val TEST_DEVICE_ADDRESS = "00:11:22:33:44:55"
        private const val TEST_DEVICE_ADDRESS_B = "AA:BB:CC:DD:EE:FF"
        private const val TEST_APP_UID = 10341
        private const val TEST_SCANNER_ID = 1
        private const val TEST_APP_NAME = "test-app"
        private const val TEST_RSSI = -50
        private const val TEST_EVENT_TYPE = 0x1B
        private const val TEST_PRIMARY_PHY = 1
    }
}
