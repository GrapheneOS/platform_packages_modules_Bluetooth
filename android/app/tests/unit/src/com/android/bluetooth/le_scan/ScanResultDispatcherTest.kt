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

import android.bluetooth.le.ScanSettings
import android.os.UserHandle
import androidx.test.filters.SmallTest
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mockGetRemoteDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import kotlin.time.ExperimentalTime
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

/** Test cases for ScanResultDispatcher. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
@OptIn(ExperimentalTime::class)
class ScanResultDispatcherTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var scannerMap: ScannerMap

    private lateinit var validator: ScanResultValidator

    @Before
    fun setUp() {
        validator = ScanResultValidator()
        adapterService.mockGetRemoteDevice(getTestDevice(TEST_DEVICE_ADDRESS))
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

        val result1 = createRawScanResult(advData = advData1)
        val result2 = createRawScanResult(advData = advData2)
        val result3 = createRawScanResult(advData = advData3)

        assertThat(result1.key).isEqualTo(result2.key)
        assertThat(result1.key.hashCode()).isEqualTo(result2.key.hashCode())
        assertThat(result1.key).isNotEqualTo(result3.key)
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
