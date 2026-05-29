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
import android.content.AttributionSource
import android.content.Intent
import android.content.pm.PackageManager
import android.os.BatteryStatsManager
import android.os.UserHandle
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.mockPackageManager
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.UUID
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

/** Test cases for [ScannerMap]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class ScannerMapTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var batteryStatsManager: BatteryStatsManager
    @Mock private lateinit var packageManager: PackageManager
    @Mock private lateinit var callback: IScannerCallback
    @Mock private lateinit var userHandle: UserHandle

    private val emptyFilters = emptyList<ScanFilter>()
    private val defaultSettings = ScanSettings.Builder().build()

    private lateinit var scannerMap: ScannerMap

    @Before
    fun setUp() {
        adapterService.mockPackageManager(packageManager)
        doReturn(APP_NAME).whenever(packageManager).getNameForUid(UID)
        scannerMap = ScannerMap(adapterService, batteryStatsManager)
    }

    @Test
    fun findPendingApp() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        val app =
            scannerMap.add(
                typeCallback,
                UID,
                PID,
                workSource = null,
                APP_TAG,
                defaultSettings,
                emptyFilters,
                userHandle,
            )

        assertThat(scannerMap.findPendingApp(app.uuid)).isEqualTo(app)

        // Verify a non-existent UUID returns null
        assertThat(scannerMap.findPendingApp(UUID.randomUUID())).isNull()
    }

    @Test
    fun removePendingApp() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        val app =
            scannerMap.add(
                typeCallback,
                UID,
                PID,
                workSource = null,
                APP_TAG,
                defaultSettings,
                emptyFilters,
                userHandle,
            )

        scannerMap.removePendingApp(app.uuid)
        assertThat(scannerMap.findPendingApp(app.uuid)).isNull()

        // Verify removing a non-existent UUID doesn't throw an exception
        scannerMap.removePendingApp(UUID.randomUUID())
    }

    @Test
    fun findRegisteredApp_withCallback() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        val pendingApp =
            scannerMap.add(
                typeCallback,
                UID,
                PID,
                workSource = null,
                APP_TAG,
                defaultSettings,
                emptyFilters,
                userHandle,
            )
        val app = scannerMap.register(pendingApp, SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)?.name).isEqualTo(APP_NAME)
        assertThat(
                (scannerMap.findRegisteredApp(SCANNER_ID_1)?.type as ScannerApp.Type.Callback)
                    .callback
            )
            .isEqualTo(callback)
        assertThat(scannerMap.findAppScanStats(UID)).isEqualTo(app.appScanStats)
    }

    @Test
    fun findRegisteredApp_withPendingIntent() {
        val context = InstrumentationRegistry.getInstrumentation().context
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val typePendingIntent = ScannerApp.Type.PendingIntent(intent)
        val pendingApp =
            scannerMap.add(typePendingIntent, UID, PID, APP_TAG, defaultSettings, emptyFilters)
        val app = scannerMap.register(pendingApp, SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)?.name).isEqualTo(APP_NAME)
        assertThat(scannerMap.findRegisteredApp(intent)?.name).isEqualTo(APP_NAME)
        assertThat(scannerMap.findAppScanStats(UID)).isEqualTo(app.appScanStats)
    }

    @Test
    fun removeRegisteredApp_withCallback_verifyCleanup() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        val pendingApp1 =
            scannerMap.add(
                typeCallback,
                UID,
                PID,
                workSource = null,
                APP_TAG,
                defaultSettings,
                emptyFilters,
                userHandle,
            )
        val app1 = scannerMap.register(pendingApp1, SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)?.name).isEqualTo(APP_NAME)

        val typeCallbackForApp2 = ScannerApp.Type.Callback(source, mock<IScannerCallback>())
        val pendingApp2 =
            scannerMap.add(
                typeCallbackForApp2,
                UID,
                PID,
                workSource = null,
                APP_TAG,
                defaultSettings,
                emptyFilters,
                userHandle,
            )
        scannerMap.register(pendingApp2, SCANNER_ID_2)

        scannerMap.removeRegisteredApp(SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)).isNull()
        // This ensures ScannerApp#cleanup was called
        assertThat(app1.appScanStats.isRegistered).isFalse()

        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_2)).isNotNull()
    }

    @Test
    fun dump_doesNotCrash() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        val sb = StringBuilder()
        scannerMap.add(
            typeCallback,
            UID,
            PID,
            workSource = null,
            APP_TAG,
            defaultSettings,
            emptyFilters,
            userHandle,
        )
        scannerMap.dump(sb)
    }

    companion object {
        private const val APP_NAME = "com.android.what.a.name"
        private const val UID = 12345
        private const val PID = 19435
        private const val APP_TAG = "what-a-tag"
        private val SCANNER_ID_1 = ScannerId(1)
        private val SCANNER_ID_2 = ScannerId(2)
    }
}
