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
import android.os.IBinder
import android.os.UserHandle
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.btservice.AdapterService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

/** Test cases for [ScannerMap]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class ScannerMapTest {

    private val packageManager =
        mock<PackageManager> { on { getNameForUid(UID) } doReturn APP_NAME }
    private val adapterService =
        mock<AdapterService> { on { packageManager } doReturn packageManager }
    private val batteryStatsManager = mock<BatteryStatsManager>()
    private val callback = mockCallback()
    private val source = mock<AttributionSource>()
    private val userHandle = mock<UserHandle>()

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val emptyFilters = emptyList<ScanFilter>()
    private val defaultSettings = ScanSettings.Builder().build()

    private val scannerMap = ScannerMap(adapterService, batteryStatsManager)

    @Test
    fun addPendingApp_withCallback_addsToPendingAndCreatesStats() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        val app = addApp(typeCallback)

        assertThat(app.type).isEqualTo(typeCallback)
        assertThat(scannerMap.findPendingApp(app.uuid)).isEqualTo(app)

        val stats = scannerMap.findAppScanStats(UID)
        assertThat(stats).isNotNull()
        assertThat(stats?.isRegistered).isTrue()
    }

    @Test
    fun addPendingApp_withPendingIntent_addsToPendingAndCreatesStats() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val typePendingIntent = ScannerApp.Type.PendingIntent(intent)
        val app = addApp(typePendingIntent)

        assertThat(app.type).isEqualTo(typePendingIntent)
        assertThat(scannerMap.findPendingApp(app.uuid)).isEqualTo(app)

        val stats = scannerMap.findAppScanStats(UID)
        assertThat(stats).isNotNull()
        assertThat(stats?.isRegistered).isTrue()
    }

    @Test
    fun addPendingApp_sameUid_reusesStats() {
        val app1 = addApp(ScannerApp.Type.Callback(source, callback))
        val app2 = addApp(ScannerApp.Type.Callback(source, mockCallback()))

        assertThat(app1.appScanStats).isEqualTo(app2.appScanStats)
    }

    @Test
    fun addPendingApp_differentUids_createsSeparateStats() {
        val app1 = addApp(ScannerApp.Type.Callback(source, callback))
        val anotherUid = UID + 1
        doReturn("com.android.another.app").whenever(packageManager).getNameForUid(anotherUid)
        val app2 = addApp(ScannerApp.Type.Callback(source, mockCallback()), uid = anotherUid)

        assertThat(app1.appScanStats).isNotEqualTo(app2.appScanStats)
    }

    @Test
    fun findPendingApp_byCallbackBinder() {
        val app = addApp(ScannerApp.Type.Callback(source, callback))

        assertThat(scannerMap.findPendingApp(callback)).isEqualTo(app)
    }

    @Test
    fun findPendingApp_byPendingIntent() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val app = addApp(ScannerApp.Type.PendingIntent(intent))

        assertThat(scannerMap.findPendingApp(intent)).isEqualTo(app)
    }

    @Test
    fun removePendingApp_cleansUpAndRemoves() {
        val app = addApp(ScannerApp.Type.Callback(source, callback))

        assertThat(app.appScanStats.isRegistered).isTrue()

        scannerMap.removePendingApp(app.uuid)

        assertThat(scannerMap.findPendingApp(app.uuid)).isNull()
        assertThat(app.appScanStats.isRegistered).isFalse()
    }

    @Test
    fun register_transitionsAppToRegisteredState() {
        val pendingApp = addApp(ScannerApp.Type.Callback(source, callback))
        val registeredApp = scannerMap.register(pendingApp, SCANNER_ID_1)

        assertThat(registeredApp.scannerId).isEqualTo(SCANNER_ID_1)
        assertThat(scannerMap.findPendingApp(pendingApp.uuid)).isNull()
        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)).isEqualTo(registeredApp)
    }

    @Test
    fun findRegisteredApp_byCallbackBinder() {
        val pending = addApp(ScannerApp.Type.Callback(source, callback))
        val registered = scannerMap.register(pending, SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(callback)).isEqualTo(registered)
    }

    @Test
    fun findRegisteredApp_byPendingIntent() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val pending = addApp(ScannerApp.Type.PendingIntent(intent))
        val registered = scannerMap.register(pending, SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(intent)).isEqualTo(registered)
    }

    @Test
    fun removeRegisteredApp_cleansUpAndRemoves() {
        val pending = addApp(ScannerApp.Type.Callback(source, callback))
        val registered = scannerMap.register(pending, SCANNER_ID_1)

        assertThat(registered.appScanStats.isRegistered).isTrue()

        scannerMap.removeRegisteredApp(SCANNER_ID_1)

        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)).isNull()
        assertThat(registered.appScanStats.isRegistered).isFalse()
    }

    @Test
    fun clear_cleansUpAndRemovesAllApps() {
        val pending = addApp(ScannerApp.Type.Callback(source, callback))

        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val pending2 = addApp(ScannerApp.Type.PendingIntent(intent))
        val registered = scannerMap.register(pending2, SCANNER_ID_1)

        scannerMap.clear()

        assertThat(scannerMap.findPendingApp(pending.uuid)).isNull()
        assertThat(scannerMap.findRegisteredApp(SCANNER_ID_1)).isNull()
        assertThat(pending.appScanStats.isRegistered).isFalse()
        assertThat(registered.appScanStats.isRegistered).isFalse()
    }

    @Test
    fun dump_formatsScannerAndStatsInformation() {
        val sb = StringBuilder()
        addApp(ScannerApp.Type.Callback(source, callback))

        scannerMap.dump(sb)
        val dumpOutput = sb.toString()

        assertThat(dumpOutput).contains("LE Scanner:")
        assertThat(dumpOutput).contains(UID.toString())
        assertThat(dumpOutput).contains(PID.toString())
        assertThat(dumpOutput).contains(APP_NAME)
        assertThat(dumpOutput).contains(APP_TAG)
        assertThat(dumpOutput).contains("LE Scanner Map:")
    }

    private fun mockCallback(): IScannerCallback {
        val binder = mock<IBinder>()
        return mock<IScannerCallback> { on { asBinder() } doReturn binder }
    }

    private fun addApp(
        type: ScannerApp.Type,
        uid: Int = UID,
        pid: Int = PID,
        attributionTag: String? = APP_TAG,
        settings: ScanSettings = defaultSettings,
        filters: List<ScanFilter> = emptyFilters,
        userHandle: UserHandle = this.userHandle,
    ) =
        when (type) {
            is ScannerApp.Type.Callback ->
                scannerMap.add(
                    type,
                    uid,
                    pid,
                    workSource = null,
                    attributionTag,
                    settings,
                    filters,
                    userHandle,
                )
            is ScannerApp.Type.PendingIntent ->
                scannerMap.add(type, uid, pid, attributionTag, settings, filters)
        }

    companion object {
        private const val APP_NAME = "com.android.what.a.name"
        private const val UID = 12345
        private const val PID = 19435
        private const val APP_TAG = "what-a-tag"
        private val SCANNER_ID_1 = ScannerId(1)
    }
}
