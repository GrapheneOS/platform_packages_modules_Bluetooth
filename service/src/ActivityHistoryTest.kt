/*
 * Copyright (C) 2024 The Android Open Source Project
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

package com.android.server.bluetooth.test

import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_AIRPLANE_MODE
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_APPLICATION_DIED
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_APPLICATION_REQUEST
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_AUTO_ON
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_CRASH
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_DISALLOWED
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_FACTORY_RESET
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_RESTARTED
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_RESTORE_USER_SETTING
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_SATELLITE_MODE
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_START_ERROR
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_SYSTEM_BOOT
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_USER_SWITCH
import android.bluetooth.State
import com.android.server.bluetooth.ActivityHistory
import com.android.server.bluetooth.Log
import com.google.common.truth.Truth.assertThat
import java.io.PrintWriter
import java.io.StringWriter
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
@kotlinx.coroutines.ExperimentalCoroutinesApi
class ActivityHistoryTest {
    @get:Rule val testName = TestName()

    private lateinit var activeLogs: ActivityHistory

    @Before
    fun setUp() {
        Log.i("ActivityHistoryTest", "\t--> setup of ${testName.methodName}")
        activeLogs = ActivityHistory()
    }

    @Test
    fun dump_whenNoActiveLog_indicateNeverEnabled() {
        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        assertThat(stringWriter.toString()).isEqualTo("Bluetooth never enabled!\n")
    }

    @Test
    fun dump_whenActiveLog_indicateAll() {
        val numberOfLogEntry = 3
        for (i in 1..numberOfLogEntry) {
            activeLogs.add(ENABLE_DISABLE_REASON_START_ERROR, false)
        }
        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        assertThat(stringWriter.toString())
            .matches(
                "Bluetooth Activity History:\n" +
                    ".*\n" + // Header
                    ".*\n" + // Separator
                    "(.*\n){$numberOfLogEntry}"
            )
    }

    @Test
    fun dump_overflowQueue_indicateFirstEntries() {
        for (i in 1..ActivityHistory.MAX_TOGGLES_STORED * 2) {
            activeLogs.add(ENABLE_DISABLE_REASON_START_ERROR, false)
        }
        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        assertThat(stringWriter.toString())
            .matches(
                "Bluetooth Activity History:\n" +
                    ".*\n" + // Header
                    ".*\n" + // Separator
                    "(.*\n){${ActivityHistory.MAX_TOGGLES_STORED}}"
            )
    }

    @Test
    fun dump_differentState_logsVariation() {
        activeLogs.add(ENABLE_DISABLE_REASON_START_ERROR, false)
        activeLogs.add(ENABLE_DISABLE_REASON_START_ERROR, true, "Foo", true)
        activeLogs.add(ENABLE_DISABLE_REASON_START_ERROR, true)
        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        assertThat(stringWriter.toString())
            .matches(
                "Bluetooth Activity History:\n" +
                    ".*\n" + // Header
                    ".*\n" + // Separator
                    ".*Disable.*\n" +
                    ".*EnableBle.*\n" +
                    ".*Enable.*\n"
            )
    }

    // Split into two batches because the history limit (MAX_TOGGLES_STORED) is 10,
    // and we want to verify all 14 reason codes without discarding the oldest ones.
    @Test
    fun dump_reasonsBatch1_stringIsKnown() {
        activeLogs.add(ENABLE_DISABLE_REASON_AIRPLANE_MODE, false)
        activeLogs.add(ENABLE_DISABLE_REASON_APPLICATION_DIED, false)
        activeLogs.add(ENABLE_DISABLE_REASON_APPLICATION_REQUEST, false)
        activeLogs.add(ENABLE_DISABLE_REASON_AUTO_ON, false)
        activeLogs.add(ENABLE_DISABLE_REASON_CRASH, false)
        activeLogs.add(ENABLE_DISABLE_REASON_DISALLOWED, false)
        activeLogs.add(ENABLE_DISABLE_REASON_FACTORY_RESET, false)
        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        assertThat(stringWriter.toString())
            .matches(
                "Bluetooth Activity History:\n" +
                    ".*\n" + // Header
                    ".*\n" + // Separator
                    ".*AIRPLANE_MODE.*\n" +
                    ".*APPLICATION_DIED.*\n" +
                    ".*APPLICATION_REQUEST.*\n" +
                    ".*AUTO_ON.*\n" +
                    ".*CRASH.*\n" +
                    ".*DISALLOWED.*\n" +
                    ".*FACTORY_RESET.*\n"
            )
    }

    @Test
    fun dump_reasonsBatch2_stringIsKnown() {
        activeLogs.add(ENABLE_DISABLE_REASON_RESTARTED, false)
        activeLogs.add(ENABLE_DISABLE_REASON_RESTORE_USER_SETTING, false)
        activeLogs.add(ENABLE_DISABLE_REASON_SATELLITE_MODE, false)
        activeLogs.add(ENABLE_DISABLE_REASON_START_ERROR, false)
        activeLogs.add(ENABLE_DISABLE_REASON_SYSTEM_BOOT, false)
        activeLogs.add(ENABLE_DISABLE_REASON_USER_SWITCH, false)
        activeLogs.add(42, false)
        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        assertThat(stringWriter.toString())
            .matches(
                "Bluetooth Activity History:\n" +
                    ".*\n" + // Header
                    ".*\n" + // Separator
                    ".*RESTARTED.*\n" +
                    ".*RESTORE_USER_SETTING.*\n" +
                    ".*SATELLITE MODE.*\n" +
                    ".*START_ERROR.*\n" +
                    ".*SYSTEM_BOOT.*\n" +
                    ".*USER_SWITCH.*\n" +
                    ".*UNKNOWN\\[\\d+\\].*\n"
            )
    }

    @Test
    fun dump_withStateTransitions_showsRelativeTimestamps() {
        activeLogs.add(ENABLE_DISABLE_REASON_SYSTEM_BOOT, true)
        activeLogs.logStateChange(State.BLE_TURNING_ON)
        activeLogs.logStateChange(State.BLE_ON)

        val stringWriter = StringWriter()
        val writer = PrintWriter(stringWriter)

        activeLogs.dump(writer)
        val output = stringWriter.toString()
        assertThat(output).contains("Enable")
        assertThat(output).contains("BLE_TURNING_ON")
        assertThat(output).contains("BLE_ON")
        assertThat(output)
            .matches(
                "(?s).*Enable.*SYSTEM_BOOT \\(BluetoothSystemServer\\)\n" +
                    "\\s+\\+\\s*\\d+ms\\s+BLE_TURNING_ON\\s*\n" +
                    "\\s+\\+\\s*\\d+ms\\s+BLE_ON\\s*\n.*"
            )
    }

    @Test
    fun historyLimit_onlyCountsToggleLogs() {
        for (i in 1..ActivityHistory.MAX_TOGGLES_STORED) {
            activeLogs.add(ENABLE_DISABLE_REASON_SYSTEM_BOOT, true)
        }
        activeLogs.logStateChange(State.BLE_TURNING_ON)
        activeLogs.logStateChange(State.BLE_ON)

        var stringWriter = StringWriter()
        var writer = PrintWriter(stringWriter)
        activeLogs.dump(writer)
        var output = stringWriter.toString()
        // Header (1) + Separator (1) + 10 toggles + 2 states = 14 rows/lines of table.
        // Plus "Bluetooth Activity History:\n" (1 line) -> 15 lines.
        assertThat(output.lines().filter { it.isNotBlank() }.size).isEqualTo(15)

        // Add 11th toggle, should remove 1st toggle.
        activeLogs.add(ENABLE_DISABLE_REASON_SYSTEM_BOOT, false)

        stringWriter = StringWriter()
        writer = PrintWriter(stringWriter)
        activeLogs.dump(writer)
        output = stringWriter.toString()
        assertThat(output.lines().filter { it.isNotBlank() }.size).isEqualTo(15)

        // Add more toggles to push out the states
        for (i in 1..10) {
            activeLogs.add(ENABLE_DISABLE_REASON_SYSTEM_BOOT, true)
        }
        // States should be gone now because the toggles they were associated with (T2-T10) are
        // gone, and T11 is also gone.
        stringWriter = StringWriter()
        writer = PrintWriter(stringWriter)
        activeLogs.dump(writer)
        output = stringWriter.toString()
        // 10 toggles only now.
        // Header (1) + Separator (1) + 10 toggles = 12 rows + 1 header line = 13 lines.
        assertThat(output.lines().filter { it.isNotBlank() }.size).isEqualTo(13)
    }
}
