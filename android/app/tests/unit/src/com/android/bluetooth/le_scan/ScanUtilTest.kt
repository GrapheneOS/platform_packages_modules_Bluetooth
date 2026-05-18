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

import android.bluetooth.BluetoothDevice
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanSettings
import androidx.test.filters.SmallTest
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith

/** Test cases for [ScanUtil]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class ScanUtilTest {

    @Test
    fun advStateToString() =
        assertMappings(
            ScanUtil.ADVT_STATE_ONFOUND to "ON_FOUND",
            ScanUtil.ADVT_STATE_ONLOST to "ON_LOST",
            3 to "UNKNOWN(3)",
        ) {
            AdvState(it)
        }

    @Test
    fun callbackTypeToString() =
        assertMappings(
            ScanSettings.CALLBACK_TYPE_ALL_MATCHES to "ALL_MATCHES",
            ScanSettings.CALLBACK_TYPE_FIRST_MATCH to "FIRST_MATCH",
            ScanSettings.CALLBACK_TYPE_MATCH_LOST to "LOST",
            ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH to "ALL_MATCHES_AUTO_BATCH",
            (ScanSettings.CALLBACK_TYPE_FIRST_MATCH or ScanSettings.CALLBACK_TYPE_MATCH_LOST) to
                "[FIRST_MATCH | LOST]",
            99 to "UNKNOWN(99)",
        ) {
            CallbackType(it)
        }

    @Test
    fun matchModeToString() =
        assertMappings(
            ScanSettings.MATCH_MODE_AGGRESSIVE to "AGGRESSIVE",
            ScanSettings.MATCH_MODE_STICKY to "STICKY",
            99 to "UNKNOWN(99)",
        ) {
            MatchMode(it)
        }

    @Test
    fun numberOfMatchesToString() =
        assertMappings(
            ScanSettings.MATCH_NUM_ONE_ADVERTISEMENT to "ONE",
            ScanSettings.MATCH_NUM_FEW_ADVERTISEMENT to "FEW",
            ScanSettings.MATCH_NUM_MAX_ADVERTISEMENT to "MAX",
            99 to "UNKNOWN(99)",
        ) {
            NumberOfMatches(it)
        }

    @Test
    fun phyToString() =
        assertMappings(
            ScanSettings.PHY_LE_ALL_SUPPORTED to "ALL",
            BluetoothDevice.PHY_LE_1M to "1M",
            BluetoothDevice.PHY_LE_CODED to "CODED",
            99 to "UNKNOWN(99)",
        ) {
            Phy(it)
        }

    @Test
    fun resultTypeToString() =
        assertMappings(
            ScanSettings.SCAN_RESULT_TYPE_FULL to "FULL",
            ScanSettings.SCAN_RESULT_TYPE_ABBREVIATED to "ABBREVIATED",
            99 to "UNKNOWN(99)",
        ) {
            ResultType(it)
        }

    @Test
    fun scanModeToString() =
        assertMappings(
            ScanSettings.SCAN_MODE_OPPORTUNISTIC to "OPPORTUNISTIC",
            ScanSettings.SCAN_MODE_LOW_POWER to "LOW_POWER",
            ScanSettings.SCAN_MODE_BALANCED to "BALANCED",
            ScanSettings.SCAN_MODE_LOW_LATENCY to "LOW_LATENCY",
            ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY to "AMBIENT_DISCOVERY",
            ScanSettings.SCAN_MODE_SCREEN_OFF to "SCREEN_OFF",
            ScanSettings.SCAN_MODE_SCREEN_OFF_BALANCED to "SCREEN_OFF_BALANCED",
            99 to "UNKNOWN(99)",
        ) {
            ScanMode(it)
        }

    @Test
    fun statusToString() =
        assertMappings(
            ScanCallback.NO_ERROR to "SUCCESS",
            ScanCallback.SCAN_FAILED_ALREADY_STARTED to "ALREADY_STARTED",
            ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED to "APP_REGISTRATION_FAILED",
            ScanCallback.SCAN_FAILED_INTERNAL_ERROR to "INTERNAL_ERROR",
            ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED to "FEATURE_UNSUPPORTED",
            ScanCallback.SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES to "OUT_OF_HARDWARE_RESOURCES",
            ScanCallback.SCAN_FAILED_SCANNING_TOO_FREQUENTLY to "SCANNING_TOO_FREQUENTLY",
            99 to "UNKNOWN(99)",
        ) {
            ScanCallbackStatus(it)
        }

    @Test
    fun typeToString() =
        assertMappings(
            ScanSettings.SCAN_TYPE_UNKNOWN to "UNKNOWN",
            ScanSettings.SCAN_TYPE_PASSIVE to "PASSIVE",
            ScanSettings.SCAN_TYPE_ACTIVE to "ACTIVE",
            99 to "UNKNOWN(99)",
        ) {
            Type(it)
        }

    // Helper to iterate over @JvmInline value classes and assert equality
    private fun <T> assertMappings(vararg cases: Pair<Int, String>, transform: (Int) -> T) =
        cases.forEach { (input, expected) ->
            assertThat(transform(input).toString()).isEqualTo(expected)
        }
}
