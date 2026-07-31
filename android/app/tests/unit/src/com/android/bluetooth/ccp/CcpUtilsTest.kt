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

package com.android.bluetooth.ccp

import androidx.test.filters.SmallTest
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith

@SmallTest
@RunWith(BluetoothTestRunner::class)
class CcpUtilsTest {

    @Test
    fun bearerTechnologyToString() {
        assertThat(CcpUtils.bearerTechnologyToString(1)).isEqualTo("3G (1)")
        assertThat(CcpUtils.bearerTechnologyToString(2)).isEqualTo("4G (2)")
        assertThat(CcpUtils.bearerTechnologyToString(3)).isEqualTo("LTE (3)")
        assertThat(CcpUtils.bearerTechnologyToString(4)).isEqualTo("WIFI (4)")
        assertThat(CcpUtils.bearerTechnologyToString(5)).isEqualTo("5G (5)")
        assertThat(CcpUtils.bearerTechnologyToString(6)).isEqualTo("GSM (6)")
        assertThat(CcpUtils.bearerTechnologyToString(7)).isEqualTo("CDMA (7)")
        assertThat(CcpUtils.bearerTechnologyToString(8)).isEqualTo("2G (8)")
        assertThat(CcpUtils.bearerTechnologyToString(9)).isEqualTo("WCDMA (9)")
        assertThat(CcpUtils.bearerTechnologyToString(null)).isEqualTo("null")
        assertThat(CcpUtils.bearerTechnologyToString(10)).isEqualTo("UNKNOWN (10)")
        assertThat(CcpUtils.bearerTechnologyToString(-1)).isEqualTo("UNKNOWN (-1)")
    }

    @Test
    fun supportedOpcodesToString() {
        assertThat(CcpUtils.supportedOpcodesToString(null)).isEqualTo("null")
        assertThat(CcpUtils.supportedOpcodesToString(0)).isEqualTo("NONE (0)")
        assertThat(CcpUtils.supportedOpcodesToString(0x0001)).isEqualTo("LOCAL_HOLD (1)")
        assertThat(CcpUtils.supportedOpcodesToString(0x0002)).isEqualTo("JOIN (2)")
        assertThat(CcpUtils.supportedOpcodesToString(0x0003)).isEqualTo("LOCAL_HOLD|JOIN (3)")
        assertThat(CcpUtils.supportedOpcodesToString(0x0007)).isEqualTo("LOCAL_HOLD|JOIN (7)")
    }

    @Test
    fun statusFlagsToString() {
        assertThat(CcpUtils.statusFlagsToString(null)).isEqualTo("null")
        assertThat(CcpUtils.statusFlagsToString(0)).isEqualTo("NONE (0)")
        assertThat(CcpUtils.statusFlagsToString(0x0001)).isEqualTo("INBAND_RINGTONE (1)")
        assertThat(CcpUtils.statusFlagsToString(0x0002)).isEqualTo("SILENT_MODE (2)")
        assertThat(CcpUtils.statusFlagsToString(0x0003))
            .isEqualTo("INBAND_RINGTONE|SILENT_MODE (3)")
        assertThat(CcpUtils.statusFlagsToString(0x0007))
            .isEqualTo("INBAND_RINGTONE|SILENT_MODE (7)")
    }

    @Test
    fun callStateToString() {
        assertThat(CcpUtils.callStateToString(0)).isEqualTo("INCOMING (0)")
        assertThat(CcpUtils.callStateToString(1)).isEqualTo("DIALING (1)")
        assertThat(CcpUtils.callStateToString(2)).isEqualTo("ALERTING (2)")
        assertThat(CcpUtils.callStateToString(3)).isEqualTo("ACTIVE (3)")
        assertThat(CcpUtils.callStateToString(4)).isEqualTo("LOCALLY_HELD (4)")
        assertThat(CcpUtils.callStateToString(5)).isEqualTo("REMOTELY_HELD (5)")
        assertThat(CcpUtils.callStateToString(6)).isEqualTo("LOCALLY_AND_REMOTELY_HELD (6)")
        assertThat(CcpUtils.callStateToString(7)).isEqualTo("UNKNOWN (7)")
        assertThat(CcpUtils.callStateToString(-1)).isEqualTo("UNKNOWN (-1)")
    }

    @Test
    fun opcodeToString() {
        assertThat(CcpUtils.opcodeToString(0)).isEqualTo("ACCEPT (0)")
        assertThat(CcpUtils.opcodeToString(1)).isEqualTo("TERMINATE (1)")
        assertThat(CcpUtils.opcodeToString(2)).isEqualTo("LOCAL_HOLD (2)")
        assertThat(CcpUtils.opcodeToString(3)).isEqualTo("LOCAL_RETRIEVE (3)")
        assertThat(CcpUtils.opcodeToString(4)).isEqualTo("ORIGINATE (4)")
        assertThat(CcpUtils.opcodeToString(5)).isEqualTo("JOIN (5)")
        assertThat(CcpUtils.opcodeToString(6)).isEqualTo("UNKNOWN (6)")
        assertThat(CcpUtils.opcodeToString(-1)).isEqualTo("UNKNOWN (-1)")
    }

    @Test
    fun callControlResultToString() {
        assertThat(CcpUtils.callControlResultToString(0)).isEqualTo("SUCCESS (0)")
        assertThat(CcpUtils.callControlResultToString(1)).isEqualTo("OPCODE_NOT_SUPPORTED (1)")
        assertThat(CcpUtils.callControlResultToString(2)).isEqualTo("OPERATION_NOT_POSSIBLE (2)")
        assertThat(CcpUtils.callControlResultToString(3)).isEqualTo("INVALID_CALL_INDEX (3)")
        assertThat(CcpUtils.callControlResultToString(4)).isEqualTo("STATE_MISMATCH (4)")
        assertThat(CcpUtils.callControlResultToString(5)).isEqualTo("LACK_OF_RESOURCES (5)")
        assertThat(CcpUtils.callControlResultToString(6)).isEqualTo("INVALID_OUTGOING_URI (6)")
        assertThat(CcpUtils.callControlResultToString(7)).isEqualTo("UNKNOWN (7)")
        assertThat(CcpUtils.callControlResultToString(-1)).isEqualTo("UNKNOWN (-1)")
    }

    @Test
    fun terminationReasonToString() {
        assertThat(CcpUtils.terminationReasonToString(0)).isEqualTo("INVALID_URI (0)")
        assertThat(CcpUtils.terminationReasonToString(1)).isEqualTo("CALL_FAILED (1)")
        assertThat(CcpUtils.terminationReasonToString(2)).isEqualTo("REMOTE_ENDED_CALL (2)")
        assertThat(CcpUtils.terminationReasonToString(3)).isEqualTo("SERVER_ENDED_CALL (3)")
        assertThat(CcpUtils.terminationReasonToString(4)).isEqualTo("LINE_BUSY (4)")
        assertThat(CcpUtils.terminationReasonToString(5)).isEqualTo("NETWORK_CONGESTION (5)")
        assertThat(CcpUtils.terminationReasonToString(6)).isEqualTo("CLIENT_TERMINATED_CALL (6)")
        assertThat(CcpUtils.terminationReasonToString(7)).isEqualTo("NO_SERVICE (7)")
        assertThat(CcpUtils.terminationReasonToString(8)).isEqualTo("NO_ANSWER (8)")
        assertThat(CcpUtils.terminationReasonToString(9)).isEqualTo("UNSPECIFIED (9)")
        assertThat(CcpUtils.terminationReasonToString(10)).isEqualTo("UNKNOWN (10)")
        assertThat(CcpUtils.terminationReasonToString(-1)).isEqualTo("UNKNOWN (-1)")
    }
}
