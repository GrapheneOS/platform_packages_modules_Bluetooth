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

/** Helper formatting functions for Call Control Profile (CCP) constants and bitmasks. */
object CcpUtils {

    fun bearerTechnologyToString(tech: Int?): String {
        return when (tech) {
            1 -> "3G (1)"
            2 -> "4G (2)"
            3 -> "LTE (3)"
            4 -> "WIFI (4)"
            5 -> "5G (5)"
            6 -> "GSM (6)"
            7 -> "CDMA (7)"
            8 -> "2G (8)"
            9 -> "WCDMA (9)"
            null -> "null"
            else -> "UNKNOWN ($tech)"
        }
    }

    fun supportedOpcodesToString(opcodes: Int?): String {
        if (opcodes == null) return "null"
        val list = mutableListOf<String>()
        if ((opcodes and 0x0001) != 0) list.add("LOCAL_HOLD")
        if ((opcodes and 0x0002) != 0) list.add("JOIN")
        return if (list.isEmpty()) "NONE ($opcodes)" else "${list.joinToString("|")} ($opcodes)"
    }

    fun statusFlagsToString(flags: Int?): String {
        if (flags == null) return "null"
        val list = mutableListOf<String>()
        if ((flags and 0x0001) != 0) list.add("INBAND_RINGTONE")
        if ((flags and 0x0002) != 0) list.add("SILENT_MODE")
        return if (list.isEmpty()) "NONE ($flags)" else "${list.joinToString("|")} ($flags)"
    }

    fun callStateToString(state: Int): String {
        return when (state) {
            0 -> "INCOMING (0)"
            1 -> "DIALING (1)"
            2 -> "ALERTING (2)"
            3 -> "ACTIVE (3)"
            4 -> "LOCALLY_HELD (4)"
            5 -> "REMOTELY_HELD (5)"
            6 -> "LOCALLY_AND_REMOTELY_HELD (6)"
            else -> "UNKNOWN ($state)"
        }
    }

    fun opcodeToString(opcode: Int): String {
        return when (opcode) {
            0 -> "ACCEPT (0)"
            1 -> "TERMINATE (1)"
            2 -> "LOCAL_HOLD (2)"
            3 -> "LOCAL_RETRIEVE (3)"
            4 -> "ORIGINATE (4)"
            5 -> "JOIN (5)"
            else -> "UNKNOWN ($opcode)"
        }
    }

    fun callControlResultToString(result: Int): String {
        return when (result) {
            0 -> "SUCCESS (0)"
            1 -> "OPCODE_NOT_SUPPORTED (1)"
            2 -> "OPERATION_NOT_POSSIBLE (2)"
            3 -> "INVALID_CALL_INDEX (3)"
            4 -> "STATE_MISMATCH (4)"
            5 -> "LACK_OF_RESOURCES (5)"
            6 -> "INVALID_OUTGOING_URI (6)"
            else -> "UNKNOWN ($result)"
        }
    }

    fun terminationReasonToString(reason: Int): String {
        return when (reason) {
            0 -> "INVALID_URI (0)"
            1 -> "CALL_FAILED (1)"
            2 -> "REMOTE_ENDED_CALL (2)"
            3 -> "SERVER_ENDED_CALL (3)"
            4 -> "LINE_BUSY (4)"
            5 -> "NETWORK_CONGESTION (5)"
            6 -> "CLIENT_TERMINATED_CALL (6)"
            7 -> "NO_SERVICE (7)"
            8 -> "NO_ANSWER (8)"
            9 -> "UNSPECIFIED (9)"
            else -> "UNKNOWN ($reason)"
        }
    }

    /**
     * Converts a telephone URI to a safe string for logging using Android Framework
     * Uri.toSafeString().
     */
    fun getSafeUri(uri: String?): String? {
        return uri?.let { android.net.Uri.parse(it).toSafeString() }
    }

    /**
     * Converts Friendly Name to safe string (every second letter is replaced by '.') matching
     * TbsCall.java.
     */
    fun getSafeFriendlyName(name: String?): String? {
        if (name == null) return null
        if (name.length < 3) return name
        val builder = StringBuilder()
        for (i in 0 until name.length) {
            if (i % 2 == 0) {
                builder.append(name[i])
            } else {
                builder.append('.')
            }
        }
        return builder.toString()
    }
}
