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

package com.android.bluetooth.call_audio.sink

import android.telecom.Conference
import android.telecom.Conferenceable
import android.telecom.Connection

/** Call Audio Sink Utility Functions */
object Utils {

    /**
     * Get the Telecom ID for a conferenceable if one has been assigned.
     *
     * @return The Telecom ID for the conferenceable, or null if none has been assigned.
     */
    @JvmStatic
    fun Conferenceable?.getTelecomCallId(): String? {
        return when (this) {
            is Conference -> this.getTelecomCallId()
            is Connection -> this.getTelecomCallId()
            else -> null
        }
    }

    /**
     * Get a summary string for a list of conferenceables, in the form [id1,id2,id3]
     *
     * @return A string representation of the conferenceables.
     */
    @JvmStatic
    fun getConferenceablesSummary(conferenceables: List<Conferenceable>): String {
        if (conferenceables.isEmpty()) {
            return "[]"
        }
        return conferenceables.joinToString(separator = ",", prefix = "[", postfix = "]") {
            "${it.getTelecomCallId()}"
        }
    }

    /**
     * Get a summary string for the parent of a conference, in the format "id" or null
     *
     * @return A string representation of the parent conference.
     */
    @JvmStatic
    fun getConferenceParentSummary(parent: Conference?): String {
        return "${parent?.getTelecomCallId()}"
    }

    /**
     * Get a summary string for a list of child connections, in the form [id1,id2,id3]
     *
     * @return A string representation of the child connections.
     */
    @JvmStatic
    fun getConferencedCallsSummary(calls: List<Connection>): String {
        if (calls.isEmpty()) {
            return "[]"
        }
        return calls.joinToString(separator = ",", prefix = "[", postfix = "]") {
            "${it.getTelecomCallId()}"
        }
    }

    @JvmStatic
    fun Connection?.isHoldable(): Boolean {
        val supportsSupportHold =
            (this?.getConnectionCapabilities()?.and(Connection.CAPABILITY_SUPPORT_HOLD) ?: 0) != 0
        val supportsHold =
            (this?.getConnectionCapabilities()?.and(Connection.CAPABILITY_HOLD) ?: 0) != 0
        return supportsSupportHold && supportsHold
    }

    @JvmStatic
    fun Conference?.isHoldable(): Boolean {
        val supportsSupportHold =
            (this?.getConnectionCapabilities()?.and(Connection.CAPABILITY_SUPPORT_HOLD) ?: 0) != 0
        val supportsHold =
            (this?.getConnectionCapabilities()?.and(Connection.CAPABILITY_HOLD) ?: 0) != 0
        return supportsSupportHold && supportsHold
    }
}
