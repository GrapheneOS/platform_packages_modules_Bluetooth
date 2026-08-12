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

package com.android.bluetooth.avrcp

import android.os.SystemProperties
import com.android.internal.annotations.VisibleForTesting

/** A class to represent an AVRCP version */
class AvrcpVersion(private val major: Int, private val minor: Int) {

    override fun toString(): String {
        if (major < 0 || minor < 0) return "Invalid"
        return "$major.$minor"
    }

    fun isAtLeastVersion(version: AvrcpVersion?): Boolean {
        if (version == null) return true
        if (major < version.major) return false
        if (major > version.major) return true
        if (minor < version.minor) return false
        if (minor > version.minor) return true
        return true
    }

    companion object {
        @JvmField val AVRCP_VERSION_1_3 = AvrcpVersion(1, 3)
        @JvmField val AVRCP_VERSION_1_4 = AvrcpVersion(1, 4)
        @JvmField val AVRCP_VERSION_1_5 = AvrcpVersion(1, 5)
        @JvmField val AVRCP_VERSION_1_6 = AvrcpVersion(1, 6)

        // System settings version strings
        @VisibleForTesting const val AVRCP_VERSION_1_3_STRING = "avrcp13"
        @VisibleForTesting const val AVRCP_VERSION_1_4_STRING = "avrcp14"
        @VisibleForTesting const val AVRCP_VERSION_1_5_STRING = "avrcp15"
        @VisibleForTesting const val AVRCP_VERSION_1_6_STRING = "avrcp16"

        @VisibleForTesting const val AVRCP_VERSION_PROPERTY = "persist.bluetooth.avrcpversion"

        @JvmStatic
        fun getCurrentSystemPropertiesValue(): AvrcpVersion {
            // Make sure this default version agrees with AVRCP_GetProfileVersion
            val defaultVersion = AVRCP_VERSION_1_6_STRING
            val version = SystemProperties.get(AVRCP_VERSION_PROPERTY, defaultVersion)

            return when (version) {
                AVRCP_VERSION_1_3_STRING -> AVRCP_VERSION_1_3
                AVRCP_VERSION_1_4_STRING -> AVRCP_VERSION_1_4
                AVRCP_VERSION_1_5_STRING -> AVRCP_VERSION_1_5
                AVRCP_VERSION_1_6_STRING -> AVRCP_VERSION_1_6
                else -> AvrcpVersion(-1, -1)
            }
        }
    }
}
