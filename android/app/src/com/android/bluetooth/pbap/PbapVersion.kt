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

package com.android.bluetooth.pbap

import android.os.SystemProperties
import com.android.bluetooth.flags.Flags

/** An enum to represent a PBAP version */
enum class PbapVersion(
    val major: Int,
    val minor: Int,
    val sdpVersion: Int,
    val sdpSupportedFeatures: Int,
) {
    PBAP_VERSION_1_1(1, 1, 0x0101, 0),
    PBAP_VERSION_1_2(1, 2, 0x0102, 0x021F);

    override fun toString(): String = "$major.$minor"

    fun isAtLeastVersion(version: PbapVersion?): Boolean {
        if (version == null) return true
        return this >= version
    }

    companion object {
        const val PBAP_VERSION_1_1_STRING = "pbap11"
        const val PBAP_VERSION_1_2_STRING = "pbap12"

        const val PBAP_VERSION_PROPERTY = "persist.bluetooth.pbapversion"

        @JvmStatic
        fun getCurrentSystemPropertiesValue(): PbapVersion {
            if (!Flags.pbapVersionSelection()) {
                return PBAP_VERSION_1_2
            }
            val version = SystemProperties.get(PBAP_VERSION_PROPERTY, PBAP_VERSION_1_2_STRING)
            return when (version) {
                PBAP_VERSION_1_1_STRING -> PBAP_VERSION_1_1
                PBAP_VERSION_1_2_STRING -> PBAP_VERSION_1_2
                else -> PBAP_VERSION_1_2
            }
        }
    }
}
