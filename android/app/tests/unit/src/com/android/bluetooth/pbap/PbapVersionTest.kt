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
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.flags.Flags
import com.android.dx.mockito.inline.extended.ExtendedMockito
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.StaticMockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq

@SmallTest
@RunWith(BluetoothTestRunner::class)
class PbapVersionTest {
    @get:Rule val mockitoRule = StaticMockitoRule(SystemProperties::class.java)
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Test
    fun versionString() {
        assertThat(PbapVersion.PBAP_VERSION_1_1.toString()).isEqualTo("1.1")
        assertThat(PbapVersion.PBAP_VERSION_1_2.toString()).isEqualTo("1.2")
    }

    @Test
    fun isAtLeastVersion() {
        assertThat(PbapVersion.PBAP_VERSION_1_2.isAtLeastVersion(PbapVersion.PBAP_VERSION_1_1))
            .isTrue()
        assertThat(PbapVersion.PBAP_VERSION_1_1.isAtLeastVersion(PbapVersion.PBAP_VERSION_1_2))
            .isFalse()
        assertThat(PbapVersion.PBAP_VERSION_1_1.isAtLeastVersion(PbapVersion.PBAP_VERSION_1_1))
            .isTrue()
        assertThat(PbapVersion.PBAP_VERSION_1_1.isAtLeastVersion(null)).isTrue()
    }

    @Test
    fun sdpValues() {
        assertThat(PbapVersion.PBAP_VERSION_1_1.sdpVersion).isEqualTo(0x0101)
        assertThat(PbapVersion.PBAP_VERSION_1_1.sdpSupportedFeatures).isEqualTo(0)
        assertThat(PbapVersion.PBAP_VERSION_1_2.sdpVersion).isEqualTo(0x0102)
        assertThat(PbapVersion.PBAP_VERSION_1_2.sdpSupportedFeatures).isEqualTo(0x021F)
    }

    @Test
    @DisableFlags(Flags.FLAG_PBAP_VERSION_SELECTION)
    fun getCurrentSystemPropertiesValue_flagDisabled_returnsPbap12() {
        ExtendedMockito.doReturn(PbapVersion.PBAP_VERSION_1_1_STRING).`when` {
            SystemProperties.get(eq(PbapVersion.PBAP_VERSION_PROPERTY), anyString())
        }

        assertThat(PbapVersion.getCurrentSystemPropertiesValue())
            .isEqualTo(PbapVersion.PBAP_VERSION_1_2)
    }

    @Test
    @EnableFlags(Flags.FLAG_PBAP_VERSION_SELECTION)
    fun getCurrentSystemPropertiesValue_flagEnabled_withPbap11_returnsPbap11() {
        ExtendedMockito.doReturn(PbapVersion.PBAP_VERSION_1_1_STRING).`when` {
            SystemProperties.get(eq(PbapVersion.PBAP_VERSION_PROPERTY), anyString())
        }

        assertThat(PbapVersion.getCurrentSystemPropertiesValue())
            .isEqualTo(PbapVersion.PBAP_VERSION_1_1)
    }

    @Test
    @EnableFlags(Flags.FLAG_PBAP_VERSION_SELECTION)
    fun getCurrentSystemPropertiesValue_flagEnabled_withPbap12_returnsPbap12() {
        ExtendedMockito.doReturn(PbapVersion.PBAP_VERSION_1_2_STRING).`when` {
            SystemProperties.get(eq(PbapVersion.PBAP_VERSION_PROPERTY), anyString())
        }

        assertThat(PbapVersion.getCurrentSystemPropertiesValue())
            .isEqualTo(PbapVersion.PBAP_VERSION_1_2)
    }

    @Test
    @EnableFlags(Flags.FLAG_PBAP_VERSION_SELECTION)
    fun getCurrentSystemPropertiesValue_flagEnabled_withInvalid_returnsPbap12() {
        ExtendedMockito.doReturn("invalid").`when` {
            SystemProperties.get(eq(PbapVersion.PBAP_VERSION_PROPERTY), anyString())
        }

        assertThat(PbapVersion.getCurrentSystemPropertiesValue())
            .isEqualTo(PbapVersion.PBAP_VERSION_1_2)
    }
}
