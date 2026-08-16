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

package com.android.bluetooth.hfp

import androidx.test.filters.SmallTest
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith

/** Test cases for [HeadsetAgIndicatorEnableState]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class HeadsetAgIndicatorEnableStateTest {

    @Test
    fun hashCode_returnsCorrectResult() {
        assertThat(
                HeadsetAgIndicatorEnableState(
                        service = false,
                        roam = false,
                        signal = false,
                        battery = false,
                    )
                    .hashCode()
            )
            .isEqualTo(0)
        assertThat(
                HeadsetAgIndicatorEnableState(
                        service = true,
                        roam = false,
                        signal = false,
                        battery = false,
                    )
                    .hashCode()
            )
            .isEqualTo(1)
        assertThat(
                HeadsetAgIndicatorEnableState(
                        service = false,
                        roam = true,
                        signal = false,
                        battery = false,
                    )
                    .hashCode()
            )
            .isEqualTo(2)
        assertThat(
                HeadsetAgIndicatorEnableState(
                        service = true,
                        roam = true,
                        signal = true,
                        battery = true,
                    )
                    .hashCode()
            )
            .isEqualTo(15)
    }
}
