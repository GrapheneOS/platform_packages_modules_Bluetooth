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

package android.bluetooth.test_utils

import com.android.compatibility.common.util.BeforeAfterRule
import com.android.compatibility.common.util.SystemUtil.runShellCommandOrThrow
import com.google.common.truth.Truth.assertThat
import org.junit.Assume.assumeTrue
import org.junit.runner.Description
import org.junit.runners.model.Statement

/**
 * TestRule to activate Bluetooth before the test.
 *
 * @param enableTestMode whether test mode is enabled. If set, Bluetooth scanner will return
 *   hardcoded results. Defaults to false.
 * @param toggleBluetooth whether to shutdown Bluetooth if it was already on at the beginning of the
 *   test. Defaults to false.
 */
open class EnableBluetoothRule
@JvmOverloads
constructor(
    private val enableTestMode: Boolean = false,
    private val toggleBluetooth: Boolean = false,
) : BeforeAfterRule() {

    /** Convenient getter to get the Bluetooth adapter associated with the Test instrumentation */
    @JvmField val mAdapter = BlockingBluetoothAdapter.adapter

    private var wasBluetoothAdapterEnabled = true

    private fun enableBluetoothTestMode() {
        runShellCommandOrThrow(
            "dumpsys activity service" +
                " com.android.bluetooth.btservice.AdapterService set-test-mode enabled"
        )
    }

    private fun disableBluetoothTestMode() {
        runShellCommandOrThrow(
            "dumpsys activity service" +
                " com.android.bluetooth.btservice.AdapterService set-test-mode disabled"
        )
    }

    override fun onBefore(base: Statement, description: Description) {
        assumeTrue(TestUtils.hasBluetooth())
        wasBluetoothAdapterEnabled = mAdapter.isEnabled
        if (!wasBluetoothAdapterEnabled) {
            assertThat(BlockingBluetoothAdapter.enable()).isTrue()
        } else if (toggleBluetooth) {
            assertThat(BlockingBluetoothAdapter.disable(true)).isTrue()
            assertThat(BlockingBluetoothAdapter.enable()).isTrue()
        }
        if (enableTestMode) {
            enableBluetoothTestMode()
        }
    }

    override fun onAfter(base: Statement, description: Description) {
        assumeTrue(TestUtils.hasBluetooth())
        disableBluetoothTestMode()
        if (!wasBluetoothAdapterEnabled) {
            assertThat(BlockingBluetoothAdapter.disable(true)).isTrue()
        }
    }
}
