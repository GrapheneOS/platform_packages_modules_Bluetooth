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

import android.bluetooth.test_utils.TestUtil.hasBluetooth
import androidx.test.platform.app.InstrumentationRegistry
import com.android.compatibility.common.util.BeforeAfterRule
import com.android.compatibility.common.util.SystemUtil.runShellCommandOrThrow
import com.google.common.truth.Truth.assertThat
import org.junit.Assume.assumeTrue
import org.junit.runner.Description
import org.junit.runners.model.Statement

private const val ADAPTER_SERVICE_CLASS = "com.android.bluetooth.btservice.AdapterService"

/**
 * TestRule to activate Bluetooth before the test.
 *
 * @param enableTestMode whether test mode is enabled. If set, Bluetooth scanner will return
 *   hardcoded results. Defaults to false.
 * @param toggleBluetooth whether to shut down Bluetooth if it was already on at the beginning of
 *   the test. Defaults to false.
 */
open class EnableBluetoothRule
@JvmOverloads
constructor(
    private val enableTestMode: Boolean = false,
    private val toggleBluetooth: Boolean = false,
) : BeforeAfterRule() {

    /** Convenient getter to get the Bluetooth adapter associated with the Test instrumentation */
    val adapter = BlockingBluetoothAdapter.adapter

    private val context = InstrumentationRegistry.getInstrumentation().context
    private var wasBluetoothAdapterEnabled = true

    override fun onBefore(base: Statement, description: Description) {
        assumeTrue(context.hasBluetooth())
        wasBluetoothAdapterEnabled = adapter.isEnabled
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
        assumeTrue(context.hasBluetooth())
        disableBluetoothTestMode()
        if (!wasBluetoothAdapterEnabled) {
            assertThat(BlockingBluetoothAdapter.disable(true)).isTrue()
        }
    }

    private fun enableBluetoothTestMode() =
        runShellCommandOrThrow(
            "dumpsys activity service $ADAPTER_SERVICE_CLASS set-test-mode enabled"
        )

    private fun disableBluetoothTestMode() =
        runShellCommandOrThrow(
            "dumpsys activity service $ADAPTER_SERVICE_CLASS set-test-mode disabled"
        )
}
