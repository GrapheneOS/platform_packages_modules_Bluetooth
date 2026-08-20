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

package com.android.bluetooth

import android.bluetooth.BluetoothDevice
import androidx.test.filters.SmallTest
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@SmallTest
@RunWith(BluetoothTestRunner::class)
class BluetoothDeviceEventLoggerTest {
    private lateinit var logger: BluetoothDeviceEventLogger
    private lateinit var device: BluetoothDevice

    @Before
    fun setUp() {
        logger = BluetoothDeviceEventLogger(5, "Test Device Events")
        device = TestUtils.getTestDevice(0)
    }

    @Test
    fun testAdd_withDevice() {
        logger.add(device, "Event 1")
        val sb = StringBuilder()
        logger.dump(sb)
        val dump = sb.toString()
        assertThat(dump).contains("Test Device Events")
        assertThat(dump).contains("[${device.address}] Event 1")
    }

    @Test
    fun testAdd_withNullDevice() {
        logger.add(null, "Event with null device")
        val sb = StringBuilder()
        logger.dump(sb)
        val dump = sb.toString()
        assertThat(dump).contains("[XX:XX:XX:XX:XX:XX] Event with null device")
    }

    @Test
    fun testLogMethods() {
        logger.logv("TAG", device, "Verbose message")
        logger.logd("TAG", device, "Debug message")
        logger.logi("TAG", device, "Info message")
        logger.logw("TAG", device, "Warning message")
        logger.loge("TAG", device, "Error message")

        val sb = StringBuilder()
        logger.dump(sb)
        val dump = sb.toString()
        assertThat(dump).contains("[${device.address}] Verbose message")
        assertThat(dump).contains("[${device.address}] Debug message")
        assertThat(dump).contains("[${device.address}] Info message")
        assertThat(dump).contains("[${device.address}] Warning message")
        assertThat(dump).contains("[${device.address}] Error message")
    }

    @Test
    fun testClear() {
        logger.add(device, "Event 1")
        logger.clear()
        val sb = StringBuilder()
        logger.dump(sb)
        val dump = sb.toString()
        assertThat(dump).doesNotContain("Event 1")
    }

    @Test
    fun testCapacityEviction() {
        for (i in 1..6) {
            logger.add(device, "Event $i")
        }
        val sb = StringBuilder()
        logger.dump(sb)
        val dump = sb.toString()

        assertThat(dump).doesNotContain("[${device.address}] Event 1")
        for (i in 2..6) {
            assertThat(dump).contains("[${device.address}] Event $i")
        }
    }
}
