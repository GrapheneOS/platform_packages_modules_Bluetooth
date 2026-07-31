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

import android.bluetooth.BluetoothDevice
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestUtils
import com.android.bluetooth.Util
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.mock
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class CcpClientNativeInterfaceTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var nativeCallback: CcpClientNativeCallback

    private lateinit var nativeInterface: CcpClientNativeInterface
    private val device: BluetoothDevice = TestUtils.getTestDevice(0)

    @Before
    fun setUp() {
        nativeInterface = CcpClientNativeInterface(nativeCallback)
    }

    @Test
    fun init() {
        try {
            nativeInterface.init()
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun cleanup() {
        try {
            nativeInterface.cleanup()
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun connect() {
        try {
            nativeInterface.connect(device)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun connect_withNullDevice() {
        try {
            nativeInterface.connect(null)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun disconnect() {
        try {
            nativeInterface.disconnect(device)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun disconnect_withNullDevice() {
        try {
            nativeInterface.disconnect(null)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun acceptCall() {
        val callIndex = 1
        try {
            nativeInterface.acceptCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun acceptCall_withNegativeCallIndex() {
        val callIndex = -1
        try {
            nativeInterface.acceptCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun terminateCall() {
        val callIndex = 1
        try {
            nativeInterface.terminateCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun terminateCall_withNegativeCallIndex() {
        val callIndex = -1
        try {
            nativeInterface.terminateCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun holdCall() {
        val callIndex = 1
        try {
            nativeInterface.holdCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun holdCall_withNegativeCallIndex() {
        val callIndex = -1
        try {
            nativeInterface.holdCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun retrieveCall() {
        val callIndex = 1
        try {
            nativeInterface.retrieveCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun retrieveCall_withNegativeCallIndex() {
        val callIndex = -1
        try {
            nativeInterface.retrieveCall(device, callIndex)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun placeCall() {
        val uri = "tel:123456789"
        try {
            nativeInterface.placeCall(device, uri)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun placeCall_withEmptyUri() {
        val uri = ""
        try {
            nativeInterface.placeCall(device, uri)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun joinCalls() {
        val callIndexes = intArrayOf(1, 2)
        try {
            nativeInterface.joinCalls(device, callIndexes)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun joinCalls_withEmptyArray() {
        val callIndexes = intArrayOf()
        try {
            nativeInterface.joinCalls(device, callIndexes)
        } catch (e: UnsatisfiedLinkError) {
            // Expected when JNI library is not loaded
        }
    }

    @Test
    fun getByteAddress_withValidDevice() {
        val expected = Util.getBytesFromAddress(device.address)
        assertThat(nativeInterface.getByteAddress(device)).isEqualTo(expected)
    }

    @Test
    fun getByteAddress_withNullDevice() {
        val expected = Util.getBytesFromAddress("00:00:00:00:00:00")
        assertThat(nativeInterface.getByteAddress(null)).isEqualTo(expected)
    }

    @Test
    fun getByteAddress_withNullAddressDevice() {
        val mockDevice = mock(BluetoothDevice::class.java)
        whenever(mockDevice.address).thenReturn(null)
        val expected = Util.getBytesFromAddress("00:00:00:00:00:00")
        assertThat(nativeInterface.getByteAddress(mockDevice)).isEqualTo(expected)
    }
}
