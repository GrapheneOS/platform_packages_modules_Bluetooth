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
import com.android.bluetooth.TestUtils
import com.android.bluetooth.Util
import com.android.bluetooth.btservice.AdapterService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class CcpClientNativeCallbackTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var service: CcpClientService
    @Mock private lateinit var stateMachine: CcpClientStateMachine

    private lateinit var nativeCallback: CcpClientNativeCallback

    private val device: BluetoothDevice = TestUtils.getTestDevice(0)
    private val deviceAddress: ByteArray = Util.getBytesFromAddress(device.address)

    @Before
    fun setUp() {
        doReturn(device).whenever(adapterService).getDeviceFromByte(any())

        // Stub service.executeOnStateMachine to run immediately on the mock SM
        doAnswer { invocation ->
                val targetDevice = invocation.arguments[0] as BluetoothDevice
                @Suppress("UNCHECKED_CAST")
                val action = invocation.arguments[1] as (CcpClientStateMachine) -> Unit
                if (targetDevice == device) {
                    action(stateMachine)
                }
                null
            }
            .whenever(service)
            .executeOnStateMachine(any(), any())

        // Stub service.post to run immediately (for onConnectionStateChanged)
        doAnswer { invocation ->
                @Suppress("UNCHECKED_CAST")
                val block = invocation.arguments[0] as (CcpClientService) -> Unit
                block(service)
            }
            .whenever(service)
            .post(any())

        nativeCallback = CcpClientNativeCallback(adapterService, service)
    }

    @Test
    fun onConnectionStateChanged() {
        val state = 2
        nativeCallback.onConnectionStateChanged(deviceAddress, state)
        verify(service).onConnectionStateChanged(device, state)
    }

    @Test
    fun onDiscovered() {
        nativeCallback.onDiscovered(deviceAddress)
        verify(stateMachine).onDiscovered()
    }

    @Test
    fun onCallState() {
        val calls = arrayOf(CcpCall(1, 2, 3, "uri", "name"))
        nativeCallback.onCallState(deviceAddress, calls)
        verify(stateMachine).onCallState(calls)
    }

    @Test
    fun onCallControlResult() {
        val opcode = 1
        val callIndex = 2
        val result = 3
        nativeCallback.onCallControlResult(deviceAddress, opcode, callIndex, result)
        verify(stateMachine).onCallControlResult(opcode, callIndex, result)
    }

    @Test
    fun onStatusFlags() {
        val flags = 5
        nativeCallback.onStatusFlags(deviceAddress, flags)
        verify(stateMachine).onStatusFlags(flags)
    }

    @Test
    fun onBearerProviderName() {
        val name = "provider_name"
        nativeCallback.onBearerProviderName(deviceAddress, name)
        verify(stateMachine).onBearerProviderName(name)
    }

    @Test
    fun onBearerTechnology() {
        val technology = 2
        nativeCallback.onBearerTechnology(deviceAddress, technology)
        verify(stateMachine).onBearerTechnology(technology)
    }

    @Test
    fun onOpcodesSupportedChanged() {
        val opcodes = 15
        nativeCallback.onOpcodesSupportedChanged(deviceAddress, opcodes)
        verify(stateMachine).onOpcodesSupportedChanged(opcodes)
    }

    @Test
    fun onBearerUriSchemesSupportedChanged() {
        val schemes = "tel,sip"
        nativeCallback.onBearerUriSchemesSupportedChanged(deviceAddress, schemes)
        verify(stateMachine).onBearerUriSchemesSupportedChanged(schemes)
    }

    @Test
    fun onTerminationReason() {
        val callIndex = 1
        val reasonCode = 2
        nativeCallback.onTerminationReason(deviceAddress, callIndex, reasonCode)
        verify(stateMachine).onTerminationReason(callIndex, reasonCode)
    }

    @Test
    fun onIncomingCall() {
        val callIndex = 1
        val uri = "tel:123"
        nativeCallback.onIncomingCall(deviceAddress, callIndex, uri)
        verify(stateMachine).onIncomingCall(callIndex, uri)
    }

    @Test
    fun onIncomingCallTarget() {
        val callIndex = 1
        val uri = "tel:123"
        nativeCallback.onIncomingCallTarget(deviceAddress, callIndex, uri)
        verify(stateMachine).onIncomingCallTarget(callIndex, uri)
    }

    @Test
    fun onCallFriendlyName() {
        val callIndex = 1
        val name = "john"
        nativeCallback.onCallFriendlyName(deviceAddress, callIndex, name)
        verify(stateMachine).onCallFriendlyName(callIndex, name)
    }

    @Test
    fun onBearerSignalStrength() {
        val strength = 4
        nativeCallback.onBearerSignalStrength(deviceAddress, strength)
        verify(stateMachine).onBearerSignalStrength(strength)
    }
}
