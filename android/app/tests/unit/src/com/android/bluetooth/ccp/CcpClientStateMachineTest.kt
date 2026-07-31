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

import android.bluetooth.BluetoothProfile
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class CcpClientStateMachineTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var service: CcpClientService
    @Mock private lateinit var nativeInterface: CcpClientNativeInterface

    private lateinit var stateMachine: CcpClientStateMachine
    private lateinit var looper: TestLooper

    private val device = TestUtils.getTestDevice(0)

    @Before
    fun setUp() {
        looper = TestLooper()

        // Default: Service allows connections
        doReturn(true).whenever(service).okToConnect(any())

        stateMachine = CcpClientStateMachine(device, service, nativeInterface, looper.looper)
        looper.dispatchAll() // Enter Initial State
    }

    @After
    fun tearDown() {
        stateMachine.cleanup()
    }

    @Test
    fun initialState_isDisconnected() {
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun outgoingConnect_transitionsToConnecting() {
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_CONNECT)

        verify(nativeInterface).connect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)
    }

    @Test
    fun outgoingConnect_whenTimeOut_isDisconnected() {
        // 1. Start connecting
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)

        // 2. Simulate Timeout (30s)
        looper.moveTimeForward(30_001) // 30s + 1ms
        looper.dispatchAll()

        // 3. Should trigger disconnect and return to Disconnected state
        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun outgoingConnect_whenDisconnectRequest_isDisconnected() {
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_CONNECT)

        // User cancels connection before it completes
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)

        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun incomingConnect_whenOkToConnect_isConnected() {
        // Native stack reports connecting -> connected
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTING,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)

        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
    }

    @Test
    fun incomingConnect_whenNotOkToConnect_disconnects() {
        // Service forbids connection
        doReturn(false).whenever(service).okToConnect(any())

        // Native stack reports connecting
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTING,
        )

        // Should reject and disconnect
        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun incomingConnected_whenOkToConnect_isConnected() {
        // Native stack reports connected
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )

        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
    }

    @Test
    fun incomingConnected_whenNotOkToConnect_disconnects() {
        // Service forbids connection
        doReturn(false).whenever(service).okToConnect(any())

        // Native stack reports connected
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )

        // Should reject and disconnect
        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun connect_whenConnected_doNothing() {
        transitionToConnected()

        // Sending Connect while already connected should be ignored
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_CONNECT)

        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
        // Verify we didn't call native connect again
        verify(nativeInterface, never()).connect(device)
    }

    @Test
    fun disconnect_whenConnected_transitionsToDisconnecting() {
        transitionToConnected()

        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)

        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)
    }

    @Test
    fun remoteDisconnect_whenConnected_isDisconnected() {
        transitionToConnected()

        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        verify(nativeInterface, never()).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun disconnect_whenDisconnecting_doNothing() {
        transitionToConnected()
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT) // Enter Disconnecting
        clearInvocations(nativeInterface)

        // Send another disconnect
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)

        // Should not call native disconnect again
        verify(nativeInterface, never()).disconnect(device)
    }

    @Test
    fun outgoingConnect_whenDisconnecting_isDeferred() {
        // 1. Move to Disconnecting state
        transitionToConnected()
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // 2. User tries to Connect immediately (before disconnect finishes)
        // This message should be DEFERRED
        stateMachine.sendMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        looper.dispatchAll()

        // Ensure we haven't tried to connect yet (still disconnecting)
        verify(nativeInterface, never()).connect(device)

        // 3. Finish the Disconnection (Native callback)
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        // 4. Now the deferred CONNECT message should be processed automatically
        // State should transition: Disconnected -> Connecting
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)
        verify(nativeInterface).connect(device)
    }

    @Test
    fun timeout_whenDisconnecting_forceDisconnected() {
        transitionToConnected()
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // Simulate Timeout waiting for native disconnect callback
        looper.moveTimeForward(30_001)
        looper.dispatchAll()

        // Should be forced to Disconnected
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun isPendingReconnection_whenNoMessages_returnsFalse() {
        assertThat(stateMachine.isPendingReconnection()).isFalse()
    }

    @Test
    fun isPendingReconnection_whenConnectDeferred_returnsTrue() {
        transitionToConnected()
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)

        stateMachine.sendMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        looper.dispatchAll()

        assertThat(stateMachine.isPendingReconnection()).isTrue()
    }

    @Test
    fun dump_doesNotCrash() {
        transitionToConnected()
        stateMachine.dump(StringBuilder())
    }

    @Test
    fun stackEvents_whenConnected_updatesProperties() {
        transitionToConnected()

        stateMachine.onStatusFlags(10)
        assertThat(stateMachine.statusFlags).isEqualTo(10)

        val callsArray = arrayOf(CcpCall(1, 2, 3, "uri", "name"))
        stateMachine.onCallState(callsArray)
        assertThat(stateMachine.calls).hasSize(1)
        assertThat(stateMachine.calls[1]).isEqualTo(callsArray[0])

        stateMachine.onBearerProviderName("TestProvider")
        assertThat(stateMachine.bearerProviderName).isEqualTo("TestProvider")

        stateMachine.onBearerTechnology(3)
        assertThat(stateMachine.bearerTechnology).isEqualTo(3)

        stateMachine.onOpcodesSupportedChanged(5)
        assertThat(stateMachine.supportedOpcodes).isEqualTo(5)

        stateMachine.onBearerUriSchemesSupportedChanged("tel")
        assertThat(stateMachine.bearerUriSchemesSupported).isEqualTo("tel")

        stateMachine.onBearerSignalStrength(4)
        assertThat(stateMachine.bearerSignalStrength).isEqualTo(4)
    }

    @Test
    fun stackEvents_whenDisconnected_doesNotUpdateProperties() {
        // Initially disconnected
        stateMachine.onStatusFlags(10)
        assertThat(stateMachine.statusFlags).isNull()

        val callsArray = arrayOf(CcpCall(1, 2, 3, "uri", "name"))
        stateMachine.onCallState(callsArray)
        assertThat(stateMachine.calls).isEmpty()
    }

    @Test
    fun isPendingReconnection_inDisconnectedState_withPendingConnect_returnsTrue() {
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)

        // Queue CONNECT message without dispatching to looper yet
        stateMachine.sendMessage(CcpClientStateMachine.MESSAGE_CONNECT)

        // hasMessages(MESSAGE_CONNECT) is true, so isPendingReconnection should return true
        assertThat(stateMachine.isPendingReconnection()).isTrue()

        // Now dispatch message, transitioning to Connecting state
        looper.dispatchAll()
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)
        // Message processed, queue empty -> returns false
        assertThat(stateMachine.isPendingReconnection()).isFalse()
    }

    @Test
    fun isPendingReconnection_inConnectingState_returnsFalse() {
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)

        assertThat(stateMachine.isPendingReconnection()).isFalse()
    }

    @Test
    fun isPendingReconnection_inConnectedState_returnsFalse() {
        transitionToConnected()
        assertThat(stateMachine.isPendingReconnection()).isFalse()
    }

    @Test
    fun isPendingReconnection_inDisconnectingState_whenDisconnectRequested_clearsDeferredConnect() {
        transitionToConnected()
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // Schedule connect while disconnecting (deferred)
        stateMachine.sendMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        looper.dispatchAll()
        assertThat(stateMachine.isPendingReconnection()).isTrue()

        // User issues an explicit disconnect while disconnecting
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)

        // The deferred connect should be canceled, isPendingReconnection becomes false
        assertThat(stateMachine.isPendingReconnection()).isFalse()
    }

    @Test
    fun isPendingReconnection_transitionFromDisconnectingToDisconnected_maintainsPendingReconnection() {
        transitionToConnected()
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_DISCONNECT)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // Schedule connect while disconnecting
        stateMachine.sendMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        looper.dispatchAll()
        assertThat(stateMachine.isPendingReconnection()).isTrue()

        // Remote disconnect occurs
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        // Deferred message processed -> transition to Disconnected, then immediately to Connecting
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)
        verify(nativeInterface).connect(device)
    }

    @Test
    fun edgeCase_staleDataPersistsAfterDisconnect() {
        transitionToConnected()

        // Populate call and bearer properties
        stateMachine.onStatusFlags(15)
        stateMachine.onBearerProviderName("TestCarrier")
        stateMachine.onBearerTechnology(2)
        stateMachine.onOpcodesSupportedChanged(31)
        stateMachine.onBearerUriSchemesSupportedChanged("tel;skype")
        stateMachine.onBearerSignalStrength(5)
        val callsArray = arrayOf(CcpCall(1, 2, 0, "tel:12345", "Alice"))
        stateMachine.onCallState(callsArray)

        // Verify connected state holds data
        assertThat(stateMachine.calls).hasSize(1)
        assertThat(stateMachine.bearerProviderName).isEqualTo("TestCarrier")
        assertThat(stateMachine.statusFlags).isEqualTo(15)

        // Device disconnects
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)

        // Verify CcpClientStateMachine clears calls and bearer fields when entering Disconnected
        // state
        val callsStillPresent = stateMachine.calls.isNotEmpty()
        val bearerNameStillPresent = stateMachine.bearerProviderName != null

        assertThat(callsStillPresent).isFalse()
        assertThat(bearerNameStillPresent).isFalse()
    }

    private fun transitionToConnected() {
        sendAndDispatchMessage(CcpClientStateMachine.MESSAGE_CONNECT)
        sendAndDispatchMessage(
            CcpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
        clearInvocations(nativeInterface) // Reset mocks for clean state
    }

    private fun sendAndDispatchMessage(what: Int) {
        stateMachine.sendMessage(what)
        looper.dispatchAll()
    }

    private fun sendAndDispatchMessage(what: Int, arg1: Int) {
        stateMachine.sendMessage(what, arg1)
        looper.dispatchAll()
    }

    private fun sendAndDispatchMessage(what: Int, obj: Any) {
        stateMachine.sendMessage(what, obj)
        looper.dispatchAll()
    }
}
