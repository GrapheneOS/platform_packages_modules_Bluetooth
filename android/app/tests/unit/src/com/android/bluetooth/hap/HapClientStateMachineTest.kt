/*
 * Copyright (C) 2026 The Android Open Source Project
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

package com.android.bluetooth.hap

import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothHapClient.ACTION_HAP_CONNECTION_STATE_CHANGED
import android.bluetooth.BluetoothProfile.EXTRA_PREVIOUS_STATE
import android.bluetooth.BluetoothProfile.EXTRA_STATE
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_CONNECTING
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTED
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTING
import android.content.Intent
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.espresso.intent.matcher.IntentMatchers.hasExtra
import androidx.test.espresso.intent.matcher.IntentMatchers.hasExtraWithKey
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestLooper
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.hap.HapClientStateMachine.CONNECT_TIMEOUT
import com.android.bluetooth.hap.HapClientStateMachine.MESSAGE_CONNECT
import com.android.bluetooth.hap.HapClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED
import com.android.bluetooth.hap.HapClientStateMachine.MESSAGE_DISCONNECT
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.hamcrest.CoreMatchers.not
import org.hamcrest.Matcher
import org.hamcrest.core.AllOf
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.hamcrest.MockitoHamcrest
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.inOrder
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [HapClientStateMachine]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class HapClientStateMachineTest {
    @get:Rule val setFlagsRule = SetFlagsRule()

    private val adapterService = mock<AdapterService>()
    private val nativeInterface =
        mock<HapClientNativeInterface> {
            on { connectHapClient(any()) } doReturn true
            on { disconnectHapClient(any()) } doReturn true
        }
    private val service =
        mock<HapClientService> {
            on { adapterService } doReturn adapterService
            on { okToConnect(any()) } doReturn true
            on { baseContext } doReturn this.mock
        }

    private val device = getTestDevice(23)
    private val inOrder = inOrder(service)
    private val looper = TestLooper()
    private val stateMachine =
        HapClientStateMachine(service, device, nativeInterface, looper.looper)

    @Test
    fun initialState_isDisconnected() {
        assertThat(stateMachine.connectionState).isEqualTo(STATE_DISCONNECTED)
    }

    @Test
    fun incomingConnect_whenNotOkToConnect_isRejected() {
        doReturn(false).whenever(service).okToConnect(any())

        generateUnexpectedConnectionMessageFromNative(STATE_CONNECTED)

        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
        assertThat(looper.nextMessage()).isNull()
    }

    @Test
    fun incomingConnect_whenOkToConnect_isConnected() {
        generateConnectionMessageFromNative(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        generateConnectionMessageFromNative(STATE_CONNECTED, STATE_CONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connected::class.java)
    }

    @Test
    fun outgoingConnect_whenTimeOut_isDisconnectedAndInAcceptList() {
        sendAndDispatchMessage(MESSAGE_CONNECT)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        looper.moveTimeForward(CONNECT_TIMEOUT.toMillis())
        looper.dispatchAll()

        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_CONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
    }

    @Test
    fun connect_whenConnecting_connectionTimeout() {
        sendAndDispatchMessage(MESSAGE_CONNECT)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        sendAndDispatchMessage(MESSAGE_CONNECT)
        looper.moveTimeForward(CONNECT_TIMEOUT.toMillis())
        looper.dispatchAll()

        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_CONNECTING)
    }

    @Test
    fun incomingConnect_whenTimeOut_isDisconnectedAndInAcceptList() {
        generateConnectionMessageFromNative(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        looper.moveTimeForward(CONNECT_TIMEOUT.toMillis())
        looper.dispatchAll()

        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_CONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
    }

    @Test
    fun disconnect_whenDisconnected_callNativeDisconnect() {
        stateMachine.sendMessage(MESSAGE_DISCONNECT)
        looper.dispatchAll()

        verify(nativeInterface).disconnectHapClient(any())
    }

    @Test
    fun timeout_whenOutgoingConnect_isDisconnected() {
        sendAndDispatchMessage(MESSAGE_CONNECT)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        looper.moveTimeForward(CONNECT_TIMEOUT.toMillis())
        looper.dispatchAll()

        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_CONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
    }

    @Test
    fun disconnect_whenConnecting_isDisconnected() {
        sendAndDispatchMessage(MESSAGE_CONNECT)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        sendAndDispatchMessage(MESSAGE_DISCONNECT)
        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_CONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
    }

    @Test
    fun remoteToggleDisconnect_whenConnecting_isDisconnected() {
        sendAndDispatchMessage(MESSAGE_CONNECT)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Connecting::class.java)

        generateConnectionMessageFromNative(STATE_DISCONNECTING, STATE_CONNECTING)
        generateConnectionMessageFromNative(STATE_CONNECTING, STATE_DISCONNECTING)
        generateConnectionMessageFromNative(STATE_CONNECTED, STATE_CONNECTING)
        generateConnectionMessageFromNative(STATE_DISCONNECTING, STATE_CONNECTED)

        looper.moveTimeForward(CONNECT_TIMEOUT.toMillis())
        looper.dispatchAll()

        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_DISCONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
    }

    @Test
    fun timeout_whenOutgoingDisConnect_isDisconnected() {
        generateConnectionMessageFromNative(STATE_CONNECTING, STATE_DISCONNECTED)
        generateConnectionMessageFromNative(STATE_CONNECTED, STATE_CONNECTING)
        generateConnectionMessageFromNative(STATE_DISCONNECTING, STATE_CONNECTED)

        looper.moveTimeForward(CONNECT_TIMEOUT.toMillis())
        looper.dispatchAll()

        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_DISCONNECTING)
        assertThat(stateMachine.currentState)
            .isInstanceOf(HapClientStateMachine.Disconnected::class.java)
    }

    @Test
    fun incomingConnect_whenDisconnected_isConnected() {
        generateConnectionMessageFromNative(STATE_CONNECTED, STATE_DISCONNECTED)
        assertThat(stateMachine.connectionState).isEqualTo(STATE_CONNECTED)
    }

    @Test
    fun ignoreConnectState_onConnectingState() {
        generateConnectionMessageFromNative(STATE_CONNECTING, STATE_DISCONNECTED)

        /* Those 2 connects should be ignored */
        sendAndDispatchMessage(MESSAGE_CONNECT)
        sendAndDispatchMessage(MESSAGE_CONNECT)

        sendAndDispatchMessage(MESSAGE_DISCONNECT)
        verifyConnectionStateIntent(STATE_DISCONNECTED, STATE_CONNECTING)
    }

    @Test
    fun handleMultipleConnectDisconnect_onDisconnectingState() {
        generateConnectionMessageFromNative(STATE_CONNECTED, STATE_DISCONNECTED)

        sendAndDispatchMessage(MESSAGE_DISCONNECT)
        verifyConnectionStateIntent(STATE_DISCONNECTING, STATE_CONNECTED)
        assertThat(stateMachine.connectionState).isEqualTo(STATE_DISCONNECTING)

        /* While being in disconnecting state defer the Connect message */
        sendAndDispatchMessage(MESSAGE_CONNECT)
        /* This one will be ignored and previous Connect will be removed  */
        sendAndDispatchMessage(MESSAGE_DISCONNECT)

        /* Verify Connected and Disconnecting states  */
        generateConnectionMessageFromNative(STATE_DISCONNECTED, STATE_DISCONNECTING)
    }

    @Test
    @EnableFlags(Flags.FLAG_REPORT_LE_APPEARANCE_TO_APPS)
    fun incomingConnect_whenOkToConnect_isConnected_withLeAppearanceAndCod() {
        // Arrange properties
        doReturn(1234).whenever(adapterService).getRemoteLeAppearance(device)
        doReturn(BluetoothClass.Device.Major.UNCATEGORIZED)
            .whenever(adapterService)
            .getRemoteClass(device)

        // Act
        generateConnectionMessageFromNativeNoVerify(STATE_CONNECTING)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)

        generateConnectionMessageFromNativeNoVerify(STATE_CONNECTED)

        // Assert
        verifyIntentSent(
            hasAction(ACTION_HAP_CONNECTION_STATE_CHANGED),
            hasExtra(BluetoothDevice.EXTRA_DEVICE, device),
            hasExtra(EXTRA_STATE, STATE_CONNECTED),
            hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTING),
            hasExtra(
                BluetoothDevice.EXTRA_CLASS,
                BluetoothClass(BluetoothClass.Device.Major.UNCATEGORIZED),
            ),
            hasExtra(BluetoothDevice.EXTRA_LE_APPEARANCE, 1234),
        )
    }

    @Test
    @EnableFlags(Flags.FLAG_REPORT_LE_APPEARANCE_TO_APPS)
    fun incomingConnect_withZeroAppearanceAndCod_doesNotPutExtras() {
        doReturn(0).whenever(adapterService).getRemoteLeAppearance(device)
        doReturn(0).whenever(adapterService).getRemoteClass(device)

        // Act
        generateConnectionMessageFromNativeNoVerify(STATE_CONNECTING)
        verifyConnectionStateIntent(STATE_CONNECTING, STATE_DISCONNECTED)

        generateConnectionMessageFromNativeNoVerify(STATE_CONNECTED)

        // Assert
        verifyIntentSent(
            hasAction(ACTION_HAP_CONNECTION_STATE_CHANGED),
            hasExtra(BluetoothDevice.EXTRA_DEVICE, device),
            hasExtra(EXTRA_STATE, STATE_CONNECTED),
            hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTING),
            not(hasExtraWithKey(BluetoothDevice.EXTRA_LE_APPEARANCE)),
            not(hasExtraWithKey(BluetoothDevice.EXTRA_CLASS)),
        )
        assertThat(stateMachine.connectionState).isEqualTo(STATE_CONNECTED)
    }

    private fun sendAndDispatchMessage(what: Int) {
        stateMachine.sendMessage(what)
        looper.dispatchAll()
    }

    private fun verifyIntentSent(vararg matchers: Matcher<Intent>) =
        inOrder
            .verify(service)
            .sendBroadcastWithMultiplePermissions(
                MockitoHamcrest.argThat(AllOf.allOf(*matchers)),
                any(),
            )

    private fun verifyConnectionStateIntent(newState: Int, oldState: Int) {
        verifyIntentSent(
            hasAction(ACTION_HAP_CONNECTION_STATE_CHANGED),
            hasExtra(BluetoothDevice.EXTRA_DEVICE, device),
            hasExtra(EXTRA_STATE, newState),
            hasExtra(EXTRA_PREVIOUS_STATE, oldState),
        )
        assertThat(stateMachine.connectionState).isEqualTo(newState)
    }

    private fun generateConnectionMessageFromNativeNoVerify(newState: Int) {
        stateMachine.sendMessage(MESSAGE_CONNECTION_STATE_CHANGED, newState)
        looper.dispatchAll()
    }

    private fun generateConnectionMessageFromNative(newState: Int, oldState: Int) {
        generateConnectionMessageFromNativeNoVerify(newState)
        verifyConnectionStateIntent(newState, oldState)
    }

    private fun generateUnexpectedConnectionMessageFromNative(newConnectionState: Int) {
        stateMachine.sendMessage(MESSAGE_CONNECTION_STATE_CHANGED, newConnectionState)
        looper.dispatchAll()

        inOrder.verify(service, never()).sendBroadcast(any(), any(), any())
        inOrder.verify(service, never()).sendBroadcastMultiplePermissions(any(), any(), any())
    }
}
