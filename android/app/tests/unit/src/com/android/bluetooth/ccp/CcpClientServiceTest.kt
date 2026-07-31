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
import android.bluetooth.BluetoothProfile
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils
import com.android.bluetooth.btservice.AdapterService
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
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class CcpClientServiceTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var nativeInterface: CcpClientNativeInterface

    private lateinit var service: CcpClientService
    private lateinit var looper: TestLooper

    private val device = TestUtils.getTestDevice(0)

    @Before
    fun setUp() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(any())
        doReturn(BluetoothProfile.CONNECTION_POLICY_ALLOWED)
            .whenever(adapterService)
            .getProfileConnectionPolicy(any(), any())

        looper = TestLooper()
        service = CcpClientService(adapterService, looper.looper, nativeInterface)
        service.isAvailable = true
    }

    @After
    fun tearDown() {
        service.cleanup()
    }

    @Test
    fun init() {
        verify(nativeInterface).init()
    }

    @Test
    fun cleanup() {
        service.cleanup()
        verify(nativeInterface).cleanup()
    }

    @Test
    fun connect() {
        assertThat(service.getConnectionState(device))
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTED)

        assertThat(service.connect(device)).isTrue()
        looper.dispatchAll()

        verify(nativeInterface).connect(device)
        assertThat(service.getConnectionState(device)).isEqualTo(BluetoothProfile.STATE_CONNECTING)
    }

    @Test
    fun disconnect() {
        service.connect(device)
        looper.dispatchAll()

        assertThat(service.disconnect(device)).isTrue()
        looper.dispatchAll()

        verify(nativeInterface).disconnect(device)
    }

    @Test
    fun setConnectionPolicy_allowed_connects() {
        assertThat(service.setConnectionPolicy(device, BluetoothProfile.CONNECTION_POLICY_ALLOWED))
            .isTrue()

        verify(adapterService)
            .setProfileConnectionPolicy(
                device,
                BluetoothProfile.CCP_CLIENT,
                BluetoothProfile.CONNECTION_POLICY_ALLOWED,
            )

        looper.dispatchAll()
        verify(nativeInterface).connect(device)
    }

    @Test
    fun setConnectionPolicy_forbidden_disconnects() {
        service.connect(device)
        looper.dispatchAll()

        assertThat(
                service.setConnectionPolicy(device, BluetoothProfile.CONNECTION_POLICY_FORBIDDEN)
            )
            .isTrue()

        verify(adapterService)
            .setProfileConnectionPolicy(
                device,
                BluetoothProfile.CCP_CLIENT,
                BluetoothProfile.CONNECTION_POLICY_FORBIDDEN,
            )

        looper.dispatchAll()
        verify(nativeInterface).disconnect(device)
    }

    @Test
    fun bondStateChanged_unbond_disconnects() {
        service.connect(device)
        looper.dispatchAll()

        service.handleBondStateChanged(
            device,
            BluetoothDevice.BOND_BONDED,
            BluetoothDevice.BOND_NONE,
            BluetoothDevice.TRANSPORT_AUTO,
        )
        looper.dispatchAll()

        verify(nativeInterface).disconnect(device)
    }

    @Test
    fun getOrCreateStateMachine_returnsSameInstance() {
        val sm1 = service.getOrCreateStateMachine(device)
        val sm2 = service.getOrCreateStateMachine(device)
        assertThat(sm1).isSameInstanceAs(sm2)
    }

    @Test
    fun connectionStateChanged_toDisconnected_removesStateMachine() {
        service.connect(device)
        looper.dispatchAll()
        val sm = service.getOrCreateStateMachine(device)
        assertThat(service.getConnectionState(device)).isEqualTo(BluetoothProfile.STATE_CONNECTING)

        sm.onConnectionStateChanged(BluetoothProfile.STATE_DISCONNECTED)
        looper.dispatchAll()

        assertThat(service.getConnectionState(device))
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun connectionStateChanged_toDisconnected_whenPendingReconnection_doesNotRemoveStateMachine() {
        service.connect(device)
        looper.dispatchAll()
        val sm = service.getOrCreateStateMachine(device)

        // Transition SM to Connected state
        sm.onConnectionStateChanged(BluetoothProfile.STATE_CONNECTED)
        looper.dispatchAll()
        assertThat(sm.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)

        // Transition SM to Disconnecting state
        service.disconnect(device)
        looper.dispatchAll()
        assertThat(sm.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // Request connect while Disconnecting to defer MESSAGE_CONNECT
        service.connect(device)
        looper.dispatchAll()
        assertThat(sm.isPendingReconnection()).isTrue()

        // Transition SM to Disconnected state
        sm.onConnectionStateChanged(BluetoothProfile.STATE_DISCONNECTED)
        looper.dispatchAll()

        // SM should NOT be removed because reconnection is pending
        assertThat(service.getOrCreateStateMachine(device)).isSameInstanceAs(sm)
    }

    @Test
    fun connectionStateChanged_toDisconnected_whenStateNotDisconnected_doesNotRemoveStateMachine() {
        service.connect(device)
        looper.dispatchAll()
        val sm = service.getOrCreateStateMachine(device)

        service.connectionStateChanged(
            device,
            BluetoothProfile.STATE_CONNECTING,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        sm.onConnectionStateChanged(BluetoothProfile.STATE_CONNECTED)
        looper.dispatchAll()

        assertThat(service.getOrCreateStateMachine(device)).isSameInstanceAs(sm)
    }

    @Test
    fun connectionStateChanged_toDisconnected_whenNotPendingReconnection_removesStateMachine() {
        service.connect(device)
        looper.dispatchAll()
        val sm = service.getOrCreateStateMachine(device)
        assertThat(sm.isPendingReconnection()).isFalse()

        // Notify state machine of disconnection to transition sm to Disconnected state
        sm.onConnectionStateChanged(BluetoothProfile.STATE_DISCONNECTED)
        looper.dispatchAll()

        val newSm = service.getOrCreateStateMachine(device)
        assertThat(newSm).isNotSameInstanceAs(sm)
        assertThat(service.getConnectionState(device))
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun connectionStateChanged_toConnected_doesNotRemoveStateMachine() {
        val sm = service.getOrCreateStateMachine(device)

        service.connectionStateChanged(
            device,
            BluetoothProfile.STATE_CONNECTING,
            BluetoothProfile.STATE_CONNECTED,
        )
        looper.dispatchAll()

        assertThat(service.getOrCreateStateMachine(device)).isSameInstanceAs(sm)
    }

    @Test
    fun connectionStateChanged_toConnecting_doesNotRemoveStateMachine() {
        val sm = service.getOrCreateStateMachine(device)

        service.connectionStateChanged(
            device,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTING,
        )
        looper.dispatchAll()

        assertThat(service.getOrCreateStateMachine(device)).isSameInstanceAs(sm)
    }

    @Test
    fun connectionStateChanged_toDisconnecting_doesNotRemoveStateMachine() {
        service.connect(device)
        looper.dispatchAll()
        val sm = service.getOrCreateStateMachine(device)

        service.connectionStateChanged(
            device,
            BluetoothProfile.STATE_CONNECTED,
            BluetoothProfile.STATE_DISCONNECTING,
        )
        looper.dispatchAll()

        assertThat(service.getOrCreateStateMachine(device)).isSameInstanceAs(sm)
    }

    @Test
    fun dump() {
        val sb = StringBuilder()
        service.dump(sb)
        assertThat(sb.toString()).isNotNull()
    }
}
