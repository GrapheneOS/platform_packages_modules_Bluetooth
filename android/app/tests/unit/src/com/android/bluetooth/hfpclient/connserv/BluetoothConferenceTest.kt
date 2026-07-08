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

package com.android.bluetooth.hfpclient

import android.bluetooth.BluetoothDevice
import android.telecom.Connection
import android.telecom.PhoneAccountHandle
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.call_audio.sink.Call
import com.android.bluetooth.call_audio.sink.ConferenceCall
import com.android.bluetooth.call_audio.sink.DirectCall
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.UUID
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.mockito.stubbing.Answer

/** Test cases for {@link BluetoothConference}. */
@RunWith(BluetoothTestRunner::class)
class BluetoothConferenceTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var mockConferenceCall: ConferenceCall
    @Mock private lateinit var mockPhoneAccountHandle: PhoneAccountHandle

    private val uuid: UUID = UUID.randomUUID()
    private val device: BluetoothDevice = getTestDevice("01:23:45:67:89:AB")
    private lateinit var bluetoothConference: BluetoothConference

    @Before
    fun setUp() {
        doReturn(Call.State.ACTIVE).whenever(mockConferenceCall).state
        doReturn(uuid).whenever(mockConferenceCall).uuid
        doReturn(-2).whenever(mockConferenceCall).protocolId
        doReturn(true).whenever(mockConferenceCall).supportsFeature(Call.Feature.MANAGE_CONFERENCE)

        bluetoothConference =
            BluetoothConference(device, mockPhoneAccountHandle, mockConferenceCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Constructor & Initialization
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testConstructor_validParameters_setsProperties() {
        assertThat(bluetoothConference.device).isEqualTo(device)
        assertThat(bluetoothConference.getUUID()).isEqualTo(uuid)
        assertThat(bluetoothConference.state).isEqualTo(Connection.STATE_ACTIVE)
        assertThat(
                bluetoothConference.connectionCapabilities and
                    Connection.CAPABILITY_MANAGE_CONFERENCE
            )
            .isEqualTo(Connection.CAPABILITY_MANAGE_CONFERENCE)
        assertThat(bluetoothConference.isAssociated()).isFalse()
    }

    // ---------------------------------------------------------------------------------------------
    // Telecom Association State
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testSetAssociated_toTrue_isAssociatedIsTrue() {
        assertThat(bluetoothConference.isAssociated()).isFalse()
        bluetoothConference.onAssociated()
        assertThat(bluetoothConference.isAssociated()).isTrue()
    }

    // ---------------------------------------------------------------------------------------------
    // State Mapping
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testOnConferenceUpdated_activeState_setsActive() {
        doReturn(Call.State.ACTIVE).whenever(mockConferenceCall).state
        bluetoothConference.onConferenceUpdated(mockConferenceCall)
        assertThat(bluetoothConference.state).isEqualTo(Connection.STATE_ACTIVE)
    }

    @Test
    fun testOnConferenceUpdated_heldState_setsOnHold() {
        doReturn(Call.State.HELD).whenever(mockConferenceCall).state
        bluetoothConference.onConferenceUpdated(mockConferenceCall)
        assertThat(bluetoothConference.state).isEqualTo(Connection.STATE_HOLDING)
    }

    @Test
    fun testOnConferenceUpdated_manageConferenceFeatureSupported_setsManageConferenceCapability() {
        doReturn(true).whenever(mockConferenceCall).supportsFeature(Call.Feature.MANAGE_CONFERENCE)
        bluetoothConference.onConferenceUpdated(mockConferenceCall)
        assertThat(
                bluetoothConference.connectionCapabilities and
                    Connection.CAPABILITY_MANAGE_CONFERENCE
            )
            .isEqualTo(Connection.CAPABILITY_MANAGE_CONFERENCE)
    }

    @Test
    fun testOnConferenceUpdated_manageConferenceFeatureChangedToUnsupported_featuresUpdated() {
        doReturn(false).whenever(mockConferenceCall).supportsFeature(Call.Feature.MANAGE_CONFERENCE)
        bluetoothConference.onConferenceUpdated(mockConferenceCall)
        assertThat(
                bluetoothConference.connectionCapabilities and
                    Connection.CAPABILITY_MANAGE_CONFERENCE
            )
            .isEqualTo(0)
    }

    // ---------------------------------------------------------------------------------------------
    // Telecom Callbacks (Delegation)
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testOnDisconnect_delegatesToConferenceCall() {
        bluetoothConference.onDisconnect()
        verify(mockConferenceCall).terminate()
    }

    @Test
    fun testOnMerge_delegatesToConferenceCall() {
        val mockConnection = mock<BluetoothConnection>()
        val mockCall = mock<DirectCall>()
        doReturn(mockCall).whenever(mockConnection).getCall()

        bluetoothConference.onMerge(mockConnection)
        verify(mockConferenceCall).merge(mockCall)
    }

    @Test
    fun testOnSeparate_delegatesToConferenceCall() {
        val mockConnection = mock<BluetoothConnection>()
        val mockCall = mock<DirectCall>()
        doReturn(mockCall).whenever(mockConnection).getCall()

        bluetoothConference.onSeparate(mockConnection)
        verify(mockConferenceCall).separate(mockCall)
    }

    @Test
    fun testOnHold_delegatesToConferenceCall() {
        bluetoothConference.onHold()
        verify(mockConferenceCall).hold()
    }

    @Test
    fun testOnUnhold_delegatesToConferenceCall() {
        bluetoothConference.onUnhold()
        verify(mockConferenceCall).unhold()
    }

    @Test
    fun testOnPlayDtmfTone_delegatesToConferenceCall() {
        val c = '1'
        bluetoothConference.onPlayDtmfTone(c)
        verify(mockConferenceCall).sendDtmf(c.code.toByte())
    }

    // ---------------------------------------------------------------------------------------------
    // Connection Management
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testSetConferencedCalls_updatesConnections() {
        // When adding a Connection to a Conference, the Conference base implementation calls to
        // Connection#setConference(), requiring it to return true before adding it to the list of
        // Children calls. The default return value of a boolean method from mockito is false though
        // Connection#setConference() is @hide public final. While Bluetooth's version of Mockito
        // can mock final things, it can't mock @hide symbols that have been removed from what its
        // linking against. So we use this nasty hack to be able to test at all, making it return
        // true
        val connAnswer = Answer { invocation ->
            if (invocation.method.name == "setConference") {
                true
            } else {
                Mockito.RETURNS_DEFAULTS.answer(invocation)
            }
        }
        val conn1 = mock<BluetoothConnection>(defaultAnswer = connAnswer)
        val conn2 = mock<BluetoothConnection>(defaultAnswer = connAnswer)

        // Initial set
        bluetoothConference.setConferencedCalls(listOf(conn1))
        assertThat(bluetoothConference.connections).containsExactly(conn1)

        // Update set (remove conn1, add conn2)
        bluetoothConference.setConferencedCalls(listOf(conn2))
        assertThat(bluetoothConference.connections).containsExactly(conn2)
    }
}
