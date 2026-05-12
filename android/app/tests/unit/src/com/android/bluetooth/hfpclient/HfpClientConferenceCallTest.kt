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
import com.android.bluetooth.TestUtils.getRealDevice
import com.android.bluetooth.call_audio.sink.Call
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ACTIVE
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ALERTING
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_DIALING
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_INCOMING
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_TERMINATED
import com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_WAITING
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.verify
import org.mockito.kotlin.never

@RunWith(BluetoothTestRunner::class)
class HfpClientConferenceCallTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var mockStateMachine: HeadsetClientStateMachine

    private val device: BluetoothDevice = getRealDevice("01:23:45:67:89:AB")

    private lateinit var conferenceCall: HfpClientConferenceCall

    @Before
    fun setUp() {
        conferenceCall =
            HfpClientConferenceCall(device, -2, CALL_STATE_ACTIVE, true, mockStateMachine)
    }

    // ---------------------------------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testInit_basicConference_deviceIdStateAndFeatureSet() {
        assertThat(conferenceCall.device).isEqualTo(device)
        assertThat(conferenceCall.protocolId).isEqualTo(-2)
        assertThat(conferenceCall.state).isEqualTo(Call.State.ACTIVE)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_ACTIVE)
        assertThat(conferenceCall.audioRoute).isEqualTo(Call.AudioRoute.NONE)
        assertThat(conferenceCall.supportsFeature(Call.Feature.SUPPORTS_HOLD)).isTrue()
        assertThat(conferenceCall.supportsFeature(Call.Feature.MANAGE_CONFERENCE)).isTrue()
        assertThat(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun testInit_withNonActiveState_stateSet() {
        val call = HfpClientConferenceCall(device, -2, CALL_STATE_HELD, false, mockStateMachine)
        assertThat(call.state).isEqualTo(Call.State.HELD)
        assertThat(call.hfpState).isEqualTo(CALL_STATE_HELD)
    }

    @Test
    fun testInit_withInBandRingFalse_inBandRingFeatureUnsupported() {
        val call = HfpClientConferenceCall(device, -2, CALL_STATE_ACTIVE, false, mockStateMachine)
        assertThat(call.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    // features

    @Test
    fun testSetFeature_setInBandRingFalse_inBandRingFeatureUnsupported() {
        assertThat(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, false)
        assertThat(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    // set HFP State -> get HFP State

    @Test
    fun testSetHfpState_toActive_setsStateActive() {
        conferenceCall.hfpState = CALL_STATE_ACTIVE
        assertThat(conferenceCall.state).isEqualTo(Call.State.ACTIVE)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_ACTIVE)
    }

    @Test
    fun testSetHfpState_toHeldByRespHold_setsStateHeldAndHeldByResponseAndHoldTrue() {
        conferenceCall.hfpState = CALL_STATE_HELD_BY_RESP_HOLD
        assertThat(conferenceCall.state).isEqualTo(Call.State.HELD)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_HELD_BY_RESP_HOLD)
    }

    @Test
    fun testSetHfpState_toHeld_setsStateHeld() {
        conferenceCall.hfpState = CALL_STATE_HELD
        assertThat(conferenceCall.state).isEqualTo(Call.State.HELD)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_HELD)
    }

    @Test
    fun testSetHfpState_toDialing_setsStateDialing() {
        conferenceCall.hfpState = CALL_STATE_DIALING
        assertThat(conferenceCall.state).isEqualTo(Call.State.DIALING)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_DIALING)
    }

    @Test
    fun testSetHfpState_toAlerting_setsStateAlerting() {
        conferenceCall.hfpState = CALL_STATE_ALERTING
        assertThat(conferenceCall.state).isEqualTo(Call.State.ALERTING)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_ALERTING)
    }

    @Test
    fun testSetHfpState_toIncoming_setsStateIncoming() {
        conferenceCall.hfpState = CALL_STATE_INCOMING
        assertThat(conferenceCall.state).isEqualTo(Call.State.INCOMING)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_INCOMING)
    }

    @Test
    fun testSetHfpState_toWaiting_setsStateWaiting() {
        conferenceCall.hfpState = CALL_STATE_WAITING
        assertThat(conferenceCall.state).isEqualTo(Call.State.WAITING)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_WAITING)
    }

    @Test
    fun testSetHfpState_toUnknownState_setsStateTerminated() {
        conferenceCall.hfpState = 999 // Unknown state
        assertThat(conferenceCall.state).isEqualTo(Call.State.TERMINATED)
        assertThat(conferenceCall.hfpState).isEqualTo(CALL_STATE_TERMINATED)
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Members Management
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testAddCall_oneCall_callAddedAndParentSet() {
        val call = TestCall(device, 1)
        conferenceCall.addCall(call)
        assertThat(conferenceCall.getConferencedCalls()).contains(call)
        assertThat(call.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun testAddCall_manyCalls_callsAddedAndParentsSet() {
        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        val call3 = TestCall(device, 3)

        conferenceCall.addCall(call1)
        conferenceCall.addCall(call2)
        conferenceCall.addCall(call3)

        assertThat(conferenceCall.getConferencedCalls()).containsExactly(call1, call2, call3)
        assertThat(call1.parent).isEqualTo(conferenceCall)
        assertThat(call2.parent).isEqualTo(conferenceCall)
        assertThat(call3.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun testAddCall_alreadyAdded_noOp() {
        val call = TestCall(device, 1)
        conferenceCall.addCall(call)
        assertThat(conferenceCall.getConferencedCalls()).containsExactly(call)

        conferenceCall.addCall(call)
        assertThat(conferenceCall.getConferencedCalls()).containsExactly(call)
        assertThat(call.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun testRemoveCall_existingCall_callRemovedAndParentCleared() {
        val call = TestCall(device, 1)
        conferenceCall.addCall(call)
        assertThat(conferenceCall.getConferencedCalls()).contains(call)

        conferenceCall.removeCall(call)
        assertThat(conferenceCall.getConferencedCalls()).doesNotContain(call)
        assertThat(call.parent).isNull()
    }

    @Test
    fun testRemoveCall_nonExistentCall_noChange() {
        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        conferenceCall.addCall(call1)

        conferenceCall.removeCall(call2)
        assertThat(conferenceCall.getConferencedCalls()).containsExactly(call1)
        assertThat(call1.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun testSetConferencedCalls_callsReplacedAndParentsUpdated() {
        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        val call3 = TestCall(device, 3)

        val oldCalls = listOf(call1, call3)
        conferenceCall.setConferencedCalls(oldCalls)
        assertThat(conferenceCall.getConferencedCalls()).containsExactly(call1, call3)

        val newCalls = listOf(call2, call3)
        conferenceCall.setConferencedCalls(newCalls)

        assertThat(conferenceCall.getConferencedCalls()).containsExactly(call2, call3)
        assertThat(call1.parent).isNull()
        assertThat(call2.parent).isEqualTo(conferenceCall)
        assertThat(call3.parent).isEqualTo(conferenceCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Conferenceable Calls
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testGetConferenceableCalls_noCallsAdded_returnsEmptyList() {
        assertThat(conferenceCall.getConferenceableCalls()).isEmpty()
    }

    @Test
    fun testSetConferenceableCalls_callsAdded_returnsSameCalls() {
        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        val calls = listOf(call1, call2)

        conferenceCall.setConferenceableCalls(calls)

        assertThat(conferenceCall.getConferenceableCalls()).isEqualTo(calls)
    }

    @Test
    fun testSetConferenceableCalls_toEmptySet_returnsEmptyList() {
        val call = TestCall(device, 1)
        conferenceCall.setConferenceableCalls(listOf(call))
        assertThat(conferenceCall.getConferenceableCalls()).isNotEmpty()

        conferenceCall.setConferenceableCalls(emptyList())

        assertThat(conferenceCall.getConferenceableCalls()).isEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Controls
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testSendDtmf_withValidCode_callsStateMachineSendDtmf() {
        val code: Byte = 1
        conferenceCall.sendDtmf(code)
        verify(mockStateMachine).sendDtmf(code)
    }

    @Test
    fun testTerminate_default_callsStateMachineTerminateCall() {
        conferenceCall.terminate()
        verify(mockStateMachine).terminateCall(conferenceCall.uuid)
    }

    @Test
    fun testHold_default_callsStateMachineHoldCall() {
        conferenceCall.hold()
        verify(mockStateMachine).holdCall()
    }

    @Test
    fun testUnhold_default_callsStateMachineAcceptCallWithHold() {
        conferenceCall.unhold()
        verify(mockStateMachine).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_HOLD)
    }

    @Test
    fun testMerge_withActiveCallWhileHeld_callsStateMachineMergeCall() {
        val call = TestCall(device, 2)
        call.state = Call.State.ACTIVE
        conferenceCall.hfpState = CALL_STATE_HELD
        conferenceCall.merge(call)
        verify(mockStateMachine).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_NONE)
    }

    @Test
    fun testMerge_withHeldCallWhileActive_callsStateMachineMergeCall() {
        val call = TestCall(device, 2)
        call.state = Call.State.HELD
        conferenceCall.hfpState = CALL_STATE_ACTIVE
        conferenceCall.merge(call)
        verify(mockStateMachine).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_NONE)
    }

    @Test
    fun testMerge_withActiveCallWhileActive_doesNotCallStateMachineMergeCall() {
        val call = TestCall(device, 2)
        call.state = Call.State.ACTIVE
        conferenceCall.hfpState = CALL_STATE_ACTIVE
        conferenceCall.merge(call)
        verify(mockStateMachine, never()).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_NONE)
    }

    @Test
    fun testMerge_withHeldCallWhileHeld_doesNotCallStateMachineMergeCall() {
        val call = TestCall(device, 2)
        call.state = Call.State.HELD
        conferenceCall.hfpState = CALL_STATE_HELD
        conferenceCall.merge(call)
        verify(mockStateMachine, never()).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_NONE)
    }

    @Test
    fun testSeparate_withValidCall_callsStateMachineEnterPrivateMode() {
        val call = TestCall(device, 2)
        conferenceCall.separate(call)
        verify(mockStateMachine).enterPrivateMode(call.protocolId)
    }

    // ---------------------------------------------------------------------------------------------
    // Audio Route Management
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testSetAudioRoute_toLocal_audioRouteIsLocal() {
        conferenceCall.audioRoute = Call.AudioRoute.LOCAL
        assertThat(conferenceCall.audioRoute).isEqualTo(Call.AudioRoute.LOCAL)
    }

    @Test
    fun testSetAudioRoute_toRemote_audioRouteIsRemote() {
        conferenceCall.audioRoute = Call.AudioRoute.REMOTE
        assertThat(conferenceCall.audioRoute).isEqualTo(Call.AudioRoute.REMOTE)
    }

    @Test
    fun testRequestAudioRoute_toRemote_callsStateMachineDisconnectAudio() {
        conferenceCall.requestAudioRoute(Call.AudioRoute.REMOTE)
        verify(mockStateMachine).disconnectAudio()
    }

    @Test
    fun testRequestAudioRoute_toLocal_callsStateMachineConnectAudio() {
        conferenceCall.requestAudioRoute(Call.AudioRoute.LOCAL)
        verify(mockStateMachine).connectAudio()
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testToString_default_returnsNotEmptyString() {
        assertThat(conferenceCall.toString()).isNotEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private inner class TestCall(device: BluetoothDevice, protocol: Int) : Call(device, protocol) {
        // Just for conferenceable calls. We don't need anything here.
    }
}
