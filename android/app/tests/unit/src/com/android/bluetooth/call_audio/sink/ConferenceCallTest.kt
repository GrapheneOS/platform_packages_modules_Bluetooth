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

package com.android.bluetooth.call_audio.sink

import android.bluetooth.BluetoothDevice
import com.android.bluetooth.TestUtils.getRealDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Expect
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(BluetoothTestRunner::class)
class ConferenceCallTest {

    @get:Rule val expect = Expect.create()

    private val device = getRealDevice("01:23:45:67:89:AB")
    private val protocolId = 1

    private val conferenceCall = TestConferenceCall(device, protocolId)

    private var lastCommand = Command.UNKNOWN
    private var lastDtmfChar: Byte = 0
    private var lastAudioRoute = Call.AudioRoute.NONE
    private var lastCallParameter: Call? = null

    // ---------------------------------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------------------------------

    @Test
    fun init_deviceAndProtocolSetAndConferencedCallsIsEmpty() {
        expect.that(conferenceCall.device).isEqualTo(device)
        expect.that(conferenceCall.protocolId).isEqualTo(protocolId)
        expect.that(conferenceCall.friendlyName).isEmpty()
        expect.that(conferenceCall.uri).isEmpty()
        expect.that(conferenceCall.getConferencedCalls()).isEmpty()
        expect.that(conferenceCall.getConferenceableCalls()).isEmpty()
        expect.that(conferenceCall.audioRoute).isEqualTo(Call.AudioRoute.NONE)
    }

    // ---------------------------------------------------------------------------------------------
    // Supported Features
    // ---------------------------------------------------------------------------------------------

    @Test
    fun setFeature_toSupported_featureSupported() {
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun setFeature_toUnsupportedFromSupported_featureNotSupported() {
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()

        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    @Test
    fun setFeature_toUnsupportedWhileAlreadyUnsupported_featureNotSupported() {
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    @Test
    fun setFeature_toSupportedWhileAlreadySupported_featureSupported() {
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, true)
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun setFeature_toUnSupportedWithOtherFeatureSupported_featuresSupportStateCorrect() {
        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, true)
        conferenceCall.setFeature(Call.Feature.HOLD, true)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
        expect.that(conferenceCall.supportsFeature(Call.Feature.HOLD)).isTrue()

        conferenceCall.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
        expect.that(conferenceCall.supportsFeature(Call.Feature.HOLD)).isTrue()
    }

    @Test
    fun supportsFeature_featureNotSupported_returnsFalse() {
        expect.that(conferenceCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    @Test
    fun getUuid_twoCallsHaveDifferentUuids() {
        val call1 = TestConferenceCall(device, protocolId)
        val call2 = TestConferenceCall(device, protocolId)
        expect.that(call1.uuid).isNotEqualTo(call2.uuid)
    }

    @Test
    fun setFriendlyName_friendlyNameSet() {
        expect.that(conferenceCall.friendlyName).isEmpty()
        conferenceCall.friendlyName = "test"
        expect.that(conferenceCall.friendlyName).isEqualTo("test")
    }

    @Test
    fun setState_toActive_stateActive() {
        expect.that(conferenceCall.state).isEqualTo(Call.State.UNKNOWN)
        conferenceCall.state = Call.State.ACTIVE
        expect.that(conferenceCall.state).isEqualTo(Call.State.ACTIVE)
    }

    @Test
    fun setUri_validUri_uriUpdated() {
        val uri = "tel:12345"
        conferenceCall.uri = uri
        expect.that(conferenceCall.uri).isEqualTo(uri)
    }

    @Test
    fun setParent_parentSet() {
        val parentCall = TestConferenceCall(device, protocolId)
        conferenceCall.parent = parentCall
        expect.that(conferenceCall.parent).isEqualTo(parentCall)
    }

    @Test
    fun getConferenceableCalls_noCallsAdded_returnsEmptyList() {
        expect.that(conferenceCall.getConferenceableCalls()).isEmpty()
    }

    @Test
    fun setConferenceableCalls_callsAdded_returnsSameCalls() {
        val conferenceableCall1 = TestCall(device, protocolId)
        val conferenceableCall2 = TestCall(device, protocolId)
        val calls = listOf(conferenceableCall1, conferenceableCall2)

        conferenceCall.setConferenceableCalls(calls)

        expect.that(conferenceCall.getConferenceableCalls()).isEqualTo(calls)
    }

    @Test
    fun setConferenceableCalls_toEmptySet_returnsEmptyList() {
        setConferenceableCalls_callsAdded_returnsSameCalls()

        conferenceCall.setConferenceableCalls(emptyList())

        expect.that(conferenceCall.getConferenceableCalls()).isEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Members Management
    // ---------------------------------------------------------------------------------------------

    @Test
    fun addCall_oneCall_callAddedAndParentSet() {
        val call = TestCall(device, protocolId)
        conferenceCall.addCall(call)
        expect.that(conferenceCall.getConferencedCalls()).contains(call)
        expect.that(call.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun addCall_manyCalls_callsAddedAndParentsSet() {
        val call1 = TestCall(device, protocolId)
        val call2 = TestCall(device, protocolId)
        val call3 = TestCall(device, protocolId)

        conferenceCall.addCall(call1)
        conferenceCall.addCall(call2)
        conferenceCall.addCall(call3)

        expect.that(conferenceCall.getConferencedCalls()).containsExactly(call1, call2, call3)
        expect.that(call1.parent).isEqualTo(conferenceCall)
        expect.that(call2.parent).isEqualTo(conferenceCall)
        expect.that(call3.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun removeCall_existingCall_callRemovedAndParentCleared() {
        val call = TestCall(device, protocolId)
        conferenceCall.addCall(call)
        expect.that(conferenceCall.getConferencedCalls()).contains(call)
        expect.that(call.parent).isEqualTo(conferenceCall)

        conferenceCall.removeCall(call)
        expect.that(conferenceCall.getConferencedCalls()).doesNotContain(call)
        expect.that(call.parent).isNull()
    }

    @Test
    fun removeCall_nonExistentCall_noChange() {
        val call1 = TestCall(device, protocolId)
        val call2 = TestCall(device, protocolId)
        conferenceCall.addCall(call1)
        expect.that(conferenceCall.getConferencedCalls()).contains(call1)
        expect.that(call1.parent).isEqualTo(conferenceCall)

        conferenceCall.removeCall(call2)
        expect.that(conferenceCall.getConferencedCalls()).doesNotContain(call2)
        expect.that(conferenceCall.getConferencedCalls()).contains(call1)
        expect.that(call1.parent).isEqualTo(conferenceCall)
    }

    @Test
    fun setConferencedCalls_callAddedCallRemovedCallRemains_callsReplacedAndParentsUpdated() {
        val call1 = TestCall(device, protocolId)
        val call2 = TestCall(device, protocolId)
        val call3 = TestCall(device, protocolId)

        val oldCalls = listOf(call1, call3)
        conferenceCall.setConferencedCalls(oldCalls)
        expect.that(conferenceCall.getConferencedCalls()).containsExactly(call1, call3)
        expect.that(call1.parent).isEqualTo(conferenceCall)
        expect.that(call3.parent).isEqualTo(conferenceCall)

        val newCalls = listOf(call2, call3)
        conferenceCall.setConferencedCalls(newCalls)

        expect.that(conferenceCall.getConferencedCalls()).containsExactly(call2, call3)
        expect.that(call1.parent).isNull()
        expect.that(call2.parent).isEqualTo(conferenceCall)
        expect.that(call3.parent).isEqualTo(conferenceCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Operations
    // ---------------------------------------------------------------------------------------------

    @Test
    fun sendDtmf_anyChar_commandRouted() {
        conferenceCall.sendDtmf(1.toByte())
        expect.that(lastCommand).isEqualTo(Command.SEND_DTMF)
        expect.that(lastDtmfChar).isEqualTo(1.toByte())
    }

    @Test
    fun hold_commandRouted() {
        conferenceCall.hold()
        expect.that(lastCommand).isEqualTo(Command.HOLD)
    }

    @Test
    fun unhold_commandRouted() {
        conferenceCall.unhold()
        expect.that(lastCommand).isEqualTo(Command.UNHOLD)
    }

    @Test
    fun merge_commandRouted() {
        val call = TestCall(device, protocolId)
        conferenceCall.merge(call)
        expect.that(lastCommand).isEqualTo(Command.MERGE)
        expect.that(lastCallParameter).isEqualTo(call)
    }

    @Test
    fun separate_commandRouted() {
        val call = TestCall(device, protocolId)
        conferenceCall.separate(call)
        expect.that(lastCommand).isEqualTo(Command.SEPARATE)
        expect.that(lastCallParameter).isEqualTo(call)
    }

    @Test
    fun terminate_commandRouted() {
        conferenceCall.terminate()
        expect.that(lastCommand).isEqualTo(Command.TERMINATE)
    }

    @Test
    fun requestAudioRoute_toLocal_commandRouted() {
        conferenceCall.requestAudioRoute(Call.AudioRoute.LOCAL)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.LOCAL)
    }

    @Test
    fun requestAudioRoute_toRemote_commandRouted() {
        conferenceCall.requestAudioRoute(Call.AudioRoute.REMOTE)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.REMOTE)
    }

    @Test
    fun requestAudioRoute_toNone_commandRouted() {
        conferenceCall.requestAudioRoute(Call.AudioRoute.NONE)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.NONE)
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    fun toString_returnsSomething() {
        expect.that(conferenceCall.toString()).isNotEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Test Conference Call
    // ---------------------------------------------------------------------------------------------

    // ConferenceCall is meant to be extended by a given protocol, like HFP or CCP To test it fully
    // including making sure the framework in the base class routes events properly, we need to
    // extend the class ourselves to intercept values passed to us.

    private inner class TestConferenceCall(device: BluetoothDevice, protocol: Int) :
        ConferenceCall(device, protocol) {

        override fun sendDtmf(char: Byte) {
            lastCommand = Command.SEND_DTMF
            lastDtmfChar = char
        }

        override fun hold() {
            lastCommand = Command.HOLD
        }

        override fun unhold() {
            lastCommand = Command.UNHOLD
        }

        override fun terminate() {
            lastCommand = Command.TERMINATE
        }

        override fun requestAudioRoute(route: AudioRoute) {
            lastCommand = Command.REQUEST_AUDIO_ROUTE
            lastAudioRoute = route
        }

        override fun merge(call: Call) {
            lastCommand = Command.MERGE
            lastCallParameter = call
        }

        override fun separate(call: Call) {
            lastCommand = Command.SEPARATE
            lastCallParameter = call
        }
    }

    enum class Command {
        UNKNOWN,
        SEND_DTMF,
        HOLD,
        UNHOLD,
        TERMINATE,
        REQUEST_AUDIO_ROUTE,
        MERGE,
        SEPARATE,
    }

    private inner class TestCall(device: BluetoothDevice, protocol: Int) : Call(device, protocol) {
        // Just for conferenceable calls. We don't need anything here.
    }
}
