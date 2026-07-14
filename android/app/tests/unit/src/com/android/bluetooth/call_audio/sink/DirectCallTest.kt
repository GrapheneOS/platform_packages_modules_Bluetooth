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
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Expect
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(BluetoothTestRunner::class)
class DirectCallTest {

    @get:Rule val expect = Expect.create()

    private val device = getTestDevice("01:23:45:67:89:AB")
    private val protocolId = 1

    private var directCall = TestDirectCall(device, protocolId)

    private var lastCommand = Command.UNKNOWN
    private var lastDtmfChar: Byte = 0
    private var lastAudioRoute = Call.AudioRoute.NONE

    // ---------------------------------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------------------------------

    @Test
    fun init_deviceAndProtocolSetAndCallUriIsEmpty() {
        expect.that(directCall.device).isEqualTo(device)
        expect.that(directCall.protocolId).isEqualTo(protocolId)
        expect.that(directCall.uri).isEmpty()
        expect.that(directCall.friendlyName).isEmpty()
        expect.that(directCall.getConferenceableCalls()).isEmpty()
        expect.that(directCall.audioRoute).isEqualTo(Call.AudioRoute.NONE)
    }

    // ---------------------------------------------------------------------------------------------
    // Supported Features
    // ---------------------------------------------------------------------------------------------

    @Test
    fun setFeature_toSupported_featureSupported() {
        directCall.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun setFeature_toUnsupportedFromSupported_featureNotSupported() {
        directCall.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()

        directCall.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    @Test
    fun setFeature_toUnsupportedWhileAlreadyUnsupported_featureNotSupported() {
        directCall.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    @Test
    fun setFeature_toSupportedWhileAlreadySupported_featureSupported() {
        directCall.setFeature(Call.Feature.IN_BAND_RING, true)
        directCall.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun setFeature_toUnSupportedWithOtherFeatureSupported_featuresSupportStateCorrect() {
        directCall.setFeature(Call.Feature.IN_BAND_RING, true)
        directCall.setFeature(Call.Feature.HOLD, true)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
        expect.that(directCall.supportsFeature(Call.Feature.HOLD)).isTrue()

        directCall.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
        expect.that(directCall.supportsFeature(Call.Feature.HOLD)).isTrue()
    }

    @Test
    fun supportsFeature_featureNotSupported_returnsFalse() {
        expect.that(directCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    @Test
    fun getUuid_twoCallsHaveDifferentUuids() {
        val call1 = TestDirectCall(device, protocolId)
        val call2 = TestDirectCall(device, protocolId)
        expect.that(call1.uuid).isNotEqualTo(call2.uuid)
    }

    @Test
    fun setFriendlyName_friendlyNameSet() {
        expect.that(directCall.friendlyName).isEmpty()
        directCall.friendlyName = "test"
        expect.that(directCall.friendlyName).isEqualTo("test")
    }

    @Test
    fun setState_toActive_stateActive() {
        expect.that(directCall.state).isEqualTo(Call.State.UNKNOWN)
        directCall.state = Call.State.ACTIVE
        expect.that(directCall.state).isEqualTo(Call.State.ACTIVE)
    }

    @Test
    fun setUri_validUri_uriUpdated() {
        val uri = "tel:12345"
        directCall.uri = uri
        expect.that(directCall.uri).isEqualTo(uri)
    }

    @Test
    fun setParent_parentSet() {
        val parentCall = TestConferenceCall(device, protocolId)
        directCall.parent = parentCall
        expect.that(directCall.parent).isEqualTo(parentCall)
    }

    @Test
    fun getConferenceableCalls_noCallsAdded_returnsEmptyList() {
        expect.that(directCall.getConferenceableCalls()).isEmpty()
    }

    @Test
    fun setConferenceableCalls_callsAdded_returnsSameCalls() {
        val conferenceableCall1 = TestDirectCall(device, protocolId)
        val conferenceableCall2 = TestDirectCall(device, protocolId)
        val calls = listOf(conferenceableCall1, conferenceableCall2)

        directCall.setConferenceableCalls(calls)

        expect.that(directCall.getConferenceableCalls()).isEqualTo(calls)
    }

    @Test
    fun setConferenceableCalls_toEmptySet_returnsEmptyList() {
        setConferenceableCalls_callsAdded_returnsSameCalls()

        directCall.setConferenceableCalls(emptyList())

        expect.that(directCall.getConferenceableCalls()).isEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Operations
    // ---------------------------------------------------------------------------------------------

    @Test
    fun sendDtmf_anyChar_commandRouted() {
        directCall.sendDtmf(1.toByte())
        expect.that(lastCommand).isEqualTo(Command.SEND_DTMF)
        expect.that(lastDtmfChar).isEqualTo(1.toByte())
    }

    @Test
    fun accept_commandRouted() {
        directCall.accept()
        expect.that(lastCommand).isEqualTo(Command.ACCEPT)
    }

    @Test
    fun reject_commandRouted() {
        directCall.reject()
        expect.that(lastCommand).isEqualTo(Command.REJECT)
    }

    @Test
    fun hold_commandRouted() {
        directCall.hold()
        expect.that(lastCommand).isEqualTo(Command.HOLD)
    }

    @Test
    fun unhold_commandRouted() {
        directCall.unhold()
        expect.that(lastCommand).isEqualTo(Command.UNHOLD)
    }

    @Test
    fun terminate_commandRouted() {
        directCall.terminate()
        expect.that(lastCommand).isEqualTo(Command.TERMINATE)
    }

    @Test
    fun requestAudioRoute_toLocal_commandRouted() {
        directCall.requestAudioRoute(Call.AudioRoute.LOCAL)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.LOCAL)
    }

    @Test
    fun requestAudioRoute_toRemote_commandRouted() {
        directCall.requestAudioRoute(Call.AudioRoute.REMOTE)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.REMOTE)
    }

    @Test
    fun requestAudioRoute_toNone_commandRouted() {
        directCall.requestAudioRoute(Call.AudioRoute.NONE)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.NONE)
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    fun toString_returnsSomething() {
        expect.that(directCall.toString()).isNotEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Test Direct Call
    // ---------------------------------------------------------------------------------------------

    // DirectCall is meant to be extended by a given protocol, like HFP or CCP To test it fully
    // including making sure the framework in the base class routes events properly, we need to
    // extend the class ourselves to intercept values passed to us.

    private inner class TestDirectCall(device: BluetoothDevice, protocol: Int) :
        DirectCall(device, protocol) {
        override fun accept() {
            lastCommand = Command.ACCEPT
        }

        override fun reject() {
            lastCommand = Command.REJECT
        }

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

        override fun requestAudioRoute(route: Call.AudioRoute) {
            lastCommand = Command.REQUEST_AUDIO_ROUTE
            lastAudioRoute = route
        }
    }

    enum class Command {
        UNKNOWN,
        ACCEPT,
        REJECT,
        SEND_DTMF,
        HOLD,
        UNHOLD,
        TERMINATE,
        REQUEST_AUDIO_ROUTE,
    }

    private inner class TestConferenceCall(device: BluetoothDevice, protocol: Int) :
        ConferenceCall(device, protocol) {
        // Just for parent calls. We don't need anything here.
    }
}
