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
class CallTest {

    @get:Rule val expect = Expect.create()

    private val device = getRealDevice("01:23:45:67:89:AB")
    private val protocolId = 1

    private var call = TestCall(device, protocolId)

    private var lastCommand = Command.UNKNOWN
    private var lastDtmfChar: Byte = 0
    private var lastAudioRoute = Call.AudioRoute.NONE

    // ---------------------------------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------------------------------

    @Test
    fun init_defaultValuesUsed() {
        expect.that(call.uuid).isNotNull()
        expect.that(call.friendlyName).isEmpty()
        expect.that(call.uri).isEmpty()
        expect.that(call.state).isEqualTo(Call.State.UNKNOWN)
        expect.that(call.parent).isNull()
        expect.that(call.getConferenceableCalls()).isEmpty()
        expect.that(call.audioRoute).isEqualTo(Call.AudioRoute.NONE)
    }

    // ---------------------------------------------------------------------------------------------
    // Supported Features
    // ---------------------------------------------------------------------------------------------

    @Test
    fun setFeature_toSupported_featureSupported() {
        call.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun setFeature_toUnsupportedFromSupported_featureNotSupported() {
        call.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()

        call.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    @Test
    fun setFeature_toUnsupportedWhileAlreadyUnsupported_featureNotSupported() {
        call.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    @Test
    fun setFeature_toSupportedWhileAlreadySupported_featureSupported() {
        call.setFeature(Call.Feature.IN_BAND_RING, true)
        call.setFeature(Call.Feature.IN_BAND_RING, true)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
    }

    @Test
    fun setFeature_toUnSupportedWithOtherFeatureSupported_featuresSupportStateCorrect() {
        call.setFeature(Call.Feature.IN_BAND_RING, true)
        call.setFeature(Call.Feature.HOLD, true)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue()
        expect.that(call.supportsFeature(Call.Feature.HOLD)).isTrue()

        call.setFeature(Call.Feature.IN_BAND_RING, false)
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
        expect.that(call.supportsFeature(Call.Feature.HOLD)).isTrue()
    }

    @Test
    fun supportsFeature_featureNotSupported_returnsFalse() {
        expect.that(call.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    @Test
    fun getUuid_twoCallsHaveDifferentUuids() {
        val call1 = TestCall(device, protocolId)
        val call2 = TestCall(device, protocolId)
        expect.that(call1.uuid).isNotEqualTo(call2.uuid)
    }

    @Test
    fun setFriendlyName_friendlyNameSet() {
        expect.that(call.friendlyName).isEmpty()
        call.friendlyName = "test"
        expect.that(call.friendlyName).isEqualTo("test")
    }

    @Test
    fun setUri_validUri_uriUpdated() {
        val uri = "tel:12345"
        call.uri = uri
        expect.that(call.uri).isEqualTo(uri)
    }

    @Test
    fun setState_toActive_stateActive() {
        expect.that(call.state).isEqualTo(Call.State.UNKNOWN)
        call.state = Call.State.ACTIVE
        expect.that(call.state).isEqualTo(Call.State.ACTIVE)
    }

    @Test
    fun setParent_parentSet() {
        val parentCall = TestConferenceCall(device, protocolId)
        call.parent = parentCall
        expect.that(call.parent).isEqualTo(parentCall)
    }

    @Test
    fun getConferenceableCalls_noCallsAdded_returnsEmptyList() {
        expect.that(call.getConferenceableCalls()).isEmpty()
    }

    @Test
    fun setConferenceableCalls_callsAdded_returnsSameCalls() {
        val conferenceableCall1 = TestCall(device, protocolId)
        val conferenceableCall2 = TestCall(device, protocolId)
        val calls = listOf(conferenceableCall1, conferenceableCall2)

        call.setConferenceableCalls(calls)

        expect.that(call.getConferenceableCalls()).isEqualTo(calls)
    }

    @Test
    fun setConferenceableCalls_toEmptySet_returnsEmptyList() {
        setConferenceableCalls_callsAdded_returnsSameCalls()

        call.setConferenceableCalls(emptyList())

        expect.that(call.getConferenceableCalls()).isEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Operations
    // ---------------------------------------------------------------------------------------------

    @Test
    fun sendDtmf_anyChar_commandRouted() {
        call.sendDtmf(1.toByte())
        expect.that(lastCommand).isEqualTo(Command.SEND_DTMF)
        expect.that(lastDtmfChar).isEqualTo(1.toByte())
    }

    @Test
    fun hold_commandRouted() {
        call.hold()
        expect.that(lastCommand).isEqualTo(Command.HOLD)
    }

    @Test
    fun unhold_commandRouted() {
        call.unhold()
        expect.that(lastCommand).isEqualTo(Command.UNHOLD)
    }

    @Test
    fun terminate_commandRouted() {
        call.terminate()
        expect.that(lastCommand).isEqualTo(Command.TERMINATE)
    }

    @Test
    fun requestAudioRoute_toLocal_commandRouted() {
        call.requestAudioRoute(Call.AudioRoute.LOCAL)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.LOCAL)
    }

    @Test
    fun requestAudioRoute_toRemote_commandRouted() {
        call.requestAudioRoute(Call.AudioRoute.REMOTE)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.REMOTE)
    }

    @Test
    fun requestAudioRoute_toNone_commandRouted() {
        call.requestAudioRoute(Call.AudioRoute.NONE)
        expect.that(lastCommand).isEqualTo(Command.REQUEST_AUDIO_ROUTE)
        expect.that(lastAudioRoute).isEqualTo(Call.AudioRoute.NONE)
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    fun toString_returnsSomething() {
        expect.that(call.toString()).isNotEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Test Call
    // ---------------------------------------------------------------------------------------------

    // Call isn't really meant to be used by higher level protocols. Instead, protocols are meant to
    // use DirectCall and ConferenceCall, which extend this. Still, the usage pattern is to extend
    // this class to provide other calling capabilities. In this case, we'll do the same to help
    // verify that command routing works as expected. This looks cleaner than a bunch of tests that
    // call no-op/non-implemented methods and assert something doesn't crash.

    private inner class TestCall(device: BluetoothDevice, protocol: Int) : Call(device, protocol) {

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
    }

    enum class Command {
        UNKNOWN,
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
