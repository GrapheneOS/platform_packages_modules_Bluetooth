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
import com.android.bluetooth.call_audio.sink.Call
import com.android.bluetooth.call_audio.sink.ConferenceCall

/** This class represents a conference call, its state and properties. */
class HfpClientConferenceCall(
    device: BluetoothDevice,
    hfpId: Int,
    hfpStateIn: Int,
    isInBandRing: Boolean,
    private val stateMachine: HeadsetClientStateMachine,
) : ConferenceCall(device, hfpId) {

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    private var heldByResponseAndHold: Boolean = false
    var hfpState: Int
        get() {
            return when (state) {
                Call.State.ACTIVE -> HeadsetClientHalConstants.CALL_STATE_ACTIVE
                Call.State.HELD -> {
                    if (heldByResponseAndHold) {
                        HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD
                    } else {
                        HeadsetClientHalConstants.CALL_STATE_HELD
                    }
                }
                Call.State.DIALING -> HeadsetClientHalConstants.CALL_STATE_DIALING
                Call.State.ALERTING -> HeadsetClientHalConstants.CALL_STATE_ALERTING
                Call.State.INCOMING -> HeadsetClientHalConstants.CALL_STATE_INCOMING
                Call.State.WAITING -> HeadsetClientHalConstants.CALL_STATE_WAITING
                Call.State.TERMINATED -> HeadsetClientHalConstants.CALL_STATE_TERMINATED
                else -> HeadsetClientHalConstants.CALL_STATE_TERMINATED
            }
        }
        set(value) {
            heldByResponseAndHold = false
            state =
                when (value) {
                    HeadsetClientHalConstants.CALL_STATE_ACTIVE -> Call.State.ACTIVE
                    HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD -> {
                        heldByResponseAndHold = true
                        Call.State.HELD
                    }
                    HeadsetClientHalConstants.CALL_STATE_HELD -> Call.State.HELD
                    HeadsetClientHalConstants.CALL_STATE_DIALING -> Call.State.DIALING
                    HeadsetClientHalConstants.CALL_STATE_ALERTING -> Call.State.ALERTING
                    HeadsetClientHalConstants.CALL_STATE_INCOMING -> Call.State.INCOMING
                    HeadsetClientHalConstants.CALL_STATE_WAITING -> Call.State.WAITING
                    else -> Call.State.TERMINATED
                }
            setFeature(Call.Feature.HOLD, state == Call.State.ACTIVE || state == Call.State.HELD)
        }

    init {
        hfpState = hfpStateIn
        setFeature(Call.Feature.MANAGE_CONFERENCE, true)
        setFeature(Call.Feature.IN_BAND_RING, isInBandRing)
        setFeature(Call.Feature.MUTE, false)
        setFeature(Call.Feature.SUPPORTS_HOLD, true)
        setFeature(Call.Feature.HOLD, state == Call.State.ACTIVE || state == Call.State.HELD)
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Controls
    // ---------------------------------------------------------------------------------------------

    override fun sendDtmf(char: Byte) {
        stateMachine.sendDtmf(char)
    }

    override fun terminate() {
        stateMachine.terminateCall(uuid)
    }

    override fun hold() {
        stateMachine.holdCall()
    }

    override fun unhold() {
        stateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_HOLD)
    }

    override fun merge(call: Call) {
        stateMachine.merge(call.uuid)
    }

    override fun separate(call: Call) {
        stateMachine.enterPrivateMode(call.protocolId)
    }

    // ---------------------------------------------------------------------------------------------
    // Audio Route Management
    // ---------------------------------------------------------------------------------------------

    override fun requestAudioRoute(route: Call.AudioRoute) {
        if (route == Call.AudioRoute.REMOTE) {
            stateMachine.disconnectAudio()
        } else if (route == Call.AudioRoute.LOCAL) {
            stateMachine.connectAudio()
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    override fun toString(): String {
        var conferenceParent = parent?.protocolId?.toString() ?: ""
        val conferenceablesString =
            getConferenceableCalls().joinToString(separator = ",", prefix = "[", postfix = "]") {
                conferenceable ->
                "${conferenceable.protocolId}"
            }
        return "HfpClientConferenceCall(device=$device, id=$protocolId, uuid=$uuid, state=$state, isInBandRing=${supportsFeature(Call.Feature.IN_BAND_RING)}, parent=$conferenceParent, conferenceables=$conferenceablesString)"
    }
}
