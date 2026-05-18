/*
 * Copyright (C) 2021 The Android Open Source Project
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
import android.bluetooth.BluetoothHeadsetClientCall
import android.os.SystemClock
import com.android.bluetooth.call_audio.sink.Call
import com.android.bluetooth.call_audio.sink.DirectCall

/** This class represents a single call, its state and properties. */
class HfpClientCall(
    deviceIn: BluetoothDevice,
    protocolIdIn: Int,
    hfpStateIn: Int,
    number: String,
    val isOutgoing: Boolean,
    isInBandRing: Boolean,
    private val stateMachine: HeadsetClientStateMachine,
) : DirectCall(deviceIn, protocolIdIn) {

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    var heldByResponseAndHold: Boolean = false
    val creationElapsedMilli: Long = SystemClock.elapsedRealtime()

    val isMultiparty: Boolean
        get() {
            return parent != null
        }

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
        uri = number
        setFeature(Call.Feature.IN_BAND_RING, isInBandRing)
        setFeature(Call.Feature.MUTE, false)
        setFeature(Call.Feature.SEPARATE_FROM_CONFERENCE, true)
        setFeature(Call.Feature.DISCONNECT_FROM_CONFERENCE, true)
        setFeature(Call.Feature.SUPPORTS_HOLD, true)
        setFeature(Call.Feature.HOLD, state == Call.State.ACTIVE || state == Call.State.HELD)
    }

    // ---------------------------------------------------------------------------------------------
    // Call Operations
    // ---------------------------------------------------------------------------------------------

    override fun sendDtmf(char: Byte) {
        stateMachine.sendDtmf(char)
    }

    override fun accept() {
        stateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE)
    }

    override fun reject() {
        stateMachine.rejectCall()
    }

    override fun hold() {
        stateMachine.holdCall()
    }

    override fun unhold() {
        stateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_HOLD)
    }

    override fun terminate() {
        stateMachine.terminateCall(uuid)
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

    fun toLegacyCall(): BluetoothHeadsetClientCall {
        return BluetoothHeadsetClientCall(
            device,
            protocolId,
            uuid,
            hfpState,
            uri,
            isMultiparty,
            isOutgoing,
            supportsFeature(Call.Feature.IN_BAND_RING),
        )
    }

    override fun toString(): String {
        var conference = parent?.protocolId?.toString() ?: ""
        val conferenceablesString =
            getConferenceableCalls().joinToString(separator = ",", prefix = "[", postfix = "]") {
                conferenceable ->
                "${conferenceable.protocolId}"
            }
        return "HfpClientCall(device=$device, id=$protocolId, uuid=$uuid, state=$state, number=$uri, multiparty=$isMultiparty, isOutgoing=$isOutgoing, isInBandRing=${supportsFeature(Call.Feature.IN_BAND_RING)}, parent=$conference, conferenceables=$conferenceablesString)"
    }
}
