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
import java.util.UUID

/** This class represents a single call, its state and properties. */
class HfpClientCall(
    val device: BluetoothDevice,
    var id: Int,
    var state: State,
    var number: String,
    var isMultiparty: Boolean,
    val isOutgoing: Boolean,
    val isInBandRing: Boolean,
    private val stateMachine: HeadsetClientStateMachine,
) {

    // ---------------------------------------------------------------------------------------------
    // Data Classes
    // ---------------------------------------------------------------------------------------------

    /* The available states for a call */
    enum class State {
        /** A valid state for this call has not been set or received */
        UNKNOWN,

        /** Call is active. */
        ACTIVE,

        /** Call is in held state. */
        HELD,

        /** Outgoing call that is being dialed right now. */
        DIALING,

        /** Outgoing call that remote party has already been alerted about. */
        ALERTING,

        /** Incoming call that can be accepted or rejected. */
        INCOMING,

        /** Waiting call state when there is already an active call. */
        WAITING,

        /** Call that has been held by response and hold (see Bluetooth spec for further info */
        HELD_BY_RESPONSE_AND_HOLD,

        /** Call that has been already terminated and should not be referenced as a valid call. */
        TERMINATED,
    }

    /* The available audio endpoints for this call */
    enum class AudioRoute {
        /** Route call audio to this device, and out the current audio output device */
        LOCAL,

        /** Do not route call audio to this device. Keep it on the remote device */
        REMOTE,
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    val uuid: UUID = UUID.randomUUID()
    val creationElapsedMilli: Long = SystemClock.elapsedRealtime()

    // ---------------------------------------------------------------------------------------------
    // Call Operations
    // ---------------------------------------------------------------------------------------------

    fun sendDtmf(char: Byte) {
        stateMachine.sendDtmf(char)
    }

    fun accept() {
        stateMachine.acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_NONE)
    }

    fun reject() {
        stateMachine.rejectCall()
    }

    fun terminate() {
        stateMachine.terminateCall(uuid)
    }

    fun hold() {
        stateMachine.holdCall()
    }

    fun unhold() {
        stateMachine.acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_HOLD)
    }

    // ---------------------------------------------------------------------------------------------
    // Audio Route Management
    // ---------------------------------------------------------------------------------------------

    fun requestAudioRoute(route: AudioRoute) {
        if (route == AudioRoute.REMOTE) {
            stateMachine.disconnectAudio()
        } else if (route == AudioRoute.LOCAL) {
            stateMachine.connectAudio()
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    fun toLegacyCall(): BluetoothHeadsetClientCall {
        val hfpState =
            when (state) {
                HfpClientCall.State.ACTIVE -> BluetoothHeadsetClientCall.CALL_STATE_ACTIVE
                HfpClientCall.State.HELD -> BluetoothHeadsetClientCall.CALL_STATE_HELD
                HfpClientCall.State.DIALING -> BluetoothHeadsetClientCall.CALL_STATE_DIALING
                HfpClientCall.State.ALERTING -> BluetoothHeadsetClientCall.CALL_STATE_ALERTING
                HfpClientCall.State.INCOMING -> BluetoothHeadsetClientCall.CALL_STATE_INCOMING
                HfpClientCall.State.WAITING -> BluetoothHeadsetClientCall.CALL_STATE_WAITING
                HfpClientCall.State.HELD_BY_RESPONSE_AND_HOLD ->
                    BluetoothHeadsetClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD
                HfpClientCall.State.TERMINATED -> BluetoothHeadsetClientCall.CALL_STATE_TERMINATED
                else -> BluetoothHeadsetClientCall.CALL_STATE_TERMINATED
            }
        return BluetoothHeadsetClientCall(
            device,
            id,
            uuid,
            hfpState,
            number,
            isMultiparty,
            isOutgoing,
            isInBandRing,
        )
    }

    override fun toString(): String {
        return "HfpClientCall(device=$device, id=$id, uuid=$uuid, state=$state, number=$number, multiparty=$isMultiparty, isOutgoing=$isOutgoing, isInBandRing=$isInBandRing)"
    }
}
