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
import java.util.EnumSet
import java.util.UUID

/**
 * Represents a base call object.
 *
 * <p>The objects contains the base properties and functions that _all_ calls are expected to have.
 * It is used not meant to be instantiated on its own. It is instead used to define the abstractions
 * for 1-on-1 and multiparty calls, namely {@link DirectCall} and {@link ConferenceCall}.
 *
 * @property device The Bluetooth device from which this call is originating.
 * @property protocolId A protocol-specific ID that the owning protocol can assign for this call
 */
abstract class Call(val device: BluetoothDevice, var protocolId: Int) {

    // ---------------------------------------------------------------------------------------------
    // Data Classes
    // ---------------------------------------------------------------------------------------------

    /* The available features a call can have */
    enum class Feature {
        /* Will an in-band ringtone be sent when this call is ringing */
        IN_BAND_RING,
        /* Does this call support being held */
        SUPPORTS_HOLD,
        /* Can this call be held right now */
        HOLD,
        /* Does this call support being muted */
        MUTE,
        /* Can this call be pulled out of a conference, without being hung up */
        SEPARATE_FROM_CONFERENCE,
        /* Can this call be disconnected directly from a conference call it is a part of */
        DISCONNECT_FROM_CONFERENCE,
        /* Can children be added/removed/etc. from this call if it is a conference call */
        MANAGE_CONFERENCE,
    }

    /* The available states for a call */
    enum class State {
        /* No known valid state exists for the call. */
        UNKNOWN,
        /* Call is being setup */
        INITIALIZING,
        /* Outgoing call that is being dialed right now. */
        DIALING,
        /* Outgoing call that remote party has already been alerted about. */
        ALERTING,
        /* Incoming call that can be accepted or rejected. */
        INCOMING,
        /* Waiting call state when there is already an active call. */
        WAITING,
        /* Call is active. */
        ACTIVE,
        /* Call is in held state. */
        HELD,
        /* Call that has been already terminated and should not be referenced as a valid call. */
        TERMINATED,
    }

    /* The available end points for the call audio */
    enum class AudioRoute {
        /* The default audio route. No audio is associate with this call yet */
        NONE,
        /* The audio is routed locally to our own device, meant to be played out our audio output */
        LOCAL,
        /* The audio is keep on the remote/source device, typically used for private listening */
        REMOTE,
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    /**
     * A unique identifier for this call. This will be used to map the call to its Telecom
     * Connection. Ensure it stays the same throughout the lifecycle of a given call
     */
    val uuid: UUID = UUID.randomUUID()

    /** A friendly display name for the call */
    var friendlyName: String = ""

    /** The URI for the remote party this call is connected to (e.g. a phone number) */
    var uri: String = ""

    /* The feature set of this call. Accessed with the below setFeature/SupportsFeature functions */
    private val features = EnumSet.noneOf(Feature::class.java)

    /** The current state of this call */
    var state = State.UNKNOWN

    /** The conference parent of this call, if any. Null if not part of a conference call. */
    var parent: ConferenceCall? = null

    /* The private set of calls that this call can be conferenced with to make a conference */
    private val conferenceableCalls = mutableSetOf<Call>()

    /**
     * The current audio route for this call, either LOCAL or REMOTE. Request a change with the
     * requestAudioRoute function below.
     */
    var audioRoute: AudioRoute = AudioRoute.NONE

    /**
     * Sets [feature] to [supported]
     *
     * @param feature The feature to set
     * @param supported Whether the feature should be supported
     */
    fun setFeature(feature: Feature, supported: Boolean) {
        if (supported) {
            features.add(feature)
        } else {
            features.remove(feature)
        }
    }

    /**
     * Checks whether a [feature] is supported
     *
     * @param feature The feature to check
     * @return true if the feature is supported, false otherwise
     */
    fun supportsFeature(feature: Feature): Boolean = features.contains(feature)

    /**
     * Gets a list of calls that can be conferenced together with this call. Conferenceable calls
     * can be conferenced together to make a new ConferenceCall, or can be merged with an existing
     * ConferenceCall to make that conference larger.
     *
     * @return the list of conferenceable calls
     */
    fun getConferenceableCalls(): List<Call> = conferenceableCalls.toList()

    /**
     * Sets the list of calls that can be conferenced together with this call. Conferenceable calls
     * can be conferenced together to make a new ConferenceCall, or can be merged with an existing
     * ConferenceCall to make that conference larger.
     *
     * @param calls the list of conferenceable calls
     */
    fun setConferenceableCalls(calls: List<Call>) {
        conferenceableCalls.clear()
        conferenceableCalls.addAll(calls)
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Commands
    // ---------------------------------------------------------------------------------------------

    // To be implemented by the Calling protocol

    /**
     * Request that this call sends a Dual-tone multi-frequency (DTMF) digit
     *
     * @param char The DTMF digit to send
     */
    open fun sendDtmf(char: Byte) {}

    /** Request that this call be put on hold */
    open fun hold() {}

    /** Request that this call be taken off hold */
    open fun unhold() {}

    /** Request that this call be terminated and/or disconnected */
    open fun terminate() {}

    // ---------------------------------------------------------------------------------------------
    // Audio Route Control Commands
    // ---------------------------------------------------------------------------------------------

    // To be implemented by the Calling protocol

    /**
     * Request that this call route to the given audio endpoint
     *
     * <p>The end points are defined in the AudioRoute enum. The options are LOCAL and REMOTE. LOCAL
     * means to route the call audio to our local device, playing out our current audio output
     * device. REMOTE means to send or keep the call audio with the remote device, playing out the
     * remote device's audio output device. Under the hood, this will typically setup or tear down
     * the actual audio streams on request.
     *
     * @param route The audio endpoint to route the call to
     */
    open fun requestAudioRoute(route: AudioRoute) {}

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    /**
     * Provides a simple string representation of the call. This is meant for general debug output.
     *
     * @return A string representation of the call
     */
    override fun toString(): String {
        return "<Call uuid=$uuid protocolId=$protocolId>"
    }
}
