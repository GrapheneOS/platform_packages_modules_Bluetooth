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
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * Abstract base class for protocol-specific calling implementations. Wraps call control and audio
 * stream state for a protocol.
 */
open class CallSource(val device: BluetoothDevice, val protocol: Protocol) {

    // ---------------------------------------------------------------------------------------------
    // Data Classes
    // ---------------------------------------------------------------------------------------------

    /** The available protocols for a CallSource */
    enum class Protocol {
        HFP_HF,
        CCP_CLIENT,
    }

    // ---------------------------------------------------------------------------------------------
    // Outside Objects for Event Callbacks
    // ---------------------------------------------------------------------------------------------

    /** Interface for receiving events from this CallSource */
    interface Callback {
        fun onCallAdded(call: DirectCall)

        fun onCallRemoved(call: DirectCall)

        fun onCallUpdated(call: DirectCall)

        fun onConferenceCallAdded(call: ConferenceCall)

        fun onConferenceCallRemoved(call: ConferenceCall)

        fun onConferenceCallUpdated(call: ConferenceCall)
    }

    private var callback = AtomicReference<Callback?>(null)

    // ---------------------------------------------------------------------------------------------
    // Source Facade
    // ---------------------------------------------------------------------------------------------

    /* The current list of direct calls of this CallSource, keyed by UUID */
    private val directCalls = ConcurrentHashMap<UUID, DirectCall>()

    /* The current list of conference calls of this CallSource, keyed by UUID */
    private val conferenceCalls = ConcurrentHashMap<UUID, ConferenceCall>()

    // ---------------------------------------------------------------------------------------------
    // Object Public Interfaces
    // ---------------------------------------------------------------------------------------------

    /** Register a callback object to receive events from this CallSource */
    fun registerCallback(callback: Callback) {
        this.callback.set(callback)
    }

    /** Unregister a callback object to stop receiving events from this CallSource */
    fun unregisterCallback() {
        this.callback.set(null)
    }

    // ---------------------------------------------------------------------------------------------
    // Call Management
    // ---------------------------------------------------------------------------------------------

    /** Get the list of direct calls currently managed by this source */
    fun getCalls(): List<DirectCall> {
        return directCalls.values.toList()
    }

    /** Get the list of conference calls currently managed by this source */
    fun getConferenceCalls(): List<ConferenceCall> {
        return conferenceCalls.values.toList()
    }

    fun addCall(call: DirectCall) {
        if (directCalls.putIfAbsent(call.uuid, call) == null) {
            callback.get()?.onCallAdded(call)
        }
    }

    fun updateCall(call: DirectCall) {
        if (directCalls.replace(call.uuid, call) != null) {
            callback.get()?.onCallUpdated(call)
        }
    }

    fun removeCall(call: DirectCall) {
        if (directCalls.remove(call.uuid) != null) {
            callback.get()?.onCallRemoved(call)
        }
    }

    fun addConferenceCall(conference: ConferenceCall) {
        if (conferenceCalls.putIfAbsent(conference.uuid, conference) == null) {
            callback.get()?.onConferenceCallAdded(conference)
        }
    }

    fun updateConferenceCall(conference: ConferenceCall) {
        if (conferenceCalls.replace(conference.uuid, conference) != null) {
            callback.get()?.onConferenceCallUpdated(conference)
        }
    }

    fun removeConferenceCall(conference: ConferenceCall) {
        if (conferenceCalls.remove(conference.uuid) != null) {
            callback.get()?.onConferenceCallRemoved(conference)
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Commands
    // ---------------------------------------------------------------------------------------------

    /** Initiate an outgoing call */
    open fun dial(uri: String): DirectCall? {
        return null
    }

    /** Merge two calls into a conference */
    open fun conference(call1: Call, call2: Call) {}

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    override fun toString(): String {
        return "<CallSource protocol=$protocol>"
    }
}
