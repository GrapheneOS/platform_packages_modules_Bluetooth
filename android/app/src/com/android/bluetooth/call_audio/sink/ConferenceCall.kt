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

/**
 * Represents a conference call.
 *
 * <p>Conference calls are multiparty calls, comprised of one or many remote members. Each member is
 * typically an individual DirectCall itself. Conference calls are created by "conferencing" two
 * calls into a new conference, or by merging another call or conference into an existing conference
 * call. Calls can also be removed from a conference if the underlying protocol and device supports
 * it.
 *
 * <p>ConferenceCalls are not typically meant to be instantiated on their own. Instead, its expected
 * that protocols will use this objects as a base for their own implementation specific conference
 * call objects. This allows standard interface for interacting with conferences, which enables
 * upper layers to operate on conferences without knowledge of protocol specifics.
 */
abstract class ConferenceCall(device: BluetoothDevice, protocolId: Int) : Call(device, protocolId) {

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    private val conferencedCalls = mutableSetOf<Call>()

    // ---------------------------------------------------------------------------------------------
    // Conference Management
    // ---------------------------------------------------------------------------------------------

    /** Get all conferenced calls */
    fun getConferencedCalls(): List<Call> = conferencedCalls.toList()

    /** Sets the entire list of child calls for this call, all at once */
    fun setConferencedCalls(calls: List<Call>) {
        conferencedCalls.toList().forEach { removeCall(it) }
        calls.forEach { addCall(it) }
    }

    /** Add a single call to this conference call */
    fun addCall(call: Call) {
        conferencedCalls.add(call)
        call.parent = this
    }

    /** Remove a single call to this conference call */
    fun removeCall(call: Call) {
        if (conferencedCalls.contains(call)) {
            conferencedCalls.remove(call)
            call.parent = null
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Commands
    // ---------------------------------------------------------------------------------------------

    // To be implemented by the Calling protocol

    /** Request that a [call] be merged into this conference call */
    open fun merge(call: Call) {}

    /** Request that a [call] be separated from this conference call */
    open fun separate(call: Call) {}

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    override fun toString(): String {
        return "<ConferenceCall uuid=$uuid protocolId=$protocolId>"
    }
}
