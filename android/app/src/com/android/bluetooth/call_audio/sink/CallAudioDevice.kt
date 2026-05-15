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
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.android.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

private const val TAG = "CallAudioDevice"

/**
 * An abstraction for a connected device, which can have multiple protocols for calling. This object
 * manages all registered call sources for a device and presents them as a single device, agnostic
 * of the various available calling protocols.
 */
class CallAudioDevice(
    val device: BluetoothDevice,
    private val callback: Callback,
    private val looper: Looper,
) {
    /* Serialize call source state changes on a looper */
    private val serviceDispatcher = Handler(looper).asCoroutineDispatcher()
    private val scope = CoroutineScope(serviceDispatcher + SupervisorJob())

    // ---------------------------------------------------------------------------------------------
    // Device Calling Facade
    // ---------------------------------------------------------------------------------------------

    /* The list of available call sources registered for this device */
    private val callSources = ConcurrentHashMap<CallSource.Protocol, CallSource>()

    /* The preferred call source associated with this device. */
    private var preferredCallSource = AtomicReference<CallSource?>(null)

    /* The list of calls currently reported to the ConnectionService layer */
    private val reportedCalls = ConcurrentHashMap.newKeySet<DirectCall>()
    private val reportedConferenceCalls = ConcurrentHashMap.newKeySet<ConferenceCall>()

    // ---------------------------------------------------------------------------------------------
    // Data Classes
    // ---------------------------------------------------------------------------------------------

    /** The Callback interface, containing the list of events an object owner can receive */
    interface Callback {
        fun onCallAdded(call: DirectCall)

        fun onCallRemoved(call: DirectCall)

        fun onCallUpdated(call: DirectCall)

        fun onConferenceCallAdded(call: ConferenceCall)

        fun onConferenceCallRemoved(call: ConferenceCall)

        fun onConferenceCallUpdated(call: ConferenceCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Device Lifecycle
    // ---------------------------------------------------------------------------------------------

    /** Cleanup resources, unregister callbacks and stop the executor */
    fun cleanup() {
        postSourceOperationBlocking {
            Log.i(TAG, "[$device] cleanup()")
            scope.cancel()
            callSources.forEach { (_, source) -> source.unregisterCallback() }
            callSources.clear()
            reportedCalls.clear()
            reportedConferenceCalls.clear()
            preferredCallSource.set(null)
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Sources List
    // ---------------------------------------------------------------------------------------------

    /** Add a call source to this device */
    fun addCallSource(source: CallSource) {
        postSourceOperationBlocking {
            Log.i(TAG, "[$device] addCallSource(source=$source)")
            if (!callSources.containsKey(source.protocol)) {
                callSources[source.protocol] = source
                source.registerCallback(CallSourceCallback(source))
                updatePreferredCallSource()
            } else {
                Log.w(TAG, "[$device] addCallSource(source=$source): Source already registered")
            }
        }
    }

    /** Remove a call source from this device */
    fun removeCallSource(source: CallSource) {
        postSourceOperationBlocking {
            Log.i(TAG, "[$device] removeCallSource(source=$source)")
            if (callSources.remove(source.protocol, source)) {
                source.unregisterCallback()
                updatePreferredCallSource()
            } else {
                Log.w(TAG, "[$device] removeCallSource(source=$source): No record of source")
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Preferred Source Management
    // ---------------------------------------------------------------------------------------------

    /** Get the preferred call source */
    fun getPreferredSource(): CallSource? {
        return preferredCallSource.get()
    }

    /** Update the preferred call source based on policy */
    private fun updatePreferredCallSource() {
        val oldPreferred = getPreferredSource()
        val newPreferred = calculatePreferredSource()
        preferredCallSource.set(newPreferred)

        if (oldPreferred != newPreferred) {
            Log.i(TAG, "[$device] updatePreferredCallSource(): $oldPreferred -> $newPreferred")

            // 1. Remove all currently reported calls
            val removedCalls = reportedCalls.toList()
            reportedCalls.clear()
            removedCalls.forEach { callback.onCallRemoved(it) }

            val removedConferenceCalls = reportedConferenceCalls.toList()
            reportedConferenceCalls.clear()
            removedConferenceCalls.forEach { callback.onConferenceCallRemoved(it) }

            // 2. Add new calls to Telecom
            newPreferred?.let { source ->
                source.getCalls().forEach { call ->
                    if (reportedCalls.add(call)) {
                        callback.onCallAdded(call)
                    }
                }
                source.getConferenceCalls().forEach { conf ->
                    if (reportedConferenceCalls.add(conf)) {
                        callback.onConferenceCallAdded(conf)
                    }
                }
            }
        }
    }

    /**
     * Policy to determine the preferred source. Extracted to a single function for ease of updates.
     */
    private fun calculatePreferredSource(): CallSource? {
        // Policy: CCP > HFP
        return callSources[CallSource.Protocol.CCP_CLIENT]
            ?: callSources[CallSource.Protocol.HFP_HF]
    }

    // ---------------------------------------------------------------------------------------------
    // Call Metadata
    // ---------------------------------------------------------------------------------------------

    /** Get the unified list of direct calls from the preferred source */
    fun getCalls(): List<DirectCall> {
        return reportedCalls.toList()
    }

    /** Get the unified list of conference calls from the preferred source */
    fun getConferenceCalls(): List<ConferenceCall> {
        return reportedConferenceCalls.toList()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Commands
    // ---------------------------------------------------------------------------------------------

    /** Initiate an outgoing call on the preferred source */
    fun dial(uri: String): DirectCall? {
        Log.i(TAG, "[$device] dial(uri=$uri)")
        val source = getPreferredSource()
        if (source == null) {
            Log.w(TAG, "[$device] dial(): no preferred source")
            return null
        } else {
            return source.dial(uri)
        }
    }

    /** Merge two calls into a conference on the preferred source */
    fun conference(call1: Call, call2: Call) {
        Log.i(TAG, "[$device] conference(call1=$call1, call2=$call2)")
        val source = getPreferredSource()
        if (source == null) {
            Log.w(TAG, "[$device] conference(): no preferred source")
        } else {
            source.conference(call1, call2)
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Call Source Events
    // ---------------------------------------------------------------------------------------------

    private inner class CallSourceCallback(private val source: CallSource) : CallSource.Callback {
        override fun onCallAdded(call: DirectCall) {
            postSourceOperation {
                if (source == getPreferredSource()) {
                    if (reportedCalls.add(call)) {
                        Log.v(TAG, "[$device] [$source] onCallAdded(call=$call)")
                        callback.onCallAdded(call)
                    }
                }
            }
        }

        override fun onCallRemoved(call: DirectCall) {
            postSourceOperation {
                if (source == getPreferredSource()) {
                    if (reportedCalls.remove(call)) {
                        Log.v(TAG, "[$device] [$source] onCallRemoved(call=$call)")
                        callback.onCallRemoved(call)
                    }
                }
            }
        }

        override fun onCallUpdated(call: DirectCall) {
            postSourceOperation {
                if (source == getPreferredSource()) {
                    if (reportedCalls.contains(call)) {
                        Log.v(TAG, "[$device] [$source] onCallUpdated(call=$call)")
                        callback.onCallUpdated(call)
                    }
                }
            }
        }

        override fun onConferenceCallAdded(call: ConferenceCall) {
            postSourceOperation {
                if (source == getPreferredSource()) {
                    if (reportedConferenceCalls.add(call)) {
                        Log.v(TAG, "[$device] [$source] onConferenceCallAdded(call=$call)")
                        callback.onConferenceCallAdded(call)
                    }
                }
            }
        }

        override fun onConferenceCallRemoved(call: ConferenceCall) {
            postSourceOperation {
                if (source == getPreferredSource()) {
                    if (reportedConferenceCalls.remove(call)) {
                        Log.v(TAG, "[$device] [$source] onConferenceCallRemoved(call=$call)")
                        callback.onConferenceCallRemoved(call)
                    }
                }
            }
        }

        override fun onConferenceCallUpdated(call: ConferenceCall) {
            postSourceOperation {
                if (source == getPreferredSource()) {
                    if (reportedConferenceCalls.contains(call)) {
                        Log.v(TAG, "[$device] [$source] onConferenceCallUpdated(call=$call)")
                        callback.onConferenceCallUpdated(call)
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Event Serialization
    // ---------------------------------------------------------------------------------------------

    /**
     * Posts a runnable to this device's handler. This is the safe and preferred way to perform any
     * source based state modification or action, ensuring source events and requests to add and
     * remove are all serialized, handled in the order they arrive.
     *
     * @param block The code block to execute serially on this device's handler.
     */
    private fun postSourceOperation(block: suspend CoroutineScope.() -> Unit) = scope.launch {
        block()
    }

    /**
     * Posts a runnable to this device's handler. This is the safe and preferred way to perform any
     * source based state modification or action, ensuring source events and requests to add and
     * remove are all serialized, handled in the order they arrive.
     *
     * This variant of the function blocks the calling thread until the handler has completed
     * running the supplied code block.
     *
     * @param block The code block to execute serially on this device's handler, in a blocking
     *   manner.
     */
    private fun <T> postSourceOperationBlocking(block: () -> T): T {
        return runBlocking(serviceDispatcher) { block() }
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    override fun toString(): String {
        return "<CallAudioDevice device=$device>"
    }

    /** Dump state for debugging */
    fun dump(sb: StringBuilder) {
        sb.appendLine("        Preferred Source: ${getPreferredSource()}")
        sb.appendLine("        Sources: ${callSources.size}")
        for ((protocol, source) in callSources) {
            sb.appendLine("        Source: $protocol -> $source")
        }
        sb.appendLine("        Calls: ${getCalls().size}")
        for (call in getCalls()) {
            sb.appendLine("            $call")
        }
        sb.appendLine("        Conference Calls: ${getConferenceCalls().size}")
        for (conference in getConferenceCalls()) {
            sb.appendLine("            $conference")
        }
    }
}
