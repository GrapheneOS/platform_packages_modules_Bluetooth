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
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTED
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.util.Log
import com.android.bluetooth.Util.isWatch
import com.android.bluetooth.hfpclient.HeadsetClientService
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.android.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

private const val TAG = "CallAudioServer"

/**
 * Main service responsible for owning the state of calling for Bluetooth. It manages all connected
 * devices and their calling protocols, presenting a unified view to the Telecom framework.
 */
class CallAudioServer
@JvmOverloads
constructor(private val context: Context, looperIn: Looper? = null) {
    /* A thread to run the service if a looper isn't provided */
    private val thread: HandlerThread? =
        if (looperIn == null) {
            HandlerThread("BluetoothCallAudioServerThread").apply { start() }
        } else {
            null
        }

    /* A looper for a dedicated thread to run the service */
    private val looper: Looper = looperIn ?: thread!!.looper

    /* Dispatcher to serialize and execute all Bluetooth Calling state changes and operations */
    private val serviceDispatcher = Handler(looper).asCoroutineDispatcher()

    /* Turn dispatcher into a kotlin coroutine scope */
    private val scope = CoroutineScope(serviceDispatcher + SupervisorJob())

    /* A map to store and manage all connected calling devices, keyed by device */
    private val callAudioDevices = ConcurrentHashMap<BluetoothDevice, CallAudioDevice>()

    // ---------------------------------------------------------------------------------------------
    // Static Members
    // ---------------------------------------------------------------------------------------------

    companion object {
        private val INSTANCE = AtomicReference<CallAudioServer?>(null)

        /** Get the CallAudioServer instance */
        @JvmStatic
        fun getInstance(): CallAudioServer? {
            return INSTANCE.get()
        }

        private fun setInstance(server: CallAudioServer?) {
            INSTANCE.set(server)
            Log.i(TAG, "Service set to $server")
        }

        // -----------------------------------------------------------------------------------------
        // Enabled/Disabled
        // -----------------------------------------------------------------------------------------

        @JvmStatic
        fun isEnabled(): Boolean {
            return HeadsetClientService.isEnabled()
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Service Lifecycle
    // ---------------------------------------------------------------------------------------------

    init {
        Log.i(TAG, "Initializing CallAudioServer")
        // Start the ConnectionService if not a watch
        if (!context.isWatch()) {
            val startIntent = Intent(context, BluetoothCallingConnectionService::class.java)
            context.startService(startIntent)
        }
        setInstance(this)
    }

    /** Cleanup resources and stop the ConnectionService */
    fun cleanup() =
        synchronized(callAudioDevices) {
            Log.i(TAG, "Cleaning up CallAudioServer")

            setInstance(null)

            // Cancel pending posts and silently prevent any future posts
            scope.cancel()

            // Clean up devices
            callAudioDevices.values.forEach {
                it.cleanup()
                Log.i(
                    TAG,
                    "cleanup(device=${it.device}): Removed device, this device was cleaned up",
                )
                BluetoothCallingConnectionService.onConnectionStateChanged(
                    it.device,
                    STATE_DISCONNECTED,
                    STATE_CONNECTED,
                )
            }
            callAudioDevices.clear()

            // Stop the ConnectionService if not a watch
            if (!context.isWatch()) {
                val stopIntent = Intent(context, BluetoothCallingConnectionService::class.java)
                context.stopService(stopIntent)
            }

            // Finally, stop the thread _after_ the devices are cleaned up. They use this thread too
            thread?.quitSafely()
        }

    // ---------------------------------------------------------------------------------------------
    // Call Source Management
    // ---------------------------------------------------------------------------------------------

    /** Get the list of connected calling devices */
    fun getConnectedDevices(): List<BluetoothDevice> {
        return callAudioDevices.keys.toList()
    }

    /** Register a new call source for a device */
    fun registerCallSource(source: CallSource) =
        synchronized(callAudioDevices) {
            val device = source.device

            Log.i(TAG, "registerCallSource(device=$device, source=$source)")

            val isNewDevice = !callAudioDevices.containsKey(device)
            val callAudioDevice =
                callAudioDevices.computeIfAbsent(device) { key ->
                    CallAudioDevice(key, CallAudioDeviceCallback(key), looper)
                }

            // First add the device so the Connection Service layer can create the device to hold
            // calls
            if (isNewDevice) {
                Log.i(TAG, "registerCallSource(device=$device, source=$source): Added new device")
                BluetoothCallingConnectionService.onConnectionStateChanged(
                    device,
                    STATE_CONNECTED,
                    STATE_DISCONNECTED,
                )
            }

            // Next, add the source to the device, which may start adding calls for a device that
            // the Connection Service Layer can now recognize
            callAudioDevice.addCallSource(source)
        }

    /** Unregister a call source for a device */
    fun unregisterCallSource(source: CallSource) =
        synchronized(callAudioDevices) {
            val device = source.device

            Log.i(TAG, "unregisterCallSource(device=$device, source=$source)")

            val callAudioDevice = callAudioDevices[device]
            if (callAudioDevice != null) {
                callAudioDevice.removeCallSource(source)

                if (callAudioDevice.getPreferredSource() == null) {
                    callAudioDevices.remove(device)
                    callAudioDevice.cleanup()

                    Log.i(
                        TAG,
                        "unregisterCallSource(device=$device, source=$source):" +
                            " Removed device, this was the last source",
                    )
                    BluetoothCallingConnectionService.onConnectionStateChanged(
                        device,
                        STATE_DISCONNECTED,
                        STATE_CONNECTED,
                    )
                }
            }
        }

    // ---------------------------------------------------------------------------------------------
    // Call Retrieval
    // ---------------------------------------------------------------------------------------------

    /** Get all direct calls from a specific device */
    fun getCalls(device: BluetoothDevice): List<DirectCall> {
        return callAudioDevices[device]?.getCalls() ?: emptyList()
    }

    /** Get all conference calls from a specific device */
    fun getConferenceCalls(device: BluetoothDevice): List<ConferenceCall> {
        return callAudioDevices[device]?.getConferenceCalls() ?: emptyList()
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Commands
    // ---------------------------------------------------------------------------------------------

    /** Initiate an outgoing call on the specified device */
    fun dial(device: BluetoothDevice, uri: String): DirectCall? {
        Log.i(TAG, "dial(device=$device, uri=$uri)")
        return callAudioDevices[device]?.dial(uri)
    }

    /** Merge two calls into a conference on the specified device */
    fun conference(device: BluetoothDevice, call1: Call, call2: Call) {
        Log.i(TAG, "conference(device=$device, call1=$call1, call2=$call2)")
        callAudioDevices[device]?.conference(call1, call2)
    }

    // ---------------------------------------------------------------------------------------------
    // Callbacks
    // ---------------------------------------------------------------------------------------------

    private inner class CallAudioDeviceCallback(private val device: BluetoothDevice) :
        CallAudioDevice.Callback {

        override fun onCallAdded(call: DirectCall) {
            postDeviceOperation {
                Log.v(TAG, "[$device] onCallAdded(call=$call)")
                BluetoothCallingConnectionService.onCallAdded(device, call)
            }
        }

        override fun onCallRemoved(call: DirectCall) {
            postDeviceOperation {
                Log.v(TAG, "[$device] onCallRemoved(call=$call)")
                BluetoothCallingConnectionService.onCallRemoved(device, call)
            }
        }

        override fun onCallUpdated(call: DirectCall) {
            postDeviceOperation {
                Log.v(TAG, "[$device] onCallUpdated(call=$call)")
                BluetoothCallingConnectionService.onCallChanged(device, call)
            }
        }

        override fun onConferenceCallAdded(call: ConferenceCall) {
            postDeviceOperation {
                Log.v(TAG, "[$device] onConferenceCallAdded(call=$call)")
                BluetoothCallingConnectionService.onConferenceCallAdded(device, call)
            }
        }

        override fun onConferenceCallRemoved(call: ConferenceCall) {
            postDeviceOperation {
                Log.v(TAG, "[$device] onConferenceCallRemoved(call=$call)")
                BluetoothCallingConnectionService.onConferenceCallRemoved(device, call)
            }
        }

        override fun onConferenceCallUpdated(call: ConferenceCall) {
            postDeviceOperation {
                Log.v(TAG, "[$device] onConferenceCallUpdated(call=$call)")
                BluetoothCallingConnectionService.onConferenceCallChanged(device, call)
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Event Serialization
    // ---------------------------------------------------------------------------------------------

    /**
     * Posts a runnable to the CallAudioServer thread. This is the safe and preferred way to perform
     * any device based state modification or action, ensuring source events and requests to add and
     * remove are all serialized, handled in the order they arrive.
     *
     * @param block The code block to execute serially on the CallAudioServer thread.
     */
    private fun postDeviceOperation(block: suspend CoroutineScope.() -> Unit) = scope.launch {
        block()
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    /** Dump state for debugging */
    fun dump(sb: StringBuilder) {
        sb.appendLine("Service: CallAudioServer")
        sb.appendLine("    CallAudioDevices(${callAudioDevices.size}):")
        for ((device, callAudioDevice) in callAudioDevices) {
            callAudioDevice.dump(sb)
        }

        sb.appendLine()
        BluetoothCallingConnectionService.dump(sb)
    }
}
