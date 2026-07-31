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

package com.android.bluetooth.ccp

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.os.Handler
import android.os.Looper
import android.os.SystemProperties
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.profile.ConnectableProfile
import java.util.concurrent.ConcurrentHashMap

/** Call Control Profile (CCP) Client service. Handles LE Audio Call Control Profile client role. */
class CcpClientService
@JvmOverloads
constructor(
    adapterService: AdapterService,
    private val looper: Looper = Looper.getMainLooper(),
    initNativeInterface: CcpClientNativeInterface? = null,
) : ConnectableProfile(BluetoothProfile.CCP_CLIENT, adapterService) {

    private val handler: Handler = Handler(looper)
    private val nativeCallback = CcpClientNativeCallback(adapterService, this)
    private val nativeInterface: CcpClientNativeInterface =
        initNativeInterface ?: CcpClientNativeInterface(nativeCallback)

    private val stateMachines = ConcurrentHashMap<BluetoothDevice, CcpClientStateMachine>()

    // --- Service Teardown & Lifecycle ---
    override fun initBinder(): IProfileServiceBinder? {
        return null
    }

    init {
        Log.d(TAG, "init()")
        nativeInterface.init()
    }

    override fun cleanup() {
        Log.d(TAG, "cleanup()")
        for (sm in stateMachines.values) {
            sm.cleanup()
        }
        stateMachines.clear()
        nativeInterface.cleanup()
    }

    // --- ConnectableProfile Implementation ---
    override fun connect(device: BluetoothDevice): Boolean {
        Log.d(TAG, "connect($device)")
        if (!okToConnect(device)) return false

        handler.post {
            val sm = getOrCreateStateMachine(device)
            sm.connect()
        }
        return true
    }

    override fun disconnect(device: BluetoothDevice): Boolean {
        Log.d(TAG, "disconnect($device)")
        handler.post {
            val sm = stateMachines[device]
            if (sm == null) {
                Log.e(TAG, "Ignored disconnect request for $device : no state machine")
                return@post
            }
            sm.disconnect()
        }
        return true
    }

    override fun getConnectionState(device: BluetoothDevice): Int {
        val sm = stateMachines[device] ?: return BluetoothProfile.STATE_DISCONNECTED
        return sm.getConnectionState()
    }

    override fun setConnectionPolicy(device: BluetoothDevice, connectionPolicy: Int): Boolean {
        Log.d(TAG, "setConnectionPolicy: device=$device, policy=$connectionPolicy")
        adapterService.setProfileConnectionPolicy(
            device,
            BluetoothProfile.CCP_CLIENT,
            connectionPolicy,
        )
        if (connectionPolicy == BluetoothProfile.CONNECTION_POLICY_ALLOWED) {
            connect(device)
        } else if (connectionPolicy == BluetoothProfile.CONNECTION_POLICY_FORBIDDEN) {
            disconnect(device)
        }
        return true
    }

    // --- Bond State Management ---
    override fun handleBondStateChanged(
        device: BluetoothDevice,
        fromState: Int,
        toState: Int,
        transport: Int,
    ) {
        handler.post { bondStateChanged(device, toState, transport) }
    }

    private fun bondStateChanged(device: BluetoothDevice, bondState: Int, transport: Int) {
        Log.d(TAG, "Bond state changed for device: $device state: $bondState transport: $transport")
        if (
            bondState != BluetoothDevice.BOND_NONE ||
                (Flags.manageBondsByTransport() && transport == BluetoothDevice.TRANSPORT_BREDR)
        ) {
            return
        }
        val sm = stateMachines[device] ?: return
        if (sm.getConnectionState() != BluetoothProfile.STATE_DISCONNECTED) {
            Log.i(TAG, "Disconnecting device because it was unbonded.")
            disconnect(device)
            return
        }
        removeStateMachine(device)
    }

    // --- State Machine Management & Notifications ---
    fun getOrCreateStateMachine(device: BluetoothDevice): CcpClientStateMachine {
        return stateMachines.computeIfAbsent(device) {
            Log.d(TAG, "Creating a new state machine for $device")
            CcpClientStateMachine(device, this, nativeInterface, looper)
        }
    }

    internal fun removeStateMachine(device: BluetoothDevice) {
        val sm = stateMachines.remove(device)
        if (sm == null) {
            Log.w(TAG, "removeStateMachine: device $device does not have a state machine")
            return
        }
        Log.i(TAG, "removeStateMachine: removing state machine for device: $device")
        sm.cleanup()
    }

    fun connectionStateChanged(device: BluetoothDevice, fromState: Int, toState: Int) {
        Log.d(
            TAG,
            "connectionStateChanged: device=$device, ${BluetoothProfile.getConnectionStateName(fromState)} -> ${BluetoothProfile.getConnectionStateName(toState)}",
        )
        if (toState == BluetoothProfile.STATE_DISCONNECTED) {
            handler.post {
                val sm = stateMachines[device]
                if (
                    sm != null &&
                        sm.getConnectionState() == BluetoothProfile.STATE_DISCONNECTED &&
                        !sm.isPendingReconnection()
                ) {
                    removeStateMachine(device)
                }
            }
        }
    }

    // --- JNI Callbacks & Event Handling ---
    fun onConnectionStateChanged(device: BluetoothDevice, state: Int) {
        handler.post {
            val sm = stateMachines[device]
            if (sm == null) {
                if (state != BluetoothProfile.STATE_DISCONNECTED) {
                    val newSm = getOrCreateStateMachine(device)
                    newSm.onConnectionStateChanged(state)
                }
            } else {
                sm.onConnectionStateChanged(state)
            }
        }
    }

    fun executeOnStateMachine(device: BluetoothDevice, action: (CcpClientStateMachine) -> Unit) {
        handler.post {
            val sm = stateMachines[device]
            if (sm != null) {
                action(sm)
            } else {
                Log.w(TAG, "executeOnStateMachine: no SM for $device")
            }
        }
    }

    fun post(consumer: (CcpClientService) -> Unit) {
        handler.post {
            if (!isAvailable) {
                Log.e(TAG, "Service is no longer available")
                return@post
            }
            consumer.invoke(this)
        }
    }

    // --- Observability & Dumpsys ---
    override fun dump(sb: java.lang.StringBuilder) {
        super.dump(sb)
        sb.append("\n  CcpClientService:\n")
        for (sm in stateMachines.values) {
            sm.dump(sb)
        }
    }

    // --- Companion Object & Feature Flag ---
    companion object {
        private const val TAG = "CcpClientService"

        @JvmStatic
        fun isEnabled(): Boolean {
            return Flags.leaudioCcpIntegration() &&
                SystemProperties.getBoolean("bluetooth.profile.tmap.call_terminal.enabled", false)
        }
    }
}
