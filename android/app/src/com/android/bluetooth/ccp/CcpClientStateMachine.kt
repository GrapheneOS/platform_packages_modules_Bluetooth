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
import android.os.Looper
import android.os.Message
import android.util.Log
import com.android.internal.annotations.VisibleForTesting
import com.android.internal.util.State
import com.android.internal.util.StateMachine
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap

/** State machine for CCP client connections. */
class CcpClientStateMachine
constructor(
    private val device: BluetoothDevice,
    private val service: CcpClientService,
    private val nativeInterface: CcpClientNativeInterface,
    looper: Looper,
) : StateMachine(TAG, looper), CcpClientEvents {

    private val disconnected = Disconnected()
    private val connecting = Connecting()
    private val connected = Connected()
    private val disconnecting = Disconnecting()

    @Volatile private var connectionState = BluetoothProfile.STATE_DISCONNECTED

    fun getConnectionState(): Int {
        return connectionState
    }

    fun connect() {
        sendMessage(MESSAGE_CONNECT)
    }

    fun disconnect() {
        sendMessage(MESSAGE_DISCONNECT)
    }

    fun onConnectionStateChanged(state: Int) {
        dispatchMessage(MESSAGE_CONNECTION_STATE_CHANGED, state)
    }

    @VisibleForTesting val calls = ConcurrentHashMap<Int, CcpCall>()
    @Volatile @VisibleForTesting var bearerProviderName: String? = null
    @Volatile @VisibleForTesting var supportedOpcodes: Int? = null
    @Volatile @VisibleForTesting var statusFlags: Int? = null
    @Volatile @VisibleForTesting var bearerTechnology: Int? = null
    @Volatile @VisibleForTesting var bearerUriSchemesSupported: String? = null
    @Volatile @VisibleForTesting var bearerSignalStrength: Int? = null

    private inline fun dispatchToCurrentState(action: (CcpClientEvents) -> Unit) {
        val currentState = getCurrentState()
        if (currentState is CcpClientEvents) {
            action(currentState)
        } else {
            logw("Current state ${currentState?.name} does not implement CcpClientEvents")
        }
    }

    override fun onDiscovered() = dispatchToCurrentState { it.onDiscovered() }

    override fun onCallState(callsList: Array<CcpCall>) = dispatchToCurrentState {
        it.onCallState(callsList)
    }

    override fun onCallControlResult(opcode: Int, callIndex: Int, result: Int) =
        dispatchToCurrentState {
            it.onCallControlResult(opcode, callIndex, result)
        }

    override fun onStatusFlags(flags: Int) = dispatchToCurrentState { it.onStatusFlags(flags) }

    override fun onBearerProviderName(name: String) = dispatchToCurrentState {
        it.onBearerProviderName(name)
    }

    override fun onBearerTechnology(technology: Int) = dispatchToCurrentState {
        it.onBearerTechnology(technology)
    }

    override fun onOpcodesSupportedChanged(opcodes: Int) = dispatchToCurrentState {
        it.onOpcodesSupportedChanged(opcodes)
    }

    override fun onBearerUriSchemesSupportedChanged(schemes: String) = dispatchToCurrentState {
        it.onBearerUriSchemesSupportedChanged(schemes)
    }

    override fun onTerminationReason(callIndex: Int, reasonCode: Int) = dispatchToCurrentState {
        it.onTerminationReason(callIndex, reasonCode)
    }

    override fun onIncomingCall(callIndex: Int, uri: String) = dispatchToCurrentState {
        it.onIncomingCall(callIndex, uri)
    }

    override fun onIncomingCallTarget(callIndex: Int, uri: String) = dispatchToCurrentState {
        it.onIncomingCallTarget(callIndex, uri)
    }

    override fun onCallFriendlyName(callIndex: Int, name: String) = dispatchToCurrentState {
        it.onCallFriendlyName(callIndex, name)
    }

    override fun onBearerSignalStrength(strength: Int) = dispatchToCurrentState {
        it.onBearerSignalStrength(strength)
    }

    init {
        addState(disconnected)
        addState(connecting)
        addState(connected)
        addState(disconnecting)

        setInitialState(disconnected)
        start()
    }

    fun cleanup() {
        logd("cleanup")
        quitNow()
    }

    fun isPendingReconnection(): Boolean {
        return hasDeferredMessages(MESSAGE_CONNECT) || hasMessages(MESSAGE_CONNECT)
    }

    fun hasDeferredMessagesFor(what: Int): Boolean {
        return super.hasDeferredMessages(what)
    }

    fun hasPendingMessages(what: Int): Boolean {
        return super.hasMessages(what)
    }

    private fun setMostRecentState(newState: Int) {
        if (connectionState != newState) {
            val oldState = connectionState
            connectionState = newState
            logd(
                "Connection state changed: ${BluetoothProfile.getConnectionStateName(oldState)}" +
                    " -> ${BluetoothProfile.getConnectionStateName(newState)}"
            )
            service.connectionStateChanged(device, oldState, newState)
        }
    }

    private fun getLogMessage(message: String): String {
        return "[$device] ${BluetoothProfile.getConnectionStateName(connectionState)}: $message"
    }

    override fun logv(message: String) {
        Log.v(TAG, getLogMessage(message))
    }

    override fun logd(message: String) {
        Log.d(TAG, getLogMessage(message))
    }

    override fun logi(message: String) {
        Log.i(TAG, getLogMessage(message))
    }

    override fun logw(message: String) {
        Log.w(TAG, getLogMessage(message))
    }

    override fun loge(message: String) {
        Log.e(TAG, getLogMessage(message))
    }

    private inner class Disconnected : State(), CcpClientEvents {
        override fun enter() {
            logi("Enter Disconnected")
            setMostRecentState(BluetoothProfile.STATE_DISCONNECTED)
            removeDeferredMessages(MESSAGE_DISCONNECT)
            calls.clear()
            bearerProviderName = null
            supportedOpcodes = null
            statusFlags = null
            bearerTechnology = null
            bearerUriSchemesSupported = null
            bearerSignalStrength = null
        }

        override fun processMessage(message: Message): Boolean {
            when (message.what) {
                MESSAGE_CONNECT -> {
                    nativeInterface.connect(device)
                    transitionTo(connecting)
                }
                MESSAGE_DISCONNECT -> logw("Already disconnected")
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    val incomingState = message.arg1
                    processConnectionEvent(incomingState)
                }
                else -> {
                    logw("Disconnected: unexpected message ${message.what}")
                    return NOT_HANDLED
                }
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            if (state == BluetoothProfile.STATE_CONNECTING) {
                if (service.okToConnect(device)) {
                    logi("Incoming Connecting request accepted")
                    transitionTo(connecting)
                } else {
                    logw("Incoming Connecting request rejected")
                    nativeInterface.disconnect(device)
                }
            } else if (state == BluetoothProfile.STATE_CONNECTED) {
                if (service.okToConnect(device)) {
                    logi("Incoming Connected request accepted")
                    setMostRecentState(BluetoothProfile.STATE_CONNECTING)
                    transitionTo(connected)
                } else {
                    logw("Incoming Connected request rejected")
                    nativeInterface.disconnect(device)
                }
            } else if (state == BluetoothProfile.STATE_DISCONNECTED) {
                logw("Already disconnected")
            } else {
                logw("Unexpected state change $state while disconnected")
            }
        }
    }

    private inner class Connecting : State(), CcpClientEvents {
        override fun enter() {
            logi("Enter Connecting")
            setMostRecentState(BluetoothProfile.STATE_CONNECTING)
            sendMessageDelayed(MESSAGE_CONNECT_TIMEOUT, CONNECT_TIMEOUT.toMillis())
        }

        override fun exit() {
            removeMessages(MESSAGE_CONNECT_TIMEOUT)
        }

        override fun processMessage(message: Message): Boolean {
            when (message.what) {
                MESSAGE_CONNECT -> logw("Already connecting")
                MESSAGE_DISCONNECT -> {
                    logi("Connection canceled")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
                MESSAGE_CONNECT_TIMEOUT -> {
                    logw("Connection timeout")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    val incomingState = message.arg1
                    processConnectionEvent(incomingState)
                }
                else -> {
                    logw("Connecting: unexpected message ${message.what}")
                    return NOT_HANDLED
                }
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            if (state == BluetoothProfile.STATE_CONNECTED) {
                transitionTo(connected)
            } else if (state == BluetoothProfile.STATE_DISCONNECTED) {
                logw("Device disconnected")
                transitionTo(disconnected)
            } else if (state == BluetoothProfile.STATE_DISCONNECTING) {
                logw("Interrupted: device is disconnecting")
                transitionTo(disconnecting)
            } else {
                logw("Unexpected state change $state while connecting")
            }
        }
    }

    private inner class Connected : State(), CcpClientEvents {
        override fun enter() {
            logi("Enter Connected")
            setMostRecentState(BluetoothProfile.STATE_CONNECTED)
            removeDeferredMessages(MESSAGE_CONNECT)
        }

        override fun processMessage(message: Message): Boolean {
            when (message.what) {
                MESSAGE_CONNECT -> logw("Already connected")
                MESSAGE_DISCONNECT -> {
                    logi("Disconnecting")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnecting)
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    val incomingState = message.arg1
                    processConnectionEvent(incomingState)
                }
                else -> {
                    logw("Connected: unexpected message ${message.what}")
                    return NOT_HANDLED
                }
            }
            return HANDLED
        }

        override fun onDiscovered() {
            logd("onDiscovered")
            calls.clear()
            bearerProviderName = null
            supportedOpcodes = null
            statusFlags = null
            bearerTechnology = null
            bearerUriSchemesSupported = null
            bearerSignalStrength = null
        }

        override fun onCallState(callsList: Array<CcpCall>) {
            logd("onCallState: calls=${callsList.contentToString()}")
            calls.clear()
            callsList.forEach { call -> calls[call.index] = call }
        }

        override fun onStatusFlags(flags: Int) {
            logd("onStatusFlags: flags=${CcpUtils.statusFlagsToString(flags)}")
            statusFlags = flags
        }

        override fun onBearerProviderName(name: String) {
            logd("onBearerProviderName: name=$name")
            bearerProviderName = name
        }

        override fun onBearerTechnology(technology: Int) {
            logd("onBearerTechnology: technology=${CcpUtils.bearerTechnologyToString(technology)}")
            bearerTechnology = technology
        }

        override fun onOpcodesSupportedChanged(opcodes: Int) {
            logd("onOpcodesSupportedChanged: opcodes=${CcpUtils.supportedOpcodesToString(opcodes)}")
            supportedOpcodes = opcodes
        }

        override fun onBearerUriSchemesSupportedChanged(schemes: String) {
            logd("onBearerUriSchemesSupportedChanged: schemes=$schemes")
            bearerUriSchemesSupported = schemes
        }

        override fun onBearerSignalStrength(strength: Int) {
            logd("onBearerSignalStrength: strength=$strength")
            bearerSignalStrength = strength
        }

        private fun processConnectionEvent(state: Int) {
            if (state == BluetoothProfile.STATE_DISCONNECTED) {
                logi("Disconnected")
                setMostRecentState(BluetoothProfile.STATE_DISCONNECTING)
                transitionTo(disconnected)
            } else if (state == BluetoothProfile.STATE_DISCONNECTING) {
                logi("Disconnecting")
                transitionTo(disconnecting)
            } else {
                logw("Unexpected state change $state while connected")
            }
        }
    }

    private inner class Disconnecting : State(), CcpClientEvents {
        override fun enter() {
            logi("Enter Disconnecting")
            setMostRecentState(BluetoothProfile.STATE_DISCONNECTING)
            sendMessageDelayed(MESSAGE_DISCONNECT_TIMEOUT, CONNECT_TIMEOUT.toMillis())
        }

        override fun exit() {
            removeMessages(MESSAGE_DISCONNECT_TIMEOUT)
        }

        override fun processMessage(message: Message): Boolean {
            when (message.what) {
                MESSAGE_CONNECT -> {
                    if (!hasDeferredMessages(MESSAGE_CONNECT)) {
                        deferMessage(message)
                    } else {
                        logd("Connect already scheduled")
                    }
                }
                MESSAGE_DISCONNECT -> {
                    logi("Disconnect is ongoing")
                    if (hasDeferredMessages(MESSAGE_CONNECT)) {
                        logd("Removing scheduled connect")
                        removeDeferredMessages(MESSAGE_CONNECT)
                    }
                }
                MESSAGE_DISCONNECT_TIMEOUT -> {
                    logw("Disconnect timeout")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    val incomingState = message.arg1
                    processConnectionEvent(incomingState)
                }
                else -> {
                    logw("Disconnecting: unexpected message ${message.what}")
                    return NOT_HANDLED
                }
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            if (state == BluetoothProfile.STATE_DISCONNECTED) {
                logi("Disconnected")
                transitionTo(disconnected)
            } else if (state == BluetoothProfile.STATE_CONNECTED) {
                if (service.okToConnect(device)) {
                    logw("Interrupted: device is connected")
                    transitionTo(connected)
                } else {
                    logw("Incoming Connected request rejected")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
            } else if (state == BluetoothProfile.STATE_CONNECTING) {
                if (service.okToConnect(device)) {
                    logi("Interrupted: try to reconnect")
                    transitionTo(connecting)
                } else {
                    logw("Incoming Connecting request rejected")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
            } else {
                logw("Unexpected state change $state while disconnecting")
            }
        }
    }

    fun dump(sb: StringBuilder) {
        sb.appendLine("  Device: $device")
        sb.appendLine(
            "  Connection State: ${BluetoothProfile.getConnectionStateName(connectionState)}"
        )
        sb.appendLine("  Bearer Provider Name: $bearerProviderName")
        sb.appendLine("  Bearer Technology: ${CcpUtils.bearerTechnologyToString(bearerTechnology)}")
        sb.appendLine("  Supported Opcodes: ${CcpUtils.supportedOpcodesToString(supportedOpcodes)}")
        sb.appendLine("  Bearer URI Schemes Supported: $bearerUriSchemesSupported")
        sb.appendLine("  Bearer Signal Strength: $bearerSignalStrength")
        sb.appendLine("  Status Flags: ${CcpUtils.statusFlagsToString(statusFlags)}")
        sb.appendLine("  Calls: ${calls.size}")
        for ((index, call) in calls) {
            sb.appendLine("    Index: $index, Call: $call")
        }
    }

    companion object {
        private const val TAG = "CcpClientStateMachine"

        const val MESSAGE_CONNECT = 1
        const val MESSAGE_DISCONNECT = 2
        const val MESSAGE_CONNECTION_STATE_CHANGED = 3
        const val MESSAGE_CONNECT_TIMEOUT = 5
        const val MESSAGE_DISCONNECT_TIMEOUT = 6

        private val CONNECT_TIMEOUT = Duration.ofSeconds(30)
    }
}
