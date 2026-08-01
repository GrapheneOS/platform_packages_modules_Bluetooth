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

import android.bluetooth.BluetoothProfile
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.profile.NativeCallback

/** Callbacks from the CcpClientNativeInterface back to the Android Kotlin layer. */
class CcpClientNativeCallback(
    adapterService: AdapterService,
    private val service: CcpClientService,
) : NativeCallback(adapterService) {

    fun onConnectionStateChanged(address: ByteArray, state: Int) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onConnectionStateChanged: device=$device, state=${BluetoothProfile.getConnectionStateName(state)} ($state)",
        )
        service.onConnectionStateChanged(device, state)
    }

    fun onDiscovered(address: ByteArray) {
        val device = getDevice(address)
        Log.d(TAG, "onDiscovered: device=$device")
        service.executeOnStateMachine(device) { sm -> sm.onDiscovered() }
    }

    fun onCallState(address: ByteArray, calls: Array<CcpCall>) {
        val device = getDevice(address)
        Log.d(TAG, "onCallState: device=$device, calls=${calls.contentToString()}")
        service.executeOnStateMachine(device) { sm -> sm.onCallState(calls) }
    }

    fun onCallControlResult(address: ByteArray, opcode: Int, callIndex: Int, result: Int) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onCallControlResult: device=$device, opcode=${CcpUtils.opcodeToString(opcode)}, callIndex=$callIndex, result=${CcpUtils.callControlResultToString(result)}",
        )
        service.executeOnStateMachine(device) { sm ->
            sm.onCallControlResult(opcode, callIndex, result)
        }
    }

    fun onStatusFlags(address: ByteArray, flags: Int) {
        val device = getDevice(address)
        Log.d(TAG, "onStatusFlags: device=$device, flags=${CcpUtils.statusFlagsToString(flags)}")
        service.executeOnStateMachine(device) { sm -> sm.onStatusFlags(flags) }
    }

    fun onBearerProviderName(address: ByteArray, name: String) {
        val device = getDevice(address)
        Log.d(TAG, "onBearerProviderName: device=$device, name=$name")
        service.executeOnStateMachine(device) { sm -> sm.onBearerProviderName(name) }
    }

    fun onBearerTechnology(address: ByteArray, technology: Int) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onBearerTechnology: device=$device, technology=${CcpUtils.bearerTechnologyToString(technology)}",
        )
        service.executeOnStateMachine(device) { sm -> sm.onBearerTechnology(technology) }
    }

    fun onOpcodesSupportedChanged(address: ByteArray, opcodes: Int) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onOpcodesSupportedChanged: device=$device, opcodes=${CcpUtils.supportedOpcodesToString(opcodes)}",
        )
        service.executeOnStateMachine(device) { sm -> sm.onOpcodesSupportedChanged(opcodes) }
    }

    fun onBearerUriSchemesSupportedChanged(address: ByteArray, schemes: String) {
        val device = getDevice(address)
        Log.d(TAG, "onBearerUriSchemesSupportedChanged: device=$device, schemes=$schemes")
        service.executeOnStateMachine(device) { sm ->
            sm.onBearerUriSchemesSupportedChanged(schemes)
        }
    }

    fun onTerminationReason(address: ByteArray, callIndex: Int, reasonCode: Int) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onTerminationReason: device=$device, callIndex=$callIndex, reasonCode=${CcpUtils.terminationReasonToString(reasonCode)}",
        )
        service.executeOnStateMachine(device) { sm ->
            sm.onTerminationReason(callIndex, reasonCode)
        }
    }

    fun onIncomingCall(address: ByteArray, callIndex: Int, uri: String) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onIncomingCall: device=$device, callIndex=$callIndex, uri=${CcpUtils.getSafeUri(uri)}",
        )
        service.executeOnStateMachine(device) { sm -> sm.onIncomingCall(callIndex, uri) }
    }

    fun onIncomingCallTarget(address: ByteArray, callIndex: Int, uri: String) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onIncomingCallTarget: device=$device, callIndex=$callIndex, uri=${CcpUtils.getSafeUri(uri)}",
        )
        service.executeOnStateMachine(device) { sm -> sm.onIncomingCallTarget(callIndex, uri) }
    }

    fun onCallFriendlyName(address: ByteArray, callIndex: Int, name: String) {
        val device = getDevice(address)
        Log.d(
            TAG,
            "onCallFriendlyName: device=$device, callIndex=$callIndex, name=${CcpUtils.getSafeFriendlyName(name)}",
        )
        service.executeOnStateMachine(device) { sm -> sm.onCallFriendlyName(callIndex, name) }
    }

    fun onBearerSignalStrength(address: ByteArray, strength: Int) {
        val device = getDevice(address)
        Log.d(TAG, "onBearerSignalStrength: device=$device, strength=$strength")
        service.executeOnStateMachine(device) { sm -> sm.onBearerSignalStrength(strength) }
    }

    companion object {
        private val TAG = CcpClientNativeCallback::class.java.simpleName
    }
}
