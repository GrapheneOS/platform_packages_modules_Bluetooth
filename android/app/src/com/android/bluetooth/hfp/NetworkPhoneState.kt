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

package com.android.bluetooth.hfp

import android.bluetooth.BluetoothDevice
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import android.telephony.ServiceState
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.internal.annotations.GuardedBy

/**
 * Class that manages Network states for non-cellular devices (e.g., Desktop, TV)
 *
 * Note: The methods in this class are not thread safe, don't call them from multiple threads. Call
 * them from the HeadsetPhoneStateMachine message handler only.
 */
class NetworkPhoneState(
    adapterService: AdapterService,
    private val headsetService: HeadsetService,
    looper: Looper,
) : HeadsetPhoneState {

    private val connectivityManager =
        requireNotNull(adapterService.getSystemService(ConnectivityManager::class.java))
    private val handler = Handler(looper)
    private val cindRoamVal = HeadsetHalConstants.SERVICE_TYPE_HOME

    @GuardedBy("deviceEventMap") private val deviceEventMap = mutableMapOf<BluetoothDevice, Int>()

    @GuardedBy("deviceEventMap")
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @GuardedBy("deviceEventMap") private var hasNetwork = false

    @GuardedBy("deviceEventMap")
    private var networkRssi = NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED

    private var cindServiceVal = HeadsetHalConstants.NETWORK_STATE_NOT_AVAILABLE
    private var numActiveCallVal = 0
    private var callStateVal = HeadsetHalConstants.CALL_STATE_IDLE
    private var numHeldCallVal = 0
    private var cindSignalVal = 0
    private var cindBatteryChargeVal = 0

    init {
        val caps = connectivityManager.getNetworkCapabilities(connectivityManager.activeNetwork)
        if (caps != null) {
            hasNetwork = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            networkRssi = caps.signalStrength
        }
        cindServiceVal =
            if (hasNetwork) HeadsetHalConstants.NETWORK_STATE_AVAILABLE
            else HeadsetHalConstants.NETWORK_STATE_NOT_AVAILABLE
        cindSignalVal = calculateSignalLevel(hasNetwork, networkRssi)
        Log.i(
            TAG,
            "Initialized NetworkPhoneState fallback for non-cellular device. initialService=$cindServiceVal, initialSignal=$cindSignalVal (rssi=$networkRssi)",
        )
    }

    override fun getCindService(): Int = cindServiceVal

    override fun getNumActiveCall(): Int = numActiveCallVal

    override fun setNumActiveCall(numActive: Int) {
        numActiveCallVal = numActive
    }

    override fun getCallState(): Int = callStateVal

    override fun setCallState(callState: Int) {
        callStateVal = callState
    }

    override fun getNumHeldCall(): Int = numHeldCallVal

    override fun setNumHeldCall(numHeldCall: Int) {
        numHeldCallVal = numHeldCall
    }

    override fun getServiceState(): ServiceState? = null

    override fun getCindSignal(): Int = cindSignalVal

    override fun getCindRoam(): Int = cindRoamVal

    override fun getCindBatteryCharge(): Int = cindBatteryChargeVal

    override fun setCindBatteryCharge(batteryLevel: Int) {
        if (cindBatteryChargeVal != batteryLevel) {
            cindBatteryChargeVal = batteryLevel
            sendDeviceStateChanged()
        }
    }

    override fun isInCall(): Boolean = numActiveCallVal >= 1

    override fun cleanup() {
        synchronized(deviceEventMap) {
            deviceEventMap.clear()
            stopListenForNetworkState()
        }
    }

    override fun toString(): String {
        val events: Int
        synchronized(deviceEventMap) { events = getEventsToListen() }
        return "NetworkPhoneState [mService=$cindServiceVal, mNumActive=$numActiveCallVal, " +
            "mCallState=$callStateVal, mNumHeld=$numHeldCallVal, mSignal=$cindSignalVal, " +
            "mRoam=$cindRoamVal, mBatteryCharge=$cindBatteryChargeVal, Events=$events]"
    }

    override fun listenForPhoneState(device: BluetoothDevice, events: Int) {
        synchronized(deviceEventMap) {
            val prevEvents = getEventsToListen()
            Log.i(
                TAG,
                "listenForPhoneState: device=$device, events=$events, prevEvents=$prevEvents",
            )
            if (events == LISTEN_NONE) {
                deviceEventMap.remove(device)
            } else {
                deviceEventMap[device] = events
            }
            val updatedEvents = getEventsToListen()
            Log.i(TAG, "listenForPhoneState: updatedEvents=$updatedEvents")

            val wasListening = prevEvents != LISTEN_NONE
            val isListening = updatedEvents != LISTEN_NONE

            if (wasListening != isListening) {
                if (isListening) startListenForNetworkState() else stopListenForNetworkState()
            }
        }
    }

    @GuardedBy("deviceEventMap")
    private fun getEventsToListen(): Int {
        return deviceEventMap.values.fold(LISTEN_NONE) { a, b -> a or b }
    }

    @GuardedBy("deviceEventMap")
    private fun startListenForNetworkState() {
        if (networkCallback != null) {
            return
        }
        Log.i(TAG, "startListenForNetworkState")
        networkCallback =
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    Log.i(TAG, "NetworkCallback: onAvailable network=$network")
                    val caps = connectivityManager.getNetworkCapabilities(network)
                    val rssi =
                        caps?.signalStrength ?: NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED
                    updateNetworkState(newHasNetwork = true, newRssi = rssi)
                }

                override fun onLost(network: Network) {
                    Log.i(TAG, "NetworkCallback: onLost network=$network")
                    updateNetworkState(false, NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED)
                }

                override fun onCapabilitiesChanged(
                    network: Network,
                    networkCapabilities: NetworkCapabilities,
                ) {
                    val hasInternet =
                        networkCapabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_INTERNET
                        )
                    val rssi = networkCapabilities.signalStrength
                    Log.i(
                        TAG,
                        "NetworkCallback: onCapabilitiesChanged network=$network, hasInternet=$hasInternet, rssi=$rssi",
                    )
                    updateNetworkState(newHasNetwork = hasInternet, newRssi = rssi)
                }
            }

        connectivityManager.registerDefaultNetworkCallback(networkCallback!!, handler)

        val caps = connectivityManager.getNetworkCapabilities(connectivityManager.activeNetwork)
        if (caps != null) {
            hasNetwork = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            networkRssi = caps.signalStrength
        } else {
            hasNetwork = false
            networkRssi = NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED
        }
        cindServiceVal =
            if (hasNetwork) HeadsetHalConstants.NETWORK_STATE_AVAILABLE
            else HeadsetHalConstants.NETWORK_STATE_NOT_AVAILABLE
        cindSignalVal = calculateSignalLevel(hasNetwork, networkRssi)
        Log.i(
            TAG,
            "startListenForNetworkState: initialHasNetwork=$hasNetwork, initialNetworkRssi=$networkRssi, service=$cindServiceVal, signal=$cindSignalVal",
        )
        sendDeviceStateChanged()
    }

    @GuardedBy("deviceEventMap")
    private fun stopListenForNetworkState() {
        Log.i(TAG, "stopListenForNetworkState")
        networkCallback?.let { connectivityManager.unregisterNetworkCallback(it) }
        networkCallback = null
    }

    @GuardedBy("deviceEventMap")
    private fun updateNetworkState(newHasNetwork: Boolean, newRssi: Int) {
        Log.d(
            TAG,
            "updateNetworkState: oldHasNetwork=$hasNetwork, newHasNetwork=$newHasNetwork, oldRssi=$networkRssi, newRssi=$newRssi",
        )
        if (hasNetwork != newHasNetwork || networkRssi != newRssi) {
            hasNetwork = newHasNetwork
            networkRssi = newRssi
            updateCindServiceWithNetworkState()
        }
    }

    private fun calculateSignalLevel(hasNetwork: Boolean, rssi: Int): Int {
        if (!hasNetwork) {
            return 0
        }
        if (rssi == NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED) {
            return 5 // Default full signal for Ethernet or unspecified transport
        }
        if (rssi <= MIN_RSSI) {
            return 0
        }
        if (rssi >= MAX_RSSI) {
            return 5
        }
        val inputRange = (MAX_RSSI - MIN_RSSI).toFloat()
        val outputRange = 5f
        return ((rssi - MIN_RSSI).toFloat() * outputRange / inputRange).toInt()
    }

    @GuardedBy("deviceEventMap")
    private fun updateCindServiceWithNetworkState() {
        val newService =
            if (hasNetwork) HeadsetHalConstants.NETWORK_STATE_AVAILABLE
            else HeadsetHalConstants.NETWORK_STATE_NOT_AVAILABLE
        val newSignal = calculateSignalLevel(hasNetwork, networkRssi)
        Log.i(
            TAG,
            "updateCindServiceWithNetworkState: cindService=$cindServiceVal -> $newService, cindSignal=$cindSignalVal -> $newSignal (rssi=$networkRssi)",
        )
        if (cindServiceVal != newService || cindSignalVal != newSignal) {
            cindServiceVal = newService
            cindSignalVal = newSignal
            sendDeviceStateChanged()
        }
    }

    @Synchronized
    private fun sendDeviceStateChanged() {
        Log.v(
            TAG,
            "sendDeviceStateChanged. service=$cindServiceVal signal=$cindSignalVal roam=$cindRoamVal batteryCharge=$cindBatteryChargeVal",
        )
        headsetService.onDeviceStateChanged(
            HeadsetDeviceState(cindServiceVal, cindRoamVal, cindSignalVal, cindBatteryChargeVal)
        )
    }

    companion object {
        private val TAG = NetworkPhoneState::class.java.simpleName

        // PhoneStateListener.LISTEN_NONE is 0. Defined locally to avoid deprecation warnings
        // from PhoneStateListener.
        private const val LISTEN_NONE = 0

        // Default RSSI bounds in dBm for signal level calculation. Defined locally to avoid
        // calling deprecated WifiManager.calculateSignalLevel(rssi, numLevels).
        private const val MIN_RSSI = -100
        private const val MAX_RSSI = -55
    }
}
