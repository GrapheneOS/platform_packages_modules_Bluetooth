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

package com.android.bluetooth.btservice

import android.app.BroadcastOptions
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.content.AttributionSource
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import android.os.Message
import android.util.Log
import android.util.Pair
import com.android.bluetooth.BluetoothEventLogger
import com.android.bluetooth.Util
import com.android.bluetooth.flags.Flags
import com.android.internal.annotations.GuardedBy
import com.android.internal.util.State
import com.android.internal.util.StateMachine
import java.io.PrintWriter

/** Manages device discovery process and interactions with AdapterService. */
class DeviceDiscovery(
    private val adapterService: AdapterService,
    looper: Looper,
    private val nativeInterface: AdapterNativeInterface,
) {

    private val TAG = Util.BT_PREFIX + DeviceDiscovery::class.java.simpleName

    private val discoveringPackages: MutableMap<String, DiscoveringPackageInfo> = HashMap()

    // Packages that are in the process of starting discovery
    @GuardedBy("discoveringPackages")
    private val discoveringPackagesInTransition: MutableMap<String, DiscoveringPackageInfo> =
        HashMap()

    // Used to broadcast discovered devices to new packages starting discovery.
    @GuardedBy("discoveringPackages")
    private val discoveredDevices: MutableSet<BluetoothDevice> = HashSet()

    private val deviceDiscoveryLogger = BluetoothEventLogger(15, "Device Discovery Events")

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    internal var nativeDiscovering: Boolean = false

    @Volatile
    internal var discoveryEndMs: Long = 0 // Time (ms since epoch) that discovery ended or will end.

    private val stateMachine = DiscoveryStateMachine(looper)

    fun start() {
        stateMachine.start()
    }

    fun cleanup() {
        stateMachine.quitNow()
    }

    private inner class DiscoveryStateMachine(looper: Looper) :
        StateMachine("DiscoveryStateMachine", looper) {

        private val stateIdle = StateIdle()
        private val stateDiscovering = StateDiscovering()
        private val stateTransitionToStart = StateTransitionToStart()
        private val stateTransitionToCancel = StateTransitionToCancel()

        init {
            addState(stateIdle)
            addState(stateDiscovering)
            addState(stateTransitionToStart)
            addState(stateTransitionToCancel)

            setInitialState(stateIdle)
        }

        internal inner class StateIdle : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateIdle")
            }

            override fun processMessage(msg: Message): Boolean {
                return when (msg.what) {
                    START_DISCOVERY_API -> {
                        val pair = msg.obj as Pair<String, DiscoveringPackageInfo>
                        val packageName = pair.first

                        synchronized(discoveringPackages) {
                            if (discoveringPackagesInTransition.containsKey(packageName)) {
                                if (nativeInterface.startDiscovery()) {
                                    transitionTo(stateTransitionToStart)
                                } else {
                                    discoveringPackagesInTransition.remove(packageName)
                                    Log.e(TAG, "Native startDiscovery failed in StateIdle")
                                }
                            }
                        }
                        HANDLED
                    }
                    CANCEL_DISCOVERY_API,
                    DISCOVERY_STARTED_CB,
                    DISCOVERY_FINISHED_CB -> {
                        Log.e(TAG, "Unexpected message: ${msg.what}, ignoring in StateIdle")
                        HANDLED
                    }
                    else -> NOT_HANDLED
                }
            }
        }

        internal inner class StateDiscovering : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateDiscovering")
                executeDiscoveryStartedCb()
            }

            override fun processMessage(msg: Message): Boolean {
                return when (msg.what) {
                    START_DISCOVERY_API -> {
                        val pair = msg.obj as Pair<String, DiscoveringPackageInfo>
                        val packageName = pair.first
                        val pkgInfo = pair.second

                        synchronized(discoveringPackages) {
                            val currentPkgInfo = discoveringPackagesInTransition.remove(packageName)
                            if (currentPkgInfo != null) {
                                // Broadcast discovery started intent to the package.
                                broadcastDiscoveryStartedIntent(packageName)

                                // Broadcast all the discovered devices to the package that just
                                // started discovery.
                                broadcastDiscoveryResults(packageName, pkgInfo)

                                // Now commit the package in transition to the actual discovering
                                // packages, so that it will be included in subsequent broadcasts.
                                discoveringPackages[packageName] = currentPkgInfo
                            }
                        }
                        HANDLED
                    }
                    CANCEL_DISCOVERY_API -> {
                        if (nativeInterface.cancelDiscovery()) {
                            transitionTo(stateTransitionToCancel)
                        } else {
                            Log.e(TAG, "Native cancelDiscovery failed in StateDiscovering")
                        }
                        HANDLED
                    }
                    DISCOVERY_STARTED_CB -> {
                        Log.e(
                            TAG,
                            "Unexpected DISCOVERY_STARTED_CB received in StateDiscovering, ignoring",
                        )
                        HANDLED
                    }
                    DISCOVERY_FINISHED_CB -> {
                        executeDiscoveryFinishedCb()
                        transitionTo(stateIdle)
                        HANDLED
                    }
                    else -> NOT_HANDLED
                }
            }
        }

        internal inner class StateTransitionToStart : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateTransitionToStart")
            }

            override fun processMessage(msg: Message): Boolean {
                return when (msg.what) {
                    START_DISCOVERY_API -> {
                        // Do nothing, already in transition to start and the package will be added
                        // to discoveringPackages once the transition is complete.
                        Log.d(TAG, "StateTransitionToStart: Ignoring start discovery")
                        HANDLED
                    }
                    CANCEL_DISCOVERY_API -> {
                        // Cannot cancel discovery while in transition to start.
                        deferMessage(msg)
                        HANDLED
                    }
                    DISCOVERY_STARTED_CB -> {
                        transitionTo(stateDiscovering)
                        HANDLED
                    }
                    DISCOVERY_FINISHED_CB -> {
                        Log.e(
                            TAG,
                            "StateTransitionToStart: DISCOVERY_FINISHED_CB should not be received in this state, ignoring.",
                        )
                        HANDLED
                    }
                    else -> NOT_HANDLED
                }
            }
        }

        internal inner class StateTransitionToCancel : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateTransitionToCancel")
            }

            override fun processMessage(msg: Message): Boolean {
                return when (msg.what) {
                    START_DISCOVERY_API -> {
                        deferMessage(msg)
                        HANDLED
                    }
                    CANCEL_DISCOVERY_API,
                    DISCOVERY_STARTED_CB -> {
                        // Do nothing, already in transition to cancel.
                        Log.e(
                            TAG,
                            "StateTransitionToCancel: ${msg.what} should not be received in this state, ignoring.",
                        )
                        HANDLED
                    }
                    DISCOVERY_FINISHED_CB -> {
                        executeDiscoveryFinishedCb()
                        transitionTo(stateIdle)
                        HANDLED
                    }
                    else -> NOT_HANDLED
                }
            }
        }

        fun isStateDiscovering(): Boolean {
            return currentState is StateDiscovering
        }
    }

    /** @return broadcast options for ACTION_DISCOVERY_FINISHED broadcast */
    fun getBroadcastOptionsForDiscoveryFinished(): Bundle {
        val options = Util.getTempBroadcastOptions()
        options.setDeliveryGroupPolicy(BroadcastOptions.DELIVERY_GROUP_POLICY_MOST_RECENT)
        options.setDeferralPolicy(BroadcastOptions.DEFERRAL_POLICY_UNTIL_ACTIVE)
        return options.toBundle()
    }

    fun startDiscovery(source: AttributionSource, pkgInfo: DiscoveringPackageInfo): Boolean {
        val callingPackage = source.packageName
        if (callingPackage == null) {
            Log.e(TAG, "startDiscovery: callingPackage is null")
            return false
        }

        deviceDiscoveryLogger.logi(TAG, "startDiscovery: App: $callingPackage")

        if (!Flags.fixAddDiscoveringPkg()) {
            return startDiscoveryLegacy(callingPackage, pkgInfo)
        }

        // New logic with transition state
        synchronized(discoveringPackages) {
            if (
                discoveringPackages[callingPackage] != null ||
                    discoveringPackagesInTransition[callingPackage] != null
            ) {
                Log.d(TAG, "startDiscovery: discovery already started by the same package")
                return false
            } else if (discoveringPackages.isEmpty() && !adapterService.isNativeAvailable) {
                Log.e(
                    TAG,
                    "startDiscovery: Native not available, so cannot start discovery and no discovering packages found!",
                )
                return false
            }

            discoveringPackagesInTransition[callingPackage] = pkgInfo

            val msg = stateMachine.obtainMessage(START_DISCOVERY_API)
            msg.obj = Pair(callingPackage, pkgInfo)
            stateMachine.sendMessage(msg)
        }

        return true
    }

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    internal fun startDiscoveryLegacy(
        callingPackage: String,
        pkgInfo: DiscoveringPackageInfo,
    ): Boolean {
        synchronized(discoveringPackages) {
            val discovering = isDiscovering()
            val oldPkgInfo = discoveringPackages.put(callingPackage, pkgInfo)

            if (discovering) {
                // If discovery is already running, broadcast the ACTION_DISCOVERY_STARTED intent.
                Log.d(TAG, "startDiscovery: discovery is already running")
                if (oldPkgInfo != null) {
                    Log.e(TAG, "startDiscovery: discovery already started by the same package")
                    return false
                }

                broadcastDiscoveryStartedIntent(callingPackage)

                // Now start sending all the discovered devices to the new discovering package.
                broadcastDiscoveryResults(callingPackage, pkgInfo)

                return true
            }
        }

        return nativeInterface.startDiscovery()
    }

    fun cancelDiscovery(source: AttributionSource): Boolean {
        val callingPackage = source.packageName
        if (callingPackage == null) {
            Log.e(TAG, "cancelDiscovery: callingPackage is null")
            return false
        }

        deviceDiscoveryLogger.logi(TAG, "cancelDiscovery: App: $callingPackage")

        if (!Flags.fixAddDiscoveringPkg()) {
            return cancelDiscoveryLegacy(callingPackage)
        }

        // New logic with transition state
        synchronized(discoveringPackages) {
            // If there are no discovering packages, we can't cancel discovery.
            if (discoveringPackages.isEmpty() && discoveringPackagesInTransition.isEmpty()) {
                Log.d(TAG, "cancelDiscovery: No discovering packages found, so cannot cancel.")
                return false
            }

            // Remove the package from the list of discovering packages, if it was there.
            val discoveringPackageInfo = discoveringPackages.remove(callingPackage)
            val discoveringPackageInfoInTransition =
                discoveringPackagesInTransition.remove(callingPackage)
            if (discoveringPackageInfo == null && discoveringPackageInfoInTransition == null) {
                Log.d(
                    TAG,
                    "cancelDiscovery: $callingPackage was not in the list of discovering packages.",
                )
                return false
            }

            // If there are still discovering packages, we can't cancel discovery.
            if (discoveringPackages.isNotEmpty() || discoveringPackagesInTransition.isNotEmpty()) {
                Log.d(TAG, "cancelDiscovery: Still have discovering packages, so cannot cancel.")
                return true
            }

            stateMachine.sendMessage(CANCEL_DISCOVERY_API)
            return true
        }
    }

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    internal fun cancelDiscoveryLegacy(callingPackage: String): Boolean {
        synchronized(discoveringPackages) {
            // If there are no discovering packages, we can't cancel discovery.
            if (discoveringPackages.isEmpty()) {
                return false
            }

            // Remove the package from the list of discovering packages, if it was there.
            if (discoveringPackages.remove(callingPackage) == null) {
                return false
            }

            // If there are still discovering packages, we can't cancel discovery.
            if (!discoveringPackages.isEmpty()) {
                return true
            }
        }

        return nativeInterface.cancelDiscovery()
    }

    fun broadcastDiscoveryStartedIntent(packageName: String) {
        val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
        intent.setPackage(packageName)
        adapterService.sendBroadcast(
            intent,
            android.Manifest.permission.BLUETOOTH_SCAN,
            Util.getTempBroadcastBundle(),
        )
    }

    fun broadcastDiscoveryResults(packageName: String, pkgInfo: DiscoveringPackageInfo) {
        synchronized(discoveringPackages) {
            for (device in discoveredDevices) {
                val deviceProp = adapterService.remoteDevices.getDeviceProperties(device)
                if (deviceProp == null) {
                    continue
                }
                val discoveryResIntent = RemoteDevices.prepareDiscoveryResultIntent(deviceProp)
                sendDiscoveryResult(packageName, pkgInfo, device, discoveryResIntent)
            }
        }
    }

    // Commit the discovering packages in transition to the actual discovering packages.
    fun commitDiscoveringPackagesInTransition() {
        synchronized(discoveringPackages) {
            discoveringPackages.putAll(discoveringPackagesInTransition)
            discoveringPackagesInTransition.clear()
        }
    }

    // Clear the discovery data, but keep the discovering packages in transition.
    fun clearDiscoveryData() {
        synchronized(discoveringPackages) {
            deviceDiscoveryLogger.logi(
                TAG,
                "clearDiscoveryData: ${discoveredDevices.size} devices discovered",
            )
            discoveringPackages.clear()
            discoveredDevices.clear()
        }
    }

    // Reset the discovery state completely.
    fun resetDiscoveryState() {
        synchronized(discoveringPackages) {
            deviceDiscoveryLogger.logi(TAG, "resetDiscoveryState: clearing all discovery data")

            discoveringPackages.clear()
            discoveredDevices.clear()
            discoveringPackagesInTransition.clear()
        }
    }

    fun isDiscovering(): Boolean {
        synchronized(discoveringPackages) {
            var isDiscovering = isNativeDiscovering() || !discoveringPackages.isEmpty()
            if (Flags.fixAddDiscoveringPkg()) {
                isDiscovering = isDiscovering || discoveringPackagesInTransition.isNotEmpty()
            }

            return isDiscovering
        }
    }

    fun isNativeDiscovering(): Boolean {
        if (!Flags.fixAddDiscoveringPkg()) {
            return nativeDiscovering
        }

        return stateMachine.isStateDiscovering()
    }

    fun discoveryEndMillis(): Long {
        return discoveryEndMs
    }

    /**
     * Populate the (ACTION_FOUND) intent with the discovering packages and send the broadcast.
     *
     * @param device the device
     * @param intent the intent to be sent
     */
    fun discoveryResultHandler(device: BluetoothDevice, intent: Intent) {
        synchronized(discoveringPackages) {
            if (
                discoveringPackages.isEmpty() &&
                    (!Flags.fixAddDiscoveringPkg() || discoveringPackagesInTransition.isEmpty())
            ) {
                Log.e(
                    TAG,
                    "discoveryResultHandler: deviceFoundCallback was triggered, but no discovering packages found!",
                )
                return
            }

            // Populate the intent with the discovering packages and send the broadcast.
            for ((pkgName, pkgInfo) in discoveringPackages) {
                sendDiscoveryResult(pkgName, pkgInfo, device, intent)
            }

            // Cache the new discovered device to the discovered device list.
            discoveredDevices.add(device)
        }
    }

    fun discoveryStateChangeCallback(state: Int) {
        if (!Flags.fixAddDiscoveringPkg()) {
            discoveryStateChangeCallbackLegacy(state)
            return
        }

        // New logic with transition state
        Log.d(TAG, "discoveryStateChangeCallback: $state")
        if (state == AbstractionLayer.BT_DISCOVERY_STOPPED) {
            stateMachine.sendMessage(DISCOVERY_FINISHED_CB)
        } else if (state == AbstractionLayer.BT_DISCOVERY_STARTED) {
            stateMachine.sendMessage(DISCOVERY_STARTED_CB)
        }
    }

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    internal fun discoveryStateChangeCallbackLegacy(state: Int) {
        if (state == AbstractionLayer.BT_DISCOVERY_STOPPED) {
            deviceDiscoveryLogger.logi(TAG, "Native discovery stopped")
            nativeDiscovering = false
            clearDiscoveryData()
            discoveryEndMs = System.currentTimeMillis()
            val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
            adapterService.sendBroadcast(
                intent,
                android.Manifest.permission.BLUETOOTH_SCAN,
                getBroadcastOptionsForDiscoveryFinished(),
            )
        } else if (state == AbstractionLayer.BT_DISCOVERY_STARTED) {
            deviceDiscoveryLogger.logi(TAG, "Native discovery started")
            nativeDiscovering = true
            discoveryEndMs = System.currentTimeMillis() + DEFAULT_DISCOVERY_TIMEOUT_MS
            val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
            adapterService.sendBroadcast(
                intent,
                android.Manifest.permission.BLUETOOTH_SCAN,
                Util.getTempBroadcastBundle(),
            )
        }
    }

    fun executeDiscoveryFinishedCb() {
        deviceDiscoveryLogger.logi(TAG, "Native discovery stopped")
        clearDiscoveryData()
        discoveryEndMs = System.currentTimeMillis()

        // Broadcast discovery finished intent
        val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
        adapterService.sendBroadcast(
            intent,
            android.Manifest.permission.BLUETOOTH_SCAN,
            getBroadcastOptionsForDiscoveryFinished(),
        )
    }

    fun executeDiscoveryStartedCb() {
        deviceDiscoveryLogger.logi(TAG, "Native discovery started")
        discoveryEndMs = System.currentTimeMillis() + DEFAULT_DISCOVERY_TIMEOUT_MS

        // Commit the discovering packages in transition to the actual discovering packages
        commitDiscoveringPackagesInTransition()

        // Broadcast ACTION_DISCOVERY_STARTED intent
        val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
        adapterService.sendBroadcast(
            intent,
            android.Manifest.permission.BLUETOOTH_SCAN,
            Util.getTempBroadcastBundle(),
        )
    }

    private fun sendDiscoveryResult(
        pkgName: String,
        pkgInfo: DiscoveringPackageInfo,
        device: BluetoothDevice,
        intent: Intent,
    ) {
        if (
            pkgInfo.hasDisavowedLocation && adapterService.isDeviceUsedForPhysicalLocation(device)
        ) {
            return
        }

        intent.setPackage(pkgName)
        intent.setAction(BluetoothDevice.ACTION_FOUND)
        if (pkgInfo.permission != null) {
            adapterService.sendBroadcastMultiplePermissions(
                intent,
                arrayOf(android.Manifest.permission.BLUETOOTH_SCAN, pkgInfo.permission),
                Util.getTempBroadcastOptions(),
            )
        } else {
            adapterService.sendBroadcast(
                intent,
                android.Manifest.permission.BLUETOOTH_SCAN,
                Util.getTempBroadcastBundle(),
            )
        }
    }

    fun dump(sb: StringBuilder) {
        deviceDiscoveryLogger.dump(sb)
    }

    fun dump(writer: PrintWriter) {
        writer.println(TAG)
        writer.println("  Discovering: ${isDiscovering()}")
        writer.println("  DiscoveryEndMs: $discoveryEndMs")
    }

    companion object {
        const val START_DISCOVERY_API = 1
        const val CANCEL_DISCOVERY_API = 2
        const val DISCOVERY_STARTED_CB = 3
        const val DISCOVERY_FINISHED_CB = 4

        const val DEFAULT_DISCOVERY_TIMEOUT_MS: Long = 12800
    }
}
