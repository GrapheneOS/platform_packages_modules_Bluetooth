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

import android.Manifest.permission.BLUETOOTH_SCAN
import android.app.BroadcastOptions
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.content.AttributionSource
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import android.os.Message
import android.util.Log
import com.android.bluetooth.BluetoothEventLogger
import com.android.bluetooth.Util
import com.android.bluetooth.btservice.AdapterService.CallingPackage
import com.android.bluetooth.flags.Flags
import com.android.internal.annotations.GuardedBy
import com.android.internal.util.State
import com.android.internal.util.StateMachine
import java.io.PrintWriter

private const val TAG = Util.BT_PREFIX + "DeviceDiscovery"

/** Manages device discovery process and interactions with AdapterService. */
class DeviceDiscovery(
    private val adapterService: AdapterService,
    looper: Looper,
    private val nativeInterface: AdapterNativeInterface,
) {

    private val discoveringPackages = hashMapOf<CallingPackage, DiscoveringPackageInfo>()

    // Packages that are in the process of starting discovery
    @GuardedBy("discoveringPackages")
    private val discoveringPackagesInTransition = hashMapOf<CallingPackage, DiscoveringPackageInfo>()

    // Used to broadcast discovered devices to new packages starting discovery.
    @GuardedBy("discoveringPackages") private val discoveredDevices = hashSetOf<BluetoothDevice>()

    private val deviceDiscoveryLogger = BluetoothEventLogger(15, "Device Discovery Events")

    private val stateMachine = DiscoveryStateMachine(looper)

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    private var nativeDiscovering: Boolean = false

    @Volatile
    private var discoveryEndMs: Long = 0 // Time (ms since epoch) that discovery ended or will end.
    val discoveryEndMillis: Long
        get() = discoveryEndMs

    fun start() = stateMachine.start()

    fun cleanup() = stateMachine.quitNow()

    private inner class DiscoveryStateMachine(looper: Looper) :
        StateMachine("DiscoveryStateMachine", looper) {

        private val stateIdle = StateIdle()
        private val stateDiscovering = StateDiscovering()
        private val stateTransitionToStart = StateTransitionToStart()
        private val stateTransitionToCancel = StateTransitionToCancel()

        val isStateDiscovering: Boolean
            get() = currentState is StateDiscovering

        init {
            addState(stateIdle)
            addState(stateDiscovering)
            addState(stateTransitionToStart)
            addState(stateTransitionToCancel)

            setInitialState(stateIdle)
        }

        private inner class StateIdle : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateIdle")
            }

            override fun processMessage(msg: Message): Boolean =
                when (msg.what) {
                    START_DISCOVERY_API -> {
                        val request = msg.obj as DiscoveryRequest
                        val pkg = request.pkg

                        synchronized(discoveringPackages) {
                            if (discoveringPackagesInTransition.containsKey(pkg)) {
                                if (nativeInterface.startDiscovery()) {
                                    transitionTo(stateTransitionToStart)
                                } else {
                                    discoveringPackagesInTransition.remove(pkg)
                                    Log.e(TAG, "Native startDiscovery failed in StateIdle")
                                }
                            }
                        }
                        HANDLED
                    }
                    CANCEL_DISCOVERY_API,
                    DISCOVERY_STARTED_CB,
                    DISCOVERY_FINISHED_CB -> {
                        Log.i(TAG, "Unexpected message: ${msg.what}, ignoring in StateIdle")
                        HANDLED
                    }
                    else -> NOT_HANDLED
                }
        }

        private inner class StateDiscovering : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateDiscovering")
                executeDiscoveryStartedCb()
            }

            override fun processMessage(msg: Message): Boolean =
                when (msg.what) {
                    START_DISCOVERY_API -> {
                        val request = msg.obj as DiscoveryRequest
                        val pkg = request.pkg
                        val pkgInfo = request.pkgInfo

                        synchronized(discoveringPackages) {
                            val currentPkgInfo = discoveringPackagesInTransition.remove(pkg)
                            if (currentPkgInfo != null) {
                                // Broadcast discovery started intent to the package.
                                broadcastDiscoveryStartedIntent(pkg)

                                // Broadcast all the discovered devices to the package that just
                                // started discovery.
                                broadcastDiscoveryResults(pkg, pkgInfo)

                                // Now commit the package in transition to the actual discovering
                                // packages, so that it will be included in subsequent broadcasts.
                                discoveringPackages[pkg] = currentPkgInfo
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
                        Log.i(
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

        private inner class StateTransitionToStart : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateTransitionToStart")
            }

            override fun processMessage(msg: Message): Boolean =
                when (msg.what) {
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
                        Log.w(
                            TAG,
                            "StateTransitionToStart: Received DISCOVERY_FINISHED_CB, redirecting to StateTransitionToCancel",
                        )
                        transitionTo(stateTransitionToCancel)
                        deferMessage(msg)
                        HANDLED
                    }
                    else -> NOT_HANDLED
                }
        }

        private inner class StateTransitionToCancel : State() {
            override fun enter() {
                Log.d(TAG, "Entering StateTransitionToCancel")
            }

            override fun processMessage(msg: Message): Boolean =
                when (msg.what) {
                    START_DISCOVERY_API -> {
                        deferMessage(msg)
                        HANDLED
                    }
                    CANCEL_DISCOVERY_API,
                    DISCOVERY_STARTED_CB -> {
                        // Do nothing, already in transition to cancel.
                        Log.i(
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

    fun startDiscovery(source: AttributionSource, pkgInfo: DiscoveringPackageInfo): Boolean {
        val callingPackage = CallingPackage.fromAttributionSource(source)
        if (callingPackage.packageName == null) {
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
            msg.obj = DiscoveryRequest(callingPackage, pkgInfo)
            stateMachine.sendMessage(msg)
        }

        return true
    }

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    private fun startDiscoveryLegacy(
        callingPackage: CallingPackage,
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
        val callingPackage = CallingPackage.fromAttributionSource(source)
        if (callingPackage.packageName == null) {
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
    private fun cancelDiscoveryLegacy(callingPackage: CallingPackage): Boolean {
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

    private fun broadcastDiscoveryStartedIntent(callingPackage: CallingPackage) {
        val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
        intent.setPackage(callingPackage.packageName)
        adapterService.sendBroadcastAsUser(intent, callingPackage.user, BLUETOOTH_SCAN, Util.getTempBroadcastBundle())
    }

    private fun broadcastDiscoveryResults(pkg: CallingPackage, pkgInfo: DiscoveringPackageInfo) {
        synchronized(discoveringPackages) {
            for (device in discoveredDevices) {
                val deviceProp =
                    adapterService.remoteDevices.getDeviceProperties(device) ?: continue
                val discoveryResIntent = RemoteDevices.prepareDiscoveryResultIntent(deviceProp)
                sendDiscoveryResult(pkg, pkgInfo, device, discoveryResIntent)
            }
        }
    }

    // Commit the discovering packages in transition to the actual discovering packages.
    private fun commitDiscoveringPackagesInTransition() {
        synchronized(discoveringPackages) {
            discoveringPackages.putAll(discoveringPackagesInTransition)
            discoveringPackagesInTransition.clear()
        }
    }

    // Clear the discovery data, but keep the discovering packages in transition.
    private fun clearDiscoveryData() {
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

        return stateMachine.isStateDiscovering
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
            for ((pkg, pkgInfo) in discoveringPackages) {
                sendDiscoveryResult(pkg, pkgInfo, device, intent)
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
    private fun discoveryStateChangeCallbackLegacy(state: Int) {
        if (state == AbstractionLayer.BT_DISCOVERY_STOPPED) {
            deviceDiscoveryLogger.logi(TAG, "Native discovery stopped")
            nativeDiscovering = false
            clearDiscoveryData()
            discoveryEndMs = System.currentTimeMillis()
            val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
            adapterService.sendBroadcast(
                intent,
                BLUETOOTH_SCAN,
                getBroadcastOptionsForDiscoveryFinished(),
            )
        } else if (state == AbstractionLayer.BT_DISCOVERY_STARTED) {
            deviceDiscoveryLogger.logi(TAG, "Native discovery started")
            nativeDiscovering = true
            discoveryEndMs = System.currentTimeMillis() + DEFAULT_DISCOVERY_TIMEOUT_MS
            val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
            adapterService.sendBroadcast(intent, BLUETOOTH_SCAN, Util.getTempBroadcastBundle())
        }
    }

    private fun executeDiscoveryFinishedCb() {
        deviceDiscoveryLogger.logi(TAG, "Native discovery stopped")
        clearDiscoveryData()
        synchronized(discoveringPackages) { discoveringPackagesInTransition.clear() }
        discoveryEndMs = System.currentTimeMillis()

        // Broadcast discovery finished intent
        val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
        adapterService.sendBroadcast(
            intent,
            BLUETOOTH_SCAN,
            getBroadcastOptionsForDiscoveryFinished(),
        )
    }

    /** @return broadcast options for ACTION_DISCOVERY_FINISHED broadcast */
    private fun getBroadcastOptionsForDiscoveryFinished(): Bundle =
        Util.getTempBroadcastOptions()
            .apply {
                deliveryGroupPolicy = BroadcastOptions.DELIVERY_GROUP_POLICY_MOST_RECENT
                deferralPolicy = BroadcastOptions.DEFERRAL_POLICY_UNTIL_ACTIVE
            }
            .toBundle()

    private fun executeDiscoveryStartedCb() {
        deviceDiscoveryLogger.logi(TAG, "Native discovery started")
        discoveryEndMs = System.currentTimeMillis() + DEFAULT_DISCOVERY_TIMEOUT_MS

        // Commit the discovering packages in transition to the actual discovering packages
        commitDiscoveringPackagesInTransition()

        // Broadcast ACTION_DISCOVERY_STARTED intent
        val intent = Intent(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
        adapterService.sendBroadcast(intent, BLUETOOTH_SCAN, Util.getTempBroadcastBundle())
    }

    private fun sendDiscoveryResult(
        pkg: CallingPackage,
        pkgInfo: DiscoveringPackageInfo,
        device: BluetoothDevice,
        intent: Intent,
    ) {
        if (
            pkgInfo.hasDisavowedLocation && adapterService.isDeviceUsedForPhysicalLocation(device)
        ) {
            return
        }

        intent.setPackage(pkg.packageName)
        intent.setAction(BluetoothDevice.ACTION_FOUND)
        if (pkgInfo.permission != null) {
            adapterService.sendBroadcastAsUserMultiplePermissions(
                intent,
                pkg.user,
                arrayOf(BLUETOOTH_SCAN, pkgInfo.permission),
                Util.getTempBroadcastOptions(),
            )
        } else {
            adapterService.sendBroadcastAsUser(intent, pkg.user, BLUETOOTH_SCAN, Util.getTempBroadcastBundle())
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

    private data class DiscoveryRequest(val pkg: CallingPackage, val pkgInfo: DiscoveringPackageInfo)

    companion object {
        const val START_DISCOVERY_API = 1
        const val CANCEL_DISCOVERY_API = 2
        const val DISCOVERY_STARTED_CB = 3
        const val DISCOVERY_FINISHED_CB = 4

        const val DEFAULT_DISCOVERY_TIMEOUT_MS = 12800L
    }
}
