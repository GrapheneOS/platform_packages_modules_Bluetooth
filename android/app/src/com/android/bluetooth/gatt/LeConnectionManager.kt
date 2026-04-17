/*
 * Copyright 2026 The Android Open Source Project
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

package com.android.bluetooth.gatt

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.IBluetoothGattCallback
import android.bluetooth.IBluetoothGattServerCallback
import android.os.SystemProperties
import android.util.Log
import com.android.bluetooth.Util.callbackToApp
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.CompanionManager
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.gatt.GattUtil.Status
import com.android.bluetooth.gatt.GattUtil.translateHciCode
import com.android.bluetooth.util.TimeProvider
import com.android.internal.annotations.VisibleForTesting

private const val TAG = GattUtil.TAG_PREFIX + "LeConnectionManager"

class LeConnectionManager(
    private val adapterService: AdapterService,
    private val gattService: GattService,
    private val serverManager: GattServerManager,
) {
    @VisibleForTesting var timeProvider: TimeProvider = TimeProvider.systemClock

    @VisibleForTesting data class RssiCacheEntry(val readTimeStamp: Long, val rssi: Int)

    @VisibleForTesting val rssiCache = mutableMapOf<String, RssiCacheEntry>()

    private var pendingRssiDevice: BluetoothDevice? = null

    @VisibleForTesting val clientsPendingRssi = mutableSetOf<Int>()

    @VisibleForTesting
    var rssiReadThrottleMs =
        SystemProperties.getInt(RSSI_READ_THROTTLE_MS, RSSI_READ_THROTTLE_MS_DEFAULT).let {
            if (it > RSSI_READ_THROTTLE_MS_MAX) {
                Log.w(
                    TAG,
                    "RSSI read throttle ms exceeds max, clipping to max: $RSSI_READ_THROTTLE_MS_MAX ms",
                )
                RSSI_READ_THROTTLE_MS_MAX
            } else {
                it
            }
        }
    private val nativeInterface: GattNativeInterface
        get() = gattService.nativeInterface

    private val subrateLowParameters =
        intArrayOf(
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_low_min_subrate.config",
                SUBRATE_LOW_MODE_SUBRATE_MIN_DEFAULT,
            ),
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_low_max_subrate.config",
                SUBRATE_LOW_MODE_SUBRATE_MAX_DEFAULT,
            ),
            SUBRATE_LOW_MODE_LATENCY_DEFAULT,
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_low_cont_number.config",
                SUBRATE_LOW_MODE_CONT_NUM_DEFAULT,
            ),
        )

    private val subrateBalancedParameters =
        intArrayOf(
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_balanced_min_subrate.config",
                SUBRATE_BALANCED_MODE_SUBRATE_MIN_DEFAULT,
            ),
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_balanced_max_subrate.config",
                SUBRATE_BALANCED_MODE_SUBRATE_MAX_DEFAULT,
            ),
            SUBRATE_BALANCED_MODE_LATENCY_DEFAULT,
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_balanced_cont_number.config",
                SUBRATE_BALANCED_MODE_CONT_NUM_DEFAULT,
            ),
        )

    private val subrateHighParameters =
        intArrayOf(
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_high_min_subrate.config",
                SUBRATE_HIGH_MODE_SUBRATE_MIN_DEFAULT,
            ),
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_high_max_subrate.config",
                SUBRATE_HIGH_MODE_SUBRATE_MAX_DEFAULT,
            ),
            SUBRATE_HIGH_MODE_LATENCY_DEFAULT,
            SystemProperties.getInt(
                "bluetooth.ble.client.subrate_mode_high_cont_number.config",
                SUBRATE_HIGH_MODE_CONT_NUM_DEFAULT,
            ),
        )

    private val subrateOffParameters = intArrayOf(1, 1, 0, 0)

    fun clientSetPreferredPhy(
        callback: IBluetoothGattCallback,
        device: BluetoothDevice,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    ) {
        gattService.enforceGattThread()
        val clientApp = gattService.clientMap.getByCallbackId(callback)
        if (clientApp == null) {
            Log.w(TAG, "clientSetPreferredPhy($callback): App not registered")
            return
        }
        val appId = clientApp.id
        val connections = gattService.clientMap.getConnectionsByDevice(appId, device)
        if (connections.isEmpty()) {
            Log.d(TAG, "clientSetPreferredPhy(): No connection to $device")
            return
        }

        Log.d(TAG, "clientSetPreferredPhy(): $device, connections=$connections")
        nativeInterface.setPreferredPhy(appId, device, txPhy, rxPhy, phyOptions)
    }

    fun serverSetPreferredPhy(
        callback: IBluetoothGattServerCallback,
        device: BluetoothDevice,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    ) {
        gattService.enforceGattThread()
        val serverApp = serverManager.serverMap.getByCallbackId(callback)
        if (serverApp == null) {
            Log.w(TAG, "serverSetPreferredPhy($callback): App not registered")
            return
        }
        val appId = serverApp.id
        val connections = serverManager.serverMap.getConnectionsByDevice(appId, device)
        if (connections.isEmpty()) {
            Log.d(TAG, "serverSetPreferredPhy(): No connection to $device")
            return
        }

        Log.d(TAG, "serverSetPreferredPhy(): $device, connections=$connections")
        nativeInterface.setPreferredPhy(appId, device, txPhy, rxPhy, phyOptions)
    }

    fun clientReadPhy(callback: IBluetoothGattCallback, device: BluetoothDevice) {
        gattService.enforceGattThread()
        val clientApp = gattService.clientMap.getByCallbackId(callback)
        if (clientApp == null) {
            Log.w(TAG, "clientReadPhy($callback): App not registered")
            return
        }
        val appId = clientApp.id
        val connections = gattService.clientMap.getConnectionsByDevice(appId, device)
        if (connections.isEmpty()) {
            Log.d(TAG, "clientReadPhy($callback): No connection to $device")
            return
        }

        Log.d(TAG, "clientReadPhy($callback): $device, connections=$connections")
        nativeInterface.readPhy(appId, device)
    }

    fun serverReadPhy(callback: IBluetoothGattServerCallback, device: BluetoothDevice) {
        gattService.enforceGattThread()
        val serverApp = serverManager.serverMap.getByCallbackId(callback)
        if (serverApp == null) {
            Log.w(TAG, "serverReadPhy($callback): App not registered")
            return
        }
        val appId = serverApp.id
        val connections = serverManager.serverMap.getConnectionsByDevice(appId, device)
        if (connections.isEmpty()) {
            Log.d(TAG, "serverReadPhy($callback): No connection to $device")
            return
        }

        Log.d(TAG, "serverReadPhy($callback): $device, connections=$connections")
        nativeInterface.readPhy(appId, device)
    }

    fun connectionParameterUpdate(
        callback: IBluetoothGattCallback,
        device: BluetoothDevice,
        connectionPriority: Int,
    ) {
        gattService.enforceGattThread()
        val clientApp = gattService.clientMap.getByCallbackId(callback)
        if (clientApp == null) {
            Log.w(TAG, "connectionParameterUpdate($callback): App not registered")
            return
        }
        val appId = clientApp.id
        val companionManager = adapterService.companionManager
        val minInterval =
            companionManager.getGattConnParameters(
                device,
                CompanionManager.GATT_CONN_INTERVAL_MIN,
                connectionPriority,
            )
        val maxInterval =
            companionManager.getGattConnParameters(
                device,
                CompanionManager.GATT_CONN_INTERVAL_MAX,
                connectionPriority,
            )
        // Peripheral latency
        val latency =
            companionManager.getGattConnParameters(
                device,
                CompanionManager.GATT_CONN_LATENCY,
                connectionPriority,
            )
        val timeout = companionManager.getGattSupervisionTimeout(device)

        Log.d(
            TAG,
            "connectionParameterUpdate(): device=$device, params=$connectionPriority, interval=$minInterval/$maxInterval, timeout=$timeout",
        )

        nativeInterface.connectionParameterUpdate(
            appId,
            device,
            minInterval,
            maxInterval,
            latency,
            timeout,
            0,
            0,
        )
    }

    fun leConnectionUpdate(
        callback: IBluetoothGattCallback,
        device: BluetoothDevice,
        minInterval: Int,
        maxInterval: Int,
        latency: Int,
        timeout: Int,
        minConnectionEventLen: Int,
        maxConnectionEventLen: Int,
    ) {
        gattService.enforceGattThread()
        val clientApp = gattService.clientMap.getByCallbackId(callback)
        if (clientApp == null) {
            Log.w(TAG, "leConnectionUpdate($callback): App not registered")
            return
        }

        val appId = clientApp.id
        Log.d(
            TAG,
            "leConnectionUpdate(): device=$device, intervals=$minInterval/$maxInterval, latency=$latency, timeout=${timeout}msec, min_ce=$minConnectionEventLen, max_ce=$maxConnectionEventLen",
        )

        nativeInterface.connectionParameterUpdate(
            appId,
            device,
            minInterval,
            maxInterval,
            latency,
            timeout,
            minConnectionEventLen,
            maxConnectionEventLen,
        )
    }

    fun subrateModeRequest(
        callback: IBluetoothGattCallback,
        device: BluetoothDevice,
        subrateMode: Int,
    ): Int {
        gattService.enforceGattThread()

        val clientApp = gattService.clientMap.getByCallbackId(callback)
        if (clientApp == null) {
            Log.w(TAG, "subrateModeRequest($callback): App not registered")
            return BluetoothStatusCodes.ERROR_CALLBACK_NOT_REGISTERED
        }
        val appId = clientApp.id

        val subrateMin = getSubratingParameters(GATT_SUBRATE_MIN_SUBRATE_FACTOR_INDEX, subrateMode)
        val subrateMax = getSubratingParameters(GATT_SUBRATE_MAX_SUBRATE_FACTOR_INDEX, subrateMode)
        val contNumber = getSubratingParameters(GATT_SUBRATE_CONT_NUM_INDEX, subrateMode)
        var maxLatency = getSubratingParameters(GATT_SUBRATE_LATENCY_INDEX, subrateMode)

        if (subrateMode == BluetoothGatt.SUBRATE_MODE_OFF) {
            maxLatency = gattService.cachedPeripheralLatency[device] ?: 0
        }

        val supervisionTimeout = adapterService.companionManager.getGattSupervisionTimeout(device)

        // Confirm flag config
        if (Flags.leSubrateManager()) {
            Log.d(TAG, "subrateModeRequest($device, $subrateMode)")
            return nativeInterface.subrateModeRequest(appId, device, subrateMode)
        } else {
            Log.d(
                TAG,
                "subrateModeRequest($device, $subrateMode): subrate min/max=${subrateMin}/${subrateMax}, maxLatency=$maxLatency, continuationNumber=$contNumber, timeout=$supervisionTimeout",
            )
            return nativeInterface.subrateRequest(
                appId,
                device,
                subrateMin,
                subrateMax,
                maxLatency,
                contNumber,
                supervisionTimeout,
            )
        }
    }

    private fun getSubratingParameters(type: Int, @BluetoothGatt.SubrateMode mode: Int): Int {
        return when (mode) {
            BluetoothGatt.SUBRATE_MODE_LOW -> subrateLowParameters[type]
            BluetoothGatt.SUBRATE_MODE_BALANCED -> subrateBalancedParameters[type]
            BluetoothGatt.SUBRATE_MODE_HIGH -> subrateHighParameters[type]
            else -> subrateOffParameters[type]
        }
    }

    companion object {
        private const val GATT_SUBRATE_MIN_SUBRATE_FACTOR_INDEX = 0
        private const val GATT_SUBRATE_MAX_SUBRATE_FACTOR_INDEX = 1
        private const val GATT_SUBRATE_LATENCY_INDEX = 2
        private const val GATT_SUBRATE_CONT_NUM_INDEX = 3

        private const val SUBRATE_HIGH_MODE_SUBRATE_MIN_DEFAULT = 2
        private const val SUBRATE_HIGH_MODE_SUBRATE_MAX_DEFAULT = 4
        private const val SUBRATE_HIGH_MODE_LATENCY_DEFAULT = 0
        private const val SUBRATE_HIGH_MODE_CONT_NUM_DEFAULT = 1

        private const val SUBRATE_BALANCED_MODE_SUBRATE_MIN_DEFAULT = 5
        private const val SUBRATE_BALANCED_MODE_SUBRATE_MAX_DEFAULT = 7
        private const val SUBRATE_BALANCED_MODE_LATENCY_DEFAULT = 0
        private const val SUBRATE_BALANCED_MODE_CONT_NUM_DEFAULT = 4

        private const val SUBRATE_LOW_MODE_SUBRATE_MIN_DEFAULT = 8
        private const val SUBRATE_LOW_MODE_SUBRATE_MAX_DEFAULT = 10
        private const val SUBRATE_LOW_MODE_LATENCY_DEFAULT = 0
        private const val SUBRATE_LOW_MODE_CONT_NUM_DEFAULT = 6

        private const val RSSI_READ_THROTTLE_MS = "bluetooth.ble.rssi_read_throttle_ms.config"
        private const val RSSI_READ_THROTTLE_MS_DEFAULT = 75
        @VisibleForTesting const val RSSI_READ_THROTTLE_MS_MAX = 200
    }

    fun onPhyUpdate(connId: Int, txPhy: Int, rxPhy: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(TAG, "onPhyUpdate(connId=$connId, txPhy=$txPhy, rxPhy=$rxPhy, ${Status(status)})")

        val clientApp = gattService.clientMap.getByConnId(connId)
        if (clientApp != null) {
            val device = gattService.clientMap.deviceByConnId(connId) ?: return
            callbackToApp { clientApp.callback.onPhyUpdate(device, txPhy, rxPhy, status) }
            return
        }

        val serverApp = serverManager.serverMap.getByConnId(connId)
        if (serverApp != null) {
            val device = serverManager.serverMap.deviceByConnId(connId) ?: return
            callbackToApp { serverApp.callback.onPhyUpdate(device, txPhy, rxPhy, status) }
            return
        }
    }

    fun onPhyRead(appId: Int, device: BluetoothDevice, txPhy: Int, rxPhy: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(TAG, "onPhyRead($device, ${Status(status)})")

        val clientApp = gattService.clientMap.getById(appId)
        if (clientApp != null) {
            val connections = gattService.clientMap.getConnectionsByDevice(appId, device)
            val connId = connections.firstOrNull()?.connId
            if (connId == null) {
                Log.d(TAG, "onPhyRead(): No connection to $device")
                return
            }
            callbackToApp { clientApp.callback.onPhyRead(device, txPhy, rxPhy, status) }
            return
        }

        val serverApp = serverManager.serverMap.getById(appId)
        if (serverApp != null) {
            val connections = serverManager.serverMap.getConnectionsByDevice(appId, device)
            val connId = connections.firstOrNull()?.connId
            if (connId == null) {
                Log.d(TAG, "onPhyRead(): No connection to $device")
                return
            }

            callbackToApp { serverApp.callback.onPhyRead(device, txPhy, rxPhy, status) }
            return
        }
    }

    fun onConnUpdate(connId: Int, interval: Int, latency: Int, timeout: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(TAG, "onConnUpdate(connId=$connId, ${Status(status)})")

        val clientApp = gattService.clientMap.getByConnId(connId)
        if (clientApp != null) {
            val device = gattService.clientMap.deviceByConnId(connId) ?: return
            gattService.cachedPeripheralLatency[device] = latency // cache new peripheral latency
            callbackToApp {
                clientApp.callback.onConnectionUpdated(device, interval, latency, timeout, status)
            }
            return
        }

        val serverApp = serverManager.serverMap.getByConnId(connId)
        if (serverApp != null) {
            val device = serverManager.serverMap.deviceByConnId(connId) ?: return
            gattService.cachedPeripheralLatency[device] = latency // cache new peripheral latency
            callbackToApp {
                serverApp.callback.onConnectionUpdated(device, interval, latency, timeout, status)
            }
            return
        }
    }

    /**
     * Updates the GATT connection subrating mode of the device
     *
     * @param subrateMode for this LE connection.
     * @return the connection subrating priority in integer defined in GATT framework
     */
    fun updateGattSubratingMode(subrateMode: Int): Int =
        if (subrateMode <= BluetoothGatt.SUBRATE_MODE_HIGH) subrateMode
        else BluetoothGatt.SUBRATE_MODE_SYSTEM_UPDATE

    /**
     * Verifies the GATT connection subrating parameters of the device
     *
     * @param subrateFactor for this LE connection.
     * @param latency Worker latency for this LE connection in number of connection events.
     * @param contNum Continuation Number for this LE connection.
     * @return the connection subrating priority in integer
     */
    fun verifyGattSubratingMode(
        device: BluetoothDevice,
        subrateFactor: Int,
        latency: Int,
        contNum: Int,
    ): Int {
        var returnSubrateMode = BluetoothGatt.SUBRATE_MODE_SYSTEM_UPDATE

        if (
            subrateFactor in
                subrateLowParameters[GATT_SUBRATE_MIN_SUBRATE_FACTOR_INDEX]..subrateLowParameters[
                        GATT_SUBRATE_MAX_SUBRATE_FACTOR_INDEX] &&
                latency == subrateLowParameters[GATT_SUBRATE_LATENCY_INDEX] &&
                contNum <= subrateLowParameters[GATT_SUBRATE_CONT_NUM_INDEX]
        ) {
            returnSubrateMode = BluetoothGatt.SUBRATE_MODE_LOW
        }

        if (
            subrateFactor in
                subrateBalancedParameters[
                    GATT_SUBRATE_MIN_SUBRATE_FACTOR_INDEX]..subrateBalancedParameters[
                        GATT_SUBRATE_MAX_SUBRATE_FACTOR_INDEX] &&
                latency == subrateBalancedParameters[GATT_SUBRATE_LATENCY_INDEX] &&
                contNum <= subrateBalancedParameters[GATT_SUBRATE_CONT_NUM_INDEX]
        ) {
            returnSubrateMode = BluetoothGatt.SUBRATE_MODE_BALANCED
        }

        if (
            subrateFactor in
                subrateHighParameters[GATT_SUBRATE_MIN_SUBRATE_FACTOR_INDEX]..subrateHighParameters[
                        GATT_SUBRATE_MAX_SUBRATE_FACTOR_INDEX] &&
                latency == subrateHighParameters[GATT_SUBRATE_LATENCY_INDEX] &&
                contNum <= subrateHighParameters[GATT_SUBRATE_CONT_NUM_INDEX]
        ) {
            returnSubrateMode = BluetoothGatt.SUBRATE_MODE_HIGH
        }

        if (
            subrateFactor == subrateOffParameters[GATT_SUBRATE_MIN_SUBRATE_FACTOR_INDEX] &&
                subrateFactor == subrateOffParameters[GATT_SUBRATE_MAX_SUBRATE_FACTOR_INDEX] &&
                latency == (gattService.cachedPeripheralLatency[device] ?: 0) &&
                contNum == subrateOffParameters[GATT_SUBRATE_CONT_NUM_INDEX]
        ) {
            returnSubrateMode = BluetoothGatt.SUBRATE_MODE_OFF
        }

        return returnSubrateMode
    }

    fun onSubrateChange(
        connId: Int,
        subrateFactor: Int,
        latency: Int,
        contNum: Int,
        timeout: Int,
        mode: Int,
        status: Int,
    ) {
        gattService.enforceGattThread()
        Log.d(TAG, "onSubrateChange(connId=$connId, ${Status(status)})")

        val clientApp = gattService.clientMap.getByConnId(connId)
        if (clientApp != null) {
            val device = gattService.clientMap.deviceByConnId(connId) ?: return

            val subrateMode: Int
            if (status == BluetoothStatusCodes.SUCCESS) {
                if (Flags.leSubrateManager()) {
                    subrateMode = updateGattSubratingMode(mode)
                } else {
                    subrateMode = verifyGattSubratingMode(device, subrateFactor, latency, contNum)
                }
            } else {
                subrateMode = BluetoothGatt.SUBRATE_MODE_NOT_UPDATED
            }
            callbackToApp {
                clientApp.callback.onSubrateChange(device, subrateMode, translateHciCode(status))
            }
            return
        }

        val serverApp = serverManager.serverMap.getByConnId(connId)
        if (serverApp != null) {
            val device = serverManager.serverMap.deviceByConnId(connId) ?: return
            val subrateMode: Int
            if (status == BluetoothStatusCodes.SUCCESS) {
                if (Flags.leSubrateManager()) {
                    subrateMode = updateGattSubratingMode(mode)
                } else {
                    subrateMode = verifyGattSubratingMode(device, subrateFactor, latency, contNum)
                }
            } else {
                subrateMode = BluetoothGatt.SUBRATE_MODE_NOT_UPDATED
            }
            callbackToApp {
                serverApp.callback.onSubrateChange(device, subrateMode, translateHciCode(status))
            }
            return
        }
    }

    fun cleanup() {
        rssiCache.clear()
        clientsPendingRssi.clear()
    }

    fun readRemoteRssi(callback: IBluetoothGattCallback, device: BluetoothDevice): Boolean {
        gattService.enforceGattThread()
        val clientApp = gattService.clientMap.getByCallbackId(callback)
        if (clientApp == null) {
            Log.w(TAG, "readRemoteRssi($callback): App not registered")
            return false
        }
        val appId = clientApp.id
        Log.d(TAG, "readRemoteRssi(): device=$device")
        if (rssiReadThrottleMs > 0) {
            val entry = rssiCache[device.address]
            if (
                entry != null &&
                    (timeProvider.elapsedRealtime() - entry.readTimeStamp) < rssiReadThrottleMs
            ) {
                Log.d(TAG, "readRemoteRssi(): Rssi value found in cache, returning to callback")
                callbackToApp {
                    clientApp.callback.onReadRemoteRssi(
                        device,
                        entry.rssi,
                        BluetoothGatt.GATT_SUCCESS,
                    )
                }
                return true
            }
        }

        if (Flags.supportMultipleReadRssi()) {
            // TODO(b/449681465): Remove synchronized when the flag is removed.
            synchronized(clientsPendingRssi) {
                if (clientsPendingRssi.isEmpty()) {
                    pendingRssiDevice = device
                    nativeInterface.readRemoteRssi(appId, device)
                }
                // The controller is reading the RSSI of another device.
                if (pendingRssiDevice != device) {
                    Log.d(TAG, "Ignore RSSI request because it's busy.")
                    return false
                } else {
                    clientsPendingRssi.add(appId)
                }
            }
        } else {
            nativeInterface.readRemoteRssi(appId, device)
        }
        return true
    }

    fun onReadRemoteRssi(appId: Int, device: BluetoothDevice, rssi: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(
            TAG,
            "onReadRemoteRssi(): appId=$appId, device=$device, rssi=$rssi, ${Status(status)}",
        )

        if (Flags.supportMultipleReadRssi()) {
            // TODO(b/449681465): Remove synchronized when the flag is removed.
            synchronized(clientsPendingRssi) {
                if (pendingRssiDevice != device) {
                    Log.w(TAG, "Getting unexpected RSSI callback. requested=$pendingRssiDevice")
                }
                pendingRssiDevice = null
                if (!clientsPendingRssi.contains(appId)) {
                    return
                }
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    Log.d(TAG, "onReadRemoteRssi(): Putting timestamp and rssi into cache")
                    rssiCache[device.address] = RssiCacheEntry(timeProvider.elapsedRealtime(), rssi)
                }

                for (client in clientsPendingRssi) {
                    val app = gattService.clientMap.getById(client) ?: continue
                    callbackToApp { app.callback.onReadRemoteRssi(device, rssi, status) }
                }
                clientsPendingRssi.clear()
            }
        } else {
            val app = gattService.clientMap.getById(appId) ?: return
            if (status == BluetoothGatt.GATT_SUCCESS) {
                Log.d(TAG, "onReadRemoteRssi(): Putting timestamp and rssi into cache")
                rssiCache[device.address] = RssiCacheEntry(timeProvider.elapsedRealtime(), rssi)
            }

            callbackToApp { app.callback.onReadRemoteRssi(device, rssi, status) }
        }
    }
}
