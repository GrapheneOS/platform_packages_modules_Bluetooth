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
import android.bluetooth.ILeConnectionCallback
import android.os.IInterface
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

    fun setPreferredPhy(
        callback: ILeConnectionCallback,
        device: BluetoothDevice,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    ) {
        gattService.enforceGattThread()
        val app = resolveAppForLeCallback(callback)
        if (app == null) {
            Log.w(TAG, "setPreferredPhy($callback): App not registered")
            return
        }
        val connections = app.map.getConnectionsByDevice(app.appId, device)
        if (connections.isEmpty()) {
            Log.d(TAG, "setPreferredPhy(): No connection to $device")
            return
        }
        Log.d(TAG, "setPreferredPhy(): $device, connections=$connections")
        nativeInterface.setPreferredPhy(app.appId, device, txPhy, rxPhy, phyOptions)
    }

    fun readPhy(callback: ILeConnectionCallback, device: BluetoothDevice) {
        gattService.enforceGattThread()
        val app = resolveAppForLeCallback(callback)
        if (app == null) {
            Log.w(TAG, "readPhy($callback): App not registered")
            return
        }
        val connections = app.map.getConnectionsByDevice(app.appId, device)
        if (connections.isEmpty()) {
            Log.d(TAG, "readPhy(): No connection to $device")
            return
        }
        Log.d(TAG, "readPhy(): $device, connections=$connections")
        nativeInterface.readPhy(app.appId, device)
    }

    fun connectionParameterUpdate(
        callback: ILeConnectionCallback,
        device: BluetoothDevice,
        connectionPriority: Int,
    ) {
        gattService.enforceGattThread()
        val app = resolveAppForLeCallback(callback)
        if (app == null) {
            Log.w(TAG, "connectionParameterUpdate($callback): App not registered")
            return
        }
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
            app.appId,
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
        callback: ILeConnectionCallback,
        device: BluetoothDevice,
        minInterval: Int,
        maxInterval: Int,
        latency: Int,
        timeout: Int,
        minConnectionEventLen: Int,
        maxConnectionEventLen: Int,
    ) {
        gattService.enforceGattThread()
        val app = resolveAppForLeCallback(callback)
        if (app == null) {
            Log.w(TAG, "leConnectionUpdate($callback): App not registered")
            return
        }
        Log.d(
            TAG,
            "leConnectionUpdate(): device=$device, intervals=$minInterval/$maxInterval, latency=$latency, timeout=${timeout}msec, min_ce=$minConnectionEventLen, max_ce=$maxConnectionEventLen",
        )
        nativeInterface.connectionParameterUpdate(
            app.appId,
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
        callback: ILeConnectionCallback,
        device: BluetoothDevice,
        subrateMode: Int,
    ): Int {
        gattService.enforceGattThread()
        val app = resolveAppForLeCallback(callback)
        if (app == null) {
            Log.w(TAG, "subrateModeRequest($callback): App not registered")
            return BluetoothStatusCodes.ERROR_CALLBACK_NOT_REGISTERED
        }
        Log.d(TAG, "subrateModeRequest($device, $subrateMode)")
        return nativeInterface.subrateModeRequest(app.appId, device, subrateMode)
    }

    companion object {
        private const val RSSI_READ_THROTTLE_MS = "bluetooth.ble.rssi_read_throttle_ms.config"
        private const val RSSI_READ_THROTTLE_MS_DEFAULT = 75
        @VisibleForTesting const val RSSI_READ_THROTTLE_MS_MAX = 200
    }

    fun onPhyUpdate(connId: Int, txPhy: Int, rxPhy: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(TAG, "onPhyUpdate(connId=$connId, txPhy=$txPhy, rxPhy=$rxPhy, ${Status(status)})")
        val info = resolveDispatchInfo(connId) ?: return
        callbackToApp { info.callback.onPhyUpdate(info.device, txPhy, rxPhy, status) }
    }

    fun onPhyRead(appId: Int, device: BluetoothDevice, txPhy: Int, rxPhy: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(TAG, "onPhyRead($device, ${Status(status)})")
        val callback = resolveDispatchInfoByAppId(appId, device) ?: return
        callbackToApp { callback.onPhyRead(device, txPhy, rxPhy, status) }
    }

    fun onConnUpdate(connId: Int, interval: Int, latency: Int, timeout: Int, status: Int) {
        gattService.enforceGattThread()
        Log.d(TAG, "onConnUpdate(connId=$connId, ${Status(status)})")
        val info = resolveDispatchInfo(connId) ?: return
        gattService.cachedPeripheralLatency[info.device] = latency
        callbackToApp {
            info.callback.onConnectionUpdated(info.device, interval, latency, timeout, status)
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
        val info = resolveDispatchInfo(connId) ?: return
        val subrateMode =
            if (status == BluetoothStatusCodes.SUCCESS) {
                updateGattSubratingMode(mode)
            } else {
                BluetoothGatt.SUBRATE_MODE_NOT_UPDATED
            }
        callbackToApp {
            info.callback.onSubrateChange(info.device, subrateMode, translateHciCode(status))
        }
    }

    fun cleanup() {
        rssiCache.clear()
        clientsPendingRssi.clear()
    }

    fun readRemoteRssi(callback: ILeConnectionCallback, device: BluetoothDevice): Boolean {
        gattService.enforceGattThread()
        val app = resolveAppForLeCallback(callback)
        if (app == null) {
            Log.w(TAG, "readRemoteRssi($callback): App not registered")
            return false
        }
        Log.d(TAG, "readRemoteRssi(): device=$device")
        if (rssiReadThrottleMs > 0) {
            val entry = rssiCache[device.address]
            if (
                entry != null &&
                    (timeProvider.elapsedRealtime() - entry.readTimeStamp) < rssiReadThrottleMs
            ) {
                Log.d(TAG, "readRemoteRssi(): Rssi value found in cache, returning to callback")
                callbackToApp {
                    callback.onReadRemoteRssi(device, entry.rssi, BluetoothGatt.GATT_SUCCESS)
                }
                return true
            }
        }
        if (Flags.supportMultipleReadRssi()) {
            // TODO(b/449681465): Remove synchronized when the flag is removed.
            synchronized(clientsPendingRssi) {
                if (clientsPendingRssi.isEmpty()) {
                    pendingRssiDevice = device
                    nativeInterface.readRemoteRssi(app.appId, device)
                }
                // The controller is reading the RSSI of another device.
                if (pendingRssiDevice != device) {
                    Log.d(TAG, "Ignore RSSI request because it's busy.")
                    return false
                } else {
                    clientsPendingRssi.add(app.appId)
                }
            }
        } else {
            nativeInterface.readRemoteRssi(app.appId, device)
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
                if (!clientsPendingRssi.contains(appId)) return
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    Log.d(TAG, "onReadRemoteRssi(): Putting timestamp and rssi into cache")
                    rssiCache[device.address] = RssiCacheEntry(timeProvider.elapsedRealtime(), rssi)
                }
                for (client in clientsPendingRssi) {
                    val callback = getLeConnectionCallbackByAppId(client) ?: continue
                    callbackToApp { callback.onReadRemoteRssi(device, rssi, status) }
                }
                clientsPendingRssi.clear()
            }
        } else {
            val callback = getLeConnectionCallbackByAppId(appId) ?: return
            if (status == BluetoothGatt.GATT_SUCCESS) {
                Log.d(TAG, "onReadRemoteRssi(): Putting timestamp and rssi into cache")
                rssiCache[device.address] = RssiCacheEntry(timeProvider.elapsedRealtime(), rssi)
            }
            callbackToApp { callback.onReadRemoteRssi(device, rssi, status) }
        }
    }

    private data class ResolvedApp(val appId: Int, val map: ContextMap<out IInterface>)

    private fun resolveAppForLeCallback(callback: ILeConnectionCallback): ResolvedApp? {
        gattService.clientMap.getByLeCallbackId(callback)?.let {
            return ResolvedApp(it.id, gattService.clientMap)
        }
        serverManager.serverMap.getByLeCallbackId(callback)?.let {
            return ResolvedApp(it.id, serverManager.serverMap)
        }
        return null
    }

    private data class DispatchInfo(
        val callback: ILeConnectionCallback,
        val device: BluetoothDevice,
    )

    private fun resolveDispatchInfo(connId: Int): DispatchInfo? {
        gattService.clientMap.getAppAndDeviceByConnId(connId)?.let {
            return DispatchInfo(it.first.leConnectionCallback, it.second)
        }
        serverManager.serverMap.getAppAndDeviceByConnId(connId)?.let {
            return DispatchInfo(it.first.leConnectionCallback, it.second)
        }
        return null
    }

    private fun resolveDispatchInfoByAppId(
        appId: Int,
        device: BluetoothDevice,
    ): ILeConnectionCallback? {
        val clientApp = gattService.clientMap.getById(appId)
        if (
            clientApp != null &&
                gattService.clientMap.getConnectionsByDevice(appId, device).isNotEmpty()
        ) {
            return clientApp.leConnectionCallback
        }
        val serverApp = serverManager.serverMap.getById(appId)
        if (
            serverApp != null &&
                serverManager.serverMap.getConnectionsByDevice(appId, device).isNotEmpty()
        ) {
            return serverApp.leConnectionCallback
        }
        return null
    }

    private fun getLeConnectionCallbackByAppId(appId: Int): ILeConnectionCallback? {
        return gattService.clientMap.getById(appId)?.leConnectionCallback
            ?: serverManager.serverMap.getById(appId)?.leConnectionCallback
    }
}
