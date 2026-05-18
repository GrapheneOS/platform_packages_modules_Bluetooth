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

package com.android.bluetooth.le_scan

import android.bluetooth.BluetoothDevice
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.PeriodicAdvertisingReport
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.os.IBinder
import android.os.RemoteException
import android.util.Log
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.bluetooth.Util.callbackToApp
import com.android.bluetooth.btservice.AdapterService
import com.android.internal.annotations.VisibleForTesting
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap

private const val TAG = ScanUtil.TAG_PREFIX + "PeriodicScanManager"

/** Manages Bluetooth LE Periodic scans */
class PeriodicScanManager {

    @VisibleForTesting var tempRegistrationId = -1

    private val syncs: MutableMap<IBinder, SyncInfo> = ConcurrentHashMap()
    private val syncTransfers: MutableMap<IBinder, SyncTransferInfo> =
        Collections.synchronizedMap(HashMap())

    private val adapterService: AdapterService
    internal val scanController: ScanController
    private val legacyNativeInterface: PeriodicScanNativeInterface

    constructor(
        adapterServiceParam: AdapterService,
        scanControllerParam: ScanController,
        legacyNativeInterfaceParam: PeriodicScanNativeInterface?,
    ) {
        adapterService = adapterServiceParam
        scanController = scanControllerParam
        val nativeCallback = PeriodicScanNativeCallback(adapterService, this)
        legacyNativeInterface =
            legacyNativeInterfaceParam ?: PeriodicScanNativeInterface(nativeCallback)
        legacyNativeInterface.init()
    }

    fun cleanup() {
        Log.i(TAG, "cleanup()")
        legacyNativeInterface.cleanup()
        syncs.clear()
        tempRegistrationId = -1
    }

    private data class SyncTransferInfo(
        val address: String,
        val callback: IPeriodicAdvertisingCallback,
    )

    private data class SyncInfo(
        /* When id is negative, the registration is ongoing. When the registration finishes, id
         * becomes equal to sync_handle */
        val id: Int,
        val advSid: Int,
        val address: String,
        val skip: Int,
        val timeout: Int,
        val deathRecipient: ActionOnDeathRecipient,
        val callback: IPeriodicAdvertisingCallback,
    )

    fun onSyncStarted(
        regId: Int,
        syncHandle: Int,
        sid: Int,
        addressType: Int,
        address: String,
        phy: Int,
        interval: Int,
        status: Int,
    ) = enforceThread {
        val callbacks = getAllCallbacks(regId)
        if (callbacks.isEmpty()) {
            Log.d(TAG, "onSyncStarted(): No callback found for regId=$regId")
            legacyNativeInterface.stopSync(syncHandle)
            return@enforceThread
        }

        synchronized(syncs) {
            val it = syncs.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.value.id != regId) {
                    continue
                }
                val callback = e.value.callback
                if (status == 0) {
                    Log.d(TAG, "onSyncStarted(): Updating id with syncHandle=$syncHandle")
                    e.setValue(
                        SyncInfo(
                            syncHandle,
                            sid,
                            address,
                            e.value.skip,
                            e.value.timeout,
                            e.value.deathRecipient,
                            callback,
                        )
                    )
                    callbackToApp {
                        callback.onSyncEstablished(
                            syncHandle,
                            adapterService.getRemoteDevice(address, addressType),
                            sid,
                            e.value.skip,
                            e.value.timeout,
                            status,
                        )
                    }
                } else {
                    it.remove()
                    callbackToApp {
                        callback.onSyncEstablished(
                            syncHandle,
                            adapterService.getRemoteDevice(address, addressType),
                            sid,
                            e.value.skip,
                            e.value.timeout,
                            status,
                        )
                    }
                    val binder = e.key
                    binder.unlinkToDeath(e.value.deathRecipient, 0)
                }
            }
        }
    }

    fun onSyncReport(syncHandle: Int, txPower: Int, rssi: Int, dataStatus: Int, data: ByteArray) =
        enforceThread {
            val callbacks = getAllCallbacks(syncHandle)
            if (callbacks.isEmpty()) {
                Log.i(TAG, "onSyncReport(): No callback found for syncHandle=$syncHandle")
                return@enforceThread
            }
            for (callback in callbacks) {
                val report =
                    PeriodicAdvertisingReport(
                        syncHandle,
                        txPower,
                        rssi,
                        dataStatus,
                        ScanRecord.parseFromBytes(data),
                    )
                callbackToApp { callback.onPeriodicAdvertisingReport(report) }
            }
        }

    fun onSyncLost(syncHandle: Int) = enforceThread {
        val callbacks = getAllCallbacks(syncHandle)
        if (callbacks.isEmpty()) {
            Log.i(TAG, "onSyncLost(): No callback found for syncHandle=$syncHandle")
            return@enforceThread
        }
        for (callback in callbacks) {
            val binder = callback.asBinder()
            synchronized(syncs) { syncs.remove(binder) }
            callbackToApp { callback.onSyncLost(syncHandle) }
        }
    }

    fun onBigInfoReport(syncHandle: Int, encrypted: Boolean) = enforceThread {
        val callbacks = getAllCallbacks(syncHandle)
        if (callbacks.isEmpty()) {
            Log.i(TAG, "onBigInfoReport(): No callback found for syncHandle=$syncHandle")
            return@enforceThread
        }
        for (callback in callbacks) {
            callbackToApp { callback.onBigInfoAdvertisingReport(syncHandle, encrypted) }
        }
    }

    fun startSync(
        scanResult: ScanResult,
        skip: Int,
        timeout: Int,
        callback: IPeriodicAdvertisingCallback,
    ) = enforceThread {
        startSync(scanResult.device, scanResult.advertisingSid, skip, timeout, callback)
    }

    fun startSync(
        device: BluetoothDevice,
        sid: Int,
        skip: Int,
        timeout: Int,
        callback: IPeriodicAdvertisingCallback,
    ) = enforceThread {
        val deathRecipient = syncDeathRecipient(callback)
        val binder = callback.asBinder()
        try {
            binder.linkToDeath(deathRecipient, 0)
        } catch (e: RemoteException) {
            throw IllegalArgumentException("Can't link to periodic scanner death")
        }

        val address = device.address
        val addressType = device.addressType
        Log.d(TAG, "startSync for Device: $address addressType: $addressType sid: $sid")
        synchronized(syncs) {
            val entry = findMatchingSync(sid, address)
            if (entry != null) {
                // Found matching sync. Copy sync handle
                Log.d(TAG, "startSync(): Matching entry found")
                syncs[binder] =
                    SyncInfo(
                        entry.value.id,
                        sid,
                        address,
                        entry.value.skip,
                        entry.value.timeout,
                        deathRecipient,
                        callback,
                    )
                if (entry.value.id >= 0) {
                    try {
                        callback.onSyncEstablished(
                            entry.value.id,
                            adapterService.getRemoteDevice(address, addressType),
                            sid,
                            entry.value.skip,
                            entry.value.timeout,
                            /* success */ 0,
                        )
                    } catch (e: RemoteException) {
                        throw IllegalArgumentException("Can't invoke callback")
                    }
                } else {
                    Log.d(TAG, "startSync(): Sync pending for same remote")
                }
                return@enforceThread
            }
        }

        val cbId = --tempRegistrationId
        syncs[binder] = SyncInfo(cbId, sid, address, skip, timeout, deathRecipient, callback)

        Log.d(TAG, "startSync(): reg_id=$cbId, callback=$binder")
        legacyNativeInterface.startSync(sid, address, addressType, skip, timeout, cbId)
    }

    fun stopSync(callback: IPeriodicAdvertisingCallback) = enforceThread {
        val binder = callback.asBinder()
        Log.d(TAG, "stopSync(): Binder=$binder")
        val sync = synchronized(syncs) { syncs.remove(binder) }
        if (sync == null) {
            Log.e(TAG, "stopSync(): No client found for callback")
            return@enforceThread
        }

        val syncHandle = sync.id
        binder.unlinkToDeath(sync.deathRecipient, 0)
        Log.d(TAG, "stopSync: $syncHandle")

        synchronized(syncs) {
            val entry = findSync(syncHandle)
            if (entry != null) {
                Log.d(TAG, "stopSync(): Another app synced to same PA, not stopping sync")
                return@enforceThread
            }
        }
        Log.d(TAG, "calling stopSyncNative: $syncHandle")
        if (syncHandle < 0) {
            Log.i(TAG, "cancelSync(): Sync not established yet")
            legacyNativeInterface.cancelSync(sync.advSid, sync.address)
        } else {
            legacyNativeInterface.stopSync(syncHandle)
        }
    }

    fun onSyncTransferredCallback(paSource: Int, status: Int, bda: String) = enforceThread {
        val entry = findSyncTransfer(bda) ?: return@enforceThread
        syncTransfers.remove(entry.key)
        val callback = entry.value.callback
        try {
            callback.onSyncTransferred(adapterService.getRemoteDevice(bda), status)
        } catch (e: RemoteException) {
            throw IllegalArgumentException("Can't find callback for sync transfer")
        }
    }

    fun transferSync(device: BluetoothDevice, serviceData: Int, syncHandle: Int) = enforceThread {
        Log.d(TAG, "transferSync()")
        val entry = findSync(syncHandle)
        if (entry == null) {
            Log.d(TAG, "transferSync(): Callback not registered")
            return@enforceThread
        }
        // check for duplicate transfers
        syncTransfers[entry.key] = SyncTransferInfo(device.address, entry.value.callback)
        legacyNativeInterface.syncTransfer(device, serviceData, syncHandle)
    }

    fun transferSetInfo(
        device: BluetoothDevice,
        serviceData: Int,
        advHandle: Int,
        callback: IPeriodicAdvertisingCallback,
    ) = enforceThread {
        val binder = callback.asBinder()
        Log.d(TAG, "transferSetInfo(): Binder=$binder")
        try {
            binder.linkToDeath(syncDeathRecipient(callback), 0)
        } catch (e: RemoteException) {
            throw IllegalArgumentException("Can't link to periodic scanner death")
        }
        val addr = device.address
        synchronized(syncTransfers) {
            // Remove previous pending transfer for the same address to avoid ambiguity.
            syncTransfers.entries.removeIf { e -> addr == e.value.address }
            syncTransfers[binder] = SyncTransferInfo(device.address, callback)
        }
        legacyNativeInterface.transferSetInfo(device, serviceData, advHandle)
    }

    private fun findSyncTransfer(address: String): Map.Entry<IBinder, SyncTransferInfo>? {
        return synchronized(syncTransfers) {
            syncTransfers.entries.firstOrNull { it.value.address == address }
        }
    }

    private fun findSync(syncHandle: Int): Map.Entry<IBinder, SyncInfo>? {
        return syncs.entries.firstOrNull { it.value.id == syncHandle }
    }

    private fun findMatchingSync(advSid: Int, address: String): Map.Entry<IBinder, SyncInfo>? {
        return syncs.entries.firstOrNull {
            it.value.advSid == advSid && it.value.address == address
        }
    }

    private fun getAllCallbacks(syncHandle: Int): List<IPeriodicAdvertisingCallback> {
        return syncs.values.filter { it.id == syncHandle }.map { it.callback }
    }

    private fun syncDeathRecipient(callback: IPeriodicAdvertisingCallback) =
        ActionOnDeathRecipient(TAG, "Unregistering advertising set for $callback") {
            scanController.post { stopSync(callback) }
        }
}

private inline fun <T> PeriodicScanManager.enforceThread(block: () -> T): T =
    scanController.enforceThread(block)
