/*
 * Copyright (C) 2025 The Android Open Source Project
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

import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.Manifest.permission.BLUETOOTH_SCAN
import android.Manifest.permission.UPDATE_DEVICE_STATS
import android.annotation.RequiresPermission
import android.app.PendingIntent
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothStatusCodes.FEATURE_SUPPORTED
import android.bluetooth.IBluetoothScan
import android.bluetooth.State
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED
import android.bluetooth.le.ScanCallback.SCAN_FAILED_INTERNAL_ERROR
import android.bluetooth.le.ScanCallback.SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.AttributionSource
import android.os.Binder
import android.os.Build
import android.os.WorkSource
import android.util.Log
import com.android.bluetooth.Util
import com.android.bluetooth.Util.appNameOrUnknown
import com.android.bluetooth.Util.checkCallerHasCoarseOrFineLocation
import com.android.bluetooth.Util.checkCallerHasFineLocation
import com.android.bluetooth.Util.checkCallerHasPrivilegedPermission
import com.android.bluetooth.Util.checkCallerTargetSdk
import com.android.bluetooth.Util.enforceScanPermissionForDataDelivery
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.ScanUtil.isOffloadedFilteringSupported
import com.android.bluetooth.le_scan.ScanUtil.toStringShort

private const val TAG = ScanUtil.TAG_PREFIX + "ScanBinder"

class ScanBinder(
    internal val adapterService: AdapterService,
    internal val scanController: ScanController,
    internal val testModeEnabled: Boolean,
) : IBluetoothScan.Stub() {

    @Volatile internal var isAvailable = true

    fun cleanup() {
        isAvailable = false
    }

    override fun registerAndStartScan(
        callback: IScannerCallback,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        workSource: WorkSource?,
        source: AttributionSource,
    ) {
        val method = "registerAndStartScan"

        if (
            Flags.checkScanHardwareResourcesAvailabilityInBinder() &&
                !isHardwareResourcesAvailableForScan(source, settings)
        ) {
            callback.onScannerRegistered(SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES, -1)
            return
        }

        val hasPrivilegedPermission = adapterService.checkCallerHasPrivilegedPermission()
        if (!isBluetoothOn() && !hasPrivilegedPermission) {
            Log.e(TAG, "$method(): Only privileged app can scan when Bluetooth is not ON")
            callback.onScannerRegistered(SCAN_FAILED_INTERNAL_ERROR, -1)
            return
        }

        enforceTransportBlockFilterSupported(filters)
        enforcePrivilegedPermissionIfNeeded(settings, filters)

        if (workSource != null) {
            adapterService.enforceCallingOrSelfPermission(UPDATE_DEVICE_STATS, null)
        }

        if (Flags.earlyRejectUnauthorizedScans() && !hasDisavowedLocationOrHasPermission(source)) {
            val app = adapterService.appNameOrUnknown(source.uid)
            Log.w(TAG, "$app requested to scan but does not have location permission")
            callback.onScannerRegistered(SCAN_FAILED_APPLICATION_REGISTRATION_FAILED, -1)
            return
        }

        withControllerRunOnScanThread(source, method) {
            registerAndStartScan(
                callback,
                workSource,
                source,
                hasPrivilegedPermission,
                settings,
                filters,
            )
        } ?: run { callback.onScannerRegistered(SCAN_FAILED_APPLICATION_REGISTRATION_FAILED, -1) }
    }

    override fun unregisterScanner(scannerId: Int, source: AttributionSource) {
        withControllerRunOnScanThread(source, "unregisterScanner") { unregisterScanner(scannerId) }
    }

    // TODO(b/497584056): Delete on check_scan_hardware_resources_availability_in_binder cleanup
    override fun registerPiAndStartScan(
        intent: PendingIntent,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        source: AttributionSource,
    ) {
        val method = "registerPiAndStartScan"

        val hasPrivilegedPermission = adapterService.checkCallerHasPrivilegedPermission()
        if (!isBluetoothOn() && !hasPrivilegedPermission) {
            Log.e(TAG, "$method(): Only privileged app can scan when Bluetooth is not ON")
            return
        }

        enforceTransportBlockFilterSupported(filters)
        enforcePrivilegedPermissionIfNeeded(settings, filters)

        withControllerRunOnScanThread(source, method) {
            registerPiAndStartScan(intent, settings, filters, source)
        }
    }

    override fun registerPiAndStartScanWithReturn(
        intent: PendingIntent,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        source: AttributionSource,
    ): Int {
        val method = "registerPiAndStartScanWithReturn"

        if (!isHardwareResourcesAvailableForScan(source, settings)) {
            return SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES
        }

        val hasPrivilegedPermission = adapterService.checkCallerHasPrivilegedPermission()
        if (!isBluetoothOn() && !hasPrivilegedPermission) {
            Log.e(TAG, "$method(): Only privileged app can scan when Bluetooth is not ON")
            return SCAN_FAILED_APPLICATION_REGISTRATION_FAILED
        }

        enforceTransportBlockFilterSupported(filters)
        enforcePrivilegedPermissionIfNeeded(settings, filters)

        withControllerRunOnScanThread(source, method) {
            registerPiAndStartScan(intent, settings, filters, source)
        }

        return ScanCallback.NO_ERROR
    }

    override fun stopScan(scannerId: Int, source: AttributionSource) {
        withControllerRunOnScanThread(source, "stopScan") { stopScan(scannerId) }
    }

    override fun stopScanForIntent(intent: PendingIntent, source: AttributionSource) {
        withControllerRunOnScanThread(source, "stopScanForIntent") { stopScan(intent) }
    }

    override fun flushPendingBatchResults(scannerId: Int, source: AttributionSource) {
        withControllerRunOnScanThread(source, "flushPendingBatchResults") {
            flushPendingBatchResults(scannerId)
        }
    }

    override fun registerSync(
        scanResult: ScanResult,
        skip: Int,
        timeout: Int,
        callback: IPeriodicAdvertisingCallback,
        source: AttributionSource,
    ) {
        withControllerRunOnScanThread(source, "registerSync") {
            registerSync(scanResult, skip, timeout, callback)
        }
    }

    override fun unregisterSync(callback: IPeriodicAdvertisingCallback, source: AttributionSource) {
        withControllerRunOnScanThread(source, "unregisterSync") { unregisterSync(callback) }
    }

    override fun transferSync(
        device: BluetoothDevice,
        serviceData: Int,
        syncHandle: Int,
        source: AttributionSource,
    ) {
        withControllerRunOnScanThread(source, "transferSync") {
            transferSync(device, serviceData, syncHandle)
        }
    }

    override fun transferSetInfo(
        device: BluetoothDevice,
        serviceData: Int,
        advHandle: Int,
        callback: IPeriodicAdvertisingCallback,
        source: AttributionSource,
    ) {
        withControllerRunOnScanThread(source, "transferSetInfo") {
            transferSetInfo(device, serviceData, advHandle, callback)
        }
    }

    // TODO(b/497584056): Delete on check_scan_hardware_resources_availability_in_binder cleanup
    override fun numHwTrackFiltersAvailable(source: AttributionSource): Int {
        val scan = getController(source, "numHwTrackFiltersAvailable") ?: return 0
        return scan.fetchOnScanThread({ scan.numHwTrackFiltersAvailable() }, 0)
    }
}

@RequiresPermission(BLUETOOTH_SCAN)
private fun ScanBinder.isHardwareResourcesAvailableForScan(
    source: AttributionSource,
    settings: ScanSettings,
): Boolean {
    fun isHardwareTrackingFiltersAvailable(): Boolean {
        val scan = getController(source, "isHardwareTrackingFiltersAvailable") ?: return false
        val numHwTrackFiltersAvailable =
            scan.fetchOnScanThread({ scan.numHwTrackFiltersAvailable() }, 0)
        return numHwTrackFiltersAvailable != 0
    }
    val callbackType = settings.callbackType
    // For onlost/onfound, we required hardware support be available
    if (
        (callbackType and ScanSettings.CALLBACK_TYPE_FIRST_MATCH) != 0 ||
            (callbackType and ScanSettings.CALLBACK_TYPE_MATCH_LOST) != 0
    ) {
        return isOffloadedFilteringSupported(adapterService) && isHardwareTrackingFiltersAvailable()
    }
    return true
}

private fun ScanBinder.enforceTransportBlockFilterSupported(filters: List<ScanFilter>) {
    val hasTdsFilter = filters.any { it.transportBlockFilter != null }
    if (hasTdsFilter) {
        if (adapterService.offloadedTransportDiscoveryDataScanSupported != FEATURE_SUPPORTED) {
            throw IllegalArgumentException("Transport Discovery Data filter is not supported")
        }
    }
}

private fun ScanBinder.isBluetoothOn() = adapterService.state == State.ON

@RequiresPermission(value = BLUETOOTH_PRIVILEGED, conditional = true)
private fun ScanBinder.enforcePrivilegedPermissionIfNeeded(
    settings: ScanSettings,
    filters: List<ScanFilter>,
) {
    Log.d(TAG, "enforcePrivilegedPermissionIfNeeded(${settings.toStringShort()}, $filters")

    fun needsPrivilegedPermissionForScan(settings: ScanSettings): Boolean {
        // BLE scan only mode needs special permission.
        if (!isBluetoothOn()) {
            return true
        }

        return when {
            // Ambient discovery mode, needs privileged permission.
            settings.scanMode == ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY -> true
            // Regular scan, no special permission.
            settings.reportDelayMillis == 0L -> false
            // Batch scan, truncated mode needs permission.
            else -> settings.scanResultType == ScanSettings.SCAN_RESULT_TYPE_ABBREVIATED
        }
    }

    /**
     * The ScanFilter#setDeviceAddress API overloads are @SystemApi access methods. This requires
     * that the permissions be BLUETOOTH_PRIVILEGED.
     */
    fun enforcePrivilegedPermissionIfNeeded(filters: List<ScanFilter>) = filters.forEach { filter ->
        // The only case to enforce here is if there is an address. If there is an address,
        // enforce if the correct combination criteria is met.
        if (filter.deviceAddress != null) {
            // At this point we have an address, that means a caller used the
            // setDeviceAddress(address) public API for the ScanFilter. We don't want to
            // enforce if the type is PUBLIC and the IRK is null. However, if we have a
            // different type that means the caller used a new @SystemApi such as
            // setDeviceAddress(address, type) or setDeviceAddress(address, type, irk) which
            // are both @SystemApi and require permissions to be enforced
            if (filter.addressType == BluetoothDevice.ADDRESS_TYPE_PUBLIC && filter.irk == null) {
                // Do not enforce
            } else {
                adapterService.enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
                return
            }
        }
    }

    if (needsPrivilegedPermissionForScan(settings)) {
        adapterService.enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        return
    }

    enforcePrivilegedPermissionIfNeeded(filters)
}

private fun ScanBinder.hasDisavowedLocationOrHasPermission(source: AttributionSource): Boolean {
    if (Util.hasDisavowedLocationForScan(adapterService, source, testModeEnabled)) {
        return true
    }
    val isQApp = adapterService.checkCallerTargetSdk(source, Build.VERSION_CODES.Q)
    return if (isQApp) {
        adapterService.checkCallerHasFineLocation(source, Binder.getCallingUserHandle())
    } else {
        adapterService.checkCallerHasCoarseOrFineLocation(source, Binder.getCallingUserHandle())
    }
}

@RequiresPermission(BLUETOOTH_SCAN)
private fun ScanBinder.getController(source: AttributionSource, method: String): ScanController? {
    if (!isAvailable) return null
    if (!enforceScanPermissionForDataDelivery(adapterService, source, TAG, method)) return null
    return scanController
}

@RequiresPermission(BLUETOOTH_SCAN)
private fun ScanBinder.withControllerRunOnScanThread(
    source: AttributionSource,
    method: String,
    block: ScanController.() -> Unit,
) =
    getController(source, method)?.let { controller ->
        controller.doOnScanThread { controller.block() }
    }
