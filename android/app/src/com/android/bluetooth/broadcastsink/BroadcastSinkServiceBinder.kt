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

package com.android.bluetooth.broadcastsink

import android.Manifest.permission.BLUETOOTH_CONNECT
import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.Manifest.permission.BLUETOOTH_SCAN
import android.annotation.RequiresPermission
import android.bluetooth.IBluetoothLeBroadcastSink
import android.bluetooth.IBluetoothLeBroadcastSinkCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.content.AttributionSource
import android.util.Log
import com.android.bluetooth.PermissionUtil.callerIsSystemOrActiveOrManagedUser
import com.android.bluetooth.PermissionUtil.enforceConnectForDataDelivery
import com.android.bluetooth.PermissionUtil.enforceScanForDataDelivery
import com.android.bluetooth.profile.ProfileService.IProfileServiceBinder

class BroadcastSinkServiceBinder(svc: BroadcastSinkService) :
    IBluetoothLeBroadcastSink.Stub(), IProfileServiceBinder {

    private var service: BroadcastSinkService? = svc

    override fun cleanup() {
        service = null
    }

    private fun getService(): BroadcastSinkService? {
        val service = this.service
        if (
            service == null ||
                !service.isAvailable ||
                !service.callerIsSystemOrActiveOrManagedUser(TAG)
        ) {
            return null
        }
        return service
    }

    @RequiresPermission(allOf = [BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED])
    private fun getServiceAndEnforceConnect(source: AttributionSource): BroadcastSinkService? {
        val service = getService() ?: return null
        if (!service.enforceConnectForDataDelivery(source, TAG)) {
            return null
        }
        service.enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        return service
    }

    @RequiresPermission(allOf = [BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED])
    private fun getServiceAndEnforceScan(
        source: AttributionSource,
        method: String,
    ): BroadcastSinkService? {
        val service = getService() ?: return null
        if (!service.enforceScanForDataDelivery(source, TAG, method)) {
            return null
        }
        service.enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        return service
    }

    @RequiresPermission(allOf = [BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED])
    override fun registerCallback(
        callback: IBluetoothLeBroadcastSinkCallback,
        source: AttributionSource,
    ) {
        val service = getServiceAndEnforceConnect(source) ?: return
        service.registerCallback(callback)
    }

    @RequiresPermission(allOf = [BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED])
    override fun unregisterCallback(
        callback: IBluetoothLeBroadcastSinkCallback,
        source: AttributionSource,
    ) {
        val service = getServiceAndEnforceConnect(source) ?: return
        service.unregisterCallback(callback)
    }

    @RequiresPermission(allOf = [BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED])
    override fun startSearchingForSources(
        filters: List<ScanFilter>,
        preferredScanSettings: ScanSettings?,
        source: AttributionSource,
    ) {
        val service = getServiceAndEnforceScan(source, "startSearchingForSources") ?: return
        Log.d(TAG, "startSearchingForSources()")
        service.startSearchingForSources(filters, preferredScanSettings, source)
    }

    @RequiresPermission(allOf = [BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED])
    override fun stopSearchingForSources(source: AttributionSource) {
        val service = getServiceAndEnforceScan(source, "stopSearchingForSources") ?: return
        Log.d(TAG, "stopSearchingForSources()")
        service.stopSearchingForSources(source)
    }

    @RequiresPermission(allOf = [BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED])
    override fun isAnySearchInProgress(source: AttributionSource): Boolean {
        val service = getServiceAndEnforceScan(source, "isAnySearchInProgress") ?: return false
        return service.isAnySearchInProgress()
    }

    companion object {
        private const val TAG = "BroadcastSinkServiceBinder"
    }
}
