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

import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.content.AttributionSource
import android.os.RemoteException
import android.os.UserHandle
import android.util.Log
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.internal.annotations.VisibleForTesting
import java.util.UUID

private const val TAG = ScanUtil.TAG_PREFIX + "ScannerApp"

sealed class ScannerApp(
    val type: Type,
    val appScanStats: AppScanStats,
    val uuid: UUID,
    val userHandle: UserHandle,
    val attributionTag: String?, // Final attribution tag in chain
    val settings: ScanSettings,
    val filters: List<ScanFilter>,
    val hasLocationPermission: Boolean,
    val hasNetworkSettingsPermission: Boolean,
    val hasNetworkSetupWizardPermission: Boolean,
    val hasScanWithoutLocationPermission: Boolean,
    val hasDisavowedLocation: Boolean,
    val eligibleForSanitizedExposureNotification: Boolean,
    val associatedDevices: List<String>,
) {
    val uid = appScanStats.uid
    val pid = appScanStats.pid
    val name = appScanStats.name

    sealed class Type {
        sealed class Callback(val callback: IScannerCallback) : Type() {
            @VisibleForTesting var deathRecipient: ActionOnDeathRecipient? = null

            fun linkToDeath(app: String, action: () -> Unit) {
                try {
                    val recipient = ActionOnDeathRecipient(TAG, "Unregister $app", action)
                    callback.asBinder().linkToDeath(recipient, 0)
                    deathRecipient = recipient
                } catch (_: RemoteException) {
                    Log.e(TAG, "Failed to linkToDeath for $app")
                    unlinkDeathRecipient(app)
                }
            }

            fun unlinkDeathRecipient(app: String) {
                val recipient = deathRecipient ?: return
                try {
                    callback.asBinder().unlinkToDeath(recipient, 0)
                } catch (_: NoSuchElementException) {
                    Log.e(TAG, "Failed to unlinkToDeath for $app")
                }
                deathRecipient = null
            }

            class Internal(callback: IScannerCallback) : Callback(callback)

            class External(val source: AttributionSource, callback: IScannerCallback) :
                Callback(callback)

            companion object {
                /**
                 * Convenient way to create an [External] callback. Allows using `Callback(source,
                 * callback)` as a shorthand and a way to default to an [External] type.
                 */
                operator fun invoke(source: AttributionSource, callback: IScannerCallback) =
                    External(source, callback)
            }
        }

        class PendingIntent(val intent: android.app.PendingIntent) : Type()
    }

    fun cleanup() {
        if (type is Type.Callback) type.unlinkDeathRecipient(toString())
        appScanStats.isRegistered = false
    }

    /** A [ScannerApp] whose registration is in progress in native and lacks a scanner ID */
    class Pending(
        type: Type,
        appScanStats: AppScanStats,
        uuid: UUID,
        userHandle: UserHandle,
        attributionTag: String?,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        hasLocationPermission: Boolean = false,
        hasNetworkSettingsPermission: Boolean = false,
        hasNetworkSetupWizardPermission: Boolean = false,
        hasScanWithoutLocationPermission: Boolean = false,
        hasDisavowedLocation: Boolean = false,
        eligibleForSanitizedExposureNotification: Boolean = false,
        associatedDevices: List<String> = emptyList(),
    ) :
        ScannerApp(
            type,
            appScanStats,
            uuid,
            userHandle,
            attributionTag,
            settings,
            filters,
            hasLocationPermission,
            hasNetworkSettingsPermission,
            hasNetworkSetupWizardPermission,
            hasScanWithoutLocationPermission,
            hasDisavowedLocation,
            eligibleForSanitizedExposureNotification,
            associatedDevices,
        ) {
        override fun toString() = "PendingApp($name, $uuid)"
    }

    class Registered(val scannerId: ScannerId, pending: Pending) :
        ScannerApp(
            pending.type,
            pending.appScanStats,
            pending.uuid,
            pending.userHandle,
            pending.attributionTag,
            pending.settings,
            pending.filters,
            pending.hasLocationPermission,
            pending.hasNetworkSettingsPermission,
            pending.hasNetworkSetupWizardPermission,
            pending.hasScanWithoutLocationPermission,
            pending.hasDisavowedLocation,
            pending.eligibleForSanitizedExposureNotification,
            pending.associatedDevices,
        ) {
        override fun toString() = "App($name, $scannerId)"
    }
}
