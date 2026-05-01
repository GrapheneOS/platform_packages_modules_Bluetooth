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

class ScannerApp(
    val type: Type,
    val appScanStats: AppScanStats,
    val uuid: UUID,
    val userHandle: UserHandle?, // User handle of the scanning app
    val attributionTag: String?, // Final attribution tag in chain
    val settings: ScanSettings,
    val filters: List<ScanFilter>,
    val hasLocationPermission: Boolean = false,
    val hasNetworkSettingsPermission: Boolean = false,
    val hasNetworkSetupWizardPermission: Boolean = false,
    val hasScanWithoutLocationPermission: Boolean = false,
    val hasDisavowedLocation: Boolean = false,
    val eligibleForSanitizedExposureNotification: Boolean = false,
    val associatedDevices: List<String> = emptyList(),
) {
    var scannerId = ScannerId(0)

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

        class PendingIntent(val source: AttributionSource, val intent: android.app.PendingIntent) :
            Type()
    }

    override fun toString() = "ScannerApp(uid=$uid, name=$name, $scannerId)"

    fun cleanup() {
        if (type is Type.Callback) type.unlinkDeathRecipient(toString())
        appScanStats.isRegistered = false
    }
}
