/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.bluetooth.le_scan

import android.util.Log
import com.android.bluetooth.flags.Flags

private const val TAG = ScanUtil.TAG_PREFIX + "ScanSuspendManager"

/** Class that handles Bluetooth LE scan related operations when the system suspends. */
internal class ScanSuspendManager(private val scanManager: ScanManager) {
    var systemSuspended = false

    fun onSystemSuspendChanged(suspended: Boolean) =
        if (suspended) systemSuspend() else systemResume()

    private fun systemSuspend() {
        if (systemSuspended) {
            return
        }
        systemSuspended = true
        Log.d(TAG, "systemSuspend()")
        fun suspendScan(client: ScanClient) {
            client.appScanStats.recordScanSuspend(client.scannerId)
            Log.d(TAG, "Suspend scan for $client")
            scanManager.stopScan(client.scannerId)
            scanManager.suspendedScanClients.add(client)
        }
        scanManager.regularScanQueue.forEach(::suspendScan)
        scanManager.batchScanQueue.forEach(::suspendScan)
    }

    private fun systemResume() {
        systemSuspended = false

        if (Flags.fixScanOrderOnResume()) {
            Log.d(TAG, "systemResume(): Resuming scans")
            scanManager.resumeScans()
        } else {
            Log.d(TAG, "systemResume(): Scan will be resumed when screen is on")
        }
    }
}
