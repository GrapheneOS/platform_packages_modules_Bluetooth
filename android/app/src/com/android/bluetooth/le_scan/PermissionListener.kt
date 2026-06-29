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

import android.Manifest.permission.BLUETOOTH_SCAN
import android.annotation.RequiresPermission
import android.content.pm.PackageManager
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags

class PermissionListener(private val adapterService: AdapterService) :
    PackageManager.OnPermissionsChangedListener {

    init {
        adapterService.packageManager?.addOnPermissionsChangeListener(this)
    }

    fun close() {
        adapterService.packageManager?.removeOnPermissionsChangeListener(this)
    }

    @RequiresPermission(BLUETOOTH_SCAN)
    override fun onPermissionsChanged(uid: Int) {
        if (Flags.scanPiOptimizationEnabled()) {
            adapterService.bluetoothScanController?.let { scan ->
                scan.post { scan.onPermissionChanged(uid) }
            }
        }
    }
}
