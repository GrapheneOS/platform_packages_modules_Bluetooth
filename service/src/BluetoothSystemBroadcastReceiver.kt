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

package com.android.server.bluetooth

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Looper
import android.provider.Settings
import com.android.bluetooth.util.registerReceiver

private const val TAG = "BluetoothSystemBroadcastReceiver"

class BluetoothSystemBroadcastReceiver(
    private val context: Context,
    private val looper: Looper,
    private val onShutdown: () -> Unit,
    private val onSettingsRestored: (Boolean) -> Unit,
) {
    init {
        context.registerReceiver(
            looper,
            Intent.ACTION_SHUTDOWN,
            ACTION_SETTING_RESTORED,
            priority = IntentFilter.SYSTEM_HIGH_PRIORITY,
        ) { _, intent ->
            onReceiveIntent(intent)
        }
    }

    fun onReceiveIntent(intent: Intent) {
        when (intent.action) {
            Intent.ACTION_SHUTDOWN -> handleShutdown()
            ACTION_SETTING_RESTORED -> handleSettingRestored(intent)
            else -> Log.w(TAG, "Unknown action received: ${intent.action}")
        }
    }

    private fun handleShutdown() {
        Log.i(TAG, "SHUTDOWN: Device is shutting down.")
        onShutdown()
    }

    private fun handleSettingRestored(intent: Intent) {
        val name = intent.getStringExtra(EXTRA_SETTING_NAME)
        // The only settings being restored by the system is BLUETOOTH_ON, that defines if Bluetooth
        // should be ON or OFF for the user.
        if (Settings.Global.BLUETOOTH_ON != name) {
            return
        }
        val prevValue = intent.getStringExtra(EXTRA_SETTING_PREVIOUS_VALUE)
        val newValue = intent.getStringExtra(EXTRA_SETTING_NEW_VALUE)

        if (newValue == null) {
            Log.v(TAG, "SETTING_RESTORED: Ignore null value")
            return
        }
        if (newValue == prevValue) {
            Log.v(TAG, "SETTING_RESTORED: Ignore change to same mode: $newValue")
            return
        }
        Log.i(TAG, "SETTING_RESTORED: $prevValue -> $newValue")
        onSettingsRestored(newValue != "0")
    }

    companion object {
        // Due to test compilation issues, we need to re-declared existing API from Intent:
        internal const val ACTION_SETTING_RESTORED = "android.os.action.SETTING_RESTORED"
        internal const val EXTRA_SETTING_NAME = "setting_name"
        internal const val EXTRA_SETTING_PREVIOUS_VALUE = "previous_value"
        internal const val EXTRA_SETTING_NEW_VALUE = "new_value"
    }
}
