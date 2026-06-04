/*
 * Copyright (C) 2024 The Android Open Source Project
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

import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_AIRPLANE_MODE
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_APPLICATION_DIED
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_APPLICATION_REQUEST
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_AUTO_ON
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_CRASH
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_DISALLOWED
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_FACTORY_RESET
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_RESTARTED
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_RESTORE_USER_SETTING
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_SATELLITE_MODE
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_START_ERROR
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_SYSTEM_BOOT
import android.bluetooth.BluetoothProtoEnums.ENABLE_DISABLE_REASON_USER_SWITCH
import android.bluetooth.State
import android.os.Binder
import androidx.annotation.VisibleForTesting
import com.android.bluetooth.BluetoothStatsLog
import com.android.bluetooth.BluetoothStatsLog.BLUETOOTH_ENABLED_STATE_CHANGED
import com.android.bluetooth.BluetoothStatsLog.BLUETOOTH_ENABLED_STATE_CHANGED__STATE__DISABLED
import com.android.bluetooth.BluetoothStatsLog.BLUETOOTH_ENABLED_STATE_CHANGED__STATE__ENABLED
import com.android.bluetooth.BluetoothStatsLog.BLUETOOTH_ENABLED_STATE_CHANGED__STATE__UNKNOWN
import com.android.bluetooth.util.Column
import com.android.bluetooth.util.indent
import com.android.bluetooth.util.toTable
import java.io.PrintWriter
import java.time.Duration
import java.time.Instant

private const val TAG = "ActivityHistory"
private const val DEFAULT_PACKAGE = "BluetoothSystemServer"

class ActivityHistory {
    private val logs = ArrayDeque<LogEntry>(MAX_TOGGLES_STORED)

    @JvmOverloads
    fun add(reason: Int, enable: Boolean, name: String = DEFAULT_PACKAGE, isBle: Boolean = false) {
        val lastToggle = logs.lastOrNull { it is ToggleLog } as? ToggleLog
        val log = ToggleLog(Reason(reason), name, enable, isBle)
        Log.d(TAG, "$log")
        logs.addLast(log)

        if (logs.count { it is ToggleLog } > MAX_TOGGLES_STORED) {
            // Remove first Log (a ToggleLog), and all its associated StateLog
            logs.removeFirst()
            while (logs.first() is StateLog) {
                logs.removeFirst()
            }
        }
        val state =
            if (enable) BLUETOOTH_ENABLED_STATE_CHANGED__STATE__ENABLED
            else BLUETOOTH_ENABLED_STATE_CHANGED__STATE__DISABLED
        val lastState: Int
        val timeSinceLastChanged: Long
        if (lastToggle != null) {
            lastState =
                if (lastToggle.enable) BLUETOOTH_ENABLED_STATE_CHANGED__STATE__ENABLED
                else BLUETOOTH_ENABLED_STATE_CHANGED__STATE__DISABLED
            timeSinceLastChanged = Duration.between(lastToggle.timestamp, Instant.now()).toMillis()
        } else {
            lastState = BLUETOOTH_ENABLED_STATE_CHANGED__STATE__UNKNOWN
            timeSinceLastChanged = 0
        }

        // TODO(b/507306898): Remove this metric once the data pipeline is validated
        BluetoothStatsLog.write_non_chained(
            BLUETOOTH_ENABLED_STATE_CHANGED,
            Binder.getCallingUid(),
            null,
            state,
            reason,
            name,
            lastState,
            timeSinceLastChanged,
        )

        val eventType =
            when {
                enable && isBle ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_BLE_TURNING_ON
                enable && !isBle ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_TURNING_ON
                !enable && isBle ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_BLE_TURNING_OFF
                else ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_TURNING_OFF
            }

        val crossLayerState =
            when (reason) {
                ENABLE_DISABLE_REASON_AIRPLANE_MODE ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_AIRPLANE_MODE
                ENABLE_DISABLE_REASON_APPLICATION_REQUEST ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_USER_REQUEST
                ENABLE_DISABLE_REASON_AUTO_ON ->
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_AUTO_ON
                ENABLE_DISABLE_REASON_CRASH ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_SYSTEM_CRASH
                ENABLE_DISABLE_REASON_RESTARTED ->
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_RECOVERY
                ENABLE_DISABLE_REASON_RESTORE_USER_SETTING ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_RESTORE_USER_SETTING
                ENABLE_DISABLE_REASON_SATELLITE_MODE ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SOURCE_SATELLITE_MODE
                else -> 0
            }

        if (crossLayerState != 0) {
            BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED,
                eventType,
                crossLayerState,
                Binder.getCallingUid(),
                0,
                ByteArray(0),
            )
        }
    }

    fun dump(writer: PrintWriter) {
        if (logs.isEmpty()) {
            writer.println("Bluetooth never enabled!")
            return
        }

        writer.println("Bluetooth Activity History:")
        var lastToggleTimestamp: Instant? = null
        writer.println(
            logs
                .toTable(
                    Column("TIMESTAMP", width = 18) { item ->
                        when (item) {
                            is ToggleLog -> {
                                lastToggleTimestamp = item.timestamp
                                Log.timeToStringWithZone(item.timestamp)
                            }
                            is StateLog -> {
                                val lastToggle = lastToggleTimestamp
                                if (lastToggle != null) {
                                    val delta =
                                        Duration.between(lastToggle, item.timestamp).toMillis()
                                    "      +${"%5d".format(delta)}ms"
                                } else {
                                    // This never happens: StateLog are following a ToggleLog
                                    Log.timeToStringWithZone(item.timestamp)
                                }
                            }
                        }
                    },
                    Column("ACTION/STATE", width = 16) { item ->
                        when (item) {
                            is ToggleLog -> item.action
                            is StateLog -> State.`$`.toString(item.state)
                        }
                    },
                    Column("DETAILS") { item ->
                        when (item) {
                            is ToggleLog -> item.details
                            is StateLog -> ""
                        }
                    },
                )
                .indent("  ")
        )
    }

    fun logStateChange(s: Int) {
        val eventType =
            when (s) {
                android.bluetooth.State.BLE_TURNING_ON ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_BLE_TURNING_ON
                android.bluetooth.State.BLE_ON ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_BLE_TURNING_ON
                android.bluetooth.State.TURNING_ON ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_TURNING_ON
                android.bluetooth.State.ON ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_TURNING_ON
                android.bluetooth.State.TURNING_OFF ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_TURNING_OFF
                android.bluetooth.State.BLE_TURNING_OFF ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_BLE_TURNING_OFF
                android.bluetooth.State.OFF ->
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_BLE_TURNING_OFF
                else -> {
                    Log.e(TAG, "Invalid state for metrics: $s")
                    return
                }
            }

        val uid = android.os.Process.myUid()
        val emptyByteArray = ByteArray(0)

        // For TURNING_OFF, the SUCCESS state is reached when it enters BLE_TURNING_OFF
        if (s == android.bluetooth.State.BLE_TURNING_OFF) {
            BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED,
                BluetoothStatsLog
                    .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__ADAPTER_TURNING_OFF,
                BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SUCCESS,
                uid,
                0,
                emptyByteArray,
            )
        }

        val stateType =
            when (s) {
                android.bluetooth.State.BLE_TURNING_ON,
                android.bluetooth.State.TURNING_ON,
                android.bluetooth.State.TURNING_OFF,
                android.bluetooth.State.BLE_TURNING_OFF ->
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START
                android.bluetooth.State.BLE_ON,
                android.bluetooth.State.ON,
                android.bluetooth.State.OFF ->
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SUCCESS
                else -> {
                    Log.e(TAG, "Invalid state for metrics: $s")
                    return
                }
            }
        BluetoothStatsLog.write(
            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED,
            eventType,
            stateType,
            uid,
            0,
            emptyByteArray,
        )

        val log = StateLog(s)
        Log.d(TAG, "$log")
        logs.addLast(log)
    }

    companion object {
        @VisibleForTesting internal const val MAX_TOGGLES_STORED = 10
    }
}

@VisibleForTesting
internal sealed class LogEntry {
    val timestamp = Instant.now()
}

@VisibleForTesting
internal class ToggleLog(
    internal val reason: Reason,
    internal val packageName: String,
    internal val enable: Boolean,
    private val isBle: Boolean,
) : LogEntry() {
    val action: String
        get() = (if (enable) "Enable" else "Disable") + (if (isBle) "Ble" else "")

    val details: String
        get() = "$reason ($packageName)"

    override fun toString() =
        Log.timeToStringWithZone(timestamp) +
            " Package [$packageName] requested to [$action]. Reason is $reason"
}

@VisibleForTesting
internal class StateLog(internal val state: Int) : LogEntry() {
    override fun toString() =
        Log.timeToStringWithZone(timestamp) + " State transition: -> ${State.`$`.toString(state)}"
}

@JvmInline
internal value class Reason(val code: Int) {
    override fun toString() =
        when (code) {
            ENABLE_DISABLE_REASON_AIRPLANE_MODE -> "AIRPLANE_MODE"
            ENABLE_DISABLE_REASON_APPLICATION_DIED -> "APPLICATION_DIED"
            ENABLE_DISABLE_REASON_APPLICATION_REQUEST -> "APPLICATION_REQUEST"
            ENABLE_DISABLE_REASON_AUTO_ON -> "AUTO_ON"
            ENABLE_DISABLE_REASON_CRASH -> "CRASH"
            ENABLE_DISABLE_REASON_DISALLOWED -> "DISALLOWED"
            ENABLE_DISABLE_REASON_FACTORY_RESET -> "FACTORY_RESET"
            ENABLE_DISABLE_REASON_RESTARTED -> "RESTARTED"
            ENABLE_DISABLE_REASON_RESTORE_USER_SETTING -> "RESTORE_USER_SETTING"
            ENABLE_DISABLE_REASON_SATELLITE_MODE -> "SATELLITE MODE"
            ENABLE_DISABLE_REASON_START_ERROR -> "START_ERROR"
            ENABLE_DISABLE_REASON_SYSTEM_BOOT -> "SYSTEM_BOOT"
            ENABLE_DISABLE_REASON_USER_SWITCH -> "USER_SWITCH"
            else -> "UNKNOWN[$code]"
        }
}
