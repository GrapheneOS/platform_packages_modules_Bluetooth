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

package com.android.bluetooth

import android.bluetooth.BluetoothDevice

/** This class is to store logs for given size and formatted with BluetoothDevice. */
class BluetoothDeviceEventLogger(size: Int, title: String) {
    private val eventLogger = BluetoothEventLogger(size, title)

    fun clear() {
        eventLogger.clear()
    }

    /** Add the event record */
    fun add(device: BluetoothDevice?, msg: String) {
        eventLogger.add(formatMessage(device, msg))
    }

    /** Add the event record and log message */
    fun logv(tag: String, device: BluetoothDevice?, msg: String) {
        eventLogger.logv(tag, formatMessage(device, msg))
    }

    /** Add the event record and log debug message */
    fun logd(tag: String, device: BluetoothDevice?, msg: String) {
        eventLogger.logd(tag, formatMessage(device, msg))
    }

    /** Add the event record and log info message */
    fun logi(tag: String, device: BluetoothDevice?, msg: String) {
        eventLogger.logi(tag, formatMessage(device, msg))
    }

    /** Add the event record and log warning message */
    fun logw(tag: String, device: BluetoothDevice?, msg: String) {
        eventLogger.logw(tag, formatMessage(device, msg))
    }

    /** Add the event record and log error message */
    fun loge(tag: String, device: BluetoothDevice?, msg: String) {
        eventLogger.loge(tag, formatMessage(device, msg))
    }

    fun dump(sb: StringBuilder) {
        eventLogger.dump(sb)
    }

    private fun formatMessage(device: BluetoothDevice?, msg: String): String {
        val deviceStr = device.asString()
        return "[$deviceStr] $msg"
    }

    private fun BluetoothDevice?.asString() = this?.toString() ?: "XX:XX:XX:XX:XX:XX"
}
