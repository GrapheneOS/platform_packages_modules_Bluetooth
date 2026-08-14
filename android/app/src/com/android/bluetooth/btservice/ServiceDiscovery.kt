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

package com.android.bluetooth.btservice

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.TRANSPORT_AUTO
import android.bluetooth.BluetoothDevice.TRANSPORT_BREDR
import android.bluetooth.BluetoothDevice.TRANSPORT_LE
import android.bluetooth.BluetoothProtoEnums
import android.os.Handler
import android.os.Looper
import android.os.Message
import android.util.Log
import com.android.bluetooth.Util
import com.android.bluetooth.metrics.MetricsLogger
import com.android.internal.annotations.VisibleForTesting
import kotlin.time.Duration.Companion.seconds

class ServiceDiscovery(
    private val adapterService: AdapterService,
    private val remoteDevices: RemoteDevices,
    looper: Looper,
) {
    companion object {
        private const val MESSAGE_NOTIFY_UUIDS = 1
        private const val MESSAGE_SERVICE_DISCOVERY_TIMEOUT = 2

        @VisibleForTesting val SERVICE_DISCOVERY_TIMEOUT = 6.seconds

        private val TAG = Util.BT_PREFIX + ServiceDiscovery::class.java.simpleName
    }

    private inner class ServiceDiscoveryHandler(looper: Looper) : Handler(looper) {
        override fun handleMessage(msg: Message) {
            when (msg.what) {
                MESSAGE_NOTIFY_UUIDS -> {
                    val device = msg.obj as? BluetoothDevice
                    if (device == null) {
                        Log.w(TAG, "MESSAGE_NOTIFY_UUIDS: device is null")
                        return
                    }
                    Log.d(TAG, "MESSAGE_NOTIFY_UUIDS: $device")
                    val deviceProperties = remoteDevices.getDeviceProperties(device)
                    if (deviceProperties == null) {
                        Log.e(TAG, "MESSAGE_NOTIFY_UUIDS: Device Properties is null")
                        return
                    }
                    sendUuidUpdate(deviceProperties, true)
                }
                MESSAGE_SERVICE_DISCOVERY_TIMEOUT -> {
                    val device = msg.obj as? BluetoothDevice
                    if (device == null) {
                        Log.w(TAG, "MESSAGE_SERVICE_DISCOVERY_TIMEOUT: device is null")
                        MetricsLogger.getInstance()
                            .cacheCount(BluetoothProtoEnums.SDP_NOT_SENDING_DELAYED_UUID, 1)
                        return
                    }
                    Log.d(TAG, "MESSAGE_SERVICE_DISCOVERY_TIMEOUT: $device")
                    notifyUuids(device, false)
                }
            }
        }
    }

    private val handler: Handler = ServiceDiscoveryHandler(looper)
    private val pendingDevices = HashSet<String>()

    fun cleanup() {
        handler.removeCallbacksAndMessages(null)
        synchronized(this) { pendingDevices.clear() }
    }

    fun fetchUuids(device: BluetoothDevice, transport: Int) {
        var deviceProperties = remoteDevices.getDeviceProperties(device)

        // If there are no cached UUIDs and the device is bonding, wait for service discovery
        // results from the bonding process.
        if (deviceProperties != null && deviceProperties.isBonding()) {
            Log.d(
                TAG,
                "Skip fetch UUIDs due to bonding peer: $device" +
                    " transport: ${Util.transportToString(transport)}",
            )
            MetricsLogger.getInstance()
                .cacheCount(BluetoothProtoEnums.SDP_FETCH_UUID_SKIP_ALREADY_BONDED, 1)
            return
        }

        if (deviceProperties == null) {
            deviceProperties =
                remoteDevices.addDeviceProperties(
                    Util.getBytesFromAddress(device.address),
                    device.addressType,
                )
        }

        // handler.hasMessages() and handler.removeMessages() uses reference equality to compare
        // the device object. So the BluetoothDevice object from deviceProperties must be used.
        val targetDevice = deviceProperties.device
        synchronized(this) {
            if (!pendingDevices.add(targetDevice.address)) {
                Log.d(
                    TAG,
                    "Skip fetch UUIDs as they are already cached for peer: $targetDevice" +
                        " transport: ${Util.transportToString(transport)}",
                )
                MetricsLogger.getInstance()
                    .cacheCount(BluetoothProtoEnums.SDP_FETCH_UUID_SKIP_ALREADY_CACHED, 1)
                return
            }

            // Start a timer to conclude service discovery if it takes too long.
            val message = handler.obtainMessage(MESSAGE_SERVICE_DISCOVERY_TIMEOUT, targetDevice)
            handler.sendMessageDelayed(message, SERVICE_DISCOVERY_TIMEOUT.inWholeMilliseconds)
        }

        MetricsLogger.getInstance().cacheCount(BluetoothProtoEnums.SDP_INVOKE_SDP_CYCLE, 1)

        // Some apps expect service discovery to be performed on all connected transports.
        if (transport == TRANSPORT_AUTO) {
            var startedLeServiceDiscovery = false
            var startedBredrServiceDiscovery = false
            if (deviceProperties.getConnectionHandle(TRANSPORT_LE) != BluetoothDevice.ERROR) {
                adapterService.native.getRemoteServices(targetDevice, TRANSPORT_LE)
                startedLeServiceDiscovery = true
            }

            if (deviceProperties.getConnectionHandle(TRANSPORT_BREDR) != BluetoothDevice.ERROR) {
                adapterService.native.getRemoteServices(targetDevice, TRANSPORT_BREDR)
                startedBredrServiceDiscovery = true
            }

            if (startedLeServiceDiscovery || startedBredrServiceDiscovery) {
                Log.i(
                    TAG,
                    "fetchUuids(): Invoking service discovery over connected transports: $targetDevice" +
                        " LE: $startedLeServiceDiscovery BREDR: $startedBredrServiceDiscovery",
                )
                return
            }
        }

        Log.d(
            TAG,
            "fetchUuids: Start service discovery for device: $targetDevice" +
                " transport: ${Util.transportToString(transport)}",
        )
        adapterService.native.getRemoteServices(targetDevice, transport)
    }

    fun triggerUuidNotification(device: BluetoothDevice) {
        val message = handler.obtainMessage(MESSAGE_NOTIFY_UUIDS, device)
        handler.sendMessage(message)
    }

    fun notifyUuids(device: BluetoothDevice, success: Boolean) {
        // handler.removeMessages() uses reference equality to compare the device object. So the
        // BluetoothDevice object from deviceProperties must be used where possible.
        val deviceProperties = remoteDevices.getDeviceProperties(device)
        if (deviceProperties == null) {
            synchronized(this) {
                pendingDevices.remove(device.address)
                handler.removeMessages(MESSAGE_SERVICE_DISCOVERY_TIMEOUT, device)
            }
            Log.e(TAG, "uuidsUpdated: Device Properties is null")
            return
        }
        val canonicalDevice = deviceProperties.device

        val wasPending =
            synchronized(this) {
                if (pendingDevices.remove(canonicalDevice.address)) {
                    handler.removeMessages(MESSAGE_SERVICE_DISCOVERY_TIMEOUT, canonicalDevice)
                    true
                } else {
                    false
                }
            }

        if (wasPending || success) {
            sendUuidUpdate(deviceProperties, success)
        }
    }

    private fun sendUuidUpdate(deviceProperties: DeviceProperties, success: Boolean) {
        val canonicalDevice = deviceProperties.device
        val uuids = deviceProperties.getUuids()
        adapterService.deviceUuidsUpdated(canonicalDevice, uuids, success)
    }
}
