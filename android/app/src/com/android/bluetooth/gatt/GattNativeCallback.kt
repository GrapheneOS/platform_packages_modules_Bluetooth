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

package com.android.bluetooth.gatt

import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.profile.NativeCallback
import java.util.UUID

private const val TAG = "GattNativeCallback"

class GattNativeCallback(
    adapterService: AdapterService,
    internal val gatt: GattService,
    internal val gattServer: GattServerManager,
    internal val leConnection: LeConnectionManager,
) : NativeCallback(adapterService) {

    fun onClientRegistered(status: Int, clientIf: Int, uuid: UUID) = post {
        onClientRegisteredFromNative(status, clientIf, uuid)
    }

    fun onConnected(clientIf: Int, connId: Int, transport: Int, status: Int, address: String) =
        post {
            onConnectedFromNative(clientIf, connId, transport, status, getDevice(address))
        }

    fun onDisconnected(clientIf: Int, connId: Int, transport: Int, status: Int, address: String) =
        post {
            onDisconnectedFromNative(clientIf, connId, transport, status, getDevice(address))
        }

    fun onServiceChanged(connId: Int) = post { onServiceChangedFromNative(connId) }

    fun getSampleGattDbElement() = GattDbElement()

    fun onGetGattDb(connId: Int, db: List<GattDbElement>) = post {
        onGetGattDbFromNative(connId, db)
    }

    fun onRegisterForNotifications(connId: Int, status: Int, registered: Int, handle: Int) = post {
        onRegisterForNotificationsFromNative(connId, status, registered, handle)
    }

    fun onNotify(connId: Int, address: String, handle: Int, isNotify: Boolean, data: ByteArray) =
        post {
            onNotifyFromNative(connId, getDevice(address), handle, isNotify, data)
        }

    fun onReadCharacteristic(connId: Int, status: Int, handle: Int, data: ByteArray) = post {
        onReadCharacteristicFromNative(connId, status, handle, data)
    }

    fun onWriteCharacteristic(connId: Int, status: Int, handle: Int, data: ByteArray) = post {
        onWriteCharacteristicFromNative(connId, status, handle, data)
    }

    fun onExecuteCompleted(connId: Int, status: Int) = post {
        onExecuteCompletedFromNative(connId, status)
    }

    fun onReadDescriptor(connId: Int, status: Int, handle: Int, data: ByteArray) = post {
        onReadDescriptorFromNative(connId, status, handle, data)
    }

    fun onWriteDescriptor(connId: Int, status: Int, handle: Int, data: ByteArray) = post {
        onWriteDescriptorFromNative(connId, status, handle, data)
    }

    fun onConfigureMTU(connId: Int, status: Int, mtu: Int) = post {
        onConfigureMTUFromNative(connId, status, mtu)
    }

    fun onClientCongestion(connId: Int, congested: Boolean) = post {
        onClientCongestionFromNative(connId, congested)
    }

    fun onClientCharacteristicsUnoffloaded(connId: Int, sessionId: Int, status: Int) = post {
        onClientCharacteristicsUnoffloadedFromNative(connId, sessionId, status)
    }

    fun onGattDatabasePreloaded(status: Int, hash: ByteArray?) = post {
        onGattDatabasePreloadedFromNative(status, hash)
    }

    /* Server callbacks */

    fun onServerRegistered(status: Int, serverIf: Int, uuid: UUID) = serverPost {
        onServerRegisteredFromNative(status, serverIf, uuid)
    }

    fun onServiceAdded(status: Int, serverIf: Int, serviceAdded: List<GattDbElement>) = serverPost {
        onServiceAddedFromNative(status, serverIf, serviceAdded)
    }

    fun onServiceDeleted(status: Int, serverIf: Int, srvcHandle: Int) = serverPost {
        onServiceDeletedFromNative(status, serverIf, srvcHandle)
    }

    fun onClientConnected(
        address: String,
        transport: Int,
        connected: Boolean,
        connId: Int,
        serverIf: Int,
    ) = serverPost {
        onClientConnectedFromNative(getDevice(address), transport, connected, connId, serverIf)
    }

    fun onServerReadCharacteristic(
        address: String,
        connId: Int,
        transId: Int,
        handle: Int,
        offset: Int,
        isLong: Boolean,
    ) = serverPost {
        onServerReadCharacteristicFromNative(
            getDevice(address),
            connId,
            transId,
            handle,
            offset,
            isLong,
        )
    }

    fun onServerReadDescriptor(
        address: String,
        connId: Int,
        transId: Int,
        handle: Int,
        offset: Int,
        isLong: Boolean,
    ) = serverPost {
        onServerReadDescriptorFromNative(
            getDevice(address),
            connId,
            transId,
            handle,
            offset,
            isLong,
        )
    }

    fun onServerWriteCharacteristic(
        address: String,
        connId: Int,
        transId: Int,
        handle: Int,
        offset: Int,
        length: Int,
        needRsp: Boolean,
        isPrep: Boolean,
        data: ByteArray,
    ) = serverPost {
        onServerWriteCharacteristicFromNative(
            getDevice(address),
            connId,
            transId,
            handle,
            offset,
            length,
            needRsp,
            isPrep,
            data,
        )
    }

    fun onServerWriteDescriptor(
        address: String,
        connId: Int,
        transId: Int,
        handle: Int,
        offset: Int,
        length: Int,
        needRsp: Boolean,
        isPrep: Boolean,
        data: ByteArray,
    ) = serverPost {
        onServerWriteDescriptorFromNative(
            getDevice(address),
            connId,
            transId,
            handle,
            offset,
            length,
            needRsp,
            isPrep,
            data,
        )
    }

    fun onExecuteWrite(address: String, connId: Int, transId: Int, execWrite: Int) = serverPost {
        onExecuteWriteFromNative(getDevice(address), connId, transId, execWrite)
    }

    fun onResponseSendCompleted(status: Int, attrHandle: Int) {
        Log.d(TAG, "onResponseSendCompleted(status=$status, handle=$attrHandle)")
    }

    fun onNotificationSent(connId: Int, status: Int) = serverPost {
        onNotificationSentFromNative(connId, status)
    }

    fun onServerCongestion(connId: Int, congested: Boolean) = serverPost {
        onServerCongestionFromNative(connId, congested)
    }

    fun onMtuChanged(connId: Int, mtu: Int) = serverPost { onMtuChangedFromNative(connId, mtu) }

    fun onServerCharacteristicsUnoffloaded(connId: Int, sessionId: Int, status: Int) = serverPost {
        onServerCharacteristicsUnoffloadedFromNative(connId, sessionId, status)
    }

    // LE Connection callbacks

    fun onPhyUpdate(connId: Int, txPhy: Int, rxPhy: Int, status: Int) = leConnectionPost {
        onPhyUpdate(connId, txPhy, rxPhy, status)
    }

    fun onPhyRead(appId: Int, address: String, txPhy: Int, rxPhy: Int, status: Int) =
        leConnectionPost {
            onPhyRead(appId, getDevice(address), txPhy, rxPhy, status)
        }

    fun onConnUpdate(connId: Int, interval: Int, latency: Int, timeout: Int, status: Int) =
        leConnectionPost {
            onConnUpdate(connId, interval, latency, timeout, status)
        }

    fun onSubrateChange(
        connId: Int,
        subrateFactor: Int,
        latency: Int,
        contNum: Int,
        timeout: Int,
        subrateMode: Int,
        status: Int,
    ) = leConnectionPost {
        onSubrateChange(connId, subrateFactor, latency, contNum, timeout, subrateMode, status)
    }

    fun onReadRemoteRssi(clientIf: Int, address: String, rssi: Int, status: Int) =
        leConnectionPost {
            onReadRemoteRssi(clientIf, getDevice(address), rssi, status)
        }
}

private fun GattNativeCallback.post(block: GattService.() -> Unit) {
    gatt.doOnGattThread { gatt.block() }
}

private fun GattNativeCallback.serverPost(block: GattServerManager.() -> Unit) {
    gatt.doOnGattThread { gattServer.block() }
}

private fun GattNativeCallback.leConnectionPost(block: LeConnectionManager.() -> Unit) {
    gatt.doOnGattThread { leConnection.block() }
}
