/*
 * Copyright (C) 2022 The Android Open Source Project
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

import android.bluetooth.BluetoothDevice
import android.bluetooth.GattOffloadSession
import com.android.bluetooth.profile.NativeInterface
import java.util.UUID

class GattNativeInterface(nativeCallback: GattNativeCallback) :
    NativeInterface<GattNativeCallback>(nativeCallback) {

    private external fun initializeNative()

    private external fun cleanupNative()

    private external fun gattClientGetDeviceTypeNative(address: String): Int

    private external fun gattClientRegisterAppNative(
        appUuidMsb: Long,
        appUuidLsb: Long,
        name: String?,
        eattSupport: Boolean,
    )

    private external fun gattClientUnregisterAppNative(clientIf: Int)

    private external fun gattClientConnectNative(
        clientIf: Int,
        address: String,
        addressType: Int,
        isDirect: Boolean,
        transport: Int,
        opportunistic: Boolean,
        preferredMtu: Int,
        preferRelaxMode: Boolean,
        autoMtuEnabled: Boolean,
    )

    private external fun gattClientDisconnectNative(clientIf: Int, address: String, connId: Int)

    private external fun gattClientSetPreferredPhyNative(
        clientIf: Int,
        address: String,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    )

    private external fun gattClientReadPhyNative(clientIf: Int, address: String)

    private external fun gattClientRefreshNative(clientIf: Int, address: String)

    private external fun gattClientSearchServiceNative(
        connId: Int,
        searchAll: Boolean,
        serviceUuidMsb: Long,
        serviceUuidLsb: Long,
    )

    private external fun gattClientDiscoverServiceByUuidNative(
        connId: Int,
        serviceUuidMsb: Long,
        serviceUuidLsb: Long,
    )

    private external fun gattClientReadCharacteristicNative(connId: Int, handle: Int, authReq: Int)

    private external fun gattClientReadUsingCharacteristicUuidNative(
        connId: Int,
        uuidMsb: Long,
        uuidLsb: Long,
        sHandle: Int,
        eHandle: Int,
        authReq: Int,
    )

    private external fun gattClientReadDescriptorNative(connId: Int, handle: Int, authReq: Int)

    private external fun gattClientWriteCharacteristicNative(
        connId: Int,
        handle: Int,
        writeType: Int,
        authReq: Int,
        value: ByteArray,
    )

    private external fun gattClientWriteDescriptorNative(
        connId: Int,
        handle: Int,
        authReq: Int,
        value: ByteArray,
    )

    private external fun gattClientExecuteWriteNative(connId: Int, execute: Boolean)

    private external fun gattClientRegisterForNotificationsNative(
        clientIf: Int,
        address: String,
        handle: Int,
        enable: Boolean,
    )

    private external fun gattClientReadRemoteRssiNative(clientIf: Int, address: String)

    private external fun gattClientConfigureMTUNative(connId: Int, mtu: Int)

    private external fun gattConnectionParameterUpdateNative(
        clientIf: Int,
        address: String,
        minInterval: Int,
        maxInterval: Int,
        latency: Int,
        timeout: Int,
        minConnectionEventLen: Int,
        maxConnectionEventLen: Int,
    )

    private external fun gattServerRegisterAppNative(
        appUuidMsb: Long,
        appUuidLsb: Long,
        name: String?,
        eattSupport: Boolean,
    )

    private external fun gattServerUnregisterAppNative(serverIf: Int)

    private external fun gattServerConnectNative(
        serverIf: Int,
        address: String,
        addressType: Int,
        isDirect: Boolean,
        transport: Int,
    )

    private external fun gattServerDisconnectNative(serverIf: Int, address: String, connId: Int)

    private external fun gattServerSetPreferredPhyNative(
        serverIf: Int,
        address: String,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    )

    private external fun gattServerReadPhyNative(serverIf: Int, address: String)

    private external fun gattServerAddServiceNative(serverIf: Int, service: List<GattDbElement>)

    private external fun gattServerDeleteServiceNative(serverIf: Int, svcHandle: Int)

    private external fun gattServerSendIndicationNative(
        serverIf: Int,
        attrHandle: Int,
        connId: Int,
        valArr: ByteArray,
    )

    private external fun gattServerSendNotificationNative(
        serverIf: Int,
        attrHandle: Int,
        connId: Int,
        valArr: ByteArray,
    )

    private external fun gattServerSendResponseNative(
        serverIf: Int,
        connId: Int,
        transId: Int,
        status: Int,
        handle: Int,
        offset: Int,
        valArr: ByteArray?,
        authReq: Int,
    )

    private external fun gattSubrateRequestNative(
        clientIf: Int,
        address: String,
        subrateMin: Int,
        subrateMax: Int,
        maxLatency: Int,
        contNumber: Int,
        supervisionTimeout: Int,
    ): Int

    private external fun gattSubrateModeRequestNative(
        clientIf: Int,
        address: String,
        subrateMode: Int,
    ): Int

    private external fun gattClientOffloadCharacteristicsNative(
        connId: Int,
        characteristics: List<GattDbElement>,
        endpointId: Long,
        hubId: Long,
        uid: Int,
        attributionTag: String,
    ): GattOffloadSession.InnerParcel

    private external fun gattServerOffloadCharacteristicsNative(
        connId: Int,
        characteristics: List<GattDbElement>,
        endpointId: Long,
        hubId: Long,
        uid: Int,
        attributionTag: String,
    ): GattOffloadSession.InnerParcel

    private external fun gattClientUnoffloadCharacteristicsNative(connId: Int, sessionId: Int)

    private external fun gattServerUnoffloadCharacteristicsNative(connId: Int, sessionId: Int)

    /** Initialize the native interface and native components */
    fun init() {
        initializeNative()
    }

    override fun cleanup() {
        cleanupNative()
    }

    /**
     * @return type of Bluetooth device 0 for BR/EDR, 1 for BLE, 2 for DUAL mode (To be confirmed)
     */
    fun gattClientGetDeviceType(device: BluetoothDevice): Int {
        return gattClientGetDeviceTypeNative(device.address)
    }

    /** Register the given client It will invoke [GattNativeCallback.onClientRegistered]. */
    fun gattClientRegisterApp(uuid: UUID, name: String?, eattSupport: Boolean) {
        gattClientRegisterAppNative(
            uuid.mostSignificantBits,
            uuid.leastSignificantBits,
            name,
            eattSupport,
        )
    }

    /** Unregister the client */
    fun gattClientUnregisterApp(clientIf: Int) {
        gattClientUnregisterAppNative(clientIf)
    }

    /**
     * Connect to the remote Gatt server
     *
     * @see BluetoothDevice.connectGatt for parameters.
     */
    fun gattClientConnect(
        clientIf: Int,
        device: BluetoothDevice,
        addressType: Int,
        isDirect: Boolean,
        transport: Int,
        opportunistic: Boolean,
        preferredMtu: Int,
        preferRelaxMode: Boolean,
        autoMtuEnabled: Boolean,
    ) {
        gattClientConnectNative(
            clientIf,
            device.address,
            addressType,
            isDirect,
            transport,
            opportunistic,
            preferredMtu,
            preferRelaxMode,
            autoMtuEnabled,
        )
    }

    /** Disconnect from the remote Gatt server */
    fun gattClientDisconnect(clientIf: Int, device: BluetoothDevice, connId: Int) {
        gattClientDisconnectNative(clientIf, device.address, connId)
    }

    /** Set the preferred connection PHY for the client */
    fun gattClientSetPreferredPhy(
        clientIf: Int,
        device: BluetoothDevice,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    ) {
        gattClientSetPreferredPhyNative(clientIf, device.address, txPhy, rxPhy, phyOptions)
    }

    /** Read the current transmitter PHY and receiver PHY of the client */
    fun gattClientReadPhy(clientIf: Int, device: BluetoothDevice) {
        gattClientReadPhyNative(clientIf, device.address)
    }

    /** Clear the internal cache and force a refresh of the services from the remote device */
    fun gattClientRefresh(clientIf: Int, device: BluetoothDevice) {
        gattClientRefreshNative(clientIf, device.address)
    }

    /** Discover GATT services */
    fun gattClientSearchService(connId: Int, searchAll: Boolean, uuid: UUID) {
        gattClientSearchServiceNative(
            connId,
            searchAll,
            uuid.mostSignificantBits,
            uuid.leastSignificantBits,
        )
    }

    /** Discover the GATT service by the given UUID */
    fun gattClientDiscoverServiceByUuid(connId: Int, uuid: UUID) {
        gattClientDiscoverServiceByUuidNative(
            connId,
            uuid.mostSignificantBits,
            uuid.leastSignificantBits,
        )
    }

    /** Read a characteristic by the given handle */
    fun gattClientReadCharacteristic(connId: Int, handle: Int, authReq: Int) {
        gattClientReadCharacteristicNative(connId, handle, authReq)
    }

    /** Read a characteristic by the given UUID */
    fun gattClientReadUsingCharacteristicUuid(
        connId: Int,
        uuid: UUID,
        sHandle: Int,
        eHandle: Int,
        authReq: Int,
    ) {
        gattClientReadUsingCharacteristicUuidNative(
            connId,
            uuid.mostSignificantBits,
            uuid.leastSignificantBits,
            sHandle,
            eHandle,
            authReq,
        )
    }

    /** Read a descriptor by the given handle */
    fun gattClientReadDescriptor(connId: Int, handle: Int, authReq: Int) {
        gattClientReadDescriptorNative(connId, handle, authReq)
    }

    /** Write a characteristic by the given handle */
    fun gattClientWriteCharacteristic(
        connId: Int,
        handle: Int,
        writeType: Int,
        authReq: Int,
        value: ByteArray,
    ) {
        gattClientWriteCharacteristicNative(connId, handle, writeType, authReq, value)
    }

    /** Write a descriptor by the given handle */
    fun gattClientWriteDescriptor(connId: Int, handle: Int, authReq: Int, value: ByteArray) {
        gattClientWriteDescriptorNative(connId, handle, authReq, value)
    }

    /** Execute a reliable write transaction */
    fun gattClientExecuteWrite(connId: Int, execute: Boolean) {
        gattClientExecuteWriteNative(connId, execute)
    }

    /** Register notification for the characteristic */
    fun gattClientRegisterForNotifications(
        clientIf: Int,
        device: BluetoothDevice,
        handle: Int,
        enable: Boolean,
    ) {
        gattClientRegisterForNotificationsNative(clientIf, device.address, handle, enable)
    }

    /** Read the RSSI for a connected remote device */
    fun gattClientReadRemoteRssi(clientIf: Int, device: BluetoothDevice) {
        gattClientReadRemoteRssiNative(clientIf, device.address)
    }

    /** Configure MTU size used for the connection */
    fun gattClientConfigureMTU(connId: Int, mtu: Int) {
        gattClientConfigureMTUNative(connId, mtu)
    }

    /** Update connection parameter. */
    fun gattConnectionParameterUpdate(
        clientIf: Int,
        device: BluetoothDevice,
        minInterval: Int,
        maxInterval: Int,
        latency: Int,
        timeout: Int,
        minConnectionEventLen: Int,
        maxConnectionEventLen: Int,
    ) {
        gattConnectionParameterUpdateNative(
            clientIf,
            device.address,
            minInterval,
            maxInterval,
            latency,
            timeout,
            minConnectionEventLen,
            maxConnectionEventLen,
        )
    }

    /** Update subrate parameter. */
    fun gattSubrateRequest(
        clientIf: Int,
        device: BluetoothDevice,
        subrateMin: Int,
        subrateMax: Int,
        maxLatency: Int,
        contNumber: Int,
        supervisionTimeout: Int,
    ): Int {
        return gattSubrateRequestNative(
            clientIf,
            device.address,
            subrateMin,
            subrateMax,
            maxLatency,
            contNumber,
            supervisionTimeout,
        )
    }

    /** Update subrate mode. */
    fun gattSubrateModeRequest(clientIf: Int, device: BluetoothDevice, subrateMode: Int): Int {
        return gattSubrateModeRequestNative(clientIf, device.address, subrateMode)
    }

    /** Register GATT server */
    fun gattServerRegisterApp(uuid: UUID, name: String?, eattSupport: Boolean) {
        gattServerRegisterAppNative(
            uuid.mostSignificantBits,
            uuid.leastSignificantBits,
            name,
            eattSupport,
        )
    }

    /** Unregister GATT server */
    fun gattServerUnregisterApp(serverIf: Int) {
        gattServerUnregisterAppNative(serverIf)
    }

    /** Connect to a remote device as a GATT server role */
    fun gattServerConnect(
        serverIf: Int,
        device: BluetoothDevice,
        addressType: Int,
        isDirect: Boolean,
        transport: Int,
    ) {
        gattServerConnectNative(serverIf, device.address, addressType, isDirect, transport)
    }

    /** Disconnects from a remote device as a GATT server role */
    fun gattServerDisconnect(serverIf: Int, device: BluetoothDevice, connId: Int) {
        gattServerDisconnectNative(serverIf, device.address, connId)
    }

    /** Set the preferred connection PHY as a GATT server role */
    fun gattServerSetPreferredPhy(
        serverIf: Int,
        device: BluetoothDevice,
        txPhy: Int,
        rxPhy: Int,
        phyOptions: Int,
    ) {
        gattServerSetPreferredPhyNative(serverIf, device.address, txPhy, rxPhy, phyOptions)
    }

    /** Read the current transmitter PHY and receiver PHY of the connection */
    fun gattServerReadPhy(serverIf: Int, device: BluetoothDevice) {
        gattServerReadPhyNative(serverIf, device.address)
    }

    /** Add a service to the list of services to be hosted. */
    fun gattServerAddService(serverIf: Int, service: List<GattDbElement>) {
        gattServerAddServiceNative(serverIf, service)
    }

    /** Removes a service from the list of services to be provided */
    fun gattServerDeleteService(serverIf: Int, svcHandle: Int) {
        gattServerDeleteServiceNative(serverIf, svcHandle)
    }

    /** Send an indication of the characteristic */
    fun gattServerSendIndication(serverIf: Int, attrHandle: Int, connId: Int, valArr: ByteArray) {
        gattServerSendIndicationNative(serverIf, attrHandle, connId, valArr)
    }

    /** Send a notification of the characteristic */
    fun gattServerSendNotification(serverIf: Int, attrHandle: Int, connId: Int, valArr: ByteArray) {
        gattServerSendNotificationNative(serverIf, attrHandle, connId, valArr)
    }

    /** Send a response as a GATT server role */
    fun gattServerSendResponse(
        serverIf: Int,
        connId: Int,
        transId: Int,
        status: Int,
        handle: Int,
        offset: Int,
        valArr: ByteArray?,
        authReq: Int,
    ) {
        gattServerSendResponseNative(
            serverIf,
            connId,
            transId,
            status,
            handle,
            offset,
            valArr,
            authReq,
        )
    }

    /** Offload client characteristics */
    fun gattClientOffloadCharacteristics(
        connId: Int,
        characteristics: List<GattDbElement>,
        endpointId: Long,
        hubId: Long,
        uid: Int,
        attributionTag: String,
    ): GattOffloadSession.InnerParcel {
        return gattClientOffloadCharacteristicsNative(
            connId,
            characteristics,
            endpointId,
            hubId,
            uid,
            attributionTag,
        )
    }

    /** Offload server characteristics */
    fun gattServerOffloadCharacteristics(
        connId: Int,
        characteristics: List<GattDbElement>,
        endpointId: Long,
        hubId: Long,
        uid: Int,
        attributionTag: String,
    ): GattOffloadSession.InnerParcel {
        return gattServerOffloadCharacteristicsNative(
            connId,
            characteristics,
            endpointId,
            hubId,
            uid,
            attributionTag,
        )
    }

    /** Unoffload client characteristics */
    fun gattClientUnoffloadCharacteristics(connId: Int, sessionId: Int) {
        gattClientUnoffloadCharacteristicsNative(connId, sessionId)
    }

    /** Unoffload server characteristics */
    fun gattServerUnoffloadCharacteristics(connId: Int, sessionId: Int) {
        gattServerUnoffloadCharacteristicsNative(connId, sessionId)
    }
}
