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

package com.android.pandora

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTED
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import android.util.Log
import com.google.protobuf.ByteString
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import pandora.GattProto.AttStatusCode

/** GattInstance extends and simplifies Android GATT APIs without re-implementing them. */
@kotlinx.coroutines.ExperimentalCoroutinesApi
class GattInstance(val device: BluetoothDevice, val transport: Int, val context: Context) {
    val gatt: BluetoothGatt

    private var serviceDiscovered = MutableStateFlow(false)
    private var connectionState = MutableStateFlow(STATE_DISCONNECTED)
    private var valuesRead = MutableStateFlow(0)
    private var valueWrote = MutableStateFlow(false)
    private var onCharacteristicChanged = MutableStateFlow(false)
    private var characteristicChangedMap: MutableMap<BluetoothGattCharacteristic, Boolean> =
        mutableMapOf()

    /**
     * Wrapper for characteristic and descriptor reading. Uuid, startHandle and endHandle are used
     * to compare with the callback returned object. Value and status can be read once the read has
     * been done. ByteString and AttStatusCode are used to ensure compatibility with proto.
     */
    class GattInstanceValueRead(
        var uuid: UUID?,
        var handle: Int,
        var value: ByteString?,
        var status: AttStatusCode,
    )

    private var gattInstanceValuesRead = arrayListOf<GattInstanceValueRead>()

    class GattInstanceValueWrote(var uuid: UUID?, var handle: Int, var status: AttStatusCode)

    private var gattInstanceValueWrote =
        GattInstanceValueWrote(null, 0, AttStatusCode.UNKNOWN_ERROR)

    private val callback =
        object : BluetoothGattCallback() {
            override fun onConnectionStateChange(
                bluetoothGatt: BluetoothGatt,
                status: Int,
                newState: Int,
            ) {
                Log.i(TAG, "$device connection state changed to $newState")
                connectionState.value = newState
                if (newState == STATE_DISCONNECTED) {
                    gattInstances.remove(device.address)
                }
            }

            override fun onServicesDiscovered(bluetoothGatt: BluetoothGatt, status: Int) {
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    Log.i(TAG, "Services have been discovered for $device")
                    serviceDiscovered.value = true
                }
            }

            override fun onCharacteristicRead(
                bluetoothGatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                value: ByteArray,
                status: Int,
            ) {
                Log.i(TAG, "onCharacteristicRead, status: $status")
                for (gattInstanceValueRead: GattInstanceValueRead in gattInstanceValuesRead) {
                    if (
                        characteristic.uuid == gattInstanceValueRead.uuid &&
                            characteristic.instanceId == gattInstanceValueRead.handle
                    ) {
                        gattInstanceValueRead.value = ByteString.copyFrom(value)
                        gattInstanceValueRead.status = AttStatusCode.forNumber(status)
                        valuesRead.value++
                    }
                }
            }

            override fun onDescriptorRead(
                bluetoothGatt: BluetoothGatt,
                descriptor: BluetoothGattDescriptor,
                status: Int,
                value: ByteArray,
            ) {
                Log.i(TAG, "onDescriptorRead, status: $status")
                for (gattInstanceValueRead: GattInstanceValueRead in gattInstanceValuesRead) {
                    if (
                        descriptor.uuid == gattInstanceValueRead.uuid &&
                            descriptor.instanceId >= gattInstanceValueRead.handle
                    ) {
                        gattInstanceValueRead.value = ByteString.copyFrom(value)
                        gattInstanceValueRead.status = AttStatusCode.forNumber(status)
                        valuesRead.value++
                    }
                }
            }

            override fun onCharacteristicWrite(
                bluetoothGatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                status: Int,
            ) {
                Log.i(TAG, "onCharacteristicWrite, status: $status")
                gattInstanceValueWrote.status = AttStatusCode.forNumber(status)
                valueWrote.value = true
            }

            override fun onDescriptorWrite(
                bluetoothGatt: BluetoothGatt,
                descriptor: BluetoothGattDescriptor,
                status: Int,
            ) {
                Log.i(TAG, "onDescriptorWrite, status: $status")
                gattInstanceValueWrote.status = AttStatusCode.forNumber(status)
                valueWrote.value = true
            }

            override fun onCharacteristicChanged(
                bluetoothGatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                value: ByteArray,
            ) {
                Log.i(
                    TAG,
                    "onCharacteristicChanged, characteristic: " +
                        characteristic.uuid.toString().uppercase(),
                )
                characteristicChangedMap[characteristic] = true
                onCharacteristicChanged.value = true
            }
        }

    init {
        if (!isBLETransport()) {
            require(isBonded()) { "Trying to connect non BLE GATT on a not bonded device $device" }
        }
        require(gattInstances[device.address] == null) {
            "Trying to connect GATT on an already connected device $device"
        }

        val connectedGatt = device.connectGatt(context, false, callback, transport)
        gatt = checkNotNull(connectedGatt) { "Failed to connect GATT on $device" }

        gattInstances[device.address] = this
    }

    fun isConnected(): Boolean = connectionState.value == STATE_CONNECTED

    fun isDisconnected(): Boolean = connectionState.value == STATE_DISCONNECTED

    fun isBonded(): Boolean = device.bondState == BluetoothDevice.BOND_BONDED

    fun isBLETransport(): Boolean = transport == BluetoothDevice.TRANSPORT_LE

    fun servicesDiscovered(): Boolean = serviceDiscovered.value

    fun clearServicesDiscovered() {
        serviceDiscovered.value = false
    }

    suspend fun waitForOnCharacteristicChanged(
        characteristic: BluetoothGattCharacteristic
    ): Boolean {
        if (!onCharacteristicChanged.value) {
            onCharacteristicChanged.first { it }
        }
        return characteristicChangedMap[characteristic] == true
    }

    suspend fun waitForState(newState: Int) {
        if (connectionState.value != newState) {
            connectionState.first { it == newState }
        }
    }

    suspend fun waitForDiscoveryEnd() {
        if (!serviceDiscovered.value) {
            serviceDiscovered.first { it }
        }
    }

    suspend fun waitForValuesReadEnd() {
        if (valuesRead.value < gattInstanceValuesRead.size) {
            valuesRead.first { it == gattInstanceValuesRead.size }
        }
        valuesRead.value = 0
    }

    suspend fun waitForValuesRead() {
        if (valuesRead.value < gattInstanceValuesRead.size) {
            valuesRead.first { it == gattInstanceValuesRead.size }
        }
    }

    suspend fun waitForWriteEnd() {
        if (!valueWrote.value) {
            valueWrote.first { it }
        }
        valueWrote.value = false
    }

    suspend fun readCharacteristicBlocking(
        characteristic: BluetoothGattCharacteristic
    ): GattInstanceValueRead {
        // Init gattInstanceValuesRead with characteristic values.
        gattInstanceValuesRead =
            arrayListOf(
                GattInstanceValueRead(
                    characteristic.uuid,
                    characteristic.instanceId,
                    ByteString.EMPTY,
                    AttStatusCode.UNKNOWN_ERROR,
                )
            )
        if (gatt.readCharacteristic(characteristic)) {
            waitForValuesReadEnd()
        }
        // This method read only one characteristic.
        return gattInstanceValuesRead[0]
    }

    suspend fun readCharacteristicUuidBlocking(
        uuid: UUID,
        startHandle: Int,
        endHandle: Int,
    ): ArrayList<GattInstanceValueRead> {
        gattInstanceValuesRead = arrayListOf()
        // Init gattInstanceValuesRead with characteristics values.
        for (service: BluetoothGattService in gatt.services.orEmpty()) {
            for (characteristic: BluetoothGattCharacteristic in service.characteristics) {
                if (
                    characteristic.uuid == uuid &&
                        characteristic.instanceId >= startHandle &&
                        characteristic.instanceId <= endHandle
                ) {
                    gattInstanceValuesRead.add(
                        GattInstanceValueRead(
                            uuid,
                            characteristic.instanceId,
                            ByteString.EMPTY,
                            AttStatusCode.UNKNOWN_ERROR,
                        )
                    )
                    check(
                        gatt.readUsingCharacteristicUuid(
                            uuid,
                            characteristic.instanceId,
                            characteristic.instanceId,
                        )
                    )
                    waitForValuesRead()
                }
            }
        }
        // All needed characteristics are read.
        valuesRead.value = 0

        // When PTS tests with wrong UUID, we return an empty GattInstanceValueRead
        // with UNKNOWN_ERROR so the MMI can confirm the fail. We also have to try
        // and read the characteristic anyway for the PTS to validate the test.
        if (gattInstanceValuesRead.isEmpty()) {
            gattInstanceValuesRead.add(
                GattInstanceValueRead(
                    uuid,
                    startHandle,
                    ByteString.EMPTY,
                    AttStatusCode.UNKNOWN_ERROR,
                )
            )
            gatt.readUsingCharacteristicUuid(uuid, startHandle, endHandle)
        }
        return gattInstanceValuesRead
    }

    suspend fun readDescriptorBlocking(descriptor: BluetoothGattDescriptor): GattInstanceValueRead {
        // Init gattInstanceValuesRead with descriptor values.
        gattInstanceValuesRead =
            arrayListOf(
                GattInstanceValueRead(
                    descriptor.uuid,
                    descriptor.instanceId,
                    ByteString.EMPTY,
                    AttStatusCode.UNKNOWN_ERROR,
                )
            )
        if (gatt.readDescriptor(descriptor)) {
            waitForValuesReadEnd()
        }
        // This method read only one descriptor.
        return gattInstanceValuesRead[0]
    }

    suspend fun writeCharacteristicBlocking(
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): GattInstanceValueWrote {
        GattInstanceValueWrote(
            characteristic.uuid,
            characteristic.instanceId,
            AttStatusCode.UNKNOWN_ERROR,
        )
        if (
            gatt.writeCharacteristic(
                characteristic,
                value,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            ) == BluetoothStatusCodes.SUCCESS
        ) {
            waitForWriteEnd()
        }
        return gattInstanceValueWrote
    }

    fun writeCharacteristicNonBlocking(
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Int {
        return gatt.writeCharacteristic(
            characteristic,
            value,
            BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
        )
    }

    suspend fun writeDescriptorBlocking(
        descriptor: BluetoothGattDescriptor,
        value: ByteArray,
    ): GattInstanceValueWrote {
        GattInstanceValueWrote(descriptor.uuid, descriptor.instanceId, AttStatusCode.UNKNOWN_ERROR)
        if (gatt.writeDescriptor(descriptor, value) == BluetoothStatusCodes.SUCCESS) {
            waitForWriteEnd()
        }
        return gattInstanceValueWrote
    }

    fun writeDescriptorNonBlocking(descriptor: BluetoothGattDescriptor, value: ByteArray): Int {
        return gatt.writeDescriptor(descriptor, value)
    }

    fun disconnectInstance() {
        require(isConnected()) { "Trying to disconnect an already disconnected device $device" }
        gatt.disconnect()
        gattInstances.remove(device.address)
    }

    override fun toString(): String = "GattInstance($device)"

    companion object {
        private const val TAG = "GattInstance"

        val gattInstances: MutableMap<String, GattInstance> = mutableMapOf()

        fun get(address: String): GattInstance {
            val instance = gattInstances[address]
            return requireNotNull(instance) { "Unable to find GATT instance for $address" }
        }

        fun get(address: ByteString): GattInstance {
            val instance = gattInstances[address.toByteArray().decodeToString()]
            return requireNotNull(instance) { "Unable to find GATT instance for $address" }
        }

        fun clearAllInstances() {
            gattInstances.clear()
        }
    }
}
