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
import android.bluetooth.BluetoothGatt.GATT_SUCCESS
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothGattService.SERVICE_TYPE_PRIMARY
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Log
import com.google.protobuf.Empty
import io.grpc.stub.StreamObserver
import java.io.Closeable
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.shareIn
import kotlinx.coroutines.flow.take
import pandora.GATTGrpc.GATTImplBase
import pandora.GattProto.AttValue
import pandora.GattProto.ClearCacheRequest
import pandora.GattProto.ClearCacheResponse
import pandora.GattProto.DiscoverServiceByUuidRequest
import pandora.GattProto.DiscoverServicesRequest
import pandora.GattProto.DiscoverServicesResponse
import pandora.GattProto.DiscoverServicesSdpRequest
import pandora.GattProto.DiscoverServicesSdpResponse
import pandora.GattProto.EnableValue
import pandora.GattProto.ExchangeMTURequest
import pandora.GattProto.ExchangeMTUResponse
import pandora.GattProto.GattCharacteristic
import pandora.GattProto.GattCharacteristicDescriptor
import pandora.GattProto.GattService
import pandora.GattProto.ReadCharacteristicDescriptorRequest
import pandora.GattProto.ReadCharacteristicDescriptorResponse
import pandora.GattProto.ReadCharacteristicRequest
import pandora.GattProto.ReadCharacteristicResponse
import pandora.GattProto.ReadCharacteristicsFromUuidRequest
import pandora.GattProto.ReadCharacteristicsFromUuidResponse
import pandora.GattProto.RegisterServiceRequest
import pandora.GattProto.RegisterServiceResponse
import pandora.GattProto.ServiceType
import pandora.GattProto.SetCharacteristicNotificationFromHandleRequest
import pandora.GattProto.SetCharacteristicNotificationFromHandleResponse
import pandora.GattProto.WaitCharacteristicNotificationRequest
import pandora.GattProto.WaitCharacteristicNotificationResponse
import pandora.GattProto.WriteRequest
import pandora.GattProto.WriteResponse
import pandora.GattProto.WriteWithoutResponseRequest

@kotlinx.coroutines.ExperimentalCoroutinesApi
class Gatt(private val context: Context) : GATTImplBase(), Closeable {
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))

    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter

    private val _serverManager = lazy { GattServerManager(bluetoothManager, context, scope) }
    private val serverManager: GattServerManager by _serverManager

    private val flow: Flow<Intent>

    init {
        val intentFilter = IntentFilter()
        intentFilter.addAction(BluetoothDevice.ACTION_UUID)

        flow = intentFlow(context, intentFilter, scope).shareIn(scope, SharingStarted.Eagerly)
    }

    override fun close() {
        if (_serverManager.isInitialized()) {
            serverManager.server.close()
        }
        scope.cancel()
        // Clear existing Gatt instances to fix flakiness: b/279599889
        GattInstance.clearAllInstances()
    }

    override fun exchangeMTU(
        request: ExchangeMTURequest,
        responseObserver: StreamObserver<ExchangeMTUResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val mtu = request.mtu
            Log.i(TAG, "exchangeMTU MTU=$mtu")
            if (!GattInstance.get(request.connection.address).gatt.requestMtu(mtu)) {
                throw RuntimeException("Error on requesting MTU $mtu")
            }
            ExchangeMTUResponse.newBuilder().build()
        }
    }

    override fun writeAttFromHandle(
        request: WriteRequest,
        responseObserver: StreamObserver<WriteResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "writeAttFromHandle handle=${request.handle}")
            val gattInstance = GattInstance.get(request.connection.address)
            val characteristic: BluetoothGattCharacteristic? =
                getCharacteristicWithHandle(request.handle, gattInstance)
            if (characteristic == null) {
                val descriptor: BluetoothGattDescriptor? =
                    getDescriptorWithHandle(request.handle, gattInstance)
                checkNotNull(descriptor) {
                    "Found no characteristic or descriptor with handle ${request.handle}"
                }
                val valueWrote =
                    gattInstance.writeDescriptorBlocking(descriptor, request.value.toByteArray())
                WriteResponse.newBuilder()
                    .setHandle(valueWrote.handle)
                    .setStatus(valueWrote.status)
                    .build()
            } else {
                val valueWrote =
                    gattInstance.writeCharacteristicBlocking(
                        characteristic,
                        request.value.toByteArray(),
                    )
                WriteResponse.newBuilder()
                    .setHandle(valueWrote.handle)
                    .setStatus(valueWrote.status)
                    .build()
            }
        }
    }

    override fun writeAttFromHandleWithoutResponse(
        request: WriteWithoutResponseRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "writeAttFromHandleWithoutResponse handle=${request.handle}")
            val gattInstance = GattInstance.get(request.connection.address)
            val characteristic: BluetoothGattCharacteristic? =
                getCharacteristicWithHandle(request.handle, gattInstance)
            if (characteristic == null) {
                val descriptor: BluetoothGattDescriptor? =
                    getDescriptorWithHandle(request.handle, gattInstance)
                checkNotNull(descriptor) {
                    "Found no characteristic or descriptor with handle ${request.handle}"
                }
                val valueWrote =
                    gattInstance.writeDescriptorNonBlocking(descriptor, request.value.toByteArray())
                check(valueWrote == GATT_SUCCESS) {
                    "Error on writing descriptor with handle ${request.handle}"
                }
                Empty.getDefaultInstance()
            } else {
                val valueWrote =
                    gattInstance.writeCharacteristicNonBlocking(
                        characteristic,
                        request.value.toByteArray(),
                    )
                check(valueWrote == GATT_SUCCESS) {
                    "Error on writing characteristic with handle ${request.handle}"
                }
                Empty.getDefaultInstance()
            }
        }
    }

    override fun discoverServiceByUuid(
        request: DiscoverServiceByUuidRequest,
        responseObserver: StreamObserver<DiscoverServicesResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val gattInstance = GattInstance.get(request.connection.address)
            Log.i(TAG, "discoverServiceByUuid uuid=${request.uuid}")
            // In some cases, GATT starts a discovery immediately after being connected, so
            // we need to wait until the service discovery is finished to be able to discover again.
            tryDiscoverServices(gattInstance)
            check(gattInstance.gatt.discoverServiceByUuid(UUID.fromString(request.uuid)))
            // BluetoothGatt#discoverServiceByUuid does not trigger any callback and does not return
            // any service, the API was made for PTS testing only.
            DiscoverServicesResponse.newBuilder().build()
        }
    }

    override fun discoverServices(
        request: DiscoverServicesRequest,
        responseObserver: StreamObserver<DiscoverServicesResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "discoverServices")
            val gattInstance = GattInstance.get(request.connection.address)

            if (request.force) {
                tryDiscoverServices(gattInstance)
                gattInstance.clearServicesDiscovered()
                check(gattInstance.gatt.refresh())
            }
            check(gattInstance.gatt.discoverServices())
            gattInstance.waitForDiscoveryEnd()
            DiscoverServicesResponse.newBuilder()
                .addAllServices(generateServicesList(gattInstance.gatt.services.orEmpty(), 1))
                .build()
        }
    }

    override fun discoverServicesSdp(
        request: DiscoverServicesSdpRequest,
        responseObserver: StreamObserver<DiscoverServicesSdpResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "discoverServicesSdp")
            val bluetoothDevice = request.address.toBluetoothDevice(bluetoothAdapter)
            check(bluetoothDevice.fetchUuidsWithSdp())
            // Several ACTION_UUID could be sent and some of them are empty (null)
            flow
                .filter { it.action == BluetoothDevice.ACTION_UUID }
                .filter { it.getBluetoothDeviceExtra() == bluetoothDevice }
                .take(2)
                .filter { bluetoothDevice.uuids != null }
                .first()
            val uuidsList = arrayListOf<String>()
            for (parcelUuid in bluetoothDevice.uuids.orEmpty()) {
                uuidsList.add(parcelUuid.toString().uppercase())
            }
            DiscoverServicesSdpResponse.newBuilder().addAllServiceUuids(uuidsList).build()
        }
    }

    override fun clearCache(
        request: ClearCacheRequest,
        responseObserver: StreamObserver<ClearCacheResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "clearCache")
            val gattInstance = GattInstance.get(request.connection.address)
            check(gattInstance.gatt.refresh())
            ClearCacheResponse.newBuilder().build()
        }
    }

    override fun readCharacteristicFromHandle(
        request: ReadCharacteristicRequest,
        responseObserver: StreamObserver<ReadCharacteristicResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "readCharacteristicFromHandle handle=${request.handle}")
            val gattInstance = GattInstance.get(request.connection.address)
            val characteristic: BluetoothGattCharacteristic? =
                getCharacteristicWithHandle(request.handle, gattInstance)
            checkNotNull(characteristic) { "Characteristic handle ${request.handle} not found." }
            val readValue = gattInstance.readCharacteristicBlocking(characteristic)
            ReadCharacteristicResponse.newBuilder()
                .setValue(
                    AttValue.newBuilder().setHandle(readValue.handle).setValue(readValue.value)
                )
                .setStatus(readValue.status)
                .build()
        }
    }

    override fun readCharacteristicsFromUuid(
        request: ReadCharacteristicsFromUuidRequest,
        responseObserver: StreamObserver<ReadCharacteristicsFromUuidResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "readCharacteristicsFromUuid uuid=${request.uuid}")
            val gattInstance = GattInstance.get(request.connection.address)
            tryDiscoverServices(gattInstance)
            val readValues =
                gattInstance.readCharacteristicUuidBlocking(
                    UUID.fromString(request.uuid),
                    request.startHandle,
                    request.endHandle,
                )
            ReadCharacteristicsFromUuidResponse.newBuilder()
                .addAllCharacteristicsRead(generateReadValuesList(readValues))
                .build()
        }
    }

    override fun readCharacteristicDescriptorFromHandle(
        request: ReadCharacteristicDescriptorRequest,
        responseObserver: StreamObserver<ReadCharacteristicDescriptorResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "readCharacteristicDescriptorFromHandle handle=${request.handle}")
            val gattInstance = GattInstance.get(request.connection.address)
            val descriptor: BluetoothGattDescriptor? =
                getDescriptorWithHandle(request.handle, gattInstance)
            checkNotNull(descriptor) { "Descriptor handle ${request.handle} not found." }
            val readValue = gattInstance.readDescriptorBlocking(descriptor)
            ReadCharacteristicDescriptorResponse.newBuilder()
                .setValue(
                    AttValue.newBuilder().setHandle(readValue.handle).setValue(readValue.value)
                )
                .setStatus(readValue.status)
                .build()
        }
    }

    override fun registerService(
        request: RegisterServiceRequest,
        responseObserver: StreamObserver<RegisterServiceResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "registerService")
            val service =
                BluetoothGattService(UUID.fromString(request.service.uuid), SERVICE_TYPE_PRIMARY)
            for (characteristicParams in request.service.characteristicsList) {
                val characteristic =
                    BluetoothGattCharacteristic(
                        UUID.fromString(characteristicParams.uuid),
                        characteristicParams.properties,
                        characteristicParams.permissions,
                    )
                for (descriptorParams in characteristicParams.descriptorsList) {
                    characteristic.addDescriptor(
                        BluetoothGattDescriptor(
                            UUID.fromString(descriptorParams.uuid),
                            descriptorParams.properties,
                            descriptorParams.permissions,
                        )
                    )
                }
                service.addCharacteristic(characteristic)
            }

            serverManager.server.addService(service)
            val addedService = serverManager.serviceFlow.first()

            RegisterServiceResponse.newBuilder()
                .setService(
                    GattService.newBuilder()
                        .setHandle(addedService.instanceId)
                        .setServiceType(ServiceType.forNumber(addedService.type))
                        .setUuid(addedService.uuid.toString().uppercase())
                        .addAllIncludedServices(generateServicesList(service.includedServices, 1))
                        .addAllCharacteristics(generateCharacteristicsList(service.characteristics))
                        .build()
                )
                .build()
        }
    }

    override fun setCharacteristicNotificationFromHandle(
        request: SetCharacteristicNotificationFromHandleRequest,
        responseObserver: StreamObserver<SetCharacteristicNotificationFromHandleResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "SetCharcteristicNotificationFromHandle")
            val gattInstance = GattInstance.get(request.connection.address)
            val descriptor: BluetoothGattDescriptor? =
                getDescriptorWithHandle(request.handle, gattInstance)
            checkNotNull(descriptor) { "Found no descriptor with handle ${request.handle}" }
            val characteristic = descriptor.characteristic
            gattInstance.gatt.setCharacteristicNotification(characteristic, true)
            if (request.enableValue == EnableValue.ENABLE_INDICATION_VALUE) {
                val valueWrote =
                    gattInstance.writeDescriptorBlocking(
                        descriptor,
                        BluetoothGattDescriptor.ENABLE_INDICATION_VALUE,
                    )
                SetCharacteristicNotificationFromHandleResponse.newBuilder()
                    .setHandle(valueWrote.handle)
                    .setStatus(valueWrote.status)
                    .build()
            } else {
                val valueWrote =
                    gattInstance.writeDescriptorBlocking(
                        descriptor,
                        BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
                    )
                SetCharacteristicNotificationFromHandleResponse.newBuilder()
                    .setHandle(valueWrote.handle)
                    .setStatus(valueWrote.status)
                    .build()
            }
        }
    }

    override fun waitCharacteristicNotification(
        request: WaitCharacteristicNotificationRequest,
        responseObserver: StreamObserver<WaitCharacteristicNotificationResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val gattInstance = GattInstance.get(request.connection.address)
            val descriptor: BluetoothGattDescriptor? =
                getDescriptorWithHandle(request.handle, gattInstance)
            checkNotNull(descriptor) { "Found no descriptor with handle ${request.handle}" }
            val characteristic = descriptor.characteristic
            val characteristicNotificationReceived =
                gattInstance.waitForOnCharacteristicChanged(characteristic)
            WaitCharacteristicNotificationResponse.newBuilder()
                .setCharacteristicNotificationReceived(characteristicNotificationReceived)
                .build()
        }
    }

    /**
     * Discovers services, then returns characteristic with given handle. BluetoothGatt API is
     * package-private so we have to redefine it here.
     */
    private suspend fun getCharacteristicWithHandle(
        handle: Int,
        gattInstance: GattInstance,
    ): BluetoothGattCharacteristic? {
        tryDiscoverServices(gattInstance)
        for (service: BluetoothGattService in gattInstance.gatt.services.orEmpty()) {
            for (characteristic: BluetoothGattCharacteristic in service.characteristics) {
                if (characteristic.instanceId == handle) {
                    return characteristic
                }
            }
        }
        return null
    }

    /**
     * Discovers services, then returns descriptor with given handle. BluetoothGatt API is
     * package-private so we have to redefine it here.
     */
    private suspend fun getDescriptorWithHandle(
        handle: Int,
        gattInstance: GattInstance,
    ): BluetoothGattDescriptor? {
        tryDiscoverServices(gattInstance)
        for (service: BluetoothGattService in gattInstance.gatt.services.orEmpty()) {
            for (characteristic: BluetoothGattCharacteristic in service.characteristics) {
                for (descriptor: BluetoothGattDescriptor in characteristic.descriptors) {
                    if (descriptor.instanceId == handle) {
                        return descriptor
                    }
                }
            }
        }
        return null
    }

    /** Generates a list of GattService from a list of BluetoothGattService. */
    private fun generateServicesList(
        servicesList: List<BluetoothGattService>,
        dpth: Int,
    ): ArrayList<GattService> {
        val newServicesList = arrayListOf<GattService>()
        for (service in servicesList) {
            val serviceBuilder =
                GattService.newBuilder()
                    .setHandle(service.instanceId)
                    .setServiceType(ServiceType.forNumber(service.type))
                    .setUuid(service.uuid.toString().uppercase())
                    .addAllIncludedServices(
                        generateServicesList(service.includedServices, dpth + 1)
                    )
                    .addAllCharacteristics(generateCharacteristicsList(service.characteristics))
            newServicesList.add(serviceBuilder.build())
        }
        return newServicesList
    }

    /** Generates a list of GattCharacteristic from a list of BluetoothGattCharacteristic. */
    private fun generateCharacteristicsList(
        characteristicsList: List<BluetoothGattCharacteristic>
    ): ArrayList<GattCharacteristic> {
        val newCharacteristicsList = arrayListOf<GattCharacteristic>()
        for (characteristic in characteristicsList) {
            val characteristicBuilder =
                GattCharacteristic.newBuilder()
                    .setProperties(characteristic.properties)
                    .setPermissions(characteristic.permissions)
                    .setUuid(characteristic.uuid.toString().uppercase())
                    .addAllDescriptors(generateDescriptorsList(characteristic.descriptors))
                    .setHandle(characteristic.instanceId)
            newCharacteristicsList.add(characteristicBuilder.build())
        }
        return newCharacteristicsList
    }

    /** Generates a list of GattCharacteristicDescriptor from a list of BluetoothGattDescriptor. */
    private fun generateDescriptorsList(
        descriptorsList: List<BluetoothGattDescriptor>
    ): ArrayList<GattCharacteristicDescriptor> {
        val newDescriptorsList = arrayListOf<GattCharacteristicDescriptor>()
        for (descriptor in descriptorsList) {
            val descriptorBuilder =
                GattCharacteristicDescriptor.newBuilder()
                    .setHandle(descriptor.instanceId)
                    .setPermissions(descriptor.permissions)
                    .setUuid(descriptor.uuid.toString().uppercase())
            newDescriptorsList.add(descriptorBuilder.build())
        }
        return newDescriptorsList
    }

    /** Generates a list of ReadCharacteristicResponse from a list of GattInstanceValueRead. */
    private fun generateReadValuesList(
        readValuesList: ArrayList<GattInstance.GattInstanceValueRead>
    ): ArrayList<ReadCharacteristicResponse> {
        val newReadValuesList = arrayListOf<ReadCharacteristicResponse>()
        for (readValue in readValuesList) {
            val readValueBuilder =
                ReadCharacteristicResponse.newBuilder()
                    .setValue(
                        AttValue.newBuilder().setHandle(readValue.handle).setValue(readValue.value)
                    )
                    .setStatus(readValue.status)
            newReadValuesList.add(readValueBuilder.build())
        }
        return newReadValuesList
    }

    private suspend fun tryDiscoverServices(gattInstance: GattInstance) {
        if (!gattInstance.servicesDiscovered() && !gattInstance.gatt.discoverServices()) {
            throw RuntimeException("Error on discovering services for $gattInstance")
        } else {
            gattInstance.waitForDiscoveryEnd()
        }
    }

    private companion object {
        const val TAG = "PandoraGatt"
    }
}
