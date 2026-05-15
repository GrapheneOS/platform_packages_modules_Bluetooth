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

package android.bluetooth

import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.util.Log
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.android.compatibility.common.util.AdoptShellPermissionsRule
import com.google.common.truth.Truth.assertThat
import com.google.protobuf.ByteString
import io.grpc.Deadline
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentMatchers.eq
import org.mockito.junit.MockitoJUnit
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.timeout
import org.mockito.kotlin.verify
import pandora.GattProto
import pandora.GattProto.AttStatusCode
import pandora.GattProto.DiscoverServiceByUuidRequest
import pandora.GattProto.DiscoverServicesResponse
import pandora.GattProto.GattCharacteristic
import pandora.GattProto.ReadCharacteristicDescriptorRequest
import pandora.GattProto.ReadCharacteristicDescriptorResponse
import pandora.GattProto.ReadCharacteristicRequest
import pandora.GattProto.ReadCharacteristicResponse
import pandora.GattProto.WriteRequest
import pandora.GattProto.WriteResponse
import pandora.HostProto
import pandora.HostProto.Connection
import pandora.HostProto.OwnAddressType
import pandora.HostProto.ScanRequest
import pandora.HostProto.ScanningResponse

private const val TAG = "GattServerDiscoverFromRemoteTest"

/** Test cases for [BluetoothGattServer]. */
@RunWith(AndroidJUnit4::class)
class GattServerDiscoverFromRemoteTest {
    @get:Rule(order = 0) val mockitoRule = MockitoJUnit.rule()
    @get:Rule(order = 1) val permissionRule = AdoptShellPermissionsRule()
    @get:Rule(order = 2) val bumble = PandoraDevice()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val advertisingSetCallbacksToClear = mutableListOf<AdvertisingSetCallback>()

    private var gattServer: BluetoothGattServer? = null

    @After
    fun tearDown() {
        for (callback in advertisingSetCallbacksToClear) {
            try {
                leAdvertiser.stopAdvertisingSet(callback)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to stop advertising set", e)
            }
        }
        advertisingSetCallbacksToClear.clear()
        gattServer?.close()
    }

    @Test
    fun testGattServerCharRequirements() {
        val gattServerCallback = mock<BluetoothGattServerCallback>()
        gattServer = manager.openGattServer(context, gattServerCallback)
        assertThat(startAdvertisingWithServiceUuid(null, TEST_GATT_SERVICE_UUID_2)).isNotNull()
        Log.i(TAG, "calling scan for UUID")
        val scanResult = scanWithBumble(TEST_GATT_SERVICE_UUID_2)
        val advAddress = scanResult.random
        verify(gattServerCallback, never()).onConnectionStateChange(any(), any(), any())

        // Make the Bumble connect to the GATT advertisement.
        val connectLEResponse =
            bumble
                .hostBlocking()
                .connectLE(
                    HostProto.ConnectLERequest.newBuilder()
                        .setOwnAddressType(OwnAddressType.RANDOM)
                        .setRandom(advAddress)
                        .build()
                )
        verify(gattServerCallback, timeout(TIMEOUT_GATT_CONNECTION_MS))
            .onConnectionStateChange(any(), eq(0), eq(STATE_CONNECTED))

        // Get the list of Chars present in phone
        val charsOfGattServer = getAllCharsOfGattServer(connectLEResponse.connection)

        // Test the chars to have required read permissions & expectations
        checkReadRequirements(charsOfGattServer, connectLEResponse.connection)

        // Test the chars to have required write permissions & expectations
        checkWriteRequirements(charsOfGattServer, connectLEResponse.connection)

        bumble
            .hostBlocking()
            .disconnect(
                HostProto.DisconnectRequest.newBuilder()
                    .setConnection(connectLEResponse.connection)
                    .build()
            )
        verify(gattServerCallback, timeout(TIMEOUT_GATT_CONNECTION_MS))
            .onConnectionStateChange(any(), eq(0), eq(BluetoothProfile.STATE_DISCONNECTED))
    }

    /** Return a [ScanningResponse] whose advertising data includes given UUID. */
    private fun scanWithBumble(uuid: UUID): ScanningResponse {
        val responseObserver = StreamObserverSpliterator<ScanRequest, ScanningResponse>()
        val deadline = Deadline.after(ADVERTISING_TIMEOUT_MS, TimeUnit.MILLISECONDS)

        bumble
            .host()
            .withDeadline(deadline)
            .scan(ScanRequest.newBuilder().build(), responseObserver)
        val responseObserverIterator = responseObserver.iterator()
        while (true) {
            val scanningResponse = responseObserverIterator.next()
            if (scanningResponse.data.completeServiceClassUuids128List.contains(uuid.toString())) {
                responseObserver.cancel("Canceling scan request")
                return scanningResponse
            }
        }
    }

    /** Starts an advertising set with a service UUID included in advertising data. */
    private fun startAdvertisingWithServiceUuid(
        gattServer: BluetoothGattServer?,
        serviceUuid: UUID,
    ): AdvertisingSet? {
        val future = CompletableFuture<AdvertisingSet>()

        val parameters =
            AdvertisingSetParameters.Builder()
                .setOwnAddressType(AdvertisingSetParameters.ADDRESS_TYPE_RANDOM_NON_RESOLVABLE)
                .setConnectable(true)
                .build()
        val advertiseData =
            AdvertiseData.Builder()
                .addServiceUuid(ParcelUuid.fromString(serviceUuid.toString()))
                .build()
        val advertisingSetCallback =
            object : AdvertisingSetCallback() {
                override fun onAdvertisingSetStarted(
                    advertisingSet: AdvertisingSet,
                    txPower: Int,
                    status: Int,
                ) {
                    Log.i(TAG, "onAdvertisingSetStarted txPower:$txPower status:$status")
                    future.complete(advertisingSet)
                }
            }

        leAdvertiser.startAdvertisingSet(
            parameters,
            advertiseData,
            null,
            null,
            null,
            0,
            0,
            gattServer,
            advertisingSetCallback,
            Handler(Looper.getMainLooper()),
        )
        advertisingSetCallbacksToClear.add(advertisingSetCallback)

        return try {
            future.get()
        } catch (e: Exception) {
            Log.i(TAG, "startAdvertisingWithServiceUuid failed.", e)
            null
        }
    }

    fun checkReadRequirements(chars: List<GattCharacteristic>, leConnection: Connection) {
        for (characteristic in chars) {
            val characteristicUuid = characteristic.uuid
            Log.d(TAG, "checking if char uuid is readable: $characteristicUuid")
            val responseObserver =
                StreamObserverSpliterator<ReadCharacteristicRequest, ReadCharacteristicResponse>()
            bumble
                .gatt()
                .readCharacteristicFromHandle(
                    ReadCharacteristicRequest.newBuilder()
                        .setConnection(leConnection)
                        .setHandle(characteristic.handle)
                        .build(),
                    responseObserver,
                )

            var response: ReadCharacteristicResponse
            val responseObserverIterator = responseObserver.iterator()
            response = responseObserverIterator.next()
            if (characteristic.uuid.equals(GATT_UUID_GATT_SRV_CHGD_string)) {
                // service_changed uuid is not readable
                assertThat(response.status).isEqualTo(AttStatusCode.READ_NOT_PERMITTED)

                for (descriptor in characteristic.descriptorsList) {
                    val descriptorUuid = descriptor.uuid
                    Log.d(TAG, "descriptorUuid: $descriptorUuid")
                    // service changed should have descriptor and It should be readable
                    val responseObserver =
                        StreamObserverSpliterator<
                            ReadCharacteristicDescriptorRequest,
                            ReadCharacteristicDescriptorResponse,
                        >()
                    bumble
                        .gatt()
                        .readCharacteristicDescriptorFromHandle(
                            ReadCharacteristicDescriptorRequest.newBuilder()
                                .setConnection(leConnection)
                                .setHandle(descriptor.handle)
                                .build(),
                            responseObserver,
                        )

                    var response: ReadCharacteristicDescriptorResponse
                    val responseObserverIterator = responseObserver.iterator()
                    response = responseObserverIterator.next()
                    if (descriptor.uuid.equals(GATT_UUID_CLIENT_CHAR_CONFIGURATION_string)) {
                        assertThat(response.status).isEqualTo(AttStatusCode.SUCCESS)
                    }
                }
            } else {
                assertThat(response.status).isEqualTo(AttStatusCode.SUCCESS)
            }
        }
    }

    fun checkWriteRequirements(chars: List<GattCharacteristic>, leConnection: Connection) {
        for (characteristic in chars) {
            val u = characteristic.uuid
            Log.d(TAG, "checking if char uuid is writable: $u")
            val responseObserver = StreamObserverSpliterator<WriteRequest, WriteResponse>()
            val bytes = ByteString.copyFrom(byteArrayOf(0x01, 0x01))
            bumble
                .gatt()
                .writeAttFromHandle(
                    WriteRequest.newBuilder()
                        .setConnection(leConnection)
                        .setHandle(characteristic.handle)
                        .setValue(bytes)
                        .build(),
                    responseObserver,
                )

            var response: WriteResponse
            val responseObserverIterator = responseObserver.iterator()
            response = responseObserverIterator.next()
            if (characteristic.uuid.equals(GATT_UUID_CLIENT_SUP_FEAT_string)) {
                // clients can only write to client supported features
                assertThat(response.status).isEqualTo(AttStatusCode.SUCCESS)
            } else if (characteristic.uuid.equals(GATT_UUID_GATT_SRV_CHGD_string)) {
                assertThat(response.status).isEqualTo(AttStatusCode.WRITE_NOT_PERMITTED)

                for (descriptor in characteristic.descriptorsList) {
                    val descriptorUuid = descriptor.uuid
                    Log.d(TAG, "descriptorUuid: $descriptorUuid")
                    // service changed should have descriptor and It should be writable
                    val responseObserver = StreamObserverSpliterator<WriteRequest, WriteResponse>()
                    val bytes = ByteString.copyFrom(byteArrayOf(0x01, 0x00))
                    bumble
                        .gatt()
                        .writeAttFromHandle(
                            WriteRequest.newBuilder()
                                .setConnection(leConnection)
                                .setHandle(descriptor.handle)
                                .setValue(bytes)
                                .build(),
                            responseObserver,
                        )

                    var response: WriteResponse
                    val responseObserverIterator = responseObserver.iterator()
                    response = responseObserverIterator.next()
                    if (descriptorUuid.equals(GATT_UUID_CLIENT_CHAR_CONFIGURATION_string)) {
                        assertThat(response.status).isEqualTo(AttStatusCode.SUCCESS)
                    }
                }
            } else {
                assertThat(response.status).isEqualTo(AttStatusCode.WRITE_NOT_PERMITTED)
            }
        }
    }

    fun getAllCharsOfGattServer(leConnection: Connection): List<GattCharacteristic> {
        val responseObserver =
            StreamObserverSpliterator<DiscoverServiceByUuidRequest, DiscoverServicesResponse>()

        bumble
            .gatt()
            .discoverServices(
                GattProto.DiscoverServicesRequest.newBuilder().setConnection(leConnection).build(),
                responseObserver,
            )

        val responseObserverIterator = responseObserver.iterator()
        var response: DiscoverServicesResponse
        while (true) {
            response = responseObserverIterator.next()
            if (response.servicesCount > 0) {
                break
            }
        }

        val charUuids = mutableListOf<UUID>()
        val charDescList = mutableListOf<GattCharacteristic>()
        for (service in response.servicesList) {
            val serviceUuid = service.uuid
            Log.d(TAG, "service uuid: $serviceUuid")
            if (service.uuid.equals(UUID_SERVCLASS_GATT_SERVER)) {
                // discover GATT chars of this service
                Log.d(TAG, "gatt server service")
                for (characteristic in service.characteristicsList) {
                    val u = characteristic.uuid
                    Log.d(TAG, "char uuid: $u")
                    Utils.uuidFromString(characteristic.uuid)?.let { uuid -> charUuids.add(uuid) }
                    charDescList.add(characteristic)
                }
            }
        }

        // Ensure phone Gatt Server has all required chars
        assertThat(charUuids)
            .containsAtLeast(
                GATT_UUID_GATT_SRV_CHGD,
                GATT_UUID_SERVER_SUP_FEAT,
                GATT_UUID_CLIENT_SUP_FEAT,
                GATT_UUID_DATABASE_HASH,
            )

        responseObserver.cancel("Canceling discoverServices request")
        return charDescList
    }

    companion object {
        private const val TIMEOUT_GATT_CONNECTION_MS = 2_000L
        private val TEST_GATT_SERVICE_UUID_2 =
            UUID.fromString("00000000-0000-0000-0000-000000022222")

        private val GATT_UUID_GATT_SRV_CHGD =
            UUID.fromString("00002A05-0000-1000-8000-00805F9B34FB")

        private const val GATT_UUID_GATT_SRV_CHGD_string = "2A05"

        private val GATT_UUID_SERVER_SUP_FEAT =
            UUID.fromString("00002B3A-0000-1000-8000-00805F9B34FB")

        private val GATT_UUID_CLIENT_SUP_FEAT =
            UUID.fromString("00002B29-0000-1000-8000-00805F9B34FB")

        private const val GATT_UUID_CLIENT_SUP_FEAT_string = "2B29"

        private val GATT_UUID_DATABASE_HASH =
            UUID.fromString("00002B2A-0000-1000-8000-00805F9B34FB")

        private val GATT_UUID_CLIENT_CHAR_CONFIGURATION =
            UUID.fromString("00002902-0000-1000-8000-00805F9B34FB")

        private const val GATT_UUID_CLIENT_CHAR_CONFIGURATION_string = "2902"
        private const val UUID_SERVCLASS_GATT_SERVER = "1801"
        private const val ADVERTISING_TIMEOUT_MS = 2_000L
    }
}
