/*
 * Copyright (C) 2023 The Android Open Source Project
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

import android.bluetooth.BluetoothGatt.GATT_SUCCESS
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTED
import android.bluetooth.test_utils.EnableBluetoothRule
import android.content.Context
import android.platform.test.annotations.RequiresFlagsEnabled
import android.platform.test.flag.junit.DeviceFlagsValueProvider
import android.util.Log
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import com.google.protobuf.ByteString
import com.google.testing.junit.testparameterinjector.TestParameter
import com.google.testing.junit.testparameterinjector.TestParameterInjector
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.coroutines.ExperimentalCoroutinesApi
import org.junit.After
import org.junit.Assume
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.AdditionalMatchers
import org.mockito.InOrder
import org.mockito.kotlin.after
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.eq
import org.mockito.kotlin.inOrder
import org.mockito.kotlin.mock
import org.mockito.kotlin.mockingDetails
import org.mockito.kotlin.never
import org.mockito.kotlin.timeout
import org.mockito.kotlin.verify
import pandora.GattProto
import pandora.HostProto
import pandora.HostProto.AdvertiseRequest
import pandora.HostProto.AdvertiseResponse

private const val TAG = "GattClientTest"

@RunWith(TestParameterInjector::class)
@ExperimentalCoroutinesApi
class GattClientTest {
    @get:Rule(order = 0) val checkFlagsRule = DeviceFlagsValueProvider.createCheckFlagsRule()

    @get:Rule(order = 1) val bumble = PandoraDevice()

    @get:Rule(order = 2) val enableBluetoothRule = EnableBluetoothRule(false, true)

    private val context = ApplicationProvider.getApplicationContext<Context>()

    private lateinit var host: Host
    private lateinit var remoteLeDevice: BluetoothDevice

    @Before
    fun setUp() {
        InstrumentationRegistry.getInstrumentation().uiAutomation.adoptShellPermissionIdentity()

        host = Host(context)
        remoteLeDevice =
            adapter.getRemoteLeDevice(
                Utils.BUMBLE_RANDOM_ADDRESS,
                BluetoothDevice.ADDRESS_TYPE_RANDOM,
            )
        remoteLeDevice.removeBond()
    }

    @After
    fun tearUp() {
        val bondedDevices = adapter.bondedDevices
        if (bondedDevices.contains(remoteLeDevice)) {
            remoteLeDevice.removeBond()
        }
        InstrumentationRegistry.getInstrumentation().uiAutomation.dropShellPermissionIdentity()
        host.close()
    }

    @Test
    fun directConnectGattAfterClose() {
        advertiseWithBumble()

        val device =
            adapter.getRemoteLeDevice(
                Utils.BUMBLE_RANDOM_ADDRESS,
                BluetoothDevice.ADDRESS_TYPE_RANDOM,
            )

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = device.connectGatt(context, false, gattCallback)
        assertThat(gatt).isNotNull()
        gatt!!.close()

        // Save the number of call in the callback to be checked later
        val invocations = mockingDetails(gattCallback).invocations
        val numberOfCalls = invocations.size

        val gattCallback2 = mock<BluetoothGattCallback>()
        val gatt2 = device.connectGatt(context, false, gattCallback2)
        assertThat(gatt2).isNotNull()
        verify(gattCallback2, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))
        disconnectAndWaitDisconnection(gatt2!!, gattCallback2)

        // After reconnecting, verify the first callback was not invoked.
        val invocationsAfterSomeTimes = mockingDetails(gattCallback).invocations
        val numberOfCallsAfterSomeTimes = invocationsAfterSomeTimes.size
        assertThat(numberOfCallsAfterSomeTimes).isEqualTo(numberOfCalls)
    }

    @Test
    fun fullGattClientLifecycle(@TestParameter autoConnect: Boolean) {
        if (autoConnect) {
            createLeBondAndWaitBonding(remoteLeDevice)
        }
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback, autoConnect)
        disconnectAndWaitDisconnection(gatt, gattCallback)
    }

    @Test
    fun fullGattClientLifecycleWithGattSettings(
        @TestParameter autoConnect: Boolean,
        @TestParameter autoMtu: Boolean,
    ) {
        if (autoConnect) {
            createLeBondAndWaitBonding(remoteLeDevice)
        }
        val gattCallback = mock<BluetoothGattCallback>()

        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutomaticMtuEnabled(autoMtu)
                .setAutoConnectEnabled(autoConnect)
                .setOpportunisticEnabled(false)
                .build()

        val gatt = connectGattAndWaitConnectionWithGattSettings(gattCallback, gattSettings)

        verify(gattCallback, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        // Ensure Application receive MTU update with default ANDROID_MTU value
        if (autoMtu) {
            verify(gattCallback, timeout(5000).atLeast(1))
                .onMtuChanged(eq(gatt), eq(ANDROID_MTU), eq(GATT_SUCCESS))
        }
        disconnectAndWaitDisconnection(gatt, gattCallback)
    }

    @Test
    fun fullGattClientLifecycleWithGattSettingsWithMultipleClients(
        @TestParameter autoConnect: Boolean
    ) {
        if (autoConnect) {
            createLeBondAndWaitBonding(remoteLeDevice)
        }

        val gattCallback1 = mock<BluetoothGattCallback>()
        // first gatt connection settings with autoMtu as false
        val gattSettingsWithAutoMtuOff =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutomaticMtuEnabled(false)
                .setAutoConnectEnabled(autoConnect)
                .setOpportunisticEnabled(false)
                .build()

        // Second gatt connection settings with autoMtu as true
        val gattCallback2 = mock<BluetoothGattCallback>()
        // second settings with autoMtu as True
        val gattSettingsWithAutoMtuOn =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutomaticMtuEnabled(true)
                .setAutoConnectEnabled(autoConnect)
                .setOpportunisticEnabled(false)
                .build()

        // Trigger gatt connection with gatt connection setting with autoMtu as FALSE
        val gatt1 =
            connectGattAndWaitConnectionWithGattSettings(gattCallback1, gattSettingsWithAutoMtuOff)

        // First Gatt connection should only generate connection state without any
        // MTU update
        verify(gattCallback1, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))
        // No MTU update callback
        verify(gattCallback1, never()).onMtuChanged(eq(gatt1), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        clearInvocations(gattCallback1)
        clearInvocations(gattCallback2)
        // Trigger gatt connection with gatt connection with setting of autoMtu as TRUE
        val gatt2 =
            connectGattAndWaitConnectionWithGattSettings(gattCallback2, gattSettingsWithAutoMtuOn)

        // Second Gatt connection should only generate connection state for second GATT client
        // and MTU update only for GATT client 2
        verify(gattCallback2, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        // Ensure both clients gets the MTU update
        verify(gattCallback1, timeout(5000).atLeast(1))
            .onMtuChanged(eq(gatt1), eq(ANDROID_MTU), eq(GATT_SUCCESS))
        verify(gattCallback2, timeout(5000).atLeast(1))
            .onMtuChanged(eq(gatt2), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        // Now create GATT client 3 with autoMtu as FALSE
        val gattCallback3 = mock<BluetoothGattCallback>()
        val gatt3 =
            connectGattAndWaitConnectionWithGattSettings(gattCallback3, gattSettingsWithAutoMtuOff)

        clearInvocations(gattCallback1)
        clearInvocations(gattCallback2)

        // Third Gatt connection should only generate connection state for third GATT client
        // and MTU update only for 3rd client
        verify(gattCallback3, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        // Ensure first 2 client won't receive any MTU update callbacks
        verify(gattCallback1, never()).onMtuChanged(eq(gatt1), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        verify(gattCallback2, never()).onMtuChanged(eq(gatt2), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        // Only 3rd client supposed to be notified of MTU update
        verify(gattCallback3, timeout(5000).atLeast(1))
            .onMtuChanged(eq(gatt3), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        // disconnect and connect back the gatt client 2 with MTU on
        // connecting back should generate the MTU callback on gatt client 2 only
        clearInvocations(gattCallback1)
        clearInvocations(gattCallback2)
        clearInvocations(gattCallback3)

        Log.i(TAG, "calling gat client 2 disconnect")
        // Trigger gatt connection with gatt connection with setting of autoMtu as TRUE
        gatt2.disconnect()
        verify(gattCallback2, timeout(1000))
            .onConnectionStateChange(eq(gatt2), any<Int>(), eq(STATE_DISCONNECTED))
        // reuse the same obj to trigger connect
        gatt2.connect()

        // Second Gatt connection should only generate connection state for second GATT client
        // and MTU update for both the GATT clients
        verify(gattCallback2, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        // Ensure first  client_1 & client_3 won't receive any MTU update callbacks
        verify(gattCallback1, never()).onMtuChanged(eq(gatt1), eq(ANDROID_MTU), eq(GATT_SUCCESS))
        verify(gattCallback3, never()).onMtuChanged(eq(gatt3), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        // Ensure only client_2 receive MTU update with default ANDROID_MTU value
        verify(gattCallback2, timeout(5000).atLeast(1))
            .onMtuChanged(eq(gatt2), eq(ANDROID_MTU), eq(GATT_SUCCESS))

        // clear all invocations so that disconnect util expect
        // right number callbacks on disconnects
        clearInvocations(gattCallback1)
        clearInvocations(gattCallback2)
        clearInvocations(gattCallback3)

        // disconnect both GATT clients
        disconnectAndWaitDisconnection(gatt1, gattCallback1)
        disconnectAndWaitDisconnection(gatt2, gattCallback2)
        disconnectAndWaitDisconnection(gatt3, gattCallback3)
    }

    @Test
    fun reconnectExistingClient() {
        advertiseWithBumble()

        val gattCallback = mock<BluetoothGattCallback>()
        val inOrder = inOrder(gattCallback)

        val gatt = remoteLeDevice.connectGatt(context, false, gattCallback)
        assertThat(gatt).isNotNull()
        inOrder
            .verify(gattCallback, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        gatt!!.disconnect()
        inOrder
            .verify(gattCallback, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_DISCONNECTED))

        gatt.connect()
        inOrder
            .verify(gattCallback, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        // TODO(323889717): Fix callback being called after gatt.close(). This disconnect shouldn't
        // be necessary.
        gatt.disconnect()
        inOrder
            .verify(gattCallback, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_DISCONNECTED))
        gatt.close()
    }

    @Test
    fun clientGattDiscoverServices() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            assertThat(gatt.services.map { it.uuid }).contains(GAP_UUID)
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientGattReadCharacteristics() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.services.first()
            val firstCharacteristic = firstService.characteristics.first()

            gatt.readCharacteristic(firstCharacteristic)
            verify(gattCallback, timeout(5000))
                .onCharacteristicRead(any(), any(), any(), any<Int>())
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientGattWriteCharacteristic() {
        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val characteristic =
                gatt.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)
            val newValue = byteArrayOf(13)

            gatt.writeCharacteristic(
                characteristic,
                newValue,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            )
            verify(gattCallback, timeout(5000))
                .onCharacteristicWrite(any(), eq(characteristic), eq(GATT_SUCCESS))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientGattNotifyOrIndicateCharacteristic(@TestParameter isIndicate: Boolean) {
        registerNotificationIndicationGattService(isIndicate)

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val characteristic =
                gatt.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)
            val descriptor = characteristic.getDescriptor(CCCD_UUID)
            descriptor.value =
                if (isIndicate) BluetoothGattDescriptor.ENABLE_INDICATION_VALUE
                else BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            assertThat(gatt.writeDescriptor(descriptor)).isTrue()

            verify(gattCallback, timeout(5000))
                .onDescriptorWrite(any(), eq(descriptor), eq(GATT_SUCCESS))

            gatt.setCharacteristicNotification(characteristic, true)

            if (isIndicate) {
                Log.i(TAG, "Triggering characteristic indication")
                triggerCharacteristicIndication(characteristic.instanceId)
            } else {
                Log.i(TAG, "Triggering characteristic notification")
                triggerCharacteristicNotification(characteristic.instanceId)
            }

            verify(gattCallback, timeout(5000))
                .onCharacteristicChanged(
                    any(),
                    any(),
                    eq(NOTIFICATION_VALUE.toByteArray(StandardCharsets.UTF_8)),
                )
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun connectTimeout() {
        val device =
            adapter.getRemoteLeDevice(
                Utils.BUMBLE_RANDOM_ADDRESS,
                BluetoothDevice.ADDRESS_TYPE_RANDOM,
            )
        val gattCallback = mock<BluetoothGattCallback>()

        // Connecting to a device not advertising results in connection timeout after 30 seconds
        device.connectGatt(context, false, gattCallback)

        verify(gattCallback, timeout(35000))
            .onConnectionStateChange(
                any(),
                eq(BluetoothGatt.GATT_CONNECTION_TIMEOUT),
                eq(STATE_DISCONNECTED),
            )
    }

    @Test
    fun consecutiveWriteCharacteristicFails_thenSuccess() {
        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gattCallback2 = mock<BluetoothGattCallback>()

        val gatt = connectGattAndWaitConnection(gattCallback)
        val gatt2 = connectGattAndWaitConnection(gattCallback2)

        try {
            gatt.discoverServices()
            gatt2.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))
            verify(gattCallback2, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val characteristic =
                gatt.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)
            val characteristic2 =
                gatt2.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)
            val newValue = byteArrayOf(13)

            gatt.writeCharacteristic(
                characteristic,
                newValue,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            )

            // TODO: b/324355496 - Make the test consistent when Bumble supports holding a response.
            // Skip the test if the second write succeeded.
            Assume.assumeFalse(
                gatt2.writeCharacteristic(
                    characteristic2,
                    newValue,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                ) == BluetoothStatusCodes.SUCCESS
            )

            verify(gattCallback, timeout(5000))
                .onCharacteristicWrite(any(), eq(characteristic), eq(GATT_SUCCESS))
            verify(gattCallback2, never())
                .onCharacteristicWrite(any(), eq(characteristic), eq(GATT_SUCCESS))

            assertThat(
                    gatt2.writeCharacteristic(
                        characteristic2,
                        newValue,
                        BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                    )
                )
                .isEqualTo(BluetoothStatusCodes.SUCCESS)
            verify(gattCallback2, timeout(5000))
                .onCharacteristicWrite(any(), eq(characteristic2), eq(GATT_SUCCESS))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
            disconnectAndWaitDisconnection(gatt2, gattCallback2)
        }
    }

    @Test
    fun connectMultiple_closeOne_shouldSuccess() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gattCallback2 = mock<BluetoothGattCallback>()

        advertiseWithBumble()
        val device =
            adapter.getRemoteLeDevice(
                Utils.BUMBLE_RANDOM_ADDRESS,
                BluetoothDevice.ADDRESS_TYPE_RANDOM,
            )
        val gatt = device.connectGatt(context, false, gattCallback)
        assertThat(gatt).isNotNull()
        val gatt2 = device.connectGatt(context, false, gattCallback2)
        assertThat(gatt2).isNotNull()

        try {
            verify(gattCallback2, timeout(1000))
                .onConnectionStateChange(eq(gatt2), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

            gatt!!.disconnect()
            gatt.close()
        } finally {
            gatt2!!.disconnect()
            gatt2.close()
        }
    }

    @Test
    fun multipleGattClientsSeparateInteractions() {
        advertiseWithBumble()

        val device =
            adapter.getRemoteLeDevice(
                Utils.BUMBLE_RANDOM_ADDRESS,
                BluetoothDevice.ADDRESS_TYPE_RANDOM,
            )

        val gattCallbackA = mock<BluetoothGattCallback>()
        val gattCallbackB = mock<BluetoothGattCallback>()
        val inOrder: InOrder = inOrder(gattCallbackA, gattCallbackB)

        val gattA = device.connectGatt(context, false, gattCallbackA)
        assertThat(gattA).isNotNull()
        inOrder
            .verify(gattCallbackA, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        val gattB = device.connectGatt(context, false, gattCallbackB)
        assertThat(gattB).isNotNull()
        inOrder
            .verify(gattCallbackB, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        gattA!!.disconnect()
        inOrder
            .verify(gattCallbackA, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_DISCONNECTED))

        gattA.connect()
        inOrder
            .verify(gattCallbackA, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        gattB!!.disconnect()
        inOrder
            .verify(gattCallbackB, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_DISCONNECTED))

        gattB.close()

        gattA.disconnect()
        inOrder
            .verify(gattCallbackA, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_DISCONNECTED))

        gattA.connect()
        inOrder
            .verify(gattCallbackA, timeout(1000))
            .onConnectionStateChange(any(), any<Int>(), eq(STATE_CONNECTED))

        gattA.close()
    }

    @Test
    fun requestMtu_invalidParameter_isFalse() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            assertThat(gatt.requestMtu(1024)).isTrue()
            // status should be 0x87 (GATT_ILLEGAL_PARAMETER) but not defined.
            verify(gattCallback, timeout(5000).atLeast(1))
                .onMtuChanged(eq(gatt), any<Int>(), AdditionalMatchers.not(eq(GATT_SUCCESS)))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun requestMtu_once_isSuccess() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            assertThat(gatt.requestMtu(MTU_REQUESTED)).isTrue()
            // Check that only the ANDROID_MTU is returned, not the MTU_REQUESTED
            verify(gattCallback, timeout(5000))
                .onMtuChanged(eq(gatt), eq(ANDROID_MTU), eq(GATT_SUCCESS))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun requestMtu_multipleTimeFromSameClient_isRejected() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            assertThat(gatt.requestMtu(MTU_REQUESTED)).isTrue()
            // Check that only the ANDROID_MTU is returned, not the MTU_REQUESTED
            verify(gattCallback, timeout(5000))
                .onMtuChanged(eq(gatt), eq(ANDROID_MTU), eq(GATT_SUCCESS))

            assertThat(gatt.requestMtu(ANOTHER_MTU_REQUESTED)).isTrue()
            verify(gattCallback, timeout(5000).times(2))
                .onMtuChanged(eq(gatt), eq(ANDROID_MTU), eq(GATT_SUCCESS))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun requestMtu_onceFromMultipleClient_secondIsSuccessWithoutUpdate() {
        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            assertThat(gatt.requestMtu(MTU_REQUESTED)).isTrue()
            verify(gattCallback, timeout(5000))
                .onMtuChanged(eq(gatt), eq(ANDROID_MTU), eq(GATT_SUCCESS))

            val gattCallback2 = mock<BluetoothGattCallback>()
            val gatt2 = connectGattAndWaitConnection(gattCallback2)
            try {
                // first callback because there is already a connected device
                verify(gattCallback2, timeout(9000))
                    .onMtuChanged(eq(gatt2), eq(ANDROID_MTU), eq(GATT_SUCCESS))
                assertThat(gatt2.requestMtu(ANOTHER_MTU_REQUESTED)).isTrue()
                verify(gattCallback2, timeout(9000).times(2))
                    .onMtuChanged(eq(gatt2), eq(ANDROID_MTU), eq(GATT_SUCCESS))
            } finally {
                disconnectAndWaitDisconnection(gatt2, gattCallback2)
            }
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    // Check if we can have 100 simultaneous clients
    @Test
    fun connectGatt_multipleClients() {
        registerGattService()

        val gatts = mutableListOf<BluetoothGatt>()
        var failed = false
        val repeatTimes = 100

        /** Tries to connect GATT, it could fail and return null. */
        fun tryConnectGatt(callback: BluetoothGattCallback): BluetoothGatt? {
            advertiseWithBumble()

            val gatt = remoteLeDevice.connectGatt(context, /* autoConnect= */ false, callback)
            assertThat(gatt).isNotNull()

            val statusCaptor = argumentCaptor<Int>()
            val stateCaptor = argumentCaptor<Int>()
            verify(callback, timeout(1000))
                .onConnectionStateChange(eq(gatt!!), statusCaptor.capture(), stateCaptor.capture())

            if (
                statusCaptor.firstValue == GATT_SUCCESS && stateCaptor.firstValue == STATE_CONNECTED
            ) {
                return gatt
            }

            gatt.close()
            return null
        }

        try {
            repeat(repeatTimes) {
                var gattCallback = mock<BluetoothGattCallback>()
                var gatt = tryConnectGatt(gattCallback)
                // If it fails, close an existing gatt instance and try again.
                if (gatt == null) {
                    failed = true
                    val connectedGatt = gatts.removeAt(0)
                    connectedGatt.disconnect()
                    connectedGatt.close()
                    gattCallback = mock<BluetoothGattCallback>()
                    gatt = connectGattAndWaitConnection(gattCallback)
                }
                gatts.add(gatt)
                gatt.discoverServices()
                verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

                val characteristic =
                    gatt.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)
                gatt.readCharacteristic(characteristic)
                verify(gattCallback, timeout(5000))
                    .onCharacteristicRead(any(), any(), any(), any<Int>())
            }
        } finally {
            gatts.forEach {
                it.disconnect()
                it.close()
            }
        }

        // We should fail because we reached the limit.
        assertThat(failed).isTrue()
    }

    @Test
    fun writeCharacteristic_disconnected_shouldNotCrash() {
        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val characteristic =
                gatt.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)

            val newValue = byteArrayOf(13)

            gatt.writeCharacteristic(
                characteristic,
                newValue,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            )
            // TODO(b/370607862): disconnect from the remote
            gatt.disconnect()
            gatt.close()
        } finally {
            // it's okay to close twice.
            gatt.close()
        }
    }

    @Test
    fun connectAndDisconnectManyClientsWithoutClose() {
        advertiseWithBumble()

        val gatts = mutableListOf<BluetoothGatt>()
        val gattCallbackTimeout = 10000L
        try {
            repeat(100) { i ->
                val gattCallback = mock<BluetoothGattCallback>()
                val inOrder = inOrder(gattCallback)

                val gatt = remoteLeDevice.connectGatt(context, false, gattCallback)
                assertThat(gatt).isNotNull()
                gatts.add(gatt!!)
                inOrder
                    .verify(gattCallback, timeout(gattCallbackTimeout))
                    .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

                gatt.disconnect()
                inOrder
                    .verify(gattCallback, timeout(gattCallbackTimeout))
                    .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_DISCONNECTED))

                assertWithMessage("Failed to reconnect on iteration=$i")
                    .that(gatt.connect())
                    .isTrue()
                inOrder
                    .verify(gattCallback, timeout(gattCallbackTimeout))
                    .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

                gatt.disconnect()
                inOrder
                    .verify(gattCallback, timeout(gattCallbackTimeout))
                    .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_DISCONNECTED))
            }
        } finally {
            gatts.forEach { it.close() }
        }
    }

    @Test
    fun clientOffloadCharacteristics() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.getService(TEST_SERVICE_UUID)
            val status =
                gatt.offloadCharacteristics(
                    firstService,
                    firstService.characteristics,
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)

            val sessionCaptor = argumentCaptor<GattOffloadSession>()
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(
                    any(),
                    sessionCaptor.capture(),
                    eq(GattOffloadSession.STATUS_SUCCESS),
                )
            val session = sessionCaptor.firstValue
            assertThat(session).isNotNull()
            Log.i(TAG, "Offload session: $session")
            assertThat(session.sessionId)
                .isNotEqualTo(GattOffloadSession.OFFLOAD_SESSION_ID_UNKNOWN)
            assertThat(session.gattService).isEqualTo(firstService)
            assertThat(session.gattCharacteristics).isEqualTo(firstService.characteristics)
            assertThat(session.endpointId).isEqualTo(TEST_ENDPOINT_ID)
            assertThat(session.hubId).isEqualTo(TEST_HUB_ID)
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientsConcurrentOffloadDifferentCharacteristics() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.getService(TEST_SERVICE_UUID)
            val t1 = thread {
                val status =
                    gatt.offloadCharacteristics(
                        firstService,
                        listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                        TEST_ENDPOINT_ID,
                        TEST_HUB_ID,
                    )
                assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)
            }

            val t2 = thread {
                val status =
                    gatt.offloadCharacteristics(
                        firstService,
                        listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID2)),
                        TEST_ENDPOINT_ID,
                        TEST_HUB_ID,
                    )
                assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)
            }

            t1.join()
            t2.join()

            verify(gattCallback, timeout(10000).times(2))
                .onCharacteristicsOffloaded(any(), any(), eq(GattOffloadSession.STATUS_SUCCESS))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientOffloadSameCharacteristicsFails() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.getService(TEST_SERVICE_UUID)
            var status =
                gatt.offloadCharacteristics(
                    firstService,
                    listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(any(), any(), eq(GattOffloadSession.STATUS_SUCCESS))

            clearInvocations(gattCallback)
            status =
                gatt.offloadCharacteristics(
                    firstService,
                    listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isNotEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, never()).onCharacteristicsOffloaded(any(), any(), any<Int>())
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientOffloadSameCharacteristicsDifferentEndpointFails() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.getService(TEST_SERVICE_UUID)
            var status =
                gatt.offloadCharacteristics(
                    firstService,
                    listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(any(), any(), eq(GattOffloadSession.STATUS_SUCCESS))

            clearInvocations(gattCallback)
            status =
                gatt.offloadCharacteristics(
                    firstService,
                    listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                    TEST_ENDPOINT_ID2,
                    TEST_HUB_ID,
                )
            assertThat(status).isNotEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, never()).onCharacteristicsOffloaded(any(), any(), any<Int>())
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun differentClientsOffloadSameCharacteristicsFails() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerGattService()

        val gattCallback = mock<BluetoothGattCallback>()
        val gattCallback2 = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)
        val gatt2 = connectGattAndWaitConnection(gattCallback2)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            gatt2.discoverServices()
            verify(gattCallback2, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.getService(TEST_SERVICE_UUID)
            var status =
                gatt.offloadCharacteristics(
                    firstService,
                    listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(any(), any(), eq(GattOffloadSession.STATUS_SUCCESS))

            clearInvocations(gattCallback)
            status =
                gatt2.offloadCharacteristics(
                    firstService,
                    listOf(firstService.getCharacteristic(TEST_CHARACTERISTIC_UUID)),
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isNotEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, never()).onCharacteristicsOffloaded(any(), any(), any<Int>())
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
            disconnectAndWaitDisconnection(gatt2, gattCallback2)
        }
    }

    @Test
    fun clientUnoffloadCharacteristics() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.services[0]
            val status =
                gatt.offloadCharacteristics(
                    firstService,
                    firstService.characteristics,
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)

            val sessionCaptor = argumentCaptor<GattOffloadSession>()
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(
                    any(),
                    sessionCaptor.capture(),
                    eq(GattOffloadSession.STATUS_SUCCESS),
                )
            val session = sessionCaptor.firstValue
            val sessionId = session.sessionId
            assertThat(session).isNotNull()
            Log.i(TAG, "Offload session: $session")
            assertThat(sessionId).isNotEqualTo(GattOffloadSession.OFFLOAD_SESSION_ID_UNKNOWN)

            session.close()
            verify(gattCallback, timeout(10000))
                .onCharacteristicsUnoffloaded(
                    any(),
                    eq(sessionId),
                    eq(GattOffloadSession.STATUS_SUCCESS),
                )
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientUnoffloadCharacteristics_autoClose() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val firstService = gatt.services[0]
            var sessionId = GattOffloadSession.OFFLOAD_SESSION_ID_UNKNOWN // Initialize sessionId

            val status =
                gatt.offloadCharacteristics(
                    firstService,
                    firstService.characteristics,
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)

            val sessionCaptor = argumentCaptor<GattOffloadSession>()
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(
                    any(),
                    sessionCaptor.capture(),
                    eq(GattOffloadSession.STATUS_SUCCESS),
                )
            val session = sessionCaptor.firstValue
            assertThat(session).isNotNull()
            sessionId = session.sessionId

            session.use { currentSession ->
                Log.i(TAG, "Current offload session: $currentSession")
                assertThat(currentSession.sessionId)
                    .isNotEqualTo(GattOffloadSession.OFFLOAD_SESSION_ID_UNKNOWN)
            } // session.close() is automatically called here
            verify(gattCallback, timeout(10000))
                .onCharacteristicsUnoffloaded(
                    any(),
                    eq(sessionId),
                    eq(GattOffloadSession.STATUS_SUCCESS),
                )
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientOffloadNotificationCharacteristicsFails_thenSuccess() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerNotificationIndicationGattService(/* isIndicate */ false)

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val notiService = gatt.getService(TEST_SERVICE_UUID)
            val characteristic = notiService.getCharacteristic(TEST_CHARACTERISTIC_UUID)

            // Register the notification characteristic
            gatt.setCharacteristicNotification(characteristic, true)
            var status =
                gatt.offloadCharacteristics(
                    notiService,
                    notiService.characteristics,
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isNotEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, never()).onCharacteristicsOffloaded(any(), any(), any<Int>())

            // Unregister the notification characteristic
            gatt.setCharacteristicNotification(characteristic, false)
            clearInvocations(gattCallback)
            status =
                gatt.offloadCharacteristics(
                    notiService,
                    notiService.characteristics,
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(any(), any(), eq(GattOffloadSession.STATUS_SUCCESS))
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun clientOffloadNotificationCharacteristics_thenUnoffloaded() {
        assumeTrue(adapter.supportedGattOffloadCapabilities?.isClientOffloadSupported ?: false)

        registerNotificationIndicationGattService(/* isIndicate */ false)

        val gattCallback = mock<BluetoothGattCallback>()
        val gatt = connectGattAndWaitConnection(gattCallback)

        try {
            gatt.discoverServices()
            verify(gattCallback, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val notiService = gatt.getService(TEST_SERVICE_UUID)
            val characteristic = notiService.getCharacteristic(TEST_CHARACTERISTIC_UUID)

            val status =
                gatt.offloadCharacteristics(
                    notiService,
                    notiService.characteristics,
                    TEST_ENDPOINT_ID,
                    TEST_HUB_ID,
                )
            assertThat(status).isEqualTo(GattOffloadSession.STATUS_SUCCESS)

            val sessionCaptor = argumentCaptor<GattOffloadSession>()
            verify(gattCallback, timeout(10000))
                .onCharacteristicsOffloaded(
                    any(),
                    sessionCaptor.capture(),
                    eq(GattOffloadSession.STATUS_SUCCESS),
                )
            val session = sessionCaptor.firstValue
            assertThat(session).isNotNull()
            val sessionId = session.sessionId
            Log.i(TAG, "Offload session: $session")
            assertThat(sessionId).isNotEqualTo(GattOffloadSession.OFFLOAD_SESSION_ID_UNKNOWN)

            // Register the notification characteristic
            gatt.setCharacteristicNotification(characteristic, true)
            verify(gattCallback, timeout(10000))
                .onCharacteristicsUnoffloaded(any(), eq(sessionId), any<Int>())
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    fun readRemoteRssi(@TestParameter autoConnect: Boolean) {
        if (autoConnect) {
            createLeBondAndWaitBonding(remoteLeDevice)
        }
        val gattCallback = mock<BluetoothGattCallback>()
        val rssiCaptor = argumentCaptor<Int>()

        val gatt = connectGattAndWaitConnection(gattCallback, autoConnect)

        try {
            assertThat(gatt.readRemoteRssi()).isTrue()
            verify(gattCallback, timeout(1000))
                .onReadRemoteRssi(eq(gatt), rssiCaptor.capture(), eq(GATT_SUCCESS))

            val rssi = rssiCaptor.firstValue
            assertThat(rssi).isAtLeast(-127)
            assertThat(rssi).isAtMost(20)
        } finally {
            disconnectAndWaitDisconnection(gatt, gattCallback)
        }
    }

    @Test
    @RequiresFlagsEnabled("com.android.bluetooth.flags.fix_gatt_cmd_dequeue")
    fun multipleClients_oneClosesWhileOperationPending() {
        registerGattService()
        val gattCallbackA = mock<BluetoothGattCallback>()
        val gattCallbackB = mock<BluetoothGattCallback>()

        val gattA = connectGattAndWaitConnection(gattCallbackA)
        val gattB = connectGattAndWaitConnection(gattCallbackB)

        try {
            gattA.discoverServices()
            gattB.discoverServices()
            verify(gattCallbackA, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))
            verify(gattCallbackB, timeout(10000)).onServicesDiscovered(any(), eq(GATT_SUCCESS))

            val charA =
                gattA.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)
            val charB =
                gattB.getService(TEST_SERVICE_UUID).getCharacteristic(TEST_CHARACTERISTIC_UUID)

            // Client A starts an operation
            gattA.readCharacteristic(charA)
            // Client A closes immediately. This triggers gatt_clcb_invalidate.
            // If the fix is working, any pending command for gattA is removed from the queue.
            gattA.close()

            // Client B starts an operation. It should not be blocked by gattA's pending command.
            assertThat(gattB.readCharacteristic(charB)).isTrue()
            verify(gattCallbackB, timeout(5000))
                .onCharacteristicRead(any(), any(), any(), any<Int>())
        } finally {
            gattB.close()
        }
    }

    private fun advertiseWithBumble() {
        val request =
            AdvertiseRequest.newBuilder()
                .setLegacy(true)
                .setConnectable(true)
                .setOwnAddressType(HostProto.OwnAddressType.RANDOM)
                .build()

        val responseObserver = StreamObserverSpliterator<AdvertiseRequest, AdvertiseResponse>()

        bumble.host().advertise(request, responseObserver)
    }

    private fun disconnectAndWaitDisconnection(
        gatt: BluetoothGatt,
        callback: BluetoothGattCallback,
    ) {
        val state = STATE_DISCONNECTED
        gatt.disconnect()
        verify(callback, timeout(1000)).onConnectionStateChange(eq(gatt), any<Int>(), eq(state))

        gatt.close()
    }

    private fun createLeBondAndWaitBonding(device: BluetoothDevice) {
        advertiseWithBumble()
        host.createBondAndVerify(device)
    }

    private fun connectGattAndWaitConnection(
        callback: BluetoothGattCallback,
        autoConnect: Boolean,
    ): BluetoothGatt {
        advertiseWithBumble()

        val gatt = remoteLeDevice.connectGatt(context, autoConnect, callback)
        assertThat(gatt).isNotNull()
        verify(callback, timeout(1000))
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        return gatt!!
    }

    private fun connectGattAndWaitConnectionWithGattSettings(
        callback: BluetoothGattCallback,
        settings: BluetoothGattConnectionSettings,
    ): BluetoothGatt {
        advertiseWithBumble()

        val gatt = remoteLeDevice.connectGatt(settings, context.mainExecutor, callback)
        verify(callback, timeout(1000))
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        return gatt!!
    }

    private fun connectGattAndWaitConnection(callback: BluetoothGattCallback): BluetoothGatt {
        return connectGattAndWaitConnection(callback, autoConnect = false)
    }

    private fun registerGattService() {
        val characteristicParams =
            GattProto.GattCharacteristicParams.newBuilder()
                .setProperties(
                    BluetoothGattCharacteristic.PROPERTY_READ or
                        BluetoothGattCharacteristic.PROPERTY_WRITE
                )
                .setUuid(TEST_CHARACTERISTIC_UUID.toString())
                .build()

        val characteristicParams2 =
            GattProto.GattCharacteristicParams.newBuilder()
                .setProperties(
                    BluetoothGattCharacteristic.PROPERTY_READ or
                        BluetoothGattCharacteristic.PROPERTY_WRITE
                )
                .setUuid(TEST_CHARACTERISTIC_UUID2.toString())
                .build()

        val serviceParams =
            GattProto.GattServiceParams.newBuilder()
                .addCharacteristics(characteristicParams)
                .addCharacteristics(characteristicParams2)
                .setUuid(TEST_SERVICE_UUID.toString())
                .build()

        val request =
            GattProto.RegisterServiceRequest.newBuilder().setService(serviceParams).build()

        bumble.gattBlocking().registerService(request)
    }

    private fun registerNotificationIndicationGattService(isIndicate: Boolean) {
        val characteristicParams =
            GattProto.GattCharacteristicParams.newBuilder()
                .setProperties(
                    if (isIndicate) BluetoothGattCharacteristic.PROPERTY_INDICATE
                    else BluetoothGattCharacteristic.PROPERTY_NOTIFY
                )
                .setUuid(TEST_CHARACTERISTIC_UUID.toString())
                .build()

        val serviceParams =
            GattProto.GattServiceParams.newBuilder()
                .addCharacteristics(characteristicParams)
                .setUuid(TEST_SERVICE_UUID.toString())
                .build()

        val request =
            GattProto.RegisterServiceRequest.newBuilder().setService(serviceParams).build()

        bumble.gattBlocking().registerService(request)
    }

    private fun triggerCharacteristicIndication(instanceId: Int) {
        val req =
            GattProto.IndicateOnCharacteristicRequest.newBuilder()
                .setHandle(instanceId)
                .setValue(ByteString.copyFromUtf8(NOTIFICATION_VALUE))
                .build()
        val resp = bumble.gattBlocking().indicateOnCharacteristic(req)
        assertThat(resp.status).isEqualTo(GattProto.AttStatusCode.SUCCESS)
    }

    private fun triggerCharacteristicNotification(instanceId: Int) {
        val req =
            GattProto.NotifyOnCharacteristicRequest.newBuilder()
                .setHandle(instanceId)
                .setValue(ByteString.copyFromUtf8(NOTIFICATION_VALUE))
                .build()
        val resp = bumble.gattBlocking().notifyOnCharacteristic(req)
        assertThat(resp.status).isEqualTo(GattProto.AttStatusCode.SUCCESS)
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withPathlossThreshold_filteredWhenThresholdNotMet() {
        assumeTrue(isProximityThresholdSupported)
        val gattCallback = mock<BluetoothGattCallback>()
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(0)
                .build()

        // Advertise with explicit TxPower = 10 dBm in Data Payload
        val advData = HostProto.DataTypes.newBuilder().setTxPowerLevel(10).build()
        val advRequest =
            HostProto.AdvertiseRequest.newBuilder()
                .setData(advData)
                .setLegacy(true)
                .setConnectable(true)
                .setOwnAddressType(HostProto.OwnAddressType.RANDOM)
                .build()
        bumble.hostBlocking().advertise(advRequest)

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        // Pathloss (10 dB) exceeds Pathloss threshold (0 dB) -> Connection filtered out!
        // Wait 3 seconds to ensure connection is not established asynchronously
        verify(gattCallback, after(3000).never())
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        gatt?.close()
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withPathlossThreshold_connectedWhenThresholdMet() {
        assumeTrue(isProximityThresholdSupported)
        createLeBondAndWaitBonding(remoteLeDevice)
        val gattCallback = mock<BluetoothGattCallback>()
        // Set extreme Pathloss threshold (100 dB).
        // Calculated Pathloss = TxPower(0 dBm) - RSSI(0 dBm) = 0 dB <= 100 dB threshold -> Connect!
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(100)
                .build()

        val advData = HostProto.DataTypes.newBuilder().setTxPowerLevel(0).build()
        val advRequest =
            HostProto.AdvertiseRequest.newBuilder()
                .setData(advData)
                .setLegacy(true)
                .setConnectable(true)
                .setOwnAddressType(HostProto.OwnAddressType.RANDOM)
                .build()
        bumble.hostBlocking().advertise(advRequest)

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        verify(gattCallback, timeout(1000))
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        disconnectAndWaitDisconnection(gatt!!, gattCallback)
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withPathlossThreshold_fallbackToRssiWhenNoTxPower() {
        assumeTrue(isProximityThresholdSupported)
        createLeBondAndWaitBonding(remoteLeDevice)
        val gattCallback = mock<BluetoothGattCallback>()
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(0)
                .build()

        val gatt = connectGattAndWaitConnectionWithGattSettings(gattCallback, gattSettings)
        assertThat(gatt).isNotNull()

        disconnectAndWaitDisconnection(gatt, gattCallback)
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withRssiThreshold_filteredWhenThresholdNotMet() {
        assumeTrue(isProximityThresholdSupported)
        val gattCallback = mock<BluetoothGattCallback>()
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setRssiThresholdDbm(20)
                .build()

        advertiseWithBumble()

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        // Connection should be filtered out because RSSI threshold (+20 dBm) is not met.
        // Wait 3 seconds to ensure connection is not established asynchronously
        verify(gattCallback, after(3000).never())
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        gatt?.close()
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withRssiThreshold_connectedWhenThresholdMet() {
        assumeTrue(isProximityThresholdSupported)
        createLeBondAndWaitBonding(remoteLeDevice)
        val gattCallback = mock<BluetoothGattCallback>()
        // Set extreme RSSI threshold (-127 dBm). Received RSSI (0 dBm) >= -127 dBm -> Connect!
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setRssiThresholdDbm(-127)
                .build()

        val gatt = connectGattAndWaitConnectionWithGattSettings(gattCallback, gattSettings)
        assertThat(gatt).isNotNull()

        disconnectAndWaitDisconnection(gatt, gattCallback)
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withBothThresholds_connectedWhenPathlossMet() {
        assumeTrue(isProximityThresholdSupported)
        createLeBondAndWaitBonding(remoteLeDevice)
        val gattCallback = mock<BluetoothGattCallback>()
        // Both thresholds set: Pathloss met (<= 100 dB), but RSSI unmet (< 20 dBm).
        // Since TxPower is present, Path Loss is evaluated and should trigger connection!
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(100)
                .setRssiThresholdDbm(20)
                .build()

        val advData = HostProto.DataTypes.newBuilder().setTxPowerLevel(0).build()
        val advRequest =
            HostProto.AdvertiseRequest.newBuilder()
                .setData(advData)
                .setLegacy(true)
                .setConnectable(true)
                .setOwnAddressType(HostProto.OwnAddressType.RANDOM)
                .build()
        bumble.hostBlocking().advertise(advRequest)

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        verify(gattCallback, timeout(1000))
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        disconnectAndWaitDisconnection(gatt!!, gattCallback)
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withBothThresholds_filteredWhenPathlossNotMet() {
        assumeTrue(isProximityThresholdSupported)
        val gattCallback = mock<BluetoothGattCallback>()
        // Both thresholds set: Pathloss unmet (> 0 dB), but RSSI met (>= -127 dBm).
        // Since TxPower is present, Path Loss is evaluated and connection should be filtered!
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(0)
                .setRssiThresholdDbm(-127)
                .build()

        val advData = HostProto.DataTypes.newBuilder().setTxPowerLevel(10).build()
        val advRequest =
            HostProto.AdvertiseRequest.newBuilder()
                .setData(advData)
                .setLegacy(true)
                .setConnectable(true)
                .setOwnAddressType(HostProto.OwnAddressType.RANDOM)
                .build()
        bumble.hostBlocking().advertise(advRequest)

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        verify(gattCallback, after(3000).never())
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        gatt?.close()
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withBothThresholds_connectedWhenFallbackToRssiMet() {
        assumeTrue(isProximityThresholdSupported)
        createLeBondAndWaitBonding(remoteLeDevice)
        val gattCallback = mock<BluetoothGattCallback>()
        // Both thresholds set: Pathloss unmet (0 dB), but RSSI met (>= -127 dBm).
        // Since TxPower is missing, fallback to RSSI and connection should succeed!
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(0)
                .setRssiThresholdDbm(-127)
                .build()

        advertiseWithBumble()

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        verify(gattCallback, timeout(1000))
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        disconnectAndWaitDisconnection(gatt!!, gattCallback)
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn",
        "com.android.bluetooth.flags.rssi_threshold_for_le_conn_impl",
    )
    fun testConnectGatt_withBothThresholds_filteredWhenFallbackToRssiNotMet() {
        assumeTrue(isProximityThresholdSupported)
        val gattCallback = mock<BluetoothGattCallback>()
        // Both thresholds set: Pathloss met (100 dB), but RSSI unmet (< 20 dBm).
        // Since TxPower is missing, fallback to RSSI and connection should be filtered!
        val gattSettings =
            BluetoothGattConnectionSettings.Builder()
                .setTransport(BluetoothDevice.TRANSPORT_LE)
                .setAutoConnectEnabled(true)
                .setPathlossThresholdDb(100)
                .setRssiThresholdDbm(20)
                .build()

        advertiseWithBumble()

        val gatt = remoteLeDevice.connectGatt(gattSettings, context.mainExecutor, gattCallback)
        assertThat(gatt).isNotNull()

        verify(gattCallback, after(3000).never())
            .onConnectionStateChange(eq(gatt), eq(GATT_SUCCESS), eq(STATE_CONNECTED))

        gatt?.close()
    }

    @Test
    @RequiresFlagsEnabled(
        "com.android.bluetooth.flags.preload_gatt_database",
        "com.android.bluetooth.flags.fix_preload_bugs",
    )
    fun preloadGattDatabase_success() {
        // Replicate database from spec: V5.2, Vol 3, Part G, APPENDIX B
        val db =
            BluetoothGattDatabase.Builder()
                // 1. Generic Access Service (0x1800), handles 0x0001-0x0005
                .addPrimaryService(
                    UUID.fromString("00001800-0000-1000-8000-00805f9b34fb"),
                    0x0001,
                    0x0005,
                )
                .addCharacteristic(
                    UUID.fromString("00002a00-0000-1000-8000-00805f9b34fb"),
                    0x0002,
                    0x0003,
                    0x0A,
                )
                .addCharacteristic(
                    UUID.fromString("00002a01-0000-1000-8000-00805f9b34fb"),
                    0x0004,
                    0x0005,
                    0x02,
                )

                // 2. Generic Attribute Service (0x1801), handles 0x0006-0x000D
                .addPrimaryService(
                    UUID.fromString("00001801-0000-1000-8000-00805f9b34fb"),
                    0x0006,
                    0x000D,
                )
                .addCharacteristic(
                    UUID.fromString("00002a05-0000-1000-8000-00805f9b34fb"),
                    0x0007,
                    0x0008,
                    0x20,
                )
                .addDescriptor(UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"), 0x0009)
                .addCharacteristic(
                    UUID.fromString("00002b29-0000-1000-8000-00805f9b34fb"),
                    0x000A,
                    0x000B,
                    0x0A,
                )
                .addCharacteristic(
                    UUID.fromString("00002b2a-0000-1000-8000-00805f9b34fb"),
                    0x000C,
                    0x000D,
                    0x02,
                )

                // 3. Link Loss Service (0x1803) - Note: Using 0x1808 (Glucose) as per spec appendix
                // example
                .addPrimaryService(
                    UUID.fromString("00001808-0000-1000-8000-00805f9b34fb"),
                    0x000E,
                    0x0013,
                )
                .addIncludedService(
                    UUID.fromString("0000180f-0000-1000-8000-00805f9b34fb"),
                    0x000F,
                    0x0014,
                    0x0016,
                )
                .addCharacteristic(
                    UUID.fromString("00002a18-0000-1000-8000-00805f9b34fb"),
                    0x0010,
                    0x0011,
                    0xA2,
                )
                .addDescriptor(UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"), 0x0012)
                .addDescriptor(UUID.fromString("00002900-0000-1000-8000-00805f9b34fb"), 0x0013)

                // 4. Battery Service (0x180F) - secondary service
                .addSecondaryService(
                    UUID.fromString("0000180f-0000-1000-8000-00805f9b34fb"),
                    0x0014,
                    0x0016,
                )
                .addCharacteristic(
                    UUID.fromString("00002a19-0000-1000-8000-00805f9b34fb"),
                    0x0015,
                    0x0016,
                    0x02,
                )
                .build()

        val callback = mock<BluetoothGattDatabaseCallback>()

        adapter.preloadGattDatabase(db, context.mainExecutor, callback)

        // Spec Hash (Big Endian): F1CA2D48ECF58BAC8A8830BBB9FBA990
        val expectedHash =
            byteArrayOf(
                0xF1.toByte(),
                0xCA.toByte(),
                0x2D.toByte(),
                0x48.toByte(),
                0xEC.toByte(),
                0xF5.toByte(),
                0x8B.toByte(),
                0xAC.toByte(),
                0x8A.toByte(),
                0x88.toByte(),
                0x30.toByte(),
                0xBB.toByte(),
                0xB9.toByte(),
                0xFB.toByte(),
                0xA9.toByte(),
                0x90.toByte(),
            )

        verify(callback, timeout(5000)).onGattDatabasePreloaded(eq(expectedHash))
    }

    companion object {
        private const val ANDROID_MTU = 517
        private const val MTU_REQUESTED = 23
        private const val ANOTHER_MTU_REQUESTED = 42
        private const val TEST_HUB_ID: Long = 1
        private const val TEST_ENDPOINT_ID: Long = 2
        private const val TEST_ENDPOINT_ID2: Long = 3
        private const val NOTIFICATION_VALUE = "hello world"

        private val GAP_UUID = UUID.fromString("00001800-0000-1000-8000-00805f9b34fb")
        private val CCCD_UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private val TEST_SERVICE_UUID = UUID.fromString("00000000-0000-0000-0000-00000000000")
        private val TEST_CHARACTERISTIC_UUID =
            UUID.fromString("00010001-0000-0000-0000-000000000000")
        private val TEST_CHARACTERISTIC_UUID2 =
            UUID.fromString("00010002-0000-0000-0000-000000000000")

        private val isProximityThresholdSupported: Boolean by lazy {
            val context = ApplicationProvider.getApplicationContext<Context>()
            val countDownLatch = CountDownLatch(1)
            var isSupported = false
            val callback =
                object : BluetoothAdapter.BluetoothHciVendorSpecificCallback {
                    override fun onCommandComplete(ocf: Int, returnParameters: ByteArray) {
                        // Index 34 corresponds to connection_proximity_threshold_support
                        // in v1.06 Vendor Capabilities
                        if (returnParameters.size >= 35 && returnParameters[34] == 1.toByte()) {
                            isSupported = true
                        }
                        countDownLatch.countDown()
                    }

                    override fun onCommandStatus(ocf: Int, status: Int) {}

                    override fun onEvent(code: Int, eventData: ByteArray) {}
                }
            try {
                adapter.registerBluetoothHciVendorSpecificCallback(
                    emptySet(),
                    context.mainExecutor,
                    callback,
                )
                adapter.sendBluetoothHciVendorSpecificCommand(0x153, byteArrayOf())
                countDownLatch.await(1000, TimeUnit.MILLISECONDS)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to query vendor capabilities", e)
            } finally {
                try {
                    adapter.unregisterBluetoothHciVendorSpecificCallback(callback)
                } catch (ignored: Exception) {}
            }
            isSupported
        }
    }
}
