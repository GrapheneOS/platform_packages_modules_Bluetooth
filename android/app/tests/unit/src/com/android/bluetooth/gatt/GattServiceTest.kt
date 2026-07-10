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

import android.app.ActivityManager
import android.app.compat.CompatChanges
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattConnectionSettings
import android.bluetooth.BluetoothGattDatabase
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.IBluetoothGattCallback
import android.bluetooth.IBluetoothGattDatabaseCallback
import android.bluetooth.ILeConnectionCallback
import android.companion.CompanionDeviceManager
import android.content.AttributionSource
import android.content.Context
import android.content.res.Resources
import android.location.LocationManager
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.Process
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.provider.Settings
import android.test.mock.MockContentProvider
import android.test.mock.MockContentResolver
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.bluetooth.ChangeIds.DONOT_STEAL_AUDIO_ON_GATT_CONN
import com.android.bluetooth.TestLooper
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.CompanionManager
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mapclient.MapClientService
import com.android.bluetooth.mockBluetoothManager
import com.android.bluetooth.mockGetRemoteDevice
import com.android.bluetooth.mockGetSystemService
import com.android.modules.utils.build.SdkLevel
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FlagsWrapper
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.Optional
import java.util.UUID
import kotlin.time.ExperimentalTime
import libcore.junit.util.compat.CoreCompatChangeRule
import libcore.junit.util.compat.CoreCompatChangeRule.EnableCompatChanges
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.atLeastOnce
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import platform.test.runner.parameterized.Parameters

/** Test cases for [GattService]. */
@OptIn(ExperimentalTime::class)
@SmallTest
@RunWith(BluetoothTestRunner::class)
class GattServiceTest(flags: FlagsWrapper) {
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val compatChangeRule = CoreCompatChangeRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var gattCallback: IBluetoothGattCallback
    @Mock private lateinit var leConnectionCallback: ILeConnectionCallback
    @Mock private lateinit var gattCallback2: IBluetoothGattCallback
    @Mock private lateinit var leConnectionCallback2: ILeConnectionCallback
    @Mock private lateinit var clientMap: ContextMap<IBluetoothGattCallback>
    @Mock private lateinit var reliableQueue: MutableSet<BluetoothDevice>
    @Mock private lateinit var nativeInterface: GattNativeInterface
    @Mock private lateinit var advertiseManagerNativeInterface: AdvertiseManagerNativeInterface
    @Mock
    private lateinit var distanceMeasurementNativeInterface: DistanceMeasurementNativeInterface
    @Mock private lateinit var resources: Resources
    @Mock private lateinit var adapterService: AdapterService

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val companionDeviceManager =
        context.getSystemService<CompanionDeviceManager>(CompanionDeviceManager::class.java)
    private val device = getTestDevice(109)
    private val CLIENT_CONN =
        ContextMap.Connection(CLIENT_CONN_ID, device, BluetoothDevice.TRANSPORT_LE, CLIENT_IF)
    private val CLIENT_CONN_LIST = listOf<ContextMap.Connection>(CLIENT_CONN)

    private lateinit var looper: TestLooper
    private lateinit var service: GattService

    @Before
    fun setUp() {
        val mockContentResolver = MockContentResolver(context)
        mockContentResolver.addProvider(
            Settings.AUTHORITY,
            object : MockContentProvider() {
                override fun call(method: String, request: String?, args: Bundle?): Bundle? {
                    return Bundle.EMPTY
                }
            },
        )

        doReturn(context.packageName).whenever(source).packageName
        doReturn(context.packageName).whenever(source).attributionTag
        doReturn(Binder.getCallingUid()).whenever(source).uid

        doReturn(CLIENT_CONN_LIST).whenever(clientMap).getConnectionsByDevice(CLIENT_IF, device)
        val clientApp = mock<ContextApp<IBluetoothGattCallback>>()
        doReturn(gattCallback).whenever(clientApp).callback
        doReturn(leConnectionCallback).whenever(clientApp).leConnectionCallback
        doReturn(CLIENT_IF).whenever(clientApp).id
        doReturn(clientApp).whenever(clientMap).getByCallbackId(gattCallback)
        doReturn(clientApp).whenever(clientMap).getByLeCallbackId(leConnectionCallback)
        doReturn(clientApp).whenever(clientMap).getById(CLIENT_IF)
        doReturn(clientApp, null as Array<Any>?)
            .whenever(clientMap)
            .remove(any<Int>(), any<ContextMap.RemoveReason>())

        val clientApp2 = mock<ContextApp<IBluetoothGattCallback>>()
        doReturn(gattCallback2).whenever(clientApp2).callback
        doReturn(leConnectionCallback2).whenever(clientApp2).leConnectionCallback
        doReturn(CLIENT_IF2).whenever(clientApp2).id
        doReturn(clientApp2).whenever(clientMap).getByCallbackId(gattCallback2)
        doReturn(clientApp2).whenever(clientMap).getByLeCallbackId(leConnectionCallback2)
        doReturn(clientApp2).whenever(clientMap).getById(CLIENT_IF2)

        doReturn(context.packageManager).whenever(adapterService).packageManager
        doReturn(context.getSharedPreferences("GattServiceTestPrefs", Context.MODE_PRIVATE))
            .whenever(adapterService)
            .getSharedPreferences(any<String>(), any<Int>())
        doReturn(resources).whenever(adapterService).resources
        doReturn(mockContentResolver).whenever(adapterService).contentResolver

        adapterService.mockBluetoothManager()
        adapterService.mockGetSystemService<LocationManager>()
        adapterService.mockGetSystemService<ActivityManager>()
        adapterService.mockGetRemoteDevice(device)
        doReturn(source).whenever(adapterService).attributionSource

        val btCompanionManager = CompanionManager(adapterService)
        doReturn(btCompanionManager).whenever(adapterService).companionManager

        looper = TestLooper()
        service =
            GattService(
                adapterService,
                nativeInterface,
                advertiseManagerNativeInterface,
                distanceMeasurementNativeInterface,
                clientMap,
                reliableQueue,
                companionDeviceManager,
                looper.looper,
            )
    }

    @After
    fun tearDown() {
        service.cleanup()
    }

    @Test
    fun testServiceUpAndDown() {
        for (i in 0..2) {
            service.cleanup()
            service =
                GattService(
                    adapterService,
                    nativeInterface,
                    advertiseManagerNativeInterface,
                    distanceMeasurementNativeInterface,
                    clientMap,
                    reliableQueue,
                    companionDeviceManager,
                    looper.looper,
                )
        }
    }

    @Test
    fun cleanUp_doesNotCrash() {
        service.cleanup()
    }

    @Test
    fun testDumpDoesNotCrash() {
        service.dump(StringBuilder())
    }

    @Test
    fun registerClient() {
        val callback = mock<IBluetoothGattCallback>()
        val eattSupport = true
        val transport = BluetoothDevice.TRANSPORT_LE

        service.registerClient(callback, leConnectionCallback, eattSupport, transport, source)
        verify(nativeInterface)
            .gattClientRegisterApp(any<UUID>(), eq(context.packageName), eq(eattSupport))
    }

    @Test
    fun registerClient_checkLimitPerApp() {
        doReturn(GattService.GATT_CLIENT_LIMIT_PER_APP)
            .whenever(clientMap)
            .countByAppUid(any<Int>())
        val callback = mock<IBluetoothGattCallback>()
        val eattSupport = true
        val transport = BluetoothDevice.TRANSPORT_LE

        service.registerClient(callback, leConnectionCallback, eattSupport, transport, source)
        verify(clientMap, never())
            .add(any<Int>(), any(), any(), any(), any(), any<Int>(), any<String>())
        verify(nativeInterface, never()).gattClientRegisterApp(any<UUID>(), any(), any<Boolean>())
    }

    @Test
    fun unregisterClient() {
        service.unregisterClient(
            gattCallback,
            source,
            ContextMap.RemoveReason.REASON_UNREGISTER_CLIENT,
        )
        verify(clientMap).remove(CLIENT_IF, ContextMap.RemoveReason.REASON_UNREGISTER_CLIENT)
        verify(nativeInterface).gattClientUnregisterApp(CLIENT_IF)
    }

    @Test
    fun unregisterClientTwice() {
        // Simulate simultaneous unregistering from different threads by mocking mClientMap.
        service.unregisterClient(
            gattCallback,
            source,
            ContextMap.RemoveReason.REASON_UNREGISTER_CLIENT,
        )
        service.unregisterClient(
            gattCallback,
            source,
            ContextMap.RemoveReason.REASON_UNREGISTER_CLIENT,
        )
        verify(clientMap, atLeastOnce())
            .remove(CLIENT_IF, ContextMap.RemoveReason.REASON_UNREGISTER_CLIENT)

        // The second call is not propagated to the native stack.
        verify(nativeInterface).gattClientUnregisterApp(CLIENT_IF)
    }

    @Test
    fun onClientRegisteredFromNative_success_unregistersOnBinderDied() {
        val uuid = UUID.randomUUID()
        val clientIf = 1
        val status = BluetoothGatt.GATT_SUCCESS
        val callback = mock<IBluetoothGattCallback>()
        val app = mock<ContextApp<IBluetoothGattCallback>>()

        doReturn(callback).whenever(app).callback
        doReturn(app).whenever(clientMap).getByUuid(uuid)
        doReturn(app).whenever(clientMap).getByCallbackId(callback)
        doReturn(clientIf).whenever(app).id
        // This mock is needed for unregisterClient to proceed
        doReturn(app)
            .whenever(clientMap)
            .remove(eq(clientIf), eq(ContextMap.RemoveReason.REASON_BINDER_DIED))

        // Call the method under test
        service.isAvailable = true
        service.onClientRegisteredFromNative(status, clientIf, uuid)

        // Verify that the app ID is set
        verify(app).id = clientIf

        // Verify that linkToDeath is called and capture the DeathRecipient
        val captor = argumentCaptor<IBinder.DeathRecipient>()
        verify(app).linkToDeath(captor.capture())
        assertThat(captor.firstValue).isInstanceOf(ActionOnDeathRecipient::class.java)

        // Verify that the callback is invoked
        verify(callback).onClientRegistered(status)

        // Trigger binderDied on the captured recipient
        captor.firstValue.binderDied()
        looper.dispatchAll()

        // Verify that unregisterClient logic is executed
        verify(nativeInterface).gattClientUnregisterApp(clientIf)
    }

    @Test
    fun clientConnect() {
        val isDirect = false
        val transport = 2
        val opportunistic = true
        val isAutomaticMtuEnabled = false

        service.clientConnect(
            gattCallback,
            device,
            BluetoothGattConnectionSettings.InnerParcel(
                isDirect,
                transport,
                opportunistic,
                isAutomaticMtuEnabled,
            ),
            source,
        )

        verify(nativeInterface)
            .gattClientConnect(
                CLIENT_IF,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                false,
                isAutomaticMtuEnabled,
                BluetoothGattConnectionSettings.PATHLOSS_THRESHOLD_NOT_SET,
                BluetoothGattConnectionSettings.RSSI_THRESHOLD_NOT_SET,
            )
    }

    @Test
    fun clientConnect_withCrossDeviceAccessServiceTag_setsPreferRelaxMode() {
        val isDirect = false
        val transport = 2
        val opportunistic = true
        val isAutomaticMtuEnabled = false

        val tagSource =
            AttributionSource.Builder(Process.myUid())
                .setPackageName("com.test.package")
                .setAttributionTag("crossdeviceaccessservice")
                .build()

        service.clientConnect(
            gattCallback,
            device,
            BluetoothGattConnectionSettings.InnerParcel(
                isDirect,
                transport,
                opportunistic,
                isAutomaticMtuEnabled,
            ),
            tagSource,
        )

        verify(nativeInterface)
            .gattClientConnect(
                CLIENT_IF,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                true, /* preferRelaxMode */
                isAutomaticMtuEnabled,
                BluetoothGattConnectionSettings.PATHLOSS_THRESHOLD_NOT_SET,
                BluetoothGattConnectionSettings.RSSI_THRESHOLD_NOT_SET,
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_RSSI_THRESHOLD_FOR_LE_CONN_IMPL)
    fun clientConnect_withProximityThresholds_passesThresholdsToNative() {
        val isDirect = false
        val transport = BluetoothDevice.TRANSPORT_LE
        val opportunistic = false
        val isAutomaticMtuEnabled = false
        val pathLossThreshold = 50
        val rssiThreshold = -70

        service.clientConnect(
            gattCallback,
            device,
            BluetoothGattConnectionSettings.InnerParcel(
                isDirect,
                transport,
                opportunistic,
                isAutomaticMtuEnabled,
                pathLossThreshold,
                rssiThreshold,
            ),
            source,
        )

        verify(nativeInterface)
            .gattClientConnect(
                CLIENT_IF,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                false,
                isAutomaticMtuEnabled,
                pathLossThreshold,
                rssiThreshold,
            )
    }

    @Test
    @EnableCompatChanges(DONOT_STEAL_AUDIO_ON_GATT_CONN)
    fun clientConnectOverLeFailed() {
        assumeTrue(CompatChanges.isChangeEnabled(DONOT_STEAL_AUDIO_ON_GATT_CONN))
        assumeTrue(SdkLevel.isAtLeastC())
        val isDirect = true
        val transport = BluetoothDevice.TRANSPORT_LE
        val opportunistic = false
        val isAutomaticMtuEnabled = false

        InstrumentationRegistry.getInstrumentation()
            .getUiAutomation()
            .adoptShellPermissionIdentity()

        service.clientConnect(
            gattCallback,
            device,
            BluetoothGattConnectionSettings.InnerParcel(
                isDirect,
                transport,
                opportunistic,
                isAutomaticMtuEnabled,
            ),
            source,
        )

        verify(adapterService).notifyDirectLeGattClientConnect(any<Int>(), any<BluetoothDevice>())
        verify(nativeInterface)
            .gattClientConnect(
                CLIENT_IF,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                false,
                isAutomaticMtuEnabled,
                BluetoothGattConnectionSettings.PATHLOSS_THRESHOLD_NOT_SET,
                BluetoothGattConnectionSettings.RSSI_THRESHOLD_NOT_SET,
            )

        service.onConnectedFromNative(
            CLIENT_IF,
            0,
            transport,
            BluetoothGatt.GATT_CONNECTION_TIMEOUT,
            device,
        )
        verify(adapterService).notifyGattClientConnectFailed(any<Int>(), any<BluetoothDevice>())
    }

    @Test
    @EnableCompatChanges(DONOT_STEAL_AUDIO_ON_GATT_CONN)
    fun clientConnectDisconnectOverLe() {
        assumeTrue(CompatChanges.isChangeEnabled(DONOT_STEAL_AUDIO_ON_GATT_CONN))
        assumeTrue(SdkLevel.isAtLeastC())
        val isDirect = true
        val transport = BluetoothDevice.TRANSPORT_LE
        val opportunistic = false
        val isAutomaticMtuEnabled = false

        InstrumentationRegistry.getInstrumentation()
            .getUiAutomation()
            .adoptShellPermissionIdentity()

        service.clientConnect(
            gattCallback,
            device,
            BluetoothGattConnectionSettings.InnerParcel(
                isDirect,
                transport,
                opportunistic,
                isAutomaticMtuEnabled,
            ),
            source,
        )

        verify(adapterService).notifyDirectLeGattClientConnect(any<Int>(), any<BluetoothDevice>())
        verify(nativeInterface)
            .gattClientConnect(
                CLIENT_IF,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                false,
                isAutomaticMtuEnabled,
                BluetoothGattConnectionSettings.PATHLOSS_THRESHOLD_NOT_SET,
                BluetoothGattConnectionSettings.RSSI_THRESHOLD_NOT_SET,
            )

        service.onConnectedFromNative(CLIENT_IF, 15, transport, BluetoothGatt.GATT_SUCCESS, device)
        service.clientDisconnect(gattCallback, device, source)

        verify(adapterService).notifyGattClientDisconnect(any<Int>(), any<BluetoothDevice>())
    }

    @Test
    @EnableCompatChanges(DONOT_STEAL_AUDIO_ON_GATT_CONN)
    fun clientConnectOverLeDisconnectedByRemote() {
        assumeTrue(CompatChanges.isChangeEnabled(DONOT_STEAL_AUDIO_ON_GATT_CONN))
        assumeTrue(SdkLevel.isAtLeastC())
        val isDirect = true
        val transport = BluetoothDevice.TRANSPORT_LE
        val opportunistic = false
        val isAutomaticMtuEnabled = false

        InstrumentationRegistry.getInstrumentation()
            .getUiAutomation()
            .adoptShellPermissionIdentity()

        service.clientConnect(
            gattCallback,
            device,
            BluetoothGattConnectionSettings.InnerParcel(
                isDirect,
                transport,
                opportunistic,
                isAutomaticMtuEnabled,
            ),
            source,
        )

        verify(adapterService).notifyDirectLeGattClientConnect(any<Int>(), any<BluetoothDevice>())
        verify(nativeInterface)
            .gattClientConnect(
                CLIENT_IF,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                false,
                isAutomaticMtuEnabled,
                BluetoothGattConnectionSettings.PATHLOSS_THRESHOLD_NOT_SET,
                BluetoothGattConnectionSettings.RSSI_THRESHOLD_NOT_SET,
            )

        service.onConnectedFromNative(CLIENT_IF, 15, transport, BluetoothGatt.GATT_SUCCESS, device)
        service.onDisconnectedFromNative(CLIENT_IF, 15, transport, 1, device)

        verify(adapterService).notifyGattClientDisconnect(any<Int>(), any<BluetoothDevice>())
    }

    @Test
    fun clientGetDevicesMatchingConnectionStates() {
        val states = intArrayOf(BluetoothProfile.STATE_CONNECTED)

        doReturn(setOf(getTestDevice(90))).whenever(adapterService).bondedDevices

        val connectedDevices = setOf(device)
        doReturn(connectedDevices).whenever(clientMap).getConnectedDevices()

        val deviceList = service.getDevicesMatchingConnectionStates(states)

        assertThat(deviceList).containsExactly(device)
    }

    @Test
    fun clientReadCharacteristic() {
        val handle = 2
        val authReq = 3

        service.readCharacteristic(gattCallback, device, handle, authReq)
        verify(nativeInterface).gattClientReadCharacteristic(CLIENT_CONN_ID, handle, authReq)
    }

    @Test
    fun clientReadUsingCharacteristicUuid() {
        val uuid = UUID.randomUUID()
        val startHandle = 2
        val endHandle = 3
        val authReq = 4

        service.readUsingCharacteristicUuid(
            gattCallback,
            device,
            uuid,
            startHandle,
            endHandle,
            authReq,
        )
        verify(nativeInterface)
            .gattClientReadUsingCharacteristicUuid(
                CLIENT_CONN_ID,
                uuid,
                startHandle,
                endHandle,
                authReq,
            )
    }

    @Test
    fun clientWriteCharacteristic() {
        val handle = 2
        val writeType = 3
        val authReq = 4
        val value = byteArrayOf(5, 6)

        val writeCharacteristicResult =
            service.writeCharacteristic(gattCallback, device, handle, writeType, authReq, value)
        assertThat(writeCharacteristicResult)
            .isEqualTo(BluetoothStatusCodes.ERROR_DEVICE_NOT_CONNECTED)
    }

    @Test
    @EnableFlags(Flags.FLAG_GATT_CONCURRENT_NO_RESPONSE_WRITES)
    fun clientWriteCharacteristic_LimitNoResponseWrites() {
        val handle = 2
        val writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        val authReq = 0
        val value = byteArrayOf(5, 6)

        // Simulate connection to add permit
        service.onConnectedFromNative(
            CLIENT_IF,
            CLIENT_CONN_ID,
            BluetoothDevice.TRANSPORT_LE,
            BluetoothGatt.GATT_SUCCESS,
            device,
        )

        // Write MAX_PENDING_NO_RESPONSE_WRITES times to reach the limit
        for (i in 0 until GattService.MAX_PENDING_NO_RESPONSE_WRITES) {
            val result =
                service.writeCharacteristic(gattCallback, device, handle, writeType, authReq, value)
            assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
        }

        // The 11th write should fail
        val blockedResult =
            service.writeCharacteristic(gattCallback, device, handle, writeType, authReq, value)
        assertThat(blockedResult).isEqualTo(BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY)
    }

    @Test
    @EnableFlags(Flags.FLAG_GATT_CONCURRENT_NO_RESPONSE_WRITES)
    fun clientWriteCharacteristic_WriteWithResponseAvailableAfterNoResponse() {
        val handle = 2
        val authReq = 0
        val value = byteArrayOf(5, 6)

        // Simulate connection
        service.onConnectedFromNative(
            CLIENT_IF,
            CLIENT_CONN_ID,
            BluetoothDevice.TRANSPORT_LE,
            BluetoothGatt.GATT_SUCCESS,
            device,
        )
        doReturn(device).whenever(clientMap).deviceByConnId(CLIENT_CONN_ID)

        // 1. Write without response
        var result =
            service.writeCharacteristic(
                gattCallback,
                device,
                handle,
                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
                authReq,
                value,
            )
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)

        // 2. Write with response should fail because the no-response write is still pending
        result =
            service.writeCharacteristic(
                gattCallback,
                device,
                handle,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                authReq,
                value,
            )
        assertThat(result).isEqualTo(BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY)

        // 3. Simulate native callback for the no-response write
        service.onWriteCharacteristicFromNative(
            CLIENT_CONN_ID,
            BluetoothGatt.GATT_SUCCESS,
            handle,
            value,
        )

        // 4. Write with response should now succeed
        result =
            service.writeCharacteristic(
                gattCallback,
                device,
                handle,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                authReq,
                value,
            )
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_GATT_SIGNED_WRITE)
    fun clientWriteCharacteristic_Signed() {
        val handle = 2
        val writeType = BluetoothGattCharacteristic.WRITE_TYPE_SIGNED
        val authReq = 0
        val value = byteArrayOf(5, 6)

        // Simulate connection to add permit
        service.onConnectedFromNative(
            CLIENT_IF,
            CLIENT_CONN_ID,
            BluetoothDevice.TRANSPORT_LE,
            BluetoothGatt.GATT_SUCCESS,
            device,
        )

        service.writeCharacteristic(gattCallback, device, handle, writeType, authReq, value)

        // Verify that native layer receives WRITE_TYPE_NO_RESPONSE and AUTHENTICATION_NO_MITM (1)
        verify(nativeInterface)
            .gattClientWriteCharacteristic(
                CLIENT_CONN_ID,
                handle,
                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
                1,
                value,
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_GATT_SIGNED_WRITE)
    fun clientWriteCharacteristic_Signed_WithAuthReq() {
        val handle = 2
        val writeType = BluetoothGattCharacteristic.WRITE_TYPE_SIGNED
        val authReq = 2
        val value = byteArrayOf(5, 6)

        service.onConnectedFromNative(
            CLIENT_IF,
            CLIENT_CONN_ID,
            BluetoothDevice.TRANSPORT_LE,
            BluetoothGatt.GATT_SUCCESS,
            device,
        )

        service.writeCharacteristic(gattCallback, device, handle, writeType, authReq, value)

        verify(nativeInterface)
            .gattClientWriteCharacteristic(
                CLIENT_CONN_ID,
                handle,
                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
                authReq,
                value,
            )
    }

    @Test
    fun clientReadDescriptor() {
        val handle = 2
        val authReq = 3

        service.readDescriptor(gattCallback, device, handle, authReq)
        verify(nativeInterface).gattClientReadDescriptor(CLIENT_CONN_ID, handle, authReq)
    }

    @Test
    fun clientBeginReliableWrite() {
        service.beginReliableWrite(device)
        verify(reliableQueue).add(device)
    }

    @Test
    fun clientEndReliableWrite() {
        val execute = true

        service.endReliableWrite(gattCallback, device, execute)
        verify(reliableQueue).remove(device)
        verify(nativeInterface).gattClientExecuteWrite(CLIENT_CONN_ID, execute)
    }

    @Test
    fun clientRegisterForNotification() {
        val handle = 2
        val enable = true

        service.registerForNotification(gattCallback, device, handle, enable)

        verify(nativeInterface)
            .gattClientRegisterForNotifications(CLIENT_IF, device, handle, enable)
    }

    @Test
    fun clientConfigureMTU() {
        val mtu = 2

        service.configureMTU(gattCallback, device, mtu)
        verify(nativeInterface).gattClientConfigureMTU(CLIENT_CONN_ID, mtu)
    }

    @Test
    fun clientRestrictedHandles() {
        val db = arrayListOf<GattDbElement>()

        val app = mock<ContextApp<IBluetoothGattCallback>>()
        val callback = mock<IBluetoothGattCallback>()

        doReturn(app).whenever(clientMap).getByConnId(CLIENT_CONN_ID)
        doReturn(callback).whenever(app).callback

        val hidService =
            GattDbElement.createPrimaryService(
                UUID.fromString("00001812-0000-1000-8000-00805F9B34FB")
            )
        hidService.id = 1

        val hidInfoChar =
            GattDbElement.createCharacteristic(
                UUID.fromString("00002A4A-0000-1000-8000-00805F9B34FB"),
                0,
                0,
            )
        hidInfoChar.id = 2

        val randomChar =
            GattDbElement.createCharacteristic(
                UUID.fromString("0000FFFF-0000-1000-8000-00805F9B34FB"),
                0,
                0,
            )
        randomChar.id = 3

        db.add(hidService)
        db.add(hidInfoChar)
        db.add(randomChar)

        service.onGetGattDbFromNative(CLIENT_CONN_ID, db)
        // HID characteristics should be restricted
        assertThat(service.getRestrictedHandles()[CLIENT_CONN_ID]).contains(hidInfoChar.id)
        assertThat(service.getRestrictedHandles()[CLIENT_CONN_ID]).doesNotContain(randomChar.id)

        service.onDisconnectedFromNative(
            CLIENT_IF,
            CLIENT_CONN_ID,
            BluetoothDevice.TRANSPORT_LE,
            BluetoothGatt.GATT_SUCCESS,
            device,
        )
        assertThat(service.getRestrictedHandles()).doesNotContainKey(CLIENT_CONN_ID)
    }

    @Test
    fun clientAncsAccessPermissionRejectedV2() {
        val db = arrayListOf<GattDbElement>()

        val app = mock<ContextApp<IBluetoothGattCallback>>()
        val callback = mock<IBluetoothGattCallback>()

        doReturn(app).whenever(clientMap).getByConnId(CLIENT_CONN_ID)
        doReturn(callback).whenever(app).callback

        val ancsService =
            GattDbElement.createPrimaryService(
                UUID.fromString("7905F431-B5CE-4E99-A40F-4B1E122D00D0")
            )
        ancsService.id = 1

        db.add(ancsService)

        val mapClientService = mock<MapClientService>()

        doReturn(Optional.of(mapClientService)).whenever(adapterService).getMapClientService()
        doReturn(BluetoothProfile.CONNECTION_POLICY_ALLOWED)
            .whenever(mapClientService)
            .getConnectionPolicy(any<BluetoothDevice>())

        service.onGetGattDbFromNative(CLIENT_CONN_ID, db)
        // ANCS should be restricted
        assertThat(service.getRestrictedHandles()[CLIENT_CONN_ID]).contains(ancsService.id)

        service.onDisconnectedFromNative(
            CLIENT_IF,
            CLIENT_CONN_ID,
            BluetoothDevice.TRANSPORT_LE,
            BluetoothGatt.GATT_SUCCESS,
            device,
        )
        assertThat(service.getRestrictedHandles()).doesNotContainKey(CLIENT_CONN_ID)
    }

    @Test
    @EnableFlags(Flags.FLAG_PRELOAD_GATT_DATABASE, Flags.FLAG_FIX_PRELOAD_BUGS)
    fun preloadGattDatabaseHashTest() {
        val device = getTestDevice("01:02:03:04:05:06")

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

        val callback = mock<IBluetoothGattDatabaseCallback>()

        service.preloadGattDatabase(db, callback, source)

        // Capture elements passed to native
        val elementsCaptor = argumentCaptor<List<GattDbElement>>()
        verify(nativeInterface).gattClientPreload(elementsCaptor.capture())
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

        // The native layer returns the hash in Little Endian to Java via the callback
        // We simulate the native response with the expected spec hash (LE).
        val expectedHashLe = expectedHash.reversedArray()
        service.onGattDatabasePreloadedFromNative(0, expectedHashLe)

        verify(callback).onGattDatabasePreloaded(eq(expectedHash))
    }

    @Test
    @EnableFlags(Flags.FLAG_PRELOAD_GATT_DATABASE, Flags.FLAG_FIX_PRELOAD_BUGS)
    fun preloadGattDatabase_error() {
        val db = BluetoothGattDatabase.Builder().addPrimaryService(UUID.randomUUID(), 1, 1).build()
        val callback = mock<IBluetoothGattDatabaseCallback>()

        service.preloadGattDatabase(db, callback, source)
        service.onGattDatabasePreloadedFromNative(BluetoothGatt.GATT_FAILURE, null)

        verify(callback).onError(eq(BluetoothGatt.GATT_FAILURE))
    }

    @Test
    @EnableFlags(Flags.FLAG_PRELOAD_GATT_DATABASE, Flags.FLAG_FIX_PRELOAD_BUGS)
    fun preloadGattDatabase_invalidHash_error() {
        val db = BluetoothGattDatabase.Builder().addPrimaryService(UUID.randomUUID(), 1, 1).build()
        val callback = mock<IBluetoothGattDatabaseCallback>()

        service.preloadGattDatabase(db, callback, source)
        service.onGattDatabasePreloadedFromNative(0 /* GATT_SUCCESS */, byteArrayOf(0x01))

        verify(callback).onError(eq(BluetoothGatt.GATT_FAILURE))
    }

    companion object {
        private const val TEST_RSSI = 43
        private const val CLIENT_IF = 12
        private const val CLIENT_IF2 = 13
        private const val CLIENT_CONN_ID = 42

        @JvmStatic @Parameters(name = "{0}") fun getParams() = FlagsWrapper.progressionOf()
    }
}
