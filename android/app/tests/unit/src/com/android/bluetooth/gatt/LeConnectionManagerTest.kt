/*
 * Copyright 2026 The Android Open Source Project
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
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.IBluetoothGattCallback
import android.bluetooth.IBluetoothGattServerCallback
import android.bluetooth.ILeConnectionCallback
import android.content.AttributionSource
import android.location.LocationManager
import android.os.Binder
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.CompanionManager
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mockBluetoothManager
import com.android.bluetooth.mockGetRemoteDevice
import com.android.bluetooth.mockGetSystemService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FakeTimeProvider
import com.android.tests.bluetooth.FlagsWrapper
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.time.Duration
import kotlin.time.ExperimentalTime
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.inOrder
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import platform.test.runner.parameterized.Parameters

/** Test cases for [LeConnectionManager]. */
@OptIn(ExperimentalTime::class)
@SmallTest
@RunWith(BluetoothTestRunner::class)
class LeConnectionManagerTest(flags: FlagsWrapper) {
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var gattCallback: IBluetoothGattCallback
    @Mock private lateinit var gattCallback2: IBluetoothGattCallback
    @Mock private lateinit var clientMap: ContextMap<IBluetoothGattCallback>
    @Mock private lateinit var serverMap: ContextMap<IBluetoothGattServerCallback>
    @Mock private lateinit var serverCallback: IBluetoothGattServerCallback
    @Mock private lateinit var leConnectionCallback: ILeConnectionCallback
    @Mock private lateinit var leConnectionCallback2: ILeConnectionCallback
    @Mock private lateinit var serverLeConnectionCallback: ILeConnectionCallback
    @Mock private lateinit var nativeInterface: GattNativeInterface
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var gattService: GattService
    @Mock private lateinit var serverManager: GattServerManager
    @Mock private lateinit var companionManager: CompanionManager

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val device = getTestDevice(109)
    private val CLIENT_CONN =
        ContextMap.Connection(CLIENT_CONN_ID, device, BluetoothDevice.TRANSPORT_LE, CLIENT_IF)
    private val CLIENT_CONN_LIST = listOf<ContextMap.Connection>(CLIENT_CONN)
    private val SERVER_CONN =
        ContextMap.Connection(SERVER_CONN_ID, device, BluetoothDevice.TRANSPORT_LE, SERVER_IF)
    private val SERVER_CONN_LIST = listOf<ContextMap.Connection>(SERVER_CONN)
    private val timeProvider = FakeTimeProvider()
    private val cachedPeripheralLatency = mutableMapOf<BluetoothDevice, Int>()

    private lateinit var manager: LeConnectionManager

    @Before
    fun setUp() {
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

        val clientApp2 = mock<ContextApp<IBluetoothGattCallback>>()
        doReturn(gattCallback2).whenever(clientApp2).callback
        doReturn(leConnectionCallback2).whenever(clientApp2).leConnectionCallback
        doReturn(CLIENT_IF2).whenever(clientApp2).id
        doReturn(clientApp2).whenever(clientMap).getByCallbackId(gattCallback2)
        doReturn(clientApp2).whenever(clientMap).getByLeCallbackId(leConnectionCallback2)
        doReturn(clientApp2).whenever(clientMap).getById(CLIENT_IF2)

        doReturn(SERVER_CONN_LIST).whenever(serverMap).getConnectionsByDevice(SERVER_IF, device)
        val serverApp = mock<ContextApp<IBluetoothGattServerCallback>>()
        doReturn(serverCallback).whenever(serverApp).callback
        doReturn(serverLeConnectionCallback).whenever(serverApp).leConnectionCallback
        doReturn(SERVER_IF).whenever(serverApp).id
        doReturn(serverApp).whenever(serverMap).getByCallbackId(serverCallback)
        doReturn(serverApp).whenever(serverMap).getByLeCallbackId(serverLeConnectionCallback)
        doReturn(serverApp).whenever(serverMap).getById(SERVER_IF)

        adapterService.mockBluetoothManager()
        adapterService.mockGetSystemService<LocationManager>()
        adapterService.mockGetSystemService<ActivityManager>()
        adapterService.mockGetRemoteDevice(device)
        doReturn(source).whenever(adapterService).attributionSource

        doReturn(companionManager).whenever(adapterService).companionManager

        doReturn(clientMap).whenever(gattService).clientMap
        doReturn(nativeInterface).whenever(gattService).nativeInterface
        doReturn(cachedPeripheralLatency).whenever(gattService).cachedPeripheralLatency
        doReturn(serverMap).whenever(serverManager).serverMap

        manager = LeConnectionManager(adapterService, gattService, serverManager)
        manager.timeProvider = timeProvider
    }

    @Test
    @DisableFlags(Flags.FLAG_LE_SUBRATE_MANAGER)
    fun subrateModeRequest_withLeSubrateManagerDisabled() {
        val inOrder = inOrder(nativeInterface)

        for (subrateMode in BluetoothGatt.SUBRATE_MODE_OFF..BluetoothGatt.SUBRATE_MODE_HIGH) {
            manager.subrateModeRequest(leConnectionCallback, device, subrateMode)

            // With no cached latency, latency for SUBRATE_MODE_OFF is 0.
            // For other modes, latency is hardcoded to 0.
            val expectedLatency = 0
            inOrder
                .verify(nativeInterface)
                .subrateRequest(
                    eq(CLIENT_IF),
                    eq(device),
                    any<Int>(),
                    any<Int>(),
                    eq(expectedLatency),
                    any<Int>(),
                    any<Int>(),
                )
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_LE_SUBRATE_MANAGER)
    fun subrateModeRequest_withLeSubrateManagerEnabled() {
        val inOrder = inOrder(nativeInterface)

        for (subrateMode in BluetoothGatt.SUBRATE_MODE_OFF..BluetoothGatt.SUBRATE_MODE_HIGH) {
            manager.subrateModeRequest(leConnectionCallback, device, subrateMode)

            inOrder
                .verify(nativeInterface)
                .subrateModeRequest(eq(CLIENT_IF), eq(device), eq(subrateMode))
        }
    }

    @Test
    fun subrateModeRequestDisablementLatencyParamRestore() {
        val inOrder = inOrder(nativeInterface)
        val implementInterval = 3
        val peripheralLatency = 5
        val supervisionTimeout = 6
        val status = 0

        val app = mock<ContextApp<IBluetoothGattCallback>>()
        doReturn(app).whenever(clientMap).getByConnId(CLIENT_CONN_ID)
        doReturn(gattCallback).whenever(app).callback
        doReturn(device).whenever(clientMap).deviceByConnId(CLIENT_CONN_ID)

        manager.onConnUpdate(
            CLIENT_CONN_ID,
            implementInterval,
            peripheralLatency,
            supervisionTimeout,
            status,
        )

        manager.subrateModeRequest(leConnectionCallback, device, BluetoothGatt.SUBRATE_MODE_HIGH)
        if (Flags.leSubrateManager()) {
            inOrder
                .verify(nativeInterface)
                .subrateModeRequest(eq(CLIENT_IF), eq(device), eq(BluetoothGatt.SUBRATE_MODE_HIGH))
        } else {
            inOrder
                .verify(nativeInterface)
                .subrateRequest(
                    eq(CLIENT_IF),
                    eq(device),
                    any<Int>(),
                    any<Int>(),
                    eq(0),
                    any<Int>(),
                    any<Int>(),
                )
        }

        manager.subrateModeRequest(leConnectionCallback, device, BluetoothGatt.SUBRATE_MODE_OFF)
        if (Flags.leSubrateManager()) {
            inOrder
                .verify(nativeInterface)
                .subrateModeRequest(eq(CLIENT_IF), eq(device), eq(BluetoothGatt.SUBRATE_MODE_OFF))
        } else {
            inOrder
                .verify(nativeInterface)
                .subrateRequest(
                    eq(CLIENT_IF),
                    eq(device),
                    any<Int>(),
                    any<Int>(),
                    eq(peripheralLatency),
                    any<Int>(),
                    any<Int>(),
                )
        }
    }

    @Test
    fun clientConnectionParameterUpdate() {
        var connectionPriority = BluetoothGatt.CONNECTION_PRIORITY_HIGH
        manager.connectionParameterUpdate(leConnectionCallback, device, connectionPriority)

        connectionPriority = BluetoothGatt.CONNECTION_PRIORITY_LOW_POWER
        manager.connectionParameterUpdate(leConnectionCallback, device, connectionPriority)

        connectionPriority = BluetoothGatt.CONNECTION_PRIORITY_BALANCED
        manager.connectionParameterUpdate(leConnectionCallback, device, connectionPriority)

        verify(nativeInterface, times(3))
            .connectionParameterUpdate(
                eq(CLIENT_IF),
                eq(device),
                any<Int>(),
                any<Int>(),
                any<Int>(),
                any<Int>(),
                eq(0),
                eq(0),
            )
    }

    @Test
    fun clientReadRemoteRssi_entryIsEmpty() {
        manager.readRemoteRssi(leConnectionCallback, device)

        verify(nativeInterface).readRemoteRssi(CLIENT_IF, device)
    }

    @Test
    fun clientReadRemoteRssi_entryIsNotEmpty_elapsedTimeIsLessThanThrottleMs() {
        manager.rssiCache[device.address] =
            LeConnectionManager.RssiCacheEntry(timeProvider.elapsedRealtime(), TEST_RSSI)

        // 25ms is less than the default throttle ms of 75ms
        timeProvider.advanceTime(Duration.ofMillis(25))
        manager.readRemoteRssi(leConnectionCallback, device)

        verify(leConnectionCallback).onReadRemoteRssi(device, TEST_RSSI, BluetoothGatt.GATT_SUCCESS)
        verify(nativeInterface, never()).readRemoteRssi(CLIENT_IF, device)
    }

    @Test
    fun clientReadRemoteRssi_entryIsNotEmpty_elapsedTimeIsMoreThanThrottleMs() {
        manager.rssiCache[device.address] =
            LeConnectionManager.RssiCacheEntry(timeProvider.elapsedRealtime(), TEST_RSSI)

        // 100ms is more than the default throttle ms of 75ms
        timeProvider.advanceTime(Duration.ofMillis(100))
        manager.readRemoteRssi(leConnectionCallback, device)

        verify(nativeInterface).readRemoteRssi(CLIENT_IF, device)
    }

    @Test
    fun clientOnReadRemoteRssi() {
        if (Flags.supportMultipleReadRssi()) {
            manager.clientsPendingRssi.add(CLIENT_IF)
        }

        manager.onReadRemoteRssi(CLIENT_IF, device, TEST_RSSI, BluetoothGatt.GATT_SUCCESS)

        assertThat(manager.rssiCache[device.address]!!.rssi).isEqualTo(TEST_RSSI)
        verify(leConnectionCallback).onReadRemoteRssi(device, TEST_RSSI, BluetoothGatt.GATT_SUCCESS)
    }

    @Test
    @EnableFlags(Flags.FLAG_SUPPORT_MULTIPLE_READ_RSSI)
    fun twoClientsReadRemoteRssi() {
        manager.readRemoteRssi(leConnectionCallback, device)
        manager.readRemoteRssi(leConnectionCallback2, device)

        verify(nativeInterface).readRemoteRssi(CLIENT_IF, device)
        verify(nativeInterface, never()).readRemoteRssi(CLIENT_IF2, device)
        manager.onReadRemoteRssi(CLIENT_IF, device, TEST_RSSI, BluetoothGatt.GATT_SUCCESS)

        assertThat(manager.rssiCache[device.address]!!.rssi).isEqualTo(TEST_RSSI)
        verify(leConnectionCallback).onReadRemoteRssi(device, TEST_RSSI, BluetoothGatt.GATT_SUCCESS)
        verify(leConnectionCallback2)
            .onReadRemoteRssi(device, TEST_RSSI, BluetoothGatt.GATT_SUCCESS)
    }

    @Test
    fun clientLeConnectionUpdate() {
        val minInterval = 3
        val maxInterval = 4
        val peripheralLatency = 5
        val supervisionTimeout = 6
        val minConnectionEventLen = 7
        val maxConnectionEventLen = 8

        manager.leConnectionUpdate(
            leConnectionCallback,
            device,
            minInterval,
            maxInterval,
            peripheralLatency,
            supervisionTimeout,
            minConnectionEventLen,
            maxConnectionEventLen,
        )

        verify(nativeInterface)
            .connectionParameterUpdate(
                CLIENT_IF,
                device,
                minInterval,
                maxInterval,
                peripheralLatency,
                supervisionTimeout,
                minConnectionEventLen,
                maxConnectionEventLen,
            )
    }

    @Test
    fun clientReadPhy() {
        manager.readPhy(leConnectionCallback, device)
        verify(nativeInterface).readPhy(CLIENT_IF, device)
    }

    @Test
    fun clientSetPreferredPhy() {
        val txPhy = 2
        val rxPhy = 1
        val phyOptions = 3

        manager.setPreferredPhy(leConnectionCallback, device, txPhy, rxPhy, phyOptions)
        verify(nativeInterface).setPreferredPhy(CLIENT_IF, device, txPhy, rxPhy, phyOptions)
    }

    @Test
    fun serverReadPhy() {
        manager.readPhy(serverLeConnectionCallback, device)
        verify(nativeInterface).readPhy(SERVER_IF, device)
    }

    @Test
    fun serverSetPreferredPhy() {
        val txPhy = 2
        val rxPhy = 1
        val phyOptions = 3

        manager.setPreferredPhy(serverLeConnectionCallback, device, txPhy, rxPhy, phyOptions)
        verify(nativeInterface).setPreferredPhy(SERVER_IF, device, txPhy, rxPhy, phyOptions)
    }

    companion object {
        private const val TEST_RSSI = 43
        private const val CLIENT_IF = 12
        private const val CLIENT_IF2 = 13
        private const val CLIENT_CONN_ID = 42
        private const val SERVER_IF = 34
        private const val SERVER_CONN_ID = 84

        @JvmStatic
        @Parameters(name = "{0}")
        fun getParams() = FlagsWrapper.progressionOf(Flags.FLAG_GATT_THREAD)
    }
}
