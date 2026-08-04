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
import android.bluetooth.BluetoothDevice.DEVICE_TYPE_LE
import android.bluetooth.BluetoothManager
import android.companion.CompanionDeviceManager
import android.content.pm.PackageManager
import android.os.HandlerThread
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.MediumTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.Util
import com.android.bluetooth.mockBluetoothManager
import com.android.bluetooth.mockGetSystemService
import com.android.bluetooth.mockPackageManager
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FlagsWrapper
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.doCallRealMethod
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever
import platform.test.runner.parameterized.Parameters

/** Test cases for [AdapterProperties]. */
@MediumTest
@RunWith(BluetoothTestRunner::class)
class AdapterPropertiesTest(flags: FlagsWrapper) {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var packageManager: PackageManager
    @Mock private lateinit var nativeInterface: AdapterNativeInterface

    private lateinit var adapterProperties: AdapterProperties
    private lateinit var remoteDevices: RemoteDevices
    private lateinit var handlerThread: HandlerThread

    @Before
    fun setUp() {
        doReturn(nativeInterface).whenever(adapterService).native
        handlerThread = HandlerThread("RemoteDevicesTestHandlerThread")
        handlerThread.start()

        adapterService.mockBluetoothManager()
        adapterService.mockGetSystemService<CompanionDeviceManager>()
        adapterService.mockPackageManager(packageManager)
        doCallRealMethod().whenever(adapterService).getBrEdrAddress(any<BluetoothDevice>())
        doCallRealMethod().whenever(adapterService).getBrEdrAddress(any<String>())
        doReturn(Util.getAddressStringFromByte(TEST_BT_ADDR_BYTES))
            .whenever(adapterService)
            .getIdentityAddress(Util.getAddressStringFromByte(TEST_BT_ADDR_BYTES))
        doReturn(Util.getAddressStringFromByte(TEST_BT_ADDR_BYTES))
            .whenever(adapterService)
            .getIdentityAddress(Util.getAddressStringFromByte(TEST_BT_ADDR_BYTES_2))
        doReturn(AbstractionLayer.BT_STATUS_SUCCESS)
            .whenever(nativeInterface)
            .removeBond(any<BluetoothDevice>())

        remoteDevices = RemoteDevices(adapterService, handlerThread.looper)
        verify(adapterService).getSystemService(BluetoothManager::class.java)

        remoteDevices.reset()

        doReturn(handlerThread.looper).whenever(adapterService).mainLooper
        doReturn(InstrumentationRegistry.getInstrumentation().context.resources)
            .whenever(adapterService)
            .resources

        // Must be called to initialize services
        adapterProperties = AdapterProperties(adapterService, remoteDevices, handlerThread.looper)
        adapterProperties.init()
    }

    @Test
    fun testCleanupPrevBondRecordsFor() {
        remoteDevices.reset()
        remoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES).setDeviceType(DEVICE_TYPE_LE)
        remoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES_2).setDeviceType(DEVICE_TYPE_LE)
        val device1 = remoteDevices.getDevice(TEST_BT_ADDR_BYTES)
        val device2 = remoteDevices.getDevice(TEST_BT_ADDR_BYTES_2)

        // Bond record for device1 should be deleted when pairing with device2
        // as they are same device (have same identity address)
        adapterProperties.onBondStateChanged(device1, BluetoothDevice.BOND_BONDED)
        adapterProperties.onBondStateChanged(device2, BluetoothDevice.BOND_BONDED)
        assertThat(adapterProperties.getBondedDevices()).containsExactly(device2)
    }

    @Test
    fun testSetDiscoverableTimeout_differentValue_callsNative() {
        val timeout = 120
        doReturn(true)
            .whenever(nativeInterface)
            .setAdapterProperty(
                eq(AbstractionLayer.BT_PROPERTY_ADAPTER_DISCOVERABLE_TIMEOUT),
                any(),
            )

        assertThat(adapterProperties.setDiscoverableTimeout(timeout)).isTrue()
        verify(nativeInterface)
            .setAdapterProperty(
                eq(AbstractionLayer.BT_PROPERTY_ADAPTER_DISCOVERABLE_TIMEOUT),
                eq(Util.intToByteArray(timeout)),
            )
    }

    @Test
    fun testSetDiscoverableTimeout_sameValue_doesNotCallNative() {
        assertThat(adapterProperties.setDiscoverableTimeout(adapterProperties.discoverableTimeout))
            .isTrue()
        verify(nativeInterface, never())
            .setAdapterProperty(
                eq(AbstractionLayer.BT_PROPERTY_ADAPTER_DISCOVERABLE_TIMEOUT),
                any(),
            )
    }

    companion object {
        private val TEST_BT_ADDR_BYTES = byteArrayOf(0, 11, 22, 33, 44, 55)
        private val TEST_BT_ADDR_BYTES_2 = byteArrayOf(0, 11, 22, 33, 44, 66)

        @JvmStatic @Parameters(name = "{0}") fun getParams() = FlagsWrapper.progressionOf()
    }
}
