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
import android.bluetooth.BluetoothUuid
import android.companion.CompanionDeviceManager
import android.content.pm.PackageManager
import androidx.test.filters.SmallTest
import com.android.bluetooth.BluetoothDeviceEventLogger
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils
import com.android.bluetooth.Util
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.Arrays
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.Mock
import org.mockito.Mockito.clearInvocations
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.never
import org.mockito.Mockito.timeout
import org.mockito.Mockito.verifyNoMoreInteractions
import org.mockito.kotlin.any
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import org.mockito.kotlin.isNull
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class ServiceDiscoveryTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var nativeInterface: AdapterNativeInterface
    @Mock private lateinit var bondingLogger: BluetoothDeviceEventLogger
    @Mock private lateinit var packageManager: PackageManager

    private lateinit var remoteDevices: RemoteDevices
    private lateinit var serviceDiscovery: ServiceDiscovery
    private lateinit var testLooper: TestLooper

    private val device: BluetoothDevice = TestUtils.getTestDevice(43)

    @Before
    fun setUp() {
        testLooper = TestLooper()

        TestUtils.mockGetBluetoothManager(adapterService)
        TestUtils.mockGetSystemService(adapterService, CompanionDeviceManager::class.java)
        doReturn(packageManager).whenever(adapterService).packageManager
        doReturn(nativeInterface).whenever(adapterService).native
        doReturn(bondingLogger).whenever(adapterService).getBondingLogger()

        remoteDevices = RemoteDevices(adapterService, testLooper.looper)
        serviceDiscovery = ServiceDiscovery(adapterService, remoteDevices, testLooper.looper)
        doReturn(serviceDiscovery).whenever(adapterService).serviceDiscovery
    }

    @After
    fun tearDown() {
        serviceDiscovery.cleanup()
    }

    @Test
    fun testTriggerUuidNotification() {
        // Make sure that the device is in the remote devices list
        remoteDevices.addDeviceProperties(
            Util.getBytesFromAddress(device.address),
            device.addressType,
        )

        clearInvocations(adapterService)

        // Trigger the UUID notification
        serviceDiscovery.triggerUuidNotification(device)

        val msg = testLooper.nextMessage()
        assertThat(msg).isNotNull()

        // Verify that executing that message results in a direct call to deviceUuidsUpdated
        msg.target.dispatchMessage(msg)
        verify(adapterService).deviceUuidsUpdated(argThat { d -> d == device }, isNull(), eq(true))
        verifyNoMoreInteractions(adapterService)
    }

    @Test
    fun devicePropertyChangedCallback_withUuids_doesNotCallUuidsUpdatedTwice() {
        val serviceDiscoveryTimeoutMs =
            ServiceDiscovery.SERVICE_DISCOVERY_TIMEOUT.inWholeMilliseconds

        // Call fetchUuids to queue a timeout message.
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface).getRemoteServices(any(), anyInt())

        // Simulate devicePropertyChangedCallback from native stack.
        val address = Util.getBytesFromAddress(device.address)
        val types = intArrayOf(AbstractionLayer.BT_PROPERTY_UUIDS)
        val sampleUuids = arrayOf(BluetoothUuid.A2DP_SINK)
        val values = arrayOf(Util.uuidsToByteArray(sampleUuids))
        remoteDevices.devicePropertyChangedCallback(address, device.addressType, types, values)

        // Process the UUID update message.
        val msg = testLooper.nextMessage()
        assertThat(msg).isNotNull()
        msg.target.dispatchMessage(msg)

        // Verify deviceUuidsUpdated is called only once.
        verify(adapterService, timeout(serviceDiscoveryTimeoutMs).times(1))
            .deviceUuidsUpdated(
                argThat { d -> d == device },
                argThat { uuids -> Arrays.equals(uuids, sampleUuids) },
                eq(true),
            )
    }

    @Test
    fun devicePropertyChangedCallback_withoutUuids_callsUuidsUpdatedOnTimeout() {
        val serviceDiscoveryTimeoutMs =
            ServiceDiscovery.SERVICE_DISCOVERY_TIMEOUT.inWholeMilliseconds

        // Call fetchUuids to queue a timeout message.
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface).getRemoteServices(any(), anyInt())

        testLooper.moveTimeForward(serviceDiscoveryTimeoutMs)

        // Process the UUID update message.
        val msg = testLooper.nextMessage()
        assertThat(msg).isNotNull()
        msg.target.dispatchMessage(msg)

        // Verify deviceUuidsUpdated is called only once.
        verify(adapterService, timeout(serviceDiscoveryTimeoutMs).times(1))
            .deviceUuidsUpdated(argThat { d -> d == device }, isNull(), eq(false))
    }

    @Test
    fun testFetchUuids_skipsDiscoveryIfTimeoutMessageExists() {
        // First call to fetchUuids should start discovery and queue a timeout message
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)

        // Verify that getRemoteServices is called
        verify(nativeInterface)
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )

        // Second call should not start another discovery because a timeout message is pending
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)

        // Verify that getRemoteServices is not called a second time
        verify(nativeInterface).getRemoteServices(any<BluetoothDevice>(), anyInt())
    }

    @Test
    fun notifyUuids_whenDevicePropertiesNull_removesPendingDevice() {
        // Start discovery to add device to pendingDevices
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface)
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )

        // Clear device properties to simulate eviction from cache
        remoteDevices.reset()

        // Call notifyUuids directly with null device properties
        serviceDiscovery.notifyUuids(device, true)

        // Verify that a subsequent fetchUuids is not blocked by pendingDevices
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface, org.mockito.Mockito.times(2))
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )
    }

    @Test
    fun serviceDiscoveryTimeout_whenDevicePropertiesNull_removesPendingDevice() {
        val serviceDiscoveryTimeoutMs =
            ServiceDiscovery.SERVICE_DISCOVERY_TIMEOUT.inWholeMilliseconds

        // Start discovery to add device to pendingDevices
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface)
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )

        // Clear device properties to simulate eviction from cache before timeout fires
        remoteDevices.reset()

        // Advance time to fire the timeout message
        testLooper.moveTimeForward(serviceDiscoveryTimeoutMs)
        val msg = testLooper.nextMessage()
        assertThat(msg).isNotNull()
        msg.target.dispatchMessage(msg)

        // Verify deviceUuidsUpdated was not called since deviceProperties was null
        verify(adapterService, org.mockito.Mockito.never()).deviceUuidsUpdated(any(), any(), any())

        // Verify that a subsequent fetchUuids is not blocked and triggers discovery
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface, org.mockito.Mockito.times(2))
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )
    }

    @Test
    fun notifyUuids_withNonCanonicalDevice_cancelsTimeoutMessage() {
        val serviceDiscoveryTimeoutMs =
            ServiceDiscovery.SERVICE_DISCOVERY_TIMEOUT.inWholeMilliseconds

        // Start discovery to add device to pendingDevices and queue a timeout message.
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface)
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )

        // Create a non-canonical device reference with the same address.
        val nonCanonicalDevice = TestUtils.getTestDevice(device.address)
        val canonicalDevice = remoteDevices.getDeviceProperties(device)!!.device
        assertThat(nonCanonicalDevice).isNotSameInstanceAs(canonicalDevice)

        clearInvocations(adapterService)

        // Call notifyUuids with the non-canonical device.
        serviceDiscovery.notifyUuids(nonCanonicalDevice, true)

        // Verify deviceUuidsUpdated was called with canonicalDevice and success = true.
        verify(adapterService).deviceUuidsUpdated(eq(canonicalDevice), isNull(), eq(true))

        // Advance time past the timeout.
        testLooper.moveTimeForward(serviceDiscoveryTimeoutMs)

        // Ensure timeout message was cancelled and not dispatched.
        val msg = testLooper.nextMessage()
        assertThat(msg).isNull()

        // Verify deviceUuidsUpdated was not called again with timeout failure (success = false).
        verifyNoMoreInteractions(adapterService)
    }

    @Test
    fun notifyUuids_whenNotPending_doesNotCallDeviceUuidsUpdated() {
        // Make sure device properties exist
        remoteDevices.addDeviceProperties(
            Util.getBytesFromAddress(device.address),
            device.addressType,
        )
        clearInvocations(adapterService)

        // Call notifyUuids directly without fetchUuids (device is not pending)
        serviceDiscovery.notifyUuids(device, false)

        // Verify deviceUuidsUpdated is not called
        verify(adapterService, never()).deviceUuidsUpdated(any(), any(), any())
    }

    @Test
    fun serviceDiscoveryTimeout_afterSuccessfulNotifyUuids_doesNotCallUuidsUpdatedAgain() {
        // Start discovery to add device to pendingDevices
        serviceDiscovery.fetchUuids(device, BluetoothDevice.TRANSPORT_AUTO)
        verify(nativeInterface)
            .getRemoteServices(
                argThat { d -> d.address == device.address },
                eq(BluetoothDevice.TRANSPORT_AUTO),
            )

        // Simulate successful discovery
        serviceDiscovery.notifyUuids(device, true)
        verify(adapterService).deviceUuidsUpdated(argThat { d -> d == device }, isNull(), eq(true))

        clearInvocations(adapterService)

        // Simulate a delayed timeout firing after discovery was already completed
        serviceDiscovery.notifyUuids(device, false)

        // Verify deviceUuidsUpdated is not called again
        verifyNoMoreInteractions(adapterService)
    }
}
