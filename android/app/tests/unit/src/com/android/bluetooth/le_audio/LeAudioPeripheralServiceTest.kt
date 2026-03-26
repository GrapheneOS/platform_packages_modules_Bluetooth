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

package com.android.bluetooth.le_audio

import android.Manifest
import android.app.BroadcastOptions
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeAudioPeripheral
import android.bluetooth.BluetoothProfile
import android.bluetooth.IBluetoothLeAudioPeripheralCallback
import android.content.Intent
import android.media.AudioManager
import android.os.IBinder
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import androidx.test.internal.runner.junit4.AndroidJUnit4ClassRunner
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.mockGetSystemService
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Assert
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.MockitoAnnotations
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_FEATURE)
@Suppress("DEPRECATION")
@SmallTest
@RunWith(AndroidJUnit4ClassRunner::class)
class LeAudioPeripheralServiceTest {

    @get:Rule val setFlagsRule = SetFlagsRule()

    private var adapterService: AdapterService = mock()
    private var nativeInterface: LeAudioPeripheralNativeInterface = mock()
    private var audioManager: AudioManager = mock()
    private val mockPolicyManager: PeripheralPolicyManager = mock()

    private lateinit var service: LeAudioPeripheralService
    private lateinit var testLooper: TestLooper

    private val device1: BluetoothDevice = getTestDevice(0)
    private val device2: BluetoothDevice = getTestDevice(1)

    @Before
    fun setUp() {
        MockitoAnnotations.initMocks(this)
        testLooper = TestLooper()

        // Use the official TestUtil to mock getSystemService on the AdapterService mock.
        // This is the key to solving the ContextWrapper delegation issue for ProfileServices.
        adapterService.mockGetSystemService(audioManager)

        // Now, when the service is created, it will wrap the adapterService. When AudioProxy
        // calls getSystemService on the service, the call will be correctly delegated to our
        // mocked AdapterService, which will now return the mock AudioManager.
        service = LeAudioPeripheralService(adapterService, testLooper.looper, nativeInterface)
    }

    @After
    fun tearDown() {
        service.cleanup()
    }

    @Test
    fun testCreationAndCleanup() {
        Assert.assertNotNull(service)
        // Verify native interface was initialized by the service's init {} block
        verify(nativeInterface).init()

        service.cleanup()
        verify(nativeInterface).cleanup()
    }

    @Test
    fun testGetActiveDevices_returnsDevicesFromPolicyManager() {
        val adapter = android.bluetooth.BluetoothAdapter.getDefaultAdapter()

        doReturn(device1).whenever(mockPolicyManager).activeSinkDevice
        doReturn(device2).whenever(mockPolicyManager).activeSourceDevice

        service.setPolicyManagerForTesting(mockPolicyManager)

        val result = service.getActiveDevices()

        assertThat(service.getActiveDevices()).containsExactly(device1, device2)
    }

    @Test
    fun testGetActiveDevices_filtersNullDevices() {
        val adapter = android.bluetooth.BluetoothAdapter.getDefaultAdapter()

        doReturn(device1).whenever(mockPolicyManager).activeSinkDevice
        doReturn(null).whenever(mockPolicyManager).activeSourceDevice

        service.setPolicyManagerForTesting(mockPolicyManager)

        val result = service.getActiveDevices()

        assertThat(service.getActiveDevices()).containsExactly(device1)
    }

    @Test
    fun testGetActiveDevices_returnsEmptyListWhenNoDevicesActive() {
        doReturn(null).whenever(mockPolicyManager).activeSinkDevice
        doReturn(null).whenever(mockPolicyManager).activeSourceDevice

        service.setPolicyManagerForTesting(mockPolicyManager)

        val result = service.getActiveDevices()

        assertThat(service.getActiveDevices()).isEmpty()
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testGetConnectedDevices_returnsDevicesFromPolicyManager() {
        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(device1 to mutableMapOf())
        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams

        service.setPolicyManagerForTesting(mockPolicyManager)

        assertThat(service.getConnectedDevices()).containsExactly(device1)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testGetDevicesMatchingConnectionStates_filtersByState() {
        // Setup: device1 is connected, device2 is bonded but not connected
        val connectedDevice = device1
        val bondedDevice = device2

        val allBondedDevices = setOf(connectedDevice, bondedDevice)
        doReturn(allBondedDevices).whenever(adapterService).bondedDevices

        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(
                connectedDevice to mutableMapOf()
            )
        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams

        service.setPolicyManagerForTesting(mockPolicyManager)

        // Test cases
        // 1. Requesting only connected devices
        var states = intArrayOf(BluetoothProfile.STATE_CONNECTED)
        var result = service.getDevicesMatchingConnectionStates(states)
        assertThat(result).containsExactly(connectedDevice)

        // 2. Requesting only disconnected devices
        states = intArrayOf(BluetoothProfile.STATE_DISCONNECTED)
        result = service.getDevicesMatchingConnectionStates(states)
        assertThat(result).containsExactly(bondedDevice)

        // 3. Requesting both connected and disconnected devices
        states = intArrayOf(BluetoothProfile.STATE_CONNECTED, BluetoothProfile.STATE_DISCONNECTED)
        result = service.getDevicesMatchingConnectionStates(states)
        assertThat(result.toSet()).isEqualTo(setOf(connectedDevice, bondedDevice))

        // 4. Requesting an intermediate state (e.g., connecting)
        states = intArrayOf(BluetoothProfile.STATE_CONNECTING)
        result = service.getDevicesMatchingConnectionStates(states)
        assertThat(result).isEmpty()

        // 5. Requesting with an empty state array
        states = intArrayOf()
        result = service.getDevicesMatchingConnectionStates(states)
        assertThat(result).isEmpty()
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testGetConnectionState_returnsConnectedWhenDeviceInPeerStreams() {
        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(device1 to mutableMapOf())
        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams

        service.setPolicyManagerForTesting(mockPolicyManager)

        assertThat(service.getConnectionState(device1)).isEqualTo(BluetoothProfile.STATE_CONNECTED)
        assertThat(service.getConnectionState(device2))
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testNotifyStreamTypesChanged_broadcastsToCallbacks() {
        val callback: IBluetoothLeAudioPeripheralCallback = mock()
        val binder: IBinder = mock()
        doReturn(binder).whenever(callback).asBinder()

        service.registerCallback(callback)

        val streamTypes = 0x01
        service.notifyStreamTypesChanged(device1, streamTypes)

        verify(callback).onStreamTypesChanged(device1, streamTypes)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testRegisterCallback_sendsInitialStateToNewlyRegisteredCallback() {
        val callback: IBluetoothLeAudioPeripheralCallback = mock()
        val binder: IBinder = mock()
        doReturn(binder).whenever(callback).asBinder()

        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(device1 to mutableMapOf())
        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams
        val initialStreamTypes = 0x02
        doReturn(initialStreamTypes).whenever(mockPolicyManager).getActiveStreamTypes(device1)

        service.setPolicyManagerForTesting(mockPolicyManager)

        service.registerCallback(callback)

        verify(callback).onStreamTypesChanged(device1, initialStreamTypes)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testRegisterCallback_withMultipleDevices_sendsInitialStateForEach() {
        val callback: IBluetoothLeAudioPeripheralCallback = mock()
        val binder: IBinder = mock()
        doReturn(binder).whenever(callback).asBinder()

        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(
                device1 to mutableMapOf(),
                device2 to mutableMapOf(),
            )
        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams
        val streamTypes1 = 0x02
        val streamTypes2 = 0x04
        doReturn(streamTypes1).whenever(mockPolicyManager).getActiveStreamTypes(device1)
        doReturn(streamTypes2).whenever(mockPolicyManager).getActiveStreamTypes(device2)

        service.setPolicyManagerForTesting(mockPolicyManager)

        service.registerCallback(callback)

        verify(callback).onStreamTypesChanged(device1, streamTypes1)
        verify(callback).onStreamTypesChanged(device2, streamTypes2)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testRegisterCallback_handlesExceptionDuringInitialStateCallback() {
        val callback: IBluetoothLeAudioPeripheralCallback = mock()
        val binder: IBinder = mock()
        doReturn(binder).whenever(callback).asBinder()

        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(
                device1 to mutableMapOf(),
                device2 to mutableMapOf(),
            )
        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams
        val streamTypes1 = 0x02
        val streamTypes2 = 0x04
        doReturn(streamTypes1).whenever(mockPolicyManager).getActiveStreamTypes(device1)
        doReturn(streamTypes2).whenever(mockPolicyManager).getActiveStreamTypes(device2)

        // Mock an exception for the first device
        doThrow(RuntimeException("Mock error"))
            .whenever(callback)
            .onStreamTypesChanged(device1, streamTypes1)

        service.setPolicyManagerForTesting(mockPolicyManager)

        service.registerCallback(callback)

        // Second device's callback should still be called
        verify(callback).onStreamTypesChanged(device1, streamTypes1)
        verify(callback).onStreamTypesChanged(device2, streamTypes2)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onConnectionStateChanged_sendsBroadcastOnConnection() {
        val intentCaptor = argumentCaptor<Intent>()
        val permissionCaptor = argumentCaptor<Array<String>>()
        val peerStreams = mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>()

        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams
        doAnswer {
                peerStreams[device1] = mutableMapOf()
                Unit
            }
            .whenever(mockPolicyManager)
            .handleDeviceConnected(device1)
        service.setPolicyManagerForTesting(mockPolicyManager)

        // When
        service.onConnectionStateChanged(
            device1,
            1, /* LeAudioPeripheralNativeCallback.CONNECTION_STATE_CONNECTED */
        )

        // Then
        verify(adapterService)
            .sendBroadcastMultiplePermissions(
                intentCaptor.capture(),
                permissionCaptor.capture(),
                anyOrNull<BroadcastOptions>(),
            )

        val intent = intentCaptor.firstValue
        assertThat(intent.action)
            .isEqualTo(BluetoothLeAudioPeripheral.ACTION_CONNECTION_STATE_CHANGED)
        assertThat(
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
            )
            .isEqualTo(device1)
        assertThat(intent.getIntExtra(BluetoothProfile.EXTRA_STATE, -1))
            .isEqualTo(BluetoothProfile.STATE_CONNECTED)
        assertThat(intent.getIntExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, -1))
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
        assertThat(permissionCaptor.firstValue)
            .asList()
            .containsExactly(
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_PRIVILEGED,
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onConnectionStateChanged_sendsBroadcastOnDisconnection() {
        val intentCaptor = argumentCaptor<Intent>()
        val permissionCaptor = argumentCaptor<Array<String>>()
        val peerStreams =
            mutableMapOf<BluetoothDevice, MutableMap<Int, LeAudioStream>>(device1 to mutableMapOf())

        doReturn(peerStreams).whenever(mockPolicyManager).peerStreams
        doAnswer {
                peerStreams.remove(device1)
                Unit
            }
            .whenever(mockPolicyManager)
            .handleDeviceDisconnected(device1)
        service.setPolicyManagerForTesting(mockPolicyManager)

        // When
        service.onConnectionStateChanged(
            device1,
            0, /* LeAudioPeripheralNativeCallback.CONNECTION_STATE_DISCONNECTED */
        )

        // Then
        verify(adapterService)
            .sendBroadcastMultiplePermissions(
                intentCaptor.capture(),
                permissionCaptor.capture(),
                anyOrNull<BroadcastOptions>(),
            )

        val intent = intentCaptor.firstValue
        assertThat(intent.action)
            .isEqualTo(BluetoothLeAudioPeripheral.ACTION_CONNECTION_STATE_CHANGED)
        assertThat(
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
            )
            .isEqualTo(device1)
        assertThat(intent.getIntExtra(BluetoothProfile.EXTRA_STATE, -1))
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
        assertThat(intent.getIntExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, -1))
            .isEqualTo(BluetoothProfile.STATE_CONNECTED)
        assertThat(permissionCaptor.firstValue)
            .asList()
            .containsExactly(
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_PRIVILEGED,
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testOnStreamStopped_callsAudioProxyBeforePolicyManager() {
        val mockAudioProxy: AudioProxy = mock()
        service.setAudioProxyForTesting(mockAudioProxy)
        service.setPolicyManagerForTesting(mockPolicyManager)

        service.onStreamStopped(device1, 1)

        val inOrder = org.mockito.kotlin.inOrder(mockAudioProxy, mockPolicyManager)
        inOrder.verify(mockAudioProxy).onStreamStopped(device1, 1)
        inOrder.verify(mockPolicyManager).onStreamStopped(device1, 1)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testOnDeviceRemoved_delegatesToPolicyManager() {
        service.setPolicyManagerForTesting(mockPolicyManager)

        service.onDeviceRemoved(device1)

        verify(mockPolicyManager).handleDeviceRemoved(device1)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testOnRestoreAvailableAudioContexts_delegatesToPolicyManager() {
        service.setPolicyManagerForTesting(mockPolicyManager)
        val sinkContext = 0x0004 // MEDIA
        val sourceContext = 0x0004

        service.onRestoreAvailableAudioContexts(device1, sinkContext, sourceContext)

        verify(mockPolicyManager).initStreamTypesEnabled(eq(device1), any())
    }
}
