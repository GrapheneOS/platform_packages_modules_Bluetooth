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

import android.content.Context
import android.media.AudioDeviceCallback
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.BluetoothProfileConnectionInfo
import android.media.HwAudioSource
import android.os.Handler
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestLooper
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mockGetSystemService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import org.junit.After
import org.junit.Assert
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentCaptor
import org.mockito.Captor
import org.mockito.Mock
import org.mockito.Mockito.any
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

@EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_FEATURE)
@SmallTest
@RunWith(BluetoothTestRunner::class)
class AudioProxyTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var context: Context
    @Mock private lateinit var audioManager: AudioManager
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var policyManager: PeripheralPolicyManager
    @Mock private lateinit var mockPlaybackDeviceInfo: AudioDeviceInfo
    @Mock private lateinit var mockRecordingDeviceInfo: AudioDeviceInfo
    @Mock private lateinit var mockHwAudioSource: HwAudioSource
    @Mock private lateinit var mockBuiltInMicDeviceInfo: AudioDeviceInfo

    @Captor private lateinit var deviceCallbackCaptor: ArgumentCaptor<AudioDeviceCallback>

    private val device = getTestDevice(0)

    private lateinit var audioProxy: AudioProxyTestable
    private lateinit var testLooper: TestLooper

    // Test subclass to allow injection of mocks
    inner class AudioProxyTestable(
        context: Context,
        handler: Handler,
        adapterService: AdapterService,
        policyManager: PeripheralPolicyManager,
    ) : AudioProxy(context, handler, adapterService, policyManager) {
        override fun createHwAudioSource(
            deviceInfo: AudioDeviceInfo,
            isPlayback: Boolean,
        ): HwAudioSource {
            return mockHwAudioSource
        }
    }

    @Before
    fun setUp() {
        context.mockGetSystemService(audioManager)
        testLooper = TestLooper()
        audioProxy =
            AudioProxyTestable(context, Handler(testLooper.looper), adapterService, policyManager)
        audioProxy.init()

        // Capture the callback to simulate device additions
        verify(audioManager)
            .registerAudioDeviceCallback(deviceCallbackCaptor.capture(), (any(Handler::class.java)))

        doReturn(device).whenever(adapterService).getDeviceFromByte(any())

        // Setup mock audio devices
        doReturn(AudioDeviceInfo.TYPE_BLE_HEADSET).whenever(mockPlaybackDeviceInfo).type
        doReturn(device.address).whenever(mockPlaybackDeviceInfo).address
        doReturn(true).whenever(mockPlaybackDeviceInfo).isSource
        doReturn(false).whenever(mockPlaybackDeviceInfo).isSink

        doReturn(AudioDeviceInfo.TYPE_BLE_HEADSET).whenever(mockRecordingDeviceInfo).type
        doReturn(device.address).whenever(mockRecordingDeviceInfo).address
        doReturn(false).whenever(mockRecordingDeviceInfo).isSource
        doReturn(true).whenever(mockRecordingDeviceInfo).isSink

        // Stub the fallback path for microphone discovery
        doReturn(arrayOf(mockBuiltInMicDeviceInfo))
            .whenever(audioManager)
            .getDevices(AudioManager.GET_DEVICES_INPUTS)
        doReturn(AudioDeviceInfo.TYPE_BUILTIN_MIC).whenever(mockBuiltInMicDeviceInfo).type
    }

    @After
    fun tearDown() {
        audioProxy.cleanup()
    }

    @Test
    fun testCreation() {
        Assert.assertNotNull(audioProxy)
        verify(audioManager)
            .registerAudioDeviceCallback(
                any(AudioDeviceCallback::class.java),
                any(Handler::class.java),
            )
    }

    @Test
    fun testOnDeviceAdded_forPlayback_createsHwAudioSource() {
        doReturn(device).whenever(policyManager).activeSinkDevice
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockPlaybackDeviceInfo))
        testLooper.dispatchAll()

        // Verify player is created but not started (rendezvous not complete)
        verify(mockHwAudioSource, never()).start()
    }

    @Test
    fun testOnDeviceAdded_forRecording_createsHwAudioSource() {
        doReturn(device).whenever(policyManager).activeSourceDevice
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockRecordingDeviceInfo))
        testLooper.dispatchAll()

        // Verify player is created but not started (rendezvous not complete)
        verify(mockHwAudioSource, never()).start()
    }

    @Test
    fun testRendezvous_Playback_StreamReadyFirst() {
        doReturn(device).whenever(policyManager).activeSinkDevice

        // Action 1: Stream becomes ready
        audioProxy.onSinkStreamReady(device)
        testLooper.dispatchAll()
        verify(mockHwAudioSource, never()).start()

        // Action 2: Audio device is added
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockPlaybackDeviceInfo))
        testLooper.dispatchAll()

        // Verification: Player is now started
        verify(mockHwAudioSource).start()
    }

    @Test
    fun testRendezvous_Recording_StreamReadyFirst() {
        doReturn(device).whenever(policyManager).activeSourceDevice

        // Action 1: Stream becomes ready
        audioProxy.onSourceStreamReady(device)
        testLooper.dispatchAll()
        verify(mockHwAudioSource, never()).start()

        // Action 2: Audio device is added
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockRecordingDeviceInfo))
        testLooper.dispatchAll()

        // Verification: Recorder is now started
        verify(mockHwAudioSource).start()
    }

    @Captor
    private lateinit var connectionInfoCaptor: ArgumentCaptor<BluetoothProfileConnectionInfo>

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onAudioDeviceAdded_whenDeviceIsNotActiveSink_deactivatesDevice() {
        // This can happen after BT stack crash. Audio FW might think device is still active.
        doReturn(null).whenever(policyManager).activeSinkDevice

        // Action: Audio device is added
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockPlaybackDeviceInfo))
        testLooper.dispatchAll()

        // Verification: The device is deactivated
        verify(audioManager)
            .handleBluetoothActiveDeviceChanged(
                eq(null),
                eq(device),
                connectionInfoCaptor.capture(),
            )
        Assert.assertEquals(false, connectionInfoCaptor.value.isLeOutput)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onAudioDeviceAdded_whenDeviceIsNotActiveSource_deactivatesDevice() {
        // This can happen after BT stack crash. Audio FW might think device is still active.
        doReturn(null).whenever(policyManager).activeSourceDevice

        // Action: Audio device is added
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockRecordingDeviceInfo))
        testLooper.dispatchAll()

        // Verification: The device is deactivated
        verify(audioManager)
            .handleBluetoothActiveDeviceChanged(
                eq(null),
                eq(device),
                connectionInfoCaptor.capture(),
            )
        Assert.assertEquals(true, connectionInfoCaptor.value.isLeOutput)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onAudioDeviceAdded_whenDeviceSupportsLeAudio_doesNotDeactivateDevice() {
        doReturn(null).whenever(policyManager).activeSinkDevice
        val mockLeAudioService = mock<LeAudioService>()
        doReturn(1).whenever(mockLeAudioService).getGroupId(device)
        doReturn(java.util.Optional.of(mockLeAudioService)).whenever(adapterService).leAudioService

        // Action: Audio device is added
        deviceCallbackCaptor.value.onAudioDevicesAdded(arrayOf(mockPlaybackDeviceInfo))
        testLooper.dispatchAll()

        // Verification: The device is not deactivated
        verify(audioManager, never()).handleBluetoothActiveDeviceChanged(any(), any(), any())
    }
}
