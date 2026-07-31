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

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeAudio.CONTEXT_TYPE_CONVERSATIONAL
import android.bluetooth.BluetoothLeAudio.CONTEXT_TYPE_GAME
import android.bluetooth.BluetoothLeAudio.CONTEXT_TYPE_MEDIA
import android.bluetooth.BluetoothLeAudio.CONTEXT_TYPE_RINGTONE
import android.bluetooth.BluetoothLeAudioPeripheral
import android.media.AudioAttributes
import android.os.Handler
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestLooper
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import org.junit.After
import org.junit.Assert
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.whenever

@EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_FEATURE)
@SmallTest
@RunWith(BluetoothTestRunner::class)
class PeripheralPolicyManagerTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var service: LeAudioPeripheralService
    @Mock private lateinit var nativeInterface: LeAudioPeripheralNativeInterface
    @Mock private lateinit var adapterService: AdapterService

    private val device1 = getTestDevice(0)
    private val device2 = getTestDevice(5)

    private lateinit var policyManager: PeripheralPolicyManager
    private lateinit var testLooper: TestLooper

    @Before
    fun setUp() {
        testLooper = TestLooper()
        policyManager =
            PeripheralPolicyManager(
                service,
                nativeInterface,
                Handler(testLooper.looper),
                adapterService,
            )

        // Mock the side effect of service calls to update the policy manager's state
        doAnswer { invocation ->
                val device = invocation.getArgument(0, BluetoothDevice::class.java)
                policyManager.activeSinkDevice = device
                null // doAnswer requires a return value
            }
            .whenever(service)
            .updateActiveSinkDevice(any(), any())

        doAnswer { invocation ->
                val device = invocation.getArgument(0, BluetoothDevice::class.java)
                policyManager.activeSourceDevice = device
                null // doAnswer requires a return value
            }
            .whenever(service)
            .updateActiveSourceDevice(any(), any())
    }

    @After
    fun tearDown() {
        // No-op
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testInitStreamTypesEnabled() {
        policyManager.initStreamTypesEnabled(device1, BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA)
        Assert.assertEquals(
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            policyManager.getEnabledStreamTypes(device1),
        )
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testHandleDeviceDisconnected_nonBonded_removesAllowedStreamTypes() {
        doReturn(BluetoothDevice.BOND_NONE).whenever(adapterService).getBondState(device1)
        policyManager.setStreamTypesEnabled(
            device1,
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            true,
        )

        policyManager.handleDeviceDisconnected(device1)

        Assert.assertEquals(
            policyManager.getEnabledStreamTypes(device1),
            BluetoothLeAudioPeripheral.STREAM_TYPE_CALL or
                BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA or
                BluetoothLeAudioPeripheral.STREAM_TYPE_GAME or
                BluetoothLeAudioPeripheral.STREAM_TYPE_VOICE_ASSISTANT or
                BluetoothLeAudioPeripheral.STREAM_TYPE_RECORDING,
        )
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testHandleDeviceDisconnected_bonded_doesNotRemoveAllowedStreamTypes() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        policyManager.initStreamTypesEnabled(device1, BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA)

        policyManager.handleDeviceDisconnected(device1)

        Assert.assertEquals(
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            policyManager.getEnabledStreamTypes(device1),
        )
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testHandleDeviceRemoved_removesAllowedStreamTypes() {
        policyManager.setStreamTypesEnabled(
            device1,
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            true,
        )

        policyManager.handleDeviceRemoved(device1)

        Assert.assertEquals(
            policyManager.getEnabledStreamTypes(device1),
            BluetoothLeAudioPeripheral.STREAM_TYPE_CALL or
                BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA or
                BluetoothLeAudioPeripheral.STREAM_TYPE_GAME or
                BluetoothLeAudioPeripheral.STREAM_TYPE_VOICE_ASSISTANT or
                BluetoothLeAudioPeripheral.STREAM_TYPE_RECORDING,
        )
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testContextToStreamType() {
        Assert.assertEquals(
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            PeripheralPolicyManager.contextToStreamType(CONTEXT_TYPE_MEDIA),
        )
        Assert.assertEquals(
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA or
                BluetoothLeAudioPeripheral.STREAM_TYPE_CALL,
            PeripheralPolicyManager.contextToStreamType(
                CONTEXT_TYPE_MEDIA or CONTEXT_TYPE_CONVERSATIONAL
            ),
        )
    }

    @Test
    fun testCreation() {
        Assert.assertNotNull(policyManager)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testSetStreamTypesEnabled_updatesNative() {
        // Disable all stream types
        policyManager.setStreamTypesEnabled(
            device1,
            BluetoothLeAudioPeripheral.STREAM_TYPE_CALL or
                BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA or
                BluetoothLeAudioPeripheral.STREAM_TYPE_GAME or
                BluetoothLeAudioPeripheral.STREAM_TYPE_VOICE_ASSISTANT or
                BluetoothLeAudioPeripheral.STREAM_TYPE_RECORDING,
            false,
        )

        // Verify native receives 0 context mask
        verify(nativeInterface).setAvailableAudioContexts(device1, 0)

        // Enable just GAME
        policyManager.setStreamTypesEnabled(
            device1,
            BluetoothLeAudioPeripheral.STREAM_TYPE_GAME,
            true,
        )

        // Verify native receives just the GAME context type bit
        verify(nativeInterface).setAvailableAudioContexts(device1, CONTEXT_TYPE_GAME)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testStreamRequest_whenTypeDisabled_isRejected() {
        // Disable MEDIA stream type
        policyManager.setStreamTypesEnabled(
            device1,
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            false,
        )

        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                )
            )

        // Pre-condition: No active device
        Assert.assertNull(policyManager.activeSinkDevice)

        // Action: Request a stream
        policyManager.onStreamEnableRequest(device1, requests)
        testLooper.dispatchAll()

        // Verification: It should be rejected
        verify(nativeInterface).confirmStreamStartRequest(device1, false)
        Assert.assertNull(policyManager.activeSinkDevice)
    }

    @Test
    fun testSinkStreamRequest_firstDevice_isApproved() {
        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                )
            )

        // Pre-condition: No active device
        Assert.assertNull(policyManager.activeSinkDevice)

        // Action: Request a stream
        policyManager.onStreamEnableRequest(device1, requests)
        testLooper.dispatchAll()

        // Verification
        verify(nativeInterface).confirmStreamStartRequest(device1, true)
        verify(service).updateActiveSinkDevice(device1, null)
        Assert.assertEquals(device1, policyManager.activeSinkDevice)
    }

    @Test
    fun testStreamRequest_lowerPriority_isRejected() {
        // Setup: device1 has an active high-priority call
        val highPriorityRequests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_CONVERSATIONAL,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                )
            )
        policyManager.onStreamEnableRequest(device1, highPriorityRequests)
        policyManager.onStreamStarted(device1, 1, CONTEXT_TYPE_CONVERSATIONAL)
        testLooper.dispatchAll()
        verify(service).updateActiveSinkDevice(device1, null)
        Assert.assertEquals(device1, policyManager.activeSinkDevice)

        // Action: device2 requests a lower-priority media stream
        val lowPriorityRequests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 48000,
                )
            )
        policyManager.onStreamEnableRequest(device2, lowPriorityRequests)
        testLooper.dispatchAll()

        // Verification: Request from device2 is rejected
        verify(nativeInterface).confirmStreamStartRequest(device2, false)
        verify(service, never()).updateActiveSinkDevice(device2, device1)
        Assert.assertEquals(device1, policyManager.activeSinkDevice)
    }

    @Test
    fun testStreamRequest_higherPriority_preemptsActiveStream() {
        // Setup: device1 has an active low-priority media stream
        val lowPriorityRequests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 48000,
                )
            )
        policyManager.onStreamEnableRequest(device1, lowPriorityRequests)
        policyManager.onStreamStarted(device1, 1, CONTEXT_TYPE_MEDIA)
        testLooper.dispatchAll()
        verify(service).updateActiveSinkDevice(device1, null)
        Assert.assertEquals(device1, policyManager.activeSinkDevice)

        // Action: device2 requests a higher-priority call
        val highPriorityRequests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 2,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_CONVERSATIONAL,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                )
            )
        policyManager.onStreamEnableRequest(device2, highPriorityRequests)
        testLooper.dispatchAll()

        // Verification: The old stream is stopped, the new stream is approved,
        // and the active device is switched.
        val inOrder = inOrder(nativeInterface, service)
        inOrder.verify(nativeInterface).stopStream(device1, 1)
        inOrder.verify(service).updateActiveSinkDevice(device2, device1)
        inOrder.verify(nativeInterface).confirmStreamStartRequest(device2, true)

        Assert.assertEquals(device2, policyManager.activeSinkDevice)
    }

    @Test
    fun testStreamRequest_bidirectional_updatesBothDevices() {
        // 1. Start a SINK stream
        val sinkRequest =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 48000,
                )
            )
        policyManager.onStreamEnableRequest(device1, sinkRequest)
        testLooper.dispatchAll()
        verify(service).updateActiveSinkDevice(device1, null)
        Assert.assertEquals(device1, policyManager.activeSinkDevice)
        Assert.assertNull(policyManager.activeSourceDevice)

        // 2. Add a SOURCE stream to the same device
        val sourceRequest =
            listOf(
                StreamStartRequestInfo(
                    streamId = 2,
                    direction = StreamDirection.SOURCE,
                    audioContextType = CONTEXT_TYPE_CONVERSATIONAL,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                )
            )
        policyManager.onStreamEnableRequest(device1, sourceRequest)
        testLooper.dispatchAll()

        // Verification: The source device is activated, sink device is unchanged
        verify(service).updateActiveSourceDevice(device1, null)
        Assert.assertEquals(device1, policyManager.activeSourceDevice)
        Assert.assertEquals(device1, policyManager.activeSinkDevice)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testHandleDeviceConnected_addsDeviceToPeerStreams() {
        policyManager.handleDeviceConnected(device1)
        Assert.assertTrue(policyManager.peerStreams.containsKey(device1))
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testHandleDeviceDisconnected_removesDeviceAndClearsActive() {
        policyManager.handleDeviceConnected(device1)
        policyManager.activeSinkDevice = device1
        policyManager.activeSourceDevice = device1

        policyManager.handleDeviceDisconnected(device1)

        Assert.assertFalse(policyManager.peerStreams.containsKey(device1))
        Assert.assertNull(policyManager.activeSinkDevice)
        Assert.assertNull(policyManager.activeSourceDevice)
        verify(service).updateActiveSinkDevice(null, device1)
        verify(service).updateActiveSourceDevice(null, device1)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun testActiveStreamReporting_notifiesOnStartAndStop() {
        // Setup a stream request
        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 48000,
                )
            )
        policyManager.onStreamEnableRequest(device1, requests)

        // Start the stream
        policyManager.onStreamStarted(device1, 1, CONTEXT_TYPE_MEDIA)

        // Verify notification
        verify(service)
            .notifyStreamTypesChanged(device1, BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA)

        // Stop the stream
        policyManager.onStreamStopped(device1, 1)

        // Verify notification of 0 (no more active streams) and removal
        verify(service).notifyStreamTypesChanged(device1, 0)
        Assert.assertFalse(policyManager.peerStreams[device1]?.containsKey(1) ?: false)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onStreamMetadataUpdated_updatesContextAndNotifiesService() {
        // Setup: device1 has an active stream with GAME context
        val streamId = 1
        val stream = LeAudioStream(device1, streamId, StreamDirection.SINK, CONTEXT_TYPE_GAME)
        stream.processEvent(StreamEvent.EnableRequested)
        stream.processEvent(StreamEvent.StreamStarted)
        policyManager.peerStreams[device1] = mutableMapOf(streamId to stream)

        // Action: Metadata is updated to MEDIA context
        val newContext = CONTEXT_TYPE_MEDIA
        policyManager.onStreamMetadataUpdated(device1, streamId, newContext)

        // Verification: Stream context is updated
        val updatedStream = policyManager.peerStreams[device1]?.get(streamId)
        Assert.assertNotNull(updatedStream)
        Assert.assertEquals(newContext, updatedStream?.audioContextType)

        // Verification: Service is notified of the new active stream type
        verify(service)
            .notifyStreamTypesChanged(device1, BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_PERIPHERAL_API_IMPL_IMPROVEMENT)
    fun onStreamMetadataUpdated_withDisallowedType_stopsStream() {
        // Setup: device1 has an active stream
        val streamId = 1
        val stream = LeAudioStream(device1, streamId, StreamDirection.SINK, CONTEXT_TYPE_GAME)
        stream.processEvent(StreamEvent.EnableRequested)
        stream.processEvent(StreamEvent.StreamStarted)
        policyManager.peerStreams[device1] = mutableMapOf(streamId to stream)

        // Disable MEDIA stream type for the device
        policyManager.setStreamTypesEnabled(
            device1,
            BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA,
            false,
        )

        // Action: Metadata is updated to MEDIA context, which is now disallowed
        val newContext = CONTEXT_TYPE_MEDIA
        policyManager.onStreamMetadataUpdated(device1, streamId, newContext)

        // Verification: Stream is stopped, context is not updated, and no notification is sent
        verify(nativeInterface).stopStream(device1, streamId)
        val updatedStream = policyManager.peerStreams[device1]?.get(streamId)
        Assert.assertNotNull(updatedStream)
        Assert.assertEquals(CONTEXT_TYPE_GAME, updatedStream?.audioContextType) // Unchanged
        verify(service, never()).notifyStreamTypesChanged(any(), any())
    }

    @Test
    fun testGetUsageForContext_mapsCorrectly() {
        Assert.assertEquals(
            AudioAttributes.USAGE_MEDIA,
            PeripheralPolicyManager.getUsageForContext(CONTEXT_TYPE_MEDIA),
        )
        Assert.assertEquals(
            AudioAttributes.USAGE_VOICE_COMMUNICATION,
            PeripheralPolicyManager.getUsageForContext(CONTEXT_TYPE_CONVERSATIONAL),
        )
        Assert.assertEquals(
            AudioAttributes.USAGE_GAME,
            PeripheralPolicyManager.getUsageForContext(CONTEXT_TYPE_GAME),
        )
        Assert.assertEquals(
            AudioAttributes.USAGE_UNKNOWN,
            PeripheralPolicyManager.getUsageForContext(0x0000),
        )
    }

    @Test
    fun testGetUsageForPendingActivationSinkStreamContext_returnsCorrectUsage() {
        Assert.assertNull(policyManager.activeSinkDevice)
        Assert.assertEquals(
            AudioAttributes.USAGE_UNKNOWN,
            policyManager.getUsageForPendingActivationSinkStreamContext(),
        )

        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 48000,
                )
            )
        policyManager.onStreamEnableRequest(device1, requests)
        Assert.assertEquals(
            AudioAttributes.USAGE_MEDIA,
            policyManager.getUsageForPendingActivationSinkStreamContext(),
        )
        policyManager.onStreamStarted(device1, 1, CONTEXT_TYPE_MEDIA)
        testLooper.dispatchAll()

        Assert.assertEquals(device1, policyManager.activeSinkDevice)
        Assert.assertEquals(
            AudioAttributes.USAGE_UNKNOWN,
            policyManager.getUsageForPendingActivationSinkStreamContext(),
        )
    }

    @Test
    fun testGetUsageForPendingActivationSourceStreamContext_returnsCorrectUsage() {
        Assert.assertNull(policyManager.activeSourceDevice)
        Assert.assertEquals(
            AudioAttributes.USAGE_UNKNOWN,
            policyManager.getUsageForPendingActivationSourceStreamContext(),
        )

        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SOURCE,
                    audioContextType = CONTEXT_TYPE_CONVERSATIONAL,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                )
            )
        policyManager.onStreamEnableRequest(device1, requests)
        Assert.assertEquals(
            AudioAttributes.USAGE_VOICE_COMMUNICATION,
            policyManager.getUsageForPendingActivationSourceStreamContext(),
        )
        policyManager.onStreamStarted(device1, 1, CONTEXT_TYPE_CONVERSATIONAL)
        testLooper.dispatchAll()

        Assert.assertEquals(device1, policyManager.activeSourceDevice)
        Assert.assertEquals(
            AudioAttributes.USAGE_UNKNOWN,
            policyManager.getUsageForPendingActivationSourceStreamContext(),
        )
    }

    @Test
    fun testGetUsageForActiveSinkSourceStreamMultipleContext_returnsCorrectUsage() {
        Assert.assertNull(policyManager.activeSourceDevice)
        Assert.assertEquals(
            AudioAttributes.USAGE_UNKNOWN,
            policyManager.getUsageForPendingActivationSourceStreamContext(),
        )

        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SOURCE,
                    audioContextType = CONTEXT_TYPE_CONVERSATIONAL,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                ),
                StreamStartRequestInfo(
                    streamId = 2,
                    direction = StreamDirection.SINK,
                    audioContextType = (CONTEXT_TYPE_CONVERSATIONAL or CONTEXT_TYPE_RINGTONE),
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                ),
                StreamStartRequestInfo(
                    streamId = 3,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                ),
            )
        policyManager.onStreamEnableRequest(device1, requests)
        Assert.assertEquals(
            AudioAttributes.USAGE_VOICE_COMMUNICATION,
            policyManager.getUsageForPendingActivationSourceStreamContext(),
        )
        Assert.assertEquals(
            AudioAttributes.USAGE_VOICE_COMMUNICATION,
            policyManager.getUsageForPendingActivationSinkStreamContext(),
        )
        policyManager.onStreamStarted(device1, 1, CONTEXT_TYPE_CONVERSATIONAL)
        testLooper.dispatchAll()

        Assert.assertEquals(device1, policyManager.activeSourceDevice)
    }

    @Test
    fun testGetUsageForActiveSinkSourceStreamDifferentContext_returnsCorrectUsage() {
        Assert.assertNull(policyManager.activeSourceDevice)
        Assert.assertNull(policyManager.activeSinkDevice)

        val requests =
            listOf(
                StreamStartRequestInfo(
                    streamId = 1,
                    direction = StreamDirection.SOURCE,
                    audioContextType = CONTEXT_TYPE_CONVERSATIONAL,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                ),
                StreamStartRequestInfo(
                    streamId = 2,
                    direction = StreamDirection.SINK,
                    audioContextType = CONTEXT_TYPE_MEDIA,
                    codecId = CodecId(0, 0, 0),
                    sampleRate = 16000,
                ),
            )
        policyManager.onStreamEnableRequest(device1, requests)

        Assert.assertEquals(
            AudioAttributes.USAGE_VOICE_COMMUNICATION,
            policyManager.getUsageForPendingActivationSourceStreamContext(),
        )
        Assert.assertEquals(
            AudioAttributes.USAGE_VOICE_COMMUNICATION,
            policyManager.getUsageForPendingActivationSinkStreamContext(),
        )
    }
}
