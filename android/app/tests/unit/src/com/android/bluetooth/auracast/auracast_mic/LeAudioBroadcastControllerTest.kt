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

package com.android.bluetooth.auracast.auracast_mic

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeAudio
import android.bluetooth.BluetoothLeBroadcast
import android.bluetooth.BluetoothLeBroadcastMetadata
import android.bluetooth.BluetoothLeBroadcastSettings
import android.bluetooth.BluetoothLeBroadcastSubgroupSettings
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class LeAudioBroadcastControllerTest {

    private lateinit var controller: LeAudioBroadcastController
    private lateinit var stateCallback: LeAudioBroadcastController.StateCallback
    private lateinit var context: Context
    private lateinit var bluetoothAdapter: BluetoothAdapter
    private lateinit var bluetoothManager: BluetoothManager

    @Before
    fun setUp() {
        context = mock<Context>()
        bluetoothManager = mock<BluetoothManager>()
        bluetoothAdapter = mock<BluetoothAdapter>()
        doReturn(bluetoothManager).whenever(context).getSystemService(BluetoothManager::class.java)
        doReturn(bluetoothAdapter).whenever(bluetoothManager).adapter

        stateCallback = mock<LeAudioBroadcastController.StateCallback>()
        controller = LeAudioBroadcastController(context, stateCallback)
    }

    @Test
    fun testInitAndInitialState() {
        assertThat(controller.isBroadcastStarted).isFalse()
        controller.init()
    }

    @Test
    fun testStopBroadcast_whenLeBroadcasterIsNull_callsCallback() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)

        val cbCaptor = argumentCaptor<BluetoothLeBroadcast.Callback>()
        verify(leBroadcaster).registerCallback(any(), cbCaptor.capture())
        val broadcastCallback = cbCaptor.firstValue

        broadcastCallback.onBroadcastStarted(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        assertThat(controller.isBroadcastStarted).isTrue()

        listener.onServiceDisconnected(BluetoothProfile.LE_AUDIO_BROADCAST)

        InstrumentationRegistry.getInstrumentation().runOnMainSync { controller.stopBroadcast() }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        assertThat(controller.isBroadcastStarted).isFalse()
        verify(stateCallback).onBroadcastStopped()
    }

    @Test
    fun testStopBroadcast_whenPendingArgsIsNotNull_cancelsBroadcast() {
        controller.startBroadcast("PendingCast", "pass", 123)
        InstrumentationRegistry.getInstrumentation().runOnMainSync { controller.stopBroadcast() }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        verify(stateCallback).onBroadcastStopped()
    }

    @Test
    fun testStopBroadcast_calledWhileStarting_marksPendingAndStopsOnStarted() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        val leAudio = mock<BluetoothLeAudio>()

        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO, leAudio)

        val cbCaptor = argumentCaptor<BluetoothLeBroadcast.Callback>()
        verify(leBroadcaster).registerCallback(any(), cbCaptor.capture())
        val broadcastCallback = cbCaptor.firstValue

        controller.startBroadcast("TestBroadcast", "12345678", 100)

        InstrumentationRegistry.getInstrumentation().runOnMainSync { controller.stopBroadcast() }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()

        broadcastCallback.onBroadcastStarted(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()

        verify(leBroadcaster).stopBroadcast(eq(100))
    }

    @Test
    fun testBroadcastCallback_startFailed_resetsPendingStop() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)

        val cbCaptor = argumentCaptor<BluetoothLeBroadcast.Callback>()
        verify(leBroadcaster).registerCallback(any(), cbCaptor.capture())
        val broadcastCallback = cbCaptor.firstValue

        controller.startBroadcast("TestBroadcast", "12345678", 100)
        InstrumentationRegistry.getInstrumentation().runOnMainSync { controller.stopBroadcast() }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()

        broadcastCallback.onBroadcastStartFailed(2)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()

        assertThat(controller.isBroadcastStarted).isFalse()
        verify(stateCallback).onBroadcastFailed(2)
    }

    @Test
    fun testCleanup_whenBroadcastStarted_stopsBroadcast() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)

        val cbCaptor = argumentCaptor<BluetoothLeBroadcast.Callback>()
        verify(leBroadcaster).registerCallback(any(), cbCaptor.capture())
        val broadcastCallback = cbCaptor.firstValue

        broadcastCallback.onBroadcastStarted(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()

        controller.cleanup()
        verify(leBroadcaster).stopBroadcast(eq(100))
    }

    @Test
    fun testStartBroadcast_whenProfilesNotReady_queuesPending() {
        controller.startBroadcast("Voicecast", "1234", 101)
    }

    @Test
    fun testServiceListener_onServiceConnected_registersCallbackAndExecutesPending() {
        controller.startBroadcast("PendingCast", "pass", 123)
        controller.init()

        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        val leAudio = mock<BluetoothLeAudio>()

        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)
        verify(leBroadcaster).registerCallback(any(), any())
        verify(leBroadcaster, never()).startBroadcast(any())

        listener.onServiceConnected(BluetoothProfile.LE_AUDIO, leAudio)
        verify(leBroadcaster).startBroadcast(any())
    }

    @Test
    fun testServiceListener_onServiceConnected_reRegisterCallback() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        whenever(leBroadcaster.registerCallback(any(), any()))
            .thenThrow(IllegalArgumentException("Already registered"))

        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)
        verify(leBroadcaster).unregisterCallback(any<BluetoothLeBroadcast.Callback>())
        verify(leBroadcaster, org.mockito.Mockito.times(2)).registerCallback(any(), any())
    }

    @Test
    fun testServiceListener_onServiceDisconnected() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        listener.onServiceDisconnected(BluetoothProfile.LE_AUDIO_BROADCAST)
        listener.onServiceDisconnected(BluetoothProfile.LE_AUDIO)
    }

    @Test
    fun testStartBroadcast_withActiveDevice_andBroadcastCode() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        val leAudio = mock<BluetoothLeAudio>()

        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO, leAudio)

        val mockDevice = mock<BluetoothDevice>()
        doReturn(listOf(mockDevice)).whenever(leAudio).activeDevices
        doReturn(42).whenever(leAudio).getGroupId(mockDevice)
        doReturn("00:11:22:33:44:55").whenever(mockDevice).anonymizedAddress

        controller.startBroadcast("TestCast", "secretCode", 999)

        verify(leAudio).setBroadcastToUnicastFallbackGroup(42)

        val settingsCaptor = argumentCaptor<BluetoothLeBroadcastSettings>()
        verify(leBroadcaster).startBroadcast(settingsCaptor.capture())

        val settings = settingsCaptor.firstValue
        assertThat(settings.broadcastName).isEqualTo("TestCast")
        assertThat(settings.audioRecordingSessionId).isEqualTo(999)
        assertThat(settings.broadcastCode).isEqualTo("secretCode".toByteArray())
        assertThat(settings.isPublicBroadcast).isTrue()
        assertThat(settings.subgroupSettings).hasSize(1)
        val subgroup = settings.subgroupSettings[0]
        assertThat(subgroup.preferredQuality)
            .isEqualTo(BluetoothLeBroadcastSubgroupSettings.QUALITY_STANDARD)
        val metadata = subgroup.contentMetadata
        assertThat(metadata).isNotNull()
        assertThat(metadata.programInfo).isEqualTo("TestCast")
    }

    @Test
    fun testStartBroadcast_withoutActiveDevice_noBroadcastCode() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        val leAudio = mock<BluetoothLeAudio>()

        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO, leAudio)

        doReturn(null).whenever(leAudio).activeDevices

        controller.startBroadcast("OpenCast", null, 888)

        verify(leAudio, never()).setBroadcastToUnicastFallbackGroup(any())

        val settingsCaptor = argumentCaptor<BluetoothLeBroadcastSettings>()
        verify(leBroadcaster).startBroadcast(settingsCaptor.capture())

        val settings = settingsCaptor.firstValue
        assertThat(settings.broadcastName).isEqualTo("OpenCast")
        assertThat(settings.broadcastCode).isNull()
        assertThat(settings.isPublicBroadcast).isTrue()
        assertThat(settings.subgroupSettings).hasSize(1)
        val subgroup = settings.subgroupSettings[0]
        assertThat(subgroup.preferredQuality)
            .isEqualTo(BluetoothLeBroadcastSubgroupSettings.QUALITY_STANDARD)
        val metadata = subgroup.contentMetadata
        assertThat(metadata).isNotNull()
        assertThat(metadata.programInfo).isEqualTo("OpenCast")
    }

    @Test
    fun testBroadcastCallback_events() {
        controller.init()
        val captor = argumentCaptor<BluetoothProfile.ServiceListener>()
        verify(bluetoothAdapter)
            .getProfileProxy(any(), captor.capture(), eq(BluetoothProfile.LE_AUDIO_BROADCAST))
        val listener = captor.firstValue

        val leBroadcaster = mock<BluetoothLeBroadcast>()
        listener.onServiceConnected(BluetoothProfile.LE_AUDIO_BROADCAST, leBroadcaster)

        val cbCaptor = argumentCaptor<BluetoothLeBroadcast.Callback>()
        verify(leBroadcaster).registerCallback(any(), cbCaptor.capture())
        val broadcastCallback = cbCaptor.firstValue

        broadcastCallback.onBroadcastStarted(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        verify(stateCallback).onBroadcastStarted(100)

        broadcastCallback.onBroadcastStartFailed(2)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        verify(stateCallback).onBroadcastFailed(2)

        broadcastCallback.onBroadcastStopped(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        verify(stateCallback).onBroadcastStopped()

        broadcastCallback.onPlaybackStarted(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        verify(stateCallback).onPlaybackStarted(1, 100)

        broadcastCallback.onPlaybackStopped(1, 100)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        verify(stateCallback).onPlaybackStopped(1, 100)

        val metadata = mock<BluetoothLeBroadcastMetadata>()
        broadcastCallback.onBroadcastMetadataChanged(100, metadata)
    }
}
