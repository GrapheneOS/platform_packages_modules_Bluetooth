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

package com.android.bluetooth.vcp

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioManager
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils
import com.android.bluetooth.btservice.AdapterService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import kotlin.math.roundToInt
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class VcpRendererServiceTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var nativeInterface: VcpRendererNativeInterface
    @Mock private lateinit var audioManager: AudioManager

    private val receiverCaptor = argumentCaptor<BroadcastReceiver>()
    private val filterCaptor = argumentCaptor<IntentFilter>()
    private val configCaptor = argumentCaptor<VcpRendererConfig>()

    private val device: BluetoothDevice = TestUtils.getTestDevice(0)

    private lateinit var service: VcpRendererService
    private lateinit var looper: TestLooper

    companion object {
        private const val TEST_STREAM_MAX_VOL = 10
        private const val TEST_STREAM_VOL = 5
        private const val TEST_VOL = 128 // Volume: 5 / 10 * 255 = 127.5 -> 128
    }

    @Before
    fun setUp() {
        looper = TestLooper()
        doReturn(audioManager).whenever(adapterService).getSystemService(AudioManager::class.java)

        // Default behavior: Music stream, max vol 10, current vol 5, not muted
        doReturn(AudioManager.MODE_NORMAL).whenever(audioManager).mode
        doReturn(TEST_STREAM_MAX_VOL).whenever(audioManager).getStreamMaxVolume(any())
        doReturn(TEST_STREAM_VOL).whenever(audioManager).getLastAudibleStreamVolume(any())
        doReturn(false).whenever(audioManager).isStreamMute(any())

        service = VcpRendererService(adapterService, looper.looper, nativeInterface)
        service.isAvailable = true
    }

    @After
    fun tearDown() {
        service.cleanup()
    }

    @Test
    fun init() {
        // The service is initialized in setUp()
        verify(nativeInterface).init(configCaptor.capture())

        val config = configCaptor.firstValue
        assertThat(config.initialVolume).isEqualTo(TEST_VOL)
        assertThat(config.initialMuteState).isEqualTo(MuteState.NOT_MUTED)
        assertThat(config.volumeStepSize).isEqualTo(DEFAULT_VOLUME_STEP_SIZE)

        verify(adapterService).registerReceiver(any(), filterCaptor.capture(), anyOrNull(), any())

        val filter = filterCaptor.firstValue
        assertThat(filter.countActions()).isEqualTo(2)
        assertThat(filter.hasAction(AudioManager.ACTION_VOLUME_CHANGED)).isTrue()
        assertThat(filter.hasAction("android.media.STREAM_MUTE_CHANGED_ACTION")).isTrue()
    }

    @Test
    fun cleanup() {
        service.cleanup()
        verify(adapterService).unregisterReceiver(any())
        verify(nativeInterface).cleanup()
    }

    @Test
    fun updateVolumeState() {
        val volume = 100
        val muteState = MuteState.MUTED
        service.updateVolumeState(volume, muteState)
        verify(nativeInterface).updateVolumeState(volume, muteState)
    }

    @Test
    fun updateVolumeFlags() {
        val volumeSettingPersisted = VolumeSettingPersisted.USER_SET_VOLUME_SETTING
        service.updateVolumeFlags(volumeSettingPersisted)
        verify(nativeInterface).updateVolumeFlags(volumeSettingPersisted)
    }

    @Test
    fun onInitialized() {
        service.onInitialized()
    }

    @Test
    fun onConnectionStateChanged() {
        service.onConnectionStateChanged(device, BluetoothProfile.STATE_CONNECTED)
    }

    @Test
    fun onVolumeStateChangeRequest_volume() {
        val vcpVolume = 200
        // Expected system volume: 200 / 255 * 10 = 7.84 -> 8
        val expectedSystemVolume =
            (vcpVolume.toDouble() / MAX_VOLUME * TEST_STREAM_MAX_VOL).roundToInt()

        service.onVolumeStateChangeRequest(vcpVolume, MuteState.NOT_MUTED.value)

        verify(audioManager)
            .setStreamVolume(eq(AudioManager.STREAM_MUSIC), eq(expectedSystemVolume), any())
        // Should not mute or unmute since state matches
        verify(audioManager, never()).adjustStreamVolume(any(), any(), any())
    }

    @Test
    fun onVolumeStateChangeRequest_mute() {
        service.onVolumeStateChangeRequest(TEST_VOL, MuteState.MUTED.value)

        verify(audioManager)
            .adjustStreamVolume(eq(AudioManager.STREAM_MUSIC), eq(AudioManager.ADJUST_MUTE), any())
        // Should not set volume since value matches
        verify(audioManager, never()).setStreamVolume(any(), any(), any())
    }

    @Test
    fun onVolumeStateChangeRequest_unmute() {
        // Re-create service so that it's initialized as muted
        doReturn(true).whenever(audioManager).isStreamMute(any())
        service = VcpRendererService(adapterService, looper.looper, nativeInterface)
        service.isAvailable = true

        service.onVolumeStateChangeRequest(TEST_VOL, MuteState.NOT_MUTED.value)

        verify(audioManager)
            .adjustStreamVolume(
                eq(AudioManager.STREAM_MUSIC),
                eq(AudioManager.ADJUST_UNMUTE),
                any(),
            )
        // Should not set volume since value matches
        verify(audioManager, never()).setStreamVolume(any(), any(), any())
    }

    @Test
    fun onVolumeStateChangeRequest_volume_mute() {
        val vcpVolume = 200
        // Expected system volume: 200 / 255 * 10 = 7.84 -> 8
        val expectedSystemVolume =
            (vcpVolume.toDouble() / MAX_VOLUME * TEST_STREAM_MAX_VOL).roundToInt()

        service.onVolumeStateChangeRequest(vcpVolume, MuteState.MUTED.value)

        verify(audioManager)
            .setStreamVolume(eq(AudioManager.STREAM_MUSIC), eq(expectedSystemVolume), any())
        verify(audioManager)
            .adjustStreamVolume(eq(AudioManager.STREAM_MUSIC), eq(AudioManager.ADJUST_MUTE), any())
    }

    @Test
    fun onVolumeStateChangeRequest_setStreamVolume_changesMuteState() {
        val vcpVolume = 0
        doAnswer {
                doReturn(true).whenever(audioManager).isStreamMute(any())
                null
            }
            .whenever(audioManager)
            .setStreamVolume(eq(AudioManager.STREAM_MUSIC), eq(0), any())

        service.onVolumeStateChangeRequest(vcpVolume, MuteState.MUTED.value)

        verify(audioManager).setStreamVolume(eq(AudioManager.STREAM_MUSIC), eq(0), any())
        // Since setStreamVolume muted the stream, adjustStreamVolume should not be called
        verify(audioManager, never()).adjustStreamVolume(any(), any(), any())
    }

    @Test
    fun onVolumeStateChangeRequest_inCall() {
        doReturn(AudioManager.MODE_IN_CALL).whenever(audioManager).mode

        service.onVolumeStateChangeRequest(MAX_VOLUME, MuteState.NOT_MUTED.value)

        verify(audioManager)
            .setStreamVolume(eq(AudioManager.STREAM_VOICE_CALL), eq(TEST_STREAM_MAX_VOL), any())
        // Should not mute or unmute since state matches
        verify(audioManager, never()).adjustStreamVolume(any(), any(), any())
    }

    @Test
    fun onVolumeStateChangeRequest_assistant() {
        doReturn(AudioManager.MODE_ASSISTANT_CONVERSATION).whenever(audioManager).mode

        service.onVolumeStateChangeRequest(MAX_VOLUME, MuteState.NOT_MUTED.value)

        verify(audioManager)
            .setStreamVolume(eq(AudioManager.STREAM_ASSISTANT), eq(TEST_STREAM_MAX_VOL), any())
        // Should not mute or unmute since state matches
        verify(audioManager, never()).adjustStreamVolume(any(), any(), any())
    }

    @Test
    fun volumeReceiver_onVolumeChanged_updatesNative() {
        verify(adapterService)
            .registerReceiver(receiverCaptor.capture(), filterCaptor.capture(), anyOrNull(), any())
        val receiver = receiverCaptor.firstValue

        // Change system volume to 8
        val newSystemVolume = 8
        doReturn(newSystemVolume).whenever(audioManager).getLastAudibleStreamVolume(any())

        val intent = Intent(AudioManager.ACTION_VOLUME_CHANGED)
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, AudioManager.STREAM_MUSIC)
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_VALUE, newSystemVolume)

        receiver.onReceive(adapterService, intent)

        // Expected VCP volume: 8 / 10 * 255 = 204
        val expectedVcpVolume =
            (newSystemVolume.toDouble() / TEST_STREAM_MAX_VOL * MAX_VOLUME).roundToInt()
        verify(nativeInterface).updateVolumeState(eq(expectedVcpVolume), eq(MuteState.NOT_MUTED))
    }

    @Test
    fun volumeReceiver_wrongStream_doesNotUpdate() {
        verify(adapterService)
            .registerReceiver(receiverCaptor.capture(), filterCaptor.capture(), anyOrNull(), any())
        val receiver = receiverCaptor.firstValue

        val intent = Intent(AudioManager.ACTION_VOLUME_CHANGED)
        // Default mode is NORMAL -> STREAM_MUSIC. Send STREAM_VOICE_CALL
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, AudioManager.STREAM_VOICE_CALL)

        receiver.onReceive(adapterService, intent)

        verify(nativeInterface, never()).updateVolumeState(any(), any())
    }

    @Test
    fun volumeReceiver_onMuteChanged_updatesNative() {
        verify(adapterService)
            .registerReceiver(receiverCaptor.capture(), filterCaptor.capture(), anyOrNull(), any())
        val receiver = receiverCaptor.firstValue

        doReturn(true).whenever(audioManager).isStreamMute(eq(AudioManager.STREAM_MUSIC))
        val intent = Intent("android.media.STREAM_MUTE_CHANGED_ACTION")
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, AudioManager.STREAM_MUSIC)
        intent.putExtra("android.media.EXTRA_STREAM_VOLUME_MUTED", true)

        receiver.onReceive(adapterService, intent)

        // Volume is still 5 (default mock), but muted
        verify(nativeInterface).updateVolumeState(eq(TEST_VOL), eq(MuteState.MUTED))
    }

    @Test
    fun volumeReceiver_wrongStreamMute_doesNotUpdate() {
        verify(adapterService)
            .registerReceiver(receiverCaptor.capture(), filterCaptor.capture(), anyOrNull(), any())
        val receiver = receiverCaptor.firstValue

        val intent = Intent("android.media.STREAM_MUTE_CHANGED_ACTION")
        // Default mode is NORMAL -> STREAM_MUSIC. Send STREAM_VOICE_CALL
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, AudioManager.STREAM_VOICE_CALL)
        intent.putExtra("android.media.EXTRA_STREAM_VOLUME_MUTED", true)

        receiver.onReceive(adapterService, intent)

        verify(nativeInterface, never()).updateVolumeState(any(), any())
    }

    @Test
    fun dump() {
        val sb = StringBuilder()
        service.dump(sb)
        assertThat(sb.toString()).isNotNull()
    }
}
