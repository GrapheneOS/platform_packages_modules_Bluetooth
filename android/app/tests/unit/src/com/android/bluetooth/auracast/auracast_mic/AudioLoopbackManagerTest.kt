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

import android.content.Context
import android.content.Intent
import android.media.AudioDeviceInfo
import android.media.AudioManager
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.spy
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class AudioLoopbackManagerTest {

    private lateinit var manager: AudioLoopbackManager
    private lateinit var context: Context

    @Before
    fun setUp() {
        context = spy(InstrumentationRegistry.getInstrumentation().targetContext)
        manager = AudioLoopbackManager(context)
    }

    @Test
    fun testStartAndStop() {
        manager.start()
        // Calling start again when running should be a no-op
        manager.start()
        manager.stop()
        // Calling stop when not running should be a no-op
        manager.stop()
    }

    @Test
    fun testSetRecordingDeviceId() {
        manager.setRecordingDeviceId(42)
        // Reset back to auto
        manager.setRecordingDeviceId(0)
    }

    @Test
    fun testIsMutedToggleSendsBroadcast() {
        manager.isMuted = true
        assertThat(manager.isMuted).isTrue()
        assertThat(AuracastMicService.isMuted).isTrue()
        verify(context).sendBroadcast(any<Intent>())
    }

    @Test
    fun testSetAudioSessionId() {
        manager.audioSessionId = 101
        assertThat(manager.audioSessionId).isEqualTo(101)
    }

    @Test
    fun testLoopbackSession_routingToBleBroadcast() {
        val audioManager = mock<AudioManager>()
        doReturn(audioManager).whenever(context).getSystemService(AudioManager::class.java)
        val bleDevice = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_BLE_BROADCAST).whenever(bleDevice).type
        doReturn(999).whenever(bleDevice).id
        doReturn("BLE Broadcast").whenever(bleDevice).productName
        doReturn(arrayOf(bleDevice))
            .whenever(audioManager)
            .getDevices(AudioManager.GET_DEVICES_OUTPUTS)

        manager.start()
        Thread.sleep(300)
        manager.stop()
    }

    @Test
    fun testLoopbackSession_preferredDevices() {
        val audioManager = mock<AudioManager>()
        doReturn(audioManager).whenever(context).getSystemService(AudioManager::class.java)
        val inDevice = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_BUILTIN_MIC).whenever(inDevice).type
        doReturn(10).whenever(inDevice).id
        doReturn(arrayOf(inDevice))
            .whenever(audioManager)
            .getDevices(AudioManager.GET_DEVICES_INPUTS)

        val outDevice = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_WIRED_HEADSET).whenever(outDevice).type
        doReturn(20).whenever(outDevice).id
        doReturn(arrayOf(outDevice))
            .whenever(audioManager)
            .getDevices(AudioManager.GET_DEVICES_OUTPUTS)

        manager.setRecordingDeviceId(10)
        manager.start()
        Thread.sleep(300)
        manager.stop()
    }

    @Test
    fun testLoopbackSession_mutedAndConsecutiveErrors() {
        manager.isMuted = true
        manager.start()
        Thread.sleep(500)
        manager.stop()
    }

    @Test
    fun testLoopbackSession_invalidSessionId_catchesException() {
        manager.audioSessionId = -999
        manager.start()
        Thread.sleep(100)
        manager.stop()
    }
}
