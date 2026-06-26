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
import android.bluetooth.BluetoothManager
import android.content.Intent
import android.media.AudioDeviceInfo
import android.media.AudioManager
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doNothing
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.spy
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class AuracastMicServiceTest {

    private lateinit var service: AuracastMicService
    private lateinit var testService: TestAuracastMicService
    private lateinit var loopbackManager: AudioLoopbackManager
    private lateinit var broadcastController: LeAudioBroadcastController

    open class TestAuracastMicService : AuracastMicService() {
        fun attachContext(context: android.content.Context) {
            super.attachBaseContext(context)
        }
    }

    @Before
    fun setUp() {
        testService = TestAuracastMicService()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testService.attachContext(context)

        loopbackManager = mock<AudioLoopbackManager>()
        broadcastController = mock<LeAudioBroadcastController>()

        testService.loopbackManager = loopbackManager
        testService.broadcastController = broadcastController

        service = spy(testService)

        doReturn(context.packageName).whenever(service).packageName
        doReturn(context.resources).whenever(service).resources
        doReturn("Auracast Mic").whenever(service).getString(any<Int>())
        doNothing().whenever(service).sendBroadcast(any<Intent>())

        val bluetoothManager = mock<BluetoothManager>()
        doReturn(null).whenever(bluetoothManager).adapter
        doReturn(bluetoothManager).whenever(service).getSystemService(BluetoothManager::class.java)

        doNothing().whenever(service).stopSelf()
        doNothing().whenever(service).stopForeground(any<Int>())
    }

    @After
    fun tearDown() {
        if (::service.isInitialized) {
            org.mockito.Mockito.reset(loopbackManager)
            org.mockito.Mockito.reset(broadcastController)
            service.onDestroy()
        }
    }

    @Test
    fun onStartCommand_whenIntentNull_stopsSelf() {
        val result = service.onStartCommand(null, 0, 1)
        assertThat(result).isEqualTo(android.app.Service.START_NOT_STICKY)
    }

    @Test
    fun onStartCommand_actionStop_returnsStartNotSticky() {
        val intent = Intent(AuracastMicService.ACTION_STOP_BROADCAST)
        val result = service.onStartCommand(intent, 0, 1)
        assertThat(result).isEqualTo(android.app.Service.START_NOT_STICKY)
    }

    @Test
    fun onStartCommand_actionToggleMute_returnsStartNotSticky() {
        val intent = Intent(AuracastMicService.ACTION_TOGGLE_MUTE)
        val result = service.onStartCommand(intent, 0, 1)
        assertThat(result).isEqualTo(android.app.Service.START_NOT_STICKY)
    }

    @Test
    fun onStartCommand_actionChangeMic() {
        val intent =
            Intent(AuracastMicService.ACTION_CHANGE_MIC).apply {
                putExtra(AuracastMicService.EXTRA_MIC_DEVICE_ID, 12)
                putExtra(AuracastMicService.EXTRA_MIC_DEVICE_NAME, "Builtin Mic")
            }
        val result = service.onStartCommand(intent, 0, 1)
        assertThat(result).isEqualTo(android.app.Service.START_NOT_STICKY)
        verify(loopbackManager).setRecordingDeviceId(12)
    }

    @Test
    fun onStartCommand_actionStartBroadcast() {
        val intent =
            Intent(AuracastMicService.ACTION_START_BROADCAST).apply {
                putExtra(AuracastMicService.EXTRA_BROADCAST_NAME, "MyBroadcast")
                putExtra(AuracastMicService.EXTRA_BROADCAST_CODE, "pass123")
                putExtra(AuracastMicService.EXTRA_MIC_DEVICE_ID, 101)
                putExtra(AuracastMicService.EXTRA_MIC_DEVICE_NAME, "MyMic")
            }
        val result = service.onStartCommand(intent, 0, 1)
        assertThat(result).isEqualTo(android.app.Service.START_NOT_STICKY)
        verify(loopbackManager).setRecordingDeviceId(101)
        verify(broadcastController).startBroadcast(eq("MyBroadcast"), eq("pass123"), any())
    }

    @Test
    fun onStartCommand_unknownAction() {
        val intent = Intent("UNKNOWN_ACTION")
        val result = service.onStartCommand(intent, 0, 1)
        assertThat(result).isEqualTo(android.app.Service.START_NOT_STICKY)
    }

    @Test
    fun testOnBind_returnsNull() {
        val intent = Intent()
        assertThat(service.onBind(intent)).isNull()
    }

    @Test
    fun testOnDestroy() {
        service.btStateReceiver = null
        service.onDestroy()
        assertThat(AuracastMicService.isServiceRunning).isFalse()
        assertThat(AuracastMicService.isMuted).isFalse()
        verify(loopbackManager).stop()
        verify(broadcastController).cleanup()
    }

    @Test
    fun testAudioDeviceCallback_onAudioDevicesAdded() {
        val callback = service.audioDeviceCallback
        val mockDevice = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_BLE_BROADCAST).whenever(mockDevice).type
        doReturn(999).whenever(mockDevice).id
        doReturn("BLE Broadcast").whenever(mockDevice).productName

        callback.onAudioDevicesAdded(arrayOf(mockDevice))
    }

    @Test
    fun testAudioDeviceCallback_onAudioDevicesRemoved() {
        val callback = service.audioDeviceCallback
        val mockDevice = mock<AudioDeviceInfo>()
        doReturn(AudioDeviceInfo.TYPE_WIRED_HEADSET).whenever(mockDevice).type
        doReturn(20).whenever(mockDevice).id
        doReturn("Wired Headset").whenever(mockDevice).productName

        val audioManager = mock<AudioManager>()
        doReturn(audioManager).whenever(service).getSystemService(AudioManager::class.java)
        doReturn(emptyArray<AudioDeviceInfo>())
            .whenever(audioManager)
            .getDevices(AudioManager.GET_DEVICES_INPUTS)

        callback.onAudioDevicesRemoved(arrayOf(mockDevice))
    }

    @Test
    fun testBtStateReceiver_whenBluetoothTurningOff_stopsBroadcast() {
        val intent =
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_TURNING_OFF)
            }
        val context = InstrumentationRegistry.getInstrumentation().targetContext

        service.onCreate()

        testService.loopbackManager = loopbackManager
        testService.broadcastController = broadcastController

        val receiver = service.btStateReceiver
        assertThat(receiver).isNotNull()

        receiver?.onReceive(context, intent)
        verify(service).startService(any())
    }

    @Test
    fun onStartCommand_actionStop_whenExceptionOccurs_performsFallbackRecovery() {
        doThrow(RuntimeException("Mock loopback stop failure")).whenever(loopbackManager).stop()

        val latch = java.util.concurrent.CountDownLatch(1)
        doAnswer {
                latch.countDown()
                null
            }
            .whenever(service)
            .stopSelf()

        val intent = Intent(AuracastMicService.ACTION_STOP_BROADCAST)
        service.onStartCommand(intent, 0, 1)

        assertThat(latch.await(3, java.util.concurrent.TimeUnit.SECONDS)).isTrue()
        verify(service).stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE)
        verify(service).stopSelf()
    }
}
