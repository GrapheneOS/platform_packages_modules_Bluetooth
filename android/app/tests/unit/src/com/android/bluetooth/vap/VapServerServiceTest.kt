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

package com.android.bluetooth.vap

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeAudio
import android.bluetooth.BluetoothProfile
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.provider.Settings
import android.telecom.TelecomManager
import android.test.mock.MockContentProvider
import android.test.mock.MockContentResolver
import androidx.test.filters.MediumTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.TestLooper
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.ProfileManager
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.le_audio.LeAudioService
import com.android.bluetooth.mockBluetoothManager
import com.android.bluetooth.mockGetSystemService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.Optional
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [VapServerService]. */
@MediumTest
@RunWith(BluetoothTestRunner::class)
class VapServerServiceTest {
    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var nativeInterface: VapServerNativeInterface
    @Mock private lateinit var profileManager: ProfileManager
    @Mock private lateinit var leAudioService: LeAudioService
    @Mock private lateinit var telecomManager: TelecomManager

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val device = getTestDevice(0)
    private val settingsMap = mutableMapOf<String, String>()

    private lateinit var mockContentResolver: MockContentResolver
    private lateinit var service: VapServerService
    private lateinit var testLooper: TestLooper

    @Before
    fun setUp() {
        testLooper = TestLooper()
        settingsMap.clear()

        mockContentResolver = MockContentResolver(context)
        mockContentResolver.addProvider(
            Settings.AUTHORITY,
            object : MockContentProvider() {
                override fun call(method: String, request: String?, args: Bundle?): Bundle {
                    val result = Bundle()
                    when (method) {
                        "GET_secure" -> result.putString("value", settingsMap[request])
                        "PUT_secure" -> settingsMap[request!!] = args!!.getString("value")!!
                    }
                    return result
                }
            },
        )

        doReturn(mockContentResolver).whenever(adapterService).contentResolver
        doReturn(adapterService).whenever(adapterService).applicationContext
        doReturn(profileManager).whenever(adapterService).profileManager
        doReturn(profileManager).whenever(adapterService).getProfileManager()
        doReturn(leAudioService).whenever(profileManager).leAudio
        doReturn(Optional.of(leAudioService)).whenever(profileManager).getLeAudio()
        adapterService.mockBluetoothManager()
        adapterService.mockGetSystemService<TelecomManager>(telecomManager)

        service = VapServerService(adapterService, testLooper.looper, nativeInterface)
        service.isAvailable = true
    }

    @After
    fun tearDown() {
        service.cleanup()
    }

    @Test
    fun init_initializesNativeInterface() {
        verify(nativeInterface).init()
    }

    @Test
    fun binder_returnsEmpty() {
        assertThat(service.binder).isEmpty()
    }

    @Test
    fun cleanup_cleansUpNativeInterface() {
        service.cleanup()
        verify(nativeInterface).cleanup()
    }

    @Test
    fun handleBondStateChanged_postsToHandler() {
        service.handleBondStateChanged(
            device,
            BluetoothDevice.BOND_NONE,
            BluetoothDevice.BOND_BONDED,
        )
        testLooper.dispatchAll()
    }

    @Test
    fun bondStateChanged_doesNotCrash() {
        service.bondStateChanged(device, BluetoothDevice.BOND_BONDED)
        service.bondStateChanged(device, BluetoothDevice.BOND_NONE)
    }

    @Test
    fun dump_doesNotCrash() {
        val sb = StringBuilder()
        service.dump(sb)
        assertThat(sb.toString()).isNotEmpty()
    }

    @Test
    fun currentVaName_whenSettingNotSet_returnsNull() {
        assertThat(service.currentVaName).isNull()
    }

    @Test
    fun currentVaName_whenSettingEmpty_returnsNull() {
        settingsMap["assistant"] = ""
        assertThat(service.currentVaName).isNull()
    }

    @Test
    fun currentVaName_withComponentFormat_returnsPackageName() {
        settingsMap["assistant"] = "com.example.assistant/com.example.assistant.Service"
        assertThat(service.currentVaName).isEqualTo("com.example.assistant")
    }

    @Test
    fun currentVaName_withSimpleName_returnsName() {
        settingsMap["assistant"] = "com.example.assistant"
        assertThat(service.currentVaName).isEqualTo("com.example.assistant")
    }

    @Test
    fun setVaName_updatesNativeInterface() {
        settingsMap["assistant"] = "com.example.assistant/com.example.assistant.Service"
        service.setVaName()
        verify(nativeInterface).setVaName("com.example.assistant")
    }

    @Test
    fun setCcid_whenValid_setsCcidOnNativeInterface() {
        service.setCcid()
        verify(nativeInterface).setCcid(any())
    }

    @Test
    fun activateVoiceRecognition_startsActivity_returnsTrue() {
        val intentCaptor = argumentCaptor<Intent>()
        val result = service.activateVoiceRecognition(device)

        assertThat(result).isTrue()
        verify(adapterService).startActivity(intentCaptor.capture())
        val intent = intentCaptor.firstValue
        assertThat(intent.action).isEqualTo(Intent.ACTION_VOICE_COMMAND)
        assertThat(
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
            )
            .isEqualTo(device)
        assertThat(intent.getIntExtra(BluetoothProfile.EXTRA_PROFILE, -1))
            .isEqualTo(BluetoothProfile.LE_AUDIO)
        assertThat(intent.flags and Intent.FLAG_ACTIVITY_NEW_TASK).isNotEqualTo(0)
    }

    @Test
    fun activateVoiceRecognition_whenActivityNotFound_returnsFalse() {
        doThrow(ActivityNotFoundException()).whenever(adapterService).startActivity(any())
        val result = service.activateVoiceRecognition(device)
        assertThat(result).isFalse()
    }

    @Test
    fun deactivateVoiceRecognition_sendsBroadcast() {
        // deactivateVoiceRecognition uses Intent.ACTION_STOP_VOICE_COMMAND, available since 36.1
        assumeTrue(Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1)

        val intentCaptor = argumentCaptor<Intent>()
        service.deactivateVoiceRecognition(device)

        verify(adapterService).sendBroadcast(intentCaptor.capture())
        val intent = intentCaptor.firstValue
        assertThat(intent.action).isEqualTo(Intent.ACTION_STOP_VOICE_COMMAND)
        assertThat(
                intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
            )
            .isEqualTo(device)
        assertThat(intent.getIntExtra(BluetoothProfile.EXTRA_PROFILE, -1))
            .isEqualTo(BluetoothProfile.LE_AUDIO)
    }

    @Test
    fun onInitialized_setsCcidAndVaName() {
        settingsMap["assistant"] = "com.example.assistant/com.example.assistant.Service"
        service.onInitialized()

        verify(nativeInterface).setCcid(any())
        verify(nativeInterface).setVaName("com.example.assistant")
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun onStartVaSession_whenShouldRejectIsTrue_rejectsSession() {
        doReturn(true).whenever(telecomManager).isInCall

        service.onStartVaSession(device)

        verify(nativeInterface).rejectVaSession(device)
        verify(adapterService, never()).startActivity(any())
    }

    @DisableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun onStartVaSession_whenActivationFails_rejectsSession() {
        doThrow(ActivityNotFoundException()).whenever(adapterService).startActivity(any())

        service.onStartVaSession(device)

        verify(nativeInterface).rejectVaSession(device)
    }

    @DisableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun onStartVaSession_whenSuccessful_doesNotRejectSession() {
        service.onStartVaSession(device)

        verify(adapterService).startActivity(any())
        verify(nativeInterface, never()).rejectVaSession(device)
    }

    @Test
    fun onStopVaSession_deactivatesVoiceRecognition() {
        // deactivateVoiceRecognition uses Intent.ACTION_STOP_VOICE_COMMAND, available since 36.1
        assumeTrue(Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1)

        service.onStopVaSession(device)
        verify(adapterService).sendBroadcast(any())
    }

    @DisableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenFlagDisabled_returnsFalse() {
        assertThat(service.shouldRejectVaSession(device)).isFalse()
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenInCall_returnsTrue() {
        doReturn(true).whenever(telecomManager).isInCall
        assertThat(service.shouldRejectVaSession(device)).isTrue()
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenLeAudioServiceNull_returnsTrue() {
        doReturn(false).whenever(telecomManager).isInCall
        doReturn(null).whenever(profileManager).leAudio
        doReturn(Optional.empty<LeAudioService>()).whenever(profileManager).getLeAudio()

        assertThat(service.shouldRejectVaSession(device)).isTrue()
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenDeviceAlreadyActive_returnsFalse() {
        doReturn(false).whenever(telecomManager).isInCall
        doReturn(listOf(device)).whenever(leAudioService).activeDevices

        assertThat(service.shouldRejectVaSession(device)).isFalse()
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenDeviceGroupActive_returnsFalse() {
        val activeDevice = getTestDevice(1)
        val groupId = 42

        doReturn(false).whenever(telecomManager).isInCall
        doReturn(listOf(activeDevice)).whenever(leAudioService).activeDevices
        doReturn(groupId).whenever(leAudioService).getGroupId(device)
        doReturn(groupId).whenever(leAudioService).getGroupId(activeDevice)

        assertThat(service.shouldRejectVaSession(device)).isFalse()
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenNotActiveAndSetActiveSucceeds_returnsFalse() {
        doReturn(false).whenever(telecomManager).isInCall
        doReturn(emptyList<BluetoothDevice>()).whenever(leAudioService).activeDevices
        doReturn(BluetoothLeAudio.GROUP_ID_INVALID).whenever(leAudioService).getGroupId(device)
        doReturn(true).whenever(leAudioService).setActiveDevice(device)

        assertThat(service.shouldRejectVaSession(device)).isFalse()
        verify(leAudioService).setActiveDevice(device)
    }

    @EnableFlags(Flags.FLAG_LEAUDIO_VAP_MULTI_DEVICE_ARBITRATION)
    @Test
    fun shouldRejectVaSession_whenNotActiveAndSetActiveFails_returnsTrue() {
        doReturn(false).whenever(telecomManager).isInCall
        doReturn(emptyList<BluetoothDevice>()).whenever(leAudioService).activeDevices
        doReturn(BluetoothLeAudio.GROUP_ID_INVALID).whenever(leAudioService).getGroupId(device)
        doReturn(false).whenever(leAudioService).setActiveDevice(device)

        assertThat(service.shouldRejectVaSession(device)).isTrue()
        verify(leAudioService).setActiveDevice(device)
    }
}
