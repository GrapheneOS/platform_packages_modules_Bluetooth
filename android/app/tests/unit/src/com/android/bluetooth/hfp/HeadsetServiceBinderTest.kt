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

package com.android.bluetooth.hfp

import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.Manifest.permission.MODIFY_PHONE_STATE
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.content.AttributionSource
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.ChangeIds.ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import libcore.junit.util.compat.CoreCompatChangeRule
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [HeadsetServiceBinder]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class HeadsetServiceBinderTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val compatChangeRule = CoreCompatChangeRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var service: HeadsetService

    private val device = getTestDevice(39)

    private lateinit var binder: HeadsetServiceBinder

    @Before
    fun setUp() {
        doReturn(HeadsetServiceBinderTest::class.java.packageName).whenever(source).packageName
        binder = HeadsetServiceBinder(service)
    }

    private fun set_isChangeEnabled_viaReflection(id: Long, uid: Int, enabled: Boolean) {
        val compatChangesClass = Class.forName("android.app.compat.CompatChanges")
        val field = compatChangesClass.getDeclaredField("QUERY_CACHE")
        field.isAccessible = true
        val cache = field.get(null)
        val serviceField = cache.javaClass.getDeclaredField("mPlatformCompat")
        serviceField.isAccessible = true
        val iPlatformCompatClass = Class.forName("com.android.internal.compat.IPlatformCompat")
        val mockPlatformCompat = org.mockito.Mockito.mock(iPlatformCompatClass)
        serviceField.set(cache, mockPlatformCompat)

        val method =
            mockPlatformCompat.javaClass.getMethod(
                "isChangeEnabledByUid",
                Long::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            )
        method.invoke(doReturn(enabled).whenever(mockPlatformCompat), id, uid)
    }

    private fun DisableCompatChanges(id: Long, uid: Int) =
        set_isChangeEnabled_viaReflection(id, uid, false)

    private fun EnableCompatChanges(id: Long, uid: Int) =
        set_isChangeEnabled_viaReflection(id, uid, true)

    @Test
    @EnableFlags(Flags.FLAG_ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET)
    fun connect() {
        EnableCompatChanges(ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET, source.uid)
        binder.connect(device, source)
        verify(service).connect(device)
        verify(service).enforceCallingOrSelfPermission(MODIFY_PHONE_STATE, null)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    @DisableFlags(Flags.FLAG_ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET)
    fun connectNoEnforceBluetoothPrivileged() {
        DisableCompatChanges(ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET, source.uid)
        binder.connect(device, source)
        verify(service).enforceCallingOrSelfPermission(MODIFY_PHONE_STATE, null)
        verify(service).connect(device)
    }

    @Test
    @EnableFlags(Flags.FLAG_ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET)
    fun disconnect() {
        EnableCompatChanges(ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET, source.uid)
        binder.disconnect(device, source)
        verify(service).disconnect(device)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    @DisableFlags(Flags.FLAG_ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET)
    fun disconnectNoEnforceBluetoothPrivileged() {
        DisableCompatChanges(ENFORCE_BLUETOOTH_PRIVILEGED_FOR_HEADSET, source.uid)
        binder.disconnect(device, source)
        verify(service).disconnect(device)
    }

    @Test
    fun getConnectedDevices() {
        binder.getConnectedDevices(source)
        verify(service).connectedDevices
    }

    @Test
    fun getDevicesMatchingConnectionStates() {
        val states = intArrayOf(STATE_CONNECTED)
        binder.getDevicesMatchingConnectionStates(states, source)
        verify(service).getDevicesMatchingConnectionStates(states)
    }

    @Test
    fun getConnectionState() {
        binder.getConnectionState(device, source)
        verify(service).getConnectionState(device)
    }

    @Test
    fun setConnectionPolicy() {
        val connectionPolicy = CONNECTION_POLICY_ALLOWED
        binder.setConnectionPolicy(device, connectionPolicy, source)
        verify(service).setConnectionPolicy(device, connectionPolicy)
    }

    @Test
    fun getConnectionPolicy() {
        binder.getConnectionPolicy(device, source)
        verify(service).getConnectionPolicy(device)
    }

    @Test
    fun isNoiseReductionSupported() {
        binder.isNoiseReductionSupported(device, source)
        verify(service).isNoiseReductionSupported(device)
    }

    @Test
    fun isVoiceRecognitionSupported() {
        binder.isVoiceRecognitionSupported(device, source)
        verify(service).isVoiceRecognitionSupported(device)
    }

    @Test
    fun startVoiceRecognition() {
        binder.startVoiceRecognition(device, source)
        verify(service).startVoiceRecognition(device)
    }

    @Test
    fun stopVoiceRecognition() {
        binder.stopVoiceRecognition(device, source)
        verify(service).stopVoiceRecognition(device)
    }

    @Test
    fun isAudioConnected() {
        binder.isAudioConnected(device, source)
        verify(service).isAudioConnected(device)
    }

    @Test
    fun getAudioState() {
        binder.getAudioState(device, source)
        verify(service).getAudioState(device)
    }

    @Test
    fun connectAudio() {
        binder.connectAudio(source)
        verify(service).connectAudio()
    }

    @Test
    fun disconnectAudio() {
        binder.disconnectAudio(source)
        verify(service).disconnectAudio()
    }

    @Test
    fun setAudioRouteAllowed() {
        val allowed = true
        binder.setAudioRouteAllowed(allowed, source)
        verify(service).setAudioRouteAllowed(allowed)
    }

    @Test
    fun getAudioRouteAllowed() {
        binder.getAudioRouteAllowed(source)
        verify(service).audioRouteAllowed
    }

    @Test
    fun startScoUsingVirtualVoiceCall() {
        binder.startScoUsingVirtualVoiceCall(source)
        verify(service).startScoUsingVirtualVoiceCall()
    }

    @Test
    fun stopScoUsingVirtualVoiceCall() {
        binder.stopScoUsingVirtualVoiceCall(source)
        verify(service).stopScoUsingVirtualVoiceCall()
    }
}
