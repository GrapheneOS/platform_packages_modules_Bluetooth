/*
 * Copyright (C) 2025 The Android Open Source Project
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

package com.android.bluetooth.avrcpcontroller

import android.content.Intent
import android.media.AudioManager
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.sysprop.bluetooth.AvrcpController
import android.sysprop.bluetooth.AvrcpController.GetVolumeStrategy_values as Strategy
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.mockGetSystemService
import com.android.dx.mockito.inline.extended.ExtendedMockito
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.staticMockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [AvrcpControllerStateMachine]. */
@RunWith(BluetoothTestRunner::class)
class AvrcpControllerVolumeHandlerTest {
    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val staticMockitoRule = staticMockitoRule<AvrcpController>()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var audioManager: AudioManager
    @Mock private lateinit var callback: AvrcpControllerVolumeHandler.Callback

    private val device = getTestDevice(43)

    /** [makeVolumeHandler] must be called per test */
    private val looper = TestLooper()

    private lateinit var volumeHandler: AvrcpControllerVolumeHandler

    @Before
    fun setUp() {
        doReturn(100).whenever(audioManager).getStreamMaxVolume(eq(AudioManager.STREAM_MUSIC))
        doReturn(25).whenever(audioManager).getStreamVolume(eq(AudioManager.STREAM_MUSIC))

        adapterService.mockGetSystemService(audioManager)
    }

    @After
    fun tearDown() {
        volumeHandler.stop()
        assertThat(looper.nextMessage()).isNull()
    }

    // *********************************************************************************************
    // * Tests
    // *********************************************************************************************

    // Volume conversion

    /**
     * The volume conversion methods use floating-point math and rounding. This test verifies that
     * the boundaries of the volume domains do not go out of bounds.
     *
     * The volume conversions are non-decreasing functions of their input. Testing solely the
     * boundaries of the input domains is sufficient; the intermediate volumes need not be checked.
     */
    @Test
    fun testVolumeConversion_convertsDomainExtremaCorrectly() {
        makeVolumeHandler("absolute")

        val maxLocalVolume = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
        val maxAbsoluteVolume = 127

        // Local volume -> Absolute volume
        assertThat(volumeHandler.localToAbsoluteVolume(0)).isEqualTo(0)
        assertThat(volumeHandler.localToAbsoluteVolume(maxLocalVolume)).isEqualTo(maxAbsoluteVolume)

        // Absolute volume -> local volume
        assertThat(volumeHandler.absoluteToLocalVolume(0)).isEqualTo(0)
        assertThat(volumeHandler.absoluteToLocalVolume(maxAbsoluteVolume)).isEqualTo(maxLocalVolume)
    }

    // getAbsoluteVolume

    /** Test #getAbsoluteVolume: Strategy Relative */
    @Test
    fun testGetAbsoluteVolume_isStrategyRelative_returnsAbsVolError() {
        makeVolumeHandler("relative")

        val absVol = volumeHandler.absoluteVolume
        assertThat(absVol).isEqualTo(AvrcpControllerVolumeHandler.ABS_VOL_ERROR)
    }

    /** Test #getAbsoluteVolume: Strategy Loud */
    @Test
    fun testGetAbsoluteVolume_isStrategyLoud_getsAbsVolumeMax() {
        makeVolumeHandler("loud")

        val absVol = volumeHandler.absoluteVolume
        assertThat(absVol).isEqualTo(127)
    }

    /** Test #getAbsoluteVolume: Strategy Absolute */
    @Test
    fun testGetAbsoluteVolume_isStrategyAbsolute_doesNotGetAbsVolumeMax() {
        makeVolumeHandler("absolute")

        val absVol = volumeHandler.absoluteVolume
        assertThat(absVol).isEqualTo(32)
    }

    // setAbsoluteVolume

    /** Test #setAbsoluteVolume: Strategy Relative */
    @Test
    fun testSetAbsoluteVolume_isStrategyRelative_returnsAbsVolError() {
        makeVolumeHandler("relative")

        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(AvrcpControllerVolumeHandler.ABS_VOL_ERROR)
        // Relative devices should ignore the command and not set stream volume
        verifyNoSetStreamVolume()
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /** Test #setAbsoluteVolume: Strategy Loud */
    @Test
    fun testSetAbsoluteVolume_isStrategyLoud_returnsAbsVolumeMax() {
        makeVolumeHandler("loud")

        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(127)
        // Loud devices should never set stream volume
        verifyNoSetStreamVolume()
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /** Test #setAbsoluteVolume: Strategy Absolute */
    @Test
    fun testSetAbsoluteVolume_isStrategyAbsolute_doesNotReturnAbsVolumeMax() {
        makeVolumeHandler("absolute")

        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(20)
        verifySetStreamVolume(16)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /** Test #setAbsoluteVolume: Strategy Absolute */
    @Test
    fun testSetAbsoluteVolume_isStrategyAbsolute_currentVol_doesNotSetStreamVolume() {
        makeVolumeHandler("absolute")

        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 32)
        assertThat(absVol).isEqualTo(32)
        // Setting absolute volume to match the current stream volume shouldn't change the stream
        // volume
        // Absolute volume 32 -> Local volume 25 == current stream volume
        verifyNoSetStreamVolume()
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    // Volume changed events

    /** Relative volume devices should not trigger the callback after a volume changed event */
    @Test
    fun testEvent_isStrategyRelative_verifiesNoCallback() {
        makeVolumeHandler("relative")

        // Volume changed event
        sendVolumeChangedEvent(39)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /** Loud devices should not trigger the callback after a volume changed event */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyLoud_verifiesNoCallback() {
        makeVolumeHandler("loud")

        // Volume changed event
        sendVolumeChangedEvent(39)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /** Absolute volume devices should trigger the callback after a volume changed event */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyAbsolute_verifiesCallback() {
        makeVolumeHandler("absolute")

        // Volume changed event
        sendVolumeChangedEvent(16)
        verify(callback).onAbsoluteVolumeChanged(20)
    }

    /**
     * If a volume changed event matches the current stream volume, absolute volume devices should
     * not trigger the callback.
     */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyAbsolute_currentVol_verifiesNoCallback() {
        makeVolumeHandler("absolute")

        // Volume changed event that matches the current stream volume
        // Current stream volume: 25
        sendVolumeChangedEvent(25)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /**
     * If a volume changed event occurs after setting absolute volume, for a different volume than
     * was set, absolute volume devices should trigger the callback.
     */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyAbsolute_afterSetAbsVol_differentVol_verifiesCallback() {
        makeVolumeHandler("absolute")

        // Set absolute volume
        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(20)
        verifySetStreamVolume(16)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())

        // Volume changed event for a different volume than was set
        sendVolumeChangedEvent(39)
        verify(callback).onAbsoluteVolumeChanged(50)
    }

    /**
     * If a volume changed event occurs after setting absolute volume, for the same volume that was
     * set, absolute volume devices should not trigger the callback.
     */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyAbsolute_afterSetAbsVol_sameVol_verifiesNoCallback() {
        makeVolumeHandler("absolute")

        // Set absolute volume
        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(20)
        verifySetStreamVolume(16)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())

        // Volume changed event for the same volume that was set
        sendVolumeChangedEvent(16)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /**
     * When setting absolute volume after a volume changed event occurs, to a different volume than
     * the event, absolute volume devices should not change the stream volume.
     */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyAbsolute_beforeSetAbsVol_differentVol_setsStreamVolume() {
        makeVolumeHandler("absolute")

        // Volume changed event
        sendVolumeChangedEvent(39)
        verify(callback).onAbsoluteVolumeChanged(50)

        clearInvocations(callback)

        // Set absolute volume to a different volume than the event
        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(20)
        verifySetStreamVolume(16)
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    /**
     * When setting absolute volume after a volume changed event occurs, to the same volume as the
     * event, absolute volume devices should not change the stream volume.
     */
    @Test
    @EnableFlags(Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION)
    fun testEvent_isStrategyAbsolute_beforeSetAbsVol_sameVol_doesNotSetStreamVolume() {
        makeVolumeHandler("absolute")

        // Volume changed event
        sendVolumeChangedEvent(16)
        verify(callback).onAbsoluteVolumeChanged(20)

        clearInvocations(callback)

        // Set absolute volume to the same volume as the event
        val setLabel: Byte = 52
        val absVol = setAbsoluteVolume(setLabel, 20)
        assertThat(absVol).isEqualTo(20)
        // Setting absolute volume with the same volume as the previous event shouldn't change the
        // stream volume
        verifyNoSetStreamVolume()
        verify(callback, never()).onAbsoluteVolumeChanged(any<Int>())
    }

    // *********************************************************************************************
    // * Test Utilities
    // *********************************************************************************************

    /** Create a volume handler to test */
    private fun makeVolumeHandler(strategyString: String) {
        val strategyEnum: Strategy = Strategy.valueOf(strategyString.uppercase())
        ExtendedMockito.doReturn(strategyEnum).`when` { AvrcpController.GetVolumeStrategy() }

        volumeHandler =
            AvrcpControllerVolumeHandler(adapterService, device, callback, looper.looper)

        assertThat(volumeHandler.volumeStrategy).isEqualTo(strategyEnum)
    }

    /** Call [AvrcpControllerVolumeHandler.setAbsoluteVolume] and drive the test looper. */
    private fun setAbsoluteVolume(setLabel: Byte, absVol: Int): Int {
        val absVolActual = volumeHandler.setAbsoluteVolume(absVol, setLabel.toInt())
        looper.dispatchAll()
        return absVolActual
    }

    /** Verify that [AudioManager.setStreamVolume] is called with the expected value. */
    private fun verifySetStreamVolume(localVol: Int) {
        verify(audioManager)
            .setStreamVolume(
                eq(AudioManager.STREAM_MUSIC),
                eq(localVol),
                eq(AudioManager.FLAG_SHOW_UI),
            )
        doReturn(localVol).whenever(audioManager).getStreamVolume(eq(AudioManager.STREAM_MUSIC))
    }

    /** Verify that [AudioManager.setStreamVolume] is not called. */
    private fun verifyNoSetStreamVolume() {
        verify(audioManager, never())
            .setStreamVolume(
                eq(AudioManager.STREAM_MUSIC),
                any<Int>(),
                eq(AudioManager.FLAG_SHOW_UI),
            )
    }

    /**
     * Send a volume changed event for volume level: [localVol], in the device's domain, not the
     * absolute volume domain.
     *
     * Only use with [Flags.FLAG_AVRCP_CONTROLLER_ABS_VOL_CHANGED_NOTIFICATION].
     */
    private fun sendVolumeChangedEvent(localVol: Int) {
        doReturn(localVol).whenever(audioManager).getStreamVolume(eq(AudioManager.STREAM_MUSIC))

        val intent =
            Intent(AudioManager.ACTION_VOLUME_CHANGED)
                .putExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, AudioManager.STREAM_MUSIC)
                .putExtra(AudioManager.EXTRA_VOLUME_STREAM_VALUE, localVol)
        volumeHandler.onIntentReceived(intent)
    }
}
