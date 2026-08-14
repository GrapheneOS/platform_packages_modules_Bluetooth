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

package com.android.bluetooth.avrcp

import android.bluetooth.BluetoothDevice
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.audio_util.Metadata
import com.android.bluetooth.audio_util.PlayStatus
import com.android.bluetooth.audio_util.PlayerInfo
import com.android.bluetooth.beta.flags.Flags
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.getTestDevice
import com.android.tests.bluetooth.FlagsWrapper
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import platform.test.runner.parameterized.ParameterizedAndroidJunit4
import platform.test.runner.parameterized.Parameters

@RunWith(ParameterizedAndroidJunit4::class)
class AvrcpNativeCallbackTest(flags: FlagsWrapper) {
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)

    private val device: BluetoothDevice = getTestDevice(0)
    private val adapterService =
        mock<AdapterService> { on { getDeviceFromByte(any()) } doReturn device }
    private val avrcpService =
        mock<AvrcpTargetService> {
            on { postAndWait(any()) } doAnswer
                { inv ->
                    val runnable = inv.getArgument<Runnable>(0)
                    runnable.run()
                }
            on { postRunnable(any()) } doAnswer
                { inv ->
                    val runnable = inv.getArgument<Runnable>(0)
                    runnable.run()
                }
        }

    private lateinit var nativeCallback: AvrcpNativeCallback

    @Before
    fun setUp() {
        nativeCallback = AvrcpNativeCallback(adapterService, avrcpService)
    }

    @Test
    fun getSongInfo() {
        val mediaId = "test_media_id"
        val expected = Metadata.Builder().useDefaults().build()
        doReturn(expected).whenever(avrcpService).getSongInfo(mediaId)

        val result = nativeCallback.getSongInfo(mediaId)

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).getSongInfo(mediaId)
    }

    @Test
    fun getPlayStatus() {
        val expected = PlayStatus.fromPlaybackState(null, 0)
        doReturn(expected).whenever(avrcpService).getPlayState()

        val result = nativeCallback.getPlayStatus()

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).getPlayState()
    }

    @Test
    fun sendMediaKeyEvent() {
        val bdaddr = device.address
        val keyEvent = 1
        val pushed = true

        nativeCallback.sendMediaKeyEvent(bdaddr, keyEvent, pushed)

        verify(avrcpService).sendMediaKeyEvent(device, keyEvent, pushed)
    }

    @Test
    fun getCurrentMediaId() {
        val expected = "test_media_id"
        doReturn(expected).whenever(avrcpService).getCurrentMediaId()

        val result = nativeCallback.getCurrentMediaId()

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).getCurrentMediaId()
    }

    @Test
    fun getNowPlayingList() {
        val expected = listOf(Metadata.Builder().useDefaults().build())
        doReturn(expected).whenever(avrcpService).getNowPlayingList()

        val result = nativeCallback.getNowPlayingList()

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).getNowPlayingList()
    }

    @Test
    fun getCurrentPlayerId() {
        val expected = 1
        doReturn(expected).whenever(avrcpService).getCurrentPlayerId()

        val result = nativeCallback.getCurrentPlayerId()

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).getCurrentPlayerId()
    }

    @Test
    fun getMediaPlayerList() {
        val expected = listOf(PlayerInfo(1, "test_player", true))
        doReturn(expected).whenever(avrcpService).getMediaPlayerList()

        val result = nativeCallback.getMediaPlayerList()

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).getMediaPlayerList()
    }

    @Test
    fun setBrowsedPlayer() {
        val playerId = 1
        val currentPath = "test_path"

        nativeCallback.setBrowsedPlayer(playerId, currentPath)

        verify(avrcpService).setBrowsedPlayer(playerId, currentPath)
    }

    @Test
    fun setAddressedPlayer() {
        val playerId = 1
        val expected = 1
        doReturn(expected).whenever(avrcpService).setAddressedPlayer(playerId)

        val result = nativeCallback.setAddressedPlayer(playerId)

        assertThat(result).isEqualTo(expected)
        verify(avrcpService).setAddressedPlayer(playerId)
    }

    @Test
    fun getFolderItemsRequest() {
        val playerId = 1
        val mediaId = "test_media_id"

        nativeCallback.getFolderItemsRequest(playerId, mediaId)

        verify(avrcpService).getFolderItemsRequest(playerId, mediaId)
    }

    @Test
    fun playItem() {
        val playerId = 1
        val nowPlaying = true
        val mediaId = "test_media_id"

        nativeCallback.playItem(playerId, nowPlaying, mediaId)

        verify(avrcpService).playItem(playerId, nowPlaying, mediaId)
    }

    @Test
    fun setActiveDevice() {
        val bdaddr = device.address

        nativeCallback.setActiveDevice(bdaddr)

        verify(avrcpService).setActiveDevice(device)
    }

    @Test
    fun deviceConnected() {
        val bdaddr = device.address
        val absoluteVolume = true

        nativeCallback.deviceConnected(bdaddr, absoluteVolume)

        verify(avrcpService).deviceConnected(device, absoluteVolume)
    }

    @Test
    fun deviceDisconnected() {
        val bdaddr = device.address

        nativeCallback.deviceDisconnected(bdaddr)

        verify(avrcpService).deviceDisconnected(device)
    }

    @Test
    fun setVolume() {
        val volume = 50

        nativeCallback.setVolume(volume)

        verify(avrcpService).setVolume(volume)
    }

    @Test
    fun listPlayerSettingsRequest() {
        nativeCallback.listPlayerSettingsRequest()

        verify(avrcpService).listPlayerSettingsRequest()
    }

    @Test
    fun listPlayerSettingValuesRequest() {
        val settingRequest: Byte = 2

        nativeCallback.listPlayerSettingValuesRequest(settingRequest)

        verify(avrcpService).listPlayerSettingValuesRequest(settingRequest)
    }

    @Test
    fun getCurrentPlayerSettingValuesRequest() {
        val settingsRequest = byteArrayOf(2, 3)

        nativeCallback.getCurrentPlayerSettingValuesRequest(settingsRequest)

        verify(avrcpService).getCurrentPlayerSettingValuesRequest(settingsRequest)
    }

    @Test
    fun setPlayerSettingsRequest() {
        val settingsRequest = byteArrayOf(2, 3)
        val valuesRequest = byteArrayOf(1, 1)

        nativeCallback.setPlayerSettingsRequest(settingsRequest, valuesRequest)

        verify(avrcpService).setPlayerSettingsRequest(settingsRequest, valuesRequest)
    }

    companion object {
        @JvmStatic
        @Parameters(name = "{0}")
        fun getParams() = FlagsWrapper.progressionOf(Flags.FLAG_AVRCP_LAZY_INITIALIZATION)
    }
}
