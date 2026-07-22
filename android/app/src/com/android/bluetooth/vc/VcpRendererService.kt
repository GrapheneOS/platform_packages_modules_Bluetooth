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
import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import android.sysprop.bluetooth.Core
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_audio.LeAudioPeripheralService
import com.android.bluetooth.profile.ProfileService
import com.android.bluetooth.util.registerReceiver
import kotlin.math.roundToInt

/** Service for the Volume Control Profile (VCP) Renderer. */
class VcpRendererService
@JvmOverloads
constructor(
    adapterService: AdapterService,
    looper: Looper = Looper.getMainLooper(),
    initNativeInterface: VcpRendererNativeInterface? = null,
) : ProfileService(BluetoothProfile.VCP_RENDERER, adapterService) {

    private val handler: Handler = Handler(looper)
    private val nativeCallback = VcpRendererNativeCallback(adapterService, this)
    private var nativeInterface: VcpRendererNativeInterface =
        initNativeInterface ?: VcpRendererNativeInterface(nativeCallback)
    private val audioManager: AudioManager = obtainSystemService(AudioManager::class.java)

    private val volumeReceiver: BroadcastReceiver

    init {
        Log.d(TAG, "init()")
        val streamType = getCurrentStreamType()
        val rendererConfig =
            VcpRendererConfig(
                initialVolume = getStreamVolume(streamType),
                initialMuteState = getMuteState(streamType),
                initialVolumeSettingPersisted = VolumeSettingPersisted.RESET_VOLUME_SETTING,
                volumeStepSize = DEFAULT_VOLUME_STEP_SIZE,
            )
        nativeInterface.init(rendererConfig)

        // TODO: use AudioManager.STREAM_MUTE_CHANGED_ACTION when available
        volumeReceiver =
            adapterService.registerReceiver(
                looper,
                AudioManager.ACTION_VOLUME_CHANGED,
                "android.media.STREAM_MUTE_CHANGED_ACTION",
            ) { _, intent ->
                onReceiveIntent(intent)
            }
    }

    override fun cleanup() {
        Log.d(TAG, "cleanup()")
        adapterService.unregisterReceiver(volumeReceiver)
        nativeInterface.cleanup()
    }

    override fun initBinder(): IProfileServiceBinder? {
        return null
    }

    fun post(consumer: (VcpRendererService) -> Unit) {
        handler.post {
            if (!isAvailable) {
                Log.e(TAG, "Service is no longer available")
                return@post
            }
            consumer.invoke(this)
        }
    }

    fun onInitialized() {
        Log.d(TAG, "onInitialized")
    }

    fun onConnectionStateChanged(device: BluetoothDevice, state: Int) {
        Log.i(TAG, "onConnectionStateChanged: device=$device, state=$state")
    }

    fun onVolumeStateChangeRequest(volume: Int, muteState: Int) {
        val newMuteState =
            if (muteState == MuteState.MUTED.value) MuteState.MUTED else MuteState.NOT_MUTED
        val streamType = getCurrentStreamType()
        val currentVolume = getStreamVolume(streamType)
        var currentMuteState = getMuteState(streamType)

        Log.i(
            TAG,
            "onVolumeStateChangeRequest: volume=$volume, muteState=$newMuteState, " +
                "streamType=$streamType, currentVolume=$currentVolume, " +
                "currentMuteState=$currentMuteState",
        )

        // In PTS mode, bypass AudioManager volume quantization (0..25) so values like volume 1 on a
        // 0..255 scale are not rounded down to 0 when converted to Android stream indices.
        // Immediately notifying the remote ensures exact state compliance during PTS tests.
        if (Core.IsPtsModeEnabled()) {
            Log.w(TAG, "PTS mode is enabled: bypassing AudioManager and notifying directly")
            updateVolumeState(volume, newMuteState)
            return
        }

        if (volume != currentVolume) {
            val maxVolume = audioManager.getStreamMaxVolume(streamType)
            val newVolume = (volume.toDouble() / MAX_VOLUME * maxVolume).roundToInt()
            audioManager.setStreamVolume(streamType, newVolume, AudioManager.FLAG_SHOW_UI)
        }

        // Re-query currentMuteState as setStreamVolume may have muted or unmuted the stream
        currentMuteState = getMuteState(streamType)

        if (newMuteState != currentMuteState) {
            if (newMuteState == MuteState.MUTED) {
                audioManager.adjustStreamVolume(
                    streamType,
                    AudioManager.ADJUST_MUTE,
                    AudioManager.FLAG_SHOW_UI,
                )
            } else if (newMuteState == MuteState.NOT_MUTED) {
                audioManager.adjustStreamVolume(
                    streamType,
                    AudioManager.ADJUST_UNMUTE,
                    AudioManager.FLAG_SHOW_UI,
                )
            }
        }
    }

    fun updateVolumeState(volume: Int, muteState: MuteState) {
        Log.i(TAG, "updateVolumeState: volume=$volume, muteState=$muteState")
        nativeInterface.updateVolumeState(volume, muteState)
    }

    fun updateVolumeFlags(volumeSettingPersisted: VolumeSettingPersisted) {
        nativeInterface.updateVolumeFlags(volumeSettingPersisted)
    }

    private fun onReceiveIntent(intent: Intent) {
        val streamType = intent.getIntExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, -1)
        Log.d(TAG, "onReceiveIntent: intent=${intent.action}, streamType=$streamType")
        if (streamType == getCurrentStreamType()) {
            val volume = getStreamVolume(streamType)
            val muteState = getMuteState(streamType)
            updateVolumeState(volume, muteState)
        }
    }

    private fun getStreamVolume(streamType: Int): Int {
        val streamVolume = audioManager.getLastAudibleStreamVolume(streamType)
        val maxStreamVolume = audioManager.getStreamMaxVolume(streamType)
        return (streamVolume.toDouble() / maxStreamVolume * MAX_VOLUME).roundToInt()
    }

    private fun getMuteState(streamType: Int): MuteState {
        return if (audioManager.isStreamMute(streamType)) MuteState.MUTED else MuteState.NOT_MUTED
    }

    private fun getCurrentStreamType(): Int {
        val streamType =
            when (audioManager.mode) {
                AudioManager.MODE_RINGTONE,
                AudioManager.MODE_IN_CALL,
                AudioManager.MODE_IN_COMMUNICATION -> AudioManager.STREAM_VOICE_CALL
                AudioManager.MODE_ASSISTANT_CONVERSATION -> AudioManager.STREAM_ASSISTANT
                else -> AudioManager.STREAM_MUSIC
            }
        Log.v(TAG, "getCurrentStreamType: $streamType")
        return streamType
    }

    override fun dump(sb: StringBuilder) {
        super.dump(sb)
    }

    companion object {
        private val TAG = VcpRendererService::class.java.simpleName

        @JvmStatic
        fun isEnabled(): Boolean {
            return Flags.leaudioPeripheralVcpLinkAbstractionLayer() &&
                LeAudioPeripheralService.isEnabled()
        }
    }
}
