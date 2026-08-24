/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.pandora

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.media.AudioDeviceCallback
import android.media.AudioDeviceInfo
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.MediaRecorder
import android.util.Log
import androidx.annotation.RequiresPermission
import com.google.protobuf.Empty
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.shareIn
import kotlinx.coroutines.withTimeoutOrNull
import pandora.AudioControlGrpc.AudioControlImplBase
import pandora.AudioControlProto.AudioMode
import pandora.AudioControlProto.GetAudioModeResponse
import pandora.AudioControlProto.GetRingerModeResponse
import pandora.AudioControlProto.RingerMode
import pandora.AudioControlProto.SetAudioModeRequest
import pandora.AudioControlProto.SetCommunicationDeviceRequest
import pandora.AudioControlProto.SetRingerModeRequest
import pandora.AudioControlProto.StartRecordingRequest
import pandora.LeAudioProto.AudioSource

@kotlinx.coroutines.ExperimentalCoroutinesApi
class AudioControl(private val context: Context) : AudioControlImplBase(), Closeable {

    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))
    private val bluetoothManager =
        checkNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "Failed to get BluetoothManager"
        }
    private val bluetoothAdapter = bluetoothManager.adapter
    private val audioManager =
        checkNotNull(context.getSystemService(AudioManager::class.java)) {
            "Failed to get AudioManager"
        }

    private val modeFlow: Flow<Int> =
        callbackFlow {
                val listener = AudioManager.OnModeChangedListener { newMode ->
                    Log.d(TAG, "onModeChanged: $newMode")
                    trySend(newMode)
                }
                audioManager.addOnModeChangedListener(context.mainExecutor, listener)
                awaitClose { audioManager.removeOnModeChangedListener(listener) }
            }
            .shareIn(scope, SharingStarted.Eagerly, replay = 1)

    private val audioDevicesAddedFlow: Flow<List<AudioDeviceInfo>> =
        callbackFlow {
                val callback =
                    object : AudioDeviceCallback() {
                        override fun onAudioDevicesAdded(
                            addedDevices: Array<out AudioDeviceInfo>?
                        ) {
                            val list = addedDevices?.toList() ?: emptyList()
                            Log.d(
                                TAG,
                                "onAudioDevicesAdded: ${list.map { "${it.address} (${it.type})" }}",
                            )
                            trySend(list)
                        }
                    }
                audioManager.registerAudioDeviceCallback(callback, null)
                awaitClose { audioManager.unregisterAudioDeviceCallback(callback) }
            }
            .shareIn(scope, SharingStarted.Eagerly, replay = 1)

    private val communicationDeviceChangedFlow: Flow<AudioDeviceInfo?> =
        callbackFlow {
                val listener = AudioManager.OnCommunicationDeviceChangedListener { device ->
                    Log.d(TAG, "onCommunicationDeviceChanged: ${device?.address} (${device?.type})")
                    trySend(device)
                }
                audioManager.addOnCommunicationDeviceChangedListener(context.mainExecutor, listener)
                awaitClose { audioManager.removeOnCommunicationDeviceChangedListener(listener) }
            }
            .shareIn(scope, SharingStarted.Eagerly, replay = 1)

    private var audioRecord: AudioRecord? = null
    private var recordingThread: Thread? = null

    override fun volumeUp(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "AudioControl: Volume Up")
            audioManager.adjustStreamVolume(
                AudioManager.STREAM_MUSIC,
                AudioManager.ADJUST_RAISE,
                AudioManager.FLAG_SHOW_UI,
            )
            Empty.getDefaultInstance()
        }
    }

    override fun volumeDown(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "AudioControl: Volume Down")
            audioManager.adjustStreamVolume(
                AudioManager.STREAM_MUSIC,
                AudioManager.ADJUST_LOWER,
                AudioManager.FLAG_SHOW_UI,
            )
            Empty.getDefaultInstance()
        }
    }

    private fun mapRingerMode(ringerMode: RingerMode): Int =
        when (ringerMode) {
            RingerMode.RINGER_MODE_NORMAL -> AudioManager.RINGER_MODE_NORMAL
            RingerMode.RINGER_MODE_SILENT -> AudioManager.RINGER_MODE_SILENT
            RingerMode.RINGER_MODE_VIBRATE -> AudioManager.RINGER_MODE_VIBRATE
            else -> AudioManager.RINGER_MODE_NORMAL
        }

    private fun mapToProtoRingerMode(ringerMode: Int): RingerMode =
        when (ringerMode) {
            AudioManager.RINGER_MODE_NORMAL -> RingerMode.RINGER_MODE_NORMAL
            AudioManager.RINGER_MODE_SILENT -> RingerMode.RINGER_MODE_SILENT
            AudioManager.RINGER_MODE_VIBRATE -> RingerMode.RINGER_MODE_VIBRATE
            else -> RingerMode.RINGER_MODE_NORMAL
        }

    override fun getRingerMode(
        request: Empty,
        responseObserver: StreamObserver<GetRingerModeResponse>,
    ) {
        grpcUnary<GetRingerModeResponse>(scope, responseObserver) {
            val ringerMode = mapToProtoRingerMode(audioManager.ringerMode)
            Log.i(TAG, "getRingerMode: $ringerMode")
            GetRingerModeResponse.newBuilder().setRingerMode(ringerMode).build()
        }
    }

    override fun setRingerMode(
        request: SetRingerModeRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "setRingerMode: ${request.ringerMode}")
            audioManager.ringerMode = mapRingerMode(request.ringerMode)
            Empty.getDefaultInstance()
        }
    }

    private fun mapAudioMode(mode: AudioMode): Int =
        when (mode) {
            AudioMode.AUDIO_MODE_NORMAL -> AudioManager.MODE_NORMAL
            AudioMode.AUDIO_MODE_RINGTONE -> AudioManager.MODE_RINGTONE
            AudioMode.AUDIO_MODE_IN_CALL -> AudioManager.MODE_IN_CALL
            AudioMode.AUDIO_MODE_IN_COMMUNICATION -> AudioManager.MODE_IN_COMMUNICATION
            AudioMode.AUDIO_MODE_CALL_SCREENING -> AudioManager.MODE_CALL_SCREENING
            else -> AudioManager.MODE_NORMAL
        }

    private fun mapToProtoAudioMode(mode: Int): AudioMode =
        when (mode) {
            AudioManager.MODE_NORMAL -> AudioMode.AUDIO_MODE_NORMAL
            AudioManager.MODE_RINGTONE -> AudioMode.AUDIO_MODE_RINGTONE
            AudioManager.MODE_IN_CALL -> AudioMode.AUDIO_MODE_IN_CALL
            AudioManager.MODE_IN_COMMUNICATION -> AudioMode.AUDIO_MODE_IN_COMMUNICATION
            AudioManager.MODE_CALL_SCREENING -> AudioMode.AUDIO_MODE_CALL_SCREENING
            else -> AudioMode.AUDIO_MODE_NORMAL
        }

    override fun getAudioMode(
        request: Empty,
        responseObserver: StreamObserver<GetAudioModeResponse>,
    ) {
        grpcUnary<GetAudioModeResponse>(scope, responseObserver) {
            val mode = mapToProtoAudioMode(audioManager.mode)
            Log.i(TAG, "getAudioMode: $mode")
            GetAudioModeResponse.newBuilder().setAudioMode(mode).build()
        }
    }

    override fun setAudioMode(
        request: SetAudioModeRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            val targetMode = mapAudioMode(request.audioMode)
            Log.i(
                TAG,
                "setAudioMode: target=${request.audioMode} ($targetMode), current=${audioManager.mode}",
            )
            if (audioManager.mode != targetMode) {
                audioManager.mode = targetMode
                if (audioManager.mode != targetMode) {
                    withTimeoutOrNull(5000) { modeFlow.first { it == targetMode } }
                }
            }
            Empty.getDefaultInstance()
        }
    }

    private fun findMatchingCommDevice(targetAddress: String?): AudioDeviceInfo? {
        val available = audioManager.availableCommunicationDevices
        return if (targetAddress != null) {
            available.firstOrNull { it.address.equals(targetAddress, ignoreCase = true) }
                ?: available.firstOrNull {
                    it.type == AudioDeviceInfo.TYPE_BLE_HEADSET ||
                        it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO ||
                        it.type == AudioDeviceInfo.TYPE_BLE_SPEAKER
                }
        } else {
            available.firstOrNull {
                it.type == AudioDeviceInfo.TYPE_BLE_HEADSET ||
                    it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO ||
                    it.type == AudioDeviceInfo.TYPE_BLE_SPEAKER
            }
        }
    }

    private fun findMatchingInputDevice(targetAddress: String?): AudioDeviceInfo? {
        val inputDevices = audioManager.getDevices(AudioManager.GET_DEVICES_INPUTS)
        return if (targetAddress != null) {
            inputDevices.firstOrNull { it.address.equals(targetAddress, ignoreCase = true) }
                ?: inputDevices.firstOrNull {
                    it.type == AudioDeviceInfo.TYPE_BLE_HEADSET ||
                        it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                }
        } else {
            inputDevices.firstOrNull {
                it.type == AudioDeviceInfo.TYPE_BLE_HEADSET ||
                    it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
            }
        }
    }

    override fun setCommunicationDevice(
        request: SetCommunicationDeviceRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            val targetAddress =
                if (request.hasConnection()) {
                    request.connection.toBluetoothDevice(bluetoothAdapter).address
                } else {
                    null
                }
            Log.i(TAG, "setCommunicationDevice: targetAddress=$targetAddress")

            var commDevice = findMatchingCommDevice(targetAddress)
            if (commDevice == null) {
                withTimeoutOrNull(5000) {
                    audioDevicesAddedFlow.first { findMatchingCommDevice(targetAddress) != null }
                }
                commDevice = findMatchingCommDevice(targetAddress)
            }

            if (commDevice != null) {
                if (audioManager.communicationDevice?.address != commDevice.address) {
                    val success = audioManager.setCommunicationDevice(commDevice)
                    Log.i(
                        TAG,
                        "setCommunicationDevice: ${commDevice.address} (type=${commDevice.type}) result=$success",
                    )
                    if (audioManager.communicationDevice?.address != commDevice.address) {
                        withTimeoutOrNull(5000) {
                            communicationDeviceChangedFlow.first {
                                it?.address == commDevice.address
                            }
                        }
                    }
                } else {
                    Log.i(TAG, "Communication device already set: ${commDevice.address}")
                }
            } else {
                Log.w(TAG, "No communication device found for targetAddress=$targetAddress")
            }

            Empty.getDefaultInstance()
        }
    }

    override fun clearCommunicationDevice(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "clearCommunicationDevice")
            if (audioManager.communicationDevice != null) {
                audioManager.clearCommunicationDevice()
                if (audioManager.communicationDevice != null) {
                    withTimeoutOrNull(TIMEOUT_MS) {
                        communicationDeviceChangedFlow.first { it == null }
                    }
                }
            }
            Empty.getDefaultInstance()
        }
    }

    private fun mapAudioSource(source: AudioSource): Int =
        when (source) {
            AudioSource.AUDIO_SOURCE_MIC -> MediaRecorder.AudioSource.MIC
            AudioSource.AUDIO_SOURCE_VOICE_UPLINK -> MediaRecorder.AudioSource.VOICE_UPLINK
            AudioSource.AUDIO_SOURCE_VOICE_DOWNLINK -> MediaRecorder.AudioSource.VOICE_DOWNLINK
            AudioSource.AUDIO_SOURCE_VOICE_CALL -> MediaRecorder.AudioSource.VOICE_CALL
            AudioSource.AUDIO_SOURCE_CAMCORDER -> MediaRecorder.AudioSource.CAMCORDER
            AudioSource.AUDIO_SOURCE_VOICE_RECOGNITION ->
                MediaRecorder.AudioSource.VOICE_RECOGNITION
            AudioSource.AUDIO_SOURCE_VOICE_COMMUNICATION ->
                MediaRecorder.AudioSource.VOICE_COMMUNICATION
            AudioSource.AUDIO_SOURCE_REMOTE_SUBMIX -> MediaRecorder.AudioSource.REMOTE_SUBMIX
            AudioSource.AUDIO_SOURCE_UNPROCESSED -> MediaRecorder.AudioSource.UNPROCESSED
            AudioSource.AUDIO_SOURCE_VOICE_PERFORMANCE ->
                MediaRecorder.AudioSource.VOICE_PERFORMANCE
            else -> MediaRecorder.AudioSource.VOICE_COMMUNICATION
        }

    @RequiresPermission(Manifest.permission.RECORD_AUDIO)
    override fun startRecording(
        request: StartRecordingRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "startRecording: request=$request")
            stopRecordingInternal()

            val sampleRate = if (request.sampleRate > 0) request.sampleRate else 16000
            val channelConfig =
                if (request.channelCount == 2) {
                    AudioFormat.CHANNEL_IN_STEREO
                } else {
                    AudioFormat.CHANNEL_IN_MONO
                }
            val audioFormat = AudioFormat.ENCODING_PCM_16BIT
            val minBufferSize = AudioRecord.getMinBufferSize(sampleRate, channelConfig, audioFormat)
            val bufferSize = if (minBufferSize > 0) minBufferSize * 2 else 4096

            val audioSource = mapAudioSource(request.audioSource)
            val record =
                AudioRecord.Builder()
                    .setAudioSource(audioSource)
                    .setAudioFormat(
                        AudioFormat.Builder()
                            .setEncoding(audioFormat)
                            .setSampleRate(sampleRate)
                            .setChannelMask(channelConfig)
                            .build()
                    )
                    .setBufferSizeInBytes(bufferSize)
                    .build()

            val targetAddress =
                if (request.hasConnection()) {
                    request.connection.toBluetoothDevice(bluetoothAdapter).address
                } else {
                    null
                }
            var preferredDevice =
                audioManager.communicationDevice?.takeIf {
                    it.type == AudioDeviceInfo.TYPE_BLE_HEADSET ||
                        it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO ||
                        it.type == AudioDeviceInfo.TYPE_BLE_SPEAKER ||
                        (targetAddress != null &&
                            it.address.equals(targetAddress, ignoreCase = true))
                } ?: findMatchingInputDevice(targetAddress)

            if (preferredDevice == null && targetAddress != null) {
                withTimeoutOrNull(TIMEOUT_MS) {
                    audioDevicesAddedFlow.first { findMatchingInputDevice(targetAddress) != null }
                }
                preferredDevice = findMatchingInputDevice(targetAddress)
            }

            if (preferredDevice != null) {
                Log.i(
                    TAG,
                    "startRecording: setting preferredDevice=${preferredDevice.address} (type=${preferredDevice.type})",
                )
                record.preferredDevice = preferredDevice
            } else {
                Log.w(
                    TAG,
                    "startRecording: no preferred device found for targetAddress=$targetAddress",
                )
            }

            var started = false
            try {
                record.startRecording()
                if (record.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                    started = true
                }
            } catch (e: Exception) {
                Log.w(TAG, "startRecording exception: $e")
            }

            if (started) {
                audioRecord = record
                recordingThread =
                    kotlin.concurrent.thread(name = "PandoraAudioRecordThread") {
                        val buffer = ByteArray(bufferSize)
                        while (record.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                            val bytesRead = record.read(buffer, 0, buffer.size)
                            if (bytesRead < 0) {
                                break
                            }
                        }
                    }
                Log.i(TAG, "startRecording: AudioRecord started successfully")
            } else {
                Log.e(TAG, "startRecording: Failed to start AudioRecord")
                record.release()
            }

            Empty.getDefaultInstance()
        }
    }

    override fun stopRecording(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "stopRecording")
            stopRecordingInternal()
            Empty.getDefaultInstance()
        }
    }

    private fun stopRecordingInternal() {
        audioRecord?.let {
            try {
                if (it.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                    it.stop()
                }
                it.release()
            } catch (e: Exception) {
                Log.w(TAG, "Error stopping AudioRecord: $e")
            }
        }
        audioRecord = null

        recordingThread?.interrupt()
        recordingThread = null
    }

    override fun close() {
        Log.d(TAG, "Closing AudioControl scope")
        stopRecordingInternal()
        scope.cancel()
    }

    private companion object {
        const val TAG = "PandoraAudioControl"
        const val TIMEOUT_MS = 5000L
    }
}
