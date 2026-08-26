/*
 * Copyright (C) 2022 The Android Open Source Project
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

package com.android.pandora

import android.bluetooth.BluetoothHeadset
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Log
import androidx.annotation.RequiresApi
import com.google.protobuf.Empty
import io.grpc.Status
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import pandora.HFPGrpc.HFPImplBase
import pandora.HfpProto.DisableSlcRequest
import pandora.HfpProto.EnableSlcRequest
import pandora.HfpProto.ScoAudioState
import pandora.HfpProto.SetBatteryLevelRequest
import pandora.HfpProto.SetInBandRingtoneRequest
import pandora.HfpProto.SetInBandRingtoneResponse
import pandora.HfpProto.SetVoiceRecognitionRequest
import pandora.HfpProto.SetVoiceRecognitionResponse
import pandora.HfpProto.WaitScoAudioStateRequest
import pandora.HfpProto.WaitScoAudioStateResponse

@RequiresApi(34)
@kotlinx.coroutines.ExperimentalCoroutinesApi
class Hfp(private val context: Context) : HFPImplBase(), Closeable {
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))

    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter

    private val bluetoothHfp = getProfileProxy<BluetoothHeadset>(context, BluetoothProfile.HEADSET)
    private val scoAudioStateFlow: MutableStateFlow<ScoAudioState> =
        MutableStateFlow(ScoAudioState.SCO_AUDIO_STATE_DISCONNECTED)
    private val audioReceiver: BroadcastReceiver

    init {
        shell("su root setprop persist.bluetooth.disableinbandringing false")

        val audioFilter = IntentFilter(BluetoothHeadset.ACTION_AUDIO_STATE_CHANGED)
        audioReceiver =
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    if (intent.action == BluetoothHeadset.ACTION_AUDIO_STATE_CHANGED) {
                        val state =
                            intent.getIntExtra(
                                BluetoothHeadset.EXTRA_STATE,
                                BluetoothHeadset.STATE_AUDIO_DISCONNECTED,
                            )
                        val scoState = state.toScoAudioState()
                        Log.i(TAG, "SCO audio state broadcast: $state ($scoState)")
                        scoAudioStateFlow.value = scoState
                    }
                }
            }
        context.registerReceiver(audioReceiver, audioFilter, Context.RECEIVER_EXPORTED)
    }

    override fun close() {
        bluetoothAdapter.closeProfileProxy(BluetoothProfile.HEADSET, bluetoothHfp)
        context.unregisterReceiver(audioReceiver)
        scope.cancel()
    }

    override fun enableSlc(request: EnableSlcRequest, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)

            bluetoothHfp.setConnectionPolicy(device, CONNECTION_POLICY_ALLOWED)

            Empty.getDefaultInstance()
        }
    }

    override fun disableSlc(request: DisableSlcRequest, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)

            bluetoothHfp.setConnectionPolicy(device, CONNECTION_POLICY_FORBIDDEN)

            Empty.getDefaultInstance()
        }
    }

    override fun setBatteryLevel(
        request: SetBatteryLevelRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            val action = "android.intent.action.BATTERY_CHANGED"
            shell("am broadcast -a $action --ei level ${request.batteryPercentage} --ei scale 100")
            Empty.getDefaultInstance()
        }
    }

    override fun setInBandRingtone(
        request: SetInBandRingtoneRequest,
        responseObserver: StreamObserver<SetInBandRingtoneResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            shell(
                "su root setprop persist.bluetooth.disableinbandringing " +
                    (!request.enabled).toString()
            )
            SetInBandRingtoneResponse.getDefaultInstance()
        }
    }

    override fun setVoiceRecognition(
        request: SetVoiceRecognitionRequest,
        responseObserver: StreamObserver<SetVoiceRecognitionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            if (request.enabled) {
                bluetoothHfp.startVoiceRecognition(
                    request.connection.toBluetoothDevice(bluetoothAdapter)
                )
            } else {
                bluetoothHfp.stopVoiceRecognition(
                    request.connection.toBluetoothDevice(bluetoothAdapter)
                )
            }
            SetVoiceRecognitionResponse.getDefaultInstance()
        }
    }

    override fun waitScoAudioState(
        request: WaitScoAudioStateRequest,
        responseObserver: StreamObserver<WaitScoAudioStateResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val activeDevice = bluetoothHfp.activeDevice
            val currentAudioState =
                if (activeDevice != null) {
                    bluetoothHfp.getAudioState(activeDevice).toScoAudioState()
                } else {
                    scoAudioStateFlow.value
                }

            Log.i(
                TAG,
                "waitScoAudioState: target=${request.state}, current=$currentAudioState, flow=${scoAudioStateFlow.value}",
            )

            if (currentAudioState == request.state) {
                return@grpcUnary WaitScoAudioStateResponse.newBuilder()
                    .setState(currentAudioState)
                    .build()
            }

            val finalState =
                withTimeoutOrNull(SCO_TIMEOUT_MS) {
                    scoAudioStateFlow.first { it == request.state }
                }
                    ?: throw Status.DEADLINE_EXCEEDED.withDescription(
                            "Timeout waiting for SCO audio state: ${request.state} (current=$currentAudioState)"
                        )
                        .asRuntimeException()

            WaitScoAudioStateResponse.newBuilder().setState(finalState).build()
        }
    }

    private companion object {
        const val TAG = "PandoraHfp"
        const val SCO_TIMEOUT_MS = 10000L

        fun Int.toScoAudioState(): ScoAudioState =
            when (this) {
                BluetoothHeadset.STATE_AUDIO_DISCONNECTED ->
                    ScoAudioState.SCO_AUDIO_STATE_DISCONNECTED
                BluetoothHeadset.STATE_AUDIO_CONNECTING -> ScoAudioState.SCO_AUDIO_STATE_CONNECTING
                BluetoothHeadset.STATE_AUDIO_CONNECTED -> ScoAudioState.SCO_AUDIO_STATE_CONNECTED
                else -> ScoAudioState.SCO_AUDIO_STATE_UNKNOWN
            }
    }
}
