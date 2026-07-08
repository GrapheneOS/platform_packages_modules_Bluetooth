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

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothHeadset
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Bundle
import android.os.IBinder
import android.os.OutcomeReceiver
import android.provider.CallLog
import android.telecom.Call
import android.telecom.CallEndpoint
import android.telecom.CallEndpointException
import android.telecom.InCallService
import android.telecom.TelecomManager
import android.telecom.VideoProfile
import android.util.Log
import androidx.annotation.RequiresApi
import com.google.protobuf.Empty
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.shareIn
import kotlinx.coroutines.withTimeoutOrNull
import pandora.HFPGrpc.HFPImplBase
import pandora.HfpProto.*

private const val TAG = "PandoraHfp"
private const val ENDPOINT_TIMEOUT_MS = 5000L

@RequiresApi(34)
@kotlinx.coroutines.ExperimentalCoroutinesApi
class Hfp(val context: Context) : HFPImplBase(), Closeable {
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))
    private val flow: Flow<Intent>

    private val bluetoothManager = context.getSystemService(BluetoothManager::class.java)!!
    private val telecomManager = context.getSystemService(TelecomManager::class.java)!!
    private val bluetoothAdapter = bluetoothManager.adapter

    private val bluetoothHfp = getProfileProxy<BluetoothHeadset>(context, BluetoothProfile.HEADSET)

    init {
        val intentFilter = IntentFilter(BluetoothDevice.ACTION_BOND_STATE_CHANGED)
        flow = intentFlow(context, intentFilter, scope).shareIn(scope, SharingStarted.Eagerly)

        // kill any existing call
        telecomManager.endCall()

        shell("su root setprop persist.bluetooth.disableinbandringing false")
    }

    override fun close() {
        // kill any existing call
        telecomManager.endCall()

        bluetoothAdapter.closeProfileProxy(BluetoothProfile.HEADSET, bluetoothHfp)
        scope.cancel()
    }

    class PandoraInCallService : InCallService() {
        override fun onBind(intent: Intent?): IBinder? {
            availableEndpointsFlow.value = emptyList()
            inCallService = this
            return super.onBind(intent)
        }

        override fun onUnbind(intent: Intent?): Boolean {
            availableEndpointsFlow.value = emptyList()
            inCallService = null
            return super.onUnbind(intent)
        }

        override fun onAvailableCallEndpointsChanged(availableEndpoints: List<CallEndpoint>) {
            super.onAvailableCallEndpointsChanged(availableEndpoints)
            availableEndpointsFlow.value = availableEndpoints
        }
    }

    override fun enableSlc(request: EnableSlcRequest, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)

            bluetoothHfp.setConnectionPolicy(device, CONNECTION_POLICY_ALLOWED)

            Empty.getDefaultInstance()
        }
    }

    override fun disableSlc(request: DisableSlcRequest, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)

            bluetoothHfp.setConnectionPolicy(device, CONNECTION_POLICY_FORBIDDEN)

            Empty.getDefaultInstance()
        }
    }

    override fun setBatteryLevel(
        request: SetBatteryLevelRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary<Empty>(scope, responseObserver) {
            val action = "android.intent.action.BATTERY_CHANGED"
            shell("am broadcast -a $action --ei level ${request.batteryPercentage} --ei scale 100")
            Empty.getDefaultInstance()
        }
    }

    override fun declineCall(
        request: DeclineCallRequest,
        responseObserver: StreamObserver<DeclineCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            telecomManager.endCall()
            DeclineCallResponse.getDefaultInstance()
        }
    }

    override fun setAudioPath(
        request: SetAudioPathRequest,
        responseObserver: StreamObserver<SetAudioPathResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            when (request.audioPath!!) {
                AudioPath.AUDIO_PATH_UNKNOWN,
                AudioPath.UNRECOGNIZED -> {}
                AudioPath.AUDIO_PATH_HANDSFREE -> {
                    check(bluetoothHfp.getActiveDevice() != null)
                    changeCallEndpoint(CallEndpoint.TYPE_BLUETOOTH, "BT")
                }
                AudioPath.AUDIO_PATH_SPEAKERS -> {
                    changeCallEndpoint(CallEndpoint.TYPE_SPEAKER, "Speaker")
                }
            }
            SetAudioPathResponse.getDefaultInstance()
        }
    }

    override fun answerCall(
        request: AnswerCallRequest,
        responseObserver: StreamObserver<AnswerCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            telecomManager.acceptRingingCall()
            AnswerCallResponse.getDefaultInstance()
        }
    }

    override fun swapActiveCall(
        request: SwapActiveCallRequest,
        responseObserver: StreamObserver<SwapActiveCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val service =
                inCallService
                    ?: throw io.grpc.Status.FAILED_PRECONDITION.withDescription(
                            "InCallService not bound"
                        )
                        .asRuntimeException()
            val callsToActivate = mutableListOf<Call>()
            for (call in service.calls) {
                if (call.details.state == Call.STATE_ACTIVE) {
                    call.hold()
                } else {
                    callsToActivate.add(call)
                }
            }
            for (call in callsToActivate) {
                call.answer(VideoProfile.STATE_AUDIO_ONLY)
            }
            service.calls[0].hold()
            service.calls[1].unhold()
            SwapActiveCallResponse.getDefaultInstance()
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

    override fun makeCall(
        request: MakeCallRequest,
        responseObserver: StreamObserver<MakeCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            telecomManager.placeCall(Uri.fromParts("tel", request.number, null), Bundle())
            MakeCallResponse.getDefaultInstance()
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

    override fun clearCallHistory(
        request: ClearCallHistoryRequest,
        responseObserver: StreamObserver<ClearCallHistoryResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            context.contentResolver.delete(CallLog.Calls.CONTENT_URI, null, null)
            ClearCallHistoryResponse.getDefaultInstance()
        }
    }

    private suspend fun changeCallEndpoint(endpointType: Int, endpointTypeName: String) {
        val service =
            inCallService
                ?: throw io.grpc.Status.FAILED_PRECONDITION.withDescription(
                        "InCallService not bound"
                    )
                    .asRuntimeException()

        val endpoints =
            withTimeoutOrNull(ENDPOINT_TIMEOUT_MS) {
                availableEndpointsFlow.first { it.any { ep -> ep.endpointType == endpointType } }
            } ?: error("$endpointTypeName CallEndpoint is not available")

        val endpoint = endpoints.first { it.endpointType == endpointType }

        Log.d(
            TAG,
            "Requesting CallEndpoint change to $endpointTypeName endpoint: ${endpoint.endpointName}",
        )
        val deferred = CompletableDeferred<Unit>()
        service.requestCallEndpointChange(
            endpoint,
            context.mainExecutor,
            object : OutcomeReceiver<Void, CallEndpointException> {
                override fun onResult(result: Void?) {
                    Log.i(TAG, "Call endpoint change successful for ${endpoint.endpointName}")
                    deferred.complete(Unit)
                }

                override fun onError(error: CallEndpointException) {
                    Log.e(
                        TAG,
                        "Call endpoint change failed for ${endpoint.endpointName} with error: $error",
                    )
                    deferred.completeExceptionally(error)
                }
            },
        )
        deferred.await()
    }

    companion object {
        @SuppressLint("StaticFieldLeak") private var inCallService: InCallService? = null
        private val availableEndpointsFlow = MutableStateFlow<List<CallEndpoint>>(emptyList())
    }
}
