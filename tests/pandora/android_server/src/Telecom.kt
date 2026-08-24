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

package com.android.pandora

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.OutcomeReceiver
import android.provider.CallLog
import android.telecom.Call
import android.telecom.CallEndpoint
import android.telecom.CallEndpointException
import android.telecom.InCallService
import android.telecom.PhoneAccount
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import android.telecom.VideoProfile
import android.util.Log
import androidx.annotation.RequiresApi
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import pandora.TelecomGrpc.TelecomImplBase
import pandora.TelecomProto.AnswerCallRequest
import pandora.TelecomProto.AnswerCallResponse
import pandora.TelecomProto.AnswerConnectionRequest
import pandora.TelecomProto.AnswerConnectionResponse
import pandora.TelecomProto.AudioPath
import pandora.TelecomProto.CallState
import pandora.TelecomProto.ClearCallHistoryRequest
import pandora.TelecomProto.ClearCallHistoryResponse
import pandora.TelecomProto.ConnectionDirection
import pandora.TelecomProto.CreateConnectionRequest
import pandora.TelecomProto.CreateConnectionResponse
import pandora.TelecomProto.DeclineCallRequest
import pandora.TelecomProto.DeclineCallResponse
import pandora.TelecomProto.MakeCallRequest
import pandora.TelecomProto.MakeCallResponse
import pandora.TelecomProto.SetAudioPathRequest
import pandora.TelecomProto.SetAudioPathResponse
import pandora.TelecomProto.SwapActiveCallRequest
import pandora.TelecomProto.SwapActiveCallResponse
import pandora.TelecomProto.WaitCallStateRequest
import pandora.TelecomProto.WaitCallStateResponse

@RequiresApi(34)
@kotlinx.coroutines.ExperimentalCoroutinesApi
class Telecom(private val context: Context) : TelecomImplBase(), Closeable {
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))
    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter
    private val telecomManager =
        requireNotNull(context.getSystemService(TelecomManager::class.java)) {
            "TelecomManager service not available"
        }
    private val phoneAccountHandle =
        PhoneAccountHandle(
            ComponentName(context, MockConnectionService::class.java),
            "pandora_mock_connection_service",
        )
    private var serviceConnection: ServiceConnection? = null

    init {
        Log.i(TAG, "Registering MockConnectionService PhoneAccount")
        val phoneAccount =
            PhoneAccount.builder(phoneAccountHandle, "Pandora Mock Connection Account")
                .setCapabilities(
                    PhoneAccount.CAPABILITY_CALL_PROVIDER or
                        PhoneAccount.CAPABILITY_CONNECTION_MANAGER or
                        PhoneAccount.CAPABILITY_SIM_SUBSCRIPTION
                )
                .addSupportedUriScheme(PhoneAccount.SCHEME_TEL)
                .build()
        telecomManager.registerPhoneAccount(phoneAccount)
        val enabled = telecomManager.enablePhoneAccount(phoneAccountHandle, true)
        Log.i(TAG, "enablePhoneAccount result: $enabled")

        val conn =
            object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName, service: IBinder) {
                    val localService = (service as? PandoraInCallService.LocalBinder)?.getService()
                    if (localService != null) {
                        inCallService = localService
                        Log.i(TAG, "PandoraInCallService locally connected")
                    } else {
                        Log.e(TAG, "Unexpected binder service connected: $service")
                    }
                }

                override fun onServiceDisconnected(name: ComponentName) {
                    Log.i(TAG, "PandoraInCallService locally disconnected: $name")
                    inCallService = null
                }
            }
        serviceConnection = conn
        val intent =
            Intent(context, PandoraInCallService::class.java).apply {
                action = LOCAL_BINDING_ACTION
            }
        context.bindService(intent, conn, Context.BIND_AUTO_CREATE)
    }

    override fun close() {
        val activeCalls = inCallService?.calls ?: callsFlow.value
        activeCalls.forEach { call ->
            if (call.details.state == Call.STATE_RINGING) {
                call.reject(false, null)
            } else {
                call.disconnect()
            }
        }
        MockConnectionService.clearConnections("")
        serviceConnection?.let {
            try {
                context.unbindService(it)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to unbind PandoraInCallService: $e")
            }
        }
        scope.cancel()
    }

    class PandoraInCallService : InCallService() {
        inner class LocalBinder : Binder() {
            fun getService(): PandoraInCallService = this@PandoraInCallService
        }

        override fun onBind(intent: Intent?): IBinder? {
            if (intent?.action == LOCAL_BINDING_ACTION) {
                return LocalBinder()
            }
            inCallService = this
            return super.onBind(intent)
        }

        override fun onCallAdded(call: Call) {
            super.onCallAdded(call)
            Log.i(TAG, "onCallAdded: $call, state: ${call.details.state}")
            updateCalls()
            call.registerCallback(
                object : Call.Callback() {
                    override fun onStateChanged(c: Call, state: Int) {
                        Log.i(TAG, "onStateChanged: $c, state: $state")
                        updateCalls()
                    }
                }
            )
        }

        override fun onCallRemoved(call: Call) {
            super.onCallRemoved(call)
            Log.i(TAG, "onCallRemoved: $call")
            updateCalls()
        }

        override fun onCallEndpointChanged(callEndpoint: CallEndpoint) {
            super.onCallEndpointChanged(callEndpoint)
            Log.i(
                TAG,
                "onCallEndpointChanged: ${callEndpoint.endpointName} (type=${callEndpoint.endpointType})",
            )
        }

        override fun onAvailableCallEndpointsChanged(availableEndpoints: List<CallEndpoint>) {
            super.onAvailableCallEndpointsChanged(availableEndpoints)
            Log.i(TAG, "onAvailableCallEndpointsChanged: $availableEndpoints")
            availableEndpointsFlow.value = availableEndpoints
        }

        private fun updateCalls() {
            callsFlow.value = calls.toList()
        }
    }

    private suspend fun getInCallService(): InCallService =
        withTimeoutOrNull(ENDPOINT_TIMEOUT_MS) { inCallServiceFlow.first { it != null } }
            ?: throw io.grpc.Status.FAILED_PRECONDITION.withDescription("InCallService not bound")
                .asRuntimeException()

    override fun createConnection(
        request: CreateConnectionRequest,
        responseObserver: StreamObserver<CreateConnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val uri = Uri.fromParts("tel", request.number, null)
            val extras = Bundle()
            extras.putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, phoneAccountHandle)
            if (request.direction == ConnectionDirection.DIRECTION_INCOMING) {
                extras.putParcelable(TelecomManager.EXTRA_INCOMING_CALL_ADDRESS, uri)
                telecomManager.addNewIncomingCall(phoneAccountHandle, extras)
            } else {
                telecomManager.placeCall(uri, extras)
            }
            CreateConnectionResponse.getDefaultInstance()
        }
    }

    override fun answerConnection(
        request: AnswerConnectionRequest,
        responseObserver: StreamObserver<AnswerConnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            MockConnectionService.answerConnection(request.number)
            AnswerConnectionResponse.getDefaultInstance()
        }
    }

    override fun makeCall(
        request: MakeCallRequest,
        responseObserver: StreamObserver<MakeCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val extras = Bundle()
            extras.putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, phoneAccountHandle)
            telecomManager.placeCall(Uri.fromParts("tel", request.number, null), extras)
            MakeCallResponse.getDefaultInstance()
        }
    }

    override fun answerCall(
        request: AnswerCallRequest,
        responseObserver: StreamObserver<AnswerCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val ringingCall =
                withTimeoutOrNull(CALL_TIMEOUT_MS) {
                        callsFlow.first { calls ->
                            calls.any { it.details.state == Call.STATE_RINGING }
                        }
                    }
                    ?.firstOrNull { it.details.state == Call.STATE_RINGING }
                    ?: inCallService?.calls?.firstOrNull { it.details.state == Call.STATE_RINGING }
                    ?: inCallService?.calls?.firstOrNull()
                    ?: throw io.grpc.Status.NOT_FOUND.withDescription(
                            "No ringing call found to answer"
                        )
                        .asRuntimeException()

            ringingCall.answer(VideoProfile.STATE_AUDIO_ONLY)
            AnswerCallResponse.getDefaultInstance()
        }
    }

    override fun declineCall(
        request: DeclineCallRequest,
        responseObserver: StreamObserver<DeclineCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val allCalls = inCallService?.calls ?: callsFlow.value
            val ringingCalls = allCalls.filter { it.details.state == Call.STATE_RINGING }
            if (ringingCalls.isNotEmpty()) {
                // Reject ringing/waiting calls without disconnecting active call
                ringingCalls.forEach { it.reject(false, null) }
            } else if (allCalls.isNotEmpty()) {
                allCalls.forEach { it.disconnect() }
            } else {
                MockConnectionService.clearConnections("")
            }
            DeclineCallResponse.getDefaultInstance()
        }
    }

    override fun setAudioPath(
        request: SetAudioPathRequest,
        responseObserver: StreamObserver<SetAudioPathResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            when (request.audioPath) {
                AudioPath.AUDIO_PATH_HANDSFREE -> {
                    changeCallEndpoint(CallEndpoint.TYPE_BLUETOOTH, "BT")
                }
                AudioPath.AUDIO_PATH_SPEAKERS -> {
                    changeCallEndpoint(CallEndpoint.TYPE_SPEAKER, "Speaker")
                }
                AudioPath.AUDIO_PATH_UNKNOWN,
                AudioPath.UNRECOGNIZED,
                null -> {}
            }
            SetAudioPathResponse.getDefaultInstance()
        }
    }

    override fun swapActiveCall(
        request: SwapActiveCallRequest,
        responseObserver: StreamObserver<SwapActiveCallResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val service = getInCallService()
            val heldCalls = service.calls.filter { it.details.state == Call.STATE_HOLDING }
            val ringingCalls = service.calls.filter { it.details.state == Call.STATE_RINGING }
            val activeCalls = service.calls.filter { it.details.state == Call.STATE_ACTIVE }

            ringingCalls.forEach { it.answer(VideoProfile.STATE_AUDIO_ONLY) }
            heldCalls.forEach { it.unhold() }
            activeCalls.forEach { it.hold() }

            SwapActiveCallResponse.getDefaultInstance()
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

    override fun waitCallState(
        request: WaitCallStateRequest,
        responseObserver: StreamObserver<WaitCallStateResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val matchedCall =
                withTimeoutOrNull(CALL_TIMEOUT_MS) {
                        callsFlow.first { calls ->
                            calls.any { it.matches(request.state, request.number) }
                        }
                    }
                    ?.firstOrNull { it.matches(request.state, request.number) }
                    ?: inCallService?.calls?.firstOrNull {
                        it.matches(request.state, request.number)
                    }
                    ?: throw io.grpc.Status.DEADLINE_EXCEEDED.withDescription(
                            "Timeout waiting for call state: ${request.state}"
                        )
                        .asRuntimeException()

            WaitCallStateResponse.newBuilder()
                .setState(matchedCall.details.state.toCallState())
                .setNumber(matchedCall.getPhoneNumber())
                .build()
        }
    }

    private suspend fun changeCallEndpoint(targetType: Int, targetTypeName: String) {
        val service = getInCallService()

        val endpoints =
            withTimeoutOrNull(ENDPOINT_TIMEOUT_MS) {
                availableEndpointsFlow.first { it.isNotEmpty() }
            }
                ?: availableEndpointsFlow.value.ifEmpty { null }
                ?: error("No available CallEndpoints found")

        val endpoint =
            if (targetType == CallEndpoint.TYPE_SPEAKER) {
                endpoints.firstOrNull { it.endpointType == CallEndpoint.TYPE_SPEAKER }
                    ?: endpoints.firstOrNull { it.endpointType == CallEndpoint.TYPE_EARPIECE }
                    ?: endpoints.firstOrNull { it.endpointType != CallEndpoint.TYPE_BLUETOOTH }
                    ?: error("No non-Bluetooth CallEndpoint is available (available: $endpoints)")
            } else {
                endpoints.firstOrNull { it.endpointType == CallEndpoint.TYPE_BLUETOOTH }
                    ?: error("Bluetooth CallEndpoint is not available (available: $endpoints)")
            }

        Log.d(
            TAG,
            "Requesting CallEndpoint change to $targetTypeName endpoint: ${endpoint.endpointName} (type=${endpoint.endpointType})",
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
        try {
            deferred.await()
        } catch (e: Exception) {
            Log.w(
                TAG,
                "requestCallEndpointChange failed: $e, will attempt direct headset audio control",
            )
        }
    }

    private companion object {
        const val TAG = "PandoraTelecom"
        const val ENDPOINT_TIMEOUT_MS = 5000L
        const val CALL_TIMEOUT_MS = 10000L
        const val LOCAL_BINDING_ACTION = "com.android.pandora.telecom.IN_CALL_SERVICE_LOCAL"

        @SuppressLint("StaticFieldLeak")
        val inCallServiceFlow = MutableStateFlow<InCallService?>(null)
        var inCallService: InCallService?
            get() = inCallServiceFlow.value
            set(value) {
                inCallServiceFlow.value = value
            }

        val callsFlow = MutableStateFlow<List<Call>>(emptyList())
        val availableEndpointsFlow = MutableStateFlow<List<CallEndpoint>>(emptyList())

        fun Int.toCallState(): CallState =
            when (this) {
                Call.STATE_NEW -> CallState.CALL_STATE_NEW
                Call.STATE_DIALING -> CallState.CALL_STATE_DIALING
                Call.STATE_RINGING -> CallState.CALL_STATE_RINGING
                Call.STATE_HOLDING -> CallState.CALL_STATE_HOLDING
                Call.STATE_ACTIVE -> CallState.CALL_STATE_ACTIVE
                Call.STATE_DISCONNECTED -> CallState.CALL_STATE_DISCONNECTED
                Call.STATE_CONNECTING -> CallState.CALL_STATE_CONNECTING
                Call.STATE_DISCONNECTING -> CallState.CALL_STATE_DISCONNECTING
                else -> CallState.CALL_STATE_UNKNOWN
            }

        fun Call.getPhoneNumber(): String = details.handle?.schemeSpecificPart ?: ""

        fun Call.matches(targetState: CallState, targetNumber: String): Boolean {
            if (details.state.toCallState() != targetState) {
                return false
            }
            if (targetNumber.isNotEmpty()) {
                val callNumber = getPhoneNumber()
                if (!callNumber.contains(targetNumber) && !targetNumber.contains(callNumber)) {
                    return false
                }
            }
            return true
        }
    }
}
