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

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeAudio
import android.bluetooth.BluetoothLeAudioCodecStatus
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTED
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Log
import com.google.protobuf.Empty
import io.grpc.Status
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.shareIn
import kotlinx.coroutines.withTimeoutOrNull
import pandora.LeAudioGrpc.LeAudioImplBase
import pandora.LeAudioProto.GroupStreamStatus
import pandora.LeAudioProto.LeAudioConnectionPolicy
import pandora.LeAudioProto.LeAudioSetConnectionPolicyRequest
import pandora.LeAudioProto.LeAudioWaitGroupStreamStatusChangedRequest
import pandora.LeAudioProto.OpenRequest

@kotlinx.coroutines.ExperimentalCoroutinesApi
class LeAudio(private val context: Context) : LeAudioImplBase(), Closeable {
    private val scope: CoroutineScope
    private val flow: Flow<Intent>

    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter
    private val bluetoothLeAudio =
        getProfileProxy<BluetoothLeAudio>(context, BluetoothProfile.LE_AUDIO)

    private sealed class LeAudioCallbackEvent {
        data class CodecConfigChanged(val groupId: Int, val status: BluetoothLeAudioCodecStatus) :
            LeAudioCallbackEvent()

        data class GroupNodeAdded(val device: BluetoothDevice, val groupId: Int) :
            LeAudioCallbackEvent()

        data class GroupNodeRemoved(val device: BluetoothDevice, val groupId: Int) :
            LeAudioCallbackEvent()

        data class GroupStatusChanged(val groupId: Int, val groupStatus: Int) :
            LeAudioCallbackEvent()

        data class GroupStreamStatusChanged(val groupId: Int, val groupStreamStatus: Int) :
            LeAudioCallbackEvent()
    }

    init {
        scope = CoroutineScope(Dispatchers.Default)
        val intentFilter = IntentFilter()
        intentFilter.addAction(BluetoothLeAudio.ACTION_LE_AUDIO_CONNECTION_STATE_CHANGED)
        intentFilter.addAction(BluetoothLeAudio.ACTION_LE_AUDIO_ACTIVE_DEVICE_CHANGED)

        flow =
            intentFlow(context, intentFilter, scope)
                .shareIn(scope, SharingStarted.Eagerly, replay = 1)
    }

    private val callbackEvents =
        callbackFlow<LeAudioCallbackEvent> {
                val callback =
                    object : BluetoothLeAudio.Callback {
                        override fun onCodecConfigChanged(
                            groupId: Int,
                            status: BluetoothLeAudioCodecStatus,
                        ) {
                            Log.i(TAG, "onCodecConfigChanged($groupId, $status)")
                            trySend(LeAudioCallbackEvent.CodecConfigChanged(groupId, status))
                        }

                        override fun onGroupNodeAdded(device: BluetoothDevice, groupId: Int) {
                            Log.i(TAG, "onGroupNodeAdded($device, $groupId")
                            trySend(LeAudioCallbackEvent.GroupNodeAdded(device, groupId))
                        }

                        override fun onGroupNodeRemoved(device: BluetoothDevice, groupId: Int) {
                            Log.i(TAG, "onGroupNodeRemoved($device, $groupId)")
                            trySend(LeAudioCallbackEvent.GroupNodeRemoved(device, groupId))
                        }

                        override fun onGroupStatusChanged(groupId: Int, groupStatus: Int) {
                            Log.i(TAG, "onGroupStatusChanged($groupId, $groupStatus)")
                            trySend(LeAudioCallbackEvent.GroupStatusChanged(groupId, groupStatus))
                        }

                        override fun onGroupStreamStatusChanged(
                            groupId: Int,
                            groupStreamStatus: Int,
                        ) {
                            Log.i(TAG, "onGroupStreamStatusChanged($groupId, $groupStreamStatus)")
                            trySend(
                                LeAudioCallbackEvent.GroupStreamStatusChanged(
                                    groupId,
                                    groupStreamStatus,
                                )
                            )
                        }
                    }
                bluetoothLeAudio.registerCallback(context.mainExecutor, callback)

                awaitClose { bluetoothLeAudio.unregisterCallback(callback) }
            }
            .shareIn(scope, SharingStarted.Eagerly, replay = 1)

    fun GroupStreamStatus.toAndroidStatus(): Int {
        return when (this) {
            GroupStreamStatus.GROUP_STREAM_STATUS_IDLE -> BluetoothLeAudio.GROUP_STREAM_STATUS_IDLE
            GroupStreamStatus.GROUP_STREAM_STATUS_STREAMING ->
                BluetoothLeAudio.GROUP_STREAM_STATUS_STREAMING
            else -> {
                BluetoothLeAudio.GROUP_STREAM_STATUS_IDLE
            }
        }
    }

    override fun leAudioSetConnectionPolicy(
        request: LeAudioSetConnectionPolicyRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            val policy =
                when (request.policy) {
                    LeAudioConnectionPolicy.LE_AUDIO_CONNECTION_POLICY_ALLOWED ->
                        CONNECTION_POLICY_ALLOWED
                    LeAudioConnectionPolicy.LE_AUDIO_CONNECTION_POLICY_FORBIDDEN ->
                        CONNECTION_POLICY_FORBIDDEN
                    else -> {
                        throw Status.INVALID_ARGUMENT.withDescription("Invalid connection policy")
                            .asRuntimeException()
                    }
                }

            val device = request.connection.toBluetoothDevice(bluetoothAdapter)
            bluetoothLeAudio.setConnectionPolicy(device, policy)

            Empty.getDefaultInstance()
        }
    }

    override fun close() {
        bluetoothAdapter.closeProfileProxy(BluetoothProfile.LE_AUDIO, bluetoothLeAudio)
        scope.cancel()
    }

    override fun open(request: OpenRequest, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)
            Log.i(TAG, "open: device=$device")

            if (bluetoothLeAudio.getConnectionState(device) != STATE_CONNECTED) {
                val connectionStateFlow =
                    flow
                        .filter {
                            it.action == BluetoothLeAudio.ACTION_LE_AUDIO_CONNECTION_STATE_CHANGED
                        }
                        .filter { it.getBluetoothDeviceExtra() == device }
                        .map {
                            it.getIntExtra(BluetoothProfile.EXTRA_STATE, BluetoothAdapter.ERROR)
                        }
                        .filter { it == STATE_CONNECTED || it == STATE_DISCONNECTED }
                bluetoothLeAudio.connect(device)
                if (bluetoothLeAudio.getConnectionState(device) != STATE_CONNECTED) {
                    val state = withTimeoutOrNull(5000) { connectionStateFlow.first() }
                    if (state == STATE_DISCONNECTED) {
                        throw RuntimeException("open failed, LE_AUDIO has been disconnected")
                    }
                }
            }

            val activeDevices = bluetoothAdapter.getActiveDevices(BluetoothProfile.LE_AUDIO)
            if (device !in activeDevices) {
                val activeDeviceChangedFlow =
                    flow
                        .filter {
                            it.action == BluetoothLeAudio.ACTION_LE_AUDIO_ACTIVE_DEVICE_CHANGED
                        }
                        .filter { it.getBluetoothDeviceExtra() == device }
                bluetoothAdapter.setActiveDevice(device, BluetoothAdapter.ACTIVE_DEVICE_ALL)
                withTimeoutOrNull(2000) { activeDeviceChangedFlow.first() }
            }

            Empty.getDefaultInstance()
        }
    }

    override fun leAudioWaitGroupStreamStatusChanged(
        request: LeAudioWaitGroupStreamStatusChangedRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)
            val groupId = bluetoothLeAudio.getGroupId(device)
            val groupStreamStatus = request.groupStreamStatus
            Log.i(
                TAG,
                "waitLeAudioGroupStreamStatusChanged: device=$device, groupId=$groupId, groupStreamStatus=$groupStreamStatus",
            )
            callbackEvents
                .filterIsInstance<LeAudioCallbackEvent.GroupStreamStatusChanged>()
                .filter {
                    it.groupId == groupId &&
                        it.groupStreamStatus == groupStreamStatus.toAndroidStatus()
                }
                .first()
            Empty.getDefaultInstance()
        }
    }

    private companion object {
        const val TAG = "PandoraLeAudio"
    }
}
