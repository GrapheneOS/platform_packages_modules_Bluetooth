/*
 * Copyright (C) 2024 The Android Open Source Project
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

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.util.Log
import com.google.protobuf.Any
import com.google.protobuf.ByteString
import io.grpc.stub.StreamObserver
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.flow
import pandora.l2cap.L2CAPGrpc.L2CAPImplBase
import pandora.l2cap.L2CAPProto.Channel
import pandora.l2cap.L2CAPProto.CommandRejectReason
import pandora.l2cap.L2CAPProto.ConnectRequest
import pandora.l2cap.L2CAPProto.ConnectResponse
import pandora.l2cap.L2CAPProto.DisconnectRequest
import pandora.l2cap.L2CAPProto.DisconnectResponse
import pandora.l2cap.L2CAPProto.ReceiveRequest
import pandora.l2cap.L2CAPProto.ReceiveResponse
import pandora.l2cap.L2CAPProto.SendRequest
import pandora.l2cap.L2CAPProto.SendResponse
import pandora.l2cap.L2CAPProto.WaitConnectionRequest
import pandora.l2cap.L2CAPProto.WaitConnectionResponse
import pandora.l2cap.L2CAPProto.WaitDisconnectionRequest
import pandora.l2cap.L2CAPProto.WaitDisconnectionResponse

@kotlinx.coroutines.ExperimentalCoroutinesApi
class L2cap(private val context: Context) : L2CAPImplBase(), Closeable {
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))
    private val channelIdCounter = AtomicLong(1)

    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter
    private val channels: HashMap<Long, BluetoothSocket> = hashMapOf()

    override fun close() {
        // Deinit the CoroutineScope
        scope.cancel()
    }

    override fun connect(
        request: ConnectRequest,
        responseObserver: StreamObserver<ConnectResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val device = request.connection.toBluetoothDevice(bluetoothAdapter)

            val psm =
                when {
                    request.hasBasic() -> request.basic.psm
                    request.hasLeCreditBased() -> request.leCreditBased.spsm
                    request.hasEnhancedCreditBased() -> request.enhancedCreditBased.spsm
                    else -> throw RuntimeException("unreachable")
                }
            Log.i(TAG, "connect: $device psm: $psm")

            val bluetoothSocket = device.createInsecureL2capChannel(psm)
            bluetoothSocket.connect()
            val channelId = getNewChannelId()
            channels[channelId] = bluetoothSocket

            Log.d(TAG, "connect: channelId=$channelId")
            ConnectResponse.newBuilder().setChannel(craftChannel(channelId)).build()
        }
    }

    override fun waitConnection(
        request: WaitConnectionRequest,
        responseObserver: StreamObserver<WaitConnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val device: BluetoothDevice? =
                try {
                    request.connection.toBluetoothDevice(bluetoothAdapter)
                } catch (e: Exception) {
                    Log.w(TAG, e)
                    null
                }

            Log.i(TAG, "waitConnection: $device")

            val psm =
                when {
                    request.hasBasic() -> request.basic.psm
                    request.hasLeCreditBased() -> request.leCreditBased.spsm
                    request.hasEnhancedCreditBased() -> request.enhancedCreditBased.spsm
                    else -> throw RuntimeException("unreachable")
                }

            var bluetoothSocket: BluetoothSocket?

            while (true) {
                val bluetoothServerSocket =
                    if (psm == 0) {
                        bluetoothAdapter.listenUsingInsecureL2capChannel()
                    } else {
                        bluetoothAdapter.listenUsingInsecureL2capOn(psm)
                    }
                bluetoothSocket = bluetoothServerSocket.accept()
                bluetoothServerSocket.close()
                if (device != null && bluetoothSocket.remoteDevice != device) continue
                break
            }

            val channelId = getNewChannelId()
            val socket = checkNotNull(bluetoothSocket) { "Accepted BluetoothSocket is null" }
            channels[channelId] = socket

            Log.d(TAG, "waitConnection: channelId=$channelId")
            WaitConnectionResponse.newBuilder().setChannel(craftChannel(channelId)).build()
        }
    }

    override fun disconnect(
        request: DisconnectRequest,
        responseObserver: StreamObserver<DisconnectResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val channel = request.channel
            val bluetoothSocket = channel.toBluetoothSocket(channels)
            Log.i(TAG, "disconnect: ${channel.id()} ")

            try {
                bluetoothSocket.close()
                DisconnectResponse.getDefaultInstance()
            } catch (e: IOException) {
                Log.e(TAG, "disconnect: exception while closing the socket: $e")

                DisconnectResponse.newBuilder()
                    .setErrorValue(CommandRejectReason.COMMAND_NOT_UNDERSTOOD_VALUE)
                    .build()
            } finally {
                channels.remove(channel.id())
            }
        }
    }

    override fun waitDisconnection(
        request: WaitDisconnectionRequest,
        responseObserver: StreamObserver<WaitDisconnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "waitDisconnection: ${request.channel.id()}")
            val bluetoothSocket = request.channel.toBluetoothSocket(channels)

            while (bluetoothSocket.isConnected) Thread.sleep(100)

            WaitDisconnectionResponse.getDefaultInstance()
        }
    }

    override fun send(request: SendRequest, responseObserver: StreamObserver<SendResponse>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "send")
            val bluetoothSocket = request.channel.toBluetoothSocket(channels)
            val outputStream = bluetoothSocket.outputStream

            outputStream.write(request.data.toByteArray())
            outputStream.flush()

            SendResponse.newBuilder().build()
        }
    }

    override fun receive(
        request: ReceiveRequest,
        responseObserver: StreamObserver<ReceiveResponse>,
    ) {
        Log.i(TAG, "receive")
        val bluetoothSocket = request.channel.toBluetoothSocket(channels)
        val inputStream = bluetoothSocket.inputStream
        grpcServerStream(scope, responseObserver) {
            flow {
                val buffer = ByteArray(BUFFER_SIZE)
                inputStream.read(buffer, 0, BUFFER_SIZE)
                val data = ByteString.copyFrom(buffer)
                val response = ReceiveResponse.newBuilder().setData(data).build()
                emit(response)
            }
        }
    }

    fun getNewChannelId(): Long = channelIdCounter.getAndIncrement()

    fun craftChannel(id: Long): Channel {
        val cookie = Any.newBuilder().setValue(ByteString.copyFromUtf8(id.toString())).build()
        return Channel.newBuilder().setCookie(cookie).build()
    }

    fun Channel.id(): Long = cookie.value.toStringUtf8().toLong()

    fun Channel.toBluetoothSocket(channels: HashMap<Long, BluetoothSocket>): BluetoothSocket =
        checkNotNull(channels[id()]) { "BluetoothSocket for channel ${id()} not found" }

    private companion object {
        const val TAG = "PandoraL2cap"
        const val BLUETOOTH_SERVER_SOCKET_TIMEOUT: Int = 10000
        const val BUFFER_SIZE = 512
    }
}
