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

import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.util.Log
import com.google.protobuf.ByteString
import io.grpc.stub.StreamObserver
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.withContext
import pandora.RFCOMMGrpc.RFCOMMImplBase
import pandora.RfcommProto.AcceptConnectionRequest
import pandora.RfcommProto.AcceptConnectionResponse
import pandora.RfcommProto.ConnectionRequest
import pandora.RfcommProto.ConnectionResponse
import pandora.RfcommProto.DisconnectionRequest
import pandora.RfcommProto.DisconnectionResponse
import pandora.RfcommProto.RfcommConnection
import pandora.RfcommProto.RxRequest
import pandora.RfcommProto.RxResponse
import pandora.RfcommProto.ServerId
import pandora.RfcommProto.StartServerRequest
import pandora.RfcommProto.StartServerResponse
import pandora.RfcommProto.TxRequest
import pandora.RfcommProto.TxResponse

@kotlinx.coroutines.ExperimentalCoroutinesApi
class Rfcomm(private val context: Context) : RFCOMMImplBase(), Closeable {

    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))

    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter

    private var currentCookie = INITIAL_COOKIE // Non-zero cookie RFCo(mm)

    data class Connection(
        val connection: BluetoothSocket,
        val inputStream: InputStream,
        val outputStream: OutputStream,
    )

    private val serverMap = mutableMapOf<Int, BluetoothServerSocket>()
    private val connectionMap = mutableMapOf<Int, Connection>()

    override fun close() {
        scope.cancel()
    }

    override fun connectToServer(
        request: ConnectionRequest,
        responseObserver: StreamObserver<ConnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "Connect: address=${request.address}")

            val device = request.address.toBluetoothDevice(bluetoothAdapter)
            val clientSocket =
                device.createInsecureRfcommSocketToServiceRecord(UUID.fromString(request.uuid))

            try {
                clientSocket.connect()
            } catch (e: IOException) {
                Log.e(TAG, "Connect failed with exception: $e")
                throw RuntimeException("RFCOMM connect failure")
            }

            Log.i(TAG, "connected: socket= $clientSocket")
            val connectedClientSocket = currentCookie++
            val tmpIn = clientSocket.inputStream
            val tmpOut = clientSocket.outputStream
            connectionMap[connectedClientSocket] = Connection(clientSocket, tmpIn, tmpOut)

            ConnectionResponse.newBuilder()
                .setConnection(RfcommConnection.newBuilder().setId(connectedClientSocket).build())
                .build()
        }
    }

    override fun disconnect(
        request: DisconnectionRequest,
        responseObserver: StreamObserver<DisconnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val id = request.connection.id
            Log.i(TAG, "Disconnect: id=$id")

            val conn =
                connectionMap.remove(id) ?: throw RuntimeException("Unknown connection identifier")

            conn.connection.close()

            DisconnectionResponse.newBuilder().build()
        }
    }

    override fun startServer(
        request: StartServerRequest,
        responseObserver: StreamObserver<StartServerResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "StartServer")

            val serverSocket =
                bluetoothAdapter.listenUsingInsecureRfcommWithServiceRecord(
                    request.name,
                    UUID.fromString(request.uuid),
                )
            val serverSocketCookie = currentCookie++
            serverMap[serverSocketCookie] = serverSocket

            StartServerResponse.newBuilder()
                .setServer(ServerId.newBuilder().setId(serverSocketCookie).build())
                .build()
        }
    }

    override fun acceptConnection(
        request: AcceptConnectionRequest,
        responseObserver: StreamObserver<AcceptConnectionResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "Accept: id=${request.server.id}")

            val serverSocket =
                checkNotNull(serverMap[request.server.id]) {
                    "Unknown server identifier ${request.server.id}"
                }

            val acceptedSocket: BluetoothSocket =
                try {
                    serverSocket.accept(ACCEPT_TIMEOUT_MS)
                } catch (e: IOException) {
                    Log.e(TAG, "Accept failed with exception", e)
                    throw RuntimeException("RFCOMM accept failure")
                }

            Log.i(TAG, "accepted: socket=$acceptedSocket")
            val acceptedSocketCookie = currentCookie++
            val tmpIn = acceptedSocket.inputStream
            val tmpOut = acceptedSocket.outputStream
            connectionMap[acceptedSocketCookie] = Connection(acceptedSocket, tmpIn, tmpOut)

            AcceptConnectionResponse.newBuilder()
                .setConnection(RfcommConnection.newBuilder().setId(acceptedSocketCookie).build())
                .build()
        }
    }

    override fun send(request: TxRequest, responseObserver: StreamObserver<TxResponse>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "Send: id=${request.connection.id}")

            if (request.data.isEmpty) {
                throw RuntimeException("Invalid data parameter")
            }
            val conn =
                checkNotNull(connectionMap[request.connection.id]) {
                    "Unknown connection identifier"
                }

            val data = request.data.toByteArray()
            val socketOut = conn.outputStream

            withContext(Dispatchers.IO) {
                try {
                    socketOut.write(data)
                    socketOut.flush()
                } catch (e: IOException) {
                    Log.e(TAG, "Exception while writing output stream", e)
                }
            }

            TxResponse.newBuilder().build()
        }
    }

    override fun receive(request: RxRequest, responseObserver: StreamObserver<RxResponse>) {
        grpcUnary(scope, responseObserver) {
            Log.i(TAG, "Receive: id=${request.connection.id}")

            val conn =
                checkNotNull(connectionMap[request.connection.id]) {
                    "Unknown connection identifier"
                }

            val data = ByteArray(BUFFER_SIZE)
            val socketIn = conn.inputStream

            withContext(Dispatchers.IO) {
                try {
                    socketIn.read(data)
                } catch (e: IOException) {
                    Log.e(TAG, "Exception while reading from input stream", e)
                }
            }

            RxResponse.newBuilder().setData(ByteString.copyFrom(data)).build()
        }
    }

    private companion object {
        const val TAG = "PandoraRfcomm"
        const val BUFFER_SIZE = 512
        const val INITIAL_COOKIE = 0x12FC0
        const val ACCEPT_TIMEOUT_MS = 2000
    }
}
