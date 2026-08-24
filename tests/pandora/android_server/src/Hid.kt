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

import android.bluetooth.BluetoothHidHost
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.util.Log
import com.google.protobuf.Empty
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import pandora.HIDGrpc.HIDImplBase
import pandora.HidProto.SendHostReportRequest
import pandora.HidProto.SendHostReportResponse

@kotlinx.coroutines.ExperimentalCoroutinesApi
class Hid(private val context: Context) : HIDImplBase(), Closeable {
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))

    private val bluetoothManager =
        requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
            "BluetoothManager service not available"
        }
    private val bluetoothAdapter = bluetoothManager.adapter
    private val bluetoothHidHost =
        getProfileProxy<BluetoothHidHost>(context, BluetoothProfile.HID_HOST)

    override fun close() {
        // Deinit the CoroutineScope
        scope.cancel()
        bluetoothAdapter.closeProfileProxy(BluetoothProfile.HID_HOST, bluetoothHidHost)
    }

    override fun connectHost(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            val bluetoothDevice =
                bluetoothAdapter.bondedDevices.firstOrNull()
                    ?: throw IllegalStateException("No bonded device found")
            Log.i(TAG, "connectHost: address=$bluetoothDevice")

            bluetoothDevice.connect()
            Empty.getDefaultInstance()
        }
    }

    override fun disconnectHost(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary(scope, responseObserver) {
            val bluetoothDevice =
                bluetoothAdapter.bondedDevices.firstOrNull()
                    ?: throw IllegalStateException("No bonded device found")
            Log.i(TAG, "disconnectHost: address=$bluetoothDevice")

            bluetoothDevice.disconnect()
            Empty.getDefaultInstance()
        }
    }

    override fun sendHostReport(
        request: SendHostReportRequest,
        responseObserver: StreamObserver<SendHostReportResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            bluetoothHidHost.setReport(
                request.address.toBluetoothDevice(bluetoothAdapter),
                request.reportType.number.toByte(),
                request.report,
            )
            SendHostReportResponse.getDefaultInstance()
        }
    }

    private companion object {
        const val TAG = "PandoraHid"
    }
}
