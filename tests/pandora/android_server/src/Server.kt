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
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.util.Log
import io.grpc.BindableService
import io.grpc.Server as GrpcServer
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder
import java.io.Closeable

@kotlinx.coroutines.ExperimentalCoroutinesApi
class Server(context: Context) {

    private val grpcServer: GrpcServer
    private val services: List<BindableService>

    init {
        val bluetoothManager =
            requireNotNull(context.getSystemService(BluetoothManager::class.java)) {
                "BluetoothManager service not available"
            }
        val bluetoothAdapter = bluetoothManager.adapter

        val security = Security(context)

        // If Bluetooth is turned off, the server will try to get the available profiles,
        // but they will be null which will cause the server to crash.
        // Filtering the nullable profiles will allow the user to
        // perform a factory reset to turn the Bluetooth back on.
        services =
            listOf(
                security,
                Host(context, security, this),
                L2cap(context),
                AudioControl(context),
                MediaControl(context),
                MediaPlayer(context),
                Rfcomm(context),
                SecurityStorage(context),
                Os(context),
                Telecom(context),
            ) +
                mapOf(
                        BluetoothProfile.A2DP to ::A2dp,
                        BluetoothProfile.A2DP_SINK to ::A2dpSink,
                        BluetoothProfile.HAP_CLIENT to ::Hap,
                        BluetoothProfile.AVRCP to ::Avrcp,
                        BluetoothProfile.AVRCP_CONTROLLER to ::AvrcpController,
                        BluetoothProfile.GATT to ::Gatt,
                        BluetoothProfile.HEADSET to ::Hfp,
                        BluetoothProfile.HEADSET_CLIENT to ::HfpHandsfree,
                        BluetoothProfile.HID_HOST to ::Hid,
                        BluetoothProfile.PAN to ::Pan,
                        BluetoothProfile.PBAP to ::Pbap,
                        BluetoothProfile.OPP to ::Opp,
                        BluetoothProfile.MAP to ::Map,
                        BluetoothProfile.MAP_CLIENT to ::MapClient,
                        BluetoothProfile.LE_AUDIO to ::LeAudio,
                        BluetoothProfile.VOLUME_CONTROL to ::Vcp,
                    )
                    .filter { bluetoothAdapter.isEnabled }
                    .filter { it.key in bluetoothAdapter.supportedProfiles }
                    .map { it.value(context) }

        val grpcServerBuilder = NettyServerBuilder.forPort(GRPC_PORT)

        services.forEach { grpcServerBuilder.addService(it) }

        grpcServer = grpcServerBuilder.build()

        Log.d(TAG, "Starting Pandora Server")
        grpcServer.start()
        Log.d(TAG, "Pandora Server started at $GRPC_PORT")
    }

    fun shutdown(): GrpcServer = grpcServer.shutdown()

    fun shutdownNow(): GrpcServer = grpcServer.shutdownNow()

    fun awaitTermination() = grpcServer.awaitTermination()

    fun deinit() = services.filterIsInstance<Closeable>().forEach { it.close() }

    private companion object {
        const val TAG = "PandoraServer"
        const val GRPC_PORT = 8999
    }
}
