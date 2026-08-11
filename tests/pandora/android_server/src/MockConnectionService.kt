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

import android.telecom.Connection
import android.telecom.ConnectionRequest
import android.telecom.ConnectionService
import android.telecom.DisconnectCause
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import android.util.Log
import java.util.concurrent.CopyOnWriteArrayList

/** A mock [ConnectionService] that can be used to simulate a call connection in [Telecom]. */
class MockConnectionService : ConnectionService() {

    override fun onCreateOutgoingConnection(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ): Connection? {
        if (request == null) return null
        Log.i(TAG, "onCreateOutgoingConnection: ${request.address}")
        val connection = MockConnection()
        connection.setAddress(request.address, TelecomManager.PRESENTATION_ALLOWED)
        connection.setDialing()
        connections.add(connection)
        latestConnection = connection
        return connection
    }

    override fun onCreateOutgoingConnectionFailed(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ) {
        Log.w(TAG, "onCreateOutgoingConnectionFailed: ${request?.address}")
        latestConnection = null
    }

    override fun onCreateIncomingConnection(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ): Connection? {
        if (request == null) return null
        Log.i(TAG, "onCreateIncomingConnection: ${request.address}")
        val connection = MockConnection()
        connection.setAddress(request.address, TelecomManager.PRESENTATION_ALLOWED)
        connection.setRinging()
        connections.add(connection)
        latestConnection = connection
        return connection
    }

    override fun onCreateIncomingConnectionFailed(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ) {
        Log.w(TAG, "onCreateIncomingConnectionFailed: ${request?.address}")
        latestConnection = null
    }

    companion object {
        private const val TAG = "PandoraMockConnectionService"
        val connections = CopyOnWriteArrayList<MockConnection>()
        var latestConnection: MockConnection? = null

        fun answerConnection(number: String) {
            Log.i(TAG, "answerConnection: number=$number, latestConnection=$latestConnection")
            val target =
                if (number.isNotEmpty()) {
                    connections.find {
                        it.address?.schemeSpecificPart == number ||
                            it.address?.toString()?.contains(number) == true
                    } ?: latestConnection
                } else {
                    latestConnection
                }
            target?.setActive()
        }

        fun clearConnections(number: String) {
            Log.i(TAG, "clearConnections: number=$number")
            if (number.isNotEmpty()) {
                val targets = connections.filter {
                    it.address?.schemeSpecificPart == number ||
                        it.address?.toString()?.contains(number) == true
                }
                targets.forEach {
                    it.setDisconnected(DisconnectCause(DisconnectCause.LOCAL))
                    it.destroy()
                }
                connections.removeAll(targets.toSet())
                if (latestConnection in targets) {
                    latestConnection = connections.lastOrNull()
                }
            } else {
                connections.forEach {
                    it.setDisconnected(DisconnectCause(DisconnectCause.LOCAL))
                    it.destroy()
                }
                connections.clear()
                latestConnection = null
            }
        }
    }
}
