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

package com.android.bluetooth.sap

import android.hardware.radio.sap.ISap

/** ISapRilReceiver is used to send messages */
interface ISapRilReceiver : ISap {
    /** Set sapProxy to null */
    fun resetSapProxy()

    /** Notify SapServer that this class is ready for shutdown. */
    fun notifyShutdown()

    /** Notify SapServer that the RIL socket is connected */
    fun sendRilConnectMessage()

    /** Get sapProxyLock */
    val sapProxyLock: Any

    /** Verifies sapProxy is not null */
    val isProxyValid: Boolean
}
