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

package com.android.bluetooth.call_audio.sink

import android.bluetooth.BluetoothDevice

/**
 * Represents a direct call.
 *
 * <p>Direct calls are 1-on-1 calls with another party. Incoming DirectCalls can be accepted or
 * rejected, in addition to all the base call operations the Call class provides. DirectCalls can be
 * conferenced with other DirectCalls to make a new ConferenceCall. They can also be merged into an
 * existing ConferenceCall.
 *
 * <p>DirectCalls are not typically meant to be instantiated on their own. Instead, its expected
 * that protocols will use this objects as a base for their own implementation specific call
 * objects. This allows standard interface for interacting with calls, which enables upper layers to
 * operate on calls without knowledge of protocol specifics.
 */
abstract class DirectCall(device: BluetoothDevice, protocolId: Int) : Call(device, protocolId) {

    // ---------------------------------------------------------------------------------------------
    // Direct Call Control Commands
    // ---------------------------------------------------------------------------------------------

    // To be implemented by the Calling protocol

    /** Request that this call be accepted if its currently an incoming call */
    open fun accept() {}

    /** Request that this call be rejected if its currently an incoming call */
    open fun reject() {}

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    override fun toString(): String {
        return "<DirectCall uuid=$uuid protocolId=$protocolId>"
    }
}
