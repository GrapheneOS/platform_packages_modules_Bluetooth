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

package com.android.bluetooth.hfp

/** A blob of data representing AG's device state in response to an AT+CIND command from HF */
class HeadsetDeviceState(
    /**
     * Service availability indicator
     *
     * * 0 - no service, no home/roam network is available
     * * 1 - presence of service, home/roam network available
     */
    val service: Int,

    /**
     * Roaming status indicator
     *
     * * 0 - roaming is not active
     * * 1 - roaming is active
     */
    val roam: Int,

    /** Signal strength indicator, value ranges from 0 to 5 */
    val signal: Int,

    /** Battery charge indicator from AG, value ranges from 0 to 5 */
    val batteryCharge: Int,
) : HeadsetMessageObject() {

    override fun buildString(builder: StringBuilder) {
        builder
            .append(javaClass.simpleName)
            .append("[hasCellularService=")
            .append(service)
            .append(", isRoaming=")
            .append(roam)
            .append(", signalStrength=")
            .append(signal)
            .append(", batteryCharge=")
            .append(batteryCharge)
            .append("]")
    }
}
