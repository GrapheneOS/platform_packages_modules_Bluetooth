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

/** An object that represents AG indicator enable states */
class HeadsetAgIndicatorEnableState(
    val service: Boolean,
    val roam: Boolean,
    val signal: Boolean,
    val battery: Boolean,
) : HeadsetMessageObject() {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HeadsetAgIndicatorEnableState) return false

        return service == other.service &&
            roam == other.roam &&
            signal == other.signal &&
            battery == other.battery
    }

    override fun hashCode(): Int {
        var result = 0
        if (service) result += 1
        if (roam) result += 2
        if (signal) result += 4
        if (battery) result += 8
        return result
    }

    override fun buildString(builder: StringBuilder) {
        builder
            .append(javaClass.simpleName)
            .append("[service=")
            .append(service)
            .append(", roam=")
            .append(roam)
            .append(", signal=")
            .append(signal)
            .append(", battery=")
            .append(battery)
            .append("]")
    }
}
