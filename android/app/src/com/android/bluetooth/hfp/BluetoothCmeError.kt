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

/** Constants for extended AT error codes specified by the Handsfree profile. */
object BluetoothCmeError {
    const val AG_FAILURE = 0
    const val NO_CONNECTION_TO_PHONE = 1
    const val OPERATION_NOT_ALLOWED = 3
    const val OPERATION_NOT_SUPPORTED = 4
    const val PIN_REQUIRED = 5
    const val SIM_MISSING = 10
    const val SIM_PIN_REQUIRED = 11
    const val SIM_PUK_REQUIRED = 12
    const val SIM_FAILURE = 13
    const val SIM_BUSY = 14
    const val WRONG_PASSWORD = 16
    const val SIM_PIN2_REQUIRED = 17
    const val SIM_PUK2_REQUIRED = 18
    const val MEMORY_FULL = 20
    const val INVALID_INDEX = 21
    const val MEMORY_FAILURE = 23
    const val TEXT_TOO_LONG = 24
    const val TEXT_HAS_INVALID_CHARS = 25
    const val DIAL_STRING_TOO_LONG = 26
    const val DIAL_STRING_HAS_INVALID_CHARS = 27
    const val NO_SERVICE = 30
    const val ONLY_911_ALLOWED = 32
}
