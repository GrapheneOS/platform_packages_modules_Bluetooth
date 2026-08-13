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

import android.os.Message

/** An object passed through [Message.obj] on state machines */
abstract class HeadsetMessageObject {
    /**
     * Build a representation of this object in a [StringBuilder]
     *
     * @param builder [StringBuilder] provided to build the string
     */
    abstract fun buildString(builder: StringBuilder)

    override fun toString(): String {
        val builder = StringBuilder()
        buildString(builder)
        return builder.toString()
    }
}
