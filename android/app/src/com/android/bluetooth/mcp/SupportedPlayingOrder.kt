/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

package com.android.bluetooth.mcp

/** Supported playing order definition */
object SupportedPlayingOrder {
    const val SINGLE_ONCE = 0x0001
    const val SINGLE_REPEAT = 0x0002
    const val IN_ORDER_ONCE = 0x0004
    const val IN_ORDER_REPEAT = 0x0008
    const val OLDEST_ONCE = 0x0010
    const val OLDEST_REPEAT = 0x0020
    const val NEWEST_ONCE = 0x0040
    const val NEWEST_REPEAT = 0x0080
    const val SHUFFLE_ONCE = 0x0100
    const val SHUFFLE_REPEAT = 0x0200
}
