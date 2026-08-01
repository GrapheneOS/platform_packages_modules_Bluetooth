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

package com.android.bluetooth.ccp

/**
 * A class representing a Call Control Profile (CCP) Call. This class corresponds to the
 * bluetooth::ccp::Call struct in the native layer.
 */
class CcpCall(
    val index: Int,
    val state: Int,
    val flags: Int,
    val uri: String,
    val friendlyName: String?,
) {
    override fun toString(): String {
        return "CcpCall{index=$index, state=${CcpUtils.callStateToString(state)}, flags=${CcpUtils.statusFlagsToString(flags)}, uri='${CcpUtils.getSafeUri(uri)}', friendlyName='${CcpUtils.getSafeFriendlyName(friendlyName)}'}"
    }
}
