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

package com.android.bluetooth.pbap

import android.content.Context
import com.android.bluetooth.R
import com.android.internal.annotations.VisibleForTesting

/** Configuration for PBAP profile. */
object BluetoothPbapConfig {

    /** If `true`, owner vcard will be generated from the "Me" profile */
    @JvmStatic
    var useProfileForOwnerVcard = true
        private set

    /** If `true`, include photos in contact information returned to PCE */
    @JvmStatic
    var includePhotosInVcard = false
        @VisibleForTesting set

    @JvmStatic
    fun init(ctx: Context) {
        val r = ctx.resources
        if (r != null) {
            useProfileForOwnerVcard = r.getBoolean(R.bool.pbap_use_profile_for_owner_vcard)
            includePhotosInVcard = r.getBoolean(R.bool.pbap_include_photos_in_vcard)
        }
    }
}
