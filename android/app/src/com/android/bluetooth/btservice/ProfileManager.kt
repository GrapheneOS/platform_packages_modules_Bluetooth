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

package com.android.bluetooth.btservice

import android.util.Log
import com.android.bluetooth.Util
import com.android.bluetooth.profile.ProfileService
import java.util.Optional

private const val TAG = Util.BT_PREFIX + "ProfileManager"

class ProfileManager {

    // Profiles go from Registered -> Started -> Running
    private val registered = mutableListOf<ProfileService>()

    // TODO(b/543538260): Make private in CL chain
    val started = hashMapOf<Int, ProfileService>()

    // TODO(b/543538260): Make private in CL chain
    val running = mutableListOf<ProfileService>()

    fun register(profile: ProfileService) {
        if (registered.contains(profile)) {
            Log.e(TAG, "register: $profile already registered.")
            return
        }
        registered.add(profile)
    }

    fun unregister(profile: ProfileService) {
        if (!registered.contains(profile)) {
            Log.e(TAG, "unregister: $profile not registered")
            return
        }
        registered.remove(profile)
    }

    fun isRegistered(profile: ProfileService) = registered.contains(profile)

    fun areAllSupportedProfilesRegisteredAndRunning(): Boolean {
        val supportedSize = Config.getSupportedProfiles().size
        if (supportedSize == registered.size && supportedSize == running.size) {
            return true
        }

        Log.e(
            TAG,
            "areAllSupportedProfilesRegisteredAndRunning(): Not all supported profiles are" +
                " registered and running; supported=$supportedSize, registered=${registered.size}" +
                ", running=${running.size})",
        )
        return false
    }

    fun findStarted(id: Int) = Optional.ofNullable(started[id])

    fun dump(stringBuilder: StringBuilder) = registered.forEach { profile ->
        profile.dump(stringBuilder)
        stringBuilder.append("\n")
    }
}
