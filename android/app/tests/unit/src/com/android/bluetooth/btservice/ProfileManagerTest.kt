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

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import androidx.test.filters.SmallTest
import com.android.bluetooth.a2dp.A2dpService
import com.android.bluetooth.profile.ConnectableProfile
import com.android.bluetooth.profile.ProfileService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [ProfileManager]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class ProfileManagerTest {

    private val profile1 = mock<ProfileService>()
    private val profile2 = mock<ProfileService>()

    private val profileManager = ProfileManager()

    @Test
    fun register_addsProfile() {
        profileManager.register(profile1)

        assertThat(profileManager.isRegistered(profile1)).isTrue()
        assertThat(profileManager.isRegistered(profile2)).isFalse()
    }

    @Test
    fun register_duplicateProfile_doesNotAddTwice() {
        profileManager.register(profile1)
        profileManager.register(profile1)

        profileManager.unregister(profile1)

        assertThat(profileManager.isRegistered(profile1)).isFalse()
    }

    @Test
    fun unregister_removesProfile() {
        profileManager.register(profile1)
        profileManager.register(profile2)

        profileManager.unregister(profile1)

        assertThat(profileManager.isRegistered(profile1)).isFalse()
        assertThat(profileManager.isRegistered(profile2)).isTrue()
    }

    @Test
    fun unregister_notRegistered_doesNothing() {
        profileManager.register(profile1)
        profileManager.unregister(profile2)

        assertThat(profileManager.isRegistered(profile1)).isTrue()
        assertThat(profileManager.isRegistered(profile2)).isFalse()
    }

    @Test
    fun areAllSupportedProfilesRegisteredAndRunning_whenAllMatch_returnsTrue() {
        val supportedSize = Config.getSupportedProfiles().size

        repeat(supportedSize) {
            val profile = mock<ProfileService>()
            profileManager.register(profile)
            profileManager.addRunning(profile)
        }

        assertThat(profileManager.areAllSupportedProfilesRegisteredAndRunning()).isTrue()
    }

    @Test
    fun areAllSupportedProfilesRegisteredAndRunning_whenRegisteredCountMismatches_returnsFalse() {
        val supportedSize = Config.getSupportedProfiles().size

        // Only register (supportedSize - 1) profiles
        repeat(supportedSize - 1) {
            val profile = mock<ProfileService>()
            profileManager.register(profile)
            profileManager.addRunning(profile)
        }

        assertThat(profileManager.areAllSupportedProfilesRegisteredAndRunning()).isFalse()
    }

    @Test
    fun areAllSupportedProfilesRegisteredAndRunning_whenRunningCountMismatches_returnsFalse() {
        val supportedSize = Config.getSupportedProfiles().size

        // Register all supported profiles, but leave one out of 'running'
        repeat(supportedSize) { profileManager.register(mock()) }
        repeat(supportedSize - 1) { profileManager.addRunning(mock()) }

        assertThat(profileManager.areAllSupportedProfilesRegisteredAndRunning()).isFalse()
    }

    @Test
    fun findStarted_whenProfileIsStarted_returnsOptionalWithProfile() {
        val profileId = 1
        profileManager.addStartedForTesting(profileId, profile1)
        val result = profileManager.findStarted(profileId)

        assertThat(result.isPresent).isTrue()
        assertThat(result.get()).isEqualTo(profile1)
    }

    @Test
    fun findStarted_whenProfileIsNotStarted_returnsEmptyOptional() {
        val profileId = 1
        val result = profileManager.findStarted(profileId)

        assertThat(result.isPresent).isFalse()
    }

    @Test
    fun findStartedByClass_whenStartedAndTypeMatches_returnsProfile() {
        val a2dpService = mock<A2dpService>()
        profileManager.addStartedForTesting(BluetoothProfile.A2DP, a2dpService)

        val result = profileManager.findStarted(A2dpService::class.java)

        assertThat(result.isPresent).isTrue()
        assertThat(result.get()).isEqualTo(a2dpService)
    }

    @Test
    fun findStartedByClass_whenStartedButTypeMismatches_returnsEmpty() {
        // Place a non-A2dpService instance at the A2DP profile ID
        val regularService = mock<ProfileService>()
        profileManager.addStartedForTesting(BluetoothProfile.A2DP, regularService)

        val result = profileManager.findStarted(A2dpService::class.java)

        assertThat(result.isPresent).isFalse()
    }

    @Test
    fun findStartedConnectable_whenProfileIsConnectable_returnsProfile() {
        val connectableProfile = mock<ConnectableProfile>()
        val profileId = 1
        profileManager.addStartedForTesting(profileId, connectableProfile)

        val result = profileManager.findStartedConnectable(profileId)

        assertThat(result.isPresent).isTrue()
        assertThat(result.get()).isEqualTo(connectableProfile)
    }

    @Test
    fun findStartedConnectable_whenProfileIsNotConnectable_returnsEmpty() {
        val regularProfile = mock<ProfileService>()
        val profileId = 1
        profileManager.addStartedForTesting(profileId, regularProfile)

        val result = profileManager.findStartedConnectable(profileId)

        assertThat(result.isPresent).isFalse()
    }

    @Test
    fun areAllConnectionPoliciesUnknown_whenAllConnectablesHaveUnknownPolicy_returnsTrue() {
        val device = mock<BluetoothDevice>()
        val connectable = mock<ConnectableProfile>()
        doReturn(BluetoothProfile.CONNECTION_POLICY_UNKNOWN)
            .whenever(connectable)
            .getConnectionPolicy(device)

        profileManager.addStartedForTesting(1, connectable)

        assertThat(profileManager.areAllConnectionPoliciesUnknown(device)).isTrue()
    }

    @Test
    fun areAllConnectionPoliciesUnknown_whenOneConnectableHasKnownPolicy_returnsFalse() {
        val device = mock<BluetoothDevice>()
        val connectable1 = mock<ConnectableProfile>()
        val connectable2 = mock<ConnectableProfile>()
        doReturn(BluetoothProfile.CONNECTION_POLICY_UNKNOWN)
            .whenever(connectable1)
            .getConnectionPolicy(device)
        doReturn(BluetoothProfile.CONNECTION_POLICY_ALLOWED)
            .whenever(connectable2)
            .getConnectionPolicy(device)

        profileManager.addStartedForTesting(1, connectable1)
        profileManager.addStartedForTesting(2, connectable2)

        assertThat(profileManager.areAllConnectionPoliciesUnknown(device)).isFalse()
    }

    @Test
    fun dump_invokesDumpOnRegisteredProfilesAndAppendsNewlines() {
        val stringBuilder = StringBuilder()
        profileManager.register(profile1)
        profileManager.register(profile2)

        profileManager.dump(stringBuilder)

        verify(profile1).dump(stringBuilder)
        verify(profile2).dump(stringBuilder)
        assertThat(stringBuilder.toString()).isEqualTo("\n\n")
    }
}
