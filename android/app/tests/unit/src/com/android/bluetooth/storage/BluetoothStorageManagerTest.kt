/*
 * Copyright (C) 2025 The Android Open Source Project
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

package com.android.bluetooth.storage

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.BOND_BONDED
import android.bluetooth.BluetoothDevice.BOND_NONE
import android.bluetooth.BluetoothDevice.METADATA_MODEL_NAME
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN
import android.bluetooth.BluetoothSinkAudioPolicy
import android.content.pm.PackageManager
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.TestUtils.mockGetRemoteDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FlagsWrapper
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.anyInt
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.whenever
import platform.test.runner.parameterized.Parameters

@RunWith(BluetoothTestRunner::class)
@ExperimentalCoroutinesApi
class BluetoothStorageManagerTest(flags: FlagsWrapper) : BaseRealStorageManagerTest() {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)

    @Mock private lateinit var packageManager: PackageManager

    private val device1 = getTestDevice(0)
    private val device2 = getTestDevice(1)
    private val key = METADATA_MODEL_NAME
    private val value = "This is the value".toByteArray()

    @Before
    fun setUp() {
        doReturn(emptySet<BluetoothDevice>()).whenever(adapterService).bondedDevices
        doReturn(packageManager).whenever(adapterService).packageManager
        doReturn("test.app").whenever(packageManager).getNameForUid(anyInt())
        mockGetRemoteDevice(adapterService, device1, device2)
    }

    fun emulateBluetoothRestart() {
        // cleanup cancels the scope allowing DataStore to release the file lock
        storage.cleanup()

        // Create a new storage manager to simulate a restart
        storage = BluetoothStorageManager(adapterService, testDispatcher)
        storage.initialize()
    }

    @Test
    fun tetheringOn_isPersisted() =
        runTest(testDispatcher) {
            // Set the tethering state to true
            storage.setTetheringOn(true)
            assertThat(storage.isTetheringOn()).isTrue()

            // Simulate a Bluetooth restart / device reboot
            emulateBluetoothRestart()

            // Verifies the state is correctly restored from persistent storage
            assertThat(storage.isTetheringOn()).isTrue()
        }

    @Test
    fun setGetProfileConnectionPolicy() =
        runTest(testDispatcher) {
            val profile = BluetoothProfile.A2DP
            val policy = CONNECTION_POLICY_ALLOWED

            assertThat(storage.getProfileConnectionPolicy(device1, profile))
                .isEqualTo(CONNECTION_POLICY_UNKNOWN)

            storage.setProfileConnectionPolicy(device1, profile, policy)

            assertThat(storage.getProfileConnectionPolicy(device1, profile)).isEqualTo(policy)
        }

    @Test
    fun setGetCustomMetadata() =
        runTest(testDispatcher) {
            assertThat(storage.getCustomMetadata(device1, key)).isNull()
            assertThat(storage.setCustomMetadata(device1, key, value)).isTrue()
            assertThat(storage.getCustomMetadata(device1, key)).isEqualTo(value)
        }

    @Test
    fun setCustomMetadata_twiceWithSameValue_returnsFalse() =
        runTest(testDispatcher) {
            assertThat(storage.getCustomMetadata(device1, key)).isNull()
            assertThat(storage.setCustomMetadata(device1, key, value)).isTrue()
            assertThat(storage.setCustomMetadata(device1, key, value)).isFalse()
        }

    @Test
    fun setCustomMetadata_withEmptyValue_removesMetadata() =
        runTest(testDispatcher) {
            setGetCustomMetadata()

            // Set an empty byte array, which should remove the metadata
            storage.setCustomMetadata(device1, key, byteArrayOf())

            // Verify the metadata is removed (get returns null)
            assertThat(storage.getCustomMetadata(device1, key)).isNull()
        }

    @Test
    fun deviceConnectionHistory() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getMostRecentlyConnectedDevices()).isEmpty()

            storage.onDeviceConnected(device1, BluetoothProfile.A2DP)
            assertThat(storage.getMostRecentlyConnectedDevices()).containsExactly(device1)

            storage.onDeviceConnected(device2, BluetoothProfile.HEADSET)
            assertThat(storage.getMostRecentlyConnectedDevices())
                .containsExactly(device2, device1)
                .inOrder()
        }

    @Test
    fun onBondNone_removeDeviceFromConnectionHistory() =
        runTest(testDispatcher) {
            deviceConnectionHistory()

            doReturn(setOf(device2)).whenever(adapterService).bondedDevices
            storage.onBondStateChanged(device1, BOND_BONDED, BOND_NONE)

            assertThat(storage.getMostRecentlyConnectedDevices()).containsExactly(device2)
        }

    @Test
    fun activeA2dp() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isNull()

            storage.onDeviceConnected(device1, BluetoothProfile.A2DP)
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device1)

            storage.onDeviceConnected(device2, BluetoothProfile.A2DP)
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device2)

            storage.onDeviceDisconnected(device2, BluetoothProfile.A2DP)
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device1)
        }

    @Test
    fun getAudioPolicyMetadata_deviceNotInStorage_returnsDefault() =
        runTest(testDispatcher) {
            assertThat(storage.getAudioPolicyMetadata(device1))
                .isEqualTo(BluetoothSinkAudioPolicy.Builder().build())
        }

    @Test
    fun getAudioPolicyMetadata_deviceInStorageWithoutHfpSettings_returnsDefault() =
        runTest(testDispatcher) {
            // Scenario: The device is present in storage, but has no HFP settings.
            // We add it to storage by setting some other metadata.
            storage.setCustomMetadata(device1, key, value)

            assertThat(storage.getAudioPolicyMetadata(device1))
                .isEqualTo(BluetoothSinkAudioPolicy.Builder().build())
        }

    @Test
    fun setGetAudioPolicyMetadata_returnsCorrectPolicy() =
        runTest(testDispatcher) {
            val testPolicy =
                BluetoothSinkAudioPolicy.Builder()
                    .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                    .setActiveDevicePolicyAfterConnection(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                    .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                    .build()

            storage.setAudioPolicyMetadata(device1, testPolicy)
            assertThat(storage.getAudioPolicyMetadata(device1)).isEqualTo(testPolicy)
        }

    @Test
    fun memoryOnlyCache_evictsEldestUnbonded() =
        runTest(testDispatcher) {
            // Add 21 unbonded devices (MAX_UNBONDED_CACHE_SIZE is 20)
            for (i in 1..21) {
                val testDevice = getTestDevice(i)
                storage.setCustomMetadata(testDevice, key, "test$i".toByteArray())
            }

            // The first device (getTestDevice(1)) should have been evicted from the cache
            val firstDevice = getTestDevice(1)
            assertThat(storage.getCustomMetadata(firstDevice, key)).isNull()

            // The last device (getTestDevice(21)) should still be in the cache
            val lastDevice = getTestDevice(21)
            assertThat(storage.getCustomMetadata(lastDevice, key)).isEqualTo("test21".toByteArray())
        }

    @Test
    fun unbondedDevices_areNotPersisted() =
        runTest(testDispatcher) {
            // Add an unbonded device
            storage.setCustomMetadata(device1, key, value)

            // Ensure it is accessible from the current memory cache
            assertThat(storage.getCustomMetadata(device1, key)).isEqualTo(value)

            emulateBluetoothRestart()

            // The unbonded device should not be loaded from disk
            assertThat(storage.getCustomMetadata(device1, key)).isNull()
        }

    @Test
    fun unbondedDevicesWithMetadata_getBonded_dataIsMigratedFromMemoryCache() =
        runTest(testDispatcher) {
            // Add unbonded devices
            storage.setCustomMetadata(device1, key, value)

            // Bond it after the ma device
            doReturn(setOf(device1)).whenever(adapterService).bondedDevices
            storage.onBondStateChanged(device1, BOND_NONE, BOND_BONDED)

            emulateBluetoothRestart()

            // The now bonded device should be loaded from disk
            assertThat(storage.getCustomMetadata(device1, key)).isEqualTo(value)
        }

    @Test
    fun initialize_withUnbondedDevice_removedFromDiskAtFirstEdit() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            storage.setCustomMetadata(device1, key, value)
            storage.setCustomMetadata(device2, key, value)

            emulateBluetoothRestart()

            // Emulate the device are unbonded (without triggering the bond state callback)
            // This can happens in two scenario:
            // 1. If the database on disk already contains unbonded devices from a previous version
            // 2. If the global database of bonded devices is manually updated
            doReturn(emptySet<BluetoothDevice>()).whenever(adapterService).bondedDevices
            assertThat(storage.getCustomMetadata(device1, key)).isEqualTo(value)
            assertThat(storage.getCustomMetadata(device2, key)).isEqualTo(value)

            // Side effect: the first database edit will remove all unbonded devices from storage
            storage.setCustomMetadata(getTestDevice(4), key, value)
            assertThat(storage.getCustomMetadata(device1, key)).isNull()
            assertThat(storage.getCustomMetadata(device2, key)).isNull()
        }

    @Test
    fun cleanup_removesUnbondedDevices() =
        runTest(testDispatcher) {
            // Setup: device1 and device2 are initially bonded
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices

            // Add both devices to storage and active lists
            storage.onDeviceConnected(device1, BluetoothProfile.A2DP)
            storage.onDeviceConnected(device2, BluetoothProfile.A2DP)
            storage.onDeviceConnected(device1, BluetoothProfile.HEADSET)
            storage.onDeviceConnected(device2, BluetoothProfile.HEADSET)

            // Verify both are in active lists
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device2)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).contains(device2)

            // Simulate device2 being unbonded
            doReturn(setOf(device1)).whenever(adapterService).bondedDevices

            // Trigger cleanup, which should remove unbonded devices from persistent storage
            // emulateBluetoothRestart() calls storage.cleanup() and re-initializes it
            emulateBluetoothRestart()

            // Verify device2 is removed from active lists
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device1)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).doesNotContain(device2)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).contains(device1)
        }

    fun dump_withConnectedDevices_addressIsAnonymized() =
        runTest(testDispatcher) {
            deviceConnectionHistory()

            val ADDRESS_PATTERN = "(?:[0-9A-F]{2}:){5}[0-9A-F]{2}"

            // Validate address are detected
            val testStringWithAddress = "hey\ndevice=${device1.address} foo\nbar"
            assertThat(testStringWithAddress).containsMatch(ADDRESS_PATTERN)

            val sb = StringBuilder()
            storage.dump(sb)
            assertThat(sb.toString()).doesNotContainMatch(ADDRESS_PATTERN)
        }

    companion object {
        @JvmStatic @Parameters(name = "{0}") fun getParams() = FlagsWrapper.progressionOf()
    }
}
