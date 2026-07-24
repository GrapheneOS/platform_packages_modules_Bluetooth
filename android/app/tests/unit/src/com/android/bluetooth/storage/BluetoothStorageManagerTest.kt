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

import android.bluetooth.BluetoothA2dp
import android.bluetooth.BluetoothAdapter.AUDIO_MODE_DUPLEX
import android.bluetooth.BluetoothAdapter.AUDIO_MODE_OUTPUT_ONLY
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.BOND_BONDED
import android.bluetooth.BluetoothDevice.BOND_NONE
import android.bluetooth.BluetoothDevice.METADATA_MODEL_NAME
import android.bluetooth.BluetoothLeAudioCodecConfig
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN
import android.bluetooth.BluetoothSinkAudioPolicy
import android.bluetooth.State
import android.content.pm.PackageManager
import android.os.Bundle
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.util.Pair
import androidx.datastore.core.DataStore
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.TestUtils.mockGetRemoteDevice
import com.android.bluetooth.beta.flags.Flags
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FlagsWrapper
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.anyInt
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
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
    fun setGetPhonebookAccessPermission() =
        runTest(testDispatcher) {
            assertThat(storage.getPhonebookAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_UNKNOWN)

            storage.setPhonebookAccessPermission(device1, BluetoothDevice.ACCESS_ALLOWED)
            assertThat(storage.getPhonebookAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_ALLOWED)

            storage.setPhonebookAccessPermission(device1, BluetoothDevice.ACCESS_REJECTED)
            assertThat(storage.getPhonebookAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_REJECTED)
        }

    @Test
    fun setGetMessageAccessPermission() =
        runTest(testDispatcher) {
            assertThat(storage.getMessageAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_UNKNOWN)

            storage.setMessageAccessPermission(device1, BluetoothDevice.ACCESS_ALLOWED)
            assertThat(storage.getMessageAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_ALLOWED)

            storage.setMessageAccessPermission(device1, BluetoothDevice.ACCESS_REJECTED)
            assertThat(storage.getMessageAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_REJECTED)
        }

    @Test
    fun setGetSimAccessPermission() =
        runTest(testDispatcher) {
            assertThat(storage.getSimAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_UNKNOWN)

            storage.setSimAccessPermission(device1, BluetoothDevice.ACCESS_ALLOWED)
            assertThat(storage.getSimAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_ALLOWED)

            storage.setSimAccessPermission(device1, BluetoothDevice.ACCESS_REJECTED)
            assertThat(storage.getSimAccessPermission(device1))
                .isEqualTo(BluetoothDevice.ACCESS_REJECTED)
        }

    @Test
    fun setGetA2dpOptionalCodecsSupported() =
        runTest(testDispatcher) {
            assertThat(storage.getA2dpOptionalCodecsSupported(device1))
                .isEqualTo(BluetoothA2dp.OPTIONAL_CODECS_SUPPORT_UNKNOWN)

            storage.setA2dpOptionalCodecsSupported(device1, BluetoothA2dp.OPTIONAL_CODECS_SUPPORTED)
            assertThat(storage.getA2dpOptionalCodecsSupported(device1))
                .isEqualTo(BluetoothA2dp.OPTIONAL_CODECS_SUPPORTED)

            storage.setA2dpOptionalCodecsSupported(
                device1,
                BluetoothA2dp.OPTIONAL_CODECS_NOT_SUPPORTED,
            )
            assertThat(storage.getA2dpOptionalCodecsSupported(device1))
                .isEqualTo(BluetoothA2dp.OPTIONAL_CODECS_NOT_SUPPORTED)
        }

    @Test
    fun setGetA2dpOptionalCodecsEnabled() =
        runTest(testDispatcher) {
            assertThat(storage.getA2dpOptionalCodecsEnabled(device1))
                .isEqualTo(BluetoothA2dp.OPTIONAL_CODECS_PREF_UNKNOWN)

            storage.setA2dpOptionalCodecsEnabled(
                device1,
                BluetoothA2dp.OPTIONAL_CODECS_PREF_ENABLED,
            )
            assertThat(storage.getA2dpOptionalCodecsEnabled(device1))
                .isEqualTo(BluetoothA2dp.OPTIONAL_CODECS_PREF_ENABLED)

            storage.setA2dpOptionalCodecsEnabled(
                device1,
                BluetoothA2dp.OPTIONAL_CODECS_PREF_DISABLED,
            )
            assertThat(storage.getA2dpOptionalCodecsEnabled(device1))
                .isEqualTo(BluetoothA2dp.OPTIONAL_CODECS_PREF_DISABLED)
        }

    @Test
    fun getA2dpDevicesWithOptionalCodecsDisabled() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getA2dpDevicesWithOptionalCodecsDisabled()).isEmpty()

            // Enable optional codecs on device1 -> should not be in the list
            storage.setA2dpOptionalCodecsEnabled(
                device1,
                BluetoothA2dp.OPTIONAL_CODECS_PREF_ENABLED,
            )
            assertThat(storage.getA2dpDevicesWithOptionalCodecsDisabled()).isEmpty()

            // Disable optional codecs on device2 -> should be in the list
            storage.setA2dpOptionalCodecsEnabled(
                device2,
                BluetoothA2dp.OPTIONAL_CODECS_PREF_DISABLED,
            )
            assertThat(storage.getA2dpDevicesWithOptionalCodecsDisabled()).containsExactly(device2)
        }

    @Test
    fun setGetPreferredAudioProfiles() =
        runTest(testDispatcher) {
            val bundle =
                Bundle().apply {
                    putInt(AUDIO_MODE_OUTPUT_ONLY, BluetoothProfile.LE_AUDIO)
                    putInt(AUDIO_MODE_DUPLEX, BluetoothProfile.LE_AUDIO)
                }

            // Default should be empty bundle (or bundle without these keys)
            val defaultBundle = storage.getPreferredAudioProfiles(device1)
            assertThat(defaultBundle.containsKey(AUDIO_MODE_OUTPUT_ONLY)).isFalse()
            assertThat(defaultBundle.containsKey(AUDIO_MODE_DUPLEX)).isFalse()

            storage.setPreferredAudioProfiles(listOf(device1), bundle)

            val newBundle = storage.getPreferredAudioProfiles(device1)
            assertThat(newBundle.getInt(AUDIO_MODE_OUTPUT_ONLY))
                .isEqualTo(BluetoothProfile.LE_AUDIO)
            assertThat(newBundle.getInt(AUDIO_MODE_DUPLEX)).isEqualTo(BluetoothProfile.LE_AUDIO)
        }

    @Test
    fun setGetActiveAudioPolicy() =
        runTest(testDispatcher) {
            assertThat(storage.getActiveAudioPolicy(device1))
                .isEqualTo(BluetoothDevice.ACTIVE_AUDIO_DEVICE_POLICY_DEFAULT)

            storage.setActiveAudioPolicy(
                device1,
                BluetoothDevice.ACTIVE_AUDIO_DEVICE_POLICY_ALL_PROFILES_ACTIVE_UPON_CONNECTION,
            )
            assertThat(storage.getActiveAudioPolicy(device1))
                .isEqualTo(
                    BluetoothDevice.ACTIVE_AUDIO_DEVICE_POLICY_ALL_PROFILES_ACTIVE_UPON_CONNECTION
                )

            storage.setActiveAudioPolicy(
                device1,
                BluetoothDevice.ACTIVE_AUDIO_DEVICE_POLICY_ALL_PROFILES_INACTIVE_UPON_CONNECTION,
            )
            assertThat(storage.getActiveAudioPolicy(device1))
                .isEqualTo(
                    BluetoothDevice.ACTIVE_AUDIO_DEVICE_POLICY_ALL_PROFILES_INACTIVE_UPON_CONNECTION
                )
        }

    @Test
    fun keyMissingCount() =
        runTest(testDispatcher) {
            assertThat(storage.getKeyMissingCount(device1)).isEqualTo(-1)

            storage.updateKeyMissingCount(device1, true)
            assertThat(storage.getKeyMissingCount(device1)).isEqualTo(1)

            storage.updateKeyMissingCount(device1, true)
            assertThat(storage.getKeyMissingCount(device1)).isEqualTo(2)

            storage.updateKeyMissingCount(device1, false)
            assertThat(storage.getKeyMissingCount(device1)).isEqualTo(0)
        }

    @Test
    fun microphonePreferredForCalls() =
        runTest(testDispatcher) {
            assertThat(storage.isMicrophonePreferredForCalls(device1)).isTrue()

            storage.setMicrophonePreferredForCalls(device1, false)
            assertThat(storage.isMicrophonePreferredForCalls(device1)).isFalse()

            storage.setMicrophonePreferredForCalls(device1, true)
            assertThat(storage.isMicrophonePreferredForCalls(device1)).isTrue()
        }

    @Test
    fun avrcpVolume() =
        runTest(testDispatcher) {
            val defaultValue = 85
            assertThat(storage.getAvrcpVolume(device1, defaultValue)).isEqualTo(defaultValue)

            val newVolume = 100
            storage.setAvrcpVolume(device1, newVolume)
            assertThat(storage.getAvrcpVolume(device1, defaultValue)).isEqualTo(newVolume)
        }

    @Test
    fun leAudioCodecPreferences() =
        runTest(testDispatcher) {
            val inputConfig =
                BluetoothLeAudioCodecConfig.Builder()
                    .setCodecType(BluetoothLeAudioCodecConfig.SOURCE_CODEC_TYPE_LC3)
                    .setCodecPriority(BluetoothLeAudioCodecConfig.CODEC_PRIORITY_DEFAULT)
                    .setSampleRate(BluetoothLeAudioCodecConfig.SAMPLE_RATE_16000)
                    .setBitsPerSample(BluetoothLeAudioCodecConfig.BITS_PER_SAMPLE_16)
                    .setChannelCount(BluetoothLeAudioCodecConfig.CHANNEL_COUNT_2)
                    .setFrameDuration(BluetoothLeAudioCodecConfig.FRAME_DURATION_10000)
                    .setOctetsPerFrame(120)
                    .build()

            val outputConfig =
                BluetoothLeAudioCodecConfig.Builder()
                    .setCodecType(BluetoothLeAudioCodecConfig.SOURCE_CODEC_TYPE_LC3)
                    .setCodecPriority(BluetoothLeAudioCodecConfig.CODEC_PRIORITY_DEFAULT)
                    .setSampleRate(BluetoothLeAudioCodecConfig.SAMPLE_RATE_16000)
                    .setBitsPerSample(BluetoothLeAudioCodecConfig.BITS_PER_SAMPLE_16)
                    .setChannelCount(BluetoothLeAudioCodecConfig.CHANNEL_COUNT_2)
                    .setFrameDuration(BluetoothLeAudioCodecConfig.FRAME_DURATION_10000)
                    .setOctetsPerFrame(120)
                    .build()

            val preferences =
                mapOf(
                    BluetoothLeAudioCodecConfig.SOURCE_CODEC_TYPE_LC3 to
                        Pair.create(inputConfig, outputConfig)
                )

            assertThat(storage.getLeAudioCodecPreferences(listOf(device1))).isEmpty()

            storage.setLeAudioCodecPreferences(listOf(device1), preferences)

            val retrievedPreferences = storage.getLeAudioCodecPreferences(listOf(device1))
            assertThat(retrievedPreferences).hasSize(1)
            val pair = retrievedPreferences[BluetoothLeAudioCodecConfig.SOURCE_CODEC_TYPE_LC3]
            assertThat(pair).isNotNull()
            assertThat(pair!!.first.codecType).isEqualTo(inputConfig.codecType)
            assertThat(pair.second.codecType).isEqualTo(outputConfig.codecType)
        }

    @Test
    fun getMostRecentlyConnectedDeviceInList() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getMostRecentlyConnectedDeviceInList(listOf(device1, device2)))
                .isNull()

            storage.onDeviceConnected(device1, BluetoothProfile.A2DP)
            assertThat(storage.getMostRecentlyConnectedDeviceInList(listOf(device1, device2)))
                .isEqualTo(device1)

            storage.onDeviceConnected(device2, BluetoothProfile.A2DP)
            assertThat(storage.getMostRecentlyConnectedDeviceInList(listOf(device1, device2)))
                .isEqualTo(device2)
        }

    @Test
    fun getLeastRecentlyConnectedDeviceInList() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getLeastRecentlyConnectedDeviceInList(listOf(device1, device2)))
                .isNull()

            storage.onDeviceConnected(device1, BluetoothProfile.A2DP)
            assertThat(storage.getLeastRecentlyConnectedDeviceInList(listOf(device1, device2)))
                .isEqualTo(device1)

            storage.onDeviceConnected(device2, BluetoothProfile.A2DP)
            assertThat(storage.getLeastRecentlyConnectedDeviceInList(listOf(device1, device2)))
                .isEqualTo(device1)
        }

    @Test
    fun getMostRecentlyActiveHfpDevices() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getMostRecentlyActiveHfpDevices()).isEmpty()

            storage.onDeviceConnected(device1, BluetoothProfile.HEADSET)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).containsExactly(device1)

            storage.onDeviceConnected(device2, BluetoothProfile.HEADSET)
            assertThat(storage.getMostRecentlyActiveHfpDevices())
                .containsExactly(device2, device1)
                .inOrder()
        }

    @Test
    fun getMostRecentlyActiveLeAudioDevices() =
        runTest(testDispatcher) {
            doReturn(setOf(device1, device2)).whenever(adapterService).bondedDevices
            assertThat(storage.getMostRecentlyActiveLeAudioDevices()).isEmpty()

            storage.onDeviceConnected(device1, BluetoothProfile.LE_AUDIO)
            assertThat(storage.getMostRecentlyActiveLeAudioDevices()).containsExactly(device1)

            storage.onDeviceConnected(device2, BluetoothProfile.LE_AUDIO)
            assertThat(storage.getMostRecentlyActiveLeAudioDevices())
                .containsExactly(device2, device1)
                .inOrder()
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

            // Bond it after the metadata is set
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
            doReturn(State.ON).whenever(adapterService).state

            // Emulate the device are unbonded (without triggering the bond state callback)
            // This can happens in two scenario:
            // 1. If the database on disk already contains unbonded devices from a previous version
            // 2. If the global database of bonded devices is manually updated
            doReturn(emptySet<BluetoothDevice>()).whenever(adapterService).bondedDevices

            // Side effect: the first database edit (on a bonded device) will remove all unbonded
            // devices from storage
            val device4 = getTestDevice(4)
            doReturn(setOf(device4)).whenever(adapterService).bondedDevices
            storage.setCustomMetadata(device4, key, value)

            // Allow background cleanup to run
            runCurrent()

            // Mock them as bonded again to verify they were removed from disk (forcing disk read)
            doReturn(setOf(device1, device2, device4)).whenever(adapterService).bondedDevices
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
            storage.onDeviceConnected(device1, BluetoothProfile.LE_AUDIO)
            storage.onDeviceConnected(device2, BluetoothProfile.LE_AUDIO)

            // Verify both are in active lists
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device2)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).contains(device2)
            assertThat(storage.getMostRecentlyActiveLeAudioDevices()).contains(device2)

            // Simulate device2 being unbonded
            doReturn(setOf(device1)).whenever(adapterService).bondedDevices

            // Trigger cleanup, which should remove unbonded devices from persistent storage
            // emulateBluetoothRestart() calls storage.cleanup() and re-initializes it
            emulateBluetoothRestart()

            // Verify device2 is removed from active lists
            assertThat(storage.getMostRecentlyActiveA2dpDevice()).isEqualTo(device1)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).doesNotContain(device2)
            assertThat(storage.getMostRecentlyActiveHfpDevices()).contains(device1)
            assertThat(storage.getMostRecentlyActiveLeAudioDevices()).doesNotContain(device2)
            assertThat(storage.getMostRecentlyActiveLeAudioDevices()).contains(device1)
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

    @Test
    @EnableFlags(Flags.FLAG_STORAGE_BATCH_DATASTORE_WRITE)
    fun consecutiveWrites_areBatched() =
        runTest(testDispatcher) {
            doReturn(setOf(device1)).whenever(adapterService).bondedDevices
            val value1 = "value1".toByteArray()
            val value2 = "value2".toByteArray()

            val mockDelegate = mock<DataStore<UserStorage>>()
            doReturn(flowOf(UserStorage.getDefaultInstance())).whenever(mockDelegate).data

            var updateCalls = 0
            var lastWrittenData: UserStorage? = null
            doAnswer { invocation ->
                    updateCalls++
                    val transform = invocation.getArgument<suspend (UserStorage) -> UserStorage>(0)
                    val base = lastWrittenData ?: UserStorage.getDefaultInstance()
                    val result = runBlocking { transform(base) }
                    lastWrittenData = result
                    result
                }
                .whenever(mockDelegate)
                .updateData(any())

            val testStorage =
                BluetoothStorageManager(adapterService, backgroundScope, { mockDelegate })
            testStorage.initialize()

            try {
                // Initial state: no updates to disk yet
                assertThat(updateCalls).isEqualTo(0)

                // First write
                assertThat(testStorage.setCustomMetadata(device1, key, value1)).isTrue()
                assertThat(testScheduler.currentTime).isEqualTo(0)

                // Verify in-memory is updated and disk is NOT updated yet
                assertThat(testStorage.getCustomMetadata(device1, key)).isEqualTo(value1)
                assertThat(updateCalls).isEqualTo(0)

                // Advance time by 50ms (less than 100ms delay)
                testScheduler.advanceTimeBy(50)
                assertThat(testScheduler.currentTime).isEqualTo(50)
                assertThat(updateCalls).isEqualTo(0)

                // Second write
                assertThat(testStorage.setCustomMetadata(device1, key, value2)).isTrue()
                assertThat(testScheduler.currentTime).isEqualTo(50)

                // Verify in-memory is updated to new value and disk is still NOT updated
                assertThat(testStorage.getCustomMetadata(device1, key)).isEqualTo(value2)
                assertThat(updateCalls).isEqualTo(0)

                // Advance time by 80ms (total 130ms, but only 80ms since second write)
                testScheduler.advanceTimeBy(80)
                assertThat(testScheduler.currentTime).isEqualTo(130)
                assertThat(updateCalls).isEqualTo(0)

                // Advance time by another 30ms (total 110ms since second write)
                testScheduler.advanceTimeBy(30)
                assertThat(testScheduler.currentTime).isEqualTo(160)

                // Verify disk is now updated (exactly once)
                assertThat(updateCalls).isEqualTo(1)

                // Verify the written data has the latest value
                assertThat(lastWrittenData).isNotNull()
                val diskDevice = lastWrittenData!!.devicesMap[device1.address]
                assertThat(diskDevice).isNotNull()
                assertThat(diskDevice!!.customMetadataMap[key]?.toByteArray()).isEqualTo(value2)
            } finally {
                testStorage.cleanup()
            }
        }

    companion object {
        @JvmStatic
        @Parameters(name = "{0}")
        fun getParams() = FlagsWrapper.progressionOf(Flags.FLAG_STORAGE_BATCH_DATASTORE_WRITE)
    }
}
