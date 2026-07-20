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

import android.bluetooth.BluetoothAdapter.AUDIO_MODE_DUPLEX
import android.bluetooth.BluetoothAdapter.AUDIO_MODE_OUTPUT_ONLY
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.BOND_BONDED
import android.bluetooth.BluetoothDevice.BOND_NONE
import android.bluetooth.BluetoothLeAudioCodecConfig
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN
import android.bluetooth.BluetoothProfile.getProfileName
import android.bluetooth.BluetoothSinkAudioPolicy
import android.bluetooth.BluetoothUtils
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.util.Pair
import androidx.datastore.core.CorruptionException
import androidx.datastore.core.DataStore
import androidx.datastore.core.DataStoreFactory
import androidx.datastore.core.Serializer
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import com.android.bluetooth.BluetoothEventLogger
import com.android.bluetooth.beta.flags.Flags as BetaFlags
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags as BluetoothFlags
import com.android.bluetooth.storage.ActiveAudioPolicy.Type as ActiveAudioPolicy
import com.android.bluetooth.storage.MediaProfile.Type as MediaProfile
import com.android.bluetooth.storage.VoiceProfile.Type as VoiceProfile
import com.android.bluetooth.util.Column
import com.android.bluetooth.util.indent
import com.android.bluetooth.util.toTable
import com.android.internal.annotations.GuardedBy
import com.android.internal.annotations.VisibleForTesting
import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

private const val TAG = "BluetoothStorageManager"
private const val COMPACTION_THRESHOLD = 100_000

private val PATTERN_DELETE_VALUE_FIELD = "^.*_value: \\d+$".toRegex()

private fun String.cleanProtoDump(): String {
    return this.lineSequence()
        .filterNot { it.matches(PATTERN_DELETE_VALUE_FIELD) }
        .filterNot { it.trimStart().startsWith("#") }
        .joinToString("\n")
}

private fun StringBuilder.appendWithSeparator(sep: String, vararg items: String): StringBuilder {
    appendLine(items.joinToString(sep))
    return this
}

private fun String.anonymize() = BluetoothUtils.toAnonymizedAddress(this)

private fun List<String>.anonymize() =
    this.joinToString(prefix = "[", separator = ", ", postfix = "]") { it.anonymize() }

// The new storage manager for Bluetooth user data.
// This class is responsible for storing and retrieving user data using Proto DataStore.
class BluetoothStorageManager
@VisibleForTesting
constructor(
    private val adapterService: AdapterService,
    private val ioScope: CoroutineScope,
    private val delegateDataStoreProvider: () -> DataStore<UserStorage>,
) {
    @JvmOverloads
    constructor(
        adapterService: AdapterService,
        dispatcher: CoroutineDispatcher = Dispatchers.IO,
    ) : this(adapterService, CoroutineScope(dispatcher + SupervisorJob()))

    private constructor(
        adapterService: AdapterService,
        ioScope: CoroutineScope,
    ) : this(
        adapterService,
        ioScope,
        {
            // The DataStore instance that handles the UserStorage proto.
            // Data is stored in a file named "user_storage" in the app's device protected storage.
            DataStoreFactory.createInDeviceProtectedStorage(
                context = adapterService,
                fileName = "user_storage",
                serializer = UserStorageSerializer,
                corruptionHandler =
                    ReplaceFileCorruptionHandler {
                        if (Build.TYPE == "userdebug" || Build.TYPE == "eng") {
                            throw it
                        }
                        Log.wtf(TAG, "Data corrupted. Resetting to default value.", it)
                        UserStorage.getDefaultInstance()
                    },
                migrations =
                    listOf(
                        MigrationFromRoomDatabase(adapterService),
                        MigrationFromAccessPermissions(adapterService),
                        MigrationFromAvrcpVolume(adapterService),
                    ),
                scope = ioScope,
            )
        },
    )

    private val eventLog = BluetoothEventLogger(50, "$TAG.EventLog") // Dumpsys logger

    private val MAX_UNBONDED_CACHE_SIZE = 20

    @GuardedBy("memoryOnlyCache")
    private val memoryOnlyCache =
        object : java.util.LinkedHashMap<String, Device>(MAX_UNBONDED_CACHE_SIZE, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Device>) =
                size > MAX_UNBONDED_CACHE_SIZE
        }

    // Represent current index of the connection.
    // This is only relevant to track most recently active devices.
    @Volatile private var currentConnectionCounter: Long = 0

    private fun getExistingOrNewDevice(
        devicesMap: Map<String, Device>,
        existingDevice: BluetoothDevice,
    ): Device {
        return devicesMap[existingDevice.address]
            ?: run {
                logEvent(existingDevice, "Creating new Metadata")
                device { connectionCounter = ++currentConnectionCounter }
            }
    }

    private val delegateDataStore by lazy { delegateDataStoreProvider() }

    private val dataStore: DataStore<UserStorage> by lazy {
        if (BetaFlags.storageBatchDatastoreWrite()) {
            BatchingDataStore(delegateDataStore, ioScope)
        } else {
            delegateDataStore
        }
    }

    // Synchronously reads the current state from both the DataStore and the memory cache.
    // [runBlocking] is used to bridge the suspend world of coroutines to the synchronous
    // world of the caller.
    // [dataStore.data.first()] is efficient because the [initialize] call
    // eagerly triggers the initial disk read, warming DataStore's in-memory cache.
    private val protoAndMapStorage: UserStorage
        get() {
            val storage = runBlocking { dataStore.data.first() }
            return storage.copy {
                val cacheCopy = synchronized(memoryOnlyCache) { memoryOnlyCache.toMap() }
                devices.putAll(cacheCopy)
            }
        }

    // Synchronously reads the current state from the DataStore only.
    // This doesn't contain information about non-bonded devices
    private val protoStorage: UserStorage
        get() {
            return runBlocking { dataStore.data.first() }
        }

    // Eagerly launch a coroutine to trigger the DataStore's serializer. This will perform the
    // initial disk read, run migrations, and populate the in-memory cache on a background thread.
    // This operation requires the Context to be ready, hence why it is not started during the
    // constructor as the AdapterService doesn't have an attached context yet
    fun initialize() = ioScope.launch {
        val userStorage = dataStore.data.first()
        currentConnectionCounter =
            userStorage.devicesMap.values.maxOfOrNull { it.connectionCounter } ?: 0L
        userStorage.devicesMap.keys.forEach {
            Log.v(TAG, "Device loaded from disk: ${it.anonymize()}")
        }

        if (currentConnectionCounter > COMPACTION_THRESHOLD) {
            recompactConnectionCounter()
        }
        @Suppress("GuardedLogInvocation") // Large enough debug operation that we want to guard
        if (Log.isLoggable("bluetooth", Log.VERBOSE) || Log.isLoggable(TAG, Log.VERBOSE)) {
            Log.v(TAG, "Storage loaded : {\n${userStorage.databaseDump(" ").indent("╰ ")}\n}")
        }
    }

    /** Dump metadata changes for debugging purposes while keeping the address anonymized. */
    fun dump(sb: StringBuilder) {
        eventLog.dump(sb)
        sb.appendLine("\nBluetoothStorageManager.Database:")
        sb.appendLine(protoAndMapStorage.databaseDump("\n").indent("  "))
    }

    private fun UserStorage.databaseDump(separator: String) = buildString {
        appendWithSeparator(
            separator,
            "is_tethering_on: $isTetheringOn",
            "active_a2dp_devices: ${activeA2DpDevicesList.anonymize()}",
            "active_hfp_devices: ${activeHfpDevicesList.anonymize()}",
            "active_le_audio_devices: ${activeLeAudioDevicesList.anonymize()}",
        )

        val cachedAddresses = synchronized(memoryOnlyCache) { memoryOnlyCache.keys.toSet() }
        for ((address, device) in devicesMap.toSortedMap()) {
            val locationTag =
                when {
                    cachedAddresses.contains(address) -> "[In memory cache only]"
                    else -> "[Persist on Disk]"
                }
            appendWithSeparator(
                separator,
                "Device: ${address.anonymize()} $locationTag {",
                dumpDevice(device, separator).indent("  "),
                "}",
            )
        }
    }

    private fun dumpDevice(device: Device, separator: String) =
        buildList {
                add("connection_counter: ${device.connectionCounter}")

                fun addField(title: String, protoString: String) {
                    if (separator == "\n") {
                        add("$title:\n${protoString.indent("  ")}")
                    } else {
                        add("$title: ${protoString.replace("\n", " ").trim()}")
                    }
                }

                if (device.hasProfileConnectionPolicies()) {
                    val policies =
                        device.profileConnectionPolicies
                            .toString()
                            .cleanProtoDump()
                            .replace("a2_dp", "a2dp") // Fix proto parsing of letter after a digit

                    addField("Profile Connection Policies", policies)
                }

                if (device.hasPermissions()) {
                    addField("Permissions", device.permissions.toString().cleanProtoDump())
                }
                if (device.hasA2DpSettings()) {
                    addField("A2DP Settings", device.a2DpSettings.toString().cleanProtoDump())
                }
                if (device.hasAvrcpSettings()) {
                    addField("AVRCP Settings", device.avrcpSettings.toString().cleanProtoDump())
                }
                if (device.hasHfpClientSettings()) {
                    addField("HFP Settings", device.hfpClientSettings.toString().cleanProtoDump())
                }
                if (device.hasLeAudioSettings()) {
                    addField("LEAudio Settings", device.leAudioSettings.toString().cleanProtoDump())
                }

                if (device.hasMicrophonePreferredForCalls()) {
                    add("microphone_preferred_for_calls: ${device.microphonePreferredForCalls}")
                }
                if (device.keyMissingCount > 0) {
                    add("key_missing_count: ${device.keyMissingCount}")
                }

                if (BluetoothFlags.addCarkitRdiMetadataApi() && device.hasCarKitInfo()) {
                    addField("CarKit RDI", device.carKitInfo.toString().cleanProtoDump())
                }

                // Only append Custom Metadata if we are using newlines
                if (device.customMetadataMap.isNotEmpty()) {
                    if (separator != "\n") {
                        add("Custom Metadata: #${device.customMetadataMap.size}")
                    } else {
                        val table =
                            device.customMetadataMap.entries.toTable(
                                Column("Key", 4) { it.key },
                                Column("Value") { it.value.toStringUtf8() },
                            )
                        add("Custom Metadata:\n${table.indent("  ")}")
                    }
                }
            }
            .joinToString(separator)

    fun onBondStateChanged(device: BluetoothDevice, fromState: Int, toState: Int) {
        if (toState == BOND_NONE) {
            if (
                BluetoothFlags.manageBondsByTransport() &&
                    (adapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_LE) != null ||
                        adapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_BREDR) !=
                            null)
            ) {
                // Skip removing the device if it is still bonded on any transport
                return
            }

            removeDevice(device)
        } else if (!BluetoothFlags.removeDuplicatePermissionClear() && fromState == BOND_BONDED) {
            // Remove the permissions for unbonded devices
            setMessageAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN)
            setPhonebookAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN)
            setSimAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN)
        } else if (toState == BOND_BONDED) {
            // Leverage blockingUpdateProtoAndMap logic to migrate to persistent storage
            dataStore.blockingUpdateProtoAndMap { storage ->
                logEvent(device, "Migrated to persistent storage")
                storage
            }
        }
    }

    /**
     * Initiates a graceful shutdown.
     *
     * This method waits for any ongoing storage operations to complete, and then cancels the
     * coroutine scope.
     */
    fun cleanup() {
        Log.d(TAG, "Cleanup started")

        runBlocking {
            removeUnbondedDevices()
            if (BetaFlags.storageBatchDatastoreWrite()) { // remove cast when removing flag
                (dataStore as BatchingDataStore).flush()
            }

            ioScope.cancel()
            Log.v(TAG, "ioScope cancelled.")
        }
    }

    fun isTetheringOn(): Boolean = protoStorage.isTetheringOn

    fun setTetheringOn(value: Boolean) = dataStore.blockingUpdateProto { storage ->
        storage.copy { isTetheringOn = value }
    }

    fun getAuracastBlocklistedBroadcastNames(): Map<String, Long> {
        return protoStorage.auracastBlocklistedBroadcastNamesMap
    }

    suspend fun addAuracastBlocklistedBroadcastName(name: String, expirationTime: Long) =
        dataStore.updateProto { storage ->
            storage.copy { auracastBlocklistedBroadcastNames[name] = expirationTime }
        }

    suspend fun removeAuracastBlocklistedBroadcastName(name: String) =
        dataStore.updateProto { storage ->
            storage.copy { auracastBlocklistedBroadcastNames.remove(name) }
        }

    suspend fun updateAuracastBlocklistedBroadcastNames(
        toAdd: Map<String, Long>,
        toRemove: Collection<String>,
    ) = dataStore.updateProto { storage ->
        storage.copy {
            for (name in toRemove) {
                auracastBlocklistedBroadcastNames.remove(name)
            }
            for ((name, time) in toAdd) {
                auracastBlocklistedBroadcastNames[name] = time
            }
        }
    }

    fun getPreferredAudioProfiles(device: BluetoothDevice): Bundle {
        val proto = protoAndMapStorage.devicesMap[device.address]
        val leAudioSettings = proto?.leAudioSettings

        val outputProfileProto = leAudioSettings?.preferredOutputProfile ?: MediaProfile.UNKNOWN
        val inputProfileProto = leAudioSettings?.preferredInputProfile ?: VoiceProfile.UNKNOWN

        return Bundle().apply {
            if (outputProfileProto != MediaProfile.UNKNOWN) {
                putInt(AUDIO_MODE_OUTPUT_ONLY, fromMediaProfile(outputProfileProto))
            }
            if (inputProfileProto != VoiceProfile.UNKNOWN) {
                putInt(AUDIO_MODE_DUPLEX, fromVoiceProfile(inputProfileProto))
            }
        }
    }

    fun setPreferredAudioProfiles(groupDevices: List<BluetoothDevice>, bundle: Bundle) {
        val mediaProfile = toMediaProfile(bundle.getInt(AUDIO_MODE_OUTPUT_ONLY))
        val voiceProfile = toVoiceProfile(bundle.getInt(AUDIO_MODE_DUPLEX))

        dataStore.blockingUpdateProtoAndMap { storage ->
            storage.copy {
                groupDevices.forEach { device ->
                    val existingDevice = getExistingOrNewDevice(devices, device)
                    val updatedDevice = existingDevice.copy {
                        leAudioSettings = leAudioSettings.copy {
                            if (mediaProfile != MediaProfile.UNKNOWN) {
                                preferredOutputProfile = mediaProfile
                                logEvent(device, "preferred media profile is $mediaProfile")
                            }
                            if (voiceProfile != VoiceProfile.UNKNOWN) {
                                preferredInputProfile = voiceProfile
                                logEvent(device, "preferred voice profile is $voiceProfile")
                            }
                        }
                    }
                    devices[device.address] = updatedDevice
                }
            }
        }
    }

    fun getActiveAudioPolicy(device: BluetoothDevice): Int {
        val proto = protoAndMapStorage.devicesMap[device.address]
        val policy = proto?.leAudioSettings?.activeAudioPolicy ?: ActiveAudioPolicy.UNKNOWN
        return fromActiveAudioPolicy(policy)
    }

    fun setActiveAudioPolicy(device: BluetoothDevice, value: Int) {
        val newPolicy = toActiveAudioPolicy(value)
        dataStore.blockingUpdateProtoAndMap { storage ->
            storage.copy {
                val existingDevice = getExistingOrNewDevice(devices, device)
                val updatedDevice = existingDevice.copy {
                    leAudioSettings = leAudioSettings.copy { activeAudioPolicy = newPolicy }
                }
                devices[device.address] = updatedDevice
                logEvent(device, "active audio policy to $newPolicy")
            }
        }
    }

    private fun validateMetadataKey(key: Int) {
        if (key >= 0 && key <= BluetoothDevice.getMaxMetadataKey()) {
            return
        }
        throw IllegalArgumentException("Invalid metadata key: $key")
    }

    fun getCustomMetadata(device: BluetoothDevice, key: Int): ByteArray? {
        validateMetadataKey(key)
        val metadataMap = protoAndMapStorage.devicesMap[device.address]?.customMetadataMap
        val value = metadataMap?.get(key)
        if (value == null || value == ByteString.EMPTY) {
            return null
        }
        return value.toByteArray()
    }

    fun setCustomMetadata(device: BluetoothDevice, key: Int, value: ByteArray): Boolean {
        validateMetadataKey(key)

        var status = true
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)

            val newByteString =
                if (value.isEmpty()) ByteString.EMPTY else ByteString.copyFrom(value)
            val oldByteString = existingDevice.customMetadataMap[key] ?: ByteString.EMPTY

            if (oldByteString == newByteString) {
                status = false
                return@blockingUpdateProtoAndMap storage
            }

            adapterService.onMetadataChanged(device, key, value)
            logEvent(device, "Custom metadata changed for $key")

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    if (value.isEmpty()) {
                        customMetadata.remove(key)
                    } else {
                        customMetadata[key] = newByteString
                    }
                }
                devices[device.address] = updatedDevice
            }
        }
        return status
    }

    fun getProfileConnectionPolicy(device: BluetoothDevice, profile: Int): Int {
        val accessor = getPolicyAccessor(profile)
        val proto =
            protoAndMapStorage.devicesMap[device.address] ?: return CONNECTION_POLICY_UNKNOWN
        return accessor.getter(proto.profileConnectionPolicies).toConnectionPolicy()
    }

    fun setProfileConnectionPolicy(device: BluetoothDevice, profile: Int, policy: Int) {
        val newValue = fromConnectionPolicy(policy)
        val accessor = getPolicyAccessor(profile)

        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)
            val previousValue = accessor.getter(existingDevice.profileConnectionPolicies)
            if (previousValue == newValue) {
                return@blockingUpdateProtoAndMap storage
            }

            logEvent(device, "Policy for ${getProfileName(profile)}: $previousValue -> $newValue")

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    val policiesBuilder = profileConnectionPolicies.toBuilder()
                    val newPolicies = accessor.setter(policiesBuilder, newValue).build()
                    profileConnectionPolicies = newPolicies
                }
                devices[device.address] = updatedDevice
            }
        }
    }

    fun getAudioPolicyMetadata(device: BluetoothDevice) =
        protoAndMapStorage.devicesMap[device.address]?.hfpClientSettings?.let {
            BluetoothSinkAudioPolicy.Builder()
                .setCallEstablishPolicy(toSinkAudioPolicy(it.callEstablish))
                .setActiveDevicePolicyAfterConnection(
                    toSinkAudioPolicy(it.setActiveAfterConnection)
                )
                .setInBandRingtonePolicy(toSinkAudioPolicy(it.inBandRingtone))
                .build()
        } ?: BluetoothSinkAudioPolicy.Builder().build()

    fun setAudioPolicyMetadata(device: BluetoothDevice, policy: BluetoothSinkAudioPolicy) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            storage.copy {
                val existingDevice = getExistingOrNewDevice(devices, device)
                val updatedDevice = existingDevice.copy {
                    hfpClientSettings = hfpClientSettings.copy {
                        callEstablish = fromSinkAudioPolicy(policy.callEstablishPolicy)
                        setActiveAfterConnection =
                            fromSinkAudioPolicy(policy.activeDevicePolicyAfterConnection)
                        inBandRingtone = fromSinkAudioPolicy(policy.inBandRingtonePolicy)
                    }
                }
                devices[device.address] = updatedDevice
                logEvent(device, "audio policy metadata to $policy")
            }
        }

    /**
     * Gets a list of Bluetooth devices for which A2DP optional codecs are explicitly disabled.
     *
     * @return a [List] of [BluetoothDevice] objects.
     */
    fun getA2dpDevicesWithOptionalCodecsDisabled(): List<BluetoothDevice> {
        return protoAndMapStorage.devicesMap.entries
            .filter { (_, deviceProto) ->
                val settings = deviceProto.a2DpSettings
                // Keep only if the field is present AND the boolean value is false
                settings?.hasOptionalCodecsEnabled() == true && !settings.optionalCodecsEnabled
            }
            .mapNotNull { (address, _) -> adapterService.getDeviceFromAddress(address) }
    }

    fun getA2dpOptionalCodecsSupported(device: BluetoothDevice): Int {
        val a2dpSettings = protoAndMapStorage.devicesMap[device.address]?.a2DpSettings
        val status =
            if (a2dpSettings?.hasOptionalCodecsSupported() == true) {
                a2dpSettings.optionalCodecsSupported
            } else {
                null
            }
        return toSupported(status)
    }

    fun setA2dpOptionalCodecsSupported(device: BluetoothDevice, value: Int) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            storage.copy {
                val existingDevice = getExistingOrNewDevice(devices, device)
                val updatedDevice = existingDevice.copy {
                    a2DpSettings = a2DpSettings.copy {
                        val newStatus = fromSupported(value)
                        if (newStatus == null) {
                            clearOptionalCodecsSupported()
                        } else {
                            optionalCodecsSupported = newStatus
                        }
                    }
                }
                devices[device.address] = updatedDevice
                logEvent(device, "a2dp optional codec supported is $value")
            }
        }

    fun getA2dpOptionalCodecsEnabled(device: BluetoothDevice): Int {
        val a2dpSettings = protoAndMapStorage.devicesMap[device.address]?.a2DpSettings
        val status =
            if (a2dpSettings?.hasOptionalCodecsEnabled() == true) {
                a2dpSettings.optionalCodecsEnabled
            } else {
                null
            }
        return toPreference(status)
    }

    fun setA2dpOptionalCodecsEnabled(device: BluetoothDevice, value: Int) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            storage.copy {
                val existingDevice = getExistingOrNewDevice(devices, device)
                val updatedDevice = existingDevice.copy {
                    a2DpSettings = a2DpSettings.copy {
                        val newStatus = fromPreference(value)
                        if (newStatus == null) {
                            clearOptionalCodecsEnabled()
                        } else {
                            optionalCodecsEnabled = newStatus
                        }
                    }
                }
                devices[device.address] = updatedDevice
                logEvent(device, "a2dp optional codec enabled is $value")
            }
        }

    fun getPhonebookAccessPermission(device: BluetoothDevice): Int {
        val permissions = protoAndMapStorage.devicesMap[device.address]?.permissions
        val status = if (permissions?.hasPhonebook() == true) permissions.phonebook else null
        return toAccess(status)
    }

    fun setPhonebookAccessPermission(device: BluetoothDevice, value: Int) {
        val newStatus = fromAccess(value)
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)
            val permissions = existingDevice.permissions
            val oldStatus = if (permissions.hasPhonebook()) permissions.phonebook else null

            if (oldStatus == newStatus) {
                return@blockingUpdateProtoAndMap storage
            }
            logEvent(device, "Phonebook permission changed: $oldStatus -> $newStatus")

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    this.permissions =
                        this.permissions.copy {
                            if (newStatus == null) {
                                clearPhonebook()
                            } else {
                                phonebook = newStatus
                            }
                        }
                }
                devices[device.address] = updatedDevice
            }
        }
    }

    fun getMessageAccessPermission(device: BluetoothDevice): Int {
        val permissions = protoAndMapStorage.devicesMap[device.address]?.permissions
        val status = if (permissions?.hasMessage() == true) permissions.message else null
        return toAccess(status)
    }

    fun setMessageAccessPermission(device: BluetoothDevice, value: Int) {
        val newStatus = fromAccess(value)
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)
            val permissions = existingDevice.permissions
            val oldStatus = if (permissions.hasMessage()) permissions.message else null

            if (oldStatus == newStatus) {
                return@blockingUpdateProtoAndMap storage
            }
            logEvent(device, "Message permission changed: $oldStatus -> $newStatus")

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    this.permissions =
                        this.permissions.copy {
                            if (newStatus == null) {
                                clearMessage()
                            } else {
                                message = newStatus
                            }
                        }
                }
                devices[device.address] = updatedDevice
            }
        }
    }

    fun getSimAccessPermission(device: BluetoothDevice): Int {
        val permissions = protoAndMapStorage.devicesMap[device.address]?.permissions
        val status = if (permissions?.hasSim() == true) permissions.sim else null
        return toAccess(status)
    }

    fun setSimAccessPermission(device: BluetoothDevice, value: Int) {
        val newStatus = fromAccess(value)
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)
            val permissions = existingDevice.permissions
            val oldStatus = if (permissions.hasSim()) permissions.sim else null

            if (oldStatus == newStatus) {
                return@blockingUpdateProtoAndMap storage
            }
            logEvent(device, "SIM permission changed: $oldStatus -> $newStatus")

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    this.permissions =
                        this.permissions.copy {
                            if (newStatus == null) {
                                clearSim()
                            } else {
                                sim = newStatus
                            }
                        }
                }
                devices[device.address] = updatedDevice
            }
        }
    }

    fun getKeyMissingCount(device: BluetoothDevice): Int =
        protoAndMapStorage.devicesMap[device.address]?.keyMissingCount ?: -1

    fun updateKeyMissingCount(device: BluetoothDevice, isKeyMissingDetected: Boolean) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)

            val newCount =
                if (isKeyMissingDetected) {
                    existingDevice.keyMissingCount + 1
                } else {
                    0
                }

            if (existingDevice.keyMissingCount == newCount) {
                return@blockingUpdateProtoAndMap storage
            }

            logEvent(device, "Key missing count: ${existingDevice.keyMissingCount} -> $newCount")

            storage.copy {
                val updatedDevice = existingDevice.copy { keyMissingCount = newCount }
                devices[device.address] = updatedDevice
            }
        }

    fun isMicrophonePreferredForCalls(device: BluetoothDevice): Boolean {
        val proto = protoAndMapStorage.devicesMap[device.address]
        return if (proto?.hasMicrophonePreferredForCalls() == true) {
            proto.microphonePreferredForCalls
        } else {
            true // Default value is true for this field
        }
    }

    fun setMicrophonePreferredForCalls(device: BluetoothDevice, enabled: Boolean) =
        dataStore.blockingUpdateProto { storage -> // This can only be called on bonded devices
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)

            if (
                existingDevice.hasMicrophonePreferredForCalls() &&
                    existingDevice.microphonePreferredForCalls == enabled
            ) {
                return@blockingUpdateProto storage
            }

            logEvent(device, "Microphone preferred for calls set to $enabled")

            storage.copy {
                val updatedDevice = existingDevice.copy { microphonePreferredForCalls = enabled }
                devices[device.address] = updatedDevice
            }
        }

    fun getAvrcpVolume(device: BluetoothDevice, defaultValue: Int): Int {
        val avrcpSettings = protoAndMapStorage.devicesMap[device.address]?.avrcpSettings
        return if (avrcpSettings?.hasVolume() == true) {
            avrcpSettings.volume
        } else {
            defaultValue
        }
    }

    fun setAvrcpVolume(device: BluetoothDevice, newVolume: Int) =
        dataStore.blockingUpdateProto { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)
            val settings = existingDevice.avrcpSettings

            if (settings.hasVolume() && settings.volume == newVolume) {
                return@blockingUpdateProto storage
            }

            logEvent(device, "Storing AVRCP Volume = $newVolume")

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    avrcpSettings = avrcpSettings.copy { volume = newVolume }
                }
                devices[device.address] = updatedDevice
            }
        }

    fun getCarKitInfo(device: BluetoothDevice): CarKitInfo? =
        protoAndMapStorage.devicesMap[device.address]?.takeIf { it.hasCarKitInfo() }?.carKitInfo

    fun setCarKitInfo(device: BluetoothDevice, transform: CarKitInfoKt.Dsl.() -> Unit) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    carKitInfo = carKitInfo.copy { transform() }
                }
                devices[device.address] = updatedDevice
            }
        }

    fun getLeAudioCodecPreferences(
        devices: List<BluetoothDevice>
    ): Map<Int, Pair<BluetoothLeAudioCodecConfig, BluetoothLeAudioCodecConfig>> {
        val codecPreferences =
            mutableMapOf<Int, Pair<BluetoothLeAudioCodecConfig, BluetoothLeAudioCodecConfig>>()

        devices.forEach { device ->
            val settings = protoAndMapStorage.devicesMap[device.address]?.leAudioSettings
            settings?.codecPreferencesList?.forEach { preference ->
                if (preference.hasInput() && preference.hasOutput()) {
                    val input = fromProtoCodecConfig(preference.input)
                    val output = fromProtoCodecConfig(preference.output)
                    codecPreferences[output.codecType] = Pair.create(input, output)
                }
            }
        }
        return codecPreferences
    }

    fun setLeAudioCodecPreferences(
        devices: List<BluetoothDevice>,
        codecPreferences: Map<Int, Pair<BluetoothLeAudioCodecConfig, BluetoothLeAudioCodecConfig>>,
    ) = dataStore.blockingUpdateProtoAndMap { storage ->
        storage.copy {
            devices.forEach { device ->
                val existingDevice = getExistingOrNewDevice(this.devices, device)
                val updatedDevice = existingDevice.copy {
                    leAudioSettings = leAudioSettings.copy {
                        this.codecPreferences.clear()
                        codecPreferences.values.forEach { pair ->
                            this.codecPreferences += leAudioCodecPreference {
                                input = toProtoCodecConfig(pair.first)
                                output = toProtoCodecConfig(pair.second)
                            }
                        }
                    }
                }
                this.devices[device.address] = updatedDevice
            }
        }
    }

    /**
     * Gets the most recently connected bluetooth devices in order with most recently connected
     * first and least recently connected last.
     *
     * @return a [List] of [BluetoothDevice] representing connected bluetooth devices in order of
     *   most recently connected.
     */
    fun getMostRecentlyConnectedDevices(): List<BluetoothDevice> =
        protoAndMapStorage.devicesMap.entries
            .sortedByDescending { it.value.connectionCounter }
            .mapNotNull { (address, _) -> adapterService.getDeviceFromAddress(address) }

    /**
     * Gets the most recently connected bluetooth device in a given list.
     *
     * @param devicesList the list of [BluetoothDevice] to search in
     * @return the most recently connected [BluetoothDevice] in the given `devicesList`, or null if
     *   an error occurred
     */
    fun getMostRecentlyConnectedDeviceInList(devicesList: List<BluetoothDevice>): BluetoothDevice? =
        devicesList
            .mapNotNull { device ->
                protoAndMapStorage.devicesMap[device.address]?.let { deviceData ->
                    Pair(device, deviceData.connectionCounter)
                }
            }
            .maxByOrNull { it.second }
            ?.first

    /**
     * Gets the least recently connected bluetooth device in a given list.
     *
     * @param devicesList the list of [BluetoothDevice] to search in
     * @return the least recently connected [BluetoothDevice] in the given `devicesList`, or null
     */
    fun getLeastRecentlyConnectedDeviceInList(
        devicesList: List<BluetoothDevice>
    ): BluetoothDevice? =
        devicesList
            .mapNotNull { device ->
                protoAndMapStorage.devicesMap[device.address]?.let { deviceData ->
                    Pair(device, deviceData.connectionCounter)
                }
            }
            .minByOrNull { it.second }
            ?.first

    /**
     * Gets the last active a2dp device
     *
     * @return the most recently active a2dp device or null if the last a2dp device was null
     */
    fun getMostRecentlyActiveA2dpDevice(): BluetoothDevice? =
        protoStorage.activeA2DpDevicesList.lastOrNull()?.let {
            adapterService.getDeviceFromAddress(it)
        }

    /** @return the list of most recently active HFP devices */
    fun getMostRecentlyActiveHfpDevices(): List<BluetoothDevice> =
        protoStorage.activeHfpDevicesList
            .mapNotNull { adapterService.getDeviceFromAddress(it) }
            .reversed()

    /** @return the list of most recently active LE_AUDIO devices */
    fun getMostRecentlyActiveLeAudioDevices(): List<BluetoothDevice> =
        protoStorage.activeLeAudioDevicesList
            .mapNotNull { adapterService.getDeviceFromAddress(it) }
            .reversed()

    /**
     * Updates the storage when a device connects.
     *
     * This method updates the `last_active_time` for the device and, if a `profileId` is provided,
     * sets the device as active for that profile.
     *
     * @param device The remote Bluetooth device that has connected.
     * @param profileId The profile ID from [BluetoothProfile] that is now active, or `null` if no
     *   profile's active status needs to be updated.
     */
    fun onDeviceConnected(device: BluetoothDevice, profileId: Int) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            val existingDevice = getExistingOrNewDevice(storage.devicesMap, device)
            val address = device.address

            storage.copy {
                val updatedDevice = existingDevice.copy {
                    if (connectionCounter != currentConnectionCounter) {
                        connectionCounter = ++currentConnectionCounter
                    }
                }
                devices[address] = updatedDevice

                when (profileId) {
                    BluetoothProfile.A2DP -> {
                        val newActives = activeA2DpDevices.filter { it != address }
                        activeA2DpDevices.clear()
                        activeA2DpDevices.addAll(newActives)
                        activeA2DpDevices += address
                        logEvent(device, "Added to active A2DP: ${activeA2DpDevices.anonymize()}")
                    }
                    BluetoothProfile.HEADSET -> {
                        val newActives = activeHfpDevices.filter { it != address }
                        activeHfpDevices.clear()
                        activeHfpDevices.addAll(newActives)
                        activeHfpDevices += address
                        logEvent(device, "Added to active HFP: ${activeHfpDevices.anonymize()}")
                    }
                    BluetoothProfile.LE_AUDIO -> {
                        val newActives = activeLeAudioDevices.filter { it != address }
                        activeLeAudioDevices.clear()
                        activeLeAudioDevices.addAll(newActives)
                        activeLeAudioDevices += address
                        logEvent(
                            device,
                            "Added to active LE_AUDIO: ${activeLeAudioDevices.anonymize()}",
                        )
                    }
                }
            }
        }

    /**
     * Updates the storage when a device disconnects for a specific profile.
     *
     * This method removes the device from the active list for the given profile.
     *
     * @param device The remote Bluetooth device that has disconnected.
     * @param profileId The profile ID from [BluetoothProfile] that is no longer active.
     */
    fun onDeviceDisconnected(device: BluetoothDevice, profileId: Int) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            storage.copy {
                when (profileId) {
                    BluetoothProfile.A2DP -> {
                        val newActives = activeA2DpDevices.filter { it != device.address }
                        activeA2DpDevices.clear()
                        activeA2DpDevices.addAll(newActives)
                        logEvent(device, "Removed from A2DP: ${activeA2DpDevices.anonymize()}")
                    }
                    BluetoothProfile.HEADSET -> {
                        val newActives = activeHfpDevices.filter { it != device.address }
                        activeHfpDevices.clear()
                        activeHfpDevices.addAll(newActives)
                        logEvent(device, "Removed from HFP: ${activeHfpDevices.anonymize()}")
                    }
                    BluetoothProfile.LE_AUDIO -> {
                        val newActives = activeLeAudioDevices.filter { it != device.address }
                        activeLeAudioDevices.clear()
                        activeLeAudioDevices.addAll(newActives)
                        logEvent(
                            device,
                            "Removed from LE_AUDIO: ${activeLeAudioDevices.anonymize()}",
                        )
                    }
                }
            }
        }

    /** Removes a device from storage */
    private fun removeDevice(device: BluetoothDevice) =
        dataStore.blockingUpdateProtoAndMap { storage ->
            logEvent(device, "Remove from storage")
            storage.copy {
                devices.remove(device.address)
                val newA2dp = activeA2DpDevices.filter { it != device.address }
                activeA2DpDevices.clear()
                activeA2DpDevices.addAll(newA2dp)

                val newHfp = activeHfpDevices.filter { it != device.address }
                activeHfpDevices.clear()
                activeHfpDevices.addAll(newHfp)

                val newLeAudio = activeLeAudioDevices.filter { it != device.address }
                activeLeAudioDevices.clear()
                activeLeAudioDevices.addAll(newLeAudio)
            }
        }

    private suspend fun recompactConnectionCounter() = dataStore.updateProto { storage ->
        Log.d(TAG, "Re-compacting the connection counter")

        val sortedDevices = storage.devicesMap.entries.sortedBy { it.value.connectionCounter }

        var newConnectionNumber = 0L
        val updatedStorage = storage.copy {
            for (entry in sortedDevices) {
                val address = entry.key
                val proto = entry.value

                devices[address] = proto.copy { connectionCounter = ++newConnectionNumber }
            }
        }

        currentConnectionCounter = newConnectionNumber
        updatedStorage
    }

    // TODO: Remove this method and its call in cleanup() in a few months after release.
    // It is kept for now to ensure devices released with the previous code still trigger the
    // removal of old unbonded devices from disk.
    private suspend fun removeUnbondedDevices() {
        val bondedAddresses = adapterService.bondedDevices.map { it.address }.toSet()

        dataStore.updateData { storage ->
            val storedAddresses = storage.devicesMap.keys

            val unbondedAddresses = storedAddresses.filter { !bondedAddresses.contains(it) }

            if (unbondedAddresses.isEmpty()) {
                return@updateData storage
            }

            Log.i(TAG, "Removing ${unbondedAddresses.size} unbonded devices from storage")

            storage.copy {
                unbondedAddresses.forEach { address -> devices.remove(address) }

                val newA2dpActives = activeA2DpDevices.filter { bondedAddresses.contains(it) }
                activeA2DpDevices.clear()
                activeA2DpDevices.addAll(newA2dpActives)

                val newHfpActives = activeHfpDevices.filter { bondedAddresses.contains(it) }
                activeHfpDevices.clear()
                activeHfpDevices.addAll(newHfpActives)

                val newLeAudioActives = activeLeAudioDevices.filter { bondedAddresses.contains(it) }
                activeLeAudioDevices.clear()
                activeLeAudioDevices.addAll(newLeAudioActives)
            }
        }
    }

    // Update both the proto storage and the map memoryOnlyCache in a combined transform operation
    private fun DataStore<UserStorage>.blockingUpdateProtoAndMap(
        transform: suspend (UserStorage) -> UserStorage
    ) = runBlocking { updateProtoAndMap(transform) }

    // Same as [blockingUpdateProtoAndMap] but as suspend fun
    private suspend fun DataStore<UserStorage>.updateProtoAndMap(
        transform: suspend (UserStorage) -> UserStorage
    ): UserStorage {
        val bondedAddr = adapterService.bondedDevices.map { it.address }.toSet()

        var pendingCacheUpdates: Map<String, Device>? = null
        var pendingRemovals: Set<String>? = null

        // Note: DataStore is designed to retry `updateData` automatically.
        // We don't want to mutate the cache in it, instead we use 'pendingXXX' to update cache once
        val finalStorage = updateData { storageFromDisk ->
            // Snapshot of the cache to avoid bumping the LRU during read & comparison
            val cacheCopy = synchronized(memoryOnlyCache) { memoryOnlyCache.toMap() }

            // Merge disk storage with memory cache
            val storage = storageFromDisk.copy { devices.putAll(cacheCopy) }

            val updatedStorage = transform(storage)

            // Devices that were on disk previously but aren't bonded.
            // (if disk storage is corrupted or if the config file is manually edited)
            val removedFromDisk = storageFromDisk.devicesMap.keys - bondedAddr

            // List of devices that we will keep in memoryOnlyCache.
            // This list is only made of unbonded devices that were not on disk previously
            val addrForCache = updatedStorage.devicesMap.keys - bondedAddr - removedFromDisk

            val tempCacheUpdates = mutableMapOf<String, Device>()

            val resultStorage = updatedStorage.copy {
                // Remove devices everywhere if they were previously on disk but unbonded
                removedFromDisk.forEach { address -> devices.remove(address) }

                // Remove devices from disk if they are intended for cache
                // Save pending update to bump LRU for changed metadata
                addrForCache.forEach { address ->
                    val deviceProto = updatedStorage.devicesMap[address]!!
                    // Avoids LRU bumps by comparing with the cacheCopy
                    if (deviceProto != cacheCopy[address]) {
                        tempCacheUpdates[address] = deviceProto
                    }

                    // Remove the non-bonded devices from persistent storage
                    devices.remove(address)
                }
            }

            pendingCacheUpdates = tempCacheUpdates
            pendingRemovals = cacheCopy.keys - addrForCache

            resultStorage
        }

        if (pendingCacheUpdates != null && pendingRemovals != null) {
            synchronized(memoryOnlyCache) {
                memoryOnlyCache.keys.removeAll(bondedAddr) // Bonded devices are kept on disk
                memoryOnlyCache.keys.removeAll(pendingRemovals!!)

                // Putting back devices that actually changed will bumps their LRU order.
                pendingCacheUpdates!!.forEach { (address, deviceProto) ->
                    memoryOnlyCache[address] = deviceProto
                }
            }
        }

        return finalStorage
    }

    // Update only the proto storage. Any data in the map memoryOnlyCache will not be affected
    private fun DataStore<UserStorage>.blockingUpdateProto(
        transform: suspend (UserStorage) -> UserStorage
    ) = runBlocking { updateProto(transform) }

    // Same as [blockingUpdateProto] but as suspend fun
    private suspend fun DataStore<UserStorage>.updateProto(
        transform: suspend (UserStorage) -> UserStorage
    ) = updateData { storage -> transform(storage) }

    /** Logs a metadata change event for dumpsys. */
    private fun logEvent(device: BluetoothDevice, log: String) {
        eventLog.logi(TAG, "${device.anonymizedAddress}: $log")
    }

    // Serializer for the UserStorage proto to tell DataStore how to read and write the data.
    private object UserStorageSerializer : Serializer<UserStorage> {
        // The default value to be used if the file does not exist yet.
        override val defaultValue: UserStorage = UserStorage.getDefaultInstance()

        override suspend fun readFrom(input: InputStream): UserStorage {
            try {
                return UserStorage.parseFrom(input) // Method generated by the protobuf compiler.
            } catch (exception: InvalidProtocolBufferException) {
                throw CorruptionException("Cannot read proto.", exception)
            }
        }

        override suspend fun writeTo(t: UserStorage, output: OutputStream) {
            t.writeTo(output) // Method generated by the protobuf compiler.
        }
    }
}

class BatchingDataStore<T>(
    private val delegate: DataStore<T>,
    private val scope: CoroutineScope,
    private val writeDelay: Duration = 100.milliseconds,
) : DataStore<T> {
    private val stateFlow = MutableStateFlow<T?>(null)
    private var writeJob: Job? = null
    private val lock = Mutex()

    private suspend fun getOrInitState(): T {
        stateFlow.value?.let {
            return it
        }
        return lock.withLock { getOrInitStateLocked() }
    }

    @GuardedBy("lock")
    private suspend fun getOrInitStateLocked(): T {
        return stateFlow.value
            ?: run {
                val initial = delegate.data.first()
                stateFlow.value = initial
                initial
            }
    }

    override val data: Flow<T> =
        kotlinx.coroutines.flow.flow {
            getOrInitState()
            stateFlow.filterNotNull().collect { emit(it) }
        }

    override suspend fun updateData(transform: suspend (t: T) -> T): T = lock.withLock {
        val current = getOrInitStateLocked()
        val next = transform(current)
        stateFlow.value = next
        scheduleWrite()
        return next
    }

    private fun scheduleWrite() {
        writeJob?.cancel()
        writeJob = scope.launch {
            delay(writeDelay)
            flushInternal()
        }
    }

    private suspend fun flushInternal() {
        val toWrite = stateFlow.value
        if (toWrite == null) {
            return
        }
        try {
            delegate.updateData { toWrite }
        } catch (e: IOException) {
            Log.e(TAG, "Failed to flush data to disk", e)
        }
    }

    suspend fun flush() {
        lock.withLock {
            if (writeJob?.isActive == true) {
                writeJob?.cancelAndJoin()
                flushInternal()
            }
        }
    }
}
