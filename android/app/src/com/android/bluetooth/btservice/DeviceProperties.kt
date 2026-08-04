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

import android.Manifest.permission.BLUETOOTH_CONNECT
import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.AddressType
import android.bluetooth.BluetoothDevice.BATTERY_LEVEL_UNKNOWN
import android.bluetooth.BluetoothDevice.BluetoothAddress
import android.bluetooth.BluetoothDevice.TRANSPORT_AUTO
import android.bluetooth.BluetoothDevice.TRANSPORT_BREDR
import android.bluetooth.BluetoothDevice.TRANSPORT_LE
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothSinkAudioPolicy
import android.bluetooth.BluetoothUtils
import android.bluetooth.BondStatus
import android.bluetooth.EncryptionStatus
import android.bluetooth.IBluetoothTakCallback
import android.bluetooth.TakStatus
import android.content.Intent
import android.os.ParcelUuid
import android.util.Log
import com.android.bluetooth.Util
import com.android.bluetooth.metrics.MetricsLogger
import com.android.internal.annotations.VisibleForTesting
import com.android.modules.utils.build.SdkLevel
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.Collections
import java.util.LinkedHashMap
import java.util.LinkedHashSet
import java.util.Optional

class DeviceProperties
internal constructor(private val remoteDevices: RemoteDevices, val device: BluetoothDevice) {
    companion object {
        private const val MAX_PACKAGE_NAMES = 4
        const val BONDING_INITIATOR_NONE = 0
        const val BONDING_INITIATOR_LOCAL = 1
        const val BONDING_INITIATOR_REMOTE = 2

        @JvmField
        val UNKNOWN_ADDRESS: BluetoothAddress =
            BluetoothAddress(null, BluetoothDevice.ADDRESS_TYPE_UNKNOWN)

        private val TAG = Util.BT_PREFIX + DeviceProperties::class.java.simpleName
    }

    class TakSession(val takStatus: TakStatus, val callback: IBluetoothTakCallback)

    class LinkState(val connectionHandle: Int) {
        var encryptionStatus: EncryptionStatus? = null
        var takSession: TakSession? = null
    }

    private var name: String? = null
    private var identityAddress: BluetoothAddress = UNKNOWN_ADDRESS
    private var isConsolidated: Boolean = false
    private var bluetoothClass: Int = BluetoothClass.Device.Major.UNCATEGORIZED
    private var rssi: Short = 0
    private var alias: String? = null
    private var bondingInitiator: Int = BONDING_INITIATOR_NONE
    private var batteryLevelFromHfp: Int = BATTERY_LEVEL_UNKNOWN
    private var batteryLevelFromBatteryService: Int = BATTERY_LEVEL_UNKNOWN
    // This is the cached battery level to handle temporary disconnection from BAS.
    private var lastBatteryLevelFromBatteryService: Int = BATTERY_LEVEL_UNKNOWN
    private var isCoordinatedSetMember: Boolean = false
    private var ashaCapability: Int = 0
    private var ashaTruncatedHiSyncId: Int = 0
    private var modelName: String? = null
    private var onHeadDetectionEnabledState: Int =
        BluetoothDevice.ON_HEAD_DETECTION_ENABLED_STATE_UNKNOWN
    private var onHeadDetectionState: Int = BluetoothDevice.ON_HEAD_DETECTION_STATE_UNKNOWN

    private var bondState: Int = BluetoothDevice.BOND_NONE
    private var deviceType: Int = 0
    private var leAppearance: Int = 0
    private var uuidsBrEdr: Array<ParcelUuid>? = null
    private var uuidsLe: Array<ParcelUuid>? = null
    private var uuidsFromExtendedInquiryResponse: Array<ParcelUuid>? = null
    private var uuidsFromLeAdvertisingData: Array<ParcelUuid>? = null
    private var discoveryResultType: Int = BluetoothDevice.DEVICE_TYPE_UNKNOWN
    private var hfpBatteryIndicator: Boolean = false

    private var audioPolicy: BluetoothSinkAudioPolicy? = null
    private var lastBondLossReason: Optional<Int> = Optional.empty()

    // Stores the PairingInitiator (from AbstractionLayer) of the last BOND_BONDED state change.
    private var lastBondedInitiator: Optional<Int> = Optional.empty()

    private var bredrBond: BondStatus? = null
    private var leBond: BondStatus? = null

    private var bredrLink: LinkState? = null
    private var leLink: LinkState? = null

    // LRU cache of package names associated to this device
    private val packages: MutableSet<String> =
        Collections.newSetFromMap(
            object : LinkedHashMap<String, Boolean>() {
                // This is called on every add. Returning true removes the eldest entry.
                override fun removeEldestEntry(
                    eldest: MutableMap.MutableEntry<String, Boolean>?
                ): Boolean {
                    return size > MAX_PACKAGE_NAMES
                }
            }
        )

    fun getName(): String? {
        synchronized(remoteDevices.mObject) {
            return name
        }
    }

    fun setName(name: String?) {
        synchronized(remoteDevices.mObject) { this.name = name }
        val wordBreakdownList: List<String> = MetricsLogger.getInstance().getWordBreakdownList(name)
        MetricsLogger.getInstance().uploadRestrictedBluetoothDeviceName(wordBreakdownList)
        val intent =
            Intent(BluetoothDevice.ACTION_NAME_CHANGED)
                .putExtra(BluetoothDevice.EXTRA_DEVICE, device)
                .putExtra(BluetoothDevice.EXTRA_NAME, name)
                .addFlags(Intent.FLAG_RECEIVER_REGISTERED_ONLY_BEFORE_BOOT)
        remoteDevices.mAdapterService.sendBroadcast(
            intent,
            BLUETOOTH_CONNECT,
            Util.getTempBroadcastBundle(),
        )
    }

    fun getIdentityAddress(): BluetoothAddress {
        synchronized(remoteDevices.mObject) {
            return identityAddress
        }
    }

    fun setIdentityAddress(identityAddress: String?, @AddressType identityAddressType: Int) {
        synchronized(remoteDevices.mObject) {
            this.identityAddress = BluetoothAddress(identityAddress, identityAddressType)
        }
    }

    fun isConsolidated(): Boolean {
        synchronized(remoteDevices.mObject) {
            return isConsolidated
        }
    }

    fun setIsConsolidated(isConsolidated: Boolean) {
        synchronized(remoteDevices.mObject) { this.isConsolidated = isConsolidated }
    }

    fun getBluetoothClass(): Int {
        synchronized(remoteDevices.mObject) {
            return bluetoothClass
        }
    }

    fun setBluetoothClass(bluetoothClass: Int) {
        synchronized(remoteDevices.mObject) { this.bluetoothClass = bluetoothClass }
    }

    fun getLeAppearance(): Int {
        synchronized(remoteDevices.mObject) {
            return leAppearance
        }
    }

    fun setLeAppearance(leAppearance: Int) {
        synchronized(remoteDevices.mObject) { this.leAppearance = leAppearance }
    }

    fun getConnectionHandle(transport: Int): Int {
        synchronized(remoteDevices.mObject) {
            if (transport == TRANSPORT_AUTO) {
                return BluetoothDevice.ERROR
            }
            val linkState = if (transport == TRANSPORT_BREDR) bredrLink else leLink
            return linkState?.connectionHandle ?: BluetoothDevice.ERROR
        }
    }

    /**
     * Initializes the LinkState object for the given transport with connectionHandle. The non-null
     * LinkState object for the given transport indicates that the device is now connected.
     *
     * @param connectionHandle the connectionHandle to set
     * @param transport the transport on which to set the handle
     */
    fun setConnected(transport: Int, connectionHandle: Int) {
        synchronized(remoteDevices.mObject) {
            when (transport) {
                TRANSPORT_BREDR -> bredrLink = LinkState(connectionHandle)
                TRANSPORT_LE -> leLink = LinkState(connectionHandle)
                else -> errorLog("setConnected(): unexpected transport value $transport")
            }
        }
    }

    /**
     * Sets the link state to disconnected for the given transport. The respective transport based
     * LinkState object is set to null.
     *
     * @param transport the transport on which the connection exists
     */
    fun setDisconnected(transport: Int) {
        synchronized(remoteDevices.mObject) {
            when (transport) {
                TRANSPORT_BREDR -> bredrLink = null
                TRANSPORT_LE -> leLink = null
                else -> errorLog("setDisconnected(): unexpected transport value $transport")
            }
        }
    }

    fun resetBondStatus(transport: Int): BondStatus? {
        var bondStatus: BondStatus? = null
        synchronized(remoteDevices.mObject) {
            when (transport) {
                TRANSPORT_BREDR -> {
                    bondStatus = bredrBond
                    bredrBond = null
                }
                TRANSPORT_LE -> {
                    bondStatus = leBond
                    leBond = null
                }
                else -> errorLog("resetBondStatus(): unexpected transport value $transport")
            }
        }
        return bondStatus
    }

    fun setBondStatus(transport: Int, pairingAlgorithm: Int, pairingVariant: Int) {
        synchronized(remoteDevices.mObject) {
            when (transport) {
                TRANSPORT_BREDR -> bredrBond = BondStatus(pairingAlgorithm, pairingVariant)
                TRANSPORT_LE -> leBond = BondStatus(pairingAlgorithm, pairingVariant)
                else -> errorLog("setBondStatus(): unexpected transport value $transport")
            }
        }
    }

    fun getBondStatus(transport: Int): BondStatus? {
        synchronized(remoteDevices.mObject) {
            return when (transport) {
                TRANSPORT_BREDR -> bredrBond
                TRANSPORT_LE -> leBond
                else -> {
                    errorLog("getBondStatus(): unexpected transport value $transport")
                    null
                }
            }
        }
    }

    /**
     * @param transport the transport on which the connection exists
     * @param keySize the encryption key size
     * @param algorithm the encryption algorithm (E0/AES)
     */
    fun setEncryptionStatus(transport: Int, keySize: Int, algorithm: Int) {
        synchronized(remoteDevices.mObject) {
            if (transport == TRANSPORT_AUTO) {
                errorLog("setEncryptionStatus(): unexpected transport value $transport")
                return
            }
            val linkState = getLinkState(transport)
            if (linkState == null) {
                errorLog("setEncryptionStatus(): the device is not connected")
                return
            }
            if (keySize > 0 && algorithm > 0) {
                linkState.encryptionStatus = EncryptionStatus(keySize, algorithm)
            } else {
                linkState.encryptionStatus = null
            }
        }
    }

    fun getLinkState(transport: Int): LinkState? {
        synchronized(remoteDevices.mObject) {
            var linkState: LinkState? = null
            when (transport) {
                TRANSPORT_BREDR -> linkState = bredrLink
                TRANSPORT_LE -> linkState = leLink
                else -> errorLog("getLinkState(): unexpected transport value $transport")
            }
            return linkState
        }
    }

    fun getEncryptionStatus(transport: Int): EncryptionStatus? {
        synchronized(remoteDevices.mObject) {
            val linkState = getLinkState(transport)
            return linkState?.encryptionStatus
        }
    }

    fun setLeTakSession(takSession: TakSession?) {
        synchronized(remoteDevices.mObject) {
            if (leLink == null) {
                errorLog("setLeTakSession(): the LE link is not connected for device $device")
                return
            }
            leLink?.takSession = takSession
        }
    }

    fun getLeTakSession(): TakSession? {
        synchronized(remoteDevices.mObject) {
            return leLink?.takSession
        }
    }

    /** @return the UUIDs on LE and Classic transport */
    fun getUuids(): Array<ParcelUuid>? {
        synchronized(remoteDevices.mObject) {
            // When we bond dual mode device, and discover LE and Classic services, stack would
            // return LE and Classic UUIDs separately, but Java apps expect them merged.
            val combinedUuidsLength = (uuidsBrEdr?.size ?: 0) + (uuidsLe?.size ?: 0)
            if (combinedUuidsLength == 0) {
                return uuidsBrEdr
            }

            val result = LinkedHashSet<ParcelUuid>()
            uuidsBrEdr?.let { result.addAll(it) }
            uuidsLe?.let { result.addAll(it) }
            return result.toTypedArray()
        }
    }

    fun getUuidsBrEdr(): Array<ParcelUuid>? {
        synchronized(remoteDevices.mObject) {
            return uuidsBrEdr
        }
    }

    fun setUuidsBrEdr(uuids: Array<ParcelUuid>?) {
        synchronized(remoteDevices.mObject) { this.uuidsBrEdr = uuids }
    }

    fun getUuidsLe(): Array<ParcelUuid>? {
        synchronized(remoteDevices.mObject) {
            return uuidsLe
        }
    }

    fun setUuidsLe(uuids: Array<ParcelUuid>?) {
        synchronized(remoteDevices.mObject) { this.uuidsLe = uuids }
    }

    fun setUuidsFromExtendedInquiryResponse(uuids: Array<ParcelUuid>?) {
        synchronized(remoteDevices.mObject) { this.uuidsFromExtendedInquiryResponse = uuids }
    }

    fun getUuidsFromExtendedInquiryResponse(): Array<ParcelUuid>? {
        synchronized(remoteDevices.mObject) {
            return uuidsFromExtendedInquiryResponse
        }
    }

    fun setUuidsFromLeAdvertisingData(uuids: Array<ParcelUuid>?) {
        synchronized(remoteDevices.mObject) { this.uuidsFromLeAdvertisingData = uuids }
    }

    fun getUuidsFromLeAdvertisingData(): Array<ParcelUuid>? {
        synchronized(remoteDevices.mObject) {
            return uuidsFromLeAdvertisingData
        }
    }

    fun setDiscoveryResultType(discoveryResultType: Int) {
        synchronized(remoteDevices.mObject) { this.discoveryResultType = discoveryResultType }
    }

    fun getDiscoveryResultType(): Int {
        synchronized(remoteDevices.mObject) {
            return discoveryResultType
        }
    }

    fun getRssi(): Short {
        synchronized(remoteDevices.mObject) {
            return rssi
        }
    }

    fun setRssi(rssi: Short) {
        synchronized(remoteDevices.mObject) { this.rssi = rssi }
    }

    fun getDeviceType(): Int {
        synchronized(remoteDevices.mObject) {
            return deviceType
        }
    }

    fun setDeviceType(deviceType: Int) {
        synchronized(remoteDevices.mObject) { this.deviceType = deviceType }
    }

    fun getAlias(): String? {
        synchronized(remoteDevices.mObject) {
            return alias
        }
    }

    fun setAlias(alias: String?) {
        synchronized(remoteDevices.mObject) { this.alias = alias }
        val intent =
            Intent(BluetoothDevice.ACTION_ALIAS_CHANGED)
                .putExtra(BluetoothDevice.EXTRA_DEVICE, device)
                .putExtra(BluetoothDevice.EXTRA_NAME, alias)
        remoteDevices.mAdapterService.sendBroadcast(
            intent,
            BLUETOOTH_CONNECT,
            Util.getTempBroadcastBundle(),
        )
    }

    @VisibleForTesting
    fun setBondStateForTesting(newBondState: Int) {
        synchronized(remoteDevices.mObject) { this.bondState = newBondState }
    }

    fun setBondState(newBondState: Int) {
        synchronized(remoteDevices.mObject) {
            this.bondState = newBondState
            if (newBondState == BluetoothDevice.BOND_NONE) {
                /* Clearing the Uuids local copy when the device is unpaired. If not cleared,
                cachedBluetoothDevice issued a connect using the local cached copy of uuids,
                without waiting for the ACTION_UUID intent.
                This was resulting in multiple calls to connect().*/
                uuidsBrEdr = null
                uuidsLe = null
                alias = null
            } else if (newBondState == BluetoothDevice.BOND_BONDED) {
                if (getBondingInitiator() == BONDING_INITIATOR_NONE) {
                    // Device bonded but not initiated locally. This may happen if remote device
                    // initiated bonded or bonded device was loaded on BT restart.
                    setBondingInitiatedLocally(false)
                }

                // Identity address of the bonded device may not be provided by the native
                // stack if it is same as the pseudo address.
                if (identityAddress == UNKNOWN_ADDRESS) {
                    identityAddress = BluetoothAddress(device.address, device.addressType)
                }
            }
        }
    }

    fun getBondState(): Int {
        synchronized(remoteDevices.mObject) {
            return bondState
        }
    }

    fun isBonding(): Boolean {
        return getBondState() == BluetoothDevice.BOND_BONDING
    }

    fun isBondingOrBonded(): Boolean {
        val state = getBondState()
        return state == BluetoothDevice.BOND_BONDING || state == BluetoothDevice.BOND_BONDED
    }

    fun setBondingInitiatedLocally(isBondingInitiatedLocally: Boolean) {
        synchronized(remoteDevices.mObject) {
            if (isBondingInitiatedLocally) {
                this.bondingInitiator = BONDING_INITIATOR_LOCAL
            } else {
                this.bondingInitiator = BONDING_INITIATOR_REMOTE
            }
        }
    }

    fun getBondingInitiator(): Int {
        synchronized(remoteDevices.mObject) {
            return bondingInitiator
        }
    }

    fun isBondingInitiatedLocally(): Boolean {
        synchronized(remoteDevices.mObject) {
            return bondingInitiator == BONDING_INITIATOR_LOCAL
        }
    }

    fun getBatteryLevel(): Int {
        synchronized(remoteDevices.mObject) {
            if (batteryLevelFromBatteryService != BATTERY_LEVEL_UNKNOWN) {
                return batteryLevelFromBatteryService
            }
            // Returns one from BAS to prevent battery level fluctuation.
            if (lastBatteryLevelFromBatteryService != BATTERY_LEVEL_UNKNOWN) {
                return lastBatteryLevelFromBatteryService
            }

            return batteryLevelFromHfp
        }
    }

    fun setHfpBatteryIndicatorStatus(hfpBatteryIndicator: Boolean) {
        synchronized(remoteDevices.mObject) { this.hfpBatteryIndicator = hfpBatteryIndicator }
    }

    fun isHfpBatteryIndicatorEnabled(): Boolean {
        synchronized(remoteDevices.mObject) {
            return hfpBatteryIndicator
        }
    }

    fun setBatteryLevelFromHfp(batteryLevel: Int) {
        synchronized(remoteDevices.mObject) {
            if (batteryLevelFromHfp == batteryLevel) {
                return
            }
            batteryLevelFromHfp = batteryLevel
            // The battery level from HFP is changed, now HFP value is reliable.
            if (batteryLevelFromBatteryService == BATTERY_LEVEL_UNKNOWN) {
                lastBatteryLevelFromBatteryService = BATTERY_LEVEL_UNKNOWN
            }
        }
    }

    fun setBatteryLevelFromBatteryService(batteryLevel: Int) {
        synchronized(remoteDevices.mObject) {
            // Preserve the last battery level to prevent
            // battery level fluctuation between BAS and HFP.
            // We can safely reset it if there is no HFP.
            if (
                batteryLevel != BATTERY_LEVEL_UNKNOWN ||
                    batteryLevelFromHfp == BATTERY_LEVEL_UNKNOWN
            ) {
                lastBatteryLevelFromBatteryService = batteryLevel
            }
            batteryLevelFromBatteryService = batteryLevel
        }
    }

    fun isCoordinatedSetMember(): Boolean {
        synchronized(remoteDevices.mObject) {
            return isCoordinatedSetMember
        }
    }

    fun setIsCoordinatedSetMember(isCoordinatedSetMember: Boolean) {
        if (!Config.isProfileSupported(BluetoothProfile.CSIP_SET_COORDINATOR)) {
            debugLog("CSIP is not supported")
            return
        }
        synchronized(remoteDevices.mObject) { this.isCoordinatedSetMember = isCoordinatedSetMember }
    }

    fun getAshaCapability(): Int {
        synchronized(remoteDevices.mObject) {
            return ashaCapability
        }
    }

    fun setAshaCapability(ashaCapability: Int) {
        synchronized(remoteDevices.mObject) { this.ashaCapability = ashaCapability }
    }

    fun getAshaTruncatedHiSyncId(): Int {
        synchronized(remoteDevices.mObject) {
            return ashaTruncatedHiSyncId
        }
    }

    fun setAshaTruncatedHiSyncId(ashaTruncatedHiSyncId: Int) {
        synchronized(remoteDevices.mObject) { this.ashaTruncatedHiSyncId = ashaTruncatedHiSyncId }
    }

    fun setHfAudioPolicyForRemoteAg(policies: BluetoothSinkAudioPolicy?) {
        synchronized(remoteDevices.mObject) { audioPolicy = policies }
    }

    fun getHfAudioPolicyForRemoteAg(): BluetoothSinkAudioPolicy? {
        synchronized(remoteDevices.mObject) {
            return audioPolicy
        }
    }

    fun setModelName(modelName: String?) {
        synchronized(remoteDevices.mObject) { this.modelName = modelName }
        if (modelName != null) {
            remoteDevices.mAdapterService.setMetadata(
                device,
                BluetoothDevice.METADATA_MODEL_NAME,
                modelName.toByteArray(StandardCharsets.UTF_8),
            )
        }
    }

    fun getModelName(): String? {
        synchronized(remoteDevices.mObject) {
            return modelName
        }
    }

    fun setOnHeadDetectionEnabledState(enabledState: Int) {
        synchronized(remoteDevices.mObject) { this.onHeadDetectionEnabledState = enabledState }
    }

    fun getOnHeadDetectionEnabledState(): Int {
        synchronized(remoteDevices.mObject) {
            return onHeadDetectionEnabledState
        }
    }

    fun setOnHeadDetectionState(state: Int) {
        synchronized(remoteDevices.mObject) { this.onHeadDetectionState = state }
    }

    fun getOnHeadDetectionState(): Int {
        synchronized(remoteDevices.mObject) {
            return onHeadDetectionState
        }
    }

    fun getPackages(): Array<String> {
        synchronized(remoteDevices.mObject) {
            return packages.toTypedArray()
        }
    }

    fun addPackage(packageName: String) {
        synchronized(remoteDevices.mObject) {
            // Removing the package ensures that the LRU cache order is updated. Adding it back
            // will make it the newest.
            packages.remove(packageName)
            packages.add(packageName)
        }
    }

    fun setLastBondLossReason(bondLossReason: Optional<Int>) {
        synchronized(remoteDevices.mObject) { this.lastBondLossReason = bondLossReason }
    }

    fun getLastBondLossReason(): Optional<Int> {
        synchronized(remoteDevices.mObject) {
            return lastBondLossReason
        }
    }

    fun setLastBondedInitiator(lastBondedInitiator: Optional<Int>) {
        synchronized(remoteDevices.mObject) { this.lastBondedInitiator = lastBondedInitiator }
    }

    fun getLastBondedInitiator(): Optional<Int> {
        synchronized(remoteDevices.mObject) {
            return lastBondedInitiator
        }
    }

    override fun toString(): String {
        val sb = StringBuilder()
        synchronized(remoteDevices.mObject) {
            val address = device.address
            val identityAddressStr = identityAddress.address
            val anonAddress = BluetoothUtils.toAnonymizedAddress(address)
            val anonIdentityAddress =
                if (identityAddressStr != null) {
                    BluetoothUtils.toAnonymizedAddress(identityAddressStr)
                } else {
                    "XX:XX:XX:XX:XX:XX"
                }
            val identityAddressType = identityAddress.addressType

            val connectedBrEdr = bredrLink != null
            val connectedLe = leLink != null

            sb.append("    ")
                .append(anonAddress)
                .append("(")
                .append(Util.addressTypeToString(device.addressType))
                .append(")")
                .append(" => ")
                .append(anonIdentityAddress)
                .append("(")
                .append(Util.addressTypeToString(identityAddressType))
                .append(")")
                .append(" [")
                .append(Util.deviceTypeToString(deviceType))
                .append("] [0x")
                .append(String.format("%06X", bluetoothClass))
                .append("] [Pairing Algorithm BR/EDR:")
                .append(
                    if (bredrBond != null) {
                        Util.pairingAlgorithmToString(bredrBond!!.pairingAlgorithm)
                    } else {
                        "N/A"
                    }
                )
                .append(" LE:")
                .append(
                    if (leBond != null) {
                        Util.pairingAlgorithmToString(leBond!!.pairingAlgorithm)
                    } else {
                        "N/A"
                    }
                )
                .append("] [ACL BR/EDR:")
                .append(if (connectedBrEdr) "Y" else "N")
                .append(" LE:")
                .append(if (connectedLe) "Y" else "N")
                .append("] [ Encryption status(BR/EDR):")
                .append(if (connectedBrEdr) bredrLink!!.encryptionStatus else "N/A")
                .append(" LE:")
                .append(if (connectedLe) leLink!!.encryptionStatus else "N/A")
                .append("] ")
                .append(name)

            if (SdkLevel.isAtLeastC() && lastBondLossReason.isPresent) {
                sb.append("[Latest bond-loss reason:").append(lastBondLossReason.get()).append("]")
            }
            sb.append("\n")

            uuidsBrEdr?.let {
                sb.append("        [BR/EDR UUIDs]: ").append(it.joinToString(" ")).append("\n")
            }

            uuidsLe?.let {
                sb.append("        [LE UUIDs    ]: ").append(it.joinToString(" ")).append("\n")
            }

            if (!packages.isEmpty()) {
                sb.append("        [Packages    ]: ")
                    .append(Arrays.toString(packages.toTypedArray()))
                    .append("\n")
            }
        }
        return sb.toString()
    }

    private fun errorLog(msg: String) {
        Log.e(TAG, msg)
    }

    private fun debugLog(msg: String) {
        Log.d(TAG, msg)
    }
}
