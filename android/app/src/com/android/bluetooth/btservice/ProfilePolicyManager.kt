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

import android.bluetooth.BluetoothCsipSetCoordinator
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN
import android.bluetooth.BluetoothProfile.getConnectionStateName
import android.bluetooth.BluetoothProfile.getProfileName
import android.bluetooth.BluetoothProtoEnums
import android.bluetooth.BluetoothUuid
import android.bluetooth.State
import android.os.ParcelUuid
import android.os.SystemProperties
import android.util.Log
import com.android.bluetooth.R
import com.android.bluetooth.Util
import com.android.bluetooth.hid.HidHostService
import com.android.bluetooth.metrics.MetricsLogger
import com.android.internal.annotations.VisibleForTesting

private const val TAG = Util.BT_PREFIX + "ProfilePolicyManager"

/**
 * Manages form-factor-agnostic profile connection policies upon service discovery and connection.
 */
class ProfilePolicyManager(private val adapterService: AdapterService) {
    private val isLeAudioEnabledByDefault: Boolean =
        SystemProperties.getBoolean(LE_AUDIO_CONNECTION_BY_DEFAULT_PROPERTY, true)

    private val isBypassLeAudioAllowlistEnabled: Boolean =
        SystemProperties.getBoolean(BYPASS_LE_AUDIO_ALLOWLIST_PROPERTY, false)

    /**
     * Initializes profile connection policies for a remote device upon service discovery.
     *
     * Sets initial connection policies (e.g. [CONNECTION_POLICY_ALLOWED] or
     * [CONNECTION_POLICY_FORBIDDEN]) for each discovered profile based on device capabilities,
     * dual-mode audio preference, LE Audio support, and system configuration.
     *
     * @param device the remote device whose services were discovered
     * @param uuids the service UUIDs discovered on the remote device, or null
     */
    fun initProfileConnectionPolicies(device: BluetoothDevice, uuids: Array<ParcelUuid>) {
        val log = "initProfileConnectionPolicies($device): "

        if (adapterService.state != State.ON) {
            Log.w(TAG, "${log}Adapter is not ON, won't init profile connection policies")
            return
        }

        val bondState = adapterService.getBondState(device)
        if (bondState == BluetoothDevice.BOND_NONE) {
            Log.d(TAG, "${log}Device in BOND_NONE state, won't init profile connection policies")
            return
        }

        Log.d(
            TAG,
            "${log}Services discovered. bondState=${BondStateMachine.bondStateToString(bondState)}",
        )

        val profileManager = adapterService.profileManager
        val a2dp = profileManager.a2dp
        val a2dpSink = profileManager.a2dpSink
        val bassClient = profileManager.bassClient
        val battery = profileManager.battery
        val ccpClient = profileManager.ccpClient
        val csipSetCoordinator = profileManager.csipSetCoordinator
        val hapClient = profileManager.hapClient
        val headset = profileManager.headset
        val headsetClient = profileManager.headsetClient
        val hearingAid = profileManager.hearingAid
        val hidHost = profileManager.hidHost
        val leAudio = profileManager.leAudio
        val mapClient = profileManager.mapClient
        val mcpClient = profileManager.mcpClient
        val pan = profileManager.pan
        val pbapClient = profileManager.pbapClient
        val volumeControl = profileManager.volumeControl

        val isLeAudioAllowlisted = adapterService.isLeAudioAllowed(device)
        val shouldEnableHapByDefault = shouldEnableHapByDefault(device, uuids)
        val isLeAudioOnly = isLeAudioOnlyDevice(device, uuids)
        // LE Audio is allowed if enabled globally or dual mode is enabled, AND any of:
        // 1. Allowlist bypass is explicitly enabled
        // 2. Device is on the LE Audio allowlist
        // 3. Device supports HAP (Hearing Access Profile is enabled by default)
        // 4. Device belongs to an LE Audio only group* / is a standalone LE-only device
        //    *Note: For CSIP sets, all set members must be discovered and bonded.
        val isLeAudioProfileAllowed =
            leAudio != null &&
                BluetoothUuid.LE_AUDIO in uuids &&
                leAudio.getConnectionPolicy(device) != CONNECTION_POLICY_FORBIDDEN &&
                (isLeAudioEnabledByDefault || Util.isDualModeAudioEnabled()) &&
                (isBypassLeAudioAllowlistEnabled ||
                    isLeAudioAllowlisted ||
                    shouldEnableHapByDefault ||
                    isLeAudioOnly)

        Log.d(
            TAG,
            "${log}isLeAudioEnabledByDefault=$isLeAudioEnabledByDefault" +
                " isBypassLeAudioAllowlistEnabled=$isBypassLeAudioAllowlistEnabled" +
                " isLeAudioAllowlisted=$isLeAudioAllowlisted" +
                " isLeAudioProfileAllowed=$isLeAudioProfileAllowed" +
                " isLeAudioOnly=$isLeAudioOnly" +
                " shouldEnableHapByDefault=$shouldEnableHapByDefault",
        )

        // Set profile connection policies only for the profiles discovered on the remote device.
        // This avoids needless connect attempts to profiles that are non-existent on the remote
        // device
        if (
            hidHost != null &&
                uuids.containsAny(
                    BluetoothUuid.HID,
                    BluetoothUuid.HOGP,
                    HidHostService.ANDROID_HEADTRACKER_UUID,
                ) &&
                hidHost.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.HID_HOST,
                CONNECTION_POLICY_ALLOWED,
            )
            MetricsLogger.getInstance()
                .count(
                    if (uuids.containsAll(BluetoothUuid.HID, BluetoothUuid.HOGP)) {
                        BluetoothProtoEnums.HIDH_COUNT_SUPPORT_BOTH_HID_AND_HOGP
                    } else {
                        BluetoothProtoEnums.HIDH_COUNT_SUPPORT_ONLY_HID_OR_HOGP
                    },
                    1,
                )
        }

        if (
            headset != null &&
                uuids.containsAny(BluetoothUuid.HSP, BluetoothUuid.HFP) &&
                headset.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (!Util.isDualModeAudioEnabled() && isLeAudioProfileAllowed) {
                Log.d(TAG, "${log}Dual mode device detected: clear HFP profile connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.HEADSET,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            } else {
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.HEADSET,
                    CONNECTION_POLICY_ALLOWED,
                )
            }
        }

        if (
            headsetClient != null &&
                uuids.containsAny(BluetoothUuid.HSP_AG, BluetoothUuid.HFP_AG) &&
                headsetClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.HEADSET_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        if (
            a2dp != null &&
                uuids.containsAny(BluetoothUuid.A2DP_SINK, BluetoothUuid.ADV_AUDIO_DIST) &&
                a2dp.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (!Util.isDualModeAudioEnabled() && isLeAudioProfileAllowed) {
                Log.d(TAG, "${log}Dual mode device detected: clear A2DP profile connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.A2DP,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            } else {
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.A2DP,
                    CONNECTION_POLICY_ALLOWED,
                )
            }
        }

        if (
            a2dpSink != null &&
                BluetoothUuid.A2DP_SOURCE in uuids &&
                a2dpSink.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.A2DP_SINK,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        if (
            mapClient != null &&
                BluetoothUuid.MAS in uuids &&
                mapClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.MAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        if (
            pbapClient != null &&
                BluetoothUuid.PBAP_PSE in uuids &&
                pbapClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.PBAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        // CSIP should be connected prior to LE Audio
        if (
            csipSetCoordinator != null &&
                BluetoothUuid.COORDINATED_SET in uuids &&
                csipSetCoordinator.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            // Always allow CSIP during pairing process regardless of LE audio preference
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.CSIP_SET_COORDINATOR,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        /* Make sure to connect Volume Control before LeAudio */
        if (
            volumeControl != null &&
                BluetoothUuid.VOLUME_CONTROL in uuids &&
                volumeControl.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (isLeAudioProfileAllowed) {
                Log.d(TAG, "${log}Setting VCP connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.VOLUME_CONTROL,
                    CONNECTION_POLICY_ALLOWED,
                )
            } else {
                Log.d(TAG, "${log}LE Audio is not allowed: Clear VCP connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.VOLUME_CONTROL,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            }
        }

        if (
            pan != null &&
                BluetoothUuid.PANU in uuids &&
                pan.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN &&
                adapterService.resources.getBoolean(R.bool.config_bluetooth_pan_enable_autoconnect)
        ) {
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.PAN,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        if (
            leAudio != null &&
                BluetoothUuid.LE_AUDIO in uuids &&
                leAudio.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (isLeAudioProfileAllowed) {
                Log.d(TAG, "${log}Setting LE Audio connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.LE_AUDIO,
                    CONNECTION_POLICY_ALLOWED,
                )
            } else {
                Log.d(TAG, "${log}LE Audio is not allowed: Clear LE Audio connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.LE_AUDIO,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            }
        }

        if (
            hearingAid != null &&
                BluetoothUuid.HEARING_AID in uuids &&
                hearingAid.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (isLeAudioProfileAllowed) {
                Log.i(TAG, "${log}LE Audio is preferred over ASHA")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.HEARING_AID,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            } else {
                Log.d(TAG, "${log}Setting ASHA connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.HEARING_AID,
                    CONNECTION_POLICY_ALLOWED,
                )
            }
        }

        if (
            hapClient != null &&
                BluetoothUuid.HAS in uuids &&
                hapClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (isLeAudioProfileAllowed) {
                Log.d(TAG, "${log}Setting HAP connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.HAP_CLIENT,
                    CONNECTION_POLICY_ALLOWED,
                )
            } else {
                Log.d(TAG, "${log}LE Audio is not allowed: Clear HAP connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.HAP_CLIENT,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            }
        }

        if (
            bassClient != null &&
                BluetoothUuid.BASS in uuids &&
                bassClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            if (isLeAudioProfileAllowed) {
                Log.d(TAG, "${log}Setting BASS connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                    CONNECTION_POLICY_ALLOWED,
                )
            } else {
                Log.d(TAG, "${log}LE Audio Broadcast is not allowed: Clear BASS connection policy")
                adapterService.setProfileConnectionPolicy(
                    device,
                    BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                    CONNECTION_POLICY_FORBIDDEN,
                )
            }
        }

        if (
            battery != null &&
                BluetoothUuid.BATTERY in uuids &&
                battery.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            Log.d(TAG, "${log}Setting BATTERY connection policy")
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.BATTERY,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        if (
            mcpClient != null &&
                BluetoothUuid.GENERIC_MEDIA_CONTROL in uuids &&
                mcpClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            Log.d(TAG, "${log}Setting MCP Client connection policy")
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.MCP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        }

        if (
            ccpClient != null &&
                BluetoothUuid.GENERIC_TELEPHONY_BEARER_SERVICE in uuids &&
                ccpClient.getConnectionPolicy(device) == CONNECTION_POLICY_UNKNOWN
        ) {
            Log.d(TAG, "${log}Setting CCP Client connection policy")
            adapterService.setProfileConnectionPolicy(
                device,
                BluetoothProfile.CCP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        }
    }

    /**
     * Handles profile connection state changes to update related profile connection policies.
     *
     * @param profile the profile whose connection state changed
     * @param device the remote device whose profile connection state changed
     * @param fromState the previous connection state
     * @param toState the new connection state
     */
    fun handleProfileConnectionStateChange(
        profile: Int,
        device: BluetoothDevice,
        fromState: Int,
        toState: Int,
    ) {
        Log.d(
            TAG,
            "handleProfileConnectionStateChange(${getProfileName(profile)}, $device): " +
                "${getConnectionStateName(fromState)} -> ${getConnectionStateName(toState)}",
        )

        if (
            toState == BluetoothProfile.STATE_CONNECTED &&
                profile == BluetoothProfile.CSIP_SET_COORDINATOR
        ) {
            handleConnectionPolicyAfterCsipConnect(device)
        }
    }

    /**
     * Handles connection policy updates for group members after a CSIP connection is established.
     *
     * If the connected device is part of an LE Audio only group or a dual-mode group with an active
     * member, all bonded members in the CSIP set will have their LE Audio connection policy updated
     * to [CONNECTION_POLICY_ALLOWED].
     *
     * @param device the remote device that connected to the CSIP coordinator service
     */
    private fun handleConnectionPolicyAfterCsipConnect(device: BluetoothDevice) {
        val log = "handleConnectionPolicyAfterCsipConnect($device): "

        val leAudio = adapterService.profileManager.leAudio
        if (
            leAudio == null ||
                leAudio.getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED ||
                !adapterService.isProfileSupported(device, BluetoothProfile.LE_AUDIO)
        ) {
            Log.d(TAG, "${log}Nothing to do")
            return
        }

        var groupDevices: List<BluetoothDevice> = emptyList()
        var isAnyOtherGroupMemberAllowed = false

        val csipSetCoordinator = adapterService.profileManager.csipSetCoordinator
        if (csipSetCoordinator != null) {
            val groupId = csipSetCoordinator.getGroupId(device, BluetoothUuid.CAP)
            groupDevices = csipSetCoordinator.getGroupDevicesOrdered(groupId)
            for (dev in groupDevices) {
                if (leAudio.getConnectionPolicy(dev) == CONNECTION_POLICY_ALLOWED) {
                    isAnyOtherGroupMemberAllowed = true
                    break
                }
            }
        }

        val isLeAudioOnlyGroup = isLeAudioOnlyGroup(device)
        Log.d(
            TAG,
            "${log}isAnyOtherGroupMemberAllowed=$isAnyOtherGroupMemberAllowed" +
                " isLeAudioOnlyGroup=$isLeAudioOnlyGroup",
        )

        /* This is the key check for Dual Mode devices.
         * If the group is dual mode and no other member has an active ALLOWED policy, we return
         * early to avoid enabling all profiles for the entire group.
         */
        if (!isAnyOtherGroupMemberAllowed && !isLeAudioOnlyGroup) {
            /* Log not needed as above function will log on error. */
            return
        }

        /* For LE Audio Only groups, or for a Dual Mode group that already has an active member,
         * iterate through all members and ensure their LE Audio connection policy is set to
         * ALLOWED.
         */
        for (dev in groupDevices) {
            if (leAudio.getConnectionPolicy(dev) != CONNECTION_POLICY_ALLOWED) {
                val bondState = adapterService.getBondState(dev)
                if (bondState != BluetoothDevice.BOND_BONDED) {
                    Log.w(
                        TAG,
                        "${log}member $dev not bonded, do not set LE Audio policy to ALLOWED.",
                    )
                } else {
                    /* Setting LeAudio service as allowed is sufficient, because other LeAudio
                     * services e.g. VC will be enabled by LeAudio service automatically.
                     */
                    Log.d(TAG, "$log....$dev")
                    leAudio.setConnectionPolicy(dev, CONNECTION_POLICY_ALLOWED)
                }
            }
        }
    }

    /**
     * Checks if the device belongs to an LE Audio group that is LE Audio only:
     * - LE Audio only Headset (no BR/EDR mode)
     * - LE Audio Hearing Aid (no ASHA)
     *
     * Note that all set members need to be bonded to make this decision. If the set is not fully
     * bonded, we cannot assume LE Audio only.
     */
    private fun isLeAudioOnlyDevice(device: BluetoothDevice, uuids: Array<ParcelUuid>): Boolean {
        val log = "isLeAudioOnlyDevice($device): "

        if (BluetoothUuid.LE_AUDIO !in uuids) {
            Log.d(TAG, "${log}Device does not support LE Audio")
            return false
        }

        val deviceType = adapterService.getRemoteType(device)
        if (deviceType != BluetoothDevice.DEVICE_TYPE_LE) {
            Log.d(TAG, "${log}Device is not LE. Device type=$deviceType")
            return false
        }

        if (BluetoothUuid.HEARING_AID in uuids) {
            Log.d(TAG, "${log}Device supports ASHA")
            return false
        }

        /* For no CSIS device, allow LE Only devices. */
        if (BluetoothUuid.COORDINATED_SET !in uuids) {
            Log.d(TAG, "${log}Device is LE Audio only (no CSIP support).")
            return true
        }

        // For CSIS devices it is a bit harder to check.
        return isLeAudioOnlyGroup(device)
    }

    private fun isLeAudioOnlyGroup(device: BluetoothDevice): Boolean {
        val log = "isLeAudioOnlyGroup($device): "

        val csipSetCoordinator = adapterService.profileManager.csipSetCoordinator
        if (csipSetCoordinator == null) {
            Log.d(TAG, "${log}csipSetCoordinatorService is null")
            return false
        }

        val groupId = csipSetCoordinator.getGroupId(device, BluetoothUuid.CAP)
        if (groupId == BluetoothCsipSetCoordinator.GROUP_ID_INVALID) {
            Log.d(TAG, "${log}group id is INVALID")
            return false
        }

        val groupSize = csipSetCoordinator.getDesiredGroupSize(groupId)
        val groupDevices = csipSetCoordinator.getGroupDevicesOrdered(groupId)

        if (groupDevices.size != groupSize) {
            Log.d(TAG, "${log}incomplete group: ${groupDevices.size}!=$groupSize)")
            return false
        }

        for (dev in groupDevices) {
            val remoteType = adapterService.getRemoteType(dev)

            if (remoteType != BluetoothDevice.DEVICE_TYPE_LE) {
                Log.d(TAG, "${log}Device is not LE: $remoteType")
                return false
            }

            if (!adapterService.isProfileSupported(dev, BluetoothProfile.LE_AUDIO)) {
                Log.d(TAG, "${log}Device does not support LE Audio")
                return false
            }

            if (adapterService.isProfileSupported(dev, BluetoothProfile.HEARING_AID)) {
                Log.d(TAG, "${log}Device supports ASHA")
                return false
            }
        }

        return true
    }

    private fun shouldEnableHapByDefault(
        device: BluetoothDevice,
        uuids: Array<ParcelUuid>,
    ): Boolean {
        val hap = adapterService.profileManager.hapClient
        if (hap == null) {
            Log.e(TAG, "shouldEnableHapByDefault: No HapClientService")
            return false
        }

        if (!SystemProperties.getBoolean(SYSPROP_HAP_ENABLED, true)) {
            Log.i(TAG, "shouldEnableHapByDefault: SystemProperty is overridden to false")
            return false
        }

        return BluetoothUuid.HAS in uuids &&
            hap.getConnectionPolicy(device) != CONNECTION_POLICY_FORBIDDEN
    }

    private fun Array<ParcelUuid>.containsAny(vararg candidates: ParcelUuid): Boolean =
        candidates.any {
            it in this
        }

    private fun Array<ParcelUuid>.containsAll(vararg candidates: ParcelUuid): Boolean =
        candidates.all {
            it in this
        }

    companion object {
        @VisibleForTesting
        const val LE_AUDIO_CONNECTION_BY_DEFAULT_PROPERTY =
            "ro.bluetooth.leaudio.le_audio_connection_by_default"

        @VisibleForTesting
        const val BYPASS_LE_AUDIO_ALLOWLIST_PROPERTY = "persist.bluetooth.leaudio.bypass_allow_list"

        private const val SYSPROP_HAP_ENABLED = "bluetooth.profile.hap.enabled_by_default"
    }
}
