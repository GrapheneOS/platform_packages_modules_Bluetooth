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

import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.getProfileName
import android.content.Context
import android.os.SystemProperties
import android.sysprop.BluetoothProperties
import android.util.Log
import com.android.bluetooth.Util
import com.android.bluetooth.Util.isAutomotive
import com.android.bluetooth.Util.isBleSupported
import com.android.bluetooth.Util.isTv
import com.android.bluetooth.Util.isWatch
import com.android.bluetooth.a2dp.A2dpService
import com.android.bluetooth.a2dpsink.A2dpSinkService
import com.android.bluetooth.avrcp.AvrcpTargetService
import com.android.bluetooth.avrcpcontroller.AvrcpControllerService
import com.android.bluetooth.bas.BatteryService
import com.android.bluetooth.bass_client.BassClientService
import com.android.bluetooth.broadcastsink.BroadcastSinkService
import com.android.bluetooth.ccp.CcpClientService
import com.android.bluetooth.csip.CsipSetCoordinatorService
import com.android.bluetooth.gatt.GattService
import com.android.bluetooth.hap.HapClientService
import com.android.bluetooth.hearingaid.HearingAidService
import com.android.bluetooth.hfp.HeadsetService
import com.android.bluetooth.hfpclient.HeadsetClientService
import com.android.bluetooth.hid.HidDeviceService
import com.android.bluetooth.hid.HidHostService
import com.android.bluetooth.le_audio.LeAudioBroadcast
import com.android.bluetooth.le_audio.LeAudioPeripheralService
import com.android.bluetooth.le_audio.LeAudioService
import com.android.bluetooth.le_audio.LeAudioTmapService
import com.android.bluetooth.map.BluetoothMapService
import com.android.bluetooth.mapclient.MapClientService
import com.android.bluetooth.mcp.McpClientService
import com.android.bluetooth.mcp.McpService
import com.android.bluetooth.opp.BluetoothOppService
import com.android.bluetooth.pan.PanService
import com.android.bluetooth.pbap.BluetoothPbapService
import com.android.bluetooth.pbapclient.PbapClientService
import com.android.bluetooth.sap.SapService
import com.android.bluetooth.tbs.TbsService
import com.android.bluetooth.vap.VapServerService
import com.android.bluetooth.vc.VolumeControlService
import com.android.bluetooth.vcp.VcpRendererService

private const val TAG = Util.BT_PREFIX + "AdapterServiceConfig"

object Config {
    private const val LE_AUDIO_DYNAMIC_SWITCH_PROPERTY = "ro.bluetooth.leaudio_switcher.supported"
    private const val LE_AUDIO_SWITCHER_DISABLED_PROPERTY =
        "persist.bluetooth.leaudio_switcher.disabled"

    // Three modes, 1. "disabled" - all LE audio feature off. 2. "unicast" - Unicast enabled only.
    // 3. "broadcast" - Unicast + broadcast enabled
    private const val LE_AUDIO_DYNAMIC_SWITCHER_MODE_PROPERTY =
        "persist.bluetooth.leaudio_dynamic_switcher.mode"

    private class ProfileConfig(var supported: Boolean, val profileId: Int)

    /** List of profile services related to LE audio */
    private val LE_AUDIO_UNICAST_PROFILES =
        intArrayOf(
            BluetoothProfile.LE_AUDIO,
            BluetoothProfile.VOLUME_CONTROL,
            BluetoothProfile.CSIP_SET_COORDINATOR,
            BluetoothProfile.MCP_SERVER,
            BluetoothProfile.LE_CALL_CONTROL,
        )

    /** List of profile services related to LE audio peripheral role */
    private val LE_AUDIO_UNICAST_PERIPHERAL_PROFILES =
        intArrayOf(
            BluetoothProfile.LE_AUDIO_PERIPHERAL,
            BluetoothProfile.MCP_CLIENT,
            BluetoothProfile.VCP_RENDERER,
            BluetoothProfile.CCP_CLIENT,
        )

    /**
     * List of profile services with the profile-supported resource flag and bit mask.
     *
     * **CRITICAL:** The order of profiles in this array is significant and MUST be maintained. Some
     * profile services depend on other services being started first. For example, [TbsService]
     * requires [GattService] to be available during its construction.
     *
     * To satisfy these dependencies, [GattService] is intentionally placed at the beginning of this
     * array to ensure it is initialized before any profiles that depend on it. Do not reorder
     * entries in this list without a full understanding of the profile service dependency graph, as
     * doing so will cause runtime crashes.
     *
     * @see com.android.bluetooth.btservice.AdapterService.startProfileServices
     */
    private val PROFILE_SERVICES_AND_FLAGS =
        arrayOf(
            // Prioritize GattService startup by making it the first Profile to
            // boot. This resolves dependency issues for some Profiles.
            ProfileConfig(GattService.isEnabled(), BluetoothProfile.GATT),
            ProfileConfig(A2dpService.isEnabled(), BluetoothProfile.A2DP),
            ProfileConfig(A2dpSinkService.isEnabled(), BluetoothProfile.A2DP_SINK),
            ProfileConfig(AvrcpTargetService.isEnabled(), BluetoothProfile.AVRCP),
            ProfileConfig(AvrcpControllerService.isEnabled(), BluetoothProfile.AVRCP_CONTROLLER),
            ProfileConfig(
                BassClientService.isEnabled(),
                BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
            ),
            ProfileConfig(BatteryService.isEnabled(), BluetoothProfile.BATTERY),
            ProfileConfig(
                CsipSetCoordinatorService.isEnabled(),
                BluetoothProfile.CSIP_SET_COORDINATOR,
            ),
            ProfileConfig(HapClientService.isEnabled(), BluetoothProfile.HAP_CLIENT),
            ProfileConfig(HeadsetService.isEnabled(), BluetoothProfile.HEADSET),
            ProfileConfig(HeadsetClientService.isEnabled(), BluetoothProfile.HEADSET_CLIENT),
            ProfileConfig(HearingAidService.isEnabled(), BluetoothProfile.HEARING_AID),
            ProfileConfig(HidDeviceService.isEnabled(), BluetoothProfile.HID_DEVICE),
            ProfileConfig(HidHostService.isEnabled(), BluetoothProfile.HID_HOST),
            ProfileConfig(TbsService.isEnabled(), BluetoothProfile.LE_CALL_CONTROL),
            ProfileConfig(BluetoothMapService.isEnabled(), BluetoothProfile.MAP),
            ProfileConfig(MapClientService.isEnabled(), BluetoothProfile.MAP_CLIENT),
            ProfileConfig(McpService.isEnabled(), BluetoothProfile.MCP_SERVER),
            ProfileConfig(BluetoothOppService.isEnabled(), BluetoothProfile.OPP),
            ProfileConfig(PanService.isEnabled(), BluetoothProfile.PAN),
            ProfileConfig(BluetoothPbapService.isEnabled(), BluetoothProfile.PBAP),
            ProfileConfig(PbapClientService.isEnabled(), BluetoothProfile.PBAP_CLIENT),
            ProfileConfig(SapService.isEnabled(), BluetoothProfile.SAP),
            ProfileConfig(VolumeControlService.isEnabled(), BluetoothProfile.VOLUME_CONTROL),
            ProfileConfig(LeAudioService.isEnabled(), BluetoothProfile.LE_AUDIO),
            ProfileConfig(LeAudioBroadcast.isEnabled(), BluetoothProfile.LE_AUDIO_BROADCAST),
            ProfileConfig(VapServerService.isEnabled(), BluetoothProfile.VAP_SERVER),
            ProfileConfig(
                LeAudioPeripheralService.isEnabled(),
                BluetoothProfile.LE_AUDIO_PERIPHERAL,
            ),
            ProfileConfig(LeAudioTmapService.isEnabled(), BluetoothProfile.TMAP_SERVER),
            ProfileConfig(McpClientService.isEnabled(), BluetoothProfile.MCP_CLIENT),
            ProfileConfig(VcpRendererService.isEnabled(), BluetoothProfile.VCP_RENDERER),
            ProfileConfig(
                BroadcastSinkService.isEnabled(),
                BluetoothProfile.LE_AUDIO_BROADCAST_SINK,
            ),
            ProfileConfig(CcpClientService.isEnabled(), BluetoothProfile.CCP_CLIENT),
        )

    /**
     * A test function to allow for dynamic enabled TODO: b/402559309 Remove non test usages
     * (LeAudio)
     */
    @JvmStatic
    fun setProfileEnabled(profileId: Int, enabled: Boolean) {
        PROFILE_SERVICES_AND_FLAGS.find { it.profileId == profileId }?.supported = enabled
    }

    @JvmStatic
    fun isProfileSupported(profileId: Int): Boolean {
        val profile = PROFILE_SERVICES_AND_FLAGS.find { it.profileId == profileId }
        if (profile == null) {
            Log.e(TAG, "isProfileSupported for unknown ${getProfileName(profileId)}")
            return false
        }
        return profile.supported
    }

    @JvmStatic
    fun init(context: Context) {
        if (LeAudioBroadcast.isEnabled()) {
            val leAudioSwitcherMode =
                SystemProperties.get(LE_AUDIO_DYNAMIC_SWITCHER_MODE_PROPERTY, "none")
            when (leAudioSwitcherMode) {
                "disabled" -> {
                    setLeAudioProfileStatus(false)
                    setLeAudioBroadcastProfileStatus(false)
                }
                "unicast" -> {
                    setLeAudioProfileStatus(true)
                    setLeAudioBroadcastProfileStatus(false)
                }
                "broadcast" -> {
                    setLeAudioProfileStatus(true)
                    setLeAudioBroadcastProfileStatus(true)
                }
            }
        } else if (LeAudioService.isEnabled()) {
            val leAudioDynamicSwitchSupported =
                SystemProperties.getBoolean(LE_AUDIO_DYNAMIC_SWITCH_PROPERTY, false)

            if (leAudioDynamicSwitchSupported) {
                val leAudioSwitcherDisabled =
                    SystemProperties.get(LE_AUDIO_SWITCHER_DISABLED_PROPERTY, "none")
                if (leAudioSwitcherDisabled == "true") {
                    setLeAudioProfileStatus(false)
                } else if (leAudioSwitcherDisabled == "false") {
                    setLeAudioProfileStatus(true)
                }
            }
        }

        // Disable ASHA on Automotive, TV, and Watch devices if the system property is not set
        // This means that the OS will not automatically enable ASHA on these platforms, but these
        // platforms can choose to enable ASHA themselves
        if (BluetoothProperties.isProfileAshaCentralEnabled().isEmpty) {
            if (context.isAutomotive() || context.isTv() || context.isWatch()) {
                setProfileEnabled(BluetoothProfile.HEARING_AID, false)
            }
        }

        // Disable ASHA if BLE is not supported on this platform even if the platform enabled ASHA
        // accidentally
        if (!context.isBleSupported()) {
            setProfileEnabled(BluetoothProfile.HEARING_AID, false)
        }

        for (config in PROFILE_SERVICES_AND_FLAGS) {
            val profileId = config.profileId
            Log.i(TAG, "init: profile=${getProfileName(profileId)}, enabled=${config.supported}")
        }
    }

    private fun setLeAudioProfileStatus(enable: Boolean) {
        setProfileEnabled(BluetoothProfile.CSIP_SET_COORDINATOR, enable)
        setProfileEnabled(BluetoothProfile.HAP_CLIENT, enable)
        setProfileEnabled(BluetoothProfile.LE_AUDIO, enable)
        setProfileEnabled(BluetoothProfile.LE_CALL_CONTROL, enable)
        setProfileEnabled(BluetoothProfile.MCP_SERVER, enable)
        setProfileEnabled(BluetoothProfile.VOLUME_CONTROL, enable)
        setProfileEnabled(BluetoothProfile.VAP_SERVER, enable)
    }

    private fun setLeAudioBroadcastProfileStatus(enable: Boolean) {
        setProfileEnabled(BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT, enable)
        setProfileEnabled(BluetoothProfile.LE_AUDIO_BROADCAST, enable)
    }

    @JvmStatic fun getLeAudioUnicastProfiles() = LE_AUDIO_UNICAST_PROFILES

    /**
     * Get a list of profile services related to LE audio peripheral role.
     *
     * @return a list of profile services related to LE audio peripheral role.
     */
    @JvmStatic fun getLeAudioUnicastPeripheralProfiles() = LE_AUDIO_UNICAST_PERIPHERAL_PROFILES

    @JvmStatic
    fun getSupportedProfiles() =
        PROFILE_SERVICES_AND_FLAGS.filter { it.supported }.map { it.profileId }.toIntArray()
}
