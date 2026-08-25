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
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN
import android.bluetooth.BluetoothUuid
import android.bluetooth.State
import android.content.res.Resources
import android.os.SystemProperties
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.R
import com.android.bluetooth.TestUtils.mockSystemPropertyGet
import com.android.bluetooth.Util
import com.android.bluetooth.a2dp.A2dpService
import com.android.bluetooth.a2dpsink.A2dpSinkService
import com.android.bluetooth.bas.BatteryService
import com.android.bluetooth.bass_client.BassClientService
import com.android.bluetooth.ccp.CcpClientService
import com.android.bluetooth.csip.CsipSetCoordinatorService
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.hap.HapClientService
import com.android.bluetooth.hearingaid.HearingAidService
import com.android.bluetooth.hfp.HeadsetService
import com.android.bluetooth.hfpclient.HeadsetClientService
import com.android.bluetooth.hid.HidHostService
import com.android.bluetooth.le_audio.LeAudioService
import com.android.bluetooth.mapclient.MapClientService
import com.android.bluetooth.mcp.McpClientService
import com.android.bluetooth.pan.PanService
import com.android.bluetooth.pbapclient.PbapClientService
import com.android.bluetooth.storage.BaseRealStorageManagerTest
import com.android.bluetooth.vc.VolumeControlService
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.staticMockitoRule
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [ProfilePolicyManager]. */
@RunWith(BluetoothTestRunner::class)
class ProfilePolicyManagerTest : BaseRealStorageManagerTest() {
    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val staticMockitoRule = staticMockitoRule<SystemProperties>()

    @Mock private lateinit var profileManager: ProfileManager

    /* Profile Services */
    @Mock private lateinit var a2dpService: A2dpService
    @Mock private lateinit var a2dpSinkService: A2dpSinkService
    @Mock private lateinit var bassClientService: BassClientService
    @Mock private lateinit var batteryService: BatteryService
    @Mock private lateinit var ccpClientService: CcpClientService
    @Mock private lateinit var csipSetCoordinatorService: CsipSetCoordinatorService
    @Mock private lateinit var hapClientService: HapClientService
    @Mock private lateinit var headsetService: HeadsetService
    @Mock private lateinit var headsetClientService: HeadsetClientService
    @Mock private lateinit var hearingAidService: HearingAidService
    @Mock private lateinit var hidHostService: HidHostService
    @Mock private lateinit var leAudioService: LeAudioService
    @Mock private lateinit var mapClientService: MapClientService
    @Mock private lateinit var mcpClientService: McpClientService
    @Mock private lateinit var panService: PanService
    @Mock private lateinit var pbapClientService: PbapClientService
    @Mock private lateinit var volumeControlService: VolumeControlService

    @Mock private lateinit var resources: Resources

    private val device1 = getTestDevice(0)
    private val device2 = getTestDevice(2)

    private lateinit var profilePolicyManager: ProfilePolicyManager

    private var originalDualModeAudioState = false

    @Before
    fun setUp() {
        originalDualModeAudioState = Util.isDualModeAudioEnabled()

        doReturn(State.ON).whenever(adapterService).state
        doReturn(resources).whenever(adapterService).resources

        doReturn(profileManager).whenever(adapterService).profileManager

        doReturn(a2dpService).whenever(profileManager).a2dp
        doReturn(a2dpSinkService).whenever(profileManager).a2dpSink
        doReturn(bassClientService).whenever(profileManager).bassClient
        doReturn(batteryService).whenever(profileManager).battery
        doReturn(ccpClientService).whenever(profileManager).ccpClient
        doReturn(csipSetCoordinatorService).whenever(profileManager).csipSetCoordinator
        doReturn(hapClientService).whenever(profileManager).hapClient
        doReturn(headsetService).whenever(profileManager).headset
        doReturn(headsetClientService).whenever(profileManager).headsetClient
        doReturn(hearingAidService).whenever(profileManager).hearingAid
        doReturn(hidHostService).whenever(profileManager).hidHost
        doReturn(leAudioService).whenever(profileManager).leAudio
        doReturn(mapClientService).whenever(profileManager).mapClient
        doReturn(mcpClientService).whenever(profileManager).mcpClient
        doReturn(panService).whenever(profileManager).pan
        doReturn(pbapClientService).whenever(profileManager).pbapClient
        doReturn(volumeControlService).whenever(profileManager).volumeControl

        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(a2dpService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(a2dpSinkService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(bassClientService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(batteryService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(ccpClientService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN)
            .whenever(csipSetCoordinatorService)
            .getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(hapClientService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(headsetService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN)
            .whenever(headsetClientService)
            .getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(hearingAidService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(hidHostService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(leAudioService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(mapClientService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(mcpClientService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(panService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(pbapClientService).getConnectionPolicy(any())
        doReturn(CONNECTION_POLICY_UNKNOWN)
            .whenever(volumeControlService)
            .getConnectionPolicy(any())

        profilePolicyManager = ProfilePolicyManager(adapterService)
    }

    @After
    fun tearDown() {
        Util.setDualModeAudioStateForTesting(originalDualModeAudioState)
    }

    // *********************************************************************************************
    // * Tests
    // *********************************************************************************************

    // initProfileConnectionPolicies

    @Test
    fun initProfileConnectionPolicies_Unbonded() {
        doReturn(BluetoothDevice.BOND_NONE).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.HFP)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService, never()).setProfileConnectionPolicy(any(), any(), any())
    }

    @Test
    fun initProfileConnectionPolicies_HidHost_Hid() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.HID)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HID_HOST,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HidHost_Hogp() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.HOGP)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HID_HOST,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HidHost_Headtracker() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(HidHostService.ANDROID_HEADTRACKER_UUID)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HID_HOST,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HfpA2dp() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.HFP, BluetoothUuid.A2DP_SINK)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.A2DP, CONNECTION_POLICY_ALLOWED)
    }

    @Test
    fun initProfileConnectionPolicies_HeadsetClient() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.HFP_AG)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_A2dpSink() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.A2DP_SOURCE)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.A2DP_SINK,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_MapClient() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.MAS)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.MAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_PbapClient() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.PBAP_PSE)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.PBAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_CsipSetCoordinator() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.COORDINATED_SET)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.CSIP_SET_COORDINATOR,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_VolumeControl_LeAudioAllowed() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(true).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.VOLUME_CONTROL, BluetoothUuid.LE_AUDIO)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.VOLUME_CONTROL,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_VolumeControl_LeAudioNotAllowed() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(false).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.VOLUME_CONTROL)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.VOLUME_CONTROL,
                CONNECTION_POLICY_FORBIDDEN,
            )
    }

    @Test
    fun initProfileConnectionPolicies_Pan_AutoConnectEnabled() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(true)
            .whenever(resources)
            .getBoolean(R.bool.config_bluetooth_pan_enable_autoconnect)

        val uuids = arrayOf(BluetoothUuid.PANU)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.PAN, CONNECTION_POLICY_ALLOWED)
    }

    @Test
    fun initProfileConnectionPolicies_Pan_AutoConnectDisabled() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(false)
            .whenever(resources)
            .getBoolean(R.bool.config_bluetooth_pan_enable_autoconnect)

        val uuids = arrayOf(BluetoothUuid.PANU)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService, never())
            .setProfileConnectionPolicy(eq(device1), eq(BluetoothProfile.PAN), any())
    }

    @Test
    fun initProfileConnectionPolicies_LeAudio_LeAudioOnly_SingleDevice() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(BluetoothDevice.DEVICE_TYPE_LE).whenever(adapterService).getRemoteType(device1)
        doReturn(false).whenever(adapterService).isLeAudioAllowed(device1)

        // Standalone LE-only device (no CSIP) bypasses the LE Audio allowlist via
        // isLeAudioOnlyDevice
        val uuids = arrayOf(BluetoothUuid.LE_AUDIO)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HearingAid_LeAudioAllowed() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(true).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.HEARING_AID, BluetoothUuid.LE_AUDIO)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        // LE Audio is preferred over ASHA
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEARING_AID,
                CONNECTION_POLICY_FORBIDDEN,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HearingAid_LeAudioNotAllowed() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(false).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.HEARING_AID)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEARING_AID,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HapClient_AllowsLeAudioByDefault() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(false).whenever(adapterService).isLeAudioAllowed(device1)

        // Device supporting HAP (HAS UUID) bypasses the LE Audio allowlist via
        // shouldEnableHapByDefault
        val uuids = arrayOf(BluetoothUuid.LE_AUDIO, BluetoothUuid.HAS)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_HapClient_NoLeAudioUuid() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(false).whenever(adapterService).isLeAudioAllowed(device1)

        // HAP is an LE Audio-based profile; without the LE_AUDIO UUID, HAP is forbidden
        val uuids = arrayOf(BluetoothUuid.HAS)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HAP_CLIENT,
                CONNECTION_POLICY_FORBIDDEN,
            )
    }

    @Test
    fun initProfileConnectionPolicies_BassClient_LeAudioAllowed() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(true).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.BASS, BluetoothUuid.LE_AUDIO)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_BassClient_LeAudioNotAllowed() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(false).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.BASS)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                CONNECTION_POLICY_FORBIDDEN,
            )
    }

    @Test
    fun initProfileConnectionPolicies_Battery() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.BATTERY)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.BATTERY,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_McpClient() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.GENERIC_MEDIA_CONTROL)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.MCP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_CcpClient() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)

        val uuids = arrayOf(BluetoothUuid.GENERIC_TELEPHONY_BEARER_SERVICE)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.CCP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_AllProfiles() {
        Util.setDualModeAudioStateForTesting(true)
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(true).whenever(adapterService).isLeAudioAllowed(device1)
        doReturn(true)
            .whenever(resources)
            .getBoolean(R.bool.config_bluetooth_pan_enable_autoconnect)

        val uuids =
            arrayOf(
                BluetoothUuid.HID,
                BluetoothUuid.HFP,
                BluetoothUuid.HFP_AG,
                BluetoothUuid.A2DP_SINK,
                BluetoothUuid.A2DP_SOURCE,
                BluetoothUuid.MAS,
                BluetoothUuid.PBAP_PSE,
                BluetoothUuid.COORDINATED_SET,
                BluetoothUuid.VOLUME_CONTROL,
                BluetoothUuid.PANU,
                BluetoothUuid.LE_AUDIO,
                BluetoothUuid.HEARING_AID,
                BluetoothUuid.HAS,
                BluetoothUuid.BASS,
                BluetoothUuid.BATTERY,
                BluetoothUuid.GENERIC_MEDIA_CONTROL,
                BluetoothUuid.GENERIC_TELEPHONY_BEARER_SERVICE,
            )

        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HID_HOST,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.A2DP, CONNECTION_POLICY_ALLOWED)
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.A2DP_SINK,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.MAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.PBAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.CSIP_SET_COORDINATOR,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.VOLUME_CONTROL,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.PAN, CONNECTION_POLICY_ALLOWED)
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEARING_AID,
                CONNECTION_POLICY_FORBIDDEN,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HAP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.BATTERY,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.MCP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.CCP_CLIENT,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_LeAudioDisabledByDefault() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(any())
        doReturn(true).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.HFP, BluetoothUuid.A2DP_SINK, BluetoothUuid.LE_AUDIO)

        // Dual mode enabled -> all allowed
        profilePolicyManager =
            setSystemProperties(isDualModeAudioEnabled = true, isLeAudioEnabledByDefault = false)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.A2DP, CONNECTION_POLICY_ALLOWED)
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET,
                CONNECTION_POLICY_ALLOWED,
            )

        clearInvocations(adapterService)

        // Dual mode disabled + LE Audio disabled by default -> LE Audio forbidden
        profilePolicyManager =
            setSystemProperties(isDualModeAudioEnabled = false, isLeAudioEnabledByDefault = false)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_FORBIDDEN,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.A2DP, CONNECTION_POLICY_ALLOWED)
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET,
                CONNECTION_POLICY_ALLOWED,
            )
    }

    @Test
    fun initProfileConnectionPolicies_LeAudioEnabledByDefault() {
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(any())
        doReturn(true).whenever(adapterService).isLeAudioAllowed(device1)

        val uuids = arrayOf(BluetoothUuid.HFP, BluetoothUuid.A2DP_SINK, BluetoothUuid.LE_AUDIO)

        // Dual mode enabled -> all allowed
        profilePolicyManager =
            setSystemProperties(isDualModeAudioEnabled = true, isLeAudioEnabledByDefault = true)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.A2DP, CONNECTION_POLICY_ALLOWED)
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET,
                CONNECTION_POLICY_ALLOWED,
            )

        clearInvocations(adapterService)

        // Dual mode disabled + LE Audio enabled by default -> A2DP and HFP forbidden
        profilePolicyManager =
            setSystemProperties(isDualModeAudioEnabled = false, isLeAudioEnabledByDefault = true)
        profilePolicyManager.initProfileConnectionPolicies(device1, uuids)

        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.LE_AUDIO,
                CONNECTION_POLICY_ALLOWED,
            )
        verify(adapterService)
            .setProfileConnectionPolicy(device1, BluetoothProfile.A2DP, CONNECTION_POLICY_FORBIDDEN)
        verify(adapterService)
            .setProfileConnectionPolicy(
                device1,
                BluetoothProfile.HEADSET,
                CONNECTION_POLICY_FORBIDDEN,
            )
    }

    // handleProfileConnectionStateChange

    @Test
    fun handleProfileConnectionStateChange_CsipConnect_LeAudioOnlyGroup_NoAllowedMember_AllowsAllMembers() {
        // An LE Audio-only group (all members are DEVICE_TYPE_LE, support LE_AUDIO, no ASHA) allows
        // LE Audio for all bonded members upon CSIP connection, even if no member was previously
        // allowed
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(any())
        doReturn(BluetoothDevice.DEVICE_TYPE_LE).whenever(adapterService).getRemoteType(any())
        doReturn(true)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.LE_AUDIO))
        doReturn(false)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.HEARING_AID))

        setupCsipGroup(listOf(device1, device2))

        profilePolicyManager.handleProfileConnectionStateChange(
            BluetoothProfile.CSIP_SET_COORDINATOR,
            device1,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTED,
        )

        verify(leAudioService).setConnectionPolicy(device1, CONNECTION_POLICY_ALLOWED)
        verify(leAudioService).setConnectionPolicy(device2, CONNECTION_POLICY_ALLOWED)
    }

    @Test
    fun handleProfileConnectionStateChange_CsipConnect_DualModeGroup_NoAllowedMember_NoPolicyChange() {
        // A dual-mode group (DEVICE_TYPE_DUAL) without an existing allowed member will not allow
        // LE Audio upon CSIP connection
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(any())
        doReturn(BluetoothDevice.DEVICE_TYPE_DUAL).whenever(adapterService).getRemoteType(any())
        doReturn(true)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.LE_AUDIO))
        doReturn(false)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.HEARING_AID))

        setupCsipGroup(listOf(device1, device2))

        profilePolicyManager.handleProfileConnectionStateChange(
            BluetoothProfile.CSIP_SET_COORDINATOR,
            device1,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTED,
        )

        verify(leAudioService, never()).setConnectionPolicy(any(), any())
    }

    @Test
    fun handleProfileConnectionStateChange_CsipConnect_WithExistingAllowedMember_AllowsOtherMembers() {
        // When a CSIP group has an existing member with LE Audio allowed, connecting CSIP on a
        // second member propagates ALLOWED connection policy to that member
        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(any())
        doReturn(true)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.LE_AUDIO))

        doReturn(CONNECTION_POLICY_ALLOWED).whenever(leAudioService).getConnectionPolicy(device1)
        doReturn(CONNECTION_POLICY_UNKNOWN).whenever(leAudioService).getConnectionPolicy(device2)

        setupCsipGroup(listOf(device1, device2))

        profilePolicyManager.handleProfileConnectionStateChange(
            BluetoothProfile.CSIP_SET_COORDINATOR,
            device2,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTED,
        )

        verify(leAudioService).setConnectionPolicy(device2, CONNECTION_POLICY_ALLOWED)
    }

    @Test
    fun handleProfileConnectionStateChange_CsipConnect_UnbondedMember_NotAllowed() {
        // In an LE Audio-only group, unbonded members are skipped and not set to ALLOWED
        doReturn(BluetoothDevice.DEVICE_TYPE_LE).whenever(adapterService).getRemoteType(any())
        doReturn(true)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.LE_AUDIO))
        doReturn(false)
            .whenever(adapterService)
            .isProfileSupported(any(), eq(BluetoothProfile.HEARING_AID))

        doReturn(BluetoothDevice.BOND_BONDED).whenever(adapterService).getBondState(device1)
        doReturn(BluetoothDevice.BOND_NONE).whenever(adapterService).getBondState(device2)

        setupCsipGroup(listOf(device1, device2))

        profilePolicyManager.handleProfileConnectionStateChange(
            BluetoothProfile.CSIP_SET_COORDINATOR,
            device1,
            BluetoothProfile.STATE_DISCONNECTED,
            BluetoothProfile.STATE_CONNECTED,
        )

        verify(leAudioService).setConnectionPolicy(device1, CONNECTION_POLICY_ALLOWED)
        verify(leAudioService, never()).setConnectionPolicy(eq(device2), any())
    }

    @Test
    fun handleProfileConnectionStateChange_CsipDisconnect_Ignored() {
        // Disconnecting CSIP does not trigger connection policy updates
        setupCsipGroup(listOf(device1, device2))

        profilePolicyManager.handleProfileConnectionStateChange(
            BluetoothProfile.CSIP_SET_COORDINATOR,
            device1,
            BluetoothProfile.STATE_CONNECTED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        verify(leAudioService, never()).setConnectionPolicy(any(), any())
    }

    // *********************************************************************************************
    // * Test Utilities
    // *********************************************************************************************

    private fun setSystemProperties(
        isDualModeAudioEnabled: Boolean = false,
        isLeAudioEnabledByDefault: Boolean = true,
        isBypassLeAudioAllowlistEnabled: Boolean = false,
    ): ProfilePolicyManager {
        Util.setDualModeAudioStateForTesting(isDualModeAudioEnabled)
        mockSystemPropertyGet(
            ProfilePolicyManager.LE_AUDIO_CONNECTION_BY_DEFAULT_PROPERTY,
            isLeAudioEnabledByDefault,
        )
        mockSystemPropertyGet(
            ProfilePolicyManager.BYPASS_LE_AUDIO_ALLOWLIST_PROPERTY,
            isBypassLeAudioAllowlistEnabled,
        )

        return ProfilePolicyManager(adapterService)
    }

    private fun setupCsipGroup(members: List<BluetoothDevice>, groupId: Int = 1) {
        doReturn(groupId)
            .whenever(csipSetCoordinatorService)
            .getGroupId(any(), eq(BluetoothUuid.CAP))
        doReturn(members.size).whenever(csipSetCoordinatorService).getDesiredGroupSize(eq(groupId))
        doReturn(members).whenever(csipSetCoordinatorService).getGroupDevicesOrdered(eq(groupId))
    }
}
