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

import android.app.NotificationManager
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED
import android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN
import android.bluetooth.BluetoothStatusCodes
import android.util.Log
import com.android.bluetooth.Util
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
import com.android.bluetooth.le_scan.ScanController
import com.android.bluetooth.map.BluetoothMapService
import com.android.bluetooth.mapclient.MapClientService
import com.android.bluetooth.mcp.McpClientService
import com.android.bluetooth.mcp.McpService
import com.android.bluetooth.opp.BluetoothOppService
import com.android.bluetooth.pan.PanService
import com.android.bluetooth.pbap.BluetoothPbapService
import com.android.bluetooth.pbapclient.PbapClientService
import com.android.bluetooth.profile.ConnectableProfile
import com.android.bluetooth.profile.ProfileService
import com.android.bluetooth.sap.SapService
import com.android.bluetooth.tbs.TbsService
import com.android.bluetooth.vap.VapServerService
import com.android.bluetooth.vc.VolumeControlService
import com.android.bluetooth.vcp.VcpRendererService
import com.android.internal.annotations.VisibleForTesting
import java.util.Optional
import java.util.stream.Stream

private const val TAG = Util.BT_PREFIX + "ProfileManager"

class ProfileManager {

    // Profiles go from Registered -> Started -> Running
    private val registered = mutableListOf<ProfileService>()
    private val started = hashMapOf<Int, ProfileService>()
    private val running = mutableListOf<ProfileService>()

    var scanController: ScanController? = null
        private set

    // [Profile Getters Start]
    // Profile getters are provided in two forms:
    // 1. **Kotlin callers:** A property returning a native nullable type (`ProfileService?`).
    //   These will have their JvmNames explicitly suffixed with a clear do-not-use to prevent
    //   accidental usage that may lead to unchecked nulls within Java leading to NPE.
    // 2. **Java callers:** A method returning an `Optional<Service>` for explicit null safety.
    // In the future, when all profiles are in Kotlin, we can safely remove the Java getters :)

    @get:JvmName("a2dp_DO_NOT_USE_FROM_JAVA")
    val a2dp: A2dpService?
        get() = findStarted<A2dpService>()

    fun getA2dp() = findStarted(A2dpService::class.java)

    @get:JvmName("a2dpSink_DO_NOT_USE_FROM_JAVA")
    val a2dpSink: A2dpSinkService?
        get() = findStarted<A2dpSinkService>()

    fun getA2dpSink() = findStarted(A2dpSinkService::class.java)

    @get:JvmName("avrcpController_DO_NOT_USE_FROM_JAVA")
    val avrcpController: AvrcpControllerService?
        get() = findStarted<AvrcpControllerService>()

    fun getAvrcpController() = findStarted(AvrcpControllerService::class.java)

    @get:JvmName("avrcpTarget_DO_NOT_USE_FROM_JAVA")
    val avrcpTarget: AvrcpTargetService?
        get() = findStarted<AvrcpTargetService>()

    fun getAvrcpTarget() = findStarted(AvrcpTargetService::class.java)

    @get:JvmName("bassClient_DO_NOT_USE_FROM_JAVA")
    val bassClient: BassClientService?
        get() = findStarted<BassClientService>()

    fun getBassClient() = findStarted(BassClientService::class.java)

    @get:JvmName("battery_DO_NOT_USE_FROM_JAVA")
    val battery: BatteryService?
        get() = findStarted<BatteryService>()

    fun getBattery() = findStarted(BatteryService::class.java)

    @get:JvmName("ccpClient_DO_NOT_USE_FROM_JAVA")
    val ccpClient: CcpClientService?
        get() = findStarted<CcpClientService>()

    fun getCcpClient() = findStarted(CcpClientService::class.java)

    @get:JvmName("csipSetCoordinator_DO_NOT_USE_FROM_JAVA")
    val csipSetCoordinator: CsipSetCoordinatorService?
        get() = findStarted<CsipSetCoordinatorService>()

    fun getCsipSetCoordinator() = findStarted(CsipSetCoordinatorService::class.java)

    @get:JvmName("gatt_DO_NOT_USE_FROM_JAVA")
    val gatt: GattService?
        get() = findStarted<GattService>()

    fun getGatt() = findStarted(GattService::class.java)

    @get:JvmName("mcpClient_DO_NOT_USE_FROM_JAVA")
    val mcpClient: McpClientService?
        get() = findStarted<McpClientService>()

    fun getMcpClient() = findStarted(McpClientService::class.java)

    @get:JvmName("hapClient_DO_NOT_USE_FROM_JAVA")
    val hapClient: HapClientService?
        get() = findStarted<HapClientService>()

    fun getHapClient() = findStarted(HapClientService::class.java)

    @get:JvmName("hidDevice_DO_NOT_USE_FROM_JAVA")
    val hidDevice: HidDeviceService?
        get() = findStarted<HidDeviceService>()

    fun getHidDevice() = findStarted(HidDeviceService::class.java)

    @get:JvmName("headset_DO_NOT_USE_FROM_JAVA")
    val headset: HeadsetService?
        get() = findStarted<HeadsetService>()

    fun getHeadset() = findStarted(HeadsetService::class.java)

    @get:JvmName("headsetClient_DO_NOT_USE_FROM_JAVA")
    val headsetClient: HeadsetClientService?
        get() = findStarted<HeadsetClientService>()

    fun getHeadsetClient() = findStarted(HeadsetClientService::class.java)

    @get:JvmName("hearingAid_DO_NOT_USE_FROM_JAVA")
    val hearingAid: HearingAidService?
        get() = findStarted<HearingAidService>()

    fun getHearingAid() = findStarted(HearingAidService::class.java)

    @get:JvmName("hidHost_DO_NOT_USE_FROM_JAVA")
    val hidHost: HidHostService?
        get() = findStarted<HidHostService>()

    fun getHidHost() = findStarted(HidHostService::class.java)

    @get:JvmName("leAudio_DO_NOT_USE_FROM_JAVA")
    val leAudio: LeAudioService?
        get() = findStarted<LeAudioService>()

    fun getLeAudio() = findStarted(LeAudioService::class.java)

    @get:JvmName("leAudioPeripheral_DO_NOT_USE_FROM_JAVA")
    val leAudioPeripheral: LeAudioPeripheralService?
        get() = findStarted<LeAudioPeripheralService>()

    fun getLeAudioPeripheral() = findStarted(LeAudioPeripheralService::class.java)

    // TODO(b/543538260): Remove check of `isAvailable` after verifying its redundancy
    @get:JvmName("mapClient_DO_NOT_USE_FROM_JAVA")
    val mapClient: MapClientService?
        get() = findStarted<MapClientService>()?.takeIf { it.isAvailable }

    // TODO(b/543538260): Remove check of `isAvailable` after verifying its redundancy
    fun getMapClient() = findStarted(MapClientService::class.java).filter { it.isAvailable }

    // TODO(b/543538260): Remove check of `isAvailable` after verifying its redundancy
    @get:JvmName("map_DO_NOT_USE_FROM_JAVA")
    val map: BluetoothMapService?
        get() = findStarted<BluetoothMapService>()?.takeIf { it.isAvailable }

    // TODO(b/543538260): Remove check of `isAvailable` after verifying its redundancy
    fun getMap() = findStarted(BluetoothMapService::class.java).filter { it.isAvailable }

    @get:JvmName("mcp_DO_NOT_USE_FROM_JAVA")
    val mcp: McpService?
        get() = findStarted<McpService>()

    fun getMcp() = findStarted(McpService::class.java)

    @get:JvmName("pan_DO_NOT_USE_FROM_JAVA")
    val pan: PanService?
        get() = findStarted<PanService>()

    fun getPan() = findStarted(PanService::class.java)

    @get:JvmName("pbap_DO_NOT_USE_FROM_JAVA")
    val pbap: BluetoothPbapService?
        get() = findStarted<BluetoothPbapService>()

    fun getPbap() = findStarted(BluetoothPbapService::class.java)

    // TODO(b/543538260): Remove check of `isAvailable` after verifying its redundancy
    @get:JvmName("pbapClient_DO_NOT_USE_FROM_JAVA")
    val pbapClient: PbapClientService?
        get() = findStarted<PbapClientService>()?.takeIf { it.isAvailable }

    // TODO(b/543538260): Remove check of `isAvailable` after verifying its redundancy
    fun getPbapClient() = findStarted(PbapClientService::class.java).filter { it.isAvailable }

    @get:JvmName("sap_DO_NOT_USE_FROM_JAVA")
    val sap: SapService?
        get() = findStarted<SapService>()

    fun getSap() = findStarted(SapService::class.java)

    @get:JvmName("tbs_DO_NOT_USE_FROM_JAVA")
    val tbs: TbsService?
        get() = findStarted<TbsService>()

    fun getTbs() = findStarted(TbsService::class.java)

    @get:JvmName("volumeControl_DO_NOT_USE_FROM_JAVA")
    val volumeControl: VolumeControlService?
        get() = findStarted<VolumeControlService>()

    fun getVolumeControl() = findStarted(VolumeControlService::class.java)

    // [Profile Getters End]

    fun startScanController(adapterService: AdapterService) {
        scanController =
            ScanController(
                adapterService,
                adapterService.mScanNativeInterface,
                adapterService.mLegacyPeriodicScanNativeInterface,
                adapterService.mPaSyncNativeInterface,
                adapterService.batteryStatsManager,
                adapterService.companionDeviceManager,
            )
    }

    fun stopScanController() {
        val scan = scanController
        if (scan != null) {
            scanController = null
            scan.cleanup()
        }
    }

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

    fun isStarted(id: Int) = started.contains(id)

    fun findStarted(id: Int) = Optional.ofNullable(started[id])

    // This is convenience Optional wrapper for Java callers
    fun <T : ProfileService> findStarted(klass: Class<T>): Optional<T> {
        val id = PROFILE_CLASS_TO_ID[klass] ?: return Optional.empty()
        return findStarted(id).filter(klass::isInstance).map(klass::cast)
    }

    private inline fun <reified T : ProfileService> findStarted(): T? {
        val id = PROFILE_CLASS_TO_ID[T::class.java] ?: return null
        return started[id] as? T
    }

    fun findStartedConnectable(id: Int): Optional<ConnectableProfile> =
        Optional.ofNullable(started[id] as? ConnectableProfile)

    fun getStartedConnectables(): Stream<ConnectableProfile> =
        started.values.filterIsInstance<ConnectableProfile>().stream()

    fun startProfile(adapterService: AdapterService, id: Int): ProfileService {
        val profile = constructProfile(adapterService, id)
        started[id] = profile
        return profile
    }

    @VisibleForTesting
    fun addStartedForTesting(id: Int, profile: ProfileService) {
        require(Util.isInstrumentationTestMode) { "addStartedForTesting must be used in test only" }
        started[id] = profile
    }

    fun removeStarted(id: Int) = started.remove(id)

    fun isRunning(profile: ProfileService) = running.contains(profile)

    fun addRunning(profile: ProfileService) = running.add(profile)

    fun removeRunning(profile: ProfileService) = running.remove(profile)

    fun runningCount() = running.size

    fun runningFirst() = running[0]

    /**
     * Checks if the connection policy of all connectable profiles is unknown for the given device.
     *
     * @param device is the device for which we are checking the connection policies
     * @return true if all connection policies are unknown, false otherwise
     */
    fun areAllConnectionPoliciesUnknown(device: BluetoothDevice): Boolean =
        !getStartedConnectables().anyMatch {
            it.getConnectionPolicy(device) != BluetoothProfile.CONNECTION_POLICY_UNKNOWN
        }

    /**
     * Connects only available profiles (those with [BluetoothProfile.CONNECTION_POLICY_ALLOWED])
     *
     * @param adapterService To check if the profile is supported
     * @param device is the device with which we are connecting the profiles
     * @return [BluetoothStatusCodes.SUCCESS]
     */
    fun connectAllEnabled(adapterService: AdapterService, device: BluetoothDevice): Int {
        val connectedProfiles = mutableListOf<ConnectableProfile>()

        fun connectIfEnabled(id: Int) {
            val profile = started[id] as? ConnectableProfile ?: return
            if (!adapterService.isProfileSupported(device, id)) {
                return
            }
            if (profile.getConnectionPolicy(device) <= CONNECTION_POLICY_FORBIDDEN) {
                return
            }
            profile.connect(device)
            connectedProfiles.add(profile)
        }

        connectIfEnabled(BluetoothProfile.CSIP_SET_COORDINATOR)
        // Order matters, some devices do not accept A2DP connection before HFP connection
        connectIfEnabled(BluetoothProfile.HEADSET)
        connectIfEnabled(BluetoothProfile.HEADSET_CLIENT)
        connectIfEnabled(BluetoothProfile.A2DP)
        connectIfEnabled(BluetoothProfile.A2DP_SINK)
        connectIfEnabled(BluetoothProfile.MAP_CLIENT)
        connectIfEnabled(BluetoothProfile.HID_HOST)
        connectIfEnabled(BluetoothProfile.PAN)
        connectIfEnabled(BluetoothProfile.PBAP_CLIENT)
        connectIfEnabled(BluetoothProfile.HEARING_AID)
        connectIfEnabled(BluetoothProfile.HAP_CLIENT)
        connectIfEnabled(BluetoothProfile.VOLUME_CONTROL)
        connectIfEnabled(BluetoothProfile.LE_AUDIO)
        connectIfEnabled(BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT)
        connectIfEnabled(BluetoothProfile.BATTERY)
        connectIfEnabled(BluetoothProfile.MCP_CLIENT)
        connectIfEnabled(BluetoothProfile.CCP_CLIENT)

        Log.i(TAG, "connectAllEnabled(): Connect $device to $connectedProfiles")
        return BluetoothStatusCodes.SUCCESS
    }

    /** All profile toggles are disabled, so connects all supported profiles */
    fun connectAllSupported(adapterService: AdapterService, device: BluetoothDevice) {
        val connectedProfiles = mutableListOf<ConnectableProfile>()

        fun connectIfSupported(id: Int): Boolean {
            val profile = started[id] as? ConnectableProfile ?: return false
            if (!adapterService.isProfileSupported(device, id)) {
                return false
            }
            profile.setConnectionPolicy(device, CONNECTION_POLICY_ALLOWED)
            connectedProfiles.add(profile)
            return true
        }

        // Order matters, some devices do not accept A2DP connection before HFP connection
        connectIfSupported(BluetoothProfile.HEADSET)
        connectIfSupported(BluetoothProfile.HEADSET_CLIENT)
        connectIfSupported(BluetoothProfile.A2DP)
        connectIfSupported(BluetoothProfile.A2DP_SINK)
        connectIfSupported(BluetoothProfile.MAP_CLIENT)
        connectIfSupported(BluetoothProfile.HID_HOST)
        connectIfSupported(BluetoothProfile.PAN)
        connectIfSupported(BluetoothProfile.PBAP_CLIENT)
        if (!connectIfSupported(BluetoothProfile.HAP_CLIENT)) {
            connectIfSupported(BluetoothProfile.HEARING_AID)
        }
        connectIfSupported(BluetoothProfile.VOLUME_CONTROL)
        connectIfSupported(BluetoothProfile.CSIP_SET_COORDINATOR)
        connectIfSupported(BluetoothProfile.LE_AUDIO)
        connectIfSupported(BluetoothProfile.BATTERY)
        connectIfSupported(BluetoothProfile.MCP_CLIENT)
        connectIfSupported(BluetoothProfile.CCP_CLIENT)

        Log.i(TAG, "connectAllSupported(): Connect $device to $connectedProfiles")
    }

    fun disconnectAllEnabled(adapterService: AdapterService, device: BluetoothDevice) {
        val disconnectedProfiles = mutableListOf<ConnectableProfile>()

        fun disconnectIfConnected(id: Int) {
            val profile = started[id] as? ConnectableProfile ?: return
            val state = profile.getConnectionState(device)
            if (
                state != BluetoothProfile.STATE_CONNECTED &&
                    state != BluetoothProfile.STATE_CONNECTING
            ) {
                return
            }
            profile.disconnect(device)
            disconnectedProfiles.add(profile)
        }

        disconnectIfConnected(BluetoothProfile.HEADSET)
        disconnectIfConnected(BluetoothProfile.HEADSET_CLIENT)
        disconnectA2dp(adapterService, device)
        disconnectIfConnected(BluetoothProfile.A2DP_SINK)
        disconnectIfConnected(BluetoothProfile.MAP_CLIENT)
        disconnectIfConnected(BluetoothProfile.MAP)
        disconnectHidDevice(device)
        disconnectIfConnected(BluetoothProfile.HID_HOST)
        disconnectIfConnected(BluetoothProfile.PAN)
        disconnectIfConnected(BluetoothProfile.PBAP_CLIENT)
        disconnectIfConnected(BluetoothProfile.PBAP)
        disconnectIfConnected(BluetoothProfile.HEARING_AID)
        disconnectIfConnected(BluetoothProfile.HAP_CLIENT)
        disconnectIfConnected(BluetoothProfile.VOLUME_CONTROL)
        disconnectIfConnected(BluetoothProfile.SAP)
        disconnectIfConnected(BluetoothProfile.CSIP_SET_COORDINATOR)
        disconnectIfConnected(BluetoothProfile.LE_AUDIO)
        disconnectIfConnected(BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT)
        disconnectIfConnected(BluetoothProfile.BATTERY)
        disconnectIfConnected(BluetoothProfile.MCP_CLIENT)
        disconnectIfConnected(BluetoothProfile.CCP_CLIENT)

        Log.i(TAG, "disconnectAllEnabled(): Disconnect $device from $disconnectedProfiles")
    }

    /**
     * Disconnect enabled A2DP profile.
     *
     * This function takes into account interop checks.
     *
     * @param adapterService To check for interop match
     * @param device is the remote device with which to disconnect this profile
     */
    private fun disconnectA2dp(adapterService: AdapterService, device: BluetoothDevice) {
        val profile = a2dp ?: return
        val state = profile.getConnectionState(device)
        if (
            state != BluetoothProfile.STATE_CONNECTED && state != BluetoothProfile.STATE_CONNECTING
        ) {
            return
        }

        if (shouldDelayA2dpDisconnection(adapterService, device)) {
            val isCallActive = headset?.let { it.isInCall || it.isRinging } ?: false
            if (isCallActive) {
                Log.i(TAG, "Post a delayed message to disconnect A2DP profile")
                adapterService.handler.postDelayed(
                    {
                        Log.i(TAG, "Disconnecting $profile")
                        profile.disconnect(device)
                    },
                    400,
                )
                return
            }
        }

        Log.i(TAG, "Disconnecting $profile")
        profile.disconnect(device)
    }

    /** Check if A2DP disconnection should be delayed for interop device. */
    private fun shouldDelayA2dpDisconnection(
        adapterService: AdapterService,
        device: BluetoothDevice,
    ): Boolean =
        adapterService.interopMatchDevice(
            InteropUtil.InteropFeature.INTEROP_A2DP_DELAY_DISCONNECT,
            device,
        )

    // HidDevice as a weird situation of being 'connectable' without implementing the whole feature
    // of other connectable profiles such as connectionPolicy.
    private fun disconnectHidDevice(device: BluetoothDevice) {
        val profile = hidDevice ?: return
        val state = profile.getConnectionState(device)
        if (
            state == BluetoothProfile.STATE_CONNECTED || state == BluetoothProfile.STATE_CONNECTING
        ) {
            Log.i(TAG, "Disconnecting $profile")
            profile.disconnect(device)
        }
    }

    fun dump(stringBuilder: StringBuilder) = registered.forEach { profile ->
        profile.dump(stringBuilder)
        stringBuilder.append("\n")
    }

    private companion object {
        private val PROFILE_CLASS_TO_ID: Map<Class<out ProfileService>, Int> =
            mapOf(
                A2dpService::class.java to BluetoothProfile.A2DP,
                A2dpSinkService::class.java to BluetoothProfile.A2DP_SINK,
                AvrcpControllerService::class.java to BluetoothProfile.AVRCP_CONTROLLER,
                AvrcpTargetService::class.java to BluetoothProfile.AVRCP,
                BassClientService::class.java to BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                BatteryService::class.java to BluetoothProfile.BATTERY,
                BluetoothMapService::class.java to BluetoothProfile.MAP,
                BluetoothOppService::class.java to BluetoothProfile.OPP,
                BluetoothPbapService::class.java to BluetoothProfile.PBAP,
                BroadcastSinkService::class.java to BluetoothProfile.LE_AUDIO_BROADCAST_SINK,
                CcpClientService::class.java to BluetoothProfile.CCP_CLIENT,
                CsipSetCoordinatorService::class.java to BluetoothProfile.CSIP_SET_COORDINATOR,
                GattService::class.java to BluetoothProfile.GATT,
                HapClientService::class.java to BluetoothProfile.HAP_CLIENT,
                HeadsetClientService::class.java to BluetoothProfile.HEADSET_CLIENT,
                HeadsetService::class.java to BluetoothProfile.HEADSET,
                HearingAidService::class.java to BluetoothProfile.HEARING_AID,
                HidDeviceService::class.java to BluetoothProfile.HID_DEVICE,
                HidHostService::class.java to BluetoothProfile.HID_HOST,
                LeAudioPeripheralService::class.java to BluetoothProfile.LE_AUDIO_PERIPHERAL,
                LeAudioService::class.java to BluetoothProfile.LE_AUDIO,
                MapClientService::class.java to BluetoothProfile.MAP_CLIENT,
                McpClientService::class.java to BluetoothProfile.MCP_CLIENT,
                McpService::class.java to BluetoothProfile.MCP_SERVER,
                PanService::class.java to BluetoothProfile.PAN,
                PbapClientService::class.java to BluetoothProfile.PBAP_CLIENT,
                SapService::class.java to BluetoothProfile.SAP,
                TbsService::class.java to BluetoothProfile.LE_CALL_CONTROL,
                VapServerService::class.java to BluetoothProfile.VAP_SERVER,
                VcpRendererService::class.java to BluetoothProfile.VCP_RENDERER,
                VolumeControlService::class.java to BluetoothProfile.VOLUME_CONTROL,
            )

        /**
         * Constructs a [ProfileService] instance for the given profile ID.
         *
         * **Note:** This method assumes that any dependencies required by the profile being
         * constructed have already been initialized. This relies on the strict startup order
         * defined in [Config.PROFILE_SERVICES_AND_FLAGS].
         *
         * @param adapterService the host [AdapterService] instance providing dependencies.
         * @param id the profile identifier defined in [BluetoothProfile].
         * @return the initialized [ProfileService] instance.
         * @throws IllegalArgumentException if the provided [id] does not correspond to a known
         *   profile.
         */
        private fun constructProfile(adapterService: AdapterService, id: Int): ProfileService =
            when (id) {
                BluetoothProfile.GATT ->
                    GattService(
                        adapterService,
                        adapterService.mGattNativeInterface,
                        adapterService.mAdvertiseManagerNativeInterface,
                        adapterService.mDistanceMeasurementNativeInterface,
                        adapterService.companionDeviceManager,
                    )

                BluetoothProfile.A2DP ->
                    A2dpService(
                        adapterService,
                        adapterService.storage,
                        adapterService.activeDeviceManager,
                        adapterService.companionDeviceManager,
                    )

                BluetoothProfile.A2DP_SINK -> A2dpSinkService(adapterService)
                BluetoothProfile.AVRCP_CONTROLLER -> AvrcpControllerService(adapterService)
                BluetoothProfile.AVRCP ->
                    AvrcpTargetService(
                        adapterService,
                        adapterService.storage,
                        adapterService.userManager,
                    )
                BluetoothProfile.BATTERY -> BatteryService(adapterService)
                BluetoothProfile.CSIP_SET_COORDINATOR -> CsipSetCoordinatorService(adapterService)
                BluetoothProfile.HAP_CLIENT ->
                    HapClientService(adapterService, adapterService.activeDeviceManager)
                BluetoothProfile.HEADSET_CLIENT -> HeadsetClientService(adapterService)
                BluetoothProfile.HEADSET ->
                    HeadsetService(
                        adapterService,
                        adapterService.storage,
                        adapterService.activeDeviceManager,
                    )
                BluetoothProfile.HEARING_AID ->
                    HearingAidService(adapterService, adapterService.activeDeviceManager)
                BluetoothProfile.HID_DEVICE -> HidDeviceService(adapterService)
                BluetoothProfile.HID_HOST -> HidHostService(adapterService)
                BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT ->
                    BassClientService(
                        adapterService,
                        adapterService.storage,
                        adapterService.profileManager.scanController,
                    )

                BluetoothProfile.LE_AUDIO_BROADCAST -> LeAudioBroadcast(adapterService)
                BluetoothProfile.LE_AUDIO ->
                    LeAudioService(
                        adapterService,
                        adapterService.storage,
                        adapterService.activeDeviceManager,
                        adapterService.profileManager.scanController,
                    )

                BluetoothProfile.LE_CALL_CONTROL -> TbsService(adapterService)
                BluetoothProfile.MAP_CLIENT -> MapClientService(adapterService)
                BluetoothProfile.MAP -> BluetoothMapService(adapterService)
                BluetoothProfile.MCP_SERVER -> McpService(adapterService)
                BluetoothProfile.OPP -> BluetoothOppService(adapterService)
                BluetoothProfile.PAN ->
                    PanService(adapterService, adapterService.storage, adapterService.userManager)
                BluetoothProfile.PBAP_CLIENT -> PbapClientService(adapterService)
                BluetoothProfile.PBAP ->
                    BluetoothPbapService(
                        adapterService,
                        adapterService.getSystemService(NotificationManager::class.java),
                    )

                BluetoothProfile.SAP -> SapService(adapterService)
                BluetoothProfile.VAP_SERVER -> VapServerService(adapterService)
                BluetoothProfile.CCP_CLIENT -> CcpClientService(adapterService)
                BluetoothProfile.VOLUME_CONTROL -> VolumeControlService(adapterService)
                BluetoothProfile.LE_AUDIO_PERIPHERAL -> LeAudioPeripheralService(adapterService)
                BluetoothProfile.TMAP_SERVER -> LeAudioTmapService(adapterService)
                BluetoothProfile.MCP_CLIENT -> McpClientService(adapterService)
                BluetoothProfile.VCP_RENDERER -> VcpRendererService(adapterService)
                BluetoothProfile.LE_AUDIO_BROADCAST_SINK ->
                    BroadcastSinkService(
                        adapterService,
                        adapterService.profileManager
                            .scanController!!, // TODO(b/543538260): Remove !!
                    )
                else -> throw IllegalArgumentException(BluetoothProfile.getProfileName(id))
            }
    }
}
