/*
 * Copyright (C) 2017 The Android Open Source Project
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

package com.android.bluetooth.btservice;

import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;
import static android.bluetooth.BluetoothProfile.getConnectionStateName;
import static android.bluetooth.BluetoothProfile.getProfileName;

import static com.android.bluetooth.Util.isDualModeAudioEnabled;
import static com.android.bluetooth.btservice.BondStateMachine.bondStateToString;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothUuid;
import android.bluetooth.State;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemProperties;
import android.util.Log;

import com.android.bluetooth.Util;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hap.HapClientService;
import com.android.bluetooth.profile.ConnectableProfile;
import com.android.bluetooth.sap.SapService;
import com.android.bluetooth.storage.BluetoothStorageManager;
import com.android.internal.annotations.VisibleForTesting;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

// Describes the phone policy
//
// Policies are usually governed by outside events that may warrant an action. We talk about various
// events and the resulting outcome from this policy:
//
// 1. Adapter turned ON: At this point we will try to auto-connect the (device, profile) pairs which
// have PRIORITY_AUTO_CONNECT. The fact that we *only* auto-connect Headset and A2DP is something
// that is hardcoded and specific to phone policy (see autoConnect() function)
// 2. When the profile connection-state changes: At this point if a new profile gets CONNECTED we
// will try to connect other profiles on the same device. This is to avoid collision if devices
// somehow end up trying to connect at same time or general connection issues.
public class PhonePolicy implements AdapterService.BluetoothStateCallback {
    private static final String TAG = Util.BT_PREFIX + PhonePolicy.class.getSimpleName();

    private static final String AUTO_CONNECT_PROFILES_PROPERTY =
            "bluetooth.auto_connect_profiles.enabled";

    @VisibleForTesting static final Duration CONNECT_OTHER_PROFILES_TIMEOUT = Duration.ofSeconds(6);

    private final BluetoothStorageManager mStorage;
    private final AdapterService mAdapterService;
    private final Handler mHandler;
    private final Set<BluetoothDevice> mHeadsetRetrySet = new HashSet<>();
    private final Set<BluetoothDevice> mA2dpRetrySet = new HashSet<>();
    private final Set<BluetoothDevice> mConnectOtherProfilesDeviceSet = new HashSet<>();

    @VisibleForTesting boolean mAutoConnectProfilesEnabled;

    PhonePolicy(AdapterService adapterService, Looper looper, BluetoothStorageManager storage) {
        mAdapterService = adapterService;
        mStorage = requireNonNull(storage);
        mHandler = new Handler(looper);
        mAutoConnectProfilesEnabled =
                SystemProperties.getBoolean(AUTO_CONNECT_PROFILES_PROPERTY, false);
        mAdapterService.registerBluetoothStateCallback(mHandler::post, this);
    }

    @Override
    public void onBluetoothStateChange(int prevState, int newState) {
        if (newState != State.ON) {
            // Only act if the adapter has actually changed state from non-ON to ON.
            return;
        }
        resetStates();
        autoConnect();
    }

    public void profileConnectionStateChanged(
            int profile, BluetoothDevice device, int fromState, int toState) {
        if (profile != BluetoothProfile.A2DP
                && profile != BluetoothProfile.HEADSET
                && profile != BluetoothProfile.LE_AUDIO
                && profile != BluetoothProfile.CSIP_SET_COORDINATOR
                && profile != BluetoothProfile.VOLUME_CONTROL) {
            return;
        }
        mHandler.post(() -> processProfileStateChanged(profile, device, fromState, toState));
    }

    /**
     * Called when active state of audio profiles changed
     *
     * @param profile The Bluetooth profile of which active state changed
     * @param device The device currently activated. {@code null} if no A2DP device activated
     */
    public void profileActiveDeviceChanged(int profile, BluetoothDevice device) {
        mHandler.post(() -> processActiveDeviceChanged(device, profile));
    }

    public void cleanup() {
        mAdapterService.unregisterBluetoothStateCallback(this);
        resetStates();
    }

    void handleConnectionPolicyAfterCsipConnect(BluetoothDevice device) {
        String log = "handleConnectionPolicyAfterCsipConnect(" + device + "): ";

        final var leAudio = mAdapterService.getProfileManager().getLeAudio();
        if (leAudio.isEmpty()
                || (leAudio.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                || !mAdapterService.isProfileSupported(device, BluetoothProfile.LE_AUDIO)) {
            Log.d(TAG, log + "Nothing to do");
            return;
        }

        List<BluetoothDevice> groupDevices = new ArrayList<>();
        boolean isAnyOtherGroupMemberAllowed = false;

        /* isLeAudioOnlyGroup returning true implies csipSetCoordinatorService is valid */
        final var csipSetCoordinator = mAdapterService.getProfileManager().getCsipSetCoordinator();
        if (csipSetCoordinator.isPresent()) {
            /* Since isLeAudioOnlyGroup return true it means csipSetCoordinatorService is valid */
            groupDevices =
                    csipSetCoordinator
                            .get()
                            .getGroupDevicesOrdered(
                                    csipSetCoordinator.get().getGroupId(device, BluetoothUuid.CAP));
            for (BluetoothDevice dev : groupDevices) {
                if (leAudio.get().getConnectionPolicy(dev) == CONNECTION_POLICY_ALLOWED) {
                    isAnyOtherGroupMemberAllowed = true;
                    break;
                }
            }
        }

        boolean isLeAudioOnlyGroup = isLeAudioOnlyGroup(device);
        Log.d(
                TAG,
                log
                        + ("isAnyOtherGroupMemberAllowed=" + isAnyOtherGroupMemberAllowed)
                        + (" isLeAudioOnlyGroup=" + isLeAudioOnlyGroup));

        /* This is the key check for Dual Mode devices.
         * If the group is dual mode and no other member has an active ALLOWED policy,
         * we return early to avoid enabling all profiles for the entire group.
         */
        if (!isAnyOtherGroupMemberAllowed && !isLeAudioOnlyGroup) {
            /* Log no needed as above function will log on error. */
            return;
        }

        /* For LE Audio Only groups, or for a Dual Mode group that already has an active member,
         * iterate through all members and ensure their LE Audio connection policy is set to
         * ALLOWED.
         */
        for (BluetoothDevice dev : groupDevices) {
            if (leAudio.get().getConnectionPolicy(dev) != CONNECTION_POLICY_ALLOWED) {
                int bondState = mAdapterService.getBondState(dev);
                if (bondState != BluetoothDevice.BOND_BONDED) {
                    Log.w(
                            TAG,
                            log
                                    + "member"
                                    + dev
                                    + " not bonded, do not set LEA policy to ALLOWED.");
                } else {
                    /* Setting LeAudio service as allowed is sufficient,
                     * because other LeAudio services e.g. VC will
                     * be enabled by LeAudio service automatically.
                     */
                    Log.d(TAG, log + "...." + dev);
                    leAudio.get().setConnectionPolicy(dev, CONNECTION_POLICY_ALLOWED);
                }
            }
        }
    }

    private void disconnectSapOnOtherDevice(BluetoothDevice connectingDevice) {
        if (!Flags.disconnectSapOnOtherDeviceConnection()) {
            return;
        }
        Optional<SapService> sapServiceOpt = mAdapterService.getProfileManager().getSap();
        if (!sapServiceOpt.isPresent()) {
            return;
        }

        SapService sapService = sapServiceOpt.get();
        for (BluetoothDevice sapDevice : sapService.getConnectedDevices()) {
            if (sapDevice.equals(connectingDevice)) {
                continue;
            }

            Log.i(
                    TAG,
                    "Disconnecting SAP from "
                            + sapDevice
                            + " due to connection on "
                            + connectingDevice);
            sapService.disconnect(sapDevice);
        }
    }

    private void processProfileStateChanged(
            int profile, BluetoothDevice device, int prevState, int nextState) {
        Log.d(
                TAG,
                ("processProfileStateChanged(" + getProfileName(profile) + ", " + device + "): ")
                        + getConnectionStateName(prevState)
                        + "->"
                        + getConnectionStateName(nextState));
        if (nextState == STATE_CONNECTED) {
            switch (profile) {
                case BluetoothProfile.A2DP -> mA2dpRetrySet.remove(device);
                case BluetoothProfile.HEADSET -> {
                    mHeadsetRetrySet.remove(device);
                    disconnectSapOnOtherDevice(device);
                }
                case BluetoothProfile.LE_AUDIO -> disconnectSapOnOtherDevice(device);
                case BluetoothProfile.CSIP_SET_COORDINATOR ->
                        handleConnectionPolicyAfterCsipConnect(device);
                default -> {} // Nothing to do
            }
            connectOtherProfile(device);
        } else if (nextState == STATE_DISCONNECTED) {
            if (prevState == STATE_CONNECTING || prevState == STATE_DISCONNECTING) {
                if (profile == BluetoothProfile.A2DP
                        || profile == BluetoothProfile.HEADSET
                        || profile == BluetoothProfile.LE_AUDIO) {
                    mStorage.onDeviceDisconnected(device, profile);
                }
            }
            if (Flags.a2dpSelfReconnectionLoop()
                    && mConnectOtherProfilesDeviceSet.contains(device)) {
                // If connectOtherProfiles is scheduled to execute following a profile connection,
                // prevent a re-connection to the disconnected profile that might otherwise trigger
                // a re-connection loop.
                switch (profile) {
                    case BluetoothProfile.A2DP -> mA2dpRetrySet.add(device);
                    case BluetoothProfile.HEADSET -> mHeadsetRetrySet.add(device);
                    default -> {}
                }
            }
            handleAllProfilesDisconnected(device);
        }
    }

    /**
     * Updates the last connection date in the connection order database for the newly active
     * device.
     *
     * <p>If {@code Flags.admLeActiveDeviceChangeForbidConnectionPolicies()} is false, this is a
     * dual mode audio device (supports classic and LE Audio), and LE Audio is made active:
     *
     * <ul>
     *   <li>If {@link Util#isDualModeAudioEnabled()} is false, A2DP and HFP will be disconnected
     *   <li>ASHA will be disconnected
     * </ul>
     *
     * @param device is the device we just made the active device
     */
    private void processActiveDeviceChanged(BluetoothDevice device, int profile) {
        String log = "processActiveDeviceChanged(" + device + ", " + getProfileName(profile) + ") ";
        if (device == null) {
            Log.d(TAG, log + "Nothing to do");
            return;
        }

        mStorage.onDeviceConnected(device, profile);

        if (Flags.admLeActiveDeviceChangeForbidConnectionPolicies()) {
            Log.d(TAG, log);
            return;
        }

        boolean isDualMode = isDualModeAudioEnabled();
        Log.d(TAG, log + "isDualMode=" + isDualMode);

        if (profile == BluetoothProfile.LE_AUDIO) {
            final var a2dp = mAdapterService.getProfileManager().getA2dp();
            final var headset = mAdapterService.getProfileManager().getHeadset();
            final var leAudio = mAdapterService.getProfileManager().getLeAudio();
            final var hearingAid = mAdapterService.getProfileManager().getHearingAid();

            if (leAudio.isEmpty()) {
                Log.d(TAG, log + "LeAudioService is null");
                return;
            }
            final List<BluetoothDevice> leAudioActiveGroupDevices =
                    leAudio.get().getGroupDevices(leAudio.get().getGroupId(device));

            // Disable classic audio profiles and ASHA for all group devices as lead can change
            for (BluetoothDevice activeGroupDevice : leAudioActiveGroupDevices) {
                if (headset.isPresent() && !isDualMode) {
                    Log.d(TAG, log + "Disable HFP for the LE_AUDIO group: " + activeGroupDevice);
                    headset.get()
                            .setConnectionPolicy(activeGroupDevice, CONNECTION_POLICY_FORBIDDEN);
                }
                if (a2dp.isPresent() && !isDualMode) {
                    Log.d(TAG, log + "Disable A2DP for the LE_AUDIO group: " + activeGroupDevice);
                    a2dp.get().setConnectionPolicy(activeGroupDevice, CONNECTION_POLICY_FORBIDDEN);
                }
                if (hearingAid.isPresent()) {
                    Log.d(TAG, log + "Disable ASHA for the LE_AUDIO group: " + activeGroupDevice);
                    hearingAid
                            .get()
                            .setConnectionPolicy(activeGroupDevice, CONNECTION_POLICY_FORBIDDEN);
                }
            }
        }
    }

    private boolean handleAllProfilesDisconnected(BluetoothDevice device) {
        boolean atLeastOneProfileConnectedForDevice = false;
        boolean allProfilesEmpty = true;
        final var a2dp = mAdapterService.getProfileManager().getA2dp();
        final var headset = mAdapterService.getProfileManager().getHeadset();
        final var leAudio = mAdapterService.getProfileManager().getLeAudio();
        final var pan = mAdapterService.getProfileManager().getPan();
        final var csipSetCoordinator = mAdapterService.getProfileManager().getCsipSetCoordinator();

        if (headset.isPresent()) {
            List<BluetoothDevice> hsConnDevList = headset.get().getConnectedDevices();
            allProfilesEmpty &= hsConnDevList.isEmpty();
            atLeastOneProfileConnectedForDevice |= hsConnDevList.contains(device);
        }
        if (a2dp.isPresent()) {
            List<BluetoothDevice> a2dpConnDevList = a2dp.get().getConnectedDevices();
            allProfilesEmpty &= a2dpConnDevList.isEmpty();
            atLeastOneProfileConnectedForDevice |= a2dpConnDevList.contains(device);
        }
        if (csipSetCoordinator.isPresent()) {
            List<BluetoothDevice> csipConnDevList = csipSetCoordinator.get().getConnectedDevices();
            allProfilesEmpty &= csipConnDevList.isEmpty();
            atLeastOneProfileConnectedForDevice |= csipConnDevList.contains(device);
        }
        if (pan.isPresent()) {
            List<BluetoothDevice> panConnDevList = pan.get().getConnectedDevices();
            allProfilesEmpty &= panConnDevList.isEmpty();
            atLeastOneProfileConnectedForDevice |= panConnDevList.contains(device);
        }
        if (leAudio.isPresent()) {
            List<BluetoothDevice> leAudioConnDevList = leAudio.get().getConnectedDevices();
            allProfilesEmpty &= leAudioConnDevList.isEmpty();
            atLeastOneProfileConnectedForDevice |= leAudioConnDevList.contains(device);
        }

        if (!atLeastOneProfileConnectedForDevice) {
            // Consider this device as fully disconnected, don't bother connecting others
            Log.d(TAG, "handleAllProfilesDisconnected: all profiles disconnected for " + device);
            mHeadsetRetrySet.remove(device);
            mA2dpRetrySet.remove(device);
            if (allProfilesEmpty) {
                Log.d(TAG, "handleAllProfilesDisconnected: no more devices connected");
                // reset retry status so that in the next round we can start retrying connections
                resetStates();
            }
            return true;
        }
        return false;
    }

    private void resetStates() {
        mHeadsetRetrySet.clear();
        mA2dpRetrySet.clear();
    }

    @VisibleForTesting
    void autoConnect() {
        String log = "autoConnect(): ";
        if (mAdapterService.getState() != State.ON) {
            Log.e(TAG, log + "Bluetooth is not ON. Exiting autoConnect");
            return;
        }
        if (mAdapterService.isQuietModeEnabled()) {
            Log.i(TAG, log + "Bluetooth is in quiet mode. Cancelling autoConnect");
            return;
        }

        final List<BluetoothDevice> mostRecentlyConnectedLeAudioDevices =
                mStorage.getMostRecentlyActiveLeAudioDevices();
        if (Flags.leaudioChangeAutoconnectPolicy()) {
            for (BluetoothDevice leAudioDevice : mostRecentlyConnectedLeAudioDevices) {
                if (Flags.skipAutoConnectForIopDevices()) {
                    if (mAdapterService.interopMatchDevice(
                            InteropUtil.InteropFeature.INTEROP_DISABLE_AUTO_CONNECT,
                            leAudioDevice)) {
                        Log.i(
                                TAG,
                                log
                                        + "Device matched INTEROP_DISABLE_AUTO_CONNECT. "
                                        + "Skipping LE_AUDIO auto-connect: "
                                        + leAudioDevice);
                        continue;
                    }
                }
                Log.d(TAG, log + "Most recent LE_AUDIO device " + leAudioDevice);
                autoConnectLeAudio(leAudioDevice);
            }
        }

        BluetoothDevice mostRecentlyActiveA2dpDevice = mStorage.getMostRecentlyActiveA2dpDevice();
        final List<BluetoothDevice> mostRecentlyConnectedHfpDevices =
                mStorage.getMostRecentlyActiveHfpDevices();
        if (mostRecentlyActiveA2dpDevice != null) {
            // IOP Fix: b/489452506. This is primarily for some specific devices that do not allow
            // the phone side to proactively initiate a connection. Therefore, the auto-reconnection
            // behavior is disabled for this type of devices. (e.g. Tesla Vehicles)
            if (Flags.skipAutoConnectForIopDevices()) {
                if (mAdapterService.interopMatchDevice(
                        InteropUtil.InteropFeature.INTEROP_DISABLE_AUTO_CONNECT,
                        mostRecentlyActiveA2dpDevice)) {
                    Log.i(
                            TAG,
                            log
                                    + "Device matched INTEROP_DISABLE_AUTO_CONNECT. "
                                    + "Skipping auto-connect to avoid race condition: "
                                    + mostRecentlyActiveA2dpDevice);
                    return; // Skip auto-reconnection for the current device
                }
            }

            Log.d(TAG, log + "Most recent A2DP device " + mostRecentlyActiveA2dpDevice);
            autoConnectHeadset(mostRecentlyActiveA2dpDevice);
            autoConnectA2dp(mostRecentlyActiveA2dpDevice);
            autoConnectHidHost(mostRecentlyActiveA2dpDevice);
        } else if (!mostRecentlyConnectedHfpDevices.isEmpty()) {
            for (BluetoothDevice hfpDevice : mostRecentlyConnectedHfpDevices) {
                // IOP Fix: b/489452506. This is primarily for some specific devices that do not
                // allow the phone side to proactively initiate a connection. Therefore, the
                // auto-reconnection behavior is disabled for this type of devices. (e.g. Tesla
                // Vehicles)
                if (Flags.skipAutoConnectForIopDevices()) {
                    if (mAdapterService.interopMatchDevice(
                            InteropUtil.InteropFeature.INTEROP_DISABLE_AUTO_CONNECT, hfpDevice)) {
                        Log.i(
                                TAG,
                                log
                                        + "Device matched INTEROP_DISABLE_AUTO_CONNECT. "
                                        + "Skipping HFP auto-connect: "
                                        + hfpDevice);
                        continue; // Skip auto-reconnection for the current device
                    }
                }

                Log.d(TAG, log + "Most recent HFP device " + hfpDevice);
                autoConnectHeadset(hfpDevice);
            }
        } else {
            if (!Flags.leaudioChangeAutoconnectPolicy()) {
                Log.d(TAG, log + "There was no A2DP/HFP device to auto connect to");
                return;
            }
            if (mostRecentlyConnectedLeAudioDevices.isEmpty()) {
                Log.d(TAG, log + "There was no A2DP/HFP/LE_AUDIO device to auto connect to");
            }
        }
    }

    private void autoConnectA2dp(BluetoothDevice device) {
        String log = "autoConnectA2dp(" + device + "): ";
        final var a2dp = mAdapterService.getProfileManager().getA2dp();
        if (a2dp.isEmpty()) {
            Log.w(TAG, log + "Failed to connect, A2DP service is null");
            return;
        }
        final int connectionPolicy = a2dp.get().getConnectionPolicy(device);
        if (connectionPolicy != CONNECTION_POLICY_ALLOWED) {
            Log.d(TAG, log + "Skipped A2DP auto-connect. connectionPolicy=" + connectionPolicy);
            return;
        }
        Log.d(TAG, log + "Connecting A2DP");
        a2dp.get().connect(device);
    }

    private void autoConnectHeadset(BluetoothDevice device) {
        String log = "autoConnectHeadset(" + device + "): ";
        final var headset = mAdapterService.getProfileManager().getHeadset();
        if (headset.isEmpty()) {
            Log.w(TAG, log + "Failed to connect, HFP service is null");
            return;
        }
        final int connectionPolicy = headset.get().getConnectionPolicy(device);
        if (connectionPolicy != CONNECTION_POLICY_ALLOWED) {
            Log.d(TAG, log + "Skipped HFP auto-connect. connectionPolicy=" + connectionPolicy);
            return;
        }
        Log.d(TAG, log + "Connecting HFP");
        headset.get().connect(device);
    }

    private void autoConnectLeAudio(BluetoothDevice device) {
        String log = "autoConnectLeAudio(" + device + "): ";
        final var leAudio = mAdapterService.getProfileManager().getLeAudio();
        if (leAudio.isEmpty()) {
            Log.w(TAG, log + "Failed to connect, LE_AUDIO service is null");
            return;
        }
        final int connectionPolicy = leAudio.get().getConnectionPolicy(device);
        if (connectionPolicy != CONNECTION_POLICY_ALLOWED) {
            Log.d(TAG, log + "Skipped LE_AUDIO auto-connect. connectionPolicy=" + connectionPolicy);
            return;
        }
        Log.d(TAG, log + "Connecting LE_AUDIO");
        leAudio.get().connect(device);
    }

    private void autoConnectHidHost(BluetoothDevice device) {
        String log = "autoConnectHidHost(" + device + "): ";
        final var hidHost = mAdapterService.getProfileManager().getHidHost();
        if (hidHost.isEmpty()) {
            Log.w(TAG, log + "Failed to connect, HID service is null");
            return;
        }
        final int connectionPolicy = hidHost.get().getConnectionPolicy(device);
        if (connectionPolicy != CONNECTION_POLICY_ALLOWED) {
            Log.d(TAG, log + "Skipped HID auto-connect. connectionPolicy=" + connectionPolicy);
            return;
        }
        Log.d(TAG, log + "Connecting HID");
        hidHost.get().connect(device);
    }

    private void connectOtherProfile(BluetoothDevice device) {
        String log = "connectOtherProfile(" + device + "): ";
        if (!Flags.limitQuietModeToAutoconnect() && mAdapterService.isQuietModeEnabled()) {
            Log.d(TAG, log + "Skip connect to other profile because quiet mode is enabled");
            return;
        }
        if (mConnectOtherProfilesDeviceSet.contains(device)) {
            Log.d(TAG, log + "Callback is already scheduled");
            return;
        }
        mConnectOtherProfilesDeviceSet.add(device);
        mHandler.postDelayed(
                () -> {
                    processConnectOtherProfiles(device);
                    mConnectOtherProfilesDeviceSet.remove(device);
                },
                CONNECT_OTHER_PROFILES_TIMEOUT.toMillis());
    }

    // This function is called whenever a profile is connected.  This allows any other bluetooth
    // profiles which are not already connected or in the process of connecting to attempt to
    // connect to the device that initiated the connection.  In the event that this function is
    // invoked and there are no current bluetooth connections no new profiles will be connected.
    private void processConnectOtherProfiles(BluetoothDevice device) {
        String log = "processConnectOtherProfiles(" + device + "): ";
        int currentState = mAdapterService.getState();
        if (currentState != State.ON) {
            Log.w(TAG, log + "Bluetooth is " + BluetoothAdapter.nameForState(currentState));
            return;
        }

        /* Make sure that device is still connected before connecting other profiles */
        if (mAdapterService.getConnectionState(device)
                == BluetoothDevice.CONNECTION_STATE_DISCONNECTED) {
            Log.d(TAG, log + "Device is no longer connected");
            return;
        }

        if (handleAllProfilesDisconnected(device)) {
            Log.d(TAG, log + "All profiles are disconnected");
            return;
        }

        final var a2dp = mAdapterService.getProfileManager().getA2dp();
        final var bassClient = mAdapterService.getProfileManager().getBassClient();
        final var battery = mAdapterService.getProfileManager().getBattery();
        final var csipSetCoordinator = mAdapterService.getProfileManager().getCsipSetCoordinator();
        final var hapClient = mAdapterService.getProfileManager().getHapClient();
        final var headset = mAdapterService.getProfileManager().getHeadset();
        final var hidHost = mAdapterService.getProfileManager().getHidHost();
        final var leAudio = mAdapterService.getProfileManager().getLeAudio();
        final var pan = mAdapterService.getProfileManager().getPan();
        final var volumeControl = mAdapterService.getProfileManager().getVolumeControl();

        if (headset.isPresent()) {
            if (!mHeadsetRetrySet.contains(device)
                    && (headset.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (headset.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying HFP connection");
                mHeadsetRetrySet.add(device);
                headset.get().connect(device);
            }
        }
        if (a2dp.isPresent()) {
            if (!mA2dpRetrySet.contains(device)
                    && (a2dp.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (a2dp.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying A2DP connection");
                mA2dpRetrySet.add(device);
                a2dp.get().connect(device);
            }
        }
        if (pan.isPresent()) {
            List<BluetoothDevice> panConnDevList = pan.get().getConnectedDevices();
            // TODO: the panConnDevList.isEmpty() check below should be removed once
            // Multi-PAN is supported.
            if (panConnDevList.isEmpty()
                    && (pan.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (pan.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying PAN connection");
                pan.get().connect(device);
            }
        }
        if (leAudio.isPresent()) {
            List<BluetoothDevice> leAudioConnDevList = leAudio.get().getConnectedDevices();
            if (!leAudioConnDevList.contains(device)
                    && (leAudio.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (leAudio.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying LE_AUDIO connection");
                leAudio.get().connect(device);
            }
        }
        if (csipSetCoordinator.isPresent()) {
            List<BluetoothDevice> csipConnDevList = csipSetCoordinator.get().getConnectedDevices();
            if (!csipConnDevList.contains(device)
                    && (csipSetCoordinator.get().getConnectionPolicy(device)
                            == CONNECTION_POLICY_ALLOWED)
                    && (csipSetCoordinator.get().getConnectionState(device)
                            == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying CSIP connection");
                csipSetCoordinator.get().connect(device);
            }
        }
        if (volumeControl.isPresent()) {
            List<BluetoothDevice> vcConnDevList = volumeControl.get().getConnectedDevices();
            if (!vcConnDevList.contains(device)
                    && (volumeControl.get().getConnectionPolicy(device)
                            == CONNECTION_POLICY_ALLOWED)
                    && (volumeControl.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying VCP connection");
                volumeControl.get().connect(device);
            }
        }
        if (battery.isPresent()) {
            List<BluetoothDevice> connectedDevices = battery.get().getConnectedDevices();
            if (!connectedDevices.contains(device)
                    && (battery.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (battery.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying BATTERY connection");
                battery.get().connect(device);
            }
        }
        if (hidHost.isPresent()) {
            if ((hidHost.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (hidHost.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying HID connection");
                hidHost.get().connect(device);
            }
        }
        if (bassClient.isPresent()) {
            List<BluetoothDevice> connectedDevices = bassClient.get().getConnectedDevices();
            if (!connectedDevices.contains(device)
                    && (bassClient.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (bassClient.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying BASS connection");
                bassClient.get().connect(device);
            }
        }
        if (Flags.hapOnMainLooper()) {
            hapClient.ifPresent(
                    hap -> {
                        List<BluetoothDevice> connectedDevices = hap.getConnectedDevices();
                        if (!connectedDevices.contains(device)
                                && (hap.getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                                && (hap.getConnectionState(device) == STATE_DISCONNECTED)) {
                            Log.d(TAG, log + "Retrying HAP connection");
                            hap.connect(device);
                        }
                    });
        }
        if (!Flags.hapOnMainLooper() && hapClient.isPresent()) {
            List<BluetoothDevice> connectedDevices = hapClient.get().getConnectedDevices();
            if (!connectedDevices.contains(device)
                    && (hapClient.get().getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    && (hapClient.get().getConnectionState(device) == STATE_DISCONNECTED)) {
                Log.d(TAG, log + "Retrying HAP connection");
                hapClient.get().connect(device);
            }
        }
    }

    /**
     * Automatically initiates connections for all profiles whose connection policy is {@link
     * BluetoothProfile#CONNECTION_POLICY_ALLOWED} on the specified device.
     *
     * <p>This is invoked after service discovery has completed and initial profile connection
     * policies have been set.
     *
     * <p>Profiles are connected sequentially in priority order (e.g. CSIP before LE Audio, Volume
     * Control before LE Audio). Connection attempts are skipped if auto-connecting profiles is
     * disabled via the {@code bluetooth.auto_connect_profiles.enabled} system property.
     *
     * @param device the remote {@link BluetoothDevice} whose allowed profiles should be connected
     */
    void autoConnectAllowedProfiles(BluetoothDevice device) {
        String log = "autoConnectAllowedProfiles(" + device + "): ";
        if (mAdapterService.getState() != State.ON) {
            Log.w(TAG, log + "Adapter is not ON, won't auto connect allowed profiles");
            return;
        }

        if (!mAutoConnectProfilesEnabled) {
            Log.d(
                    TAG,
                    log + "Auto connecting allowed profiles after service discovery is disabled");
            return;
        }

        int bondState = mAdapterService.getBondState(device);
        if (bondState == BluetoothDevice.BOND_NONE) {
            Log.d(TAG, log + "Device in BOND_NONE state, won't auto connect allowed profiles");
            return;
        }

        Log.d(
                TAG,
                log
                        + "Auto connecting allowed profiles. bondState="
                        + bondStateToString(bondState));

        final var profileManager = mAdapterService.getProfileManager();
        final List<Optional<? extends ConnectableProfile>> profiles =
                List.of(
                        profileManager.getHidHost(),
                        profileManager.getHeadset(),
                        profileManager.getA2dp(),
                        profileManager.getCsipSetCoordinator(),
                        profileManager.getVolumeControl(),
                        profileManager.getPan(),
                        profileManager.getLeAudio(),
                        profileManager.getHearingAid(),
                        profileManager.getHapClient(),
                        profileManager.getBassClient(),
                        profileManager.getBattery(),
                        profileManager.getMcpClient(),
                        profileManager.getCcpClient());

        for (Optional<? extends ConnectableProfile> profile : profiles) {
            profile.filter(p -> p.getConnectionPolicy(device) == CONNECTION_POLICY_ALLOWED)
                    .ifPresent(
                            p -> {
                                Log.v(TAG, log + "Connecting " + getProfileName(p.getProfileId()));
                                if (p instanceof HapClientService hap && Flags.hapOnMainLooper()) {
                                    hap.syncPost(h -> h.connect(device));
                                } else {
                                    p.connect(device);
                                }
                            });
        }
    }
}
