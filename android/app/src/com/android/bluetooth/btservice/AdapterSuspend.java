/*
 * Copyright (C) 2024 The Android Open Source Project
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

import static android.bluetooth.BluetoothProfile.getProfileName;
import static android.hardware.devicestate.DeviceState.PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_DOCKED;
import static android.hardware.devicestate.DeviceState.PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_LID_CLOSED;
import static android.hardware.devicestate.DeviceState.PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_LID_OPEN;
import static android.hardware.devicestate.DeviceState.PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_SLATE;

import static com.android.bluetooth.btservice.AdapterSuspendStateMachine.MSG_AUDIO_HFP_ACTIVE;
import static com.android.bluetooth.btservice.AdapterSuspendStateMachine.MSG_AUDIO_HFP_INACTIVE;
import static com.android.bluetooth.btservice.AdapterSuspendStateMachine.MSG_SCREEN_OFF;
import static com.android.bluetooth.btservice.AdapterSuspendStateMachine.MSG_SCREEN_ON;

import static java.util.Objects.requireNonNull;
import static java.util.stream.Collectors.toCollection;

import android.annotation.NonNull;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadset;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothStatusCodes;
import android.bluetooth.IAdapterSuspendCallbacks;
import android.hardware.devicestate.DeviceState;
import android.hardware.devicestate.DeviceStateManager;
import android.os.Handler;
import android.os.Looper;
import android.os.RemoteCallbackList;
import android.os.RemoteException;
import android.util.Log;

import com.android.bluetooth.BluetoothEventLogger;
import com.android.bluetooth.Util;
import com.android.bluetooth.flags.Flags;

import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

public class AdapterSuspend {
    private static final String TAG = Util.BT_PREFIX + AdapterSuspend.class.getSimpleName();

    private static final int DEVICE_STATE_NONE = 0;
    private static final int DEVICE_STATE_DOCKED = 1;
    private static final int DEVICE_STATE_LID_CLOSED = 2;
    private static final int DEVICE_STATE_LID_OPEN = 3;
    private static final int DEVICE_STATE_TABLET = 4;

    // Constants for suspend state sent to other services
    public static final int AWAKE = 0;
    public static final int SHALLOW_SLEEP = 1;
    public static final int DEEP_SLEEP = 2;

    enum SuspendTasks {
        PROFILE_DISCONNECTION,
        ADVERTISEMENT,
        ACL_DISCONNECTION,
    }

    static final String BLUETOOTH_SUSPEND_DISCONNECT_ACL =
            "bluetooth.power.suspend.disconnect_acl.enabled";

    static final String BLUETOOTH_SUSPEND_SCAN_MODE_NONE =
            "bluetooth.power.suspend.scan_mode_none.enabled";

    static final String BLUETOOTH_SUSPEND_STOP_LE_SCAN =
            "bluetooth.power.suspend.stop_le_scan.enabled";

    static final String BLUETOOTH_SUSPEND_PAUSE_ADVERTISEMENT =
            "bluetooth.power.suspend.pause_advertisement.enabled";

    private static final int[] AUDIO_PROFILES = {
        BluetoothProfile.A2DP,
        BluetoothProfile.HEADSET,
        BluetoothProfile.HEARING_AID,
        BluetoothProfile.LE_AUDIO
    };

    private final AdapterService mAdapterService;
    private final AdapterNativeInterface mAdapterNativeInterface;
    private final DeviceStateManager mDeviceStateManager;
    private final AdapterSuspendStateMachine mSuspendStateMachine;
    private final Handler mHandler;
    private final BluetoothEventLogger mWakeLockLogger =
            new BluetoothEventLogger(18, "WakeLock Events");
    private final BluetoothEventLogger mSuspendLogger =
            new BluetoothEventLogger(6, "Suspend Events");

    private final RemoteCallbackList<IAdapterSuspendCallbacks> mAdapterSuspendCallbacks =
            new RemoteCallbackList<>();

    private final boolean mDisconnectAclOnSuspend;
    private final boolean mScanModeNoneOnSuspend;
    private final boolean mStopLeScanOnSuspend;
    private final boolean mPauseAdvertisementOnSuspend;

    private List<BluetoothDevice> mLastActiveAudioDevices = new ArrayList<>();

    private final Map<Integer, Set<BluetoothDevice>> mDisconnectProfileDevices = new HashMap<>();
    private boolean mAllowWakeByHid;
    private EnumSet<SuspendTasks> mDelayedSuspendTasks = EnumSet.noneOf(SuspendTasks.class);

    void hfpAudioStateChanged(BluetoothDevice device, int prevState, int state) {
        if (!Flags.wakelockScoConnOpen()) {
            return;
        }
        mHandler.post(
                () -> {
                    Log.d(
                            TAG,
                            "HFP Audio state changed: "
                                    + device
                                    + ", state="
                                    + state
                                    + ", prevState="
                                    + prevState);
                    if (state == BluetoothHeadset.STATE_AUDIO_CONNECTED) {
                        mSuspendStateMachine.dispatchMessage(MSG_AUDIO_HFP_ACTIVE);
                    } else if (prevState == BluetoothHeadset.STATE_AUDIO_CONNECTED) {
                        mSuspendStateMachine.dispatchMessage(MSG_AUDIO_HFP_INACTIVE);
                    }
                });
    }

    private final DeviceStateManager.DeviceStateCallback mDeviceStateCallback =
            new DeviceStateManager.DeviceStateCallback() {
                @Override
                public void onDeviceStateChanged(@NonNull DeviceState state) {
                    int nextState = DEVICE_STATE_NONE;
                    if (state.hasProperty(PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_DOCKED)) {
                        nextState = DEVICE_STATE_DOCKED;
                    } else if (state.hasProperty(
                            PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_LID_CLOSED)) {
                        nextState = DEVICE_STATE_LID_CLOSED;
                    } else if (state.hasProperty(PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_LID_OPEN)) {
                        nextState = DEVICE_STATE_LID_OPEN;
                    } else if (state.hasProperty(PROPERTY_LAPTOP_HARDWARE_CONFIGURATION_SLATE)) {
                        nextState = DEVICE_STATE_TABLET;
                    } else {
                        Log.w(TAG, "Device state does not have a valid property");
                    }

                    switch (nextState) {
                        case DEVICE_STATE_LID_OPEN -> {
                            Log.d(TAG, "Lid open, screen on");
                            mSuspendStateMachine.setTabletMode(false);
                            mSuspendStateMachine.dispatchMessage(MSG_SCREEN_ON);
                        }
                        case DEVICE_STATE_DOCKED -> mSuspendStateMachine.setTabletMode(false);
                        case DEVICE_STATE_TABLET -> mSuspendStateMachine.setTabletMode(true);
                        case DEVICE_STATE_LID_CLOSED -> {
                            Log.d(TAG, "Lid closed");
                            mSuspendStateMachine.dispatchMessage(
                                    AdapterSuspendStateMachine.MSG_CLOSED);
                        }
                        default -> Log.d(TAG, "Unknown state " + nextState);
                    }
                }
            };

    AdapterSuspend(
            AdapterService adapterService,
            Looper looper,
            DeviceStateManager deviceStateManager,
            boolean disconnectAcl,
            boolean scanModeNone,
            boolean stopLeScan,
            boolean pauseAdvertisement) {
        mAdapterService = requireNonNull(adapterService);
        mAdapterNativeInterface = requireNonNull(adapterService.getNative());
        mDisconnectAclOnSuspend = disconnectAcl;
        mScanModeNoneOnSuspend = scanModeNone;
        mStopLeScanOnSuspend = stopLeScan;
        mPauseAdvertisementOnSuspend = pauseAdvertisement;

        mHandler = new Handler(requireNonNull(looper));
        mSuspendStateMachine = new AdapterSuspendStateMachine(adapterService, this, looper);
        mDeviceStateManager = requireNonNull(deviceStateManager);
        mDeviceStateManager.registerCallback(mHandler::post, mDeviceStateCallback);
    }

    void onDisplayChanged(boolean isScreenOn) {
        mSuspendStateMachine.dispatchMessage(isScreenOn ? MSG_SCREEN_ON : MSG_SCREEN_OFF);
    }

    public boolean isPauseAdvertisementEnabled() {
        return mPauseAdvertisementOnSuspend;
    }

    void aclDisconnected(BluetoothDevice device, int transport) {
        if (!mDelayedSuspendTasks.contains(SuspendTasks.ACL_DISCONNECTION)) {
            return;
        }

        Log.d(TAG, "Device ACL disconnected=" + device);
        Set<RemoteDevices.AclLinkSpec> connectedDevices =
                mAdapterService.getRemoteDevices().getConnectedDevices();
        if (connectedDevices.isEmpty()) {
            onSuspendTaskCompleted(SuspendTasks.ACL_DISCONNECTION);
        } else {
            Log.d(TAG, "Remaining device ACLs to disconnect=" + connectedDevices);
        }
    }

    void profileConnectionStateChanged(
            int profile, BluetoothDevice device, int fromState, int toState) {
        if (!mDisconnectProfileDevices.containsKey(profile)
                || toState != BluetoothProfile.STATE_DISCONNECTED) {
            return;
        }

        Set<BluetoothDevice> devices = mDisconnectProfileDevices.get(profile);
        if (!devices.contains(device)) {
            return;
        }

        Log.d(TAG, "Device disconnected=" + device + ", profile=" + getProfileName(profile));
        devices.remove(device);
        if (devices.isEmpty()) {
            mDisconnectProfileDevices.remove(profile);
            if (mDisconnectProfileDevices.isEmpty()) {
                disconnectAllAcls();
                onSuspendTaskCompleted(SuspendTasks.PROFILE_DISCONNECTION);
            }
        } else {
            Log.d(TAG, "Remaining devices to disconnect=" + devices);
        }
    }

    void cleanup() {
        mDeviceStateManager.unregisterCallback(mDeviceStateCallback);
    }

    BluetoothEventLogger getWakeLockLogger() {
        return mWakeLockLogger;
    }

    void handleSuspend(boolean allowWakeByHid) {
        mSuspendLogger.add("prepare for suspend");

        mDelayedSuspendTasks = EnumSet.noneOf(SuspendTasks.class);
        mAllowWakeByHid = allowWakeByHid;
        if (mScanModeNoneOnSuspend) {
            mAdapterService.setSuspendState(true /* suspend */);
        }

        if (mStopLeScanOnSuspend) {
            final var scanController = mAdapterService.getProfileManager().getScanController();
            if (scanController != null) {
                scanController.post(
                        () -> scanController.onSystemSuspendChanged(true /* suspend */));
            }
        }

        if (mDisconnectAclOnSuspend) {
            mAdapterService
                    .getProfileManager()
                    .getLeAudio()
                    .ifPresent(leAudio -> leAudio.setSystemSuspended(true));
            mAdapterNativeInterface.setSuspendState(true);
            mAdapterNativeInterface.clearEventFilter();
            storeActiveAudioDevices();
            storeDisconnectProfileDevices();

            if (!mDisconnectProfileDevices.isEmpty()) {
                Log.d(TAG, "Disconnect profiles for=" + mDisconnectProfileDevices);
                mDelayedSuspendTasks.add(SuspendTasks.PROFILE_DISCONNECTION);
                disconnectProfiles();
            } else {
                manageHidHostConnection(true);
                disconnectAllAcls();
            }
        }

        if (mPauseAdvertisementOnSuspend) {
            mAdapterService
                    .getProfileManager()
                    .getGatt()
                    .ifPresent(
                            gatt -> {
                                mDelayedSuspendTasks.add(SuspendTasks.ADVERTISEMENT);
                                gatt.getAdvertiseManager().enterSuspend();
                            });
        }

        if (!isSuspendReady()) {
            mWakeLockLogger.add("+bt_suspend_ready");
            mAdapterService.acquireWakeLock("bt_suspend_ready");
        } else {
            notifyAdapterSuspended();
        }
    }

    void handleResume() {
        mSuspendLogger.add("prepare for resume");
        if (mDisconnectAclOnSuspend) {
            mAdapterNativeInterface.setSuspendState(false);
            manageHidHostConnection(false);
            mAdapterService
                    .getProfileManager()
                    .getLeAudio()
                    .ifPresent(leAudio -> leAudio.setSystemSuspended(false));
            for (BluetoothDevice device : mLastActiveAudioDevices) {
                if (!mAdapterService.isAutoConnectAllowed(device)) {
                    Log.i(TAG, "Skip automatic reconnect to=" + device);
                    continue;
                }
                Log.i(TAG, "Reconnect to=" + device);
                mAdapterService.connectAllEnabledProfiles(device);
            }
            mLastActiveAudioDevices.clear();
            if (!mDisconnectProfileDevices.isEmpty()) {
                Log.w(TAG, "Device list to disconnect is not empty=" + mDisconnectProfileDevices);
                mDisconnectProfileDevices.clear();
            }
        }

        if (mStopLeScanOnSuspend) {
            final var scanController = mAdapterService.getProfileManager().getScanController();
            if (scanController != null) {
                scanController.post(
                        () -> scanController.onSystemSuspendChanged(false /* suspend */));
            }
        }

        if (mScanModeNoneOnSuspend) {
            mAdapterService.setSuspendState(false /* suspend */);
        }

        if (mPauseAdvertisementOnSuspend) {
            mAdapterService
                    .getProfileManager()
                    .getGatt()
                    .ifPresent(gatt -> gatt.getAdvertiseManager().exitSuspend());
        }
        notifyAdapterResumed();
    }

    private void storeActiveAudioDevices() {
        // handleSuspend can be called more than once in some condition. If so, we shouldn't store
        // the devices the second time to handle the possibility where they have been disconnected.
        if (!mLastActiveAudioDevices.isEmpty()) {
            Log.d(TAG, "Audio devices are already stored=" + mLastActiveAudioDevices);
            return;
        }

        for (int audioProfile : AUDIO_PROFILES) {
            List<BluetoothDevice> devices = mAdapterService.getActiveDevices(audioProfile);
            // getActiveDevices might return a list containing null elements. Filter them first.
            devices = devices.stream().filter(Objects::nonNull).collect(Collectors.toList());
            if (!devices.isEmpty()) {
                mLastActiveAudioDevices = devices;
                var profileName = getProfileName(audioProfile);
                Log.i(TAG, "Store " + devices + " for reconnection for profile=" + profileName);
                break;
            }
        }
    }

    private boolean isLeTransport(BluetoothDevice dev) {
        return mAdapterService
                .getProfileManager()
                .getHidHost()
                .map(s -> s.getPreferredTransport(dev) == BluetoothDevice.TRANSPORT_LE)
                .orElse(false);
    }

    private void storeDisconnectProfileDevice(int profile) {
        Log.i(TAG, "Disconnect devices for profile=" + getProfileName(profile));
        Set<BluetoothDevice> devices =
                mAdapterService.getConnectedDevicesForProfile(profile).stream()
                        .filter(Objects::nonNull)
                        .collect(toCollection(HashSet::new));

        // For HID, we only care about LE devices
        if (profile == BluetoothProfile.HID_HOST) {
            devices.removeIf(device -> !isLeTransport(device));
        }

        if (!devices.isEmpty()) {
            mDisconnectProfileDevices.put(profile, devices);
        }
    }

    private void storeDisconnectProfileDevices() {
        if (!mDisconnectProfileDevices.isEmpty()) {
            Log.w(TAG, "Disconnect devices have been stored=" + mDisconnectProfileDevices);
            return;
        }

        storeDisconnectProfileDevice(BluetoothProfile.HEARING_AID);
        storeDisconnectProfileDevice(BluetoothProfile.HID_HOST);
    }

    /**
     * This function is to update the state of Bluetooth wakelock and send message to state machine.
     */
    void updateWakeLockState(boolean enabled) {
        Log.d(TAG, "Wakelock state=" + enabled);
        if (enabled) {
            mSuspendStateMachine.dispatchMessage(AdapterSuspendStateMachine.MSG_WAKELOCK_ACQUIRED);
        } else {
            mSuspendStateMachine.dispatchMessage(AdapterSuspendStateMachine.MSG_WAKELOCK_RELEASED);
        }
    }

    private void disconnectProfiles() {
        disconnectAsha();
        manageHidHostConnection(true);
    }

    private void disconnectAsha() {
        Set<BluetoothDevice> devices =
                mDisconnectProfileDevices.getOrDefault(
                        BluetoothProfile.HEARING_AID, Collections.emptySet());
        Log.d(TAG, "Disconnect ASHA for=" + devices);
        for (BluetoothDevice device : devices) {
            if (Flags.addNewLocalDisconnectReason()) {
                mAdapterService.disconnectAllEnabledProfiles(
                        device, BluetoothStatusCodes.ERROR_DISCONNECT_REASON_ADAPTER_SUSPEND);
            } else {
                mAdapterService.disconnectAllEnabledProfiles(device, BluetoothStatusCodes.SUCCESS);
            }
        }
    }

    private void onSuspendTaskCompleted(SuspendTasks task) {
        if (isSuspendReady()) {
            Log.w(TAG, "Task " + task + " is completed after wakelock was released");
            return;
        }
        if (!mDelayedSuspendTasks.contains(task)) {
            Log.w(TAG, "Task " + task + " is not scheduled");
            return;
        }

        mDelayedSuspendTasks.remove(task);
        Log.v(TAG, "Suspend remaining tasks=" + mDelayedSuspendTasks);
        if (isSuspendReady()) {
            Log.i(TAG, "suspend ready");
            mWakeLockLogger.add("-bt_suspend_ready");
            mAdapterService.releaseWakeLock("bt_suspend_ready");
            notifyAdapterSuspended();
        }
    }

    private void disconnectAllAcls() {
        Set<RemoteDevices.AclLinkSpec> connectedDevices =
                mAdapterService.getRemoteDevices().getConnectedDevices();
        if (!connectedDevices.isEmpty()) {
            Log.i(TAG, "disconnect acls for devices: " + connectedDevices);
            mDelayedSuspendTasks.add(SuspendTasks.ACL_DISCONNECTION);
            mAdapterNativeInterface.disconnectAllAcls();
        }
    }

    private void manageHidHostConnection(boolean suspending) {
        if (suspending) {
            Log.i(TAG, "Configure allow wake by HID " + mAllowWakeByHid);
            int suspendState = mAllowWakeByHid ? SHALLOW_SLEEP : DEEP_SLEEP;
            mAdapterService
                    .getProfileManager()
                    .getHidHost()
                    .ifPresent(profile -> profile.onSuspendStateChange(suspendState));
            if (mAllowWakeByHid) {
                mAdapterNativeInterface.allowWakeByHid();
            }
        } else {
            mAdapterService
                    .getProfileManager()
                    .getHidHost()
                    .ifPresent(profile -> profile.onSuspendStateChange(AWAKE));
            mAdapterNativeInterface.clearEventFilter();
        }
    }

    /**
     * Called by the advertising thread to notify that it has finished the preparation for suspend.
     */
    public void advertiseSuspendReady() {
        if (Util.isInstrumentationTestMode()) {
            onSuspendTaskCompleted(SuspendTasks.ADVERTISEMENT);
            return;
        }

        mHandler.post(() -> onSuspendTaskCompleted(SuspendTasks.ADVERTISEMENT));
    }

    private boolean isSuspendReady() {
        return mDelayedSuspendTasks.isEmpty();
    }

    /**
     * Registers a callback to receive notifications when the adapter suspends or resumes.
     *
     * @param callbacks the suspend callbacks binder object to register
     * @return true if the callback was registered successfully, false otherwise
     */
    public boolean registerForAdapterSuspendCallbacks(IAdapterSuspendCallbacks callbacks) {
        if (!Flags.poweredOffFindingCallbacks()) {
            return false;
        }
        Log.d(TAG, "registerForAdapterSuspendCallbacks");
        return mAdapterSuspendCallbacks.register(callbacks);
    }

    /**
     * Unregisters a previously registered callback for adapter suspend and resume notifications.
     *
     * @param callbacks the suspend callbacks binder object to unregister
     * @return true if the callback was unregistered successfully, false otherwise
     */
    public boolean unregisterForAdapterSuspendCallbacks(IAdapterSuspendCallbacks callbacks) {
        if (!Flags.poweredOffFindingCallbacks()) {
            return false;
        }
        Log.d(TAG, "unregisterForAdapterSuspendCallbacks");
        return mAdapterSuspendCallbacks.unregister(callbacks);
    }

    private void notifyAdapterSuspended() {
        if (!Flags.poweredOffFindingCallbacks()) {
            return;
        }
        int n = mAdapterSuspendCallbacks.beginBroadcast();
        for (int i = 0; i < n; i++) {
            try {
                mAdapterSuspendCallbacks.getBroadcastItem(i).adapterSuspended();
            } catch (RemoteException e) {
                Log.e(TAG, "Failed to call adapterSuspended callback", e);
            }
        }
        mAdapterSuspendCallbacks.finishBroadcast();
    }

    private void notifyAdapterResumed() {
        if (!Flags.poweredOffFindingCallbacks()) {
            return;
        }
        int n = mAdapterSuspendCallbacks.beginBroadcast();
        for (int i = 0; i < n; i++) {
            try {
                mAdapterSuspendCallbacks.getBroadcastItem(i).adapterResumed();
            } catch (RemoteException e) {
                Log.e(TAG, "Failed to call adapterResumed callback", e);
            }
        }
        mAdapterSuspendCallbacks.finishBroadcast();
    }

    protected void dump(FileDescriptor fd, PrintWriter writer, String[] args) {
        writer.println(TAG);
        writer.println("  Disconnect ACL on suspend=" + mDisconnectAclOnSuspend);
        writer.println("  Set scan mode to none on suspend=" + mScanModeNoneOnSuspend);
        writer.println("  Stop Le scan on suspend=" + mStopLeScanOnSuspend);
        writer.println("  Pause advertisement on suspend=" + mPauseAdvertisementOnSuspend);
        writer.println();

        StringBuilder sb = new StringBuilder();
        mWakeLockLogger.dump(sb);
        mSuspendLogger.dump(sb);
        writer.println(sb);

        mSuspendStateMachine.dump(fd, writer, args);
    }
}
