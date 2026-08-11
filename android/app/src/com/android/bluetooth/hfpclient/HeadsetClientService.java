/*
 * Copyright (c) 2014 The Android Open Source Project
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

package com.android.bluetooth.hfpclient;

import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static java.util.Objects.requireNonNull;
import static java.util.Objects.requireNonNullElseGet;

import android.annotation.Nullable;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClient;
import android.bluetooth.BluetoothHeadsetClient.NetworkServiceState;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothSinkAudioPolicy;
import android.bluetooth.BluetoothStatusCodes;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.media.AudioManager;
import android.os.BatteryManager;
import android.os.HandlerThread;
import android.os.SystemProperties;
import android.sysprop.BluetoothProperties;
import android.util.Log;

import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.call_audio.sink.BluetoothCallingConnectionService;
import com.android.bluetooth.call_audio.sink.CallAudioServer;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.profile.ConnectableProfile;
import com.android.internal.annotations.GuardedBy;
import com.android.internal.annotations.VisibleForTesting;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Provides Bluetooth Headset Client (HF Role) profile. */
public class HeadsetClientService extends ConnectableProfile {
    private static final String TAG = HeadsetClientService.class.getSimpleName();

    @VisibleForTesting static final int MAX_HFP_SCO_VOICE_CALL_VOLUME = 15; // HFP 1.5 spec.
    @VisibleForTesting static final int MIN_HFP_SCO_VOICE_CALL_VOLUME = 1; // HFP 1.5 spec.

    // Maximum number of devices we can try connecting to in one session
    private static final int MAX_STATE_MACHINES_POSSIBLE = 100;

    private final CallAudioServer mCallAudioServer;

    // This is also used as a lock for shared data in {@link HeadsetClientService}
    @GuardedBy("mStateMachineMap")
    private final HashMap<BluetoothDevice, HeadsetClientStateMachine> mStateMachineMap =
            new HashMap<>();

    private final HandlerThread mSmThread;
    private final AudioManager mAudioManager;
    private final HeadsetClientNativeInterface mNativeInterface;
    private final BatteryManager mBatteryManager;
    private final int mMaxAmVcVol;
    private final int mMinAmVcVol;

    private int mLastBatteryLevel = -1;

    public static boolean isEnabled() {
        return BluetoothProperties.isProfileHfpHfEnabled().orElse(false);
    }

    // ---------------------------------------------------------------------------------------------
    // Lifecycle Functions
    // ---------------------------------------------------------------------------------------------

    public HeadsetClientService(AdapterService adapterService) {
        this(adapterService, null);
    }

    @VisibleForTesting
    HeadsetClientService(
            AdapterService adapterService, HeadsetClientNativeInterface nativeInterface) {
        super(BluetoothProfile.HEADSET_CLIENT, adapterService);

        if (Flags.callAudioServer()) {
            mCallAudioServer = requireNonNull(adapterService.getCallAudioServer().orElse(null));
        } else {
            mCallAudioServer = null;
        }

        mAudioManager = requireNonNull(obtainSystemService(AudioManager.class));
        mMaxAmVcVol = mAudioManager.getStreamMaxVolume(AudioManager.STREAM_VOICE_CALL);
        mMinAmVcVol = mAudioManager.getStreamMinVolume(AudioManager.STREAM_VOICE_CALL);

        mNativeInterface =
                requireNonNullElseGet(
                        nativeInterface,
                        () -> new HeadsetClientNativeInterface(adapterService, this));
        mNativeInterface.initialize();

        mBatteryManager = obtainSystemService(BatteryManager.class);

        // start AudioManager in a known state
        mAudioManager.setHfpEnabled(false);

        synchronized (mStateMachineMap) {
            mStateMachineMap.clear();
        }

        IntentFilter filter = new IntentFilter();
        filter.addAction(AudioManager.ACTION_VOLUME_CHANGED);
        filter.addAction(AudioManager.ACTION_MICROPHONE_MUTE_CHANGED);
        filter.addAction(Intent.ACTION_BATTERY_CHANGED);
        filter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        registerReceiver(mBroadcastReceiver, filter);

        // Start the BluetoothCallingConnectionService to create connection with telecom when HFP
        // connection is available on non-wearable device.
        if (!Flags.callAudioServer() && !Util.isWatch(getAdapterService())) {
            Intent startIntent = new Intent(this, BluetoothCallingConnectionService.class);
            startService(startIntent);
        }

        // Create the thread on which all State Machines will run
        mSmThread = new HandlerThread("HeadsetClient.SM");
        mSmThread.start();
    }

    @Override
    public void cleanup() {
        Log.i(TAG, "cleanup()");

        synchronized (HeadsetClientService.class) {
            // Stop the BluetoothCallingConnectionService for non-wearables devices.
            if (!Flags.callAudioServer() && !Util.isWatch(getAdapterService())) {
                Intent stopIntent = new Intent(this, BluetoothCallingConnectionService.class);
                getAdapterService().stopService(stopIntent);
            }
        }

        unregisterReceiver(mBroadcastReceiver);

        synchronized (mStateMachineMap) {
            for (HeadsetClientStateMachine sm : mStateMachineMap.values()) {
                sm.doQuit();
            }
            mStateMachineMap.clear();
        }

        // Stop the handler thread
        mSmThread.quit();

        mNativeInterface.cleanup();
    }

    // ---------------------------------------------------------------------------------------------
    // HFP HF Binder
    // ---------------------------------------------------------------------------------------------

    @Override
    protected IProfileServiceBinder initBinder() {
        return new HeadsetClientServiceBinder(this);
    }

    // ---------------------------------------------------------------------------------------------
    // Connection Interfaces
    // ---------------------------------------------------------------------------------------------

    @Override
    public boolean connect(BluetoothDevice device) {
        Log.d(TAG, "connect " + device);
        if (getConnectionPolicy(device) == CONNECTION_POLICY_FORBIDDEN) {
            Log.w(
                    TAG,
                    "Connection not allowed: <"
                            + device.getAddress()
                            + "> is CONNECTION_POLICY_FORBIDDEN");
            return false;
        }
        HeadsetClientStateMachine sm = getStateMachine(device, true);
        if (sm == null) {
            Log.e(TAG, "Cannot allocate SM for device " + device);
            return false;
        }

        sm.connect();
        return true;
    }

    /**
     * Disconnects hfp client for the remote bluetooth device
     *
     * @param device is the device with which we are attempting to disconnect the profile
     * @return true if hfp client profile successfully disconnected, false otherwise
     */
    @Override
    public boolean disconnect(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }

        sm.disconnect();
        return true;
    }

    /**
     * @return A list of connected {@link BluetoothDevice}.
     */
    public List<BluetoothDevice> getConnectedDevices() {
        List<BluetoothDevice> connectedDevices = new ArrayList<>();
        synchronized (mStateMachineMap) {
            for (var entry : mStateMachineMap.entrySet()) {
                BluetoothDevice device = entry.getKey();
                HeadsetClientStateMachine sm = entry.getValue();
                if (sm != null && sm.getConnectionState() == STATE_CONNECTED) {
                    connectedDevices.add(device);
                }
            }
            return connectedDevices;
        }
    }

    List<BluetoothDevice> getDevicesMatchingConnectionStates(int[] states) {
        List<BluetoothDevice> devices = new ArrayList<>();
        synchronized (mStateMachineMap) {
            for (var entry : mStateMachineMap.entrySet()) {
                BluetoothDevice device = entry.getKey();
                HeadsetClientStateMachine sm = entry.getValue();
                for (int state : states) {
                    if (sm != null && sm.getConnectionState() == state) {
                        devices.add(device);
                    }
                }
            }
        }
        return devices;
    }

    /**
     * Get the current connection state of the profile
     *
     * @param device is the remote bluetooth device
     * @return {@link BluetoothProfile#STATE_DISCONNECTED} if this profile is disconnected, {@link
     *     BluetoothProfile#STATE_CONNECTING} if this profile is being connected, {@link
     *     BluetoothProfile#STATE_CONNECTED} if this profile is connected, or {@link
     *     BluetoothProfile#STATE_DISCONNECTING} if this profile is being disconnected
     */
    @Override
    public int getConnectionState(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm != null) {
            return sm.getConnectionState();
        }
        return STATE_DISCONNECTED;
    }

    /**
     * Set connection policy of the profile and connects it if connectionPolicy is {@link
     * BluetoothProfile#CONNECTION_POLICY_ALLOWED} or disconnects if connectionPolicy is {@link
     * BluetoothProfile#CONNECTION_POLICY_FORBIDDEN}
     *
     * <p>The device should already be paired. Connection policy can be one of: {@link
     * BluetoothProfile#CONNECTION_POLICY_ALLOWED}, {@link
     * BluetoothProfile#CONNECTION_POLICY_FORBIDDEN}, {@link
     * BluetoothProfile#CONNECTION_POLICY_UNKNOWN}
     *
     * @param device Paired bluetooth device
     * @param connectionPolicy is the connection policy to set to for this profile
     * @return true if connectionPolicy is set, false on error
     */
    @Override
    public boolean setConnectionPolicy(BluetoothDevice device, int connectionPolicy) {
        Log.d(TAG, "Saved connectionPolicy " + device + " = " + connectionPolicy);

        getAdapterService().setProfileConnectionPolicy(device, getProfileId(), connectionPolicy);

        if (connectionPolicy == CONNECTION_POLICY_ALLOWED) {
            connect(device);
        } else if (connectionPolicy == CONNECTION_POLICY_FORBIDDEN) {
            disconnect(device);
        }
        return true;
    }

    // ---------------------------------------------------------------------------------------------
    // Device State and Features Interfaces
    // ---------------------------------------------------------------------------------------------

    @Nullable
    NetworkServiceState getNetworkServiceState(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            return null;
        }
        return sm.getNetworkServiceState();
    }

    @Nullable
    String getSubscriberInfo(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            return null;
        }
        return sm.getSubscriberInfo();
    }

    int getRemoteBatteryLevel(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            return 0;
        }
        return sm.getRemoteBatteryLevel();
    }

    Set<Integer> getCurrentAgFeatures(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return Collections.emptySet();
        }
        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED) {
            return Collections.emptySet();
        }
        return sm.getCurrentAgFeatures();
    }

    // ---------------------------------------------------------------------------------------------
    // Audio State Interfaces
    // ---------------------------------------------------------------------------------------------

    /**
     * Gets audio state of the connection with {@code device}.
     *
     * <p>Can be one of {@link STATE_AUDIO_CONNECTED}, {@link STATE_AUDIO_CONNECTING}, or {@link
     * STATE_AUDIO_DISCONNECTED}.
     */
    int getAudioState(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED;
        }

        return sm.getAudioState();
    }

    boolean connectAudio(BluetoothDevice device) {
        Log.i(TAG, "connectAudio: device=" + device + ", " + Util.getUidPidString());
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        if (sm.getConnectionState() != STATE_CONNECTED) {
            return false;
        }
        if (sm.getAudioState() == BluetoothHeadsetClient.STATE_AUDIO_CONNECTED) {
            return false;
        }
        sm.connectAudio();
        return true;
    }

    boolean disconnectAudio(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        if (sm.getAudioState() != BluetoothHeadsetClient.STATE_AUDIO_CONNECTED) {
            return false;
        }
        sm.disconnectAudio();
        return true;
    }

    // Check if any of the state machines have routed the SCO audio stream.
    boolean isScoRouted() {
        synchronized (mStateMachineMap) {
            for (Map.Entry<BluetoothDevice, HeadsetClientStateMachine> entry :
                    mStateMachineMap.entrySet()) {
                if (entry.getValue() != null) {
                    int audioState = entry.getValue().getAudioState();
                    if (audioState == BluetoothHeadsetClient.STATE_AUDIO_CONNECTED) {
                        Log.d(
                                TAG,
                                "Device "
                                        + entry.getKey()
                                        + " audio state "
                                        + audioState
                                        + " Connected");
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------------
    // Audio Policy Interfaces
    // ---------------------------------------------------------------------------------------------

    void setAudioRouteAllowed(BluetoothDevice device, boolean allowed) {
        Log.i(
                TAG,
                "setAudioRouteAllowed: device="
                        + device
                        + ", allowed="
                        + allowed
                        + ", "
                        + Util.getUidPidString());
        synchronized (mStateMachineMap) {
            HeadsetClientStateMachine sm = mStateMachineMap.get(device);
            if (sm != null) {
                sm.setLegacyAudioRouteAllowed(allowed);
            }
        }
    }

    boolean getAudioRouteAllowed(BluetoothDevice device) {
        synchronized (mStateMachineMap) {
            HeadsetClientStateMachine sm = mStateMachineMap.get(device);
            if (sm != null) {
                return sm.getLegacyAudioRouteAllowed();
            }
        }
        return false;
    }

    /**
     * sends the {@link BluetoothSinkAudioPolicy} object to the state machine of the corresponding
     * device to store and send to the remote device using Android specific AT commands.
     *
     * @param device for whom the policies to be set
     * @param policies to be set policies
     */
    public void setAudioPolicy(BluetoothDevice device, BluetoothSinkAudioPolicy policies) {
        Log.i(
                TAG,
                "setAudioPolicy: device="
                        + device
                        + ", "
                        + policies.toString()
                        + ", "
                        + Util.getUidPidString());
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm != null) {
            sm.setAudioPolicy(policies);
        }
    }

    /**
     * gets the audio policy feature support status for the corresponding device.
     *
     * @param device for whom the policies to be set
     * @return int support status
     */
    public int getAudioPolicyRemoteSupported(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm != null) {
            return sm.getAudioPolicyRemoteSupported();
        }
        return BluetoothStatusCodes.FEATURE_NOT_CONFIGURED;
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Interfaces
    // ---------------------------------------------------------------------------------------------

    boolean acceptCall(BluetoothDevice device, int policy) {
        /* Phone calls from a single device are supported, hang up any calls on the other phone */
        synchronized (mStateMachineMap) {
            for (Map.Entry<BluetoothDevice, HeadsetClientStateMachine> entry :
                    mStateMachineMap.entrySet()) {
                if (entry.getValue() == null || entry.getKey().equals(device)) {
                    continue;
                }

                int connectionState = entry.getValue().getConnectionState();
                Log.d(
                        TAG,
                        "Accepting a call on device "
                                + device
                                + ". Possibly disconnecting on "
                                + entry.getValue());
                if (connectionState == STATE_CONNECTED) {
                    entry.getValue().terminateCall(/* uuid= */ null);
                }
            }
        }

        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED) {
            return false;
        }
        sm.acceptCall(policy);
        return true;
    }

    boolean holdCall(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }
        sm.holdCall();
        return true;
    }

    boolean rejectCall(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }

        sm.rejectCall();
        return true;
    }

    boolean terminateCall(BluetoothDevice device, UUID uuid) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }

        sm.terminateCall(uuid);
        return true;
    }

    boolean enterPrivateMode(BluetoothDevice device, int callIndex) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }

        sm.enterPrivateMode(callIndex);
        return true;
    }

    public HfpClientCall dial(BluetoothDevice device, String number) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return null;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return null;
        }

        // Some platform does not support three way calling (ex: watch)
        final boolean support_three_way_calling =
                SystemProperties.getBoolean(
                        "bluetooth.headset_client.three_way_calling.enabled", true);
        if (!support_three_way_calling && !getCurrentCalls(device).isEmpty()) {
            Log.e(TAG, "dial(" + device + "): Line is busy, reject dialing");
            return null;
        }

        return sm.dial(number);
    }

    // TODO(Flags.callAudioServer): Remove this function
    public boolean conference(BluetoothDevice device, UUID uuid1, UUID uuid2) {
        if (device == null || uuid1 == null || uuid2 == null) {
            Log.w(
                    TAG,
                    ("conference(device="
                                    + device
                                    + ", uuid1="
                                    + uuid1
                                    + ", uuid2="
                                    + uuid2
                                    + "): ")
                            + "cannot conference, null parameter");
            return false;
        }

        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(
                    TAG,
                    ("conference(device="
                                    + device
                                    + ", uuid1="
                                    + uuid1
                                    + ", uuid2="
                                    + uuid2
                                    + "): ")
                            + ("SM does not exist for device=" + device));
            return false;
        }

        sm.conference(uuid1, uuid2);
        return true;
    }

    boolean sendDTMF(BluetoothDevice device, byte code) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }

        sm.sendDtmf(code);
        return true;
    }

    public List<HfpClientCall> getCurrentCalls(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return Collections.emptyList();
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED) {
            return Collections.emptyList();
        }
        return sm.getCurrentCalls();
    }

    public List<HfpClientConferenceCall> getCurrentConferenceCalls(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return Collections.emptyList();
        }
        HfpClientConferenceCall conference = sm.getCurrentConferenceCall();
        if (conference == null) {
            return Collections.emptyList();
        }
        return List.of(conference);
    }

    boolean explicitCallTransfer(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED && connectionState != STATE_CONNECTING) {
            return false;
        }

        sm.transferCall();
        return true;
    }

    // ---------------------------------------------------------------------------------------------
    // Bluetooth Voice Recognition Activation (BVRA) Interfaces
    // ---------------------------------------------------------------------------------------------

    boolean startVoiceRecognition(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }
        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED) {
            return false;
        }
        sm.startVoiceRecognition();
        return true;
    }

    boolean stopVoiceRecognition(BluetoothDevice device) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }
        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED) {
            return false;
        }
        sm.stopVoiceRecognition();
        return true;
    }

    // ---------------------------------------------------------------------------------------------
    // Vendor AT Command Interfaces
    // ---------------------------------------------------------------------------------------------

    boolean sendVendorAtCommand(BluetoothDevice device, int vendorId, String atCommand) {
        HeadsetClientStateMachine sm = getStateMachine(device);
        if (sm == null) {
            Log.e(TAG, "SM does not exist for device " + device);
            return false;
        }

        int connectionState = sm.getConnectionState();
        if (connectionState != STATE_CONNECTED) {
            return false;
        }

        sm.sendVendorAtCommand(vendorId, atCommand);
        return true;
    }

    // ---------------------------------------------------------------------------------------------
    // Battery and Volume Management
    // ---------------------------------------------------------------------------------------------

    private final BroadcastReceiver mBroadcastReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();

                    // We handle the volume changes for Voice calls here since HFP audio volume
                    // control does not go through audio manager (audio mixer). see
                    // ({@link HeadsetClientStateMachine#SET_SPEAKER_VOLUME} in
                    // {@link HeadsetClientStateMachine} for details.
                    if (action.equals(AudioManager.ACTION_VOLUME_CHANGED)) {
                        Log.d(
                                TAG,
                                "Volume changed for stream: "
                                        + intent.getIntExtra(
                                                AudioManager.EXTRA_VOLUME_STREAM_TYPE, -1));
                        int streamType =
                                intent.getIntExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, -1);
                        if (streamType == AudioManager.STREAM_VOICE_CALL) {
                            int streamValue =
                                    intent.getIntExtra(AudioManager.EXTRA_VOLUME_STREAM_VALUE, -1);
                            int hfVol = amToHfVol(streamValue);
                            Log.d(
                                    TAG,
                                    "Setting volume to audio manager: "
                                            + streamValue
                                            + " hands free: "
                                            + hfVol);
                            mAudioManager.setHfpVolume(hfVol);
                            synchronized (mStateMachineMap) {
                                for (HeadsetClientStateMachine sm : mStateMachineMap.values()) {
                                    if (sm != null) {
                                        sm.onVolumeChanged(streamValue);
                                    }
                                }
                            }
                        }
                    } else if (action.equals(AudioManager.ACTION_MICROPHONE_MUTE_CHANGED)) {
                        boolean isMuted = mAudioManager.isMicrophoneMute();
                        synchronized (mStateMachineMap) {
                            for (HeadsetClientStateMachine sm : mStateMachineMap.values()) {
                                if (sm != null) {
                                    sm.onMicrophoneMuteChanged(isMuted);
                                }
                            }
                        }
                    } else if (action.equals(Intent.ACTION_BATTERY_CHANGED)) {
                        int batteryLevel = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, 0);

                        if (batteryLevel == mLastBatteryLevel) {
                            return;
                        }
                        mLastBatteryLevel = batteryLevel;

                        Log.d(
                                TAG,
                                "Send battery level update BIEV(2," + batteryLevel + ") command");
                        synchronized (mStateMachineMap) {
                            for (HeadsetClientStateMachine sm : mStateMachineMap.values()) {
                                if (sm != null) {
                                    sm.onBatteryLevelChanged(batteryLevel);
                                }
                            }
                        }
                    }
                }
            };

    int hfToAmVol(int hfVol) {
        int amRange = mMaxAmVcVol - mMinAmVcVol;
        int hfRange = MAX_HFP_SCO_VOICE_CALL_VOLUME - MIN_HFP_SCO_VOICE_CALL_VOLUME;
        int amVol =
                (int)
                                Math.round(
                                        (hfVol - MIN_HFP_SCO_VOICE_CALL_VOLUME)
                                                * ((double) amRange / hfRange))
                        + mMinAmVcVol;
        Log.d(TAG, "HF -> AM " + hfVol + " " + amVol);
        return amVol;
    }

    int amToHfVol(int amVol) {
        int amRange = (mMaxAmVcVol > mMinAmVcVol) ? (mMaxAmVcVol - mMinAmVcVol) : 1;
        int hfRange = MAX_HFP_SCO_VOICE_CALL_VOLUME - MIN_HFP_SCO_VOICE_CALL_VOLUME;
        int hfVol =
                (int) Math.round((amVol - mMinAmVcVol) * ((double) hfRange / amRange))
                        + MIN_HFP_SCO_VOICE_CALL_VOLUME;
        Log.d(TAG, "AM -> HF " + amVol + " " + hfVol);
        return hfVol;
    }

    protected void updateBatteryLevel() {
        int batteryLevel = mBatteryManager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
        synchronized (mStateMachineMap) {
            for (HeadsetClientStateMachine sm : mStateMachineMap.values()) {
                if (sm != null) {
                    sm.onBatteryLevelChanged(batteryLevel);
                }
            }
        }
    }

    void handleBatteryLevelChanged(BluetoothDevice device, int batteryLevel) {
        getAdapterService().getRemoteDevices().handleAgBatteryLevelChanged(device, batteryLevel);
    }

    // ---------------------------------------------------------------------------------------------
    // Messages From Native
    // ---------------------------------------------------------------------------------------------

    void messageFromNative(StackEvent stackEvent) {
        requireNonNull(stackEvent.device);

        HeadsetClientStateMachine sm =
                getStateMachine(stackEvent.device, isConnectionEvent(stackEvent));
        if (sm == null) {
            throw new IllegalStateException(
                    "State machine not found for stack event: " + stackEvent);
        }
        sm.onStackEvent(stackEvent);
    }

    private static boolean isConnectionEvent(StackEvent stackEvent) {
        if (stackEvent.type == StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED) {
            if ((stackEvent.valueInt == HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING)
                    || (stackEvent.valueInt
                            == HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED)) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------------
    // State Machine Management
    // ---------------------------------------------------------------------------------------------

    // For testing
    protected Map<BluetoothDevice, HeadsetClientStateMachine> getStateMachineMap() {
        synchronized (mStateMachineMap) {
            return mStateMachineMap;
        }
    }

    private HeadsetClientStateMachine getStateMachine(BluetoothDevice device) {
        return getStateMachine(device, false);
    }

    private HeadsetClientStateMachine getStateMachine(
            BluetoothDevice device, boolean isConnectionEvent) {
        if (device == null) {
            Log.e(TAG, "getStateMachine failed: Device cannot be null");
            return null;
        }

        HeadsetClientStateMachine sm;
        synchronized (mStateMachineMap) {
            sm = mStateMachineMap.get(device);
        }

        if (sm != null) {
            Log.d(TAG, "Found SM for device " + device);
        } else if (isConnectionEvent) {
            // The only time a new state machine should be created when none was found is for
            // connection events.
            sm = allocateStateMachine(device);
            if (sm == null) {
                Log.e(TAG, "SM could not be allocated for device " + device);
            }
        }
        return sm;
    }

    private HeadsetClientStateMachine allocateStateMachine(BluetoothDevice device) {
        if (device == null) {
            Log.e(TAG, "allocateStateMachine failed: Device cannot be null");
            return null;
        }

        if (!isAvailable()) {
            // Preconditions: {@code setHeadsetClientService(this)} is the last thing {@code start}
            // does, and {@code setHeadsetClientService(null)} is (one of) the first thing
            // {@code stop does}.
            Log.e(
                    TAG,
                    "Cannot allocate SM if service has begun stopping or has not completed"
                            + " startup.");
            return null;
        }

        synchronized (mStateMachineMap) {
            HeadsetClientStateMachine sm = mStateMachineMap.get(device);
            if (sm != null) {
                Log.d(TAG, "allocateStateMachine: SM already exists for device " + device);
                return sm;
            }

            // There is a possibility of a DOS attack if someone populates here with a lot of fake
            // BluetoothAddresses. If it so happens instead of blowing up we can at least put a
            // limit on how long the attack would survive
            if (mStateMachineMap.keySet().size() > MAX_STATE_MACHINES_POSSIBLE) {
                Log.e(
                        TAG,
                        "Max state machines reached, possible DOS attack "
                                + MAX_STATE_MACHINES_POSSIBLE);
                return null;
            }

            // Allocate a new SM
            Log.d(TAG, "Creating a new state machine");
            sm =
                    new HeadsetClientStateMachine(
                            device,
                            getAdapterService(),
                            this,
                            mCallAudioServer,
                            getAdapterService().getProfileManager().getHeadset(),
                            mSmThread.getLooper(),
                            mNativeInterface);
            mStateMachineMap.put(device, sm);
            return sm;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities and Debug
    // ---------------------------------------------------------------------------------------------

    @Override
    public void dump(StringBuilder sb) {
        super.dump(sb);
        synchronized (mStateMachineMap) {
            for (HeadsetClientStateMachine sm : mStateMachineMap.values()) {
                if (sm != null) {
                    sm.dump(sb);
                }
            }

            if (!Flags.callAudioServer()) {
                sb.append("\n");
                BluetoothCallingConnectionService.dump(sb);
            }
        }
    }
}
