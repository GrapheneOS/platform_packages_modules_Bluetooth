/*
 * Copyright (C) 2019 The Android Open Source Project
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

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothProfile;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.os.Message;
import android.util.Log;

import com.android.bluetooth.Util;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The silence device manager controls silence mode for A2DP, HFP, and AVRCP.
 *
 * <p>1) If an active device (for A2DP or HFP) enters silence mode, the active device for that
 * profile will be set to null. 2) If a device exits silence mode while the A2DP or HFP active
 * device is null, the device will be set as the active device for that profile. 3) If a device is
 * disconnected, it exits silence mode. 4) If a device is set as the active device for A2DP or HFP,
 * while silence mode is enabled, then the device will exit silence mode. 5) If a device is in
 * silence mode, AVRCP position change event and HFP AG indicators will be disabled. 6) If a device
 * is not connected with A2DP or HFP, it cannot enter silence mode.
 */
public class SilenceDeviceManager {
    private static final String TAG = Util.BT_PREFIX + SilenceDeviceManager.class.getSimpleName();

    private final AdapterService mAdapterService;
    private final Handler mHandler;

    private final Map<BluetoothDevice, Boolean> mSilenceDevices = new HashMap<>();
    private final List<BluetoothDevice> mA2dpConnectedDevices = new ArrayList<>();
    private final List<BluetoothDevice> mHfpConnectedDevices = new ArrayList<>();

    private static final int MSG_SILENCE_DEVICE_STATE_CHANGED = 1;
    private static final int MSG_A2DP_CONNECTION_STATE_CHANGED = 10;
    private static final int MSG_HFP_CONNECTION_STATE_CHANGED = 11;
    private static final int MSG_A2DP_ACTIVE_DEVICE_CHANGED = 20;
    private static final int MSG_HFP_ACTIVE_DEVICE_CHANGED = 21;
    private static final int ENABLE_SILENCE = 0;
    private static final int DISABLE_SILENCE = 1;

    /**
     * Called when active state of audio profiles changed
     *
     * @param profile The Bluetooth profile of which active state changed
     * @param device The device currently activated. {@code null} if no device is active
     */
    public void profileActiveDeviceChanged(int profile, BluetoothDevice device) {
        switch (profile) {
            case BluetoothProfile.A2DP ->
                    mHandler.obtainMessage(MSG_A2DP_ACTIVE_DEVICE_CHANGED, device).sendToTarget();
            case BluetoothProfile.HEADSET ->
                    mHandler.obtainMessage(MSG_HFP_ACTIVE_DEVICE_CHANGED, device).sendToTarget();
            default -> {}
        }
    }

    /**
     * Called when A2DP connection state changed by A2dpService
     *
     * @param device The device of which connection state was changed
     * @param fromState The previous connection state of the device
     * @param toState The new connection state of the device
     */
    public void a2dpConnectionStateChanged(BluetoothDevice device, int fromState, int toState) {
        mHandler.obtainMessage(MSG_A2DP_CONNECTION_STATE_CHANGED, fromState, toState, device)
                .sendToTarget();
    }

    /**
     * Called when HFP connection state changed by HeadsetService
     *
     * @param device The device of which connection state was changed
     * @param fromState The previous connection state of the device
     * @param toState The new connection state of the device
     */
    public void hfpConnectionStateChanged(BluetoothDevice device, int fromState, int toState) {
        mHandler.obtainMessage(MSG_HFP_CONNECTION_STATE_CHANGED, fromState, toState, device)
                .sendToTarget();
    }

    class SilenceDeviceManagerHandler extends Handler {

        SilenceDeviceManagerHandler(Looper looper) {
            super(looper);
        }

        @Override
        public void handleMessage(Message msg) {
            Log.d(TAG, "handleMessage: " + msg.what);
            switch (msg.what) {
                case MSG_SILENCE_DEVICE_STATE_CHANGED -> {
                    BluetoothDevice device = (BluetoothDevice) msg.obj;
                    boolean state = (msg.arg1 == ENABLE_SILENCE);
                    handleSilenceDeviceStateChanged(device, state);
                }

                case MSG_A2DP_CONNECTION_STATE_CHANGED -> {
                    BluetoothDevice device = (BluetoothDevice) msg.obj;
                    int prevState = msg.arg1;
                    int nextState = msg.arg2;

                    if (nextState == STATE_CONNECTED) {
                        // enter connected state
                        addConnectedDevice(device, BluetoothProfile.A2DP);
                        if (!mSilenceDevices.containsKey(device)) {
                            mSilenceDevices.put(device, false);
                        }
                    } else if (prevState == STATE_CONNECTED) {
                        // exiting from connected state
                        removeConnectedDevice(device, BluetoothProfile.A2DP);
                        if (!isBluetoothAudioConnected(device)) {
                            handleSilenceDeviceStateChanged(device, false);
                            mSilenceDevices.remove(device);
                        }
                    }
                }

                case MSG_HFP_CONNECTION_STATE_CHANGED -> {
                    BluetoothDevice bluetoothDevice = (BluetoothDevice) msg.obj;
                    int prev = msg.arg1;
                    int next = msg.arg2;

                    if (next == STATE_CONNECTED) {
                        // enter connected state
                        addConnectedDevice(bluetoothDevice, BluetoothProfile.HEADSET);
                        if (!mSilenceDevices.containsKey(bluetoothDevice)) {
                            mSilenceDevices.put(bluetoothDevice, false);
                        }
                    } else if (prev == STATE_CONNECTED) {
                        // exiting from connected state
                        removeConnectedDevice(bluetoothDevice, BluetoothProfile.HEADSET);
                        if (!isBluetoothAudioConnected(bluetoothDevice)) {
                            handleSilenceDeviceStateChanged(bluetoothDevice, false);
                            mSilenceDevices.remove(bluetoothDevice);
                        }
                    }
                }

                case MSG_A2DP_ACTIVE_DEVICE_CHANGED -> {
                    BluetoothDevice a2dpActiveDevice = (BluetoothDevice) msg.obj;
                    if (getSilenceMode(a2dpActiveDevice)) {
                        // Resume the device from silence mode.
                        setSilenceMode(a2dpActiveDevice, false);
                    }
                }

                case MSG_HFP_ACTIVE_DEVICE_CHANGED -> {
                    BluetoothDevice hfpActiveDevice = (BluetoothDevice) msg.obj;
                    if (getSilenceMode(hfpActiveDevice)) {
                        // Resume the device from silence mode.
                        setSilenceMode(hfpActiveDevice, false);
                    }
                }

                default -> Log.e(TAG, "Unknown message: " + msg.what);
            }
        }
    }

    SilenceDeviceManager(AdapterService service, Looper looper) {
        mAdapterService = service;
        mHandler = new SilenceDeviceManagerHandler(looper);
    }

    void cleanup() {
        Log.i(TAG, "cleanup()");
        mSilenceDevices.clear();
    }

    boolean setSilenceMode(BluetoothDevice device, boolean silence) {
        Log.d(TAG, "setSilenceMode: " + device + ", " + silence);
        mHandler.obtainMessage(
                        MSG_SILENCE_DEVICE_STATE_CHANGED,
                        silence ? ENABLE_SILENCE : DISABLE_SILENCE,
                        0,
                        device)
                .sendToTarget();
        return true;
    }

    void handleSilenceDeviceStateChanged(BluetoothDevice device, boolean state) {
        boolean oldState = getSilenceMode(device);
        if (oldState == state) {
            return;
        }
        if (!isBluetoothAudioConnected(device)) {
            if (oldState) {
                // Device is disconnected, resume all silenced profiles.
                state = false;
            } else {
                Log.d(TAG, "Device is not connected to any Bluetooth audio.");
                return;
            }
        }
        final var stateFinal = state;
        mSilenceDevices.replace(device, stateFinal);

        mAdapterService
                .getProfileManager()
                .getA2dp()
                .ifPresent(a2dp -> a2dp.setSilenceMode(device, stateFinal));
        mAdapterService
                .getProfileManager()
                .getHeadset()
                .ifPresent(headset -> headset.setSilenceMode(device, stateFinal));

        Log.i(TAG, "Silence mode change " + device + ": " + oldState + " -> " + stateFinal);
        broadcastSilenceStateChange(device);
    }

    private void broadcastSilenceStateChange(BluetoothDevice device) {
        Intent intent = new Intent(BluetoothDevice.ACTION_SILENCE_MODE_CHANGED);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        mAdapterService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    boolean getSilenceMode(BluetoothDevice device) {
        boolean state = false;
        if (mSilenceDevices.containsKey(device)) {
            state = mSilenceDevices.get(device);
        }
        return state;
    }

    private void addConnectedDevice(BluetoothDevice device, int profile) {
        Log.d(
                TAG,
                "addConnectedDevice: "
                        + device
                        + ", profile:"
                        + BluetoothProfile.getProfileName(profile));
        switch (profile) {
            case BluetoothProfile.A2DP -> {
                if (!mA2dpConnectedDevices.contains(device)) {
                    mA2dpConnectedDevices.add(device);
                }
            }
            case BluetoothProfile.HEADSET -> {
                if (!mHfpConnectedDevices.contains(device)) {
                    mHfpConnectedDevices.add(device);
                }
            }
            default -> {} // Nothing to do
        }
    }

    private void removeConnectedDevice(BluetoothDevice device, int profile) {
        Log.d(
                TAG,
                "removeConnectedDevice: "
                        + device
                        + ", profile:"
                        + BluetoothProfile.getProfileName(profile));
        switch (profile) {
            case BluetoothProfile.A2DP -> {
                if (mA2dpConnectedDevices.contains(device)) {
                    mA2dpConnectedDevices.remove(device);
                }
            }
            case BluetoothProfile.HEADSET -> {
                if (mHfpConnectedDevices.contains(device)) {
                    mHfpConnectedDevices.remove(device);
                }
            }
            default -> {} // Nothing to do
        }
    }

    private boolean isBluetoothAudioConnected(BluetoothDevice device) {
        return (mA2dpConnectedDevices.contains(device) || mHfpConnectedDevices.contains(device));
    }

    protected void dump(StringBuilder sb) {
        sb.append("SilenceDeviceManager:\n");
        sb.append("  Address            | Is silenced?\n");
        for (BluetoothDevice device : mSilenceDevices.keySet()) {
            sb.append("  ")
                    .append(device)
                    .append("  | ")
                    .append(getSilenceMode(device))
                    .append("\n");
        }
    }
}
