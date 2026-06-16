/*
 * Copyright (C) 2021 The Android Open Source Project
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

package com.android.bluetooth.a2dpsink;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothDevice;

import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.profile.NativeInterface;

public class A2dpSinkNativeInterface extends NativeInterface<A2dpSinkNativeCallback> {

    private final AdapterService mAdapterService;

    // match up with btav_audio_state_t enum of bt_av.h
    static final int AUDIO_STATE_REMOTE_SUSPEND = 0;
    static final int AUDIO_STATE_STOPPED = 1;
    static final int AUDIO_STATE_STARTED = 2;

    // Match up with btif_a2dp_sink_focus_state_t focus states from btif_a2dp_sink.h
    static final int STATE_FOCUS_LOST = 0;
    static final int STATE_FOCUS_GRANTED = 1;

    A2dpSinkNativeInterface(A2dpSinkNativeCallback nativeCallback, AdapterService adapterService) {
        super(requireNonNull(nativeCallback));
        mAdapterService = adapterService;
    }

    /**
     * Initializes the native interface and sets the max number of connected devices
     *
     * @param maxConnectedAudioDevices The maximum number of devices that can be connected at once
     */
    public void init(int maxConnectedAudioDevices) {
        initNative(maxConnectedAudioDevices);
    }

    @Override
    public void cleanup() {
        cleanupNative();
    }

    /**
     * Initiates an A2DP connection to a remote device.
     *
     * @param device the remote device
     * @return true on success, otherwise false.
     */
    public boolean connectA2dpSink(BluetoothDevice device) {
        return connectA2dpNative(mAdapterService.getByteBrEdrAddress(device));
    }

    /**
     * Disconnects A2DP from a remote device.
     *
     * @param device the remote device
     * @return true on success, otherwise false.
     */
    public boolean disconnectA2dpSink(BluetoothDevice device) {
        return disconnectA2dpNative(mAdapterService.getByteBrEdrAddress(device));
    }

    /**
     * Set a BluetoothDevice as the active device
     *
     * <p>The active device is the only one that will receive passthrough commands and the only one
     * that will have its audio decoded.
     *
     * <p>Sending null for the active device will make no device active.
     *
     * @return True if the active device request has been scheduled
     */
    public boolean setActiveDevice(BluetoothDevice device) {
        // Translate to byte address for JNI. Use an all 0 MAC for no active device
        byte[] address = null;
        if (device != null) {
            address = mAdapterService.getByteBrEdrAddress(device);
        } else {
            address = Util.getBytesFromAddress("00:00:00:00:00:00");
        }
        return setActiveDeviceNative(address);
    }

    /** Inform A2DP decoder of the current audio focus */
    public void informAudioFocusState(int focusGranted) {
        informAudioFocusStateNative(focusGranted);
    }

    /** Inform A2DP decoder the desired audio gain */
    public void informAudioTrackGain(float gain) {
        informAudioTrackGainNative(gain);
    }

    /**
     * Set connection policy for a device.
     *
     * @param device the remote device
     * @param connectionPolicy the connection policy to set
     * @return true on success, otherwise false.
     */
    public boolean setConnectionPolicy(BluetoothDevice device, int connectionPolicy) {
        return setConnectionPolicyNative(
                mAdapterService.getByteBrEdrAddress(device), connectionPolicy);
    }

    public static String audioStateToString(int state) {
        return switch (state) {
            case A2dpSinkNativeInterface.AUDIO_STATE_STARTED -> "AUDIO_STATE_STARTED";
            case A2dpSinkNativeInterface.AUDIO_STATE_STOPPED -> "AUDIO_STATE_STOPPED";
            case A2dpSinkNativeInterface.AUDIO_STATE_REMOTE_SUSPEND -> "AUDIO_STATE_REMOTE_SUSPEND";
            default -> "UNKNOWN (" + state + ")";
        };
    }

    // Native methods that call into the JNI interface
    private native void initNative(int maxConnectedAudioDevices);

    private native void cleanupNative();

    private native boolean connectA2dpNative(byte[] address);

    private native boolean disconnectA2dpNative(byte[] address);

    private native boolean setActiveDeviceNative(byte[] address);

    private native void informAudioFocusStateNative(int focusGranted);

    private native void informAudioTrackGainNative(float gain);

    private native boolean setConnectionPolicyNative(byte[] address, int connectionPolicy);
}
