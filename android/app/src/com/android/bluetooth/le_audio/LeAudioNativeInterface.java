/*
 * Copyright 2020 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

/*
 * Defines the native interface that is used by state machine/service to
 * send or receive messages from the native stack. This file is registered
 * for the native methods in the corresponding JNI C++ file.
 */

package com.android.bluetooth.le_audio;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothLeAudioCodecConfig;
import android.util.Log;

import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.internal.annotations.VisibleForTesting;

import java.util.Arrays;

/** LeAudio Native Interface to/from JNI. */
public class LeAudioNativeInterface {
    private static final String TAG = LeAudioNativeInterface.class.getSimpleName();

    private final AdapterService mAdapterService;
    private final LeAudioService mService;

    LeAudioNativeInterface(AdapterService adapterService, LeAudioService service) {
        mAdapterService = requireNonNull(adapterService);
        mService = requireNonNull(service);
    }

    private static byte[] getByteAddress(BluetoothDevice device) {
        if (device == null) {
            return Util.getBytesFromAddress("00:00:00:00:00:00");
        }
        return Util.getBytesFromAddress(device.getAddress());
    }

    private BluetoothDevice getDevice(byte[] address) {
        return mAdapterService.getRemoteDevice(Util.getAddressStringFromByte(address));
    }

    // Callbacks from the native stack back into the Java framework.
    // All callbacks are routed via the Service which will disambiguate which
    // state machine the message should be routed to.
    private void onInitialized() {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_NATIVE_INITIALIZED);

        Log.v(TAG, "onInitialized: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onConnectionStateChanged(int state, byte[] address) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = getDevice(address);
        event.valueInt1 = state;

        Log.v(TAG, "onConnectionStateChanged: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onGroupStatus(int groupId, int groupStatus) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_GROUP_STATUS_CHANGED);
        event.valueInt1 = groupId;
        event.valueInt2 = groupStatus;

        Log.v(TAG, "onGroupStatus: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onGroupNodeStatus(byte[] address, int groupId, int nodeStatus) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_GROUP_NODE_STATUS_CHANGED);
        event.valueInt1 = groupId;
        event.valueInt2 = nodeStatus;
        event.device = getDevice(address);

        Log.v(TAG, "onGroupNodeStatus: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onAudioConf(
            int direction,
            int groupId,
            int sinkAudioLocation,
            int sourceAudioLocation,
            int availableContexts) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_AUDIO_CONF_CHANGED);
        event.valueInt1 = direction;
        event.valueInt2 = groupId;
        event.valueInt3 = sinkAudioLocation;
        event.valueInt4 = sourceAudioLocation;
        event.valueInt5 = availableContexts;

        Log.v(TAG, "onAudioConf: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onSinkAudioLocationAvailable(byte[] address, int sinkAudioLocation) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_SINK_AUDIO_LOCATION_AVAILABLE);
        event.device = getDevice(address);
        event.valueInt1 = sinkAudioLocation;

        Log.v(TAG, "onSinkAudioLocationAvailable: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onAudioLocalCodecCapabilities(
            BluetoothLeAudioCodecConfig[] localInputCodecCapabilities,
            BluetoothLeAudioCodecConfig[] localOutputCodecCapabilities) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(
                        LeAudioStackEvent.EVENT_TYPE_AUDIO_LOCAL_CODEC_CONFIG_CAPA_CHANGED);

        event.valueCodecList1 = Arrays.asList(localInputCodecCapabilities);
        event.valueCodecList2 = Arrays.asList(localOutputCodecCapabilities);

        Log.v(TAG, "onAudioLocalCodecCapabilities: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onAudioGroupCurrentCodecConf(
            int groupId,
            BluetoothLeAudioCodecConfig inputCodecConfig,
            BluetoothLeAudioCodecConfig outputCodecConfig) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(
                        LeAudioStackEvent.EVENT_TYPE_AUDIO_GROUP_CURRENT_CODEC_CONFIG_CHANGED);

        event.valueInt1 = groupId;
        event.valueCodec1 = inputCodecConfig;
        event.valueCodec2 = outputCodecConfig;

        Log.v(TAG, "onAudioGroupCurrentCodecConf: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onAudioGroupSelectableCodecConf(
            int groupId,
            BluetoothLeAudioCodecConfig[] inputSelectableCodecConfig,
            BluetoothLeAudioCodecConfig[] outputSelectableCodecConfig) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(
                        LeAudioStackEvent.EVENT_TYPE_AUDIO_GROUP_SELECTABLE_CODEC_CONFIG_CHANGED);

        event.valueInt1 = groupId;
        event.valueCodecList1 = Arrays.asList(inputSelectableCodecConfig);
        event.valueCodecList2 = Arrays.asList(outputSelectableCodecConfig);

        Log.v(TAG, "onAudioGroupSelectableCodecConf: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onHealthBasedRecommendationAction(byte[] address, int action) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_HEALTH_BASED_DEV_RECOMMENDATION);
        event.device = getDevice(address);
        event.valueInt1 = action;

        Log.v(TAG, "onHealthBasedRecommendationAction: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onHealthBasedGroupRecommendationAction(int groupId, int action) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(
                        LeAudioStackEvent.EVENT_TYPE_HEALTH_BASED_GROUP_RECOMMENDATION);
        event.valueInt1 = groupId;
        event.valueInt2 = action;

        Log.v(TAG, "onHealthBasedGroupRecommendationAction: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onUnicastMonitorModeStatus(int direction, int status) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_UNICAST_MONITOR_MODE_STATUS);
        event.valueInt1 = direction;
        event.valueInt2 = status;

        Log.v(TAG, "onUnicastMonitorModeStatus: " + event);
        mService.messageFromNative(event);
    }

    @VisibleForTesting
    void onGroupStreamStatus(int groupId, int groupStreamStatus) {
        LeAudioStackEvent event =
                new LeAudioStackEvent(LeAudioStackEvent.EVENT_TYPE_GROUP_STREAM_STATUS_CHANGED);
        event.valueInt1 = groupId;
        event.valueInt2 = groupStreamStatus;

        Log.v(TAG, "onGroupStreamStatus: " + event);
        mService.messageFromNative(event);
    }

    /**
     * Initializes the native interface.
     *
     * <p>priorities to configure.
     */
    void init(BluetoothLeAudioCodecConfig[] codecConfigOffloading) {
        initNative(codecConfigOffloading);
    }

    /** Cleanup the native interface. */
    void cleanup() {
        cleanupNative();
    }

    /**
     * Initiates LeAudio connection to a remote device.
     *
     * @param device the remote device
     * @return true on success, otherwise false.
     */
    boolean connectLeAudio(BluetoothDevice device) {
        return connectLeAudioNative(getByteAddress(device));
    }

    /**
     * Disconnects LeAudio from a remote device.
     *
     * @param device the remote device
     * @return true on success, otherwise false.
     */
    boolean disconnectLeAudio(BluetoothDevice device) {
        return disconnectLeAudioNative(getByteAddress(device));
    }

    /**
     * Enable/Disable LeAudio for the group.
     *
     * @param device the remote device
     * @param enabled true if enabled, false to disabled
     * @return true on success, otherwise false.
     */
    boolean setEnableState(BluetoothDevice device, boolean enabled) {
        return setEnableStateNative(getByteAddress(device), enabled);
    }

    /**
     * Add new Node into a group.
     *
     * @param groupId group identifier
     * @param device remote device
     */
    boolean groupAddNode(int groupId, BluetoothDevice device) {
        return groupAddNodeNative(groupId, getByteAddress(device));
    }

    /**
     * Add new Node into a group.
     *
     * @param groupId group identifier
     * @param device remote device
     */
    boolean groupRemoveNode(int groupId, BluetoothDevice device) {
        return groupRemoveNodeNative(groupId, getByteAddress(device));
    }

    /**
     * Set active group.
     *
     * @param groupId group ID to set as active
     */
    void groupSetActive(int groupId) {
        groupSetActiveNative(groupId);
    }

    /**
     * Set codec config preference.
     *
     * @param groupId group ID for the preference
     * @param inputCodecConfig input codec configuration
     * @param outputCodecConfig output codec configuration
     */
    void setCodecConfigPreference(
            int groupId,
            BluetoothLeAudioCodecConfig inputCodecConfig,
            BluetoothLeAudioCodecConfig outputCodecConfig) {
        setCodecConfigPreferenceNative(groupId, inputCodecConfig, outputCodecConfig);
    }

    /**
     * Set content control id (Ccid) along with context type.
     *
     * @param ccid content control id
     * @param contextType assigned contextType
     */
    void setCcidInformation(int ccid, int contextType) {
        Log.v(TAG, "setCcidInformation ccid: " + ccid + " context type: " + contextType);
        setCcidInformationNative(ccid, contextType);
    }

    /**
     * Set in call call flag.
     *
     * @param inCall true when device in call (any state), false otherwise
     */
    void setInCall(boolean inCall) {
        Log.v(TAG, "setInCall inCall: " + inCall);
        setInCallNative(inCall);
    }

    /**
     * Set allowlist flag
     *
     * @param device the remote device to check
     */
    void setAllowlistFlag(BluetoothDevice device, boolean allowed) {
        Log.v(TAG, "setAllowlistFlag: " + allowed + " for " + device);
        setAllowlistFlagNative(getByteAddress(device), allowed);
    }

    /**
     * Set unicast monitor mode flag.
     *
     * @param direction direction for which monitor mode should be used
     * @param enable true when LE Audio device should be listening for streaming status on direction
     *     stream. false otherwise
     */
    void setUnicastMonitorMode(int direction, boolean enable) {
        Log.v(TAG, "setUnicastMonitorMode enable: " + enable + ", direction : " + direction);
        setUnicastMonitorModeNative(direction, enable);
    }

    /**
     * Sends the audio preferences for the groupId to the native stack.
     *
     * @param groupId is the groupId corresponding to the preferences
     * @param isOutputPreferenceLeAudio whether LEA is preferred for OUTPUT_ONLY
     * @param isDuplexPreferenceLeAudio whether LEA is preferred for DUPLEX
     */
    void sendAudioProfilePreferences(
            int groupId, boolean isOutputPreferenceLeAudio, boolean isDuplexPreferenceLeAudio) {
        Log.v(
                TAG,
                "sendAudioProfilePreferences groupId="
                        + groupId
                        + ", isOutputPreferenceLeAudio="
                        + isOutputPreferenceLeAudio
                        + ", isDuplexPreferenceLeAudio="
                        + isDuplexPreferenceLeAudio);
        sendAudioProfilePreferencesNative(
                groupId, isOutputPreferenceLeAudio, isDuplexPreferenceLeAudio);
    }

    /**
     * Set allowed context which should be considered while Audio Framework would request streaming.
     *
     * @param groupId is the groupId corresponding to the allowed context
     * @param sinkContextTypes sink context types that would be allowed to stream
     * @param sourceContextTypes source context types that would be allowed to stream
     */
    void setGroupAllowedContextMask(int groupId, int sinkContextTypes, int sourceContextTypes) {
        Log.v(
                TAG,
                "setGroupAllowedContextMask groupId="
                        + groupId
                        + ", sinkContextTypes="
                        + sinkContextTypes
                        + ", sourceContextTypes="
                        + sourceContextTypes);
        setGroupAllowedContextMaskNative(groupId, sinkContextTypes, sourceContextTypes);
    }

    /**
     * Confirms that the group is active.
     *
     * <p>This method should be called after the group has been set as active to confirm the
     * activation.
     *
     * @param groupId is the groupId that is being confirmed as active
     */
    void groupConfirmActive(int groupId) {
        Log.v(TAG, "groupConfirmActive groupId =" + groupId);
        groupConfirmActiveNative(groupId);
    }

    /**
     * Sets the in game flag. *
     *
     * @param inGame A boolean value indicating whether the game is playing ({@code true}) or not
     *     ({@code false}).
     */
    void setInGame(boolean inGame, boolean isBackground) {
        Log.v(TAG, "setInGame inGame=" + inGame + ", isBackground=" + isBackground);
        setInGameNative(inGame, isBackground);
    }

    void setInVoiceAssistant(boolean inVoiceAssistant) {
        Log.v(TAG, "setInVoiceAssistant inVoiceAssistant=" + inVoiceAssistant);
        setInVoiceAssistantNative(inVoiceAssistant);
    }

    // Native methods that call into the JNI interface
    private native void initNative(BluetoothLeAudioCodecConfig[] codecConfigOffloading);

    private native void cleanupNative();

    private native boolean connectLeAudioNative(byte[] address);

    private native boolean disconnectLeAudioNative(byte[] address);

    private native boolean setEnableStateNative(byte[] address, boolean enabled);

    private native boolean groupAddNodeNative(int groupId, byte[] address);

    private native boolean groupRemoveNodeNative(int groupId, byte[] address);

    private native void groupSetActiveNative(int groupId);

    private native void setCodecConfigPreferenceNative(
            int groupId,
            BluetoothLeAudioCodecConfig inputCodecConfig,
            BluetoothLeAudioCodecConfig outputCodecConfig);

    private native void setCcidInformationNative(int ccid, int contextType);

    private native void setInCallNative(boolean inCall);

    private native void setAllowlistFlagNative(byte[] address, boolean allowed);

    private native void setUnicastMonitorModeNative(int direction, boolean enable);

    private native void confirmUnicastStreamRequestNative();

    /*package*/
    private native void sendAudioProfilePreferencesNative(
            int groupId, boolean isOutputPreferenceLeAudio, boolean isDuplexPreferenceLeAudio);

    private native void setGroupAllowedContextMaskNative(
            int groupId, int sinkContextTypes, int sourceContextTypes);

    private native void groupConfirmActiveNative(int groupId);

    private native void setInGameNative(boolean inGame, boolean isBackground);

    private native void setInVoiceAssistantNative(boolean inVoiceAssistant);
}
