/*
 * Copyright (C) 2016 The Android Open Source Project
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

package com.android.bluetooth.avrcpcontroller;

import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static java.util.Objects.requireNonNull;
import static java.util.Objects.requireNonNullElseGet;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothProfile;
import android.content.Intent;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemProperties;
import android.support.v4.media.MediaBrowserCompat.MediaItem;
import android.sysprop.BluetoothProperties;
import android.util.Log;

import com.android.bluetooth.BluetoothPrefs;
import com.android.bluetooth.Util;
import com.android.bluetooth.avrcpcontroller.AvrcpControllerNativeInterface.RemoteFeatures;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.media_audio.sink.BluetoothMediaBrowserService;
import com.android.bluetooth.media_audio.sink.BluetoothMediaBrowserService.BrowseResult;
import com.android.bluetooth.media_audio.sink.MediaAudioServer;
import com.android.bluetooth.profile.ProfileService;
import com.android.internal.annotations.VisibleForTesting;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Provides Bluetooth AVRCP Controller profile, as a service in the Bluetooth application. */
public class AvrcpControllerService extends ProfileService {
    private static final String TAG = AvrcpControllerService.class.getSimpleName();

    static final int MAXIMUM_CONNECTED_DEVICES = 5;

    /** Owned Components */
    private static final String ON_ERROR_SETTINGS_ACTIVITY =
            BluetoothPrefs.class.getCanonicalName();

    private static final String COVER_ART_PROVIDER = AvrcpCoverArtProvider.class.getCanonicalName();

    /* Folder/Media Item scopes.
     * Keep in sync with AVRCP 1.6 sec. 6.10.1
     */
    public static final byte BROWSE_SCOPE_PLAYER_LIST = 0x00;
    public static final byte BROWSE_SCOPE_VFS = 0x01;
    public static final byte BROWSE_SCOPE_SEARCH = 0x02;
    public static final byte BROWSE_SCOPE_NOW_PLAYING = 0x03;

    /* Folder navigation directions
     * This is borrowed from AVRCP 1.6 spec and must be kept with same values
     */
    public static final byte FOLDER_NAVIGATION_DIRECTION_UP = 0x00;
    public static final byte FOLDER_NAVIGATION_DIRECTION_DOWN = 0x01;

    /*
     * KeyCoded for Pass Through Commands
     */
    public static final int PASS_THRU_CMD_ID_PLAY = 0x44;
    public static final int PASS_THRU_CMD_ID_PAUSE = 0x46;
    public static final int PASS_THRU_CMD_ID_VOL_UP = 0x41;
    public static final int PASS_THRU_CMD_ID_VOL_DOWN = 0x42;
    public static final int PASS_THRU_CMD_ID_STOP = 0x45;
    public static final int PASS_THRU_CMD_ID_FF = 0x49;
    public static final int PASS_THRU_CMD_ID_REWIND = 0x48;
    public static final int PASS_THRU_CMD_ID_FORWARD = 0x4B;
    public static final int PASS_THRU_CMD_ID_BACKWARD = 0x4C;

    /* Key State Variables */
    public static final int KEY_STATE_PRESSED = 0;
    public static final int KEY_STATE_RELEASED = 1;

    /* Active Device State Variables */
    public static final int DEVICE_STATE_INACTIVE = 0;
    public static final int DEVICE_STATE_ACTIVE = 1;

    private static final String COVERT_ART_ENABLED_PROPERTY =
            "bluetooth.avrcp.controller.coverart.enabled";

    private final Object mActiveDeviceLock = new Object();

    private MediaAudioServer mMediaAudioServer;

    private final AvrcpControllerNativeInterface mNativeInterface;
    private final AvrcpCoverArtManager mCoverArtManager;
    private final boolean mCoverArtEnabled;

    private final BrowseTree mBrowseTree;

    @VisibleForTesting
    final Map<BluetoothDevice, AvrcpControllerStateMachine> mDeviceStateMap =
            new ConcurrentHashMap<>();

    private BluetoothDevice mActiveDevice = null;

    // ---------------------------------------------------------------------------------------------
    // Lifecycle
    // ---------------------------------------------------------------------------------------------

    public static boolean isEnabled() {
        return BluetoothProperties.isProfileAvrcpControllerEnabled().orElse(false);
    }

    public AvrcpControllerService(AdapterService adapterService) {
        this(adapterService, null);
    }

    @VisibleForTesting
    public AvrcpControllerService(
            AdapterService adapterService, AvrcpControllerNativeInterface nativeInterface) {
        super(BluetoothProfile.AVRCP_CONTROLLER, adapterService);

        if (Flags.mediaAudioServer()) {
            mMediaAudioServer = requireNonNull(adapterService.getMediaAudioServer().orElse(null));
        }

        mNativeInterface =
                requireNonNullElseGet(
                        nativeInterface,
                        () -> new AvrcpControllerNativeInterface(getAdapterService(), this));
        mNativeInterface.init();

        setComponentAvailable(ON_ERROR_SETTINGS_ACTIVITY, true);
        mCoverArtEnabled = SystemProperties.getBoolean(COVERT_ART_ENABLED_PROPERTY, true);
        if (mCoverArtEnabled) {
            setComponentAvailable(COVER_ART_PROVIDER, true);
            mCoverArtManager =
                    new AvrcpCoverArtManager(
                            getAdapterService(), this, new ImageDownloadCallback());
        } else {
            mCoverArtManager = null;
        }

        mBrowseTree = new BrowseTree(getAdapterService(), null);

        // Start the media browser service.
        Intent startIntent = new Intent(this, BluetoothMediaBrowserService.class);
        startService(startIntent);
    }

    @Override
    public synchronized void cleanup() {
        Log.i(TAG, "cleanup()");

        setActiveDevice(null);
        Intent stopIntent = new Intent(this, BluetoothMediaBrowserService.class);
        stopService(stopIntent);
        for (AvrcpControllerStateMachine stateMachine : mDeviceStateMap.values()) {
            stateMachine.quitNow();
        }
        mDeviceStateMap.clear();

        if (mCoverArtManager != null) {
            mCoverArtManager.cleanup();
            setComponentAvailable(COVER_ART_PROVIDER, false);
        }
        setComponentAvailable(ON_ERROR_SETTINGS_ACTIVITY, false);
        mNativeInterface.cleanup();
    }

    // ---------------------------------------------------------------------------------------------
    // State Machine Management
    // ---------------------------------------------------------------------------------------------

    protected AvrcpControllerStateMachine getStateMachine(BluetoothDevice device) {
        if (device == null) {
            return null;
        }
        return mDeviceStateMap.get(device);
    }

    protected AvrcpControllerStateMachine getOrCreateStateMachine(BluetoothDevice device) {
        HandlerThread thread = new HandlerThread("AvrcpControllerStateMachine");
        thread.start();
        Looper looper = thread.getLooper();

        AvrcpControllerStateMachine newStateMachine =
                new AvrcpControllerStateMachine(
                        getAdapterService(),
                        this,
                        mMediaAudioServer,
                        device,
                        mNativeInterface,
                        looper);
        AvrcpControllerStateMachine existingStateMachine =
                mDeviceStateMap.putIfAbsent(device, newStateMachine);
        // Given null is not a valid value in our map, ConcurrentHashMap will return null if the
        // key was absent and our new value was added. We should then start and return it. Else
        // we quit the new one so we don't leak a thread
        if (existingStateMachine == null) {
            newStateMachine.start();
            return newStateMachine;
        } else {
            // If you try to quit a StateMachine that hasn't been constructed yet, the StateMachine
            // spits out an NPE trying to read a state stack array that only gets made on start().
            // We can just quit the thread made explicitly
            newStateMachine.getHandler().getLooper().quit();
        }
        return existingStateMachine;
    }

    /** Remove state machine from device map once it is no longer needed. */
    void removeStateMachine(AvrcpControllerStateMachine stateMachine) {
        if (stateMachine == null) {
            return;
        }
        BluetoothDevice device = stateMachine.getDevice();
        synchronized (mActiveDeviceLock) {
            if (device.equals(getActiveDevice())) {
                setActiveDevice(null);
            }
        }
        mDeviceStateMap.remove(stateMachine.getDevice());
        stateMachine.quitNow();
    }

    // ---------------------------------------------------------------------------------------------
    // Active Device Management
    // ---------------------------------------------------------------------------------------------

    /** Get the current active device */
    public BluetoothDevice getActiveDevice() {
        if (Flags.mediaAudioServer()) {
            Log.d(TAG, "getActiveDevice(): Not available");
            return null;
        }

        synchronized (mActiveDeviceLock) {
            return mActiveDevice;
        }
    }

    /** Set the current active device, notify devices of activity status */
    @VisibleForTesting
    boolean setActiveDevice(BluetoothDevice device) {
        Log.d(TAG, "setActiveDevice(device=" + device + ")");

        if (Flags.mediaAudioServer()) {
            Log.d(TAG, "setActiveDevice(device=" + device + "): Not available");
            return false;
        }

        final var a2dpSink = getAdapterService().getA2dpSinkService();
        if (a2dpSink.isEmpty()) {
            Log.w(TAG, "setActiveDevice(device=" + device + "): A2DP Sink not available");
            return false;
        }

        final BluetoothDevice currentActiveDevice = getActiveDevice();
        if ((device == null && currentActiveDevice == null)
                || (device != null && device.equals(currentActiveDevice))) {
            return true;
        }

        // Try and update the active device
        synchronized (mActiveDeviceLock) {
            if (a2dpSink.get().setActiveDevice(device)) {
                mActiveDevice = device;

                // Pause the old active device
                if (currentActiveDevice != null) {
                    AvrcpControllerStateMachine oldStateMachine =
                            getStateMachine(currentActiveDevice);
                    if (oldStateMachine != null) {
                        oldStateMachine.setDeviceState(DEVICE_STATE_INACTIVE);
                    }
                }

                AvrcpControllerStateMachine stateMachine = getStateMachine(device);
                if (stateMachine != null) {
                    stateMachine.setDeviceState(DEVICE_STATE_ACTIVE);
                } else {
                    BluetoothMediaBrowserService.reset();
                }
                return true;
            }
        }

        Log.w(TAG, "setActiveDevice(device=" + device + "): A2DP Sink request failed");
        return false;
    }

    // ---------------------------------------------------------------------------------------------
    // Browse Command Management
    // ---------------------------------------------------------------------------------------------

    BrowseTree getBrowseTree() {
        return mBrowseTree;
    }

    @VisibleForTesting
    void refreshContents(BrowseTree.BrowseNode node) {
        BluetoothDevice device = node.getDevice();
        if (device == null) {
            return;
        }
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.requestContents(node);
        }
    }

    /**
     * Get a List of MediaItems that are children of the specified media Id
     *
     * @param parentMediaId The player or folder to get the contents of
     * @return List of Children if available, an empty list if there are none, or null if a search
     *     must be performed.
     */
    public synchronized BrowseResult getContents(String parentMediaId) {
        Log.d(TAG, "getContents(" + parentMediaId + ")");

        BrowseTree.BrowseNode requestedNode = mBrowseTree.findBrowseNodeByID(parentMediaId);
        if (requestedNode == null) {
            for (AvrcpControllerStateMachine stateMachine : mDeviceStateMap.values()) {
                requestedNode = stateMachine.findNode(parentMediaId);
                if (requestedNode != null) {
                    break;
                }
            }
        }

        // If we don't find a node in the tree then do not have any way to browse for the contents.
        // Return an empty list instead.
        if (requestedNode == null) {
            Log.e(TAG, "getContents(" + parentMediaId + "): Failed to find node");
            return new BrowseResult(new ArrayList<>(0), BrowseResult.ERROR_MEDIA_ID_INVALID);
        }
        Log.d(
                TAG,
                ("getContents(" + parentMediaId + "): ")
                        + ("node=" + requestedNode)
                        + (", device=" + requestedNode.getDevice()));
        if (parentMediaId.equals(BrowseTree.ROOT) && requestedNode.getChildrenCount() == 0) {
            return new BrowseResult(null, BrowseResult.NO_DEVICE_CONNECTED);
        }
        // If we found a node and it belongs to a device then go ahead and make it active
        BluetoothDevice device = requestedNode.getDevice();
        if (device != null) {
            setActiveDevice(device);
        }

        List<MediaItem> contents = requestedNode.getContents();

        if (!requestedNode.isCached()) {
            Log.d(TAG, "getContents(" + parentMediaId + "): node download pending");
            refreshContents(requestedNode);
            /* Ongoing downloads can have partial results and we want to make sure they get sent
             * to the client. If a download gets kicked off as a result of this request, the
             * contents will be null until the first results arrive.
             */
            return new BrowseResult(contents, BrowseResult.DOWNLOAD_PENDING);
        }
        Log.d(
                TAG,
                "getContents("
                        + parentMediaId
                        + "): return node, contents="
                        + requestedNode.getContents());
        return new BrowseResult(contents, BrowseResult.SUCCESS);
    }

    void playItem(String parentMediaId) {
        Log.d(TAG, "playItem(" + parentMediaId + ")");
        // Check if the requestedNode is a player rather than a song
        BrowseTree.BrowseNode requestedNode = mBrowseTree.findBrowseNodeByID(parentMediaId);
        if (requestedNode == null) {
            for (AvrcpControllerStateMachine stateMachine : mDeviceStateMap.values()) {
                // Check each state machine for the song and then play it
                requestedNode = stateMachine.findNode(parentMediaId);
                if (requestedNode != null) {
                    Log.d(TAG, "Found a node, node=" + requestedNode);
                    BluetoothDevice device = stateMachine.getDevice();
                    if (device != null) {
                        setActiveDevice(device);
                    }
                    stateMachine.playItem(requestedNode);
                    break;
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Cover Art
    // ---------------------------------------------------------------------------------------------

    protected AvrcpCoverArtManager getCoverArtManager() {
        return mCoverArtManager;
    }

    private class ImageDownloadCallback implements AvrcpCoverArtManager.Callback {
        @Override
        public void onImageDownloadComplete(
                BluetoothDevice device, AvrcpCoverArtManager.DownloadEvent event) {
            Log.d(
                    TAG,
                    "Image downloaded [device: "
                            + device
                            + ", uuid: "
                            + event.uuid()
                            + ", uri: "
                            + event.uri());
            AvrcpControllerStateMachine stateMachine = getStateMachine(device);
            if (stateMachine == null) {
                Log.e(TAG, "No state machine found for device " + device);
                mCoverArtManager.removeImage(device, event.uuid());
                return;
            }
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_IMAGE_DOWNLOADED, event);
        }
    }

    protected void getCurrentMetadataIfNoCoverArt(BluetoothDevice device) {
        if (device == null) return;
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine == null) return;
        AvrcpItem track = stateMachine.getCurrentTrack();
        if (track != null && track.getCoverArtLocation() == null) {
            mNativeInterface.getCurrentMetadata(Util.getByteAddress(device));
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Events from A2DP Sink
    // ---------------------------------------------------------------------------------------------

    /**
     * Notify AVRCP Controller of an audio focus state change so we can make requests of the active
     * player to stop and start playing.
     */
    public void onAudioFocusStateChanged(int state) {
        Log.d(TAG, "onAudioFocusStateChanged(state=" + state + ")");

        if (Flags.mediaAudioServer()) {
            Log.d(TAG, "onAudioFocusStateChanged(state=" + state + "): Not available");
            return;
        }

        // Make sure the active device isn't changed while we're processing the event so play/pause
        // commands get routed to the correct device
        synchronized (mActiveDeviceLock) {
            BluetoothDevice device = getActiveDevice();
            if (device == null) {
                Log.w(TAG, "No active device set, ignore focus change");
                return;
            }

            AvrcpControllerStateMachine stateMachine = mDeviceStateMap.get(device);
            if (stateMachine == null) {
                Log.w(TAG, "No state machine for active device.");
                return;
            }
            stateMachine.sendMessage(AvrcpControllerStateMachine.AUDIO_FOCUS_STATE_CHANGE, state);
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Events from Native
    // ---------------------------------------------------------------------------------------------

    // Called by JNI when a device has connected or disconnected.
    void onConnectionStateChanged(
            boolean remoteControlConnected, boolean browsingConnected, BluetoothDevice device) {
        AvrcpControllerStateMachine stateMachine = getOrCreateStateMachine(device);
        if (remoteControlConnected || browsingConnected) {
            stateMachine.connect(remoteControlConnected, browsingConnected);
            // The first device to connect gets to be the active device
            synchronized (mActiveDeviceLock) {
                if (getActiveDevice() == null) {
                    setActiveDevice(device);
                }
            }
        } else {
            stateMachine.disconnect();
            synchronized (mActiveDeviceLock) {
                if (device.equals(getActiveDevice())) {
                    setActiveDevice(null);
                }
            }
        }
    }

    // Called by JNI to notify Avrcp of a remote device's Cover Art PSM
    @VisibleForTesting
    void onCoverArtPsmReceived(BluetoothDevice device, int psm) {
        AvrcpControllerStateMachine stateMachine = getOrCreateStateMachine(device);
        stateMachine.sendMessage(
                AvrcpControllerStateMachine.MESSAGE_PROCESS_RECEIVED_COVER_ART_PSM, psm);
    }

    // Called by JNI to report remote device's features.
    void onRemoteFeaturesChanged(BluetoothDevice device, RemoteFeatures features) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_RECEIVED_REMOTE_FEATURES, features);
        }
    }

    // Called by JNI when remote wants to receive absolute volume notifications.
    void onRegisterAbsoluteVolumeNotification(BluetoothDevice device, byte label) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_REGISTER_ABS_VOL_NOTIFICATION,
                    label);
        }
    }

    // Called by JNI when remote wants to set absolute volume.
    void onSetAbsoluteVolumeRequest(BluetoothDevice device, byte absVol, byte label) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_SET_ABS_VOL_CMD, absVol, label);
        }
    }

    // Called by JNI when a track changes and local AvrcpController is registered for updates.
    void onTrackChanged(
            BluetoothDevice device, byte numAttributes, int[] attributes, String[] attribVals) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            AvrcpItem.Builder aib = new AvrcpItem.Builder();
            aib.fromAvrcpAttributeArray(attributes, attribVals);
            aib.setDevice(device);
            aib.setItemType(AvrcpItem.TYPE_MEDIA);
            aib.setUuid(UUID.randomUUID().toString());
            AvrcpItem item = aib.build();
            if (mCoverArtManager != null) {
                String handle = item.getCoverArtHandle();
                if (handle != null) {
                    item.setCoverArtUuid(mCoverArtManager.getUuidForHandle(device, handle));
                }
            }
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_TRACK_CHANGED, item);
        }
    }

    // Called by JNI periodically based upon timer to update play position
    void onPlaybackPositionChanged(BluetoothDevice device, int songLen, int currSongPosition) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_PLAY_POS_CHANGED,
                    songLen,
                    currSongPosition);
        }
    }

    // Called by JNI on changes of play status
    void onPlaybackStatusChanged(BluetoothDevice device, int playbackState) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_PLAY_STATUS_CHANGED, playbackState);
        }
    }

    // Called by JNI to report remote Player's capabilities
    void onSupportedPlayerAppSettingsReceived(
            BluetoothDevice device, byte[] playerAttribRsp, int rspLen) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            PlayerApplicationSettings supportedSettings =
                    PlayerApplicationSettings.makeSupportedSettings(playerAttribRsp);
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_SUPPORTED_APPLICATION_SETTINGS,
                    supportedSettings);
        }
    }

    @VisibleForTesting
    void onPlayerAppSettingChanged(BluetoothDevice device, byte[] playerAttribRsp, int rspLen) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {

            PlayerApplicationSettings currentSettings =
                    PlayerApplicationSettings.makeSettings(playerAttribRsp);
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_CURRENT_APPLICATION_SETTINGS,
                    currentSettings);
        }
    }

    void onAvailablePlayersChanged(BluetoothDevice device) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_AVAILABLE_PLAYER_CHANGED);
        }
    }

    // Browsing related JNI callbacks.
    void onGetFolderItemsResponse(BluetoothDevice device, int status, AvrcpItem[] items) {
        Log.d(TAG, "onGetFolderItemsResponse(device=" + device + ", status=" + status);
        List<AvrcpItem> itemsList = new ArrayList<>();
        for (AvrcpItem item : items) {
            Log.v(TAG, "onGetFolderItemsResponse(device=" + device + "): item=" + item.toString());
            if (mCoverArtManager != null) {
                String handle = item.getCoverArtHandle();
                if (handle != null) {
                    item.setCoverArtUuid(mCoverArtManager.getUuidForHandle(device, handle));
                }
            }
            itemsList.add(item);
        }

        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_GET_FOLDER_ITEMS, itemsList);
        }
    }

    void onGetPlayerItemsResponse(BluetoothDevice device, List<AvrcpPlayer> itemsList) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_GET_PLAYER_ITEMS, itemsList);
        }
    }

    void onChangeFolderResponse(BluetoothDevice device, int count) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_FOLDER_PATH, count);
        }
    }

    void onSetBrowsedPlayerResponse(BluetoothDevice device, int items, int depth) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_SET_BROWSED_PLAYER, items, depth);
        }
    }

    void onSetAddressedPlayerResponse(BluetoothDevice device, int status) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_SET_ADDRESSED_PLAYER);
        }
    }

    void onAddressedPlayerChanged(BluetoothDevice device, int id) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.sendMessage(
                    AvrcpControllerStateMachine.MESSAGE_PROCESS_ADDRESSED_PLAYER_CHANGED, id);
        }
    }

    void onNowPlayingContentChanged(BluetoothDevice device) {
        AvrcpControllerStateMachine stateMachine = getStateMachine(device);
        if (stateMachine != null) {
            stateMachine.nowPlayingContentChanged();
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Java API/Binder Surface Implementation
    // ---------------------------------------------------------------------------------------------

    @Override
    protected IProfileServiceBinder initBinder() {
        return null;
    }

    synchronized int getConnectionState(BluetoothDevice device) {
        AvrcpControllerStateMachine stateMachine = mDeviceStateMap.get(device);
        return (stateMachine == null) ? STATE_DISCONNECTED : stateMachine.getState();
    }

    public List<BluetoothDevice> getConnectedDevices() {
        return getDevicesMatchingConnectionStates(new int[] {BluetoothAdapter.STATE_CONNECTED});
    }

    List<BluetoothDevice> getDevicesMatchingConnectionStates(int[] states) {
        Log.d(TAG, "getDevicesMatchingConnectionStates(states=" + Arrays.toString(states) + ")");
        List<BluetoothDevice> deviceList = new ArrayList<>();
        int connectionState;
        for (BluetoothDevice device : getAdapterService().getBondedDevices()) {
            connectionState = getConnectionState(device);
            for (int i = 0; i < states.length; i++) {
                if (connectionState == states[i]) {
                    deviceList.add(device);
                }
            }
        }
        Log.d(
                TAG,
                "getDevicesMatchingConnectionStates(states="
                        + Arrays.toString(states)
                        + "): Found "
                        + deviceList.toString());
        return deviceList;
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities and Debug
    // ---------------------------------------------------------------------------------------------

    @Override
    public void dump(StringBuilder sb) {
        super.dump(sb);
        ProfileService.println(sb, "Devices Tracked = " + mDeviceStateMap.size());
        ProfileService.println(sb, "Active Device = " + mActiveDevice);

        for (AvrcpControllerStateMachine stateMachine : mDeviceStateMap.values()) {
            ProfileService.println(
                    sb, "==== StateMachine for " + stateMachine.getDevice() + " ====");
            stateMachine.dump(sb);
        }
        sb.append("\n  BrowseTree:\n");
        mBrowseTree.dump(sb);

        sb.append("\n  Cover Artwork Enabled: ").append((mCoverArtEnabled ? "True" : "False"));
        if (mCoverArtManager != null) {
            sb.append("\n  ").append(mCoverArtManager.toString());
        }

        sb.append("\n  Desired Volume Strategy: ")
                .append(
                        AvrcpControllerVolumeHandler.strategyToString(
                                AvrcpControllerVolumeHandler.getDesiredVolumeStrategy(this)))
                .append("\n");

        if (!Flags.mediaAudioServer()) {
            sb.append("\n  ").append(BluetoothMediaBrowserService.dump()).append("\n");
        }
    }
}
