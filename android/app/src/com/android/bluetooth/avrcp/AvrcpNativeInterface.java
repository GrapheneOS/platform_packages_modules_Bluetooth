/*
 * Copyright (C) 2018 The Android Open Source Project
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

package com.android.bluetooth.avrcp;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothDevice;
import android.util.Log;

import com.android.bluetooth.Util;
import com.android.bluetooth.audio_util.ListItem;
import com.android.bluetooth.audio_util.Metadata;
import com.android.bluetooth.audio_util.PlayStatus;
import com.android.bluetooth.audio_util.PlayerInfo;
import com.android.bluetooth.audio_util.PlayerSettingsManager.PlayerSettingsValues;
import com.android.bluetooth.btservice.AdapterService;

import java.util.List;

/**
 * Native Interface to communicate with the JNI layer. This class should never be passed null data.
 */
public class AvrcpNativeInterface {
    private static final String TAG = AvrcpNativeInterface.class.getSimpleName();

    private final AdapterService mAdapterService;
    private final AvrcpTargetService mAvrcpService;

    AvrcpNativeInterface(AdapterService adapterService, AvrcpTargetService service) {
        mAdapterService = requireNonNull(adapterService);
        mAvrcpService = requireNonNull(service);
    }

    void init() {
        v("Init AvrcpNativeInterface");
        initNative();
    }

    void cleanup() {
        v("Cleanup AvrcpNativeInterface");
        cleanupNative();
    }

    void registerBipServer(int l2capPsm) {
        v("Register our BIP server at psm=" + l2capPsm);
        registerBipServerNative(l2capPsm);
    }

    void unregisterBipServer() {
        v("Unregister any BIP server");
        unregisterBipServerNative();
    }

    void setBipClientStatus(BluetoothDevice device, boolean connected) {
        String identityAddress = mAdapterService.getBrEdrAddress(device);
        setBipClientStatusNative(identityAddress, connected);
    }

    Metadata getSongInfo(String mediaId) {
        v("getSongInfo: mediaId=" + mediaId);
        return mAvrcpService.getSongInfo(mediaId);
    }

    PlayStatus getPlayStatus() {
        v("getPlayStatus");
        return mAvrcpService.getPlayState();
    }

    void sendMediaKeyEvent(String bdaddr, int keyEvent, boolean pushed) {
        v("sendMediaKeyEvent: keyEvent=" + keyEvent + " pushed=" + pushed);
        BluetoothDevice device =
                mAdapterService.getDeviceFromByte(Util.getBytesFromAddress(bdaddr));
        mAvrcpService.sendMediaKeyEvent(device, keyEvent, pushed);
    }

    String getCurrentMediaId() {
        v("getCurrentMediaId");
        return mAvrcpService.getCurrentMediaId();
    }

    List<Metadata> getNowPlayingList() {
        v("getNowPlayingList");
        return mAvrcpService.getNowPlayingList();
    }

    int getCurrentPlayerId() {
        v("getCurrentPlayerId");
        return mAvrcpService.getCurrentPlayerId();
    }

    List<PlayerInfo> getMediaPlayerList() {
        v("getMediaPlayerList");
        return mAvrcpService.getMediaPlayerList();
    }

    void setBrowsedPlayer(int playerId, String currentPath) {
        v("setBrowsedPlayer: playerId=" + playerId + ", currentPath= " + currentPath);
        mAvrcpService.setBrowsedPlayer(playerId, currentPath, this::setBrowsedPlayerResponse);
    }

    void setBrowsedPlayerResponse(int playerId, boolean success, String currentPath, int numItems) {
        v(
                "setBrowsedPlayerResponse: playerId="
                        + playerId
                        + " success="
                        + success
                        + " currentPath="
                        + currentPath
                        + " numItems="
                        + numItems);
        setBrowsedPlayerResponseNative(playerId, success, currentPath, numItems);
    }

    int setAddressedPlayer(int playerId) {
        v("setAddressedPlayer: playerId=" + playerId);
        return mAvrcpService.setAddressedPlayer(playerId);
    }

    void getFolderItemsRequest(int playerId, String mediaId) {
        v("getFolderItemsRequest: playerId=" + playerId + " mediaId=" + mediaId);
        mAvrcpService.getFolderItems(playerId, mediaId, this::getFolderItemsResponse);
    }

    void getFolderItemsResponse(String parentId, List<ListItem> items) {
        v("getFolderItemsResponse: parentId=" + parentId + " items.size=" + items.size());
        getFolderItemsResponseNative(parentId, items);
    }

    void sendMediaUpdate(boolean metadata, boolean playStatus, boolean queue) {
        v(
                "sendMediaUpdate: metadata="
                        + metadata
                        + " playStatus="
                        + playStatus
                        + " queue="
                        + queue);
        sendMediaUpdateNative(metadata, playStatus, queue);
    }

    void sendFolderUpdate(boolean availablePlayers, boolean addressedPlayers, boolean uids) {
        v(
                "sendFolderUpdate: availablePlayers="
                        + availablePlayers
                        + " addressedPlayers="
                        + addressedPlayers
                        + " uids="
                        + uids);
        sendFolderUpdateNative(availablePlayers, addressedPlayers, uids);
    }

    void playItem(int playerId, boolean nowPlaying, String mediaId) {
        v("playItem: playerId=" + playerId + " nowPlaying=" + nowPlaying + " mediaId=" + mediaId);
        mAvrcpService.playItem(playerId, nowPlaying, mediaId);
    }

    boolean disconnectDevice(BluetoothDevice device) {
        String identityAddress = mAdapterService.getBrEdrAddress(device);
        v("disconnectDevice: identityAddress=" + identityAddress);
        return disconnectDeviceNative(identityAddress);
    }

    void setActiveDevice(String bdaddr) {
        BluetoothDevice device =
                mAdapterService.getDeviceFromByte(Util.getBytesFromAddress(bdaddr));
        v("setActiveDevice: device=" + device);
        mAvrcpService.setActiveDevice(device);
    }

    void deviceConnected(String bdaddr, boolean absoluteVolume) {
        BluetoothDevice device =
                mAdapterService.getDeviceFromByte(Util.getBytesFromAddress(bdaddr));
        v("deviceConnected: device=" + device + " absoluteVolume=" + absoluteVolume);
        mAvrcpService.deviceConnected(device, absoluteVolume);
    }

    void deviceDisconnected(String bdaddr) {
        BluetoothDevice device =
                mAdapterService.getDeviceFromByte(Util.getBytesFromAddress(bdaddr));
        v("deviceDisconnected: device=" + device);
        mAvrcpService.deviceDisconnected(device);
    }

    void sendVolumeChanged(BluetoothDevice device, int volume) {
        v("sendVolumeChanged: volume=" + volume);
        String identityAddress = mAdapterService.getBrEdrAddress(device);
        sendVolumeChangedNative(identityAddress, volume);
    }

    void setVolume(int volume) {
        v("setVolume: volume=" + volume);
        mAvrcpService.setVolume(volume);
    }

    /** Request from remote to list supported player settings. */
    void listPlayerSettingsRequest() {
        byte[] settingsArray = new byte[2];
        settingsArray[0] = (byte) PlayerSettingsValues.SETTING_REPEAT;
        settingsArray[1] = (byte) PlayerSettingsValues.SETTING_SHUFFLE;
        listPlayerSettingsResponseNative(settingsArray);
    }

    /** Request from remote to list supported values for player setting. */
    void listPlayerSettingValuesRequest(byte settingRequest) {
        byte[] valuesArray;
        switch (settingRequest) {
            case (byte) PlayerSettingsValues.SETTING_REPEAT -> {
                valuesArray = new byte[4];
                valuesArray[0] = PlayerSettingsValues.STATE_REPEAT_OFF;
                valuesArray[1] = PlayerSettingsValues.STATE_REPEAT_SINGLE_TRACK;
                valuesArray[2] = PlayerSettingsValues.STATE_REPEAT_ALL_TRACK;
                valuesArray[3] = PlayerSettingsValues.STATE_REPEAT_GROUP;
            }
            case (byte) PlayerSettingsValues.SETTING_SHUFFLE -> {
                valuesArray = new byte[3];
                valuesArray[0] = PlayerSettingsValues.STATE_SHUFFLE_OFF;
                valuesArray[1] = PlayerSettingsValues.STATE_SHUFFLE_ALL_TRACK;
                valuesArray[2] = PlayerSettingsValues.STATE_SHUFFLE_GROUP;
            }
            default -> {
                // For settings we don't support yet, return only state off.
                valuesArray = new byte[1];
                valuesArray[0] = PlayerSettingsValues.STATE_DEFAULT_OFF;
            }
        }
        listPlayerSettingValuesResponseNative(settingRequest, valuesArray);
    }

    /** Request from remote current values for player settings. */
    void getCurrentPlayerSettingValuesRequest(byte[] settingsRequest) {
        byte[] valuesArray = new byte[settingsRequest.length];
        for (int i = 0; i < settingsRequest.length; i++) {
            valuesArray[i] =
                    switch (settingsRequest[i]) {
                        case (byte) PlayerSettingsValues.SETTING_REPEAT ->
                                (byte) mAvrcpService.getRepeatMode();
                        case (byte) PlayerSettingsValues.SETTING_SHUFFLE ->
                                (byte) mAvrcpService.getShuffleMode();
                        default -> (byte) PlayerSettingsValues.STATE_DEFAULT_OFF;
                    };
        }
        getPlayerSettingsResponseNative(settingsRequest, valuesArray);
    }

    /** Request from remote to set current values for player settings. */
    void setPlayerSettingsRequest(byte[] settingsRequest, byte[] valuesRequest) {
        boolean success = true;
        if (settingsRequest.length != valuesRequest.length) {
            success = false;
        } else {
            for (int i = 0; i < settingsRequest.length; i++) {
                if (settingsRequest[i] == (byte) PlayerSettingsValues.SETTING_REPEAT
                        && !mAvrcpService.setRepeatMode(valuesRequest[i])) {
                    success = false;
                } else if (settingsRequest[i] == (byte) PlayerSettingsValues.SETTING_SHUFFLE
                        && !mAvrcpService.setShuffleMode(valuesRequest[i])) {
                    success = false;
                }
            }
        }

        setPlayerSettingsResponseNative(success);
    }

    void sendPlayerSettings(int repeatMode, int shuffleMode) {
        byte[] settingsArray = new byte[2];
        byte[] valuesArray = new byte[2];
        settingsArray[0] = (byte) PlayerSettingsValues.SETTING_REPEAT;
        settingsArray[1] = (byte) PlayerSettingsValues.SETTING_SHUFFLE;
        valuesArray[0] = (byte) repeatMode;
        valuesArray[1] = (byte) shuffleMode;
        sendPlayerSettingsNative(settingsArray, valuesArray);
    }

    private native void initNative();

    private native void registerBipServerNative(int l2capPsm);

    private native void unregisterBipServerNative();

    private native void sendMediaUpdateNative(
            boolean trackChanged, boolean playState, boolean playPos);

    private native void sendFolderUpdateNative(
            boolean availablePlayers, boolean addressedPlayers, boolean uids);

    private native void setBrowsedPlayerResponseNative(
            int playerId, boolean success, String rootId, int numItems);

    private native void getFolderItemsResponseNative(String parentId, List<ListItem> list);

    private native void cleanupNative();

    private native boolean connectDeviceNative(String bdaddr);

    private native boolean disconnectDeviceNative(String bdaddr);

    private native void sendVolumeChangedNative(String bdaddr, int volume);

    private native void setBipClientStatusNative(String bdaddr, boolean connected);

    private native void listPlayerSettingsResponseNative(byte[] attributes);

    private native void listPlayerSettingValuesResponseNative(byte attribute, byte[] values);

    private native void getPlayerSettingsResponseNative(byte[] attributes, byte[] values);

    private native void setPlayerSettingsResponseNative(boolean success);

    private native void sendPlayerSettingsNative(byte[] attributes, byte[] values);

    private static void v(String msg) {
        Log.v(TAG, msg);
    }
}
