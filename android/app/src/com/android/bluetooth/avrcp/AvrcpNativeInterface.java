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

import com.android.bluetooth.audio_util.ListItem;
import com.android.bluetooth.audio_util.PlayerSettingsManager.PlayerSettingsValues;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.profile.NativeInterface;

import java.util.List;

/**
 * Native Interface to communicate with the JNI layer. This class should never be passed null data.
 */
public class AvrcpNativeInterface extends NativeInterface<AvrcpNativeCallback> {
    private static final String TAG = AvrcpNativeInterface.class.getSimpleName();

    private final AdapterService mAdapterService;

    AvrcpNativeInterface(AdapterService adapterService, AvrcpNativeCallback nativeCallback) {
        super(requireNonNull(nativeCallback));
        mAdapterService = requireNonNull(adapterService);
    }

    void init() {
        v("Init AvrcpNativeInterface");
        initNative();
    }

    @Override
    public void cleanup() {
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

    boolean disconnectDevice(BluetoothDevice device) {
        String identityAddress = mAdapterService.getBrEdrAddress(device);
        v("disconnectDevice: identityAddress=" + identityAddress);
        return disconnectDeviceNative(identityAddress);
    }

    void sendVolumeChanged(BluetoothDevice device, int volume) {
        v("sendVolumeChanged: volume=" + volume);
        String identityAddress = mAdapterService.getBrEdrAddress(device);
        sendVolumeChangedNative(identityAddress, volume);
    }

    void listPlayerSettingsResponse(byte[] attributes) {
        v("listPlayerSettingsResponse");
        listPlayerSettingsResponseNative(attributes);
    }

    void listPlayerSettingValuesResponse(byte attribute, byte[] values) {
        v("listPlayerSettingValuesResponse");
        listPlayerSettingValuesResponseNative(attribute, values);
    }

    void getPlayerSettingsResponse(byte[] attributes, byte[] values) {
        v("getPlayerSettingsResponse");
        getPlayerSettingsResponseNative(attributes, values);
    }

    void setPlayerSettingsResponse(boolean success) {
        v("setPlayerSettingsResponse");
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
