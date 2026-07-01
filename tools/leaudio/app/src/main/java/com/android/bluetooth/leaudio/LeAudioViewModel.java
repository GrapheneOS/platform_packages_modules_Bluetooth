/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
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

package com.android.bluetooth.leaudio;

import android.app.Application;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothLeBroadcastMetadata;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.media.MediaMetadata;
import android.media.browse.MediaBrowser;
import android.media.session.MediaController;
import android.media.session.PlaybackState;

import androidx.annotation.NonNull;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import java.util.List;

public class LeAudioViewModel extends AndroidViewModel {
    private final BluetoothProxy bluetoothProxy;
    private BluetoothDevice directedAdvTarget = null;

    private MediaBrowser mediaBrowser;
    private MediaController mediaController;

    public final MutableLiveData<String> mediaTrackTitle =
            new MutableLiveData<>("No media metadata");
    public final MutableLiveData<String> mediaTrackArtist = new MutableLiveData<>("Unknown artist");
    public final MutableLiveData<String> mediaPlaybackStatus = new MutableLiveData<>("Stopped");

    public LeAudioViewModel(@NonNull Application application) {
        super(application);
        bluetoothProxy = BluetoothProxy.getBluetoothProxy(application);
        bluetoothProxy.initProfiles();
        initMediaBrowser();
    }

    private ComponentName discoverBluetoothMediaBrowserService() {
        PackageManager pm = getApplication().getPackageManager();
        Intent intent = new Intent("android.media.browse.MediaBrowserService");
        List<ResolveInfo> resolveInfos = pm.queryIntentServices(intent, 0);
        if (resolveInfos != null) {
            for (ResolveInfo info : resolveInfos) {
                if (info.serviceInfo != null
                        && "com.android.bluetooth.media_audio.sink.BluetoothMediaBrowserService"
                                .equals(info.serviceInfo.name)) {
                    String packageName = info.serviceInfo.packageName;
                    if ("com.android.bluetooth".equals(packageName)
                            || "com.google.android.bluetooth".equals(packageName)) {
                        android.util.Log.d(
                                "LeAudioViewModel",
                                "Discovered BluetoothMediaBrowserService in package: "
                                        + packageName);
                        return new ComponentName(packageName, info.serviceInfo.name);
                    }
                }
            }
        }
        android.util.Log.w(
                "LeAudioViewModel",
                "Could not discover BluetoothMediaBrowserService. Falling back to default"
                        + " com.android.bluetooth.");
        return new ComponentName(
                "com.android.bluetooth",
                "com.android.bluetooth.media_audio.sink.BluetoothMediaBrowserService");
    }

    private void initMediaBrowser() {
        ComponentName componentName = discoverBluetoothMediaBrowserService();
        mediaBrowser =
                new MediaBrowser(
                        getApplication(),
                        componentName,
                        new MediaBrowser.ConnectionCallback() {
                            @Override
                            public void onConnected() {
                                try {
                                    mediaController =
                                            new MediaController(
                                                    getApplication(),
                                                    mediaBrowser.getSessionToken());
                                    mediaController.registerCallback(mediaControllerCallback);
                                    updateMediaState(mediaController.getPlaybackState());
                                    updateMediaMetadata(mediaController.getMetadata());
                                } catch (Exception e) {
                                    android.util.Log.e(
                                            "LeAudioViewModel",
                                            "Failed to create MediaController",
                                            e);
                                }
                            }

                            @Override
                            public void onConnectionSuspended() {
                                if (mediaController != null) {
                                    mediaController.unregisterCallback(mediaControllerCallback);
                                    mediaController = null;
                                }
                            }

                            @Override
                            public void onConnectionFailed() {
                                android.util.Log.e(
                                        "LeAudioViewModel", "MediaBrowser onConnectionFailed");
                            }
                        },
                        null);
        mediaBrowser.connect();
    }

    private final MediaController.Callback mediaControllerCallback =
            new MediaController.Callback() {
                @Override
                public void onPlaybackStateChanged(PlaybackState state) {
                    updateMediaState(state);
                }

                @Override
                public void onMetadataChanged(MediaMetadata metadata) {
                    updateMediaMetadata(metadata);
                }
            };

    private void updateMediaState(PlaybackState state) {
        if (state == null) {
            mediaPlaybackStatus.postValue("Stopped");
            return;
        }
        String status;
        switch (state.getState()) {
            case PlaybackState.STATE_PLAYING:
                status = "Playing";
                break;
            case PlaybackState.STATE_PAUSED:
                status = "Paused";
                break;
            case PlaybackState.STATE_SKIPPING_TO_NEXT:
            case PlaybackState.STATE_FAST_FORWARDING:
                status = "Fast Forwarding";
                break;
            case PlaybackState.STATE_SKIPPING_TO_PREVIOUS:
            case PlaybackState.STATE_REWINDING:
                status = "Rewinding";
                break;
            case PlaybackState.STATE_STOPPED:
                status = "Stopped";
                break;
            case PlaybackState.STATE_BUFFERING:
                status = "Buffering";
                break;
            default:
                status = "Unknown State";
                break;
        }
        mediaPlaybackStatus.postValue(status);
    }

    private void updateMediaMetadata(MediaMetadata metadata) {
        if (metadata == null) {
            mediaTrackTitle.postValue("No media metadata");
            mediaTrackArtist.postValue("Unknown artist");
            return;
        }
        CharSequence title = metadata.getText(MediaMetadata.METADATA_KEY_TITLE);
        CharSequence artist = metadata.getText(MediaMetadata.METADATA_KEY_ARTIST);
        mediaTrackTitle.postValue(title != null ? title.toString() : "No Title");
        mediaTrackArtist.postValue(artist != null ? artist.toString() : "Unknown Artist");
    }

    public void mediaPlay() {
        if (mediaController != null) {
            mediaController.getTransportControls().play();
        }
    }

    public void mediaPause() {
        if (mediaController != null) {
            mediaController.getTransportControls().pause();
        }
    }

    public void mediaStop() {
        if (mediaController != null) {
            mediaController.getTransportControls().stop();
        }
    }

    public void mediaNext() {
        if (mediaController != null) {
            mediaController.getTransportControls().skipToNext();
        }
    }

    public void mediaPrev() {
        if (mediaController != null) {
            mediaController.getTransportControls().skipToPrevious();
        }
    }

    @Override
    public void onCleared() {
        bluetoothProxy.cleanupProfiles();
        if (mediaController != null) {
            mediaController.unregisterCallback(mediaControllerCallback);
            mediaController = null;
        }
        if (mediaBrowser != null) {
            if (mediaBrowser.isConnected()) {
                mediaBrowser.disconnect();
            }
            mediaBrowser = null;
        }
    }

    public void queryDevices() {
        bluetoothProxy.queryLeAudioDevices();
    }

    public void connectLeAudio(BluetoothDevice device, boolean connect) {
        bluetoothProxy.connectLeAudio(device, connect);
    }

    public void setPeripheralStreamTypesEnabled(
            BluetoothDevice device, int streamTypes, boolean enabled) {
        bluetoothProxy.setPeripheralStreamTypesEnabled(device, streamTypes, enabled);
    }

    public void getPeripheralEnabledStreamTypes(BluetoothDevice device) {
        bluetoothProxy.getPeripheralEnabledStreamTypes(device);
    }

    public void streamAction(Integer group_id, int action, Integer content_type) {
        bluetoothProxy.streamAction(group_id, action, content_type);
    }

    public void groupSet(BluetoothDevice device, Integer group_id) {
        bluetoothProxy.groupSet(device, group_id);
    }

    public void groupUnset(BluetoothDevice device, Integer group_id) {
        bluetoothProxy.groupUnset(device, group_id);
    }

    public void groupSetLock(Integer group_id, boolean lock) {
        bluetoothProxy.groupSetLock(group_id, lock);
    }

    public void setVolume(BluetoothDevice device, int volume) {
        bluetoothProxy.setVolume(device, volume);
    }

    public void connectHap(BluetoothDevice device, boolean connect) {
        bluetoothProxy.connectHap(device, connect);
    }

    public void connectGattBr(
            Context context, LeAudioDeviceStateWrapper device_wrapper, boolean connect) {
        bluetoothProxy.connectGattBr(context, device_wrapper, connect);
    }

    public void hapReadPresetInfo(BluetoothDevice device, int preset_index) {
        bluetoothProxy.hapReadPresetInfo(device, preset_index);
    }

    public void hapSetActivePreset(BluetoothDevice device, int preset_index) {
        bluetoothProxy.hapSetActivePreset(device, preset_index);
    }

    public void hapSetActivePresetForGroup(BluetoothDevice device, int preset_index) {
        bluetoothProxy.hapSetActivePresetForGroup(device, preset_index);
    }

    public void hapChangePresetName(BluetoothDevice device, int preset_index, String name) {
        bluetoothProxy.hapChangePresetName(device, preset_index, name);
    }

    public void hapPreviousDevicePreset(BluetoothDevice device) {
        bluetoothProxy.hapPreviousDevicePreset(device);
    }

    public void hapNextDevicePreset(BluetoothDevice device) {
        bluetoothProxy.hapNextDevicePreset(device);
    }

    public boolean hapPreviousGroupPreset(int group_id) {
        return bluetoothProxy.hapPreviousGroupPreset(group_id);
    }

    public boolean hapNextGroupPreset(int group_id) {
        return bluetoothProxy.hapNextGroupPreset(group_id);
    }

    public int hapGetHapGroup(BluetoothDevice device) {
        return bluetoothProxy.hapGetHapGroup(device);
    }

    public LiveData<Boolean> getBluetoothEnabledLive() {
        return bluetoothProxy.getBluetoothEnabled();
    }

    public LiveData<List<LeAudioDeviceStateWrapper>> getAllLeAudioDevicesLive() {
        return bluetoothProxy.getAllLeAudioDevices();
    }

    public LiveData<Boolean> getShowAllBondedDevicesLive() {
        return bluetoothProxy.getShowAllBondedDevicesState();
    }

    public void setShowAllBondedDevices(boolean showAll) {
        bluetoothProxy.setShowAllBondedDevices(showAll);
    }

    public LiveData<Boolean> getLeAudioAdvertisingState() {
        return bluetoothProxy.getLeAudioAdvertisingState();
    }

    public LiveData<Boolean> getBapGeneralAnnouncementState() {
        return bluetoothProxy.getBapGeneralAnnouncementState();
    }

    public LiveData<Boolean> getBapTargetedAnnouncementState() {
        return bluetoothProxy.getBapTargetedAnnouncementState();
    }

    public boolean isLeAudioBroadcastSourceSupported() {
        return bluetoothProxy.isLeAudioBroadcastSourceSupported();
    }

    public void connectBass(BluetoothDevice sink, boolean connect) {
        bluetoothProxy.connectBass(sink, connect);
    }

    public boolean stopBroadcastObserving() {
        return bluetoothProxy.stopBroadcastObserving();
    }

    // TODO: Uncomment this method if necessary
    //    public boolean getBroadcastReceiverState(BluetoothDevice device, int receiver_id) {
    //        return bluetoothProxy.getBroadcastReceiverState(device, receiver_id);
    //    }

    // TODO: Uncomment this method if necessary
    //    public boolean modifyBroadcastSource(BluetoothDevice device, int receiver_id, boolean
    // sync_pa,
    //            List<BluetoothBroadcastAudioScanBaseConfig> configs) {
    //        return bluetoothProxy.modifyBroadcastSource(device, receiver_id, sync_pa, configs);
    //    }

    public boolean removeBroadcastSource(BluetoothDevice sink, int receiver_id) {
        // TODO: Find source ID from receiver_id. What is receiver_id?
        int sourceId = receiver_id;
        return bluetoothProxy.removeBroadcastSource(sink, sourceId);
    }

    public boolean setBroadcastCode(BluetoothDevice sink, int receiver_id, byte[] bcast_code) {
        // TODO: Find source ID from receiver_id. What is receiver_id?
        // TODO: Build BluetoothLeBroadcastMetadata with the new bcast_code.
        int sourceId = receiver_id;
        BluetoothLeBroadcastMetadata metadata = null;
        return bluetoothProxy.modifyBroadcastSource(sink, sourceId, metadata);
    }

    public void setAdvertising(boolean enable) {
        bluetoothProxy.setAdvertising(enable);
    }

    public void setDirectedAdvTarget(LeAudioDeviceStateWrapper deviceWrapper, boolean isSelected) {
        if (isSelected) {
            // Deselect the previous target if it exists
            if (directedAdvTarget != null && !directedAdvTarget.equals(deviceWrapper.device)) {
                List<LeAudioDeviceStateWrapper> allDevices =
                        bluetoothProxy.getAllLeAudioDevices().getValue();
                if (allDevices != null) {
                    for (LeAudioDeviceStateWrapper wrapper : allDevices) {
                        if (wrapper.device.equals(directedAdvTarget)) {
                            wrapper.isDirectedAdvTargetMutable.postValue(false);
                            break;
                        }
                    }
                }
            }
            directedAdvTarget = deviceWrapper.device;
            deviceWrapper.isDirectedAdvTargetMutable.postValue(true);
        } else {
            if (directedAdvTarget != null && directedAdvTarget.equals(deviceWrapper.device)) {
                directedAdvTarget = null;
                deviceWrapper.isDirectedAdvTargetMutable.postValue(false);
            }
        }
    }

    public void startBapAnnouncement(boolean enable, boolean isTargeted) {
        bluetoothProxy.startBapAnnouncement(enable, isTargeted, directedAdvTarget);
    }
}
