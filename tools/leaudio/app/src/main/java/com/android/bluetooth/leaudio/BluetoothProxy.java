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

import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import android.annotation.FlaggedApi;
import android.app.Application;
import android.bluetooth.*;
import android.bluetooth.BluetoothLeAudioPeripheral;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.AdvertisingSet;
import android.bluetooth.le.AdvertisingSetCallback;
import android.bluetooth.le.AdvertisingSetParameters;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.ParcelUuid;
import android.util.Log;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.core.util.Pair;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.android.bluetooth.flags.Flags;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

public class BluetoothProxy {
    private static BluetoothProxy INSTANCE;
    private final Application application;
    private final BluetoothAdapter bluetoothAdapter;
    private BluetoothLeAudioPeripheral mLeAudioPeripheral = null;
    private BluetoothLeAudio bluetoothLeAudio = null;
    private BluetoothLeBroadcast mBluetoothLeBroadcast = null;
    private BluetoothLeBroadcastAssistant mBluetoothLeBroadcastAssistant = null;
    private Set<BluetoothDevice> mBroadcastScanDelegatorDevices = new HashSet<>();
    private BluetoothCsipSetCoordinator bluetoothCsis = null;
    private BluetoothVolumeControl bluetoothVolumeControl = null;
    private BluetoothHapClient bluetoothHapClient = null;
    private Map<LeAudioDeviceStateWrapper, BluetoothGatt> bluetoothGattMap = new HashMap<>();
    private BluetoothProfile.ServiceListener profileListener = null;
    private BluetoothHapClient.Callback hapCallback = null;
    private OnBassEventListener mBassEventListener;
    private OnLocalBroadcastEventListener mLocalBroadcastEventListener;
    private final IntentFilter adapterIntentFilter;
    private final IntentFilter bassIntentFilter;
    private IntentFilter intentFilter;
    private final ExecutorService mExecutor;

    private final Map<Integer, UUID> mGroupLocks = new HashMap<>();

    private static final ParcelUuid TMAP_UUID =
            ParcelUuid.fromString("00001855-0000-1000-8000-00805f9b34fb");

    private int GROUP_NODE_ADDED = 1;
    private int GROUP_NODE_REMOVED = 2;

    private boolean mLeAudioCallbackRegistered = false;
    private boolean mLeAudioPeripheralCallbackRegistered = false;
    private BluetoothLeAudioPeripheral.Callback mLeAudioPeripheralCallback =
            new BluetoothLeAudioPeripheral.Callback() {
                @Override
                public void onStreamTypesChanged(BluetoothDevice device, int streamTypes) {
                    if (allLeAudioDevicesMutable.getValue() != null) {
                        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                allLeAudioDevicesMutable.getValue().stream()
                                        .filter(
                                                state ->
                                                        state.device
                                                                .getAddress()
                                                                .equals(device.getAddress()))
                                        .findAny();

                        if (valid_device_opt.isPresent()) {
                            LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                            if (valid_device.leAudioPeripheralData != null) {
                                valid_device.leAudioPeripheralData.activeStreamTypesMutable
                                        .postValue(streamTypes);
                            }
                        }
                    }
                }
            };

    private BluetoothLeAudio.Callback mLeAudioCallbacks =
            new BluetoothLeAudio.Callback() {
                @Override
                public void onCodecConfigChanged(int groupId, BluetoothLeAudioCodecStatus status) {}

                @Override
                public void onGroupStatusChanged(int groupId, int groupStatus) {
                    List<LeAudioDeviceStateWrapper> valid_devices = null;
                    valid_devices =
                            allLeAudioDevicesMutable.getValue().stream()
                                    .filter(
                                            state ->
                                                    state.leAudioData != null
                                                            && state.leAudioData.nodeStatusMutable
                                                                            .getValue()
                                                                    != null
                                                            && state.leAudioData
                                                                    .nodeStatusMutable
                                                                    .getValue()
                                                                    .first
                                                                    .equals(groupId))
                                    .collect(Collectors.toList());
                    for (LeAudioDeviceStateWrapper dev : valid_devices) {
                        dev.leAudioData.groupStatusMutable.postValue(
                                new Pair<>(groupId, new Pair<>(groupStatus, 0)));
                    }
                }

                @Override
                public void onGroupNodeAdded(BluetoothDevice device, int groupId) {
                    Log.d("LeCB:", device + " group added " + groupId);
                    if (device == null || groupId == BluetoothLeAudio.GROUP_ID_INVALID) {
                        Log.d("LeCB:", "invalid parameter");
                        return;
                    }
                    Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                            allLeAudioDevicesMutable.getValue().stream()
                                    .filter(
                                            state ->
                                                    state.device
                                                            .getAddress()
                                                            .equals(device.getAddress()))
                                    .findAny();

                    if (!valid_device_opt.isPresent()) {
                        Log.d("LeCB:", "Device not present");
                        return;
                    }

                    LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                    LeAudioDeviceStateWrapper.LeAudioData svc_data = valid_device.leAudioData;

                    svc_data.nodeStatusMutable.postValue(new Pair<>(groupId, GROUP_NODE_ADDED));
                    svc_data.groupStatusMutable.postValue(new Pair<>(groupId, new Pair<>(-1, -1)));
                }

                @Override
                public void onGroupNodeRemoved(BluetoothDevice device, int groupId) {
                    if (device == null || groupId == BluetoothLeAudio.GROUP_ID_INVALID) {
                        Log.d("LeCB:", "invalid parameter");
                        return;
                    }

                    Log.d("LeCB:", device + " group added " + groupId);
                    if (device == null || groupId == BluetoothLeAudio.GROUP_ID_INVALID) {
                        Log.d("LeCB:", "invalid parameter");
                        return;
                    }

                    Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                            allLeAudioDevicesMutable.getValue().stream()
                                    .filter(
                                            state ->
                                                    state.device
                                                            .getAddress()
                                                            .equals(device.getAddress()))
                                    .findAny();

                    if (!valid_device_opt.isPresent()) {
                        Log.d("LeCB:", "Device not present");
                        return;
                    }

                    LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                    LeAudioDeviceStateWrapper.LeAudioData svc_data = valid_device.leAudioData;

                    svc_data.nodeStatusMutable.postValue(new Pair<>(groupId, GROUP_NODE_REMOVED));
                    svc_data.groupStatusMutable.postValue(new Pair<>(groupId, new Pair<>(-1, -1)));
                }
            };

    private final MutableLiveData<Boolean> enabledBluetoothMutable;
    private final BroadcastReceiver adapterIntentReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    if (BluetoothAdapter.ACTION_STATE_CHANGED.equals(action)) {
                        int toState =
                                intent.getIntExtra(
                                        BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR);
                        if (toState == BluetoothAdapter.STATE_ON) {
                            enabledBluetoothMutable.postValue(true);
                        } else if (toState == BluetoothAdapter.STATE_OFF) {
                            enabledBluetoothMutable.postValue(false);
                            isLeAudioAdvertisingMutable.postValue(false);
                            isBapGeneralAnnouncementMutable.postValue(false);
                            isBapTargetedAnnouncementMutable.postValue(false);
                        }
                    }
                }
            };
    private final MutableLiveData<List<LeAudioDeviceStateWrapper>> allLeAudioDevicesMutable;

    private final MutableLiveData<Boolean> isLeAudioAdvertisingMutable =
            new MutableLiveData<>(false);
    private final MutableLiveData<Boolean> isBapGeneralAnnouncementMutable =
            new MutableLiveData<>(false);
    private final MutableLiveData<Boolean> isBapTargetedAnnouncementMutable =
            new MutableLiveData<>(false);
    private final MutableLiveData<Boolean> showAllBondedDevicesMutable =
            new MutableLiveData<>(false);

    public LiveData<Boolean> getLeAudioAdvertisingState() {
        return isLeAudioAdvertisingMutable;
    }

    public LiveData<Boolean> getShowAllBondedDevicesState() {
        return showAllBondedDevicesMutable;
    }

    public void setShowAllBondedDevices(boolean showAll) {
        showAllBondedDevicesMutable.postValue(showAll);
    }

    public LiveData<Boolean> getBapGeneralAnnouncementState() {
        return isBapGeneralAnnouncementMutable;
    }

    public LiveData<Boolean> getBapTargetedAnnouncementState() {
        return isBapTargetedAnnouncementMutable;
    }

    private final BroadcastReceiver leAudioPeripheralIntentReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    final BluetoothDevice device =
                            intent.getParcelableExtra(
                                    BluetoothDevice.EXTRA_DEVICE, BluetoothDevice.class);

                    if (allLeAudioDevicesMutable.getValue() != null) {
                        if (device != null) {
                            Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                    allLeAudioDevicesMutable.getValue().stream()
                                            .filter(
                                                    state ->
                                                            state.device
                                                                    .getAddress()
                                                                    .equals(device.getAddress()))
                                            .findAny();

                            if (valid_device_opt.isPresent()) {
                                LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                                LeAudioDeviceStateWrapper.LeAudioPeripheralData svc_data =
                                        valid_device.leAudioPeripheralData;
                                if (svc_data != null) {
                                    switch (action) {
                                        case "android.bluetooth.le-audio-peripheral.profile.action.CONNECTION_STATE_CHANGED":
                                            {
                                                final int toState =
                                                        intent.getIntExtra(
                                                                BluetoothProfile.EXTRA_STATE, -1);
                                                if (toState == BluetoothProfile.STATE_CONNECTED) {
                                                    svc_data.isConnectedMutable.postValue(true);

                                                    // Push local stream types to the connected
                                                    // service
                                                    if (mLeAudioPeripheral != null) {
                                                        int localTypes =
                                                                getLocalEnabledStreamTypes(device);
                                                        // Hack to clear all types first, then set
                                                        // the active ones
                                                        mLeAudioPeripheral.setStreamTypesEnabled(
                                                                device, 0xFFFF, false);
                                                        mLeAudioPeripheral.setStreamTypesEnabled(
                                                                device, localTypes, true);
                                                    }

                                                    getPeripheralEnabledStreamTypes(device);
                                                    boolean wasAdvertising =
                                                            Boolean.TRUE.equals(
                                                                            isLeAudioAdvertisingMutable
                                                                                    .getValue())
                                                                    || Boolean.TRUE.equals(
                                                                            isBapGeneralAnnouncementMutable
                                                                                    .getValue())
                                                                    || Boolean.TRUE.equals(
                                                                            isBapTargetedAnnouncementMutable
                                                                                    .getValue());

                                                    // Stop LE Audio peripheral advertising on
                                                    // connection
                                                    setAdvertising(false);

                                                    // Stop BAP Announcement on connection
                                                    startBapAnnouncement(false, false, null);

                                                    if (wasAdvertising) {
                                                        Toast.makeText(
                                                                        context,
                                                                        "Turning the advertisements"
                                                                                + " off",
                                                                        Toast.LENGTH_SHORT)
                                                                .show();
                                                    }
                                                    queryLeAudioDevices();
                                                } else if (toState
                                                        == BluetoothProfile.STATE_DISCONNECTED) {
                                                    svc_data.isConnectedMutable.postValue(false);
                                                    if (device.getBondState()
                                                            != BluetoothDevice.BOND_BONDED) {
                                                        queryLeAudioDevices();
                                                    }
                                                }
                                                break;
                                            }
                                    }
                                }
                            } else {
                                queryLeAudioDevices();
                            }
                        }
                    }
                }
            };

    private final BroadcastReceiver leAudioIntentReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    final BluetoothDevice device =
                            intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);

                    if (allLeAudioDevicesMutable.getValue() != null) {
                        if (device != null) {
                            Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                    allLeAudioDevicesMutable.getValue().stream()
                                            .filter(
                                                    state ->
                                                            state.device
                                                                    .getAddress()
                                                                    .equals(device.getAddress()))
                                            .findAny();

                            if (valid_device_opt.isPresent()) {
                                LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                                LeAudioDeviceStateWrapper.LeAudioData svc_data =
                                        valid_device.leAudioData;
                                int group_id;

                                // Handle Le Audio actions
                                switch (action) {
                                    case BluetoothLeAudio.ACTION_LE_AUDIO_CONNECTION_STATE_CHANGED:
                                        {
                                            final int toState =
                                                    intent.getIntExtra(
                                                            BluetoothLeAudio.EXTRA_STATE, -1);
                                            if (toState == BluetoothLeAudio.STATE_CONNECTED) {
                                                svc_data.isConnectedMutable.postValue(true);
                                                // Stop BAP announcement on connection
                                                if (mBapAdvertisingSet != null) {
                                                    mAdvertiser.stopAdvertisingSet(
                                                            mBapAdvertisingSetCallback);
                                                    mBapAdvertisingSet = null;
                                                }
                                                isBapGeneralAnnouncementMutable.postValue(false);
                                                isBapTargetedAnnouncementMutable.postValue(false);
                                                queryLeAudioDevices();
                                            } else if (toState
                                                    == BluetoothLeAudio.STATE_DISCONNECTED) {
                                                svc_data.isConnectedMutable.postValue(false);
                                                if (device.getBondState()
                                                        != BluetoothDevice.BOND_BONDED) {
                                                    queryLeAudioDevices();
                                                }
                                            }

                                            group_id = bluetoothLeAudio.getGroupId(device);
                                            svc_data.nodeStatusMutable.postValue(
                                                    new Pair<>(group_id, GROUP_NODE_ADDED));
                                            svc_data.groupStatusMutable.postValue(
                                                    new Pair<>(group_id, new Pair<>(-1, -1)));
                                            break;
                                        }
                                }
                            } else {
                                queryLeAudioDevices();
                            }
                        }
                    }
                }
            };

    private final BroadcastReceiver hapClientIntentReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    final BluetoothDevice device =
                            intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);

                    if (allLeAudioDevicesMutable.getValue() != null) {
                        if (device != null) {
                            Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                    allLeAudioDevicesMutable.getValue().stream()
                                            .filter(
                                                    state ->
                                                            state.device
                                                                    .getAddress()
                                                                    .equals(device.getAddress()))
                                            .findAny();

                            if (valid_device_opt.isPresent()) {
                                LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                                LeAudioDeviceStateWrapper.HapData svc_data = valid_device.hapData;

                                switch (action) {
                                    case BluetoothHapClient.ACTION_HAP_CONNECTION_STATE_CHANGED:
                                        {
                                            final int toState =
                                                    intent.getIntExtra(
                                                            BluetoothHapClient.EXTRA_STATE, -1);
                                            svc_data.hapStateMutable.postValue(toState);
                                            break;
                                        }
                                    // Hidden API
                                    case "android.bluetooth.action.HAP_DEVICE_AVAILABLE":
                                        {
                                            final int features =
                                                    intent.getIntExtra(
                                                            "android.bluetooth.extra.HAP_FEATURES",
                                                            -1);
                                            svc_data.hapFeaturesMutable.postValue(features);
                                            break;
                                        }
                                    default:
                                        // Do nothing
                                        break;
                                }
                            }
                        }
                    }
                }
            };

    private final BroadcastReceiver volumeControlIntentReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    final BluetoothDevice device =
                            intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);

                    if (allLeAudioDevicesMutable.getValue() != null) {
                        if (device != null) {
                            Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                    allLeAudioDevicesMutable.getValue().stream()
                                            .filter(
                                                    state ->
                                                            state.device
                                                                    .getAddress()
                                                                    .equals(device.getAddress()))
                                            .findAny();

                            if (valid_device_opt.isPresent()) {
                                LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                                LeAudioDeviceStateWrapper.VolumeControlData svc_data =
                                        valid_device.volumeControlData;

                                switch (action) {
                                    case BluetoothVolumeControl.ACTION_CONNECTION_STATE_CHANGED:
                                        final int toState =
                                                intent.getIntExtra(
                                                        BluetoothVolumeControl.EXTRA_STATE, -1);
                                        if (toState == BluetoothVolumeControl.STATE_CONNECTED
                                                || toState
                                                        == BluetoothVolumeControl
                                                                .STATE_DISCONNECTED)
                                            svc_data.isConnectedMutable.postValue(
                                                    toState
                                                            == BluetoothVolumeControl
                                                                    .STATE_CONNECTED);
                                        break;
                                }
                            }
                        }
                    }
                }
            };
    private final MutableLiveData<BluetoothLeBroadcastMetadata> mBroadcastUpdateMutableLive;
    private final MutableLiveData<Pair<Integer /* reason */, Integer /* broadcastId */>>
            mBroadcastPlaybackStartedMutableLive;
    private final MutableLiveData<Pair<Integer /* reason */, Integer /* broadcastId */>>
            mBroadcastPlaybackStoppedMutableLive;
    private final MutableLiveData<Integer /* broadcastId */> mBroadcastAddedMutableLive;
    private final MutableLiveData<Pair<Integer /* reason */, Integer /* broadcastId */>>
            mBroadcastRemovedMutableLive;
    private final MutableLiveData<String> mBroadcastStatusMutableLive;
    private final BluetoothLeBroadcast.Callback mBroadcasterCallback =
            new BluetoothLeBroadcast.Callback() {
                @Override
                public void onBroadcastStarted(int reason, int broadcastId) {
                    if ((reason != BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST)
                            && (reason != BluetoothStatusCodes.REASON_LOCAL_STACK_REQUEST)) {
                        mBroadcastStatusMutableLive.postValue(
                                "Unable to create broadcast: "
                                        + broadcastId
                                        + ", reason: "
                                        + reason);
                    }

                    mBroadcastAddedMutableLive.postValue(broadcastId);
                    if (mLocalBroadcastEventListener != null) {
                        mLocalBroadcastEventListener.onBroadcastStarted(broadcastId);
                    }
                }

                @Override
                public void onBroadcastStartFailed(int reason) {
                    mBroadcastStatusMutableLive.postValue(
                            "Unable to START broadcast due to reason: " + reason);
                }

                @Override
                public void onBroadcastStopped(int reason, int broadcastId) {
                    mBroadcastRemovedMutableLive.postValue(new Pair<>(reason, broadcastId));
                    if (mLocalBroadcastEventListener != null) {
                        mLocalBroadcastEventListener.onBroadcastStopped(broadcastId);
                    }
                }

                @Override
                public void onBroadcastStopFailed(int reason) {
                    mBroadcastStatusMutableLive.postValue(
                            "Unable to STOP broadcast due to reason: " + reason);
                }

                @Override
                public void onPlaybackStarted(int reason, int broadcastId) {
                    mBroadcastPlaybackStartedMutableLive.postValue(new Pair<>(reason, broadcastId));
                }

                @Override
                public void onPlaybackStopped(int reason, int broadcastId) {
                    mBroadcastPlaybackStoppedMutableLive.postValue(new Pair<>(reason, broadcastId));
                }

                @Override
                public void onBroadcastUpdated(int reason, int broadcastId) {
                    mBroadcastStatusMutableLive.postValue(
                            "Broadcast "
                                    + broadcastId
                                    + "has been updated due to reason: "
                                    + reason);
                    if (mLocalBroadcastEventListener != null) {
                        mLocalBroadcastEventListener.onBroadcastUpdated(broadcastId);
                    }
                }

                @Override
                public void onBroadcastUpdateFailed(int reason, int broadcastId) {
                    mBroadcastStatusMutableLive.postValue(
                            "Unable to UPDATE broadcast "
                                    + broadcastId
                                    + " due to reason: "
                                    + reason);
                }

                @Override
                public void onBroadcastMetadataChanged(
                        int broadcastId, BluetoothLeBroadcastMetadata metadata) {
                    mBroadcastUpdateMutableLive.postValue(metadata);
                    if (mLocalBroadcastEventListener != null) {
                        mLocalBroadcastEventListener.onBroadcastMetadataChanged(
                                broadcastId, metadata);
                    }
                }
            };

    // TODO: Add behaviors in empty methods if necessary.
    private final BluetoothLeBroadcastAssistant.Callback mBroadcastAssistantCallback =
            new BluetoothLeBroadcastAssistant.Callback() {
                @Override
                public void onSearchStarted(int reason) {}

                @Override
                public void onSearchStartFailed(int reason) {}

                @Override
                public void onSearchStopped(int reason) {}

                @Override
                public void onSearchStopFailed(int reason) {}

                @Override
                public void onSourceFound(BluetoothLeBroadcastMetadata source) {
                    Log.d("BluetoothProxy", "onSourceFound");
                    if (mBassEventListener != null) {
                        mBassEventListener.onSourceFound(source);
                    }
                }

                @Override
                public void onSourceAdded(BluetoothDevice sink, int sourceId, int reason) {}

                @Override
                public void onSourceAddFailed(
                        BluetoothDevice sink, BluetoothLeBroadcastMetadata source, int reason) {}

                @Override
                public void onSourceModified(BluetoothDevice sink, int sourceId, int reason) {}

                @Override
                public void onSourceModifyFailed(BluetoothDevice sink, int sourceId, int reason) {}

                @Override
                public void onSourceRemoved(BluetoothDevice sink, int sourceId, int reason) {}

                @Override
                public void onSourceRemoveFailed(BluetoothDevice sink, int sourceId, int reason) {}

                @Override
                public void onReceiveStateChanged(
                        BluetoothDevice sink,
                        int sourceId,
                        BluetoothLeBroadcastReceiveState state) {
                    Log.d("BluetoothProxy", "onReceiveStateChanged");
                    if (allLeAudioDevicesMutable.getValue() != null) {
                        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                allLeAudioDevicesMutable.getValue().stream()
                                        .filter(
                                                stateWrapper ->
                                                        stateWrapper
                                                                .device
                                                                .getAddress()
                                                                .equals(sink.getAddress()))
                                        .findAny();

                        if (!valid_device_opt.isPresent()) return;

                        LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                        LeAudioDeviceStateWrapper.BassData svc_data = valid_device.bassData;

                        /**
                         * From "Introducing-Bluetooth-LE-Audio-book" 8.6.3.1:
                         *
                         * <p>The Source_ID is an Acceptor generated number which is used to
                         * identify a specific set of broadcast device and BIG information. It is
                         * local to an Acceptor and used as a reference for a Broadcast Assistant.
                         * In the case of a Coordinated Set of Acceptors, such as a left and right
                         * earbud, the Source_IDs are not related and may be different, even if both
                         * are receiving the same BIS, as each Acceptor independently creates their
                         * own Source ID values
                         */

                        /** Broadcast receiver's endpoint identifier. */
                        synchronized (this) {
                            HashMap<Integer, BluetoothLeBroadcastReceiveState> states =
                                    svc_data.receiverStatesMutable.getValue();
                            if (states == null) states = new HashMap<>();
                            states.put(state.getSourceId(), state);

                            // Use SetValue instead of PostValue() since we want to make it
                            // synchronous due to getValue() we do here as well
                            // Otherwise we could miss the update and store only the last
                            // receiver ID
                            //                    svc_data.receiverStatesMutable.setValue(states);
                            svc_data.receiverStatesMutable.postValue(states);
                        }
                    }
                }
            };

    private final BroadcastReceiver bassIntentReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    if (action.equals(
                            BluetoothLeBroadcastAssistant.ACTION_CONNECTION_STATE_CHANGED)) {
                        final BluetoothDevice device =
                                intent.getParcelableExtra(
                                        BluetoothDevice.EXTRA_DEVICE, BluetoothDevice.class);

                        if (allLeAudioDevicesMutable.getValue() != null) {
                            if (device != null) {
                                Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                        allLeAudioDevicesMutable.getValue().stream()
                                                .filter(
                                                        state ->
                                                                state.device
                                                                        .getAddress()
                                                                        .equals(
                                                                                device
                                                                                        .getAddress()))
                                                .findAny();

                                if (valid_device_opt.isPresent()) {
                                    LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                                    LeAudioDeviceStateWrapper.BassData svc_data =
                                            valid_device.bassData;

                                    final int toState =
                                            intent.getIntExtra(BluetoothProfile.EXTRA_STATE, -1);
                                    if (toState == STATE_CONNECTED || toState == STATE_DISCONNECTED)
                                        svc_data.isConnectedMutable.postValue(
                                                toState == STATE_CONNECTED);
                                }
                            }
                        }
                    }
                    // TODO: Remove this if unnecessary.
                    //          case
                    // BluetoothBroadcastAudioScan.ACTION_BASS_BROADCAST_ANNONCEMENT_AVAILABLE:
                    //              // FIXME: Never happen since there is no valid device with this
                    // intent
                    //              break;
                }
            };

    private BluetoothProxy(Application application) {
        this.application = application;
        bluetoothAdapter = BluetoothAdapter.getDefaultAdapter();

        enabledBluetoothMutable =
                new MutableLiveData<>(bluetoothAdapter != null && bluetoothAdapter.isEnabled());
        allLeAudioDevicesMutable = new MutableLiveData<>();

        mBroadcastUpdateMutableLive = new MutableLiveData<>();
        mBroadcastStatusMutableLive = new MutableLiveData<>();

        mBroadcastPlaybackStartedMutableLive = new MutableLiveData<>();
        mBroadcastPlaybackStoppedMutableLive = new MutableLiveData<>();
        mBroadcastAddedMutableLive = new MutableLiveData();
        mBroadcastRemovedMutableLive = new MutableLiveData<>();

        MutableLiveData<String> mBroadcastStatusMutableLive;

        mExecutor = Executors.newSingleThreadExecutor();

        adapterIntentFilter = new IntentFilter();
        adapterIntentFilter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        adapterIntentFilter.addAction(BluetoothAdapter.ACTION_STATE_CHANGED);
        application.registerReceiver(
                adapterIntentReceiver, adapterIntentFilter, Context.RECEIVER_EXPORTED);

        bassIntentFilter = new IntentFilter();
        bassIntentFilter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        bassIntentFilter.addAction(BluetoothLeBroadcastAssistant.ACTION_CONNECTION_STATE_CHANGED);
        application.registerReceiver(
                bassIntentReceiver, bassIntentFilter, Context.RECEIVER_EXPORTED);
    }

    // Lazy constructing Singleton acquire method
    public static BluetoothProxy getBluetoothProxy(Application application) {
        if (INSTANCE == null) {
            INSTANCE = new BluetoothProxy(application);
        }
        return (INSTANCE);
    }

    public void initProfiles() {
        if (profileListener != null) return;

        hapCallback =
                new BluetoothHapClient.Callback() {
                    @Override
                    public void onPresetSelected(
                            BluetoothDevice device, int presetIndex, int statusCode) {
                        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                allLeAudioDevicesMutable.getValue().stream()
                                        .filter(
                                                state ->
                                                        state.device
                                                                .getAddress()
                                                                .equals(device.getAddress()))
                                        .findAny();

                        if (!valid_device_opt.isPresent()) return;

                        LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                        LeAudioDeviceStateWrapper.HapData svc_data = valid_device.hapData;

                        svc_data.hapActivePresetIndexMutable.postValue(presetIndex);

                        svc_data.hapStatusMutable.postValue(
                                "Preset changed to " + presetIndex + ", reason: " + statusCode);
                    }

                    @Override
                    public void onPresetSelectionFailed(BluetoothDevice device, int statusCode) {
                        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                allLeAudioDevicesMutable.getValue().stream()
                                        .filter(
                                                state ->
                                                        state.device
                                                                .getAddress()
                                                                .equals(device.getAddress()))
                                        .findAny();

                        if (!valid_device_opt.isPresent()) return;

                        LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                        LeAudioDeviceStateWrapper.HapData svc_data = valid_device.hapData;

                        svc_data.hapStatusMutable.postValue(
                                "Select preset failed with status " + statusCode);
                    }

                    @Override
                    public void onPresetSelectionForGroupFailed(int hapGroupId, int statusCode) {
                        List<LeAudioDeviceStateWrapper> valid_devices = null;
                        if (hapGroupId != BluetoothCsipSetCoordinator.GROUP_ID_INVALID)
                            valid_devices =
                                    allLeAudioDevicesMutable.getValue().stream()
                                            .filter(
                                                    state ->
                                                            state.leAudioData != null
                                                                    && state.leAudioData
                                                                                    .nodeStatusMutable
                                                                                    .getValue()
                                                                            != null
                                                                    && state.leAudioData
                                                                            .nodeStatusMutable
                                                                            .getValue()
                                                                            .first
                                                                            .equals(hapGroupId))
                                            .collect(Collectors.toList());

                        if (valid_devices != null) {
                            for (LeAudioDeviceStateWrapper device : valid_devices) {
                                device.hapData.hapStatusMutable.postValue(
                                        "Select preset for group "
                                                + hapGroupId
                                                + " failed with status "
                                                + statusCode);
                            }
                        }
                    }

                    @Override
                    public void onPresetInfoChanged(
                            BluetoothDevice device,
                            List<BluetoothHapPresetInfo> presetInfoList,
                            int statusCode) {
                        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                allLeAudioDevicesMutable.getValue().stream()
                                        .filter(
                                                state ->
                                                        state.device
                                                                .getAddress()
                                                                .equals(device.getAddress()))
                                        .findAny();

                        if (!valid_device_opt.isPresent()) return;

                        LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                        LeAudioDeviceStateWrapper.HapData svc_data = valid_device.hapData;

                        svc_data.hapStatusMutable.postValue(
                                "Preset list changed due to status " + statusCode);
                        svc_data.hapPresetsMutable.postValue(presetInfoList);
                    }

                    @Override
                    public void onSetPresetNameFailed(BluetoothDevice device, int status) {
                        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                                allLeAudioDevicesMutable.getValue().stream()
                                        .filter(
                                                state ->
                                                        state.device
                                                                .getAddress()
                                                                .equals(device.getAddress()))
                                        .findAny();

                        if (!valid_device_opt.isPresent()) return;

                        LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                        LeAudioDeviceStateWrapper.HapData svc_data = valid_device.hapData;

                        svc_data.hapStatusMutable.postValue("Name set error: " + status);
                    }

                    @Override
                    public void onSetPresetNameForGroupFailed(int hapGroupId, int status) {
                        List<LeAudioDeviceStateWrapper> valid_devices = null;
                        if (hapGroupId != BluetoothCsipSetCoordinator.GROUP_ID_INVALID)
                            valid_devices =
                                    allLeAudioDevicesMutable.getValue().stream()
                                            .filter(
                                                    state ->
                                                            state.leAudioData != null
                                                                    && state.leAudioData
                                                                                    .nodeStatusMutable
                                                                                    .getValue()
                                                                            != null
                                                                    && state.leAudioData
                                                                            .nodeStatusMutable
                                                                            .getValue()
                                                                            .first
                                                                            .equals(hapGroupId))
                                            .collect(Collectors.toList());

                        if (valid_devices != null) {
                            for (LeAudioDeviceStateWrapper device : valid_devices) {
                                device.hapData.hapStatusMutable.postValue(
                                        "Group Name set error: " + status);
                            }
                        }
                    }
                };

        profileListener =
                new BluetoothProfile.ServiceListener() {
                    @Override
                    @FlaggedApi(Flags.FLAG_LEAUDIO_PERIPHERAL_FEATURE)
                    public void onServiceConnected(int i, BluetoothProfile bluetoothProfile) {
                        Log.d(
                                "BluetoothProxy",
                                "onServiceConnected(): i = "
                                        + i
                                        + " bluetoothProfile = "
                                        + bluetoothProfile);
                        switch (i) {
                            case BluetoothProfile.CSIP_SET_COORDINATOR:
                                bluetoothCsis = (BluetoothCsipSetCoordinator) bluetoothProfile;
                                break;
                            case BluetoothProfile.LE_AUDIO_PERIPHERAL:
                                mLeAudioPeripheral = (BluetoothLeAudioPeripheral) bluetoothProfile;
                                if (!mLeAudioPeripheralCallbackRegistered) {
                                    try {
                                        mLeAudioPeripheral.registerCallback(
                                                mExecutor, mLeAudioPeripheralCallback);
                                        mLeAudioPeripheralCallbackRegistered = true;
                                    } catch (Exception e) {
                                        Log.e(
                                                "LeAudioPeripheral:",
                                                " Probably not supported: Exception on registering"
                                                        + " callbacks: "
                                                        + e);
                                    }
                                }
                                break;
                            case BluetoothProfile.LE_AUDIO:
                                bluetoothLeAudio = (BluetoothLeAudio) bluetoothProfile;
                                if (!mLeAudioCallbackRegistered) {
                                    try {
                                        bluetoothLeAudio.registerCallback(
                                                mExecutor, mLeAudioCallbacks);
                                        mLeAudioCallbackRegistered = true;
                                    } catch (Exception e) {
                                        Log.e(
                                                "Unicast:",
                                                " Probably not supported: Exception on registering"
                                                        + " callbacks: "
                                                        + e);
                                    }
                                }
                                break;
                            case BluetoothProfile.VOLUME_CONTROL:
                                bluetoothVolumeControl = (BluetoothVolumeControl) bluetoothProfile;
                                break;
                            case BluetoothProfile.HAP_CLIENT:
                                bluetoothHapClient = (BluetoothHapClient) bluetoothProfile;
                                try {
                                    bluetoothHapClient.registerCallback(mExecutor, hapCallback);
                                } catch (IllegalArgumentException e) {
                                    Log.e("HAP", "Application callback already registered.");
                                }
                                break;
                            case BluetoothProfile.LE_AUDIO_BROADCAST:
                                mBluetoothLeBroadcast = (BluetoothLeBroadcast) bluetoothProfile;
                                try {
                                    mBluetoothLeBroadcast.registerCallback(
                                            mExecutor, mBroadcasterCallback);
                                } catch (IllegalArgumentException e) {
                                    Log.e("Broadcast", "Application callback already registered.");
                                }
                                break;
                            case BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT:
                                Log.d(
                                        "BluetoothProxy",
                                        "LE_AUDIO_BROADCAST_ASSISTANT Service connected");
                                mBluetoothLeBroadcastAssistant =
                                        (BluetoothLeBroadcastAssistant) bluetoothProfile;
                                try {
                                    mBluetoothLeBroadcastAssistant.registerCallback(
                                            mExecutor, mBroadcastAssistantCallback);
                                } catch (IllegalArgumentException e) {
                                    Log.e("BASS", "Application callback already registered.");
                                }
                                break;
                        }
                        queryLeAudioDevices();
                    }

                    @Override
                    public void onServiceDisconnected(int i) {}
                };

        initCsisProxy();
        initLeAudioProxy();
        initLeAudioPeripheralProxy();
        initVolumeControlProxy();
        initHapProxy();
        initLeAudioBroadcastProxy();
        initBassProxy();
    }

    public void cleanupProfiles() {
        if (profileListener == null) return;

        cleanupCsisProxy();
        cleanupLeAudioProxy();
        cleanupLeAudioPeripheralProxy();
        cleanupVolumeControlProxy();
        cleanupHapProxy();
        cleanupLeAudioBroadcastProxy();
        cleanupBassProxy();

        profileListener = null;
    }

    private void initCsisProxy() {
        if (!isCoordinatedSetProfileSupported()) return;
        if (bluetoothCsis == null) {
            bluetoothAdapter.getProfileProxy(
                    this.application, profileListener, BluetoothProfile.CSIP_SET_COORDINATOR);
        }
    }

    private void cleanupCsisProxy() {
        if (!isCoordinatedSetProfileSupported()) return;
        if (bluetoothCsis != null) {
            bluetoothAdapter.closeProfileProxy(BluetoothProfile.LE_AUDIO, bluetoothCsis);
        }
    }

    private void initLeAudioProxy() {
        if (!isLeAudioUnicastSupported()) return;
        if (bluetoothLeAudio == null) {
            bluetoothAdapter.getProfileProxy(
                    this.application, profileListener, BluetoothProfile.LE_AUDIO);
        }

        intentFilter = new IntentFilter();
        intentFilter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        intentFilter.addAction(BluetoothLeAudio.ACTION_LE_AUDIO_CONNECTION_STATE_CHANGED);
        application.registerReceiver(
                leAudioIntentReceiver, intentFilter, Context.RECEIVER_EXPORTED);
    }

    private void cleanupLeAudioProxy() {
        if (!isLeAudioUnicastSupported()) return;
        if (bluetoothLeAudio != null) {
            bluetoothAdapter.closeProfileProxy(BluetoothProfile.LE_AUDIO, bluetoothLeAudio);
            application.unregisterReceiver(leAudioIntentReceiver);
        }
    }

    private void initLeAudioPeripheralProxy() {
        if (!isLeAudioUnicastSupported()) return;
        if (mLeAudioPeripheral == null) {
            bluetoothAdapter.getProfileProxy(
                    this.application, profileListener, BluetoothProfile.LE_AUDIO_PERIPHERAL);
        }

        IntentFilter filter = new IntentFilter();
        filter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        filter.addAction(
                "android.bluetooth.le-audio-peripheral.profile.action.CONNECTION_STATE_CHANGED");
        application.registerReceiver(
                leAudioPeripheralIntentReceiver, filter, Context.RECEIVER_EXPORTED);
    }

    private void cleanupLeAudioPeripheralProxy() {
        if (!isLeAudioUnicastSupported()) return;
        if (mLeAudioPeripheral != null) {
            mLeAudioPeripheral.unregisterCallback(mLeAudioPeripheralCallback);
            bluetoothAdapter.closeProfileProxy(
                    BluetoothProfile.LE_AUDIO_PERIPHERAL, mLeAudioPeripheral);
            application.unregisterReceiver(leAudioPeripheralIntentReceiver);
        }
    }

    private void initVolumeControlProxy() {
        if (!isVolumeControlClientSupported()) return;
        bluetoothAdapter.getProfileProxy(
                this.application, profileListener, BluetoothProfile.VOLUME_CONTROL);

        intentFilter = new IntentFilter();
        intentFilter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        intentFilter.addAction(BluetoothVolumeControl.ACTION_CONNECTION_STATE_CHANGED);
        application.registerReceiver(
                volumeControlIntentReceiver, intentFilter, Context.RECEIVER_EXPORTED);
    }

    private void cleanupVolumeControlProxy() {
        if (!isVolumeControlClientSupported()) return;
        if (bluetoothVolumeControl != null) {
            bluetoothAdapter.closeProfileProxy(
                    BluetoothProfile.VOLUME_CONTROL, bluetoothVolumeControl);
            application.unregisterReceiver(volumeControlIntentReceiver);
        }
    }

    private void initHapProxy() {
        if (!isLeAudioHearingAccessClientSupported()) return;
        bluetoothAdapter.getProfileProxy(
                this.application, profileListener, BluetoothProfile.HAP_CLIENT);

        intentFilter = new IntentFilter();
        intentFilter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        intentFilter.addAction(BluetoothHapClient.ACTION_HAP_CONNECTION_STATE_CHANGED);
        intentFilter.addAction("android.bluetooth.action.HAP_DEVICE_AVAILABLE");
        application.registerReceiver(
                hapClientIntentReceiver, intentFilter, Context.RECEIVER_EXPORTED);
    }

    private void cleanupHapProxy() {
        if (!isLeAudioHearingAccessClientSupported()) return;
        if (bluetoothHapClient != null) {
            bluetoothHapClient.unregisterCallback(hapCallback);
            bluetoothAdapter.closeProfileProxy(BluetoothProfile.HAP_CLIENT, bluetoothHapClient);
            application.unregisterReceiver(hapClientIntentReceiver);
        }
    }

    private void initBassProxy() {
        if (!isLeAudioBroadcastScanAssistantSupported()) return;
        bluetoothAdapter.getProfileProxy(
                this.application, profileListener, BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT);
    }

    private void cleanupBassProxy() {
        if (!isLeAudioBroadcastScanAssistantSupported()) return;
        if (mBluetoothLeBroadcastAssistant != null) {
            mBluetoothLeBroadcastAssistant.unregisterCallback(mBroadcastAssistantCallback);
            bluetoothAdapter.closeProfileProxy(
                    BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT, mBluetoothLeBroadcastAssistant);
        }
    }

    private Boolean checkForEnabledBluetooth() {
        Boolean current_state = bluetoothAdapter.isEnabled();

        // Force the update since event may not come if bt was already enabled
        if (!Objects.equals(enabledBluetoothMutable.getValue(), current_state))
            enabledBluetoothMutable.setValue(current_state);

        return current_state;
    }

    public void queryLeAudioDevices() {
        if (!checkForEnabledBluetooth()) {
            return;
        }
        // Consider those with the ASC service as valid devices
        List<LeAudioDeviceStateWrapper> validDevices = new ArrayList<>();
        Set<BluetoothDevice> allDevices = new HashSet<>();
        if (bluetoothAdapter.getBondedDevices() != null) {
            allDevices.addAll(bluetoothAdapter.getBondedDevices());
        }
        if (mLeAudioPeripheral != null) {
            allDevices.addAll(
                    mLeAudioPeripheral.getDevicesMatchingConnectionStates(
                            new int[] {
                                BluetoothProfile.STATE_CONNECTED,
                                BluetoothProfile.STATE_CONNECTING,
                                BluetoothProfile.STATE_DISCONNECTED,
                                BluetoothProfile.STATE_DISCONNECTING
                            }));
        }

        for (BluetoothDevice dev : allDevices) {
            LeAudioDeviceStateWrapper state_wrapper = new LeAudioDeviceStateWrapper(dev);
            Boolean valid_device = false;
            final List uuidList =
                    Arrays.asList(dev.getUuids() != null ? dev.getUuids() : new ParcelUuid[0]);

            boolean hasLeAudioUuid =
                    uuidList.contains(
                            ParcelUuid.fromString(
                                    application.getString(R.string.svc_uuid_le_audio)));

            boolean isKnownToLeAudioPeripheral =
                    mLeAudioPeripheral != null
                            && mLeAudioPeripheral
                                    .getDevicesMatchingConnectionStates(
                                            new int[] {
                                                BluetoothProfile.STATE_CONNECTED,
                                                BluetoothProfile.STATE_CONNECTING,
                                                BluetoothProfile.STATE_DISCONNECTED,
                                                BluetoothProfile.STATE_DISCONNECTING
                                            })
                                    .contains(dev);
            boolean hasTmapUuid = uuidList.contains(TMAP_UUID);
            boolean isLikelyCentral =
                    hasTmapUuid
                            && !hasLeAudioUuid
                            && (dev.getBondState() == BluetoothDevice.BOND_BONDED);

            if (hasLeAudioUuid || isKnownToLeAudioPeripheral || isLikelyCentral) {
                if (hasLeAudioUuid) {
                    if (state_wrapper.leAudioData == null)
                        state_wrapper.leAudioData = new LeAudioDeviceStateWrapper.LeAudioData();
                }
                if (isKnownToLeAudioPeripheral || isLikelyCentral) {
                    if (state_wrapper.leAudioPeripheralData == null) {
                        state_wrapper.leAudioPeripheralData =
                                new LeAudioDeviceStateWrapper.LeAudioPeripheralData();
                    }

                    // Set default connection state to disconnected to avoid null pointer in
                    // observer
                    if (state_wrapper.leAudioPeripheralData.isConnectedMutable.getValue() == null) {
                        state_wrapper.leAudioPeripheralData.isConnectedMutable.postValue(false);
                    }
                }
                valid_device = true;

                if (hasLeAudioUuid && bluetoothLeAudio != null) {
                    state_wrapper.leAudioData.isConnectedMutable.postValue(
                            bluetoothLeAudio.getConnectionState(dev)
                                    == BluetoothLeAudio.STATE_CONNECTED);
                    int group_id = bluetoothLeAudio.getGroupId(dev);
                    state_wrapper.leAudioData.nodeStatusMutable.setValue(
                            new Pair<>(group_id, GROUP_NODE_ADDED));
                    state_wrapper.leAudioData.groupStatusMutable.setValue(
                            new Pair<>(group_id, new Pair<>(-1, -1)));
                }
                if ((isKnownToLeAudioPeripheral || isLikelyCentral) && mLeAudioPeripheral != null) {
                    boolean isConnected =
                            mLeAudioPeripheral.getConnectionState(dev)
                                    == BluetoothProfile.STATE_CONNECTED;
                    state_wrapper.leAudioPeripheralData.isConnectedMutable.postValue(isConnected);

                    int enabledStreams = getLocalEnabledStreamTypes(dev);
                    if (isConnected) {
                        enabledStreams = mLeAudioPeripheral.getEnabledStreamTypes(dev);
                        mLocalEnabledStreamTypes.put(dev.getAddress(), enabledStreams);
                    }
                    state_wrapper.leAudioPeripheralData.enabledStreamTypesMutable.postValue(
                            enabledStreams);
                }
            }

            if (uuidList.contains(
                    ParcelUuid.fromString(
                            application.getString(R.string.svc_uuid_volume_control)))) {
                if (state_wrapper.volumeControlData == null) {
                    state_wrapper.volumeControlData =
                            new LeAudioDeviceStateWrapper.VolumeControlData();
                }
                valid_device = true;

                if (bluetoothVolumeControl != null) {
                    state_wrapper.volumeControlData.isConnectedMutable.postValue(
                            bluetoothVolumeControl.getConnectionState(dev)
                                    == BluetoothVolumeControl.STATE_CONNECTED);
                    // FIXME: We don't have the api to get the volume and mute states? :(
                }
            }

            if (uuidList.contains(
                    ParcelUuid.fromString(application.getString(R.string.svc_uuid_has)))) {
                if (state_wrapper.hapData == null) {
                    state_wrapper.hapData = new LeAudioDeviceStateWrapper.HapData();
                }
                valid_device = true;

                if (bluetoothHapClient != null) {
                    state_wrapper.hapData.hapStateMutable.postValue(
                            bluetoothHapClient.getConnectionState(dev));
                    boolean is_connected =
                            bluetoothHapClient.getConnectionState(dev)
                                    == BluetoothHapClient.STATE_CONNECTED;
                    if (is_connected) {
                        // Use hidden API
                        try {
                            Method getFeaturesMethod =
                                    BluetoothHapClient.class.getDeclaredMethod(
                                            "getFeatures", BluetoothDevice.class);
                            getFeaturesMethod.setAccessible(true);
                            state_wrapper.hapData.hapFeaturesMutable.postValue(
                                    (Integer) getFeaturesMethod.invoke(bluetoothHapClient, dev));
                        } catch (NoSuchMethodException
                                | IllegalAccessException
                                | InvocationTargetException e) {
                            state_wrapper.hapData.hapStatusMutable.postValue(
                                    "Hidden API for getFeatures not accessible.");
                        }

                        state_wrapper.hapData.hapPresetsMutable.postValue(
                                bluetoothHapClient.getAllPresetInfo(dev));
                        try {
                            Method getActivePresetIndexMethod =
                                    BluetoothHapClient.class.getDeclaredMethod(
                                            "getActivePresetIndex", BluetoothDevice.class);
                            getActivePresetIndexMethod.setAccessible(true);
                            state_wrapper.hapData.hapActivePresetIndexMutable.postValue(
                                    (Integer)
                                            getActivePresetIndexMethod.invoke(
                                                    bluetoothHapClient, dev));
                        } catch (NoSuchMethodException
                                | IllegalAccessException
                                | InvocationTargetException e) {
                            state_wrapper.hapData.hapStatusMutable.postValue(
                                    "Hidden API for getFeatures not accessible.");
                        }
                    }
                }
            }

            if (uuidList.contains(
                    ParcelUuid.fromString(
                            application.getString(R.string.svc_uuid_broadcast_audio)))) {
                if (state_wrapper.bassData == null) {
                    state_wrapper.bassData = new LeAudioDeviceStateWrapper.BassData();
                }
                valid_device = true;

                if (mBluetoothLeBroadcastAssistant != null) {
                    boolean is_connected =
                            mBluetoothLeBroadcastAssistant.getConnectionState(dev)
                                    == STATE_CONNECTED;
                    state_wrapper.bassData.isConnectedMutable.setValue(is_connected);
                }
            }

            if (valid_device) validDevices.add(state_wrapper);
        }

        // Sort devices: Connected devices first, then alphabetically by device name.
        validDevices.sort(
                (d1, d2) -> {
                    boolean c1 = false;
                    if (bluetoothLeAudio != null && d1.leAudioData != null) {
                        c1 =
                                bluetoothLeAudio.getConnectionState(d1.device)
                                        == BluetoothProfile.STATE_CONNECTED;
                    }
                    if (!c1 && mLeAudioPeripheral != null && d1.leAudioPeripheralData != null) {
                        c1 =
                                mLeAudioPeripheral.getConnectionState(d1.device)
                                        == BluetoothProfile.STATE_CONNECTED;
                    }

                    boolean c2 = false;
                    if (bluetoothLeAudio != null && d2.leAudioData != null) {
                        c2 =
                                bluetoothLeAudio.getConnectionState(d2.device)
                                        == BluetoothProfile.STATE_CONNECTED;
                    }
                    if (!c2 && mLeAudioPeripheral != null && d2.leAudioPeripheralData != null) {
                        c2 =
                                mLeAudioPeripheral.getConnectionState(d2.device)
                                        == BluetoothProfile.STATE_CONNECTED;
                    }

                    if (c1 != c2) {
                        return c1 ? -1 : 1;
                    }
                    String name1 = d1.device.getName() != null ? d1.device.getName() : "";
                    String name2 = d2.device.getName() != null ? d2.device.getName() : "";
                    return name1.compareToIgnoreCase(name2);
                });

        // Async update
        allLeAudioDevicesMutable.postValue(validDevices);
    }

    public void connectLeAudio(BluetoothDevice device, boolean connect) {
        if (bluetoothLeAudio != null) {
            if (connect) {
                try {
                    Method connectMethod =
                            BluetoothLeAudio.class.getDeclaredMethod(
                                    "connect", BluetoothDevice.class);
                    connectMethod.setAccessible(true);
                    connectMethod.invoke(bluetoothLeAudio, device);
                } catch (NoSuchMethodException
                        | IllegalAccessException
                        | InvocationTargetException e) {
                    // Do nothing
                }
            } else {
                try {
                    Method disconnectMethod =
                            BluetoothLeAudio.class.getDeclaredMethod(
                                    "disconnect", BluetoothDevice.class);
                    disconnectMethod.setAccessible(true);
                    disconnectMethod.invoke(bluetoothLeAudio, device);
                } catch (NoSuchMethodException
                        | IllegalAccessException
                        | InvocationTargetException e) {
                    // Do nothing
                }
            }
        }
    }

    private Map<String, Integer> mLocalEnabledStreamTypes = new HashMap<>();

    public int getLocalEnabledStreamTypes(BluetoothDevice device) {
        return mLocalEnabledStreamTypes.getOrDefault(
                device.getAddress(), 31); // 31 is all stream types
    }

    public void setPeripheralStreamTypesEnabled(
            BluetoothDevice device, int streamTypes, boolean enabled) {
        int current = getLocalEnabledStreamTypes(device);
        int newTypes = enabled ? (current | streamTypes) : (current & ~streamTypes);
        mLocalEnabledStreamTypes.put(device.getAddress(), newTypes);

        if (mLeAudioPeripheral != null
                && mLeAudioPeripheral.getConnectionState(device)
                        == BluetoothProfile.STATE_CONNECTED) {
            mLeAudioPeripheral.setStreamTypesEnabled(device, streamTypes, enabled);
        }

        if (allLeAudioDevicesMutable.getValue() != null) {
            Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                    allLeAudioDevicesMutable.getValue().stream()
                            .filter(state -> state.device.getAddress().equals(device.getAddress()))
                            .findAny();
            if (valid_device_opt.isPresent()
                    && valid_device_opt.get().leAudioPeripheralData != null) {
                valid_device_opt
                        .get()
                        .leAudioPeripheralData
                        .enabledStreamTypesMutable
                        .postValue(newTypes);
            }
        }
    }

    public void getPeripheralEnabledStreamTypes(BluetoothDevice device) {
        if (allLeAudioDevicesMutable.getValue() != null) {
            Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                    allLeAudioDevicesMutable.getValue().stream()
                            .filter(state -> state.device.getAddress().equals(device.getAddress()))
                            .findAny();

            if (valid_device_opt.isPresent()) {
                LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
                if (valid_device.leAudioPeripheralData != null) {
                    int enabledStreams = getLocalEnabledStreamTypes(device);
                    if (mLeAudioPeripheral != null
                            && mLeAudioPeripheral.getConnectionState(device)
                                    == BluetoothProfile.STATE_CONNECTED) {
                        enabledStreams = mLeAudioPeripheral.getEnabledStreamTypes(device);
                        mLocalEnabledStreamTypes.put(device.getAddress(), enabledStreams);
                    }
                    valid_device.leAudioPeripheralData.enabledStreamTypesMutable.postValue(
                            enabledStreams);
                }
            }
        }
    }

    public void streamAction(Integer group_id, int action, Integer content_type) {
        if (bluetoothLeAudio != null) {
            switch (action) {
                case 0:
                    // No longer available, not needed
                    // bluetoothLeAudio.groupStream(group_id, content_type);
                    break;
                case 1:
                    // No longer available, not needed
                    // bluetoothLeAudio.groupSuspend(group_id);
                    break;
                case 2:
                    // No longer available, not needed
                    // bluetoothLeAudio.groupStop(group_id);
                    break;
                default:
                    break;
            }
        }
    }

    public void groupSet(BluetoothDevice device, Integer group_id) {
        if (bluetoothLeAudio == null) return;

        try {
            Method groupAddNodeMethod =
                    BluetoothLeAudio.class.getDeclaredMethod(
                            "groupAddNode", int.class, BluetoothDevice.class);
            groupAddNodeMethod.setAccessible(true);
            groupAddNodeMethod.invoke(bluetoothLeAudio, group_id, device);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            // Do nothing
        }
    }

    public void groupUnset(BluetoothDevice device, Integer group_id) {
        if (bluetoothLeAudio == null) return;

        try {
            Method groupRemoveNodeMethod =
                    BluetoothLeAudio.class.getDeclaredMethod(
                            "groupRemoveNode", int.class, BluetoothDevice.class);
            groupRemoveNodeMethod.setAccessible(true);
            groupRemoveNodeMethod.invoke(bluetoothLeAudio, group_id, device);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            // Do nothing
        }
    }

    public void groupSetLock(Integer group_id, boolean lock) {
        if (bluetoothCsis == null) return;

        Log.d("Lock", "lock: " + lock);
        if (lock) {
            if (mGroupLocks.containsKey(group_id)) {
                Log.e(
                        "Lock",
                        "group" + group_id + " is already in locking process or locked: " + lock);
                return;
            }

            UUID uuid =
                    bluetoothCsis.lockGroup(
                            group_id,
                            mExecutor,
                            (int group, int op_status, boolean is_locked) -> {
                                Log.d("LockCb", "lock: " + is_locked + " status: " + op_status);
                                if (((op_status == BluetoothStatusCodes.SUCCESS)
                                                || (op_status
                                                        == BluetoothStatusCodes
                                                                .ERROR_CSIP_LOCKED_GROUP_MEMBER_LOST))
                                        && (group != BluetoothLeAudio.GROUP_ID_INVALID)) {
                                    allLeAudioDevicesMutable
                                            .getValue()
                                            .forEach(
                                                    (dev_wrapper) -> {
                                                        if (dev_wrapper.leAudioData
                                                                                .nodeStatusMutable
                                                                                .getValue()
                                                                        != null
                                                                && dev_wrapper
                                                                        .leAudioData
                                                                        .nodeStatusMutable
                                                                        .getValue()
                                                                        .first
                                                                        .equals(group_id)) {
                                                            dev_wrapper.leAudioData
                                                                    .groupLockStateMutable
                                                                    .postValue(
                                                                            new Pair<
                                                                                    Integer,
                                                                                    Boolean>(
                                                                                    group,
                                                                                    is_locked));
                                                        }
                                                    });
                                } else {
                                    // TODO: Set error status so it could be notified/toasted to the
                                    // user
                                }

                                if (!is_locked) mGroupLocks.remove(group_id);
                            });
            // Store the lock key
            mGroupLocks.put(group_id, uuid);
        } else {
            if (!mGroupLocks.containsKey(group_id)) return;

            // Use the stored lock key
            bluetoothCsis.unlockGroup(mGroupLocks.get(group_id));
            mGroupLocks.remove(group_id);
        }
    }

    public void connectBass(BluetoothDevice device, boolean connect) {
        if (mBluetoothLeBroadcastAssistant != null) {
            if (connect) {
                mBluetoothLeBroadcastAssistant.setConnectionPolicy(
                        device, CONNECTION_POLICY_ALLOWED);
            } else {
                mBluetoothLeBroadcastAssistant.setConnectionPolicy(
                        device, CONNECTION_POLICY_FORBIDDEN);
            }
        }
    }

    public boolean scanForBroadcasts(@Nullable BluetoothDevice scanDelegator, boolean scan) {
        if (mBluetoothLeBroadcastAssistant != null) {
            // Note: startSearchingForSources() does not support scanning on behalf of
            // a specific device - it only searches for all BASS connected devices.
            // Therefore, we manage the list of the devices and start/stop the scanning.
            if (scan) {
                if (scanDelegator != null) {
                    mBroadcastScanDelegatorDevices.add(scanDelegator);
                }
                try {
                    mBluetoothLeBroadcastAssistant.startSearchingForSources(new ArrayList<>());
                } catch (IllegalArgumentException e) {
                    Log.e("BluetoothProxy", " Unexpected " + e);
                }
                if (mBassEventListener != null) {
                    mBassEventListener.onScanningStateChanged(true);
                }
            } else {
                if (scanDelegator != null) {
                    mBroadcastScanDelegatorDevices.remove(scanDelegator);
                }
                if (mBroadcastScanDelegatorDevices.isEmpty()) {
                    try {
                        mBluetoothLeBroadcastAssistant.stopSearchingForSources();
                        if (mBassEventListener != null) {
                            mBassEventListener.onScanningStateChanged(false);
                        }
                    } catch (IllegalArgumentException e) {
                        Log.e("BluetoothProxy", " Unexpected " + e);
                    }
                }
            }
            return true;
        }
        return false;
    }

    public boolean stopBroadcastObserving() {
        if (mBluetoothLeBroadcastAssistant != null) {
            mBroadcastScanDelegatorDevices.clear();
            try {
                mBluetoothLeBroadcastAssistant.stopSearchingForSources();
            } catch (IllegalArgumentException e) {
                Log.e("BluetoothProxy", " Unexpected " + e);
            }

            if (mBassEventListener != null) {
                mBassEventListener.onScanningStateChanged(false);
            }
            return true;
        }
        return false;
    }

    // TODO: Uncomment this method if necessary
    //    public boolean getBroadcastReceiverState(BluetoothDevice device, int receiver_id) {
    //        if (mBluetoothLeBroadcastAssistant != null) {
    //            return mBluetoothLeBroadcastAssistant.getBroadcastReceiverState(device,
    // receiver_id);
    //        }
    //        return false;
    //    }

    public boolean addBroadcastSource(
            BluetoothDevice sink, BluetoothLeBroadcastMetadata sourceMetadata) {
        if (mBluetoothLeBroadcastAssistant != null) {
            mBluetoothLeBroadcastAssistant.addSource(sink, sourceMetadata, true /* isGroupOp */);
            return true;
        }
        return false;
    }

    public boolean modifyBroadcastSource(
            BluetoothDevice sink, int sourceId, BluetoothLeBroadcastMetadata metadata) {
        if (mBluetoothLeBroadcastAssistant != null) {
            mBluetoothLeBroadcastAssistant.modifySource(sink, sourceId, metadata);
            return true;
        }
        return false;
    }

    public boolean removeBroadcastSource(BluetoothDevice sink, int sourceId) {
        if (mBluetoothLeBroadcastAssistant != null) {
            mBluetoothLeBroadcastAssistant.removeSource(sink, sourceId);
            return true;
        }
        return false;
    }

    public void setVolume(BluetoothDevice device, int volume) {
        if (bluetoothLeAudio != null && !bluetoothLeAudio.getConnectedDevices().isEmpty()) {
            bluetoothLeAudio.setVolume(volume);
        } else if (bluetoothVolumeControl != null) {
            bluetoothVolumeControl.setVolumeOffset(device, volume);
        }
    }

    public LiveData<Boolean> getBluetoothEnabled() {
        return enabledBluetoothMutable;
    }

    public LiveData<List<LeAudioDeviceStateWrapper>> getAllLeAudioDevices() {
        return allLeAudioDevicesMutable;
    }

    public void connectHap(BluetoothDevice device, boolean connect) {
        if (bluetoothHapClient != null) {
            if (connect) {
                bluetoothHapClient.setConnectionPolicy(device, CONNECTION_POLICY_ALLOWED);
            } else {
                bluetoothHapClient.setConnectionPolicy(device, CONNECTION_POLICY_FORBIDDEN);
            }
        }
    }

    public void connectGattBr(
            Context context, LeAudioDeviceStateWrapper device_wrapper, boolean connect) {
        BluetoothGatt bluetoothGatt = bluetoothGattMap.get(device_wrapper);
        if (bluetoothGatt == null) {
            bluetoothGatt =
                    device_wrapper.device.connectGatt(
                            context,
                            false,
                            new BluetoothGattCallback() {
                                public void onConnectionStateChange(
                                        BluetoothGatt gatt, int status, int newState) {
                                    LeAudioDeviceStateWrapper device_wrapper = null;
                                    for (Map.Entry<LeAudioDeviceStateWrapper, BluetoothGatt> entry :
                                            bluetoothGattMap.entrySet()) {
                                        if (gatt == entry.getValue()) {
                                            device_wrapper = entry.getKey();
                                            break;
                                        }
                                    }
                                    if (device_wrapper == null) {
                                        return;
                                    }

                                    switch (newState) {
                                        case STATE_DISCONNECTED:
                                            device_wrapper.isGattBrConnectedMutable.postValue(
                                                    false);
                                            break;
                                        case STATE_CONNECTED:
                                            device_wrapper.isGattBrConnectedMutable.postValue(true);
                                            break;
                                        default:
                                            break;
                                    }
                                }
                            },
                            BluetoothDevice.TRANSPORT_BREDR);
            bluetoothGattMap.put(device_wrapper, bluetoothGatt);
        }

        if (bluetoothGatt == null) {
            return;
        }

        if (connect) {
            bluetoothGatt.connect();
        } else {
            bluetoothGatt.disconnect();
        }
    }

    public boolean hapReadPresetInfo(BluetoothDevice device, int preset_index) {
        if (bluetoothHapClient == null) return false;

        BluetoothHapPresetInfo new_preset = null;

        // Use hidden API
        try {
            Method getPresetInfoMethod =
                    BluetoothHapClient.class.getDeclaredMethod(
                            "getPresetInfo", BluetoothDevice.class, int.class);
            getPresetInfoMethod.setAccessible(true);

            new_preset =
                    (BluetoothHapPresetInfo)
                            getPresetInfoMethod.invoke(bluetoothHapClient, device, preset_index);
            if (new_preset == null) return false;
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            // Do nothing'
            return false;
        }

        Optional<LeAudioDeviceStateWrapper> valid_device_opt =
                allLeAudioDevicesMutable.getValue().stream()
                        .filter(state -> state.device.getAddress().equals(device.getAddress()))
                        .findAny();

        if (!valid_device_opt.isPresent()) return false;

        LeAudioDeviceStateWrapper valid_device = valid_device_opt.get();
        LeAudioDeviceStateWrapper.HapData svc_data = valid_device.hapData;

        List current_presets = svc_data.hapPresetsMutable.getValue();
        if (current_presets == null) current_presets = new ArrayList<BluetoothHapPresetInfo>();

        // Remove old one and add back the new one
        ListIterator<BluetoothHapPresetInfo> iter = current_presets.listIterator();
        while (iter.hasNext()) {
            if (iter.next().getIndex() == new_preset.getIndex()) {
                iter.remove();
            }
        }
        current_presets.add(new_preset);

        svc_data.hapPresetsMutable.postValue(current_presets);
        return true;
    }

    public boolean hapSetActivePreset(BluetoothDevice device, int preset_index) {
        if (bluetoothHapClient == null) return false;

        bluetoothHapClient.selectPreset(device, preset_index);
        return true;
    }

    public boolean hapSetActivePresetForGroup(BluetoothDevice device, int preset_index) {
        if (bluetoothHapClient == null) return false;

        int groupId = bluetoothLeAudio.getGroupId(device);
        bluetoothHapClient.selectPresetForGroup(groupId, preset_index);
        return true;
    }

    public boolean hapChangePresetName(BluetoothDevice device, int preset_index, String name) {
        if (bluetoothHapClient == null) return false;

        bluetoothHapClient.setPresetName(device, preset_index, name);
        return true;
    }

    public boolean hapPreviousDevicePreset(BluetoothDevice device) {
        if (bluetoothHapClient == null) return false;

        // Use hidden API
        try {
            Method switchToPreviousPresetMethod =
                    BluetoothHapClient.class.getDeclaredMethod(
                            "switchToPreviousPreset", BluetoothDevice.class);
            switchToPreviousPresetMethod.setAccessible(true);

            switchToPreviousPresetMethod.invoke(bluetoothHapClient, device);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            return false;
        }
        return true;
    }

    public boolean hapNextDevicePreset(BluetoothDevice device) {
        if (bluetoothHapClient == null) return false;

        // Use hidden API
        try {
            Method switchToNextPresetMethod =
                    BluetoothHapClient.class.getDeclaredMethod(
                            "switchToNextPreset", BluetoothDevice.class);
            switchToNextPresetMethod.setAccessible(true);

            switchToNextPresetMethod.invoke(bluetoothHapClient, device);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            return false;
        }
        return true;
    }

    public boolean hapPreviousGroupPreset(int group_id) {
        if (bluetoothHapClient == null) return false;

        // Use hidden API
        try {
            Method switchToPreviousPresetForGroupMethod =
                    BluetoothHapClient.class.getDeclaredMethod(
                            "switchToPreviousPresetForGroup", int.class);
            switchToPreviousPresetForGroupMethod.setAccessible(true);

            switchToPreviousPresetForGroupMethod.invoke(bluetoothHapClient, group_id);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            return false;
        }
        return true;
    }

    public boolean hapNextGroupPreset(int group_id) {
        if (bluetoothHapClient == null) return false;

        // Use hidden API
        try {
            Method switchToNextPresetForGroupMethod =
                    BluetoothHapClient.class.getDeclaredMethod(
                            "switchToNextPresetForGroup", int.class);
            switchToNextPresetForGroupMethod.setAccessible(true);

            switchToNextPresetForGroupMethod.invoke(bluetoothHapClient, group_id);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            return false;
        }
        return true;
    }

    public int hapGetHapGroup(BluetoothDevice device) {
        if (bluetoothHapClient == null) return BluetoothCsipSetCoordinator.GROUP_ID_INVALID;

        // Use hidden API
        try {
            Method getHapGroupMethod =
                    BluetoothHapClient.class.getDeclaredMethod(
                            "getHapGroup", BluetoothDevice.class);
            getHapGroupMethod.setAccessible(true);

            return (Integer) getHapGroupMethod.invoke(bluetoothHapClient, device);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            // Do nothing
        }
        return BluetoothCsipSetCoordinator.GROUP_ID_INVALID;
    }

    private void initLeAudioBroadcastProxy() {
        if (!isLeAudioBroadcastSourceSupported()) return;
        if (mBluetoothLeBroadcast == null) {
            bluetoothAdapter.getProfileProxy(
                    this.application, profileListener, BluetoothProfile.LE_AUDIO_BROADCAST);
        }
    }

    private void cleanupLeAudioBroadcastProxy() {
        if (!isLeAudioBroadcastSourceSupported()) return;
        if (mBluetoothLeBroadcast != null) {
            bluetoothAdapter.closeProfileProxy(
                    BluetoothProfile.LE_AUDIO_BROADCAST, mBluetoothLeBroadcast);
        }
    }

    public LiveData<BluetoothLeBroadcastMetadata> getBroadcastUpdateMetadataLive() {
        return mBroadcastUpdateMutableLive;
    }

    public LiveData<Pair<Integer /* reason */, Integer /* broadcastId */>>
            getBroadcastPlaybackStartedMutableLive() {
        return mBroadcastPlaybackStartedMutableLive;
    }

    public LiveData<Pair<Integer /* reason */, Integer /* broadcastId */>>
            getBroadcastPlaybackStoppedMutableLive() {
        return mBroadcastPlaybackStoppedMutableLive;
    }

    public LiveData<Integer /* broadcastId */> getBroadcastAddedMutableLive() {
        return mBroadcastAddedMutableLive;
    }

    public LiveData<Pair<Integer /* reason */, Integer /* broadcastId */>>
            getBroadcastRemovedMutableLive() {
        return mBroadcastRemovedMutableLive;
    }

    public LiveData<String> getBroadcastStatusMutableLive() {
        return mBroadcastStatusMutableLive;
    }

    public boolean startBroadcast(BluetoothLeBroadcastSettings settings) {
        if (mBluetoothLeBroadcast == null) return false;
        mBluetoothLeBroadcast.startBroadcast(settings);
        return true;
    }

    public boolean stopBroadcast(int broadcastId) {
        if (mBluetoothLeBroadcast == null) return false;
        mBluetoothLeBroadcast.stopBroadcast(broadcastId);
        return true;
    }

    public List<BluetoothLeBroadcastMetadata> getAllLocalBroadcasts() {
        if (mBluetoothLeBroadcast == null) return Collections.emptyList();
        return mBluetoothLeBroadcast.getAllBroadcastMetadata();
    }

    public boolean updateBroadcast(int broadcastId, BluetoothLeBroadcastSettings settings) {
        if (mBluetoothLeBroadcast == null) return false;

        mBluetoothLeBroadcast.updateBroadcast(broadcastId, settings);
        return true;
    }

    public int getMaximumNumberOfBroadcast() {
        if (mBluetoothLeBroadcast == null) {
            Log.d("BluetoothProxy", "mBluetoothLeBroadcast is null");
            return 0;
        }
        return mBluetoothLeBroadcast.getMaximumNumberOfBroadcasts();
    }

    public boolean isPlaying(int broadcastId) {
        if (mBluetoothLeBroadcast == null) return false;
        return mBluetoothLeBroadcast.isPlaying(broadcastId);
    }

    boolean isLeAudioUnicastSupported() {
        return (bluetoothAdapter.isLeAudioSupported() == BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    boolean isCoordinatedSetProfileSupported() {
        return isLeAudioUnicastSupported();
    }

    boolean isVolumeControlClientSupported() {
        return isLeAudioUnicastSupported();
    }

    boolean isLeAudioHearingAccessClientSupported() {
        return isLeAudioUnicastSupported();
    }

    public boolean isLeAudioBroadcastSourceSupported() {
        return (bluetoothAdapter.isLeAudioBroadcastSourceSupported()
                == BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    public boolean isLeAudioBroadcastScanAssistantSupported() {
        return (bluetoothAdapter.isLeAudioBroadcastAssistantSupported()
                == BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    public void setOnBassEventListener(OnBassEventListener listener) {
        mBassEventListener = listener;
    }

    // Used by BroadcastScanViewModel
    public interface OnBassEventListener {
        void onSourceFound(BluetoothLeBroadcastMetadata source);

        void onScanningStateChanged(boolean isScanning);
    }

    public void setOnLocalBroadcastEventListener(OnLocalBroadcastEventListener listener) {
        mLocalBroadcastEventListener = listener;
    }

    // Used by BroadcastScanViewModel
    public interface OnLocalBroadcastEventListener {
        // TODO: Add arguments in methods
        void onBroadcastStarted(int broadcastId);

        void onBroadcastStopped(int broadcastId);

        void onBroadcastUpdated(int broadcastId);

        void onBroadcastMetadataChanged(int broadcastId, BluetoothLeBroadcastMetadata metadata);
    }

    private BluetoothLeAdvertiser mAdvertiser;
    private AdvertiseCallback mAdvertiseCallback =
            new AdvertiseCallback() {
                @Override
                public void onStartSuccess(AdvertiseSettings settingsInEffect) {
                    super.onStartSuccess(settingsInEffect);
                    Log.d("BluetoothProxy", "LE Audio Advertising started successfully");
                    isLeAudioAdvertisingMutable.postValue(true);
                }

                @Override
                public void onStartFailure(int errorCode) {
                    super.onStartFailure(errorCode);
                    Log.e(
                            "BluetoothProxy",
                            "LE Audio Advertising failed. Error code: " + errorCode);
                    isLeAudioAdvertisingMutable.postValue(false);
                }
            };

    public void setAdvertising(boolean enable) {
        if (mAdvertiser == null) {
            mAdvertiser = bluetoothAdapter.getBluetoothLeAdvertiser();
        }
        if (mAdvertiser == null) {
            Log.e("BluetoothProxy", "BluetoothLeAdvertiser is null");
            return;
        }

        if (enable) {
            AdvertiseSettings settings =
                    new AdvertiseSettings.Builder()
                            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                            .setConnectable(true)
                            .setTimeout(0)
                            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                            .build();

            AdvertiseData data =
                    new AdvertiseData.Builder()
                            .setIncludeDeviceName(true)
                            .addServiceUuid(
                                    new android.os.ParcelUuid(
                                            java.util.UUID.fromString(
                                                    "0000184E-0000-1000-8000-00805F9B34FB"))) // LE
                            // Audio UUID
                            .addServiceUuid(
                                    new android.os.ParcelUuid(
                                            java.util.UUID.fromString(
                                                    "00001850-0000-1000-8000-00805F9B34FB"))) // PACS UUID
                            .build();

            mAdvertiser.startAdvertising(settings, data, mAdvertiseCallback);
        } else {
            mAdvertiser.stopAdvertising(mAdvertiseCallback);
            isLeAudioAdvertisingMutable.postValue(false);
        }
    }

    private AdvertisingSet mBapAdvertisingSet;
    private boolean mIsBapTargeted = false;
    private AdvertisingSetCallback mBapAdvertisingSetCallback =
            new AdvertisingSetCallback() {
                @Override
                public void onAdvertisingSetStarted(
                        AdvertisingSet advertisingSet, int txPower, int status) {
                    super.onAdvertisingSetStarted(advertisingSet, txPower, status);
                    if (status == AdvertisingSetCallback.ADVERTISE_SUCCESS) {
                        mBapAdvertisingSet = advertisingSet;
                        Log.d("BluetoothProxy", "BAP Announcement started successfully");
                        if (mIsBapTargeted) {
                            isBapTargetedAnnouncementMutable.postValue(true);
                        } else {
                            isBapGeneralAnnouncementMutable.postValue(true);
                        }
                    } else {
                        Log.e("BluetoothProxy", "BAP Announcement failed. Status: " + status);
                        isBapTargetedAnnouncementMutable.postValue(false);
                        isBapGeneralAnnouncementMutable.postValue(false);
                    }
                }

                @Override
                public void onAdvertisingSetStopped(AdvertisingSet advertisingSet) {
                    super.onAdvertisingSetStopped(advertisingSet);
                    mBapAdvertisingSet = null;
                    Log.d("BluetoothProxy", "BAP Announcement stopped.");
                    isBapTargetedAnnouncementMutable.postValue(false);
                    isBapGeneralAnnouncementMutable.postValue(false);
                }
            };

    public void startBapAnnouncement(
            boolean enable, boolean isTargeted, BluetoothDevice directedAdvTarget) {
        if (mAdvertiser == null) {
            mAdvertiser = bluetoothAdapter.getBluetoothLeAdvertiser();
        }
        if (mAdvertiser == null) {
            Log.e("BluetoothProxy", "BluetoothLeAdvertiser is null");
            return;
        }

        mIsBapTargeted = isTargeted;

        if (enable) {
            if (mBapAdvertisingSet != null) {
                Log.w("BluetoothProxy", "BAP Announcement already running. Stopping it first.");
                mAdvertiser.stopAdvertisingSet(mBapAdvertisingSetCallback);
                mBapAdvertisingSet = null;
                isBapTargetedAnnouncementMutable.postValue(false);
                isBapGeneralAnnouncementMutable.postValue(false);
            }

            AdvertisingSetParameters.Builder parametersBuilder =
                    new AdvertisingSetParameters.Builder()
                            .setLegacyMode(false)
                            .setConnectable(true)
                            .setScannable(false)
                            .setInterval(AdvertisingSetParameters.INTERVAL_MEDIUM)
                            .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_MEDIUM)
                            .setOwnAddressType(AdvertisingSetParameters.ADDRESS_TYPE_RANDOM);

            int availableContexts = 0;

            if (directedAdvTarget != null) {
                parametersBuilder.setDirected(true);
                parametersBuilder.setPeerAddress(directedAdvTarget.getAddress());
                parametersBuilder.setPeerAddressType(BluetoothDevice.ADDRESS_TYPE_RANDOM);

                int enabledStreams = getLocalEnabledStreamTypes(directedAdvTarget);
                availableContexts = streamTypesToContexts(enabledStreams);
            } else {
                // If not targeted, use all available contexts minus the currently streamed ones
                int allStreamsMask = 31; // all streams
                int activeStreamsMask = 0;
                if (allLeAudioDevicesMutable.getValue() != null) {
                    for (LeAudioDeviceStateWrapper wrapper : allLeAudioDevicesMutable.getValue()) {
                        if (wrapper.leAudioPeripheralData != null
                                && wrapper.leAudioPeripheralData.activeStreamTypesMutable.getValue()
                                        != null) {
                            activeStreamsMask |=
                                    wrapper.leAudioPeripheralData.activeStreamTypesMutable
                                            .getValue();
                        }
                    }
                }
                int availableStreamsMask = allStreamsMask & ~activeStreamsMask;
                availableContexts = streamTypesToContexts(availableStreamsMask);
            }
            byte[] serviceData =
                    new byte[] {
                        (byte) (isTargeted ? 0x01 : 0x00), // Announcement Type
                        (byte) (availableContexts & 0xFF),
                        (byte) ((availableContexts >> 8) & 0xFF), // Available Audio Contexts (Sink)
                        (byte) (availableContexts & 0xFF),
                        (byte)
                                ((availableContexts >> 8)
                                        & 0xFF), // Available Audio Contexts (Source)
                        (byte) 0x00 // Metadata Length
                    };

            AdvertiseData data =
                    new AdvertiseData.Builder()
                            .setIncludeDeviceName(true)
                            .addServiceData(
                                    new android.os.ParcelUuid(
                                            java.util.UUID.fromString(
                                                    "0000184E-0000-1000-8000-00805F9B34FB")),
                                    serviceData) // ASCS UUID
                            .build();

            mAdvertiser.startAdvertisingSet(
                    parametersBuilder.build(), data, null, null, null, mBapAdvertisingSetCallback);
        } else {
            if (mBapAdvertisingSet != null) {
                mAdvertiser.stopAdvertisingSet(mBapAdvertisingSetCallback);
                mBapAdvertisingSet = null;
            }
            isBapTargetedAnnouncementMutable.postValue(false);
            isBapGeneralAnnouncementMutable.postValue(false);
        }
    }

    private int streamTypesToContexts(int streamTypes) {
        int contextTypes = 0;
        if ((streamTypes & BluetoothLeAudioPeripheral.STREAM_TYPE_CALL) != 0) {
            contextTypes |= 0x0002; // CONTEXT_TYPE_CONVERSATIONAL
            contextTypes |= 0x0200; // CONTEXT_TYPE_RINGTONE
        }
        if ((streamTypes & BluetoothLeAudioPeripheral.STREAM_TYPE_MEDIA) != 0) {
            contextTypes |= 0x0004; // CONTEXT_TYPE_MEDIA
            contextTypes |= 0x0010; // CONTEXT_TYPE_INSTRUCTIONAL
            contextTypes |= 0x0080; // CONTEXT_TYPE_SOUND_EFFECTS
            contextTypes |= 0x0100; // CONTEXT_TYPE_NOTIFICATIONS
            contextTypes |= 0x0400; // CONTEXT_TYPE_ALERTS
            contextTypes |= 0x0800; // CONTEXT_TYPE_EMERGENCY_ALARM
        }
        if ((streamTypes & BluetoothLeAudioPeripheral.STREAM_TYPE_GAME) != 0) {
            contextTypes |= 0x0008; // CONTEXT_TYPE_GAME
        }
        if ((streamTypes & BluetoothLeAudioPeripheral.STREAM_TYPE_VOICE_ASSISTANT) != 0) {
            contextTypes |= 0x0020; // CONTEXT_TYPE_VOICE_ASSISTANTS
        }
        if ((streamTypes & BluetoothLeAudioPeripheral.STREAM_TYPE_RECORDING) != 0) {
            contextTypes |= 0x0040; // CONTEXT_TYPE_LIVE
        }
        return contextTypes;
    }
}
