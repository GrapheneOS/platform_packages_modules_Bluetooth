/*
 * Copyright (c) 2016 The Android Open Source Project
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

// Bluetooth Headset Client State Machine
//                (Disconnected)
//                  |        ^
//          CONNECT |        | DISCONNECTED
//                  V        |
//          (Connecting)   (Disconnecting)
//                  |        ^
//        CONNECTED |        | DISCONNECT
//                  V        |
//                  (Connected)
//                  |        |
//    CONNECT_AUDIO |        | DISCONNECT_AUDIO
//                  |        |
//                  (Audio_On)

package com.android.bluetooth.hfpclient;

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.Manifest.permission.BLUETOOTH_PRIVILEGED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClient;
import android.bluetooth.BluetoothHeadsetClient.NetworkServiceState;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothSinkAudioPolicy;
import android.bluetooth.BluetoothStatusCodes;
import android.bluetooth.hfp.BluetoothHfpProtoEnums;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.AudioFocusRequest;
import android.media.AudioManager;
import android.os.Bundle;
import android.os.Looper;
import android.os.Message;
import android.os.SystemClock;
import android.os.SystemProperties;
import android.util.Log;
import android.util.Pair;

import com.android.bluetooth.BluetoothStatsLog;
import com.android.bluetooth.R;
import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hfp.HeadsetService;
import com.android.bluetooth.profile.ProfileService;
import com.android.internal.annotations.VisibleForTesting;
import com.android.internal.util.IState;
import com.android.internal.util.State;
import com.android.internal.util.StateMachine;

import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Scanner;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class HeadsetClientStateMachine extends StateMachine {
    private static final String TAG = HeadsetClientStateMachine.class.getSimpleName();

    // external actions
    static final int AT_OK = 0;
    static final int CONNECT = 1;
    static final int DISCONNECT = 2;
    static final int CONNECT_AUDIO = 3;
    static final int DISCONNECT_AUDIO = 4;
    static final int VOICE_RECOGNITION_START = 5;
    static final int VOICE_RECOGNITION_STOP = 6;
    static final int SET_MIC_VOLUME = 7;
    static final int SET_SPEAKER_VOLUME = 8;
    static final int DIAL_NUMBER = 10;
    static final int ACCEPT_CALL = 12;
    static final int REJECT_CALL = 13;
    static final int HOLD_CALL = 14;
    static final int TERMINATE_CALL = 15;
    static final int ENTER_PRIVATE_MODE = 16;
    static final int SEND_DTMF = 17;
    static final int EXPLICIT_CALL_TRANSFER = 18;
    static final int DISABLE_NREC = 20;
    static final int SEND_VENDOR_AT_COMMAND = 21;
    static final int SEND_BIEV = 22;
    static final int SEND_ANDROID_AT_COMMAND = 23;
    static final int SET_AUDIO_POLICY = 24;
    static final int SET_LEGACY_AUDIO_ROUTE = 25;
    static final int STACK_EVENT = 100;

    // internal actions
    @VisibleForTesting static final int QUERY_CURRENT_CALLS = 50;
    @VisibleForTesting static final int QUERY_OPERATOR_NAME = 51;
    @VisibleForTesting static final int SUBSCRIBER_INFO = 52;
    @VisibleForTesting static final int CONNECTING_TIMEOUT = 53;
    @VisibleForTesting static final int DISCONNECTING_TIMEOUT = 54;

    // Timeouts.
    @VisibleForTesting static final int CONNECTING_TIMEOUT_MS = 10000; // 10s
    @VisibleForTesting static final int DISCONNECTING_TIMEOUT_MS = 10000; // 10s
    private static final int ROUTING_DELAY_MS = 250;

    static final int HF_ORIGINATED_CALL_ID = -1;
    private static final long OUTGOING_TIMEOUT_MILLI = 10 * 1000; // 10 seconds
    private static final long QUERY_CURRENT_CALLS_WAIT_MILLIS = 2 * 1000; // 2 seconds

    // Keep track of audio routing across all devices.
    private static boolean sAudioIsRouted = false;

    private final BluetoothDevice mDevice;

    private int mAudioPolicyRemoteSupported = BluetoothStatusCodes.FEATURE_NOT_SUPPORTED;
    private final HeadsetClientAudioRoutePolicy mAudioRoutePolicy;

    private final Disconnected mDisconnected;
    private final Connecting mConnecting;
    private final Connected mConnected;
    private final Disconnecting mDisconnecting;
    private final AudioOn mAudioOn;
    private State mCurrentState;
    private State mPrevState;

    private final AdapterService mAdapterService;
    private final HeadsetClientService mService;
    private final Optional<HeadsetService> mHeadset;

    // Set of calls that represent the accurate state of calls that exists on AG and the calls that
    // are currently in process of being notified to the AG from HF.
    @VisibleForTesting final Map<Integer, HfpClientCall> mCalls = new ConcurrentHashMap<>();
    // Set of calls received from AG via the AT+CLCC command. We use this map to update the mCalls
    // which is eventually used to inform the telephony stack of any changes to call on HF.
    private final Map<Integer, HfpClientCall> mCallsUpdate = new ConcurrentHashMap<>();

    private int mIndicatorNetworkState;
    private int mIndicatorNetworkType;
    private int mIndicatorNetworkSignal;
    private int mIndicatorBatteryLevel;
    private boolean mInBandRing;

    private String mOperatorName;
    @VisibleForTesting String mSubscriberInfo;

    // queue of send actions (pair action, action_data)
    @VisibleForTesting ArrayDeque<Pair<Integer, Object>> mQueuedActions;

    private int mAudioState;
    private int mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;

    private final boolean mClccPollDuringCall;

    private int mVoiceRecognitionActive;

    // general peer features and call handling features
    @VisibleForTesting int mPeerFeatures;
    @VisibleForTesting int mChldFeatures;

    // This is returned when requesting focus from AudioManager
    private AudioFocusRequest mAudioFocusRequest;

    private final AudioManager mAudioManager;
    private final HeadsetClientNativeInterface mNativeInterface;
    private final VendorCommandResponseProcessor mVendorProcessor;

    // -------------------------------------------------------------------------------------------//
    // LIFECYCLE                                                                                  //
    // -------------------------------------------------------------------------------------------//

    HeadsetClientStateMachine(
            BluetoothDevice device,
            AdapterService adapterService,
            HeadsetClientService headsetClientService,
            Optional<HeadsetService> headset,
            Looper looper,
            HeadsetClientNativeInterface nativeInterface) {
        super(TAG, looper);
        mDevice = device;
        mAdapterService = requireNonNull(adapterService);
        mService = requireNonNull(headsetClientService);
        mNativeInterface = nativeInterface;
        mAudioManager = mService.getAudioManager();
        mHeadset = headset;

        mVendorProcessor = new VendorCommandResponseProcessor(mService, mNativeInterface);

        mAudioState = BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED;
        mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;

        mVoiceRecognitionActive = HeadsetClientHalConstants.VR_STATE_STOPPED;

        mIndicatorNetworkState = HeadsetClientHalConstants.NETWORK_STATE_NOT_AVAILABLE;
        mIndicatorNetworkType = HeadsetClientHalConstants.SERVICE_TYPE_HOME;
        mIndicatorNetworkSignal = 0;
        mIndicatorBatteryLevel = 0;

        mOperatorName = null;
        mSubscriberInfo = null;

        mAudioRoutePolicy = new HeadsetClientAudioRoutePolicy(mDevice, adapterService);

        mClccPollDuringCall =
                SystemProperties.getBoolean(
                        "bluetooth.hfp.clcc_poll_during_call.enabled",
                        mService.getResources().getBoolean(R.bool.hfp_clcc_poll_during_call));

        mQueuedActions = new ArrayDeque<>();

        mCalls.clear();
        mCallsUpdate.clear();

        mDisconnected = new Disconnected();
        mConnecting = new Connecting();
        mConnected = new Connected();
        mAudioOn = new AudioOn();
        mDisconnecting = new Disconnecting();
        mCurrentState = mDisconnected;

        addState(mDisconnected);
        addState(mConnecting);
        addState(mConnected);
        addState(mAudioOn, mConnected);
        if (Flags.hfpClientDisconnectingState()) {
            addState(mDisconnecting);
        }

        setInitialState(mDisconnected);
        start();
    }

    public void doQuit() {
        debug("doQuit");
        mNativeInterface.disconnect(mDevice);
        routeHfpAudio(false);
        returnAudioFocusIfNecessary();
        quitNow();
    }

    // -------------------------------------------------------------------------------------------//
    // EVENTS FROM SERVICE                                                                        //
    // -------------------------------------------------------------------------------------------//

    public void onVolumeChanged(int volume) {
        sendMessage(SET_SPEAKER_VOLUME, volume);
    }

    public void onBatteryLevelChanged(int level) {
        sendMessage(SEND_BIEV, /* Battery Indicator */ 2, level);
    }

    public void onStackEvent(StackEvent event) {
        sendMessage(STACK_EVENT, event);
    }

    // -------------------------------------------------------------------------------------------//
    // PUBLIC INTERFACES                                                                          //
    // -------------------------------------------------------------------------------------------//

    // Connection State

    public synchronized boolean isConnected() {
        return (mCurrentState == mConnected || mCurrentState == mAudioOn);
    }

    public synchronized int getConnectionState() {
        IState currentState = mCurrentState;
        if (currentState == mConnecting) {
            return STATE_CONNECTING;
        }

        if (currentState == mConnected || currentState == mAudioOn) {
            return STATE_CONNECTED;
        }

        if (Flags.hfpClientDisconnectingState()) {
            if (currentState == mDisconnecting) {
                return STATE_DISCONNECTING;
            }
        }
        return STATE_DISCONNECTED;
    }

    public void connect() {
        sendMessage(CONNECT);
    }

    public void disconnect() {
        sendMessage(DISCONNECT);
    }

    // Audio Policy

    public int getAudioPolicyRemoteSupported() {
        return mAudioPolicyRemoteSupported;
    }

    /**
     * sets the {@link BluetoothSinkAudioPolicy} object device and send to the remote device using
     * Android specific AT commands.
     *
     * @param policies to be set policies
     */
    public void setAudioPolicy(BluetoothSinkAudioPolicy policies) {
        sendMessage(SET_AUDIO_POLICY, policies);
    }

    public BluetoothSinkAudioPolicy getAudioPolicy() {
        return mAudioRoutePolicy.getAudioPolicy();
    }

    public void setLegacyAudioRouteAllowed(boolean allowed) {
        sendMessage(SET_LEGACY_AUDIO_ROUTE, allowed ? 1 : 0);
    }

    public boolean getLegacyAudioRouteAllowed() {
        return mAudioRoutePolicy.isLegacyAudioRouteAllowed();
    }

    // Audio State

    public synchronized boolean isAudioOn() {
        return (mCurrentState == mAudioOn);
    }

    public synchronized int getAudioState() {
        return mAudioState;
    }

    public synchronized int getAudioCodec() {
        return mAudioCodec;
    }

    public boolean isInBandRinging() {
        return mInBandRing;
    }

    public void connectAudio() {
        sendMessage(CONNECT_AUDIO);
    }

    public void disconnectAudio() {
        sendMessage(DISCONNECT_AUDIO);
    }

    // BVRA

    public void startVoiceRecognition() {
        sendMessage(VOICE_RECOGNITION_START);
    }

    public void stopVoiceRecognition() {
        sendMessage(VOICE_RECOGNITION_STOP);
    }

    // Call Controls

    public HfpClientCall dial(String number) {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice,
                        HeadsetClientStateMachine.HF_ORIGINATED_CALL_ID,
                        HfpClientCall.CALL_STATE_DIALING,
                        number,
                        false /* multiparty */,
                        true /* outgoing */,
                        mInBandRing);

        sendMessage(DIAL_NUMBER, call);
        return call;
    }

    public void sendDtmf(byte code) {
        sendMessage(SEND_DTMF, code);
    }

    public void acceptCall(int policy) {
        sendMessage(ACCEPT_CALL, policy);
    }

    public void rejectCall() {
        sendMessage(REJECT_CALL);
    }

    public void terminateCall(UUID uuid) {
        sendMessage(TERMINATE_CALL, uuid);
    }

    public void holdCall() {
        sendMessage(HOLD_CALL);
    }

    public void enterPrivateMode(int callIndex) {
        sendMessage(ENTER_PRIVATE_MODE, callIndex);
    }

    public void transferCall() {
        sendMessage(EXPLICIT_CALL_TRANSFER);
    }

    public synchronized List<HfpClientCall> getCurrentCalls() {
        return new ArrayList<>(mCalls.values());
    }

    // AG Indicators, for network state and battery level

    public synchronized Bundle getCurrentAgEvents() {
        Bundle b = new Bundle();
        b.putInt(BluetoothHeadsetClient.EXTRA_NETWORK_STATUS, mIndicatorNetworkState);
        b.putInt(BluetoothHeadsetClient.EXTRA_NETWORK_SIGNAL_STRENGTH, mIndicatorNetworkSignal);
        b.putInt(BluetoothHeadsetClient.EXTRA_NETWORK_ROAMING, mIndicatorNetworkType);
        b.putInt(BluetoothHeadsetClient.EXTRA_BATTERY_LEVEL, mIndicatorBatteryLevel);
        b.putString(BluetoothHeadsetClient.EXTRA_OPERATOR_NAME, mOperatorName);
        b.putString(BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO, mSubscriberInfo);
        return b;
    }

    // Supported Features

    public synchronized Bundle getCurrentAgFeaturesBundle() {
        Bundle b = new Bundle();
        if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_3WAY)
                == HeadsetClientHalConstants.PEER_FEAT_3WAY) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_3WAY_CALLING, true);
        }
        if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_VREC)
                == HeadsetClientHalConstants.PEER_FEAT_VREC) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_VOICE_RECOGNITION, true);
        }
        if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_REJECT)
                == HeadsetClientHalConstants.PEER_FEAT_REJECT) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_REJECT_CALL, true);
        }
        if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_ECC)
                == HeadsetClientHalConstants.PEER_FEAT_ECC) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ECC, true);
        }

        // add individual CHLD support extras
        if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC)
                == HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ACCEPT_HELD_OR_WAITING_CALL, true);
        }
        if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_REL)
                == HeadsetClientHalConstants.CHLD_FEAT_REL) {
            b.putBoolean(
                    BluetoothHeadsetClient.EXTRA_AG_FEATURE_RELEASE_HELD_OR_WAITING_CALL, true);
        }
        if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_REL_ACC)
                == HeadsetClientHalConstants.CHLD_FEAT_REL_ACC) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_RELEASE_AND_ACCEPT, true);
        }
        if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_MERGE)
                == HeadsetClientHalConstants.CHLD_FEAT_MERGE) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE, true);
        }
        if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH)
                == HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE_AND_DETACH, true);
        }

        return b;
    }

    public synchronized Set<Integer> getCurrentAgFeatures() {
        HashSet<Integer> features = new HashSet<>();

        if (isSupported(mPeerFeatures, HeadsetClientHalConstants.PEER_FEAT_3WAY)) {
            features.add(HeadsetClientHalConstants.PEER_FEAT_3WAY);
        }
        if (isSupported(mPeerFeatures, HeadsetClientHalConstants.PEER_FEAT_VREC)) {
            features.add(HeadsetClientHalConstants.PEER_FEAT_VREC);
        }
        if (isSupported(mPeerFeatures, HeadsetClientHalConstants.PEER_FEAT_REJECT)) {
            features.add(HeadsetClientHalConstants.PEER_FEAT_REJECT);
        }
        if (isSupported(mPeerFeatures, HeadsetClientHalConstants.PEER_FEAT_ECC)) {
            features.add(HeadsetClientHalConstants.PEER_FEAT_ECC);
        }

        // add individual CHLD support extras
        if (isSupported(mChldFeatures, HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC)) {
            features.add(HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC);
        }
        if (isSupported(mChldFeatures, HeadsetClientHalConstants.CHLD_FEAT_REL)) {
            features.add(HeadsetClientHalConstants.CHLD_FEAT_REL);
        }
        if (isSupported(mChldFeatures, HeadsetClientHalConstants.CHLD_FEAT_REL_ACC)) {
            features.add(HeadsetClientHalConstants.CHLD_FEAT_REL_ACC);
        }
        if (isSupported(mChldFeatures, HeadsetClientHalConstants.CHLD_FEAT_MERGE)) {
            features.add(HeadsetClientHalConstants.CHLD_FEAT_MERGE);
        }
        if (isSupported(mChldFeatures, HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH)) {
            features.add(HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH);
        }

        return features;
    }

    private static boolean isSupported(int bitfield, int mask) {
        return (bitfield & mask) == mask;
    }

    // Vendor specific AT Commands

    public void sendVendorAtCommand(int vendorId, String atCommand) {
        sendMessage(SEND_VENDOR_AT_COMMAND, vendorId, 0, atCommand);
    }

    // -------------------------------------------------------------------------------------------//
    // DISCONNECTED                                                                               //
    // -------------------------------------------------------------------------------------------//

    class Disconnected extends State {
        @Override
        public void enter() {
            debug("Enter");
            mCurrentState = this;

            // cleanup
            mIndicatorNetworkState = HeadsetClientHalConstants.NETWORK_STATE_NOT_AVAILABLE;
            mIndicatorNetworkType = HeadsetClientHalConstants.SERVICE_TYPE_HOME;
            mIndicatorNetworkSignal = 0;
            mIndicatorBatteryLevel = 0;
            mInBandRing = false;

            mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;

            // will be set on connect

            mOperatorName = null;
            mSubscriberInfo = null;

            mQueuedActions = new ArrayDeque<>();

            mCalls.clear();
            mCallsUpdate.clear();

            mPeerFeatures = 0;
            mChldFeatures = 0;

            removeMessages(QUERY_CURRENT_CALLS);

            if (mPrevState == mConnecting) {
                broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_CONNECTING);
            } else if (mPrevState == mConnected || mPrevState == mAudioOn) {
                broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
            } else if (Flags.hfpClientDisconnectingState()) {
                if (mPrevState == mDisconnecting) {
                    broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_DISCONNECTING);
                }
            }

            if (mHeadset.isPresent() && mPrevState != null) {
                mHeadset.get().updateInbandRinging(mDevice, false);
            }
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case CONNECT -> {
                    if (!mNativeInterface.connect(mDevice)) {
                        // No state transition is involved, fire broadcast immediately
                        broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_DISCONNECTED);
                        break;
                    }
                    transitionTo(mConnecting);
                }
                case DISCONNECT -> {} // ignore
                case SET_AUDIO_POLICY -> {
                    handleSetAudioPolicy((BluetoothSinkAudioPolicy) message.obj);
                }
                case SET_LEGACY_AUDIO_ROUTE -> handleSetLegacyAudioRouteAllowed(message.arg1 == 1);
                case STACK_EVENT -> {
                    StackEvent event = (StackEvent) message.obj;
                    debug("Stack event, event=" + event);
                    switch (event.type) {
                        case StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED -> {
                            processConnectionEvent(event.valueInt);
                        }
                        default -> debug("Ignoring stack event, event=" + event);
                    }
                }
                default -> {
                    warn("Unhandled, msg=" + getMessageName(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        // in Disconnected state
        private void processConnectionEvent(int state) {
            debug("Handle state=" + halConnectionStateToString(state));
            switch (state) {
                case HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED -> {
                    int policy = mService.getConnectionPolicy(mDevice);
                    int bondState = mAdapterService.getBondState(mDevice);
                    if (policy == CONNECTION_POLICY_FORBIDDEN
                            || (CONNECTION_POLICY_UNKNOWN == policy
                                    && bondState != BluetoothDevice.BOND_BONDED)) {
                        warn("Reject connection, policy=" + policy + ", bondState=" + bondState);
                        mNativeInterface.disconnect(mDevice);
                        broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_DISCONNECTED);
                        return;
                    }
                    transitionTo(mConnecting);
                }
                default -> {}
            }
        }

        @Override
        public void exit() {
            debug("Exit");
            mPrevState = this;
        }
    }

    // -------------------------------------------------------------------------------------------//
    // CONNECTING                                                                                 //
    // -------------------------------------------------------------------------------------------//

    class Connecting extends State {
        @Override
        public void enter() {
            debug("Enter");
            mCurrentState = this;

            // This message is either consumed in processMessage or
            // removed in exit. It is safe to send a CONNECTING_TIMEOUT here since
            // the only transition is when connection attempt is initiated.
            sendMessageDelayed(CONNECTING_TIMEOUT, CONNECTING_TIMEOUT_MS);
            if (mPrevState == mDisconnected) {
                broadcastConnectionState(mDevice, STATE_CONNECTING, STATE_DISCONNECTED);
            }
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case CONNECT, CONNECT_AUDIO, DISCONNECT -> deferMessage(message);
                case SET_AUDIO_POLICY -> {
                    handleSetAudioPolicy((BluetoothSinkAudioPolicy) message.obj);
                }
                case SET_LEGACY_AUDIO_ROUTE -> handleSetLegacyAudioRouteAllowed(message.arg1 == 1);
                case STACK_EVENT -> {
                    StackEvent event = (StackEvent) message.obj;
                    debug("Stack event, event=" + event);
                    switch (event.type) {
                        case StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED -> {
                            processConnectionEvent(
                                    event.valueInt, event.valueInt2, event.valueInt3);
                        }
                        case StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED,
                                StackEvent.EVENT_TYPE_NETWORK_STATE,
                                StackEvent.EVENT_TYPE_ROAMING_STATE,
                                StackEvent.EVENT_TYPE_NETWORK_SIGNAL,
                                StackEvent.EVENT_TYPE_BATTERY_LEVEL,
                                StackEvent.EVENT_TYPE_CALL,
                                StackEvent.EVENT_TYPE_CALLSETUP,
                                StackEvent.EVENT_TYPE_CALLHELD,
                                StackEvent.EVENT_TYPE_RESP_AND_HOLD,
                                StackEvent.EVENT_TYPE_CLIP,
                                StackEvent.EVENT_TYPE_CALL_WAITING,
                                StackEvent.EVENT_TYPE_VOLUME_CHANGED,
                                StackEvent.EVENT_TYPE_IN_BAND_RINGTONE -> {
                            info("Defer event=" + event + ", awaiting SLC and Android SLC");
                            deferMessage(message);
                        }
                        case StackEvent.EVENT_TYPE_CMD_RESULT -> {
                            int resultStatus = event.valueInt;
                            Pair<Integer, Object> action = mQueuedActions.poll();
                            debug(
                                    "Received Result, action="
                                            + (action == null
                                                    ? "null"
                                                    : actionToString(action.first))
                                            + (", status=" + resultStatus));

                            if (action == null) {
                                warn("No actions awaiting a result");
                                break;
                            }

                            switch (action.first) {
                                case SEND_ANDROID_AT_COMMAND -> {
                                    if (resultStatus == StackEvent.CMD_RESULT_TYPE_OK) {
                                        warn("Received OK instead of +ANDROID");
                                    } else {
                                        warn("Received ERROR instead of +ANDROID");
                                    }
                                    setAudioPolicyRemoteSupported(false);
                                    transitionTo(mConnected);
                                }
                                default -> warn("Ignored CMD Result");
                            }
                        }
                        case StackEvent.EVENT_TYPE_UNKNOWN_EVENT -> {
                            if (mVendorProcessor.isAndroidAtCommand(event.valueString)
                                    && processAndroidSlcCommand(event.valueString)) {
                                transitionTo(mConnected);
                            } else {
                                error("Unknown event, event=" + event.valueString);
                            }
                        }
                        default -> debug("Ignoring stack event, event=" + event);
                    }
                }
                case CONNECTING_TIMEOUT -> {
                    // We timed out trying to connect, transition to disconnected.
                    warn("Connection timeout");
                    transitionTo(mDisconnected);
                }
                default -> {
                    warn("Unhandled, msg=" + getMessageName(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        // in Connecting state
        private void processConnectionEvent(int state, int peerFeat, int chldFeat) {
            debug(
                    ("Handle state=" + halConnectionStateToString(state))
                            + (", peerFeatures=" + peerFeat)
                            + (", chldFeatures=" + chldFeat));
            switch (state) {
                case HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED -> {
                    transitionTo(mDisconnected);
                }
                case HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED -> {
                    mPeerFeatures = peerFeat;
                    mChldFeatures = chldFeat;

                    // We do not support devices which do not support enhanced call status (ECS).
                    if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_ECS) == 0) {
                        warn("Device does not support ECS. Disconnecting");
                        mNativeInterface.disconnect(mDevice);
                        return;
                    }

                    // Send AT+NREC to remote if supported by audio
                    if (HeadsetClientHalConstants.HANDSFREECLIENT_NREC_SUPPORTED
                            && ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_ECNR)
                                    == HeadsetClientHalConstants.PEER_FEAT_ECNR)) {
                        if (mNativeInterface.sendATCmd(
                                mDevice,
                                HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_NREC,
                                1,
                                0,
                                null)) {
                            addQueuedAction(DISABLE_NREC);
                        }
                    }

                    int amVol = mAudioManager.getStreamVolume(AudioManager.STREAM_VOICE_CALL);
                    deferMessage(
                            obtainMessage(HeadsetClientStateMachine.SET_SPEAKER_VOLUME, amVol, 0));
                    // Mic is either in ON state (full volume) or OFF state. There is no way in
                    // Android to change the MIC volume.
                    deferMessage(
                            obtainMessage(
                                    HeadsetClientStateMachine.SET_MIC_VOLUME,
                                    mAudioManager.isMicrophoneMute() ? 0 : 15,
                                    0));
                    // query subscriber info
                    deferMessage(obtainMessage(HeadsetClientStateMachine.SUBSCRIBER_INFO));

                    if (!queryRemoteSupportedFeatures()) {
                        warn("Couldn't query Android AT remote supported!");
                        transitionTo(mConnected);
                    }
                    debug("Checking for support for Android AT commands");
                }
                case HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED -> {
                    warn("Incoming connection event started");
                    // No state transition is involved, fire broadcast immediately
                    broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_CONNECTING);
                    broadcastConnectionState(mDevice, STATE_CONNECTING, STATE_DISCONNECTED);
                }
                case HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING -> {
                    /* outgoing connecting started */
                    debug("Outgoing connection started, ignore");
                }
                default -> {}
            }
        }

        @Override
        public void exit() {
            debug("Exit");
            removeMessages(CONNECTING_TIMEOUT);
            mPrevState = this;
        }
    }

    // -------------------------------------------------------------------------------------------//
    // CONNECTED                                                                                  //
    // -------------------------------------------------------------------------------------------//

    class Connected extends State {
        int mCommandedSpeakerVolume = -1;

        @Override
        public void enter() {
            debug("Enter");
            mCurrentState = this;
            mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;
            mCommandedSpeakerVolume = -1;

            if (mPrevState == mConnecting) {
                broadcastConnectionState(mDevice, STATE_CONNECTED, STATE_CONNECTING);
                mHeadset.ifPresent(headset -> headset.updateInbandRinging(mDevice, true));
            }

            mService.updateBatteryLevel();
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case DISCONNECT -> {
                    mNativeInterface.disconnect(mDevice);
                    if (Flags.hfpClientDisconnectingState()) {
                        transitionTo(mDisconnecting);
                    }
                }
                case SET_AUDIO_POLICY -> {
                    handleSetAudioPolicy((BluetoothSinkAudioPolicy) message.obj);
                }
                case SET_LEGACY_AUDIO_ROUTE -> handleSetLegacyAudioRouteAllowed(message.arg1 == 1);

                case CONNECT_AUDIO -> {
                    if (!mNativeInterface.connectAudio(mDevice)) {
                        error("Couldn't connect Audio for device");
                    } else {
                        onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_CONNECTING);
                    }
                }

                case DISCONNECT_AUDIO -> mNativeInterface.disconnectAudio(mDevice);

                case VOICE_RECOGNITION_START -> {
                    if (mVoiceRecognitionActive == HeadsetClientHalConstants.VR_STATE_STOPPED) {
                        debug("Start voice recognition");
                        if (mNativeInterface.startVoiceRecognition(mDevice)) {
                            addQueuedAction(VOICE_RECOGNITION_START);
                        }
                    }
                }

                case VOICE_RECOGNITION_STOP -> {
                    if (mVoiceRecognitionActive == HeadsetClientHalConstants.VR_STATE_STARTED) {
                        debug("Stop voice recognition");
                        if (mNativeInterface.stopVoiceRecognition(mDevice)) {
                            addQueuedAction(VOICE_RECOGNITION_STOP);
                        }
                    }
                }

                case SEND_VENDOR_AT_COMMAND -> {
                    int vendorId = message.arg1;
                    String atCommand = (String) (message.obj);
                    debug("Send vendor AT command, vendor=" + vendorId + ", command=" + atCommand);
                    mVendorProcessor.sendCommand(vendorId, atCommand, mDevice);
                }

                case SEND_BIEV -> {
                    if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_HF_IND)
                            == HeadsetClientHalConstants.PEER_FEAT_HF_IND) {
                        int indicatorID = message.arg1;
                        int value = message.arg2;
                        mNativeInterface.sendATCmd(
                                mDevice,
                                HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_BIEV,
                                indicatorID,
                                value,
                                null);
                    }
                }

                // Called only for Mute/Un-mute - Mic volume change is not allowed.
                case SET_MIC_VOLUME -> {}
                case SET_SPEAKER_VOLUME -> {
                    // This message should always contain the volume in AudioManager max normalized.
                    int amVol = message.arg1;
                    int hfVol = mService.amToHfVol(amVol);
                    if (amVol != mCommandedSpeakerVolume) {
                        debug(
                                "Set volume"
                                        + (", volume=" + amVol)
                                        + (", pending=" + mCommandedSpeakerVolume));
                        // Volume was changed by a 3rd party
                        mCommandedSpeakerVolume = -1;
                        if (mNativeInterface.setVolume(
                                mDevice, HeadsetClientHalConstants.VOLUME_TYPE_SPK, hfVol)) {
                            addQueuedAction(SET_SPEAKER_VOLUME);
                        }
                    }
                }
                case DIAL_NUMBER -> {
                    // Add the call as an outgoing call.
                    HfpClientCall c = (HfpClientCall) message.obj;
                    debug("Dial, call=" + c);

                    mCalls.put(HF_ORIGINATED_CALL_ID, c);

                    if (mNativeInterface.dial(mDevice, c.getNumber())) {
                        addQueuedAction(DIAL_NUMBER, c.getNumber());
                        // Start looping on calling current calls.
                        sendMessage(QUERY_CURRENT_CALLS);
                    } else {
                        error("Dial failed, call=" + c);
                        // Set the call to terminated remove.
                        c.setState(HfpClientCall.CALL_STATE_TERMINATED);
                        sendCallChangedIntent(c);
                        mCalls.remove(HF_ORIGINATED_CALL_ID);
                    }
                }
                case ACCEPT_CALL -> requestAcceptCall(message.arg1);
                case REJECT_CALL -> requestRejectCall();
                case HOLD_CALL -> requestHoldCall();
                case TERMINATE_CALL -> requestTerminateCall((UUID) message.obj);
                case ENTER_PRIVATE_MODE -> requestEnterPrivateMode(message.arg1);
                case EXPLICIT_CALL_TRANSFER -> requestExplicitCallTransfer();
                case SEND_DTMF -> {
                    debug("Send DTMF, code=" + (byte) message.arg1);
                    if (mNativeInterface.sendDtmf(mDevice, (byte) message.arg1)) {
                        addQueuedAction(SEND_DTMF);
                    }
                }
                case SUBSCRIBER_INFO -> {
                    debug("Request subscriber info");
                    if (mNativeInterface.retrieveSubscriberInfo(mDevice)) {
                        addQueuedAction(SUBSCRIBER_INFO);
                    }
                }
                case QUERY_CURRENT_CALLS -> {
                    removeMessages(QUERY_CURRENT_CALLS);
                    debug("Query the calls list, poll_during_call=" + mClccPollDuringCall);
                    // If there are ongoing calls periodically check their status.
                    if (mCalls.size() > 1 && mClccPollDuringCall) {
                        sendMessageDelayed(
                                QUERY_CURRENT_CALLS,
                                mService.getResources()
                                        .getInteger(R.integer.hfp_clcc_poll_interval_during_call));
                    } else if (mCalls.size() > 0) {
                        sendMessageDelayed(QUERY_CURRENT_CALLS, QUERY_CURRENT_CALLS_WAIT_MILLIS);
                    }
                    queryCallsStart();
                }
                case STACK_EVENT -> {
                    Intent intent = null;
                    StackEvent event = (StackEvent) message.obj;
                    debug("Stack event, event=" + event);

                    switch (event.type) {
                        case StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED -> {
                            processConnectionEvent(message, event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED -> {
                            processAudioEvent(event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_NETWORK_STATE -> {
                            debug("Network state changed, state=" + event.valueInt);
                            mIndicatorNetworkState = event.valueInt;

                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_NETWORK_STATUS, event.valueInt);

                            if (mIndicatorNetworkState
                                    == HeadsetClientHalConstants.NETWORK_STATE_NOT_AVAILABLE) {
                                mOperatorName = null;
                                intent.putExtra(
                                        BluetoothHeadsetClient.EXTRA_OPERATOR_NAME, mOperatorName);
                            }

                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                            sendNetworkStateChangedIntent(mDevice);

                            if (mIndicatorNetworkState
                                    == HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE) {
                                debug("Network available, querying operator name");
                                if (mNativeInterface.queryCurrentOperatorName(mDevice)) {
                                    addQueuedAction(QUERY_OPERATOR_NAME);
                                }
                            }
                        }
                        case StackEvent.EVENT_TYPE_ROAMING_STATE -> {
                            debug("Roaming state changed, state=" + event.valueInt);
                            mIndicatorNetworkType = event.valueInt;

                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_NETWORK_ROAMING, event.valueInt);
                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                            sendNetworkStateChangedIntent(mDevice);
                        }
                        case StackEvent.EVENT_TYPE_NETWORK_SIGNAL -> {
                            debug("Network signal changed, value=" + event.valueInt);
                            mIndicatorNetworkSignal = event.valueInt;

                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_NETWORK_SIGNAL_STRENGTH,
                                    event.valueInt);
                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                            sendNetworkStateChangedIntent(mDevice);
                        }
                        case StackEvent.EVENT_TYPE_BATTERY_LEVEL -> {
                            debug("Battery level changed, value=" + event.valueInt);
                            mIndicatorBatteryLevel = event.valueInt;
                            mService.handleBatteryLevelChanged(mDevice, event.valueInt);

                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_BATTERY_LEVEL, event.valueInt);
                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                        }
                        case StackEvent.EVENT_TYPE_OPERATOR_NAME -> {
                            debug("Operator name changed, value=" + event.valueString);
                            mOperatorName = event.valueString;

                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_OPERATOR_NAME, event.valueString);
                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                            sendNetworkStateChangedIntent(mDevice);
                        }
                        case StackEvent.EVENT_TYPE_VR_STATE_CHANGED -> {
                            debug(
                                    "Voice recognition state changed"
                                            + (", old=" + mVoiceRecognitionActive)
                                            + (", new=" + event.valueInt));
                            int oldState = mVoiceRecognitionActive;
                            mVoiceRecognitionActive = event.valueInt;
                            broadcastVoiceRecognitionStateChanged(
                                    mDevice, oldState, mVoiceRecognitionActive);
                        }
                        case StackEvent.EVENT_TYPE_CALL,
                                StackEvent.EVENT_TYPE_CALLSETUP,
                                StackEvent.EVENT_TYPE_CALLHELD,
                                StackEvent.EVENT_TYPE_RESP_AND_HOLD,
                                StackEvent.EVENT_TYPE_CLIP,
                                StackEvent.EVENT_TYPE_CALL_WAITING ->
                                sendMessage(QUERY_CURRENT_CALLS);
                        case StackEvent.EVENT_TYPE_CURRENT_CALLS -> {
                            queryCallsUpdate(
                                    event.valueInt,
                                    event.valueInt3,
                                    event.valueString,
                                    event.valueInt4
                                            == HeadsetClientHalConstants.CALL_MPTY_TYPE_MULTI,
                                    event.valueInt2
                                            == HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING);
                        }
                        case StackEvent.EVENT_TYPE_VOLUME_CHANGED -> {
                            if (event.valueInt == HeadsetClientHalConstants.VOLUME_TYPE_SPK) {
                                mCommandedSpeakerVolume = mService.hfToAmVol(event.valueInt2);
                                debug("AM volume set to " + mCommandedSpeakerVolume);
                                boolean show_volume =
                                        SystemProperties.getBoolean(
                                                "bluetooth.hfp_volume_control.enabled", true);
                                mAudioManager.setStreamVolume(
                                        AudioManager.STREAM_VOICE_CALL,
                                        mCommandedSpeakerVolume,
                                        show_volume ? AudioManager.FLAG_SHOW_UI : 0);
                            } else if (event.valueInt
                                    == HeadsetClientHalConstants.VOLUME_TYPE_MIC) {
                                mAudioManager.setMicrophoneMute(event.valueInt2 == 0);
                            }
                        }
                        case StackEvent.EVENT_TYPE_CMD_RESULT -> {
                            int resultStatus = event.valueInt;
                            Pair<Integer, Object> action = mQueuedActions.poll();
                            debug(
                                    "Received Result, action="
                                            + (action == null
                                                    ? "null"
                                                    : actionToString(action.first))
                                            + (", status=" + resultStatus));

                            if (action == null) {
                                warn("No actions awaiting a result");
                                break;
                            }

                            switch (action.first) {
                                case QUERY_CURRENT_CALLS -> queryCallsDone();
                                case TERMINATE_CALL -> {
                                    debug("Terminate call result: " + event.valueInt);
                                    if (event.valueInt == AT_OK) {
                                        // Refresh the call list to update the internal state
                                        sendMessage(QUERY_CURRENT_CALLS);
                                    }
                                }
                                case VOICE_RECOGNITION_START -> {
                                    if (resultStatus == AT_OK) {
                                        int oldState = mVoiceRecognitionActive;
                                        mVoiceRecognitionActive =
                                                HeadsetClientHalConstants.VR_STATE_STARTED;
                                        broadcastVoiceRecognitionStateChanged(
                                                mDevice, oldState, mVoiceRecognitionActive);
                                    }
                                }
                                case VOICE_RECOGNITION_STOP -> {
                                    if (resultStatus == AT_OK) {
                                        int oldState = mVoiceRecognitionActive;
                                        mVoiceRecognitionActive =
                                                HeadsetClientHalConstants.VR_STATE_STOPPED;
                                        broadcastVoiceRecognitionStateChanged(
                                                mDevice, oldState, mVoiceRecognitionActive);
                                    }
                                }
                                case SEND_ANDROID_AT_COMMAND -> debug("Received OK for AT+ANDROID");
                                default -> debug("Ignoring stack event, event=" + event);
                            }
                        }
                        case StackEvent.EVENT_TYPE_SUBSCRIBER_INFO -> {
                            debug("Subscribed info changed, info=" + event.valueString);
                            mSubscriberInfo = event.valueString;
                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO, mSubscriberInfo);
                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                        }
                        case StackEvent.EVENT_TYPE_IN_BAND_RINGTONE -> {
                            debug("In-band ringtone state changed, info=" + event.valueInt);
                            intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
                            mInBandRing =
                                    event.valueInt
                                            == HeadsetClientHalConstants.IN_BAND_RING_PROVIDED;
                            intent.putExtra(
                                    BluetoothHeadsetClient.EXTRA_IN_BAND_RING, event.valueInt);
                            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
                            mService.sendBroadcast(
                                    intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
                        }
                        // Ringing is not handled at this indication and rather should be
                        // implemented (by the client of this service). Use the
                        // CALL_STATE_INCOMING (and similar) handle ringing.
                        case StackEvent.EVENT_TYPE_RING_INDICATION -> {}
                        case StackEvent.EVENT_TYPE_UNKNOWN_EVENT -> {
                            if (!mVendorProcessor.processEvent(event.valueString, mDevice)) {
                                error("Unknown vendor event, event=" + event.valueString);
                            }
                        }
                        default -> debug("Ignoring stack event, event=" + event);
                    }
                }
                default -> {
                    warn("Unhandled, msg=" + getMessageName(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        // in Connected state
        private void processConnectionEvent(Message message, int state) {
            debug("Handle state=" + halConnectionStateToString(state));
            if (state != HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED) {
                return;
            }

            // AG disconnects
            if (Flags.hfpClientDisconnectingState()) {
                transitionTo(mDisconnecting);
                // message is deferred to be processed in the disconnecting state
                deferMessage(message);
            } else {
                transitionTo(mDisconnected);
            }
        }

        // in Connected state
        private void processAudioEvent(int state) {
            debug(
                    "Handle audio event"
                            + (", state=" + halAudioStateToString(state))
                            + (", routeAllowed=" + mAudioRoutePolicy.isCallEstablishAllowed()));
            switch (state) {
                case HeadsetClientHalConstants.AUDIO_STATE_CONNECTED,
                        HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3,
                        HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC -> {
                    if (!mAudioRoutePolicy.isCallEstablishAllowed()) {
                        info("Audio is not allowed! Disconnect SCO.");
                        sendMessage(HeadsetClientStateMachine.DISCONNECT_AUDIO);
                        // Don't continue connecting!
                        return;
                    }

                    mAudioCodec = HeadsetClientHalConstants.CODEC_CVSD;
                    if (state == HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3) {
                        mAudioCodec = HeadsetClientHalConstants.CODEC_LC3;
                    } else if (state == HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC) {
                        mAudioCodec = HeadsetClientHalConstants.CODEC_MSBC;
                    }
                    info("Using codec=" + codecToString(mAudioCodec));

                    // Audio state is split in two parts, the audio focus is maintained by the
                    // entity exercising this service (typically the Telecom stack) and audio
                    // routing is handled by the bluetooth stack itself. The only reason to do so is
                    // because Bluetooth SCO connection from the HF role is not entirely supported
                    // for routing and volume purposes.
                    // NOTE: All calls here are routed via AudioManager methods which changes the
                    // routing at the Audio HAL level.

                    if (mService.isScoRouted()) {
                        StackEvent event =
                                new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
                        event.device = mDevice;
                        event.valueInt = state;
                        sendMessageDelayed(STACK_EVENT, event, ROUTING_DELAY_MS);
                        break;
                    }

                    // We need to set the volume after switching into HFP mode as some Audio HALs
                    // reset the volume to a known-default on mode switch.
                    final int amVol = mAudioManager.getStreamVolume(AudioManager.STREAM_VOICE_CALL);
                    final int hfVol = mService.amToHfVol(amVol);

                    if (mAudioCodec == HeadsetClientHalConstants.CODEC_LC3) {
                        debug("Setting sampling rate as 32000");
                        mAudioManager.setHfpSamplingRate(32000);
                    } else if (mAudioCodec == HeadsetClientHalConstants.CODEC_MSBC) {
                        debug("Setting sampling rate as 16000");
                        mAudioManager.setHfpSamplingRate(16000);
                    } else {
                        debug("Setting sampling rate as 8000");
                        mAudioManager.setHfpSamplingRate(8000);
                    }

                    routeHfpAudio(true);

                    mAudioFocusRequest = requestAudioFocus();

                    debug("Set HFP HF volume, volume=" + hfVol);
                    mAudioManager.setHfpVolume(hfVol);

                    onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_CONNECTED);

                    transitionTo(mAudioOn);
                }

                case HeadsetClientHalConstants.AUDIO_STATE_CONNECTING -> {
                    // No state transition is involved, fire broadcast immediately
                    onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_CONNECTING);
                }

                case HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED -> {
                    // No state transition is involved, fire broadcast immediately
                    onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
                }

                default -> error("Ignoring state, state=" + state);
            }
        }

        @Override
        public void exit() {
            debug("Exit");
            mPrevState = this;
        }
    }

    // -------------------------------------------------------------------------------------------//
    // Audio On                                                                                   //
    // -------------------------------------------------------------------------------------------//

    class AudioOn extends State {
        @Override
        public void enter() {
            debug("Enter");
            mCurrentState = this;
            onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_CONNECTED);
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case DISCONNECT -> {
                    disconnectSco();
                    deferMessage(message);
                }
                /*
                 * just disconnect audio and wait for
                 * StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED, that triggers State
                 * Machines state changing
                 */
                case DISCONNECT_AUDIO -> disconnectSco();
                case STACK_EVENT -> {
                    StackEvent event = (StackEvent) message.obj;
                    debug("Stack event, event=" + event);
                    switch (event.type) {
                        case StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED -> {
                            processConnectionEvent(message, event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED -> {
                            processAudioEvent(event.valueInt);
                        }
                        default -> {
                            debug("Stack event to be handled by parent, event=" + event);
                            return NOT_HANDLED;
                        }
                    }
                }
                default -> {
                    debug("Message to be handled by parent, msg=" + getMessageName(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        // in AudioOn state. Can AG disconnect RFCOMM prior to SCO? Handle this
        private void processConnectionEvent(Message message, int state) {
            debug("Handle state=" + halConnectionStateToString(state));
            if (state != HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED) {
                return;
            }
            processAudioEvent(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);
            if (Flags.hfpClientDisconnectingState()) {
                transitionTo(mDisconnecting);
                // message is deferred to be processed in the disconnecting state
                deferMessage(message);
            } else {
                transitionTo(mDisconnected);
            }
        }

        // in AudioOn state
        private void processAudioEvent(int state) {
            debug("Handle state=" + halAudioStateToString(state));
            if (state != HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED) {
                return;
            }
            removeMessages(DISCONNECT_AUDIO);
            onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
            // Audio focus may still be held by the entity controlling the actual call (such as
            // Telecom) and hence this will still keep the call around, there is not much we can do
            // here since dropping the call without user consent even if the audio connection
            // snapped may not be a good idea.
            routeHfpAudio(false);
            returnAudioFocusIfNecessary();
            transitionTo(mConnected);
        }

        private void disconnectSco() {
            if (mNativeInterface.disconnectAudio(mDevice)) {
                routeHfpAudio(false);
                returnAudioFocusIfNecessary();
            }
        }

        @Override
        public void exit() {
            debug("Exit");
            mPrevState = this;
            onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
        }
    }

    // -------------------------------------------------------------------------------------------//
    // DISCONNECTING                                                                              //
    // -------------------------------------------------------------------------------------------//

    class Disconnecting extends State {
        @Override
        public void enter() {
            debug("Enter");
            mCurrentState = this;

            if (mPrevState == mConnected || mPrevState == mAudioOn) {
                broadcastConnectionState(mDevice, STATE_DISCONNECTING, STATE_CONNECTED);
            }
            sendMessageDelayed(DISCONNECTING_TIMEOUT, DISCONNECTING_TIMEOUT_MS);
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                // Deferring messages as state machine objects are meant to be reused and after
                // disconnect is complete we want honor other message requests
                case CONNECT, CONNECT_AUDIO, DISCONNECT, DISCONNECT_AUDIO -> deferMessage(message);

                case DISCONNECTING_TIMEOUT -> {
                    // We timed out trying to disconnect, force transition to disconnected.
                    warn("Disconnection timeout");
                    transitionTo(mDisconnected);
                }

                case STACK_EVENT -> {
                    StackEvent event = (StackEvent) message.obj;
                    debug("Stack event, event=" + event);
                    switch (event.type) {
                        case StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED -> {
                            processConnectionEvent(event.valueInt);
                        }
                        default -> debug("Ignoring stack event, event=" + event);
                    }
                }
                default -> {
                    warn("Unhandled, msg=" + getMessageName(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        private void processConnectionEvent(int state) {
            debug("Handle state=" + halConnectionStateToString(state));
            if (state != HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED) {
                return;
            }
            transitionTo(mDisconnected);
        }

        @Override
        public void exit() {
            debug("Exit");
            removeMessages(DISCONNECTING_TIMEOUT);
            mPrevState = this;
        }
    }

    // -------------------------------------------------------------------------------------------//
    // SCO MANAGEMENT                                                                             //
    // -------------------------------------------------------------------------------------------//

    synchronized void routeHfpAudio(boolean enable) {
        debug("hfp_enable=" + enable);
        if (enable && !sAudioIsRouted) {
            mAudioManager.setHfpEnabled(true);
        } else if (!enable) {
            mAudioManager.setHfpEnabled(false);
        }
        sAudioIsRouted = enable;
    }

    // -------------------------------------------------------------------------------------------//
    // PENDING AT COMMAND MANAGEMENT                                                              //
    // -------------------------------------------------------------------------------------------//

    private void addQueuedAction(int action) {
        addQueuedAction(action, 0);
    }

    private void addQueuedAction(int action, Object data) {
        mQueuedActions.add(new Pair<>(action, data));
    }

    private void addQueuedAction(int action, int data) {
        mQueuedActions.add(new Pair<>(action, data));
    }

    // -------------------------------------------------------------------------------------------//
    // CALL MANAGEMENT                                                                            //
    // -------------------------------------------------------------------------------------------//

    @VisibleForTesting
    HfpClientCall getCall(int... states) {
        for (HfpClientCall c : mCalls.values()) {
            for (int s : states) {
                if (c.getState() == s) {
                    return c;
                }
            }
        }
        return null;
    }

    private HfpClientCall getCallByUuid(UUID uuid) {
        if (uuid == null) {
            return null;
        }

        for (HfpClientCall c : mCalls.values()) {
            if (uuid.equals(c.getUUID())) {
                return c;
            }
        }

        return null;
    }

    @VisibleForTesting
    int callsInState(int state) {
        int i = 0;
        for (HfpClientCall c : mCalls.values()) {
            if (c.getState() == state) {
                i++;
            }
        }

        return i;
    }

    private boolean queryCallsStart() {
        debug("queryCallsStart()");
        mNativeInterface.queryCurrentCalls(mDevice);
        addQueuedAction(QUERY_CURRENT_CALLS, 0);
        return true;
    }

    private void queryCallsUpdate(
            int id, int state, String number, boolean multiParty, boolean outgoing) {
        debug("queryCallsUpdate(id=" + id + ", state=" + state + ", number=" + number + ")");
        mCallsUpdate.put(
                id,
                new HfpClientCall(mDevice, id, state, number, multiParty, outgoing, mInBandRing));
    }

    private void queryCallsDone() {
        debug("queryCallsDone()");
        // mCalls has two types of calls:
        // (a) Calls that are received from AG of a previous iteration of queryCallsStart()
        // (b) Calls that are outgoing initiated from HF
        // mCallsUpdate has all calls received from queryCallsUpdate() in current iteration of
        // queryCallsStart().
        //
        // We use the following steps to make sure that calls are update correctly.
        //
        // If there are no calls initiated from HF (i.e. ID = -1) then:
        // 1. All IDs which are common in mCalls & mCallsUpdate are updated and the upper layers are
        // informed of the change calls (if any changes).
        // 2. All IDs that are in mCalls but *not* in mCallsUpdate will be removed from mCalls and
        // the calls should be terminated
        // 3. All IDs that are new in mCallsUpdated should be added as new calls to mCalls.
        //
        // If there is an outgoing HF call, it is important to associate that call with one of the
        // mCallsUpdated calls hence,
        // 1. If from the above procedure we get N extra calls (i.e. {3}):
        // choose the first call as the one to associate with the HF call.

        // Create set of IDs for added calls, removed calls and consistent calls.
        // WARN!!! Java Map -> Set has association hence changes to Set are reflected in the Map
        // itself (i.e. removing an element from Set removes it from the Map hence use copy).
        Set<Integer> currCallIdSet = new HashSet<>();
        currCallIdSet.addAll(mCalls.keySet());
        // Remove the entry for unassigned call.
        currCallIdSet.remove(HF_ORIGINATED_CALL_ID);

        Set<Integer> newCallIdSet = new HashSet<>();
        newCallIdSet.addAll(mCallsUpdate.keySet());

        // Added.
        Set<Integer> callAddedIds = new HashSet<>();
        callAddedIds.addAll(newCallIdSet);
        callAddedIds.removeAll(currCallIdSet);

        // Removed.
        Set<Integer> callRemovedIds = new HashSet<>();
        callRemovedIds.addAll(currCallIdSet);
        callRemovedIds.removeAll(newCallIdSet);

        // Retained.
        Set<Integer> callRetainedIds = new HashSet<>();
        callRetainedIds.addAll(currCallIdSet);
        callRetainedIds.retainAll(newCallIdSet);

        debug(
                "currCallIdSet "
                        + mCalls.keySet()
                        + " newCallIdSet "
                        + newCallIdSet
                        + " callAddedIds "
                        + callAddedIds
                        + " callRemovedIds "
                        + callRemovedIds
                        + " callRetainedIds "
                        + callRetainedIds);

        // First thing is to try to associate the outgoing HF with a valid call.
        Integer hfOriginatedAssoc = -1;
        if (mCalls.containsKey(HF_ORIGINATED_CALL_ID)) {
            HfpClientCall c = mCalls.get(HF_ORIGINATED_CALL_ID);
            long cCreationElapsed = c.getCreationElapsedMilli();
            if (callAddedIds.size() > 0) {
                debug("Associating the first call with HF originated call");
                hfOriginatedAssoc = (Integer) callAddedIds.toArray()[0];
                mCalls.put(hfOriginatedAssoc, mCalls.get(HF_ORIGINATED_CALL_ID));
                mCalls.remove(HF_ORIGINATED_CALL_ID);

                // Adjust this call in above sets.
                callAddedIds.remove(hfOriginatedAssoc);
                callRetainedIds.add(hfOriginatedAssoc);
            } else if (SystemClock.elapsedRealtime() - cCreationElapsed > OUTGOING_TIMEOUT_MILLI) {
                warn("Outgoing call did not see a response, clear the calls and send CHUP");
                // We send a terminate because we are in a bad state and trying to
                // recover.
                requestTerminateCall(null);

                // Clean out the state for outgoing call.
                for (Integer idx : mCalls.keySet()) {
                    HfpClientCall c1 = mCalls.get(idx);
                    c1.setState(HfpClientCall.CALL_STATE_TERMINATED);
                    sendCallChangedIntent(c1);
                }
                mCalls.clear();

                // We return here, if there's any update to the phone we should get a
                // follow up by getting some call indicators and hence update the calls.
                return;
            }
        }

        debug(
                "ADJUST: currCallIdSet "
                        + mCalls.keySet()
                        + " newCallIdSet "
                        + newCallIdSet
                        + " callAddedIds "
                        + callAddedIds
                        + " callRemovedIds "
                        + callRemovedIds
                        + " callRetainedIds "
                        + callRetainedIds);

        // Terminate & remove the calls that are done.
        for (Integer idx : callRemovedIds) {
            HfpClientCall c = mCalls.remove(idx);
            c.setState(HfpClientCall.CALL_STATE_TERMINATED);
            sendCallChangedIntent(c);
        }

        // Add the new calls.
        for (Integer idx : callAddedIds) {
            HfpClientCall c = mCallsUpdate.get(idx);
            mCalls.put(idx, c);
            sendCallChangedIntent(c);
        }

        // Update the existing calls.
        for (Integer idx : callRetainedIds) {
            HfpClientCall cOrig = mCalls.get(idx);
            HfpClientCall cUpdate = mCallsUpdate.get(idx);

            // If any of the fields differs, update and send intent
            if (!cOrig.getNumber().equals(cUpdate.getNumber())
                    || cOrig.getState() != cUpdate.getState()
                    || cOrig.isMultiParty() != cUpdate.isMultiParty()) {

                // Update the necessary fields.
                cOrig.setNumber(cUpdate.getNumber());
                cOrig.setState(cUpdate.getState());
                cOrig.setMultiParty(cUpdate.isMultiParty());

                // Send update with original object (UUID, idx).
                sendCallChangedIntent(cOrig);
            }
        }

        if (mCalls.size() > 0) {
            // Continue polling even if not enabled until the new outgoing call is associated with
            // a valid call on the phone. The polling would at most continue until
            // OUTGOING_TIMEOUT_MILLI. This handles the potential scenario where the phone creates
            // and terminates a call before the first QUERY_CURRENT_CALLS completes.
            if (mClccPollDuringCall || (mCalls.containsKey(HF_ORIGINATED_CALL_ID))) {
                sendMessageDelayed(
                        QUERY_CURRENT_CALLS,
                        mService.getResources()
                                .getInteger(R.integer.hfp_clcc_poll_interval_during_call));
            } else {
                if (getCall(HfpClientCall.CALL_STATE_INCOMING) != null) {
                    debug("Still have incoming call; polling");
                    sendMessageDelayed(QUERY_CURRENT_CALLS, QUERY_CURRENT_CALLS_WAIT_MILLIS);
                } else {
                    removeMessages(QUERY_CURRENT_CALLS);
                }
            }
        }

        mCallsUpdate.clear();
    }

    // -------------------------------------------------------------------------------------------//
    // CALL ACTIONS                                                                               //
    // -------------------------------------------------------------------------------------------//

    private void requestAcceptCall(int flag) {
        debug("acceptCall(policy=" + flag + ")");

        int action = -1;
        HfpClientCall c =
                getCall(HfpClientCall.CALL_STATE_INCOMING, HfpClientCall.CALL_STATE_WAITING);
        if (c == null) {
            c =
                    getCall(
                            HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD,
                            HfpClientCall.CALL_STATE_HELD);

            if (c == null) {
                return;
            }
        }

        debug("acceptCall(policy=" + flag + "): call=" + c);
        switch (c.getState()) {
            case HfpClientCall.CALL_STATE_INCOMING -> {
                if (flag != BluetoothHeadsetClient.CALL_ACCEPT_NONE) {
                    return;
                }
                action = HeadsetClientHalConstants.CALL_ACTION_ATA;
            }
            case HfpClientCall.CALL_STATE_WAITING -> {
                if (callsInState(HfpClientCall.CALL_STATE_ACTIVE) == 0) {
                    // if no active calls present only plain accept is allowed
                    if (flag != BluetoothHeadsetClient.CALL_ACCEPT_NONE) {
                        return;
                    }
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                    break;
                }

                // if active calls are present then we have the option to either terminate the
                // existing call or hold the existing call. We hold the other call by default.
                if (flag == BluetoothHeadsetClient.CALL_ACCEPT_HOLD
                        || flag == BluetoothHeadsetClient.CALL_ACCEPT_NONE) {
                    debug("acceptCall(policy=" + flag + "): Use accept accept and hold");
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                } else if (flag == BluetoothHeadsetClient.CALL_ACCEPT_TERMINATE) {
                    debug("acceptCall(policy=" + flag + "): Use flag accept and reject");
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_1;
                } else {
                    error("acceptCall(policy=" + flag + "): Invalid flag=" + flag);
                    return;
                }
            }
            case HfpClientCall.CALL_STATE_HELD -> {
                if (flag == BluetoothHeadsetClient.CALL_ACCEPT_HOLD) {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                } else if (flag == BluetoothHeadsetClient.CALL_ACCEPT_TERMINATE) {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_1;
                } else if (getCall(HfpClientCall.CALL_STATE_ACTIVE) != null) {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_3;
                } else {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                }
            }
            case HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD -> {
                action = HeadsetClientHalConstants.CALL_ACTION_BTRH_1;
            }
            default -> {
                return;
            }
        }

        if (flag == BluetoothHeadsetClient.CALL_ACCEPT_HOLD) {
            // When unholding a call over Bluetooth make sure to route audio.
            routeHfpAudio(true);
        }

        if (mNativeInterface.handleCallAction(mDevice, action, 0)) {
            addQueuedAction(ACCEPT_CALL, action);
        }
    }

    private void requestRejectCall() {
        debug("rejectCall()");

        int action;
        HfpClientCall c =
                getCall(
                        HfpClientCall.CALL_STATE_INCOMING,
                        HfpClientCall.CALL_STATE_WAITING,
                        HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD,
                        HfpClientCall.CALL_STATE_HELD);
        if (c == null) {
            debug("rejectCall(): No call to reject");
            return;
        }

        debug("rejectCall(): call=" + c);
        switch (c.getState()) {
            case HfpClientCall.CALL_STATE_INCOMING -> {
                action = HeadsetClientHalConstants.CALL_ACTION_CHUP;
            }
            case HfpClientCall.CALL_STATE_WAITING, HfpClientCall.CALL_STATE_HELD -> {
                action = HeadsetClientHalConstants.CALL_ACTION_CHLD_0;
            }
            case HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD -> {
                action = HeadsetClientHalConstants.CALL_ACTION_BTRH_2;
            }
            default -> {
                return;
            }
        }

        if (mNativeInterface.handleCallAction(mDevice, action, 0)) {
            debug("rejectCall(): Use action=" + action);
            addQueuedAction(REJECT_CALL, action);
        }
    }

    private void requestHoldCall() {
        debug("holdCall()");

        int action;
        HfpClientCall c = getCall(HfpClientCall.CALL_STATE_INCOMING);
        if (c != null) {
            action = HeadsetClientHalConstants.CALL_ACTION_BTRH_0;
        } else {
            c = getCall(HfpClientCall.CALL_STATE_ACTIVE);
            if (c == null) {
                return;
            }

            action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
        }

        debug("holdCall(): call=" + c);
        if (mNativeInterface.handleCallAction(mDevice, action, 0)) {
            addQueuedAction(HOLD_CALL, action);
        }
    }

    private void requestTerminateCall(UUID uuid) {
        debug("terminateCall(uuid=" + uuid + ")");

        int action;
        int index = 0;

        HfpClientCall call = getCallByUuid(uuid);

        // Check if the Audio Gateway supports Enhanced Call Control (from BRSF)
        boolean eccSupported = (mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_ECC) != 0;

        // Check if the AG explicitly reported '1x' support (from AT+CHLD=?)
        boolean chld1xSupported = (mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_REL_X) != 0;

        if (Flags.hfpClientTerminateSpecificCall()
                && call != null
                && eccSupported
                && chld1xSupported) {
            // Use AT+CHLD=1x to terminate a specific call by index
            action = HeadsetClientHalConstants.CALL_ACTION_CHLD_1X;
            index = call.getId();
        } else {
            // Fallback to original behavior: AT+CHUP for active, AT+CHLD=0 for held
            action = HeadsetClientHalConstants.CALL_ACTION_CHUP;
            HfpClientCall c =
                    getCall(
                            HfpClientCall.CALL_STATE_DIALING,
                            HfpClientCall.CALL_STATE_ALERTING,
                            HfpClientCall.CALL_STATE_ACTIVE);
            if (c == null) {
                // If the call being terminated is currently held, switch the action to CHLD_0
                c = getCall(HfpClientCall.CALL_STATE_HELD);
                action = HeadsetClientHalConstants.CALL_ACTION_CHLD_0;
            }

            if (c == null) {
                warn("terminateCall: No call to terminate");
                return;
            }
            call = c;
        }

        debug(
                "terminateCall: action="
                        + actionToString(action)
                        + ", index="
                        + index
                        + ", call="
                        + call);

        if (mNativeInterface.handleCallAction(mDevice, action, index)) {
            addQueuedAction(TERMINATE_CALL, action);
        } else {
            error("Couldn't terminate call, action: " + action);
        }
    }

    private void requestEnterPrivateMode(int idx) {
        debug("enterPrivateMode(index=" + idx + ")");

        HfpClientCall c = mCalls.get(idx);

        if (c == null || c.getState() != HfpClientCall.CALL_STATE_ACTIVE || !c.isMultiParty()) {
            return;
        }

        debug("enterPrivateMode(index=" + idx + "): call=" + c);

        if (mNativeInterface.handleCallAction(
                mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, idx)) {
            addQueuedAction(ENTER_PRIVATE_MODE, c);
        }
    }

    private void requestExplicitCallTransfer() {
        debug("transferCall()");

        // can't transfer call if there is not enough call parties
        if (mCalls.size() < 2) {
            return;
        }

        if (mNativeInterface.handleCallAction(
                mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1)) {
            addQueuedAction(EXPLICIT_CALL_TRANSFER);
        }
    }

    // -------------------------------------------------------------------------------------------//
    // AUDIO FOCUS                                                                                //
    // -------------------------------------------------------------------------------------------//

    // This is meant for BVRA only, as Telecom handles call based focus and we don't want to clash

    private AudioFocusRequest requestAudioFocus() {
        debug("requestAudioFocus()");

        AudioAttributes streamAttributes =
                new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build();
        AudioFocusRequest focusRequest =
                new AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                        .setAudioAttributes(streamAttributes)
                        .build();
        // TODO: Do we need focus callbacks in case audio manager removes our focus?
        int status = mAudioManager.requestAudioFocus(focusRequest);
        if (status != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) {
            warn("requestAudioFocus(): Failed to get audio focus");
        }
        return focusRequest;
    }

    private void returnAudioFocusIfNecessary() {
        debug("abandonAudioFocus()");
        if (mAudioFocusRequest == null) return;
        mAudioManager.abandonAudioFocusRequest(mAudioFocusRequest);
        mAudioFocusRequest = null;
    }

    // -------------------------------------------------------------------------------------------//
    // ANDROID SLC AND AT+ANDROID COMMANDS                                                        //
    // -------------------------------------------------------------------------------------------//

    private boolean queryRemoteSupportedFeatures() {
        info("queryRemoteSupportedFeatures()");
        if (mNativeInterface.sendAndroidAt(mDevice, "+ANDROID=?")) {
            addQueuedAction(SEND_ANDROID_AT_COMMAND);
            return true;
        }
        return false;
    }

    private boolean processAndroidSlcCommand(String atString) {
        debug("processAndroidSlcCommand(atString=" + atString + ")");
        if (atString.lastIndexOf("+ANDROID:") < 0) {
            return false;
        }

        // Check if it is +ANDROID: (<feature1>,...),(<feature2>, ...) the reply for AT+ANDROID=?
        while (true) {
            int indexUpperBucket = atString.indexOf("(");
            int indexLowerBucket = atString.indexOf(")");

            if (indexUpperBucket < 0
                    || indexLowerBucket < 0
                    || indexUpperBucket >= indexLowerBucket) {
                break;
            }
            String feature = atString.substring(indexUpperBucket + 1, indexLowerBucket);
            debug("processAndroidSlcCommand(atString=" + atString + "): feature=[" + feature + "]");
            processAndroidAtFeature(feature.split(","));

            atString = atString.substring(indexLowerBucket + 1);
        }
        return true;
    }

    private void processAndroidAtFeature(String[] args) {
        debug("processAndroidAtFeature(args=" + Arrays.toString(args) + ")");
        if (args.length < 1) {
            error("processAndroidAtFeature(args=" + Arrays.toString(args) + "): Invalid length");
            return;
        }

        String featureId = args[0];
        if (featureId.equals(BluetoothSinkAudioPolicy.HFP_SET_SINK_AUDIO_POLICY_ID)) {
            info("processAndroidAtFeature(args=" + Arrays.toString(args) + "): Feature supported");
            setAudioPolicyRemoteSupported(true);

            if (mAudioRoutePolicy.getLegacyForceSendAudioPolicy()) {
                sendAudioRoutePolicy();
            }
        }
    }

    // -------------------------------------------------------------------------------------------//
    // AUDIO ROUTE POLICY MANAGEMENT                                                              //
    // -------------------------------------------------------------------------------------------//

    private void setAudioPolicyRemoteSupported(boolean supported) {
        if (supported) {
            mAudioPolicyRemoteSupported = BluetoothStatusCodes.FEATURE_SUPPORTED;
        } else {
            mAudioPolicyRemoteSupported = BluetoothStatusCodes.FEATURE_NOT_SUPPORTED;
        }
    }

    private void handleSetAudioPolicy(BluetoothSinkAudioPolicy policies) {
        debug("setAudioPolicy(policies=" + policies + ")");

        mAudioRoutePolicy.setAudioPolicy(policies);

        if (getConnectionState() != STATE_CONNECTED) {
            return;
        }

        if (getAudioPolicyRemoteSupported() != BluetoothStatusCodes.FEATURE_SUPPORTED) {
            info("setAudioPolicy(policies=" + policies + "): Audio Policy feature not supported");
            return;
        }

        sendAudioRoutePolicy();
    }

    private void handleSetLegacyAudioRouteAllowed(boolean allowed) {
        debug("setLegacyAudioRouteAllowed(allowed=" + allowed + ")");

        mAudioRoutePolicy.setLegacyAudioRouteAllowed(allowed);

        if (getConnectionState() != STATE_CONNECTED) {
            debug("setLegacyAudioRouteAllowed(allowed=" + allowed + "): Not connected");
            return;
        }

        if (getAudioPolicyRemoteSupported() != BluetoothStatusCodes.FEATURE_SUPPORTED) {
            info("setLegacyAudioRouteAllowed(allowed=" + allowed + "): Feature not supported");
            return;
        }

        sendAudioRoutePolicy();
    }

    private void sendAudioRoutePolicy() {
        debug("sendAudioRoutePolicy()");
        if (mNativeInterface.sendAndroidAt(mDevice, mAudioRoutePolicy.toAndroidAtCommand())) {
            addQueuedAction(SEND_ANDROID_AT_COMMAND);
            return;
        }
    }

    // -------------------------------------------------------------------------------------------//
    // STATE BROADCASTS                                                                           //
    // -------------------------------------------------------------------------------------------//

    // This method does not check for error condition (newState == prevState)
    private void broadcastConnectionState(BluetoothDevice device, int newState, int prevState) {
        debug("Connection state changed, " + prevState + " -> " + newState);
        /*
         * Notifying the connection state change of the profile before sending
         * the intent for connection state change, as it was causing a race
         * condition, with the UI not being updated with the correct connection
         * state.
         */
        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_CONNECTION_STATE_CHANGED);
        intent.putExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, prevState);
        intent.putExtra(BluetoothProfile.EXTRA_STATE, newState);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);

        // add feature extras when connected
        if (newState == STATE_CONNECTED) {
            if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_3WAY)
                    == HeadsetClientHalConstants.PEER_FEAT_3WAY) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_3WAY_CALLING, true);
            }
            if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_VREC)
                    == HeadsetClientHalConstants.PEER_FEAT_VREC) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_VOICE_RECOGNITION, true);
            }
            if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_REJECT)
                    == HeadsetClientHalConstants.PEER_FEAT_REJECT) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_REJECT_CALL, true);
            }
            if ((mPeerFeatures & HeadsetClientHalConstants.PEER_FEAT_ECC)
                    == HeadsetClientHalConstants.PEER_FEAT_ECC) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ECC, true);
            }

            // add individual CHLD support extras
            if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC)
                    == HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC) {
                intent.putExtra(
                        BluetoothHeadsetClient.EXTRA_AG_FEATURE_ACCEPT_HELD_OR_WAITING_CALL, true);
            }
            if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_REL)
                    == HeadsetClientHalConstants.CHLD_FEAT_REL) {
                intent.putExtra(
                        BluetoothHeadsetClient.EXTRA_AG_FEATURE_RELEASE_HELD_OR_WAITING_CALL, true);
            }
            if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_REL_ACC)
                    == HeadsetClientHalConstants.CHLD_FEAT_REL_ACC) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_RELEASE_AND_ACCEPT, true);
            }
            if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_MERGE)
                    == HeadsetClientHalConstants.CHLD_FEAT_MERGE) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE, true);
            }
            if ((mChldFeatures & HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH)
                    == HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE_AND_DETACH, true);
            }
        }

        mService.sendBroadcastMultiplePermissions(
                intent,
                new String[] {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED},
                Util.getTempBroadcastOptions());

        mAdapterService
                .getRemoteDevices()
                .handleHeadsetClientConnectionStateChanged(device, prevState, newState);
        mAdapterService.notifyProfileConnectionStateChangeToScan(
                BluetoothProfile.HEADSET_CLIENT, prevState, newState);
        mAdapterService
                .getPbapClientService()
                .ifPresent(
                        pC ->
                                pC.handleHeadsetClientConnectionStateChanged(
                                        device, prevState, newState));
        mAdapterService.updateProfileConnectionAdapterProperties(
                device, BluetoothProfile.HEADSET_CLIENT, newState, prevState);

        HfpClientConnectionService.onConnectionStateChanged(device, newState, prevState);
    }

    void onAudioStateChanged(int newState) {
        if (newState == mAudioState) {
            return;
        }

        int prevState = mAudioState;
        mAudioState = newState;

        debug(
                "Audio state changed, "
                        + halAudioStateToString(prevState)
                        + " -> "
                        + halAudioStateToString(newState));

        int sco_codec = BluetoothHfpProtoEnums.SCO_CODEC_CVSD;
        boolean usingMsbcCodec = false;
        if (mAudioCodec == HeadsetClientHalConstants.CODEC_LC3) {
            sco_codec = BluetoothHfpProtoEnums.SCO_CODEC_LC3;
        } else if (mAudioCodec == HeadsetClientHalConstants.CODEC_MSBC) {
            sco_codec = BluetoothHfpProtoEnums.SCO_CODEC_MSBC;
            usingMsbcCodec = true;
        }

        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_SCO_CONNECTION_STATE_CHANGED,
                mAdapterService.obfuscateAddress(mDevice),
                getConnectionStateFromAudioState(newState),
                sco_codec,
                mAdapterService.getMetricId(mDevice));
        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_AUDIO_STATE_CHANGED);
        intent.putExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, prevState);
        intent.putExtra(BluetoothProfile.EXTRA_STATE, newState);
        if (newState == BluetoothHeadsetClient.STATE_AUDIO_CONNECTED) {
            intent.putExtra(BluetoothHeadsetClient.EXTRA_AUDIO_WBS, usingMsbcCodec);
        }
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());

        HfpClientConnectionService.onAudioStateChanged(mDevice, newState, prevState);
    }

    @VisibleForTesting
    static int getConnectionStateFromAudioState(int audioState) {
        return switch (audioState) {
            case BluetoothHeadsetClient.STATE_AUDIO_CONNECTED -> BluetoothAdapter.STATE_CONNECTED;
            case BluetoothHeadsetClient.STATE_AUDIO_CONNECTING -> BluetoothAdapter.STATE_CONNECTING;
            case BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED ->
                    BluetoothAdapter.STATE_DISCONNECTED;
            default -> BluetoothAdapter.STATE_DISCONNECTED;
        };
    }

    private void sendCallChangedIntent(HfpClientCall c) {
        debug("Call state changed, call=" + c);

        if (Util.isWatch(mAdapterService)) {
            debug("Send legacy call");
            Intent intent = new Intent(BluetoothHeadsetClient.ACTION_CALL_CHANGED);
            intent.addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
            intent.putExtra(
                    BluetoothHeadsetClient.EXTRA_CALL, HeadsetClientService.toLegacyCall(c));
            mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }

        HfpClientConnectionService.onCallChanged(c.getDevice(), c);
    }

    private void sendNetworkStateChangedIntent(BluetoothDevice device) {
        if (device == null) {
            return;
        }
        NetworkServiceState networkServiceState =
                new NetworkServiceState(
                        device,
                        mIndicatorNetworkState == HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE,
                        mOperatorName,
                        mIndicatorNetworkSignal,
                        mIndicatorNetworkType == HeadsetClientHalConstants.SERVICE_TYPE_ROAMING);

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_NETWORK_SERVICE_STATE_CHANGED);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_NETWORK_SERVICE_STATE, networkServiceState);

        mService.sendBroadcastMultiplePermissions(
                intent,
                new String[] {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED},
                Util.getTempBroadcastOptions());
    }

    private void broadcastVoiceRecognitionStateChanged(
            BluetoothDevice device, int oldState, int newState) {
        if (oldState == newState) {
            return;
        }

        debug("Voice recognition state changed, " + oldState + " -> " + newState);

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_VOICE_RECOGNITION, newState);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    // -------------------------------------------------------------------------------------------//
    // UTILITIES                                                                                  //
    // -------------------------------------------------------------------------------------------//

    private void debug(String message) {
        IState state = getCurrentState();
        String stateStr = (state != null ? state.getName() : "None");
        Log.d(TAG, "[" + mDevice + "] " + stateStr + ": " + message);
    }

    private void info(String message) {
        IState state = getCurrentState();
        String stateStr = (state != null ? state.getName() : "None");
        Log.i(TAG, "[" + mDevice + "] " + stateStr + ": " + message);
    }

    private void warn(String message) {
        IState state = getCurrentState();
        String stateStr = (state != null ? state.getName() : "None");
        Log.w(TAG, "[" + mDevice + "] " + stateStr + ": " + message);
    }

    private void error(String message) {
        IState state = getCurrentState();
        String stateStr = (state != null ? state.getName() : "None");
        Log.e(TAG, "[" + mDevice + "] " + stateStr + ": " + message);
    }

    @Override
    protected String getLogRecString(Message msg) {
        StringBuilder builder = new StringBuilder();
        builder.append(getMessageName(msg.what));
        builder.append(": ");
        builder.append("arg1=")
                .append(msg.arg1)
                .append(", arg2=")
                .append(msg.arg2)
                .append(", obj=")
                .append(msg.obj);
        return builder.toString();
    }

    static String featureToString(int feature) {
        return switch (feature) {
            case HeadsetClientHalConstants.PEER_FEAT_3WAY -> "PEER_FEAT_3WAY";
            case HeadsetClientHalConstants.PEER_FEAT_ECNR -> "PEER_FEAT_ECNR";
            case HeadsetClientHalConstants.PEER_FEAT_VREC -> "PEER_FEAT_VREC";
            case HeadsetClientHalConstants.PEER_FEAT_INBAND -> "PEER_FEAT_INBAND";
            case HeadsetClientHalConstants.PEER_FEAT_VTAG -> "PEER_FEAT_VTAG";
            case HeadsetClientHalConstants.PEER_FEAT_REJECT -> "PEER_FEAT_REJECT";
            case HeadsetClientHalConstants.PEER_FEAT_ECS -> "PEER_FEAT_ECS";
            case HeadsetClientHalConstants.PEER_FEAT_ECC -> "PEER_FEAT_ECC";
            case HeadsetClientHalConstants.PEER_FEAT_EXTERR -> "PEER_FEAT_EXTERR";
            case HeadsetClientHalConstants.PEER_FEAT_CODEC -> "PEER_FEAT_CODEC";
            case HeadsetClientHalConstants.PEER_FEAT_HF_IND -> "PEER_FEAT_HF_IND";
            case HeadsetClientHalConstants.PEER_FEAT_ESCO_S4 -> "PEER_FEAT_ESCO_S4";
            default -> "UNKNOWN(" + feature + ")";
        };
    }

    static String halConnectionStateToString(int state) {
        return switch (state) {
            case HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED ->
                    "CONNECTION_STATE_DISCONNECTED";
            case HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING ->
                    "CONNECTION_STATE_CONNECTING";
            case HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED ->
                    "CONNECTION_STATE_CONNECTED";
            case HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED ->
                    "CONNECTION_STATE_SLC_CONNECTED";
            default -> "UNKNOWN(" + state + ")";
        };
    }

    static String halAudioStateToString(int state) {
        return switch (state) {
            case HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED -> "AUDIO_STATE_DISCONNECTED";
            case HeadsetClientHalConstants.AUDIO_STATE_CONNECTING -> "AUDIO_STATE_CONNECTING";
            case HeadsetClientHalConstants.AUDIO_STATE_CONNECTED -> "AUDIO_STATE_CONNECTED";
            case HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC ->
                    "AUDIO_STATE_CONNECTED_MSBC";
            case HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3 -> "AUDIO_STATE_CONNECTED_LC3";
            default -> "UNKNOWN(" + state + ")";
        };
    }

    static String codecToString(int codec) {
        return switch (codec) {
            case HeadsetClientHalConstants.CODEC_NONE -> "CODEC_NONE";
            case HeadsetClientHalConstants.CODEC_CVSD -> "CODEC_CVSD";
            case HeadsetClientHalConstants.CODEC_MSBC -> "CODEC_MSBC";
            case HeadsetClientHalConstants.CODEC_LC3 -> "CODEC_LC3";
            default -> "UNKNOWN(" + codec + ")";
        };
    }

    static String actionToString(int action) {
        return switch (action) {
            case ACCEPT_CALL -> "ACCEPT_CALL";
            case DIAL_NUMBER -> "DIAL_NUMBER";
            case DISABLE_NREC -> "DISABLE_NREC";
            case ENTER_PRIVATE_MODE -> "ENTER_PRIVATE_MODE";
            case EXPLICIT_CALL_TRANSFER -> "EXPLICIT_CALL_TRANSFER";
            case HOLD_CALL -> "HOLD_CALL";
            case QUERY_CURRENT_CALLS -> "QUERY_CURRENT_CALLS";
            case REJECT_CALL -> "REJECT_CALL";
            case SEND_ANDROID_AT_COMMAND -> "SEND_ANDROID_AT_COMMAND";
            case SEND_DTMF -> "SEND_DTMF";
            case SET_SPEAKER_VOLUME -> "SET_SPEAKER_VOLUME";
            case TERMINATE_CALL -> "TERMINATE_CALL";
            case VOICE_RECOGNITION_START -> "VOICE_RECOGNITION_START";
            case VOICE_RECOGNITION_STOP -> "VOICE_RECOGNITION_STOP";
            default -> "UNKNOWN(" + action + ")";
        };
    }

    @VisibleForTesting
    static String getMessageName(int what) {
        return switch (what) {
            case -1 /* SM_QUIT_CMD */ -> "SM_QUIT_CMD";
            case -2 /* SM_INIT_CMD */ -> "SM_INIT_CMD";
            case CONNECT -> "CONNECT";
            case DISCONNECT -> "DISCONNECT";
            case CONNECT_AUDIO -> "CONNECT_AUDIO";
            case DISCONNECT_AUDIO -> "DISCONNECT_AUDIO";
            case VOICE_RECOGNITION_START -> "VOICE_RECOGNITION_START";
            case VOICE_RECOGNITION_STOP -> "VOICE_RECOGNITION_STOP";
            case SET_MIC_VOLUME -> "SET_MIC_VOLUME";
            case SET_SPEAKER_VOLUME -> "SET_SPEAKER_VOLUME";
            case DIAL_NUMBER -> "DIAL_NUMBER";
            case ACCEPT_CALL -> "ACCEPT_CALL";
            case REJECT_CALL -> "REJECT_CALL";
            case HOLD_CALL -> "HOLD_CALL";
            case TERMINATE_CALL -> "TERMINATE_CALL";
            case ENTER_PRIVATE_MODE -> "ENTER_PRIVATE_MODE";
            case SEND_DTMF -> "SEND_DTMF";
            case EXPLICIT_CALL_TRANSFER -> "EXPLICIT_CALL_TRANSFER";
            case DISABLE_NREC -> "DISABLE_NREC";
            case SEND_VENDOR_AT_COMMAND -> "SEND_VENDOR_AT_COMMAND";
            case SEND_BIEV -> "SEND_BIEV";
            case QUERY_CURRENT_CALLS -> "QUERY_CURRENT_CALLS";
            case QUERY_OPERATOR_NAME -> "QUERY_OPERATOR_NAME";
            case SUBSCRIBER_INFO -> "SUBSCRIBER_INFO";
            case CONNECTING_TIMEOUT -> "CONNECTING_TIMEOUT";
            case DISCONNECTING_TIMEOUT -> "DISCONNECTING_TIMEOUT";
            case SET_AUDIO_POLICY -> "SET_AUDIO_POLICY";
            case SET_LEGACY_AUDIO_ROUTE -> "SET_LEGACY_AUDIO_ROUTE";
            case STACK_EVENT -> "STACK_EVENT";
            default -> "UNKNOWN(" + what + ")";
        };
    }

    private static String remoteSupportToString(int support) {
        return switch (support) {
            case BluetoothStatusCodes.FEATURE_NOT_CONFIGURED -> "NOT_CONFIGURED";
            case BluetoothStatusCodes.FEATURE_NOT_SUPPORTED -> "NOT_SUPPORTED";
            case BluetoothStatusCodes.FEATURE_SUPPORTED -> "SUPPORTED";
            default -> "UNKNOWN(" + support + ")";
        };
    }

    public void dump(StringBuilder sb) {
        ProfileService.println(
                sb,
                "==== StateMachine for "
                        + mDevice
                        + " ("
                        + mAdapterService.getRemoteName(mDevice)
                        + ") ====");
        ProfileService.println(sb, "  " + this.toString());
        ProfileService.println(sb, "  mAudioState: " + halAudioStateToString(mAudioState));
        ProfileService.println(sb, "  mAudioCodec: " + codecToString(mAudioCodec));
        ProfileService.println(sb, "  mIndicatorNetworkState: " + mIndicatorNetworkState);
        ProfileService.println(sb, "  mIndicatorNetworkType: " + mIndicatorNetworkType);
        ProfileService.println(sb, "  mIndicatorNetworkSignal: " + mIndicatorNetworkSignal);
        ProfileService.println(sb, "  mIndicatorBatteryLevel: " + mIndicatorBatteryLevel);
        ProfileService.println(sb, "  mOperatorName: " + mOperatorName);
        ProfileService.println(sb, "  mSubscriberInfo: " + mSubscriberInfo);
        ProfileService.println(
                sb,
                "  mAudioPolicyRemoteSupported: "
                        + remoteSupportToString(mAudioPolicyRemoteSupported));
        ProfileService.println(sb, "  mAudioRoutePolicy: " + mAudioRoutePolicy.toString());
        ProfileService.println(sb, "  mInBandRing: " + mInBandRing);

        ProfileService.println(sb, "  mCalls:");
        if (mCalls != null) {
            for (HfpClientCall call : mCalls.values()) {
                ProfileService.println(sb, "    " + call);
            }
        }

        ProfileService.println(sb, "  mCallsUpdate:");
        if (mCallsUpdate != null) {
            for (HfpClientCall call : mCallsUpdate.values()) {
                ProfileService.println(sb, "    " + call);
            }
        }

        // Dump the state machine logs
        StringWriter stringWriter = new StringWriter();
        PrintWriter printWriter = new PrintWriter(stringWriter);
        super.dump(new FileDescriptor(), printWriter, new String[] {});
        printWriter.flush();
        stringWriter.flush();
        ProfileService.println(sb, "  StateMachineLog:");
        Scanner scanner = new Scanner(stringWriter.toString());
        while (scanner.hasNextLine()) {
            String line = scanner.nextLine();
            ProfileService.println(sb, "    " + line);
        }
    }
}
