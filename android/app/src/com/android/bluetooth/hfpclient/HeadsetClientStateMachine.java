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
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;

import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ACTIVE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ALERTING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_DIALING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_INCOMING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_TERMINATED;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_WAITING;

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
import android.os.Looper;
import android.os.Message;
import android.os.SystemClock;
import android.os.SystemProperties;
import android.util.Log;
import android.util.Pair;

import com.android.bluetooth.BluetoothStatsLog;
import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.call_audio.sink.BluetoothCallingConnectionService;
import com.android.bluetooth.call_audio.sink.Call;
import com.android.bluetooth.call_audio.sink.CallAudioServer;
import com.android.bluetooth.call_audio.sink.CallSource;
import com.android.bluetooth.call_audio.sink.DirectCall;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hfp.HeadsetService;
import com.android.bluetooth.profile.ProfileService;
import com.android.internal.util.IState;
import com.android.internal.util.State;
import com.android.internal.util.StateMachine;

import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Scanner;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

public class HeadsetClientStateMachine extends StateMachine {
    private static final String TAG = HeadsetClientStateMachine.class.getSimpleName();

    // external actions
    private static final int AT_OK = 0;
    private static final int CONNECT = 1;
    private static final int DISCONNECT = 2;
    private static final int CONNECT_AUDIO = 3;
    private static final int DISCONNECT_AUDIO = 4;
    private static final int VOICE_RECOGNITION_START = 5;
    private static final int VOICE_RECOGNITION_STOP = 6;
    private static final int SET_MIC_VOLUME = 7;
    private static final int SET_SPEAKER_VOLUME = 8;
    private static final int DIAL_NUMBER = 10;
    private static final int ACCEPT_CALL = 12;
    private static final int REJECT_CALL = 13;
    private static final int HOLD_CALL = 14;
    private static final int UNHOLD_CALL = 15;
    private static final int TERMINATE_CALL = 16;
    private static final int ENTER_PRIVATE_MODE = 17;
    private static final int SEND_DTMF = 18;
    private static final int EXPLICIT_CALL_TRANSFER = 19;
    private static final int DISABLE_NREC = 20;
    private static final int SEND_VENDOR_AT_COMMAND = 21;
    private static final int SEND_BIEV = 22;
    private static final int SEND_ANDROID_AT_COMMAND = 23;
    private static final int SET_AUDIO_POLICY = 24;
    private static final int SET_LEGACY_AUDIO_ROUTE = 25;
    private static final int CONFERENCE = 26;
    private static final int MERGE = 27;
    private static final int STACK_EVENT = 100;

    // internal actions
    private static final int QUERY_CURRENT_CALLS = 50;
    private static final int QUERY_OPERATOR_NAME = 51;
    private static final int SUBSCRIBER_INFO = 52;
    private static final int CONNECTING_TIMEOUT = 53;
    private static final int DISCONNECTING_TIMEOUT = 54;

    // Timeouts.
    static final int CONNECTING_TIMEOUT_MS = 10000; // 10s
    static final int DISCONNECTING_TIMEOUT_MS = 10000; // 10s
    private static final int ROUTING_DELAY_MS = 250;

    private static final int HF_ORIGINATED_CALL_ID = -1;
    private static final int CONFERENCE_CALL_ID = -2;
    private static final long OUTGOING_TIMEOUT_MILLI = 10 * 1000; // 10 seconds
    private static final long QUERY_CURRENT_CALLS_WAIT_MILLIS = 2 * 1000; // 2 seconds

    // Data class for conference requests
    private record ConferenceRequest(UUID call1, UUID call2) {}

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

    private int mMostRecentState = STATE_DISCONNECTED;

    private final AdapterService mAdapterService;
    private final HeadsetClientService mService;
    private final Optional<HeadsetService> mHeadset;

    private final CallAudioServer mCallAudioServer;
    private final CallSource mCallSource;

    // Set of calls that represent the accurate state of calls that exists on AG and the calls that
    // are currently in process of being notified to the AG from HF.
    private final Map<Integer, HfpClientCall> mCalls = new ConcurrentHashMap<>();

    // HFP is capable of managing one conference at a time. A conference is indicated on the call
    // states we read from a CLCC event using the isMultiparty flag. All calls with that flag set
    // are part of the singular conference available. Calls _not_ in that conference are considered
    // conferenceable into that call. To maintain the interface Telecom expects, we keep a
    // representation of the current conference call in a sythetic object, despite HFP not actually
    // having a specific conference call in the calls list.
    private HfpClientConferenceCall mConference = null;

    // Set of calls received from AG via the AT+CLCC command. We use this map to update the mCalls
    // which is eventually used to inform the telephony stack of any changes to call on HF.
    private final Map<Integer, HfpClientCall> mCallsUpdate = new ConcurrentHashMap<>();

    // The conference call update received from AG via the AT+CLCC command. We use this to update
    // mConference.
    private HfpClientConferenceCall mConferenceUpdate = null;

    private String mSubscriberInfo = null;
    private NetworkServiceState mNetworkServiceState;

    private int mIndicatorBatteryLevel;
    private boolean mInBandRing;

    private int mCommandedSpeakerVolume = -1;
    private int mCommandedMicGain = -1;

    // queue of send actions (pair action, action_data)
    private final ArrayDeque<Pair<Integer, Object>> mQueuedActions = new ArrayDeque<>();

    private int mAudioState;
    private int mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;

    // We will poll the calls list in three cases:
    //   (1) When we are waiting for an outgoing call we requested to be dialed to be serviced from
    //       the phone and associated with a call ID
    //   (2) When we have an incoming call that has not transitioned to an accepted/rejected state
    //   (3) While we're in the call to get the most up to date status.
    //
    // This boolean configures _only_ (3). Cases (1) and (2) benefit from polling by decreasing any
    // latency between call state changed that directly impact the UI/UX. Case (3) in theory should
    // have call status change events that are sent which can be "good enough" in the case we want
    // to save power.
    //
    // This is true by default since it provides a better experience, but can be turned off to save
    // power on devices that need that.
    private final boolean mClccPollDuringCall;

    private int mVoiceRecognitionActive;

    // general peer features and call handling features
    private final Set<Integer> mPeerFeatures = ConcurrentHashMap.newKeySet();
    private final Set<Integer> mChldFeatures = ConcurrentHashMap.newKeySet();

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
            CallAudioServer callAudioServer,
            Optional<HeadsetService> headset,
            Looper looper,
            HeadsetClientNativeInterface nativeInterface) {
        super(TAG, looper);
        mDevice = device;
        mAdapterService = requireNonNull(adapterService);
        mService = requireNonNull(headsetClientService);
        mNativeInterface = nativeInterface;
        mAudioManager = adapterService.getSystemService(AudioManager.class);
        mHeadset = headset;

        if (Flags.callAudioServer()) {
            mCallAudioServer = callAudioServer;
            mCallSource = new HeadsetClientCallSource();
        } else {
            mCallAudioServer = null;
            mCallSource = null;
        }

        mVendorProcessor = new VendorCommandResponseProcessor(mService, mNativeInterface);

        mAudioState = BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED;
        mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;

        mVoiceRecognitionActive = HeadsetClientHalConstants.VR_STATE_STOPPED;

        mNetworkServiceState = new NetworkServiceState(mDevice, false, null, 0, false);
        mSubscriberInfo = null;
        mIndicatorBatteryLevel = 0;

        mAudioRoutePolicy = new HeadsetClientAudioRoutePolicy(mDevice, adapterService);

        mClccPollDuringCall =
                SystemProperties.getBoolean("bluetooth.hfp.clcc_poll_during_call.enabled", true);

        mCalls.clear();
        mCallsUpdate.clear();

        mDisconnected = new Disconnected();
        mConnecting = new Connecting();
        mConnected = new Connected();
        mAudioOn = new AudioOn();
        mDisconnecting = new Disconnecting();

        addState(mDisconnected);
        addState(mConnecting);
        addState(mConnected);
        addState(mAudioOn, mConnected);
        addState(mDisconnecting);

        setInitialState(mDisconnected);
        start();
    }

    public void doQuit() {
        debug("doQuit");
        quitNow();
    }

    @Override
    protected void onQuitting() {
        debug("onQuitting");

        if (mAudioState != BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED) {
            routeHfpAudio(false);
            onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
            mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;
            returnAudioFocusIfNecessary();
        }

        int prevState = mMostRecentState;
        if (prevState != STATE_DISCONNECTED) {
            if (prevState == STATE_CONNECTED) {
                onConnectionStateChanged(STATE_DISCONNECTING);
                if (Flags.callAudioServer()) {
                    mCallAudioServer.unregisterCallSource(mCallSource);
                }
            }
            onConnectionStateChanged(STATE_DISCONNECTED);
            mHeadset.ifPresent(headset -> headset.updateInbandRinging(mDevice, false));
        }

        mCalls.clear();
        mCallsUpdate.clear();
        mConference = null;
        mConferenceUpdate = null;
        mPeerFeatures.clear();
        mChldFeatures.clear();
        mQueuedActions.clear();
    }

    // -------------------------------------------------------------------------------------------//
    // EVENTS FROM SERVICE                                                                        //
    // -------------------------------------------------------------------------------------------//

    public void onVolumeChanged(int volume) {
        sendMessage(SET_SPEAKER_VOLUME, volume);
    }

    public void onMicrophoneMuteChanged(boolean isMuted) {
        sendMessage(SET_MIC_VOLUME, isMuted ? 0 : 15);
    }

    public void onBatteryLevelChanged(int level) {
        sendMessage(SEND_BIEV, level);
    }

    public void onStackEvent(StackEvent event) {
        sendMessage(STACK_EVENT, event);
    }

    // -------------------------------------------------------------------------------------------//
    // PUBLIC INTERFACES                                                                          //
    // -------------------------------------------------------------------------------------------//

    // Connection State

    public synchronized int getConnectionState() {
        return mMostRecentState;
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
        if (number == null || number.isEmpty()) {
            warn("dial(number=" + number + "): Cannot dial call using given number");
            return null;
        }

        HfpClientCall call =
                new HfpClientCall(
                        mDevice,
                        HF_ORIGINATED_CALL_ID,
                        CALL_STATE_DIALING,
                        number,
                        true /* outgoing */,
                        mInBandRing,
                        this);

        sendMessage(DIAL_NUMBER, call);
        return call;
    }

    public void conference(UUID call1, UUID call2) {
        sendMessage(CONFERENCE, new ConferenceRequest(call1, call2));
    }

    public void merge(UUID uuid) {
        sendMessage(MERGE, uuid);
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

    public void unholdCall() {
        sendMessage(UNHOLD_CALL);
    }

    public void enterPrivateMode(int callIndex) {
        sendMessage(ENTER_PRIVATE_MODE, callIndex);
    }

    public void transferCall() {
        sendMessage(EXPLICIT_CALL_TRANSFER);
    }

    // TODO: Remove once CallAudioServer is introduced, with a testable way to verify call changes
    // This way we don't continue to expose internal details like our cals list
    public synchronized List<HfpClientCall> getCurrentCalls() {
        return new ArrayList<>(mCalls.values());
    }

    // TODO: Remove once CallAudioServer is introduced, with a testable way to verify call changes
    // This way we don't continue to expose internal details like our conference call list
    public synchronized HfpClientConferenceCall getCurrentConferenceCall() {
        return mConference;
    }

    // AG Subscriber Info
    public synchronized String getSubscriberInfo() {
        return mSubscriberInfo;
    }

    // AG Battery Level
    public synchronized int getRemoteBatteryLevel() {
        return mIndicatorBatteryLevel;
    }

    // AG Network Service State
    public synchronized NetworkServiceState getNetworkServiceState() {
        return mNetworkServiceState;
    }

    // Supported Features

    public synchronized Set<Integer> getCurrentAgFeatures() {
        return Set.copyOf(mPeerFeatures);
    }

    public synchronized Set<Integer> getCurrentAgChldFeatures() {
        return Set.copyOf(mChldFeatures);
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

            // cleanup
            mNetworkServiceState = new NetworkServiceState(mDevice, false, null, 0, false);
            mSubscriberInfo = null;
            mIndicatorBatteryLevel = 0;
            mInBandRing = false;

            mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;

            mQueuedActions.clear();

            mCalls.clear();
            mCallsUpdate.clear();
            mConference = null;
            mConferenceUpdate = null;

            mPeerFeatures.clear();
            mChldFeatures.clear();

            removeMessages(QUERY_CURRENT_CALLS);

            if (getConnectionState() != STATE_DISCONNECTED) {
                mHeadset.ifPresent(headset -> headset.updateInbandRinging(mDevice, false));
            }

            onConnectionStateChanged(STATE_DISCONNECTED);
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case CONNECT -> {
                    if (!mNativeInterface.connect(mDevice)) {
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
                    if (!mService.okToConnect(mDevice)) {
                        mNativeInterface.disconnect(mDevice);
                        return;
                    }
                    transitionTo(mConnecting);
                }
                default -> {}
            }
        }
    }

    // -------------------------------------------------------------------------------------------//
    // CONNECTING                                                                                 //
    // -------------------------------------------------------------------------------------------//

    class Connecting extends State {
        @Override
        public void enter() {
            debug("Enter");
            onConnectionStateChanged(STATE_CONNECTING);
            sendMessageDelayed(CONNECTING_TIMEOUT, CONNECTING_TIMEOUT_MS);
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case CONNECT, CONNECT_AUDIO, DISCONNECT, DISCONNECT_AUDIO -> deferMessage(message);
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
                        // Since we're potentially holding up transitioning to the connected state
                        // while we await an Android SLC response, we must defer processing of other
                        // messages, for processing once we hit connected.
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
                    // We timed out trying to connect, transition to disconnected. It's possible
                    // that we've received an SLC connected event, but timeout on post SLC
                    // operations. Call disconnect to ensure the native stack stays in sync with our
                    // desired state
                    warn("Connection timeout");
                    mNativeInterface.disconnect(mDevice);
                    transitionTo(mDisconnected);
                }
                default -> {
                    warn("Unhandled, msg=" + getMessageName(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        /**
         * Handle a connection state change from native
         *
         * <p>There are two relevant state changes in the Connecting state: - DISCONNECTED: This
         * means our underlying RFCOMM link has been disconnected, meaning we are not trying to
         * connect anymore. We can transition back to Disconnected. - SLC_CONNECTED: This means our
         * underlying RFCOMM link has been connected, _and_ we have gone through the handshake
         * required to set up our service level connections. We consider the SLC being complete and
         * connected our "real" indicator of a connection.
         *
         * <p>These states do not matter to us: - CONNECTING: This should not be sent, as this is
         * the state we're already in. To leave this state, we either need to connect RFCOMM and the
         * SLC, or become disconnected. - SLC_DISCONNECTED: While we do wait around in this
         * Connecting after the SLC_CONNECTED event has been sent, we don't need to react to the
         * SLD_DISCONNECTED event. Eventually, the DISCONNECTED event should be sent to take us back
         * to the Disconnected state. - CONNECTED: We should pass through this on the way to
         * SLC_CONNECTED, so we're not interested in this transient state. We're only considered
         * Connected when the SLC is up
         *
         * <p>There is no native DISCONNECTING state.
         */
        private void processConnectionEvent(int state, int peerFeat, int chldFeat) {
            debug("Handle state=" + halConnectionStateToString(state));
            switch (state) {
                case HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED -> {
                    transitionTo(mDisconnected);
                }
                case HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED -> {
                    // Process features returned from SLC handshake
                    processFeatures(peerFeat, chldFeat);

                    // We do not support devices which do not support enhanced call status (ECS).
                    if (!mPeerFeatures.contains(
                            HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_STATUS)) {
                        warn("Device does not support ECS. Disconnecting");
                        mNativeInterface.disconnect(mDevice);
                        return;
                    }

                    // See if we can do the Android specific SLC handshake. The response to this
                    // will appear in as stack events above. Since we're holding up transitioning to
                    // connected from here until we get a response, we defer processing of other
                    // messages above, for processing once we hit connected.
                    if (!queryRemoteSupportedFeatures()) {
                        warn("Couldn't query Android AT remote supported!");
                        transitionTo(mConnected);
                    }
                    debug("Checking for support for Android AT commands");
                }
                default -> {}
            }
        }

        private synchronized void processFeatures(int peerFeat, int chldFeat) {
            debug("processFeatures(peerFeatures=" + peerFeat + ", chldFeatures=" + chldFeat + ")");
            mPeerFeatures.clear();
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_3WAY_CALLING)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_3WAY_CALLING);
            }
            if (isSupported(
                    peerFeat,
                    HeadsetClientHalConstants.PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION)) {
                mPeerFeatures.add(
                        HeadsetClientHalConstants.PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_VOICE_RECOGNITION)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_VOICE_RECOGNITION);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_IN_BAND_RINGTONE)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_IN_BAND_RINGTONE);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_VOICE_TAG)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_VOICE_TAG);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_REJECT_CALL)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_REJECT_CALL);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_STATUS)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_STATUS);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_EXTENDED_ERROR_CODES)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_EXTENDED_ERROR_CODES);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_CODEC_NEGOTIATION)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_CODEC_NEGOTIATION);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_HF_INDICATORS)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_HF_INDICATORS);
            }
            if (isSupported(peerFeat, HeadsetClientHalConstants.PEER_FEAT_ESCO_S4)) {
                mPeerFeatures.add(HeadsetClientHalConstants.PEER_FEAT_ESCO_S4);
            }

            mChldFeatures.clear();
            if (isSupported(
                    chldFeat, HeadsetClientHalConstants.CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL);
            }
            if (isSupported(
                    chldFeat, HeadsetClientHalConstants.CHLD_FEAT_RELEASE_AND_ACCEPT_CALL)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_RELEASE_AND_ACCEPT_CALL);
            }
            if (isSupported(chldFeat, HeadsetClientHalConstants.CHLD_FEAT_RELEASE_SPECIFIC_CALL)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_RELEASE_SPECIFIC_CALL);
            }
            if (isSupported(chldFeat, HeadsetClientHalConstants.CHLD_FEAT_HOLD_AND_ACCEPT_CALL)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_HOLD_AND_ACCEPT_CALL);
            }
            if (isSupported(
                    chldFeat, HeadsetClientHalConstants.CHLD_FEAT_PRIVATE_CONSULTATION_MODE)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_PRIVATE_CONSULTATION_MODE);
            }
            if (isSupported(chldFeat, HeadsetClientHalConstants.CHLD_FEAT_MERGE)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_MERGE);
            }
            if (isSupported(chldFeat, HeadsetClientHalConstants.CHLD_FEAT_MERGE_AND_DETACH)) {
                mChldFeatures.add(HeadsetClientHalConstants.CHLD_FEAT_MERGE_AND_DETACH);
            }
        }

        @Override
        public void exit() {
            debug("Exit");
            removeMessages(CONNECTING_TIMEOUT);
        }
    }

    // -------------------------------------------------------------------------------------------//
    // CONNECTED                                                                                  //
    // -------------------------------------------------------------------------------------------//

    class Connected extends State {
        @Override
        public void enter() {
            if (getConnectionState() == STATE_CONNECTED) {
                verbose("Re-entering Connected state");
                return;
            }
            debug("Enter");

            mCommandedSpeakerVolume = -1;
            mCommandedMicGain = -1;
            onConnectionStateChanged(STATE_CONNECTED);

            if (Flags.callAudioServer()) {
                mCallAudioServer.registerCallSource(mCallSource);
            }

            mHeadset.ifPresent(headset -> headset.updateInbandRinging(mDevice, true));
            mService.updateBatteryLevel();

            // Send AT+NREC to remote if echo cancellation/noise reduction is supported
            if (mPeerFeatures.contains(
                    HeadsetClientHalConstants.PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION)) {
                if (mNativeInterface.sendATCmd(
                        mDevice,
                        HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_NREC,
                        1,
                        0,
                        null)) {
                    addQueuedAction(DISABLE_NREC);
                }
            }

            // Set our initial volume level
            sendMessage(
                    SET_SPEAKER_VOLUME,
                    mAudioManager.getStreamVolume(AudioManager.STREAM_VOICE_CALL));

            // Set the initial microphone level. The microphone is either in ON state (full volume)
            // or OFF state. There is no way in Android to change the microphone gain
            sendMessage(SET_MIC_VOLUME, mAudioManager.isMicrophoneMute() ? 0 : 15);

            // query subscriber info
            sendMessage(SUBSCRIBER_INFO);
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case DISCONNECT -> {
                    mNativeInterface.disconnect(mDevice);
                    transitionTo(mDisconnecting);
                }
                case SET_AUDIO_POLICY -> {
                    handleSetAudioPolicy((BluetoothSinkAudioPolicy) message.obj);
                }
                case SET_LEGACY_AUDIO_ROUTE -> handleSetLegacyAudioRouteAllowed(message.arg1 == 1);
                case CONNECT_AUDIO -> {
                    if (connectSco()) {
                        onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_CONNECTING);
                    }
                }
                case DISCONNECT_AUDIO -> disconnectSco();
                case QUERY_OPERATOR_NAME -> requestOperatorName();
                case VOICE_RECOGNITION_START -> requestVoiceRecognitionStart();
                case VOICE_RECOGNITION_STOP -> requestVoiceRecognitionStop();
                case SEND_VENDOR_AT_COMMAND -> {
                    requestSendVendorAtCommand(message.arg1, (String) message.obj);
                }
                case SEND_BIEV -> requestSendBatteryLevelChanged(message.arg1);
                case SET_MIC_VOLUME -> {
                    int hfVol = message.arg1;
                    if (hfVol == mCommandedMicGain) {
                        debug("Microphone change matches most recently requested gain from AG");
                        break;
                    }
                    requestSetRemoteMicrophoneVolume(hfVol);
                }
                case SET_SPEAKER_VOLUME -> {
                    int amVol = message.arg1;
                    if (amVol == mCommandedSpeakerVolume) {
                        debug("volume change matches most recently requested volume from AG");
                        break;
                    }
                    requestSetRemoteVolume(mService.amToHfVol(amVol));
                }
                case DIAL_NUMBER -> requestPlaceCall((HfpClientCall) message.obj);
                case ACCEPT_CALL -> requestAcceptCall(message.arg1);
                case REJECT_CALL -> requestRejectCall();
                case HOLD_CALL -> requestHoldCall();
                case UNHOLD_CALL -> requestUnholdCall();
                case TERMINATE_CALL -> requestTerminateCall((UUID) message.obj);
                case ENTER_PRIVATE_MODE -> requestEnterPrivateMode(message.arg1);
                case EXPLICIT_CALL_TRANSFER -> requestExplicitCallTransfer();
                case SEND_DTMF -> requestDtmf((byte) message.arg1);
                case SUBSCRIBER_INFO -> requestSubscriberInfo();
                case CONFERENCE -> {
                    ConferenceRequest conferenceRequest = (ConferenceRequest) message.obj;
                    requestConference(conferenceRequest.call1, conferenceRequest.call2);
                }
                case MERGE -> requestMergeCall((UUID) message.obj);
                case QUERY_CURRENT_CALLS -> {
                    requestCurrentCallsList();

                    // Remove any stacked pending messages in preparation to put our own. This is
                    // intentionally done unconditionally here (as compared to when we get the call
                    // list results), as this message on the state machine will always happen, even
                    // if the remote's response erroneously doesn't come back to us. This lets us
                    // ensure the polling interval agnostic of the success of the request.
                    removeMessages(QUERY_CURRENT_CALLS);

                    // Schedule a future query if we should
                    if (shouldScheduleCallsListUpdate()) {
                        sendMessageDelayed(QUERY_CURRENT_CALLS, QUERY_CURRENT_CALLS_WAIT_MILLIS);
                    }
                }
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
                        case StackEvent.EVENT_TYPE_NETWORK_STATE -> {
                            onNetworkStatusChanged(event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_ROAMING_STATE -> {
                            onNetworkTypeChanged(event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_NETWORK_SIGNAL -> {
                            onNetworkSignalChanged(event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_OPERATOR_NAME -> {
                            onOperatorNameChanged(event.valueString);
                        }
                        case StackEvent.EVENT_TYPE_BATTERY_LEVEL -> {
                            onRemoteBatteryLevelChanged(event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_VR_STATE_CHANGED -> {
                            onVoiceRecognitionStateChanged(event.valueInt);
                        }
                        case StackEvent.EVENT_TYPE_CALL,
                                StackEvent.EVENT_TYPE_CALLSETUP,
                                StackEvent.EVENT_TYPE_CALLHELD,
                                StackEvent.EVENT_TYPE_RESP_AND_HOLD,
                                StackEvent.EVENT_TYPE_CLIP,
                                StackEvent.EVENT_TYPE_CALL_WAITING ->
                                sendMessage(QUERY_CURRENT_CALLS);
                        case StackEvent.EVENT_TYPE_CURRENT_CALLS -> {
                            onCallStateReceived(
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
                                boolean muted = (event.valueInt2 == 0);
                                mCommandedMicGain = (muted ? 0 : 15);
                                debug("AM mic gain set to " + mCommandedMicGain);
                                mAudioManager.setMicrophoneMute(muted);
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
                                case QUERY_CURRENT_CALLS -> onCallsListReceived();
                                case TERMINATE_CALL -> {
                                    debug("Terminate call result: " + event.valueInt);
                                    if (event.valueInt == AT_OK) {
                                        // Refresh the call list to update the internal state
                                        sendMessage(QUERY_CURRENT_CALLS);
                                    }
                                }
                                case VOICE_RECOGNITION_START -> {
                                    if (resultStatus == AT_OK) {
                                        onVoiceRecognitionStateChanged(
                                                HeadsetClientHalConstants.VR_STATE_STARTED);
                                    }
                                }
                                case VOICE_RECOGNITION_STOP -> {
                                    if (resultStatus == AT_OK) {
                                        onVoiceRecognitionStateChanged(
                                                HeadsetClientHalConstants.VR_STATE_STOPPED);
                                    }
                                }
                                case SEND_ANDROID_AT_COMMAND -> debug("Received OK for AT+ANDROID");
                                default -> debug("Ignoring stack event, event=" + event);
                            }
                        }
                        case StackEvent.EVENT_TYPE_SUBSCRIBER_INFO -> {
                            onSubscriberInfoChanged(event.valueString);
                        }
                        case StackEvent.EVENT_TYPE_IN_BAND_RINGTONE -> {
                            onInBandRingtoneStateChanged(event.valueInt);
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
            transitionTo(mDisconnecting);
            // message is deferred to be processed in the disconnecting state
            deferMessage(message);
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
        }
    }

    // -------------------------------------------------------------------------------------------//
    // Audio On                                                                                   //
    // -------------------------------------------------------------------------------------------//

    class AudioOn extends State {
        @Override
        public void enter() {
            debug("Enter");
            onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_CONNECTED);
        }

        @Override
        public synchronized boolean processMessage(Message message) {
            debug("Handle msg=" + getMessageName(message.what));
            switch (message.what) {
                case DISCONNECT -> {
                    // While the native disconnect() API _does_ in fact request to disconnect the
                    // SCO first, the native stack does not reliably deliver the audio state change
                    // events here to the Java layer. In particular, any mixes of disconnect() with
                    // disconnectAudio() or incoming SCO or RFCOMM state changes can cause the audio
                    // state change events to fail to propagate. To work around this, we only call
                    // disconnectAudio(), and different disconnect commands until we re-enter our
                    // parent state. See the note in processConnectionEvent below for what happens
                    // when an incoming RFCOMM connection state change happens with audio connected
                    disconnectSco();
                    deferMessage(message);
                }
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

        private void processConnectionEvent(Message message, int state) {
            debug("Handle state=" + halConnectionStateToString(state));
            if (state != HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED) {
                return;
            }

            // By specification, if the underlying RFCOMM connection is disconnected, the SCO audio
            // connection _must_ be terminated as well. It does not make any requirements around the
            // _order_ in which that happens. Our native stack always disconnects the audio with a
            // SCO SHUTDOWN command after receiving an RFCOMM disconnection event. However, a native
            // state machine bug prevents the following audio state change event from being posted
            // in that case. To work around that, we optimistically send an audio disconnection
            // event here.
            processAudioEvent(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);

            transitionTo(mDisconnecting);
            // message is deferred to be processed in the disconnecting state
            deferMessage(message);
        }

        private void processAudioEvent(int state) {
            debug("Handle state=" + halAudioStateToString(state));
            if (state != HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED) {
                return;
            }
            removeMessages(DISCONNECT_AUDIO);
            // Audio focus may still be held by the entity controlling the actual call (such as
            // Telecom) and hence this will still keep the call around, there is not much we can do
            // here since dropping the call without user consent even if the audio connection
            // snapped may not be a good idea.
            routeHfpAudio(false);
            onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
            mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;
            returnAudioFocusIfNecessary();
            transitionTo(mConnected);
        }

        @Override
        public void exit() {
            debug("Exit");
            // If doQuit() is called with an audio stream, we won't get an audio state change event
            // so we need to clean up here. If we got here as a result of an audio state change then
            // we would have already done this in processAudioEvent. No need to do it twice.
            if (mAudioState != BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED) {
                routeHfpAudio(false);
                onAudioStateChanged(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
                mAudioCodec = HeadsetClientHalConstants.CODEC_NONE;
                returnAudioFocusIfNecessary();
            }
        }
    }

    // -------------------------------------------------------------------------------------------//
    // DISCONNECTING                                                                              //
    // -------------------------------------------------------------------------------------------//

    class Disconnecting extends State {
        @Override
        public void enter() {
            debug("Enter");
            onConnectionStateChanged(STATE_DISCONNECTING);
            if (Flags.callAudioServer()) {
                mCallAudioServer.unregisterCallSource(mCallSource);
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
        }
    }

    // -------------------------------------------------------------------------------------------//
    // SCO MANAGEMENT                                                                             //
    // -------------------------------------------------------------------------------------------//

    private boolean connectSco() {
        info("connectSco(): Request to connect audio");
        if (!mNativeInterface.connectAudio(mDevice)) {
            error("connectSco(): Couldn't connect Audio for device");
            return false;
        }
        return true;
    }

    private void disconnectSco() {
        info("disconnectSco(): Request to disconnect audio");
        if (!mNativeInterface.disconnectAudio(mDevice)) {
            error("disconnectSco(): Couldn't disconnect Audio for device");
            return;
        }

        routeHfpAudio(false);
        returnAudioFocusIfNecessary();
    }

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

    private HfpClientCall getCall(int... states) {
        for (HfpClientCall c : mCalls.values()) {
            for (int s : states) {
                if (c.getHfpState() == s) {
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
            if (uuid.equals(c.getUuid())) {
                return c;
            }
        }

        return null;
    }

    private int callsInState(int state) {
        int i = 0;
        for (HfpClientCall c : mCalls.values()) {
            if (c.getHfpState() == state) {
                i++;
            }
        }

        return i;
    }

    private boolean requestCurrentCallsList() {
        debug("requestCurrentCallsList()");
        mNativeInterface.queryCurrentCalls(mDevice);
        addQueuedAction(QUERY_CURRENT_CALLS, 0);
        return true;
    }

    /*
     * Determine if we should continue polling for calls.
     *
     * We will continue to poll if we have any calls at all and if any of the following are true:
     *   (1) We are configured to always poll with calls
     *   (2) We are waiting for an outgoing call we placed to be associated with a call ID
     *   (3) We have an incoming call that has not transitioned to a stable state
     */
    private boolean shouldScheduleCallsListUpdate() {
        return mCalls.size() > 0
                && (mClccPollDuringCall
                        || (mCalls.containsKey(HF_ORIGINATED_CALL_ID))
                        || getCall(CALL_STATE_INCOMING) != null);
    }

    private void onCallStateReceived(
            int id, int state, String number, boolean multiParty, boolean outgoing) {
        debug("queryCallsUpdate(id=" + id + ", state=" + state + ", conf=" + multiParty + ")");
        number = (number == null ? "" : number);
        HfpClientCall call =
                new HfpClientCall(mDevice, id, state, number, outgoing, mInBandRing, this);

        if (multiParty) {
            if (mConferenceUpdate == null) {
                mConferenceUpdate =
                        new HfpClientConferenceCall(
                                mDevice, CONFERENCE_CALL_ID, state, mInBandRing, this);
                debug(
                        ("queryCallsUpdate(id=" + id + "): ")
                                + ("Create conference, call=" + mConferenceUpdate));
            }

            debug("queryCallsUpdate(id=" + id + "): Add call to conference update");
            mConferenceUpdate.addCall(call);
        }

        mCallsUpdate.put(id, call);

        verbose(
                ("queryCallsUpdate(id=" + id + "): ")
                        + ("call=" + call + ", conference=" + mConferenceUpdate));
    }

    private void onCallsListReceived() {
        debug("onCallsListReceived()");

        // PHASE 1: Determine new/updated/removed calls and conferences

        // mCalls has two types of calls:
        // (a) Calls that are received from AG of a previous iteration of requestCurrentCallsList()
        // (b) Calls that are outgoing initiated from HF
        // mCallsUpdate has all calls received from queryCallsUpdate() in current iteration of
        // requestCurrentCallsList().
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

        // Conference Calls

        // Current conference call state
        Set<Integer> currConferencedCalls =
                Optional.ofNullable(mConference)
                        .map(HfpClientConferenceCall::getConferencedCalls)
                        .orElse(Collections.emptyList())
                        .stream()
                        .map(Call::getProtocolId)
                        .collect(Collectors.toSet());

        // New conference call state
        Set<Integer> newConferencedCalls =
                Optional.ofNullable(mConferenceUpdate)
                        .map(HfpClientConferenceCall::getConferencedCalls)
                        .orElse(Collections.emptyList())
                        .stream()
                        .map(Call::getProtocolId)
                        .collect(Collectors.toSet());

        // Newly added to the conference
        Set<Integer> addedConferencedCalls = new HashSet<>();
        addedConferencedCalls.addAll(newConferencedCalls);
        addedConferencedCalls.removeAll(currConferencedCalls);

        // Removed from the conference
        Set<Integer> removedConferencedCalls = new HashSet<>();
        removedConferencedCalls.addAll(currConferencedCalls);
        removedConferencedCalls.removeAll(newConferencedCalls);

        // When placing a call, we need an internal call object to send out to allow clients to
        // target/interact with our pending call. When the remote processes the dial command, it
        // will assign it a "real" call ID by which we can address it. We want to update our
        // internal ID mapping to use the new ID. This matching process is unfortunately errorprone,
        // primarily due to spec constraints. The spec _should_ have returned to us the ID to use as
        // a result of the request. We just hope that there's no other added call in the time
        // between when we place a call and get an update on our outgoing call. Poor timing of
        // incoming calls or remotely dialed calls could mess this up.
        Integer hfOriginatedAssoc = -1;
        HfpClientCall unassociatedPlacedCall = null;
        if (mCalls.containsKey(HF_ORIGINATED_CALL_ID)) {
            unassociatedPlacedCall = mCalls.get(HF_ORIGINATED_CALL_ID);
            long cCreationElapsed = unassociatedPlacedCall.getCreationElapsedMilli();

            // Use first found added outgoing call ID
            for (Integer idx : callAddedIds) {
                if (mCallsUpdate.get(idx).isOutgoing()) {
                    hfOriginatedAssoc = idx;
                    debug("Associating call id=" + hfOriginatedAssoc + " with dialed call");
                    break;
                }
            }

            // If we found an outgoing call to associate with, update our internal mapping. Make
            // sure the call object we have uses the same UUID with a correct HFP protocol ID
            if (hfOriginatedAssoc != -1) {
                unassociatedPlacedCall.setProtocolId(hfOriginatedAssoc);
                mCalls.put(hfOriginatedAssoc, unassociatedPlacedCall);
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
                    c1.setHfpState(CALL_STATE_TERMINATED);
                    onCallRemoved(c1);
                }
                mCalls.clear();

                // We return here, if there's any update to the phone we should get a
                // follow up by getting some call indicators and hence update the calls.
                return;
            }
        }

        debug(
                ("onCallsListReceived(): currCallIdSet " + mCalls.keySet())
                        + (" newCallIdSet " + newCallIdSet)
                        + (" callAddedIds " + callAddedIds)
                        + (" callRemovedIds " + callRemovedIds)
                        + (" callRetainedIds " + callRetainedIds)
                        + (" currentConferencedCalls " + currConferencedCalls)
                        + (" newConferencedCalls " + newConferencedCalls)
                        + (" addedConferencedCalls " + addedConferencedCalls)
                        + (" removedConferencedCalls " + removedConferencedCalls));

        // PHASE 2: Remove conference parent relationships before removing any calls or conferences.
        // Update the state, then indicate the conference changed, followed by the calls themselves

        if (mConference != null && !removedConferencedCalls.isEmpty()) {
            for (Integer idx : removedConferencedCalls) {
                HfpClientCall c = mCalls.get(idx);
                mConference.removeCall(c);
                debug("onCallsListReceived(): call=" + c + " left the conference call");
            }
            onConferenceChanged(mConference);
            for (Integer idx : removedConferencedCalls) {
                HfpClientCall c = mCalls.get(idx);
                onCallChanged(c);
            }
        }

        // PHASE 3: Recalculate conferenceables for retained calls and conferences to be based on
        // retained calls and conferences only. This removes about-to-be-deleted calls and
        // conferences from the list of conferenceables so there's no update with dead references.

        List<HfpClientCall> retainedCalls =
                callRetainedIds.stream().map(mCalls::get).filter(Objects::nonNull).toList();

        // Conferences scenarios w.r.t retained calls:
        // - Added conference: mConferenceUpdate = !null, mConference = null -> Use null
        // - Retained conference: mConferenceUpdate = !null, mConference = !null -> Use mConference
        // - Removed conference: mConferenceUpdate = null, mConference = !null -> Use null
        // A null retained Conference causes the conference to be removed from all retained call's
        // conferenceable set, meaning no conference conferenceable if we add or remove.
        HfpClientConferenceCall retainedConference =
                (mConferenceUpdate == null ? null : mConference);

        // Remove any about-to-be-removed calls from the conference's conferenceables list
        if (mConference != null && mConferenceUpdate != null) {
            List<Call> newConferenceables =
                    calculateConferenceableCalls(mConference, retainedCalls);
            mConference.setConferenceableCalls(newConferenceables);
        }

        // Remove any about-to-be-removed calls or conferences from the calls' conferenceables list
        for (Integer idx : callRetainedIds) {
            HfpClientCall call = mCalls.get(idx);
            List<Call> newConferenceables =
                    calculateConferenceableCalls(call, retainedCalls, retainedConference);
            call.setConferenceableCalls(newConferenceables);
            onCallChanged(call);
        }

        // PHASE 4: Update removed calls and conferences

        // Terminate and remove the calls that are done.
        for (Integer idx : callRemovedIds) {
            HfpClientCall c = mCalls.remove(idx);
            c.setHfpState(CALL_STATE_TERMINATED);
            onCallRemoved(c);
        }

        // If we had a conference and no longer have a conference after the update, then we need to
        // remove the conference object. The above removedConferencedCalls pass should have already
        // removed all children if the conference is ending
        if (mConference != null && mConferenceUpdate == null) {
            mConference.setHfpState(HeadsetClientHalConstants.CALL_STATE_TERMINATED);
            onConferenceRemoved(mConference);
            mConference = null;
            debug("onCallsListReceived(): Terminated a conference call");
        }

        // PHASE 5: Update added calls

        // Add the new calls. Remove the parent for now. This will be assigned later for new calls
        // Do not add any conferenceables. This will also happen later.
        for (Integer idx : callAddedIds) {
            HfpClientCall c = mCallsUpdate.get(idx);
            c.setParent(null);
            c.setAudioRoute(audioStateToRoute(mAudioState));
            mCalls.put(idx, c);
            onCallAdded(c);
        }

        // PHASE 6: Handle conference creation and state changes. Set any conference conferenceables

        // Add any new conference calls, or update the existing conference.
        if (mConference == null && mConferenceUpdate != null) {
            mConference =
                    new HfpClientConferenceCall(
                            mDevice,
                            CONFERENCE_CALL_ID,
                            mConferenceUpdate.getHfpState(),
                            mInBandRing,
                            this);
            for (Integer idx : addedConferencedCalls) {
                HfpClientCall c = mCalls.get(idx);
                mConference.addCall(c);
            }
            mConference.setAudioRoute(audioStateToRoute(mAudioState));
            onConferenceAdded(mConference);
            for (Integer idx : addedConferencedCalls) {
                HfpClientCall c = mCalls.get(idx);
                onCallChanged(c);
            }

            // Set the conferenceables calls set
            List<Call> newConferenceables =
                    calculateConferenceableCalls(mConferenceUpdate, mCalls.values());
            mConference.setConferenceableCalls(newConferenceables);

            debug(
                    "onCallsListReceived(): Started a conference call"
                            + (", state=" + mConference.getState())
                            + (", members=" + mConference.getConferencedCalls())
                            + (", conferenceables=" + mConference.getConferenceableCalls()));

        } else if (mConference != null) {
            int conferenceState = mConferenceUpdate.getHfpState();

            List<Call> newConferenceMembers = new ArrayList<>();
            for (Integer callId : newConferencedCalls) {
                newConferenceMembers.add(mCalls.get(callId));
            }

            List<Call> oldConferenceMembers = mConference.getConferencedCalls();
            boolean areConferenceMembersSame =
                    new HashSet<>(oldConferenceMembers).equals(new HashSet<>(newConferenceMembers));

            List<Call> oldConferenceables = mConference.getConferenceableCalls();
            List<Call> newConferenceables =
                    calculateConferenceableCalls(mConferenceUpdate, mCalls.values());

            boolean areConferenceablesSame =
                    new HashSet<>(oldConferenceables).equals(new HashSet<>(newConferenceables));

            // If there are added/removed calls, or a state update, then we need to update it
            if (conferenceState != mConference.getHfpState()
                    || !areConferenceMembersSame
                    || !areConferenceablesSame) {
                mConference.setHfpState(conferenceState);
                mConference.setConferencedCalls(newConferenceMembers);
                mConference.setConferenceableCalls(newConferenceables);

                debug(
                        "onCallsListReceived(): Conference changed"
                                + (", state=" + mConference.getState())
                                + (", members=" + mConference.getConferencedCalls())
                                + (", conferenceables=" + mConference.getConferenceableCalls()));

                onConferenceChanged(mConference);
            }

            if (!areConferenceMembersSame) {
                for (Integer idx : addedConferencedCalls) {
                    HfpClientCall c = mCalls.get(idx);
                    onCallChanged(c);
                }
            }
        }

        // PHASE 7: Update calls, including added conferenceables and retained calls

        // Once all calls are added, set the added calls conferenceables. This lets all added calls
        // see each other, without worries downstream that we're setting a call as conferenceable
        // to another before we've actually added the call
        for (Integer idx : callAddedIds) {
            HfpClientCall call = mCalls.get(idx);
            List<Call> newConferenceables =
                    calculateConferenceableCalls(call, mCalls.values(), mConference);
            call.setConferenceableCalls(newConferenceables);
            onCallChanged(call);
        }

        // Update the existing calls. Leverage the existing calls so the call UUID gets reused. If
        // we don't reuse the UUID, we risk Telecom holding onto the call/connection forever
        for (Integer idx : callRetainedIds) {
            HfpClientCall cOrig = mCalls.get(idx);
            HfpClientCall cUpdate = mCallsUpdate.get(idx);

            List<Call> oldConferenceables = cOrig.getConferenceableCalls();
            List<Call> newConferenceables =
                    calculateConferenceableCalls(cUpdate, mCalls.values(), mConference);

            boolean areConferenceablesSame =
                    new HashSet<>(oldConferenceables).equals(new HashSet<>(newConferenceables));

            // If any of the fields differs, update and send intent
            if (!cOrig.getUri().equals(cUpdate.getUri())
                    || cOrig.getHfpState() != cUpdate.getHfpState()
                    || !areConferenceablesSame) {
                // Update the necessary fields.
                cOrig.setUri(cUpdate.getUri());
                cOrig.setHfpState(cUpdate.getHfpState());

                // Set the conferenceables
                cOrig.setConferenceableCalls(newConferenceables);

                // Send update with original object (UUID, idx)
                onCallChanged(cOrig);
            }
        }

        // PHASE 8: Schedule next polling attempt if needed

        if (shouldScheduleCallsListUpdate()) {
            sendMessageDelayed(QUERY_CURRENT_CALLS, QUERY_CURRENT_CALLS_WAIT_MILLIS);
        } else {
            // If we've determined we don't need to continue polling, remove any pending messages
            // here. Do not remove them unconditionally earlier, as poor timing of a removal here
            // could cause a 2X polling delay. If the above if-branch is executed and places a
            // delayed message on the queue, any poll message that pops will remove the above one
            // and ensure we keep the same interval.
            removeMessages(QUERY_CURRENT_CALLS);
        }

        mCallsUpdate.clear();
        mConferenceUpdate = null;
    }

    /*
     * Calculate the conferenceables set for call, given the calls list and current conference
     *
     * The rules are as follows:
     * - If this call is in the conference, then it cannot be conferenced with anyone else.
     * - If this call is not in a conference, then
     *     - If a conference exists, it can only be merged with the conference call
     *     - If this call is held, it can be merged with the active call (We cannot merge held calls
     *       with held calls arbitrarily. HFP doesn't support it, nor do most Telecom stacks)
     *     - If this call is active, it can be merged with all held calls (HFP's CHLD commands only
     *       let you merge the active call into ALL held calls)
     */
    private static List<Call> calculateConferenceableCalls(
            HfpClientCall call,
            Collection<HfpClientCall> calls,
            HfpClientConferenceCall conference) {
        if (call.isMultiparty()) {
            return Collections.emptyList();
        }
        if (conference != null) {
            return List.of(conference);
        }
        Call.State state = call.getState();
        return calls.stream()
                .filter(c -> c.getProtocolId() != call.getProtocolId())
                .filter(
                        c ->
                                (state == Call.State.ACTIVE && c.getState() == Call.State.HELD)
                                        || (state == Call.State.HELD
                                                && c.getState() == Call.State.ACTIVE))
                .map(c -> (Call) c)
                .toList();
    }

    /*
     * Determine the set of conferenceables for a given conference call given a calls list state
     *
     * The rules are as follows:
     * - A conference is only conferencable with calls that are _not_ in the conference.
     */
    private static List<Call> calculateConferenceableCalls(
            HfpClientConferenceCall conference, Collection<HfpClientCall> calls) {
        if (conference == null) {
            return Collections.emptyList();
        }

        Set<Integer> conferencedCallIds =
                conference.getConferencedCalls().stream()
                        .map(Call::getProtocolId)
                        .collect(Collectors.toSet());

        return calls.stream()
                .filter(call -> !conferencedCallIds.contains(call.getProtocolId()))
                .map(call -> (Call) call)
                .toList();
    }

    // -------------------------------------------------------------------------------------------//
    // CALL ACTIONS                                                                               //
    // -------------------------------------------------------------------------------------------//

    private void requestOperatorName() {
        debug("requestOperatorName()");
        if (mNativeInterface.queryCurrentOperatorName(mDevice)) {
            addQueuedAction(QUERY_OPERATOR_NAME);
        }
    }

    private void requestSubscriberInfo() {
        debug("Request subscriber info");
        if (mNativeInterface.retrieveSubscriberInfo(mDevice)) {
            addQueuedAction(SUBSCRIBER_INFO);
        } else {
            error("Couldn't retrieve subscriber info");
        }
    }

    private void requestSetRemoteVolume(int hfVol) {
        debug("Set remote volume, volume=" + hfVol);
        // Volume was changed by a 3rd party
        mCommandedSpeakerVolume = -1;
        if (mNativeInterface.setVolume(mDevice, HeadsetClientHalConstants.VOLUME_TYPE_SPK, hfVol)) {
            addQueuedAction(SET_SPEAKER_VOLUME);
        }
    }

    private void requestSetRemoteMicrophoneVolume(int hfVol) {
        debug("Set remote microphone volume, volume=" + hfVol);
        mCommandedMicGain = -1;
        if (mNativeInterface.setVolume(mDevice, HeadsetClientHalConstants.VOLUME_TYPE_MIC, hfVol)) {
            addQueuedAction(SET_MIC_VOLUME);
        }
    }

    private void requestDtmf(byte code) {
        debug("Send DTMF, code=" + code);
        if (mNativeInterface.sendDtmf(mDevice, code)) {
            addQueuedAction(SEND_DTMF);
        } else {
            error("Couldn't send DTMF");
        }
    }

    private void requestPlaceCall(HfpClientCall call) {
        debug("requestPlaceCall(call=" + call + ")");

        mCalls.put(HF_ORIGINATED_CALL_ID, call);
        call.setAudioRoute(audioStateToRoute(mAudioState));
        onCallAdded(call);

        if (mNativeInterface.dial(mDevice, call.getUri())) {
            addQueuedAction(DIAL_NUMBER, call.getUri());
            // Start looping on calling current calls.
            sendMessage(QUERY_CURRENT_CALLS);
        } else {
            warn("requestPlaceCall(call=" + call + "): Dial failed, clearing call state");
            // Set the call to terminated remove.
            call.setHfpState(CALL_STATE_TERMINATED);
            mCalls.remove(HF_ORIGINATED_CALL_ID);
            onCallRemoved(call);
        }
    }

    private void requestConference(UUID uuid1, UUID uuid2) {
        HfpClientCall call1 = getCallByUuid(uuid1);
        HfpClientCall call2 = getCallByUuid(uuid2);
        if (call1 == null || call2 == null) {
            warn(
                    "requestConference(call1="
                            + call1
                            + ", call2="
                            + call2
                            + "): failed to find both calls to be conferenced");
            return;
        }

        if (call1.getParent() != null || call2.getParent() != null) {
            warn(
                    "requestConference(call1="
                            + call1
                            + ", call2="
                            + call2
                            + "): One call already in a conference");
            return;
        }

        debug("requestConference(call1=" + call1 + ", call2=" + call2 + ")");

        // Note: HFP doesn't really support fine grain conference manipulation, so we do
        // the best we can here. We can only add _all held calls_ to make a conference.
        // This is done with a AT+CHLD=3
        int action = HeadsetClientHalConstants.CALL_ACTION_CHLD_3;
        if (mNativeInterface.handleCallAction(mDevice, action, 0)) {
            addQueuedAction(CONFERENCE, action);
        } else {
            error(
                    "requestConference(call1="
                            + call1
                            + ", call2="
                            + call2
                            + "): Couldn't create a conference, action:"
                            + action);
        }
    }

    /*
     * Request that a call is merged into the current conference
     *
     * Their MUST be an active conference for any call to be merged into. The provided UUID must map
     * to a call on this device.
     */
    private boolean requestMergeCall(UUID uuid) {
        if (mConference == null) {
            warn("requestMergeCall(uuid=" + uuid + "): No conference to merge call into");
            return false;
        }

        HfpClientCall call = getCallByUuid(uuid);
        if (call == null) {
            warn("requestMergeCall(uuid=" + uuid + "): Call does not exist at given UUID");
            return false;
        }

        if (call.getParent() != null) {
            warn("requestMergeCall(uuid=" + uuid + "): Call already in a conference");
            return false;
        }

        // One call must be held and the other active
        if ((call.getHfpState() != CALL_STATE_ACTIVE
                        && mConference.getHfpState() != CALL_STATE_ACTIVE)
                || (call.getHfpState() != CALL_STATE_HELD
                        && mConference.getHfpState() != CALL_STATE_HELD)) {
            warn("requestMergeCall(uuid=" + uuid + "): Failed, must have one held and one active");
            return false;
        }

        debug("requestMergeCall(uuid=" + uuid + "): requesting to merge call into conference");

        // Note: HFP doesn't really support fine grain conference manipulation, so we do
        // the best we can here. We can only add _all held calls_ to the active call / conference.
        // This is done with a AT+CHLD=3, same as the command for initially creating a conference
        int action = HeadsetClientHalConstants.CALL_ACTION_CHLD_3;
        if (mNativeInterface.handleCallAction(mDevice, action, 0)) {
            addQueuedAction(MERGE, action);
        } else {
            error("requestMergeCall(uuid=" + uuid + "): Couldn't merge call, action:" + action);
            return false;
        }
        return true;
    }

    private void requestAcceptCall(int flag) {
        debug("acceptCall(policy=" + flag + ")");

        int action = -1;
        HfpClientCall c = getCall(CALL_STATE_INCOMING, CALL_STATE_WAITING);
        if (c == null) {
            c = getCall(CALL_STATE_HELD_BY_RESP_HOLD, CALL_STATE_HELD);
            if (c == null) {
                return;
            }
        }

        debug("acceptCall(policy=" + flag + "): call=" + c);
        switch (c.getHfpState()) {
            case CALL_STATE_INCOMING -> {
                if (flag != HeadsetClientHalConstants.CALL_ACCEPT_NONE) {
                    return;
                }
                action = HeadsetClientHalConstants.CALL_ACTION_ATA;
            }
            case CALL_STATE_WAITING -> {
                if (callsInState(CALL_STATE_ACTIVE) == 0) {
                    // if no active calls present only plain accept is allowed
                    if (flag != HeadsetClientHalConstants.CALL_ACCEPT_NONE) {
                        return;
                    }
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                    break;
                }

                // if active calls are present then we have the option to either terminate the
                // existing call or hold the existing call. We hold the other call by default.
                if (flag == HeadsetClientHalConstants.CALL_ACCEPT_HOLD
                        || flag == HeadsetClientHalConstants.CALL_ACCEPT_NONE) {
                    debug("acceptCall(policy=" + flag + "): Use accept accept and hold");
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                } else if (flag == HeadsetClientHalConstants.CALL_ACCEPT_TERMINATE) {
                    debug("acceptCall(policy=" + flag + "): Use flag accept and reject");
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_1;
                } else {
                    error("acceptCall(policy=" + flag + "): Invalid flag=" + flag);
                    return;
                }
            }
            case CALL_STATE_HELD -> {
                if (flag == HeadsetClientHalConstants.CALL_ACCEPT_HOLD) {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                } else if (flag == HeadsetClientHalConstants.CALL_ACCEPT_TERMINATE) {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_1;
                } else if (getCall(CALL_STATE_ACTIVE) != null) {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_3;
                } else {
                    action = HeadsetClientHalConstants.CALL_ACTION_CHLD_2;
                }
            }
            case CALL_STATE_HELD_BY_RESP_HOLD -> {
                action = HeadsetClientHalConstants.CALL_ACTION_BTRH_1;
            }
            default -> {
                return;
            }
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
                        CALL_STATE_INCOMING,
                        CALL_STATE_WAITING,
                        CALL_STATE_HELD_BY_RESP_HOLD,
                        CALL_STATE_HELD);
        if (c == null) {
            debug("rejectCall(): No call to reject");
            return;
        }

        debug("rejectCall(): call=" + c);
        switch (c.getHfpState()) {
            case CALL_STATE_INCOMING -> {
                action = HeadsetClientHalConstants.CALL_ACTION_CHUP;
            }
            case CALL_STATE_WAITING, CALL_STATE_HELD -> {
                action = HeadsetClientHalConstants.CALL_ACTION_CHLD_0;
            }
            case CALL_STATE_HELD_BY_RESP_HOLD -> {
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
        HfpClientCall c = getCall(CALL_STATE_INCOMING);
        if (c != null) {
            action = HeadsetClientHalConstants.CALL_ACTION_BTRH_0;
        } else {
            c = getCall(CALL_STATE_ACTIVE);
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

    private void requestUnholdCall() {
        debug("unholdCall()");
        requestAcceptCall(HeadsetClientHalConstants.CALL_ACCEPT_HOLD);
    }

    private void requestTerminateCall(UUID uuid) {
        debug("terminateCall(uuid=" + uuid + ")");

        int action;
        int index = 0;

        HfpClientCall call = getCallByUuid(uuid);

        // Check if the Audio Gateway supports Enhanced Call Control (from BRSF)
        boolean eccSupported =
                mPeerFeatures.contains(HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL);

        // Check if the AG explicitly reported '1x' support (from AT+CHLD=?)
        boolean chld1xSupported =
                mChldFeatures.contains(HeadsetClientHalConstants.CHLD_FEAT_RELEASE_SPECIFIC_CALL);

        if (Flags.hfpClientTerminateSpecificCall()
                && call != null
                && eccSupported
                && chld1xSupported) {
            // Use AT+CHLD=1x to terminate a specific call by index
            action = HeadsetClientHalConstants.CALL_ACTION_CHLD_1X;
            index = call.getProtocolId();
        } else {
            // Fallback to original behavior: AT+CHUP for active, AT+CHLD=0 for held
            action = HeadsetClientHalConstants.CALL_ACTION_CHUP;
            HfpClientCall c = getCall(CALL_STATE_DIALING, CALL_STATE_ALERTING, CALL_STATE_ACTIVE);
            if (c == null) {
                // If the call being terminated is currently held, switch the action to CHLD_0
                c = getCall(CALL_STATE_HELD);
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

        if (c == null || c.getHfpState() != CALL_STATE_ACTIVE || !c.isMultiparty()) {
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
            debug("transferCall(): not enough call parties, mCalls=" + mCalls);
            return;
        }

        if (mNativeInterface.handleCallAction(
                mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1)) {
            addQueuedAction(EXPLICIT_CALL_TRANSFER);
        }
    }

    private void requestVoiceRecognitionStart() {
        if (mVoiceRecognitionActive == HeadsetClientHalConstants.VR_STATE_STOPPED) {
            debug("Start voice recognition");
            if (mNativeInterface.startVoiceRecognition(mDevice)) {
                addQueuedAction(VOICE_RECOGNITION_START);
            }
        }
    }

    private void requestVoiceRecognitionStop() {
        if (mVoiceRecognitionActive == HeadsetClientHalConstants.VR_STATE_STARTED) {
            debug("Stop voice recognition");
            if (mNativeInterface.stopVoiceRecognition(mDevice)) {
                addQueuedAction(VOICE_RECOGNITION_STOP);
            }
        }
    }

    private void requestSendBatteryLevelChanged(int level) {
        if (mPeerFeatures.contains(HeadsetClientHalConstants.PEER_FEAT_HF_INDICATORS)) {
            mNativeInterface.sendATCmd(
                    mDevice,
                    HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_BIEV,
                    /* Battery Indicator ID */ 2,
                    level,
                    null);
        }
    }

    private void requestSendVendorAtCommand(int vendorId, String atCommand) {
        debug("Send vendor AT command, vendor=" + vendorId + ", command=" + atCommand);
        mVendorProcessor.sendCommand(vendorId, atCommand, mDevice);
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

    /** Set the current connection state */
    protected void onConnectionStateChanged(int newState) {
        if (mMostRecentState == newState) {
            return;
        }

        int prevState = mMostRecentState;
        mMostRecentState = newState;

        debug(
                "Connection state changed: "
                        + BluetoothProfile.getConnectionStateName(prevState)
                        + " -> "
                        + BluetoothProfile.getConnectionStateName(newState));

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_CONNECTION_STATE_CHANGED);
        intent.putExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, prevState);
        intent.putExtra(BluetoothProfile.EXTRA_STATE, newState);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);

        // Wear OS uses the hidden feature constant by hardcoding the string in their forked version
        // of the Connection Service. Do not remove the below extra without checking with them.
        if (newState == STATE_CONNECTED && Util.isWatch(mAdapterService)) {
            if (mPeerFeatures.contains(HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL)) {
                intent.putExtra(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ECC, true);
            }
        }

        mService.sendBroadcastMultiplePermissions(
                intent,
                new String[] {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED},
                Util.getTempBroadcastOptions());

        mAdapterService
                .getRemoteDevices()
                .handleHeadsetClientConnectionStateChanged(mDevice, prevState, newState);
        mAdapterService.notifyProfileConnectionStateChangeToScan(
                BluetoothProfile.HEADSET_CLIENT, prevState, newState);
        mAdapterService
                .getProfileManager()
                .getPbapClient()
                .ifPresent(
                        pC ->
                                pC.handleHeadsetClientConnectionStateChanged(
                                        mDevice, prevState, newState));
        mAdapterService.updateProfileConnectionAdapterProperties(
                mDevice, BluetoothProfile.HEADSET_CLIENT, newState, prevState);

        if (Flags.callAudioServer()) {
            return;
        }

        BluetoothCallingConnectionService.onConnectionStateChanged(mDevice, newState, prevState);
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

        // Update calls and conference with the new audio state. "Connected" means the audio is
        // pulled local to us. Otherwise, the audio is non-existent or on the remote side.
        Call.AudioRoute route = audioStateToRoute(newState);
        boolean muteCurrentlySupported = (route == Call.AudioRoute.LOCAL);
        for (HfpClientCall call : mCalls.values()) {
            call.setAudioRoute(route);
            call.setFeature(Call.Feature.MUTE, muteCurrentlySupported);
            if (Flags.callAudioServer()) {
                mCallSource.updateCall(call);
            } else {
                BluetoothCallingConnectionService.onCallChanged(mDevice, call);
            }
        }

        if (mConference != null) {
            mConference.setAudioRoute(route);
            mConference.setFeature(Call.Feature.MUTE, muteCurrentlySupported);

            if (Flags.callAudioServer()) {
                mCallSource.updateConferenceCall(mConference);
            } else {
                BluetoothCallingConnectionService.onConferenceCallChanged(mDevice, mConference);
            }
        }
    }

    static int getConnectionStateFromAudioState(int audioState) {
        return switch (audioState) {
            case BluetoothHeadsetClient.STATE_AUDIO_CONNECTED -> BluetoothAdapter.STATE_CONNECTED;
            case BluetoothHeadsetClient.STATE_AUDIO_CONNECTING -> BluetoothAdapter.STATE_CONNECTING;
            case BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED ->
                    BluetoothAdapter.STATE_DISCONNECTED;
            default -> BluetoothAdapter.STATE_DISCONNECTED;
        };
    }

    private void onCallAdded(HfpClientCall call) {
        debug("Call added, call=" + call);

        if (Util.isWatch(mAdapterService)) {
            verbose("onCallAdded(call=" + call + "): Send legacy call changed broadcast");
            Intent intent = new Intent(BluetoothHeadsetClient.ACTION_CALL_CHANGED);
            intent.addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
            intent.putExtra(BluetoothHeadsetClient.EXTRA_CALL, call.toLegacyCall());
            mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }

        if (Flags.callAudioServer()) {
            mCallSource.addCall(call);
        } else {
            BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        }
    }

    private void onCallRemoved(HfpClientCall call) {
        debug("Call removed, call=" + call);

        if (Util.isWatch(mAdapterService)) {
            verbose("onCallRemoved(call=" + call + "): Send legacy call changed broadcast");
            Intent intent = new Intent(BluetoothHeadsetClient.ACTION_CALL_CHANGED);
            intent.addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
            intent.putExtra(BluetoothHeadsetClient.EXTRA_CALL, call.toLegacyCall());
            mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }

        if (Flags.callAudioServer()) {
            mCallSource.removeCall(call);
        } else {
            BluetoothCallingConnectionService.onCallRemoved(mDevice, call);
        }
    }

    private void onCallChanged(HfpClientCall call) {
        debug("Call state changed, call=" + call);

        if (Util.isWatch(mAdapterService)) {
            verbose("onCallChanged(call=" + call + "): Send legacy call broadcast");
            Intent intent = new Intent(BluetoothHeadsetClient.ACTION_CALL_CHANGED);
            intent.addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
            intent.putExtra(BluetoothHeadsetClient.EXTRA_CALL, call.toLegacyCall());
            mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }

        if (Flags.callAudioServer()) {
            mCallSource.updateCall(call);
        } else {
            BluetoothCallingConnectionService.onCallChanged(mDevice, call);
        }
    }

    private void onConferenceAdded(HfpClientConferenceCall conference) {
        debug("onConferenceAdded(conference=" + conference + ")");
        if (Flags.callAudioServer()) {
            mCallSource.addConferenceCall(conference);
        } else {
            BluetoothCallingConnectionService.onConferenceCallAdded(mDevice, conference);
        }
    }

    private void onConferenceRemoved(HfpClientConferenceCall conference) {
        debug("onConferenceRemoved(conference=" + conference + ")");
        if (Flags.callAudioServer()) {
            mCallSource.removeConferenceCall(conference);
        } else {
            BluetoothCallingConnectionService.onConferenceCallRemoved(mDevice, conference);
        }
    }

    private void onConferenceChanged(HfpClientConferenceCall conference) {
        debug("onConferenceChanged(conference=" + conference + ")");
        if (Flags.callAudioServer()) {
            mCallSource.updateConferenceCall(conference);
        } else {
            BluetoothCallingConnectionService.onConferenceCallChanged(mDevice, conference);
        }
    }

    private void onInBandRingtoneStateChanged(int state) {
        boolean newState = state == HeadsetClientHalConstants.IN_BAND_RING_PROVIDED;
        if (mInBandRing == newState) {
            return;
        }

        debug("In-band ringtone state changed, old=" + mInBandRing + ", new=" + newState);

        mInBandRing = newState;

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_IN_BAND_RING, state);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    private void onSubscriberInfoChanged(String subscriber) {
        if (Objects.equals(mSubscriberInfo, subscriber)) {
            return;
        }

        debug("Subscribed info changed, old=" + mSubscriberInfo + ", new=" + subscriber);

        mSubscriberInfo = subscriber;

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO, mSubscriberInfo);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    private void onNetworkStatusChanged(int newValue) {
        onNetworkServiceStateChanged(
                newValue == HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE,
                mNetworkServiceState.getNetworkOperatorName(),
                mNetworkServiceState.getSignalStrength(),
                mNetworkServiceState.isRoaming());
    }

    private void onOperatorNameChanged(String newValue) {
        onNetworkServiceStateChanged(
                mNetworkServiceState.isServiceAvailable(),
                newValue,
                mNetworkServiceState.getSignalStrength(),
                mNetworkServiceState.isRoaming());
    }

    private void onNetworkSignalChanged(int newValue) {
        onNetworkServiceStateChanged(
                mNetworkServiceState.isServiceAvailable(),
                mNetworkServiceState.getNetworkOperatorName(),
                newValue,
                mNetworkServiceState.isRoaming());
    }

    private void onNetworkTypeChanged(int newValue) {
        onNetworkServiceStateChanged(
                mNetworkServiceState.isServiceAvailable(),
                mNetworkServiceState.getNetworkOperatorName(),
                mNetworkServiceState.getSignalStrength(),
                newValue == HeadsetClientHalConstants.SERVICE_TYPE_ROAMING);
    }

    private void onNetworkServiceStateChanged(
            boolean isServiceAvailable,
            String operatorName,
            int signalStrength,
            boolean isRoaming) {
        if (isServiceAvailable == mNetworkServiceState.isServiceAvailable()
                && Objects.equals(operatorName, mNetworkServiceState.getNetworkOperatorName())
                && signalStrength == mNetworkServiceState.getSignalStrength()
                && isRoaming == mNetworkServiceState.isRoaming()) {
            return;
        }

        if (isServiceAvailable && !mNetworkServiceState.isServiceAvailable()) {
            debug("onNetworkServiceStateChanged(): Service available, fetch operator name");
            sendMessage(QUERY_OPERATOR_NAME);
        } else if (!isServiceAvailable && mNetworkServiceState.isServiceAvailable()) {
            debug("onNetworkServiceStateChanged(): No more service, set operator=null");
            operatorName = null;
        }

        NetworkServiceState newValue =
                new NetworkServiceState(
                        mDevice, isServiceAvailable, operatorName, signalStrength, isRoaming);

        debug("Network service state changed, old=" + mNetworkServiceState + ", new=" + newValue);

        mNetworkServiceState = newValue;

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_NETWORK_SERVICE_STATE_CHANGED);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_NETWORK_SERVICE_STATE, newValue);

        mService.sendBroadcastMultiplePermissions(
                intent,
                new String[] {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED},
                Util.getTempBroadcastOptions());
    }

    private void onRemoteBatteryLevelChanged(int level) {
        if (level == mIndicatorBatteryLevel) {
            return;
        }

        debug("Battery level changed, old=" + mIndicatorBatteryLevel + ", new=" + level);

        mIndicatorBatteryLevel = level;

        mService.handleBatteryLevelChanged(mDevice, mIndicatorBatteryLevel);

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_BATTERY_LEVEL, mIndicatorBatteryLevel);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    private void onVoiceRecognitionStateChanged(int newState) {
        if (mVoiceRecognitionActive == newState) {
            return;
        }

        debug(
                "Voice recognition state changed, "
                        + bvraStateToString(mVoiceRecognitionActive)
                        + " -> "
                        + bvraStateToString(newState));

        mVoiceRecognitionActive = newState;

        Intent intent = new Intent(BluetoothHeadsetClient.ACTION_AG_EVENT);
        intent.putExtra(BluetoothHeadsetClient.EXTRA_VOICE_RECOGNITION, newState);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        mService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    // -------------------------------------------------------------------------------------------//
    // CALL SOURCE                                                                                //
    // -------------------------------------------------------------------------------------------//

    /*
     * HFP Hands-Free's CallSource implementation for a given device
     *
     * Defines how to share call state with the server, and ultimately the connection service layer.
     * The call and conference call implementations themselves contain the control interfaces.
     */
    private class HeadsetClientCallSource extends CallSource {

        private HeadsetClientCallSource() {
            super(mDevice, CallSource.Protocol.HFP_HF);
        }

        // -----------------------------------------------------------------------------------------
        // Call Control Commands
        // -----------------------------------------------------------------------------------------

        /** Initiate an outgoing call */
        public DirectCall dial(String uri) {
            return HeadsetClientStateMachine.this.dial(uri);
        }

        /** Merge two calls into a conference */
        public void conference(Call call1, Call call2) {
            HeadsetClientStateMachine.this.conference(call1.getUuid(), call2.getUuid());
        }
    }

    // -------------------------------------------------------------------------------------------//
    // UTILITIES                                                                                  //
    // -------------------------------------------------------------------------------------------//

    private static boolean isSupported(int bitfield, int mask) {
        return (bitfield & mask) == mask;
    }

    private void verbose(String message) {
        IState state = getCurrentState();
        String stateStr = (state != null ? state.getName() : "None");
        Log.v(TAG, "[" + mDevice + "] " + stateStr + ": " + message);
    }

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

    private static Call.AudioRoute audioStateToRoute(int audioState) {
        return audioState == BluetoothHeadsetClient.STATE_AUDIO_CONNECTED
                ? Call.AudioRoute.LOCAL
                : Call.AudioRoute.REMOTE;
    }

    static String peerFeatureToString(int feature) {
        return switch (feature) {
            case HeadsetClientHalConstants.PEER_FEAT_3WAY_CALLING -> "3WAY_CALLING";
            case HeadsetClientHalConstants.PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION ->
                    "ECHO_CANCELLATION_NOISE_REDUCTION";
            case HeadsetClientHalConstants.PEER_FEAT_VOICE_RECOGNITION -> "VOICE_RECOGNITION";
            case HeadsetClientHalConstants.PEER_FEAT_IN_BAND_RINGTONE -> "IN_BAND_RINGTONE";
            case HeadsetClientHalConstants.PEER_FEAT_VOICE_TAG -> "VOICE_TAG";
            case HeadsetClientHalConstants.PEER_FEAT_REJECT_CALL -> "REJECT_CALL";
            case HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_STATUS -> "ENHANCED_CALL_STATUS";
            case HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL ->
                    "ENHANCED_CALL_CONTROL";
            case HeadsetClientHalConstants.PEER_FEAT_EXTENDED_ERROR_CODES -> "EXTENDED_ERROR_CODES";
            case HeadsetClientHalConstants.PEER_FEAT_CODEC_NEGOTIATION -> "CODEC_NEGOTIATION";
            case HeadsetClientHalConstants.PEER_FEAT_HF_INDICATORS -> "HF_INDICATORS";
            case HeadsetClientHalConstants.PEER_FEAT_ESCO_S4 -> "ESCO_S4";
            default -> "UNKNOWN(" + feature + ")";
        };
    }

    static String chldFeatureToString(int feature) {
        return switch (feature) {
            case HeadsetClientHalConstants.CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL ->
                    "RELEASE_HELD_OR_WAITING_CALL";
            case HeadsetClientHalConstants.CHLD_FEAT_RELEASE_AND_ACCEPT_CALL ->
                    "RELEASE_AND_ACCEPT_CALL";
            case HeadsetClientHalConstants.CHLD_FEAT_RELEASE_SPECIFIC_CALL ->
                    "RELEASE_SPECIFIC_CALL";
            case HeadsetClientHalConstants.CHLD_FEAT_HOLD_AND_ACCEPT_CALL -> "HOLD_AND_ACCEPT_CALL";
            case HeadsetClientHalConstants.CHLD_FEAT_PRIVATE_CONSULTATION_MODE ->
                    "PRIVATE_CONSULTATION_MODE";
            case HeadsetClientHalConstants.CHLD_FEAT_MERGE -> "MERGE";
            case HeadsetClientHalConstants.CHLD_FEAT_MERGE_AND_DETACH -> "MERGE_AND_DETACH";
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

    static String bvraStateToString(int state) {
        return switch (state) {
            case HeadsetClientHalConstants.VR_STATE_STARTED -> "VR_STATE_STARTED";
            case HeadsetClientHalConstants.VR_STATE_STOPPED -> "VR_STATE_STOPPED";
            default -> "UNKNOWN(" + state + ")";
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
            case SUBSCRIBER_INFO -> "SUBSCRIBER_INFO";
            case SET_MIC_VOLUME -> "SET_MIC_VOLUME";
            case QUERY_OPERATOR_NAME -> "QUERY_OPERATOR_NAME";
            case CONFERENCE -> "CONFERENCE";
            case MERGE -> "MERGE";
            default -> "UNKNOWN(" + action + ")";
        };
    }

    private static String getMessageName(int what) {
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
            case UNHOLD_CALL -> "UNHOLD_CALL";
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
            case CONFERENCE -> "CONFERENCE";
            case MERGE -> "MERGE";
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

        ProfileService.println(sb, "  Peer Features:");
        for (int feature : mPeerFeatures) {
            ProfileService.println(sb, "    " + peerFeatureToString(feature));
        }

        ProfileService.println(sb, "  CHLD Features:");
        for (int feature : mChldFeatures) {
            ProfileService.println(sb, "    " + chldFeatureToString(feature));
        }

        ProfileService.println(sb, "  mAudioState: " + halAudioStateToString(mAudioState));
        ProfileService.println(sb, "  mAudioCodec: " + codecToString(mAudioCodec));
        ProfileService.println(
                sb, "  Network Available: " + mNetworkServiceState.isServiceAvailable());
        ProfileService.println(sb, "  Operator: " + mNetworkServiceState.getNetworkOperatorName());
        ProfileService.println(
                sb, "  Signal Strength: " + mNetworkServiceState.getSignalStrength());
        ProfileService.println(sb, "  Roaming: " + mNetworkServiceState.isRoaming());
        ProfileService.println(sb, "  IndicatorBatteryLevel: " + mIndicatorBatteryLevel);
        ProfileService.println(sb, "  mSubscriberInfo: " + mSubscriberInfo);
        ProfileService.println(
                sb,
                "  mAudioPolicyRemoteSupported: "
                        + remoteSupportToString(mAudioPolicyRemoteSupported));
        ProfileService.println(sb, "  mAudioRoutePolicy: " + mAudioRoutePolicy.toString());
        ProfileService.println(sb, "  mInBandRing: " + mInBandRing);

        ProfileService.println(sb, "  mConference:");
        if (mConference != null) {
            ProfileService.println(sb, "    " + mConference);
        }

        ProfileService.println(sb, "  mCalls:");
        if (mCalls != null) {
            for (HfpClientCall call : mCalls.values()) {
                ProfileService.println(sb, "    " + call);
            }
        }

        ProfileService.println(sb, "  mConferenceUpdate:");
        if (mConferenceUpdate != null) {
            ProfileService.println(sb, "    " + mConferenceUpdate);
        }

        ProfileService.println(sb, "  mCallsUpdate:");
        if (mCallsUpdate != null) {
            for (HfpClientCall call : mCallsUpdate.values()) {
                ProfileService.println(sb, "    " + call);
            }
        }

        if (Flags.callAudioServer()) {
            ProfileService.println(sb, "\nCallSource: " + mCallSource);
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
