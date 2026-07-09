/*
 * Copyright (C) 2012 The Android Open Source Project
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

package com.android.bluetooth.hfp;

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.bluetooth.BluetoothDevice.ACCESS_ALLOWED;
import static android.bluetooth.BluetoothDevice.ACCESS_REJECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothAssignedNumbers;
import android.bluetooth.BluetoothClass;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadset;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothProtoEnums;
import android.bluetooth.BluetoothSinkAudioPolicy;
import android.bluetooth.BluetoothStatusCodes;
import android.bluetooth.hfp.BluetoothHfpProtoEnums;
import android.content.Intent;
import android.media.AudioManager;
import android.os.Build;
import android.os.Looper;
import android.os.Message;
import android.os.SystemClock;
import android.os.SystemProperties;
import android.telephony.PhoneNumberUtils;
import android.telephony.PhoneStateListener;
import android.telephony.ServiceState;
import android.text.TextUtils;
import android.util.Log;

import com.android.bluetooth.BluetoothStatsLog;
import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.btservice.InteropUtil;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.metrics.MetricsLogger;
import com.android.bluetooth.profile.ProfileService;
import com.android.bluetooth.storage.BluetoothStorageManager;
import com.android.bluetooth.util.Text;
import com.android.internal.annotations.VisibleForTesting;
import com.android.internal.util.State;
import com.android.internal.util.StateMachine;
import com.android.modules.utils.build.SdkLevel;

import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Scanner;

//                        (Disconnected)
//                           |      ^
//                   CONNECT |      | DISCONNECTED
//                           V      |
//                  (Connecting)   (Disconnecting)
//                           |      ^
//                 CONNECTED |      | DISCONNECT
//                           V      |
//                          (Connected)
//                           |      ^
//             CONNECT_AUDIO |      | AUDIO_DISCONNECTED
//                           V      |
//             (AudioConnecting)   (AudioDisconnecting)
//                           |      ^
//           AUDIO_CONNECTED |      | DISCONNECT_AUDIO
//                           V      |
//                           (AudioOn)

class HeadsetStateMachine extends StateMachine {
    private static final String TAG = HeadsetStateMachine.class.getSimpleName();

    static final int CONNECT = 1;
    static final int DISCONNECT = 2;
    static final int CONNECT_AUDIO = 3;
    static final int DISCONNECT_AUDIO = 4;
    static final int VOICE_RECOGNITION_START = 5;
    static final int VOICE_RECOGNITION_STOP = 6;

    // message.obj is an intent AudioManager.ACTION_VOLUME_CHANGED
    // EXTRA_VOLUME_STREAM_TYPE is STREAM_BLUETOOTH_SCO/STREAM_VOICE_CALL
    static final int INTENT_SCO_VOLUME_CHANGED = 7;
    static final int CLCC_RSP_AFTER_VOIP_CALL_END = 18;
    static final int INTENT_CONNECTION_ACCESS_REPLY = 8;
    static final int CALL_STATE_CHANGED = 9;
    static final int DEVICE_STATE_CHANGED = 10;
    static final int SEND_CLCC_RESPONSE = 11;
    static final int SEND_VENDOR_SPECIFIC_RESULT_CODE = 12;
    static final int SEND_BSIR = 13;
    static final int DIALING_OUT_RESULT = 14;
    static final int VOICE_RECOGNITION_RESULT = 15;
    static final int SCO_VOLUME_CHANGED = 16;
    static final int MICROPHONE_VOL_MUTE_CHANGED = 17;

    static final int STACK_EVENT = 101;
    private static final int CLCC_RSP_TIMEOUT = 104;

    private static final int CONNECT_TIMEOUT = 201;

    private static final int CLCC_RSP_TIMEOUT_MS = 5000;
    // NOTE: the value is not "final" - it is modified in the unit tests
    @VisibleForTesting static int sConnectTimeoutMs = 30000;

    // Number of times we should retry disconnecting audio before
    // disconnecting the device.
    private static final int MAX_RETRY_DISCONNECT_AUDIO = 3;

    static final int MIC_MUTE = 0;
    static final int MIC_UNMUTE = 15;

    // Mirror AudioManager.FLAG_ABSOLUTE_VOLUME before the complete switch
    // to the ADVM APIs
    static final int FLAG_ABSOLUTE_VOLUME = 1 << 13;

    private static final HeadsetAgIndicatorEnableState DEFAULT_AG_INDICATOR_ENABLE_STATE =
            new HeadsetAgIndicatorEnableState(true, true, true, true);

    // Disconnection reason from BluetoothStatusCodes.
    private int mReason = 0;

    // State machine states
    private final Disconnected mDisconnected = new Disconnected();
    private final Connecting mConnecting = new Connecting();
    private final Disconnecting mDisconnecting = new Disconnecting();
    private final Connected mConnected = new Connected();
    private final AudioOn mAudioOn = new AudioOn();
    private final AudioConnecting mAudioConnecting = new AudioConnecting();
    private final AudioDisconnecting mAudioDisconnecting = new AudioDisconnecting();
    private HeadsetStateBase mPrevState;
    private HeadsetStateBase mCurrentState;

    // Run time dependencies
    private final BluetoothDevice mDevice;
    private final HeadsetService mHeadsetService;
    private final AdapterService mAdapterService;
    private final HeadsetNativeInterface mNativeInterface;
    private final HeadsetSystemInterface mSystemInterface;
    private final BluetoothStorageManager mStorage;

    // Runtime states
    @VisibleForTesting int mSpeakerVolume;
    @VisibleForTesting int mMicVolume;
    private boolean mDeviceSilenced;
    private HeadsetAgIndicatorEnableState mAgIndicatorEnableState;
    // The timestamp when the device entered connecting/connected state
    private long mConnectingTimestampMs = Long.MIN_VALUE;
    // Audio Parameters
    private boolean mHasNrecEnabled = false;
    private boolean mHasWbsEnabled = false;
    private boolean mHasSwbLc3Enabled = false;
    private boolean mHasSwbAptXEnabled = false;
    // AT Phone book keeps a group of states used by AT+CPBR commands
    @VisibleForTesting final AtPhonebook mPhonebook;
    // HSP specific
    private boolean mNeedDialingOutReply;
    // Audio disconnect timeout retry count
    private int mAudioDisconnectRetry = 0;

    private BluetoothSinkAudioPolicy mHsClientAudioPolicy;
    boolean mHasRfcommConnectionCompleted = false;

    // Keys are AT commands, and values are the company IDs.
    private static final Map<String, Integer> VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID;

    static {
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID = new HashMap<>();
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_RESULT_CODE_COMMAND_MOTOROLA,
                BluetoothAssignedNumbers.MOTOROLA);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_XEVENT,
                BluetoothAssignedNumbers.PLANTRONICS);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_RESULT_CODE_COMMAND_ANDROID,
                BluetoothAssignedNumbers.GOOGLE);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_XAPL,
                BluetoothAssignedNumbers.APPLE);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_IPHONEACCEV,
                BluetoothAssignedNumbers.APPLE);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGMI,
                BluetoothAssignedNumbers.GOOGLE);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGMR,
                BluetoothAssignedNumbers.GOOGLE);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGMM,
                BluetoothAssignedNumbers.GOOGLE);
        VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.put(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGSN,
                BluetoothAssignedNumbers.GOOGLE);
    }

    @VisibleForTesting
    static final String HFP_VOLUME_CONTROL_ENABLED = "bluetooth.hfp_volume_control.enabled";

    HeadsetStateMachine(
            BluetoothDevice device,
            Looper looper,
            HeadsetService headsetService,
            AdapterService adapterService,
            BluetoothStorageManager storage,
            HeadsetNativeInterface nativeInterface,
            HeadsetSystemInterface systemInterface) {
        super(TAG, requireNonNull(looper));

        // Let the logging framework enforce the log level. TAG is set above in the parent
        // constructor.
        setDbg(true);

        mDevice = requireNonNull(device);
        mHeadsetService = requireNonNull(headsetService);
        mNativeInterface = requireNonNull(nativeInterface);
        mSystemInterface = requireNonNull(systemInterface);
        mAdapterService = requireNonNull(adapterService);
        mStorage = requireNonNull(storage);

        mDeviceSilenced = false;

        mHsClientAudioPolicy = mStorage.getAudioPolicyMetadata(device);

        // Create phonebook helper
        mPhonebook = new AtPhonebook(mAdapterService, mNativeInterface);
        // Initialize state machine
        addState(mDisconnected);
        addState(mConnecting);
        addState(mDisconnecting);
        addState(mConnected);
        addState(mAudioOn);
        addState(mAudioConnecting);
        addState(mAudioDisconnecting);
        setInitialState(mDisconnected);

        start();
        Log.i(TAG, "Created for " + device + " with " + mHsClientAudioPolicy);
    }

    static void destroy(HeadsetStateMachine stateMachine) {
        Log.i(TAG, "destroy");
        if (stateMachine == null) {
            Log.w(TAG, "destroy(), stateMachine is null");
            return;
        }
        stateMachine.quitNow();
        stateMachine.cleanup();
    }

    public void cleanup() {
        if (mPhonebook != null) {
            mPhonebook.cleanup();
        }
        mHasWbsEnabled = false;
        mHasNrecEnabled = false;
        mHasSwbLc3Enabled = false;
        mHasSwbAptXEnabled = false;
    }

    public void dump(StringBuilder sb) {
        ProfileService.println(sb, "  mCurrentDevice: " + mDevice);
        ProfileService.println(sb, "  mCurrentState: " + mCurrentState);
        ProfileService.println(sb, "  mPrevState: " + mPrevState);
        ProfileService.println(sb, "  mConnectionState: " + getConnectionState());
        ProfileService.println(sb, "  mAudioState: " + getAudioState());
        ProfileService.println(sb, "  mNeedDialingOutReply: " + mNeedDialingOutReply);
        ProfileService.println(sb, "  mSpeakerVolume: " + mSpeakerVolume);
        ProfileService.println(sb, "  mMicVolume: " + mMicVolume);
        ProfileService.println(
                sb, "  mConnectingTimestampMs(uptimeMillis): " + mConnectingTimestampMs);
        ProfileService.println(sb, "  mHsClientAudioPolicy: " + mHsClientAudioPolicy.toString());

        ProfileService.println(sb, "  StateMachine: " + this);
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
        scanner.close();
    }

    /** Base class for states used in this state machine to share common infrastructures */
    private abstract class HeadsetStateBase extends State {
        @Override
        public void enter() {
            mCurrentState = this;
            // Crash if mPrevState is null and state is not Disconnected
            if (!(this instanceof Disconnected) && mPrevState == null) {
                throw new IllegalStateException("mPrevState is null on enter()");
            }
            enforceValidConnectionStateTransition();
        }

        @Override
        public void exit() {
            mPrevState = this;
        }

        @Override
        public String toString() {
            return getName();
        }

        /**
         * Broadcast audio and connection state changes to the system. This should be called at the
         * end of enter() method after all the setup is done
         */
        void broadcastStateTransitions() {
            if (mPrevState == null) {
                return;
            }
            // TODO: Add STATE_AUDIO_DISCONNECTING constant to get rid of the 2nd part of this logic
            if (getAudioStateInt() != mPrevState.getAudioStateInt()
                    || (mPrevState instanceof AudioDisconnecting && this instanceof AudioOn)) {
                stateLogD("audio state changed: " + mDevice + ": " + mPrevState + " -> " + this);
                broadcastAudioState(mDevice, mPrevState.getAudioStateInt(), getAudioStateInt());
            }
            if (getConnectionStateInt() != mPrevState.getConnectionStateInt()) {
                stateLogD(
                        "connection state changed: " + mDevice + ": " + mPrevState + " -> " + this);
                broadcastConnectionState(
                        mDevice, mPrevState.getConnectionStateInt(), getConnectionStateInt());
            }
        }

        // Should not be called from enter() method
        void broadcastConnectionState(BluetoothDevice device, int fromState, int toState) {
            stateLogD("broadcastConnectionState " + device + ": " + fromState + "->" + toState);
            mHeadsetService.onConnectionStateChangedFromStateMachine(device, fromState, toState);
            Intent intent = new Intent(BluetoothHeadset.ACTION_CONNECTION_STATE_CHANGED);
            intent.putExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, fromState);
            intent.putExtra(BluetoothProfile.EXTRA_STATE, toState);
            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
            if (toState == BluetoothProfile.STATE_DISCONNECTED
                    && fromState == BluetoothProfile.STATE_CONNECTING) {
                intent.putExtra(BluetoothHeadset.EXTRA_DISCONNECTED_REASON, mReason);
            }
            if (Flags.reportLeAppearanceToApps() && toState == BluetoothProfile.STATE_CONNECTED) {
                int deviceClass = mAdapterService.getRemoteClass(mDevice);
                if (deviceClass != 0) {
                    intent.putExtra(BluetoothDevice.EXTRA_CLASS, new BluetoothClass(deviceClass));
                }
                int appearance = mAdapterService.getRemoteLeAppearance(mDevice);
                if (appearance != 0) {
                    intent.putExtra(BluetoothDevice.EXTRA_LE_APPEARANCE, appearance);
                }
            }
            intent.addFlags(Intent.FLAG_RECEIVER_INCLUDE_BACKGROUND);
            mHeadsetService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }

        // Should not be called from enter() method
        void broadcastAudioState(BluetoothDevice device, int fromState, int toState) {
            stateLogD("broadcastAudioState: " + device + ": " + fromState + "->" + toState);
            // TODO(b/278520111): add metrics for SWB
            BluetoothStatsLog.write(
                    BluetoothStatsLog.BLUETOOTH_SCO_CONNECTION_STATE_CHANGED,
                    mAdapterService.obfuscateAddress(device),
                    getConnectionStateFromAudioState(toState),
                    mHasWbsEnabled
                            ? BluetoothHfpProtoEnums.SCO_CODEC_MSBC
                            : BluetoothHfpProtoEnums.SCO_CODEC_CVSD,
                    mAdapterService.getMetricId(device));
            mHeadsetService.onAudioStateChangedFromStateMachine(device, fromState, toState);
            Intent intent = new Intent(BluetoothHeadset.ACTION_AUDIO_STATE_CHANGED);
            intent.putExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, fromState);
            intent.putExtra(BluetoothProfile.EXTRA_STATE, toState);
            intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
            mHeadsetService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }

        /**
         * Verify if the current state transition is legal. This is supposed to be called from
         * enter() method and crash if the state transition is out of the specification
         *
         * <p>Note: This method uses state objects to verify transition because these objects should
         * be final and any other instances are invalid
         */
        void enforceValidConnectionStateTransition() {
            boolean result = false;
            if (this == mDisconnected) {
                result =
                        mPrevState == null
                                || mPrevState == mConnecting
                                || mPrevState == mDisconnecting
                                // TODO: edges to be removed after native stack refactoring
                                // all transitions to disconnected state should go through a pending
                                // state
                                // also, states should not go directly from an active audio state to
                                // disconnected state
                                || mPrevState == mConnected
                                || mPrevState == mAudioOn
                                || mPrevState == mAudioConnecting
                                || mPrevState == mAudioDisconnecting;
            } else if (this == mConnecting) {
                result = mPrevState == mDisconnected;
            } else if (this == mDisconnecting) {
                result =
                        mPrevState == mConnected
                                // TODO: edges to be removed after native stack refactoring
                                // all transitions to disconnecting state should go through
                                // connected state
                                || mPrevState == mAudioConnecting
                                || mPrevState == mAudioOn
                                || mPrevState == mAudioDisconnecting;
            } else if (this == mConnected) {
                result =
                        mPrevState == mConnecting
                                || mPrevState == mAudioDisconnecting
                                || mPrevState == mDisconnecting
                                || mPrevState == mAudioConnecting
                                // TODO: edges to be removed after native stack refactoring
                                // all transitions to connected state should go through a pending
                                // state
                                || mPrevState == mAudioOn
                                || mPrevState == mDisconnected;
            } else if (this == mAudioConnecting) {
                result = mPrevState == mConnected;
            } else if (this == mAudioDisconnecting) {
                result = mPrevState == mAudioOn;
            } else if (this == mAudioOn) {
                result =
                        mPrevState == mAudioConnecting
                                || mPrevState == mAudioDisconnecting
                                // TODO: edges to be removed after native stack refactoring
                                // all transitions to audio connected state should go through a
                                // pending
                                // state
                                || mPrevState == mConnected;
            }
            if (!result) {
                throw new IllegalStateException(
                        "Invalid state transition from "
                                + mPrevState
                                + " to "
                                + this
                                + " for device "
                                + mDevice);
            }
        }

        void stateLogD(String msg) {
            log(getName() + ": currentDevice=" + mDevice + ", msg=" + msg);
        }

        void stateLogW(String msg) {
            logw(getName() + ": currentDevice=" + mDevice + ", msg=" + msg);
        }

        void stateLogE(String msg) {
            loge(getName() + ": currentDevice=" + mDevice + ", msg=" + msg);
        }

        void stateLogV(String msg) {
            logv(getName() + ": currentDevice=" + mDevice + ", msg=" + msg);
        }

        void stateLogI(String msg) {
            logi(getName() + ": currentDevice=" + mDevice + ", msg=" + msg);
        }

        void stateLogWtf(String msg) {
            Log.wtf(TAG, getName() + ": " + msg);
        }

        /**
         * Process connection event
         *
         * @param message the current message for the event
         * @param state connection state to transition to
         */
        void processConnectionEvent(Message message, int state) {
            stateLogD(
                    "processConnectionEvent, state="
                            + HeadsetHalConstants.getConnectionStateName(state)
                            + "["
                            + state
                            + "]");
        }

        /**
         * Get a state value from {@link BluetoothProfile} that represents the connection state of
         * this headset state
         *
         * @return a value in {@link BluetoothProfile#STATE_DISCONNECTED}, {@link
         *     BluetoothProfile#STATE_CONNECTING}, {@link BluetoothProfile#STATE_CONNECTED}, or
         *     {@link BluetoothProfile#STATE_DISCONNECTING}
         */
        abstract int getConnectionStateInt();

        /**
         * Get an audio state value from {@link BluetoothHeadset}
         *
         * @return a value in {@link BluetoothHeadset#STATE_AUDIO_DISCONNECTED}, {@link
         *     BluetoothHeadset#STATE_AUDIO_CONNECTING}, or {@link
         *     BluetoothHeadset#STATE_AUDIO_CONNECTED}
         */
        abstract int getAudioStateInt();

        void setAptxVoice(HeadsetCallState callState) {
            if (!mHeadsetService.isAptXSwbEnabled()) {
                return;
            }
            if (!mHeadsetService.isAptXSwbPmEnabled()) {
                return;
            }
            if (mHeadsetService.isVirtualCallStarted()) {
                stateLogV("CALL_STATE_CHANGED: enable AptX SWB for all voip calls ");
                mHeadsetService.enableSwbCodec(
                        HeadsetHalConstants.BTHF_SWB_CODEC_VENDOR_APTX, true, mDevice);
            } else if ((callState.mCallState == HeadsetHalConstants.CALL_STATE_DIALING)
                    || (callState.mCallState == HeadsetHalConstants.CALL_STATE_INCOMING)
                    || ((callState.mCallState == HeadsetHalConstants.CALL_STATE_IDLE)
                            && (callState.mNumActive > 0))) {
                if (!mSystemInterface.isHighDefCallInProgress()) {
                    stateLogV("CALL_STATE_CHANGED: disable AptX SWB for non-HD call ");
                    mHeadsetService.enableSwbCodec(
                            HeadsetHalConstants.BTHF_SWB_CODEC_VENDOR_APTX, false, mDevice);
                    mHasSwbAptXEnabled = false;
                } else {
                    stateLogV("CALL_STATE_CHANGED: enable AptX SWB for HD call ");
                    mHeadsetService.enableSwbCodec(
                            HeadsetHalConstants.BTHF_SWB_CODEC_VENDOR_APTX, true, mDevice);
                    mHasSwbAptXEnabled = true;
                }
            } else {
                stateLogV("CALL_STATE_CHANGED: AptX SWB state unchanged");
            }
        }
    }

    class Disconnected extends HeadsetStateBase {
        @Override
        int getConnectionStateInt() {
            return STATE_DISCONNECTED;
        }

        @Override
        int getAudioStateInt() {
            return BluetoothHeadset.STATE_AUDIO_DISCONNECTED;
        }

        @Override
        public void enter() {
            super.enter();
            mConnectingTimestampMs = Long.MIN_VALUE;
            mPhonebook.resetAtState();
            updateAgIndicatorEnableState(null);
            mNeedDialingOutReply = false;
            mHasWbsEnabled = false;
            mHasSwbLc3Enabled = false;
            mHasNrecEnabled = false;
            mHasSwbAptXEnabled = false;
            mHasRfcommConnectionCompleted = false;

            if (mHeadsetService.mPendingScoConnectionDevice != null
                    && mHeadsetService.mPendingScoConnectionDevice.equals(mDevice)) {
                mHeadsetService.mPendingScoConnectionDevice = null;
            }

            broadcastStateTransitions();
            logFailureIfNeeded();

            // Remove the state machine for unbonded devices
            if (mPrevState != null
                    && mAdapterService.getBondState(mDevice) == BluetoothDevice.BOND_NONE) {
                getHandler().post(() -> mHeadsetService.removeStateMachine(mDevice));
            }

            if (mPrevState == mConnecting) {
                logHfpSessionMetric(
                        mDevice,
                        BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__HFP_CONNECT_FAIL);
            }
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    stateLogD("Connecting to " + device);
                    logHfpSessionMetric(
                            device,
                            BluetoothStatsLog
                                    .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START_LOCAL_INITIATED);
                    if (!mDevice.equals(device)) {
                        stateLogE(
                                "CONNECT failed, device=" + device + ", currentDevice=" + mDevice);
                        break;
                    }
                    if (!mNativeInterface.connectHfp(device)) {
                        stateLogE("CONNECT failed for connectHfp(" + device + ")");
                        // No state transition is involved, fire broadcast immediately
                        logHfpSessionMetric(
                                device,
                                BluetoothStatsLog
                                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__HFP_CONNECT_FAIL);
                        broadcastConnectionState(device, STATE_DISCONNECTED, STATE_DISCONNECTED);
                        BluetoothStatsLog.write(
                                BluetoothStatsLog.BLUETOOTH_PROFILE_CONNECTION_ATTEMPTED,
                                BluetoothProfile.HEADSET,
                                BluetoothProtoEnums.RESULT_FAILURE,
                                STATE_DISCONNECTED,
                                STATE_DISCONNECTED,
                                BluetoothProtoEnums.REASON_NATIVE_LAYER_REJECTED,
                                MetricsLogger.getInstance().getRemoteDeviceInfoProto(mDevice));
                        break;
                    }
                    transitionTo(mConnecting);
                }
                case DISCONNECT -> {} // ignore
                case CALL_STATE_CHANGED -> stateLogD("Ignoring CALL_STATE_CHANGED event");
                case DEVICE_STATE_CHANGED -> stateLogD("Ignoring DEVICE_STATE_CHANGED event");
                case STACK_EVENT -> {
                    HeadsetStackEvent event = (HeadsetStackEvent) message.obj;
                    stateLogD("STACK_EVENT: " + event);
                    if (!mDevice.equals(event.device)) {
                        stateLogE(
                                "Event device does not match currentDevice["
                                        + mDevice
                                        + "], event: "
                                        + event);
                        break;
                    }
                    switch (event.type) {
                        case HeadsetStackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED ->
                                processConnectionEvent(message, event.valueInt);
                        default -> stateLogE("Unexpected stack event: " + event);
                    }
                }
                default -> {
                    stateLogE("Unexpected msg " + getMessageName(message.what) + ": " + message);
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void processConnectionEvent(Message message, int state) {
            super.processConnectionEvent(message, state);
            switch (state) {
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTED ->
                        stateLogW("ignore DISCONNECTED event");
                // Both events result in Connecting state as SLC establishment is still required
                case HeadsetHalConstants.CONNECTION_STATE_CONNECTED,
                        HeadsetHalConstants.CONNECTION_STATE_CONNECTING -> {
                    if (mHeadsetService.okToAcceptConnection(mDevice, false)) {
                        stateLogI("accept incoming connection");
                        if (Flags.hfpClccRfcommCompletedFix()
                                && state == HeadsetHalConstants.CONNECTION_STATE_CONNECTED) {
                            mHasRfcommConnectionCompleted = true;
                        }
                        logHfpSessionMetric(
                                mDevice,
                                BluetoothStatsLog
                                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START_REMOTE_INITIATED);
                        transitionTo(mConnecting);
                    } else {
                        stateLogI(
                                "rejected incoming HF, connectionPolicy="
                                        + mHeadsetService.getConnectionPolicy(mDevice)
                                        + " bondState="
                                        + mAdapterService.getBondState(mDevice));
                        // Reject the connection and stay in Disconnected state itself
                        if (!mNativeInterface.disconnectHfp(mDevice)) {
                            stateLogE("failed to disconnect");
                        }
                        // Indicate rejection to other components.
                        broadcastConnectionState(mDevice, STATE_DISCONNECTED, STATE_DISCONNECTED);
                        BluetoothStatsLog.write(
                                BluetoothStatsLog.BLUETOOTH_PROFILE_CONNECTION_ATTEMPTED,
                                BluetoothProfile.HEADSET,
                                BluetoothProtoEnums.RESULT_FAILURE,
                                STATE_DISCONNECTED,
                                STATE_DISCONNECTED,
                                BluetoothProtoEnums.REASON_INCOMING_CONN_REJECTED,
                                MetricsLogger.getInstance().getRemoteDeviceInfoProto(mDevice));
                        logHfpSessionMetric(
                                mDevice,
                                BluetoothStatsLog
                                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__HFP_CONNECT_REJECT_FAIL);
                    }
                }
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTING ->
                        stateLogW("Ignore DISCONNECTING event");
                default -> stateLogE("Incorrect state: " + state);
            }
        }

        private void logFailureIfNeeded() {
            if (mPrevState == mConnecting || mPrevState == mDisconnected) {
                // Result for disconnected -> disconnected is unknown as it should
                // not have occurred.
                int result =
                        (mPrevState == mConnecting)
                                ? BluetoothProtoEnums.RESULT_FAILURE
                                : BluetoothProtoEnums.RESULT_UNKNOWN;

                BluetoothStatsLog.write(
                        BluetoothStatsLog.BLUETOOTH_PROFILE_CONNECTION_ATTEMPTED,
                        BluetoothProfile.HEADSET,
                        result,
                        mPrevState.getConnectionStateInt(),
                        STATE_DISCONNECTED,
                        BluetoothProtoEnums.REASON_UNEXPECTED_STATE,
                        MetricsLogger.getInstance().getRemoteDeviceInfoProto(mDevice));
            }
        }
    }

    // Per HFP 1.7.1 spec page 23/144, Pending state needs to handle
    //      AT+BRSF, AT+CIND, AT+CMER, AT+BIND, AT+CHLD
    // commands during SLC establishment
    // AT+CHLD=? will be handled by stack directly
    class Connecting extends HeadsetStateBase {
        @Override
        int getConnectionStateInt() {
            return STATE_CONNECTING;
        }

        @Override
        int getAudioStateInt() {
            return BluetoothHeadset.STATE_AUDIO_DISCONNECTED;
        }

        @Override
        public void enter() {
            super.enter();
            mConnectingTimestampMs = SystemClock.uptimeMillis();
            sendMessageDelayed(CONNECT_TIMEOUT, mDevice, sConnectTimeoutMs);
            broadcastStateTransitions();
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT, CONNECT_AUDIO, DISCONNECT -> deferMessage(message);
                case CONNECT_TIMEOUT -> {
                    // We timed out trying to connect, transition to Disconnected state
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogE("Unknown device timeout " + device);
                        break;
                    }
                    stateLogW("CONNECT_TIMEOUT");
                    logHfpSessionMetric(
                            device,
                            BluetoothStatsLog
                                    .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__CONNECTION_TIMEOUT);
                    transitionTo(mDisconnected);
                }
                case CALL_STATE_CHANGED -> {
                    HeadsetCallState callState = (HeadsetCallState) message.obj;
                    setAptxVoice(callState);
                }
                case DEVICE_STATE_CHANGED -> stateLogD("ignoring DEVICE_STATE_CHANGED event");
                case SEND_CLCC_RESPONSE ->
                        processSendClccResponse((HeadsetClccResponse) message.obj);
                case STACK_EVENT -> {
                    HeadsetStackEvent event = (HeadsetStackEvent) message.obj;
                    stateLogD("STACK_EVENT: " + event);
                    if (!mDevice.equals(event.device)) {
                        stateLogE(
                                "Event device does not match currentDevice["
                                        + mDevice
                                        + "], event: "
                                        + event);
                        break;
                    }
                    switch (event.type) {
                        case HeadsetStackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED -> {
                            mReason = reasonToBluetoothStatusCode(event.reason);
                            processConnectionEvent(message, event.valueInt);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_AT_CIND -> processAtCind(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_WBS -> processWBSEvent(event.valueInt);
                        case HeadsetStackEvent.EVENT_TYPE_SWB ->
                                processSWBEvent(event.valueInt, event.valueInt2);
                        case HeadsetStackEvent.EVENT_TYPE_BIND ->
                                processAtBind(event.valueString, event.device);
                        // Unexpected AT commands, we only handle them for compatibility reasons
                        case HeadsetStackEvent.EVENT_TYPE_VR_STATE_CHANGED -> {
                            stateLogW(
                                    "Unexpected VR event, device="
                                            + event.device
                                            + ", state="
                                            + event.valueInt);
                            processVrEvent(event.valueInt);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_DIAL_CALL -> {
                            stateLogW("Unexpected dial event, device=" + event.device);
                            processDialCall(event.valueString);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_SUBSCRIBER_NUMBER_REQUEST -> {
                            stateLogW(
                                    "Unexpected subscriber number event for"
                                            + event.device
                                            + ", state="
                                            + event.valueInt);
                            processSubscriberNumberRequest(event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_AT_COPS -> {
                            stateLogW("Unexpected COPS event for " + event.device);
                            processAtCops(event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_AT_CLCC -> {
                            stateLogW("Connecting: Unexpected CLCC event for" + event.device);
                            processAtClcc(event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_UNKNOWN_AT -> {
                            stateLogW(
                                    "Unexpected unknown AT event for"
                                            + event.device
                                            + ", cmd="
                                            + event.valueString);
                            processUnknownAt(event.valueString, event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_KEY_PRESSED -> {
                            stateLogW("Unexpected key-press event for " + event.device);
                            processKeyPressed(event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_BIEV -> {
                            stateLogW(
                                    "Unexpected BIEV event for "
                                            + event.device
                                            + ", indId="
                                            + event.valueInt
                                            + ", indVal="
                                            + event.valueInt2);
                            processAtBiev(event.valueInt, event.valueInt2, event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_VOLUME_CHANGED -> {
                            stateLogW("Unexpected volume event for " + event.device);
                            processVolumeEvent(event.valueInt, event.valueInt2);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_ANSWER_CALL -> {
                            stateLogW("Unexpected answer event for " + event.device);
                            mSystemInterface.answerCall(event.device);
                        }
                        case HeadsetStackEvent.EVENT_TYPE_HANGUP_CALL -> {
                            stateLogW("Unexpected hangup event for " + event.device);
                            mSystemInterface.hangupCall(event.device);
                        }
                        default -> stateLogE("Unexpected event: " + event);
                    }
                }
                default -> {
                    stateLogE("Unexpected msg " + getMessageName(message.what) + ": " + message);
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void processConnectionEvent(Message message, int state) {
            super.processConnectionEvent(message, state);
            switch (state) {
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTED -> {
                    stateLogW("Disconnected");
                    transitionTo(mDisconnected);
                }
                case HeadsetHalConstants.CONNECTION_STATE_CONNECTED -> {
                    stateLogD("RFCOMM connected");
                    mHasRfcommConnectionCompleted = true;
                }
                case HeadsetHalConstants.CONNECTION_STATE_SLC_CONNECTED -> {
                    stateLogD("SLC connected");
                    if (Flags.hfpClccRfcommCompletedFix()) {
                        mHasRfcommConnectionCompleted = true;
                    }
                    transitionTo(mConnected);
                }
                case HeadsetHalConstants.CONNECTION_STATE_CONNECTING -> {} // Ignored
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTING ->
                        stateLogW("Disconnecting");
                default -> stateLogE("Incorrect state " + state);
            }
        }

        @Override
        public void exit() {
            removeMessages(CONNECT_TIMEOUT);
            super.exit();
        }
    }

    class Disconnecting extends HeadsetStateBase {
        @Override
        int getConnectionStateInt() {
            return STATE_DISCONNECTING;
        }

        @Override
        int getAudioStateInt() {
            return BluetoothHeadset.STATE_AUDIO_DISCONNECTED;
        }

        @Override
        public void enter() {
            super.enter();
            sendMessageDelayed(CONNECT_TIMEOUT, mDevice, sConnectTimeoutMs);
            broadcastStateTransitions();
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT, CONNECT_AUDIO, DISCONNECT -> deferMessage(message);
                case CONNECT_TIMEOUT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogE("Unknown device timeout " + device);
                        break;
                    }
                    stateLogE("timeout");
                    transitionTo(mDisconnected);
                }
                case STACK_EVENT -> {
                    HeadsetStackEvent event = (HeadsetStackEvent) message.obj;
                    stateLogD("STACK_EVENT: " + event);
                    if (!mDevice.equals(event.device)) {
                        stateLogE(
                                "Event device does not match currentDevice["
                                        + mDevice
                                        + "], event: "
                                        + event);
                        break;
                    }
                    switch (event.type) {
                        case HeadsetStackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED ->
                                processConnectionEvent(message, event.valueInt);
                        default -> stateLogE("Unexpected event: " + event);
                    }
                }
                default -> {
                    stateLogE("Unexpected msg " + getMessageName(message.what) + ": " + message);
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        // in Disconnecting state
        @Override
        public void processConnectionEvent(Message message, int state) {
            super.processConnectionEvent(message, state);
            switch (state) {
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTED -> {
                    stateLogD("processConnectionEvent: Disconnected");
                    transitionTo(mDisconnected);
                }
                case HeadsetHalConstants.CONNECTION_STATE_SLC_CONNECTED -> {
                    stateLogD("processConnectionEvent: Connected");
                    if (Flags.hfpClccRfcommCompletedFix()) {
                        mHasRfcommConnectionCompleted = true;
                    }
                    transitionTo(mConnected);
                }
                default -> stateLogE("processConnectionEvent: Bad state: " + state);
            }
        }

        @Override
        public void exit() {
            removeMessages(CONNECT_TIMEOUT);
            super.exit();
        }
    }

    /** Base class for Connected, AudioConnecting, AudioOn, AudioDisconnecting states */
    private abstract class ConnectedBase extends HeadsetStateBase {
        @Override
        int getConnectionStateInt() {
            return STATE_CONNECTED;
        }

        /**
         * Handle common messages in connected states. However, state specific messages must be
         * handled individually.
         *
         * @param message Incoming message to handle
         * @return True if handled successfully, False otherwise
         */
        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT, DISCONNECT, CONNECT_AUDIO, DISCONNECT_AUDIO, CONNECT_TIMEOUT ->
                        throw new IllegalStateException(
                                "Illegal message in generic handler: " + message);
                case VOICE_RECOGNITION_START -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW(
                                "VOICE_RECOGNITION_START failed "
                                        + device
                                        + " is not currentDevice");
                        break;
                    }
                    if (!mNativeInterface.startVoiceRecognition(mDevice, /* sendResult */ true)) {
                        stateLogW("Failed to start voice recognition");
                    }
                }
                case VOICE_RECOGNITION_STOP -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW(
                                "VOICE_RECOGNITION_STOP failed "
                                        + device
                                        + " is not currentDevice");
                        break;
                    }
                    if (!mNativeInterface.stopVoiceRecognition(mDevice)) {
                        stateLogW("Failed to stop voice recognition");
                    }
                }
                case CALL_STATE_CHANGED -> {
                    HeadsetCallState callState = (HeadsetCallState) message.obj;
                    setAptxVoice(callState);

                    if (!mNativeInterface.phoneStateChange(mDevice, callState)) {
                        stateLogW("processCallState: failed to update call state " + callState);
                    }
                }
                case DEVICE_STATE_CHANGED -> {
                    if (mDeviceSilenced) {
                        stateLogW(
                                "DEVICE_STATE_CHANGED: "
                                        + mDevice
                                        + " is silenced, skip notify state changed.");
                        break;
                    }
                    mNativeInterface.notifyDeviceStatus(mDevice, (HeadsetDeviceState) message.obj);
                }
                case SEND_CLCC_RESPONSE ->
                        processSendClccResponse((HeadsetClccResponse) message.obj);
                case CLCC_RSP_TIMEOUT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW("CLCC_RSP_TIMEOUT failed " + device + " is not currentDevice");
                        break;
                    }
                    mNativeInterface.clccResponse(device, 0, 0, 0, 0, false, "", 0);
                }
                case SEND_VENDOR_SPECIFIC_RESULT_CODE -> {
                    processSendVendorSpecificResultCode(
                            (HeadsetVendorSpecificResultCode) message.obj);
                }
                case SEND_BSIR -> mNativeInterface.sendBsir(mDevice, message.arg1 == 1);
                case VOICE_RECOGNITION_RESULT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW(
                                "VOICE_RECOGNITION_RESULT failed "
                                        + device
                                        + " is not currentDevice");
                        break;
                    }
                    mNativeInterface.atResponseCode(
                            mDevice,
                            message.arg1 == 1
                                    ? HeadsetHalConstants.AT_RESPONSE_OK
                                    : HeadsetHalConstants.AT_RESPONSE_ERROR,
                            0);
                    if (message.arg1 == 1 && mSystemInterface.isScoManagedByAudioEnabled()) {
                        mNativeInterface.startVoiceRecognition(mDevice, /* sendResult */ false);
                    }
                }
                case DIALING_OUT_RESULT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW("DIALING_OUT_RESULT failed " + device + " is not currentDevice");
                        break;
                    }
                    if (mNeedDialingOutReply) {
                        mNeedDialingOutReply = false;
                        mNativeInterface.atResponseCode(
                                mDevice,
                                message.arg1 == 1
                                        ? HeadsetHalConstants.AT_RESPONSE_OK
                                        : HeadsetHalConstants.AT_RESPONSE_ERROR,
                                0);
                    }
                }
                case INTENT_CONNECTION_ACCESS_REPLY ->
                        handleAccessPermissionResult((Intent) message.obj);
                case STACK_EVENT -> {
                    HeadsetStackEvent event = (HeadsetStackEvent) message.obj;
                    stateLogD("STACK_EVENT: " + event);
                    if (!mDevice.equals(event.device)) {
                        stateLogE(
                                "Event device does not match currentDevice["
                                        + mDevice
                                        + "], event: "
                                        + event);
                        break;
                    }
                    switch (event.type) {
                        case HeadsetStackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED ->
                                processConnectionEvent(message, event.valueInt);
                        case HeadsetStackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED ->
                                processAudioEvent(event.valueInt, event.reason);
                        case HeadsetStackEvent.EVENT_TYPE_VR_STATE_CHANGED ->
                                processVrEvent(event.valueInt);
                        case HeadsetStackEvent.EVENT_TYPE_ANSWER_CALL ->
                                mSystemInterface.answerCall(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_HANGUP_CALL ->
                                mSystemInterface.hangupCall(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_VOLUME_CHANGED ->
                                processVolumeEvent(event.valueInt, event.valueInt2);
                        case HeadsetStackEvent.EVENT_TYPE_DIAL_CALL ->
                                processDialCall(event.valueString);
                        case HeadsetStackEvent.EVENT_TYPE_SEND_DTMF ->
                                mSystemInterface.sendDtmf(event.valueInt, event.device);
                        case HeadsetStackEvent.EVENT_TYPE_NOISE_REDUCTION ->
                                processNoiseReductionEvent(event.valueInt == 1);
                        case HeadsetStackEvent.EVENT_TYPE_WBS -> processWBSEvent(event.valueInt);
                        case HeadsetStackEvent.EVENT_TYPE_SWB ->
                                processSWBEvent(event.valueInt, event.valueInt2);
                        case HeadsetStackEvent.EVENT_TYPE_AT_CHLD ->
                                processAtChld(event.valueInt, event.device);
                        case HeadsetStackEvent.EVENT_TYPE_SUBSCRIBER_NUMBER_REQUEST ->
                                processSubscriberNumberRequest(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_AT_CIND -> processAtCind(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_AT_COPS -> processAtCops(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_AT_CLCC -> processAtClcc(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_UNKNOWN_AT ->
                                processUnknownAt(event.valueString, event.device);
                        case HeadsetStackEvent.EVENT_TYPE_KEY_PRESSED ->
                                processKeyPressed(event.device);
                        case HeadsetStackEvent.EVENT_TYPE_BIND ->
                                processAtBind(event.valueString, event.device);
                        case HeadsetStackEvent.EVENT_TYPE_BIEV ->
                                processAtBiev(event.valueInt, event.valueInt2, event.device);
                        case HeadsetStackEvent.EVENT_TYPE_BIA ->
                                updateAgIndicatorEnableState(
                                        (HeadsetAgIndicatorEnableState) event.valueObject);
                        case HeadsetStackEvent.EVENT_TYPE_BCC ->
                                mHeadsetService.processAtBcc(event.device);
                        default -> stateLogE("Unknown stack event: " + event);
                    }
                }
                default -> {
                    stateLogE("Unexpected msg " + getMessageName(message.what) + ": " + message);
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void processConnectionEvent(Message message, int state) {
            super.processConnectionEvent(message, state);
            switch (state) {
                case HeadsetHalConstants.CONNECTION_STATE_CONNECTED ->
                        stateLogE(
                                "processConnectionEvent: RFCOMM connected again, shouldn't happen");
                case HeadsetHalConstants.CONNECTION_STATE_SLC_CONNECTED ->
                        stateLogE("processConnectionEvent: SLC connected again, shouldn't happen");
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTING -> {
                    stateLogI("processConnectionEvent: Disconnecting");
                    transitionTo(mDisconnecting);
                }
                case HeadsetHalConstants.CONNECTION_STATE_DISCONNECTED -> {
                    stateLogI("processConnectionEvent: Disconnected");
                    transitionTo(mDisconnected);
                }
                default -> stateLogE("processConnectionEvent: bad state: " + state);
            }
        }

        /**
         * Each state should handle audio events differently
         *
         * @param state audio state
         */
        abstract void processAudioEvent(int state, int reason);

        void processIntentScoVolume(Intent intent, BluetoothDevice device) {
            int volumeValue = intent.getIntExtra(AudioManager.EXTRA_VOLUME_STREAM_VALUE, 0);
            stateLogD(
                    "processIntentScoVolume: mSpeakerVolume="
                            + mSpeakerVolume
                            + ", volumeValue="
                            + volumeValue);
            if (mSpeakerVolume != volumeValue) {
                mSpeakerVolume = volumeValue;
                mNativeInterface.setVolume(
                        device, HeadsetHalConstants.VOLUME_TYPE_SPK, mSpeakerVolume);
            }
        }

        void processScoVolume(int volumeValue, BluetoothDevice device) {
            stateLogD(
                    "processScoVolume: mSpeakerVolume="
                            + mSpeakerVolume
                            + ", volumeValue="
                            + volumeValue);
            if (mSpeakerVolume != volumeValue) {
                mSpeakerVolume = volumeValue;
                mNativeInterface.setVolume(
                        device, HeadsetHalConstants.VOLUME_TYPE_SPK, mSpeakerVolume);
            }
        }

        void processMicrophoneVolume(BluetoothDevice device) {
            boolean isAgMicMuted = mSystemInterface.getAudioManager().isMicrophoneMute();
            // set unmute volume to non zero (15 or previous value)
            int unmuteVolume = (mMicVolume == MIC_MUTE) ? MIC_UNMUTE : mMicVolume;
            int micVolume = isAgMicMuted ? MIC_MUTE : unmuteVolume;
            stateLogD(
                    "processMicrophoneStatus: isAgMicMuted="
                            + isAgMicMuted
                            + ", micVolume="
                            + micVolume);
            mNativeInterface.setVolume(device, HeadsetHalConstants.VOLUME_TYPE_MIC, micVolume);
        }
    }

    class Connected extends ConnectedBase {
        @Override
        int getAudioStateInt() {
            return BluetoothHeadset.STATE_AUDIO_DISCONNECTED;
        }

        @Override
        public void enter() {
            super.enter();
            if (Flags.hfpClccRfcommCompletedFix()) {
                mHasRfcommConnectionCompleted = true;
            }
            if (mPrevState == mConnecting) {
                // Reset AG indicator subscriptions, HF can set this later using AT+BIA command
                updateAgIndicatorEnableState(DEFAULT_AG_INDICATOR_ENABLE_STATE);
                // Reset NREC on connect event. Headset will override later
                processNoiseReductionEvent(true);
                // Query phone state for initial setup
                mSystemInterface.queryPhoneState(mHeadsetService);
                // Remove pending connection attempts that were deferred during the pending
                // state. This is to prevent auto connect attempts from disconnecting
                // devices that previously successfully connected.
                removeDeferredMessages(CONNECT);
            } else if (mPrevState == mAudioDisconnecting) {
                // Reset audio disconnecting retry count. Either the disconnection was successful
                // or the retry count reached MAX_RETRY_DISCONNECT_AUDIO.
                mAudioDisconnectRetry = 0;
            } else if (mPrevState == mAudioConnecting || mPrevState == mAudioOn) {
                HeadsetService.logScoSessionMetric(
                        mDevice,
                        BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SCO_LINK_LOSS,
                        0);
            }

            broadcastStateTransitions();
            logSuccessIfNeeded();
            logHfpSessionMetric(
                    mDevice,
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__HFP_CONNECTED);
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    stateLogW("CONNECT, ignored, device=" + device + ", currentDevice" + mDevice);
                }
                case DISCONNECT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    stateLogD("DISCONNECT from device=" + device);
                    if (!mDevice.equals(device)) {
                        stateLogW("DISCONNECT, device " + device + " not connected");
                        break;
                    }
                    if (!mNativeInterface.disconnectHfp(device)) {
                        // broadcast immediately as no state transition is involved
                        stateLogE("DISCONNECT from " + device + " failed");
                        broadcastConnectionState(device, STATE_CONNECTED, STATE_CONNECTED);
                        break;
                    }
                    transitionTo(mDisconnecting);
                }
                case CONNECT_AUDIO -> {
                    stateLogD("CONNECT_AUDIO, device=" + mDevice);
                    if (mSystemInterface.isScoManagedByAudioEnabled()) {
                        stateLogD("ScoManagedByAudioEnabled, BT does not CONNECT_AUDIO");
                        transitionTo(mAudioConnecting);
                        break;
                    }
                    mSystemInterface.getAudioManager().setA2dpSuspended(true);
                    mSystemInterface.getAudioManager().setLeAudioSuspended(true);

                    if (mHeadsetService.isAptXSwbEnabled()
                            && mHeadsetService.isAptXSwbPmEnabled()) {
                        if (!mHeadsetService.isVirtualCallStarted()
                                && mSystemInterface.isHighDefCallInProgress()) {
                            stateLogD("CONNECT_AUDIO: enable AptX SWB for HD call ");
                            mHeadsetService.enableSwbCodec(
                                    HeadsetHalConstants.BTHF_SWB_CODEC_VENDOR_APTX, true, mDevice);
                        } else {
                            stateLogD("CONNECT_AUDIO: disable AptX SWB for non-HD or Voip calls");
                            mHeadsetService.enableSwbCodec(
                                    HeadsetHalConstants.BTHF_SWB_CODEC_VENDOR_APTX, false, mDevice);
                        }
                    }

                    if (!mNativeInterface.connectAudio(mDevice)) {
                        mSystemInterface.getAudioManager().setA2dpSuspended(false);
                        mSystemInterface.getAudioManager().setLeAudioSuspended(false);
                        stateLogE("Failed to connect SCO audio for " + mDevice);
                        // No state change involved, fire broadcast immediately
                        broadcastAudioState(
                                mDevice,
                                BluetoothHeadset.STATE_AUDIO_DISCONNECTED,
                                BluetoothHeadset.STATE_AUDIO_DISCONNECTED);
                        break;
                    }
                    transitionTo(mAudioConnecting);
                }
                case DISCONNECT_AUDIO -> {
                    stateLogD("ignore DISCONNECT_AUDIO, device=" + mDevice);
                }
                default -> {
                    return super.processMessage(message);
                }
            }
            return HANDLED;
        }

        @Override
        public void processAudioEvent(int state, int reason) {
            stateLogD("processAudioEvent, state=" + state);
            switch (state) {
                case HeadsetHalConstants.AUDIO_STATE_CONNECTED -> {
                    if (mHeadsetService.isScoAcceptable(mDevice) != BluetoothStatusCodes.SUCCESS) {
                        stateLogW("processAudioEvent: reject incoming audio connection");
                        if (SdkLevel.isAtLeastC()) {
                            sendScoConnectionFailureToAudio(
                                    AudioManager.HFP_AUDIO_DISCONNECT_PRECONDITION_FAILED, mDevice);
                        }
                        if (!mSystemInterface.isScoManagedByAudioEnabled()) {
                            if (!mNativeInterface.disconnectAudio(mDevice)) {
                                stateLogE("processAudioEvent: failed to disconnect audio");
                            }
                            // Indicate rejection to other components.
                            broadcastAudioState(
                                    mDevice,
                                    BluetoothHeadset.STATE_AUDIO_DISCONNECTED,
                                    BluetoothHeadset.STATE_AUDIO_DISCONNECTED);
                        }
                        break;
                    }
                    stateLogI("processAudioEvent: audio connected");
                    transitionTo(mAudioOn);
                }
                case HeadsetHalConstants.AUDIO_STATE_CONNECTING -> {
                    if (mHeadsetService.isScoAcceptable(mDevice) != BluetoothStatusCodes.SUCCESS) {
                        stateLogW("processAudioEvent: reject incoming pending audio connection");
                        if (SdkLevel.isAtLeastC()) {
                            sendScoConnectionFailureToAudio(
                                    AudioManager.HFP_AUDIO_DISCONNECT_PRECONDITION_FAILED, mDevice);
                        }
                        if (!mSystemInterface.isScoManagedByAudioEnabled()) {
                            if (!mNativeInterface.disconnectAudio(mDevice)) {
                                stateLogE("processAudioEvent: failed to disconnect pending audio");
                            }
                            // Indicate rejection to other components.
                            broadcastAudioState(
                                    mDevice,
                                    BluetoothHeadset.STATE_AUDIO_DISCONNECTED,
                                    BluetoothHeadset.STATE_AUDIO_DISCONNECTED);
                        }
                        break;
                    }
                    stateLogI("processAudioEvent: audio connecting");
                    transitionTo(mAudioConnecting);
                }
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTED,
                        HeadsetHalConstants.AUDIO_STATE_DISCONNECTING -> {} // ignore
                default -> stateLogE("processAudioEvent: bad state: " + state);
            }
        }

        private void logSuccessIfNeeded() {
            if (mPrevState == mConnecting || mPrevState == mDisconnected) {
                BluetoothStatsLog.write(
                        BluetoothStatsLog.BLUETOOTH_PROFILE_CONNECTION_ATTEMPTED,
                        BluetoothProfile.HEADSET,
                        BluetoothProtoEnums.RESULT_SUCCESS,
                        mPrevState.getConnectionStateInt(),
                        STATE_CONNECTED,
                        BluetoothProtoEnums.REASON_SUCCESS,
                        MetricsLogger.getInstance().getRemoteDeviceInfoProto(mDevice));
            }
        }
    }

    class AudioConnecting extends ConnectedBase {
        @Override
        int getAudioStateInt() {
            return BluetoothHeadset.STATE_AUDIO_CONNECTING;
        }

        @Override
        public void enter() {
            super.enter();
            sendMessageDelayed(CONNECT_TIMEOUT, mDevice, sConnectTimeoutMs);
            broadcastStateTransitions();
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT, DISCONNECT, CONNECT_AUDIO, DISCONNECT_AUDIO -> deferMessage(message);
                case CONNECT_TIMEOUT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW("CONNECT_TIMEOUT for unknown device " + device);
                        break;
                    }
                    stateLogW("CONNECT_TIMEOUT");
                    if (!mSystemInterface.isScoManagedByAudioEnabled()) {
                        mSystemInterface.getAudioManager().setA2dpSuspended(false);
                        mSystemInterface.getAudioManager().setLeAudioSuspended(false);
                    }
                    transitionTo(mConnected);
                }
                default -> {
                    return super.processMessage(message);
                }
            }
            return HANDLED;
        }

        @Override
        public void processAudioEvent(int state, int reason) {
            switch (state) {
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTED -> {
                    stateLogW("processAudioEvent: audio connection failed");
                    sendScoConnectionFailureToAudio(reason, mDevice);
                    transitionTo(mConnected);
                }
                // ignore, already in audio connecting state
                case HeadsetHalConstants.AUDIO_STATE_CONNECTING -> {}
                // ignore, there is no BluetoothHeadset.STATE_AUDIO_DISCONNECTING
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTING -> {}
                case HeadsetHalConstants.AUDIO_STATE_CONNECTED -> {
                    if (mHeadsetService.isScoAcceptable(mDevice) != BluetoothStatusCodes.SUCCESS) {
                        stateLogW("processAudioEvent: reject incoming audio connection");
                        if (SdkLevel.isAtLeastC()) {
                            sendScoConnectionFailureToAudio(
                                    AudioManager.HFP_AUDIO_DISCONNECT_PRECONDITION_FAILED, mDevice);
                        }
                        if (!mSystemInterface.isScoManagedByAudioEnabled()) {
                            if (!mNativeInterface.disconnectAudio(mDevice)) {
                                stateLogE("processAudioEvent: failed to disconnect audio");
                            }
                            // Indicate rejection to other components.
                            broadcastAudioState(
                                    mDevice,
                                    BluetoothHeadset.STATE_AUDIO_DISCONNECTED,
                                    BluetoothHeadset.STATE_AUDIO_DISCONNECTED);
                        }
                        break;
                    }
                    stateLogI("processAudioEvent: audio connected");
                    transitionTo(mAudioOn);
                }
                default -> stateLogE("processAudioEvent: bad state: " + state);
            }
        }

        @Override
        public void exit() {
            removeMessages(CONNECT_TIMEOUT);
            super.exit();
        }
    }

    class MyAudioServerStateCallback extends AudioManager.AudioServerStateCallback {
        @Override
        public void onAudioServerDown() {
            logi("onAudioServerDown");
        }

        @Override
        public void onAudioServerUp() {
            logi("onAudioServerUp restoring audio parameters");
            setAudioParameters();
        }
    }

    MyAudioServerStateCallback mAudioServerStateCallback = new MyAudioServerStateCallback();

    class AudioOn extends ConnectedBase {
        @Override
        int getAudioStateInt() {
            return BluetoothHeadset.STATE_AUDIO_CONNECTED;
        }

        @Override
        public void enter() {
            super.enter();
            removeDeferredMessages(CONNECT_AUDIO);
            // Set active device to current active SCO device when the current active device
            // is different from mCurrentDevice. This is to accommodate active device state
            // mismatch between native and Java.
            if (!mDevice.equals(mHeadsetService.getActiveDevice())
                    && !hasDeferredMessages(DISCONNECT_AUDIO)) {
                mHeadsetService.setActiveDevice(mDevice);
            }

            if (mHeadsetService.mPendingScoConnectionDevice != null
                    && mHeadsetService.mPendingScoConnectionDevice.equals(mDevice)) {
                mHeadsetService.mPendingScoConnectionDevice = null;
            }

            setAudioParameters();

            mSystemInterface
                    .getAudioManager()
                    .setAudioServerStateCallback(
                            mHeadsetService.getMainExecutor(), mAudioServerStateCallback);

            broadcastStateTransitions();
            HeadsetService.logScoSessionMetric(
                    mDevice,
                    BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SCO_AUDIO_CONNECTED,
                    0);
        }

        @Override
        public void exit() {
            super.exit();

            mSystemInterface.getAudioManager().clearAudioServerStateCallback();
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    stateLogW("CONNECT, ignored, device=" + device + ", currentDevice" + mDevice);
                }
                case DISCONNECT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    stateLogD("DISCONNECT, device=" + device);
                    if (!mDevice.equals(device)) {
                        stateLogW("DISCONNECT, device " + device + " not connected");
                        break;
                    }
                    // Disconnect BT SCO first
                    if (!mNativeInterface.disconnectAudio(mDevice)) {
                        stateLogW("DISCONNECT failed, device=" + mDevice);
                        // if disconnect BT SCO failed, transition to mConnected state to force
                        // disconnect device
                    }
                    deferMessage(obtainMessage(DISCONNECT, mDevice));
                    transitionTo(mAudioDisconnecting);
                }
                case CONNECT_AUDIO -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW("CONNECT_AUDIO device is not connected " + device);
                        break;
                    }
                    stateLogW("CONNECT_AUDIO device audio is already connected " + device);
                }
                case DISCONNECT_AUDIO -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW(
                                "DISCONNECT_AUDIO, failed, device="
                                        + device
                                        + ", currentDevice="
                                        + mDevice);
                        break;
                    }
                    if (mNativeInterface.disconnectAudio(mDevice)) {
                        stateLogD("DISCONNECT_AUDIO, device=" + mDevice);
                        transitionTo(mAudioDisconnecting);
                    } else {
                        stateLogW("DISCONNECT_AUDIO failed, device=" + mDevice);
                        broadcastAudioState(
                                mDevice,
                                BluetoothHeadset.STATE_AUDIO_CONNECTED,
                                BluetoothHeadset.STATE_AUDIO_CONNECTED);
                    }
                }
                case INTENT_SCO_VOLUME_CHANGED ->
                        processIntentScoVolume((Intent) message.obj, mDevice);
                case SCO_VOLUME_CHANGED -> processScoVolume(message.arg1, mDevice);
                case MICROPHONE_VOL_MUTE_CHANGED -> {
                    processMicrophoneVolume(mDevice);
                }
                case STACK_EVENT -> {
                    HeadsetStackEvent event = (HeadsetStackEvent) message.obj;
                    stateLogD("STACK_EVENT: " + event);
                    if (!mDevice.equals(event.device)) {
                        stateLogE(
                                "Event device does not match currentDevice["
                                        + mDevice
                                        + "], event: "
                                        + event);
                        break;
                    }
                    switch (event.type) {
                        case HeadsetStackEvent.EVENT_TYPE_WBS ->
                                stateLogE(
                                        "Cannot change WBS state when audio is connected: "
                                                + event);
                        case HeadsetStackEvent.EVENT_TYPE_SWB ->
                                stateLogE(
                                        "Cannot change SWB state when audio is connected: "
                                                + event);
                        default -> super.processMessage(message);
                    }
                }
                default -> {
                    return super.processMessage(message);
                }
            }
            return HANDLED;
        }

        @Override
        public void processAudioEvent(int state, int reason) {
            switch (state) {
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTED -> {
                    stateLogI("processAudioEvent: audio disconnected by remote");
                    sendScoConnectionFailureToAudio(reason, mDevice);
                    transitionTo(mConnected);
                }
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTING -> {
                    stateLogI("processAudioEvent: audio being disconnected by remote");
                    sendScoConnectionFailureToAudio(reason, mDevice);
                    transitionTo(mAudioDisconnecting);
                }
                default -> stateLogE("processAudioEvent: bad state: " + state);
            }
        }
    }

    class AudioDisconnecting extends ConnectedBase {
        @Override
        int getAudioStateInt() {
            // TODO: need BluetoothHeadset.STATE_AUDIO_DISCONNECTING
            return BluetoothHeadset.STATE_AUDIO_CONNECTED;
        }

        @Override
        public void enter() {
            super.enter();
            sendMessageDelayed(CONNECT_TIMEOUT, mDevice, sConnectTimeoutMs);
            broadcastStateTransitions();
        }

        @Override
        public boolean processMessage(Message message) {
            switch (message.what) {
                case CONNECT, DISCONNECT, CONNECT_AUDIO, DISCONNECT_AUDIO -> deferMessage(message);
                case CONNECT_TIMEOUT -> {
                    BluetoothDevice device = (BluetoothDevice) message.obj;
                    if (!mDevice.equals(device)) {
                        stateLogW("CONNECT_TIMEOUT for unknown device " + device);
                        break;
                    }
                    if (mAudioDisconnectRetry == MAX_RETRY_DISCONNECT_AUDIO) {
                        stateLogW("CONNECT_TIMEOUT: Disconnecting device");
                        // Restoring state to Connected with message DISCONNECT
                        deferMessage(obtainMessage(DISCONNECT, mDevice));
                        transitionTo(mConnected);
                    } else {
                        mAudioDisconnectRetry += 1;
                        stateLogW(
                                "CONNECT_TIMEOUT: retrying "
                                        + (MAX_RETRY_DISCONNECT_AUDIO - mAudioDisconnectRetry)
                                        + " more time(s)");
                        transitionTo(mAudioOn);
                    }
                }
                default -> {
                    return super.processMessage(message);
                }
            }
            return HANDLED;
        }

        @Override
        public void processAudioEvent(int state, int reason) {
            switch (state) {
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTED -> {
                    stateLogI("processAudioEvent: audio disconnected");
                    transitionTo(mConnected);
                }
                case HeadsetHalConstants.AUDIO_STATE_DISCONNECTING -> {} // ignore
                case HeadsetHalConstants.AUDIO_STATE_CONNECTED -> {
                    stateLogW("processAudioEvent: audio disconnection failed");
                    // Audio connected, resetting disconnect retry.
                    mAudioDisconnectRetry = 0;
                    transitionTo(mAudioOn);
                }
                // ignore, see if it goes into connected state, otherwise, timeout
                case HeadsetHalConstants.AUDIO_STATE_CONNECTING -> {}
                default -> stateLogE("processAudioEvent: bad state: " + state);
            }
        }

        @Override
        public void exit() {
            removeMessages(CONNECT_TIMEOUT);
            super.exit();
        }
    }

    /**
     * Get the underlying device tracked by this state machine
     *
     * @return device in focus
     */
    BluetoothDevice getDevice() {
        return mDevice;
    }

    /**
     * Get the current connection state of this state machine
     *
     * @return current connection state, one of {@link BluetoothProfile#STATE_DISCONNECTED}, {@link
     *     BluetoothProfile#STATE_CONNECTING}, {@link BluetoothProfile#STATE_CONNECTED}, or {@link
     *     BluetoothProfile#STATE_DISCONNECTING}
     */
    public synchronized int getConnectionState() {
        if (mCurrentState == null) {
            return BluetoothHeadset.STATE_DISCONNECTED;
        }
        return mCurrentState.getConnectionStateInt();
    }

    /**
     * Get the current audio state of this state machine
     *
     * @return current audio state, one of {@link BluetoothHeadset#STATE_AUDIO_DISCONNECTED}, {@link
     *     BluetoothHeadset#STATE_AUDIO_CONNECTING}, or {@link
     *     BluetoothHeadset#STATE_AUDIO_CONNECTED}
     */
    public int getAudioState() {
        HeadsetStateBase state = mCurrentState;
        if (state == null) {
            return BluetoothHeadset.STATE_AUDIO_DISCONNECTED;
        }
        return state.getAudioStateInt();
    }

    public long getConnectingTimestampMs() {
        return mConnectingTimestampMs;
    }

    /**
     * Set the silence mode status of this state machine
     *
     * @param silence true to enter silence mode, false on exit
     * @return true on success, false on error
     */
    boolean setSilenceDevice(boolean silence) {
        if (silence == mDeviceSilenced) {
            return false;
        }
        if (silence) {
            mSystemInterface
                    .getHeadsetPhoneState()
                    .listenForPhoneState(mDevice, PhoneStateListener.LISTEN_NONE);
        } else {
            updateAgIndicatorEnableState(mAgIndicatorEnableState);
        }
        mDeviceSilenced = silence;
        return true;
    }

    public boolean hasIncomingCall() {
        return mSystemInterface.isRinging();
    }

    public void silenceRinger() {
        if (mNativeInterface != null) {
            mNativeInterface.silenceRinger(mDevice);
        }
    }

    /*
     * Put the AT command, company ID, arguments, and device in an Intent and broadcast it.
     */
    @VisibleForTesting
    void broadcastVendorSpecificEventIntent(
            String command,
            int companyId,
            int commandType,
            Object[] arguments,
            BluetoothDevice device) {
        log("broadcastVendorSpecificEventIntent(" + command + ")");
        mAdapterService
                .getRemoteDevices()
                .handleVendorSpecificHeadsetEvent(
                        device, command, companyId, commandType, arguments);

        Intent intent = new Intent(BluetoothHeadset.ACTION_VENDOR_SPECIFIC_HEADSET_EVENT);
        intent.putExtra(BluetoothHeadset.EXTRA_VENDOR_SPECIFIC_HEADSET_EVENT_CMD, command);
        intent.putExtra(BluetoothHeadset.EXTRA_VENDOR_SPECIFIC_HEADSET_EVENT_CMD_TYPE, commandType);
        // assert: all elements of args are Serializable
        intent.putExtra(BluetoothHeadset.EXTRA_VENDOR_SPECIFIC_HEADSET_EVENT_ARGS, arguments);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        intent.addCategory(
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_COMPANY_ID_CATEGORY
                        + "."
                        + Integer.toString(companyId));
        mHeadsetService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    private void setAudioParameters() {
        AudioManager am = mSystemInterface.getAudioManager();
        if (mSystemInterface.isScoManagedByAudioEnabled()) {
            // TODO: to be removed once AHAL implements these
            // parameters based on AHAL communications
            Log.i(
                    TAG,
                    ("setAudioParameters for " + mDevice + ":")
                            + (" Name=" + getCurrentDeviceName())
                            + (" mHasSwbLc3Enabled=" + mHasSwbLc3Enabled)
                            + (" hasNrecEnabled=" + mHasNrecEnabled)
                            + (" hasWbsEnabled=" + mHasWbsEnabled));
            am.setParameters("bt_lc3_swb=" + (mHasSwbLc3Enabled ? "on" : "off"));
            am.setBluetoothHeadsetProperties(
                    getCurrentDeviceName(), mHasNrecEnabled, mHasWbsEnabled);
            return;
        }
        Log.i(
                TAG,
                ("setAudioParameters for " + mDevice + ":")
                        + (" Name=" + getCurrentDeviceName())
                        + (" hasNrecEnabled=" + mHasNrecEnabled)
                        + (" hasWbsEnabled=" + mHasWbsEnabled)
                        + (" hasSwbEnabled=" + mHasSwbLc3Enabled)
                        + (" hasAptXSwbEnabled=" + mHasSwbAptXEnabled));
        am.setParameters("bt_lc3_swb=" + (mHasSwbLc3Enabled ? "on" : "off"));
        if (mHeadsetService.isAptXSwbEnabled()) {
            /* AptX bt_swb: 0 -> on, 65535 -> off */
            am.setParameters("bt_swb=" + (mHasSwbAptXEnabled ? "0" : "65535"));
        }
        am.setBluetoothHeadsetProperties(getCurrentDeviceName(), mHasNrecEnabled, mHasWbsEnabled);
    }

    @VisibleForTesting
    String parseUnknownAt(String atString) {
        StringBuilder atCommand = new StringBuilder(atString.length());

        for (int i = 0; i < atString.length(); i++) {
            char c = atString.charAt(i);
            if (c == '"') {
                int j = atString.indexOf('"', i + 1); // search for closing "
                if (j == -1) { // unmatched ", insert one.
                    atCommand.append(atString.substring(i, atString.length()));
                    atCommand.append('"');
                    break;
                }
                String atSubString = atString.substring(i, j + 1);
                atCommand.append(atSubString);
                i = j;
            } else if (c != ' ') {
                atCommand.append(Character.toUpperCase(c));
            }
        }
        return atCommand.toString();
    }

    @VisibleForTesting
    int getAtCommandType(String atCommand) {
        int commandType = AtPhonebook.TYPE_UNKNOWN;
        String atString = null;
        atCommand = atCommand.trim();
        if (atCommand.length() > 5) {
            atString = atCommand.substring(5);
            if (atString.startsWith("?")) { // Read
                commandType = AtPhonebook.TYPE_READ;
            } else if (atString.startsWith("=?")) { // Test
                commandType = AtPhonebook.TYPE_TEST;
            } else if (atString.startsWith("=")) { // Set
                commandType = AtPhonebook.TYPE_SET;
            } else {
                commandType = AtPhonebook.TYPE_UNKNOWN;
            }
        }
        return commandType;
    }

    private void processDialCall(String number) {
        String dialNumber;
        if (mHeadsetService.hasDeviceInitiatedDialingOut()) {
            Log.w(TAG, "processDialCall, already dialling");
            mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            return;
        }
        if ((number == null) || (number.length() == 0)) {
            dialNumber = mPhonebook.getLastDialledNumber();
            if (dialNumber == null) {
                Log.w(TAG, "processDialCall, last dial number null");
                mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
                return;
            }
        } else if (number.charAt(0) == '>') {
            // Yuck - memory dialling requested.
            // Just dial last number for now
            if (number.startsWith(">9999")) { // for PTS test
                Log.w(TAG, "Number is too big");
                mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
                return;
            }
            log("processDialCall, memory dial do last dial for now");
            dialNumber = mPhonebook.getLastDialledNumber();
            if (dialNumber == null) {
                Log.w(TAG, "processDialCall, last dial number null");
                mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
                return;
            }
        } else {
            // Remove trailing ';'
            if (number.charAt(number.length() - 1) == ';') {
                number = number.substring(0, number.length() - 1);
            }
            dialNumber = Util.formatPhoneNumber(number);
        }
        if (!mHeadsetService.dialOutgoingCall(mDevice, dialNumber)) {
            Log.w(TAG, "processDialCall, failed to dial in service");
            mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            return;
        }
        mNeedDialingOutReply = true;
    }

    private void processVrEvent(int state) {
        if (state == HeadsetHalConstants.VR_STATE_STARTED) {
            if (!mHeadsetService.startVoiceRecognitionByHeadset(mDevice)) {
                mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            }
        } else if (state == HeadsetHalConstants.VR_STATE_STOPPED) {
            if (mHeadsetService.stopVoiceRecognitionByHeadset(mDevice)) {
                mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_OK, 0);
            } else {
                mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            }
        } else {
            mNativeInterface.atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
        }
    }

    @VisibleForTesting
    void processVolumeEvent(int volumeType, int volume) {
        // Only current active device can change SCO volume
        if (!mDevice.equals(mHeadsetService.getActiveDevice())) {
            Log.w(TAG, "processVolumeEvent, ignored because " + mDevice + " is not active");
            return;
        }
        if (volumeType == HeadsetHalConstants.VOLUME_TYPE_SPK) {
            mSpeakerVolume = volume;
            boolean showVolume = SystemProperties.getBoolean(HFP_VOLUME_CONTROL_ENABLED, true);
            int flag = showVolume && (mCurrentState == mAudioOn) ? AudioManager.FLAG_SHOW_UI : 0;
            flag |= FLAG_ABSOLUTE_VOLUME;
            int volStream =
                    android.media.audio.Flags.deprecateStreamBtSco()
                            ? AudioManager.STREAM_VOICE_CALL
                            : AudioManager.STREAM_BLUETOOTH_SCO;
            int currentVol = mSystemInterface.getAudioManager().getStreamVolume(volStream);
            Log.d(TAG, "Modifying speaker volume: " + volume + " currVol: " + currentVol);
            if (Flags.ignoreVolumeDifferencesMultipleStreams()) {
                if (volume == currentVol) {
                    // Don't show UI if the proposed volume is the current volume
                    if ((flag & AudioManager.FLAG_SHOW_UI) != 0) flag ^= AudioManager.FLAG_SHOW_UI;
                }
                log("Setting stream volume " + volume);
                mSystemInterface.getAudioManager().setStreamVolume(volStream, volume, flag);
            } else {
                if (volume != currentVol) {
                    log("Setting stream volume " + volume);
                    mSystemInterface.getAudioManager().setStreamVolume(volStream, volume, flag);
                }
            }
        } else if (volumeType == HeadsetHalConstants.VOLUME_TYPE_MIC) {
            if (Flags.microphoneMuteGainRetain()) {
                if (volume != MIC_MUTE) {
                    mMicVolume = volume;
                }
                Log.i(TAG, "Event: Mic status: " + volume);
                mSystemInterface.getAudioManager().setMicrophoneMute(volume == MIC_MUTE);

            } else {
                if (mMicVolume != volume) {
                    mMicVolume = volume;
                    Log.i(TAG, "Event: Mic status: " + mMicVolume);
                    mSystemInterface.getAudioManager().setMicrophoneMute(mMicVolume == MIC_MUTE);
                }
            }
        } else {
            Log.e(TAG, "Bad volume type: " + volumeType);
        }
    }

    private void processNoiseReductionEvent(boolean enable) {
        Log.v(TAG, "processNoiseReductionEvent: " + mHasNrecEnabled + " -> " + enable);
        mHasNrecEnabled = enable;
        if (getAudioState() == BluetoothHeadset.STATE_AUDIO_CONNECTED) {
            setAudioParameters();
        }
    }

    private void processWBSEvent(int wbsConfig) {
        boolean prevWbs = mHasWbsEnabled;
        switch (wbsConfig) {
            case HeadsetHalConstants.BTHF_WBS_YES -> {
                mHasWbsEnabled = true;
                if (mHeadsetService.isAptXSwbEnabled()) {
                    mHasSwbAptXEnabled = false;
                }
            }
            case HeadsetHalConstants.BTHF_WBS_NO, HeadsetHalConstants.BTHF_WBS_NONE ->
                    mHasWbsEnabled = false;
            default -> {
                Log.e(TAG, "processWBSEvent: unknown wbsConfig " + wbsConfig);
                return;
            }
        }
        Log.v(TAG, "processWBSEvent: " + prevWbs + " -> " + mHasWbsEnabled);
    }

    private void processSWBEvent(int swbCodec, int swbConfig) {
        boolean prevSwbLc3 = mHasSwbLc3Enabled;
        boolean prevSwbAptx = mHasSwbAptXEnabled;
        boolean success = true;

        switch (swbConfig) {
            case HeadsetHalConstants.BTHF_SWB_YES -> {
                switch (swbCodec) {
                    case HeadsetHalConstants.BTHF_SWB_CODEC_LC3 -> {
                        mHasSwbLc3Enabled = true;
                        mHasWbsEnabled = false;
                        mHasSwbAptXEnabled = false;
                    }
                    case HeadsetHalConstants.BTHF_SWB_CODEC_VENDOR_APTX -> {
                        mHasSwbLc3Enabled = false;
                        mHasWbsEnabled = false;
                        mHasSwbAptXEnabled = true;
                    }
                    default -> success = false;
                }
            }
            case HeadsetHalConstants.BTHF_SWB_NO, HeadsetHalConstants.BTHF_SWB_NONE -> {
                mHasSwbLc3Enabled = false;
                mHasSwbAptXEnabled = false;
            }
            default -> success = false;
        }

        if (!success) {
            Log.e(
                    TAG,
                    ("processSWBEvent failed: swbCodec: " + swbCodec)
                            + (" swb_config: " + swbConfig));
            return;
        }

        Log.v(
                TAG,
                "processSWBEvent LC3 SWB config: "
                        + prevSwbLc3
                        + " -> "
                        + mHasSwbLc3Enabled
                        + " AptX SWB config: "
                        + prevSwbAptx
                        + " -> "
                        + mHasSwbAptXEnabled);
    }

    @VisibleForTesting
    void processAtChld(int chld, BluetoothDevice device) {
        if (mSystemInterface.processChld(mHeadsetService, chld)) {
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_OK, 0);
        } else {
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
        }
    }

    @VisibleForTesting
    void processSubscriberNumberRequest(BluetoothDevice device) {
        String number = mSystemInterface.getSubscriberNumber();
        if (number != null) {
            mNativeInterface.atResponseString(
                    device,
                    "+CNUM: ,\"" + number + "\"," + PhoneNumberUtils.toaFromString(number) + ",,4");
        } else {
            Log.e(TAG, "getSubscriberNumber returns null, no subscriber number can reply");
        }

        // Based on spec, if subscriber number is empty, we should still return OK response.
        mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_OK, 0);
    }

    private void processAtCind(BluetoothDevice device) {
        logi("processAtCind: for device=" + device);
        final HeadsetPhoneState phoneState = mSystemInterface.getHeadsetPhoneState();
        int call, callSetup;
        int service = phoneState.getCindService(), signal = phoneState.getCindSignal();

        /* Handsfree carkits expect that +CIND is properly responded to
        Hence we ensure that a proper response is sent
        for the virtual call too.*/
        if (mHeadsetService.isVirtualCallStarted()) {
            call = 1;
            callSetup = 0;
        } else {
            // regular phone call
            call = phoneState.getNumActiveCall();
            callSetup = phoneState.getNumHeldCall();
        }

        // During Wi-Fi call, a regular call in progress while no network service,
        // pretend service availability and signal strength.
        boolean isCallOngoing =
                (phoneState.getNumActiveCall() > 0)
                        || (phoneState.getNumHeldCall() > 0)
                        || phoneState.getCallState() == HeadsetHalConstants.CALL_STATE_ALERTING
                        || phoneState.getCallState() == HeadsetHalConstants.CALL_STATE_DIALING
                        || phoneState.getCallState() == HeadsetHalConstants.CALL_STATE_INCOMING;
        if ((isCallOngoing
                && (!mHeadsetService.isVirtualCallStarted())
                && (phoneState.getCindService()
                        == HeadsetHalConstants.NETWORK_STATE_NOT_AVAILABLE))) {
            logi(
                    "processAtCind: If regular call is in progress/active/held while no network"
                            + " during BT-ON, pretend service availability and signal strength");
            service = HeadsetHalConstants.NETWORK_STATE_AVAILABLE;
            signal = 3; // use a non-zero signal strength
        } else {
            service = phoneState.getCindService();
            signal = phoneState.getCindSignal();
        }

        mNativeInterface.cindResponse(
                device,
                service,
                call,
                callSetup,
                phoneState.getCallState(),
                signal,
                phoneState.getCindRoam(),
                phoneState.getCindBatteryCharge());
    }

    @VisibleForTesting
    void processAtCops(BluetoothDevice device) {
        // Get operator name suggested by Telephony
        String operatorName = null;
        ServiceState serviceState = mSystemInterface.getHeadsetPhoneState().getServiceState();
        if (serviceState != null) {
            operatorName = serviceState.getOperatorAlphaLong();
            if (TextUtils.isEmpty(operatorName)) {
                operatorName = serviceState.getOperatorAlphaShort();
            }
        }
        if (mSystemInterface.isInCall() || TextUtils.isEmpty(operatorName)) {
            // Get operator name suggested by Telecom
            operatorName = mSystemInterface.getNetworkOperator();
        }
        if (operatorName == null) {
            operatorName = "";
        }
        // HFP spec limits network operator to 16 characters
        operatorName = Text.truncateUtf8String(operatorName, 16);
        mNativeInterface.copsResponse(device, operatorName);
    }

    @VisibleForTesting
    void processAtClcc(BluetoothDevice device) {
        if (mHeadsetService.isVirtualCallStarted()) {
            // In virtual call, send our phone number instead of remote phone number
            String phoneNumber = mSystemInterface.getSubscriberNumber();
            if (phoneNumber == null) {
                phoneNumber = "";
            }
            int type = PhoneNumberUtils.toaFromString(phoneNumber);
            mNativeInterface.clccResponse(device, 1, 0, 0, 0, false, phoneNumber, type);
            mNativeInterface.clccResponse(device, 0, 0, 0, 0, false, "", 0);
        } else if (hasMessages(CLCC_RSP_AFTER_VOIP_CALL_END)) {
            // This is an interop fix to send CLCC responses as few devices expect
            // empty CLCC response after the VOIP call is terminated
            Log.w(TAG, "processAtClcc: send OK response as VOIP call ended just now");
            mNativeInterface.clccResponse(device, 0, 0, 0, 0, false, "", 0);
            removeMessages(CLCC_RSP_AFTER_VOIP_CALL_END);
        } else {
            // In Telecom call, ask Telecom to send send remote phone number
            if (!mSystemInterface.listCurrentCalls(mHeadsetService)) {
                Log.e(TAG, "processAtClcc: failed to list current calls for " + device);
                mNativeInterface.clccResponse(device, 0, 0, 0, 0, false, "", 0);
            } else {
                sendMessageDelayed(CLCC_RSP_TIMEOUT, device, CLCC_RSP_TIMEOUT_MS);
            }
        }
    }

    @VisibleForTesting
    void processAtCscs(String atString, int type, BluetoothDevice device) {
        log("processAtCscs - atString = " + atString);
        if (mPhonebook != null) {
            mPhonebook.handleCscsCommand(atString, type, device);
        } else {
            Log.e(TAG, "Phonebook handle null for At+CSCS");
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
        }
    }

    @VisibleForTesting
    void processAtCpbs(String atString, int type, BluetoothDevice device) {
        log("processAtCpbs - atString = " + atString);
        if (mPhonebook != null) {
            mPhonebook.handleCpbsCommand(atString, type, device);
        } else {
            Log.e(TAG, "Phonebook handle null for At+CPBS");
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
        }
    }

    @VisibleForTesting
    void processAtCpbr(String atString, int type, BluetoothDevice device) {
        log("processAtCpbr - atString = " + atString);
        if (mPhonebook != null) {
            mPhonebook.handleCpbrCommand(atString, type, device);
        } else {
            Log.e(TAG, "Phonebook handle null for At+CPBR");
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
        }
    }

    /** Find a character ch, ignoring quoted sections. Return input.length() if not found. */
    @VisibleForTesting
    static int findChar(char ch, String input, int fromIndex) {
        for (int i = fromIndex; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '"') {
                i = input.indexOf('"', i + 1);
                if (i == -1) {
                    return input.length();
                }
            } else if (c == ch) {
                return i;
            }
        }
        return input.length();
    }

    /**
     * Break an argument string into individual arguments (comma delimited). Integer arguments are
     * turned into Integer objects. Otherwise a String object is used.
     */
    @VisibleForTesting
    static Object[] generateArgs(String input) {
        int i = 0;
        int j;
        ArrayList<Object> out = new ArrayList<>();
        while (i <= input.length()) {
            j = findChar(',', input, i);

            String arg = input.substring(i, j);
            try {
                out.add(Integer.valueOf(arg));
            } catch (NumberFormatException e) {
                out.add(arg);
            }

            i = j + 1; // move past comma
        }
        return out.toArray();
    }

    /**
     * Process vendor specific AT commands
     *
     * @param atString AT command after the "AT+" prefix
     * @param device Remote device that has sent this command
     */
    @VisibleForTesting
    void processVendorSpecificAt(String atString, BluetoothDevice device) {
        log("processVendorSpecificAt - atString = " + atString);

        // Currently we accept only SET type commands, except the 4 AT commands
        // which requests the device's information: +CGMI, +CGMM, +CGMR and +CGSN, which we
        // responds to right away without any further processing.
        boolean isIopInfoRequestAt = true;
        switch (atString) {
            case BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGMI -> processAtCgmi(device);
            case BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGMM -> processAtCgmm(device);
            case BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGMR -> processAtCgmr(device);
            case BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_CGSN -> processAtCgsn(device);
            default -> isIopInfoRequestAt = false;
        }
        if (isIopInfoRequestAt) {
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_OK, 0);
            return;
        }

        // Check if the command is a SET type command.
        int indexOfEqual = atString.indexOf("=");
        if (indexOfEqual == -1) {
            Log.w(TAG, "processVendorSpecificAt: command type error in " + atString);
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            return;
        }

        String command = atString.substring(0, indexOfEqual);
        Integer companyId = VENDOR_SPECIFIC_AT_COMMAND_COMPANY_ID.get(command);
        if (companyId == null) {
            Log.i(TAG, "processVendorSpecificAt: unsupported command: " + atString);
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            return;
        }

        String arg = atString.substring(indexOfEqual + 1);
        if (arg.startsWith("?")) {
            Log.w(TAG, "processVendorSpecificAt: command type error in " + atString);
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
            return;
        }

        Object[] args = generateArgs(arg);
        if (command.equals(BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_XAPL)) {
            processAtXapl(args, device);
        }
        broadcastVendorSpecificEventIntent(
                command, companyId, BluetoothHeadset.AT_CMD_TYPE_SET, args, device);
        mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_OK, 0);
    }

    /**
     * Look for Android specific AT command starts with AT+ANDROID and try to process it
     *
     * @param atString AT command in string
     * @param device Remote device that has sent this command
     * @return true if the command is processed, false if not.
     */
    @VisibleForTesting
    boolean checkAndProcessAndroidAt(String atString, BluetoothDevice device) {
        log("checkAndProcessAndroidAt - atString = " + atString);

        if (atString.equals("+ANDROID=?")) {
            // feature request type command
            processAndroidAtFeatureRequest(device);
            mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_OK, 0);
            return true;
        } else if (atString.startsWith("+ANDROID=")) {
            // set type command
            int equalIndex = atString.indexOf("=");
            String arg = atString.substring(equalIndex + 1);

            if (arg.isEmpty()) {
                Log.w(TAG, "Android AT command is empty");
                return false;
            }

            Object[] args = generateArgs(arg);

            if (!(args[0] instanceof String)) {
                Log.w(TAG, "Incorrect type of Android AT command!");
                mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
                return true;
            }

            String type = (String) args[0];

            if (type.equals(BluetoothSinkAudioPolicy.HFP_SET_SINK_AUDIO_POLICY_ID)) {
                Log.d(TAG, "Processing command: " + atString);
                if (processAndroidAtSinkAudioPolicy(args, device)) {
                    mNativeInterface.atResponseCode(device, HeadsetHalConstants.AT_RESPONSE_OK, 0);
                    if (getHfpCallAudioPolicy().getActiveDevicePolicyAfterConnection()
                                    == BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED
                            && mDevice.equals(mHeadsetService.getActiveDevice())) {
                        Log.d(
                                TAG,
                                "Remove the active device because the active device policy after"
                                        + " connection is not allowed");
                        mHeadsetService.setActiveDevice(null);
                    }
                } else {
                    Log.w(TAG, "Invalid SinkAudioPolicy parameters!");
                    mNativeInterface.atResponseCode(
                            device, HeadsetHalConstants.AT_RESPONSE_ERROR, 0);
                }
                return true;
            } else {
                Log.w(TAG, "Undefined Android command type: " + type);
                return false;
            }
        }

        Log.w(TAG, "Unhandled +ANDROID command: " + atString);
        return false;
    }

    private void processAndroidAtFeatureRequest(BluetoothDevice device) {
        /*
            replying with +ANDROID: (<feature1>, <feature2>, ...)
            currently we only support one type of feature: SINKAUDIOPOLICY
        */
        mNativeInterface.atResponseString(
                device,
                BluetoothHeadset.VENDOR_RESULT_CODE_COMMAND_ANDROID
                        + ": ("
                        + BluetoothSinkAudioPolicy.HFP_SET_SINK_AUDIO_POLICY_ID
                        + ")");
    }

    /**
     * Process AT+ANDROID=SINKAUDIOPOLICY AT command
     *
     * @param args command arguments after the equal sign
     * @param device Remote device that has sent this command
     * @return true on success, false on error
     */
    @VisibleForTesting
    boolean processAndroidAtSinkAudioPolicy(Object[] args, BluetoothDevice device) {
        if (args.length != 4) {
            Log.e(
                    TAG,
                    "processAndroidAtSinkAudioPolicy() args length must be 4: "
                            + String.valueOf(args.length));
            return false;
        }
        if (!(args[1] instanceof Integer)
                || !(args[2] instanceof Integer)
                || !(args[3] instanceof Integer)) {
            Log.e(TAG, "processAndroidAtSinkAudioPolicy() argument types not matched");
            return false;
        }

        if (!mDevice.equals(device)) {
            Log.e(
                    TAG,
                    "processAndroidAtSinkAudioPolicy(): argument device "
                            + device
                            + " doesn't match mDevice "
                            + mDevice);
            return false;
        }

        int callEstablishPolicy = (Integer) args[1];
        int connectingTimePolicy = (Integer) args[2];
        int inbandPolicy = (Integer) args[3];

        setHfpCallAudioPolicy(
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(callEstablishPolicy)
                        .setActiveDevicePolicyAfterConnection(connectingTimePolicy)
                        .setInBandRingtonePolicy(inbandPolicy)
                        .build());
        return true;
    }

    private void setHfpCallAudioPolicy(BluetoothSinkAudioPolicy policies) {
        mHsClientAudioPolicy = policies;
        mStorage.setAudioPolicyMetadata(mDevice, policies);
    }

    /** get the audio policy of the client device */
    public BluetoothSinkAudioPolicy getHfpCallAudioPolicy() {
        return mHsClientAudioPolicy;
    }

    private void sendScoConnectionFailureToAudio(int reason, BluetoothDevice device) {
        if (!SdkLevel.isAtLeastC()) return;
        if (reason == 0 /* NO_FAILURE */) return;
        switch (reason) {
            case AudioManager.HFP_AUDIO_DISCONNECT_CODEC_NEGOTIATION_FAILED,
                    AudioManager.HFP_AUDIO_DISCONNECT_REMOTE_INITIATED,
                    AudioManager.HFP_AUDIO_DISCONNECT_PRECONDITION_FAILED,
                    AudioManager.HFP_AUDIO_DISCONNECT_INTERNAL_ERROR -> {
                Log.d(TAG, "Logging SCO connection failure: " + reason);
                mSystemInterface
                        .getAudioManager()
                        .handleBluetoothHfpAudioDisconnected(device, reason);
                mHeadsetService.cleanUpAfterScoDisconnection(device);
            }
            default -> {
                Log.w(TAG, "Received unknown reason: " + reason);
            }
        }
    }

    /**
     * Process AT+XAPL AT command
     *
     * @param args command arguments after the equal sign
     * @param device Remote device that has sent this command
     */
    @VisibleForTesting
    void processAtXapl(Object[] args, BluetoothDevice device) {
        if (args.length != 2) {
            Log.w(TAG, "processAtXapl() args length must be 2: " + String.valueOf(args.length));
            return;
        }
        if (!(args[0] instanceof String) || !(args[1] instanceof Integer)) {
            Log.w(TAG, "processAtXapl() argument types not match");
            return;
        }
        String[] deviceInfo = ((String) args[0]).split("-");
        if (deviceInfo.length != 3) {
            Log.w(TAG, "processAtXapl() deviceInfo length " + deviceInfo.length + " is wrong");
            return;
        }
        String vendorId = deviceInfo[0];
        String productId = deviceInfo[1];
        String version = deviceInfo[2];
        String[] macAddress = device.getAddress().split(":");
        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_DEVICE_INFO_REPORTED,
                mAdapterService.obfuscateAddress(device),
                BluetoothProtoEnums.DEVICE_INFO_INTERNAL,
                BluetoothHeadset.VENDOR_SPECIFIC_HEADSET_EVENT_XAPL,
                vendorId,
                productId,
                version,
                null,
                mAdapterService.getMetricId(device),
                device.getAddressType(),
                Integer.parseInt(macAddress[0], 16),
                Integer.parseInt(macAddress[1], 16),
                Integer.parseInt(macAddress[2], 16));
        // feature = 2 indicates that we support battery level reporting only
        mNativeInterface.atResponseString(device, "+XAPL=iPhone," + String.valueOf(2));
    }

    /**
     * Process AT+CGMI AT command
     *
     * @param device Remote device that has sent this command
     */
    @VisibleForTesting
    void processAtCgmi(BluetoothDevice device) {
        mNativeInterface.atResponseString(device, Build.MANUFACTURER);
    }

    /**
     * Process AT+CGMM AT command
     *
     * @param device Remote device that has sent this command
     */
    @VisibleForTesting
    void processAtCgmm(BluetoothDevice device) {
        mNativeInterface.atResponseString(device, Build.MODEL);
    }

    /**
     * Process AT+CGMR AT command
     *
     * @param device Remote device that has sent this command
     */
    @VisibleForTesting
    void processAtCgmr(BluetoothDevice device) {
        mNativeInterface.atResponseString(
                device, Build.VERSION.RELEASE + " (" + Build.VERSION.INCREMENTAL + ")");
    }

    /**
     * Process AT+CGSN AT command
     *
     * @param device Remote device that has sent this command
     */
    @VisibleForTesting
    void processAtCgsn(BluetoothDevice device) {
        mNativeInterface.atResponseString(device, Build.getSerial());
    }

    @VisibleForTesting
    void processUnknownAt(String atString, BluetoothDevice device) {
        if (device == null) {
            Log.w(TAG, "processUnknownAt device is null");
            return;
        }
        log("processUnknownAt - atString = " + atString);
        String atCommand = parseUnknownAt(atString);
        int commandType = getAtCommandType(atCommand);
        if (atCommand.startsWith("+CSCS")) {
            processAtCscs(atCommand.substring(5), commandType, device);
        } else if (atCommand.startsWith("+CPBS")) {
            processAtCpbs(atCommand.substring(5), commandType, device);
        } else if (atCommand.startsWith("+CPBR")) {
            processAtCpbr(atCommand.substring(5), commandType, device);
        } else if (atCommand.startsWith("+ANDROID")
                && checkAndProcessAndroidAt(atCommand, device)) {
            // Do nothing
        } else {
            processVendorSpecificAt(atCommand, device);
        }
    }

    // HSP +CKPD command
    private void processKeyPressed(BluetoothDevice device) {
        if (mSystemInterface.isRinging()) {
            mSystemInterface.answerCall(device);
        } else if (mSystemInterface.isInCall()) {
            if (getAudioState() == BluetoothHeadset.STATE_AUDIO_DISCONNECTED) {
                // Should connect audio as well
                if (!mHeadsetService.setActiveDevice(mDevice)) {
                    Log.w(TAG, "processKeyPressed, failed to set active device to " + mDevice);
                }
            } else {
                mSystemInterface.hangupCall(device);
            }
        } else if (getAudioState() != BluetoothHeadset.STATE_AUDIO_DISCONNECTED) {
            if (!mNativeInterface.disconnectAudio(mDevice)) {
                Log.w(TAG, "processKeyPressed, failed to disconnect audio from " + mDevice);
            }
        } else {
            // We have already replied OK to this HSP command, no feedback is needed
            if (mHeadsetService.hasDeviceInitiatedDialingOut()) {
                Log.w(TAG, "processKeyPressed, already dialling");
                return;
            }
            String dialNumber = mPhonebook.getLastDialledNumber();
            if (dialNumber == null) {
                Log.w(TAG, "processKeyPressed, last dial number null");
                return;
            }
            if (!mHeadsetService.dialOutgoingCall(mDevice, dialNumber)) {
                Log.w(TAG, "processKeyPressed, failed to call in service");
                return;
            }
        }
    }

    /**
     * Send HF indicator value changed intent
     *
     * @param device Device whose HF indicator value has changed
     * @param indId Indicator ID [0-65535]
     * @param indValue Indicator Value [0-65535], -1 means invalid but indId is supported
     */
    private void sendIndicatorIntent(BluetoothDevice device, int indId, int indValue) {
        mAdapterService.getRemoteDevices().handleHfIndicatorValueChanged(device, indId, indValue);
        Intent intent = new Intent(BluetoothHeadset.ACTION_HF_INDICATORS_VALUE_CHANGED);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        intent.putExtra(BluetoothHeadset.EXTRA_HF_INDICATORS_IND_ID, indId);
        intent.putExtra(BluetoothHeadset.EXTRA_HF_INDICATORS_IND_VALUE, indValue);
        mHeadsetService.sendBroadcast(intent, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
    }

    private void processAtBind(String atString, BluetoothDevice device) {
        log("processAtBind: " + atString);

        for (String id : atString.split(",")) {
            int indId;

            try {
                indId = Integer.parseInt(id);
            } catch (NumberFormatException e) {
                Log.e(TAG, Log.getStackTraceString(new Throwable()));
                continue;
            }

            switch (indId) {
                case HeadsetHalConstants.HF_INDICATOR_ENHANCED_DRIVER_SAFETY -> {
                    log("Send Broadcast intent for the Enhanced Driver Safety indicator.");
                    sendIndicatorIntent(device, indId, -1);
                }
                case HeadsetHalConstants.HF_INDICATOR_BATTERY_LEVEL_STATUS -> {
                    if (Flags.enableBatteryLevelUpdateOnlyThroughHfIndicator()) {
                        mAdapterService
                                .getRemoteDevices()
                                .handleHfIndicatorStatus(device, indId, true);
                    }
                    log("Send Broadcast intent for the Battery Level indicator.");
                    sendIndicatorIntent(device, indId, -1);
                }
                default -> log("Invalid HF Indicator Received");
            }
        }
    }

    @VisibleForTesting
    void processAtBiev(int indId, int indValue, BluetoothDevice device) {
        log("processAtBiev: ind_id=" + indId + ", ind_value=" + indValue);
        sendIndicatorIntent(device, indId, indValue);
    }

    @VisibleForTesting
    void processSendClccResponse(HeadsetClccResponse clcc) {
        if (!hasMessages(CLCC_RSP_TIMEOUT)) {
            return;
        }
        if (!mHasRfcommConnectionCompleted) {
            log("rfcomm not completed, not sending clcc response");
            return;
        }
        if (clcc.mIndex == 0) {
            removeMessages(CLCC_RSP_TIMEOUT);
        }
        mNativeInterface.clccResponse(
                mDevice,
                clcc.mIndex,
                clcc.mDirection,
                clcc.mStatus,
                clcc.mMode,
                clcc.mMpty,
                clcc.mNumber,
                clcc.mType);
    }

    @VisibleForTesting
    void processSendVendorSpecificResultCode(HeadsetVendorSpecificResultCode resultCode) {
        String stringToSend = resultCode.mCommand + ": ";
        if (resultCode.mArg != null) {
            stringToSend = stringToSend + resultCode.mArg;
        }
        mNativeInterface.atResponseString(resultCode.mDevice, stringToSend);
    }

    private String getCurrentDeviceName() {
        String deviceName = mAdapterService.getRemoteName(mDevice);
        if (deviceName == null) {
            return "<unknown>";
        }
        return deviceName;
    }

    private void updateAgIndicatorEnableState(
            HeadsetAgIndicatorEnableState agIndicatorEnableState) {
        if (!mDeviceSilenced && Objects.equals(mAgIndicatorEnableState, agIndicatorEnableState)) {
            Log.i(
                    TAG,
                    "updateAgIndicatorEnableState, no change in indicator state "
                            + mAgIndicatorEnableState);
            return;
        }
        mAgIndicatorEnableState = agIndicatorEnableState;
        int events = PhoneStateListener.LISTEN_NONE;
        if (mAgIndicatorEnableState != null
                && (mAgIndicatorEnableState.service || mAgIndicatorEnableState.roam)) {
            events |= PhoneStateListener.LISTEN_SERVICE_STATE;
        }
        if (mAgIndicatorEnableState != null && mAgIndicatorEnableState.signal) {
            events |= PhoneStateListener.LISTEN_SIGNAL_STRENGTHS;
        }
        mSystemInterface.getHeadsetPhoneState().listenForPhoneState(mDevice, events);
    }

    boolean isDeviceDenylistedForDelayingCLCCRespAfterVOIPCall() {
        var feature = InteropUtil.InteropFeature.INTEROP_HFP_SEND_OK_FOR_CLCC_AFTER_VOIP_CALL_END;
        var matched = mAdapterService.interopMatchDevice(feature, mDevice);
        Log.v(TAG, "INTEROP_HFP_SEND_OK_FOR_CLCC_AFTER_VOIP_CALL_END: matched=" + matched);
        return matched;
    }

    @Override
    protected void log(String msg) {
        super.log(msg);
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
                .append(", obj=");
        if (msg.obj instanceof HeadsetMessageObject) {
            HeadsetMessageObject object = (HeadsetMessageObject) msg.obj;
            object.buildString(builder);
        } else {
            builder.append(msg.obj);
        }
        return builder.toString();
    }

    @VisibleForTesting
    void handleAccessPermissionResult(Intent intent) {
        log("handleAccessPermissionResult");
        BluetoothDevice device = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
        if (!mPhonebook.getCheckingAccessPermission()) {
            return;
        }
        int atCommandResult = 0;
        int atCommandErrorCode = 0;
        // HeadsetBase headset = mHandsfree.getHeadset();
        // ASSERT: (headset != null) && headSet.isConnected()
        // REASON: mCheckingAccessPermission is true, otherwise resetAtState
        // has set mCheckingAccessPermission to false
        if (intent.getAction().equals(BluetoothDevice.ACTION_CONNECTION_ACCESS_REPLY)) {
            if (intent.getIntExtra(
                            BluetoothDevice.EXTRA_CONNECTION_ACCESS_RESULT,
                            BluetoothDevice.CONNECTION_ACCESS_NO)
                    == BluetoothDevice.CONNECTION_ACCESS_YES) {
                if (intent.getBooleanExtra(BluetoothDevice.EXTRA_ALWAYS_ALLOWED, false)) {
                    mAdapterService.setPhonebookAccessPermission(device, ACCESS_ALLOWED);
                }
                atCommandResult = mPhonebook.processCpbrCommand(device);
            } else {
                if (intent.getBooleanExtra(BluetoothDevice.EXTRA_ALWAYS_ALLOWED, false)) {
                    mAdapterService.setPhonebookAccessPermission(device, ACCESS_REJECTED);
                }
            }
        }
        mPhonebook.setCpbrIndex(-1);
        mPhonebook.setCheckingAccessPermission(false);
        if (atCommandResult >= 0) {
            mNativeInterface.atResponseCode(device, atCommandResult, atCommandErrorCode);
        } else {
            log("handleAccessPermissionResult - RESULT_NONE");
        }
    }

    /**
     * Get the codec type of the connected device. The codec type can only be obtained after being
     * hfp connected and the codec negotiation process is completed.
     */
    public int getCodecType() {
        if (mCurrentState == null) {
            return BluetoothHeadset.CODEC_TYPE_UNSUPPORTED;
        }
        if (mCurrentState == mConnected
                || mCurrentState == mAudioConnecting
                || mCurrentState == mAudioDisconnecting
                || mCurrentState == mAudioOn) {
            if (mHasSwbLc3Enabled) {
                return BluetoothHeadset.CODEC_TYPE_LC3_SWB;
            } else if (mHasWbsEnabled) {
                return BluetoothHeadset.CODEC_TYPE_MSBC;
            } else if (mHasSwbAptXEnabled) {
                return BluetoothHeadset.CODEC_TYPE_VENDOR_SPECIFIC;
            } else {
                return BluetoothHeadset.CODEC_TYPE_CVSD;
            }
        }
        return BluetoothHeadset.CODEC_TYPE_UNSUPPORTED;
    }

    // Convert AG status codes defined in `bta/include/bta_ag_api.h` to BluetoothStatusCodes values.
    // TODO: migrate the values to AIDL constants to avoid hardcoded values.
    private static int reasonToBluetoothStatusCode(int reason) {
        return switch (reason) {
            case /* BTA_AG_SUCCESS */ 0 -> BluetoothStatusCodes.SUCCESS;
            case /* BTA_AG_FAIL_SDP */ 1 -> BluetoothStatusCodes.ERROR_SDP_DISCOVERY_FAILED;
            case /* BTA_AG_FAIL_RFCOMM */ 2 -> BluetoothStatusCodes.ERROR_RFCOMM_CONNECTION_FAILED;
            case /* BTA_AG_FAIL_RESOURCES */ 3 -> BluetoothStatusCodes.ERROR_INSUFFICIENT_RESOURCES;
            default -> BluetoothStatusCodes.ERROR_UNKNOWN;
        };
    }

    private static int getConnectionStateFromAudioState(int audioState) {
        return switch (audioState) {
            case BluetoothHeadset.STATE_AUDIO_CONNECTED -> BluetoothAdapter.STATE_CONNECTED;
            case BluetoothHeadset.STATE_AUDIO_CONNECTING -> BluetoothAdapter.STATE_CONNECTING;
            case BluetoothHeadset.STATE_AUDIO_DISCONNECTED -> BluetoothAdapter.STATE_DISCONNECTED;
            default -> BluetoothAdapter.STATE_DISCONNECTED;
        };
    }

    private static String getMessageName(int what) {
        return switch (what) {
            case CONNECT -> "CONNECT";
            case DISCONNECT -> "DISCONNECT";
            case CONNECT_AUDIO -> "CONNECT_AUDIO";
            case DISCONNECT_AUDIO -> "DISCONNECT_AUDIO";
            case VOICE_RECOGNITION_START -> "VOICE_RECOGNITION_START";
            case VOICE_RECOGNITION_STOP -> "VOICE_RECOGNITION_STOP";
            case INTENT_SCO_VOLUME_CHANGED -> "INTENT_SCO_VOLUME_CHANGED";
            case INTENT_CONNECTION_ACCESS_REPLY -> "INTENT_CONNECTION_ACCESS_REPLY";
            case CALL_STATE_CHANGED -> "CALL_STATE_CHANGED";
            case DEVICE_STATE_CHANGED -> "DEVICE_STATE_CHANGED";
            case SEND_CLCC_RESPONSE -> "SEND_CLCC_RESPONSE";
            case SEND_VENDOR_SPECIFIC_RESULT_CODE -> "SEND_VENDOR_SPECIFIC_RESULT_CODE";
            case STACK_EVENT -> "STACK_EVENT";
            case VOICE_RECOGNITION_RESULT -> "VOICE_RECOGNITION_RESULT";
            case DIALING_OUT_RESULT -> "DIALING_OUT_RESULT";
            case CLCC_RSP_TIMEOUT -> "CLCC_RSP_TIMEOUT";
            case CONNECT_TIMEOUT -> "CONNECT_TIMEOUT";
            case SCO_VOLUME_CHANGED -> "SCO_VOLUME_CHANGED";
            case MICROPHONE_VOL_MUTE_CHANGED -> "MICROPHONE_VOL_MUTE_CHANGED";
            default -> "UNKNOWN(" + what + ")";
        };
    }

    private static void logHfpSessionMetric(BluetoothDevice device, int state) {
        MetricsLogger.getInstance()
                .logBluetoothEvent(
                        device,
                        BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__HFP_SESSION,
                        state,
                        0);
    }
}
