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

package com.android.bluetooth.call_audio.sink;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothDevice;
import android.net.Uri;
import android.os.Bundle;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.TelecomManager;
import android.util.Log;

import java.util.Objects;
import java.util.UUID;

class BluetoothConnection extends Connection {
    private static final String TAG = BluetoothConnection.class.getSimpleName();

    // Audio route control is not directly hooked into Telecom or Audio for sink-side calling
    // protocols. We instead leverage custom actions and call events to drive audio routing. Call
    // extras contain an int with KEY_AUDIO_STATE which has the current audio route state. The
    // EVENT_CONNECT_AUDIO and EVENT_DISCONNECT_AUDIO can be sent by InCallServices to request that
    // audio be pulled local to this device, or sent back to the remote device for private mode.
    // The AUDIO_STATE_LOCAL and AUDIO_STATE_REMOTE state integers below are 0 and 2 because they
    // used to be modeled off of connection states, 0 (DISCONNECTED) and 2 (CONNECTED) when this
    // was HFP Hands-Free and SCO based only.
    public static final String KEY_AUDIO_STATE =
            "com.android.bluetooth.call_audio.sink.AUDIO_ROUTE";
    public static final String EVENT_CONNECT_AUDIO =
            "com.android.bluetooth.call_audio.sink.SET_ROUTE_LOCAL";
    public static final String EVENT_DISCONNECT_AUDIO =
            "com.android.bluetooth.call_audio.sink.SET_ROUTE_REMOTE";
    public static final int AUDIO_STATE_REMOTE = 0;
    public static final int AUDIO_STATE_LOCAL = 2;

    private final BluetoothDevice mDevice;
    private final BluetoothCallingConnectionService mConnServ;
    private DirectCall mCurrentCall;

    private Call.State mPreviousCallState = Call.State.UNKNOWN;
    private final Bundle mAudioState = new Bundle();
    private boolean mClosed;
    private boolean mClosing = false;
    private boolean mLocalDisconnect;
    private boolean mAssociated;

    // Constructor to be used when there's an existing call (such as that created on the AG or
    // when connection happens and we see calls for the first time).
    BluetoothConnection(
            BluetoothDevice device, DirectCall call, BluetoothCallingConnectionService connServ) {
        mDevice = device;
        mConnServ = connServ;
        mCurrentCall = requireNonNull(call);

        setAudioModeIsVoip(false);
        handleCallChanged();
    }

    public synchronized Integer getProtocolId() {
        return mCurrentCall != null ? mCurrentCall.getProtocolId() : null;
    }

    UUID getUUID() {
        return mCurrentCall != null ? mCurrentCall.getUuid() : null;
    }

    void onAssociated() {
        mAssociated = true;
    }

    boolean isAssociated() {
        return mAssociated;
    }

    DirectCall getCall() {
        return mCurrentCall;
    }

    boolean inConference() {
        return mCurrentCall != null
                && mCurrentCall.getParent() != null
                && getState() != Connection.STATE_DISCONNECTED;
    }

    void setAudioState(Call.AudioRoute route) {
        int audioState = (route == Call.AudioRoute.LOCAL ? AUDIO_STATE_LOCAL : AUDIO_STATE_REMOTE);
        debug("setAudioState(audioState=" + audioState + ")");
        mAudioState.putInt(KEY_AUDIO_STATE, audioState);
        setExtras(mAudioState);
    }

    void updateCall(DirectCall call) {
        if (call == null) {
            error("Updating call to a null value.");
            return;
        }
        mCurrentCall = call;
    }

    void handleCallChanged() {
        String uri = mCurrentCall.getUri();
        Uri number = uri != null ? Uri.fromParts(PhoneAccount.SCHEME_TEL, uri, null) : null;
        if (!Objects.equals(getAddress(), number)) {
            debug("Call address changed from " + getAddress() + " to " + number);
            setAddress(number, TelecomManager.PRESENTATION_ALLOWED);
        }

        Call.State state = mCurrentCall.getState();
        Call.AudioRoute route = mCurrentCall.getAudioRoute();

        debug("Got call state change to " + state);
        switch (state) {
            case Call.State.INITIALIZING -> setInitializing();
            case Call.State.ACTIVE -> setActive();
            case Call.State.HELD -> setOnHold();
            case Call.State.DIALING, Call.State.ALERTING -> setDialing();
            case Call.State.INCOMING, Call.State.WAITING -> setRinging();
            case Call.State.TERMINATED -> {
                if (mPreviousCallState == Call.State.INCOMING
                        || mPreviousCallState == Call.State.WAITING) {
                    close(DisconnectCause.MISSED);
                } else if (mLocalDisconnect) {
                    close(DisconnectCause.LOCAL);
                } else {
                    close(DisconnectCause.REMOTE);
                }
            }
            default -> error("handleCallChanged(): Unexpected state, state=" + state);
        }

        // Update call/connection capabilities
        updateConnectionCapabilities();

        setAudioState(route);

        mPreviousCallState = state;
    }

    private synchronized void updateConnectionCapabilities() {
        int capabilities = 0;
        if (mCurrentCall == null) {
            setConnectionCapabilities(capabilities);
            return;
        }

        if (mCurrentCall.supportsFeature(Call.Feature.SEPARATE_FROM_CONFERENCE)) {
            capabilities |= CAPABILITY_SEPARATE_FROM_CONFERENCE;
        }
        if (mCurrentCall.supportsFeature(Call.Feature.DISCONNECT_FROM_CONFERENCE)) {
            capabilities |= CAPABILITY_DISCONNECT_FROM_CONFERENCE;
        }
        if (mCurrentCall.supportsFeature(Call.Feature.MUTE)) {
            capabilities |= CAPABILITY_MUTE;
        }
        if (mCurrentCall.supportsFeature(Call.Feature.SUPPORTS_HOLD)) {
            capabilities |= CAPABILITY_SUPPORT_HOLD;
        }
        if (mCurrentCall.supportsFeature(Call.Feature.HOLD)) {
            capabilities |= CAPABILITY_HOLD;
        }

        setConnectionCapabilities(capabilities);
    }

    synchronized void close(int cause) {
        debug("Closing call " + mCurrentCall + "state: " + mClosed);
        if (mClosed) {
            return;
        }
        debug("Setting " + mCurrentCall + " to disconnected " + getTelecomCallId());
        setDisconnected(new DisconnectCause(cause));

        mClosed = true;
        mCurrentCall = null;

        destroy();
    }

    synchronized boolean isClosing() {
        return mClosing;
    }

    BluetoothDevice getDevice() {
        return mDevice;
    }

    @Override
    public synchronized void onPlayDtmfTone(char c) {
        debug("onPlayDtmfTone " + c + " " + mCurrentCall);
        if (!mClosed) {
            mCurrentCall.sendDtmf((byte) c);
        }
    }

    @Override
    public synchronized void onDisconnect() {
        debug("onDisconnect call: " + mCurrentCall + " state: " + mClosed);
        // The call is not closed so we should send a terminate here.
        if (!mClosed) {
            mCurrentCall.terminate();
            mLocalDisconnect = true;
            mClosing = true;
        }
    }

    @Override
    public void onAbort() {
        debug("onAbort " + mCurrentCall);
        onDisconnect();
    }

    @Override
    public synchronized void onHold() {
        debug("onHold " + mCurrentCall);
        if (!mClosed) {
            mCurrentCall.hold();
        }
    }

    @Override
    public synchronized void onUnhold() {
        if (mConnServ.getAllConnections().size() > 1) {
            Log.w(TAG, "Ignoring unhold; call hold on the foreground call");
            return;
        }
        debug("onUnhold " + mCurrentCall);
        if (!mClosed) {
            mCurrentCall.unhold();
        }
    }

    @Override
    public synchronized void onAnswer() {
        debug("onAnswer " + mCurrentCall);
        if (!mClosed) {
            mCurrentCall.accept();
        }
    }

    @Override
    public synchronized void onReject() {
        debug("onReject " + mCurrentCall);
        if (!mClosed) {
            mCurrentCall.reject();
        }
    }

    @Override
    public void onCallEvent(String event, Bundle extras) {
        debug("onCallEvent(" + event + ", " + extras + ")");
        if (mClosed) {
            return;
        }
        switch (event) {
            case EVENT_CONNECT_AUDIO -> mCurrentCall.requestAudioRoute(Call.AudioRoute.LOCAL);
            case EVENT_DISCONNECT_AUDIO -> mCurrentCall.requestAudioRoute(Call.AudioRoute.REMOTE);
            default -> {} // Nothing to do
        }
    }

    // -------------------------------------------------------------------------------------------//
    // UTILITIES                                                                                  //
    // -------------------------------------------------------------------------------------------//

    private String getIdSummary() {
        return ("uuid=" + getUUID())
                + (", id=" + getProtocolId())
                + (", telecomId=" + getTelecomCallId());
    }

    @Override
    public String toString() {
        return "BluetoothConnection{"
                + getIdSummary()
                + (", state=" + stateToString(getState()))
                + (", parent=" + Utils.getConferenceParentSummary(getConference()))
                + "}";
    }

    public String dump() {
        return "BluetoothConnection{"
                + getIdSummary()
                + (", state=" + stateToString(getState()))
                + (", address=" + getAddress())
                + (", holdable=" + Utils.isHoldable(this))
                + (", conferenceables=" + Utils.getConferenceablesSummary(getConferenceables()))
                + (", parent=" + Utils.getConferenceParentSummary(getConference()))
                + (", associated=" + isAssociated())
                + "}";
    }

    private void debug(String message) {
        Log.d(TAG, "[" + mDevice + "]: " + message);
    }

    private void error(String message) {
        Log.e(TAG, "[" + mDevice + "]: " + message);
    }
}
