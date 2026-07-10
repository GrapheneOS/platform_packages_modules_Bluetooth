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

import android.bluetooth.BluetoothDevice;
import android.os.Bundle;
import android.telecom.Conference;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccountHandle;
import android.util.Log;

import java.util.List;
import java.util.UUID;

class BluetoothConference extends Conference {
    private static final String TAG = BluetoothConference.class.getSimpleName();

    private final BluetoothDevice mDevice;
    private final Bundle mAudioState = new Bundle();
    private boolean mAssociated = false;
    private boolean mClosed = false;
    private boolean mLocalDisconnect = false;
    private ConferenceCall mConferenceCall;

    BluetoothConference(
            BluetoothDevice device, PhoneAccountHandle handle, ConferenceCall conferenceCall) {
        super(handle);
        mDevice = device;
        onConferenceUpdated(conferenceCall);
    }

    public synchronized Integer getProtocolId() {
        return mConferenceCall != null ? mConferenceCall.getProtocolId() : null;
    }

    public synchronized void onConferenceUpdated(ConferenceCall conferenceCall) {
        mConferenceCall = conferenceCall;
        Call.State state =
                mConferenceCall != null ? mConferenceCall.getState() : Call.State.TERMINATED;
        Call.AudioRoute route =
                mConferenceCall != null ? mConferenceCall.getAudioRoute() : Call.AudioRoute.NONE;
        switch (state) {
            case Call.State.ACTIVE -> setActive();
            case Call.State.HELD -> setOnHold();
            case Call.State.TERMINATED -> {
                if (mLocalDisconnect) {
                    close(DisconnectCause.LOCAL);
                } else {
                    close(DisconnectCause.REMOTE);
                }
                return;
            }
            default -> error("onConferenceUpdated(): Unexpected state, state=" + state);
        }

        updateConnectionCapabilities();

        setAudioState(route);
    }

    private synchronized void updateConnectionCapabilities() {
        int capabilities = 0;
        if (mConferenceCall == null) {
            setConnectionCapabilities(capabilities);
            return;
        }

        if (mConferenceCall.supportsFeature(Call.Feature.MANAGE_CONFERENCE)) {
            capabilities |= Connection.CAPABILITY_MANAGE_CONFERENCE;
        }
        if (mConferenceCall.supportsFeature(Call.Feature.MUTE)) {
            capabilities |= Connection.CAPABILITY_MUTE;
        }
        if (mConferenceCall.supportsFeature(Call.Feature.SUPPORTS_HOLD)) {
            capabilities |= Connection.CAPABILITY_SUPPORT_HOLD;
        }
        if (mConferenceCall.supportsFeature(Call.Feature.HOLD)) {
            capabilities |= Connection.CAPABILITY_HOLD;
        }

        setConnectionCapabilities(capabilities);
    }

    public BluetoothDevice getDevice() {
        return mDevice;
    }

    public synchronized UUID getUUID() {
        return mConferenceCall == null ? null : mConferenceCall.getUuid();
    }

    synchronized ConferenceCall getConferenceCall() {
        return mConferenceCall;
    }

    synchronized void onAssociated() {
        mAssociated = true;
    }

    synchronized boolean isAssociated() {
        return mAssociated;
    }

    synchronized void setAudioState(Call.AudioRoute route) {
        int audioState =
                (route == Call.AudioRoute.LOCAL)
                        ? BluetoothConnection.AUDIO_STATE_LOCAL
                        : BluetoothConnection.AUDIO_STATE_REMOTE;
        debug("setAudioState(audioState=" + audioState + ")");
        mAudioState.putInt(BluetoothConnection.KEY_AUDIO_STATE, audioState);
        setExtras(mAudioState);
    }

    @Override
    public synchronized void onDisconnect() {
        debug("onDisconnect");
        if (!mClosed) {
            mConferenceCall.terminate();
            mLocalDisconnect = true;
        }
    }

    @Override
    public synchronized void onMerge(Connection connection) {
        debug("onMerge " + connection);
        if (!mClosed) {
            Call call = ((BluetoothConnection) connection).getCall();
            mConferenceCall.merge(call);
        }
    }

    @Override
    public synchronized void onSeparate(Connection connection) {
        debug("onSeparate " + connection);
        if (!mClosed) {
            Call call = ((BluetoothConnection) connection).getCall();
            mConferenceCall.separate(call);
        }
    }

    @Override
    public synchronized void onHold() {
        debug("onHold");
        if (!mClosed) {
            mConferenceCall.hold();
        }
    }

    @Override
    public synchronized void onUnhold() {
        debug("onUnhold");
        if (!mClosed) {
            mConferenceCall.unhold();
        }
    }

    @Override
    public synchronized void onPlayDtmfTone(char c) {
        debug("onPlayDtmfTone " + c);
        if (!mClosed) {
            mConferenceCall.sendDtmf((byte) c);
        }
    }

    public synchronized void setConferencedCalls(List<BluetoothConnection> newConnections) {
        List<Connection> currentConnections = getConnections();
        for (Connection currentConnection : currentConnections) {
            if (!newConnections.contains(currentConnection)) {
                info("Removing connection=" + currentConnection + " from conference");
                removeConnection(currentConnection);
            }
        }

        for (BluetoothConnection newConnection : newConnections) {
            if (!currentConnections.contains(newConnection)) {
                info("Adding connection=" + newConnection + " to conference");
                addConnection(newConnection);
            }
        }
    }

    synchronized void close(int cause) {
        if (!mClosed) {
            setDisconnected(new DisconnectCause(cause));
            mClosed = true;
            mConferenceCall = null;
            destroy();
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
        return "BluetoothConference{"
                + getIdSummary()
                + (", state=" + Connection.stateToString(getState()))
                + (", calls=" + Utils.getConferencedCallsSummary(getConnections()))
                + "}";
    }

    public String dump() {
        return "BluetoothConference{"
                + getIdSummary()
                + (", state=" + Connection.stateToString(getState()))
                + (", holdable=" + Utils.isHoldable(this))
                + (", calls=" + Utils.getConferencedCallsSummary(getConnections()))
                + (", conferenceables=" + Utils.getConferenceablesSummary(getConferenceables()))
                + (", associated=" + isAssociated())
                + "}";
    }

    private void debug(String message) {
        Log.d(TAG, "[" + mDevice + "]: " + message);
    }

    private void info(String message) {
        Log.i(TAG, "[" + mDevice + "]: " + message);
    }

    private void error(String message) {
        Log.e(TAG, "[" + mDevice + "]: " + message);
    }
}
