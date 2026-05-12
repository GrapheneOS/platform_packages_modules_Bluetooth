/*
 * Copyright (C) 2017 The Android Open Source Project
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

package com.android.bluetooth.hfpclient;

import android.bluetooth.BluetoothDevice;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.util.Log;

import com.android.bluetooth.call_audio.sink.Call;
import com.android.bluetooth.call_audio.sink.ConferenceCall;
import com.android.bluetooth.call_audio.sink.DirectCall;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * This object manages the per-device account, list of calls, conference, and audio state on behalf
 * of the owning Connection Service. It will translate calls to Telecom connections, and ensure they
 * are added to Telecom.
 *
 * <p>A device registry will be created when a device first connects, and cleaned up when the device
 * disconnects.
 *
 * <p>Upon creation, a phone account will be created and registered with Telecom, allowing users to
 * target this specific device when dialing calls or associate incoming calls with this device.
 *
 * <p>Any associated calls will be destroyed when this registry is cleaned up, along with the
 * account.
 */
class BluetoothCallingDevice {
    private static final String TAG = BluetoothCallingDevice.class.getSimpleName();

    private static final String KEY_SCO_STATE = "com.android.bluetooth.hfpclient.SCO_STATE";

    private final BluetoothDevice mDevice;
    private final PhoneAccount mPhoneAccount;
    private final PhoneAccountHandle mPhoneAccountHandle;
    private final Map<UUID, BluetoothConnection> mConnections = new HashMap<>();
    private BluetoothConference mConference;

    private final TelecomManager mTelecomManager;
    private final HfpClientConnectionService mConnServ;
    private final Bundle mScoState;
    private final HeadsetClientServiceInterface mServiceInterface;

    BluetoothCallingDevice(
            BluetoothDevice device,
            HfpClientConnectionService connServ,
            HeadsetClientServiceInterface serviceInterface) {
        mDevice = device;
        mConnServ = connServ;
        mServiceInterface = serviceInterface;
        mPhoneAccount = mConnServ.createAccount(device);
        mPhoneAccountHandle = mPhoneAccount.getAccountHandle();
        mTelecomManager = mConnServ.getSystemService(TelecomManager.class);

        // Register the phone account since registry is created only when devices are connected
        mTelecomManager.registerPhoneAccount(mPhoneAccount);
        mTelecomManager.enablePhoneAccount(mPhoneAccountHandle, true);
        mTelecomManager.setUserSelectedOutgoingPhoneAccount(mPhoneAccountHandle);

        mScoState = new Bundle();
        int audioState = mServiceInterface.getAudioState(device);
        mScoState.putInt(KEY_SCO_STATE, audioState);
        debug("SCO state = " + audioState);

        List<DirectCall> calls = mServiceInterface.getCurrentCalls(mDevice);
        debug("Got calls " + calls);
        for (DirectCall call : calls) {
            onCallAdded(call);
        }
    }

    /**
     * Cleanup this device registry
     *
     * <p>This terminates existing conferences and calls associated with this device, and
     * unregisters The phone account.
     */
    synchronized void cleanup() {
        debug("Resetting state for device " + mDevice);
        disconnectAll();
        mTelecomManager.unregisterPhoneAccount(mPhoneAccountHandle);
    }

    // -------------------------------------------------------------------------------------------//
    // REGISTRY STATE                                                                             //
    // -------------------------------------------------------------------------------------------//

    /** Get the device associated with this device registry */
    public BluetoothDevice getDevice() {
        return mDevice;
    }

    /** Get the current audio state for this device */
    public int getAudioState() {
        return mScoState.getInt(KEY_SCO_STATE);
    }

    /** Get the current list of calls associated with this device */
    Map<UUID, BluetoothConnection> getCalls() {
        return mConnections;
    }

    BluetoothConference getConference() {
        return mConference;
    }

    // -------------------------------------------------------------------------------------------//
    // EVENTS FROM CONNECTION SERVICE                                                             //
    // -------------------------------------------------------------------------------------------//

    /**
     * Notify this device registry of a request from Telecom to get the connection associated with a
     * given incoming call.
     */
    synchronized BluetoothConnection onCreateIncomingConnection(UUID callUuid) {
        debug("onCreateIncomingConnection(uuid=" + callUuid + ")");
        return mConnections.get(callUuid);
    }

    /**
     * Notify this device registry of a request from Telecom to get the connection associated with a
     * given outgoing call.
     */
    synchronized BluetoothConnection onCreateOutgoingConnection(Uri address) {
        debug("Creating outgoing connection for address=" + address);
        DirectCall call = mServiceInterface.dial(mDevice, address.getSchemeSpecificPart());
        if (call == null) {
            error("Failed to create the call, dial failed.");
            return null;
        }

        // Dial will produce a DIALING call or null, so no need to check for the DISCONNECTED state
        // before adding.
        BluetoothConnection connection = createConnection(call);
        mConnections.put(connection.getUUID(), connection);
        return connection;
    }

    /**
     * Notify this device registry of a request from Telecom to get the connection associated with a
     * given unknown call.
     *
     * <p>Unknown calls cannot definitively be determined to be incoming or outgoing. This can
     * happen when Bluetooth connects to a device with a call in progress.
     */
    synchronized BluetoothConnection onCreateUnknownConnection(UUID callUuid) {
        debug("onCreateUnknownConnection(uuid=" + callUuid + ")");
        return mConnections.get(callUuid);
    }

    /**
     * Notify this device registry of a request from Telecom to conference two existing connections
     */
    synchronized void onConference(Connection connection1, Connection connection2) {
        debug("onConference(connection1=" + connection2 + ", connection2=" + connection2 + ")");

        if (mConference == null) {
            mConference = new BluetoothConference(mDevice, mPhoneAccountHandle, mServiceInterface);
            mConference.setExtras(mScoState);
        }

        // Telecom should not request to merge conferences that have not been previously associated
        // with Telecom. No need to have an isAssociated() check here.
        if (connection1.getConference() == null) {
            mConference.addConnection(connection1);
        }

        if (connection2.getConference() == null) {
            mConference.addConnection(connection2);
        }
    }

    /*
     * Notify that a connection this device registry owns has been associated with Telecom
     *
     * <p>Connections that have been associated with Telecom are free to have their state updated,
     * including setting call state, features, conferenceables, and parent conference ID
     */
    synchronized void onConnectionAssociated(BluetoothConnection connection) {
        connection.onAssociated();
        updateConferenceableConnections();
    }

    /*
     * Notify that a conference this device registry owns has been associated with Telecom
     *
     * <p>Conferences that have been associated with Telecom are free to have their state updated,
     * including setting call state, features, conferenceables, and child connection IDs
     */
    synchronized void onConferenceAssociated(BluetoothConference conference) {
        conference.onAssociated();
        updateConferenceableConnections();
    }

    /** Notify this device registry of a change in audio state */
    synchronized void onAudioStateChange(int newState, int oldState) {
        debug("Call audio state changed " + oldState + " -> " + newState);
        mScoState.putInt(KEY_SCO_STATE, newState);

        for (BluetoothConnection connection : mConnections.values()) {
            connection.setExtras(mScoState);
        }
        if (mConference != null) {
            mConference.setExtras(mScoState);
        }
    }

    // -------------------------------------------------------------------------------------------//
    // CALL HANDLING                                                                              //
    // -------------------------------------------------------------------------------------------//

    synchronized void onCallAdded(DirectCall call) {
        debug("onCallAdded(call=" + call + ")");
        handleDirectCall(call);
    }

    synchronized void onCallRemoved(DirectCall call) {
        debug("onCallRemoved(call=" + call + ")");
        handleDirectCall(call);
    }

    synchronized void onCallChanged(DirectCall call) {
        debug("onCallChanged(call=" + call + ")");
        handleDirectCall(call);
    }

    synchronized void onConferenceCallAdded(ConferenceCall conference) {
        debug("onConferenceCallAdded(conference=" + conference + ")");
        handleConferenceCall(conference);
    }

    synchronized void onConferenceCallRemoved(ConferenceCall conference) {
        debug("onConferenceCallRemoved(conference=" + conference + ")");
        handleConferenceCall(conference);
    }

    synchronized void onConferenceCallChanged(ConferenceCall conference) {
        debug("onConferenceCallChanged(conference=" + conference + ")");
        handleConferenceCall(conference);
    }

    /** Notify this calling device of an update to a given call. */
    private synchronized void handleDirectCall(DirectCall call) {
        debug("handleCall(call=" + call + ")");

        BluetoothConnection connection = mConnections.get(call.getUuid());

        // We need to have special handling for calls that mysteriously convert from
        // DISCONNECTING -> ACTIVE/INCOMING state. This can happen for PTS (b/31159015).
        // We terminate the previous call and create a new one here.
        if (connection != null
                && connection.isClosing()
                && connection.getCall().getState() != call.getState()
                && call.getState() != Call.State.TERMINATED) {
            connection.close(DisconnectCause.ERROR);
            mConnections.remove(call.getUuid());
            connection = null;
        }

        if (connection == null) {
            // Create the connection here, trigger Telecom to bind to us.
            connection = createConnection(call);
            if (connection.getState() != Connection.STATE_DISCONNECTED) {
                mConnections.put(connection.getUUID(), connection);
                notifyTelecomOfConnection(connection);
            }
        } else {
            connection.updateCall(call);
            connection.handleCallChanged();

            // TERMINATED calls will always end up DISCONNECTED after a handleCallChanged call
            if (connection.getState() == Connection.STATE_DISCONNECTED) {
                debug("Removing connection=" + connection);
                mConnections.remove(call.getUuid());
            }
        }

        updateConferenceableConnections();
    }

    /** Create a new Telecom Connection based on a given non-null call */
    private synchronized BluetoothConnection createConnection(DirectCall call) {
        debug("createConnection(call=" + call + ")");
        BluetoothConnection connection = new BluetoothConnection(mDevice, call, mConnServ);
        connection.setExtras(mScoState);
        return connection;
    }

    /*
     * Notify Telecom of a new connection.
     * If the call is DIALING, ALERTING, ACTIVE, or HELD, add it as an UNKNOWN call. If the call is
     * INCOMING or WAITING, add it as an INCOMING call.
     *
     * Note that there is no option to add an OUTGOING call to Telecom, and the addExistingCall
     * function is not recommended by the Telecom Team.
     */
    private void notifyTelecomOfConnection(BluetoothConnection connection) {
        if (connection == null) {
            warn("notifyTelecomOfConnection(connection=null): Cannot add null connection");
            return;
        }

        DirectCall call = connection.getCall();
        if (call == null) {
            warn("notifyTelecomOfConnection(connection=" + connection + "): Cannot add null call");
            return;
        }

        debug("notifyTelecomOfConnection(connection=" + connection + ")");

        // Depending on where this call originated, make it an incoming call or outgoing
        // (represented as unknown call in telecom since there is no supported/recommended way to
        // add an existing outgoing call to Telecom. Telecom essentially expects all outgoing calls
        // have been placed locally by this device. Despite this, the remote device can place a call
        // too and notify us). Pack the call UUID in the extras so we can properly determine the
        // connection to return when Telecom does finally ask for it.
        Bundle b = new Bundle();
        ParcelUuid uuid = new ParcelUuid(call.getUuid());
        if (call.getState() == Call.State.DIALING
                || call.getState() == Call.State.ALERTING
                || call.getState() == Call.State.ACTIVE
                || call.getState() == Call.State.HELD) {
            b.putParcelable(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, uuid);
            mTelecomManager.addNewUnknownCall(mPhoneAccountHandle, b);
        } else if (call.getState() == Call.State.INCOMING
                || call.getState() == Call.State.WAITING) {
            b.putParcelable(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, uuid);
            boolean supportsInBandRing = call.supportsFeature(Call.Feature.IN_BAND_RING);
            b.putBoolean(TelecomManager.EXTRA_CALL_HAS_IN_BAND_RINGTONE, supportsInBandRing);
            mTelecomManager.addNewIncomingCall(mPhoneAccountHandle, b);
        }
    }

    /* Notify this calling device of an update to a given conference call. */
    private synchronized void handleConferenceCall(ConferenceCall conferenceCall) {
        verbose("handleConferenceCall(conferenceCall=" + conferenceCall + ")");
    }

    /**
     * Updates any conferenceable connections
     *
     * <p>This will inspect the current list of calls for the device and build a Telecom Conference
     * if one exists. If one already exists, the state can be updated. It will ensure that the
     * conference has the right child Connections and the child Connections has the right parent set
     *
     * <p>Calls associated with this device that are _not_ currently in the Conference should be
     * marked as conferenceable with the Conference.
     */
    private synchronized void updateConferenceableConnections() {
        boolean addConf = false;
        debug("Existing connections: " + mConnections + " existing conference " + mConference);

        // If we have an existing conference call then loop through all connections and update any
        // connections that may have switched from conference -> non-conference.
        if (mConference != null) {
            for (Connection confConn : mConference.getConnections()) {
                BluetoothConnection connection = (BluetoothConnection) confConn;
                if (!connection.isAssociated() || !connection.inConference()) {
                    debug("Removing connection " + confConn + " from conference.");
                    mConference.removeConnection(confConn);
                }
            }
        }

        // If we have connections that are not already part of the conference then add them.
        // NOTE: addConnection takes care of duplicates (by mem addr) and the lifecycle of a
        // connection is maintained by the UUID.
        for (Connection otherConn : mConnections.values()) {
            BluetoothConnection connection = (BluetoothConnection) otherConn;

            // Explicitly skip Connections that have not been associated with Telecom
            if (!connection.isAssociated()) {
                continue;
            }

            if (connection.inConference()) {
                // If this is the first connection with conference, create the conference first.
                if (mConference == null) {
                    info("Creating a conference call");
                    mConference =
                            new BluetoothConference(
                                    mDevice, mPhoneAccountHandle, mServiceInterface);
                    mConference.setExtras(mScoState);
                }
                if (mConference.addConnection(otherConn)) {
                    debug("Adding connection " + otherConn + " to conference.");
                    addConf = true;
                }
            }
        }

        // If we have no connections in the conference we should simply end it.
        if (mConference != null && mConference.getConnections().size() == 0) {
            debug("Conference has no connection, destroying");
            mConference.setDisconnected(new DisconnectCause(DisconnectCause.LOCAL));
            mConference.destroy();
            mConference = null;
        }

        // If we have a valid conference and not previously added then add it.
        if (mConference != null && addConf) {
            debug("Adding conference to stack.");
            mConnServ.addConference(mConference);
        }
    }

    /* Disconnect all calls and conferences */
    private void disconnectAll() {
        if (mConference != null) {
            mConference.destroy();
            mConference = null;
        }

        for (BluetoothConnection connection : mConnections.values()) {
            connection.close(DisconnectCause.ERROR);
        }

        mConnections.clear();
    }

    // -------------------------------------------------------------------------------------------//
    // UTILITIES                                                                                  //
    // -------------------------------------------------------------------------------------------//

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("<BluetoothCallingDevice");
        sb.append(" device=").append(mDevice);
        sb.append(" account=").append(mPhoneAccount);
        sb.append(" connections=[");
        boolean first = true;
        for (BluetoothConnection connection : mConnections.values()) {
            if (!first) {
                sb.append(", ");
            }
            sb.append(connection.toString());
            first = false;
        }
        sb.append("]");
        sb.append(" conference=").append(mConference);
        sb.append(">");
        return sb.toString();
    }

    // Per-Device logging

    private void verbose(String message) {
        Log.v(TAG, "[" + mDevice + "] " + message);
    }

    private void debug(String message) {
        Log.d(TAG, "[" + mDevice + "] " + message);
    }

    private void info(String message) {
        Log.i(TAG, "[" + mDevice + "] " + message);
    }

    private void warn(String message) {
        Log.w(TAG, "[" + mDevice + "] " + message);
    }

    private void error(String message) {
        Log.e(TAG, "[" + mDevice + "] " + message);
    }
}
