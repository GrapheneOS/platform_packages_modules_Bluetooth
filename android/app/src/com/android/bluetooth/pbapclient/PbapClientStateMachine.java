/*
 * Copyright (C) 2024 The Android Open Source Project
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

package com.android.bluetooth.pbapclient;

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.Manifest.permission.BLUETOOTH_PRIVILEGED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;

import static java.util.Objects.requireNonNullElseGet;

import android.accounts.Account;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothPbapClient;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothUuid;
import android.content.Context;
import android.content.Intent;
import android.os.Looper;
import android.os.Message;
import android.util.Log;

import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.profile.ProfileService;
import com.android.bluetooth.util.BluetoothTrace;
import com.android.internal.annotations.VisibleForTesting;
import com.android.internal.util.State;
import com.android.internal.util.StateMachine;
import com.android.obex.ResponseCodes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * This object represents a connection over PBAP with a given remote device. It manages the account,
 * SDP Record and PBAP OBEX Client for the remote device. It also uses the OBEX client to make
 * simple requests, driving the overall contact download process.
 */
class PbapClientStateMachine extends StateMachine {
    private static final String TAG = PbapClientStateMachine.class.getSimpleName();

    // Messages for handling connect/disconnect requests.
    private static final int MSG_CONNECT = 1;
    private static final int MSG_DISCONNECT = 2;
    private static final int MSG_SDP_COMPLETE = 3;
    private static final int MSG_OBEX_CLIENT_CONNECTED = 4;
    private static final int MSG_OBEX_CLIENT_DISCONNECTED = 5;
    private static final int MSG_STORAGE_READY = 6;
    private static final int MSG_ACCOUNT_ADDED = 7;
    private static final int MSG_ACCOUNT_REMOVED = 8;
    private static final int MSG_DOWNLOAD = 9;
    private static final int MSG_PHONEBOOK_METADATA_RECEIVED = 10;
    private static final int MSG_PHONEBOOK_CONTACTS_RECEIVED = 11;

    // Messages for handling error conditions.
    public static final int MSG_CONNECT_TIMEOUT = 12;
    public static final int MSG_DISCONNECT_TIMEOUT = 13;
    private static final int MSG_SDP_FAILED = 14;

    // Configurable Timeouts
    @VisibleForTesting static final int CONNECT_TIMEOUT_MS = 12000;
    @VisibleForTesting static final int DISCONNECT_TIMEOUT_MS = 3000;

    // Constants for SDP. Note that these values come from the native stack, but no centralized
    // constants exist for them as part of the various SDP APIs.
    private static final int SDP_SUCCESS = 0;
    private static final int SDP_FAILED = 1;
    private static final int SDP_BUSY = 2;

    // Supported features of our OBEX client
    private static final int LOCAL_SUPPORTED_FEATURES =
            PbapSdpRecord.FEATURE_DOWNLOADING | PbapSdpRecord.FEATURE_DEFAULT_IMAGE_FORMAT;

    // Default configuration for VCard format -> prefer 3.0 to 2.1
    private static final byte DEFAULT_VCARD_VERSION = PbapPhonebook.FORMAT_VCARD_30;

    // Default property filter for downloaded contacts
    private static final long DEFAULT_PROPERTIES =
            PbapApplicationParameters.PROPERTY_VERSION
                    | PbapApplicationParameters.PROPERTY_FN
                    | PbapApplicationParameters.PROPERTY_N
                    | PbapApplicationParameters.PROPERTY_PHOTO
                    | PbapApplicationParameters.PROPERTY_ADR
                    | PbapApplicationParameters.PROPERTY_TEL
                    | PbapApplicationParameters.PROPERTY_EMAIL
                    | PbapApplicationParameters.PROPERTY_NICKNAME;

    // Our internal batch size when downloading contacts. Batches let us deliver contacts sooner to
    // the UI and applications that want contacts, and make our individual download operations
    // shorter running, but come with the trade off of a greater overall time to download.
    private static final int CONTACT_DOWNLOAD_BATCH_SIZE = 250;

    /** A Callback interface for object creators to get events related to this state machine */
    interface Callback {
        /**
         * Receive connection state changes for this state machines so you can know when to clean it
         * up.
         *
         * @param oldState The old state of the device state machine
         * @param newState The new state of the device state machine
         */
        void onConnectionStateChanged(int oldState, int newState);
    }

    /**
     * Internal Phonebook object to help drive downloads with batching and record download process
     * metrics.
     */
    private static final class Phonebook {
        private final String mName;
        private PbapPhonebookMetadata mMetadata;
        private int mNumDownloaded;
        private int mNumDownloadedWithImages;

        Phonebook(String name) {
            mName = name;
            mMetadata = null;
            mNumDownloaded = 0;
            mNumDownloadedWithImages = 0;
        }

        void setMetadata(PbapPhonebookMetadata metadata) {
            mMetadata = metadata;
        }

        void onContactsDownloaded(int numDownloaded, int numWithImages) {
            mNumDownloaded += numDownloaded;
            mNumDownloadedWithImages += numWithImages;
        }

        int getTotalNumberOfContacts() {
            return (mMetadata == null || mMetadata.size() == PbapPhonebookMetadata.INVALID_SIZE)
                    ? 0
                    : mMetadata.size();
        }

        int getNumberOfContactsDownloaded() {
            return mNumDownloaded;
        }

        int getNumberOfContactsDownloadedWithImages() {
            return mNumDownloadedWithImages;
        }

        @Override
        @SuppressWarnings("ReferenceEquality") // equals() doesn't work because the constant is null
        public String toString() {
            if (mMetadata == null) {
                return mName
                        + " ["
                        + getNumberOfContactsDownloaded()
                        + "/ UNKNOWN, images="
                        + getNumberOfContactsDownloadedWithImages()
                        + "] (db:UNKNOWN, pc:UNKNOWN, sc:UNKNOWN)";
            }

            String databaseIdentifier = mMetadata.databaseIdentifier();
            if (databaseIdentifier == PbapPhonebookMetadata.INVALID_DATABASE_IDENTIFIER) {
                databaseIdentifier = "UNKNOWN";
            }

            String primaryVersionCounter = mMetadata.primaryVersionCounter();
            if (primaryVersionCounter == PbapPhonebookMetadata.INVALID_VERSION_COUNTER) {
                primaryVersionCounter = "UNKNOWN";
            }

            String secondaryVersionCounter = mMetadata.secondaryVersionCounter();
            if (secondaryVersionCounter == PbapPhonebookMetadata.INVALID_VERSION_COUNTER) {
                secondaryVersionCounter = "UNKNOWN";
            }

            String totalContactsExpected = "UNKNOWN";
            if (mMetadata.size() != PbapPhonebookMetadata.INVALID_SIZE) {
                totalContactsExpected = Integer.toString(mMetadata.size());
            }

            return mName
                    + " ["
                    + (getNumberOfContactsDownloaded() + "/" + totalContactsExpected)
                    + (", images=" + getNumberOfContactsDownloadedWithImages() + "] (")
                    + ("db:" + databaseIdentifier)
                    + (", pc:" + primaryVersionCounter)
                    + (", sc:" + secondaryVersionCounter)
                    + ")";
        }
    }

    private final AdapterService mAdapterService;
    private final BluetoothDevice mDevice;
    private final Context mContext;
    private PbapSdpRecord mSdpRecord = null;
    private final Account mAccount;
    private final Map<String, Phonebook> mPhonebooks = new HashMap<String, Phonebook>();
    private final PbapClientObexClient mObexClient;
    private final PbapClientContactsStorage mContactsStorage;

    private final PbapClientContactsStorage.Callback mStorageCallback =
            new PbapClientContactsStorage.Callback() {
                @Override
                public void onStorageReady() {
                    onPbapClientStorageReady();
                }

                @Override
                public void onStorageAccountsChanged(
                        List<Account> oldAccounts, List<Account> newAccounts) {
                    boolean inOld = oldAccounts.contains(mAccount);
                    boolean inNew = newAccounts.contains(mAccount);
                    if (!inOld && inNew) {
                        Log.i(TAG, "Storage accounts changed, account added");
                        onPbapClientAccountAdded();
                    } else if (inOld && !inNew) {
                        Log.i(TAG, "Storage accounts changed, account removed");
                        onPbapClientAccountRemoved();
                    } else {
                        Log.i(TAG, "Storage accounts changed, but no impact to our account");
                    }
                }
            };

    private int mCurrentState = STATE_DISCONNECTED;
    private State mDisconnected;
    private State mConnecting;
    private State mConnected;
    private State mDownloading;
    private State mDisconnecting;

    private final Callback mCallback;

    private final AtomicInteger mTraceCallCount = new AtomicInteger(0);

    PbapClientStateMachine(
            AdapterService adapterService,
            BluetoothDevice device,
            PbapClientContactsStorage storage,
            Context context,
            Looper looper,
            Callback callback,
            PbapClientObexClient obexClient) {
        super(TAG, looper);
        mAdapterService = adapterService;
        mDevice = device;
        mContext = context;
        mContactsStorage = storage;
        mCallback = callback;
        mAccount = mContactsStorage.getStorageAccountForDevice(mDevice);
        mObexClient =
                requireNonNullElseGet(
                        obexClient,
                        () ->
                                new PbapClientObexClient(
                                        device,
                                        LOCAL_SUPPORTED_FEATURES,
                                        new PbapClientObexClientCallback()));

        initializeStates();
    }

    private void initializeStates() {
        mDisconnected = new Disconnected();
        mConnecting = new Connecting();
        mDisconnecting = new Disconnecting();
        mConnected = new Connected();
        mDownloading = new Downloading();

        addState(mDisconnected);
        addState(mConnecting);
        addState(mDisconnecting);
        addState(mConnected);
        addState(mDownloading, mConnected);

        setInitialState(mDisconnected);
    }

    /** Request to connect the device this state machine represents */
    public void connect() {
        debug("connect requested");
        sendMessage(MSG_CONNECT);
    }

    /** Request to disconnect the device this state machine represents */
    public void disconnect() {
        debug("disconnect requested");
        sendMessage(MSG_DISCONNECT);
    }

    /** Request to start the contacts download procedure */
    private void download() {
        sendMessage(MSG_DOWNLOAD);
    }

    /** Notify this device state machine of a newly received SDP record */
    public void onSdpResultReceived(int status, PbapSdpRecord record) {
        if (status != SDP_SUCCESS) {
            sendMessage(MSG_SDP_FAILED, status);
        } else if (record != null) {
            sendMessage(MSG_SDP_COMPLETE, record);
        } else {
            Log.e(TAG, "Received null PSE record for device=" + mDevice);
        }
    }

    /** Notify this device state machine of a newly added device account */
    private void onPbapClientStorageReady() {
        obtainMessage(MSG_STORAGE_READY).sendToTarget();
    }

    /** Notify this device state machine of a newly added device account */
    private void onPbapClientAccountAdded() {
        obtainMessage(MSG_ACCOUNT_ADDED).sendToTarget();
    }

    /** Notify this device state machine of that its device account was removed */
    private void onPbapClientAccountRemoved() {
        obtainMessage(MSG_ACCOUNT_REMOVED).sendToTarget();
    }

    /** Notify this device state machine of downloaded metadata from our OBEX client */
    private void onPhonebookMetadataReceived(PbapPhonebookMetadata metadata) {
        obtainMessage(MSG_PHONEBOOK_METADATA_RECEIVED, metadata).sendToTarget();
    }

    /** Notify this device state machine that a download metadata request failed */
    private void onPhonebookMetadataDownloadFailed(String phonebook) {
        PbapPhonebookMetadata emptyMetadata =
                new PbapPhonebookMetadata(phonebook, 0, null, null, null);
        obtainMessage(MSG_PHONEBOOK_METADATA_RECEIVED, emptyMetadata).sendToTarget();
    }

    /** Notify this device state machine of downloaded contacts from our OBEX client */
    private void onPhonebookContactsReceived(PbapPhonebook contacts) {
        obtainMessage(MSG_PHONEBOOK_CONTACTS_RECEIVED, contacts).sendToTarget();
    }

    /** Notify this device state machine that a download contacts request failed */
    private void onPhonebookContactsDownloadFailed(String phonebook) {
        PbapPhonebook emptyContacts = new PbapPhonebook(phonebook);
        obtainMessage(MSG_PHONEBOOK_CONTACTS_RECEIVED, emptyContacts).sendToTarget();
    }

    /** Get the current connection state */
    public int getConnectionState() {
        return mCurrentState;
    }

    class Disconnected extends State {
        @Override
        public void enter() {
            asyncTraceForTrackBeginForDevice(getName());
            debug("Disconnected: Enter, from=" + eventToString(getCurrentMessage().what));
            if (mCurrentState != STATE_DISCONNECTED) {
                // Only broadcast a state change that came from something other than disconnected
                onConnectionStateChanged(STATE_DISCONNECTED);

                // Quit processing on this handler. This makes this object one time use. The
                // connection state changed callback event will trigger the service to clean up
                // their state machine reference if they still have one.
                quit();
            }
        }

        @Override
        public boolean processMessage(Message message) {
            debug("Disconnected: process message, what=" + eventToString(message.what));
            switch (message.what) {
                case MSG_CONNECT -> transitionTo(mConnecting);
                default -> {
                    warn(
                            "Disconnected: Received unhandled message, what="
                                    + eventToString(message.what));
                    return NOT_HANDLED;
                }
            }
            return true;
        }

        @Override
        public void exit() {
            asyncTraceForTrackEndForDevice();
        }
    }

    class Connecting extends State {
        @Override
        public void enter() {
            asyncTraceForTrackBeginForDevice(getName());
            debug("Connecting: Enter from=" + eventToString(getCurrentMessage().what));
            onConnectionStateChanged(STATE_CONNECTING);

            // We can't connect over OBEX until we known where/how to connect. We need the SDP
            // record details to do this. Thus, being connected means we received a valid SDP record
            // and properly connected our OBEX Client afterwards.
            mAdapterService.sdpSearch(mDevice, BluetoothUuid.PBAP_PSE);

            // Wait up to CONNECT_TIMEOUT for SDP to complete and our OBEX client to connect
            sendMessageDelayed(MSG_CONNECT_TIMEOUT, CONNECT_TIMEOUT_MS);
        }

        @Override
        public boolean processMessage(Message message) {
            debug("Connecting: process message, what=" + eventToString(message.what));
            switch (message.what) {
                case MSG_DISCONNECT -> transitionTo(mDisconnecting);

                case MSG_OBEX_CLIENT_CONNECTED -> transitionTo(mConnected);

                case MSG_OBEX_CLIENT_DISCONNECTED, MSG_CONNECT_TIMEOUT ->
                        transitionTo(mDisconnecting);

                case MSG_SDP_FAILED -> {
                    int failureCode = message.arg1;
                    info("Connecting: SDP unsuccessful, code=" + sdpCodeToString(failureCode));
                    if (failureCode == SDP_BUSY) {
                        mAdapterService.sdpSearch(mDevice, BluetoothUuid.PBAP_PSE);
                    } else {
                        transitionTo(mDisconnecting);
                    }
                }

                case MSG_SDP_COMPLETE -> {
                    mSdpRecord = (PbapSdpRecord) message.obj;

                    info("Connecting: received SDP record, record=" + mSdpRecord);

                    if (!mDevice.equals(mSdpRecord.getDevice())) {
                        warn("Connecting: received SDP record for improper device. Ignoring.");
                        return HANDLED;
                    }

                    // Use SDP contents to determine whether we connect on L2CAP or RFCOMM
                    if (Flags.pbapClientSdpSupportedFeatures()) {
                        if (mSdpRecord.getL2capPsm() != /* L2CAP_INVALID_PSM */ -1) {
                            mObexClient.connectL2cap(mSdpRecord.getL2capPsm(), mSdpRecord);
                        } else if (mSdpRecord.getRfcommChannelNumber()
                                != /* RFCOMM_INVALID_CHANNEL */ -1) {
                            mObexClient.connectRfcomm(
                                    mSdpRecord.getRfcommChannelNumber(), mSdpRecord);
                        } else {
                            error(
                                    "Connecting: Record didn't contain a valid L2CAP PSM/RFCOMM"
                                            + " channel");
                            mAdapterService.sdpSearch(mDevice, BluetoothUuid.PBAP_PSE);
                        }
                    } else {
                        if (mSdpRecord.getL2capPsm() != /* L2CAP_INVALID_PSM */ -1) {
                            mObexClient.connectL2cap(mSdpRecord.getL2capPsm());
                        } else if (mSdpRecord.getRfcommChannelNumber()
                                != /* RFCOMM_INVALID_CHANNEL */ -1) {
                            mObexClient.connectRfcomm(mSdpRecord.getRfcommChannelNumber());
                        } else {
                            error(
                                    "Connecting: Record didn't contain a valid L2CAP PSM/RFCOMM"
                                            + " channel");
                            mAdapterService.sdpSearch(mDevice, BluetoothUuid.PBAP_PSE);
                        }
                    }

                    if (mSdpRecord.isRepositorySupported(PbapSdpRecord.REPOSITORY_FAVORITES)) {
                        mPhonebooks.put(
                                PbapPhonebook.FAVORITES_PATH,
                                new Phonebook(PbapPhonebook.FAVORITES_PATH));
                    }
                    if (mSdpRecord.isRepositorySupported(
                            PbapSdpRecord.REPOSITORY_LOCAL_PHONEBOOK)) {
                        mPhonebooks.put(
                                PbapPhonebook.LOCAL_PHONEBOOK_PATH,
                                new Phonebook(PbapPhonebook.LOCAL_PHONEBOOK_PATH));
                        mPhonebooks.put(
                                PbapPhonebook.MCH_PATH, new Phonebook(PbapPhonebook.MCH_PATH));
                        mPhonebooks.put(
                                PbapPhonebook.ICH_PATH, new Phonebook(PbapPhonebook.ICH_PATH));
                        mPhonebooks.put(
                                PbapPhonebook.OCH_PATH, new Phonebook(PbapPhonebook.OCH_PATH));
                    }
                    if (mSdpRecord.isRepositorySupported(PbapSdpRecord.REPOSITORY_SIM_CARD)) {
                        mPhonebooks.put(
                                PbapPhonebook.SIM_PHONEBOOK_PATH,
                                new Phonebook(PbapPhonebook.SIM_PHONEBOOK_PATH));
                        mPhonebooks.put(
                                PbapPhonebook.SIM_MCH_PATH,
                                new Phonebook(PbapPhonebook.SIM_MCH_PATH));
                        mPhonebooks.put(
                                PbapPhonebook.SIM_ICH_PATH,
                                new Phonebook(PbapPhonebook.SIM_ICH_PATH));
                        mPhonebooks.put(
                                PbapPhonebook.SIM_OCH_PATH,
                                new Phonebook(PbapPhonebook.SIM_OCH_PATH));
                    }
                }

                default -> {
                    warn(
                            "Connecting: Received unhandled message, what="
                                    + eventToString(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void exit() {
            try {
                removeMessages(MSG_CONNECT_TIMEOUT);
            } finally {
                asyncTraceForTrackEndForDevice();
            }
        }
    }

    class Connected extends State {
        private boolean mHasDownloaded = false;

        @Override
        public void enter() {
            asyncTraceForTrackBeginForDevice(getName());
            debug("Connected: Enter, from=" + eventToString(getCurrentMessage().what));
            if (mCurrentState != STATE_CONNECTING) {
                return;
            }

            onConnectionStateChanged(STATE_CONNECTED);

            mHasDownloaded = false;

            mContactsStorage.registerCallback(mStorageCallback);
            if (mContactsStorage.isStorageReady()) {
                onPbapClientStorageReady();
            } else {
                Log.i(TAG, "Awaiting storage to be ready");
            }
        }

        @Override
        public boolean processMessage(Message message) {
            debug("Connected: process message, what=" + eventToString(message.what));
            switch (message.what) {
                case MSG_OBEX_CLIENT_DISCONNECTED, MSG_DISCONNECT -> transitionTo(mDisconnecting);

                case MSG_STORAGE_READY -> {
                    if (mContactsStorage.getStorageAccounts().contains(mAccount)) {
                        info("Connected: Account already exists, time to download");
                        if (!mHasDownloaded) {
                            download();
                            mHasDownloaded = true;
                        }
                    } else {
                        info("Connected: Account not found. Requesting to add it.");
                        mContactsStorage.addAccount(mAccount);
                    }
                }

                case MSG_ACCOUNT_ADDED -> {
                    info("Connected: account was added, time to download");
                    if (!mHasDownloaded) {
                        download();
                        mHasDownloaded = true;
                    }
                }

                case MSG_ACCOUNT_REMOVED -> {
                    info("Connected: account was removed, time to disconnect");
                    transitionTo(mDisconnecting);
                }

                case MSG_DOWNLOAD -> transitionTo(mDownloading);

                default -> {
                    warn(
                            "Connected: received unhandled message, what="
                                    + eventToString(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void exit() {
            asyncTraceForTrackEndForDevice();
        }
    }

    class Downloading extends State {
        List<String> mPhonebooksToDownload = new ArrayList<String>();

        @Override
        public void enter() {
            asyncTraceForTrackBeginForDevice(getName());
            info("Downloading: Start download process");

            // Initialize our list of phonebooks to download based on supported repositories
            initializePhonebooksToDownload();
            String currentPhonebook = getCurrentPhonebook();
            if (currentPhonebook != null) {
                asyncTraceForTrackBeginForDevice(
                        "downloadPhonebookMetadata(phonebook=" + currentPhonebook + ")");
                downloadPhonebookMetadata(currentPhonebook);
            } else {
                warn("Downloading: no supported repositories to download");
                transitionTo(mConnected);
            }
        }

        @Override
        public boolean processMessage(Message message) {
            String currentPhonebook = getCurrentPhonebook();
            String phonebook = null;
            debug("Downloading: process message, what=" + eventToString(message.what));
            switch (message.what) {
                case MSG_DISCONNECT -> transitionTo(mDisconnecting);

                case MSG_PHONEBOOK_METADATA_RECEIVED -> {
                    // The asyncTraceForTrackBeginForDevice and asyncTraceForTrackEndForDevice
                    // methods must be called
                    // within processMessage. This ensures that they are invoked in the proper order
                    // on the state machine's message handler.
                    asyncTraceForTrackEndForDevice(); // End trace slice for
                    // downloadPhonebookMetadata().
                    PbapPhonebookMetadata metadata = (PbapPhonebookMetadata) message.obj;
                    phonebook = metadata.phonebook();
                    if (currentPhonebook == null || !currentPhonebook.equals(phonebook)) {
                        warn(
                                "Downloading: dropped metadata event for phonebook="
                                        + phonebook
                                        + ", current="
                                        + currentPhonebook);
                        break;
                    }
                    info("Downloading: received metadata=" + metadata);

                    // Process Metadata
                    mPhonebooks.get(phonebook).setMetadata(metadata);

                    // If phonebook has contacts, begin downloading them
                    if (metadata.size() > 0) {
                        asyncTraceForTrackBeginForDevice("downloadPhonebook(" + phonebook + ")");
                        downloadPhonebook(currentPhonebook, 0, CONTACT_DOWNLOAD_BATCH_SIZE);
                        break;
                    }
                    warn(
                            "Downloading: no contacts for phonebook="
                                    + currentPhonebook
                                    + ", skipping");
                    // In order to ensure thread safety asyncTraceForTrackBegin needs to be
                    // called within processMessage. Placing this tracing method within
                    // downloadPhonebookMetadata or other methods is unsafe as there is no
                    // guarantee that it will always be called within processMessage.
                    if (mPhonebooksToDownload.size() - 1 > 0) {
                        asyncTraceForTrackBeginForDevice(
                                "downloadPhonebookMetadata(phonebook="
                                        + mPhonebooksToDownload.get(1)
                                        + ")");
                    }
                    setNextPhonebookOrComplete();
                }

                case MSG_PHONEBOOK_CONTACTS_RECEIVED -> {
                    PbapPhonebook contacts = (PbapPhonebook) message.obj;
                    phonebook = contacts.getPhonebook();
                    if (currentPhonebook == null || !currentPhonebook.equals(phonebook)) {
                        warn("Downloading: dropped received contacts, phonebook=" + phonebook);
                        break;
                    }
                    int numReceived = contacts.getCount();
                    int numImagesDownloaded = contacts.getCountWithPhotoData();
                    mPhonebooks
                            .get(phonebook)
                            .onContactsDownloaded(numReceived, numImagesDownloaded);
                    int totalContactsDownloaded =
                            mPhonebooks.get(phonebook).getNumberOfContactsDownloaded();
                    int totalContactsExpected =
                            mPhonebooks.get(phonebook).getTotalNumberOfContacts();
                    int totalContactsDownloadedWithImages =
                            mPhonebooks.get(phonebook).getNumberOfContactsDownloadedWithImages();

                    info(
                            "Downloading: received contacts, phonebook="
                                    + phonebook
                                    + ", entries="
                                    + numReceived
                                    + (" (images=" + numImagesDownloaded + ")")
                                    + ", total="
                                    + totalContactsDownloaded
                                    + "/"
                                    + totalContactsExpected
                                    + (" (images=" + totalContactsDownloadedWithImages + ")"));
                    if (numReceived != 0) {
                        storeDownloadedContacts(phonebook, contacts);
                    } else {
                        warn(
                                "Downloading: contacts empty for phonebook="
                                        + phonebook
                                        + ", proceed to next phonebook");
                        asyncTraceForTrackEndForDevice(); // End trace slice for
                        // downloadPhonebook().
                        if (mPhonebooksToDownload.size() - 1 > 0) {
                            asyncTraceForTrackBeginForDevice(
                                    "downloadPhonebookMetadata(phonebook="
                                            + mPhonebooksToDownload.get(1)
                                            + ")");
                        }
                        setNextPhonebookOrComplete();
                        break;
                    }

                    if (totalContactsDownloaded >= totalContactsExpected) {
                        info("Downloading: download complete, phonebook=" + phonebook);
                        asyncTraceForTrackEndForDevice(); // End trace slice for
                        // downloadPhonebook().
                        if (mPhonebooksToDownload.size() - 1 > 0) {
                            asyncTraceForTrackBeginForDevice(
                                    "downloadPhonebookMetadata(phonebook="
                                            + mPhonebooksToDownload.get(1)
                                            + ")");
                        }
                        setNextPhonebookOrComplete();
                    } else {
                        downloadPhonebook(
                                currentPhonebook,
                                totalContactsDownloaded,
                                CONTACT_DOWNLOAD_BATCH_SIZE);
                    }
                }

                default -> {
                    debug(
                            "Downloading: passing message to parent state, type="
                                    + eventToString(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void exit() {
            asyncTraceForTrackEndForDevice();
        }

        /* Initialize our prioritized list of phonebooks we want to download */
        private void initializePhonebooksToDownload() {
            mPhonebooksToDownload.clear();

            if (mPhonebooks.containsKey(PbapPhonebook.FAVORITES_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.FAVORITES_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.LOCAL_PHONEBOOK_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.LOCAL_PHONEBOOK_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.SIM_PHONEBOOK_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.SIM_PHONEBOOK_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.MCH_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.MCH_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.ICH_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.ICH_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.OCH_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.OCH_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.SIM_MCH_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.SIM_MCH_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.SIM_ICH_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.SIM_ICH_PATH);
            }
            if (mPhonebooks.containsKey(PbapPhonebook.SIM_OCH_PATH)) {
                mPhonebooksToDownload.add(PbapPhonebook.SIM_OCH_PATH);
            }

            info("Downloading: initialized download process, phonebooks=" + mPhonebooksToDownload);
        }

        /* Get the currently downloading/processing phonebook path */
        private String getCurrentPhonebook() {
            return mPhonebooksToDownload.size() != 0 ? mPhonebooksToDownload.get(0) : null;
        }

        /*
         * Complete operation on one phonebook and update to the next one, if available.
         *
         * <p>If there's further phonebooks to download, this will trigger the process to download
         * the next phonebook. If there are no more phonebooks to download, this will return us to
         * the Connected state.
         */
        private void setNextPhonebookOrComplete() {
            String currentPhonebook = getCurrentPhonebook();
            if (currentPhonebook == null) {
                warn("Downloading: No phonebooks left to download");
                transitionTo(mConnected);
                return;
            }

            mPhonebooksToDownload.remove(0);
            if (mPhonebooksToDownload.size() != 0) {
                String nextPhonebook = getCurrentPhonebook();
                debug(
                        "Downloading: Phonebook changed, old="
                                + currentPhonebook
                                + ", new="
                                + nextPhonebook);
                downloadPhonebookMetadata(nextPhonebook);
            } else {
                info("Downloading: All phonebooks downloaded");
                transitionTo(mConnected);
            }
        }

        /*
         * Request the size and version counters for a specific phonebook, by path.
         *
         * <p>Downloads are in two parts. First we get the metadata and then we use that to create
         * batches to download. Downloaded contacts are handed to the Contacts Client for storage
         */
        private void downloadPhonebookMetadata(String path) {
            info("Downloading: Request metadata, phonebook=" + path);
            mObexClient.requestPhonebookMetadata(
                    path,
                    new PbapApplicationParameters(
                            DEFAULT_PROPERTIES,
                            DEFAULT_VCARD_VERSION,
                            PbapApplicationParameters.RETURN_SIZE_ONLY,
                            0));
        }

        /*
         * Download a specific phonebook, by path, using the given batching parameters
         *
         * <p>Downloads are in two parts. First we get the metadata and then we use that to create
         * batches to download. Downloaded contacts are handed to the Contacts Client for storage
         */
        private void downloadPhonebook(String path, int batchStart, int numToFetch) {
            int batchEnd = (batchStart + numToFetch - 1);
            info(
                    "Downloading: Download contents, phonebook="
                            + path
                            + ", start="
                            + batchStart
                            + ", end="
                            + batchEnd);

            PbapApplicationParameters params =
                    new PbapApplicationParameters(
                            DEFAULT_PROPERTIES, DEFAULT_VCARD_VERSION, numToFetch, batchStart);
            mObexClient.requestDownloadPhonebook(mPhonebooksToDownload.get(0), params);
        }
    }

    class Disconnecting extends State {
        @Override
        public void enter() {
            asyncTraceForTrackBeginForDevice(getName());
            debug("Disconnecting: Enter, from=" + eventToString(getCurrentMessage().what));
            onConnectionStateChanged(STATE_DISCONNECTING);

            // Disconnect
            if (mObexClient.getConnectionState() != STATE_DISCONNECTED) {
                mObexClient.disconnect();
                sendMessageDelayed(MSG_DISCONNECT_TIMEOUT, DISCONNECT_TIMEOUT_MS);
            } else {
                transitionTo(mDisconnected);
            }
        }

        @Override
        public boolean processMessage(Message message) {
            debug("Disconnecting: process message, what=" + eventToString(message.what));
            switch (message.what) {
                case MSG_OBEX_CLIENT_DISCONNECTED -> {
                    removeMessages(MSG_DISCONNECT_TIMEOUT);
                    transitionTo(mDisconnected);
                }

                case MSG_DISCONNECT -> deferMessage(message);

                case MSG_DISCONNECT_TIMEOUT -> {
                    warn("Disconnecting: Timeout, Forcing");
                    mObexClient.close();
                    transitionTo(mDisconnected);
                }

                default -> {
                    warn(
                            "Disconnecting: Received unhandled message, what="
                                    + eventToString(message.what));
                    return NOT_HANDLED;
                }
            }
            return HANDLED;
        }

        @Override
        public void exit() {
            try {
                mContactsStorage.unregisterCallback(mStorageCallback);

                // Always remove data as a last step
                cleanup();
            } finally {
                asyncTraceForTrackEndForDevice();
            }
        }
    }

    /*
     * Force this state machine to stop immediately
     *
     * <p>This function quits the state machine operation by broadcasting the proper connection
     * state changes and properly cleaning up data that may be exist.
     */
    @Override
    protected void onQuitting() {
        Log.d(TAG, "State machine is force quitting");
        switch (mCurrentState) {
            case STATE_CONNECTED:
                onConnectionStateChanged(STATE_DISCONNECTING);
            // intentional fallthrough-- we want to broadcast both state changes
            case STATE_CONNECTING:
            case STATE_DISCONNECTING:
                onConnectionStateChanged(STATE_DISCONNECTED);
                cleanup();
                break;
            default:
                Log.i(TAG, "Force quit a disconnected state machine. No state to broadcast");
        }
    }

    private void cleanup() {
        info("cleanup: evaluate data to cleanup");
        cleanupContactsDataAndAccounts();
    }

    private void cleanupContactsDataAndAccounts() {
        info("cleanupContactsDataAndAccounts: clear saved contacts, call history and account");
        mContactsStorage.removeAllContacts(mAccount);
        mContactsStorage.removeCallHistory(mAccount);
        mContactsStorage.removeAccount(mAccount);
    }

    /* Request to insert downloaded contacts into storage */
    private void storeDownloadedContacts(String phonebook, PbapPhonebook contacts) {
        info("Request to store contacts for phonebook=" + phonebook);
        if (phonebook.equals(PbapPhonebook.FAVORITES_PATH)) {
            mContactsStorage.insertFavorites(mAccount, contacts.getList());
        } else if (phonebook.equals(PbapPhonebook.LOCAL_PHONEBOOK_PATH)) {
            mContactsStorage.insertLocalContacts(mAccount, contacts.getList());
        } else if (phonebook.equals(PbapPhonebook.SIM_PHONEBOOK_PATH)) {
            mContactsStorage.insertSimContacts(mAccount, contacts.getList());
        } else if (phonebook.equals(PbapPhonebook.MCH_PATH)
                || phonebook.equals(PbapPhonebook.SIM_MCH_PATH)) {
            mContactsStorage.insertMissedCallHistory(mAccount, contacts.getList());
        } else if (phonebook.equals(PbapPhonebook.ICH_PATH)
                || phonebook.equals(PbapPhonebook.SIM_ICH_PATH)) {
            mContactsStorage.insertIncomingCallHistory(mAccount, contacts.getList());
        } else if (phonebook.equals(PbapPhonebook.OCH_PATH)
                || phonebook.equals(PbapPhonebook.SIM_OCH_PATH)) {
            mContactsStorage.insertOutgoingCallHistory(mAccount, contacts.getList());
        } else {
            warn("Received unknown phonebook to store, phonebook=" + phonebook);
        }
    }

    private void onConnectionStateChanged(int state) {
        int prevState = mCurrentState;
        if (prevState == state) {
            return;
        }

        Intent intent = new Intent(BluetoothPbapClient.ACTION_CONNECTION_STATE_CHANGED);
        intent.putExtra(BluetoothProfile.EXTRA_PREVIOUS_STATE, prevState);
        intent.putExtra(BluetoothProfile.EXTRA_STATE, state);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mDevice);
        intent.addFlags(Intent.FLAG_RECEIVER_REGISTERED_ONLY_BEFORE_BOOT);

        // Update the state, notify our service, AdapterService, and send the broadcast all at once
        mCurrentState = state;

        info("Connection state changed, prev=" + prevState + ", new=" + state);

        mCallback.onConnectionStateChanged(prevState, state);
        mAdapterService.updateProfileConnectionAdapterProperties(
                mDevice, BluetoothProfile.PBAP_CLIENT, state, prevState);
        mContext.sendBroadcastMultiplePermissions(
                intent,
                new String[] {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED},
                Util.getTempBroadcastOptions());
    }

    /* Callback for getting events back from our OBEX Client */
    class PbapClientObexClientCallback implements PbapClientObexClient.Callback {

        PbapClientObexClientCallback() {}

        @Override
        public void onConnectionStateChanged(int oldState, int newState) {
            info("Obex client connection state changed: " + oldState + " -> " + newState);
            if (newState == STATE_DISCONNECTED) {
                obtainMessage(MSG_OBEX_CLIENT_DISCONNECTED).sendToTarget();
            } else if (newState == STATE_CONNECTED) {
                obtainMessage(MSG_OBEX_CLIENT_CONNECTED).sendToTarget();
            }
        }

        @Override
        public void onGetPhonebookMetadataComplete(
                int responseCode, String phonebook, PbapPhonebookMetadata metadata) {
            if (responseCode != ResponseCodes.OBEX_HTTP_OK) {
                warn(
                        "PullPhonebook for metadata failed, phonebook="
                                + phonebook
                                + ", code="
                                + responseCode);
                onPhonebookMetadataDownloadFailed(phonebook);
                return;
            }
            debug("Received phonebook metadata, phonebook=" + phonebook + ", metadata=" + metadata);
            onPhonebookMetadataReceived(metadata);
        }

        @Override
        public void onPhonebookContactsDownloaded(
                int responseCode, String phonebook, PbapPhonebook contacts) {
            if (responseCode != ResponseCodes.OBEX_HTTP_OK) {
                warn("PullPhonebook failed, phonebook=" + phonebook + ", code=" + responseCode);
                onPhonebookContactsDownloadFailed(phonebook);
                return;
            }
            debug(
                    "Received contacts, phonebook="
                            + phonebook
                            + ", count="
                            + contacts.getCount()
                            + ", w/images="
                            + contacts.getCountWithPhotoData());
            onPhonebookContactsReceived(contacts);
        }
    }

    // asyncTraceForTrackBegin for the current Bluetooth device.
    // This should only be called invoked within a state's enter(), processMessage(), and exit()
    // methods.
    public void asyncTraceForTrackBeginForDevice(String methodName) {
        mTraceCallCount.incrementAndGet();
        BluetoothTrace.asyncTraceForTrackBegin(
                TAG + " [" + mDevice + "]", methodName, mDevice.hashCode());
    }

    // asyncTraceForTrackEnd for the current Bluetooth device.
    // This should only be called invoked within a state's enter(), processMessage(), and exit()
    // methods.
    public void asyncTraceForTrackEndForDevice() {
        boolean shouldTrace =
                mTraceCallCount.getAndUpdate(count -> count > 0 ? count - 1 : count) > 0;
        if (!shouldTrace) {
            debug(
                    "asyncTraceForTrackEndForDevice for "
                            + mDevice
                            + " had no matching asyncTraceForTrackBeginForDevice or was called too"
                            + " many times.");
            return;
        }
        BluetoothTrace.asyncTraceForTrackEnd(TAG + " [" + mDevice + "]", mDevice.hashCode());
    }

    private static String eventToString(int message) {
        return switch (message) {
            case -2 /* Special, from StateMachine.java */ -> "SM_INIT_CMD";
            case -1 /* Special, from StateMachine.java */ -> "SM_QUIT_CMD";
            case MSG_CONNECT -> "MSG_CONNECT";
            case MSG_DISCONNECT -> "MSG_DISCONNECT";
            case MSG_SDP_COMPLETE -> "MSG_SDP_COMPLETE";
            case MSG_SDP_FAILED -> "MSG_SDP_FAILED";
            case MSG_OBEX_CLIENT_CONNECTED -> "MSG_OBEX_CLIENT_CONNECTED";
            case MSG_OBEX_CLIENT_DISCONNECTED -> "MSG_OBEX_CLIENT_DISCONNECTED";
            case MSG_STORAGE_READY -> "MSG_STORAGE_READY";
            case MSG_ACCOUNT_ADDED -> "MSG_ACCOUNT_ADDED";
            case MSG_ACCOUNT_REMOVED -> "MSG_ACCOUNT_REMOVED";
            case MSG_DOWNLOAD -> "MSG_DOWNLOAD";
            case MSG_PHONEBOOK_METADATA_RECEIVED -> "MSG_PHONEBOOK_METADATA_RECEIVED";
            case MSG_PHONEBOOK_CONTACTS_RECEIVED -> "MSG_PHONEBOOK_CONTACTS_RECEIVED";
            case MSG_CONNECT_TIMEOUT -> "MSG_CONNECT_TIMEOUT";
            case MSG_DISCONNECT_TIMEOUT -> "MSG_DISCONNECT_TIMEOUT";
            default -> "Unknown (" + message + ")";
        };
    }

    private static String sdpCodeToString(int code) {
        return switch (code) {
            case SDP_SUCCESS -> "SDP_SUCCESS";
            case SDP_FAILED -> "SDP_FAILED";
            case SDP_BUSY -> "SDP_BUSY";
            default -> "Unknown (" + code + ")";
        };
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

    public void dump(StringBuilder sb) {
        ProfileService.println(sb, "  mDevice: " + mDevice + " " + this.toString());

        if (mSdpRecord != null) {
            ProfileService.println(
                    sb,
                    "    Server Version: "
                            + PbapSdpRecord.versionToString(mSdpRecord.getProfileVersion()));
        } else {
            ProfileService.println(sb, "    Server Version: Unknown, no SDP record");
        }

        ProfileService.println(sb, "    OBEX Client: " + mObexClient);

        ProfileService.println(sb, "    Download Batch Size: " + CONTACT_DOWNLOAD_BATCH_SIZE);

        int totalContacts = 0;
        int totalContactsDownloaded = 0;
        ProfileService.println(sb, "    Supported Repositories:");
        for (Phonebook pb : mPhonebooks.values()) {
            ProfileService.println(sb, "      " + pb);
            totalContacts += pb.getTotalNumberOfContacts();
            totalContactsDownloaded += pb.getNumberOfContactsDownloaded();
        }
        ProfileService.println(sb, "    Total Contacts: " + totalContacts);
        ProfileService.println(
                sb, "    Download Progress: " + totalContactsDownloaded + "/" + totalContacts);
    }
}
