/*
 * Copyright (C) 2020 The Android Open Source Project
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

package com.android.bluetooth.mapclient;

import static android.telephony.PhoneNumberUtils.areSamePhoneNumber;
import static android.telephony.PhoneNumberUtils.extractNetworkPortion;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothMapClient;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.ContentObserver;
import android.database.Cursor;
import android.net.Uri;
import android.os.UserManager;
import android.provider.BaseColumns;
import android.provider.Telephony;
import android.provider.Telephony.Mms;
import android.provider.Telephony.MmsSms;
import android.provider.Telephony.Sms;
import android.provider.Telephony.Threads;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.text.TextUtils;
import android.util.ArraySet;
import android.util.Log;
import android.util.Patterns;

import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.map.BluetoothMapbMessageMime;
import com.android.bluetooth.map.BluetoothMapbMessageMime.MimePart;
import com.android.vcard.VCardConstants;
import com.android.vcard.VCardEntry;
import com.android.vcard.VCardProperty;

import com.google.android.mms.pdu.PduHeaders;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;

class MapClientContent {
    private static final String TAG = MapClientContent.class.getSimpleName();

    private static final String INBOX_PATH = "telecom/msg/inbox";
    private static final int DEFAULT_CHARSET = 106;
    private static final int ORIGINATOR_ADDRESS_TYPE = 137;
    private static final int RECIPIENT_ADDRESS_TYPE = 151;

    private static final int NUM_RECENT_MSGS_TO_DUMP = 5;

    private enum Type {
        UNKNOWN,
        SMS,
        MMS
    }

    private enum Folder {
        INBOX(Sms.Inbox.CONTENT_URI, Mms.Inbox.CONTENT_URI),
        SENT(Sms.Sent.CONTENT_URI, Mms.Sent.CONTENT_URI);

        private final Uri mSmsUri;
        private final Uri mMmsUri;

        Folder(Uri smsUri, Uri mmsUri) {
            mSmsUri = smsUri;
            mMmsUri = mmsUri;
        }
    }

    private final HashMap<String, Uri> mHandleToUriMap = new HashMap<>();
    private final HashMap<Uri, MessageStatus> mUriToHandleMap = new HashMap<>();

    final ContentObserver mContentObserver;
    private final Context mContext;
    private final BluetoothDevice mDevice;
    private final Callbacks mCallbacks;
    private final ContentResolver mResolver;
    private final SubscriptionManager mSubscriptionManager;
    private final TelephonyManager mTelephonyManager;

    private String mPhoneNumber = null;

    private int mSubscriptionId = SubscriptionManager.INVALID_SUBSCRIPTION_ID;

    /** Callbacks API to notify about statusChanges as observed from the content provider */
    interface Callbacks {
        void onMessageStatusChanged(String handle, int status);
    }

    /**
     * MapClientContent manages all interactions between Bluetooth and the messaging provider.
     *
     * <p>Changes to the database are mirrored between the remote and local providers, specifically
     * new messages, changes to read status, and removal of messages.
     *
     * <p>Object is invalid after cleanUp() is called.
     *
     * <p>context: the context that all content provider interactions are conducted MceStateMachine:
     * the interface to send outbound updates such as when a message is read locally device: the
     * associated Bluetooth device used for associating messages with a subscription
     */
    MapClientContent(AdapterService adapterService, Callbacks callbacks, BluetoothDevice device) {
        mContext = adapterService;
        mDevice = device;
        mCallbacks = callbacks;
        mResolver = mContext.getContentResolver();
        mSubscriptionManager = mContext.getSystemService(SubscriptionManager.class);
        mTelephonyManager = mContext.getSystemService(TelephonyManager.class);
        mSubscriptionManager.addSubscriptionInfoRecord(
                mDevice.getAddress(),
                adapterService.getRemoteName(mDevice),
                0,
                SubscriptionManager.SUBSCRIPTION_TYPE_REMOTE_SIM);
        SubscriptionInfo info =
                mSubscriptionManager.getActiveSubscriptionInfoForIcc(mDevice.getAddress());
        if (info != null) {
            mSubscriptionId = info.getSubscriptionId();
        }

        mContentObserver =
                new ContentObserver(null) {
                    @Override
                    public boolean deliverSelfNotifications() {
                        return false;
                    }

                    @Override
                    public void onChange(boolean selfChange) {
                        verbose("onChange(self=" + selfChange + ")");
                        findChangeInDatabase();
                    }

                    @Override
                    public void onChange(boolean selfChange, Uri uri) {
                        verbose("onChange(self=" + selfChange + ", uri=" + uri.toString() + ")");
                        findChangeInDatabase();
                    }
                };

        clearMessages(mContext, mSubscriptionId);
        mResolver.registerContentObserver(Sms.CONTENT_URI, true, mContentObserver);
        mResolver.registerContentObserver(Mms.CONTENT_URI, true, mContentObserver);
        mResolver.registerContentObserver(MmsSms.CONTENT_URI, true, mContentObserver);
    }

    static void clearAllContent(Context context) {
        SubscriptionManager subscriptionManager =
                context.getSystemService(SubscriptionManager.class);
        List<SubscriptionInfo> subscriptions = subscriptionManager.getActiveSubscriptionInfoList();
        if (subscriptions == null) {
            Log.w(TAG, "[AllDevices] Active subscription list is missing");
            return;
        }
        for (SubscriptionInfo info : subscriptions) {
            if (info.getSubscriptionType() == SubscriptionManager.SUBSCRIPTION_TYPE_REMOTE_SIM) {
                clearMessages(context, info.getSubscriptionId());
                try {
                    subscriptionManager.removeSubscriptionInfoRecord(
                            info.getIccId(), SubscriptionManager.SUBSCRIPTION_TYPE_REMOTE_SIM);
                } catch (RuntimeException e) {
                    Log.w(TAG, "[AllDevices] cleanUp failed: " + e.toString());
                }
            }
        }
    }

    private void error(String message) {
        Log.e(TAG, "[" + mDevice + "] " + message);
    }

    private void warn(String message) {
        Log.w(TAG, "[" + mDevice + "] " + message);
    }

    private void warn(String message, Exception e) {
        Log.w(TAG, "[" + mDevice + "] " + message, e);
    }

    private void info(String message) {
        Log.i(TAG, "[" + mDevice + "] " + message);
    }

    private void debug(String message) {
        Log.d(TAG, "[" + mDevice + "] " + message);
    }

    private void verbose(String message) {
        Log.v(TAG, "[" + mDevice + "] " + message);
    }

    /**
     * This number is necessary for thread_id to work properly. thread_id is needed for (group) MMS
     * messages to be displayed/stitched correctly.
     */
    void setRemoteDeviceOwnNumber(String phoneNumber) {
        mPhoneNumber = canonicalizePhoneNumber(phoneNumber);
        debug("Own phone number received, number=" + mPhoneNumber);
    }

    String getRemoteDeviceOwnNumber() {
        return mPhoneNumber;
    }

    /**
     * storeMessage
     *
     * <p>Store a message in database with the associated handle and timestamp. The handle is used
     * to associate the local message with the remote message.
     */
    void storeMessage(Bmessage message, String handle, Long timestamp, boolean seen) {
        info(
                "storeMessage(time="
                        + timestamp
                        + "["
                        + toDatetimeString(timestamp)
                        + "]"
                        + ", handle="
                        + handle
                        + ", type="
                        + message.getType()
                        + ", folder="
                        + message.getFolder());

        UserManager userManager = mContext.getSystemService(UserManager.class);
        if (userManager != null
                && userManager.getUserRestrictions().getBoolean(UserManager.DISALLOW_SMS)) {
            warn("SMS is disallowed for the user, skip storing message");
            return;
        }

        switch (message.getType()) {
            case MMS -> storeMms(message, handle, timestamp, seen);
            case SMS_CDMA, SMS_GSM -> storeSms(message, handle, timestamp, seen);
            default -> debug("Request to store unsupported message type: " + message.getType());
        }
    }

    private void storeSms(Bmessage message, String handle, Long timestamp, boolean seen) {
        debug("storeSms");
        verbose(message.toString());
        final String recipients;
        if (INBOX_PATH.equals(message.getFolder())) {
            recipients = getOriginatorNumber(message);
        } else {
            recipients = getFirstRecipientNumber(message);
            if (recipients == null) {
                debug("invalid recipients");
                return;
            }
        }
        verbose("Received SMS from Number " + recipients);

        Uri contentUri =
                INBOX_PATH.equalsIgnoreCase(message.getFolder())
                        ? Sms.Inbox.CONTENT_URI
                        : Sms.Sent.CONTENT_URI;
        ContentValues values = new ContentValues();
        long threadId = getThreadId(message);
        int readStatus = message.getStatus() == Bmessage.Status.READ ? 1 : 0;

        values.put(Sms.THREAD_ID, threadId);
        values.put(Sms.ADDRESS, recipients);
        values.put(Sms.BODY, message.getBodyContent());
        values.put(Sms.SUBSCRIPTION_ID, mSubscriptionId);
        values.put(Sms.DATE, timestamp);
        values.put(Sms.READ, readStatus);
        values.put(Sms.SEEN, seen);

        Uri results = mResolver.insert(contentUri, values);
        if (results == null) {
            error("Failed to get SMS URI, insert failed. Dropping message.");
            return;
        }

        mHandleToUriMap.put(handle, results);
        mUriToHandleMap.put(results, new MessageStatus(handle, readStatus));
        debug("Map InsertedThread" + results);
    }

    /** deleteMessage remove a message from the local provider based on a remote change */
    void deleteMessage(String handle) {
        debug("deleting handle" + handle);
        Uri messageToChange = mHandleToUriMap.get(handle);
        if (messageToChange != null) {
            mResolver.delete(messageToChange, null);
        }
    }

    /** markRead mark a message read in the local provider based on a remote change */
    void markRead(String handle) {
        debug("marking read " + handle);
        Uri messageToChange = mHandleToUriMap.get(handle);
        if (messageToChange != null) {
            ContentValues values = new ContentValues();
            values.put(Sms.READ, 1);
            mResolver.update(messageToChange, values, null);
        }
    }

    /**
     * findChangeInDatabase compare the current state of the local content provider to the expected
     * state and propagate changes to the remote.
     */
    private void findChangeInDatabase() {
        HashMap<Uri, MessageStatus> originalUriToHandleMap;
        HashMap<Uri, MessageStatus> duplicateUriToHandleMap;

        originalUriToHandleMap = mUriToHandleMap;
        duplicateUriToHandleMap = new HashMap<>(originalUriToHandleMap);
        for (Uri uri : new Uri[] {Mms.CONTENT_URI, Sms.CONTENT_URI}) {
            try (Cursor cursor = mResolver.query(uri, null, null, null, null)) {
                while (cursor.moveToNext()) {
                    Uri index =
                            Uri.withAppendedPath(
                                    uri, cursor.getString(cursor.getColumnIndex("_id")));
                    int readStatus = cursor.getInt(cursor.getColumnIndex(Sms.READ));
                    MessageStatus currentMessage = duplicateUriToHandleMap.remove(index);
                    if (currentMessage != null && currentMessage.mRead != readStatus) {
                        verbose(currentMessage.mHandle);
                        currentMessage.mRead = readStatus;
                        mCallbacks.onMessageStatusChanged(
                                currentMessage.mHandle, BluetoothMapClient.READ);
                    }
                }
            }
        }
        for (Map.Entry record : duplicateUriToHandleMap.entrySet()) {
            verbose("Deleted " + ((MessageStatus) record.getValue()).mHandle);
            originalUriToHandleMap.remove(record.getKey());
            mCallbacks.onMessageStatusChanged(
                    ((MessageStatus) record.getValue()).mHandle, BluetoothMapClient.DELETED);
        }
    }

    private void storeMms(Bmessage message, String handle, Long timestamp, boolean seen) {
        debug("storeMms");
        verbose(message.toString());
        try {
            ContentValues values = new ContentValues();
            long threadId = getThreadId(message);
            BluetoothMapbMessageMime mmsBmessage = new BluetoothMapbMessageMime();
            mmsBmessage.parseMsgPart(message.getBodyContent());
            int read = message.getStatus() == Bmessage.Status.READ ? 1 : 0;
            Uri contentUri;
            int messageBox;
            if (INBOX_PATH.equalsIgnoreCase(message.getFolder())) {
                contentUri = Mms.Inbox.CONTENT_URI;
                messageBox = Mms.MESSAGE_BOX_INBOX;
            } else {
                contentUri = Mms.Sent.CONTENT_URI;
                messageBox = Mms.MESSAGE_BOX_SENT;
            }
            debug("Parsed");
            values.put(Mms.SUBSCRIPTION_ID, mSubscriptionId);
            values.put(Mms.THREAD_ID, threadId);
            values.put(Mms.DATE, timestamp / 1000L);
            values.put(Mms.TEXT_ONLY, true);
            values.put(Mms.MESSAGE_BOX, messageBox);
            values.put(Mms.READ, read);
            values.put(Mms.SEEN, seen);
            values.put(Mms.MESSAGE_TYPE, PduHeaders.MESSAGE_TYPE_SEND_REQ);
            values.put(Mms.MMS_VERSION, PduHeaders.CURRENT_MMS_VERSION);
            values.put(Mms.PRIORITY, PduHeaders.PRIORITY_NORMAL);
            values.put(Mms.READ_REPORT, PduHeaders.VALUE_NO);
            values.put(Mms.DELIVERY_REPORT, PduHeaders.VALUE_NO);
            values.put(Mms.LOCKED, 0);
            values.put(Mms.CONTENT_TYPE, "application/vnd.wap.multipart.related");
            values.put(Mms.MESSAGE_CLASS, PduHeaders.MESSAGE_CLASS_PERSONAL_STR);
            values.put(Mms.MESSAGE_SIZE, mmsBmessage.getSize());

            Uri results = mResolver.insert(contentUri, values);
            if (results == null) {
                error("Failed to get MMS entry URI. Cannot store MMS parts. Dropping message.");
                return;
            }

            mHandleToUriMap.put(handle, results);
            mUriToHandleMap.put(results, new MessageStatus(handle, read));

            debug("Map InsertedThread" + results);

            // Some Messenger Applications don't listen to address table changes and only listen
            // for message content changes. Adding the address parts first makes it so they're
            // already in the tables when a given app syncs due to content updates. Otherwise, we
            // risk a race where the address content may not be ready.
            storeAddressPart(message, results);

            for (MimePart part : mmsBmessage.getMimeParts()) {
                storeMmsPart(part, results);
            }
        } catch (RuntimeException e) {
            error("Error while storing MMS: " + e.toString());
            throw e;
        }
    }

    private Uri storeMmsPart(MimePart messagePart, Uri messageUri) {
        ContentValues values = new ContentValues();
        values.put(Mms.Part.CONTENT_TYPE, "text/plain");
        values.put(Mms.Part.CHARSET, DEFAULT_CHARSET);
        values.put(Mms.Part.FILENAME, "text_1.txt");
        values.put(Mms.Part.NAME, "text_1.txt");
        values.put(Mms.Part.CONTENT_ID, messagePart.mContentId);
        values.put(Mms.Part.CONTENT_LOCATION, messagePart.mContentLocation);
        values.put(Mms.Part.TEXT, messagePart.getDataAsString());

        Uri contentUri = Uri.parse(messageUri.toString() + "/part");
        Uri results = mResolver.insert(contentUri, values);

        if (results == null) {
            warn("failed to insert MMS part");
            return null;
        }

        debug("Inserted" + results);
        return results;
    }

    private void storeAddressPart(Bmessage message, Uri messageUri) {
        ContentValues values = new ContentValues();
        Uri contentUri = Uri.parse(messageUri.toString() + "/addr");
        String originator = getOriginatorNumber(message);
        values.put(Mms.Addr.CHARSET, DEFAULT_CHARSET);
        values.put(Mms.Addr.ADDRESS, originator);
        values.put(Mms.Addr.TYPE, ORIGINATOR_ADDRESS_TYPE);

        Uri results = mResolver.insert(contentUri, values);
        if (results == null) {
            warn("failed to insert originator address");
        }

        Set<String> messageContacts = new ArraySet<>();
        getRecipientsFromMessage(message, messageContacts);
        for (String recipient : messageContacts) {
            values.put(Mms.Addr.ADDRESS, recipient);
            values.put(Mms.Addr.TYPE, RECIPIENT_ADDRESS_TYPE);
            results = mResolver.insert(contentUri, values);
            if (results == null) {
                warn("failed to insert recipient address");
            }
        }
    }

    /** cleanUp clear the subscription info and content on shutdown */
    void cleanUp() {
        debug("cleanUp(device=" + mDevice + ", subscriptionId=" + mSubscriptionId);
        mResolver.unregisterContentObserver(mContentObserver);
        clearMessages(mContext, mSubscriptionId);
        try {
            mSubscriptionManager.removeSubscriptionInfoRecord(
                    mDevice.getAddress(), SubscriptionManager.SUBSCRIPTION_TYPE_REMOTE_SIM);
            mSubscriptionId = SubscriptionManager.INVALID_SUBSCRIPTION_ID;
        } catch (RuntimeException e) {
            warn("cleanUp failed: " + e.toString());
        }
    }

    /** clearMessages clean up the content provider on startup */
    private static void clearMessages(Context context, int subscriptionId) {
        Log.d(TAG, "[AllDevices] clearMessages(subscriptionId=" + subscriptionId + ")");

        ContentResolver resolver = context.getContentResolver();
        StringBuilder threadsBuilder = new StringBuilder();

        Uri uri = Threads.CONTENT_URI.buildUpon().appendQueryParameter("simple", "true").build();
        try (Cursor threadCursor = resolver.query(uri, null, null, null, null)) {
            while (threadCursor.moveToNext()) {
                threadsBuilder
                        .append(threadCursor.getInt(threadCursor.getColumnIndex(Threads._ID)))
                        .append(", ");
            }
        }

        resolver.delete(
                Sms.CONTENT_URI,
                Sms.SUBSCRIPTION_ID + " =? ",
                new String[] {Integer.toString(subscriptionId)});
        resolver.delete(
                Mms.CONTENT_URI,
                Mms.SUBSCRIPTION_ID + " =? ",
                new String[] {Integer.toString(subscriptionId)});
        if (threadsBuilder.length() > 2) {
            String threads = threadsBuilder.substring(0, threadsBuilder.length() - 2);
            resolver.delete(Threads.CONTENT_URI, Threads._ID + " IN (" + threads + ")", null);
        }
    }

    /**
     * Get or assign a Telephony Thread ID for the given message
     *
     * <p>Utilize the originator and recipients list to build a list of participants, and obtain a
     * Thread ID from Telephony, via {@link Threads#getOrCreateThreadId}. This method finds the
     * thread ID associated with the given list of participants, otherwise it will create a new
     * thread.
     *
     * <p>Note that group threads typically do _not_ include ourselves as part of the participant
     * list. Our own number being part of a message thread is typically implied. However, the MAP
     * Client specification doesn't include a way to deterministically know the remote device's own
     * number. The state machine logic, which owns this MapClientContent, tries to determine our own
     * number, and passes it MapClientContent. This number, if available, is used in a
     * pre-processing step before creating the thread ID.
     *
     * <p>Other pre-processing steps include canonicalizing phone numbers and removing duplicates.
     *
     * @param message the message to get the thread ID for
     * @return Telephony thread ID, or {@link Telephony.Threads#COMMON_THREAD} if the thread ID
     *     cannot be determined
     */
    private long getThreadId(Bmessage message) {
        // Build the participants list from the originator (sender) and recipients list (for groups)
        Set<String> participants = new ArraySet<>();
        String originator = getOriginatorNumber(message);
        if (originator != null) {
            participants.add(originator);
        }
        getRecipientsFromMessage(message, participants);

        // If we have no participants, use the common thread
        if (participants.isEmpty()) {
            debug("getThreadId(msg=" + message + "): threadId=COMMON_THREAD, contacts empty");
            return Telephony.Threads.COMMON_THREAD;
        }

        // For group messages, we remove our own number from the participant list if we know it.
        // Note that its possible we don't know our own number.
        if (participants.size() > 1) {
            if (mPhoneNumber == null) {
                warn("getThreadId(): Own phone number not known. Thread may include own number");
            }
            final String networkCountryIso = mTelephonyManager.getNetworkCountryIso();
            participants.removeIf(
                    number -> areSamePhoneNumber(number, mPhoneNumber, networkCountryIso));
        }

        // Get or create the Thread ID from Telephony
        long threadId = Telephony.Threads.getOrCreateThreadId(mContext, participants);
        debug("getThreadId(msg=" + message + "): threadId=" + threadId);
        return threadId;
    }

    private static boolean isPhoneNumber(String number) {
        if (TextUtils.isEmpty(number)) {
            return false;
        }

        Matcher match = Patterns.PHONE.matcher(number);
        return match.matches();
    }

    /**
     * Canonicalize a phone number by formatting it using the system's phone number utils.
     *
     * <p>This function reduces potentially differently formatted numbers to a consistent
     * representation. For example, +1(555)123-4567, 555-123-4567, (555)1234567 etc. all become the
     * same representation.
     *
     * <p>If a phone number appears to be alphanumeric in nature (i.e. a vanity number like
     * "1-800-GOO-0G13" or special carrier number like "GOOGLE"), then we don't change it. If the
     * core extractNetwotkPortion returns null or empty, we just use the input string
     *
     * <p>All this helps ensure that messages with the same person that use differently formatted
     * phone numbers are grouped into the same thread. It ensures we generate threads for
     * non-standard numbers or vanity numbers properly too.
     *
     * <p>Note: Telephony has a similar process, implemented in {@link
     * MmsSmsProvider#getSingleAddressId}, which this is based on.
     */
    private static String canonicalizePhoneNumber(String number) {
        if (!Flags.mapClientLoosenCanonicalization()) {
            String canonical = extractNetworkPortion(number);
            Log.v(TAG, "canonicalizePhoneNumber(number=" + number + "): out=" + canonical);
            return canonical;
        }

        boolean isPhoneNumber = isPhoneNumber(number);
        String canonical = isPhoneNumber ? extractNetworkPortion(number) : number;
        if (TextUtils.isEmpty(canonical)) {
            canonical = number;
        }
        Log.v(TAG, "canonicalizePhoneNumber(number=" + number + "): out=" + canonical);
        return canonical;
    }

    private static void getRecipientsFromMessage(Bmessage message, Set<String> messageContacts) {
        message.getRecipients().stream()
                .map(recipient -> recipient.getPhoneList())
                .filter(phoneData -> phoneData != null && !phoneData.isEmpty())
                .map(phoneData -> canonicalizePhoneNumber(phoneData.get(0).getNumber()))
                .forEach(messageContacts::add);
    }

    private static String getOriginatorNumber(Bmessage message) {
        VCardEntry originator = message.getOriginator();
        if (originator == null) {
            return null;
        }

        List<VCardEntry.PhoneData> phoneData = originator.getPhoneList();
        if (phoneData == null || phoneData.isEmpty()) {
            return null;
        }

        return canonicalizePhoneNumber(phoneData.get(0).getNumber());
    }

    private static String getFirstRecipientNumber(Bmessage message) {
        List<VCardEntry> recipients = message.getRecipients();
        if (recipients == null || recipients.isEmpty()) {
            return null;
        }

        List<VCardEntry.PhoneData> phoneData = recipients.get(0).getPhoneList();
        if (phoneData == null || phoneData.isEmpty()) {
            return null;
        }

        return phoneData.get(0).getNumber();
    }

    /**
     * addThreadContactToEntries utilizing the thread id fill in the appropriate fields of bmsg with
     * the intended recipients
     */
    boolean addThreadContactsToEntries(Bmessage bmsg, String thread) {
        String threadId = Uri.parse(thread).getLastPathSegment();
        Uri uri = Uri.withAppendedPath(MmsSms.CONTENT_CONVERSATIONS_URI, threadId + "/recipients");

        debug(
                ("addThreadContactsToEntries(thread=" + thread + "): ")
                        + ("threadId=" + threadId)
                        + (", uri=" + uri));

        try (Cursor cursor = mResolver.query(uri, null, null, null, null)) {
            if (cursor.moveToNext()) {
                String recipients = cursor.getString(cursor.getColumnIndex("recipient_ids"));
                verbose("addThreadContactsToEntries(thread=" + thread + "): ids=" + recipients);
                addRecipientsToEntries(bmsg, recipients.split(" "));
                return true;
            } else {
                warn("addThreadContactsToEntries(thread=" + thread + "): Thread Not Found");
                return false;
            }
        }
    }

    private void addRecipientsToEntries(Bmessage bmsg, String[] recipients) {
        verbose("CONTACT LIST: " + Arrays.toString(recipients));
        for (String recipient : recipients) {
            try (Cursor cursor =
                    mResolver.query(
                            Uri.parse("content://mms-sms/canonical-address/" + recipient),
                            null,
                            null,
                            null,
                            null)) {
                while (cursor.moveToNext()) {
                    String number = cursor.getString(cursor.getColumnIndex(Mms.Addr.ADDRESS));
                    verbose("CONTACT number: " + number);
                    VCardEntry destEntry = new VCardEntry();
                    VCardProperty destEntryPhone = new VCardProperty();
                    destEntryPhone.setName(VCardConstants.PROPERTY_TEL);
                    destEntryPhone.addValues(number);
                    destEntry.addProperty(destEntryPhone);
                    bmsg.addRecipient(destEntry);
                }
            }
        }
    }

    /**
     * Get the total number of messages we've stored under this device's subscription ID, for a
     * given message source, provided by the "uri" parameter.
     */
    private int getStoredMessagesCount(Uri uri) {
        if (mSubscriptionId == SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
            verbose("getStoredMessagesCount(uri=" + uri + "): Failed, no subscription ID");
            return 0;
        }

        Cursor cursor = null;
        if (Sms.CONTENT_URI.equals(uri)
                || Sms.Inbox.CONTENT_URI.equals(uri)
                || Sms.Sent.CONTENT_URI.equals(uri)) {
            cursor =
                    mResolver.query(
                            uri,
                            new String[] {"count(*)"},
                            Sms.SUBSCRIPTION_ID + " =? ",
                            new String[] {Integer.toString(mSubscriptionId)},
                            null);
        } else if (Mms.CONTENT_URI.equals(uri)
                || Mms.Inbox.CONTENT_URI.equals(uri)
                || Mms.Sent.CONTENT_URI.equals(uri)) {
            cursor =
                    mResolver.query(
                            uri,
                            new String[] {"count(*)"},
                            Mms.SUBSCRIPTION_ID + " =? ",
                            new String[] {Integer.toString(mSubscriptionId)},
                            null);
        } else if (Threads.CONTENT_URI.equals(uri)) {
            uri = Threads.CONTENT_URI.buildUpon().appendQueryParameter("simple", "true").build();
            cursor = mResolver.query(uri, new String[] {"count(*)"}, null, null, null);
        }

        if (cursor == null) {
            return 0;
        }

        int count = 0;
        if (cursor.moveToFirst()) {
            count = cursor.getInt(0);
        }
        cursor.close();
        return count;
    }

    private List<MessageDumpElement> getRecentMessagesFromFolder(Folder folder) {
        List<MessageDumpElement> messages = new ArrayList<>();
        for (Uri uri : new Uri[] {folder.mSmsUri, folder.mMmsUri}) {
            messages.addAll(getMessagesFromUri(uri));
        }
        verbose(
                "getRecentMessagesFromFolder: "
                        + folder
                        + ", "
                        + messages.size()
                        + " messages found.");

        Collections.sort(messages);
        if (messages.size() > NUM_RECENT_MSGS_TO_DUMP) {
            return messages.subList(0, NUM_RECENT_MSGS_TO_DUMP);
        }
        return messages;
    }

    private List<MessageDumpElement> getMessagesFromUri(Uri uri) {
        debug("getMessagesFromUri: uri=" + uri);
        List<MessageDumpElement> messages = new ArrayList<>();

        if (mSubscriptionId == SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
            warn("getMessagesFromUri: Failed, no subscription ID");
            return messages;
        }

        Type type = getMessageTypeFromUri(uri);
        if (type == Type.UNKNOWN) {
            warn("getMessagesFromUri: unknown message type");
            return messages;
        }

        String[] selectionArgs = new String[] {Integer.toString(mSubscriptionId)};
        String limit = " LIMIT " + NUM_RECENT_MSGS_TO_DUMP;
        String[] projection = null;
        String selectionClause = null;
        String threadIdColumnName = null;
        String timestampColumnName = null;

        if (type == Type.SMS) {
            projection = new String[] {BaseColumns._ID, Sms.THREAD_ID, Sms.DATE};
            selectionClause = Sms.SUBSCRIPTION_ID + " =? ";
            threadIdColumnName = Sms.THREAD_ID;
            timestampColumnName = Sms.DATE;
        } else if (type == Type.MMS) {
            projection = new String[] {BaseColumns._ID, Mms.THREAD_ID, Mms.DATE};
            selectionClause = Mms.SUBSCRIPTION_ID + " =? ";
            threadIdColumnName = Mms.THREAD_ID;
            timestampColumnName = Mms.DATE;
        }

        Cursor cursor =
                mResolver.query(
                        uri,
                        projection,
                        selectionClause,
                        selectionArgs,
                        timestampColumnName + " DESC" + limit);

        try {
            if (cursor == null) {
                warn("getMessagesFromUri: null cursor for uri=" + uri);
                return messages;
            }
            verbose("Number of rows in cursor = " + cursor.getCount() + ", for uri=" + uri);

            cursor.moveToPosition(-1);
            while (cursor.moveToNext()) {
                // Even though {@link storeSms} and {@link storeMms} use Uris that contain the
                // folder name (e.g., {@code Sms.Inbox.CONTENT_URI}), the Uri returned by
                // {@link ContentResolver#insert} does not (e.g., {@code Sms.CONTENT_URI}).
                // Therefore, the Uris in the keyset of {@code mUriToHandleMap} do not contain
                // the folder name, but unfortunately, the Uri passed in to query the database
                // does contains the folder name, so we can't simply append messageId to the
                // passed-in Uri.
                String messageId = cursor.getString(cursor.getColumnIndex(BaseColumns._ID));
                Uri messageUri =
                        Uri.withAppendedPath(
                                type == Type.SMS ? Sms.CONTENT_URI : Mms.CONTENT_URI, messageId);

                MessageStatus handleAndStatus = mUriToHandleMap.get(messageUri);
                String messageHandle = "<unknown>";
                if (handleAndStatus == null) {
                    warn("getMessagesFromUri: no entry for message uri=" + messageUri);
                } else {
                    messageHandle = handleAndStatus.mHandle;
                }

                long timestamp = cursor.getLong(cursor.getColumnIndex(timestampColumnName));
                // TODO: why does `storeMms` truncate down to the seconds instead of keeping it
                // millisec, like `storeSms`?
                if (type == Type.MMS) {
                    timestamp *= 1000L;
                }

                messages.add(
                        new MessageDumpElement(
                                messageHandle,
                                messageUri,
                                timestamp,
                                cursor.getLong(cursor.getColumnIndex(threadIdColumnName)),
                                type));
            }
        } catch (RuntimeException e) {
            warn("Exception when querying db for dumpsys", e);
        } finally {
            cursor.close();
        }
        return messages;
    }

    private static Type getMessageTypeFromUri(Uri uri) {
        if (Sms.CONTENT_URI.equals(uri)
                || Sms.Inbox.CONTENT_URI.equals(uri)
                || Sms.Sent.CONTENT_URI.equals(uri)) {
            return Type.SMS;
        } else if (Mms.CONTENT_URI.equals(uri)
                || Mms.Inbox.CONTENT_URI.equals(uri)
                || Mms.Sent.CONTENT_URI.equals(uri)) {
            return Type.MMS;
        } else {
            return Type.UNKNOWN;
        }
    }

    public void dump(StringBuilder sb) {
        sb.append("    Device Message DB:");
        sb.append("\n      Subscription ID: ").append(mSubscriptionId);
        if (mSubscriptionId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
            sb.append("\n      SMS Messages (Inbox/Sent/Total): ")
                    .append(getStoredMessagesCount(Sms.Inbox.CONTENT_URI))
                    .append(" / ")
                    .append(getStoredMessagesCount(Sms.Sent.CONTENT_URI))
                    .append(" / ")
                    .append(getStoredMessagesCount(Sms.CONTENT_URI));

            sb.append("\n      MMS Messages (Inbox/Sent/Total): ")
                    .append(getStoredMessagesCount(Mms.Inbox.CONTENT_URI))
                    .append(" / ")
                    .append(getStoredMessagesCount(Mms.Sent.CONTENT_URI))
                    .append(" / ")
                    .append(getStoredMessagesCount(Mms.CONTENT_URI));

            sb.append("\n      Threads: ").append(getStoredMessagesCount(Threads.CONTENT_URI));

            sb.append("\n      Most recent 'Sent' messages:");
            sb.append("\n        ").append(MessageDumpElement.getFormattedColumnNames());
            for (MessageDumpElement e : getRecentMessagesFromFolder(Folder.SENT)) {
                sb.append("\n        ").append(e);
            }
            sb.append("\n      Most recent 'Inbox' messages:");
            sb.append("\n        ").append(MessageDumpElement.getFormattedColumnNames());
            for (MessageDumpElement e : getRecentMessagesFromFolder(Folder.INBOX)) {
                sb.append("\n        ").append(e);
            }
        }
        sb.append("\n");
    }

    /**
     * MessageStatus
     *
     * <p>Helper class to store associations between remote and local provider based on message
     * handle and read status
     */
    static class MessageStatus {

        String mHandle;
        int mRead;

        MessageStatus(String handle, int read) {
            mHandle = handle;
            mRead = read;
        }

        @Override
        public boolean equals(Object obj) {
            if (obj == this) {
                return true;
            }

            if (!(obj instanceof MessageStatus other)) {
                return false;
            }

            return other.mHandle.equals(mHandle);
        }

        @Override
        public int hashCode() {
            return Objects.hash(mHandle);
        }
    }

    @SuppressWarnings("GoodTime") // Use system time zone to render times for logging
    private static String toDatetimeString(long epochMillis) {
        return DateTimeFormatter.ofPattern("MM-dd HH:mm:ss.SSS")
                .format(
                        Instant.ofEpochMilli(epochMillis)
                                .atZone(ZoneId.systemDefault())
                                .toLocalDateTime());
    }

    private record MessageDumpElement(
            String handle, Uri uri, long timestamp, long threadId, Type type)
            implements Comparable<MessageDumpElement> {

        static String getFormattedColumnNames() {
            return String.format(
                    "%-19s %s %-16s %s %s", "Timestamp", "ThreadId", "Handle", "Type", "Uri");
        }

        @Override
        public String toString() {
            return String.format(
                    "%-19s %8d %-16s %-4s %s",
                    toDatetimeString(timestamp), threadId, handle, type, uri);
        }

        @Override
        public int compareTo(MessageDumpElement e) {
            // we want reverse chronological.
            if (this.timestamp < e.timestamp) {
                return 1;
            } else if (this.timestamp > e.timestamp) {
                return -1;
            } else {
                return 0;
            }
        }
    }
}
