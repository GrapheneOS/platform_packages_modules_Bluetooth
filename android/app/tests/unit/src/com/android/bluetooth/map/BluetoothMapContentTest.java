/*
 * Copyright (C) 2022 The Android Open Source Project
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

package com.android.bluetooth.map;

import static com.android.bluetooth.TestUtils.mockGetSystemService;

import static com.google.common.truth.Truth.assertThat;

import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;

import android.content.ContentResolver;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.flag.junit.SetFlagsRule;
import android.provider.BaseColumns;
import android.provider.ContactsContract;
import android.provider.Telephony;
import android.provider.Telephony.Threads;
import android.telephony.PhoneNumberUtils;
import android.telephony.TelephonyManager;
import android.text.util.Rfc822Token;
import android.text.util.Rfc822Tokenizer;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.bluetooth.SignedLongLong;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.map.BluetoothMapContent.FilterInfo;
import com.android.bluetooth.map.BluetoothMapUtils.TYPE;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import com.google.android.mms.pdu.PduHeaders;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.Spy;

import java.io.ByteArrayInputStream;
import java.io.FileDescriptor;
import java.io.FileNotFoundException;
import java.io.InputStream;
import java.util.HashMap;

/** Test cases for {@link BluetoothMapContent}. */
@RunWith(BluetoothTestRunner.class)
public class BluetoothMapContentTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();

    @Mock private AdapterService mAdapterService;
    @Mock private BluetoothMapService mMapService;
    @Mock private BluetoothMapAccountItem mAccountItem;
    @Mock private BluetoothMapMasInstance mMasInstance;
    @Mock private TelephonyManager mTelephonyManager;
    @Mock private ContentResolver mContentResolver;
    @Mock private BluetoothMapAppParams mParams;
    @Spy private BluetoothMethodProxy mMapMethodProxy = BluetoothMethodProxy.getInstance();

    private static final String TEST_TEXT = "text";
    private static final String TEST_TO_ADDRESS = "toName (toAddress) <to@google.com>";
    private static final String TEST_CC_ADDRESS = "ccName (ccAddress) <cc@google.com>";
    private static final String TEST_BCC_ADDRESS = "bccName (bccAddress) <bcc@google.com>";
    private static final String TEST_FROM_ADDRESS = "fromName (fromAddress) <from@google.com>";
    private static final String TEST_ADDRESS = "111-1111-1111";
    private static final long TEST_DATE_SMS = 4;
    private static final long TEST_DATE_MMS = 3;
    private static final long TEST_DATE_EMAIL = 2;
    private static final long TEST_DATE_IM = 1;
    private static final String TEST_NAME = "test_name";
    private static final String TEST_FORMATTED_NAME = "test_formatted_name";
    private static final String TEST_PHONE = "test_phone";
    private static final String TEST_PHONE_NAME = "test_phone_name";
    private static final long TEST_ID = 1;
    private static final String TEST_ID_STRING = "1";
    private static final long TEST_INBOX_FOLDER_ID = BluetoothMapContract.FOLDER_ID_INBOX;
    private static final long TEST_SENT_FOLDER_ID = BluetoothMapContract.FOLDER_ID_SENT;
    private static final String TEST_SUBJECT = "subject";
    private static final long TEST_DATE = 1;
    private static final String TEST_MESSAGE_ID = "test_message_id";
    private static final String TEST_FIRST_BT_UID = "1111";
    private static final String TEST_FIRST_BT_UCI_RECIPIENT = "test_first_bt_uci_recipient";
    private static final String TEST_FIRST_BT_UCI_ORIGINATOR = "test_first_bt_uci_originator";
    private static final int TEST_NO_FILTER = 0;
    private static final String TEST_CONTACT_NAME_FILTER = "test_contact_name_filter";
    private static final int TEST_SIZE = 1;
    private static final int TEST_TEXT_ONLY = 1;
    private static final int TEST_READ_TRUE = 1;
    private static final int TEST_READ_FALSE = 0;
    private static final int TEST_PRIORITY_HIGH = 1;
    private static final int TEST_SENT_YES = 2;
    private static final int TEST_SENT_NO = 1;
    private static final int TEST_PROTECTED = 1;
    private static final int TEST_ATTACHMENT_TRUE = 1;
    private static final String TEST_DELIVERY_STATE = "delivered";
    private static final long TEST_THREAD_ID = 1;
    private static final String TEST_ATTACHMENT_MIME_TYPE = "test_mime_type";
    private static final String TEST_YES = "yes";
    private static final String TEST_NO = "no";
    private static final String TEST_RECEPTION_STATUS = "complete";
    private static final String TEST_EMAIL = "test@google.com";

    private BluetoothMapContent mContent;
    private FilterInfo mInfo;
    private BluetoothMapMessageListingElement mMessageListingElement;
    private BluetoothMapConvoListingElement mConvoListingElement;
    private BluetoothMapFolderElement mCurrentFolder;

    @Before
    public void setUp() {
        BluetoothMethodProxy.setInstanceForTesting(mMapMethodProxy);

        mContent =
                new BluetoothMapContent(mAdapterService, mMapService, mAccountItem, mMasInstance);
        mInfo = new FilterInfo();
        mMessageListingElement = new BluetoothMapMessageListingElement(mMapService);
        mConvoListingElement = new BluetoothMapConvoListingElement();
        mCurrentFolder = new BluetoothMapFolderElement("current", null);
    }

    @After
    public void tearDown() {
        BluetoothMethodProxy.setInstanceForTesting(null);
    }

    @Test
    public void constructor_withNonNullAccountItem() {
        BluetoothMapContent content =
                new BluetoothMapContent(mAdapterService, mMapService, mAccountItem, mMasInstance);

        assertThat(content.mBaseUri).isNotNull();
    }

    @Test
    public void constructor_withNullAccountItem() {
        BluetoothMapContent content =
                new BluetoothMapContent(mAdapterService, mMapService, null, mMasInstance);

        assertThat(content.mBaseUri).isNull();
    }

    @Test
    public void getTextPartsMms() {
        final long id = 1111;
        Cursor cursor = mock(Cursor.class);
        doReturn(true).when(cursor).moveToFirst();
        doReturn(1).when(cursor).getColumnIndex("ct");
        doReturn("text/plain").when(cursor).getString(1);
        doReturn(2).when(cursor).getColumnIndex("text");
        doReturn(TEST_TEXT).when(cursor).getString(2);
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        assertThat(BluetoothMapContent.getTextPartsMms(mContentResolver, id)).isEqualTo(TEST_TEXT);
    }

    @Test
    public void getContactNameFromPhone() {
        String phoneName = "testPhone";
        Cursor cursor = mock(Cursor.class);
        doReturn(1).when(cursor).getColumnIndex(ContactsContract.Contacts.DISPLAY_NAME);
        doReturn(1).when(cursor).getCount();
        doReturn(TEST_TEXT).when(cursor).getString(1);
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        assertThat(BluetoothMapContent.getContactNameFromPhone(phoneName, mContentResolver))
                .isEqualTo(TEST_TEXT);
    }

    @Test
    public void getCanonicalAddressSms() {
        int threadId = 0;
        Cursor cursor = mock(Cursor.class);
        doReturn(true).when(cursor).moveToFirst();
        doReturn("recipientIdOne recipientIdTwo").when(cursor).getString(0);
        doReturn(1).when(cursor).getColumnIndex(Telephony.CanonicalAddressesColumns.ADDRESS);
        doReturn("recipientAddress").when(cursor).getString(1);
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        assertThat(BluetoothMapContent.getCanonicalAddressSms(mContentResolver, threadId))
                .isEqualTo("recipientAddress");
    }

    @Test
    public void getAddressMms() {
        long id = 1111;
        int type = 0;
        Cursor cursor = mock(Cursor.class);
        doReturn(true).when(cursor).moveToFirst();
        doReturn(1).when(cursor).getColumnIndex(Telephony.Mms.Addr.ADDRESS);
        doReturn(TEST_TEXT).when(cursor).getString(1);
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        assertThat(BluetoothMapContent.getAddressMms(mContentResolver, id, type))
                .isEqualTo(TEST_TEXT);
    }

    @Test
    public void setAttachment_withTypeMms() {
        doReturn((long) BluetoothMapContent.MASK_ATTACHMENT_SIZE).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_MMS;
        mInfo.mMmsColTextOnly = 0;
        mInfo.mMmsColAttachmentSize = 1;
        MatrixCursor cursor =
                new MatrixCursor(new String[] {"MmsColTextOnly", "MmsColAttachmentSize"});
        cursor.addRow(new Object[] {0, -1});
        cursor.moveToFirst();

        mContent.setAttachment(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getAttachmentSize()).isEqualTo(1);
    }

    @Test
    public void setAttachment_withTypeEmail() {
        doReturn((long) BluetoothMapContent.MASK_ATTACHMENT_SIZE).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_EMAIL;
        mInfo.mMessageColAttachment = 0;
        mInfo.mMessageColAttachmentSize = 1;
        MatrixCursor cursor =
                new MatrixCursor(new String[] {"MessageColAttachment", "MessageColAttachmentSize"});
        cursor.addRow(new Object[] {1, 0});
        cursor.moveToFirst();

        mContent.setAttachment(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getAttachmentSize()).isEqualTo(1);
    }

    @Test
    public void setAttachment_withTypeIm() {
        int featureMask = 1 << 9;
        long parameterMask = 0x00100400;
        doReturn(parameterMask).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_IM;
        mInfo.mMessageColAttachment = 0;
        mInfo.mMessageColAttachmentSize = 1;
        mInfo.mMessageColAttachmentMime = 2;
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MessageColAttachment",
                            "MessageColAttachmentSize",
                            "MessageColAttachmentMime"
                        });
        cursor.addRow(new Object[] {1, 0, "test_mime_type"});
        cursor.moveToFirst();

        mContent.setRemoteFeatureMask(featureMask);
        mContent.setAttachment(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getAttachmentSize()).isEqualTo(1);
        assertThat(mMessageListingElement.getAttachmentMimeTypes()).isEqualTo("test_mime_type");
    }

    @Test
    public void setRemoteFeatureMask() {
        int featureMask = 1 << 9;

        mContent.setRemoteFeatureMask(featureMask);

        assertThat(mContent.getRemoteFeatureMask()).isEqualTo(featureMask);
        assertThat(mContent.mMsgListingVersion)
                .isEqualTo(BluetoothMapUtils.MAP_MESSAGE_LISTING_FORMAT_V11);
    }

    @Test
    public void setConvoWhereFilterSmsMms() throws Exception {
        doReturn(0).when(mParams).getFilterMessageType();
        doReturn(0x03).when(mParams).getFilterReadStatus();
        long lastActivity = 1L;
        doReturn(lastActivity).when(mParams).getFilterLastActivityBegin();
        doReturn(lastActivity).when(mParams).getFilterLastActivityEnd();
        String convoId = "1111";
        doReturn(SignedLongLong.fromString(convoId)).when(mParams).getFilterConvoId();
        StringBuilder selection = new StringBuilder();

        mContent.setConvoWhereFilterSmsMms(selection, mInfo, mParams);

        StringBuilder expected = new StringBuilder();
        expected.append(" AND ").append(Threads.READ).append(" = 0");
        expected.append(" AND ").append(Threads.READ).append(" = 1");
        expected.append(" AND ").append(Threads.DATE).append(" >= ").append(lastActivity);
        expected.append(" AND ").append(Threads.DATE).append(" <= ").append(lastActivity);
        expected.append(" AND ")
                .append(Threads._ID)
                .append(" = ")
                .append(SignedLongLong.fromString(convoId).leastSignificantBits());
        assertThat(selection.toString()).isEqualTo(expected.toString());
    }

    @Test
    public void setDateTime_withTypeSms() {
        doReturn((long) BluetoothMapContent.MASK_DATETIME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mSmsColDate = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"SmsColDate"});
        cursor.addRow(new Object[] {2L});
        cursor.moveToFirst();

        mContent.setDateTime(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getDateTime()).isEqualTo(2L);
    }

    @Test
    public void setDateTime_withTypeMms() {
        doReturn((long) BluetoothMapContent.MASK_DATETIME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_MMS;
        mInfo.mMmsColDate = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"MmsColDate"});
        cursor.addRow(new Object[] {2L});
        cursor.moveToFirst();

        mContent.setDateTime(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getDateTime()).isEqualTo(2L * 1000L);
    }

    @Test
    public void setDateTime_withTypeIM() {
        doReturn((long) BluetoothMapContent.MASK_DATETIME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_IM;
        mInfo.mMessageColDate = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"MessageColDate"});
        cursor.addRow(new Object[] {2L});
        cursor.moveToFirst();

        mContent.setDateTime(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getDateTime()).isEqualTo(2L);
    }

    @Test
    public void setDeliveryStatus() {
        doReturn((long) BluetoothMapContent.MASK_DELIVERY_STATUS).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_EMAIL;
        mInfo.mMessageColDelivery = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"MessageColDelivery"});
        cursor.addRow(new Object[] {"test_delivery_status"});
        cursor.moveToFirst();

        mContent.setDeliveryStatus(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getDeliveryStatus()).isEqualTo("test_delivery_status");
    }

    @Test
    public void setFilterInfo() {
        mockGetSystemService(mAdapterService, TelephonyManager.class, mTelephonyManager);
        doReturn(TelephonyManager.PHONE_TYPE_GSM).when(mTelephonyManager).getPhoneType();

        mContent.setFilterInfo(mInfo);

        assertThat(mInfo.mPhoneType).isEqualTo(TelephonyManager.PHONE_TYPE_GSM);
    }

    @Test
    public void smsSelected_withInvalidFilter() {
        doReturn(BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getFilterMessageType();

        assertThat(mContent.smsSelected(mInfo, mParams)).isTrue();
    }

    @Test
    public void smsSelected_withNoFilter() {
        doReturn(TEST_NO_FILTER).when(mParams).getFilterMessageType();

        assertThat(mContent.smsSelected(mInfo, mParams)).isTrue();
    }

    @Test
    public void smsSelected_withSmsCdmaExcludeFilter_andPhoneTypeGsm() {
        doReturn(BluetoothMapAppParams.FILTER_NO_SMS_CDMA).when(mParams).getFilterMessageType();

        mInfo.mPhoneType = TelephonyManager.PHONE_TYPE_GSM;
        assertThat(mContent.smsSelected(mInfo, mParams)).isTrue();

        mInfo.mPhoneType = TelephonyManager.PHONE_TYPE_CDMA;
        assertThat(mContent.smsSelected(mInfo, mParams)).isFalse();
    }

    @Test
    public void smsSelected_witSmsGsmExcludeFilter_andPhoneTypeCdma() {
        doReturn(BluetoothMapAppParams.FILTER_NO_SMS_GSM).when(mParams).getFilterMessageType();

        mInfo.mPhoneType = TelephonyManager.PHONE_TYPE_CDMA;
        assertThat(mContent.smsSelected(mInfo, mParams)).isTrue();

        mInfo.mPhoneType = TelephonyManager.PHONE_TYPE_GSM;
        assertThat(mContent.smsSelected(mInfo, mParams)).isFalse();
    }

    @Test
    public void smsSelected_withGsmAndCdmaExcludeFilter() {
        int noSms =
                BluetoothMapAppParams.FILTER_NO_SMS_CDMA | BluetoothMapAppParams.FILTER_NO_SMS_GSM;
        doReturn(noSms).when(mParams).getFilterMessageType();

        assertThat(mContent.smsSelected(mInfo, mParams)).isFalse();
    }

    @Test
    public void mmsSelected_withInvalidFilter() {
        doReturn(BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getFilterMessageType();

        assertThat(mContent.mmsSelected(mParams)).isTrue();
    }

    @Test
    public void mmsSelected_withNoFilter() {
        doReturn(TEST_NO_FILTER).when(mParams).getFilterMessageType();

        assertThat(mContent.mmsSelected(mParams)).isTrue();
    }

    @Test
    public void mmsSelected_withMmsExcludeFilter() {
        doReturn(BluetoothMapAppParams.FILTER_NO_MMS).when(mParams).getFilterMessageType();

        assertThat(mContent.mmsSelected(mParams)).isFalse();
    }

    @Test
    public void getRecipientNameEmail() {
        mInfo.mMessageColToAddress = 0;
        mInfo.mMessageColCcAddress = 1;
        mInfo.mMessageColBccAddress = 2;

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MessageColToAddress", "MessageColCcAddress", "MessageColBccAddress"
                        });
        cursor.addRow(new Object[] {TEST_TO_ADDRESS, TEST_CC_ADDRESS, TEST_BCC_ADDRESS});
        cursor.moveToFirst();

        StringBuilder expected = new StringBuilder();
        expected.append(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getName());
        expected.append("; ");
        expected.append(Rfc822Tokenizer.tokenize(TEST_CC_ADDRESS)[0].getName());
        expected.append("; ");
        expected.append(Rfc822Tokenizer.tokenize(TEST_BCC_ADDRESS)[0].getName());
        assertThat(mContent.getRecipientNameEmail(cursor, mInfo)).isEqualTo(expected.toString());
    }

    @Test
    public void getRecipientAddressingEmail() {
        mInfo.mMessageColToAddress = 0;
        mInfo.mMessageColCcAddress = 1;
        mInfo.mMessageColBccAddress = 2;

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MessageColToAddress", "MessageColCcAddress", "MessageColBccAddress"
                        });
        cursor.addRow(new Object[] {TEST_TO_ADDRESS, TEST_CC_ADDRESS, TEST_BCC_ADDRESS});
        cursor.moveToFirst();

        StringBuilder expected = new StringBuilder();
        expected.append(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getAddress());
        expected.append("; ");
        expected.append(Rfc822Tokenizer.tokenize(TEST_CC_ADDRESS)[0].getAddress());
        expected.append("; ");
        expected.append(Rfc822Tokenizer.tokenize(TEST_BCC_ADDRESS)[0].getAddress());
        assertThat(mContent.getRecipientAddressingEmail(cursor, mInfo))
                .isEqualTo(expected.toString());
    }

    @Test
    public void setRecipientAddressing_withFilterMsgTypeSms_andSmsMsgTypeInbox() {
        doReturn((long) BluetoothMapContent.MASK_RECIPIENT_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mPhoneNum = TEST_ADDRESS;
        mInfo.mSmsColType = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"SmsColType"});
        cursor.addRow(new Object[] {Telephony.Sms.MESSAGE_TYPE_INBOX});
        cursor.moveToFirst();

        mContent.setRecipientAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getRecipientAddressing()).isEqualTo(TEST_ADDRESS);
    }

    @Test
    public void setRecipientAddressing_withFilterMsgTypeSms_andSmsMsgTypeDraft() {
        doReturn((long) BluetoothMapContent.MASK_RECIPIENT_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mSmsColType = 2;
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "RecipientIds",
                            Telephony.CanonicalAddressesColumns.ADDRESS,
                            "SmsColType",
                            Telephony.Sms.ADDRESS,
                            Telephony.Sms.THREAD_ID
                        });
        cursor.addRow(
                new Object[] {
                    "recipientIdOne recipientIdTwo",
                    "recipientAddress",
                    Telephony.Sms.MESSAGE_TYPE_DRAFT,
                    null,
                    "0"
                });
        cursor.moveToFirst();

        mContent.setRecipientAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getRecipientAddressing()).isEqualTo("recipientAddress");
    }

    @Test
    public void setRecipientAddressing_withFilterMsgTypeMms() {
        doReturn((long) BluetoothMapContent.MASK_RECIPIENT_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_MMS;
        MatrixCursor cursor =
                new MatrixCursor(new String[] {BaseColumns._ID, Telephony.Mms.Addr.ADDRESS});
        cursor.addRow(new Object[] {Telephony.Sms.MESSAGE_TYPE_INBOX, null});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setRecipientAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getRecipientAddressing()).isEqualTo("");
    }

    @Test
    public void setRecipientAddressing_withFilterMsgTypeEmail() {
        doReturn((long) BluetoothMapContent.MASK_RECIPIENT_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_EMAIL;
        mInfo.mMessageColToAddress = 0;
        mInfo.mMessageColCcAddress = 1;
        mInfo.mMessageColBccAddress = 2;
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MessageColToAddress", "MessageColCcAddress", "MessageColBccAddress"
                        });
        cursor.addRow(new Object[] {TEST_TO_ADDRESS, TEST_CC_ADDRESS, TEST_BCC_ADDRESS});
        cursor.moveToFirst();

        mContent.setRecipientAddressing(mMessageListingElement, cursor, mInfo, mParams);

        StringBuilder expected = new StringBuilder();
        expected.append(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getAddress());
        expected.append("; ");
        expected.append(Rfc822Tokenizer.tokenize(TEST_CC_ADDRESS)[0].getAddress());
        expected.append("; ");
        expected.append(Rfc822Tokenizer.tokenize(TEST_BCC_ADDRESS)[0].getAddress());
        assertThat(mMessageListingElement.getRecipientAddressing()).isEqualTo(expected.toString());
    }

    @Test
    public void setSenderAddressing_withFilterMsgTypeSms_andSmsMsgTypeInbox() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mSmsColType = 0;
        mInfo.mSmsColAddress = 1;
        MatrixCursor cursor = new MatrixCursor(new String[] {"SmsColType", "SmsColAddress"});
        cursor.addRow(new Object[] {Telephony.Sms.MESSAGE_TYPE_INBOX, TEST_ADDRESS});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderAddressing())
                .isEqualTo(PhoneNumberUtils.extractNetworkPortion(TEST_ADDRESS));
    }

    @Test
    public void setSenderAddressing_withFilterMsgTypeSms_andSmsMsgTypeDraft() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mPhoneNum = null;
        mInfo.mSmsColType = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"SmsColType"});
        cursor.addRow(new Object[] {Telephony.Sms.MESSAGE_TYPE_DRAFT});
        cursor.moveToFirst();

        mContent.setSenderAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderAddressing()).isEqualTo("");
    }

    @Test
    public void setSenderAddressing_withFilterMsgTypeMms() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_MMS;
        mInfo.mMmsColId = 0;
        MatrixCursor cursor =
                new MatrixCursor(new String[] {"MmsColId", Telephony.Mms.Addr.ADDRESS});
        cursor.addRow(new Object[] {0, ""});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderAddressing()).isEqualTo("");
    }

    @Test
    public void setSenderAddressing_withFilterTypeEmail() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_EMAIL;
        mInfo.mMessageColFromAddress = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"MessageColFromAddress"});
        cursor.addRow(new Object[] {TEST_FROM_ADDRESS});
        cursor.moveToFirst();

        mContent.setSenderAddressing(mMessageListingElement, cursor, mInfo, mParams);

        StringBuilder expected = new StringBuilder();
        expected.append(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getAddress());
        assertThat(mMessageListingElement.getSenderAddressing()).isEqualTo(expected.toString());
    }

    @Test
    public void setSenderAddressing_withFilterTypeIm() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_ADDRESSING)
                .when(mParams)
                .getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_IM;
        mInfo.mMessageColFromAddress = 0;
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MessageColFromAddress", BluetoothMapContract.ConvoContactColumns.UCI
                        });
        cursor.addRow(new Object[] {1L, TEST_ADDRESS});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderAddressing(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderAddressing()).isEqualTo(TEST_ADDRESS);
    }

    @Test
    public void setSenderName_withFilterTypeSms_andSmsMsgTypeInbox() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_NAME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mSmsColAddress = 1;
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            Telephony.Sms.TYPE,
                            "SmsColAddress",
                            ContactsContract.Contacts.DISPLAY_NAME
                        });
        cursor.addRow(new Object[] {Telephony.Sms.MESSAGE_TYPE_INBOX, TEST_PHONE, TEST_PHONE_NAME});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderName(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderName()).isEqualTo(TEST_PHONE_NAME);
    }

    @Test
    public void setSenderName_withFilterTypeSms_andSmsMsgTypeDraft() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_NAME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mPhoneAlphaTag = TEST_NAME;
        MatrixCursor cursor = new MatrixCursor(new String[] {Telephony.Sms.TYPE});
        cursor.addRow(new Object[] {Telephony.Sms.MESSAGE_TYPE_DRAFT});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderName(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderName()).isEqualTo(TEST_NAME);
    }

    @Test
    public void setSenderName_withFilterTypeMms_withNonNullSenderAddressing() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_NAME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_MMS;
        mInfo.mMmsColId = 0;
        mMessageListingElement.setSenderAddressing(TEST_ADDRESS);
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MmsColId",
                            Telephony.Mms.Addr.ADDRESS,
                            ContactsContract.Contacts.DISPLAY_NAME
                        });
        cursor.addRow(new Object[] {0, TEST_PHONE, TEST_PHONE_NAME});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderName(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderName()).isEqualTo(TEST_PHONE_NAME);
    }

    @Test
    public void setSenderName_withFilterTypeMms_withNullSenderAddressing() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_NAME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_MMS;
        mInfo.mMmsColId = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"MmsColId"});
        cursor.addRow(new Object[] {0});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderName(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderName()).isEqualTo("");
    }

    @Test
    public void setSenderName_withFilterTypeEmail() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_NAME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_EMAIL;
        mInfo.mMessageColFromAddress = 0;
        MatrixCursor cursor = new MatrixCursor(new String[] {"MessageColFromAddress"});
        cursor.addRow(new Object[] {TEST_FROM_ADDRESS});
        cursor.moveToFirst();

        mContent.setSenderName(mMessageListingElement, cursor, mInfo, mParams);

        StringBuilder expected = new StringBuilder();
        expected.append(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getName());
        assertThat(mMessageListingElement.getSenderName()).isEqualTo(expected.toString());
    }

    @Test
    public void setSenderName_withFilterTypeIm() {
        doReturn((long) BluetoothMapContent.MASK_SENDER_NAME).when(mParams).getParameterMask();
        mInfo.mMsgType = FilterInfo.TYPE_IM;
        mInfo.mMessageColFromAddress = 0;
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            "MessageColFromAddress", BluetoothMapContract.ConvoContactColumns.NAME
                        });
        cursor.addRow(new Object[] {1L, TEST_NAME});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mContent.setSenderName(mMessageListingElement, cursor, mInfo, mParams);

        assertThat(mMessageListingElement.getSenderName()).isEqualTo(TEST_NAME);
    }

    @Test
    public void setters_withConvoList() {
        BluetoothMapContent content =
                new BluetoothMapContent(mAdapterService, mMapService, mAccountItem, mMasInstance);
        HashMap<Long, BluetoothMapConvoListingElement> emailMap =
                new HashMap<Long, BluetoothMapConvoListingElement>();
        HashMap<Long, BluetoothMapConvoListingElement> smsMap =
                new HashMap<Long, BluetoothMapConvoListingElement>();

        content.setImEmailConvoList(emailMap);
        content.setSmsMmsConvoList(smsMap);

        assertThat(content.getImEmailConvoList()).isEqualTo(emailMap);
        assertThat(content.getSmsMmsConvoList()).isEqualTo(smsMap);
    }

    @Test
    public void setLastActivity_withFilterTypeSms() {
        mInfo.mMsgType = FilterInfo.TYPE_SMS;
        mInfo.mConvoColLastActivity = 0;
        MatrixCursor cursor =
                new MatrixCursor(new String[] {"ConvoColLastActivity", "MmsSmsThreadColDate"});
        cursor.addRow(new Object[] {TEST_DATE_EMAIL, TEST_DATE_SMS});
        cursor.moveToFirst();

        mContent.setLastActivity(mConvoListingElement, cursor, mInfo);

        assertThat(mConvoListingElement.getLastActivity()).isEqualTo(TEST_DATE_SMS);
    }

    @Test
    public void setLastActivity_withFilterTypeEmail() {
        mInfo.mMsgType = FilterInfo.TYPE_EMAIL;
        mInfo.mConvoColLastActivity = 0;
        MatrixCursor cursor =
                new MatrixCursor(new String[] {"ConvoColLastActivity", "MmsSmsThreadColDate"});
        cursor.addRow(new Object[] {TEST_DATE_EMAIL, TEST_DATE_SMS});
        cursor.moveToFirst();

        mContent.setLastActivity(mConvoListingElement, cursor, mInfo);

        assertThat(mConvoListingElement.getLastActivity()).isEqualTo(TEST_DATE_EMAIL);
    }

    @Test
    public void getEmailMessage_withCharsetNative() {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_NATIVE).when(mParams).getCharset();

        assertThrows(
                IllegalArgumentException.class,
                () -> mContent.getEmailMessage(TEST_ID, mParams, mCurrentFolder));
    }

    @Test
    public void getEmailMessage_withEmptyCursor() {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        MatrixCursor cursor = new MatrixCursor(new String[] {});
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        assertThrows(
                IllegalArgumentException.class,
                () -> mContent.getEmailMessage(TEST_ID, mParams, mCurrentFolder));
    }

    @Test
    public void getEmailMessage_withFileNotFoundExceptionForEmailBodyAccess() throws Exception {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        doReturn(BluetoothMapAppParams.FRACTION_REQUEST_FIRST).when(mParams).getFractionRequest();
        doReturn(0).when(mParams).getAttachment();

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns.RECEPTION_STATE,
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.TO_LIST,
                            BluetoothMapContract.MessageColumns.FROM_LIST
                        });
        cursor.addRow(
                new Object[] {
                    BluetoothMapContract.RECEPTION_STATE_FRACTIONED,
                    "1",
                    TEST_INBOX_FOLDER_ID,
                    TEST_TO_ADDRESS,
                    TEST_FROM_ADDRESS
                });
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mCurrentFolder.setFolderId(TEST_INBOX_FOLDER_ID);
        // This mock sets up FileNotFoundException during email body access
        doThrow(FileNotFoundException.class)
                .when(mMapMethodProxy)
                .contentResolverOpenFileDescriptor(any(), any(), any());

        byte[] encodedMessageEmail = mContent.getEmailMessage(TEST_ID, mParams, mCurrentFolder);
        InputStream inputStream = new ByteArrayInputStream(encodedMessageEmail);
        BluetoothMapbMessage messageParsed =
                BluetoothMapbMessage.parse(
                        mMapService, inputStream, BluetoothMapAppParams.CHARSET_UTF8);

        assertThat(messageParsed.getType()).isEqualTo(TYPE.EMAIL);
        assertThat(messageParsed.getVersionString())
                .isEqualTo("VERSION:" + mContent.mMessageVersion);
        assertThat(messageParsed.getFolder()).isEqualTo(mCurrentFolder.getFullPath());
        assertThat(messageParsed.getRecipients().get(0).getName())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getName());
        assertThat(messageParsed.getRecipients().get(0).getFirstEmail())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getAddress());
        assertThat(messageParsed.getOriginators().get(0).getName())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getName());
        assertThat(messageParsed.getOriginators().get(0).getFirstEmail())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getAddress());
    }

    @Test
    public void getEmailMessage_withNullPointerExceptionForEmailBodyAccess() throws Exception {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        doReturn(BluetoothMapAppParams.FRACTION_REQUEST_FIRST).when(mParams).getFractionRequest();
        doReturn(0).when(mParams).getAttachment();

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns.RECEPTION_STATE,
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.TO_LIST,
                            BluetoothMapContract.MessageColumns.FROM_LIST
                        });
        cursor.addRow(
                new Object[] {
                    BluetoothMapContract.RECEPTION_STATE_FRACTIONED,
                    null,
                    TEST_INBOX_FOLDER_ID,
                    TEST_TO_ADDRESS,
                    TEST_FROM_ADDRESS
                });
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mCurrentFolder.setFolderId(TEST_INBOX_FOLDER_ID);
        // This mock sets up NullPointerException during email body access
        doThrow(NullPointerException.class)
                .when(mMapMethodProxy)
                .contentResolverOpenFileDescriptor(any(), any(), any());

        byte[] encodedMessageEmail = mContent.getEmailMessage(TEST_ID, mParams, mCurrentFolder);
        InputStream inputStream = new ByteArrayInputStream(encodedMessageEmail);
        BluetoothMapbMessage messageParsed =
                BluetoothMapbMessage.parse(
                        mMapService, inputStream, BluetoothMapAppParams.CHARSET_UTF8);

        assertThat(messageParsed.getType()).isEqualTo(TYPE.EMAIL);
        assertThat(messageParsed.getVersionString())
                .isEqualTo("VERSION:" + mContent.mMessageVersion);
        assertThat(messageParsed.getFolder()).isEqualTo(mCurrentFolder.getFullPath());
        assertThat(messageParsed.getRecipients().get(0).getName())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getName());
        assertThat(messageParsed.getRecipients().get(0).getFirstEmail())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getAddress());
        assertThat(messageParsed.getOriginators().get(0).getName())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getName());
        assertThat(messageParsed.getOriginators().get(0).getFirstEmail())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getAddress());
    }

    @Test
    public void getEmailMessage() throws Exception {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        doReturn(BluetoothMapAppParams.FRACTION_REQUEST_FIRST).when(mParams).getFractionRequest();
        doReturn(0).when(mParams).getAttachment();

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns.RECEPTION_STATE,
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.TO_LIST,
                            BluetoothMapContract.MessageColumns.FROM_LIST
                        });
        cursor.addRow(
                new Object[] {
                    BluetoothMapContract.RECEPTION_STATE_FRACTIONED,
                    "1",
                    TEST_INBOX_FOLDER_ID,
                    TEST_TO_ADDRESS,
                    TEST_FROM_ADDRESS
                });
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mCurrentFolder.setFolderId(TEST_INBOX_FOLDER_ID);
        FileDescriptor fd = new FileDescriptor();
        ParcelFileDescriptor pfd = mock(ParcelFileDescriptor.class);
        doReturn(fd).when(pfd).getFileDescriptor();
        doReturn(pfd).when(mMapMethodProxy).contentResolverOpenFileDescriptor(any(), any(), any());

        byte[] encodedMessageEmail = mContent.getEmailMessage(TEST_ID, mParams, mCurrentFolder);
        InputStream inputStream = new ByteArrayInputStream(encodedMessageEmail);
        BluetoothMapbMessage messageParsed =
                BluetoothMapbMessage.parse(
                        mMapService, inputStream, BluetoothMapAppParams.CHARSET_UTF8);

        assertThat(messageParsed.getType()).isEqualTo(TYPE.EMAIL);
        assertThat(messageParsed.getVersionString())
                .isEqualTo("VERSION:" + mContent.mMessageVersion);
        assertThat(messageParsed.getFolder()).isEqualTo(mCurrentFolder.getFullPath());
        assertThat(messageParsed.getRecipients().get(0).getName())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getName());
        assertThat(messageParsed.getRecipients().get(0).getFirstEmail())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_TO_ADDRESS)[0].getAddress());
        assertThat(messageParsed.getOriginators().get(0).getName())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getName());
        assertThat(messageParsed.getOriginators().get(0).getFirstEmail())
                .isEqualTo(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getAddress());
    }

    @Test
    public void getIMMessage_withCharsetNative() {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_NATIVE).when(mParams).getCharset();

        assertThrows(
                IllegalArgumentException.class,
                () -> mContent.getIMMessage(TEST_ID, mParams, mCurrentFolder));
    }

    @Test
    public void getIMMessage_withEmptyCursor() {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        MatrixCursor cursor = new MatrixCursor(new String[] {});
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        assertThrows(
                IllegalArgumentException.class,
                () -> mContent.getIMMessage(TEST_ID, mParams, mCurrentFolder));
    }

    @Test
    public void getIMMessage_withSentFolderId() throws Exception {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        doReturn(1).when(mParams).getAttachment();

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.THREAD_ID,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.SUBJECT,
                            BluetoothMapContract.MessageColumns._ID,
                            BluetoothMapContract.MessageColumns.DATE,
                            BluetoothMapContract.MessageColumns.ATTACHMENT_SIZE,
                            BluetoothMapContract.MessageColumns.BODY,
                            BluetoothMapContract.ConvoContactColumns.NAME,
                            BluetoothMapContract.ConvoContactColumns.X_BT_UID,
                            BluetoothMapContract.ConvoContactColumns.NICKNAME,
                            BluetoothMapContract.ConvoContactColumns.UCI,
                        });
        cursor.addRow(
                new Object[] {
                    1,
                    1,
                    TEST_SENT_FOLDER_ID,
                    TEST_SUBJECT,
                    TEST_MESSAGE_ID,
                    TEST_DATE,
                    0,
                    "body",
                    TEST_NAME,
                    TEST_FIRST_BT_UID,
                    TEST_FORMATTED_NAME,
                    TEST_FIRST_BT_UCI_RECIPIENT
                });
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mCurrentFolder.setFolderId(TEST_SENT_FOLDER_ID);
        doReturn(TEST_FIRST_BT_UCI_ORIGINATOR).when(mAccountItem).getUciFull();

        byte[] encodedMessageMime = mContent.getIMMessage(TEST_ID, mParams, mCurrentFolder);
        InputStream inputStream = new ByteArrayInputStream(encodedMessageMime);
        BluetoothMapbMessage messageMimeParsed =
                BluetoothMapbMessage.parse(mMapService, inputStream, 1);

        assertThat(messageMimeParsed.mAppParamCharset).isEqualTo(1);
        assertThat(messageMimeParsed.getType()).isEqualTo(TYPE.IM);
        assertThat(messageMimeParsed.getVersionString())
                .isEqualTo("VERSION:" + mContent.mMessageVersion);
        assertThat(messageMimeParsed.getFolder()).isEqualTo(mCurrentFolder.getFullPath());
        assertThat(messageMimeParsed.getRecipients()).hasSize(1);
        assertThat(messageMimeParsed.getOriginators()).hasSize(1);
        assertThat(messageMimeParsed.getOriginators().get(0).getName()).isEmpty();
        assertThat(messageMimeParsed.getRecipients().get(0).getName())
                .isEqualTo(TEST_FORMATTED_NAME);
    }

    @Test
    public void getIMMessage_withInboxFolderId() throws Exception {
        doReturn(BluetoothMapContent.MAP_MESSAGE_CHARSET_UTF8).when(mParams).getCharset();
        doReturn(1).when(mParams).getAttachment();

        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.THREAD_ID,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.SUBJECT,
                            BluetoothMapContract.MessageColumns._ID,
                            BluetoothMapContract.MessageColumns.DATE,
                            BluetoothMapContract.MessageColumns.ATTACHMENT_SIZE,
                            BluetoothMapContract.MessageColumns.BODY,
                            BluetoothMapContract.ConvoContactColumns.NAME,
                            BluetoothMapContract.ConvoContactColumns.X_BT_UID,
                            BluetoothMapContract.ConvoContactColumns.NICKNAME,
                            BluetoothMapContract.ConvoContactColumns.UCI,
                        });
        cursor.addRow(
                new Object[] {
                    0,
                    1,
                    TEST_INBOX_FOLDER_ID,
                    TEST_SUBJECT,
                    TEST_MESSAGE_ID,
                    TEST_DATE,
                    0,
                    "body",
                    TEST_NAME,
                    TEST_FIRST_BT_UID,
                    TEST_FORMATTED_NAME,
                    TEST_FIRST_BT_UCI_ORIGINATOR
                });
        cursor.moveToFirst();
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mCurrentFolder.setFolderId(TEST_INBOX_FOLDER_ID);
        doReturn(TEST_FIRST_BT_UCI_RECIPIENT).when(mAccountItem).getUciFull();

        byte[] encodedMessageMime = mContent.getIMMessage(TEST_ID, mParams, mCurrentFolder);
        InputStream inputStream = new ByteArrayInputStream(encodedMessageMime);
        BluetoothMapbMessage messageMimeParsed =
                BluetoothMapbMessage.parse(mMapService, inputStream, 1);

        assertThat(messageMimeParsed.mAppParamCharset).isEqualTo(1);
        assertThat(messageMimeParsed.getType()).isEqualTo(TYPE.IM);
        assertThat(messageMimeParsed.getVersionString())
                .isEqualTo("VERSION:" + mContent.mMessageVersion);
        assertThat(messageMimeParsed.getFolder()).isEqualTo(mCurrentFolder.getFullPath());
        assertThat(messageMimeParsed.getRecipients()).hasSize(1);
        assertThat(messageMimeParsed.getOriginators()).hasSize(1);
        assertThat(messageMimeParsed.getOriginators().get(0).getName())
                .isEqualTo(TEST_FORMATTED_NAME);
        assertThat(messageMimeParsed.getRecipients().get(0).getName()).isEmpty();
    }

    @Test
    public void convoListing_withNullFilterRecipient() {
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getConvoParameterMask();
        doReturn(TEST_NO_FILTER).when(mParams).getFilterMessageType();
        doReturn(2).when(mParams).getMaxListCount();
        doReturn(0).when(mParams).getStartOffset();
        // This mock sets filter recipient to null
        doReturn(null).when(mParams).getFilterRecipient();

        MatrixCursor smsMmsCursor =
                new MatrixCursor(
                        new String[] {
                            "MmsSmsThreadColId",
                            "MmsSmsThreadColDate",
                            "MmsSmsThreadColSnippet",
                            "MmsSmsThreadSnippetCharset",
                            "MmsSmsThreadColRead",
                            "MmsSmsThreadColRecipientIds"
                        });
        smsMmsCursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_DATE_SMS,
                    "test_col_snippet",
                    "test_col_snippet_cs",
                    1,
                    "test_recipient_ids"
                });
        smsMmsCursor.moveToFirst();
        doReturn(smsMmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContent.MMS_SMS_THREAD_PROJECTION),
                        any(),
                        any(),
                        any());

        MatrixCursor imEmailCursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.ConversationColumns.THREAD_ID,
                            BluetoothMapContract.ConversationColumns.LAST_THREAD_ACTIVITY,
                            BluetoothMapContract.ConversationColumns.THREAD_NAME,
                            BluetoothMapContract.ConversationColumns.READ_STATUS,
                            BluetoothMapContract.ConversationColumns.VERSION_COUNTER,
                            BluetoothMapContract.ConversationColumns.SUMMARY,
                            BluetoothMapContract.ConvoContactColumns.X_BT_UID,
                            BluetoothMapContract.ConvoContactColumns.CHAT_STATE,
                            BluetoothMapContract.ConvoContactColumns.UCI,
                            BluetoothMapContract.ConvoContactColumns.NICKNAME,
                            BluetoothMapContract.ConvoContactColumns.LAST_ACTIVE,
                            BluetoothMapContract.ConvoContactColumns.NAME,
                            BluetoothMapContract.ConvoContactColumns.PRESENCE_STATE,
                            BluetoothMapContract.ConvoContactColumns.STATUS_TEXT,
                            BluetoothMapContract.ConvoContactColumns.PRIORITY
                        });
        imEmailCursor.addRow(
                new Object[] {
                    TEST_ID, TEST_DATE_EMAIL, TEST_NAME, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                });
        doReturn(imEmailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_CONVERSATION_PROJECTION),
                        any(),
                        any(),
                        any());

        BluetoothMapConvoListing listing = mContent.convoListing(mParams, false);

        assertThat(listing.getCount()).isEqualTo(2);
        BluetoothMapConvoListingElement emailElement = listing.getList().get(1);
        assertThat(emailElement.getType()).isEqualTo(TYPE.EMAIL);
        assertThat(emailElement.getLastActivity()).isEqualTo(TEST_DATE_EMAIL);
        assertThat(emailElement.getName()).isEqualTo(TEST_NAME);
        assertThat(emailElement.getReadBool()).isFalse();
        BluetoothMapConvoListingElement smsElement = listing.getList().get(0);
        assertThat(smsElement.getType()).isEqualTo(TYPE.SMS_GSM);
        assertThat(smsElement.getLastActivity()).isEqualTo(TEST_DATE_SMS);
        assertThat(smsElement.getName()).isEqualTo("");
        assertThat(smsElement.getReadBool()).isTrue();
    }

    @Test
    public void convoListing_withNonNullFilterRecipient() {
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getConvoParameterMask();
        doReturn(BluetoothMapAppParams.FILTER_NO_EMAIL).when(mParams).getFilterMessageType();
        doReturn(2).when(mParams).getMaxListCount();
        doReturn(0).when(mParams).getStartOffset();
        // This mock sets filter recipient to non null
        doReturn(TEST_CONTACT_NAME_FILTER).when(mParams).getFilterRecipient();

        MatrixCursor smsMmsCursor =
                new MatrixCursor(
                        new String[] {
                            "MmsSmsThreadColId",
                            "MmsSmsThreadColDate",
                            "MmsSmsThreadColSnippet",
                            "MmsSmsThreadSnippetCharset",
                            "MmsSmsThreadColRead",
                            "MmsSmsThreadColRecipientIds"
                        });
        smsMmsCursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_DATE_SMS,
                    "test_col_snippet",
                    "test_col_snippet_cs",
                    1,
                    String.valueOf(TEST_ID)
                });
        smsMmsCursor.moveToFirst();
        doReturn(smsMmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContent.MMS_SMS_THREAD_PROJECTION),
                        any(),
                        any(),
                        any());

        MatrixCursor addressCursor =
                new MatrixCursor(new String[] {"COL_ADDR_ID", "COL_ADDR_ADDR"});
        addressCursor.addRow(new Object[] {TEST_ID, TEST_ADDRESS});
        doReturn(addressCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(SmsMmsContacts.ADDRESS_PROJECTION), any(), any(), any());

        MatrixCursor contactCursor =
                new MatrixCursor(new String[] {"COL_CONTACT_ID", "COL_CONTACT_NAME"});
        contactCursor.addRow(new Object[] {TEST_ID, TEST_NAME});
        doReturn(contactCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(SmsMmsContacts.CONTACT_PROJECTION), any(), any(), any());

        MatrixCursor imEmailCursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.ConversationColumns.THREAD_ID,
                            BluetoothMapContract.ConversationColumns.LAST_THREAD_ACTIVITY,
                            BluetoothMapContract.ConversationColumns.THREAD_NAME,
                            BluetoothMapContract.ConversationColumns.READ_STATUS,
                            BluetoothMapContract.ConversationColumns.VERSION_COUNTER,
                            BluetoothMapContract.ConversationColumns.SUMMARY,
                            BluetoothMapContract.ConvoContactColumns.X_BT_UID,
                            BluetoothMapContract.ConvoContactColumns.CHAT_STATE,
                            BluetoothMapContract.ConvoContactColumns.UCI,
                            BluetoothMapContract.ConvoContactColumns.NICKNAME,
                            BluetoothMapContract.ConvoContactColumns.LAST_ACTIVE,
                            BluetoothMapContract.ConvoContactColumns.NAME,
                            BluetoothMapContract.ConvoContactColumns.PRESENCE_STATE,
                            BluetoothMapContract.ConvoContactColumns.STATUS_TEXT,
                            BluetoothMapContract.ConvoContactColumns.PRIORITY
                        });
        imEmailCursor.addRow(
                new Object[] {
                    TEST_ID, TEST_DATE_EMAIL, TEST_NAME, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                });
        doReturn(imEmailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_CONVERSATION_PROJECTION),
                        any(),
                        any(),
                        any());

        BluetoothMapConvoListing listing = mContent.convoListing(mParams, false);

        assertThat(listing.getCount()).isEqualTo(2);
        BluetoothMapConvoListingElement imElement = listing.getList().get(1);
        assertThat(imElement.getType()).isEqualTo(TYPE.IM);
        assertThat(imElement.getLastActivity()).isEqualTo(TEST_DATE_EMAIL);
        assertThat(imElement.getName()).isEqualTo(TEST_NAME);
        assertThat(imElement.getReadBool()).isFalse();
        BluetoothMapConvoListingElement smsElement = listing.getList().get(0);
        assertThat(smsElement.getType()).isEqualTo(TYPE.SMS_GSM);
        assertThat(smsElement.getLastActivity()).isEqualTo(TEST_DATE_SMS);
        assertThat(smsElement.getName()).isEqualTo("");
        assertThat(smsElement.getReadBool()).isTrue();
    }

    @Test
    public void msgListing_withSmsCursorOnly() {
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getParameterMask();
        int noMms = BluetoothMapAppParams.FILTER_NO_MMS;
        doReturn(noMms).when(mParams).getFilterMessageType();
        doReturn(1).when(mParams).getMaxListCount();
        doReturn(0).when(mParams).getStartOffset();

        mCurrentFolder.setHasSmsMmsContent(true);
        mCurrentFolder.setFolderId(TEST_ID);
        mContent.mMsgListingVersion = BluetoothMapUtils.MAP_MESSAGE_LISTING_FORMAT_V11;

        MatrixCursor smsCursor =
                new MatrixCursor(
                        new String[] {
                            BaseColumns._ID,
                            Telephony.Sms.TYPE,
                            Telephony.Sms.READ,
                            Telephony.Sms.BODY,
                            Telephony.Sms.ADDRESS,
                            Telephony.Sms.DATE,
                            Telephony.Sms.THREAD_ID,
                            ContactsContract.Contacts.DISPLAY_NAME
                        });
        smsCursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_SENT_NO,
                    TEST_READ_TRUE,
                    TEST_SUBJECT,
                    TEST_ADDRESS,
                    TEST_DATE_SMS,
                    TEST_THREAD_ID,
                    TEST_PHONE_NAME
                });
        doReturn(smsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(BluetoothMapContent.SMS_PROJECTION), any(), any(), any());
        doReturn(smsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(
                                new String[] {
                                    ContactsContract.Contacts._ID,
                                    ContactsContract.Contacts.DISPLAY_NAME
                                }),
                        any(),
                        any(),
                        any());

        BluetoothMapMessageListing listing = mContent.msgListing(mCurrentFolder, mParams);
        assertThat(listing.getCount()).isEqualTo(1);

        BluetoothMapMessageListingElement smsElement = listing.getList().get(0);
        assertThat(smsElement.getHandle()).isEqualTo(TEST_ID);
        assertThat(smsElement.getDateTime()).isEqualTo(TEST_DATE_SMS);
        assertThat(smsElement.getType()).isEqualTo(TYPE.SMS_GSM);
        assertThat(smsElement.getReadBool()).isTrue();
        assertThat(smsElement.getSenderAddressing())
                .isEqualTo(PhoneNumberUtils.extractNetworkPortion(TEST_ADDRESS));
        assertThat(smsElement.getSenderName()).isEqualTo(TEST_PHONE_NAME);
        assertThat(smsElement.getSize()).isEqualTo(TEST_SUBJECT.length());
        assertThat(smsElement.getPriority()).isEqualTo(TEST_NO);
        assertThat(smsElement.getSent()).isEqualTo(TEST_NO);
        assertThat(smsElement.getProtect()).isEqualTo(TEST_NO);
        assertThat(smsElement.getReceptionStatus()).isEqualTo(TEST_RECEPTION_STATUS);
        assertThat(smsElement.getAttachmentSize()).isEqualTo(0);
        assertThat(smsElement.getDeliveryStatus()).isEqualTo(TEST_DELIVERY_STATE);
    }

    @Test
    public void msgListing_withMmsCursorOnly() {
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getParameterMask();
        int onlyMms =
                BluetoothMapAppParams.FILTER_NO_EMAIL
                        | BluetoothMapAppParams.FILTER_NO_SMS_CDMA
                        | BluetoothMapAppParams.FILTER_NO_SMS_GSM
                        | BluetoothMapAppParams.FILTER_NO_IM;
        doReturn(onlyMms).when(mParams).getFilterMessageType();
        doReturn(1).when(mParams).getMaxListCount();
        doReturn(0).when(mParams).getStartOffset();

        mCurrentFolder.setHasSmsMmsContent(true);
        mCurrentFolder.setFolderId(TEST_ID);
        mContent.mMsgListingVersion = BluetoothMapUtils.MAP_MESSAGE_LISTING_FORMAT_V11;

        MatrixCursor mmsCursor =
                new MatrixCursor(
                        new String[] {
                            BaseColumns._ID,
                            Telephony.Mms.MESSAGE_BOX,
                            Telephony.Mms.READ,
                            Telephony.Mms.MESSAGE_SIZE,
                            Telephony.Mms.TEXT_ONLY,
                            Telephony.Mms.DATE,
                            Telephony.Mms.SUBJECT,
                            Telephony.Mms.THREAD_ID,
                            Telephony.Mms.Addr.ADDRESS,
                            ContactsContract.Contacts.DISPLAY_NAME,
                            Telephony.Mms.PRIORITY
                        });
        mmsCursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_SENT_NO,
                    TEST_READ_FALSE,
                    TEST_SIZE,
                    TEST_TEXT_ONLY,
                    TEST_DATE_MMS,
                    TEST_SUBJECT,
                    TEST_THREAD_ID,
                    TEST_PHONE,
                    TEST_PHONE_NAME,
                    PduHeaders.PRIORITY_HIGH
                });
        doReturn(mmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(BluetoothMapContent.MMS_PROJECTION), any(), any(), any());
        doReturn(mmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(new String[] {Telephony.Mms.Addr.ADDRESS}),
                        any(),
                        any(),
                        any());
        doReturn(mmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(
                                new String[] {
                                    ContactsContract.Contacts._ID,
                                    ContactsContract.Contacts.DISPLAY_NAME
                                }),
                        any(),
                        any(),
                        any());

        BluetoothMapMessageListing listing = mContent.msgListing(mCurrentFolder, mParams);
        assertThat(listing.getCount()).isEqualTo(1);

        BluetoothMapMessageListingElement mmsElement = listing.getList().get(0);
        assertThat(mmsElement.getHandle()).isEqualTo(TEST_ID);
        assertThat(mmsElement.getDateTime()).isEqualTo(TEST_DATE_MMS * 1000L);
        assertThat(mmsElement.getType()).isEqualTo(TYPE.MMS);
        assertThat(mmsElement.getReadBool()).isFalse();
        assertThat(mmsElement.getSenderAddressing()).isEqualTo(TEST_PHONE);
        assertThat(mmsElement.getSenderName()).isEqualTo(TEST_PHONE_NAME);
        assertThat(mmsElement.getSize()).isEqualTo(TEST_SIZE);
        assertThat(mmsElement.getPriority()).isEqualTo(TEST_YES);
        assertThat(mmsElement.getSent()).isEqualTo(TEST_NO);
        assertThat(mmsElement.getProtect()).isEqualTo(TEST_NO);
        assertThat(mmsElement.getReceptionStatus()).isEqualTo(TEST_RECEPTION_STATUS);
        assertThat(mmsElement.getAttachmentSize()).isEqualTo(0);
        assertThat(mmsElement.getDeliveryStatus()).isEqualTo(TEST_DELIVERY_STATE);
    }

    @Test
    public void msgListing_withEmailCursorOnly() {
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getParameterMask();
        int onlyEmail =
                BluetoothMapAppParams.FILTER_NO_MMS
                        | BluetoothMapAppParams.FILTER_NO_SMS_CDMA
                        | BluetoothMapAppParams.FILTER_NO_SMS_GSM
                        | BluetoothMapAppParams.FILTER_NO_IM;
        doReturn(onlyEmail).when(mParams).getFilterMessageType();
        doReturn(1).when(mParams).getMaxListCount();
        doReturn(0).when(mParams).getStartOffset();

        mCurrentFolder.setHasEmailContent(true);
        mCurrentFolder.setFolderId(TEST_ID);
        mContent.mMsgListingVersion = BluetoothMapUtils.MAP_MESSAGE_LISTING_FORMAT_V11;

        MatrixCursor emailCursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns._ID,
                            BluetoothMapContract.MessageColumns.DATE,
                            BluetoothMapContract.MessageColumns.SUBJECT,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.MESSAGE_SIZE,
                            BluetoothMapContract.MessageColumns.FROM_LIST,
                            BluetoothMapContract.MessageColumns.TO_LIST,
                            BluetoothMapContract.MessageColumns.FLAG_ATTACHMENT,
                            BluetoothMapContract.MessageColumns.ATTACHMENT_SIZE,
                            BluetoothMapContract.MessageColumns.FLAG_HIGH_PRIORITY,
                            BluetoothMapContract.MessageColumns.FLAG_PROTECTED,
                            BluetoothMapContract.MessageColumns.RECEPTION_STATE,
                            BluetoothMapContract.MessageColumns.DELIVERY_STATE,
                            BluetoothMapContract.MessageColumns.THREAD_ID,
                            BluetoothMapContract.MessageColumns.CC_LIST,
                            BluetoothMapContract.MessageColumns.BCC_LIST,
                            BluetoothMapContract.MessageColumns.REPLY_TO_LIST
                        });
        emailCursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_DATE_EMAIL,
                    TEST_SUBJECT,
                    TEST_SENT_YES,
                    TEST_READ_TRUE,
                    TEST_SIZE,
                    TEST_FROM_ADDRESS,
                    TEST_TO_ADDRESS,
                    TEST_ATTACHMENT_TRUE,
                    0,
                    TEST_PRIORITY_HIGH,
                    TEST_PROTECTED,
                    0,
                    TEST_DELIVERY_STATE,
                    TEST_THREAD_ID,
                    TEST_CC_ADDRESS,
                    TEST_BCC_ADDRESS,
                    TEST_TO_ADDRESS
                });
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_MESSAGE_PROJECTION),
                        any(),
                        any(),
                        any());

        BluetoothMapMessageListing listing = mContent.msgListing(mCurrentFolder, mParams);
        assertThat(listing.getCount()).isEqualTo(1);

        BluetoothMapMessageListingElement emailElement = listing.getList().get(0);
        assertThat(emailElement.getHandle()).isEqualTo(TEST_ID);
        assertThat(emailElement.getDateTime()).isEqualTo(TEST_DATE_EMAIL);
        assertThat(emailElement.getType()).isEqualTo(TYPE.EMAIL);
        assertThat(emailElement.getReadBool()).isTrue();
        StringBuilder expectedAddress = new StringBuilder();
        expectedAddress.append(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getAddress());
        assertThat(emailElement.getSenderAddressing()).isEqualTo(expectedAddress.toString());
        StringBuilder expectedName = new StringBuilder();
        expectedName.append(Rfc822Tokenizer.tokenize(TEST_FROM_ADDRESS)[0].getName());
        assertThat(emailElement.getSenderName()).isEqualTo(expectedName.toString());
        assertThat(emailElement.getSize()).isEqualTo(TEST_SIZE);
        assertThat(emailElement.getPriority()).isEqualTo(TEST_YES);
        assertThat(emailElement.getSent()).isEqualTo(TEST_YES);
        assertThat(emailElement.getProtect()).isEqualTo(TEST_YES);
        assertThat(emailElement.getReceptionStatus()).isEqualTo(TEST_RECEPTION_STATUS);
        assertThat(emailElement.getAttachmentSize()).isEqualTo(TEST_SIZE);
        assertThat(emailElement.getDeliveryStatus()).isEqualTo(TEST_DELIVERY_STATE);
    }

    @Test
    public void msgListing_withImCursorOnly() {
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getParameterMask();
        int onlyIm =
                BluetoothMapAppParams.FILTER_NO_MMS
                        | BluetoothMapAppParams.FILTER_NO_SMS_CDMA
                        | BluetoothMapAppParams.FILTER_NO_SMS_GSM
                        | BluetoothMapAppParams.FILTER_NO_EMAIL;
        doReturn(onlyIm).when(mParams).getFilterMessageType();
        doReturn(1).when(mParams).getMaxListCount();
        doReturn(0).when(mParams).getStartOffset();

        mCurrentFolder.setHasImContent(true);
        mCurrentFolder.setFolderId(TEST_ID);
        mContent.mMsgListingVersion = BluetoothMapUtils.MAP_MESSAGE_LISTING_FORMAT_V11;

        MatrixCursor imCursor =
                new MatrixCursor(
                        new String[] {
                            BluetoothMapContract.MessageColumns._ID,
                            BluetoothMapContract.MessageColumns.DATE,
                            BluetoothMapContract.MessageColumns.SUBJECT,
                            BluetoothMapContract.MessageColumns.FOLDER_ID,
                            BluetoothMapContract.MessageColumns.FLAG_READ,
                            BluetoothMapContract.MessageColumns.MESSAGE_SIZE,
                            BluetoothMapContract.MessageColumns.FROM_LIST,
                            BluetoothMapContract.MessageColumns.TO_LIST,
                            BluetoothMapContract.MessageColumns.FLAG_ATTACHMENT,
                            BluetoothMapContract.MessageColumns.ATTACHMENT_SIZE,
                            BluetoothMapContract.MessageColumns.FLAG_HIGH_PRIORITY,
                            BluetoothMapContract.MessageColumns.FLAG_PROTECTED,
                            BluetoothMapContract.MessageColumns.RECEPTION_STATE,
                            BluetoothMapContract.MessageColumns.DELIVERY_STATE,
                            BluetoothMapContract.MessageColumns.THREAD_ID,
                            BluetoothMapContract.MessageColumns.THREAD_NAME,
                            BluetoothMapContract.MessageColumns.ATTACHMENT_MINE_TYPES,
                            BluetoothMapContract.MessageColumns.BODY,
                            BluetoothMapContract.ConvoContactColumns.UCI,
                            BluetoothMapContract.ConvoContactColumns.NAME
                        });
        imCursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_DATE_IM,
                    TEST_SUBJECT,
                    TEST_SENT_NO,
                    TEST_READ_FALSE,
                    TEST_SIZE,
                    TEST_ID,
                    TEST_TO_ADDRESS,
                    TEST_ATTACHMENT_TRUE,
                    0 /*=attachment size*/,
                    TEST_PRIORITY_HIGH,
                    TEST_PROTECTED,
                    0,
                    TEST_DELIVERY_STATE,
                    TEST_THREAD_ID,
                    TEST_NAME,
                    TEST_ATTACHMENT_MIME_TYPE,
                    0,
                    TEST_ADDRESS,
                    TEST_NAME
                });
        doReturn(imCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_INSTANT_MESSAGE_PROJECTION),
                        any(),
                        any(),
                        any());
        doReturn(imCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_CONTACT_PROJECTION),
                        any(),
                        any(),
                        any());

        BluetoothMapMessageListing listing = mContent.msgListing(mCurrentFolder, mParams);
        assertThat(listing.getCount()).isEqualTo(1);

        BluetoothMapMessageListingElement imElement = listing.getList().get(0);
        assertThat(imElement.getHandle()).isEqualTo(TEST_ID);
        assertThat(imElement.getDateTime()).isEqualTo(TEST_DATE_IM);
        assertThat(imElement.getType()).isEqualTo(TYPE.IM);
        assertThat(imElement.getReadBool()).isFalse();
        assertThat(imElement.getSenderAddressing()).isEqualTo(TEST_ADDRESS);
        assertThat(imElement.getSenderName()).isEqualTo(TEST_NAME);
        assertThat(imElement.getSize()).isEqualTo(TEST_SIZE);
        assertThat(imElement.getPriority()).isEqualTo(TEST_YES);
        assertThat(imElement.getSent()).isEqualTo(TEST_NO);
        assertThat(imElement.getProtect()).isEqualTo(TEST_YES);
        assertThat(imElement.getReceptionStatus()).isEqualTo(TEST_RECEPTION_STATUS);
        assertThat(imElement.getAttachmentSize()).isEqualTo(TEST_SIZE);
        assertThat(imElement.getAttachmentMimeTypes()).isEqualTo(TEST_ATTACHMENT_MIME_TYPE);
        assertThat(imElement.getDeliveryStatus()).isEqualTo(TEST_DELIVERY_STATE);
        assertThat(imElement.getThreadName()).isEqualTo(TEST_NAME);
    }

    @Test
    public void msgListingSize() {
        doReturn(TEST_NO_FILTER).when(mParams).getFilterMessageType();
        mCurrentFolder.setHasSmsMmsContent(true);
        mCurrentFolder.setHasEmailContent(true);
        mCurrentFolder.setHasImContent(true);
        mCurrentFolder.setFolderId(TEST_ID);

        MatrixCursor smsCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        smsCursor.addRow(new Object[] {1});
        doReturn(smsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(BluetoothMapContent.SMS_PROJECTION), any(), any(), any());

        MatrixCursor mmsCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        mmsCursor.addRow(new Object[] {1});
        doReturn(mmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(BluetoothMapContent.MMS_PROJECTION), any(), any(), any());

        MatrixCursor emailCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        emailCursor.addRow(new Object[] {1});
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_MESSAGE_PROJECTION),
                        any(),
                        any(),
                        any());

        MatrixCursor imCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        imCursor.addRow(new Object[] {1});
        doReturn(imCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_INSTANT_MESSAGE_PROJECTION),
                        any(),
                        any(),
                        any());

        assertThat(mContent.msgListingSize(mCurrentFolder, mParams)).isEqualTo(4);
    }

    @Test
    public void msgListingHasUnread() {
        doReturn(TEST_NO_FILTER).when(mParams).getFilterMessageType();
        mCurrentFolder.setHasSmsMmsContent(true);
        mCurrentFolder.setHasEmailContent(true);
        mCurrentFolder.setHasImContent(true);
        mCurrentFolder.setFolderId(TEST_ID);

        MatrixCursor smsCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        smsCursor.addRow(new Object[] {1});
        doReturn(smsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(BluetoothMapContent.SMS_PROJECTION), any(), any(), any());

        MatrixCursor mmsCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        mmsCursor.addRow(new Object[] {1});
        doReturn(mmsCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(), any(), eq(BluetoothMapContent.MMS_PROJECTION), any(), any(), any());

        MatrixCursor emailCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        emailCursor.addRow(new Object[] {1});
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_MESSAGE_PROJECTION),
                        any(),
                        any(),
                        any());

        MatrixCursor imCursor = new MatrixCursor(new String[] {"Placeholder"});
        // Making cursor.getCount() as 1
        imCursor.addRow(new Object[] {1});
        doReturn(imCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        eq(BluetoothMapContract.BT_INSTANT_MESSAGE_PROJECTION),
                        any(),
                        any(),
                        any());

        assertThat(mContent.msgListingHasUnread(mCurrentFolder, mParams)).isTrue();
    }

    @Test
    public void extractMmsAddresses_withTypeMmsFrom() {
        MatrixCursor addressCursor =
                new MatrixCursor(
                        new String[] {Telephony.Mms.Addr.ADDRESS, Telephony.Mms.Addr.TYPE});
        addressCursor.addRow(new Object[] {TEST_ADDRESS, BluetoothMapContent.MMS_FROM});
        doReturn(addressCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(Telephony.Mms.Addr.MSG_ID + "=" + TEST_ID),
                        any(),
                        any());

        MatrixCursor contactCursor =
                new MatrixCursor(
                        new String[] {
                            ContactsContract.Contacts._ID, ContactsContract.Contacts.DISPLAY_NAME
                        });
        contactCursor.addRow(new Object[] {TEST_ID_STRING, TEST_NAME});
        doReturn(contactCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.Contacts.IN_VISIBLE_GROUP + "=1"),
                        any(),
                        any());

        MatrixCursor emailCursor =
                new MatrixCursor(new String[] {ContactsContract.CommonDataKinds.Email.ADDRESS});
        emailCursor.addRow(new Object[] {TEST_EMAIL});
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.CommonDataKinds.Phone.CONTACT_ID + " = ?"),
                        any(),
                        any());

        BluetoothMapbMessageMime mime = new BluetoothMapbMessageMime();
        mContent.extractMmsAddresses(TEST_ID, mime);

        Rfc822Token fromToken = mime.getFrom().get(0);
        assertThat(fromToken.getName()).isEqualTo(TEST_NAME);
        assertThat(fromToken.getAddress()).isEqualTo(TEST_ADDRESS);
    }

    @Test
    public void extractMmsAddresses_withTypeMmsTo() {
        MatrixCursor addressCursor =
                new MatrixCursor(
                        new String[] {Telephony.Mms.Addr.ADDRESS, Telephony.Mms.Addr.TYPE});
        addressCursor.addRow(new Object[] {TEST_ADDRESS, BluetoothMapContent.MMS_TO});
        doReturn(addressCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(Telephony.Mms.Addr.MSG_ID + "=" + TEST_ID),
                        any(),
                        any());

        MatrixCursor contactCursor =
                new MatrixCursor(
                        new String[] {
                            ContactsContract.Contacts._ID, ContactsContract.Contacts.DISPLAY_NAME
                        });
        contactCursor.addRow(new Object[] {TEST_ID_STRING, TEST_NAME});
        doReturn(contactCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.Contacts.IN_VISIBLE_GROUP + "=1"),
                        any(),
                        any());

        MatrixCursor emailCursor =
                new MatrixCursor(new String[] {ContactsContract.CommonDataKinds.Email.ADDRESS});
        emailCursor.addRow(new Object[] {TEST_EMAIL});
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.CommonDataKinds.Phone.CONTACT_ID + " = ?"),
                        any(),
                        any());

        BluetoothMapbMessageMime mime = new BluetoothMapbMessageMime();
        mContent.extractMmsAddresses(TEST_ID, mime);

        Rfc822Token toToken = mime.getTo().get(0);
        assertThat(toToken.getName()).isEqualTo(TEST_NAME);
        assertThat(toToken.getAddress()).isEqualTo(TEST_ADDRESS);
    }

    @Test
    public void extractMmsAddresses_withTypeMmsCc() {
        MatrixCursor addressCursor =
                new MatrixCursor(
                        new String[] {Telephony.Mms.Addr.ADDRESS, Telephony.Mms.Addr.TYPE});
        addressCursor.addRow(new Object[] {TEST_ADDRESS, BluetoothMapContent.MMS_CC});
        doReturn(addressCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(Telephony.Mms.Addr.MSG_ID + "=" + TEST_ID),
                        any(),
                        any());

        MatrixCursor contactCursor =
                new MatrixCursor(
                        new String[] {
                            ContactsContract.Contacts._ID, ContactsContract.Contacts.DISPLAY_NAME
                        });
        contactCursor.addRow(new Object[] {TEST_ID_STRING, TEST_NAME});
        doReturn(contactCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.Contacts.IN_VISIBLE_GROUP + "=1"),
                        any(),
                        any());

        MatrixCursor emailCursor =
                new MatrixCursor(new String[] {ContactsContract.CommonDataKinds.Email.ADDRESS});
        emailCursor.addRow(new Object[] {TEST_EMAIL});
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.CommonDataKinds.Phone.CONTACT_ID + " = ?"),
                        any(),
                        any());

        BluetoothMapbMessageMime mime = new BluetoothMapbMessageMime();
        mContent.extractMmsAddresses(TEST_ID, mime);

        Rfc822Token ccToken = mime.getCc().get(0);
        assertThat(ccToken.getName()).isEqualTo(TEST_NAME);
        assertThat(ccToken.getAddress()).isEqualTo(TEST_ADDRESS);
    }

    @Test
    public void extractMmsAddresses_withTypeMmsBcc() {
        MatrixCursor addressCursor =
                new MatrixCursor(
                        new String[] {Telephony.Mms.Addr.ADDRESS, Telephony.Mms.Addr.TYPE});
        addressCursor.addRow(new Object[] {TEST_ADDRESS, BluetoothMapContent.MMS_BCC});
        doReturn(addressCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(Telephony.Mms.Addr.MSG_ID + "=" + TEST_ID),
                        any(),
                        any());

        MatrixCursor contactCursor =
                new MatrixCursor(
                        new String[] {
                            ContactsContract.Contacts._ID, ContactsContract.Contacts.DISPLAY_NAME
                        });
        contactCursor.addRow(new Object[] {TEST_ID_STRING, TEST_NAME});
        doReturn(contactCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.Contacts.IN_VISIBLE_GROUP + "=1"),
                        any(),
                        any());

        MatrixCursor emailCursor =
                new MatrixCursor(new String[] {ContactsContract.CommonDataKinds.Email.ADDRESS});
        emailCursor.addRow(new Object[] {TEST_EMAIL});
        doReturn(emailCursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        any(),
                        any(),
                        eq(ContactsContract.CommonDataKinds.Phone.CONTACT_ID + " = ?"),
                        any(),
                        any());

        BluetoothMapbMessageMime mime = new BluetoothMapbMessageMime();
        mContent.extractMmsAddresses(TEST_ID, mime);

        Rfc822Token bccToken = mime.getBcc().get(0);
        assertThat(bccToken.getName()).isEqualTo(TEST_NAME);
        assertThat(bccToken.getAddress()).isEqualTo(TEST_ADDRESS);
    }

    @Test
    public void extractMmsParts() {
        MatrixCursor cursor =
                new MatrixCursor(
                        new String[] {
                            BaseColumns._ID,
                            Telephony.Mms.Part.CONTENT_TYPE,
                            Telephony.Mms.Part.NAME,
                            Telephony.Mms.Part.CHARSET,
                            Telephony.Mms.Part.FILENAME,
                            Telephony.Mms.Part.TEXT,
                            Telephony.Mms.Part._DATA,
                            Telephony.Mms.Part.CONTENT_ID,
                            Telephony.Mms.Part.CONTENT_LOCATION,
                            Telephony.Mms.Part.CONTENT_DISPOSITION
                        });
        doReturn(cursor)
                .when(mMapMethodProxy)
                .contentResolverQuery(
                        any(),
                        eq(Uri.parse(Telephony.Mms.CONTENT_URI + "/" + TEST_ID + "/part")),
                        any(),
                        eq(Telephony.Mms.Part.MSG_ID + "=" + TEST_ID),
                        any(),
                        any());
        String filename = "test_filename";
        String location = "test_content_location";
        String disposition = "test_content_disposition";
        cursor.addRow(
                new Object[] {
                    TEST_ID,
                    TEST_ATTACHMENT_MIME_TYPE,
                    TEST_NAME,
                    "test_charset",
                    filename,
                    TEST_TEXT,
                    1,
                    TEST_ID_STRING,
                    location,
                    disposition
                });

        BluetoothMapbMessageMime mime = new BluetoothMapbMessageMime();
        mime.setIncludeAttachments(false);
        mContent.extractMmsParts(TEST_ID, mime);

        BluetoothMapbMessageMime.MimePart part = mime.getMimeParts().get(0);
        assertThat(part.mContentType).isEqualTo("text");
        assertThat(part.mPartName).isEqualTo(TEST_NAME);
        assertThat(part.mContentId).isEqualTo(TEST_ID_STRING);
        assertThat(part.mContentLocation).isEqualTo(location);
        assertThat(part.mContentDisposition).isEqualTo(disposition);
        assertThat(part.mCharsetName).isEqualTo("utf-8");
        assertThat(part.mFileName).isEqualTo(filename);
    }

    @Test
    @EnableFlags(Flags.FLAG_MAP_HANDLE_PARENT_FOLDERS)
    public void testSetWhereFilterFolderTypeSms_parentFoldersWithFlagEnabled() {
        String inboxWhere = Telephony.Sms.TYPE + " = 1 AND " + Telephony.Sms.THREAD_ID + " <> -1";
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeSms("telecom"))
                .isEqualTo(inboxWhere);
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeSms("msg")).isEqualTo(inboxWhere);
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeSms("root")).isEqualTo(inboxWhere);
    }

    @Test
    @EnableFlags(Flags.FLAG_MAP_HANDLE_PARENT_FOLDERS)
    public void testSetWhereFilterFolderTypeMms_parentFoldersWithFlagEnabled() {
        String inboxWhere =
                Telephony.Mms.MESSAGE_BOX + " = 1 AND " + Telephony.Mms.THREAD_ID + " <> -1";
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeMms("telecom"))
                .isEqualTo(inboxWhere);
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeMms("msg")).isEqualTo(inboxWhere);
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeMms("root")).isEqualTo(inboxWhere);
    }

    @Test
    @EnableFlags(Flags.FLAG_MAP_HANDLE_PARENT_FOLDERS)
    public void testSetWhereFilterFolderTypeSms_unknownFolderWithFlagEnabled() {
        assertThat(BluetoothMapContent.setWhereFilterFolderTypeSms("unknown_folder"))
                .isEqualTo("1=0");
    }

    @Test
    public void testSetWhereFilter_hardenSqlWithEmptyFolderWhere() {
        BluetoothMapFolderElement folderElement = new BluetoothMapFolderElement("unknown", null);
        FilterInfo fi = new FilterInfo();
        fi.mMsgType = FilterInfo.TYPE_SMS;

        // This will result in an empty string for the folder where clause when flag is off
        // Or "1=0" when the flag is on.
        // We will mock the return to just verify the appending logic
        doReturn(1).when(mParams).getFilterReadStatus(); // Unread messages only
        doReturn(BluetoothMapAppParams.INVALID_VALUE_PARAMETER).when(mParams).getFilterPriority();
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getFilterPeriodBegin();
        doReturn((long) BluetoothMapAppParams.INVALID_VALUE_PARAMETER)
                .when(mParams)
                .getFilterPeriodEnd();

        String where = BluetoothMapContent.setWhereFilter(folderElement, fi, mParams);
        // The where clause shouldn't start with "AND "
        assertThat(where.startsWith("AND ")).isFalse();
    }
}
