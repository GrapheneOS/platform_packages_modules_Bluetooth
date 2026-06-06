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

package com.android.bluetooth.hfp;

import static com.android.bluetooth.TestUtils.getTestDevice;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import android.app.admin.DevicePolicyManager;
import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.UserManager;
import android.provider.CallLog;
import android.provider.ContactsContract.CommonDataKinds.Phone;
import android.telephony.PhoneNumberUtils;

import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.bluetooth.R;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.util.DevicePolicyUtils;
import com.android.bluetooth.util.GsmAlphabet;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.Spy;

/** Test cases for {@link AtPhonebook}. */
@RunWith(BluetoothTestRunner.class)
public class AtPhonebookTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private AdapterService mAdapterService;
    @Mock private HeadsetNativeInterface mNativeInterface;

    @Spy private BluetoothMethodProxy mHfpMethodProxy = BluetoothMethodProxy.getInstance();

    private static final String INVALID_COMMAND = "invalid_command";

    private final Context mContext = InstrumentationRegistry.getInstrumentation().getContext();
    private final BluetoothDevice mDevice = getTestDevice(198);

    private AtPhonebook mAtPhonebook;

    @Before
    public void setUp() throws Exception {
        doReturn(mContext.getSystemService(UserManager.class))
                .when(mAdapterService)
                .getSystemService(UserManager.class);
        doReturn(mContext.getSystemService(DevicePolicyManager.class))
                .when(mAdapterService)
                .getSystemService(DevicePolicyManager.class);
        doReturn(mContext.getContentResolver()).when(mAdapterService).getContentResolver();
        doReturn(mContext.getString(R.string.unknownNumber))
                .when(mAdapterService)
                .getString(R.string.unknownNumber);

        BluetoothMethodProxy.setInstanceForTesting(mHfpMethodProxy);
        mAtPhonebook = new AtPhonebook(mAdapterService, mNativeInterface);
    }

    @After
    public void tearDown() throws Exception {
        BluetoothMethodProxy.setInstanceForTesting(null);
    }

    @Test
    public void checkAccessPermission_returnsCorrectPermission() {
        assertThat(mAtPhonebook.checkAccessPermission(mDevice))
                .isEqualTo(BluetoothDevice.ACCESS_UNKNOWN);
    }

    @Test
    public void getAndSetCheckingAccessPermission_setCorrectly() {
        mAtPhonebook.setCheckingAccessPermission(true);

        assertThat(mAtPhonebook.getCheckingAccessPermission()).isTrue();
    }

    @Test
    public void handleCscsCommand() {
        mAtPhonebook.handleCscsCommand(INVALID_COMMAND, AtPhonebook.TYPE_READ, mDevice);
        verify(mNativeInterface).atResponseString(mDevice, "+CSCS: \"" + "UTF-8" + "\"");

        mAtPhonebook.handleCscsCommand(INVALID_COMMAND, AtPhonebook.TYPE_TEST, mDevice);
        verify(mNativeInterface).atResponseString(mDevice, "+CSCS: (\"UTF-8\",\"IRA\",\"GSM\")");

        mAtPhonebook.handleCscsCommand(INVALID_COMMAND, AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface, atLeastOnce())
                .atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, -1);

        mAtPhonebook.handleCscsCommand("command=GSM", AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface, atLeastOnce())
                .atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_OK, -1);

        mAtPhonebook.handleCscsCommand("command=ERR", AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface)
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.OPERATION_NOT_SUPPORTED);

        mAtPhonebook.handleCscsCommand(INVALID_COMMAND, AtPhonebook.TYPE_UNKNOWN, mDevice);
        verify(mNativeInterface)
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.TEXT_HAS_INVALID_CHARS);
    }

    @Test
    public void handleCpbsCommand() {
        mAtPhonebook.handleCpbsCommand(INVALID_COMMAND, AtPhonebook.TYPE_READ, mDevice);
        int size = mAtPhonebook.getPhonebookResult("ME", true).cursor.getCount();
        int maxSize = mAtPhonebook.getMaxPhoneBookSize(size);
        verify(mNativeInterface)
                .atResponseString(mDevice, "+CPBS: \"" + "ME" + "\"," + size + "," + maxSize);

        mAtPhonebook.handleCpbsCommand(INVALID_COMMAND, AtPhonebook.TYPE_TEST, mDevice);
        verify(mNativeInterface)
                .atResponseString(mDevice, "+CPBS: (\"ME\",\"SM\",\"DC\",\"RC\",\"MC\")");

        mAtPhonebook.handleCpbsCommand(INVALID_COMMAND, AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface)
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.OPERATION_NOT_SUPPORTED);

        mAtPhonebook.handleCpbsCommand("command=ERR", AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface)
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.OPERATION_NOT_ALLOWED);

        mAtPhonebook.handleCpbsCommand("command=SM", AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface, atLeastOnce())
                .atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_OK, -1);

        mAtPhonebook.handleCpbsCommand(INVALID_COMMAND, AtPhonebook.TYPE_UNKNOWN, mDevice);
        verify(mNativeInterface)
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.TEXT_HAS_INVALID_CHARS);
    }

    @Test
    public void handleCpbrCommand() {
        mAtPhonebook.handleCpbrCommand(INVALID_COMMAND, AtPhonebook.TYPE_TEST, mDevice);
        int size = mAtPhonebook.getPhonebookResult("ME", true).cursor.getCount();
        if (size == 0) {
            size = 1;
        }
        verify(mNativeInterface).atResponseString(mDevice, "+CPBR: (1-" + size + "),30,30");
        verify(mNativeInterface).atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_OK, -1);

        mAtPhonebook.handleCpbrCommand(INVALID_COMMAND, AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface).atResponseCode(mDevice, HeadsetHalConstants.AT_RESPONSE_ERROR, -1);

        mAtPhonebook.handleCpbrCommand("command=ERR", AtPhonebook.TYPE_SET, mDevice);
        verify(mNativeInterface)
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.TEXT_HAS_INVALID_CHARS);

        mAtPhonebook.handleCpbrCommand("command=123,123", AtPhonebook.TYPE_SET, mDevice);
        assertThat(mAtPhonebook.getCheckingAccessPermission()).isTrue();

        mAtPhonebook.handleCpbrCommand(INVALID_COMMAND, AtPhonebook.TYPE_UNKNOWN, mDevice);
        verify(mNativeInterface, atLeastOnce())
                .atResponseCode(
                        mDevice,
                        HeadsetHalConstants.AT_RESPONSE_ERROR,
                        BluetoothCmeError.TEXT_HAS_INVALID_CHARS);
    }

    @Test
    public void processCpbrCommand() {
        mAtPhonebook.handleCpbsCommand("command=SM", AtPhonebook.TYPE_SET, mDevice);
        assertThat(mAtPhonebook.processCpbrCommand(mDevice))
                .isEqualTo(HeadsetHalConstants.AT_RESPONSE_OK);

        mAtPhonebook.handleCpbsCommand("command=ME", AtPhonebook.TYPE_SET, mDevice);
        assertThat(mAtPhonebook.processCpbrCommand(mDevice))
                .isEqualTo(HeadsetHalConstants.AT_RESPONSE_OK);

        mAtPhonebook.mCurrentPhonebook = "ER";
        assertThat(mAtPhonebook.processCpbrCommand(mDevice))
                .isEqualTo(HeadsetHalConstants.AT_RESPONSE_ERROR);
    }

    @Test
    public void processCpbrCommand_withMobilePhonebook() {
        Cursor mockCursorOne = mock(Cursor.class);
        doReturn(1).when(mockCursorOne).getCount();
        doReturn(1).when(mockCursorOne).getColumnIndex(Phone.TYPE); // TypeColumn
        doReturn(2).when(mockCursorOne).getColumnIndex(Phone.NUMBER); // numberColumn
        doReturn(3).when(mockCursorOne).getColumnIndex(Phone.DISPLAY_NAME); // nameColumn
        doReturn(Phone.TYPE_WORK).when(mockCursorOne).getInt(1);
        doReturn(null).when(mockCursorOne).getString(2);
        doReturn(null).when(mockCursorOne).getString(3);
        doReturn(false).when(mockCursorOne).moveToNext();
        doReturn(mockCursorOne)
                .when(mHfpMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any());

        mAtPhonebook.mCurrentPhonebook = "ME";
        mAtPhonebook.mCpbrIndex1 = 1;
        mAtPhonebook.mCpbrIndex2 = 2;

        mAtPhonebook.processCpbrCommand(mDevice);

        String expected =
                "+CPBR: "
                        + 1
                        + ",\""
                        + ""
                        + "\","
                        + PhoneNumberUtils.toaFromString("")
                        + ",\""
                        + ""
                        + "/"
                        + AtPhonebook.getPhoneType(Phone.TYPE_WORK)
                        + "\""
                        + "\r\n\r\n";
        verify(mNativeInterface).atResponseString(mDevice, expected);
    }

    @Test
    public void processCpbrCommand_withMissedCalls() {
        Cursor mockCursorOne = mock(Cursor.class);
        doReturn(1).when(mockCursorOne).getCount();
        doReturn(1).when(mockCursorOne).getColumnIndexOrThrow(CallLog.Calls.NUMBER);
        doReturn(2).when(mockCursorOne).getColumnIndexOrThrow(CallLog.Calls.NUMBER_PRESENTATION);
        String number = "1".repeat(31);
        doReturn(number).when(mockCursorOne).getString(1);
        doReturn(CallLog.Calls.PRESENTATION_RESTRICTED).when(mockCursorOne).getInt(2);
        doReturn(mockCursorOne)
                .when(mHfpMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any());

        Cursor mockCursorTwo = mock(Cursor.class);
        doReturn(true).when(mockCursorTwo).moveToFirst();
        String name = "k".repeat(30);
        doReturn(name).when(mockCursorTwo).getString(0);
        doReturn(1).when(mockCursorTwo).getInt(1);
        doReturn(mockCursorTwo)
                .when(mHfpMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mAtPhonebook.mCurrentPhonebook = "MC";
        mAtPhonebook.mCpbrIndex1 = 1;
        mAtPhonebook.mCpbrIndex2 = 2;

        mAtPhonebook.processCpbrCommand(mDevice);

        String expected =
                "+CPBR: "
                        + 1
                        + ",\""
                        + ""
                        + "\","
                        + PhoneNumberUtils.toaFromString(number)
                        + ",\""
                        + mContext.getString(R.string.unknownNumber)
                        + "\""
                        + "\r\n\r\n";
        verify(mNativeInterface).atResponseString(mDevice, expected);
    }

    @Test
    public void processCpbrCommand_withReceivedCallsAndCharsetGsm() {
        Cursor mockCursorOne = mock(Cursor.class);
        doReturn(1).when(mockCursorOne).getCount();
        doReturn(1).when(mockCursorOne).getColumnIndexOrThrow(CallLog.Calls.NUMBER);
        doReturn(-1).when(mockCursorOne).getColumnIndexOrThrow(CallLog.Calls.NUMBER_PRESENTATION);
        String number = "1".repeat(31);
        doReturn(number).when(mockCursorOne).getString(1);
        doReturn(CallLog.Calls.PRESENTATION_RESTRICTED).when(mockCursorOne).getInt(2);
        doReturn(mockCursorOne)
                .when(mHfpMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any());

        Cursor mockCursorTwo = mock(Cursor.class);
        doReturn(true).when(mockCursorTwo).moveToFirst();
        String name = "k".repeat(30);
        doReturn(name).when(mockCursorTwo).getString(0);
        doReturn(1).when(mockCursorTwo).getInt(1);
        doReturn(mockCursorTwo)
                .when(mHfpMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());

        mAtPhonebook.mCurrentPhonebook = "RC";
        mAtPhonebook.mCpbrIndex1 = 1;
        mAtPhonebook.mCpbrIndex2 = 2;
        mAtPhonebook.mCharacterSet = "GSM";

        mAtPhonebook.processCpbrCommand(mDevice);

        String expectedName = new String(GsmAlphabet.stringToGsm8BitPacked(name.substring(0, 28)));
        String expected =
                "+CPBR: "
                        + 1
                        + ",\""
                        + number.substring(0, 30)
                        + "\","
                        + PhoneNumberUtils.toaFromString(number)
                        + ",\""
                        + expectedName
                        + "\""
                        + "\r\n\r\n";
        verify(mNativeInterface).atResponseString(mDevice, expected);
    }

    @Test
    public void processCpbrCommand_doesNotCrashWithEncodingNeededNumber() {
        final String encodingNeededNumber = "###0102124";

        Uri uri = DevicePolicyUtils.getEnterprisePhoneUri(mAdapterService);

        Cursor mockCursorOne = mock(Cursor.class);
        doReturn(1).when(mockCursorOne).getCount();
        doReturn(1).when(mockCursorOne).getColumnIndex(Phone.TYPE); // TypeColumn
        doReturn(2).when(mockCursorOne).getColumnIndex(Phone.NUMBER); // numberColumn
        doReturn(-1).when(mockCursorOne).getColumnIndex(Phone.DISPLAY_NAME); // nameColumn
        doReturn(Phone.TYPE_WORK).when(mockCursorOne).getInt(1);
        doReturn(encodingNeededNumber).when(mockCursorOne).getString(2);
        doReturn(false).when(mockCursorOne).moveToNext();
        doReturn(mockCursorOne)
                .when(mHfpMethodProxy)
                .contentResolverQuery(any(), eq(uri), any(), any(), any());

        mAtPhonebook.mCurrentPhonebook = "ME";
        mAtPhonebook.mCpbrIndex1 = 1;
        mAtPhonebook.mCpbrIndex2 = 2;

        // This call should not crash
        mAtPhonebook.processCpbrCommand(mDevice);
    }

    @Test
    public void setCpbrIndex() {
        int index = 1;

        mAtPhonebook.setCpbrIndex(index);

        assertThat(mAtPhonebook.mCpbrIndex1).isEqualTo(index);
        assertThat(mAtPhonebook.mCpbrIndex2).isEqualTo(index);
    }

    @Test
    public void resetAtState() {
        mAtPhonebook.resetAtState();

        assertThat(mAtPhonebook.getCheckingAccessPermission()).isFalse();
    }

    @Test
    public void getPhoneType() {
        assertThat(AtPhonebook.getPhoneType(Phone.TYPE_HOME)).isEqualTo("H");
        assertThat(AtPhonebook.getPhoneType(Phone.TYPE_MOBILE)).isEqualTo("M");
        assertThat(AtPhonebook.getPhoneType(Phone.TYPE_WORK)).isEqualTo("W");
        assertThat(AtPhonebook.getPhoneType(Phone.TYPE_FAX_WORK)).isEqualTo("F");
        assertThat(AtPhonebook.getPhoneType(Phone.TYPE_CUSTOM)).isEqualTo("O");
    }
}
