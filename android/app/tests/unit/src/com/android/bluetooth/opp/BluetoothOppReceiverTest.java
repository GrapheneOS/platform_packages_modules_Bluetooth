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

package com.android.bluetooth.opp;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetBluetoothManager;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothDevicePicker;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Looper;
import android.sysprop.BluetoothProperties;

import androidx.test.espresso.intent.Intents;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import com.google.common.base.Objects;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;

import java.util.ArrayList;
import java.util.List;

/** Test cases for {@link BluetoothOppReceiver}. */
@RunWith(BluetoothTestRunner.class)
public class BluetoothOppReceiverTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private BluetoothMethodProxy mBluetoothMethodProxy;
    @Mock private Context mMockContext;

    private static final String TEST_PREF = "BluetoothOppReceiverTest";

    private final Context mContext = InstrumentationRegistry.getInstrumentation().getContext();

    private SharedPreferences mPrefs;
    private BluetoothOppReceiver mReceiver;

    @Before
    public void setUp() throws Exception {
        doReturn(mContext.getContentResolver()).when(mMockContext).getContentResolver();
        doReturn(mContext.getResources()).when(mMockContext).getResources();
        doReturn("").when(mMockContext).getString(anyInt(), any());

        mockGetBluetoothManager(mMockContext);

        mContext.deleteSharedPreferences(TEST_PREF);
        mPrefs = mContext.getSharedPreferences(TEST_PREF, Context.MODE_PRIVATE);
        mPrefs.edit().clear().apply();
        doReturn(mPrefs).when(mMockContext).getSharedPreferences(anyString(), anyInt());

        // mock instance so query/insert/update/etc. will not be executed
        BluetoothMethodProxy.setInstanceForTesting(mBluetoothMethodProxy);

        mReceiver = new BluetoothOppReceiver();

        Intents.init();
    }

    @After
    public void tearDown() throws Exception {
        BluetoothMethodProxy.setInstanceForTesting(null);

        Intents.release();
        mPrefs.edit().clear().apply();
        mContext.deleteSharedPreferences(TEST_PREF);
    }

    @Test
    public void onReceive_withActionDeviceSelected_callsStartTransfer() {
        Assume.assumeTrue(BluetoothProperties.isProfileOppEnabled().orElse(false));

        if (Looper.myLooper() == null) {
            Looper.prepare();
        }

        BluetoothOppManager bluetoothOppManager =
                spy(BluetoothOppManager.getInstance(mMockContext));
        BluetoothOppManager.setInstanceForTesting(bluetoothOppManager);
        BluetoothDevice device = getTestDevice(43);
        Intent intent = new Intent();
        intent.setAction(BluetoothDevicePicker.ACTION_DEVICE_SELECTED);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);

        doNothing().when(bluetoothOppManager).startTransfer(eq(device));
        mReceiver.onReceive(mMockContext, intent);
        verify(bluetoothOppManager).startTransfer(eq(device));
        BluetoothOppManager.setInstanceForTesting(null);
    }

    @Test
    public void onReceive_withActionAccept_updatesContents() {
        Uri uri = Uri.parse("content:///important");
        Intent intent = new Intent();
        intent.setAction(Constants.ACTION_ACCEPT);
        intent.setData(uri);
        mReceiver.onReceive(mMockContext, intent);
        verify(mBluetoothMethodProxy)
                .contentResolverUpdate(
                        any(),
                        eq(uri),
                        argThat(
                                arg ->
                                        Objects.equal(
                                                BluetoothShare.USER_CONFIRMATION_CONFIRMED,
                                                arg.get(BluetoothShare.USER_CONFIRMATION))),
                        any(),
                        any());
    }

    @Test
    public void onReceive_withActionDecline_updatesContents() {
        Uri uri = Uri.parse("content:///important");
        Intent intent = new Intent();
        intent.setAction(Constants.ACTION_DECLINE);
        intent.setData(uri);
        mReceiver.onReceive(mMockContext, intent);
        verify(mBluetoothMethodProxy)
                .contentResolverUpdate(
                        any(),
                        eq(uri),
                        argThat(
                                arg ->
                                        Objects.equal(
                                                BluetoothShare.USER_CONFIRMATION_DENIED,
                                                arg.get(BluetoothShare.USER_CONFIRMATION))),
                        any(),
                        any());
    }

    @Test
    public void onReceive_withActionHide_contentUpdate() {
        List<BluetoothOppTestUtils.CursorMockData> cursorMockDataList;
        Cursor cursor = mock(Cursor.class);
        cursorMockDataList =
                new ArrayList<>(
                        List.of(
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.VISIBILITY,
                                        0,
                                        BluetoothShare.VISIBILITY_VISIBLE),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.USER_CONFIRMATION,
                                        1,
                                        BluetoothShare.USER_CONFIRMATION_PENDING)));

        BluetoothOppTestUtils.setUpMockCursor(cursor, cursorMockDataList);

        doReturn(cursor)
                .when(mBluetoothMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());
        doReturn(true).when(cursor).moveToFirst();

        Intent intent = new Intent();
        intent.setAction(Constants.ACTION_HIDE);
        mReceiver.onReceive(mMockContext, intent);

        verify(mBluetoothMethodProxy)
                .contentResolverUpdate(
                        any(),
                        any(),
                        argThat(
                                arg ->
                                        Objects.equal(
                                                BluetoothShare.VISIBILITY_HIDDEN,
                                                arg.get(BluetoothShare.VISIBILITY))),
                        any(),
                        any());
    }

    @Test
    public void onReceive_withActionHideCompletedInboundTransfer_makesInboundVisibilityHidden() {
        Intent intent = new Intent();
        intent.setAction(Constants.ACTION_HIDE_COMPLETED_INBOUND_TRANSFER);
        mReceiver.onReceive(mMockContext, intent);
        verify(mBluetoothMethodProxy)
                .contentResolverUpdate(
                        any(),
                        eq(BluetoothShare.CONTENT_URI),
                        argThat(
                                arg ->
                                        Objects.equal(
                                                BluetoothShare.VISIBILITY_HIDDEN,
                                                arg.get(BluetoothShare.VISIBILITY))),
                        eq(BluetoothOppNotification.WHERE_COMPLETED_INBOUND),
                        any());
    }

    @Test
    public void onReceive_withActionHideCompletedOutboundTransfer_makesOutboundVisibilityHidden() {
        Intent intent = new Intent();
        intent.setAction(Constants.ACTION_HIDE_COMPLETED_OUTBOUND_TRANSFER);
        mReceiver.onReceive(mMockContext, intent);
        verify(mBluetoothMethodProxy)
                .contentResolverUpdate(
                        any(),
                        eq(BluetoothShare.CONTENT_URI),
                        argThat(
                                arg ->
                                        Objects.equal(
                                                BluetoothShare.VISIBILITY_HIDDEN,
                                                arg.get(BluetoothShare.VISIBILITY))),
                        eq(BluetoothOppNotification.WHERE_COMPLETED_OUTBOUND),
                        any());
    }

    @Test
    public void onReceive_withActionTransferComplete_noBroadcastSent() throws Exception {
        Assume.assumeTrue(BluetoothProperties.isProfileOppEnabled().orElse(false));

        List<BluetoothOppTestUtils.CursorMockData> cursorMockDataList;
        Cursor cursor = mock(Cursor.class);
        int idValue = 1234;
        Long timestampValue = 123456789L;
        String destinationValue = "AA:BB:CC:00:11:22";
        String fileTypeValue = "text/plain";

        cursorMockDataList =
                new ArrayList<>(
                        List.of(
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare._ID, 0, idValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.STATUS, 1, BluetoothShare.STATUS_SUCCESS),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.DIRECTION,
                                        2,
                                        BluetoothShare.DIRECTION_OUTBOUND),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.TOTAL_BYTES, 3, 100),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.CURRENT_BYTES, 4, 100),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.MIMETYPE, 5, fileTypeValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.TIMESTAMP, 6, timestampValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.DESTINATION, 7, destinationValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare._DATA, 8, null),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.FILENAME_HINT, 9, null),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.URI, 10, "content://textfile.txt"),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.USER_CONFIRMATION,
                                        11,
                                        BluetoothShare.USER_CONFIRMATION_CONFIRMED)));

        BluetoothOppTestUtils.setUpMockCursor(cursor, cursorMockDataList);

        doReturn(cursor)
                .when(mBluetoothMethodProxy)
                .contentResolverQuery(any(), any(), any(), any(), any(), any());
        doReturn(true).when(cursor).moveToFirst();

        Intent intent = new Intent();
        intent.setAction(BluetoothShare.TRANSFER_COMPLETED_ACTION);
        InstrumentationRegistry.getInstrumentation()
                .runOnMainSync(() -> mReceiver.onReceive(mMockContext, intent));
    }
}
