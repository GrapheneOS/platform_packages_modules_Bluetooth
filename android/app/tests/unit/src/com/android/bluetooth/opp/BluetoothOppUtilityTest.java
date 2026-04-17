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

import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.Truth.assertWithMessage;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.flag.junit.SetFlagsRule;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.bluetooth.BluetoothStatsLog;
import com.android.bluetooth.R;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.metrics.MetricsLogger;
import com.android.bluetooth.opp.BluetoothOppTestUtils.CursorMockData;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.Spy;

import java.io.FileNotFoundException;
import java.util.List;
import java.util.Objects;

/** Test cases for {@link BluetoothOppUtility}. */
@RunWith(AndroidJUnit4.class)
public class BluetoothOppUtilityTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();

    @Mock Cursor mCursor;
    @Mock private MetricsLogger mMetricsLogger;

    @Spy BluetoothMethodProxy mCallProxy = BluetoothMethodProxy.getInstance();

    private static final Uri CORRECT_FORMAT_BUT_INVALID_FILE_URI =
            Uri.parse("content://com.android.bluetooth.opp/btopp/0123455343467");
    private static final Uri INCORRECT_FORMAT_URI = Uri.parse("www.google.com");

    private final Context mContext = InstrumentationRegistry.getInstrumentation().getContext();

    @Before
    public void setUp() {
        BluetoothMethodProxy.setInstanceForTesting(mCallProxy);
        MetricsLogger.setInstanceForTesting(mMetricsLogger);
    }

    @After
    public void tearDown() {
        BluetoothMethodProxy.setInstanceForTesting(null);
        Mockito.clearAllCaches();
    }

    @Test
    public void isBluetoothShareUri_correctlyCheckUri() {
        assertThat(BluetoothOppUtility.isBluetoothShareUri(INCORRECT_FORMAT_URI)).isFalse();
        assertThat(BluetoothOppUtility.isBluetoothShareUri(CORRECT_FORMAT_BUT_INVALID_FILE_URI))
                .isTrue();
    }

    @Test
    public void queryRecord_withInvalidFileUrl_returnsNull() {
        doReturn(null)
                .when(mCallProxy)
                .contentResolverQuery(
                        any(),
                        eq(CORRECT_FORMAT_BUT_INVALID_FILE_URI),
                        eq(null),
                        eq(null),
                        eq(null),
                        eq(null));
        assertThat(BluetoothOppUtility.queryRecord(mContext, CORRECT_FORMAT_BUT_INVALID_FILE_URI))
                .isNull();
    }

    @Test
    public void queryRecord_mockCursor_returnsInstance() {
        String destinationValue = "AA:BB:CC:00:11:22";

        doReturn(mCursor)
                .when(mCallProxy)
                .contentResolverQuery(
                        any(),
                        eq(CORRECT_FORMAT_BUT_INVALID_FILE_URI),
                        eq(null),
                        eq(null),
                        eq(null),
                        eq(null));
        doReturn(true).when(mCursor).moveToFirst();
        doReturn(destinationValue).when(mCursor).getString(anyInt());
        assertThat(BluetoothOppUtility.queryRecord(mContext, CORRECT_FORMAT_BUT_INVALID_FILE_URI))
                .isInstanceOf(BluetoothOppTransferInfo.class);
    }

    @Test
    public void openReceivedFile_fileNotExist() {
        Uri contentResolverUri = Uri.parse("content://com.android.bluetooth.opp/btopp/0123");
        Uri fileUri = Uri.parse("content:///tmp/randomFileName.txt");

        Context spiedContext = spy(new ContextWrapper(mContext));

        doReturn(0).when(mCallProxy).contentResolverDelete(any(), any(), any(), any());
        doReturn(mCursor)
                .when(mCallProxy)
                .contentResolverQuery(
                        any(), eq(contentResolverUri), any(), eq(null), eq(null), eq(null));

        doReturn(true).when(mCursor).moveToFirst();
        doReturn(fileUri.toString()).when(mCursor).getString(anyInt());

        doReturn(0)
                .when(mCallProxy)
                .contentResolverDelete(
                        any(), any(), nullable(String.class), nullable(String[].class));

        // Do nothing since we don't need the actual activity to be launched.
        doNothing().when(spiedContext).startActivity(any());

        BluetoothOppUtility.openReceivedFile(
                spiedContext, "randomFileName.txt", "text/plain", 0L, contentResolverUri);

        verify(spiedContext)
                .startActivity(
                        argThat(
                                argument ->
                                        Objects.equals(
                                                argument.getComponent().getClassName(),
                                                BluetoothOppBtErrorActivity.class.getName())));
    }

    @Test
    public void openReceivedFile_fileExist_HandlingApplicationExist() throws Exception {
        Uri contentResolverUri = Uri.parse("content://com.android.bluetooth.opp/btopp/0123");
        Uri fileUri = Uri.parse("content:///tmp/randomFileName.txt");

        ParcelFileDescriptor pfd = mock(ParcelFileDescriptor.class);

        Context spiedContext = spy(new ContextWrapper(mContext));
        // Control BluetoothOppUtility#fileExists flow
        doReturn(mCursor)
                .when(mCallProxy)
                .contentResolverQuery(
                        any(), eq(contentResolverUri), any(), eq(null), eq(null), eq(null));

        doReturn(true).when(mCursor).moveToFirst();
        doReturn(fileUri.toString()).when(mCursor).getString(anyInt());

        doReturn(0).when(mCallProxy).contentResolverDelete(any(), any(), any(), any());
        doReturn(pfd).when(mCallProxy).contentResolverOpenFileDescriptor(any(), eq(fileUri), any());

        // Control BluetoothOppUtility#isRecognizedFileType flow
        PackageManager mockManager = mock(PackageManager.class);
        doReturn(mockManager).when(spiedContext).getPackageManager();
        doReturn(List.of(new ResolveInfo()))
                .when(mockManager)
                .queryIntentActivities(any(), anyInt());

        BluetoothOppUtility.openReceivedFile(
                spiedContext, "randomFileName.txt", "text/plain", 0L, contentResolverUri);

        verify(spiedContext)
                .startActivity(
                        argThat(
                                argument ->
                                        Objects.equals(
                                                        argument.getData(),
                                                        Uri.parse(
                                                                "content:///tmp/randomFileName.txt"))
                                                && Objects.equals(
                                                        argument.getAction(), Intent.ACTION_VIEW)));

        verify(pfd).close();
    }

    @Test
    public void openReceivedFile_fileExist_HandlingApplicationNotExist() throws Exception {
        Uri contentResolverUri = Uri.parse("content://com.android.bluetooth.opp/btopp/0123");
        Uri fileUri = Uri.parse("content:///tmp/randomFileName.txt");
        ParcelFileDescriptor pfd = mock(ParcelFileDescriptor.class);

        Context spiedContext = spy(new ContextWrapper(mContext));
        // Control BluetoothOppUtility#fileExists flow
        doReturn(mCursor)
                .when(mCallProxy)
                .contentResolverQuery(
                        any(), eq(contentResolverUri), any(), eq(null), eq(null), eq(null));

        doReturn(true).when(mCursor).moveToFirst();
        doReturn(fileUri.toString()).when(mCursor).getString(anyInt());

        doReturn(0).when(mCallProxy).contentResolverDelete(any(), any(), any(), any());
        doReturn(pfd).when(mCallProxy).contentResolverOpenFileDescriptor(any(), eq(fileUri), any());

        // Control BluetoothOppUtility#isRecognizedFileType flow
        PackageManager mockManager = mock(PackageManager.class);
        doReturn(mockManager).when(spiedContext).getPackageManager();
        doReturn(List.of()).when(mockManager).queryIntentActivities(any(), anyInt());

        // Do nothing since we don't need the actual activity to be launched.
        doNothing().when(spiedContext).startActivity(any());

        BluetoothOppUtility.openReceivedFile(
                spiedContext, "randomFileName.txt", "text/plain", 0L, contentResolverUri);

        verify(spiedContext)
                .startActivity(
                        argThat(
                                argument ->
                                        argument.getComponent()
                                                .getClassName()
                                                .equals(
                                                        BluetoothOppBtErrorActivity.class
                                                                .getName())));
        verify(pfd).close();
    }

    @Test
    public void fillRecord_filledAllProperties() {
        int idValue = 1234;
        int directionValue = BluetoothShare.DIRECTION_OUTBOUND;
        long totalBytesValue = 10;
        long currentBytesValue = 1;
        int statusValue = BluetoothShare.STATUS_PENDING;
        Long timestampValue = 123456789L;
        String destinationValue = "AA:BB:CC:00:11:22";
        String fileNameValue = mContext.getString(R.string.unknown_file);
        String fileTypeValue = "text/plain";
        final BluetoothDevice remoteDevice = getTestDevice(destinationValue);
        doReturn("Unknown device").when(remoteDevice).getAlias();

        String deviceNameValue =
                BluetoothOppManager.getInstance(mContext).getDeviceName(remoteDevice);

        List<CursorMockData> cursorMockDataList =
                List.of(
                        new CursorMockData(BluetoothShare._ID, 0, idValue),
                        new CursorMockData(BluetoothShare.STATUS, 1, statusValue),
                        new CursorMockData(BluetoothShare.DIRECTION, 2, directionValue),
                        new CursorMockData(BluetoothShare.TOTAL_BYTES, 3, totalBytesValue),
                        new CursorMockData(BluetoothShare.CURRENT_BYTES, 4, currentBytesValue),
                        new CursorMockData(BluetoothShare.TIMESTAMP, 5, timestampValue),
                        new CursorMockData(BluetoothShare.DESTINATION, 6, destinationValue),
                        new CursorMockData(BluetoothShare._DATA, 7, null),
                        new CursorMockData(BluetoothShare.FILENAME_HINT, 8, null),
                        new CursorMockData(BluetoothShare.MIMETYPE, 9, fileTypeValue));

        BluetoothOppTestUtils.setUpMockCursor(mCursor, cursorMockDataList);

        BluetoothOppTransferInfo info = new BluetoothOppTransferInfo();
        BluetoothOppUtility.fillRecord(mContext, mCursor, info);

        assertThat(info.mID).isEqualTo(idValue);
        assertThat(info.mStatus).isEqualTo(statusValue);
        assertThat(info.mDirection).isEqualTo(directionValue);
        assertThat(info.mTotalBytes).isEqualTo(totalBytesValue);
        assertThat(info.mCurrentBytes).isEqualTo(currentBytesValue);
        assertThat(info.mTimeStamp).isEqualTo(timestampValue);
        assertThat(info.mDestAddr).isEqualTo(destinationValue);
        assertThat(info.mFileUri).isNull();
        assertThat(info.mFileType).isEqualTo(fileTypeValue);
        assertThat(info.mDeviceName).isEqualTo(deviceNameValue);
        assertThat(info.mHandoverInitiated).isFalse();
        assertThat(info.mFileName).isEqualTo(fileNameValue);
    }

    @Test
    public void isRecognizedFileType_withWrongFileUriAndMimeType_returnFalse() {
        assertThat(
                        BluetoothOppUtility.isRecognizedFileType(
                                mContext, CORRECT_FORMAT_BUT_INVALID_FILE_URI, "aWrongMimeType"))
                .isFalse();
    }

    @Test
    public void formatProgressText() {
        assertThat(BluetoothOppUtility.formatProgressText(100, 42)).isEqualTo("42%");
    }

    @Test
    public void formatResultText() {
        String text = BluetoothOppUtility.formatResultText(1, 2, mContext);

        assertThat(text.contains("1") && text.contains("2")).isTrue();
    }

    @Test
    public void getStatusDescription_returnCorrectString() {
        String deviceName = "randomName";
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_PENDING, deviceName))
                .isEqualTo(mContext.getString(R.string.status_pending));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_RUNNING, deviceName))
                .isEqualTo(mContext.getString(R.string.status_running));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_SUCCESS, deviceName))
                .isEqualTo(mContext.getString(R.string.status_success));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_NOT_ACCEPTABLE, deviceName))
                .isEqualTo(mContext.getString(R.string.status_not_accept));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_FORBIDDEN, deviceName))
                .isEqualTo(mContext.getString(R.string.status_forbidden));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_CANCELED, deviceName))
                .isEqualTo(mContext.getString(R.string.status_canceled));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_FILE_ERROR, deviceName))
                .isEqualTo(mContext.getString(R.string.status_file_error));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_CONNECTION_ERROR, deviceName))
                .isEqualTo(mContext.getString(R.string.status_connection_error));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_ERROR_NO_SDCARD, deviceName))
                .isEqualTo(
                        mContext.getString(
                                BluetoothOppUtility.deviceHasNoSdCard()
                                        ? R.string.status_no_sd_card_nosdcard
                                        : R.string.status_no_sd_card_default));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_ERROR_SDCARD_FULL, deviceName))
                .isEqualTo(
                        mContext.getString(
                                BluetoothOppUtility.deviceHasNoSdCard()
                                        ? R.string.bt_sm_2_1_nosdcard
                                        : R.string.bt_sm_2_1_default));
        assertThat(
                        BluetoothOppUtility.getStatusDescription(
                                mContext, BluetoothShare.STATUS_BAD_REQUEST, deviceName))
                .isEqualTo(mContext.getString(R.string.status_protocol_error));
        assertThat(BluetoothOppUtility.getStatusDescription(mContext, 12345465, deviceName))
                .isEqualTo(mContext.getString(R.string.status_unknown_error));
    }

    @Test
    public void originalUri_trimBeforeAt() {
        Uri originalUri = Uri.parse("com.android.bluetooth.opp.BluetoothOppSendFileInfo");
        Uri uri = Uri.parse("com.android.bluetooth.opp.BluetoothOppSendFileInfo@dfe15a6");
        assertThat(BluetoothOppUtility.originalUri(uri)).isEqualTo(originalUri);
    }

    @Test
    public void fileInfo_testFileInfoFunctions() {
        assertThat(BluetoothOppUtility.getSendFileInfo(CORRECT_FORMAT_BUT_INVALID_FILE_URI))
                .isEqualTo(BluetoothOppSendFileInfo.SEND_FILE_INFO_ERROR);
        assertThat(
                        BluetoothOppUtility.generateUri(
                                        CORRECT_FORMAT_BUT_INVALID_FILE_URI,
                                        BluetoothOppSendFileInfo.SEND_FILE_INFO_ERROR)
                                .toString())
                .contains(CORRECT_FORMAT_BUT_INVALID_FILE_URI.toString());
        try {
            BluetoothOppUtility.putSendFileInfo(
                    CORRECT_FORMAT_BUT_INVALID_FILE_URI,
                    BluetoothOppSendFileInfo.SEND_FILE_INFO_ERROR);
            BluetoothOppUtility.closeSendFileInfo(CORRECT_FORMAT_BUT_INVALID_FILE_URI);
        } catch (Exception e) {
            assertWithMessage("Exception should not happen. " + e).fail();
        }
    }

    @Test
    public void grantPermissionToNearbyComponent() {
        Uri originalUri = Uri.parse("content://test.provider/1");
        doReturn("com.example/.BComponent")
                .when(mCallProxy)
                .settingsSecureGetString(any(), eq("nearby_sharing_component"));

        BluetoothOppUtility.grantPermissionToNearbyComponent(mContext, List.of(originalUri));

        verify(mCallProxy)
                .grantUriPermission(
                        eq(mContext),
                        eq("com.example"),
                        eq(originalUri),
                        eq(Intent.FLAG_GRANT_READ_URI_PERMISSION));
    }

    @Test
    public void fileExists_returnFalse() throws Exception {
        Context context = spy(new ContextWrapper(mContext));

        doThrow(new FileNotFoundException())
                .when(mCallProxy)
                .contentResolverOpenFileDescriptor(
                        any(), eq(CORRECT_FORMAT_BUT_INVALID_FILE_URI), any());

        assertThat(BluetoothOppUtility.fileExists(context, CORRECT_FORMAT_BUT_INVALID_FILE_URI))
                .isFalse();
    }

    private void setupMockCursorForMetrics(
            int oldStatus, int direction, long totalBytes, String mimeType, long timestamp) {
        String address = "00:11:22:AA:BB:CC";
        final BluetoothDevice remoteDevice = getTestDevice(address);
        doReturn("OPP Test Device").when(remoteDevice).getAlias();

        List<CursorMockData> cursorMockDataList =
                List.of(
                        new CursorMockData(BluetoothShare.STATUS, 0, oldStatus),
                        new CursorMockData(BluetoothShare.DIRECTION, 1, direction),
                        new CursorMockData(BluetoothShare.DESTINATION, 2, address),
                        new CursorMockData(BluetoothShare.TOTAL_BYTES, 3, totalBytes),
                        new CursorMockData(BluetoothShare.MIMETYPE, 4, mimeType),
                        new CursorMockData(BluetoothShare.TIMESTAMP, 5, timestamp));
        BluetoothOppTestUtils.setUpMockCursor(mCursor, cursorMockDataList);

        doReturn(mCursor)
                .when(mCallProxy)
                .contentResolverQuery(any(), any(Uri.class), any(), any(), any(), any());
        doReturn(true).when(mCursor).moveToFirst();
    }

    @Test
    public void checkAndReportShareCompleted_statusChangesToCompleted_reportsMetrics() {
        final long now = System.currentTimeMillis();
        final long startTime = now - 5 * Constants.SEC_TO_MS;

        final int id = 123;
        final int oldStatus = BluetoothShare.STATUS_RUNNING;
        final int newStatus = BluetoothShare.STATUS_SUCCESS;
        final int direction = BluetoothShare.DIRECTION_INBOUND;
        final long totalBytes = 5 * Constants.MB_TO_BYTES;
        final String mimeType = "image/jpeg";

        setupMockCursorForMetrics(oldStatus, direction, totalBytes, mimeType, startTime);

        BluetoothOppUtility.checkAndReportShareCompleted(mContext, id, newStatus);

        verify(mMetricsLogger)
                .logBluetoothOppShareStatusCompleteReported(
                        eq(
                                BluetoothStatsLog
                                        .BLUETOOTH_OPP_SHARE_STATUS_COMPLETE_REPORTED__SESSION_STATUS__OPP_SESSION_STATUS_SUCCESS),
                        eq(
                                BluetoothStatsLog
                                        .BLUETOOTH_OPP_SHARE_STATUS_COMPLETE_REPORTED__DIRECTION__OPP_TRANSFER_DIRECTION_RECEIVE),
                        eq(
                                BluetoothStatsLog
                                        .BLUETOOTH_OPP_SHARE_STATUS_COMPLETE_REPORTED__TRANSFER_DURATION__OPP_TRANSFER_DURATION_5_TO_30_SEC),
                        eq(
                                BluetoothStatsLog
                                        .BLUETOOTH_OPP_SHARE_STATUS_COMPLETE_REPORTED__FILE_SIZE__OPP_FILE_SIZE_4MB_TO_8MB),
                        eq(
                                BluetoothStatsLog
                                        .BLUETOOTH_OPP_SHARE_STATUS_COMPLETE_REPORTED__TRANSFER_SPEED__OPP_TRANSFER_SPEED_ABOVE_500_KBPS),
                        eq(
                                BluetoothStatsLog
                                        .BLUETOOTH_OPP_SHARE_STATUS_COMPLETE_REPORTED__MIME_TYPE_CATEGORY__OPP_MIME_TYPE_CATEGORY_IMAGE),
                        any(BluetoothDevice.class));
    }

    @Test
    public void checkAndReportShareCompleted_oldStatusAlreadyCompleted_doesNotReport() {
        final int id = 456;
        final int oldStatus = BluetoothShare.STATUS_SUCCESS;
        final int newStatus = BluetoothShare.STATUS_FORBIDDEN;

        setupMockCursorForMetrics(oldStatus, 0, 0, null, 0);

        BluetoothOppUtility.checkAndReportShareCompleted(mContext, id, newStatus);

        verify(mMetricsLogger, never())
                .logBluetoothOppShareStatusCompleteReported(
                        anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), any());
    }

    @Test
    public void checkAndReportShareCompleted_newStatusNotCompleted_doesNotReport() {
        final int id = 789;
        final int oldStatus = BluetoothShare.STATUS_PENDING;
        final int newStatus = BluetoothShare.STATUS_RUNNING;

        setupMockCursorForMetrics(oldStatus, 0, 0, null, 0);

        BluetoothOppUtility.checkAndReportShareCompleted(mContext, id, newStatus);

        verify(mMetricsLogger, never())
                .logBluetoothOppShareStatusCompleteReported(
                        anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), any());
    }

    @Test
    @EnableFlags(Flags.FLAG_OPP_WAIT_FOR_THREAD_TERMINATION)
    public void checkAndReportShareCompleted_threadInterrupted_doesNotReport() {
        final int id = 1011;
        final int newStatus = BluetoothShare.STATUS_SUCCESS;

        Thread.currentThread().interrupt();
        try {
            BluetoothOppUtility.checkAndReportShareCompleted(mContext, id, newStatus);
        } finally {
            // Clear interrupted status for other tests
            Thread.interrupted();
        }

        verify(mMetricsLogger, never())
                .logBluetoothOppShareStatusCompleteReported(
                        anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), any());
        verify(mCallProxy, never()).contentResolverQuery(any(), any(), any(), any(), any(), any());
    }
}
