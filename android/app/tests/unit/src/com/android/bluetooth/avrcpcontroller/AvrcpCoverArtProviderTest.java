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

package com.android.bluetooth.avrcpcontroller;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetBluetoothManager;

import static com.google.common.truth.Truth.assertThat;

import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.net.Uri;

import androidx.test.filters.SmallTest;

import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;

import java.io.FileNotFoundException;

/** Test cases for {@link AvrcpCoverArtProvider}. */
@SmallTest
@RunWith(BluetoothTestRunner.class)
public class AvrcpCoverArtProviderTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private Uri mUri;
    @Mock private Context mContext;

    private static final String TEST_MODE = "test_mode";

    private final BluetoothDevice mDevice = getTestDevice(48);

    private AvrcpCoverArtProvider mArtProvider;

    @Before
    public void setUp() {
        mockGetBluetoothManager(mContext);

        mArtProvider = new AvrcpCoverArtProvider();
        mArtProvider.attachInfo(mContext, null);
    }

    @Test
    public void openFile_whenFileNotFoundExceptionIsCaught() {
        doReturn("00:01:02:03:04:05").when(mUri).getQueryParameter("device");
        doReturn("1111").when(mUri).getQueryParameter("uuid");
        assertThat(mArtProvider.onCreate()).isTrue();

        assertThrows(FileNotFoundException.class, () -> mArtProvider.openFile(mUri, TEST_MODE));
    }

    @Test
    public void openFile_whenNullPointerExceptionIsCaught() {
        doThrow(NullPointerException.class).when(mUri).getQueryParameter("device");

        assertThrows(FileNotFoundException.class, () -> mArtProvider.openFile(mUri, TEST_MODE));
    }

    @Test
    public void openFile_whenIllegalArgumentExceptionIsCaught() {
        // This causes device address to be null, invoking an IllegalArgumentException
        doReturn(null).when(mUri).getQueryParameter("device");
        doReturn("1111").when(mUri).getQueryParameter("uuid");
        assertThat(mArtProvider.onCreate()).isTrue();

        assertThrows(FileNotFoundException.class, () -> mArtProvider.openFile(mUri, TEST_MODE));
    }

    @Test
    public void getImageUri_withEmptyImageUuid() {
        assertThat(AvrcpCoverArtProvider.getImageUri(mDevice, "")).isNull();
    }

    @Test
    public void getImageUri_withValidImageUuid() {
        String uuid = "1111";
        Uri expectedUri =
                AvrcpCoverArtProvider.CONTENT_URI
                        .buildUpon()
                        .appendQueryParameter("device", mDevice.getAddress())
                        .appendQueryParameter("uuid", uuid)
                        .build();

        assertThat(AvrcpCoverArtProvider.getImageUri(mDevice, uuid)).isEqualTo(expectedUri);
    }

    @Test
    public void onCreate() {
        assertThat(mArtProvider.onCreate()).isTrue();
    }

    @Test
    public void query() {
        assertThat(mArtProvider.query(null, null, null, null, null)).isNull();
    }

    @Test
    public void insert() {
        assertThat(mArtProvider.insert(null, null)).isNull();
    }

    @Test
    public void delete() {
        assertThat(mArtProvider.delete(null, null, null)).isEqualTo(0);
    }

    @Test
    public void update() {
        assertThat(mArtProvider.update(null, null, null, null)).isEqualTo(0);
    }

    @Test
    public void getType() {
        assertThat(mArtProvider.getType(null)).isNull();
    }
}
