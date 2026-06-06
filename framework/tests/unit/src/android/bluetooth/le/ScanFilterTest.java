/*
 * Copyright (C) 2023 The Android Open Source Project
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

package android.bluetooth.le;

import static com.google.common.truth.Truth.assertThat;

import android.bluetooth.BluetoothDevice;
import android.os.Parcel;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Test cases for {@link ScanFilter}. */
@RunWith(JUnit4.class)
public class ScanFilterTest {

    @Test
    public void testIrkFilterParcelable() {
        // arrange: an IRK filter
        Parcel parcel = Parcel.obtain();
        try {
            var filter =
                    new ScanFilter.Builder()
                            .setDeviceAddress(
                                    "11:22:33:44:55:66",
                                    BluetoothDevice.ADDRESS_TYPE_PUBLIC,
                                    new byte[] {
                                        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
                                    })
                            .build();

            // act: serialize and deserialize
            filter.writeToParcel(parcel, 0);
            parcel.setDataPosition(0);
            ScanFilter filterFromParcel = ScanFilter.CREATOR.createFromParcel(parcel);

            // assert: no change
            assertThat(filterFromParcel).isEqualTo(filter);
        } finally {
            parcel.recycle(); // Ensure memory is freed even if assertThat fails
        }
    }

    @Test
    public void testAdvertisingDataType_Parcelable() {
        int adType = 0x09; // Local Name
        ScanFilter filter = new ScanFilter.Builder().setAdvertisingDataType(adType).build();

        Parcel parcel = Parcel.obtain();
        try {
            filter.writeToParcel(parcel, 0);
            parcel.setDataPosition(0);
            ScanFilter filterFromParcel = ScanFilter.CREATOR.createFromParcel(parcel);

            assertThat(filterFromParcel.getAdvertisingDataType()).isEqualTo(adType);
            assertThat(filterFromParcel).isEqualTo(filter);
        } finally {
            parcel.recycle(); // Ensure memory is freed even if assertThat fails
        }
    }

    @Test
    public void testAdvertisingDataType_Matches() {
        int adType = 0x09;
        ScanFilter filter = new ScanFilter.Builder().setAdvertisingDataType(adType).build();

        // Scan record with Local Name "Test"
        // 0x05 - length
        // 0x09 - type (Local Name)
        // 0x54, 0x65, 0x73, 0x74 - "Test"
        byte[] scanRecordBytes = new byte[] {0x05, 0x09, 0x54, 0x65, 0x73, 0x74};
        ScanRecord record = ScanRecord.parseFromBytes(scanRecordBytes);
        ScanResult result = new ScanResult(null, 0, 0, 0, 0, 0, 0, 0, record, 0);

        assertThat(filter.matches(result)).isTrue();
    }
}
