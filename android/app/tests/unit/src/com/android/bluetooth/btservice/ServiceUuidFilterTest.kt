/*
 * Copyright (C) 2026 The Android Open Source Project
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

package com.android.bluetooth.btservice

import android.bluetooth.BluetoothUuid
import android.os.ParcelUuid
import androidx.test.filters.SmallTest
import com.android.bluetooth.hid.HidHostService
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.JUnit4

@SmallTest
@RunWith(JUnit4::class)
class ServiceUuidFilterTest {

    @Test
    fun isInterestingLe_standardLeServices_returnsTrue() {
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.HOGP)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.HEARING_AID)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.HAS)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.VOLUME_CONTROL)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.COORDINATED_SET)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.GENERIC_MEDIA_CONTROL)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.LE_AUDIO)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.BATTERY)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.BASS)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.GMAP)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingLe(HidHostService.ANDROID_HEADTRACKER_UUID))
            .isTrue()

        val leMidi = ParcelUuid.fromString("03B80E5A-EDE8-4B33-A751-6CE34EC4C700")
        assertThat(ServiceUuidFilter.isInterestingLe(leMidi)).isTrue()
    }

    @Test
    fun isInterestingLe_uninterestingGattServices_returnsFalse() {
        val genericAccess = ParcelUuid.fromString("00001800-0000-1000-8000-00805F9B34FB")
        val genericAttribute = ParcelUuid.fromString("00001801-0000-1000-8000-00805F9B34FB")
        val customGattUuid = ParcelUuid.fromString("12345678-1234-5678-1234-567812345678")

        assertThat(ServiceUuidFilter.isInterestingLe(genericAccess)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(genericAttribute)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(customGattUuid)).isFalse()
    }

    @Test
    fun isInterestingLe_servicesNotInBtifDm_returnsFalse() {
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.MEDIA_CONTROL)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.CAP)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.TMAP)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.TELEPHONY_BEARER_SERVICE))
            .isFalse()
        assertThat(
                ServiceUuidFilter.isInterestingLe(BluetoothUuid.GENERIC_TELEPHONY_BEARER_SERVICE)
            )
            .isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.VAP)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.MFI_HAS)).isFalse()
    }

    @Test
    fun isInterestingLe_baseAndZeroUuid_returnsFalse() {
        val zeroUuid = ParcelUuid.fromString("00000000-0000-0000-0000-000000000000")
        assertThat(ServiceUuidFilter.isInterestingLe(BluetoothUuid.BASE_UUID)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingLe(zeroUuid)).isFalse()
    }

    @Test
    fun isInterestingBrEdr_customVendor128BitAndStandardProfiles_returnsTrue() {
        val customVendorUuid = ParcelUuid.fromString("12345678-1234-5678-1234-567812345678")
        assertThat(ServiceUuidFilter.isInterestingBrEdr(customVendorUuid)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.A2DP_SINK)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.A2DP_SOURCE)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.HFP)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.HFP_AG)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.HSP)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.AVRCP)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.HID)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.PBAP_PSE)).isTrue()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.OBEX_OBJECT_PUSH)).isTrue()
    }

    @Test
    fun isInterestingBrEdr_baseAndZeroUuid_returnsFalse() {
        val zeroUuid = ParcelUuid.fromString("00000000-0000-0000-0000-000000000000")
        assertThat(ServiceUuidFilter.isInterestingBrEdr(BluetoothUuid.BASE_UUID)).isFalse()
        assertThat(ServiceUuidFilter.isInterestingBrEdr(zeroUuid)).isFalse()
    }
}
