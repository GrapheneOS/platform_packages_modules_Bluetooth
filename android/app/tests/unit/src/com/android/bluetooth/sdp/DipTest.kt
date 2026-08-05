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

package com.android.bluetooth.sdp

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothUuid
import android.bluetooth.SdpDipRecord
import android.os.Looper
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.espresso.intent.matcher.IntentMatchers.hasExtra
import androidx.test.filters.SmallTest
import com.android.bluetooth.Util
import com.android.bluetooth.Util.getByteAddress
import com.android.bluetooth.btservice.AbstractionLayer
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.intentThat
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import org.hamcrest.Description
import org.hamcrest.Matcher
import org.hamcrest.TypeSafeMatcher
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.doCallRealMethod
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class DipTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var nativeInterface: SdpManagerNativeInterface

    private val device = getTestDevice(123)

    private lateinit var sdpManager: SdpManager

    @Before
    fun setUp() {
        doReturn("00:01:02:03:04:05")
            .whenever(adapterService)
            .getIdentityAddress("00:01:02:03:04:05")
        doCallRealMethod().whenever(adapterService).getBrEdrAddress(any<BluetoothDevice>())
        doCallRealMethod().whenever(adapterService).getBrEdrAddress(any<String>())

        if (Looper.myLooper() == null) {
            Looper.prepare()
        }

        sdpManager = SdpManager(adapterService, nativeInterface)
    }

    private fun matchesSdpDipRecord(
        specificationId: Int,
        vendorId: Int,
        vendorIdSource: Int,
        productId: Int,
        version: Int,
        primaryRecord: Boolean,
    ): Matcher<SdpDipRecord> {
        return object : TypeSafeMatcher<SdpDipRecord>() {
            override fun matchesSafely(record: SdpDipRecord): Boolean {
                return record.specificationId == specificationId &&
                    record.vendorId == vendorId &&
                    record.vendorIdSource == vendorIdSource &&
                    record.productId == productId &&
                    record.version == version &&
                    record.primaryRecord == primaryRecord
            }

            override fun describeTo(description: Description) {
                description.appendText(
                    "a SdpDipRecord with specificationId $specificationId, vendorId $vendorId, " +
                        "vendorIdSource $vendorIdSource, productId $productId, version $version, " +
                        "primaryRecord $primaryRecord"
                )
            }
        }
    }

    /** Test that an outgoing connection/disconnection succeeds */
    @Test
    fun testDipCallbackSuccess() {
        // DIP uuid in bytes
        val uuid = byteArrayOf(0, 0, 18, 0, 0, 0, 16, 0, -128, 0, 0, -128, 95, -101, 52, -5)
        val specificationId = 0x0103
        val vendorId = 0x18d1
        val vendorIdSource = 1
        val productId = 0x1234
        val version = 0x0100
        val primaryRecord = true
        val moreResults = false

        sdpManager.sdpSearch(device, BluetoothUuid.DIP)
        sdpManager.sdpDipRecordFoundCallback(
            AbstractionLayer.BT_STATUS_SUCCESS,
            device.getByteAddress(),
            uuid,
            specificationId,
            vendorId,
            vendorIdSource,
            productId,
            version,
            primaryRecord,
            moreResults,
        )
        verify(adapterService)
            .sendBroadcast(
                intentThat(
                    hasAction(BluetoothDevice.ACTION_SDP_RECORD),
                    hasExtra(BluetoothDevice.EXTRA_DEVICE, device),
                    hasExtra(BluetoothDevice.EXTRA_UUID, Util.byteArrayToUuid(uuid)[0]),
                    hasExtra(
                        BluetoothDevice.EXTRA_SDP_SEARCH_STATUS,
                        AbstractionLayer.BT_STATUS_SUCCESS,
                    ),
                    hasExtra(
                        BluetoothDevice.EXTRA_SDP_RECORD,
                        matchesSdpDipRecord(
                            specificationId,
                            vendorId,
                            vendorIdSource,
                            productId,
                            version,
                            primaryRecord,
                        ),
                    ),
                ),
                any(),
                any(),
            )
    }
}
