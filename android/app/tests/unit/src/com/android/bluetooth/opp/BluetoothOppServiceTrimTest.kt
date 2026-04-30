/*
 * Copyright 2026 The Android Open Source Project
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

package com.android.bluetooth.opp

import android.content.ContentValues
import android.content.pm.ProviderInfo
import android.test.mock.MockContentResolver
import android.util.Log
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@SmallTest
@RunWith(BluetoothTestRunner::class)
class BluetoothOppServiceTrimTest {
    private lateinit var mockContentResolver: MockContentResolver
    private lateinit var mockProvider: BluetoothOppProvider

    @Before
    fun setUp() {
        val targetContext = InstrumentationRegistry.getInstrumentation().targetContext
        mockContentResolver = MockContentResolver()
        mockProvider = BluetoothOppProvider()

        val info = ProviderInfo().apply { authority = "com.android.bluetooth.opp" }
        mockProvider.attachInfo(targetContext, info)
        mockContentResolver.addProvider("com.android.bluetooth.opp", mockProvider)

        // Clear database before each test
        mockContentResolver.delete(BluetoothShare.CONTENT_URI, null, null)
    }

    @After
    fun tearDown() {
        mockContentResolver.delete(BluetoothShare.CONTENT_URI, null, null)
        mockProvider.shutdown()
    }

    @Test
    fun testTrimDatabase_SuccessfulInboundHidden() {
        insertRecords(
            Constants.MAX_RECORDS_IN_DATABASE + 10,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_SUCCESS,
            BluetoothShare.VISIBILITY_HIDDEN,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(Constants.MAX_RECORDS_IN_DATABASE)
    }

    @Test
    fun testTrimDatabase_SuccessfulOutboundHidden() {
        insertRecords(
            Constants.MAX_RECORDS_IN_DATABASE + 10,
            BluetoothShare.DIRECTION_OUTBOUND,
            BluetoothShare.STATUS_SUCCESS,
            BluetoothShare.VISIBILITY_HIDDEN,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(Constants.MAX_RECORDS_IN_DATABASE)
    }

    @Test
    fun testTrimDatabase_SuccessfulInboundVisible() {
        insertRecords(
            Constants.MAX_RECORDS_IN_DATABASE + 10,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_SUCCESS,
            BluetoothShare.VISIBILITY_VISIBLE,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(Constants.MAX_RECORDS_IN_DATABASE)
    }

    @Test
    fun testTrimDatabase_FailedHidden() {
        insertRecords(
            Constants.MAX_RECORDS_IN_DATABASE + 10,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_UNKNOWN_ERROR,
            BluetoothShare.VISIBILITY_HIDDEN,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(0)
    }

    @Test
    fun testTrimDatabase_FailedVisible() {
        insertRecords(
            Constants.MAX_RECORDS_IN_DATABASE + 10,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_UNKNOWN_ERROR,
            BluetoothShare.VISIBILITY_VISIBLE,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(Constants.MAX_RECORDS_IN_DATABASE)
    }

    @Test
    fun testTrimDatabase_RunningVisible() {
        insertRecords(
            Constants.MAX_RECORDS_IN_DATABASE + 10,
            BluetoothShare.DIRECTION_OUTBOUND,
            BluetoothShare.STATUS_RUNNING,
            BluetoothShare.VISIBILITY_VISIBLE,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(Constants.MAX_RECORDS_IN_DATABASE)
    }

    @Test
    fun testTrimDatabase_InboundUnconfirmed() {
        insertRecords(
            10,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_PENDING,
            BluetoothShare.VISIBILITY_VISIBLE,
            BluetoothShare.USER_CONFIRMATION_PENDING,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(0)
    }

    @Test
    fun testTrimDatabase_Mix() {
        // Ensure total is over the limit by making each part relative to the limit
        val partSize = (Constants.MAX_RECORDS_IN_DATABASE / 2) + 1
        insertRecords(
            partSize,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_SUCCESS,
            BluetoothShare.VISIBILITY_VISIBLE,
        )
        insertRecords(
            partSize,
            BluetoothShare.DIRECTION_OUTBOUND,
            BluetoothShare.STATUS_SUCCESS,
            BluetoothShare.VISIBILITY_HIDDEN,
        )
        insertRecords(
            partSize,
            BluetoothShare.DIRECTION_INBOUND,
            BluetoothShare.STATUS_UNKNOWN_ERROR,
            BluetoothShare.VISIBILITY_VISIBLE,
        )
        insertRecords(
            partSize,
            BluetoothShare.DIRECTION_OUTBOUND,
            BluetoothShare.STATUS_PENDING,
            BluetoothShare.VISIBILITY_VISIBLE,
        )

        BluetoothOppService.trimDatabase(mockContentResolver)

        assertThat(getRecordCount()).isEqualTo(Constants.MAX_RECORDS_IN_DATABASE)
    }

    private fun insertRecords(
        count: Int,
        direction: Int,
        status: Int,
        visibility: Int,
        confirmation: Int = BluetoothShare.USER_CONFIRMATION_AUTO_CONFIRMED,
    ) {
        for (i in 0 until count) {
            val values =
                ContentValues().apply {
                    put(BluetoothShare.DIRECTION, direction)
                    put(BluetoothShare.VISIBILITY, visibility)
                    put(BluetoothShare.USER_CONFIRMATION, confirmation)
                    // Add a timestamp to ensure order
                    put(BluetoothShare.TIMESTAMP, System.currentTimeMillis() + i)
                }
            val uri =
                mockContentResolver.insert(BluetoothShare.CONTENT_URI, values)
                    ?: throw IllegalStateException("Insert failed for record $i")

            // BluetoothOppProvider.insert() forces status to PENDING (190).
            // We must update it manually if we want a different status for the test.
            if (status != BluetoothShare.STATUS_PENDING) {
                val updateValues = ContentValues().apply { put(BluetoothShare.STATUS, status) }
                val updated = mockContentResolver.update(uri, updateValues, null, null)
                if (updated != 1) {
                    Log.e(TAG, "Failed to update status for row $uri")
                }
            }
        }
    }

    private fun getRecordCount(): Int {
        val cursor = mockContentResolver.query(BluetoothShare.CONTENT_URI, null, null, null, null)
        return cursor?.use { it.count } ?: 0
    }

    companion object {
        private const val TAG = "BluetoothOppServiceTrimTest"
    }
}
