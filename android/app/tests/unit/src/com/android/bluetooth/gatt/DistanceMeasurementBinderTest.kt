/*
 * Copyright (C) 2025 The Android Open Source Project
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

package com.android.bluetooth.gatt

import android.bluetooth.le.DistanceMeasurementMethod
import android.bluetooth.le.DistanceMeasurementParams
import android.bluetooth.le.IDistanceMeasurementCallback
import android.content.AttributionSource
import android.os.ParcelUuid
import androidx.test.filters.SmallTest
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import java.util.UUID
import java.util.function.Function
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [DistanceMeasurementBinder]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class DistanceMeasurementBinderTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var gattService: GattService
    @Mock private lateinit var distanceMeasurementManager: DistanceMeasurementManager

    private val device = getTestDevice(3)

    private lateinit var binder: DistanceMeasurementBinder

    @Before
    fun setUp() {
        doReturn(true).whenever(gattService).isAvailable
        binder = DistanceMeasurementBinder(adapterService, gattService, distanceMeasurementManager)
        doReturn(emptyList<DistanceMeasurementMethod>())
            .whenever(distanceMeasurementManager)
            .getSupportedDistanceMeasurementMethods()
        doAnswer { inv ->
                inv.getArgument<Function<DistanceMeasurementManager, Any>>(1)
                    .apply(distanceMeasurementManager)
            }
            .whenever(distanceMeasurementManager)
            .postSync(anyOrNull(), any<Function<DistanceMeasurementManager, Any>>())
        doAnswer { invocation ->
                (invocation.getArgument(0) as Runnable).run()
                null
            }
            .whenever(distanceMeasurementManager)
            .postOnDistanceMeasurementThread(any())
    }

    @Test
    fun getSupportedDistanceMeasurementMethods() {
        binder.getSupportedDistanceMeasurementMethods(source)
        verify(distanceMeasurementManager).supportedDistanceMeasurementMethods
    }

    @Test
    fun startDistanceMeasurement() {
        val uuid = UUID.randomUUID()
        val params =
            DistanceMeasurementParams.Builder(device)
                .setDurationSeconds(123)
                .setFrequency(DistanceMeasurementParams.REPORT_FREQUENCY_LOW)
                .build()
        val callback = mock<IDistanceMeasurementCallback>()
        binder.startDistanceMeasurement(ParcelUuid(uuid), params, callback, source)
        verify(distanceMeasurementManager)
            .startDistanceMeasurement(uuid, source.uid, params, callback)
    }

    @Test
    fun stopDistanceMeasurement() {
        val uuid = UUID.randomUUID()
        val method = DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_RSSI
        binder.stopDistanceMeasurement(ParcelUuid(uuid), device, method, source)
        verify(distanceMeasurementManager).stopDistanceMeasurement(uuid, device, method, false)
    }
}
