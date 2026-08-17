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

import android.bluetooth.le.ChannelSoundingParams
import android.bluetooth.le.DistanceMeasurementMethod
import android.bluetooth.le.DistanceMeasurementParams
import android.bluetooth.le.DistanceMeasurementResult
import android.bluetooth.le.IDistanceMeasurementCallback
import android.os.HandlerThread
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.UUID
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.after
import org.mockito.kotlin.timeout
import org.mockito.kotlin.verify

/** Test cases for [DistanceMeasurementTracker]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class DistanceMeasurementTrackerTest {
    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var distanceMeasurementManager: DistanceMeasurementManager
    @Mock private lateinit var callback: IDistanceMeasurementCallback

    private val device = getTestDevice(35)

    private lateinit var tracker: DistanceMeasurementTracker
    private lateinit var uuid: UUID
    private lateinit var params: DistanceMeasurementParams
    private lateinit var handlerThread: HandlerThread

    @Before
    fun setUp() {
        uuid = UUID.randomUUID()
        params =
            DistanceMeasurementParams.Builder(device)
                .setDurationSeconds(TIMEOUT_S.inWholeSeconds.toInt())
                .setFrequency(DistanceMeasurementParams.REPORT_FREQUENCY_LOW)
                .setMethodId(METHOD)
                .build()
        tracker =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                params,
                METHOD,
                device.address,
                uuid,
                1000,
                callback,
            )
        handlerThread =
            HandlerThread("DistanceMeasurementTrackerTestHandlerThread").apply { start() }
    }

    @After
    fun tearDown() {
        handlerThread.quitSafely()
        handlerThread.join(TIMEOUT_MS.inWholeMilliseconds)
    }

    @Test
    fun startTimer_triggersStopAfterTimeout() {
        tracker.startTimer(handlerThread.looper)
        verify(distanceMeasurementManager, timeout(TIMEOUT_MS.inWholeMilliseconds))
            .stopDistanceMeasurement(uuid, device, METHOD, true)
    }

    @Test
    fun cancelTimer_preventsStop() {
        tracker.startTimer(handlerThread.looper)
        tracker.cancelTimer()
        verify(distanceMeasurementManager, after(TIMEOUT_MS.inWholeMilliseconds).never())
            .stopDistanceMeasurement(uuid, device, METHOD, true)
    }

    @Test
    fun testEquals() {
        val otherTracker =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                params,
                METHOD,
                device.address,
                uuid,
                1000,
                callback,
            )
        assertThat(tracker).isEqualTo(otherTracker)
    }

    @Test
    fun testHashCode() {
        val otherTracker =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                params,
                METHOD,
                device.address,
                uuid,
                1000,
                callback,
            )
        assertThat(tracker.hashCode()).isEqualTo(otherTracker.hashCode())
    }

    @Test
    @EnableFlags(Flags.FLAG_CHANNEL_SOUNDING_API_ENHANCEMENTS)
    fun filterResult_filterEnabled_smoothsDistance() {
        val csParams = ChannelSoundingParams.Builder().setMovingAverageFilterEnabled(true).build()
        val dmParams =
            DistanceMeasurementParams.Builder(device)
                .setMethodId(DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING)
                .setChannelSoundingParams(csParams)
                .build()
        val trackerWithFilter =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                dmParams,
                DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING,
                device.address,
                uuid,
                1000,
                callback,
            )

        // First measurement: 10.0m
        val result1 = DistanceMeasurementResult.Builder(10.0, 1.0).setConfidenceLevel(0.5).build()
        val filtered1 = trackerWithFilter.filterResult(result1)
        assertThat(filtered1.resultMeters).isEqualTo(10.0)

        // Second measurement: 20.0m
        // Weighted sum = 10.0 * 0.9 + 20.0 * 1.0 = 29.0
        // Total weight = 0.9 + 1.0 = 1.9
        // Result = 29.0 / 1.9 = 15.263... -> 15.26
        val result2 = DistanceMeasurementResult.Builder(20.0, 1.0).setConfidenceLevel(0.5).build()
        val filtered2 = trackerWithFilter.filterResult(result2)
        assertThat(filtered2.resultMeters).isEqualTo(15.26)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHANNEL_SOUNDING_API_ENHANCEMENTS)
    fun filterResult_filterDisabled_returnsOriginal() {
        val csParams = ChannelSoundingParams.Builder().setMovingAverageFilterEnabled(false).build()
        val dmParams =
            DistanceMeasurementParams.Builder(device)
                .setMethodId(DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING)
                .setChannelSoundingParams(csParams)
                .build()
        val trackerWithoutFilter =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                dmParams,
                DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING,
                device.address,
                uuid,
                1000,
                callback,
            )

        val result1 = DistanceMeasurementResult.Builder(10.0, 1.0).setConfidenceLevel(0.5).build()
        trackerWithoutFilter.filterResult(result1)
        val result2 = DistanceMeasurementResult.Builder(20.0, 1.0).setConfidenceLevel(0.5).build()
        val filtered2 = trackerWithoutFilter.filterResult(result2)
        assertThat(filtered2.resultMeters).isEqualTo(20.0)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHANNEL_SOUNDING_API_ENHANCEMENTS)
    fun filterResult_confidenceZero_returnsOriginal() {
        val csParams = ChannelSoundingParams.Builder().setMovingAverageFilterEnabled(true).build()
        val dmParams =
            DistanceMeasurementParams.Builder(device)
                .setMethodId(DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING)
                .setChannelSoundingParams(csParams)
                .build()
        val trackerWithFilter =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                dmParams,
                DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING,
                device.address,
                uuid,
                1000,
                callback,
            )

        val result1 =
            DistanceMeasurementResult.Builder(10.0, 1.0)
                .setConfidenceLevel(0.0) // 0 confidence
                .build()
        trackerWithFilter.filterResult(result1)
        val result2 =
            DistanceMeasurementResult.Builder(20.0, 1.0)
                .setConfidenceLevel(0.0) // 0 confidence
                .build()
        val filtered2 = trackerWithFilter.filterResult(result2)
        assertThat(filtered2.resultMeters).isEqualTo(20.0)
    }

    @Test
    @DisableFlags(Flags.FLAG_CHANNEL_SOUNDING_API_ENHANCEMENTS)
    fun filterResult_flagDisabled_returnsOriginal() {
        val csParams = ChannelSoundingParams.Builder().setMovingAverageFilterEnabled(true).build()
        val dmParams =
            DistanceMeasurementParams.Builder(device)
                .setMethodId(DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING)
                .setChannelSoundingParams(csParams)
                .build()
        val trackerWithFilter =
            DistanceMeasurementTracker(
                distanceMeasurementManager,
                APP_UID,
                dmParams,
                DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING,
                device.address,
                uuid,
                1000,
                callback,
            )

        val result1 = DistanceMeasurementResult.Builder(10.0, 1.0).setConfidenceLevel(0.5).build()
        trackerWithFilter.filterResult(result1)
        val result2 = DistanceMeasurementResult.Builder(20.0, 1.0).setConfidenceLevel(0.5).build()
        val filtered2 = trackerWithFilter.filterResult(result2)
        assertThat(filtered2.resultMeters).isEqualTo(20.0)
    }

    companion object {
        private const val METHOD = DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_RSSI
        private const val APP_UID = 100
        private val TIMEOUT_S = 1.seconds
        private val TIMEOUT_MS = 1500.milliseconds
    }
}
