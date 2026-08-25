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

package com.android.bluetooth.metrics

import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_CONNECTING
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTED
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.BluetoothUuid
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.provider.Settings
import androidx.test.filters.MediumTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.BluetoothMetricsProto
import com.android.bluetooth.BluetoothStatsLog
import com.android.bluetooth.BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__ASHA_DUAL
import com.android.bluetooth.BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__ASHA_ONLY
import com.android.bluetooth.BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__CLASSIC
import com.android.bluetooth.BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__LE_AUDIO_DUAL
import com.android.bluetooth.BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__LE_AUDIO_ONLY
import com.android.bluetooth.R
import com.android.bluetooth.TestUtils
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.RemoteDevices
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.storage.BluetoothStorageManager
import com.android.bluetooth.storage.CarKitInfo
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.hash.BloomFilter
import com.google.common.hash.Funnels
import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import com.google.protobuf.InvalidProtocolBufferException
import java.time.LocalDateTime
import java.time.ZoneId
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito
import org.mockito.Mockito.doNothing
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.never
import org.mockito.Mockito.spy
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever

/** Test cases for [MetricsLogger]. */
@MediumTest
@RunWith(BluetoothTestRunner::class)
class MetricsLoggerTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var remoteDevices: RemoteDevices
    @Mock private lateinit var storageManager: BluetoothStorageManager

    private val device = getTestDevice(0)

    private val SANITIZED_DEVICE_NAME_MAP =
        mapOf(
            "AirpoDspro" to "airpodspro",
            "AirpoDs-pro" to "airpodspro",
            "Someone's AirpoDs" to "airpods",
            "Galaxy Buds pro" to "galaxybudspro",
            "Jane Doe's Tesla Model--X" to "teslamodelx",
            "TESLA of Jane DOE" to "tesla",
            "SONY WH-1000XM4" to "sonywh1000xm4",
            "Amazon Echo Dot" to "amazonechodot",
            "Chevy my link" to "chevymylink",
            "Dad's Hyundai i10" to "hyundaii10",
            "Mike's new Galaxy Buds 2" to "galaxybuds2",
            "Bose QuietComfort 35 Series 2" to "bosequietcomfort35series2",
            "my vw bt" to "myvw",
            "SomeDevice1" to "",
            "My traverse" to "traverse",
            "My Xbox wireless" to "xboxwireless",
            "Your buds3 lite NC" to "buds3lite",
            "My BMW X5" to "bmwx5",
            "My third Ford F-150" to "fordf150",
            "Tim's Google Pixel Watch" to "googlepixelwatch",
            "lexus is connected" to "lexusis",
        )

    private lateinit var testableMetricsLogger: TestableMetricsLogger

    private class TestableMetricsLogger : MetricsLogger() {
        val testableCounters = mutableMapOf<Int, Long>()
        val testableDeviceNames = mutableMapOf<String, Int>()

        override fun count(key: Int, count: Long): Boolean {
            testableCounters[key] = count
            return true
        }

        override fun scheduleDrains() {}

        override fun cancelPendingDrain() {}

        override fun statslogBluetoothDeviceNames(metricId: Int, matchedString: String) {
            testableDeviceNames.merge(matchedString, 1, Int::plus)
        }
    }

    @Before
    fun setUp() {
        val targetContext = InstrumentationRegistry.getInstrumentation().targetContext
        doReturn(targetContext.resources).whenever(adapterService).resources
        doReturn(storageManager).whenever(adapterService).storage

        testableMetricsLogger = TestableMetricsLogger()
        testableMetricsLogger.init(adapterService, remoteDevices)
    }

    @After
    fun tearDown() {
        testableMetricsLogger.close()
    }

    /** Test add counters and send them to statsd */
    @Test
    fun testAddAndSendCountersNormalCases() {
        testableMetricsLogger.cacheCount(1, 10)
        testableMetricsLogger.cacheCount(1, 10)
        testableMetricsLogger.cacheCount(2, 5)
        testableMetricsLogger.drainBufferedCounters()

        assertThat(testableMetricsLogger.testableCounters[1]).isEqualTo(20L)
        assertThat(testableMetricsLogger.testableCounters[2]).isEqualTo(5L)

        testableMetricsLogger.cacheCount(1, 3)
        testableMetricsLogger.cacheCount(2, 5)
        testableMetricsLogger.cacheCount(2, 5)
        testableMetricsLogger.cacheCount(3, 1)
        testableMetricsLogger.drainBufferedCounters()
        assertThat(testableMetricsLogger.testableCounters[1]).isEqualTo(3L)
        assertThat(testableMetricsLogger.testableCounters[2]).isEqualTo(10L)
        assertThat(testableMetricsLogger.testableCounters[3]).isEqualTo(1L)
    }

    @Test
    fun testAddAndSendCountersCornerCases() {
        assertThat(testableMetricsLogger.isInitialized).isTrue()
        testableMetricsLogger.cacheCount(1, -1)
        testableMetricsLogger.cacheCount(3, 0)
        testableMetricsLogger.cacheCount(2, 10)
        testableMetricsLogger.cacheCount(2, Long.MAX_VALUE - 8L)
        testableMetricsLogger.drainBufferedCounters()

        assertThat(testableMetricsLogger.testableCounters).doesNotContainKey(1)
        assertThat(testableMetricsLogger.testableCounters).doesNotContainKey(3)
        assertThat(testableMetricsLogger.testableCounters[2]).isEqualTo(Long.MAX_VALUE)
    }

    @Test
    fun testMetricsLoggerClose() {
        testableMetricsLogger.cacheCount(1, 1)
        testableMetricsLogger.cacheCount(2, 10)
        testableMetricsLogger.cacheCount(2, Long.MAX_VALUE)
        testableMetricsLogger.close()

        assertThat(testableMetricsLogger.testableCounters[1]).isEqualTo(1)
        assertThat(testableMetricsLogger.testableCounters[2]).isEqualTo(Long.MAX_VALUE)
    }

    @Test
    fun testMetricsLoggerNotInit() {
        testableMetricsLogger.close()
        assertThat(testableMetricsLogger.cacheCount(1, 1)).isFalse()
        testableMetricsLogger.drainBufferedCounters()
        assertThat(testableMetricsLogger.testableCounters).doesNotContainKey(1)
    }

    @Test
    fun testAddAndSendCountersDoubleInit() {
        assertThat(testableMetricsLogger.isInitialized).isTrue()
        // sending a null adapterService will crash in case the double init no longer works
        testableMetricsLogger.init(null, remoteDevices)
    }

    @Test
    @EnableFlags(Flags.FLAG_METRICS_RAW_BLOOMFILTER)
    fun testInitBloomFilter_flagEnabled_initializesFromRawResource() {
        // Close the globally initialized one
        testableMetricsLogger.close()

        val logger = TestableMetricsLogger()
        logger.init(adapterService, remoteDevices)

        assertThat(logger.isInitialized).isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_METRICS_RAW_BLOOMFILTER)
    fun testInitBloomFilter_flagEnabled_inputStreamNull() {
        testableMetricsLogger.close()
        val mockResources = Mockito.mock(android.content.res.Resources::class.java)
        doReturn(mockResources).whenever(adapterService).resources
        doReturn(null).whenever(mockResources).openRawResource(any<Int>())

        val logger = TestableMetricsLogger()
        logger.init(adapterService, remoteDevices)

        assertThat(logger.isInitialized).isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_METRICS_RAW_BLOOMFILTER)
    fun testInitBloomFilter_flagEnabled_ioException() {
        testableMetricsLogger.close()
        val mockResources = Mockito.mock(android.content.res.Resources::class.java)
        doReturn(mockResources).whenever(adapterService).resources
        val exceptionInputStream =
            object : java.io.InputStream() {
                override fun read(): Int {
                    throw java.io.IOException("Test Exception")
                }
            }
        doReturn(exceptionInputStream).whenever(mockResources).openRawResource(any<Int>())

        val logger = TestableMetricsLogger()
        logger.init(adapterService, remoteDevices)

        assertThat(logger.isInitialized).isTrue()
    }

    @Test
    @DisableFlags(Flags.FLAG_METRICS_RAW_BLOOMFILTER)
    fun testInitBloomFilter_flagDisabled_initializesFromFileFallback() {
        testableMetricsLogger.close()

        val logger = TestableMetricsLogger()
        // With flag off, it will try to access /data/misc... fail, and fallback to hardcoded string
        logger.init(adapterService, remoteDevices)

        assertThat(logger.isInitialized).isTrue()
    }

    @Test
    fun testDeviceNameToSha() {
        initTestingBloomfilter()
        for (entry in SANITIZED_DEVICE_NAME_MAP.entries) {
            val deviceName = entry.key
            val sha256 = MetricsLogger.getSha256String(entry.value)
            assertThat(testableMetricsLogger.logAllowlistedDeviceNameHash(1, deviceName))
                .isEqualTo(sha256)
        }
    }

    @Test
    fun testOuiFromBluetoothDevice() {
        val bluetoothDevice = TestUtils.getTestDevice(0)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        try {
            val bluetoothRemoteDeviceInformation =
                BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                    remoteDeviceInformationBytes
                )
            val oui = (0 shl 16) or (1 shl 8) or 2 // OUI from the above mac address
            assertThat(bluetoothRemoteDeviceInformation.oui).isEqualTo(oui)
        } catch (e: InvalidProtocolBufferException) {
            assertThat(e.message).isNull() // test failure here
        }
    }

    @Test
    fun testDeviceTypeMetadataFromBluetoothDevice() {
        val bluetoothDevice = TestUtils.getTestDevice(0)
        doReturn("Watch".toByteArray(Charsets.UTF_8))
            .whenever(adapterService)
            .getMetadata(bluetoothDevice, android.bluetooth.BluetoothDevice.METADATA_DEVICE_TYPE)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        try {
            val bluetoothRemoteDeviceInformation =
                BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                    remoteDeviceInformationBytes
                )
            assertThat(bluetoothRemoteDeviceInformation.deviceTypeMetadata.number)
                .isEqualTo(android.bluetooth.BluetoothProtoEnums.WATCH)
        } catch (e: InvalidProtocolBufferException) {
            assertThat(e.message).isNull() // test failure here
        }
    }

    @Test
    fun testDisManufacturerAndModelFromBluetoothDevice() {
        initTestingBloomfilter()
        initTestingMedicalBloomfilter()
        val bluetoothDevice = TestUtils.getTestDevice(0)
        val manufacturer = "rphonakhearingaid"
        val model = "rphonakhearingaid"

        doReturn(manufacturer.toByteArray(Charsets.UTF_8))
            .whenever(adapterService)
            .getMetadata(
                bluetoothDevice,
                android.bluetooth.BluetoothDevice.METADATA_MANUFACTURER_NAME,
            )
        doReturn(model.toByteArray(Charsets.UTF_8))
            .whenever(adapterService)
            .getMetadata(bluetoothDevice, android.bluetooth.BluetoothDevice.METADATA_MODEL_NAME)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        try {
            val bluetoothRemoteDeviceInformation =
                BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                    remoteDeviceInformationBytes
                )
            val expectedMfgHash = MetricsLogger.getSha256String("rphonakhearingaid")
            val expectedModelHash = MetricsLogger.getSha256String("rphonakhearingaid")

            assertThat(bluetoothRemoteDeviceInformation.allowlistedDisManufacturerHash)
                .isEqualTo(expectedMfgHash)
            assertThat(bluetoothRemoteDeviceInformation.allowlistedDisModelHash)
                .isEqualTo(expectedModelHash)
        } catch (e: InvalidProtocolBufferException) {
            assertThat(e.message).isNull() // test failure here
        }
    }

    @Test
    fun testCarkitInformationFromBluetoothDevice() {
        val bluetoothDevice = TestUtils.getTestDevice(0)

        val carKitInfo =
            CarKitInfo.newBuilder()
                .setManufacturerName("Google Companion Test")
                .setModelName("Grizzly Headset 2026")
                .setModelYear("2026")
                .setHeadUnitManufacturerName("Pixel Auto HU")
                .setHeadUnitModelName("HeadUnit-Companion")
                .setHeadUnitBuild("Build-999")
                .setHeadUnitSoftwareVersion("v1.0.0")
                .build()
        doReturn(carKitInfo).whenever(storageManager).getCarKitInfo(bluetoothDevice)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        val bluetoothRemoteDeviceInformation =
            BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                remoteDeviceInformationBytes
            )

        assertThat(bluetoothRemoteDeviceInformation.hasCarkitInformation()).isTrue()
        val carkitInfoProto = bluetoothRemoteDeviceInformation.carkitInformation
        assertThat(carkitInfoProto.carManufacturerName).isEqualTo("Google Companion Test")
        assertThat(carkitInfoProto.carModelName).isEqualTo("Grizzly Headset 2026")
        assertThat(carkitInfoProto.carModelYear).isEqualTo("2026")
        assertThat(carkitInfoProto.headUnitManufacturerName).isEqualTo("Pixel Auto HU")
        assertThat(carkitInfoProto.headUnitModelName).isEqualTo("HeadUnit-Companion")
        assertThat(carkitInfoProto.headUnitBuild).isEqualTo("Build-999")
        assertThat(carkitInfoProto.headUnitSoftwareVersion).isEqualTo("v1.0.0")
    }

    @Test
    fun testNullCarkitInformationNotLogged() {
        val bluetoothDevice = TestUtils.getTestDevice(0)

        doReturn(null).whenever(storageManager).getCarKitInfo(bluetoothDevice)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        val bluetoothRemoteDeviceInformation =
            BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                remoteDeviceInformationBytes
            )

        assertThat(bluetoothRemoteDeviceInformation.hasCarkitInformation()).isFalse()
    }

    @Test
    fun testEmptyCarkitInformationNotLogged() {
        val bluetoothDevice = TestUtils.getTestDevice(0)

        val emptyCarKitInfo = CarKitInfo.getDefaultInstance()
        doReturn(emptyCarKitInfo).whenever(storageManager).getCarKitInfo(bluetoothDevice)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        val bluetoothRemoteDeviceInformation =
            BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                remoteDeviceInformationBytes
            )

        assertThat(bluetoothRemoteDeviceInformation.hasCarkitInformation()).isFalse()
    }

    @Test
    fun testPartialCarkitInformationLogged() {
        val bluetoothDevice = TestUtils.getTestDevice(0)

        val partialCarKitInfo =
            CarKitInfo.newBuilder().setManufacturerName("Honda").setModelYear("2025").build()
        doReturn(partialCarKitInfo).whenever(storageManager).getCarKitInfo(bluetoothDevice)

        val remoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

        val bluetoothRemoteDeviceInformation =
            BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                remoteDeviceInformationBytes
            )

        assertThat(bluetoothRemoteDeviceInformation.hasCarkitInformation()).isTrue()
        val carkitInfoProto = bluetoothRemoteDeviceInformation.carkitInformation
        assertThat(carkitInfoProto.carManufacturerName).isEqualTo("Honda")
        assertThat(carkitInfoProto.carModelYear).isEqualTo("2025")
        assertThat(carkitInfoProto.carModelName).isEmpty()
        assertThat(carkitInfoProto.headUnitManufacturerName).isEmpty()
        assertThat(carkitInfoProto.headUnitModelName).isEmpty()
        assertThat(carkitInfoProto.headUnitBuild).isEmpty()
        assertThat(carkitInfoProto.headUnitSoftwareVersion).isEmpty()
    }

    @Test
    fun testEachIndividualCarkitFieldTriggersLogging() {
        val bluetoothDevice = TestUtils.getTestDevice(0)

        val fieldSetters: List<Pair<String, (CarKitInfo.Builder) -> CarKitInfo.Builder>> =
            listOf(
                "carManufacturerName" to { b -> b.setManufacturerName("TestMfg") },
                "carModelName" to { b -> b.setModelName("TestModel") },
                "carModelYear" to { b -> b.setModelYear("2026") },
                "headUnitManufacturerName" to { b -> b.setHeadUnitManufacturerName("TestHuMfg") },
                "headUnitModelName" to { b -> b.setHeadUnitModelName("TestHuModel") },
                "headUnitBuild" to { b -> b.setHeadUnitBuild("TestBuild") },
                "headUnitSoftwareVersion" to { b -> b.setHeadUnitSoftwareVersion("TestSwVer") },
            )

        for ((fieldName, setter) in fieldSetters) {
            val singleFieldInfo = setter(CarKitInfo.newBuilder()).build()
            doReturn(singleFieldInfo).whenever(storageManager).getCarKitInfo(bluetoothDevice)

            val remoteDeviceInformationBytes =
                testableMetricsLogger.getRemoteDeviceInfoProto(bluetoothDevice)

            val proto =
                BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                    remoteDeviceInformationBytes
                )

            assertWithMessage("hasCarkitInformation for field $fieldName")
                .that(proto.hasCarkitInformation())
                .isTrue()
        }
    }

    @Test
    fun testGetAllowlistedDeviceNameHashForMedicalDevice() {
        val deviceName = "Sam's rphonak hearing aid"
        val expectMedicalDeviceSha256 = MetricsLogger.getSha256String("rphonakhearingaid")

        val actualMedicalDeviceSha256 =
            testableMetricsLogger.getAllowlistedDeviceNameHash(deviceName, true)

        assertThat(actualMedicalDeviceSha256).isEqualTo(expectMedicalDeviceSha256)

        val demantDeviceName = "Sam's demant device"
        val expectDemantSha256 = MetricsLogger.getSha256String("demant")
        val actualDemantSha256 =
            testableMetricsLogger.getAllowlistedDeviceNameHash(demantDeviceName, true)

        assertThat(actualDemantSha256).isEqualTo(expectDemantSha256)
    }

    @Test
    fun uploadEmptyDeviceName() {
        initTestingBloomfilter()
        assertThat(testableMetricsLogger.logAllowlistedDeviceNameHash(1, "")).isEmpty()
    }

    @Test
    fun testUpdateHearingDeviceActiveTime() {
        val day = BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__TIME_PERIOD__DAY
        val week = BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__TIME_PERIOD__WEEK
        val month = BluetoothStatsLog.HEARING_DEVICE_ACTIVE_EVENT_REPORTED__TIME_PERIOD__MONTH
        doReturn(InstrumentationRegistry.getInstrumentation().context.contentResolver)
            .whenever(adapterService)
            .contentResolver

        // last active time is 2 days ago, should update last active day
        val logger = spy(testableMetricsLogger)
        prepareLastActiveTimeDaysAgo(2)
        logger.updateHearingDeviceActiveTime(device, 1)
        verify(logger).logHearingDeviceActiveEvent(any(), any<Int>(), eq(day))
        verify(logger, never()).logHearingDeviceActiveEvent(any(), any<Int>(), eq(week))
        verify(logger, never()).logHearingDeviceActiveEvent(any(), any<Int>(), eq(month))

        // last active time is 8 days ago, should update last active day and week
        Mockito.reset(logger)
        prepareLastActiveTimeDaysAgo(8)
        logger.updateHearingDeviceActiveTime(device, 1)
        verify(logger).logHearingDeviceActiveEvent(any(), any<Int>(), eq(day))
        verify(logger).logHearingDeviceActiveEvent(any(), any<Int>(), eq(week))
        verify(logger, never()).logHearingDeviceActiveEvent(any(), any<Int>(), eq(month))

        // last active time is 60 days ago, should update last active day, week and month
        Mockito.reset(logger)
        prepareLastActiveTimeDaysAgo(60)
        logger.updateHearingDeviceActiveTime(device, 1)
        verify(logger).logHearingDeviceActiveEvent(any(), any<Int>(), eq(day))
        verify(logger).logHearingDeviceActiveEvent(any(), any<Int>(), eq(week))
        verify(logger).logHearingDeviceActiveEvent(any(), any<Int>(), eq(month))
    }

    @Test
    fun logDeviceConnectionStateChanges_connecting_logsDeviceName() {
        val logger = spy(testableMetricsLogger)
        doReturn("").whenever(logger).logAllowlistedDeviceNameHash(any<Int>(), any())

        val metricId = 1234
        val deviceName = "Test Device"
        doReturn(metricId).whenever(adapterService).getMetricId(device)
        doReturn(deviceName).whenever(remoteDevices).getName(device)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.A2DP, STATE_CONNECTING)

        verify(logger).logAllowlistedDeviceNameHash(metricId, deviceName)
    }

    @Test
    fun logDeviceConnectionStateChanges_notConnected_doesNotLogHearingDeviceActiveTime() {
        val logger = spy(testableMetricsLogger)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.A2DP, STATE_DISCONNECTED)

        verify(logger, never()).updateHearingDeviceActiveTime(any(), any<Int>())
    }

    @Test
    fun logDeviceConnectionStateChanges_a2dpConnected_medicalDevice_logsClassic() {
        initTestingMedicalBloomfilter()
        val logger = spy(testableMetricsLogger)
        doNothing().whenever(logger).updateHearingDeviceActiveTime(any(), any<Int>())

        // "rphonak" is in the default medical device bloom filter
        doReturn("rphonak hearing aid").whenever(adapterService).getRemoteName(device)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.A2DP, STATE_CONNECTED)

        verify(logger)
            .updateHearingDeviceActiveTime(
                eq(device),
                eq(HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__CLASSIC),
            )
    }

    @Test
    fun logDeviceConnectionStateChanges_a2dpConnected_notMedicalDevice_doesNotLog() {
        initTestingMedicalBloomfilter()
        val logger = spy(testableMetricsLogger)

        doReturn("not a medical device").whenever(adapterService).getRemoteName(device)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.A2DP, STATE_CONNECTED)

        verify(logger, never()).updateHearingDeviceActiveTime(any(), any<Int>())
    }

    @Test
    fun logDeviceConnectionStateChanges_headsetConnected_medicalDevice_logsClassic() {
        initTestingMedicalBloomfilter()
        val logger = spy(testableMetricsLogger)
        doNothing().whenever(logger).updateHearingDeviceActiveTime(any(), any<Int>())

        // "rphonak" is in the default medical device bloom filter
        doReturn("rphonak hearing aid").whenever(adapterService).getRemoteName(device)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.HEADSET, STATE_CONNECTED)

        verify(logger)
            .updateHearingDeviceActiveTime(
                eq(device),
                eq(HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__CLASSIC),
            )
    }

    @Test
    fun logDeviceConnectionStateChanges_hearingAidConnected_dualMode_logsAshaDual() {
        val logger = spy(testableMetricsLogger)
        doNothing().whenever(logger).updateHearingDeviceActiveTime(any(), any<Int>())

        doReturn(arrayOf(BluetoothUuid.HEARING_AID, BluetoothUuid.LE_AUDIO))
            .whenever(remoteDevices)
            .getUuids(device)

        logger.logDeviceConnectionStateChanges(
            device,
            BluetoothProfile.HEARING_AID,
            STATE_CONNECTED,
        )

        verify(logger)
            .updateHearingDeviceActiveTime(
                eq(device),
                eq(HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__ASHA_DUAL),
            )
    }

    @Test
    fun logDeviceConnectionStateChanges_hearingAidConnected_singleMode_logsAshaOnly() {
        val logger = spy(testableMetricsLogger)
        doNothing().whenever(logger).updateHearingDeviceActiveTime(any(), any<Int>())

        doReturn(arrayOf(BluetoothUuid.HEARING_AID)).whenever(remoteDevices).getUuids(device)

        logger.logDeviceConnectionStateChanges(
            device,
            BluetoothProfile.HEARING_AID,
            STATE_CONNECTED,
        )

        verify(logger)
            .updateHearingDeviceActiveTime(
                eq(device),
                eq(HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__ASHA_ONLY),
            )
    }

    @Test
    fun logDeviceConnectionStateChanges_hapClientConnected_dualMode_logsLeAudioDual() {
        val logger = spy(testableMetricsLogger)
        doNothing().whenever(logger).updateHearingDeviceActiveTime(any(), any<Int>())

        doReturn(arrayOf(BluetoothUuid.HEARING_AID, BluetoothUuid.LE_AUDIO))
            .whenever(remoteDevices)
            .getUuids(device)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.HAP_CLIENT, STATE_CONNECTED)

        verify(logger)
            .updateHearingDeviceActiveTime(
                eq(device),
                eq(HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__LE_AUDIO_DUAL),
            )
    }

    @Test
    fun logDeviceConnectionStateChanges_hapClientConnected_singleMode_logsLeAudioOnly() {
        val logger = spy(testableMetricsLogger)
        doNothing().whenever(logger).updateHearingDeviceActiveTime(any(), any<Int>())

        doReturn(arrayOf(BluetoothUuid.LE_AUDIO)).whenever(remoteDevices).getUuids(device)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.HAP_CLIENT, STATE_CONNECTED)

        verify(logger)
            .updateHearingDeviceActiveTime(
                eq(device),
                eq(HEARING_DEVICE_ACTIVE_EVENT_REPORTED__DEVICE_TYPE__LE_AUDIO_ONLY),
            )
    }

    @Test
    fun logDeviceConnectionStateChanges_otherProfileConnected_doesNotLog() {
        val logger = spy(testableMetricsLogger)

        logger.logDeviceConnectionStateChanges(device, BluetoothProfile.PAN, STATE_CONNECTED)

        verify(logger, never()).updateHearingDeviceActiveTime(any(), any<Int>())
    }

    private fun prepareLastActiveTimeDaysAgo(days: Int) {
        val contentResolver = InstrumentationRegistry.getInstrumentation().context.contentResolver
        val now = LocalDateTime.now(ZoneId.systemDefault())
        val lastActive = now.minusDays(days.toLong()).toString()
        Settings.Secure.putString(contentResolver, "last_active_day", lastActive)
        Settings.Secure.putString(contentResolver, "last_active_week", lastActive)
        Settings.Secure.putString(contentResolver, "last_active_month", lastActive)
    }

    private fun initTestingBloomfilter() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val inputStream =
            DeviceBloomfilterGenerator.getBloomfilterInputStream(context, R.raw.default_bloomfilter)
        testableMetricsLogger.setBloomfilter(
            BloomFilter.readFrom(inputStream, Funnels.byteArrayFunnel())
        )
    }

    private fun initTestingMedicalBloomfilter() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val inputStream =
            DeviceBloomfilterGenerator.getBloomfilterInputStream(
                context,
                R.raw.medical_default_bloomfilter,
            )
        testableMetricsLogger.setMedicalDeviceBloomfilter(
            BloomFilter.readFrom(inputStream, Funnels.byteArrayFunnel())
        )
        testableMetricsLogger.mMedicalDeviceBloomFilterInitialized = true
    }

    @Test
    fun testLogAppScanStateChanged() {
        // Test different app importances: <125, ==125, >125
        testableMetricsLogger.logAppScanStateChanged(
            intArrayOf(1),
            arrayOf("tag"),
            true,
            false,
            true,
            1,
            2,
            3,
            100L,
            200L,
            5,
            true,
            false,
            100,
            "attr",
        )
        testableMetricsLogger.logAppScanStateChanged(
            intArrayOf(1),
            arrayOf("tag"),
            true,
            false,
            true,
            1,
            2,
            3,
            100L,
            200L,
            5,
            true,
            false,
            125,
            "attr",
        )
        testableMetricsLogger.logAppScanStateChanged(
            intArrayOf(1),
            arrayOf("tag"),
            true,
            false,
            true,
            1,
            2,
            3,
            100L,
            200L,
            5,
            true,
            false,
            150,
            "attr",
        )
    }

    @Test
    fun testLogRadioScanStopped() {
        testableMetricsLogger.logRadioScanStopped(
            intArrayOf(1),
            arrayOf("tag"),
            1,
            2,
            100L,
            200L,
            true,
            300L,
            100,
            "attr",
        )
    }

    @Test
    fun testLogAdvStateChanged() {
        testableMetricsLogger.logAdvStateChanged(
            intArrayOf(1),
            arrayOf("tag"),
            true,
            1,
            2,
            true,
            false,
            true,
            false,
            5,
            100L,
            100,
            "attr",
        )
    }

    @Test
    fun testUploadRestrictedBluetoothDeviceName() {
        testableMetricsLogger.uploadRestrictedBluetoothDeviceName(listOf("word1", "word2"))
    }

    @Test
    fun testLogBluetoothEvent() {
        doReturn(1).whenever(adapterService).getMetricId(any())
        testableMetricsLogger.logBluetoothEvent(device, 1, 2, 3)
    }

    @Test
    fun testLogBluetoothEvent_notInitialized() {
        val logger = TestableMetricsLogger()
        doReturn(1).whenever(adapterService).getMetricId(any())
        logger.logBluetoothEvent(device, 1, 2, 3)
    }

    @Test
    fun testLogProfileConnectionStateChange() {
        doReturn(1).whenever(adapterService).getMetricId(any())

        testableMetricsLogger.logProfileConnectionStateChange(
            device,
            BluetoothProfile.A2DP,
            android.bluetooth.BluetoothAdapter.STATE_CONNECTED,
            android.bluetooth.BluetoothAdapter.STATE_CONNECTING,
        )
        testableMetricsLogger.logProfileConnectionStateChange(
            device,
            BluetoothProfile.HEADSET,
            android.bluetooth.BluetoothAdapter.STATE_DISCONNECTED,
            android.bluetooth.BluetoothAdapter.STATE_CONNECTING,
        )
        testableMetricsLogger.logProfileConnectionStateChange(
            device,
            BluetoothProfile.PAN,
            android.bluetooth.BluetoothAdapter.STATE_CONNECTING,
            android.bluetooth.BluetoothAdapter.STATE_DISCONNECTED,
        )

        val profiles =
            intArrayOf(
                BluetoothProfile.A2DP_SINK,
                BluetoothProfile.HEADSET_CLIENT,
                BluetoothProfile.MAP_CLIENT,
                BluetoothProfile.HID_HOST,
                BluetoothProfile.PAN,
                BluetoothProfile.PBAP_CLIENT,
                BluetoothProfile.HEARING_AID,
                BluetoothProfile.HAP_CLIENT,
                BluetoothProfile.VOLUME_CONTROL,
                BluetoothProfile.CSIP_SET_COORDINATOR,
                BluetoothProfile.LE_AUDIO,
                BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT,
                BluetoothProfile.BATTERY,
                0,
            )
        for (profile in profiles) {
            testableMetricsLogger.logProfileConnectionStateChange(
                device,
                profile,
                android.bluetooth.BluetoothAdapter.STATE_CONNECTED,
                android.bluetooth.BluetoothAdapter.STATE_CONNECTING,
            )
        }
    }

    @Test
    fun testLogLeAudioBroadcastAudioSession() {
        testableMetricsLogger.logLeAudioBroadcastAudioSession(
            1,
            intArrayOf(1, 2),
            3,
            100L,
            20L,
            30L,
            1,
        )
        val logger = TestableMetricsLogger()
        logger.logLeAudioBroadcastAudioSession(1, intArrayOf(1, 2), 3, 100L, 20L, 30L, 1)
    }

    @Test
    fun testGetDeviceTypeMetaData_withVariousTypes() {
        val types =
            mapOf(
                "Watch" to android.bluetooth.BluetoothProtoEnums.WATCH,
                "Untethered Headset" to android.bluetooth.BluetoothProtoEnums.UNTETHERED_HEADSET,
                "Stylus" to android.bluetooth.BluetoothProtoEnums.STYLUS,
                "Speaker" to android.bluetooth.BluetoothProtoEnums.SPEAKER,
                "Headset" to android.bluetooth.BluetoothProtoEnums.HEADSET,
                "Carkit" to android.bluetooth.BluetoothProtoEnums.CARKIT,
                "Default" to android.bluetooth.BluetoothProtoEnums.DEFAULT,
                "UnknownType" to android.bluetooth.BluetoothProtoEnums.NOT_AVAILABLE,
            )

        for ((metadataString, expectedEnum) in types) {
            doReturn(metadataString.toByteArray(Charsets.UTF_8))
                .whenever(adapterService)
                .getMetadata(device, android.bluetooth.BluetoothDevice.METADATA_DEVICE_TYPE)

            val remoteDeviceInformationBytes =
                testableMetricsLogger.getRemoteDeviceInfoProto(device)
            val info =
                BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                    remoteDeviceInformationBytes
                )
            assertThat(info.deviceTypeMetadata.number).isEqualTo(expectedEnum)
        }

        doReturn(null)
            .whenever(adapterService)
            .getMetadata(device, android.bluetooth.BluetoothDevice.METADATA_DEVICE_TYPE)
        val nullRemoteDeviceInformationBytes =
            testableMetricsLogger.getRemoteDeviceInfoProto(device)
        val nullInfo =
            BluetoothMetricsProto.BluetoothRemoteDeviceInformation.parseFrom(
                nullRemoteDeviceInformationBytes
            )
        assertThat(nullInfo.deviceTypeMetadata.number)
            .isEqualTo(android.bluetooth.BluetoothProtoEnums.NOT_AVAILABLE)
    }

    @Test
    fun testRealMetricsLoggerBaseFunctions() {
        val logger = MetricsLogger()
        val mockAlarmManager = Mockito.mock(android.app.AlarmManager::class.java)
        doReturn(mockAlarmManager)
            .whenever(adapterService)
            .getSystemService(android.app.AlarmManager::class.java)

        logger.init(adapterService, remoteDevices)

        logger.cacheCount(1, 10)
        logger.close()

        verify(mockAlarmManager).cancel(any<android.app.AlarmManager.OnAlarmListener>())
    }

    @Test
    fun getTakSessionFailState_returnsCorrectStatsLogState() {
        val testCases =
            mapOf(
                BluetoothStatusCodes.ERROR_TAK_UNAVAILABLE_NOT_CONNECTED to
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__TAK_UNAVAILABLE_NOT_CONNECTED,
                BluetoothStatusCodes.ERROR_TAK_UNAVAILABLE_BONDED to
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__TAK_UNAVAILABLE_BONDED,
                BluetoothStatusCodes.ERROR_TAK_UNAVAILABLE_PAIRING_IN_PROGRESS to
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__TAK_UNAVAILABLE_PAIRING_IN_PROGRESS,
                BluetoothStatusCodes.ERROR_TAK_UNAVAILABLE_ALREADY_COMPLETE to
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__TAK_UNAVAILABLE_ALREADY_COMPLETE,
                BluetoothStatusCodes.ERROR_TAK_UNAVAILABLE_ALREADY_STARTED to
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__TAK_UNAVAILABLE_ALREADY_STARTED,
                BluetoothStatusCodes.ERROR_TAK_ENCRYPTION_FAILED to
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__TAK_ENCRYPTION_FAILED,
                BluetoothStatusCodes.ERROR_UNKNOWN to
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__STATE_NONE,
                -1 to BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__STATE_NONE,
            )

        for ((statusCode, expectedState) in testCases) {
            assertThat(MetricsLogger.getTakSessionFailState(statusCode)).isEqualTo(expectedState)
        }
    }
}
