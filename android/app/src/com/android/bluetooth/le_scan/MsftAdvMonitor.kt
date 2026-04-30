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

package com.android.bluetooth.le_scan

import android.bluetooth.BluetoothUuid
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanRecord
import android.os.ParcelUuid
import android.util.Log
import java.nio.ByteBuffer
import java.util.Objects

private const val TAG = ScanUtil.TAG_PREFIX + "MsftAdvMonitor"

/**
 * Helper class used to manage MSFT Advertisement Monitors. All values of this class are accessed
 * from native; see com_android_bluetooth_scan.cpp
 */
class MsftAdvMonitor(filter: ScanFilter) {

    class Monitor {
        @JvmField var rssi_threshold_high: Byte = 0
        @JvmField var rssi_threshold_low: Byte = 0
        @JvmField var rssi_threshold_low_time_interval: Byte = 0
        @JvmField var rssi_sampling_period: Byte = 0
        @JvmField var condition_type: Byte = 0

        override fun toString(): String {
            return "Monitor(condition_type=$condition_type, rssi_threshold_high=$rssi_threshold_high, " +
                "rssi_threshold_low=$rssi_threshold_low, " +
                "rssi_threshold_low_time_interval=$rssi_threshold_low_time_interval, " +
                "rssi_sampling_period=$rssi_sampling_period)"
        }
    }

    class Pattern {
        @JvmField var ad_type: Byte = 0
        @JvmField var start_byte: Byte = 0
        @JvmField var pattern: ByteArray? = null

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Pattern) return false
            return ad_type == other.ad_type &&
                start_byte == other.start_byte &&
                pattern.contentEquals(other.pattern)
        }

        override fun hashCode() = Objects.hash(ad_type, start_byte, pattern?.contentHashCode())

        override fun toString(): String {
            return "Pattern(ad_type=$ad_type, start_byte=$start_byte, pattern=${pattern?.contentToString()})"
        }
    }

    class Uuid {
        @JvmField var uuid: ByteArray? = null

        override fun toString(): String {
            return "Uuid(uuid=${uuid?.contentToString()})"
        }
    }

    class Address {
        @JvmField var addr_type: Byte = 0
        @JvmField var bd_addr: String? = null

        override fun toString(): String {
            return "Address(addr_type=$addr_type, bd_addr=$bd_addr)"
        }
    }

    @get:JvmName("getMonitor") val monitor = Monitor()

    private val patterns = mutableListOf<Pattern>()

    fun getPatterns() = patterns.toTypedArray()

    @get:JvmName("getUuid") val uuid = Uuid()

    @get:JvmName("getAddress") val address = Address()

    init {
        monitor.condition_type = MSFT_CONDITION_TYPE_INVALID

        // Hardcoded values taken from CrOS defaults
        monitor.rssi_threshold_high = RSSI_THRESHOLD_HIGH
        monitor.rssi_threshold_low = RSSI_THRESHOLD_LOW
        monitor.rssi_threshold_low_time_interval = RSSI_THRESHOLD_LOW_TIME_INTERVAL
        monitor.rssi_sampling_period = RSSI_SAMPLING_PERIOD

        val deviceAddress = filter.deviceAddress
        val serviceUuid = filter.serviceUuid

        if (deviceAddress != null) {
            monitor.condition_type = MSFT_CONDITION_TYPE_ADDRESS
            address.addr_type = filter.addressType.toByte()
            address.bd_addr = deviceAddress
        } else if (serviceUuid != null) {
            monitor.condition_type = MSFT_CONDITION_TYPE_UUID
            uuid.uuid = BluetoothUuid.uuidToBytes(ParcelUuid(serviceUuid.uuid))
        } else {
            filter.serviceDataUuid?.let {
                val pattern = Pattern()
                val serviceUuid = ParcelUuid(it.uuid)
                val uuidBytes = BluetoothUuid.uuidToBytes(serviceUuid)

                pattern.ad_type =
                    when {
                        BluetoothUuid.is16BitUuid(serviceUuid) ->
                            ScanRecord.DATA_TYPE_SERVICE_DATA_16_BIT
                        BluetoothUuid.is32BitUuid(serviceUuid) ->
                            ScanRecord.DATA_TYPE_SERVICE_DATA_32_BIT
                        // if 128-bit UUID
                        else -> ScanRecord.DATA_TYPE_SERVICE_DATA_128_BIT
                    }.toByte()
                pattern.start_byte = FILTER_PATTERN_START_POSITION

                val dataBytes = filter.serviceData
                if (!dataIsEmpty(filter.serviceDataMask)) {
                    // MSFT does not support data masks
                    Log.w(TAG, "MSFT: Ignoring data mask for filter: $filter")
                    pattern.pattern = uuidBytes
                } else if (dataIsEmpty(dataBytes)) {
                    pattern.pattern = uuidBytes
                } else {
                    pattern.pattern =
                        ByteBuffer.allocate(uuidBytes.size + dataBytes!!.size)
                            .put(uuidBytes)
                            .put(dataBytes)
                            .array()
                }
                patterns.add(pattern)
            }

            if (
                filter.advertisingData != null &&
                    filter.advertisingData!!.isNotEmpty() &&
                    dataIsEmpty(filter.advertisingDataMask)
            ) {
                val pattern = Pattern()
                pattern.ad_type = filter.advertisingDataType.toByte()
                pattern.start_byte = FILTER_PATTERN_START_POSITION
                pattern.pattern = filter.advertisingData
                patterns.add(pattern)
            }

            filter.deviceName?.let {
                val pattern = Pattern()
                pattern.ad_type = 0x09.toByte() // Assigned Numbers Document, Section 2.3
                pattern.start_byte = FILTER_PATTERN_START_POSITION
                pattern.pattern = it.toByteArray()
                patterns.add(pattern)
            }

            if (patterns.isNotEmpty()) {
                monitor.condition_type = MSFT_CONDITION_TYPE_PATTERNS
            }
        }
        Log.d(TAG, "MSFT: Created $this")
    }

    override fun toString(): String {
        return "MsftAdvMonitor(monitor=$monitor, patterns=$patterns, uuid=$uuid, address=$address)"
    }

    private fun dataIsEmpty(data: ByteArray?): Boolean {
        if (data == null || data.isEmpty()) return true
        if (data.size == 1 && data[0] == 0.toByte()) return true
        return false
    }

    companion object {
        /* IRK filtering is not yet supported */
        const val MSFT_CONDITION_TYPE_INVALID = 0x00.toByte()
        const val MSFT_CONDITION_TYPE_PATTERNS = 0x01.toByte()
        const val MSFT_CONDITION_TYPE_UUID = 0x02.toByte()
        // const val MSFT_CONDITION_TYPE_IRK = 0x03.toByte()
        const val MSFT_CONDITION_TYPE_ADDRESS = 0x04.toByte()

        // Hardcoded values taken from CrOS defaults
        private const val RSSI_THRESHOLD_HIGH = 0xBF.toByte() // 191
        private const val RSSI_THRESHOLD_LOW = 0xB0.toByte() // 176
        private const val RSSI_THRESHOLD_LOW_TIME_INTERVAL = 0x28.toByte() // 40s
        private const val RSSI_SAMPLING_PERIOD = 0x05.toByte() // 500ms
        private const val FILTER_PATTERN_START_POSITION = 0x00.toByte()
    }
}
