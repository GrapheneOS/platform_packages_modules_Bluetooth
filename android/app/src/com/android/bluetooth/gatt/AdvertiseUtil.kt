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

package com.android.bluetooth.gatt

import android.bluetooth.BluetoothUuid
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.IAdvertisingSetCallback
import android.sysprop.bluetooth.Ble
import android.util.Log
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.bluetooth.flags.Flags
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

private const val TAG = GattUtil.TAG_PREFIX + "AdvertiseUtil"

data class AdvertiserInfo(
    val id: Int, // Negative id means registration ongoing; Once registered, it is the advertiser_id
    val deathRecipient: ActionOnDeathRecipient,
    val callback: IAdvertisingSetCallback,
)

object AdvertiseUtil {
    private const val DEVICE_NAME_MAX = 26

    private const val COMPLETE_LIST_16_BIT_SERVICE_UUIDS = 0X03
    private const val COMPLETE_LIST_32_BIT_SERVICE_UUIDS = 0X05
    private const val COMPLETE_LIST_128_BIT_SERVICE_UUIDS = 0X07
    private const val SHORTENED_LOCAL_NAME = 0X08
    private const val COMPLETE_LOCAL_NAME = 0X09
    private const val TX_POWER_LEVEL = 0x0A
    private const val LIST_16_BIT_SERVICE_SOLICITATION_UUIDS = 0X14
    private const val LIST_128_BIT_SERVICE_SOLICITATION_UUIDS = 0X15
    private const val SERVICE_DATA_16_BIT_UUID = 0X16
    private const val LIST_32_BIT_SERVICE_SOLICITATION_UUIDS = 0x1F
    private const val SERVICE_DATA_32_BIT_UUID = 0X20
    private const val SERVICE_DATA_128_BIT_UUID = 0X21
    private const val MANUFACTURER_SPECIFIC_DATA = 0XFF

    @JvmStatic
    fun advertiseDataToBytes(data: AdvertiseData?, name: String): ByteArray {
        if (data == null) {
            return ByteArray(0)
        }

        // Flags are added by lower layers of the stack, only if needed no need to add them here.
        val ret = ByteArrayOutputStream()

        if (data.includeDeviceName) {
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            var nameLength = nameBytes.size
            val type: Int

            // TODO(jpawlowski) put a better limit on device name!
            if (nameLength > DEVICE_NAME_MAX) {
                nameLength = DEVICE_NAME_MAX
                type = SHORTENED_LOCAL_NAME
            } else {
                type = COMPLETE_LOCAL_NAME
            }

            checkLength(type, nameLength + 1)
            ret.write(nameLength + 1)
            ret.write(type)
            ret.write(nameBytes, 0, nameLength)
        }

        for (i in 0 until data.manufacturerSpecificData.size()) {
            val manufacturerId = data.manufacturerSpecificData.keyAt(i)
            val manufacturerData = data.manufacturerSpecificData.get(manufacturerId)
            val dataLen = 2 + (manufacturerData?.size ?: 0)
            val concatenated =
                ByteArray(dataLen).apply {
                    // First two bytes are manufacturer id in little-endian.
                    this[0] = (manufacturerId and 0xFF).toByte()
                    this[1] = ((manufacturerId shr 8) and 0xFF).toByte()

                    // Safely copy data if it isn't null
                    manufacturerData?.copyInto(destination = this, destinationOffset = 2)
                }

            checkLength(MANUFACTURER_SPECIFIC_DATA, concatenated.size + 1)
            ret.write(concatenated.size + 1)
            ret.write(MANUFACTURER_SPECIFIC_DATA)
            ret.write(concatenated, 0, concatenated.size)
        }

        if (data.includeTxPowerLevel) {
            ret.write(2 /* Length */)
            ret.write(TX_POWER_LEVEL)
            ret.write(0) // lower layers will fill this value.
        }

        data.serviceUuids?.let { serviceUuids ->
            val serviceUuids16 = ByteArrayOutputStream()
            val serviceUuids32 = ByteArrayOutputStream()
            val serviceUuids128 = ByteArrayOutputStream()

            for (parcelUuid in serviceUuids) {
                val uuid = BluetoothUuid.uuidToBytes(parcelUuid)

                when (uuid.size) {
                    BluetoothUuid.UUID_BYTES_16_BIT -> serviceUuids16.write(uuid, 0, uuid.size)
                    BluetoothUuid.UUID_BYTES_32_BIT -> serviceUuids32.write(uuid, 0, uuid.size)
                    /* (uuid.length == BluetoothUuid.UUID_BYTES_128_BIT)*/
                    else -> serviceUuids128.write(uuid, 0, uuid.size)
                }
            }

            if (serviceUuids16.size() != 0) {
                checkLength(COMPLETE_LIST_16_BIT_SERVICE_UUIDS, serviceUuids16.size() + 1)
                ret.write(serviceUuids16.size() + 1)
                ret.write(COMPLETE_LIST_16_BIT_SERVICE_UUIDS)
                ret.write(serviceUuids16.toByteArray(), 0, serviceUuids16.size())
            }

            if (serviceUuids32.size() != 0) {
                checkLength(COMPLETE_LIST_32_BIT_SERVICE_UUIDS, serviceUuids32.size() + 1)
                ret.write(serviceUuids32.size() + 1)
                ret.write(COMPLETE_LIST_32_BIT_SERVICE_UUIDS)
                ret.write(serviceUuids32.toByteArray(), 0, serviceUuids32.size())
            }

            if (serviceUuids128.size() != 0) {
                checkLength(COMPLETE_LIST_128_BIT_SERVICE_UUIDS, serviceUuids128.size() + 1)
                ret.write(serviceUuids128.size() + 1)
                ret.write(COMPLETE_LIST_128_BIT_SERVICE_UUIDS)
                ret.write(serviceUuids128.toByteArray(), 0, serviceUuids128.size())
            }
        }

        if (data.serviceData.isNotEmpty()) {
            for (parcelUuid in data.serviceData.keys) {
                val serviceData = data.serviceData[parcelUuid]
                val uuid = BluetoothUuid.uuidToBytes(parcelUuid)
                val concatenated = uuid + (serviceData ?: ByteArray(0))

                when (uuid.size) {
                    BluetoothUuid.UUID_BYTES_16_BIT -> {
                        checkLength(SERVICE_DATA_16_BIT_UUID, concatenated.size + 1)
                        ret.write(concatenated.size + 1)
                        ret.write(SERVICE_DATA_16_BIT_UUID)
                        ret.write(concatenated, 0, concatenated.size)
                    }
                    BluetoothUuid.UUID_BYTES_32_BIT -> {
                        checkLength(SERVICE_DATA_32_BIT_UUID, concatenated.size + 1)
                        ret.write(concatenated.size + 1)
                        ret.write(SERVICE_DATA_32_BIT_UUID)
                        ret.write(concatenated, 0, concatenated.size)
                    }
                    else -> {
                        checkLength(SERVICE_DATA_128_BIT_UUID, concatenated.size + 1)
                        ret.write(concatenated.size + 1)
                        ret.write(SERVICE_DATA_128_BIT_UUID)
                        ret.write(concatenated, 0, concatenated.size)
                    }
                }
            }
        }

        val serviceUuids16 = ByteArrayOutputStream()
        val serviceUuids32 = ByteArrayOutputStream()
        val serviceUuids128 = ByteArrayOutputStream()

        for (parcelUuid in data.serviceSolicitationUuids) {
            val uuid = BluetoothUuid.uuidToBytes(parcelUuid)

            when (uuid.size) {
                BluetoothUuid.UUID_BYTES_16_BIT -> serviceUuids16.write(uuid, 0, uuid.size)
                BluetoothUuid.UUID_BYTES_32_BIT -> serviceUuids32.write(uuid, 0, uuid.size)
                else -> serviceUuids128.write(uuid, 0, uuid.size)
            }
        }

        if (serviceUuids16.size() != 0) {
            checkLength(LIST_16_BIT_SERVICE_SOLICITATION_UUIDS, serviceUuids16.size() + 1)
            ret.write(serviceUuids16.size() + 1)
            ret.write(LIST_16_BIT_SERVICE_SOLICITATION_UUIDS)
            ret.write(serviceUuids16.toByteArray(), 0, serviceUuids16.size())
        }

        if (serviceUuids32.size() != 0) {
            checkLength(LIST_32_BIT_SERVICE_SOLICITATION_UUIDS, serviceUuids32.size() + 1)
            ret.write(serviceUuids32.size() + 1)
            ret.write(LIST_32_BIT_SERVICE_SOLICITATION_UUIDS)
            ret.write(serviceUuids32.toByteArray(), 0, serviceUuids32.size())
        }

        if (serviceUuids128.size() != 0) {
            checkLength(LIST_128_BIT_SERVICE_SOLICITATION_UUIDS, serviceUuids128.size() + 1)
            ret.write(serviceUuids128.size() + 1)
            ret.write(LIST_128_BIT_SERVICE_SOLICITATION_UUIDS)
            ret.write(serviceUuids128.toByteArray(), 0, serviceUuids128.size())
        }

        for (transportDiscoveryData in data.transportDiscoveryData) {
            val transportDiscoveryDataBytes = transportDiscoveryData.toByteArray()
            if (transportDiscoveryDataBytes != null) {
                ret.write(transportDiscoveryDataBytes.size)
                ret.write(transportDiscoveryDataBytes)
            }
        }
        return ret.toByteArray()
    }

    fun checkLength(type: Int, length: Int) {
        if (length > 255) {
            Log.w(
                TAG,
                "Length ($length) of data with type ${type.toString(16)} is greater than 255",
            )
            throw IllegalArgumentException("Length of data is greater than 255")
        }
    }

    @JvmStatic
    fun adjustTxPower(params: AdvertisingSetParameters): AdvertisingSetParameters {
        val systemMax = getMaxTxPowerDbm()
        if (params.txPowerLevel <= systemMax) return params

        return AdvertisingSetParameters.Builder()
            .apply {
                setConnectable(params.isConnectable)
                setDiscoverable(params.isDiscoverable)
                setScannable(params.isScannable)
                setLegacyMode(params.isLegacy)
                setAnonymous(params.isAnonymous)
                setIncludeTxPower(params.includeTxPower())
                setPrimaryPhy(params.primaryPhy)
                setSecondaryPhy(params.secondaryPhy)
                setInterval(params.interval)
                setTxPowerLevel(systemMax)
                setOwnAddressType(params.ownAddressType)
                setDirected(params.isDirected)
                setHighDutyCycle(params.isHighDutyCycle)
                setPeerAddressType(params.peerAddressType)
                params.peerAddress?.let { setPeerAddress(it) }
            }
            .build()
    }

    private const val MAX_SUPPORTED_TX_POWER_DBM = 10

    /** Determines the maximum TX power (in dBm) that's allowed for the system. */
    private fun getMaxTxPowerDbm(): Int {
        if (!Flags.allowMoreTxPower()) {
            return 1
        }
        return Ble.max_tx_power_dbm().coerceAtMost(MAX_SUPPORTED_TX_POWER_DBM)
    }
}
