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

import android.bluetooth.BluetoothAssignedNumbers.OrganizationId
import android.bluetooth.BluetoothUuid
import android.bluetooth.le.ScanFilter
import android.os.ParcelUuid
import com.android.internal.annotations.VisibleForTesting
import java.util.UUID

/**
 * Helper class used to manage advertisement package filters. All values of this class are accessed
 * from native; see com_android_bluetooth_scan.cpp
 */
class ScanFilterQueue {
    class Entry {
        @JvmField var type: Byte = 0
        @JvmField var address: String? = null
        @JvmField var addr_type: Byte = 0
        @JvmField var irk: ByteArray? = null
        @JvmField var uuid: UUID? = null
        @JvmField var uuid_mask: UUID? = null
        @JvmField var name: String? = null
        @JvmField var company = 0
        @JvmField var company_mask = 0
        @JvmField var ad_type = 0
        @JvmField var data: ByteArray? = null
        @JvmField var data_mask: ByteArray? = null
        @JvmField var org_id = 0
        @JvmField var tds_flags = 0
        @JvmField var tds_flags_mask = 0
        @JvmField var meta_data_type = 0
        @JvmField var meta_data: ByteArray? = null
    }

    private val entries = hashSetOf<Entry>()

    @VisibleForTesting
    fun addDeviceAddress(address: String?, type: Byte, irk: ByteArray?) {
        val entry = Entry()
        entry.type = TYPE_DEVICE_ADDRESS
        entry.address = address
        entry.addr_type = type
        entry.irk = irk
        entries.add(entry)
    }

    @VisibleForTesting
    fun addUuid(uuid: UUID) {
        addUuid(uuid, UUID(0, 0))
    }

    @VisibleForTesting
    fun addUuid(uuid: UUID, uuidMask: UUID) {
        val entry = Entry()
        entry.type = TYPE_SERVICE_UUID
        entry.uuid = uuid
        entry.uuid_mask = uuidMask
        entries.add(entry)
    }

    @VisibleForTesting
    fun addSolicitUuid(uuid: UUID) {
        addSolicitUuid(uuid, UUID(0, 0))
    }

    @VisibleForTesting
    fun addSolicitUuid(uuid: UUID, uuidMask: UUID) {
        val entry = Entry()
        entry.type = TYPE_SOLICIT_UUID
        entry.uuid = uuid
        entry.uuid_mask = uuidMask
        entries.add(entry)
    }

    @VisibleForTesting
    fun addName(name: String?) {
        val entry = Entry()
        entry.type = TYPE_LOCAL_NAME
        entry.name = name
        entries.add(entry)
    }

    @VisibleForTesting
    fun addManufacturerData(company: Int, data: ByteArray) {
        val companyMask = 0xFFFF
        val dataMask = ByteArray(data.size)
        dataMask.fill(0xFF.toByte())
        addManufacturerData(company, companyMask, data, dataMask)
    }

    @VisibleForTesting
    fun addManufacturerData(
        company: Int,
        companyMask: Int,
        data: ByteArray?,
        dataMask: ByteArray?,
    ) {
        val entry = Entry()
        entry.type = TYPE_MANUFACTURER_DATA
        entry.company = company
        entry.company_mask = companyMask
        entry.data = data
        entry.data_mask = dataMask
        entries.add(entry)
    }

    @VisibleForTesting
    fun addServiceData(data: ByteArray?, dataMask: ByteArray?) {
        val entry = Entry()
        entry.type = TYPE_SERVICE_DATA
        entry.data = data
        entry.data_mask = dataMask
        entries.add(entry)
    }

    @VisibleForTesting
    fun addTransportDiscoveryData(
        orgId: Int,
        tdsFlags: Int,
        tdsFlagsMask: Int,
        transportData: ByteArray?,
        transportDataMask: ByteArray?,
        metaDataType: Int,
        metaData: ByteArray?,
    ) {
        val entry = Entry()
        entry.type = TYPE_TRANSPORT_DISCOVERY_DATA
        entry.org_id = orgId
        entry.tds_flags = tdsFlags
        entry.tds_flags_mask = tdsFlagsMask
        entry.data = transportData
        entry.data_mask = transportDataMask
        entry.meta_data_type = metaDataType
        entry.meta_data = metaData
        entries.add(entry)
    }

    @VisibleForTesting
    fun addAdvertisingDataType(adType: Int, data: ByteArray?, dataMask: ByteArray?) {
        val entry = Entry()
        entry.type = TYPE_ADVERTISING_DATA_TYPE
        entry.ad_type = adType
        entry.data = data
        entry.data_mask = dataMask
        entries.add(entry)
    }

    @VisibleForTesting
    fun pop(): Entry? {
        if (entries.isEmpty()) {
            return null
        }
        val iterator = entries.iterator()
        val entry = iterator.next()
        iterator.remove()
        return entry
    }

    // Compute feature selection based on the filters presented.
    fun getFeatureSelection(): Int {
        var selection = 0
        for (entry in entries) {
            selection = selection or (1 shl entry.type.toInt())
        }
        return selection
    }

    fun toArray(): Array<Entry> {
        return entries.toTypedArray()
    }

    // Add ScanFilter to scan filter queue.
    fun addScanFilter(filter: ScanFilter?) {
        if (filter == null) {
            return
        }
        filter.deviceName?.let { addName(it) }
        filter.deviceAddress?.let {
            /*
             * Pass the address type here. This address type will only be used for resolving
             * addresses, and the host stack will force the type to 0x02 for the APCF filter
             * in le_scanning_manager_impl.cc#update_address_filter(...). This is to obtain
             * advertising reports with identity address types as well as public and random types.
             */
            addDeviceAddress(it, filter.addressType.toByte(), filter.irk)
        }
        filter.serviceUuid?.let {
            if (filter.serviceUuidMask == null) {
                addUuid(it.uuid)
            } else {
                addUuid(it.uuid, filter.serviceUuidMask!!.uuid)
            }
        }
        filter.serviceSolicitationUuid?.let {
            if (filter.serviceSolicitationUuidMask == null) {
                addSolicitUuid(it.uuid)
            } else {
                addSolicitUuid(it.uuid, filter.serviceSolicitationUuidMask!!.uuid)
            }
        }
        filter.manufacturerData?.let {
            if (filter.manufacturerDataMask == null) {
                addManufacturerData(filter.manufacturerId, it)
            } else {
                addManufacturerData(filter.manufacturerId, 0xFFFF, it, filter.manufacturerDataMask)
            }
        }
        if (filter.serviceDataUuid != null && filter.serviceData != null) {
            val serviceDataUuid = filter.serviceDataUuid!!
            val serviceData = filter.serviceData!!
            var serviceDataMask = filter.serviceDataMask
            if (serviceDataMask == null) {
                serviceDataMask = ByteArray(serviceData.size)
                serviceDataMask.fill(0xFF.toByte())
            }
            val serviceDataConcatenated = concatenate(serviceDataUuid, serviceData, false)
            val serviceDataMaskConcatenated = concatenate(serviceDataUuid, serviceDataMask, true)
            if (serviceDataConcatenated != null && serviceDataMaskConcatenated != null) {
                addServiceData(serviceDataConcatenated, serviceDataMaskConcatenated)
            }
        }
        if (filter.advertisingDataType > 0) {
            addAdvertisingDataType(
                filter.advertisingDataType,
                filter.advertisingData,
                filter.advertisingDataMask,
            )
        }
        filter.transportBlockFilter?.let { transportBlockFilter ->
            if (
                transportBlockFilter.orgId ==
                    OrganizationId.WIFI_ALLIANCE_NEIGHBOR_AWARENESS_NETWORKING
            ) {
                addTransportDiscoveryData(
                    transportBlockFilter.orgId,
                    transportBlockFilter.tdsFlags,
                    transportBlockFilter.tdsFlagsMask,
                    null,
                    null,
                    TYPE_WIFI_NAN_HASH,
                    transportBlockFilter.wifiNanHash,
                )
            } else {
                addTransportDiscoveryData(
                    transportBlockFilter.orgId,
                    transportBlockFilter.tdsFlags,
                    transportBlockFilter.tdsFlagsMask,
                    transportBlockFilter.transportData,
                    transportBlockFilter.transportDataMask,
                    TYPE_INVALID,
                    null,
                )
            }
        }
    }

    private fun concatenate(
        serviceDataUuid: ParcelUuid,
        serviceData: ByteArray,
        isMask: Boolean,
    ): ByteArray? {
        val uuid = BluetoothUuid.uuidToBytes(serviceDataUuid)
        val dataLen = uuid.size + serviceData.size
        // If data is too long, don't add it to hardware scan filter.
        if (dataLen > MAX_LEN_PER_FIELD) {
            return null
        }
        val concatenated = ByteArray(dataLen)
        if (isMask) {
            // For the UUID portion of the mask fill it with 0xFF to indicate that all bits of the
            // UUID need to match the service data filter.
            concatenated.fill(0xFF.toByte(), 0, uuid.size)
        } else {
            System.arraycopy(uuid, 0, concatenated, 0, uuid.size)
        }
        System.arraycopy(serviceData, 0, concatenated, uuid.size, serviceData.size)
        return concatenated
    }

    companion object {
        @VisibleForTesting const val TYPE_DEVICE_ADDRESS: Byte = 0
        @VisibleForTesting const val TYPE_SERVICE_DATA_CHANGED: Byte = 1
        @VisibleForTesting const val TYPE_SERVICE_UUID: Byte = 2
        @VisibleForTesting const val TYPE_SOLICIT_UUID: Byte = 3
        @VisibleForTesting const val TYPE_LOCAL_NAME: Byte = 4
        @VisibleForTesting const val TYPE_MANUFACTURER_DATA: Byte = 5
        @VisibleForTesting const val TYPE_SERVICE_DATA: Byte = 6
        @VisibleForTesting const val TYPE_TRANSPORT_DISCOVERY_DATA: Byte = 7
        @VisibleForTesting const val TYPE_ADVERTISING_DATA_TYPE: Byte = 8

        private const val TYPE_INVALID = 0x00 // Meta data type for Transport Block Filter
        private const val TYPE_WIFI_NAN_HASH = 0x01 // WIFI NAN HASH type

        // Max length is 31 - 3(flags) - 2 (one byte for length and one byte for type).
        private const val MAX_LEN_PER_FIELD = 26
    }
}
