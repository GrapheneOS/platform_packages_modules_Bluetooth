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

import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.PeriodicAdvertisingParameters
import android.content.AttributionSource
import android.util.Log
import com.android.bluetooth.BluetoothEventLogger
import com.android.internal.annotations.GuardedBy

private const val TAG = GattUtil.TAG_PREFIX + "AdvertiserMap"

/** Helper class that keeps track of advertiser stats. */
class AdvertiserMap {

    /** Internal map to keep track of logging information by advertise id */
    @GuardedBy("this") private val appAdvertiseStats = mutableMapOf<Int, AppAdvertiseStats>()

    private val lastAdvertises = BluetoothEventLogger(5, "Last Advertising")

    /** Add an entry to the stats map if it doesn't already exist. */
    fun addAppAdvertiseStats(uid: Int, appName: String, id: Int, source: AttributionSource) {
        synchronized(this) {
            if (!appAdvertiseStats.containsKey(id)) {
                addAppAdvertiseStats(id, AppAdvertiseStats(uid, id, appName, source))
            }
        }
    }

    @Synchronized
    fun addAppAdvertiseStats(id: Int, stats: AppAdvertiseStats) {
        appAdvertiseStats[id] = stats
    }

    /** Remove the context for a given application ID. */
    @Synchronized
    fun removeAppAdvertiseStats(id: Int) {
        appAdvertiseStats.remove(id)
    }

    /** Get Logging info by ID */
    @Synchronized
    fun getAppAdvertiseStatsById(id: Int): AppAdvertiseStats? {
        return appAdvertiseStats[id]
    }

    /** update the advertiser ID by the register ID */
    @Synchronized
    fun setAdvertiserIdByRegId(regId: Int, advertiserId: Int) {
        val stats = appAdvertiseStats[regId] ?: return
        stats.setId(advertiserId)
        appAdvertiseStats.remove(regId)
        appAdvertiseStats[advertiserId] = stats
    }

    @Synchronized
    fun recordAdvertiseStart(
        id: Int,
        parameters: AdvertisingSetParameters,
        advertiseData: AdvertiseData?,
        scanResponse: AdvertiseData?,
        periodicParameters: PeriodicAdvertisingParameters?,
        periodicData: AdvertiseData?,
        duration: Int,
        maxExtAdvEvents: Int,
    ) {
        val stats = appAdvertiseStats[id] ?: return
        val advertiseInstanceCount = appAdvertiseStats.size
        Log.d(TAG, "advertiseInstanceCount is $advertiseInstanceCount")
        AppAdvertiseStats.recordAdvertiseInstanceCount(advertiseInstanceCount)
        stats.recordAdvertiseStart(
            parameters,
            advertiseData,
            scanResponse,
            periodicParameters,
            periodicData,
            duration,
            maxExtAdvEvents,
            advertiseInstanceCount,
        )
    }

    @Synchronized
    fun recordAdvertiseStop(id: Int) {
        val stats = appAdvertiseStats[id] ?: return
        stats.recordAdvertiseStop(appAdvertiseStats.size)
        appAdvertiseStats.remove(id)

        val sb = StringBuilder()
        AppAdvertiseStats.dumpToString(sb, stats)
        lastAdvertises.add(sb.toString())
    }

    @Synchronized
    fun enableAdvertisingSet(id: Int, enable: Boolean, duration: Int, maxExtAdvEvents: Int) {
        val stats = appAdvertiseStats[id] ?: return
        stats.enableAdvertisingSet(enable, duration, maxExtAdvEvents, appAdvertiseStats.size)
    }

    @Synchronized
    fun setAdvertisingData(id: Int, data: AdvertiseData?) {
        val stats = appAdvertiseStats[id] ?: return
        stats.setAdvertisingData(data)
    }

    @Synchronized
    fun setScanResponseData(id: Int, data: AdvertiseData?) {
        val stats = appAdvertiseStats[id] ?: return
        stats.setScanResponseData(data)
    }

    @Synchronized
    fun setAdvertisingParameters(id: Int, parameters: AdvertisingSetParameters) {
        val stats = appAdvertiseStats[id] ?: return
        stats.setAdvertisingParameters(parameters)
    }

    @Synchronized
    fun setPeriodicAdvertisingParameters(id: Int, parameters: PeriodicAdvertisingParameters?) {
        val stats = appAdvertiseStats[id] ?: return
        stats.setPeriodicAdvertisingParameters(parameters)
    }

    @Synchronized
    fun setPeriodicAdvertisingData(id: Int, data: AdvertiseData?) {
        val stats = appAdvertiseStats[id] ?: return
        stats.setPeriodicAdvertisingData(data)
    }

    @Synchronized
    fun onPeriodicAdvertiseEnabled(id: Int, enable: Boolean) {
        val stats = appAdvertiseStats[id] ?: return
        stats.onPeriodicAdvertiseEnabled(enable)
    }

    /** Erases all entries. */
    @Synchronized
    fun clear() {
        appAdvertiseStats.clear()
        lastAdvertises.clear()
    }

    /** Logs advertiser debug information. */
    @Synchronized
    fun dump(sb: StringBuilder) {
        lastAdvertises.dump(sb, "  ")

        if (appAdvertiseStats.isNotEmpty()) {
            val size = appAdvertiseStats.size
            sb.append("  Total number of ongoing advertising                   : ").append(size)
            sb.append("\n  Ongoing advertising:")
            for (key in appAdvertiseStats.keys) {
                val stats = appAdvertiseStats[key]
                AppAdvertiseStats.dumpToString(sb, stats)
            }
        }
        sb.append("\n")
        Log.d(TAG, sb.toString())
    }
}
