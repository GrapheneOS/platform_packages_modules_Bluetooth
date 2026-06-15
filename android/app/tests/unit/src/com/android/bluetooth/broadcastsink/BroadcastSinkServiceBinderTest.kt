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

package com.android.bluetooth.broadcastsink

import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.bluetooth.BluetoothLeBroadcastMetadata
import android.bluetooth.BluetoothLeBroadcastSinkSettings
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.IBluetoothLeBroadcastSinkCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.content.AttributionSource
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SmallTest
import com.android.bluetooth.flags.Flags
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.verify
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

/** Test cases for [BroadcastSinkServiceBinder]. */
@SmallTest
@RunWith(AndroidJUnit4::class)
@EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
class BroadcastSinkServiceBinderTest {

    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var service: BroadcastSinkService
    @Mock private lateinit var source: AttributionSource

    private lateinit var binder: BroadcastSinkServiceBinder

    @Before
    fun setUp() {
        doReturn(source).whenever(service).getAttributionSource()
        doReturn(true).whenever(service).isAvailable
        binder = BroadcastSinkServiceBinder(service)
    }

    @Test
    fun cleanUp() {
        binder.cleanup()
    }

    @Test
    fun registerCallback() {
        val cb = mock<IBluetoothLeBroadcastSinkCallback>()
        binder.registerCallback(cb, source)
        verify(service).registerCallback(cb)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun unregisterCallback() {
        val cb = mock<IBluetoothLeBroadcastSinkCallback>()
        binder.unregisterCallback(cb, source)
        verify(service).unregisterCallback(cb)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun startSearchingForSources() {
        val filters: List<ScanFilter> = emptyList()
        val scanSettings = mock<ScanSettings>()
        doReturn(BluetoothStatusCodes.SUCCESS)
            .whenever(service)
            .startSearchingForSources(filters, scanSettings)

        val result = binder.startSearchingForSources(filters, scanSettings, source)
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
        verify(service).startSearchingForSources(filters, scanSettings)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun stopSearchingForSources() {
        doReturn(BluetoothStatusCodes.SUCCESS).whenever(service).stopSearchingForSources()

        val result = binder.stopSearchingForSources(source)
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
        verify(service).stopSearchingForSources()
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun isSearchInProgress_returnsTrueOrFalseBasedOnServiceState() {
        doReturn(true).whenever(service).isSearchInProgress()
        assertThat(binder.isSearchInProgress(source)).isTrue()

        verify(service).isSearchInProgress()
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)

        binder.cleanup()
        assertThat(binder.isSearchInProgress(source)).isFalse()
    }

    @Test
    fun syncSourceStream_withValidSettings_enforcesPrivilegedPermission() {
        val settings = mock<BluetoothLeBroadcastSinkSettings.InnerParcel>()
        doReturn(BluetoothStatusCodes.SUCCESS).whenever(service).syncSourceStream(settings)

        val result = binder.syncSourceStream(settings, source)
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
        verify(service).syncSourceStream(settings)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun unsyncSourceStream_withValidBroadcastId_enforcesPrivilegedPermission() {
        val broadcastId = 42
        doReturn(BluetoothStatusCodes.SUCCESS).whenever(service).unsyncSourceStream(broadcastId)

        val result = binder.unsyncSourceStream(broadcastId, source)
        assertThat(result).isEqualTo(BluetoothStatusCodes.SUCCESS)
        verify(service).unsyncSourceStream(broadcastId)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun binderMethods_afterCleanup_returnServiceNotBound() {
        binder.cleanup()

        val filters: List<ScanFilter> = emptyList()
        val scanSettings = mock<ScanSettings>()
        assertThat(binder.startSearchingForSources(filters, scanSettings, source))
            .isEqualTo(BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND)

        assertThat(binder.stopSearchingForSources(source))
            .isEqualTo(BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND)

        val settings = mock<BluetoothLeBroadcastSinkSettings.InnerParcel>()
        assertThat(binder.syncSourceStream(settings, source))
            .isEqualTo(BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND)

        val broadcastId = 42
        assertThat(binder.unsyncSourceStream(broadcastId, source))
            .isEqualTo(BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND)
    }

    @Test
    fun getSyncedSources_enforcesPrivilegedPermission() {
        val parcel = mock<BluetoothLeBroadcastSinkSyncStatus.InnerParcel>()
        val status = mock<BluetoothLeBroadcastSinkSyncStatus>()
        doReturn(parcel).whenever(status).parcel
        val list = listOf(status)
        doReturn(list).whenever(service).getSyncedSources()
        assertThat(binder.getSyncedSources(source).toList()).containsExactly(parcel)
        verify(service).getSyncedSources()
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun getSourceMetadata_enforcesPrivilegedPermission() {
        val broadcastId = 42
        val metadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(metadata).whenever(service).getSourceMetadata(broadcastId)
        assertThat(binder.getSourceMetadata(broadcastId, source)).isEqualTo(metadata)
        verify(service).getSourceMetadata(broadcastId)
        verify(service).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }
}
