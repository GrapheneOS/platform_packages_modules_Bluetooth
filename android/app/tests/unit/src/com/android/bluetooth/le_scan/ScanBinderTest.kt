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

package com.android.bluetooth.le_scan

import android.Manifest.permission.ACCESS_FINE_LOCATION
import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.app.PendingIntent
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.State
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED
import android.bluetooth.le.ScanCallback.SCAN_FAILED_INTERNAL_ERROR
import android.bluetooth.le.ScanCallback.SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.bluetooth.le.TransportBlockFilter
import android.content.AttributionSource
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.WorkSource
import android.permission.PermissionManager
import android.permission.PermissionManager.PERMISSION_GRANTED
import android.permission.PermissionManager.PERMISSION_SOFT_DENIED
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mockGetSystemService
import com.android.bluetooth.mockPackageManager
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.util.function.Supplier
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [ScanBinder]. */
@SmallTest
@RunWith(AndroidJUnit4::class)
class ScanBinderTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var locationManager: LocationManager
    @Mock private lateinit var permissionManager: PermissionManager
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var scanController: ScanController
    @Mock private lateinit var scannerCallback: IScannerCallback

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val device = getTestDevice(89)

    private lateinit var binder: ScanBinder

    @Before
    fun setUp() {
        adapterService.mockPackageManager(context.packageManager)
        doReturn(adapterService)
            .whenever(adapterService)
            .createPackageContextAsUser(any(), any(), any())
        doReturn(context.attributionSource).whenever(adapterService).attributionSource
        doReturn(context.packageName).whenever(source).packageName
        adapterService.mockGetSystemService(locationManager)
        doReturn(true).whenever(locationManager).isLocationEnabledForUser(any())
        adapterService.mockGetSystemService(permissionManager)
        doReturn(State.ON).whenever(adapterService).state

        doReturn(DEFAULT_NUM_HW_TRACK_FILTERS).whenever(scanController).numHwTrackFiltersAvailable()
        doReturn(DEFAULT_NUM_OFFLOAD_SCAN_FILTER)
            .whenever(adapterService)
            .numOfOffloadedScanFilterSupported
        doReturn(DEFAULT_BYTES_OFFLOAD_SCAN_RESULT_STORAGE)
            .whenever(adapterService)
            .offloadedScanResultStorage

        doReturn(PackageManager.PERMISSION_GRANTED)
            .whenever(permissionManager)
            .checkPermissionForDataDeliveryFromDataSource(eq(ACCESS_FINE_LOCATION), any(), any())
        doAnswer { invocation ->
                (invocation.getArgument(0) as Runnable).run()
                null
            }
            .whenever(scanController)
            .doOnScanThread(any())
        doAnswer { invocation ->
                val supplier = invocation.getArgument<Supplier<*>>(0)
                supplier.get()
            }
            .whenever(scanController)
            .fetchOnScanThread<Any>(any(), any())

        binder = ScanBinder(adapterService, scanController, testModeEnabled = false)
    }

    @Test
    fun registerAndStartScan() {
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource = mock<WorkSource>()

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)

        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
        // The callback should not be invoked directly by the binder in the success path
        verify(scannerCallback, never()).onScannerRegistered(any<Int>())
    }

    @Test
    @DisableFlags(Flags.FLAG_EARLY_REJECT_UNAUTHORIZED_SCANS)
    fun registerAndStartScan_withoutLocationPermission() {
        doReturn(false).whenever(locationManager).isLocationEnabledForUser(any())
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource = mock<WorkSource>()
        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)

        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
    }

    @Test
    @EnableFlags(Flags.FLAG_EARLY_REJECT_UNAUTHORIZED_SCANS)
    fun registerAndStartScan_withoutLocationPermission_failsRegistration() {
        doReturn(false).whenever(locationManager).isLocationEnabledForUser(any())
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource = mock<WorkSource>()
        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)

        // Ensure we fast-fail and invoke the callback without calling registerAndStartScan
        verify(scannerCallback).onScannerRegistered(SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun registerAndStartScan_afterCleanup_failsRegistration() {
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null
        binder.cleanup()

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)

        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), eq(true), any(), any())
        verify(scannerCallback).onScannerRegistered(SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)
    }

    @Test
    fun registerAndStartScan_withDefaultSettings_doesNotEnforcePrivilegedPermission() {
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)
        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
        verify(adapterService, never()).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun registerAndStartScan_whenAdapterIsBleOn_enforcesPrivilegedPermission() {
        doReturn(State.BLE_ON).whenever(adapterService).state
        doReturn(PERMISSION_GRANTED)
            .whenever(adapterService)
            .checkCallingOrSelfPermission(BLUETOOTH_PRIVILEGED)
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)
        verify(adapterService).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
    }

    @Test
    fun registerAndStartScan_whenAdapterIsBleOnWithoutPermission_failsInternalError() {
        doReturn(State.BLE_ON).whenever(adapterService).state
        doReturn(PERMISSION_SOFT_DENIED)
            .whenever(adapterService)
            .checkCallingOrSelfPermission(BLUETOOTH_PRIVILEGED)
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)
        verify(scannerCallback).onScannerRegistered(SCAN_FAILED_INTERNAL_ERROR)
        verify(adapterService, never())
            .enforceCallingOrSelfPermission(eq(BLUETOOTH_PRIVILEGED), any())
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun registerAndStartScan_withAmbientDiscoveryMode_enforcesPrivilegedPermission() {
        val settings =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY).build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)
        verify(adapterService).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
    }

    @Test
    fun registerAndStartScan_withBatchScanFull_doesNotEnforcePrivilegedPermission() {
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000)
                .setScanResultType(ScanSettings.SCAN_RESULT_TYPE_FULL)
                .build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)
        verify(adapterService, never()).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
    }

    @Test
    fun registerAndStartScan_withBatchScanTruncated_enforcesPrivilegedPermission() {
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000)
                .setScanResultType(ScanSettings.SCAN_RESULT_TYPE_ABBREVIATED)
                .build()
        val filters = listOf<ScanFilter>()
        val workSource: WorkSource? = null

        binder.registerAndStartScan(scannerCallback, settings, filters, workSource, source)
        verify(adapterService).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(scannerCallback, workSource, source, true, settings, filters)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun registerAndStartScan_withHardwareResources() {
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()

        binder.registerAndStartScan(scannerCallback, settings, listOf(), null, source)
        verify(scanController)
            .registerAndStartScan(
                eq(scannerCallback),
                anyOrNull(),
                eq(source),
                any(),
                eq(settings),
                any(),
            )
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun registerAndStartScan_noHardwareResources_failsOutOfHardwareResources() {
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        doReturn(0).whenever(scanController).numHwTrackFiltersAvailable()

        binder.registerAndStartScan(scannerCallback, settings, listOf(), null, source)
        verify(scannerCallback)
            .onScannerRegistered(ScanCallback.SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun registerAndStartScan_withFirstMatchAndEmptyFilter_failsFeatureUnsupported() {
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        // Empty filter list + FIRST_MATCH should be rejected
        val filters = listOf(ScanFilter.Builder().build())

        binder.registerAndStartScan(scannerCallback, settings, filters, null, source)
        verify(scannerCallback).onScannerRegistered(ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun registerAndStartScan_noOffloadFilteringAndDelayedReport_failsFeatureUnsupported() {
        doReturn(0).whenever(adapterService).numOfOffloadedScanFilterSupported
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000) // Non-zero delay requires offload support
                .build()

        binder.registerAndStartScan(scannerCallback, settings, listOf(), null, source)
        verify(scannerCallback).onScannerRegistered(ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED)
    }

    @Test
    fun registerAndStartScan_noBatchingSupportAndDelayedReport_failsFeatureUnsupported() {
        doReturn(0).whenever(adapterService).offloadedScanResultStorage
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000) // Non-zero delay requires offload support
                .build()

        binder.registerAndStartScan(scannerCallback, settings, listOf(), null, source)
        verify(scannerCallback).onScannerRegistered(ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED)
    }

    @Test
    fun registerAndStartScan_withTdsFilterAndSupported() {
        doReturn(BluetoothStatusCodes.FEATURE_SUPPORTED)
            .whenever(adapterService)
            .offloadedTransportDiscoveryDataScanSupported

        val settings = ScanSettings.Builder().build()
        val transportBlockFilter = mock<TransportBlockFilter>()
        val filter = ScanFilter.Builder().setTransportBlockFilter(transportBlockFilter).build()
        val filters = listOf(filter)

        binder.registerAndStartScan(scannerCallback, settings, filters, null, source)
        verify(scanController)
            .registerAndStartScan(scannerCallback, null, source, true, settings, filters)
    }

    @Test
    fun registerAndStartScan_withTdsFilterAndNotSupported_throwsIllegalArgumentException() {
        doReturn(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED)
            .whenever(adapterService)
            .offloadedTransportDiscoveryDataScanSupported

        val settings = ScanSettings.Builder().build()
        val transportBlockFilter = mock<TransportBlockFilter>()
        val filter = ScanFilter.Builder().setTransportBlockFilter(transportBlockFilter).build()
        val filters = listOf(filter)

        assertThrows(IllegalArgumentException::class.java) {
            binder.registerAndStartScan(scannerCallback, settings, filters, null, source)
        }
    }

    @Test
    fun unregisterScanner() {
        binder.unregisterScanner(scannerCallback, source)
        verify(scanController).unregisterScanner(scannerCallback)
    }

    @Test
    fun unregisterScanner_afterCleanup_doesNothing() {
        binder.cleanup()
        binder.unregisterScanner(scannerCallback, source)
        verify(scanController, never()).unregisterScanner(scannerCallback)
    }

    @Test
    fun registerPiAndStartScan() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()

        binder.registerPiAndStartScan(intent, settings, filters, source)
        verify(scanController).registerPiAndStartScan(intent, settings, filters, source)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun registerPiAndStartScan_withHardwareResources() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()

        val result = binder.registerPiAndStartScanWithReturn(intent, settings, listOf(), source)
        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController).registerPiAndStartScan(eq(intent), eq(settings), any(), eq(source))
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun registerPiAndStartScan_noHardwareResources_returnsOutOfHardwareResources() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        doReturn(0).whenever(scanController).numHwTrackFiltersAvailable()

        val result = binder.registerPiAndStartScanWithReturn(intent, settings, listOf(), source)
        assertThat(result).isEqualTo(SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES)
        verify(scanController, never()).registerPiAndStartScan(any(), any(), any(), any())
    }

    @Test
    fun registerPiAndStartScan_invalidCombo_returnsFeatureUnsupported() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_MATCH_LOST).build()
        val filters = listOf(ScanFilter.Builder().build())

        val result = binder.registerPiAndStartScan(intent, settings, filters, source)
        assertThat(result).isEqualTo(ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED)
        verify(scanController, never()).registerPiAndStartScan(any(), any(), any(), any())
    }

    @Test
    fun registerPiAndStartScan_noBatchSupport_returnsFeatureUnsupported() {
        doReturn(0).whenever(adapterService).offloadedScanResultStorage
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings = ScanSettings.Builder().setReportDelay(500).build()

        val result = binder.registerPiAndStartScan(intent, settings, listOf(), source)
        assertThat(result).isEqualTo(ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED)
    }

    @Test
    fun stopScan() {
        binder.stopScan(scannerCallback, source)
        verify(scanController).stopScan(scannerCallback)
    }

    @Test
    fun stopScanForIntent() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)

        binder.stopScanForIntent(intent, source)
        verify(scanController).stopScanForIntent(intent)
    }

    @Test
    fun flushPendingBatchResults() {
        binder.flushPendingBatchResults(scannerCallback, source)
        verify(scanController).flushPendingBatchResults(scannerCallback)
    }

    @Test
    fun registerSync() {
        val scanResult = mock<ScanResult>()
        val skip = 1
        val timeout = 2
        val callback = mock<IPeriodicAdvertisingCallback>()

        binder.registerSync(scanResult, skip, timeout, callback, source)
        verify(scanController).registerSync(scanResult, skip, timeout, callback)
    }

    @Test
    fun unregisterSync() {
        val callback = mock<IPeriodicAdvertisingCallback>()

        binder.unregisterSync(callback, source)
        verify(scanController).unregisterSync(callback)
    }

    @Test
    fun transferSync() {
        val serviceData = 1
        val syncHandle = 2

        binder.transferSync(device, serviceData, syncHandle, source)
        verify(scanController).transferSync(device, serviceData, syncHandle)
    }

    @Test
    fun transferSetInfo() {
        val serviceData = 1
        val advHandle = 2
        val callback = mock<IPeriodicAdvertisingCallback>()

        binder.transferSetInfo(device, serviceData, advHandle, callback, source)
        verify(scanController).transferSetInfo(device, serviceData, advHandle, callback)
    }

    // TODO(b/497584056): Delete on check_scan_hardware_resources_availability_in_binder cleanup
    @Test
    fun numHwTrackFiltersAvailable() {
        binder.numHwTrackFiltersAvailable(source)
        verify(scanController).numHwTrackFiltersAvailable()
    }

    private companion object {
        private const val DEFAULT_NUM_HW_TRACK_FILTERS = 5
        private const val DEFAULT_NUM_OFFLOAD_SCAN_FILTER = 16
        private const val DEFAULT_BYTES_OFFLOAD_SCAN_RESULT_STORAGE = 4096
    }
}
