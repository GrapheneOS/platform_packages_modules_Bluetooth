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
import android.Manifest.permission.UPDATE_DEVICE_STATS
import android.app.PendingIntent
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.State
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED
import android.bluetooth.le.ScanCallback.SCAN_FAILED_FEATURE_UNSUPPORTED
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
import android.os.Binder
import android.os.WorkSource
import android.permission.PermissionManager
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.mockGetSystemService
import com.android.bluetooth.mockPackageManager
import com.android.bluetooth.mockPrivilegedPermission
import com.android.tests.bluetooth.BluetoothTestRunner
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
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

/** Test cases for [ScanBinder]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class ScanBinderTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var callback: IScannerCallback
    @Mock private lateinit var locationManager: LocationManager
    @Mock private lateinit var permissionManager: PermissionManager
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var scanController: ScanController

    private val context = InstrumentationRegistry.getInstrumentation().context
    private val emptyFilters = emptyList<ScanFilter>()
    private val defaultSettings = ScanSettings.Builder().build()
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
                val block = invocation.getArgument<ScanController.() -> Unit>(0)
                scanController.block()
                null
            }
            .whenever(scanController)
            .post(any<ScanController.() -> Unit>())
        doAnswer { invocation ->
                val supplier = invocation.getArgument<Supplier<*>>(0)
                supplier.get()
            }
            .whenever(scanController)
            .fetchSync<Any>(any(), any())

        binder = ScanBinder(adapterService, scanController)
    }

    @Test
    fun startScan() {
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, defaultSettings, null, true)
        verify(callback, never()).onError(any<Int>())
    }

    @Test
    fun startScan_afterCleanup_failsRegistration() {
        binder.cleanup()

        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), eq(true))
    }

    @Test
    fun startScan_withDefaultSettings_doesNotEnforcePrivilegedPermission() {
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, defaultSettings, null, true)
        verify(adapterService, never()).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
    }

    @Test
    fun startScan_whenAdapterIsBleOn_enforcesPrivilegedPermission() {
        doReturn(State.BLE_ON).whenever(adapterService).state
        adapterService.mockPrivilegedPermission(granted = true)
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(adapterService).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, defaultSettings, null, true)
    }

    @Test
    fun startScan_whenAdapterIsBleOnWithoutPermission_failsInternalError() {
        doReturn(State.BLE_ON).whenever(adapterService).state
        adapterService.mockPrivilegedPermission(granted = false)
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(SCAN_FAILED_INTERNAL_ERROR)
        verify(adapterService, never())
            .enforceCallingOrSelfPermission(eq(BLUETOOTH_PRIVILEGED), any())
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    @DisableFlags(Flags.FLAG_EARLY_REJECT_UNAUTHORIZED_SCANS)
    fun startScan_withoutLocationPermission() {
        doReturn(false).whenever(locationManager).isLocationEnabledForUser(any())
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, defaultSettings, null, true)
    }

    @Test
    @EnableFlags(Flags.FLAG_EARLY_REJECT_UNAUTHORIZED_SCANS)
    fun startScan_withoutLocationPermission_failsRegistration() {
        doReturn(false).whenever(locationManager).isLocationEnabledForUser(any())
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun startScan_withAmbientDiscoveryMode_enforcesPrivilegedPermission() {
        val settings =
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_AMBIENT_DISCOVERY).build()
        val result = binder.startScan(source, callback, emptyFilters, settings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(adapterService).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, settings, null, true)
    }

    @Test
    fun startScan_withBatchScanFull_doesNotEnforcePrivilegedPermission() {
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000)
                .setScanResultType(ScanSettings.SCAN_RESULT_TYPE_FULL)
                .build()
        val result = binder.startScan(source, callback, emptyFilters, settings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(adapterService, never()).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, settings, null, true)
    }

    @Test
    fun startScan_withBatchScanTruncated_enforcesPrivilegedPermission() {
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000)
                .setScanResultType(ScanSettings.SCAN_RESULT_TYPE_ABBREVIATED)
                .build()
        val result = binder.startScan(source, callback, emptyFilters, settings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(adapterService).enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, settings, null, true)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun startScan_withHardwareResources() {
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        val result = binder.startScan(source, callback, emptyFilters, settings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, settings, null, true)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun startScan_noHardwareResources_failsOutOfHardwareResources() {
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        doReturn(0).whenever(scanController).numHwTrackFiltersAvailable()
        val result = binder.startScan(source, callback, emptyFilters, settings)

        assertThat(result).isEqualTo(SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun startScan_withFirstMatchAndEmptyFilter_failsFeatureUnsupported() {
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        // Empty filter list + FIRST_MATCH should be rejected
        val filters = listOf(ScanFilter.Builder().build())
        val result = binder.startScan(source, callback, filters, settings)

        assertThat(result).isEqualTo(SCAN_FAILED_FEATURE_UNSUPPORTED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun startScan_noOffloadFilteringAndDelayedReport_failsFeatureUnsupported() {
        doReturn(0).whenever(adapterService).numOfOffloadedScanFilterSupported
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000) // Non-zero delay requires offload support
                .build()
        val result = binder.startScan(source, callback, emptyFilters, settings)

        assertThat(result).isEqualTo(SCAN_FAILED_FEATURE_UNSUPPORTED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun startScan_noBatchingSupportAndDelayedReport_failsFeatureUnsupported() {
        doReturn(0).whenever(adapterService).offloadedScanResultStorage
        val settings =
            ScanSettings.Builder()
                .setReportDelay(1000) // Non-zero delay requires offload support
                .build()
        val result = binder.startScan(source, callback, listOf(), settings)

        assertThat(result).isEqualTo(SCAN_FAILED_FEATURE_UNSUPPORTED)
        verify(scanController, never())
            .registerAndStartScan(any(), any(), any(), any(), any(), any())
    }

    @Test
    fun startScan_withTdsFilterAndSupported() {
        doReturn(BluetoothStatusCodes.FEATURE_SUPPORTED)
            .whenever(adapterService)
            .offloadedTransportDiscoveryDataScanSupported
        val transportBlockFilter = mock<TransportBlockFilter>()
        val filter = ScanFilter.Builder().setTransportBlockFilter(transportBlockFilter).build()
        val filters = listOf(filter)
        val result = binder.startScan(source, callback, filters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController)
            .registerAndStartScan(source, callback, filters, defaultSettings, null, true)
    }

    @Test
    fun startScan_withTdsFilterAndNotSupported_throwsIllegalArgumentException() {
        doReturn(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED)
            .whenever(adapterService)
            .offloadedTransportDiscoveryDataScanSupported
        val transportBlockFilter = mock<TransportBlockFilter>()
        val filter = ScanFilter.Builder().setTransportBlockFilter(transportBlockFilter).build()
        val filters = listOf(filter)

        assertThrows(IllegalArgumentException::class.java) {
            binder.startScan(source, callback, filters, defaultSettings)
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_ENFORCE_CORRECT_PACKAGE_IN_SCAN_BINDER)
    fun startScan_enforcePackage_validPackage() {
        doReturn(context.packageName).whenever(source).packageName
        doReturn(Binder.getCallingUid()).whenever(source).uid
        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, defaultSettings, null, true)
    }

    @Test
    @EnableFlags(Flags.FLAG_ENFORCE_CORRECT_PACKAGE_IN_SCAN_BINDER)
    fun startScan_enforcePackage_invalidPackage_throwsSecurityException() {
        doReturn("com.fake.app").whenever(source).packageName
        doReturn(12345).whenever(source).uid

        assertThrows(SecurityException::class.java) {
            binder.startScan(source, callback, emptyFilters, defaultSettings)
        }
    }

    @Test
    @DisableFlags(Flags.FLAG_ENFORCE_CORRECT_PACKAGE_IN_SCAN_BINDER)
    fun startScan_enforcePackage_invalidPackage_doesNotThrowSecurityException() {
        doReturn("com.fake.app").whenever(source).packageName
        doReturn(12345).whenever(source).uid

        val result = binder.startScan(source, callback, emptyFilters, defaultSettings)
        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
    }

    @Test
    fun startScanFromWorkSource() {
        val workSource = mock<WorkSource>()

        val result =
            binder.startScanFromWorkSource(
                source,
                callback,
                emptyFilters,
                defaultSettings,
                workSource,
            )

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(adapterService).enforceCallingOrSelfPermission(UPDATE_DEVICE_STATS, null)
        verify(scanController)
            .registerAndStartScan(source, callback, emptyFilters, defaultSettings, workSource, true)
    }

    @Test
    fun unregisterScanner() {
        binder.unregisterScanner(callback, source)
        verify(scanController).unregisterScanner(callback)
    }

    @Test
    fun unregisterScanner_afterCleanup_doesNothing() {
        binder.cleanup()
        binder.unregisterScanner(callback, source)
        verify(scanController, never()).unregisterScanner(callback)
    }

    @Test
    fun startScanPendingIntent() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings = ScanSettings.Builder().build()
        val filters = listOf<ScanFilter>()

        binder.startScanPendingIntent(source, intent, filters, settings)
        verify(scanController).startScanPendingIntent(source, intent, filters, settings)
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun registerPiAndStartScan_withHardwareResources() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()

        val result = binder.startScanPendingIntent(source, intent, listOf(), settings)
        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController).startScanPendingIntent(eq(source), eq(intent), any(), eq(settings))
    }

    @Test
    @EnableFlags(Flags.FLAG_CHECK_SCAN_HARDWARE_RESOURCES_AVAILABILITY_IN_BINDER)
    fun registerPiAndStartScan_noHardwareResources_returnsOutOfHardwareResources() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH).build()
        doReturn(0).whenever(scanController).numHwTrackFiltersAvailable()

        val result = binder.startScanPendingIntent(source, intent, listOf(), settings)
        assertThat(result).isEqualTo(SCAN_FAILED_OUT_OF_HARDWARE_RESOURCES)
        verify(scanController, never()).startScanPendingIntent(any(), any(), any(), any())
    }

    @Test
    fun registerPiAndStartScan_invalidCombo_returnsFeatureUnsupported() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings =
            ScanSettings.Builder().setCallbackType(ScanSettings.CALLBACK_TYPE_MATCH_LOST).build()
        val filters = listOf(ScanFilter.Builder().build())

        val result = binder.startScanPendingIntent(source, intent, filters, settings)
        assertThat(result).isEqualTo(SCAN_FAILED_FEATURE_UNSUPPORTED)
        verify(scanController, never()).startScanPendingIntent(any(), any(), any(), any())
    }

    @Test
    fun registerPiAndStartScan_noBatchSupport_returnsFeatureUnsupported() {
        doReturn(0).whenever(adapterService).offloadedScanResultStorage
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val settings = ScanSettings.Builder().setReportDelay(500).build()

        val result = binder.startScanPendingIntent(source, intent, listOf(), settings)
        assertThat(result).isEqualTo(SCAN_FAILED_FEATURE_UNSUPPORTED)
    }

    @Test
    @EnableFlags(Flags.FLAG_ENFORCE_CORRECT_PACKAGE_IN_SCAN_BINDER)
    fun startScanPendingIntent_enforcePackage_validPackage() {
        doReturn(context.packageName).whenever(source).packageName
        doReturn(Binder.getCallingUid()).whenever(source).uid
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val result = binder.startScanPendingIntent(source, intent, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
        verify(scanController).startScanPendingIntent(source, intent, emptyFilters, defaultSettings)
    }

    @Test
    @EnableFlags(Flags.FLAG_ENFORCE_CORRECT_PACKAGE_IN_SCAN_BINDER)
    fun startScanPendingIntent_enforcePackage_invalidPackage_throwsSecurityException() {
        doReturn("com.fake.app").whenever(source).packageName
        doReturn(12345).whenever(source).uid
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)

        assertThrows(SecurityException::class.java) {
            binder.startScanPendingIntent(source, intent, emptyFilters, defaultSettings)
        }
    }

    @Test
    @DisableFlags(Flags.FLAG_ENFORCE_CORRECT_PACKAGE_IN_SCAN_BINDER)
    fun startScanPendingIntent_enforcePackage_invalidPackage_doesNotThrowSecurityException() {
        doReturn("com.fake.app").whenever(source).packageName
        doReturn(12345).whenever(source).uid
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val result = binder.startScanPendingIntent(source, intent, emptyFilters, defaultSettings)

        assertThat(result).isEqualTo(ScanCallback.NO_ERROR)
    }

    @Test
    fun stopScan() {
        binder.stopScan(callback, source)
        verify(scanController).stopScan(callback)
    }

    @Test
    fun stopScanForIntent() {
        val intent = PendingIntent.getBroadcast(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)

        binder.stopScanForIntent(intent, source)
        verify(scanController).stopScanForIntent(intent)
    }

    @Test
    fun flushPendingBatchResults() {
        binder.flushPendingBatchResults(callback, source)
        verify(scanController).flushPendingBatchResults(callback)
    }

    @Test
    fun registerSync() {
        val scanResult = mock<ScanResult>()
        val skip = 1
        val timeout = 2
        val periodicAdvertisingCallback = mock<IPeriodicAdvertisingCallback>()

        binder.registerSync(scanResult, skip, timeout, periodicAdvertisingCallback, source)
        verify(scanController).registerSync(scanResult, skip, timeout, periodicAdvertisingCallback)
    }

    @Test
    fun unregisterSync() {
        val periodicAdvertisingCallback = mock<IPeriodicAdvertisingCallback>()

        binder.unregisterSync(periodicAdvertisingCallback, source)
        verify(scanController).unregisterSync(periodicAdvertisingCallback)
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
        val periodicAdvertisingCallback = mock<IPeriodicAdvertisingCallback>()

        binder.transferSetInfo(device, serviceData, advHandle, periodicAdvertisingCallback, source)
        verify(scanController)
            .transferSetInfo(device, serviceData, advHandle, periodicAdvertisingCallback)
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
