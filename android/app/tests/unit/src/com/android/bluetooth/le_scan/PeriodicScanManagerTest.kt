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

import android.bluetooth.BluetoothDevice
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.ScanResult
import android.os.IBinder
import android.platform.test.flag.junit.DeviceFlagsValueProvider
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getRealDevice
import com.android.bluetooth.mockGetRemoteDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.doNothing
import org.mockito.Mockito.inOrder
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.verifyNoMoreInteractions
import org.mockito.kotlin.whenever

/** Test cases for [PeriodicScanManager]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class PeriodicScanManagerTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()
    @get:Rule val checkFlagsRule = DeviceFlagsValueProvider.createCheckFlagsRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var scanController: ScanController
    @Mock private lateinit var legacyNativeInterface: PeriodicScanNativeInterface
    @Mock private lateinit var paSyncNativeInterface: PeriodicAdvertisingSyncNativeInterface
    @Mock private lateinit var callback: IPeriodicAdvertisingCallback
    @Mock private lateinit var callback2: IPeriodicAdvertisingCallback

    private val device = getRealDevice(REMOTE_DEVICE_ADDRESS, BluetoothDevice.ADDRESS_TYPE_RANDOM)
    private val sid: Int = 123
    private val statusFailure: Int = 1

    private lateinit var periodicScanManager: PeriodicScanManager
    private lateinit var scanResult: ScanResult

    @Before
    fun setUp() {
        adapterService.mockGetRemoteDevice(device)

        periodicScanManager =
            PeriodicScanManager(
                adapterService,
                scanController,
                legacyNativeInterface,
                paSyncNativeInterface,
            )
        scanResult = ScanResult(device, 0, 0, 0, sid, 0, 0, 0, null, 0)

        val binder = mock<IBinder>()
        doReturn(binder).whenever(callback).asBinder()
        doNothing().whenever(binder).linkToDeath(any(), eq(0))
        val binder2 = mock<IBinder>()
        doReturn(binder2).whenever(callback2).asBinder()
        doNothing().whenever(binder2).linkToDeath(any(), eq(0))
    }

    @After
    fun tearDown() {
        periodicScanManager.cleanup()
    }

    @Test
    fun cleanup_clearsNativeInterfaceAndSyncs() {
        periodicScanManager.cleanup()
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface).cleanup()
        } else {
            verify(legacyNativeInterface).cleanup()
        }
    }

    @Test
    fun startSync_invokesNative() {
        periodicScanManager.startSync(device, sid, 0, 0, callback)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .createSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        } else {
            verify(legacyNativeInterface)
                .startSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        }
    }

    @Test
    fun startSync_onSyncStarted() {
        val syncHandle = registerSyncAndGetHandle()
        verify(callback).onSyncEstablished(eq(syncHandle), eq(device), eq(sid), eq(0), eq(0), eq(0))
    }

    @Test
    fun startSyncScanResult_invokesNative() {
        periodicScanManager.startSync(scanResult, 0, 0, callback)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .createSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        } else {
            verify(legacyNativeInterface)
                .startSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        }
    }

    @Test
    fun startSyncScanResult_onSyncStarted() {
        val syncHandle = registerSyncAndGetHandle(useScanResult = true)
        verify(callback).onSyncEstablished(eq(syncHandle), eq(device), eq(sid), eq(0), eq(0), eq(0))
    }

    @Test
    fun stopSync_notStarted_doesNothing() {
        periodicScanManager.stopSync(callback)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface, never())
                .createSyncCancel(eq(sid), eq(REMOTE_DEVICE_ADDRESS), any())
        } else {
            verify(legacyNativeInterface, never()).cancelSync(eq(sid), eq(REMOTE_DEVICE_ADDRESS))
        }
    }

    @Test
    fun stopSync_afterStart_invokesNative() {
        periodicScanManager.startSync(device, sid, 0, 0, callback)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .createSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        } else {
            verify(legacyNativeInterface)
                .startSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        }

        periodicScanManager.stopSync(callback)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .createSyncCancel(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                )
        } else {
            verify(legacyNativeInterface).cancelSync(eq(sid), eq(REMOTE_DEVICE_ADDRESS))
        }
    }

    @Test
    fun onSyncStarted_fails_retryStartSyncInCallback() {
        // Set up the callback to re-trigger startSync on failure.
        doAnswer { periodicScanManager.startSync(device, sid, 0, 0, callback2) }
            .whenever(callback)
            .onSyncEstablished(any(), any(), any(), any(), any(), eq(statusFailure))

        // Start the first sync
        periodicScanManager.startSync(device, sid, 0, 0, callback)
        val regIdCaptor = argumentCaptor<Int>()
        val invOrder = inOrder(callback, legacyNativeInterface, paSyncNativeInterface)
        if (Flags.leaudioBroadcastSinkFeature()) {
            invOrder
                .verify(paSyncNativeInterface)
                .createSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    regIdCaptor.capture(),
                )
        } else {
            invOrder
                .verify(legacyNativeInterface)
                .startSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    regIdCaptor.capture(),
                )
        }

        // Trigger sync failure
        val syncHandle = 12345
        periodicScanManager.onSyncStarted(
            regIdCaptor.firstValue,
            syncHandle,
            sid,
            BluetoothDevice.ADDRESS_TYPE_RANDOM,
            REMOTE_DEVICE_ADDRESS,
            0,
            100,
            statusFailure,
        )

        // Verify that the failure callback is invoked, and then a retry is attempted
        invOrder
            .verify(callback)
            .onSyncEstablished(any(), any(), any(), any(), any(), eq(statusFailure))

        if (Flags.leaudioBroadcastSinkFeature()) {
            invOrder
                .verify(paSyncNativeInterface)
                .createSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        } else {
            invOrder
                .verify(legacyNativeInterface)
                .startSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    any(),
                )
        }
    }

    @Test
    fun onSyncReport_withRegisteredCallback_callsCallback() {
        val syncHandle = registerSyncAndGetHandle()
        val data = byteArrayOf(0x01, 0x02)
        periodicScanManager.onSyncReport(syncHandle, 10, 20, 0, data)
        verify(callback).onPeriodicAdvertisingReport(any())
    }

    @Test
    fun onSyncLost_withRegisteredCallback_callsCallbackAndRemovesSync() {
        val syncHandle = registerSyncAndGetHandle()
        periodicScanManager.onSyncLost(syncHandle)
        verify(callback).onSyncLost(eq(syncHandle))
    }

    @Test
    fun onBigInfoReport_withRegisteredCallback_callsCallback() {
        val syncHandle = registerSyncAndGetHandle()
        periodicScanManager.onBigInfoReport(syncHandle, true)
        verify(callback).onBigInfoAdvertisingReport(eq(syncHandle), eq(true))
    }

    @Test
    fun transferSync_withRegisteredCallback_invokesNative() {
        val syncHandle = registerSyncAndGetHandle()
        periodicScanManager.transferSync(device, 1, syncHandle)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .syncTransfer(eq(device), eq(1), eq(PeriodicScanManager.PA_SOURCE_REMOTE), any())
        } else {
            verify(legacyNativeInterface).syncTransfer(eq(device), eq(1), eq(syncHandle))
        }
    }

    @Test
    fun transferSetInfo_invokesNative() {
        periodicScanManager.transferSetInfo(device, 1, 2, callback)
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .setInfoTransfer(eq(device), eq(1), eq(2), eq(PeriodicScanManager.PA_SOURCE_LOCAL))
        } else {
            verify(legacyNativeInterface).transferSetInfo(eq(device), eq(1), eq(2))
        }
    }

    @Test
    fun onSyncTransferred_withRegisteredTransfer_callsCallback() {
        periodicScanManager.transferSetInfo(device, 1, 2, callback)
        periodicScanManager.onSyncTransferred(0, 0, REMOTE_DEVICE_ADDRESS)
        verify(callback).onSyncTransferred(eq(device), eq(0))
    }

    @Test
    fun onSyncTransferred_removesPendingTransfer() {
        periodicScanManager.transferSetInfo(device, 0, 1, callback)

        // Trigger the callback twice
        periodicScanManager.onSyncTransferred(0, 0, REMOTE_DEVICE_ADDRESS)
        periodicScanManager.onSyncTransferred(0, 0, REMOTE_DEVICE_ADDRESS)

        // Verify the callback was only notified once, indicating removal after the first trigger
        verify(callback, times(1)).onSyncTransferred(eq(device), eq(0))
    }

    @Test
    fun transferSetInfo_sameAddress_multipleUpdates_singleCallbackToLatest() {
        val callbacks = Array(6) { mock<IPeriodicAdvertisingCallback>() }
        val binders = Array(6) { mock<IBinder>() }

        for (i in callbacks.indices) {
            doReturn(binders[i]).whenever(callbacks[i]).asBinder()
            doNothing().whenever(binders[i]).linkToDeath(any(), eq(0))
        }

        // Register multiple transfers for the same device address
        for (cb in callbacks) {
            periodicScanManager.transferSetInfo(device, 0, 1, cb)
        }

        clearInvocations(*callbacks)

        periodicScanManager.onSyncTransferred(0, 0, REMOTE_DEVICE_ADDRESS)

        // Verify that only the most recently registered callback was notified
        for (i in 0 until callbacks.size - 1) {
            verify(callbacks[i], never()).onSyncTransferred(any(), any())
        }
        verify(callbacks.last()).onSyncTransferred(eq(device), eq(0))

        // Trigger again and ensure no more interactions occur
        periodicScanManager.onSyncTransferred(0, 0, REMOTE_DEVICE_ADDRESS)
        for (cb in callbacks) {
            verifyNoMoreInteractions(cb)
        }
    }

    @Test
    fun startSync_matchingSyncFound_copiesSyncHandleAndRegId() {
        // First sync establishes a handle
        val syncHandle = registerSyncAndGetHandle()

        // Second sync for the same sid/address should match
        periodicScanManager.startSync(device, sid, 0, 0, callback2)

        // Verify that callback2 immediately receives onSyncEstablished with the SAME syncHandle
        verify(callback2)
            .onSyncEstablished(eq(syncHandle), eq(device), eq(sid), eq(0), eq(0), eq(0))

        // Verify no second native call was made for the second sync
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface).createSync(any(), any(), any(), any(), any(), any())
        } else {
            verify(legacyNativeInterface).startSync(any(), any(), any(), any(), any(), any())
        }
    }

    private fun registerSyncAndGetHandle(useScanResult: Boolean = false): Int {
        if (useScanResult) {
            periodicScanManager.startSync(scanResult, 0, 0, callback)
        } else {
            periodicScanManager.startSync(device, sid, 0, 0, callback)
        }
        val regIdCaptor = argumentCaptor<Int>()
        if (Flags.leaudioBroadcastSinkFeature()) {
            verify(paSyncNativeInterface)
                .createSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    regIdCaptor.capture(),
                )
        } else {
            verify(legacyNativeInterface)
                .startSync(
                    eq(sid),
                    eq(REMOTE_DEVICE_ADDRESS),
                    eq(BluetoothDevice.ADDRESS_TYPE_RANDOM),
                    eq(0),
                    eq(0),
                    regIdCaptor.capture(),
                )
        }

        val syncHandle = 12345
        periodicScanManager.onSyncStarted(
            regIdCaptor.firstValue,
            syncHandle,
            sid,
            BluetoothDevice.ADDRESS_TYPE_RANDOM,
            REMOTE_DEVICE_ADDRESS,
            0,
            100,
            0,
        )
        return syncHandle
    }

    companion object {
        private const val REMOTE_DEVICE_ADDRESS = "00:01:02:03:04:05"
    }
}
