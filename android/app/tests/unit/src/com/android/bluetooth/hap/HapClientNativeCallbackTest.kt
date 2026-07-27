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

package com.android.bluetooth.hap

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothHapPresetInfo
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothStatusCodes.ERROR_HAP_INVALID_PRESET_INDEX
import android.bluetooth.BluetoothStatusCodes.ERROR_HAP_PRESET_NAME_TOO_LONG
import android.bluetooth.BluetoothStatusCodes.ERROR_REMOTE_OPERATION_NOT_SUPPORTED
import android.bluetooth.BluetoothStatusCodes.ERROR_REMOTE_OPERATION_REJECTED
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.Util
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.getTestDevice
import com.android.bluetooth.hap.HapClientNativeCallback.STATUS_INVALID_PRESET_INDEX
import com.android.bluetooth.hap.HapClientNativeCallback.STATUS_INVALID_PRESET_NAME_LENGTH
import com.android.bluetooth.hap.HapClientNativeCallback.STATUS_OPERATION_NOT_POSSIBLE
import com.android.bluetooth.hap.HapClientNativeCallback.STATUS_OPERATION_NOT_SUPPORTED
import com.android.bluetooth.hap.HapClientNativeCallback.STATUS_SET_NAME_NOT_ALLOWED
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.FlagsWrapper
import java.util.function.Consumer
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.inOrder
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import platform.test.runner.parameterized.Parameters

/** Test cases for [HapClientNativeCallback]. */
@RunWith(BluetoothTestRunner::class)
class HapClientNativeCallbackTest(flags: FlagsWrapper) {
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)

    private val device = getTestDevice(0)

    private val adapterService =
        mock<AdapterService> { on { getDeviceFromByte(getByteAddress(device)) } doReturn device }

    private val service =
        mock<HapClientService> {
            on { isAvailable } doReturn true
            on { post(any()) } doAnswer
                { inv ->
                    val consumer = inv.getArgument<Consumer<HapClientService>>(0)
                    consumer.accept(it)
                }
        }

    private val inOrder = inOrder(service)
    private val nativeCallback = HapClientNativeCallback(adapterService, service)

    @Test
    fun onConnectionStateChanged() {
        nativeCallback.onConnectionStateChanged(getByteAddress(device), STATE_CONNECTED)
        verify(service).onConnectionStateChanged(device, STATE_CONNECTED)
    }

    @Test
    fun onDeviceAvailable() {
        val features = 1
        nativeCallback.onDeviceAvailable(getByteAddress(device), features)
        verify(service).onDeviceAvailable(device, features)
    }

    @Test
    fun onFeaturesUpdate() {
        val features = 1
        nativeCallback.onFeaturesUpdate(getByteAddress(device), features)
        verify(service).onFeaturesUpdate(device, features)
    }

    @Test
    fun onPresetSelected() {
        val presetIndex = 0
        nativeCallback.onPresetSelected(getByteAddress(device), presetIndex)
        verify(service).onPresetSelected(device, presetIndex)
    }

    @Test
    fun onPresetSelectedForGroup() {
        val groupId = 1
        val presetIndex = 0
        nativeCallback.onPresetSelectedForGroup(groupId, presetIndex)
        verify(service).onPresetSelectedForGroup(groupId, presetIndex)
    }

    @Test
    fun onPresetSelectionFailed() {
        val deviceBytes = getByteAddress(device)
        // Not a valid name length
        nativeCallback.onPresetSelectionFailed(deviceBytes, STATUS_INVALID_PRESET_NAME_LENGTH)
        inOrder.verify(service).onPresetSelectionFailed(device, ERROR_HAP_PRESET_NAME_TOO_LONG)

        // Invalid preset index provided
        nativeCallback.onPresetSelectionFailed(deviceBytes, STATUS_INVALID_PRESET_INDEX)
        inOrder.verify(service).onPresetSelectionFailed(device, ERROR_HAP_INVALID_PRESET_INDEX)

        // Not allowed on this particular preset
        nativeCallback.onPresetSelectionFailed(deviceBytes, STATUS_SET_NAME_NOT_ALLOWED)
        inOrder.verify(service).onPresetSelectionFailed(device, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on this particular preset at this time, might be possible later on
        nativeCallback.onPresetSelectionFailed(deviceBytes, STATUS_OPERATION_NOT_POSSIBLE)
        inOrder.verify(service).onPresetSelectionFailed(device, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on all presets - for example missing characteristic
        nativeCallback.onPresetSelectionFailed(deviceBytes, STATUS_OPERATION_NOT_SUPPORTED)
        inOrder
            .verify(service)
            .onPresetSelectionFailed(device, ERROR_REMOTE_OPERATION_NOT_SUPPORTED)
    }

    @Test
    fun onPresetSelectionForGroupFailed() {
        val groupId = 1

        // Not a valid name length
        nativeCallback.onPresetSelectionForGroupFailed(groupId, STATUS_INVALID_PRESET_NAME_LENGTH)
        inOrder
            .verify(service)
            .onPresetSelectionForGroupFailed(groupId, ERROR_HAP_PRESET_NAME_TOO_LONG)

        // Invalid preset index provided
        nativeCallback.onPresetSelectionForGroupFailed(groupId, STATUS_INVALID_PRESET_INDEX)
        inOrder
            .verify(service)
            .onPresetSelectionForGroupFailed(groupId, ERROR_HAP_INVALID_PRESET_INDEX)

        // Not allowed on this particular preset
        nativeCallback.onPresetSelectionForGroupFailed(groupId, STATUS_SET_NAME_NOT_ALLOWED)
        inOrder
            .verify(service)
            .onPresetSelectionForGroupFailed(groupId, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on this particular preset at this time, might be possible later on
        nativeCallback.onPresetSelectionForGroupFailed(groupId, STATUS_OPERATION_NOT_POSSIBLE)
        inOrder
            .verify(service)
            .onPresetSelectionForGroupFailed(groupId, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on all presets - for example missing characteristic
        nativeCallback.onPresetSelectionForGroupFailed(groupId, STATUS_OPERATION_NOT_SUPPORTED)
        inOrder
            .verify(service)
            .onPresetSelectionForGroupFailed(groupId, ERROR_REMOTE_OPERATION_NOT_SUPPORTED)
    }

    @Test
    fun onPresetInfo() {
        val reason = 1
        val presets =
            arrayOf(
                BluetoothHapPresetInfo.Builder(0x01, "onPresetInfo")
                    .setWritable(true)
                    .setAvailable(false)
                    .build()
            )
        nativeCallback.onPresetInfo(getByteAddress(device), reason, presets)
        verify(service).onPresetInfo(device, reason, presets.toList())
    }

    @Test
    fun onPresetInfoForGroup() {
        val groupId = 100
        val reason = 1
        val presets =
            arrayOf(
                BluetoothHapPresetInfo.Builder(0x01, "onPresetInfo")
                    .setWritable(true)
                    .setAvailable(false)
                    .build()
            )
        nativeCallback.onPresetInfoForGroup(groupId, reason, presets)
        verify(service).onPresetInfoForGroup(groupId, reason, presets.toList())
    }

    @Test
    fun onSetPresetNameFailed() {
        val deviceBytes = getByteAddress(device)
        // Not a valid name length
        nativeCallback.onSetPresetNameFailed(deviceBytes, STATUS_INVALID_PRESET_NAME_LENGTH)
        inOrder.verify(service).onSetPresetNameFailed(device, ERROR_HAP_PRESET_NAME_TOO_LONG)

        // Invalid preset index provided
        nativeCallback.onSetPresetNameFailed(deviceBytes, STATUS_INVALID_PRESET_INDEX)
        inOrder.verify(service).onSetPresetNameFailed(device, ERROR_HAP_INVALID_PRESET_INDEX)

        // Not allowed on this particular preset
        nativeCallback.onSetPresetNameFailed(deviceBytes, STATUS_SET_NAME_NOT_ALLOWED)
        inOrder.verify(service).onSetPresetNameFailed(device, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on this particular preset at this time, might be possible later on
        nativeCallback.onSetPresetNameFailed(deviceBytes, STATUS_OPERATION_NOT_POSSIBLE)
        inOrder.verify(service).onSetPresetNameFailed(device, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on all presets - for example missing characteristic
        nativeCallback.onSetPresetNameFailed(deviceBytes, STATUS_OPERATION_NOT_SUPPORTED)
        inOrder.verify(service).onSetPresetNameFailed(device, ERROR_REMOTE_OPERATION_NOT_SUPPORTED)
    }

    @Test
    fun onSetPresetNameForGroupFailed() {
        val groupId = 5
        // Not a valid name length
        nativeCallback.onSetPresetNameForGroupFailed(groupId, STATUS_INVALID_PRESET_NAME_LENGTH)
        inOrder
            .verify(service)
            .onSetPresetNameForGroupFailed(groupId, ERROR_HAP_PRESET_NAME_TOO_LONG)

        // Invalid preset index provided
        nativeCallback.onSetPresetNameForGroupFailed(groupId, STATUS_INVALID_PRESET_INDEX)
        inOrder
            .verify(service)
            .onSetPresetNameForGroupFailed(groupId, ERROR_HAP_INVALID_PRESET_INDEX)

        // Not allowed on this particular preset
        nativeCallback.onSetPresetNameForGroupFailed(groupId, STATUS_SET_NAME_NOT_ALLOWED)
        inOrder
            .verify(service)
            .onSetPresetNameForGroupFailed(groupId, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on this particular preset at this time, might be possible later on
        nativeCallback.onSetPresetNameForGroupFailed(groupId, STATUS_OPERATION_NOT_POSSIBLE)
        inOrder
            .verify(service)
            .onSetPresetNameForGroupFailed(groupId, ERROR_REMOTE_OPERATION_REJECTED)

        // Not allowed on all presets - for example missing characteristic
        nativeCallback.onSetPresetNameForGroupFailed(groupId, STATUS_OPERATION_NOT_SUPPORTED)
        inOrder
            .verify(service)
            .onSetPresetNameForGroupFailed(groupId, ERROR_REMOTE_OPERATION_NOT_SUPPORTED)
    }

    private fun getByteAddress(device: BluetoothDevice) = Util.getBytesFromAddress(device.address)

    companion object {
        @JvmStatic
        @Parameters(name = "{0}")
        fun getParams() = FlagsWrapper.progressionOf(Flags.FLAG_HAP_ON_MAIN_LOOPER)
    }
}
