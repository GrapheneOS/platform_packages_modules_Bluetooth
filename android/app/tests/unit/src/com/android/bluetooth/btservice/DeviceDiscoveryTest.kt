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

package com.android.bluetooth.btservice

import android.bluetooth.BluetoothAdapter
import android.content.AttributionSource
import android.content.Intent
import android.os.Bundle
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestLooper
import com.android.bluetooth.flags.Flags
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentCaptor
import org.mockito.Mock
import org.mockito.Mockito.clearInvocations
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class DeviceDiscoveryTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var nativeInterface: AdapterNativeInterface

    private lateinit var stateMachine: DeviceDiscovery
    private lateinit var testLooper: TestLooper

    @Before
    fun setUp() {
        testLooper = TestLooper()

        stateMachine = DeviceDiscovery(adapterService, testLooper.looper, nativeInterface)
        stateMachine.start()
    }

    @After
    fun tearDown() {
        stateMachine.cleanup()
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun startDiscovery_success() {
        val attributionSource = AttributionSource.Builder(1).setPackageName("com.pkg").build()
        val pkgInfo = DiscoveringPackageInfo(null, false)

        doReturn(true).whenever(nativeInterface).startDiscovery()
        doReturn(true).whenever(adapterService).isNativeAvailable

        assertThat(stateMachine.startDiscovery(attributionSource, pkgInfo)).isTrue()

        // Let state machine process messages
        testLooper.dispatchAll()

        // Native discovery should be called
        verify(nativeInterface).startDiscovery()

        // Simulate native callback
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STARTED)
        testLooper.dispatchAll()

        assertThat(stateMachine.isDiscovering()).isTrue()
        val intentCaptor = ArgumentCaptor.forClass(Intent::class.java)
        verify(adapterService)
            .sendBroadcast(
                intentCaptor.capture(),
                eq(android.Manifest.permission.BLUETOOTH_SCAN),
                any<Bundle>(),
            )
        assertThat(intentCaptor.value.action).isEqualTo(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun cancelDiscovery_success() {
        startDiscovery_success()

        val attributionSource = AttributionSource.Builder(1).setPackageName("com.pkg").build()

        doReturn(true).whenever(nativeInterface).cancelDiscovery()
        doReturn(true).whenever(adapterService).isNativeAvailable
        clearInvocations(adapterService)

        assertThat(stateMachine.cancelDiscovery(attributionSource)).isTrue()

        testLooper.dispatchAll()
        verify(nativeInterface).cancelDiscovery()

        // Simulate native callback
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STOPPED)
        testLooper.dispatchAll()

        assertThat(stateMachine.isDiscovering()).isFalse()
        val intentCaptor = ArgumentCaptor.forClass(Intent::class.java)
        verify(adapterService)
            .sendBroadcast(
                intentCaptor.capture(),
                eq(android.Manifest.permission.BLUETOOTH_SCAN),
                any<Bundle>(),
            )
        assertThat(intentCaptor.value.action).isEqualTo(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun startDiscovery_nativeStartFailed() {
        val attributionSource = AttributionSource.Builder(1).setPackageName("com.pkg").build()
        val pkgInfo = DiscoveringPackageInfo(null, false)

        doReturn(false).whenever(nativeInterface).startDiscovery()
        doReturn(true).whenever(adapterService).isNativeAvailable

        assertThat(stateMachine.startDiscovery(attributionSource, pkgInfo)).isTrue()

        // Let state machine process messages
        testLooper.dispatchAll()

        // Native discovery should be called
        verify(nativeInterface).startDiscovery()

        // It should still be not discovering
        assertThat(stateMachine.isDiscovering()).isFalse()
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun isNativeDiscovering_initialValueIsFalse() {
        // Verifies that the default discovery state is false.
        assertThat(stateMachine.isNativeDiscovering()).isFalse()
    }

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    @Test
    @DisableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun discoveryStateChangeCallback_Started_setsNativeDiscoveringTrue() {
        // Verifies that starting discovery updates the state and broadcasts the correct intent.
        assertThat(stateMachine.isNativeDiscovering()).isFalse()

        // Trigger discovery started callback.
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STARTED)
        testLooper.dispatchAll()

        // Assert that native discovering is now true.
        assertThat(stateMachine.isNativeDiscovering()).isTrue()

        // Verify that an ACTION_DISCOVERY_STARTED intent was broadcast.
        val intentCaptor = ArgumentCaptor.forClass(Intent::class.java)
        verify(adapterService)
            .sendBroadcast(
                intentCaptor.capture(),
                eq(android.Manifest.permission.BLUETOOTH_SCAN),
                any<Bundle>(),
            )
        assertThat(intentCaptor.value.action).isEqualTo(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
    }

    // TODO: (b/505006218) - Remove once the flag `fix_add_discovering_pkg` is shipped.
    @Test
    @DisableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun discoveryStateChangeCallback_Stopped_setsNativeDiscoveringFalse() {
        // Verifies that stopping discovery updates the state and broadcasts the correct intent.
        // Start discovery first to ensure the state changes.
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STARTED)
        testLooper.dispatchAll()
        assertThat(stateMachine.isNativeDiscovering()).isTrue()
        // Clear invocations on the mock from the setup call to isolate verification.
        clearInvocations(adapterService)

        // Trigger discovery stopped callback.
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STOPPED)
        testLooper.dispatchAll()

        // Assert that native discovering is now false.
        assertThat(stateMachine.isNativeDiscovering()).isFalse()

        // Verify that an ACTION_DISCOVERY_FINISHED intent was broadcast.
        val intentCaptor = ArgumentCaptor.forClass(Intent::class.java)
        verify(adapterService)
            .sendBroadcast(
                intentCaptor.capture(),
                eq(android.Manifest.permission.BLUETOOTH_SCAN),
                any<Bundle>(),
            )
        assertThat(intentCaptor.value.action).isEqualTo(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun unexpectedDiscoveryFinishedCallback_inStateTransitionToStart() {
        val attributionSource = AttributionSource.Builder(1).setPackageName("com.pkg").build()
        val pkgInfo = DiscoveringPackageInfo(null, false)

        doReturn(true).whenever(nativeInterface).startDiscovery()
        doReturn(true).whenever(adapterService).isNativeAvailable

        assertThat(stateMachine.startDiscovery(attributionSource, pkgInfo)).isTrue()
        testLooper.dispatchAll()

        // Currently in StateTransitionToStart. Send unexpected callback.
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STOPPED)
        testLooper.dispatchAll()

        // State machine should recover to StateIdle and clear discovering packages
        assertThat(stateMachine.isDiscovering()).isFalse()

        // Verify subsequent startDiscovery succeeds and is not ignored
        assertThat(stateMachine.startDiscovery(attributionSource, pkgInfo)).isTrue()
        testLooper.dispatchAll()
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STARTED)
        testLooper.dispatchAll()
        assertThat(stateMachine.isDiscovering()).isTrue()
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun startAndImmediatelyCancelDiscovery() {
        val attributionSource = AttributionSource.Builder(1).setPackageName("com.pkg").build()
        val pkgInfo = DiscoveringPackageInfo(null, false)

        doReturn(true).whenever(nativeInterface).startDiscovery()
        doReturn(true).whenever(nativeInterface).cancelDiscovery()
        doReturn(true).whenever(adapterService).isNativeAvailable

        assertThat(stateMachine.startDiscovery(attributionSource, pkgInfo)).isTrue()
        testLooper.dispatchAll()
        assertThat(stateMachine.cancelDiscovery(attributionSource)).isTrue()

        testLooper.dispatchAll()
        verify(nativeInterface).startDiscovery()

        // Simulate native callback for start
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STARTED)
        testLooper.dispatchAll()

        // Cancel should now be processed
        verify(nativeInterface).cancelDiscovery()

        // Simulate native callback for stop
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STOPPED)
        testLooper.dispatchAll()

        assertThat(stateMachine.isDiscovering()).isFalse()
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_ADD_DISCOVERING_PKG)
    fun startDiscovery_duringStateTransitionToCancel_isClearedOnFinished() {
        val pkg1 = AttributionSource.Builder(1).setPackageName("com.pkg1").build()
        val pkg2 = AttributionSource.Builder(2).setPackageName("com.pkg2").build()
        val pkgInfo = DiscoveringPackageInfo(null, false)

        doReturn(true).whenever(nativeInterface).startDiscovery()
        doReturn(true).whenever(nativeInterface).cancelDiscovery()
        doReturn(true).whenever(adapterService).isNativeAvailable

        // Pkg1 discovers
        assertThat(stateMachine.startDiscovery(pkg1, pkgInfo)).isTrue()
        testLooper.dispatchAll()
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STARTED)
        testLooper.dispatchAll()

        // Pkg1 cancels -> StateTransitionToCancel
        assertThat(stateMachine.cancelDiscovery(pkg1)).isTrue()
        testLooper.dispatchAll()

        // Pkg2 requests start while cancel is in transition
        assertThat(stateMachine.startDiscovery(pkg2, pkgInfo)).isTrue()
        testLooper.dispatchAll()

        // Native cancel finishes: executeDiscoveryFinishedCb clears all packages
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STOPPED)
        testLooper.dispatchAll()

        // Verify discovery is finished and state machine is idle
        assertThat(stateMachine.isDiscovering()).isFalse()
        verify(nativeInterface, times(1)).startDiscovery()

        // Apps re-initiate discovery after FINISHED
        assertThat(stateMachine.startDiscovery(pkg2, pkgInfo)).isTrue()
        testLooper.dispatchAll()
        verify(nativeInterface, times(2)).startDiscovery()
    }

    @Test
    fun duplicateDiscoveryStoppedCallback_inStateIdle_isSafelyIgnored() {
        stateMachine.discoveryStateChangeCallback(AbstractionLayer.BT_DISCOVERY_STOPPED)
        testLooper.dispatchAll()
        assertThat(stateMachine.isDiscovering()).isFalse()
    }
}
