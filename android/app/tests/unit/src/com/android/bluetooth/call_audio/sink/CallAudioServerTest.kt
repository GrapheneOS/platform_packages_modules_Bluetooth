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

package com.android.bluetooth.call_audio.sink

import android.bluetooth.BluetoothDevice
import android.content.Context
import android.content.pm.PackageManager
import androidx.test.espresso.intent.matcher.IntentMatchers.hasComponent
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.hfpclient.HeadsetClientService
import com.android.bluetooth.intentThat
import com.android.dx.mockito.inline.extended.ExtendedMockito
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.staticMockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class CallAudioServerTest {
    @get:Rule
    val staticMockitoRule =
        staticMockitoRule<HeadsetClientService, BluetoothCallingConnectionService>()

    @Mock private lateinit var mockContext: Context
    @Mock private lateinit var mockSource: CallSource
    @Mock private lateinit var mockPackageManager: PackageManager

    private val testLooper = TestLooper()

    private val device: BluetoothDevice = getTestDevice("01:23:45:67:89:AB")
    private val TYPE_HFP = 1
    private val TYPE_CCP = 2
    private lateinit var callAudioServer: CallAudioServer

    @Before
    fun setUp() {
        doReturn(device).whenever(mockSource).device
        doReturn(CallSource.Protocol.HFP_HF).whenever(mockSource).protocol
        doReturn(mockPackageManager).whenever(mockContext).packageManager
        doReturn("com.android.bluetooth").whenever(mockContext).packageName
        doReturn(false).whenever(mockPackageManager).hasSystemFeature(PackageManager.FEATURE_WATCH)

        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onConnectionStateChanged(
                anyOrNull<BluetoothDevice>(),
                any<Int>(),
                any<Int>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onCallAdded(
                anyOrNull<BluetoothDevice>(),
                anyOrNull<DirectCall>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onCallRemoved(
                anyOrNull<BluetoothDevice>(),
                anyOrNull<DirectCall>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onCallChanged(
                anyOrNull<BluetoothDevice>(),
                anyOrNull<DirectCall>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onConferenceCallAdded(
                anyOrNull<BluetoothDevice>(),
                anyOrNull<ConferenceCall>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onConferenceCallRemoved(
                anyOrNull<BluetoothDevice>(),
                anyOrNull<ConferenceCall>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.onConferenceCallChanged(
                anyOrNull<BluetoothDevice>(),
                anyOrNull<ConferenceCall>(),
            )
        }
        ExtendedMockito.doNothing().`when` {
            BluetoothCallingConnectionService.dump(anyOrNull<StringBuilder>())
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Enabled/Disabled
    // ---------------------------------------------------------------------------------------------

    /* Test: CallAudioServer should be enabled when HFP Client is enabled */
    @Test
    fun isEnabled_hfpClientEnabled_returnsTrue() {
        ExtendedMockito.doReturn(true).`when` { HeadsetClientService.isEnabled() }
        assertThat(CallAudioServer.isEnabled()).isTrue()
    }

    /* Test: CallAudioServer should not be enabled when HFP Client is disabled */
    @Test
    fun isEnabled_hfpClientDisabled_returnsFalse() {
        ExtendedMockito.doReturn(false).`when` { HeadsetClientService.isEnabled() }
        assertThat(CallAudioServer.isEnabled()).isFalse()
    }

    // ---------------------------------------------------------------------------------------------
    // Service Lifecycle
    // ---------------------------------------------------------------------------------------------

    /* Test: CallAudioServer should start ConnectionService on non-watch devices */
    @Test
    fun init_notWatch_startsService() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        verify(mockContext)
            .startService(
                intentThat(hasComponent(BluetoothCallingConnectionService::class.java.name))
            )
    }

    /* Test: CallAudioServer should not start ConnectionService on watch devices */
    @Test
    fun init_isWatch_doesNotStartService() {
        doReturn(true).whenever(mockPackageManager).hasSystemFeature(PackageManager.FEATURE_WATCH)
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        verify(mockContext, never()).startService(any())
    }

    /* Test: CallAudioServer should stop ConnectionService on non-watch devices during cleanup */
    @Test
    fun cleanup_notWatch_stopsService() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        callAudioServer.cleanup()
        verify(mockContext)
            .stopService(
                intentThat(hasComponent(BluetoothCallingConnectionService::class.java.name))
            )
    }

    /* Test: CallAudioServer should not stop ConnectionService on watch devices during cleanup */
    @Test
    fun cleanup_isWatch_doesNotStopService() {
        doReturn(true).whenever(mockPackageManager).hasSystemFeature(PackageManager.FEATURE_WATCH)
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        callAudioServer.cleanup()
        verify(mockContext, never()).stopService(any())
    }

    // ---------------------------------------------------------------------------------------------
    // Device Lifecycle
    // ---------------------------------------------------------------------------------------------

    /* Test: Registering a source for a new device should create a CallAudioDevice representation */
    @Test
    fun registerSource_createsDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val directCall = TestCall(device, TYPE_HFP)
        doReturn(listOf(directCall)).whenever(mockSource).getCalls()

        registerCallSource(mockSource)

        assertThat(callAudioServer.getCalls(device)).contains(directCall)
    }

    /* Test: Unregistering the last source for a device should remove the CallAudioDevice */
    @Test
    fun unregisterSource_lastSource_removesDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val directCall = TestCall(device, TYPE_HFP)
        doReturn(listOf(directCall)).whenever(mockSource).getCalls()

        registerCallSource(mockSource)
        unregisterCallSource(mockSource)

        assertThat(callAudioServer.getCalls(device)).isEmpty()
    }

    /* Test: Unregistering a source when other sources exist for the device should leave the CallAudioDevice */
    @Test
    fun unregisterSource_notLastSource_leavesDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)

        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val directCall = TestCall(device, TYPE_HFP)
        val ccpCall = TestCall(device, TYPE_CCP)

        doReturn(listOf(directCall)).whenever(mockSource).getCalls()
        doReturn(listOf(ccpCall)).whenever(mockSource2).getCalls()

        // Register both
        registerCallSource(mockSource)
        registerCallSource(mockSource2) // CCP becomes preferred

        // Remove HFP source (not the last source)
        unregisterCallSource(mockSource)

        // Verify device still exists by checking calls from preferred source
        assertThat(callAudioServer.getCalls(device)).contains(ccpCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Call Retrieval
    // ---------------------------------------------------------------------------------------------

    /* Test: getCalls should return calls for the specified device */
    @Test
    fun getCalls_returnsCallsForSpecificDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)

        val directCall = TestCall(device, TYPE_HFP)
        doReturn(listOf(directCall)).whenever(mockSource).getCalls()

        registerCallSource(mockSource)

        assertThat(callAudioServer.getCalls(device)).containsExactly(directCall)
    }

    /* Test: getConferenceCalls should return conference calls for the specified device */
    @Test
    fun getConferenceCalls_returnsCallsForSpecificDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)

        val conference = TestConferenceCall(device, TYPE_HFP)
        doReturn(listOf(conference)).whenever(mockSource).getConferenceCalls()

        registerCallSource(mockSource)

        assertThat(callAudioServer.getConferenceCalls(device)).containsExactly(conference)
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Commands
    // ---------------------------------------------------------------------------------------------

    /* Test: Dial requests should be forwarded to the specified device */
    @Test
    fun dial_delegatesToDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        registerCallSource(mockSource)

        val call = TestCall(device, TYPE_HFP)
        doReturn(call).whenever(mockSource).dial("tel:123")

        val result = callAudioServer.dial(device, "tel:123")

        verify(mockSource).dial("tel:123")
        assertThat(result).isEqualTo(call)
    }

    /* Test: Dial requests should be a no-op when the device is not found */
    @Test
    fun dial_deviceNotFound_noOp() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)

        val result = callAudioServer.dial(device, "tel:123")

        assertThat(result).isNull()
    }

    /* Test: Conference requests should be forwarded to the specified device */
    @Test
    fun conference_delegatesToDevice() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        registerCallSource(mockSource)

        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        callAudioServer.conference(device, call1, call2)

        verify(mockSource).conference(call1, call2)
    }

    /* Test: Conference requests should be a no-op when the device is not found */
    @Test
    fun conference_deviceNotFound_noOp() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)

        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        callAudioServer.conference(device, call1, call2)

        verify(mockSource, never()).conference(any(), any())
    }

    // ---------------------------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------------------------

    /* Test: Direct call added events from devices should be handled by the server */
    @Test
    fun onCallAdded_handled() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val source = registerCallSource(mockSource)
        val call = TestCall(device, TYPE_HFP)
        source.onCallAdded(call)
        testLooper.dispatchAll()
        ExtendedMockito.verify({ BluetoothCallingConnectionService.onCallAdded(device, call) })
    }

    /* Test: Direct call removed events should be handled by the server */
    @Test
    fun onCallRemoved_handled() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val source = registerCallSource(mockSource)
        val call = TestCall(device, TYPE_HFP)
        source.onCallAdded(call)
        source.onCallRemoved(call)
        testLooper.dispatchAll()
        ExtendedMockito.verify({ BluetoothCallingConnectionService.onCallRemoved(device, call) })
    }

    /* Test: Direct call updated events should be handled by the server */
    @Test
    fun onCallUpdated_handled() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val source = registerCallSource(mockSource)
        val call = TestCall(device, TYPE_HFP)
        source.onCallAdded(call)
        source.onCallUpdated(call)
        testLooper.dispatchAll()
        ExtendedMockito.verify({ BluetoothCallingConnectionService.onCallChanged(device, call) })
    }

    /* Test: Conference call added events should be handled by the server */
    @Test
    fun onConferenceCallAdded_handled() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val source = registerCallSource(mockSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        source.onConferenceCallAdded(conference)
        testLooper.dispatchAll()
        ExtendedMockito.verify({
            BluetoothCallingConnectionService.onConferenceCallAdded(device, conference)
        })
    }

    /* Test: Conference call removed events should be handled by the server */
    @Test
    fun onConferenceCallRemoved_handled() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val source = registerCallSource(mockSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        source.onConferenceCallAdded(conference)
        source.onConferenceCallRemoved(conference)
        testLooper.dispatchAll()
        ExtendedMockito.verify({
            BluetoothCallingConnectionService.onConferenceCallRemoved(device, conference)
        })
    }

    /* Test: Conference call updated events should be handled by the server */
    @Test
    fun onConferenceCallUpdated_handled() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val source = registerCallSource(mockSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        source.onConferenceCallAdded(conference)
        source.onConferenceCallUpdated(conference)
        testLooper.dispatchAll()
        ExtendedMockito.verify({
            BluetoothCallingConnectionService.onConferenceCallChanged(device, conference)
        })
    }

    /* Test: Direct call added events from non-preferred source should be ignored */
    @Test
    fun onCallAdded_fromNonPreferredSource_ignored() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)

        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val hfpSource = registerCallSource(mockSource) // HFP
        registerCallSource(mockSource2) // CCP preferred

        val call = TestCall(device, TYPE_HFP)
        hfpSource.onCallAdded(call)
        testLooper.dispatchAll()

        ExtendedMockito.verify(
            { BluetoothCallingConnectionService.onCallAdded(device, call) },
            never(),
        )
    }

    /* Test: Direct call removed events from non-preferred source should be ignored */
    @Test
    fun onCallRemoved_fromNonPreferredSource_ignored() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val hfpSource = registerCallSource(mockSource)
        registerCallSource(mockSource2)

        val call = TestCall(device, TYPE_HFP)
        hfpSource.onCallAdded(call)
        hfpSource.onCallRemoved(call)
        testLooper.dispatchAll()

        ExtendedMockito.verify(
            { BluetoothCallingConnectionService.onCallRemoved(device, call) },
            never(),
        )
    }

    /* Test: Direct call updated events from non-preferred source should be ignored */
    @Test
    fun onCallUpdated_fromNonPreferredSource_ignored() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val hfpSource = registerCallSource(mockSource)
        registerCallSource(mockSource2)

        val call = TestCall(device, TYPE_HFP)
        hfpSource.onCallAdded(call)
        hfpSource.onCallUpdated(call)
        testLooper.dispatchAll()

        ExtendedMockito.verify(
            { BluetoothCallingConnectionService.onCallChanged(device, call) },
            never(),
        )
    }

    /* Test: Conference call added events from non-preferred source should be ignored */
    @Test
    fun onConferenceCallAdded_fromNonPreferredSource_ignored() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val hfpSource = registerCallSource(mockSource)
        registerCallSource(mockSource2)

        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpSource.onConferenceCallAdded(conference)
        testLooper.dispatchAll()

        ExtendedMockito.verify(
            { BluetoothCallingConnectionService.onConferenceCallAdded(device, conference) },
            never(),
        )
    }

    /* Test: Conference call removed events from non-preferred source should be ignored */
    @Test
    fun onConferenceCallRemoved_fromNonPreferredSource_ignored() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val hfpSource = registerCallSource(mockSource)
        registerCallSource(mockSource2)

        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpSource.onConferenceCallAdded(conference)
        hfpSource.onConferenceCallRemoved(conference)
        testLooper.dispatchAll()

        ExtendedMockito.verify(
            { BluetoothCallingConnectionService.onConferenceCallRemoved(device, conference) },
            never(),
        )
    }

    /* Test: Conference call updated events from non-preferred source should be ignored */
    @Test
    fun onConferenceCallUpdated_fromNonPreferredSource_ignored() {
        callAudioServer = CallAudioServer(mockContext, testLooper.looper)
        val mockSource2 = mock<CallSource>()
        doReturn(device).whenever(mockSource2).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockSource2).protocol

        val hfpSource = registerCallSource(mockSource)
        registerCallSource(mockSource2)

        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpSource.onConferenceCallAdded(conference)
        hfpSource.onConferenceCallUpdated(conference)
        testLooper.dispatchAll()

        ExtendedMockito.verify(
            { BluetoothCallingConnectionService.onConferenceCallChanged(device, conference) },
            never(),
        )
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private fun registerCallSource(source: CallSource): CallSource.Callback {
        testLooper.startAutoDispatch()
        callAudioServer.registerCallSource(source)
        testLooper.stopAutoDispatch()
        val callbackCaptor = argumentCaptor<CallSource.Callback>()
        verify(source).registerCallback(callbackCaptor.capture())
        return callbackCaptor.firstValue
    }

    private fun unregisterCallSource(source: CallSource) {
        testLooper.startAutoDispatch()
        callAudioServer.unregisterCallSource(source)
        testLooper.stopAutoDispatch()
        verify(source).unregisterCallback()
    }

    private inner class TestCall(device: BluetoothDevice, protocol: Int) :
        DirectCall(device, protocol) {}

    private inner class TestConferenceCall(device: BluetoothDevice, protocol: Int) :
        ConferenceCall(device, protocol) {}
}
