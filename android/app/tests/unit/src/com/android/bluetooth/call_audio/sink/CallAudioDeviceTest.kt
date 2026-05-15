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
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.verifyNoMoreInteractions
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class CallAudioDeviceTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var mockCallback: CallAudioDevice.Callback
    @Mock private lateinit var mockHfpSource: CallSource
    @Mock private lateinit var mockCcpSource: CallSource

    private val testLooper = TestLooper()

    private val device: BluetoothDevice = getTestDevice("01:23:45:67:89:AB")
    private val TYPE_HFP = 1
    private val TYPE_CCP = 2
    private lateinit var callAudioDevice: CallAudioDevice

    @Before
    fun setUp() {
        callAudioDevice = CallAudioDevice(device, mockCallback, testLooper.looper)
        doReturn(device).whenever(mockHfpSource).device
        doReturn(CallSource.Protocol.HFP_HF).whenever(mockHfpSource).protocol
        doReturn(device).whenever(mockCcpSource).device
        doReturn(CallSource.Protocol.CCP_CLIENT).whenever(mockCcpSource).protocol
    }

    // ---------------------------------------------------------------------------------------------
    // Sources List
    // ---------------------------------------------------------------------------------------------

    /* Test: Adding a source should make it the preferred source when there are no other sources */
    @Test
    fun addSource_classic_preferredSourceClassic() {
        addCallSource(mockHfpSource)
        assertThat(callAudioDevice.getPreferredSource()).isEqualTo(mockHfpSource)
    }

    /* Test: Adding an LE source when Classic has calls should switch preference and remove classic calls */
    @Test
    fun addSource_leSourceAfterClassicSourceWithCalls_lePreferredClassicCallsRemoved() {
        val hfpCall = TestCall(device, TYPE_HFP)
        val ccpCall = TestCall(device, TYPE_CCP)

        doReturn(listOf(hfpCall)).whenever(mockHfpSource).getCalls()
        doReturn(listOf(ccpCall)).whenever(mockCcpSource).getCalls()

        // 1. Add HFP source (becomes preferred)
        addCallSource(mockHfpSource)
        verify(mockCallback).onCallAdded(hfpCall)

        // 2. Add CCP source (becomes preferred due to policy CCP > HFP)
        addCallSource(mockCcpSource)

        // Verify that HFP call was removed
        verify(mockCallback).onCallRemoved(hfpCall)

        // Verify that CCP call was added
        verify(mockCallback).onCallAdded(ccpCall)
    }

    /* Test: Adding a Classic source when LE has calls should not change preference or calls */
    @Test
    fun addSource_classicSourceWhileLeSourceHasCalls_lePreferredCallsDoNotChange() {
        val ccpCall = TestCall(device, TYPE_CCP)
        doReturn(listOf(ccpCall)).whenever(mockCcpSource).getCalls()

        // 1. Add CCP source (becomes preferred)
        val ccpCallback = addCallSource(mockCcpSource)
        verify(mockCallback).onCallAdded(ccpCall)

        // 2. Add HFP source (lower priority)
        addCallSource(mockHfpSource)

        // Verify that preferred source is still CCP
        assertThat(callAudioDevice.getPreferredSource()).isEqualTo(mockCcpSource)

        // Verify no more interactions with device callback
        verifyNoMoreInteractions(mockCallback)
    }

    /* Test: Adding a source that was already added should be a no-op */
    @Test
    fun addSource_sourceAlreadyAdded_noOp() {
        addCallSource(mockHfpSource)

        // Try to add again directly. Call directly since the expectation is that the callback isn't
        // set
        testLooper.startAutoDispatch()
        callAudioDevice.addCallSource(mockHfpSource)
        testLooper.stopAutoDispatch()

        // Verify registerCallback was still only called once in total
        verify(mockHfpSource, times(1)).registerCallback(any<CallSource.Callback>())
    }

    /* Test: Removing a source that doesn't exist should be a no-op */
    @Test
    fun removeSource_sourceDoesntExist_noOp() {
        // Manually call as the helper assumes the source existed and the callback needs cleared
        testLooper.startAutoDispatch()
        callAudioDevice.removeCallSource(mockHfpSource)
        testLooper.stopAutoDispatch()
        verify(mockHfpSource, never()).unregisterCallback()
        assertThat(callAudioDevice.getPreferredSource()).isNull()
    }

    /* Test: Removing the last source should clear the preferred source */
    @Test
    fun removeSource_sourceWasLastSource_noMorePreferredSource() {
        addCallSource(mockHfpSource)
        removeCallSource(mockHfpSource)
        assertThat(callAudioDevice.getPreferredSource()).isNull()
    }

    /* Test: Removing the preferred source should select a new preferred source */
    @Test
    fun removeSource_sourceWasPreferred_newPreferredSourceSet() {
        addCallSource(mockHfpSource)
        addCallSource(mockCcpSource)
        removeCallSource(mockCcpSource)
        assertThat(callAudioDevice.getPreferredSource()).isEqualTo(mockHfpSource)
    }

    /* Test: Removing preferred source should switch to fallback and update calls */
    @Test
    fun removeSource_sourceWasPreferredSource_switchesToFallbackAndUpdatesCalls() {
        val hfpCall = TestCall(device, TYPE_HFP)
        val ccpCall = TestCall(device, TYPE_CCP)

        doReturn(listOf(hfpCall)).whenever(mockHfpSource).getCalls()
        doReturn(listOf(ccpCall)).whenever(mockCcpSource).getCalls()

        // 1. Add HFP and CCP sources (CCP becomes preferred)
        addCallSource(mockHfpSource)
        addCallSource(mockCcpSource)

        // 2. Remove CCP source (preferred source disconnects)
        removeCallSource(mockCcpSource)

        // Verify that CCP call was removed
        verify(mockCallback).onCallRemoved(ccpCall)

        // Verify that HFP call was added back (fallback)
        // It was added once when HFP connected, and again when switching back
        verify(mockCallback, times(2)).onCallAdded(hfpCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Complex Source Switch Scenarios
    // ---------------------------------------------------------------------------------------------

    /* Test: If an add event is enqueued but a switch occurs before it runs, the add is discarded
     * and no remove is sent
     */
    @Test
    fun sourceSwitch_oldSourceHasLocallyAddedCall_callNotRemoved() {
        // 1. Start with HFP source
        val hfpCallback = addCallSource(mockHfpSource)

        // 2. HFP Source knows it has a call, but the onCallAdded callback has not yet been invoked
        // by the source implementation
        val hfpCall = TestCall(device, TYPE_HFP)
        doReturn(listOf(hfpCall)).whenever(mockHfpSource).getCalls()

        // 3. Add a CCP source, which will become the new preferred source
        val ccpCallback = addCallSource(mockCcpSource)

        // Verify: The locally added/unknown call wasn't officially added or removed
        verify(mockCallback, never()).onCallAdded(hfpCall)
        verify(mockCallback, never()).onCallRemoved(hfpCall)
    }

    /* Test: If the new source queues an add event, and a switch bulk-adds it first, the enqueued
     * event is ignored
     */
    @Test
    fun sourceSwitch_newSourceHasLocallyAddedCall_onCallAddedOnlyCalledOnce() {
        // 1. Start with HFP source that knows it has a call, but onCallAdded hasn't been called yet
        val hfpCall = TestCall(device, TYPE_HFP)
        doReturn(listOf(hfpCall)).whenever(mockHfpSource).getCalls()

        // 2. Add the source, which will update HFP to be preferred
        val hfpCallback = addCallSource(mockHfpSource)

        // 3. onCallAdded now gets run for the call that the source knew about
        hfpCallback.onCallAdded(hfpCall)
        testLooper.dispatchAll()

        // Verify: onCallAdded() should only be invoked once for the call
        verify(mockCallback, times(1)).onCallAdded(hfpCall)
    }

    /* Test: If a remove event is enqueued but a switch occurs first, the call is removed during a
     * switch, and the enqueued event is ignored
     */
    @Test
    fun sourceSwitch_oldSourceHasLocallyRemovedCall_preventsCallLeak() {
        // 1. Start with HFP source
        val hfpCallback = addCallSource(mockHfpSource)

        // 2. Add a call such that onCallAdded is invoked
        val hfpCall = TestCall(device, TYPE_HFP)
        doReturn(listOf(hfpCall)).whenever(mockHfpSource).getCalls()
        hfpCallback.onCallAdded(hfpCall)
        testLooper.dispatchAll()

        verify(mockCallback).onCallAdded(hfpCall)

        // 3. Remove that call locally from the source. onCallRemoved hasn't been invoked yet
        doReturn(emptyList<DirectCall>()).whenever(mockHfpSource).getCalls()

        // 4. Add a CCP source, which will become the new preferred source and clean up the old
        // source's calls
        val ccpCallback = addCallSource(mockCcpSource)

        // 5. The Source finally invokes onCallRemoved.
        hfpCallback.onCallRemoved(hfpCall)
        testLooper.dispatchAll()

        // Verify: The call should have been removed exactly once
        verify(mockCallback, times(1)).onCallRemoved(hfpCall)
    }

    // ---------------------------------------------------------------------------------------------
    // Callbacks
    // ---------------------------------------------------------------------------------------------

    /* Test: Direct call added events from preferred source should be forwarded */
    @Test
    fun onCallAdded_fromPreferredSource_forwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        testLooper.dispatchAll()
        verify(mockCallback).onCallAdded(call)
    }

    /* Test: Direct call added events from preferred source should be not be forwarded
     * if the call has already been added
     */
    @Test
    fun onCallAdded_fromPreferredSourceButCallAlreadyAdded_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        testLooper.dispatchAll()
        verify(mockCallback).onCallAdded(call)

        hfpCallback.onCallAdded(call)
        testLooper.dispatchAll()
        verify(mockCallback, times(1)).onCallAdded(call)
    }

    /* Test: Direct call removed events from preferred source should be forwarded */
    @Test
    fun onCallRemoved_fromPreferredSource_forwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        hfpCallback.onCallRemoved(call)
        testLooper.dispatchAll()
        verify(mockCallback).onCallRemoved(call)
    }

    /* Test: Direct call removed events from preferred source should be not be forwarded
     * if the call hasn't been added yet
     */
    @Test
    fun onCallRemoved_fromPreferredSourceButCallNotAdded_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallRemoved(call)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onCallRemoved(call)
    }

    /* Test: Direct call updated events from preferred source should be forwarded */
    @Test
    fun onCallUpdated_fromPreferredSource_forwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        hfpCallback.onCallUpdated(call)
        testLooper.dispatchAll()
        verify(mockCallback).onCallUpdated(call)
    }

    /* Test: Direct call updated events from preferred source should be not be forwarded
     * if the call hasn't been added yet
     */
    @Test
    fun onCallUpdated_fromPreferredSourceButCallNotAdded_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallUpdated(call)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onCallUpdated(call)
    }

    /* Test: Conference call added events from preferred source should be forwarded */
    @Test
    fun onConferenceCallAdded_fromPreferredSource_forwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        testLooper.dispatchAll()
        verify(mockCallback).onConferenceCallAdded(conference)
    }

    /* Test: Conference call added events from preferred source should be not be forwarded
     * if the call has already been added
     */
    @Test
    fun onConferenceCallAdded_fromPreferredSourceButCallAlreadyAdded_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        testLooper.dispatchAll()
        verify(mockCallback).onConferenceCallAdded(conference)
        hfpCallback.onConferenceCallAdded(conference)
        testLooper.dispatchAll()
        verify(mockCallback, times(1)).onConferenceCallAdded(conference)
    }

    /* Test: Conference call removed events from preferred source should be forwarded */
    @Test
    fun onConferenceCallRemoved_fromPreferredSource_forwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        hfpCallback.onConferenceCallRemoved(conference)
        testLooper.dispatchAll()
        verify(mockCallback).onConferenceCallRemoved(conference)
    }

    /* Test: Conference call removed events from preferred source should be not be forwarded
     * if the call hasn't been added yet
     */
    @Test
    fun onConferenceCallRemoved_fromPreferredSourceButCallNotAdded_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallRemoved(conference)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onConferenceCallRemoved(conference)
    }

    /* Test: Conference call updated events from preferred source should be forwarded */
    @Test
    fun onConferenceCallUpdated_fromPreferredSource_forwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        hfpCallback.onConferenceCallUpdated(conference)
        testLooper.dispatchAll()
        verify(mockCallback).onConferenceCallUpdated(conference)
    }

    /* Test: Conference call removed events from preferred source should be not be forwarded
     * if the call hasn't been added yet
     */
    @Test
    fun onConferenceCallUpdated_fromPreferredSourceButCallNotAdded_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallUpdated(conference)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onConferenceCallUpdated(conference)
    }

    /* Test: Direct call added events from non-preferred source should not be forwarded */
    @Test
    fun onCallAdded_fromNonPreferredSource_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        addCallSource(mockCcpSource) // Now CCP is preferred
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onCallAdded(call)
    }

    /* Test: Direct call removed events from non-preferred source should not be forwarded */
    @Test
    fun onCallRemoved_fromNonPreferredSource_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        addCallSource(mockCcpSource) // Now CCP is preferred
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        hfpCallback.onCallRemoved(call)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onCallRemoved(call)
    }

    /* Test: Direct call updated events from non-preferred source should not be forwarded */
    @Test
    fun onCallUpdated_fromNonPreferredSource_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        addCallSource(mockCcpSource) // Now CCP is preferred
        val call = TestCall(device, TYPE_HFP)
        hfpCallback.onCallAdded(call)
        hfpCallback.onCallUpdated(call)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onCallUpdated(call)
    }

    /* Test: Conference call added events from non-preferred source should not be forwarded */
    @Test
    fun onConferenceCallAdded_fromNonPreferredSource_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        addCallSource(mockCcpSource) // Now CCP is preferred
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onConferenceCallAdded(conference)
    }

    /* Test: Conference call removed events from non-preferred source should not be forwarded */
    @Test
    fun onConferenceCallRemoved_fromNonPreferredSource_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        addCallSource(mockCcpSource) // Now CCP is preferred
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        hfpCallback.onConferenceCallRemoved(conference)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onConferenceCallRemoved(conference)
    }

    /* Test: Conference call updated events from non-preferred source should not be forwarded */
    @Test
    fun onConferenceCallUpdated_fromNonPreferredSource_notForwarded() {
        val hfpCallback = addCallSource(mockHfpSource)
        addCallSource(mockCcpSource) // Now CCP is preferred
        val conference = TestConferenceCall(device, TYPE_HFP)
        hfpCallback.onConferenceCallAdded(conference)
        hfpCallback.onConferenceCallUpdated(conference)
        testLooper.dispatchAll()
        verify(mockCallback, never()).onConferenceCallUpdated(conference)
    }

    // ---------------------------------------------------------------------------------------------
    // Call Control Commands
    // ---------------------------------------------------------------------------------------------

    /* Test: Dial requests should be forwarded to the preferred source */
    @Test
    fun dial_delegatesToPreferredSource() {
        addCallSource(mockCcpSource)
        addCallSource(mockHfpSource)
        val call = TestCall(device, TYPE_CCP)
        doReturn(call).whenever(mockCcpSource).dial("tel:123")

        val result = callAudioDevice.dial("tel:123")

        verify(mockCcpSource).dial("tel:123")
        assertThat(result).isEqualTo(call)
    }

    /* Test: Conference requests should be forwarded to the preferred source */
    @Test
    fun conference_delegatesToPreferredSource() {
        addCallSource(mockCcpSource)
        addCallSource(mockHfpSource)
        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)

        callAudioDevice.conference(call1, call2)

        verify(mockCcpSource).conference(call1, call2)
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    /* Test: toString should not crash and should return a non-empty string */
    @Test
    fun toString_isNotEmpty() {
        assertThat(callAudioDevice.toString()).isNotEmpty()
    }

    /* Test: dump should not crash and produce output */
    @Test
    fun dump_isNotEmpty() {
        val sb = StringBuilder()
        callAudioDevice.dump(sb)
        assertThat(sb.toString()).isNotEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private fun addCallSource(source: CallSource): CallSource.Callback {
        testLooper.startAutoDispatch()
        callAudioDevice.addCallSource(source)
        testLooper.stopAutoDispatch()
        val callbackCaptor = argumentCaptor<CallSource.Callback>()
        verify(source).registerCallback(callbackCaptor.capture())
        return callbackCaptor.firstValue
    }

    private fun removeCallSource(source: CallSource) {
        testLooper.startAutoDispatch()
        callAudioDevice.removeCallSource(source)
        testLooper.stopAutoDispatch()
        verify(source).unregisterCallback()
    }

    private inner class TestCall(device: BluetoothDevice, protocol: Int) :
        DirectCall(device, protocol) {}

    private inner class TestConferenceCall(device: BluetoothDevice, protocol: Int) :
        ConferenceCall(device, protocol) {}
}
