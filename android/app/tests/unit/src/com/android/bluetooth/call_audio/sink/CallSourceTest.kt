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
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.verifyNoMoreInteractions

@RunWith(BluetoothTestRunner::class)
class CallSourceTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var mockCallback: CallSource.Callback

    private val device: BluetoothDevice = getTestDevice("01:23:45:67:89:AB")
    private lateinit var callSource: TestCallSource

    @Before
    fun setUp() {
        callSource = TestCallSource(device)
    }

    // ---------------------------------------------------------------------------------------------
    // Direct Call Tests
    // ---------------------------------------------------------------------------------------------

    /* Test: Adding a call should add it to the list and notify callback */
    @Test
    fun addCall_addsToListAndNotifies() {
        callSource.registerCallback(mockCallback)
        val call = TestCall(device, 1)
        callSource.addCall(call)

        assertCalls(listOf(call))
        verify(mockCallback).onCallAdded(call)
    }

    /* Test: Adding a duplicate call should not add it again or notify */
    @Test
    fun addCall_duplicate_notAddedAndNotNotified() {
        callSource.registerCallback(mockCallback)
        val call = TestCall(device, 1)
        callSource.addCall(call)

        // Try to add again
        callSource.addCall(call)

        assertCalls(listOf(call))
        verify(mockCallback).onCallAdded(call) // Verified only once
    }

    /* Test: Removing a call should remove it from the list and notify callback */
    @Test
    fun removeCall_removesFromListAndNotifies() {
        callSource.registerCallback(mockCallback)
        val call = TestCall(device, 1)
        callSource.addCall(call)

        callSource.removeCall(call)

        assertCalls(emptyList())
        verify(mockCallback).onCallRemoved(call)
    }

    /* Test: Removing a non-existent call should not notify callback */
    @Test
    fun removeCall_callDoesntExist_doesntNotify() {
        callSource.registerCallback(mockCallback)
        val call = TestCall(device, 1)

        callSource.removeCall(call)

        verifyNoMoreInteractions(mockCallback)
    }

    /* Test: Updating a call should notify callback */
    @Test
    fun updateCall_notified() {
        callSource.registerCallback(mockCallback)
        val call = TestCall(device, 1)
        callSource.addCall(call)

        callSource.updateCall(call)

        verify(mockCallback).onCallUpdated(call)
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Call Tests
    // ---------------------------------------------------------------------------------------------

    /* Test: Adding a conference call should add it to the list and notify callback */
    @Test
    fun addConferenceCall_addsToListAndNotifies() {
        callSource.registerCallback(mockCallback)
        val conference = TestConferenceCall(device, 1)
        callSource.addConferenceCall(conference)

        assertConferences(listOf(conference))
        verify(mockCallback).onConferenceCallAdded(conference)
    }

    /* Test: Removing a conference call should remove it from the list and notify callback */
    @Test
    fun removeConferenceCall_removesFromListAndNotifies() {
        callSource.registerCallback(mockCallback)
        val conference = TestConferenceCall(device, 1)
        callSource.addConferenceCall(conference)

        callSource.removeConferenceCall(conference)

        assertConferences(emptyList())
        verify(mockCallback).onConferenceCallRemoved(conference)
    }

    /* Test: Removing a non-existent conference call should not notify callback */
    @Test
    fun removeConferenceCall_conferenceDoesntExist_doesntNotify() {
        callSource.registerCallback(mockCallback)
        val conference = TestConferenceCall(device, 1)

        callSource.removeConferenceCall(conference)

        verifyNoMoreInteractions(mockCallback)
    }

    /* Test: Updating a conference call should notify callback */
    @Test
    fun updateConferenceCall_notified() {
        callSource.registerCallback(mockCallback)
        val conference = TestConferenceCall(device, 1)
        callSource.addConferenceCall(conference)

        callSource.updateConferenceCall(conference)

        verify(mockCallback).onConferenceCallUpdated(conference)
    }

    // ---------------------------------------------------------------------------------------------
    // Call and Conference Operations
    // ---------------------------------------------------------------------------------------------

    /* Test: Dial should call subclass implementation */
    @Test
    fun dial_callsSubclassImplementation() {
        val testSource = TestCallSource(device)
        val call = testSource.dial("tel:123")
        assertThat(testSource.dialCalled).isTrue()
        assertThat(testSource.dialUri).isEqualTo("tel:123")
        assertThat(call).isNotNull()
    }

    /* Test: Conference should call subclass implementation */
    @Test
    fun conference_callsSubclassImplementation() {
        val call1 = TestCall(device, 1)
        val call2 = TestCall(device, 2)
        callSource.conference(call1, call2)
        assertThat(callSource.conferenceCalled).isTrue()
        assertThat(callSource.conferenceCall1).isEqualTo(call1)
        assertThat(callSource.conferenceCall2).isEqualTo(call2)
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    /* Test: toString should return expected format */
    @Test
    fun toString_isNotEmpty() {
        assertThat(callSource.toString()).isNotEmpty()
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private fun assertCalls(expected: List<DirectCall>) {
        assertThat(callSource.getCalls()).containsExactlyElementsIn(expected)
    }

    private fun assertConferences(expected: List<ConferenceCall>) {
        assertThat(callSource.getConferenceCalls()).containsExactlyElementsIn(expected)
    }

    private inner class TestCallSource(device: BluetoothDevice) :
        CallSource(device, Protocol.HFP_HF) {
        var dialCalled = false
        var dialUri: String? = null

        var conferenceCalled = false
        var conferenceCall1: Call? = null
        var conferenceCall2: Call? = null

        override fun dial(uri: String): DirectCall {
            dialCalled = true
            dialUri = uri
            return TestCall(device, -2)
        }

        override fun conference(call1: Call, call2: Call) {
            conferenceCalled = true
            conferenceCall1 = call1
            conferenceCall2 = call2
        }
    }

    private inner class TestCall(device: BluetoothDevice, protocol: Int) :
        DirectCall(device, protocol) {}

    private inner class TestConferenceCall(device: BluetoothDevice, protocol: Int) :
        ConferenceCall(device, protocol) {}
}
