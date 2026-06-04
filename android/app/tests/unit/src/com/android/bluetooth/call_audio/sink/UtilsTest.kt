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

import android.telecom.Conference
import android.telecom.Conferenceable
import android.telecom.Connection
import com.android.bluetooth.call_audio.sink.Utils.getTelecomCallId
import com.android.bluetooth.call_audio.sink.Utils.isHoldable
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Expect
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class UtilsTest {

    @get:Rule val expect = Expect.create()

    // Conferenceable#getTelecomCallId()

    @Test
    fun getTelecomCallId_nullConferenceable_returnsNull() {
        val conferenceable: Conferenceable? = null
        expect.that(conferenceable.getTelecomCallId()).isNull()
    }

    @Test
    fun getTelecomCallId_nonTelecomIdProvidingConferenceable_returnsNull() {
        val conferenceable = mock<Conferenceable>()
        expect.that(conferenceable.getTelecomCallId()).isNull()
    }

    @Test
    fun getTelecomCallId_connectionWithId_returnsId() {
        val connection: Conferenceable = mockConnection("conn_1")
        expect.that(connection.getTelecomCallId()).isEqualTo("conn_1")
    }

    @Test
    fun getTelecomCallId_connectionWithNullId_returnsNull() {
        val connection: Conferenceable = mockConnection(null)
        expect.that(connection.getTelecomCallId()).isNull()
    }

    @Test
    fun getTelecomCallId_conferenceWithId_returnsId() {
        val conference: Conferenceable = mockConference("conf_1")
        expect.that(conference.getTelecomCallId()).isEqualTo("conf_1")
    }

    @Test
    fun getTelecomCallId_conferenceWithNullId_returnsNull() {
        val conference: Conferenceable = mockConference(null)
        expect.that(conference.getTelecomCallId()).isNull()
    }

    // Utils#getConferenceablesSummary

    @Test
    fun getConferenceablesSummary_emptyList_returnsEmptyBrackets() {
        expect.that(Utils.getConferenceablesSummary(emptyList())).isEqualTo("[]")
    }

    @Test
    fun getConferenceablesSummary_listOfConferenceables_returnsFormattedString() {
        val connection = mockConnection("conn_1")
        val conference = mockConference("conf_2")
        val genericConferenceable = mock<Conferenceable>()

        val conferenceables = listOf(connection, conference, genericConferenceable)
        expect
            .that(Utils.getConferenceablesSummary(conferenceables))
            .isEqualTo("[conn_1,conf_2,null]")
    }

    @Test
    fun getConferenceablesSummary_listOfConferenceablesWithNullIds_returnsListOfNullString() {
        val connection = mockConnection(null)
        expect.that(Utils.getConferenceablesSummary(listOf(connection))).isEqualTo("[null]")
    }

    // Utils#getConferenceParentSummary

    @Test
    fun getConferenceParentSummary_nullParent_returnsNullString() {
        expect.that(Utils.getConferenceParentSummary(null)).isEqualTo("null")
    }

    @Test
    fun getConferenceParentSummary_parentWithId_returnsId() {
        val parent = mockConference("conf_1")
        expect.that(Utils.getConferenceParentSummary(parent)).isEqualTo("conf_1")
    }

    @Test
    fun getConferenceParentSummary_parentWithNullId_returnsNullString() {
        val parent = mockConference(null)
        expect.that(Utils.getConferenceParentSummary(parent)).isEqualTo("null")
    }

    // Utils#getConferencedCallsSummary

    @Test
    fun getConferencedCallsSummary_emptyList_returnsEmptyBrackets() {
        expect.that(Utils.getConferencedCallsSummary(emptyList())).isEqualTo("[]")
    }

    @Test
    fun getConferencedCallsSummary_listOfConnections_returnsFormattedString() {
        val connection1 = mockConnection("conn_1")
        val connection2 = mockConnection("conn_2")

        expect
            .that(Utils.getConferencedCallsSummary(listOf(connection1, connection2)))
            .isEqualTo("[conn_1,conn_2]")
    }

    @Test
    fun getConferencedCallsSummary_listOfConnectionsWithNullIds_returnsListOfNullString() {
        val connection = mockConnection(null)
        expect.that(Utils.getConferencedCallsSummary(listOf(connection))).isEqualTo("[null]")
    }

    // Connection#isHoldable()

    @Test
    fun connectionIsHoldable_nullConnection_returnsFalse() {
        val connection: Connection? = null
        expect.that(connection.isHoldable()).isFalse()
    }

    @Test
    fun connectionIsHoldable_noHoldCapabilities_returnsFalse() {
        val connection = mockConnectionWithCapabilities(0)
        expect.that(connection.isHoldable()).isFalse()
    }

    @Test
    fun connectionIsHoldable_onlySupportsHoldCapability_returnsFalse() {
        val connection = mockConnectionWithCapabilities(Connection.CAPABILITY_SUPPORT_HOLD)
        expect.that(connection.isHoldable()).isFalse()
    }

    @Test
    fun connectionIsHoldable_onlyHoldCapability_returnsFalse() {
        val connection = mockConnectionWithCapabilities(Connection.CAPABILITY_HOLD)
        expect.that(connection.isHoldable()).isFalse()
    }

    @Test
    fun connectionIsHoldable_bothHoldCapabilities_returnsTrue() {
        val connection =
            mockConnectionWithCapabilities(
                Connection.CAPABILITY_SUPPORT_HOLD or Connection.CAPABILITY_HOLD
            )
        expect.that(connection.isHoldable()).isTrue()
    }

    // Conferenceable#isHoldable()

    @Test
    fun conferenceIsHoldable_nullConference_returnsFalse() {
        val conference: Conference? = null
        expect.that(conference.isHoldable()).isFalse()
    }

    @Test
    fun conferenceIsHoldable_noHoldCapabilities_returnsFalse() {
        val conference = mockConferenceWithCapabilities(0)
        expect.that(conference.isHoldable()).isFalse()
    }

    @Test
    fun conferenceIsHoldable_onlySupportsHoldCapability_returnsFalse() {
        val conference = mockConferenceWithCapabilities(Connection.CAPABILITY_SUPPORT_HOLD)
        expect.that(conference.isHoldable()).isFalse()
    }

    @Test
    fun conferenceIsHoldable_onlyHoldCapability_returnsFalse() {
        val conference = mockConferenceWithCapabilities(Connection.CAPABILITY_HOLD)
        expect.that(conference.isHoldable()).isFalse()
    }

    @Test
    fun conferenceIsHoldable_bothHoldCapabilities_returnsTrue() {
        val conference =
            mockConferenceWithCapabilities(
                Connection.CAPABILITY_SUPPORT_HOLD or Connection.CAPABILITY_HOLD
            )
        expect.that(conference.isHoldable()).isTrue()
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private fun mockConnection(id: String?): Connection {
        val connection = mock<Connection>()
        doReturn(id).whenever(connection).getTelecomCallId()
        return connection
    }

    private fun mockConference(id: String?): Conference {
        val conference = mock<Conference>()
        doReturn(id).whenever(conference).getTelecomCallId()
        return conference
    }

    private fun mockConnectionWithCapabilities(capabilities: Int): Connection {
        val connection = mock<Connection>()
        doReturn(capabilities).whenever(connection).getConnectionCapabilities()
        return connection
    }

    private fun mockConferenceWithCapabilities(capabilities: Int): Conference {
        val conference = mock<Conference>()
        doReturn(capabilities).whenever(conference).getConnectionCapabilities()
        return conference
    }
}
