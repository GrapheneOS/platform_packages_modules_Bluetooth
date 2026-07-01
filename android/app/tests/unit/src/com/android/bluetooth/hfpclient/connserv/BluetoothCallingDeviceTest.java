/*
 * Copyright (C) 2021 The Android Open Source Project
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

package com.android.bluetooth.hfpclient;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetSystemService;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.AUDIO_STATE_CONNECTED;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.net.Uri;
import android.os.ParcelUuid;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;

import androidx.test.filters.MediumTest;

import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.call_audio.sink.Call;
import com.android.bluetooth.call_audio.sink.ConferenceCall;
import com.android.bluetooth.call_audio.sink.DirectCall;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Test cases for {@link BluetoothCallingDevice}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BluetoothCallingDeviceTest {
    @Rule public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(AdapterService.class);

    @Mock private AdapterService mAdapterService;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private HfpClientConnectionService mConnServ;
    @Mock private HeadsetClientServiceInterface mMockServiceInterface;
    @Mock private TelecomManager mTelecomManager;
    @Mock private Context mApplicationContext;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";
    private static final String TEST_NUMBER_3 = "222-333-4444";
    private static final String KEY_SCO_STATE = "com.android.bluetooth.hfpclient.SCO_STATE";
    private static final String TEST_PACKAGE = "test";

    private final BluetoothDevice mDevice = getTestDevice(54);
    private PhoneAccount mPhoneAccount = null;

    private BluetoothCallingDevice mBluetoothCallingDevice;

    @Before
    public void setUp() {
        // HfpClientConnectionService.createAccount is static and can't be mocked, so the
        // application context must be mocked to avoid NPE when creating a BluetoothCallingDevice
        // for testing.
        doReturn(mApplicationContext).when(mConnServ).getApplicationContext();
        doReturn(TEST_PACKAGE).when(mConnServ).getPackageName();
        doCallRealMethod().when(mConnServ).createAccount(any());

        mockGetSystemService(mConnServ, TelecomManager.class, mTelecomManager);

        ExtendedMockito.doReturn(mAdapterService)
                .when(() -> AdapterService.deprecatedGetAdapterService());
        doReturn(Optional.of(mHeadsetClientService))
                .when(mAdapterService)
                .getHeadsetClientService();
    }

    // ---------------------------------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testConstructor_noExistingCalls_phoneAccountCreatedAudioRouteSet() {
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList(), Collections.emptyList());
    }

    @Test
    public void testConstructor_existingDirectCalls_phoneAccountCreatedAudioRouteSet() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        initialize(AUDIO_STATE_CONNECTED, List.of(call1, call2), Collections.emptyList());
    }

    @Test
    public void testConstructor_existingConferenceCall_phoneAccountCreatedAudioRouteSet() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, null);
        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        conference.addCall(call1);
        conference.addCall(call2);
        initialize(AUDIO_STATE_CONNECTED, List.of(call1, call2), List.of(conference));
    }

    // ---------------------------------------------------------------------------------------------
    // Cleanup
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testCleanup_noCallsOrConference_unregistersAccount() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        mBluetoothCallingDevice.cleanup();

        verify(mTelecomManager).unregisterPhoneAccount(mPhoneAccount.getAccountHandle());
        assertThat(mBluetoothCallingDevice.getConference()).isNull();
        assertThat(mBluetoothCallingDevice.getCalls()).isEmpty();
    }

    @Test
    public void testCleanup_withActiveCalls_disconnectsCallsAndUnregistersAccount() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2), Collections.emptyList());

        mBluetoothCallingDevice.cleanup();

        verify(mTelecomManager).unregisterPhoneAccount(mPhoneAccount.getAccountHandle());
        assertThat(mBluetoothCallingDevice.getConference()).isNull();
        assertThat(mBluetoothCallingDevice.getCalls()).isEmpty();
    }

    @Test
    public void testCleanup_withActiveCallsAndConference_destroysConferenceAndUnregistersAccount() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, null);
        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        conference.addCall(call1);
        conference.addCall(call2);
        initialize(AUDIO_STATE_CONNECTED, List.of(call1, call2), List.of(conference));

        mBluetoothCallingDevice.cleanup();

        verify(mTelecomManager).unregisterPhoneAccount(mPhoneAccount.getAccountHandle());
        assertThat(mBluetoothCallingDevice.getConference()).isNull();
        assertThat(mBluetoothCallingDevice.getCalls()).isEmpty();
    }

    // ---------------------------------------------------------------------------------------------
    // Telecom Connection Callbacks - Incoming/Outgoing/Unknown Connection Creation
    // ---------------------------------------------------------------------------------------------

    // Incoming

    @Test
    public void testOnCreateIncomingConnection_existingUuid_returnsConnection() {
        DirectCall call = createCall(0, Call.State.INCOMING, TEST_NUMBER, null);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call), Collections.emptyList());

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateIncomingConnection(call.getUuid());

        assertThat(connection).isNotNull();
        assertThat(connection.getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void testOnCreateIncomingConnection_unknownUuid_returnsNull() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());
        assertThat(mBluetoothCallingDevice.onCreateIncomingConnection(UUID.randomUUID())).isNull();
    }

    // Outgoing

    @Test
    public void testOnCreateOutgoingConnection_dialSucceeds_returnsConnection() {
        DirectCall call = createCall(0, Call.State.DIALING, TEST_NUMBER, null);
        doReturn(call).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateOutgoingConnection(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));

        assertThat(connection).isNotNull();
        assertThat(connection.getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void testOnCreateOutgoingConnection_dialFails_returnsNull() {
        doReturn(null).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateOutgoingConnection(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));

        assertThat(connection).isNull();
    }

    // Unknown

    @Test
    public void testOnCreateUnknownConnection_existingUuid_returnsConnection() {
        DirectCall call = createCall(0, Call.State.INCOMING, TEST_NUMBER, null);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call), Collections.emptyList());

        mBluetoothCallingDevice.onCallAdded(call);

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateUnknownConnection(call.getUuid());

        assertThat(connection).isNotNull();
        assertThat(connection.getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void testOnCreateUnknownConnection_unknownUuid_returnsNull() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());
        assertThat(mBluetoothCallingDevice.onCreateUnknownConnection(UUID.randomUUID())).isNull();
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Requests
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testOnConference_noExistingConference_conferenceCreated() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2), Collections.emptyList());

        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        mBluetoothCallingDevice.onConference(connection1, connection2);
        verify(mMockServiceInterface).conference(mDevice, call1, call2);

        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        mBluetoothCallingDevice.onConferenceCallAdded(conferenceCall);
        conferenceCall.addCall(call1);
        conferenceCall.addCall(call2);
        mBluetoothCallingDevice.onCallChanged(call1);
        mBluetoothCallingDevice.onCallChanged(call2);
        mBluetoothCallingDevice.onConferenceCallChanged(conferenceCall);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();
        assertThat(conference).isNotNull();
        assertThat(conference.getConnections()).contains(connection1);
        assertThat(conference.getConnections()).contains(connection2);
    }

    @Test
    public void testOnConference_existingConference_connectionsAddedToConference() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2), Collections.emptyList());

        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        mBluetoothCallingDevice.onConference(connection1, connection2);
        verify(mMockServiceInterface).conference(mDevice, call1, call2);

        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        mBluetoothCallingDevice.onConferenceCallAdded(conferenceCall);
        conferenceCall.addCall(call1);
        conferenceCall.addCall(call2);
        mBluetoothCallingDevice.onCallChanged(call1);
        mBluetoothCallingDevice.onCallChanged(call2);
        mBluetoothCallingDevice.onConferenceCallChanged(conferenceCall);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();
        assertThat(conference).isNotNull();

        assertThat(conference.getConnections()).contains(connection1);
        assertThat(conference.getConnections()).contains(connection2);

        DirectCall call3 = createCall(2, Call.State.HELD, TEST_NUMBER_3, null);
        mBluetoothCallingDevice.onCallAdded(call3);
        BluetoothConnection connection3 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call3.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection3);

        mBluetoothCallingDevice.onConference(connection2, connection3);
        verify(mMockServiceInterface).conference(mDevice, call2, call3);

        conferenceCall.addCall(call3);
        mBluetoothCallingDevice.onCallChanged(call3);
        mBluetoothCallingDevice.onConferenceCallChanged(conferenceCall);

        assertThat(conference.getConnections()).contains(connection1);
        assertThat(conference.getConnections()).contains(connection2);
        assertThat(conference.getConnections()).contains(connection3);
    }

    // ---------------------------------------------------------------------------------------------
    // Audio State Changed
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testOnAudioStateChanged_withExistingCall_audioStateSetOnConnection() {
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        doReturn(call).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateOutgoingConnection(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));

        assertThat(connection.getExtras().getInt(KEY_SCO_STATE)).isEqualTo(AUDIO_STATE_CONNECTED);

        mBluetoothCallingDevice.onAudioStateChange(AUDIO_STATE_DISCONNECTED, AUDIO_STATE_CONNECTED);

        assertThat(connection.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
    }

    @Test
    public void testOnAudioStateChanged_withExistingConference_audioStateSetOnConference() {
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, null);
        mBluetoothCallingDevice.onCallAdded(call1);
        mBluetoothCallingDevice.onCallAdded(call2);
        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        mBluetoothCallingDevice.onConferenceCallAdded(conferenceCall);
        conferenceCall.addCall(call1);
        conferenceCall.addCall(call2);
        mBluetoothCallingDevice.onCallChanged(call1);
        mBluetoothCallingDevice.onCallChanged(call2);
        mBluetoothCallingDevice.onConferenceCallChanged(conferenceCall);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();

        assertThat(conference).isNotNull();
        assertThat(conference.getExtras().getInt(KEY_SCO_STATE)).isEqualTo(AUDIO_STATE_CONNECTED);
        assertThat(connection1.getExtras().getInt(KEY_SCO_STATE)).isEqualTo(AUDIO_STATE_CONNECTED);
        assertThat(connection2.getExtras().getInt(KEY_SCO_STATE)).isEqualTo(AUDIO_STATE_CONNECTED);

        mBluetoothCallingDevice.onAudioStateChange(AUDIO_STATE_DISCONNECTED, AUDIO_STATE_CONNECTED);

        assertThat(conference.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
        assertThat(connection1.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
        assertThat(connection2.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
    }

    // ---------------------------------------------------------------------------------------------
    // Bluetooth Call Events - Add/Remove/Update
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testOnCallAdded_newCall_callExists() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call);

        verifyCallsAndConferences(List.of(call), null);
    }

    @Test
    public void testOnCallRemoved_existingCallIsTerminated_callRemoved() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call);

        verifyCallsAndConferences(List.of(call), null);

        call.setState(Call.State.TERMINATED);
        mBluetoothCallingDevice.onCallRemoved(call);

        verifyCallsAndConferences(Collections.emptyList(), null);
    }

    @Test
    public void testOnCallRemoved_unknownCall_noOp() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call1);

        verifyCallsAndConferences(List.of(call1), null);

        DirectCall call2 = createCall(1, Call.State.TERMINATED, TEST_NUMBER_2, null);
        mBluetoothCallingDevice.onCallRemoved(call2);

        verifyCallsAndConferences(List.of(call1), null);
    }

    @Test
    public void testOnCallChanged_existingCall_callStateUpdated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call);

        verifyCallsAndConferences(List.of(call), null);

        call.setState(Call.State.HELD);
        mBluetoothCallingDevice.onCallChanged(call);

        verifyCallsAndConferences(List.of(call), null);
    }

    @Test
    public void testOnCallChanged_unknownCall_treatsAsAdded() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call1);

        verifyCallsAndConferences(List.of(call1), null);

        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        mBluetoothCallingDevice.onCallChanged(call2);

        verifyCallsAndConferences(List.of(call1, call2), null);
    }

    @Test
    public void testOnCallChanged_conferenceOfOneMadeBeforeAddingConference_conferenceNotCreated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call);
        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateUnknownConnection(call.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection);

        verifyCallsAndConferences(List.of(call), null);

        // Create conference and attach it to the child, but don't notify about the new conference
        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        conference.addCall(call);
        mBluetoothCallingDevice.onCallChanged(call);

        // Verify that our internal state *knowns* about the conference, but that it never got
        // propagated to Telecom. We should await an onConferenceCallAdded before doing so.
        verify(mConnServ, never()).addConference(any());
        assertThat(mBluetoothCallingDevice.getConference()).isNull();
        assertThat(connection.getCall().getParent()).isEqualTo(conference);
        assertThat(connection.getConference()).isNull();
    }

    @Test
    public void testOnCallChanged_establishesConferenceOfTwo_conferenceCreated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call1);
        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection1);

        verifyCallsAndConferences(List.of(call1), null);

        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        mBluetoothCallingDevice.onConferenceCallAdded(conference);
        conference.addCall(call1);
        mBluetoothCallingDevice.onCallChanged(call1);
        mBluetoothCallingDevice.onConferenceCallChanged(conference);

        verifyCallsAndConferences(List.of(call1), conference);

        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        mBluetoothCallingDevice.onCallAdded(call2);
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        verifyCallsAndConferences(List.of(call1, call2), conference);

        conference.addCall(call2);
        mBluetoothCallingDevice.onCallChanged(call2);
        mBluetoothCallingDevice.onConferenceCallChanged(conference);

        verifyCallsAndConferences(List.of(call1, call2), conference);
    }

    @Test
    public void testOnCallChanged_establishesConferenceOfMany_conferenceCreated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList(), Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        mBluetoothCallingDevice.onCallAdded(call1);
        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection1);

        verifyCallsAndConferences(List.of(call1), null);

        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        mBluetoothCallingDevice.onConferenceCallAdded(conference);
        conference.addCall(call1);
        mBluetoothCallingDevice.onCallChanged(call1);
        mBluetoothCallingDevice.onConferenceCallChanged(conference);

        verifyCallsAndConferences(List.of(call1), conference);

        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, null);
        mBluetoothCallingDevice.onCallAdded(call2);
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        verifyCallsAndConferences(List.of(call1, call2), conference);

        conference.addCall(call2);
        mBluetoothCallingDevice.onCallChanged(call2);
        mBluetoothCallingDevice.onConferenceCallChanged(conference);

        verifyCallsAndConferences(List.of(call1, call2), conference);

        DirectCall call3 = createCall(2, Call.State.HELD, TEST_NUMBER_3, null);
        mBluetoothCallingDevice.onCallAdded(call3);
        BluetoothConnection connection3 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call3.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection3);

        verifyCallsAndConferences(List.of(call1, call2, call3), conference);

        conference.addCall(call3);
        mBluetoothCallingDevice.onCallChanged(call3);
        mBluetoothCallingDevice.onConferenceCallChanged(conference);

        verifyCallsAndConferences(List.of(call1, call2, call3), conference);
    }

    @Test
    public void testOnConferenceCallAdded_noMembersAssociated_noConferenceCreated() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, null);
        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        conference.addCall(call1);
        conference.addCall(call2);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2), List.of(conference));

        // Create, but don't associate the members with Telecom
        mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        verify(mConnServ, never()).addConference(any());
        verifyCallsAndConferences(List.of(call1, call2), conference);
    }

    @Test
    public void testOnConferenceCallAdded_someMembersAssociated_conferenceCreated() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, null);
        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        conference.addCall(call1);
        conference.addCall(call2);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2), List.of(conference));

        // Create, but only associate one of the members with Telecom
        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection1);

        // Local call and conference objects should exist, but conference and connections should
        // only be linked for associated members
        verifyCallsAndConferences(List.of(call1, call2), conference);
    }

    // ---------------------------------------------------------------------------------------------
    // Other/Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testToString_withCallsAndConference_isNotNullAndDoesNotCrash() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, null);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, null);
        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        conference.addCall(call1);
        conference.addCall(call2);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2), List.of(conference));

        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        verifyCallsAndConferences(List.of(call1, call2), conference);

        assertThat(mBluetoothCallingDevice.toString()).isNotNull();
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private void initialize(
            int audioState, List<DirectCall> calls, List<ConferenceCall> conferences) {
        doReturn(audioState).when(mMockServiceInterface).getAudioState(mDevice);
        doReturn(calls).when(mMockServiceInterface).getCurrentCalls(mDevice);
        doReturn(conferences).when(mMockServiceInterface).getCurrentConferenceCalls(mDevice);

        mBluetoothCallingDevice =
                new BluetoothCallingDevice(mDevice, mConnServ, mMockServiceInterface);

        // verify device state
        assertThat(mBluetoothCallingDevice.getDevice()).isEqualTo(mDevice);

        // Verify Audio State
        assertThat(mBluetoothCallingDevice.getAudioState()).isEqualTo(audioState);

        // Verify Phone Account Registration
        int capabilities =
                PhoneAccount.CAPABILITY_CALL_PROVIDER
                        | PhoneAccount.CAPABILITY_PLACE_EMERGENCY_CALLS;
        ArgumentCaptor<PhoneAccount> accountCaptor = ArgumentCaptor.forClass(PhoneAccount.class);
        verify(mTelecomManager).registerPhoneAccount(accountCaptor.capture());
        mPhoneAccount = accountCaptor.getValue();
        assertThat(mPhoneAccount).isNotNull();
        assertThat(mPhoneAccount.getCapabilities()).isEqualTo(capabilities);

        PhoneAccountHandle handle = mPhoneAccount.getAccountHandle();
        verify(mTelecomManager).enablePhoneAccount(handle, true);

        // Verify request for call association and Connection creation
        InOrder telecomInOrder = inOrder(mTelecomManager);
        for (DirectCall call : calls) {
            BluetoothConnection connection = mBluetoothCallingDevice.getCalls().get(call.getUuid());
            assertThat(connection).isNotNull();
            assertThat(connection.getCall()).isEqualTo(call);

            if (call.getState() == Call.State.INCOMING || call.getState() == Call.State.WAITING) {
                telecomInOrder
                        .verify(mTelecomManager)
                        .addNewIncomingCall(
                                eq(mPhoneAccount.getAccountHandle()),
                                argThat(
                                        (a) -> {
                                            if (a == null) {
                                                return false;
                                            }
                                            ParcelUuid uuid =
                                                    a.getParcelable(
                                                            TelecomManager
                                                                    .EXTRA_INCOMING_CALL_EXTRAS);
                                            if (uuid == null) {
                                                return false;
                                            }
                                            return call.getUuid().equals(uuid.getUuid());
                                        }));
            } else {
                telecomInOrder
                        .verify(mTelecomManager)
                        .addNewUnknownCall(
                                eq(mPhoneAccount.getAccountHandle()),
                                argThat(
                                        (a) -> {
                                            if (a == null) {
                                                return false;
                                            }
                                            ParcelUuid uuid =
                                                    a.getParcelable(
                                                            TelecomManager
                                                                    .EXTRA_OUTGOING_CALL_EXTRAS);
                                            if (uuid == null) {
                                                return false;
                                            }
                                            return call.getUuid().equals(uuid.getUuid());
                                        }));
            }
        }

        // Regardless of the conference state, we should not add the conference until after the
        // children are associated with Telecom, particularly due to lifecycle issues.
        verify(mConnServ, never()).addConference(any());
    }

    private DirectCall createCall(
            int protocolId, Call.State state, String uri, ConferenceCall parent) {
        DirectCall call = new TestDirectCall(mDevice, protocolId);
        call.setState(state);
        call.setUri(uri);
        call.setParent(parent);
        call.setFeature(Call.Feature.IN_BAND_RING, true);
        return call;
    }

    private void verifyCallsAndConferences(
            List<DirectCall> expectedCalls, ConferenceCall expectedConference) {
        assertThat(mBluetoothCallingDevice.getCalls()).isNotNull();
        assertThat(mBluetoothCallingDevice.getCalls().size()).isEqualTo(expectedCalls.size());

        // Does each call have a connection. If the call has a parent, do we have a conference? If
        // we do, does the connection's call's parent match the expected conference? Does the
        // conference have the connection;s call as a child? If all is good and the connection is
        // associated, then note it for inclusion in the Telecom Conference object's children
        List<BluetoothConnection> associatedMembers = new ArrayList<>();
        for (DirectCall call : expectedCalls) {
            BluetoothConnection connection = mBluetoothCallingDevice.getCalls().get(call.getUuid());
            assertThat(connection).isNotNull();
            assertThat(connection.getCall()).isEqualTo(call);
            if (connection.inConference()) {
                assertThat(expectedConference).isNotNull();
                assertThat(connection.getCall().getParent()).isEqualTo(expectedConference);
                assertThat(expectedConference.getConferencedCalls()).contains(connection.getCall());
                if (connection.isAssociated()) {
                    associatedMembers.add(connection);
                    assertThat(connection.getConference())
                            .isEqualTo(mBluetoothCallingDevice.getConference());
                } else {
                    assertThat(connection.getConference()).isNull();
                }
            }
        }

        // If we have a conference call, do we have a Telecom Conference created? Does that object's
        // conference call match the expected conference call? Are all our conference call's
        // children present as connections? Are all associated members children of the Telecom
        // Conference? If we have no expected conference, we should have no associated conference
        // members
        if (expectedConference != null) {
            BluetoothConference conference = mBluetoothCallingDevice.getConference();
            assertThat(conference).isNotNull();
            ConferenceCall currentConference = conference.getConferenceCall();
            assertThat(currentConference).isEqualTo(expectedConference);

            for (Call child : expectedConference.getConferencedCalls()) {
                BluetoothConnection connection =
                        mBluetoothCallingDevice.getCalls().get(child.getUuid());
                assertThat(connection).isNotNull();
                assertThat(connection.getCall().getParent()).isEqualTo(expectedConference);
            }

            if (associatedMembers.isEmpty()) {
                assertThat(conference.getConnections()).isEmpty();
            } else {
                assertThat(conference.isAssociated()).isTrue();
                assertThat(conference.getConnections().size()).isEqualTo(associatedMembers.size());
                for (BluetoothConnection member : associatedMembers) {
                    assertThat(conference.getConnections()).contains(member);
                }
            }
        } else {
            assertThat(associatedMembers).isEmpty();
        }
    }

    private static class TestDirectCall extends DirectCall {
        TestDirectCall(BluetoothDevice device, int protocolId) {
            super(device, protocolId);
        }
    }

    private static class TestConferenceCall extends ConferenceCall {
        TestConferenceCall(BluetoothDevice device, int protocolId) {
            super(device, protocolId);
        }
    }
}
