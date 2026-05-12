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
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.net.Uri;
import android.os.ParcelUuid;
import android.telecom.Conference;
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
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList());
    }

    @Test
    public void testConstructor_existingDirectCalls_phoneAccountCreatedAudioRouteSet() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        initialize(AUDIO_STATE_CONNECTED, List.of(call1, call2));
    }

    @Test
    public void testConstructor_existingConferenceCall_phoneAccountCreatedAudioRouteSet() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, true);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, true);
        initialize(AUDIO_STATE_CONNECTED, List.of(call1, call2));
    }

    // ---------------------------------------------------------------------------------------------
    // Cleanup
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testCleanup_noCallsOrConference_unregistersAccount() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        mBluetoothCallingDevice.cleanup();

        verify(mTelecomManager).unregisterPhoneAccount(mPhoneAccount.getAccountHandle());
        assertThat(mBluetoothCallingDevice.getConference()).isNull();
        assertThat(mBluetoothCallingDevice.getCalls()).isEmpty();
    }

    @Test
    public void testCleanup_withActiveCalls_disconnectsCallsAndUnregistersAccount() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2));

        mBluetoothCallingDevice.cleanup();

        verify(mTelecomManager).unregisterPhoneAccount(mPhoneAccount.getAccountHandle());
        assertThat(mBluetoothCallingDevice.getConference()).isNull();
        assertThat(mBluetoothCallingDevice.getCalls()).isEmpty();
    }

    @Test
    public void testCleanup_withActiveCallsAndConference_destroysConferenceAndUnregistersAccount() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, true);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, true);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2));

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
        DirectCall call = createCall(0, Call.State.INCOMING, TEST_NUMBER, false);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call));

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateIncomingConnection(call.getUuid());

        assertThat(connection).isNotNull();
        assertThat(connection.getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void testOnCreateIncomingConnection_unknownUuid_returnsNull() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());
        assertThat(mBluetoothCallingDevice.onCreateIncomingConnection(UUID.randomUUID())).isNull();
    }

    // Outgoing

    @Test
    public void testOnCreateOutgoingConnection_dialSucceeds_returnsConnection() {
        DirectCall call = createCall(0, Call.State.DIALING, TEST_NUMBER, false);
        doReturn(call).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateOutgoingConnection(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));

        assertThat(connection).isNotNull();
        assertThat(connection.getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void testOnCreateOutgoingConnection_dialFails_returnsNull() {
        doReturn(null).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateOutgoingConnection(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));

        assertThat(connection).isNull();
    }

    // Unknown

    @Test
    public void testOnCreateUnknownConnection_existingUuid_returnsConnection() {
        DirectCall call = createCall(0, Call.State.INCOMING, TEST_NUMBER, false);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call));

        mBluetoothCallingDevice.onCallAdded(call);

        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateUnknownConnection(call.getUuid());

        assertThat(connection).isNotNull();
        assertThat(connection.getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void testOnCreateUnknownConnection_unknownUuid_returnsNull() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());
        assertThat(mBluetoothCallingDevice.onCreateUnknownConnection(UUID.randomUUID())).isNull();
    }

    // ---------------------------------------------------------------------------------------------
    // Conference Requests
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testOnConference_noExistingConference_conferenceCreated() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2));

        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        mBluetoothCallingDevice.onConference(connection1, connection2);
        verify(mMockServiceInterface).conference(mDevice, call1, call2);

        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        call1.setParent(conferenceCall);
        mBluetoothCallingDevice.onCallChanged(call1);
        call2.setParent(conferenceCall);
        mBluetoothCallingDevice.onCallChanged(call2);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();
        assertThat(conference).isNotNull();

        mBluetoothCallingDevice.onConferenceAssociated(conference);

        assertThat(conference.getConnections()).contains(connection1);
        assertThat(conference.getConnections()).contains(connection2);
    }

    @Test
    public void testOnConference_existingConference_connectionsAddedToConference() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2));

        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        mBluetoothCallingDevice.onConference(connection1, connection2);
        verify(mMockServiceInterface).conference(mDevice, call1, call2);

        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        call1.setParent(conferenceCall);
        mBluetoothCallingDevice.onCallChanged(call1);
        call2.setParent(conferenceCall);
        mBluetoothCallingDevice.onCallChanged(call2);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();
        assertThat(conference).isNotNull();
        mBluetoothCallingDevice.onConferenceAssociated(conference);

        assertThat(conference.getConnections()).contains(connection1);
        assertThat(conference.getConnections()).contains(connection2);

        DirectCall call3 = createCall(2, Call.State.HELD, TEST_NUMBER_3, false);
        mBluetoothCallingDevice.onCallAdded(call3);
        BluetoothConnection connection3 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call3.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection3);

        mBluetoothCallingDevice.onConference(connection2, connection3);
        verify(mMockServiceInterface).conference(mDevice, call2, call3);

        call3.setParent(conferenceCall);
        mBluetoothCallingDevice.onCallChanged(call3);

        assertThat(conference.getConnections()).contains(connection1);
        assertThat(conference.getConnections()).contains(connection2);
        assertThat(conference.getConnections()).contains(connection3);
    }

    // ---------------------------------------------------------------------------------------------
    // Audio State Changed
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testOnAudioStateChanged_withExistingCall_audioStateSetOnConnection() {
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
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
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, true);
        DirectCall call2 = createCall(1, Call.State.ACTIVE, TEST_NUMBER_2, true);
        mBluetoothCallingDevice.onCallAdded(call1);
        mBluetoothCallingDevice.onCallAdded(call2);
        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onConnectionAssociated(connection1);
        mBluetoothCallingDevice.onConnectionAssociated(connection2);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();
        mBluetoothCallingDevice.onConferenceAssociated(conference);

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
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call);

        verifyCallsAndConferences(List.of(call));
    }

    @Test
    public void testOnCallRemoved_existingCallIsTerminated_callRemoved() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call);

        verifyCallsAndConferences(List.of(call));

        call.setState(Call.State.TERMINATED);
        mBluetoothCallingDevice.onCallRemoved(call);

        verifyCallsAndConferences(Collections.emptyList());
    }

    @Test
    public void testOnCallRemoved_unknownCall_noOp() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call1);

        verifyCallsAndConferences(List.of(call1));

        DirectCall call2 = createCall(1, Call.State.TERMINATED, TEST_NUMBER_2, false);
        mBluetoothCallingDevice.onCallRemoved(call2);

        verifyCallsAndConferences(List.of(call1));
    }

    @Test
    public void testOnCallChanged_existingCall_callStateUpdated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call);

        verifyCallsAndConferences(List.of(call));

        call.setState(Call.State.HELD);
        mBluetoothCallingDevice.onCallChanged(call);

        verifyCallsAndConferences(List.of(call));
    }

    @Test
    public void testOnCallChanged_unknownCall_treatsAsAdded() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call1);

        verifyCallsAndConferences(List.of(call1));

        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        mBluetoothCallingDevice.onCallChanged(call2);

        verifyCallsAndConferences(List.of(call1, call2));
    }

    @Test
    public void testOnCallChanged_establishesConferenceOfOne_conferenceCreated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call);
        BluetoothConnection connection =
                mBluetoothCallingDevice.onCreateUnknownConnection(call.getUuid());
        mBluetoothCallingDevice.onConnectionAssociated(connection);

        verifyCallsAndConferences(List.of(call));

        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        call.setParent(conferenceCall);
        mBluetoothCallingDevice.onCallChanged(call);

        ArgumentCaptor<Conference> captor = ArgumentCaptor.forClass(Conference.class);
        verify(mConnServ).addConference(captor.capture());
        BluetoothConference conference = (BluetoothConference) captor.getValue();
        assertThat(conference).isNotNull();

        verifyCallsAndConferences(List.of(call));
    }

    @Test
    public void testOnCallChanged_establishesConferenceOfTwo_conferenceCreated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call1);
        mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());

        verifyCallsAndConferences(List.of(call1));

        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        call1.setParent(conference);
        mBluetoothCallingDevice.onCallChanged(call1);

        verifyCallsAndConferences(List.of(call1));

        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        mBluetoothCallingDevice.onCallAdded(call2);
        mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        verifyCallsAndConferences(List.of(call1, call2));

        call2.setParent(conference);
        mBluetoothCallingDevice.onCallChanged(call2);

        verifyCallsAndConferences(List.of(call1, call2));
    }

    @Test
    public void testOnCallChanged_establishesConferenceOfMany_conferenceCreated() {
        initialize(AUDIO_STATE_DISCONNECTED, Collections.emptyList());

        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        mBluetoothCallingDevice.onCallAdded(call1);
        mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());

        verifyCallsAndConferences(List.of(call1));

        ConferenceCall conference = new TestConferenceCall(mDevice, -2);
        call1.setParent(conference);
        mBluetoothCallingDevice.onCallChanged(call1);

        verifyCallsAndConferences(List.of(call1));

        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        mBluetoothCallingDevice.onCallAdded(call2);
        mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        verifyCallsAndConferences(List.of(call1, call2));

        call2.setParent(conference);
        mBluetoothCallingDevice.onCallChanged(call2);

        verifyCallsAndConferences(List.of(call1, call2));

        DirectCall call3 = createCall(2, Call.State.HELD, TEST_NUMBER_3, false);
        mBluetoothCallingDevice.onCallAdded(call3);
        mBluetoothCallingDevice.onCreateUnknownConnection(call3.getUuid());

        verifyCallsAndConferences(List.of(call1, call2, call3));

        call3.setParent(conference);
        mBluetoothCallingDevice.onCallChanged(call3);

        verifyCallsAndConferences(List.of(call1, call2, call3));
    }

    // ---------------------------------------------------------------------------------------------
    // Other/Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testToString_withCallsAndConference_isNotNullAndDoesNotCrash() {
        DirectCall call1 = createCall(0, Call.State.ACTIVE, TEST_NUMBER, false);
        DirectCall call2 = createCall(1, Call.State.HELD, TEST_NUMBER_2, false);
        initialize(AUDIO_STATE_DISCONNECTED, List.of(call1, call2));

        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onConference(connection1, connection2);

        assertThat(mBluetoothCallingDevice.toString()).isNotNull();
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private void initialize(int audioState, List<DirectCall> calls) {
        doReturn(audioState).when(mMockServiceInterface).getAudioState(mDevice);
        doReturn(calls).when(mMockServiceInterface).getCurrentCalls(mDevice);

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
    }

    private DirectCall createCall(int protocolId, Call.State state, String uri, boolean inConf) {
        DirectCall call = new TestDirectCall(mDevice, protocolId);
        call.setState(state);
        call.setUri(uri);
        if (inConf) {
            call.setParent(new TestConferenceCall(mDevice, -2));
        }
        call.setFeature(Call.Feature.IN_BAND_RING, true);
        return call;
    }

    private void verifyCallsAndConferences(List<DirectCall> expectedCalls) {
        assertThat(mBluetoothCallingDevice.getCalls()).isNotNull();
        assertThat(mBluetoothCallingDevice.getCalls().size()).isEqualTo(expectedCalls.size());

        // Does each call have a connection
        List<BluetoothConnection> conferenceMembers = new ArrayList<>();
        for (DirectCall call : expectedCalls) {
            BluetoothConnection connection = mBluetoothCallingDevice.getCalls().get(call.getUuid());
            assertThat(connection).isNotNull();
            assertThat(connection.getCall()).isEqualTo(call);
            if (connection.isAssociated() && connection.inConference()) {
                conferenceMembers.add(connection);
            }
        }

        // For calls/connections in a conference, are we setup properly?
        if (!conferenceMembers.isEmpty()) {
            BluetoothConference conference = mBluetoothCallingDevice.getConference();
            assertThat(conference).isNotNull();
            if (!conference.isAssociated()) {
                return;
            }
            for (BluetoothConnection member : conferenceMembers) {
                assertThat(conference.getConnections()).contains(member);
            }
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
