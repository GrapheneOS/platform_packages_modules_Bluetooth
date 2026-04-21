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

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.net.Uri;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.TelecomManager;

import androidx.test.filters.MediumTest;

import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;

import java.util.Set;

/** Test cases for {@link BluetoothConnection}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BluetoothConnectionTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private HeadsetClientServiceInterface mMockServiceInterface;
    @Mock private Context mContext;
    @Mock private HfpClientConnectionService mHfpClientConnectionService;

    private static final String EVENT_SCO_CONNECT = "com.android.bluetooth.hfpclient.SCO_CONNECT";
    private static final String EVENT_SCO_DISCONNECT =
            "com.android.bluetooth.hfpclient.SCO_DISCONNECT";
    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "444-555-6666";

    private final BluetoothDevice mDevice = getTestDevice(33);

    private BluetoothConnection mBluetoothConnection;
    private HfpClientCall mCall;

    @Before
    public void setUp() {
        mCall =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HfpClientCall.CALL_STATE_ACTIVE,
                        TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ true);
    }

    @Test
    public void constructorWithCall() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        assertThat(mBluetoothConnection.getCall()).isEqualTo(mCall);
        assertThat(mBluetoothConnection.getDevice()).isEqualTo(mDevice);
        assertThat(mBluetoothConnection.getUUID()).isEqualTo(mCall.getUUID());
        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_ACTIVE);
        assertThat(mBluetoothConnection.getAudioModeIsVoip()).isFalse();
        assertThat(mBluetoothConnection.getAddress())
                .isEqualTo(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));
        assertThat(mBluetoothConnection.getAddressPresentation())
                .isEqualTo(TelecomManager.PRESENTATION_ALLOWED);
        assertThat(mBluetoothConnection.getConnectionCapabilities())
                .isEqualTo(
                        Connection.CAPABILITY_SUPPORT_HOLD
                                | Connection.CAPABILITY_MUTE
                                | Connection.CAPABILITY_SEPARATE_FROM_CONFERENCE
                                | Connection.CAPABILITY_DISCONNECT_FROM_CONFERENCE
                                | Connection.CAPABILITY_HOLD);
    }

    @Test
    public void constructorWithNumber() {
        doReturn(mCall).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);

        mBluetoothConnection = initiateBluetoothConnectionWithNumber().build();

        assertThat(mBluetoothConnection.getCall()).isEqualTo(mCall);
        assertThat(mBluetoothConnection.getDevice()).isEqualTo(mDevice);
        assertThat(mBluetoothConnection.getUUID()).isEqualTo(mCall.getUUID());
        assertThat(mBluetoothConnection.getExtras()).isNull();
        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
        assertThat(mBluetoothConnection.getAudioModeIsVoip()).isFalse();
        assertThat(mBluetoothConnection.getAddress())
                .isEqualTo(
                        Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));
        assertThat(mBluetoothConnection.getAddressPresentation())
                .isEqualTo(TelecomManager.PRESENTATION_ALLOWED);
        assertThat(mBluetoothConnection.getConnectionCapabilities())
                .isEqualTo(
                        Connection.CAPABILITY_SUPPORT_HOLD
                                | Connection.CAPABILITY_MUTE
                                | Connection.CAPABILITY_SEPARATE_FROM_CONFERENCE
                                | Connection.CAPABILITY_DISCONNECT_FROM_CONFERENCE);
    }

    /*
     * Two connections with the same number should be treated as a different connections.
     */
    @Test
    public void bluetoothConnectionsWithSamePhoneNumberAreNotEqual() {
        BluetoothConnection firstConnection =
                createBluetoothConnectionWithExistingCall()
                        .setCall(
                                new HfpClientCall(
                                        mDevice,
                                        /* id= */ 0,
                                        HfpClientCall.CALL_STATE_ACTIVE,
                                        TEST_NUMBER,
                                        /* multiParty= */ false,
                                        /* outgoing= */ false,
                                        /* inBandRing= */ true))
                        .build();

        // Create a second call from the same device with the same number.
        BluetoothConnection secondConnection =
                createBluetoothConnectionWithExistingCall()
                        .setCall(
                                new HfpClientCall(
                                        mDevice,
                                        /* id= */ 0,
                                        HfpClientCall.CALL_STATE_ACTIVE,
                                        TEST_NUMBER,
                                        /* multiParty= */ false,
                                        /* outgoing= */ false,
                                        /* inBandRing= */ true))
                        .build();

        assertThat(firstConnection.getUUID()).isNotEqualTo(secondConnection.getUUID());
        assertThat(firstConnection).isNotEqualTo(secondConnection);
    }

    @Test
    public void multiPartyCallOnAddedNotDisconnected_isInConference() {
        mBluetoothConnection =
                createBluetoothConnectionWithExistingCall()
                        .setCall(
                                new HfpClientCall(
                                        mDevice,
                                        /* id= */ 0,
                                        HfpClientCall.CALL_STATE_ACTIVE,
                                        "444-555-6666",
                                        /* multiParty= */ true,
                                        /* outgoing= */ false,
                                        /* inBandRing= */ true))
                        .build();
        mBluetoothConnection.onAdded();

        assertThat(mBluetoothConnection.inConference()).isTrue();
    }

    @Test
    public void singlePartyCallOnAddedNotDisconnected_notInConference() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.onAdded();

        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void multiPartyCallNotAddedNotDisconnected_notInConference() {
        mBluetoothConnection =
                createBluetoothConnectionWithExistingCall()
                        .setCall(
                                new HfpClientCall(
                                        mDevice,
                                        /* id= */ 0,
                                        HfpClientCall.CALL_STATE_ACTIVE,
                                        "444-555-6666",
                                        /* multiParty= */ true,
                                        /* outgoing= */ false,
                                        /* inBandRing= */ true))
                        .build();

        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void multiPartyCallOnAddedDisconnected_notInConference() {
        mBluetoothConnection =
                createBluetoothConnectionWithExistingCall()
                        .setCall(
                                new HfpClientCall(
                                        mDevice,
                                        /* id= */ 0,
                                        HfpClientCall.CALL_STATE_ACTIVE,
                                        "444-555-6666",
                                        /* multiParty= */ true,
                                        /* outgoing= */ false,
                                        /* inBandRing= */ true))
                        .build();
        mBluetoothConnection.onAdded();
        mBluetoothConnection.setDisconnected(new DisconnectCause(DisconnectCause.LOCAL));

        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void enterPrivateMode() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.enterPrivateMode();
        verify(mMockServiceInterface).enterPrivateMode(mDevice, mCall.getId());
        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_ACTIVE);
    }

    @Test
    public void updateCall() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        assertThat(mBluetoothConnection.getCall()).isEqualTo(mCall);

        HfpClientCall newCall =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HfpClientCall.CALL_STATE_ACTIVE,
                        TEST_NUMBER_2,
                        /* multiParty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ true);
        mBluetoothConnection.updateCall(newCall);

        assertThat(mBluetoothConnection.getCall()).isEqualTo(newCall);
    }

    @Test
    public void handleCallChanged_active() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_ACTIVE);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_ACTIVE);
    }

    @Test
    public void handleCallChanged_activeConference() {
        mBluetoothConnection = spy(createBluetoothConnectionWithExistingCall().build());
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_ACTIVE);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference).setActive();
    }

    @Test
    public void handleCallChanged_heldByResponseAndHold() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_HOLDING);
    }

    @Test
    public void handleCallChanged_heldByResponseAndHoldConference() {
        mBluetoothConnection = spy(createBluetoothConnectionWithExistingCall().build());
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();

        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference).setOnHold();
    }

    @Test
    public void handleCallChanged_held() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_HELD);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_HOLDING);
    }

    @Test
    public void handleCallChanged_heldConference() {
        mBluetoothConnection = spy(createBluetoothConnectionWithExistingCall().build());
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();

        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_HELD);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference).setOnHold();
    }

    @Test
    public void handleCallChanged_dialing() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_DIALING);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
    }

    @Test
    public void handleCallChanged_alerting() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_ALERTING);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
    }

    @Test
    public void handleCallChanged_incoming() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_INCOMING);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_RINGING);
    }

    @Test
    public void handleCallChanged_waiting() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_WAITING);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_RINGING);
    }

    @Test
    public void handleCallChanged_terminated_missedDisconnect() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        // Allow previous call state to be set to CALL_STATE_WAITING
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_WAITING);
        mBluetoothConnection.handleCallChanged();

        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_TERMINATED);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.MISSED));
    }

    @Test
    public void handleCallChanged_terminated_localDisconnect() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        // Set local disconnect variable to true
        mBluetoothConnection.onDisconnect();

        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_TERMINATED);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.LOCAL));
    }

    @Test
    public void handleCallChanged_terminated_remoteDisconnect() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.getCall().setState(HfpClientCall.CALL_STATE_TERMINATED);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.REMOTE));
    }

    @Test
    public void close_disconnectsAndSetsCallToNull() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.close(DisconnectCause.ERROR);

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.ERROR));
        assertThat(mBluetoothConnection.getCall()).isNull();
    }

    @Test
    public void onPlayDtmfTone() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.onPlayDtmfTone('a');

        verify(mMockServiceInterface).sendDTMF(mDevice, (byte) 'a');
    }

    @Test
    public void onDisconnect_disconnects() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.onDisconnect();

        verify(mMockServiceInterface).terminateCall(mDevice, mCall);
        assertThat(mBluetoothConnection.isClosing()).isTrue();
    }

    @Test
    public void onAbort_disconnects() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.onAbort();

        verify(mMockServiceInterface).terminateCall(mDevice, mCall);
        assertThat(mBluetoothConnection.isClosing()).isTrue();
    }

    @Test
    public void onHold() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.onHold();

        verify(mMockServiceInterface).holdCall(mDevice);
    }

    @Test
    public void onUnhold_connectionServiceHasOneConnection_acceptsHeldCall() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        doReturn(Set.of(mBluetoothConnection))
                .when(mHfpClientConnectionService)
                .getAllConnections();

        mBluetoothConnection.onUnhold();

        verify(mMockServiceInterface)
                .acceptCall(mDevice, HeadsetClientServiceInterface.CALL_ACCEPT_HOLD);
    }

    @Test
    public void onUnhold_connectionServiceHasMultipleConnections_doesNotAcceptHeldCall() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        BluetoothConnection secondConnection =
                createBluetoothConnectionWithExistingCall()
                        .setCall(
                                new HfpClientCall(
                                        mDevice,
                                        /* id= */ 0,
                                        HfpClientCall.CALL_STATE_ACTIVE,
                                        "444-555-6666",
                                        /* multiParty= */ false,
                                        /* outgoing= */ false,
                                        /* inBandRing= */ true))
                        .build();
        doReturn(Set.of(mBluetoothConnection, secondConnection))
                .when(mHfpClientConnectionService)
                .getAllConnections();

        mBluetoothConnection.onUnhold();

        verify(mMockServiceInterface, never())
                .acceptCall(mDevice, HeadsetClientServiceInterface.CALL_ACCEPT_HOLD);
    }

    @Test
    public void onAnswer() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.onAnswer();

        verify(mMockServiceInterface)
                .acceptCall(mDevice, HeadsetClientServiceInterface.CALL_ACCEPT_NONE);
    }

    @Test
    public void onReject() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();

        mBluetoothConnection.onReject();

        verify(mMockServiceInterface).rejectCall(mDevice);
    }

    @Test
    public void onCallEvent_scoConnect() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.onCallEvent(EVENT_SCO_CONNECT, /* extras= */ null);

        verify(mMockServiceInterface).connectAudio(mDevice);
    }

    @Test
    public void onCallEvent_scoDisconnect() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.onCallEvent(EVENT_SCO_DISCONNECT, /* extras= */ null);

        verify(mMockServiceInterface).disconnectAudio(mDevice);
    }

    @Test
    public void onCallEvent_unhandledAction() {
        mBluetoothConnection = createBluetoothConnectionWithExistingCall().build();
        mBluetoothConnection.onCallEvent("UNHANDLED_ACTION", /* extras= */ null);

        verify(mMockServiceInterface, never()).connectAudio(mDevice);
        verify(mMockServiceInterface, never()).disconnectAudio(mDevice);
    }

    private BluetoothConnectionBuilderFromExistingCall createBluetoothConnectionWithExistingCall() {
        return new BluetoothConnectionBuilderFromExistingCall();
    }

    private BluetoothConnectionBuilderWithNumber initiateBluetoothConnectionWithNumber() {
        return new BluetoothConnectionBuilderWithNumber();
    }

    public abstract class BluetoothConnectionBuilder {
        protected Context mContext = BluetoothConnectionTest.this.mContext;
        protected BluetoothDevice mDevice = BluetoothConnectionTest.this.mDevice;
        protected HeadsetClientServiceInterface mServiceInterface =
                BluetoothConnectionTest.this.mMockServiceInterface;

        public BluetoothConnectionBuilder setBluetoothHeadsetClient(
                HeadsetClientServiceInterface serviceInterface) {
            mServiceInterface = serviceInterface;
            return this;
        }

        public abstract BluetoothConnection build();
    }

    public class BluetoothConnectionBuilderFromExistingCall extends BluetoothConnectionBuilder {
        private HfpClientCall mCall = BluetoothConnectionTest.this.mCall;

        public BluetoothConnectionBuilder setCall(HfpClientCall call) {
            mCall = call;
            return this;
        }

        @Override
        public BluetoothConnection build() {
            return new BluetoothConnection(
                    mDevice, mCall, mHfpClientConnectionService, mMockServiceInterface);
        }
    }

    public class BluetoothConnectionBuilderWithNumber extends BluetoothConnectionBuilder {
        private String mNumber = TEST_NUMBER;

        public BluetoothConnectionBuilder setNumber(String number) {
            mNumber = number;
            return this;
        }

        @Override
        public BluetoothConnection build() {
            return new BluetoothConnection(
                    mDevice,
                    Uri.parse(mNumber),
                    mHfpClientConnectionService,
                    mMockServiceInterface);
        }
    }
}
