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
import java.util.UUID;

/** Test cases for {@link BluetoothConnection}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BluetoothConnectionTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private HfpClientCall mCall;
    @Mock private HfpClientCall mCall2;
    @Mock private HfpClientConnectionService mHfpClientConnectionService;

    private static final String EVENT_SCO_CONNECT = "com.android.bluetooth.hfpclient.SCO_CONNECT";
    private static final String EVENT_SCO_DISCONNECT =
            "com.android.bluetooth.hfpclient.SCO_DISCONNECT";
    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "444-555-6666";

    private final BluetoothDevice mDevice = getTestDevice(33);

    private BluetoothConnection mBluetoothConnection;

    @Before
    public void setUp() {
        UUID uuid1 = UUID.randomUUID();
        doReturn(mDevice).when(mCall).getDevice();
        doReturn(uuid1).when(mCall).getUuid();
        doReturn(/* id= */ 0).when(mCall).getId();
        doReturn(HfpClientCall.State.ACTIVE).when(mCall).getState();
        doReturn(TEST_NUMBER).when(mCall).getNumber();
        doReturn(/* multiparty= */ false).when(mCall).isMultiparty();
        doReturn(/* outgoing= */ false).when(mCall).isOutgoing();
        doReturn(/* inBandRing= */ true).when(mCall).isInBandRing();

        UUID uuid2 = UUID.randomUUID();
        doReturn(mDevice).when(mCall2).getDevice();
        doReturn(uuid2).when(mCall2).getUuid();
        doReturn(/* id= */ 1).when(mCall2).getId();
        doReturn(HfpClientCall.State.ACTIVE).when(mCall2).getState();
        doReturn(TEST_NUMBER_2).when(mCall2).getNumber();
        doReturn(/* multiparty= */ false).when(mCall2).isMultiparty();
        doReturn(/* outgoing= */ false).when(mCall2).isOutgoing();
        doReturn(/* inBandRing= */ true).when(mCall2).isInBandRing();
    }

    @Test
    public void constructorWithCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        assertThat(mBluetoothConnection.getCall()).isEqualTo(mCall);
        assertThat(mBluetoothConnection.getDevice()).isEqualTo(mDevice);
        assertThat(mBluetoothConnection.getUUID()).isEqualTo(mCall.getUuid());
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

    /*
     * Two connections with the same number should be treated as a different connections.
     */
    @Test
    public void bluetoothConnectionsWithSamePhoneNumberAreNotEqual() {
        doReturn(TEST_NUMBER).when(mCall2).getNumber();

        BluetoothConnection firstConnection =
                new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        BluetoothConnection secondConnection =
                new BluetoothConnection(mDevice, mCall2, mHfpClientConnectionService);

        assertThat(firstConnection.getUUID()).isNotEqualTo(secondConnection.getUUID());
        assertThat(firstConnection).isNotEqualTo(secondConnection);
    }

    @Test
    public void multipartyCallOnAddedNotDisconnected_isInConference() {
        doReturn(true).when(mCall).isMultiparty();
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onAdded();

        assertThat(mBluetoothConnection.inConference()).isTrue();
    }

    @Test
    public void singlePartyCallOnAddedNotDisconnected_notInConference() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        mBluetoothConnection.onAdded();

        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void multipartyCallNotAddedNotDisconnected_notInConference() {
        doReturn(true).when(mCall).isMultiparty();
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void multipartyCallOnAddedDisconnected_notInConference() {
        doReturn(true).when(mCall).isMultiparty();
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onAdded();
        mBluetoothConnection.setDisconnected(new DisconnectCause(DisconnectCause.LOCAL));

        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void updateCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        assertThat(mBluetoothConnection.getCall()).isEqualTo(mCall);

        HfpClientCall update = mock(HfpClientCall.class);
        doReturn(mDevice).when(update).getDevice();
        doReturn(UUID.randomUUID()).when(update).getUuid();
        doReturn(0).when(update).getId();
        doReturn(HfpClientCall.State.HELD).when(update).getState(); // State changes
        doReturn(TEST_NUMBER).when(update).getNumber();
        doReturn(false).when(update).isMultiparty();
        doReturn(false).when(update).isOutgoing();
        doReturn(true).when(update).isInBandRing();

        mBluetoothConnection.updateCall(update);

        assertThat(mBluetoothConnection.getCall()).isEqualTo(update);
    }

    @Test
    public void handleCallChanged_active() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.ACTIVE).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_ACTIVE);
    }

    @Test
    public void handleCallChanged_activeConference() {
        mBluetoothConnection =
                spy(new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService));
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();
        doReturn(HfpClientCall.State.ACTIVE).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference).setActive();
    }

    @Test
    public void handleCallChanged_heldByResponseAndHold() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.HELD_BY_RESPONSE_AND_HOLD).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_HOLDING);
    }

    @Test
    public void handleCallChanged_heldByResponseAndHoldConference() {
        mBluetoothConnection =
                spy(new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService));
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();

        doReturn(HfpClientCall.State.HELD_BY_RESPONSE_AND_HOLD).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference).setOnHold();
    }

    @Test
    public void handleCallChanged_held() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.HELD).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_HOLDING);
    }

    @Test
    public void handleCallChanged_heldConference() {
        mBluetoothConnection =
                spy(new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService));
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();

        doReturn(HfpClientCall.State.HELD).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference).setOnHold();
    }

    @Test
    public void handleCallChanged_dialing() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.DIALING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
    }

    @Test
    public void handleCallChanged_alerting() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.ALERTING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
    }

    @Test
    public void handleCallChanged_incoming() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.INCOMING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_RINGING);
    }

    @Test
    public void handleCallChanged_waiting() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.WAITING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_RINGING);
    }

    @Test
    public void handleCallChanged_terminated_missedDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        // Allow previous call state to be set to CALL_STATE_WAITING
        doReturn(HfpClientCall.State.WAITING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        doReturn(HfpClientCall.State.TERMINATED).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.MISSED));
    }

    @Test
    public void handleCallChanged_terminated_localDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        // Set local disconnect variable to true
        mBluetoothConnection.onDisconnect();

        doReturn(HfpClientCall.State.TERMINATED).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.LOCAL));
    }

    @Test
    public void handleCallChanged_terminated_remoteDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(HfpClientCall.State.TERMINATED).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.REMOTE));
    }

    @Test
    public void close_disconnectsAndSetsCallToNull() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.close(DisconnectCause.ERROR);

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.ERROR));
        assertThat(mBluetoothConnection.getCall()).isNull();
    }

    @Test
    public void onPlayDtmfTone() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onPlayDtmfTone('a');

        verify(mCall).sendDtmf((byte) 'a');
    }

    @Test
    public void onDisconnect_disconnects() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onDisconnect();

        verify(mCall).terminate();
        assertThat(mBluetoothConnection.isClosing()).isTrue();
    }

    @Test
    public void onAbort_disconnects() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onAbort();

        verify(mCall).terminate();
        assertThat(mBluetoothConnection.isClosing()).isTrue();
    }

    @Test
    public void onHold() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onHold();

        verify(mCall).hold();
    }

    @Test
    public void onUnhold_connectionServiceHasOneConnection_acceptsHeldCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        doReturn(Set.of(mBluetoothConnection))
                .when(mHfpClientConnectionService)
                .getAllConnections();

        mBluetoothConnection.onUnhold();

        verify(mCall).unhold();
    }

    @Test
    public void onUnhold_connectionServiceHasMultipleConnections_doesNotAcceptHeldCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        BluetoothConnection secondConnection =
                new BluetoothConnection(mDevice, mCall2, mHfpClientConnectionService);

        doReturn(Set.of(mBluetoothConnection, secondConnection))
                .when(mHfpClientConnectionService)
                .getAllConnections();

        mBluetoothConnection.onUnhold();

        verify(mCall, never()).unhold();
    }

    @Test
    public void onAnswer() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onAnswer();

        verify(mCall).accept();
    }

    @Test
    public void onReject() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);

        mBluetoothConnection.onReject();

        verify(mCall).reject();
    }

    @Test
    public void onCallEvent_scoConnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        mBluetoothConnection.onCallEvent(EVENT_SCO_CONNECT, /* extras= */ null);

        verify(mCall).requestAudioRoute(HfpClientCall.AudioRoute.LOCAL);
    }

    @Test
    public void onCallEvent_scoDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        mBluetoothConnection.onCallEvent(EVENT_SCO_DISCONNECT, /* extras= */ null);

        verify(mCall).requestAudioRoute(HfpClientCall.AudioRoute.REMOTE);
    }

    @Test
    public void onCallEvent_unhandledAction() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mHfpClientConnectionService);
        mBluetoothConnection.onCallEvent("UNHANDLED_ACTION", /* extras= */ null);

        verify(mCall, never()).requestAudioRoute(HfpClientCall.AudioRoute.LOCAL);
        verify(mCall, never()).requestAudioRoute(HfpClientCall.AudioRoute.REMOTE);
    }
}
