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

package com.android.bluetooth.call_audio.sink;

import static com.android.bluetooth.TestUtils.getTestDevice;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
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

    @Mock private DirectCall mCall;
    @Mock private DirectCall mCall2;
    @Mock private BluetoothCallingConnectionService mConnectionService;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "444-555-6666";

    private final BluetoothDevice mDevice = getTestDevice(33);

    private BluetoothConnection mBluetoothConnection;

    @Before
    public void setUp() {
        UUID uuid1 = UUID.randomUUID();
        doReturn(mDevice).when(mCall).getDevice();
        doReturn(uuid1).when(mCall).getUuid();
        doReturn(/* id= */ 0).when(mCall).getProtocolId();
        doReturn(Call.State.ACTIVE).when(mCall).getState();
        doReturn(TEST_NUMBER).when(mCall).getUri();
        doReturn(null).when(mCall).getParent();
        doReturn(true).when(mCall).supportsFeature(any(Call.Feature.class));
        doReturn(Call.AudioRoute.NONE).when(mCall).getAudioRoute();

        UUID uuid2 = UUID.randomUUID();
        doReturn(mDevice).when(mCall2).getDevice();
        doReturn(uuid2).when(mCall2).getUuid();
        doReturn(/* id= */ 1).when(mCall2).getProtocolId();
        doReturn(Call.State.ACTIVE).when(mCall2).getState();
        doReturn(TEST_NUMBER_2).when(mCall2).getUri();
        doReturn(null).when(mCall2).getParent();
        doReturn(true).when(mCall2).supportsFeature(any(Call.Feature.class));
        doReturn(Call.AudioRoute.NONE).when(mCall2).getAudioRoute();
    }

    @Test
    public void constructorWithCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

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
        assertAudioRoute(Call.AudioRoute.NONE);
    }

    /*
     * Two connections with the same number should be treated as a different connections.
     */
    @Test
    public void bluetoothConnectionsWithSamePhoneNumberAreNotEqual() {
        doReturn(TEST_NUMBER).when(mCall2).getUri();

        BluetoothConnection firstConnection =
                new BluetoothConnection(mDevice, mCall, mConnectionService);
        BluetoothConnection secondConnection =
                new BluetoothConnection(mDevice, mCall2, mConnectionService);

        assertThat(firstConnection.getUUID()).isNotEqualTo(secondConnection.getUUID());
        assertThat(firstConnection).isNotEqualTo(secondConnection);
    }

    @Test
    public void onAssociated_isAssociatedGoesFromFalseToTrue() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertThat(mBluetoothConnection.isAssociated()).isFalse();
        mBluetoothConnection.onAssociated();
        assertThat(mBluetoothConnection.isAssociated()).isTrue();
    }

    @Test
    public void inConference_notAMultipartyCall_isNotInConference() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void inConference_multipartyCallNotDisconnected_isInConference() {
        doReturn(mock(ConferenceCall.class)).when(mCall).getParent();
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertThat(mBluetoothConnection.inConference()).isTrue();
    }

    @Test
    public void inConference_multipartyCallIsDisconnected_isNotInConference() {
        doReturn(mock(ConferenceCall.class)).when(mCall).getParent();
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        mBluetoothConnection.setDisconnected(new DisconnectCause(DisconnectCause.LOCAL));
        assertThat(mBluetoothConnection.inConference()).isFalse();
    }

    @Test
    public void updateCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertThat(mBluetoothConnection.getCall()).isEqualTo(mCall);

        DirectCall update = mock(DirectCall.class);
        doReturn(mDevice).when(update).getDevice();
        doReturn(UUID.randomUUID()).when(update).getUuid();
        doReturn(0).when(update).getProtocolId();
        doReturn(Call.State.HELD).when(update).getState(); // State changes
        doReturn(TEST_NUMBER).when(update).getUri();
        doReturn(null).when(update).getParent();
        doReturn(true).when(update).supportsFeature(any(Call.Feature.class));
        mBluetoothConnection.updateCall(update);

        assertThat(mBluetoothConnection.getCall()).isEqualTo(update);
    }

    @Test
    public void handleCallChanged_addressUpdatedFromNullToSomething_getAddressHasNewAddress() {
        doReturn(null).when(mCall).getUri();
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertThat(mBluetoothConnection.getAddress()).isNull();

        doReturn(TEST_NUMBER).when(mCall).getUri();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getAddress())
                .isEqualTo(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null));
    }

    @Test
    public void handleCallChanged_addressUpdatedFromSomethingToNewValue_getAddressHasNewAddress() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertThat(mBluetoothConnection.getAddress())
                .isEqualTo(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null));

        doReturn(TEST_NUMBER_2).when(mCall).getUri();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getAddress())
                .isEqualTo(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER_2, null));
    }

    @Test
    public void handleCallChanged_featuresUpdated() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        assertThat(mBluetoothConnection.getConnectionCapabilities())
                .isEqualTo(
                        Connection.CAPABILITY_SUPPORT_HOLD
                                | Connection.CAPABILITY_MUTE
                                | Connection.CAPABILITY_SEPARATE_FROM_CONFERENCE
                                | Connection.CAPABILITY_DISCONNECT_FROM_CONFERENCE
                                | Connection.CAPABILITY_HOLD);

        doReturn(false).when(mCall).supportsFeature(Call.Feature.MUTE);

        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getConnectionCapabilities())
                .isEqualTo(
                        Connection.CAPABILITY_SUPPORT_HOLD
                                | Connection.CAPABILITY_SEPARATE_FROM_CONFERENCE
                                | Connection.CAPABILITY_DISCONNECT_FROM_CONFERENCE
                                | Connection.CAPABILITY_HOLD);

        doReturn(false).when(mCall).supportsFeature(Call.Feature.HOLD);

        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getConnectionCapabilities())
                .isEqualTo(
                        Connection.CAPABILITY_SUPPORT_HOLD
                                | Connection.CAPABILITY_SEPARATE_FROM_CONFERENCE
                                | Connection.CAPABILITY_DISCONNECT_FROM_CONFERENCE);
    }

    @Test
    public void handleCallChanged_audioRouteToLocal() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertAudioRoute(Call.AudioRoute.NONE);

        doReturn(Call.AudioRoute.LOCAL).when(mCall).getAudioRoute();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertAudioRoute(Call.AudioRoute.LOCAL);
    }

    @Test
    public void handleCallChanged_audioRouteToRemote() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        assertAudioRoute(Call.AudioRoute.NONE);

        doReturn(Call.AudioRoute.REMOTE).when(mCall).getAudioRoute();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertAudioRoute(Call.AudioRoute.REMOTE);
    }

    @Test
    public void handleCallChanged_active() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.ACTIVE).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_ACTIVE);
    }

    @Test
    public void handleCallChanged_activeWhileInConference_conferenceNotUpdated() {
        mBluetoothConnection = spy(new BluetoothConnection(mDevice, mCall, mConnectionService));
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();
        doReturn(Call.State.ACTIVE).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference, never()).setActive();
    }

    @Test
    public void handleCallChanged_held() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.HELD).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_HOLDING);
    }

    @Test
    public void handleCallChanged_heldWhileInConference_conferenceNotUpdated() {
        mBluetoothConnection = spy(new BluetoothConnection(mDevice, mCall, mConnectionService));
        BluetoothConference mockConference = mock(BluetoothConference.class);
        doReturn(mockConference).when(mBluetoothConnection).getConference();

        doReturn(Call.State.HELD).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        verify(mockConference, never()).setOnHold();
    }

    @Test
    public void handleCallChanged_dialing() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.DIALING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
    }

    @Test
    public void handleCallChanged_alerting() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.ALERTING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DIALING);
    }

    @Test
    public void handleCallChanged_incoming() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.INCOMING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_RINGING);
    }

    @Test
    public void handleCallChanged_waiting() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.WAITING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_RINGING);
    }

    @Test
    public void handleCallChanged_terminated_missedDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        // Allow previous call state to be set to CALL_STATE_WAITING
        doReturn(Call.State.WAITING).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        doReturn(Call.State.TERMINATED).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.MISSED));
    }

    @Test
    public void handleCallChanged_terminated_localDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        // Set local disconnect variable to true
        mBluetoothConnection.onDisconnect();

        doReturn(Call.State.TERMINATED).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.LOCAL));
    }

    @Test
    public void handleCallChanged_terminated_remoteDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Call.State.TERMINATED).when(mCall).getState();
        mBluetoothConnection.updateCall(mCall);
        mBluetoothConnection.handleCallChanged();

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.REMOTE));
    }

    @Test
    public void close_disconnectsAndSetsCallToNull() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.close(DisconnectCause.ERROR);

        assertThat(mBluetoothConnection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(mBluetoothConnection.getDisconnectCause())
                .isEqualTo(new DisconnectCause(DisconnectCause.ERROR));
        assertThat(mBluetoothConnection.getCall()).isNull();
    }

    @Test
    public void onPlayDtmfTone() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.onPlayDtmfTone('a');

        verify(mCall).sendDtmf((byte) 'a');
    }

    @Test
    public void onDisconnect_disconnects() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.onDisconnect();

        verify(mCall).terminate();
        assertThat(mBluetoothConnection.isClosing()).isTrue();
    }

    @Test
    public void onAbort_disconnects() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.onAbort();

        verify(mCall).terminate();
        assertThat(mBluetoothConnection.isClosing()).isTrue();
    }

    @Test
    public void onHold() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.onHold();

        verify(mCall).hold();
    }

    @Test
    public void onUnhold_connectionServiceHasOneConnection_acceptsHeldCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        doReturn(Set.of(mBluetoothConnection)).when(mConnectionService).getAllConnections();

        mBluetoothConnection.onUnhold();

        verify(mCall).unhold();
    }

    @Test
    public void onUnhold_connectionServiceHasMultipleConnections_doesNotAcceptHeldCall() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        BluetoothConnection secondConnection =
                new BluetoothConnection(mDevice, mCall2, mConnectionService);

        doReturn(Set.of(mBluetoothConnection, secondConnection))
                .when(mConnectionService)
                .getAllConnections();

        mBluetoothConnection.onUnhold();

        verify(mCall, never()).unhold();
    }

    @Test
    public void onAnswer() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.onAnswer();

        verify(mCall).accept();
    }

    @Test
    public void onReject() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);

        mBluetoothConnection.onReject();

        verify(mCall).reject();
    }

    @Test
    public void onCallEvent_scoConnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        mBluetoothConnection.onCallEvent(
                BluetoothConnection.EVENT_CONNECT_AUDIO, /* extras= */ null);

        verify(mCall).requestAudioRoute(Call.AudioRoute.LOCAL);
    }

    @Test
    public void onCallEvent_scoDisconnect() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        mBluetoothConnection.onCallEvent(
                BluetoothConnection.EVENT_DISCONNECT_AUDIO, /* extras= */ null);

        verify(mCall).requestAudioRoute(Call.AudioRoute.REMOTE);
    }

    @Test
    public void onCallEvent_unhandledAction() {
        mBluetoothConnection = new BluetoothConnection(mDevice, mCall, mConnectionService);
        mBluetoothConnection.onCallEvent("UNHANDLED_ACTION", /* extras= */ null);

        verify(mCall, never()).requestAudioRoute(Call.AudioRoute.LOCAL);
        verify(mCall, never()).requestAudioRoute(Call.AudioRoute.REMOTE);
    }

    private void assertAudioRoute(Call.AudioRoute expectedRoute) {
        assertThat(mBluetoothConnection.getCall().getAudioRoute()).isEqualTo(expectedRoute);
        assertThat(mBluetoothConnection.getExtras()).isNotNull();
        int expectedState =
                (expectedRoute == Call.AudioRoute.LOCAL
                        ? BluetoothConnection.AUDIO_STATE_LOCAL
                        : BluetoothConnection.AUDIO_STATE_REMOTE);
        assertThat(mBluetoothConnection.getExtras().getInt(BluetoothConnection.KEY_AUDIO_STATE))
                .isEqualTo(expectedState);
    }
}
