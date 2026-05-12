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

import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static com.android.bluetooth.TestUtils.getRealDevice;
import static com.android.bluetooth.TestUtils.mockGetBluetoothManager;
import static com.android.bluetooth.TestUtils.mockGetSystemService;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.content.ComponentName;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;

import androidx.test.filters.MediumTest;

import com.android.bluetooth.TestLooper;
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
import org.mockito.Mock;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/** Test cases for {@link HfpClientConnectionService}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class HfpClientConnectionServiceTest {
    @Rule public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(AdapterService.class);

    @Mock private AdapterService mAdapterService;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private HeadsetClientStateMachine mStateMachine;
    @Mock private TelecomManager mTelecomManager;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";

    private TestLooper mTestLooper;

    private final BluetoothDevice mDevice = getRealDevice("01:23:45:67:89:AB");
    private final BluetoothDevice mDevice2 = getRealDevice("01:23:45:67:89:AC");

    private HfpClientConnectionService mHfpClientConnectionService;

    @Before
    public void setUp() {
        mTestLooper = new TestLooper();

        // Add HFP HF service so Service Interface can find our mock
        ExtendedMockito.doReturn(mAdapterService)
                .when(() -> AdapterService.deprecatedGetAdapterService());
        doReturn(Optional.of(mHeadsetClientService))
                .when(mAdapterService)
                .getHeadsetClientService();

        // Spy the connection service under test so we can mock some of the system services and keep
        // them from impacting the actual system. Note: Another way to do this would be to extend
        // the class under test with a constructor taking a mock context that we inject using
        // attachBaseContext, but until we need a full context this is simpler.
        mHfpClientConnectionService = spy(new HfpClientConnectionService());

        doReturn("com.android.bluetooth.hfpclient")
                .when(mHfpClientConnectionService)
                .getPackageName();
        doReturn(mHfpClientConnectionService)
                .when(mHfpClientConnectionService)
                .getApplicationContext();

        mockGetSystemService(mHfpClientConnectionService, TelecomManager.class, mTelecomManager);
        doReturn(getPhoneAccount(mDevice)).when(mTelecomManager).getPhoneAccount(any());

        mockGetBluetoothManager(mHfpClientConnectionService);
    }

    private void createService() {
        mHfpClientConnectionService.onCreate();
    }

    private PhoneAccountHandle getPhoneAccountHandle(BluetoothDevice device) {
        return new PhoneAccountHandle(
                new ComponentName(mHfpClientConnectionService, HfpClientConnectionService.class),
                device.getAddress());
    }

    private PhoneAccount getPhoneAccount(BluetoothDevice device) {
        PhoneAccountHandle handle = getPhoneAccountHandle(device);
        Uri uri = Uri.fromParts(HfpClientConnectionService.URI_SCHEME, device.getAddress(), null);
        return new PhoneAccount.Builder(handle, "HFP " + device.toString())
                .setAddress(uri)
                .setSupportedUriSchemes(Arrays.asList(PhoneAccount.SCHEME_TEL))
                .setCapabilities(PhoneAccount.CAPABILITY_CALL_PROVIDER)
                .build();
    }

    private void setupDeviceConnection(BluetoothDevice device) throws Exception {
        mHfpClientConnectionService.onConnectionStateChanged(
                device, STATE_CONNECTED, STATE_CONNECTING);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
    }

    private static DirectCall getDirectCall(
            BluetoothDevice device,
            Call.State state,
            String uri,
            boolean isMultiparty,
            boolean isInBandRing) {
        DirectCall call = new TestDirectCall(device, 0);
        call.setState(state);
        call.setUri(uri);
        if (isMultiparty) {
            call.setParent(new TestConferenceCall(device, -2));
        }
        call.setFeature(Call.Feature.IN_BAND_RING, isInBandRing);
        return call;
    }

    @Test
    public void startServiceWithAlreadyConnectedDevice_callingDeviceIsCreated() throws Exception {
        doReturn(List.of(mDevice)).when(mHeadsetClientService).getConnectedDevices();
        createService();
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
    }

    @Test
    public void ConnectDevice_callingDeviceIsCreated() throws Exception {
        createService();
        setupDeviceConnection(mDevice);
    }

    @Test
    public void disconnectDevice_callingDeviceIsRemoved() throws Exception {
        createService();
        setupDeviceConnection(mDevice);
        HfpClientConnectionService.onConnectionStateChanged(
                mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
        assertThat(mHfpClientConnectionService.getCallingDevice(mDevice)).isNull();
    }

    @Test
    public void onCallAdded_addSingleCall_callAdded() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_addExistingCall_noOp() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();

        // Re-add the same call. The collection should continue having a single call
        HfpClientConnectionService.onCallAdded(mDevice, call);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_addSecondCallForSameDevice_secondCallAdded() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();

        // Add the second call.
        DirectCall call2 = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER_2, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call2);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(2);
        assertThat(callingDevice.getCalls().containsKey(call2.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_addSecondCallForDifferentDevice_secondCallAdded() throws Exception {
        createService();
        setupDeviceConnection(mDevice);
        setupDeviceConnection(mDevice2);

        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();

        // Add the second call.
        DirectCall call2 = getDirectCall(mDevice2, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice2, call2);
        BluetoothCallingDevice callingDevice2 =
                mHfpClientConnectionService.getCallingDevice(mDevice2);
        assertThat(callingDevice2).isNotNull();
        assertThat(callingDevice2.getDevice()).isEqualTo(mDevice2);
        assertThat(callingDevice2.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice2.getCalls().containsKey(call2.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_withNullCall_doesNotCreateCallOrConnection() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        HfpClientConnectionService.onCallAdded(mDevice, null);

        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getCalls()).isEmpty();
        verify(mTelecomManager, never()).addNewUnknownCall(any(), any());
        verify(mTelecomManager, never()).addNewIncomingCall(any(), any());
    }

    @Test
    public void onCallRemoved_forExistingCall_callRemoved() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();

        // Set state to terminated and remove call
        call.setState(Call.State.TERMINATED);
        HfpClientConnectionService.onCallRemoved(mDevice, call);
        assertThat(callingDevice.getCalls().size()).isEqualTo(0);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isFalse();
    }

    @Test
    public void onCallRemoved_forMissingCall_noOp() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();

        // Remove different call, first remains
        DirectCall call2 =
                getDirectCall(mDevice, Call.State.TERMINATED, TEST_NUMBER_2, false, true);
        HfpClientConnectionService.onCallRemoved(mDevice, call2);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();
    }

    @Test
    public void onCallRemoved_forUnknownDevice_noOp() throws Exception {
        createService();

        // Remove different call
        DirectCall call = getDirectCall(mDevice, Call.State.TERMINATED, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallRemoved(mDevice, call);
        assertThat(mHfpClientConnectionService.getCallingDevice(mDevice)).isNull();
    }

    @Test
    public void onCallRemoved_withNullCall_doesNotRemoveCallOrConnection() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        // Add a call
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();

        // Remove a null call, state should be unchanged
        HfpClientConnectionService.onCallRemoved(mDevice, null);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
    }

    @Test
    public void onCallChanged_callUpdated() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);

        BluetoothConnection connection = callingDevice.getCalls().get(call.getUuid());
        assertThat(connection).isNotNull();
        assertThat(connection.getCall()).isNotNull();
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);

        // Update the call
        call.setState(Call.State.ACTIVE);
        HfpClientConnectionService.onCallChanged(mDevice, call);
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.ACTIVE);
    }

    @Test
    public void onCallChanged_unknownCall_noOp() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);

        BluetoothConnection connection = callingDevice.getCalls().get(call1.getUuid());
        assertThat(connection).isNotNull();
        assertThat(connection.getCall()).isNotNull();
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);

        // Update a different call. The first call's state should be the same.
        DirectCall call2 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER_2, false, true);
        HfpClientConnectionService.onCallChanged(mDevice, call2);
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);
    }

    @Test
    public void onCallChanged_forUnknownDevice_noOp() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);

        BluetoothConnection connection = callingDevice.getCalls().get(call1.getUuid());
        assertThat(connection).isNotNull();
        assertThat(connection.getCall()).isNotNull();
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);

        // Update a different call from an unknown device. First call's state should stay the same
        DirectCall call2 = getDirectCall(mDevice2, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallChanged(mDevice2, call2);
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);
    }

    @Test
    public void onCallChanged_withNullCall_doesNotUpdateCallOrConnection() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        // Add a call
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
        BluetoothConnection connection = callingDevice.getCalls().get(call.getUuid());
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.ACTIVE);

        // Update  a null call, state should be unchanged
        HfpClientConnectionService.onCallChanged(mDevice, null);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
        connection = callingDevice.getCalls().get(call.getUuid());
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.ACTIVE);
    }

    // onConferenceCallAdded

    @Test
    public void testOnConferenceCallAdded_validConference_callsDevice() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mHfpClientConnectionService).getCallingDevice(mDevice);

        ConferenceCall conference = getConferenceCall(mDevice);
        HfpClientConnectionService.onConferenceCallAdded(mDevice, conference);

        verify(mockCallingDevice).onConferenceCallAdded(conference);
    }

    // onConferenceCallRemoved

    @Test
    public void testOnConferenceCallRemoved_validConference_callsDevice() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mHfpClientConnectionService).getCallingDevice(mDevice);

        ConferenceCall conference = getConferenceCall(mDevice);
        HfpClientConnectionService.onConferenceCallRemoved(mDevice, conference);

        verify(mockCallingDevice).onConferenceCallRemoved(conference);
    }

    // onConferenceCallChanged

    @Test
    public void testOnConferenceCallChanged_validConference_callsDevice() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mHfpClientConnectionService).getCallingDevice(mDevice);

        ConferenceCall conference = getConferenceCall(mDevice);
        HfpClientConnectionService.onConferenceCallChanged(mDevice, conference);

        verify(mockCallingDevice).onConferenceCallChanged(conference);
    }

    @Test
    public void audioStateChanged_scoStateChanged() throws Exception {
        createService();
        setupDeviceConnection(mDevice);
        HfpClientConnectionService.onAudioStateChanged(
                mDevice,
                HeadsetClientHalConstants.AUDIO_STATE_CONNECTED,
                HeadsetClientHalConstants.AUDIO_STATE_CONNECTING);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getAudioState())
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
    }

    @Test
    public void onCreateIncomingConnection() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        HfpClientConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mHfpClientConnectionService.onCreateIncomingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void onCreateOutgoingConnection() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        HfpClientCall call =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ true,
                        /* stateMachine= */ mStateMachine);
        doReturn(call).when(mHeadsetClientService).dial(mDevice, TEST_NUMBER);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        Connection connection =
                mHfpClientConnectionService.onCreateOutgoingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void onCreateUnknownConnection() throws Exception {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        HfpClientConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mHfpClientConnectionService.onCreateUnknownConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void onCreateIncomingConnection_phoneAccountIsNull_returnsFailedConn() throws Exception {
        doReturn(null).when(mTelecomManager).getPhoneAccount(any());
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        HfpClientConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mHfpClientConnectionService.onCreateIncomingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause()).isNotNull();
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    @Test
    public void onCreateOutgoingConnection_phoneAccountIsNull_returnsFailedConn() throws Exception {
        doReturn(null).when(mTelecomManager).getPhoneAccount(any());
        createService();
        setupDeviceConnection(mDevice);

        HfpClientCall call =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ true,
                        /* stateMachine= */ mStateMachine);
        doReturn(call).when(mHeadsetClientService).dial(mDevice, TEST_NUMBER);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        Connection connection =
                mHfpClientConnectionService.onCreateOutgoingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause()).isNotNull();
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    @Test
    public void onCreateUnknownConnection_phoneAccountIsNull_returnsFailedConn() throws Exception {
        doReturn(null).when(mTelecomManager).getPhoneAccount(any());
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, false, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        HfpClientConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mHfpClientConnectionService.onCreateUnknownConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause()).isNotNull();
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    @Test
    public void onConference_noCallingDevice_doesNotCrash() {
        // Verifies that onConference does not crash when there is no device calling device.
        createService();
        // Note: No device is connected, so getCallingDevice will return null.

        // Create two mock connections for the same device that is not connected.
        BluetoothConnection connection1 = mock(BluetoothConnection.class);
        BluetoothConnection connection2 = mock(BluetoothConnection.class);
        doReturn(mDevice).when(connection1).getDevice();
        doReturn(mDevice).when(connection2).getDevice();

        // Trigger the conference call. This should not crash, even without a calling device.
        mHfpClientConnectionService.onConference(connection1, connection2);

        // No assertions needed, the test passes if no exception is thrown.
    }

    @Test
    public void testOnConnectionAdded_validConnection_notifiesDevice() throws Exception {
        createService();

        // Add device
        setupDeviceConnection(mDevice);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();

        // Add call that's a member of a conference
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, true, true);
        HfpClientConnectionService.onCallChanged(mDevice, call);

        // Get Connection for the call
        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        BluetoothConnection connection =
                ((BluetoothConnection)
                        mHfpClientConnectionService.onCreateUnknownConnection(
                                getPhoneAccountHandle(mDevice), connectionRequest));

        // Because connection isn't added, there shouldn't be a conference, or a parent
        assertThat(connection.isAssociated()).isFalse();
        assertThat(connection.getConference()).isNull();
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(0);

        // Add it
        mHfpClientConnectionService.onConnectionAdded(connection);

        // Advance time and dispatch messages. The moveTimeForward is needed because the connection
        // added callback from Telecom doesn't actually match with when the connection is added and
        // otherwise usable in Telecom (their bug). We post a message to the service Looper to
        // give the connection the time to settle that it needs. Remove this if Telecom ever fixes
        // their bug
        mTestLooper.moveTimeForward(200);
        mTestLooper.dispatchAll();

        assertThat(connection.isAssociated()).isTrue();

        // There should be a conference now with our one call, awaiting addition from Telecom
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(1);
        assertThat(connection.getConference()).isNotNull();
    }

    @Test
    public void testOnConnectionAdded_deviceAlreadyDisconnected_dropped() throws Exception {
        createService();

        // Add device
        setupDeviceConnection(mDevice);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();

        // Add call that's a member of a conference
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, true, true);
        HfpClientConnectionService.onCallAdded(mDevice, call);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);

        // Get Connection for the call
        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        BluetoothConnection connection =
                ((BluetoothConnection)
                        mHfpClientConnectionService.onCreateUnknownConnection(
                                getPhoneAccountHandle(mDevice), connectionRequest));

        // Because connection isn't added, there shouldn't be a conference, or a parent
        assertThat(connection.isAssociated()).isFalse();
        assertThat(connection.getConference()).isNull();
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(0);

        // Disconnect the device
        HfpClientConnectionService.onConnectionStateChanged(
                mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
        assertThat(mHfpClientConnectionService.getCallingDevice(mDevice)).isNull();

        // Now add the connection
        mHfpClientConnectionService.onConnectionAdded(connection);

        // Advance time and dispatch messages. The moveTimeForward is needed because the connection
        // added callback from Telecom doesn't actually match with when the connection is added and
        // otherwise usable in Telecom (their bug). We post a message to the service Looper to
        // give the connection the time to settle that it needs. Remove this if Telecom ever fixes
        // their bug
        mTestLooper.moveTimeForward(200);
        mTestLooper.dispatchAll();

        // It shouldn't have gotten added, there should be no conference
        assertThat(connection.isAssociated()).isFalse();
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(0);
    }

    @Test
    public void testOnCreateConferenceComplete_validConference_notifiesDevice() throws Exception {
        createService();

        // Add device
        setupDeviceConnection(mDevice);
        BluetoothCallingDevice callingDevice =
                mHfpClientConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();

        // Add call that's a member of a conference
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, true, true);
        HfpClientConnectionService.onCallChanged(mDevice, call);

        // Get Connection for the call
        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        BluetoothConnection connection =
                ((BluetoothConnection)
                        mHfpClientConnectionService.onCreateUnknownConnection(
                                getPhoneAccountHandle(mDevice), connectionRequest));

        // Because connection isn't added, there shouldn't be a conference, or a parent
        assertThat(connection.isAssociated()).isFalse();
        assertThat(connection.getConference()).isNull();
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(0);

        // Add the connection
        mHfpClientConnectionService.onConnectionAdded(connection);

        // Advance time and dispatch messages. The moveTimeForward is needed because the connection
        // added callback from Telecom doesn't actually match with when the connection is added and
        // otherwise usable in Telecom (their bug). We post a message to the service Looper to
        // give the connection the time to settle that it needs. Remove this if Telecom ever fixes
        // their bug
        mTestLooper.moveTimeForward(200);
        mTestLooper.dispatchAll();

        assertThat(connection.isAssociated()).isTrue();

        // There should be a conference now with our one call, awaiting addition from Telecom
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(1);
        assertThat(connection.getConference()).isNotNull();

        BluetoothConference conference =
                (BluetoothConference) mHfpClientConnectionService.getAllConferences().toArray()[0];
        assertThat(conference.isAssociated()).isFalse();

        mHfpClientConnectionService.onCreateConferenceComplete(conference);

        assertThat(conference.isAssociated()).isTrue();
        assertThat(connection.getConference()).isEqualTo(conference);
    }

    @Test
    public void testOnCreateConferenceComplete_deviceAlreadyDisconnected_eventDropped()
            throws Exception {
        testOnConnectionAdded_validConnection_notifiesDevice();

        BluetoothConference conference =
                (BluetoothConference) mHfpClientConnectionService.getAllConferences().toArray()[0];
        assertThat(conference.isAssociated()).isFalse();

        // Disconnect the device
        HfpClientConnectionService.onConnectionStateChanged(
                mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
        assertThat(mHfpClientConnectionService.getCallingDevice(mDevice)).isNull();
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(0);

        // Now add the conference
        mHfpClientConnectionService.onCreateConferenceComplete(conference);

        // It shouldn't have gotten added and the conference lis should be empty
        assertThat(conference.isAssociated()).isFalse();
        assertThat(mHfpClientConnectionService.getAllConferences().size()).isEqualTo(0);
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private static ConferenceCall getConferenceCall(BluetoothDevice device) {
        return new TestConferenceCall(device, -2);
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
