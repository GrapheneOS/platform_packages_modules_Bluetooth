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

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.content.res.Resources;
import android.net.Uri;
import android.telecom.PhoneAccount;
import android.telecom.TelecomManager;

import androidx.test.filters.MediumTest;

import com.android.bluetooth.btservice.AdapterService;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;

import java.util.Optional;

/** Test cases for {@link BluetoothCallingDevice}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BluetoothCallingDeviceTest {
    @Rule public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(AdapterService.class);

    @Mock private AdapterService mAdapterService;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private HfpClientConnectionService mConnServ;
    @Mock private HeadsetClientStateMachine mStateMachine;
    @Mock private HeadsetClientServiceInterface mMockServiceInterface;
    @Mock private Context mApplicationContext;
    @Mock private Resources mResources;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String KEY_SCO_STATE = "com.android.bluetooth.hfpclient.SCO_STATE";
    private static final String TEST_PACKAGE = "test";

    private final BluetoothDevice mDevice = getTestDevice(54);

    private BluetoothCallingDevice mBluetoothCallingDevice;

    @Before
    public void setUp() {
        // HfpClientConnectionService.createAccount is static and can't be mocked, so the
        // application context and resources must be mocked to avoid NPE when creating an
        // BluetoothCallingDevice for testing.
        doReturn(true)
                .when(mResources)
                .getBoolean(
                        com.android.bluetooth.R.bool
                                .hfp_client_connection_service_support_emergency_call);
        doReturn(mResources).when(mApplicationContext).getResources();
        doReturn(mApplicationContext).when(mConnServ).getApplicationContext();
        doReturn(TEST_PACKAGE).when(mConnServ).getPackageName();

        mockGetSystemService(mConnServ, TelecomManager.class);

        ExtendedMockito.doReturn(mAdapterService)
                .when(() -> AdapterService.deprecatedGetAdapterService());
        doReturn(Optional.of(mHeadsetClientService))
                .when(mAdapterService)
                .getHeadsetClientService();
    }

    @Test
    public void testCreateOutgoingConnection_scoStateIsSet() {
        setUpCall(
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HfpClientCall.State.ACTIVE,
                        TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ true,
                        /* stateMachine= */ mStateMachine));
        BluetoothConnection connection =
                createOutgoingConnectionWithScoState(
                        HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        assertThat(connection.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
    }

    @Test
    public void testOnAudioStateChanged() {
        setUpCall(
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HfpClientCall.State.ACTIVE,
                        TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ true,
                        /* stateMachine= */ mStateMachine));
        BluetoothConnection connection =
                createOutgoingConnectionWithScoState(
                        HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
        assertThat(connection.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        mBluetoothCallingDevice.onAudioStateChange(
                HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED,
                HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        assertThat(connection.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);
    }

    @Test
    public void testHandleMultiPartyCall_scoStateIsSetOnConference() {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HfpClientCall.State.ACTIVE,
                        TEST_NUMBER,
                        /* multiparty= */ true,
                        /* outgoing= */ false,
                        /* inBandRing= */ true,
                        /* stateMachine= */ mStateMachine);
        setUpCall(call);
        createOutgoingConnectionWithScoState(HeadsetClientHalConstants.AUDIO_STATE_CONNECTING);

        mBluetoothCallingDevice.handleCall(call);

        ArgumentCaptor<BluetoothConference> conferenceCaptor =
                ArgumentCaptor.forClass(BluetoothConference.class);
        verify(mConnServ).addConference(conferenceCaptor.capture());

        BluetoothConference conference = conferenceCaptor.getValue();
        assertThat(conference.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTING);
    }

    private void setUpCall(HfpClientCall call) {
        doReturn(call).when(mMockServiceInterface).dial(mDevice, TEST_NUMBER);
    }

    private BluetoothConnection createOutgoingConnectionWithScoState(int scoState) {
        doReturn(scoState).when(mMockServiceInterface).getAudioState(mDevice);
        doCallRealMethod().when(mConnServ).createAccount(any());
        mBluetoothCallingDevice =
                new BluetoothCallingDevice(mDevice, mConnServ, mMockServiceInterface);
        return mBluetoothCallingDevice.onCreateOutgoingConnection(
                Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, /* fragment= */ null));
    }
}
