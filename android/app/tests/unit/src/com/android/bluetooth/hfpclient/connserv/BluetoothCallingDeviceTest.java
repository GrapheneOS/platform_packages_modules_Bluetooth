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
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.AUDIO_STATE_CONNECTING;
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
import android.os.Bundle;
import android.os.ParcelUuid;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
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
import org.mockito.InOrder;
import org.mockito.Mock;

import java.util.Collections;
import java.util.List;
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
    @Mock private TelecomManager mTelecomManager;
    @Mock private Context mApplicationContext;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";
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
    // Audio State
    // ---------------------------------------------------------------------------------------------

    @Test
    public void testOnAudioStateChanged_withExistingCall_audioStateSetOnConnection() {
        initialize(AUDIO_STATE_CONNECTED, Collections.emptyList());

        HfpClientCall call = createCall(0, HfpClientCall.State.ACTIVE, TEST_NUMBER, false);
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

        HfpClientCall call1 = createCall(0, HfpClientCall.State.ACTIVE, TEST_NUMBER, true);
        HfpClientCall call2 = createCall(1, HfpClientCall.State.ACTIVE, TEST_NUMBER_2, true);
        mBluetoothCallingDevice.onCallAdded(call1);
        mBluetoothCallingDevice.onCallAdded(call2);
        BluetoothConnection connection1 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call1.getUuid());
        BluetoothConnection connection2 =
                mBluetoothCallingDevice.onCreateUnknownConnection(call2.getUuid());

        mBluetoothCallingDevice.onCallChanged(call1);
        mBluetoothCallingDevice.onCallChanged(call2);

        BluetoothConference conference = mBluetoothCallingDevice.getConference();

        assertThat(conference).isNotNull();
        assertThat(conference.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_CONNECTED);
        assertThat(connection1.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_CONNECTED);
        assertThat(connection2.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_CONNECTED);

        mBluetoothCallingDevice.onAudioStateChange(AUDIO_STATE_DISCONNECTED, AUDIO_STATE_CONNECTED);

        assertThat(conference.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
        assertThat(connection1.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
        assertThat(connection2.getExtras().getInt(KEY_SCO_STATE))
                .isEqualTo(AUDIO_STATE_DISCONNECTED);
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private void initialize(int audioState, List<HfpClientCall> calls) {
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
        for (HfpClientCall call : calls) {
            BluetoothConnection connection = mBluetoothCallingDevice.getCalls().get(call.getUuid());
            assertThat(connection).isNotNull();
            assertThat(connection.getCall()).isEqualTo(call);

            if (call.getState() == HfpClientCall.State.INCOMING
                    || call.getState() == HfpClientCall.State.WAITING) {
                telecomInOrder.verify(mTelecomManager)
                        .addNewIncomingCall(
                            eq(mPhoneAccount.getAccountHandle()),
                            argThat((a) -> {
                                if (a == null) {
                                    return false;
                                }
                                ParcelUuid uuid =
                                        a.getParcelable(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS);
                                if (uuid == null) {
                                    return false;
                                }
                                return call.getUuid().equals(uuid.getUuid());
                            }));
            } else {
                telecomInOrder.verify(mTelecomManager)
                        .addNewUnknownCall(
                            eq(mPhoneAccount.getAccountHandle()),
                            argThat((a) -> {
                                if (a == null) {
                                    return false;
                                }
                                ParcelUuid uuid =
                                        a.getParcelable(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS);
                                if (uuid == null) {
                                    return false;
                                }
                                return call.getUuid().equals(uuid.getUuid());
                            }));
            }
        }
    }

    private HfpClientCall createCall(
            int protocolId, HfpClientCall.State state, String address, boolean inConf) {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice,
                        protocolId,
                        state,
                        address,
                        inConf,
                        false,
                        true,
                        mStateMachine);
        return call;
    }
}
