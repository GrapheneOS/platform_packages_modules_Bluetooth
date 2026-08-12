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

import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetSystemService;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.ComponentName;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.platform.test.annotations.DisableFlags;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.flag.junit.SetFlagsRule;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;

import androidx.test.filters.MediumTest;

import com.android.bluetooth.TestLooper;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.btservice.ProfileManager;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hfpclient.HeadsetClientService;
import com.android.bluetooth.hfpclient.HfpClientCall;
import com.android.bluetooth.hfpclient.HfpClientConferenceCall;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Test cases for {@link BluetoothCallingConnectionService}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BluetoothCallingConnectionServiceTest {
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();

    @Rule
    public final StaticMockitoRule mMockitoRule =
            new StaticMockitoRule(AdapterService.class, CallAudioServer.class);

    private static final String KEY_AUDIO_STATE =
            "com.android.bluetooth.call_audio.sink.AUDIO_ROUTE";

    @Mock private AdapterService mAdapterService;
    // TODO (Flags.call_audio_server): Remove this once flag is removed
    @Mock private ProfileManager mProfileManager;
    @Mock private CallAudioServer mCallAudioServer;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private TelecomManager mTelecomManager;
    @Mock private BluetoothAdapter mBluetoothAdapter;
    @Mock private BluetoothManager mBluetoothManager;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";

    private TestLooper mTestLooper;

    private final BluetoothDevice mDevice = getTestDevice("01:23:45:67:89:AB");
    private final BluetoothDevice mDevice2 = getTestDevice("01:23:45:67:89:AC");

    private BluetoothCallingConnectionService mConnectionService;

    @Before
    public void setUp() {
        mTestLooper = new TestLooper();

        ExtendedMockito.doReturn(mAdapterService)
                .when(() -> AdapterService.deprecatedGetAdapterService());

        // Add HFP HF service so ConnectionService can find our mock
        // TODO (Flag.call_audio_server): Remove this mock once the flag is removed
        doReturn(mProfileManager).when(mAdapterService).getProfileManager();
        doReturn(Optional.of(mHeadsetClientService)).when(mProfileManager).getHeadsetClient();

        // Add CallAudioServer mock to AdapterService
        doReturn(Optional.of(mCallAudioServer)).when(mAdapterService).getCallAudioServer();
        ExtendedMockito.doReturn(mCallAudioServer).when(() -> CallAudioServer.getInstance());

        // Spy the connection service under test so we can mock some of the system services and keep
        // them from impacting the actual system. Note: Another way to do this would be to extend
        // the class under test with a constructor taking a mock context that we inject using
        // attachBaseContext, but until we need a full context this is simpler.
        mConnectionService = spy(new BluetoothCallingConnectionService());

        doReturn("com.android.bluetooth.call_audio.sink").when(mConnectionService).getPackageName();
        doReturn(mConnectionService).when(mConnectionService).getApplicationContext();

        mockGetSystemService(mConnectionService, TelecomManager.class, mTelecomManager);
        doReturn(getPhoneAccount(mDevice)).when(mTelecomManager).getPhoneAccount(any());

        mockGetSystemService(mConnectionService, BluetoothManager.class, mBluetoothManager);
        doReturn(mBluetoothAdapter).when(mBluetoothManager).getAdapter();

        // Mock getRemoteDevice() to return our test device instances directly
        doAnswer(
                        invocation -> {
                            String address = invocation.getArgument(0);
                            if (address.equals(mDevice.getAddress())) {
                                return mDevice;
                            } else if (address.equals(mDevice2.getAddress())) {
                                return mDevice2;
                            }
                            return getTestDevice(address);
                        })
                .when(mBluetoothAdapter)
                .getRemoteDevice(anyString());
    }

    @After
    public void tearDown() {
        mConnectionService.onDestroy();
        mConnectionService = null;
    }

    // ---------------------------------------------------------------------------------------------
    // Service Lifecycle
    // ---------------------------------------------------------------------------------------------

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void onCreateLegacy_withAlreadyConnectedDevice_callingDeviceIsCreated() {
        doReturn(List.of(mDevice)).when(mHeadsetClientService).getConnectedDevices();
        createService();
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void onCreate_withAlreadyConnectedDevice_callingDeviceIsCreated() {
        doReturn(List.of(mDevice)).when(mCallAudioServer).getConnectedDevices();
        createService();
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
    }

    @Test
    public void onDestroy_withActiveDevices_cleansUpDevices() {
        createService();
        setupDeviceConnection(mDevice);

        assertThat(mConnectionService.getCallingDevice(mDevice)).isNotNull();

        mConnectionService.onDestroy();

        assertThat(mConnectionService.getCallingDevice(mDevice)).isNull();
    }

    // ---------------------------------------------------------------------------------------------
    // Calling Functions
    // ---------------------------------------------------------------------------------------------

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void getConnectedDevices_whenServiceAvailable_returnsDevices() {
        List<BluetoothDevice> devices = List.of(mDevice);
        doReturn(devices).when(mCallAudioServer).getConnectedDevices();
        assertThat(mConnectionService.getConnectedDevices()).isEqualTo(devices);
        verify(mCallAudioServer).getConnectedDevices();
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void getConnectedDevices_whenServiceUnavailable_returnsEmptyList() {
        makeCallAudioServerUnavailable();
        assertThat(mConnectionService.getConnectedDevices()).isEmpty();
        verify(mCallAudioServer, never()).getConnectedDevices();
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void getCurrentCalls_whenServiceAvailable_returnsCalls() {
        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        DirectCall call2 = getDirectCall(mDevice, Call.State.HELD, TEST_NUMBER, null, true);
        List<DirectCall> calls = List.of(call1, call2);
        doReturn(calls).when(mCallAudioServer).getCalls(mDevice);
        assertThat(mConnectionService.getCurrentCalls(mDevice)).isEqualTo(calls);
        verify(mCallAudioServer).getCalls(mDevice);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void getCurrentCalls_whenServiceUnavailable_returnsEmptyList() {
        makeCallAudioServerUnavailable();
        assertThat(mConnectionService.getCurrentCalls(mDevice)).isEmpty();
        verify(mCallAudioServer, never()).getCalls(mDevice);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void getCurrentConferenceCalls_whenServiceAvailable_returnsCalls() {
        ConferenceCall call = getConferenceCall(mDevice);
        List<ConferenceCall> calls = List.of(call);
        doReturn(calls).when(mCallAudioServer).getConferenceCalls(mDevice);
        assertThat(mConnectionService.getCurrentConferenceCalls(mDevice)).isEqualTo(calls);
        verify(mCallAudioServer).getConferenceCalls(mDevice);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void getCurrentConferenceCalls_whenServiceUnavailable_returnsEmptyList() {
        makeCallAudioServerUnavailable();
        assertThat(mConnectionService.getCurrentConferenceCalls(mDevice)).isEmpty();
        verify(mCallAudioServer, never()).getConferenceCalls(mDevice);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void dial_whenServiceAvailable_returnsCall() {
        DirectCall call = getDirectCall(mDevice, Call.State.DIALING, TEST_NUMBER, null, true);
        doReturn(call).when(mCallAudioServer).dial(mDevice, TEST_NUMBER);
        assertThat(mConnectionService.dial(mDevice, TEST_NUMBER)).isEqualTo(call);
        verify(mCallAudioServer).dial(mDevice, TEST_NUMBER);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void dial_whenServiceUnavailable_returnsNull() {
        makeCallAudioServerUnavailable();
        assertThat(mConnectionService.dial(mDevice, TEST_NUMBER)).isNull();
        verify(mCallAudioServer, never()).dial(mDevice, TEST_NUMBER);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void conference_whenServiceAvailable_returnsTrue() {
        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        DirectCall call2 = getDirectCall(mDevice, Call.State.HELD, TEST_NUMBER, null, true);
        assertThat(mConnectionService.conference(mDevice, call1, call2)).isTrue();
        verify(mCallAudioServer).conference(mDevice, call1, call2);
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void conference_whenServiceUnavailable_doesNothing() {
        makeCallAudioServerUnavailable();
        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        DirectCall call2 = getDirectCall(mDevice, Call.State.HELD, TEST_NUMBER, null, true);
        mConnectionService.conference(mDevice, call1, call2);
        verify(mCallAudioServer, never()).conference(mDevice, call1, call2);
    }

    // Legacy HeadsetClientService

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyGetConnectedDevices_whenServiceAvailable_returnsDevices() {
        List<BluetoothDevice> devices = List.of(mDevice);
        doReturn(devices).when(mHeadsetClientService).getConnectedDevices();
        assertThat(mConnectionService.getConnectedDevices()).isEqualTo(devices);
        verify(mHeadsetClientService).getConnectedDevices();
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyGetConnectedDevices_whenServiceUnavailable_returnsEmptyList() {
        makeHeadsetClientServiceUnavailable();
        assertThat(mConnectionService.getConnectedDevices()).isEmpty();
        verify(mHeadsetClientService, never()).getConnectedDevices();
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyGetCurrentCalls_whenServiceAvailable_returnsCalls() {
        HfpClientCall call = mock(HfpClientCall.class);
        List<HfpClientCall> calls = List.of(call);
        doReturn(calls).when(mHeadsetClientService).getCurrentCalls(mDevice);
        assertThat(mConnectionService.getCurrentCalls(mDevice)).isEqualTo(calls);
        verify(mHeadsetClientService).getCurrentCalls(mDevice);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyGetCurrentCalls_whenServiceUnavailable_returnsEmptyList() {
        makeHeadsetClientServiceUnavailable();
        assertThat(mConnectionService.getCurrentCalls(mDevice)).isEmpty();
        verify(mHeadsetClientService, never()).getCurrentCalls(mDevice);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyGetCurrentConferenceCalls_whenServiceAvailable_returnsCalls() {
        HfpClientConferenceCall call = mock(HfpClientConferenceCall.class);
        List<HfpClientConferenceCall> calls = List.of(call);
        doReturn(calls).when(mHeadsetClientService).getCurrentConferenceCalls(mDevice);
        assertThat(mConnectionService.getCurrentConferenceCalls(mDevice)).isEqualTo(calls);
        verify(mHeadsetClientService).getCurrentConferenceCalls(mDevice);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyGetCurrentConferenceCalls_whenServiceUnavailable_returnsEmptyList() {
        makeHeadsetClientServiceUnavailable();
        assertThat(mConnectionService.getCurrentConferenceCalls(mDevice)).isEmpty();
        verify(mHeadsetClientService, never()).getCurrentConferenceCalls(mDevice);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyDial_whenServiceAvailable_returnsCall() {
        HfpClientCall call = mock(HfpClientCall.class);
        doReturn(call).when(mHeadsetClientService).dial(mDevice, TEST_NUMBER);
        assertThat(mConnectionService.dial(mDevice, TEST_NUMBER)).isEqualTo(call);
        verify(mHeadsetClientService).dial(mDevice, TEST_NUMBER);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyDial_whenServiceUnavailable_returnsNull() {
        makeHeadsetClientServiceUnavailable();
        assertThat(mConnectionService.dial(mDevice, TEST_NUMBER)).isNull();
        verify(mHeadsetClientService, never()).dial(mDevice, TEST_NUMBER);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyConference_whenServiceAvailableAndConferenceSucceeds_returnsTrue() {
        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        DirectCall call2 = getDirectCall(mDevice, Call.State.HELD, TEST_NUMBER, null, true);
        doReturn(true)
                .when(mHeadsetClientService)
                .conference(mDevice, call1.getUuid(), call2.getUuid());
        assertThat(mConnectionService.conference(mDevice, call1, call2)).isTrue();
        verify(mHeadsetClientService).conference(mDevice, call1.getUuid(), call2.getUuid());
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyConference_whenServiceAvailableAndConferenceFails_returnsFalse() {
        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        DirectCall call2 = getDirectCall(mDevice, Call.State.HELD, TEST_NUMBER, null, true);
        doReturn(false)
                .when(mHeadsetClientService)
                .conference(mDevice, call1.getUuid(), call2.getUuid());
        assertThat(mConnectionService.conference(mDevice, call1, call2)).isFalse();
        verify(mHeadsetClientService).conference(mDevice, call1.getUuid(), call2.getUuid());
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void legacyConference_whenServiceUnavailable_returnsFalse() {
        makeHeadsetClientServiceUnavailable();
        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        DirectCall call2 = getDirectCall(mDevice, Call.State.HELD, TEST_NUMBER, null, true);
        assertThat(mConnectionService.conference(mDevice, call1, call2)).isFalse();
        verify(mHeadsetClientService, never()).conference(any(), any(), any());
    }

    // ---------------------------------------------------------------------------------------------
    // Events From Bluetooth
    // ---------------------------------------------------------------------------------------------

    // onConnectionStateChanged
    @Test
    public void onConnectionStateChanged_deviceConnected_callingDeviceIsCreated() {
        createService();
        setupDeviceConnection(mDevice);
    }

    @Test
    public void onConnectionStateChanged_deviceDisconnected_callingDeviceIsRemoved() {
        createService();
        setupDeviceConnection(mDevice);
        BluetoothCallingConnectionService.onConnectionStateChanged(
                mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
        assertThat(mConnectionService.getCallingDevice(mDevice)).isNull();
    }

    // onCallAdded
    @Test
    public void onCallAdded_addSingleCall_callAdded() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_addExistingCall_noOp() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();

        // Re-add the same call. The collection should continue having a single call
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_addSecondCallForSameDevice_secondCallAdded() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();

        // Add the second call.
        DirectCall call2 = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER_2, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call2);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(2);
        assertThat(callingDevice.getCalls().containsKey(call2.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_addSecondCallForDifferentDevice_secondCallAdded() {
        createService();
        setupDeviceConnection(mDevice);
        setupDeviceConnection(mDevice2);

        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();

        // Add the second call.
        DirectCall call2 = getDirectCall(mDevice2, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice2, call2);
        BluetoothCallingDevice callingDevice2 = mConnectionService.getCallingDevice(mDevice2);
        assertThat(callingDevice2).isNotNull();
        assertThat(callingDevice2.getDevice()).isEqualTo(mDevice2);
        assertThat(callingDevice2.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice2.getCalls().containsKey(call2.getUuid())).isTrue();
    }

    @Test
    public void onCallAdded_whenServiceNull_doesNotCrash() {
        createService();
        mConnectionService.onDestroy();

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
    }

    @Test
    public void onCallAdded_withNullCall_doesNotCreateCallOrConnection() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingConnectionService.onCallAdded(mDevice, null);

        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getCalls()).isEmpty();
        verify(mTelecomManager, never()).addNewUnknownCall(any(), any());
        verify(mTelecomManager, never()).addNewIncomingCall(any(), any());
    }

    // onCallRemoved
    @Test
    public void onCallRemoved_forExistingCall_callRemoved() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();

        // Set state to terminated and remove call
        call.setState(Call.State.TERMINATED);
        BluetoothCallingConnectionService.onCallRemoved(mDevice, call);
        assertThat(callingDevice.getCalls().size()).isEqualTo(0);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isFalse();
    }

    @Test
    public void onCallRemoved_forMissingCall_noOp() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();

        // Remove different call, first remains
        DirectCall call2 = getDirectCall(mDevice, Call.State.TERMINATED, TEST_NUMBER_2, null, true);
        BluetoothCallingConnectionService.onCallRemoved(mDevice, call2);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call1.getUuid())).isTrue();
    }

    @Test
    public void onCallRemoved_forUnknownDevice_noOp() {
        createService();

        // Remove different call
        DirectCall call = getDirectCall(mDevice, Call.State.TERMINATED, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallRemoved(mDevice, call);
        assertThat(mConnectionService.getCallingDevice(mDevice)).isNull();
    }

    @Test
    public void onCallRemoved_withNullCall_doesNotRemoveCallOrConnection() {
        createService();
        setupDeviceConnection(mDevice);

        // Add a call
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();

        // Remove a null call, state should be unchanged
        BluetoothCallingConnectionService.onCallRemoved(mDevice, null);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
    }

    // onCallChanged
    @Test
    public void onCallChanged_callUpdated_callStateUpdated() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);

        BluetoothConnection connection = callingDevice.getCalls().get(call.getUuid());
        assertThat(connection).isNotNull();
        assertThat(connection.getCall()).isNotNull();
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);
        assertThat(connection.getCall().getAudioRoute()).isEqualTo(Call.AudioRoute.NONE);
        assertThat(connection.getExtras()).isNotNull();
        assertThat(connection.getExtras().getInt(KEY_AUDIO_STATE)).isEqualTo(0);

        // Update the call
        call.setState(Call.State.ACTIVE);
        call.setAudioRoute(Call.AudioRoute.LOCAL);
        BluetoothCallingConnectionService.onCallChanged(mDevice, call);
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.ACTIVE);
        assertThat(connection.getCall().getAudioRoute()).isEqualTo(Call.AudioRoute.LOCAL);
        assertThat(connection.getExtras()).isNotNull();
        assertThat(connection.getExtras().getInt(KEY_AUDIO_STATE)).isEqualTo(2);
    }

    @Test
    public void onCallChanged_unknownCall_noOp() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);

        BluetoothConnection connection = callingDevice.getCalls().get(call1.getUuid());
        assertThat(connection).isNotNull();
        assertThat(connection.getCall()).isNotNull();
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);

        // Update a different call. The first call's state should be the same.
        DirectCall call2 = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER_2, null, true);
        BluetoothCallingConnectionService.onCallChanged(mDevice, call2);
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);
    }

    @Test
    public void onCallChanged_forUnknownDevice_noOp() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call1 = getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call1);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(mDevice);

        BluetoothConnection connection = callingDevice.getCalls().get(call1.getUuid());
        assertThat(connection).isNotNull();
        assertThat(connection.getCall()).isNotNull();
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);

        // Update a different call from an unknown device. First call's state should stay the same
        DirectCall call2 = getDirectCall(mDevice2, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallChanged(mDevice2, call2);
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.INCOMING);
    }

    @Test
    public void onCallChanged_withNullCall_doesNotUpdateCallOrConnection() {
        createService();
        setupDeviceConnection(mDevice);

        // Add a call
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
        BluetoothConnection connection = callingDevice.getCalls().get(call.getUuid());
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.ACTIVE);

        // Update  a null call, state should be unchanged
        BluetoothCallingConnectionService.onCallChanged(mDevice, null);
        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getCalls().containsKey(call.getUuid())).isTrue();
        connection = callingDevice.getCalls().get(call.getUuid());
        assertThat(connection.getCall().getState()).isEqualTo(Call.State.ACTIVE);
    }

    // onConferenceCallAdded

    @Test
    public void onConferenceCallAdded_validConference_callsDevice() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);

        ConferenceCall conference = getConferenceCall(mDevice);
        BluetoothCallingConnectionService.onConferenceCallAdded(mDevice, conference);

        verify(mockCallingDevice).onConferenceCallAdded(conference);
    }

    // onConferenceCallRemoved

    @Test
    public void onConferenceCallRemoved_validConference_callsDevice() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);

        ConferenceCall conference = getConferenceCall(mDevice);
        BluetoothCallingConnectionService.onConferenceCallRemoved(mDevice, conference);

        verify(mockCallingDevice).onConferenceCallRemoved(conference);
    }

    // onConferenceCallChanged

    @Test
    public void onConferenceCallChanged_validConference_callsDevice() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);

        ConferenceCall conference = getConferenceCall(mDevice);
        BluetoothCallingConnectionService.onConferenceCallChanged(mDevice, conference);

        verify(mockCallingDevice).onConferenceCallChanged(conference);
    }

    // ---------------------------------------------------------------------------------------------
    // Events From Telecom
    // ---------------------------------------------------------------------------------------------

    // onCreateIncomingConnection

    @Test
    public void onCreateIncomingConnection_validRequest_returnsConnection() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        BluetoothCallingConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mConnectionService.onCreateIncomingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void onCreateIncomingConnection_phoneAccountIsNull_returnsFailedConn() {
        doReturn(null).when(mTelecomManager).getPhoneAccount(any());
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        BluetoothCallingConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mConnectionService.onCreateIncomingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause()).isNotNull();
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    @Test
    public void onCreateIncomingConnection_deviceReturnsNull_returnsFailedConn() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);
        doReturn(null).when(mockCallingDevice).onCreateIncomingConnection(any());

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(UUID.randomUUID()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        Connection connection =
                mConnectionService.onCreateIncomingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    // onCreateOutgoingConnection

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void onCreateOutgoingConnectionLegacy_validRequest_returnsConnection() {
        createService();
        setupDeviceConnection(mDevice);

        HfpClientCall call = mock(HfpClientCall.class);
        doReturn(UUID.randomUUID()).when(call).getUuid();
        doReturn(Call.State.DIALING).when(call).getState();
        doReturn(TEST_NUMBER).when(call).getUri();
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
                mConnectionService.onCreateOutgoingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void onCreateOutgoingConnection_validRequest_returnsConnection() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.DIALING, TEST_NUMBER, null, true);
        doReturn(call).when(mCallAudioServer).dial(mDevice, TEST_NUMBER);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        Connection connection =
                mConnectionService.onCreateOutgoingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void onCreateOutgoingConnection_phoneAccountIsNull_returnsFailedConn() {
        doReturn(null).when(mTelecomManager).getPhoneAccount(any());
        createService();
        setupDeviceConnection(mDevice);

        HfpClientCall call = mock(HfpClientCall.class);
        doReturn(UUID.randomUUID()).when(call).getUuid();
        doReturn(Call.State.ACTIVE).when(call).getState();
        doReturn(TEST_NUMBER).when(call).getUri();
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
                mConnectionService.onCreateOutgoingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause()).isNotNull();
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    @Test
    public void onCreateOutgoingConnection_deviceReturnsNull_returnsFailedConn() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);
        doReturn(null).when(mockCallingDevice).onCreateOutgoingConnection(any());

        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        Connection connection =
                mConnectionService.onCreateOutgoingConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    // onCreateUnknownConnection

    @Test
    public void onCreateUnknownConnection_validRequest_returnsConnection() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        BluetoothCallingConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mConnectionService.onCreateUnknownConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(((BluetoothConnection) connection).getDevice()).isEqualTo(mDevice);
        assertThat(((BluetoothConnection) connection).getUUID()).isEqualTo(call.getUuid());
    }

    @Test
    public void onCreateUnknownConnection_phoneAccountIsNull_returnsFailedConn() {
        doReturn(null).when(mTelecomManager).getPhoneAccount(any());
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        doReturn(Uri.fromParts(PhoneAccount.SCHEME_TEL, TEST_NUMBER, null))
                .when(connectionRequest)
                .getAddress();

        BluetoothCallingConnectionService.onCallChanged(mDevice, call);

        Connection connection =
                mConnectionService.onCreateUnknownConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause()).isNotNull();
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    @Test
    public void onCreateUnknownConnection_deviceReturnsNull_returnsFailedConn() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);
        doReturn(null).when(mockCallingDevice).onCreateUnknownConnection(any());

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(UUID.randomUUID()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        Connection connection =
                mConnectionService.onCreateUnknownConnection(
                        getPhoneAccountHandle(mDevice), connectionRequest);

        assertThat(connection).isNotNull();
        assertThat(connection.getState()).isEqualTo(Connection.STATE_DISCONNECTED);
        assertThat(connection.getDisconnectCause().getCode()).isEqualTo(DisconnectCause.ERROR);
    }

    // onCreateIncomingConnectionFailed

    @Test
    public void testOnCreateIncomingConnectionFailed_validRequest_deviceInvokesReject() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = spy(getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, null, true));

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        BluetoothCallingConnectionService.onCallChanged(mDevice, call);

        PhoneAccountHandle handle = getPhoneAccountHandle(mDevice);
        mConnectionService.onCreateIncomingConnectionFailed(handle, connectionRequest);

        verify(call).reject();
    }

    @Test
    public void testOnCreateIncomingConnectionFailed_deviceReturnsNull_deviceDoesntInvokeReject() {
        createService();
        setupDeviceConnection(mDevice);

        DirectCall call = spy(getDirectCall(mDevice, Call.State.INCOMING, TEST_NUMBER, null, true));

        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();

        BluetoothCallingConnectionService.onCallChanged(mDevice, call);

        // Disconnect the device
        BluetoothCallingConnectionService.onConnectionStateChanged(
                mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
        assertThat(mConnectionService.getCallingDevice(mDevice)).isNull();

        PhoneAccountHandle handle = getPhoneAccountHandle(mDevice);
        mConnectionService.onCreateIncomingConnectionFailed(handle, connectionRequest);

        verify(call, never()).reject();
    }

    // onConference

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
        mConnectionService.onConference(connection1, connection2);

        // No assertions needed, the test passes if no exception is thrown.
    }

    @Test
    public void onConference_differentDevices_doesNotCallDevice() {
        createService();
        setupDeviceConnection(mDevice);
        setupDeviceConnection(mDevice2);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);

        BluetoothConnection connection1 = mock(BluetoothConnection.class);
        BluetoothConnection connection2 = mock(BluetoothConnection.class);
        doReturn(mDevice).when(connection1).getDevice();
        doReturn(mDevice2).when(connection2).getDevice();

        mConnectionService.onConference(connection1, connection2);

        verify(mockCallingDevice, never()).onConference(any(), any());
    }

    @Test
    public void onConference_success_callsDevice() {
        createService();
        setupDeviceConnection(mDevice);

        BluetoothCallingDevice mockCallingDevice = mock(BluetoothCallingDevice.class);
        doReturn(mockCallingDevice).when(mConnectionService).getCallingDevice(mDevice);

        BluetoothConnection connection1 = mock(BluetoothConnection.class);
        BluetoothConnection connection2 = mock(BluetoothConnection.class);
        doReturn(mDevice).when(connection1).getDevice();
        doReturn(mDevice).when(connection2).getDevice();

        mConnectionService.onConference(connection1, connection2);

        verify(mockCallingDevice).onConference(connection1, connection2);
    }

    @Test
    public void onConference_nonBluetoothConnection1_doesNotCallDevice() {
        createService();
        Connection connection1 = mock(Connection.class);
        BluetoothConnection connection2 = mock(BluetoothConnection.class);
        mConnectionService.onConference(connection1, connection2);
        verify(mHeadsetClientService, never()).conference(any(), any(), any());
        verify(mCallAudioServer, never()).conference(any(), any(), any());
    }

    @Test
    public void onConference_nonBluetoothConnection2_doesNotCallDevice() {
        createService();
        BluetoothConnection connection1 = mock(BluetoothConnection.class);
        Connection connection2 = mock(Connection.class);
        mConnectionService.onConference(connection1, connection2);
        verify(mHeadsetClientService, never()).conference(any(), any(), any());
        verify(mCallAudioServer, never()).conference(any(), any(), any());
    }

    // onConnectionAdded

    @Test
    public void onConnectionAdded_validConnection_notifiesDevice() {
        createService();

        // Add device
        setupDeviceConnection(mDevice);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();

        // Add call that's a member of a conference
        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        BluetoothCallingConnectionService.onConferenceCallAdded(mDevice, conferenceCall);
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        conferenceCall.addCall(call);
        BluetoothCallingConnectionService.onCallChanged(mDevice, call);
        BluetoothCallingConnectionService.onConferenceCallChanged(mDevice, conferenceCall);

        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getConference()).isNotNull();
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(0);

        // Get Connection for the call
        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        BluetoothConnection connection =
                ((BluetoothConnection)
                        mConnectionService.onCreateUnknownConnection(
                                getPhoneAccountHandle(mDevice), connectionRequest));

        // Because connection isn't added, there shouldn't be a conference, or a parent
        assertThat(connection.isAssociated()).isFalse();
        assertThat(connection.getConference()).isNull();
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(0);

        // Add it
        mConnectionService.onConnectionAdded(connection);

        // Advance time and dispatch messages
        mTestLooper.moveTimeForward(200);
        mTestLooper.dispatchAll();

        assertThat(connection.isAssociated()).isTrue();

        // There should be a conference now with our one call, awaiting addition from Telecom
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(1);
        assertThat(connection.getConference()).isNotNull();
    }

    @Test
    public void onConnectionAdded_deviceAlreadyDisconnected_dropped() {
        createService();

        // Add device
        setupDeviceConnection(mDevice);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(mDevice);
        assertThat(callingDevice).isNotNull();

        // Add call that's a member of a conference
        ConferenceCall conferenceCall = new TestConferenceCall(mDevice, -2);
        BluetoothCallingConnectionService.onConferenceCallAdded(mDevice, conferenceCall);
        DirectCall call = getDirectCall(mDevice, Call.State.ACTIVE, TEST_NUMBER, null, true);
        BluetoothCallingConnectionService.onCallAdded(mDevice, call);
        conferenceCall.addCall(call);
        BluetoothCallingConnectionService.onCallChanged(mDevice, call);
        BluetoothCallingConnectionService.onConferenceCallChanged(mDevice, conferenceCall);

        assertThat(callingDevice.getCalls().size()).isEqualTo(1);
        assertThat(callingDevice.getConference()).isNotNull();
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(0);

        // Get Connection for the call
        Bundle extras = new Bundle();
        extras.putParcelable(
                TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, new ParcelUuid(call.getUuid()));
        ConnectionRequest connectionRequest = mock(ConnectionRequest.class);
        doReturn(extras).when(connectionRequest).getExtras();
        BluetoothConnection connection =
                ((BluetoothConnection)
                        mConnectionService.onCreateUnknownConnection(
                                getPhoneAccountHandle(mDevice), connectionRequest));

        // Because connection isn't added, there shouldn't be a conference, or a parent
        assertThat(connection.isAssociated()).isFalse();
        assertThat(connection.getConference()).isNull();
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(0);

        // Disconnect the device
        BluetoothCallingConnectionService.onConnectionStateChanged(
                mDevice, STATE_DISCONNECTED, STATE_CONNECTED);
        assertThat(mConnectionService.getCallingDevice(mDevice)).isNull();
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(0);

        // Now add the connection
        mConnectionService.onConnectionAdded(connection);

        // Advance time and dispatch messages. The moveTimeForward is needed because the connection
        // added callback from Telecom doesn't actually match with when the connection is added and
        // otherwise usable in Telecom (their bug). We post a message to the service Looper to
        // give the connection the time to settle that it needs. Remove this if Telecom ever fixes
        // their bug
        mTestLooper.moveTimeForward(200);
        mTestLooper.dispatchAll();

        // It shouldn't have gotten added, there should be no device, connections or conference
        assertThat(connection.isAssociated()).isFalse();
        assertThat(mConnectionService.getCallingDevice(mDevice)).isNull();
        assertThat(mConnectionService.getAllConferences().size()).isEqualTo(0);
    }

    @Test
    public void onConnectionAdded_nonBluetoothConnection_doesNotCrash() {
        createService();

        // Add non-Bluetooth connection
        Connection connection = mock(Connection.class);
        mConnectionService.onConnectionAdded(connection);

        // Advance time and dispatch messages
        mTestLooper.moveTimeForward(200);
        mTestLooper.dispatchAll();

        // The request should be dropped. There should be no cast to BluetoothConnection, which
        // would ultimately cause a class cast exception. There's unfortunately nothing to verify
        // here besides the fact that we don't crash, as no external state is changed and the
        // function in question doesn't have a return value.
    }

    // ---------------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------------

    @Test
    public void dump_validService_doesNotCrash() {
        createService();
        setupDeviceConnection(mDevice);

        StringBuilder sb = new StringBuilder();
        BluetoothCallingConnectionService.dump(sb);

        assertThat(sb.toString()).contains("BluetoothCallingConnectionService:");
        assertThat(sb.toString()).contains("Devices (size=");
    }

    @Test
    public void dump_whenServiceNull_outputsNull() {
        createService();
        mConnectionService.onDestroy();

        StringBuilder sb = new StringBuilder();
        BluetoothCallingConnectionService.dump(sb);

        assertThat(sb.toString()).contains("null");
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private void createService() {
        mConnectionService.onCreate();
    }

    // TODO (Flags.call_audio_server): Remove this once flag is removed
    private void makeHeadsetClientServiceUnavailable() {
        doReturn(Optional.empty()).when(mProfileManager).getHeadsetClient();
    }

    private static void makeCallAudioServerUnavailable() {
        ExtendedMockito.doReturn(null).when(() -> CallAudioServer.getInstance());
    }

    private PhoneAccountHandle getPhoneAccountHandle(BluetoothDevice device) {
        return new PhoneAccountHandle(
                new ComponentName(mConnectionService, BluetoothCallingConnectionService.class),
                device.getAddress());
    }

    private PhoneAccount getPhoneAccount(BluetoothDevice device) {
        PhoneAccountHandle handle = getPhoneAccountHandle(device);
        Uri uri =
                Uri.fromParts(
                        BluetoothCallingConnectionService.URI_SCHEME, device.getAddress(), null);
        return new PhoneAccount.Builder(handle, "bt_calling-" + device.toString())
                .setAddress(uri)
                .setSupportedUriSchemes(Arrays.asList(PhoneAccount.SCHEME_TEL))
                .setCapabilities(PhoneAccount.CAPABILITY_CALL_PROVIDER)
                .build();
    }

    private BluetoothCallingDevice setupDeviceConnection(BluetoothDevice device) {
        mConnectionService.onConnectionStateChanged(device, STATE_CONNECTED, STATE_CONNECTING);
        BluetoothCallingDevice callingDevice = mConnectionService.getCallingDevice(device);
        assertThat(callingDevice).isNotNull();
        assertThat(callingDevice.getDevice()).isEqualTo(device);
        return callingDevice;
    }

    private static DirectCall getDirectCall(
            BluetoothDevice device,
            Call.State state,
            String uri,
            ConferenceCall parent,
            boolean isInBandRing) {
        DirectCall call = new TestDirectCall(device, 0);
        call.setState(state);
        call.setUri(uri);
        call.setParent(parent);
        call.setFeature(Call.Feature.IN_BAND_RING, isInBandRing);
        return call;
    }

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
