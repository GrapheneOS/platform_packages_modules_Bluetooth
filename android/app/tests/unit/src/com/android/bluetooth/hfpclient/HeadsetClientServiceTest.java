/*
 * Copyright (C) 2017 The Android Open Source Project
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

import static android.bluetooth.BluetoothHeadsetClient.STATE_AUDIO_CONNECTED;
import static android.bluetooth.BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN;
import static android.bluetooth.BluetoothProfile.HEADSET_CLIENT;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;
import static android.bluetooth.BluetoothStatusCodes.FEATURE_NOT_CONFIGURED;
import static android.bluetooth.BluetoothStatusCodes.FEATURE_NOT_SUPPORTED;
import static android.bluetooth.BluetoothStatusCodes.FEATURE_SUPPORTED;
import static android.content.pm.PackageManager.FEATURE_WATCH;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetSystemService;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ACTIVE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_DIALING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_INCOMING;
import static com.android.bluetooth.hfpclient.HeadsetClientService.MAX_HFP_SCO_VOICE_CALL_VOLUME;
import static com.android.bluetooth.hfpclient.HeadsetClientService.MIN_HFP_SCO_VOICE_CALL_VOLUME;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyByte;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClient.NetworkServiceState;
import android.bluetooth.BluetoothSinkAudioPolicy;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.media.AudioManager;
import android.os.BatteryManager;
import android.platform.test.annotations.DisableFlags;
import android.platform.test.flag.junit.SetFlagsRule;

import androidx.test.filters.MediumTest;

import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.btservice.ProfileManager;
import com.android.bluetooth.btservice.RemoteDevices;
import com.android.bluetooth.call_audio.sink.CallAudioServer;
import com.android.bluetooth.flags.Flags;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Test cases for {@link HeadsetClientService}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class HeadsetClientServiceTest {
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private Context mContext;
    @Mock private AdapterService mAdapterService;
    @Mock private CallAudioServer mCallAudioServer;
    @Mock private HeadsetClientStateMachine mStateMachine;
    @Mock private HeadsetClientNativeInterface mNativeInterface;
    @Mock private RemoteDevices mRemoteDevices;
    @Mock private ProfileManager mProfileManager;
    @Mock private PackageManager mPackageManager;
    @Mock private BatteryManager mBatteryManager;
    @Mock private AudioManager mMockAudioManager;
    private final BluetoothDevice mDevice = getTestDevice(0);

    private HeadsetClientService mService;

    private BroadcastReceiver mBroadcastReceiver;

    @Before
    public void setUp() {
        mockGetSystemService(mAdapterService, AudioManager.class, mMockAudioManager);
        mockGetSystemService(mAdapterService, BatteryManager.class, mBatteryManager);
        doReturn(mRemoteDevices).when(mAdapterService).getRemoteDevices();
        doReturn(Optional.of(mCallAudioServer)).when(mAdapterService).getCallAudioServer();
        doReturn(mPackageManager).when(mAdapterService).getPackageManager();
        doReturn(mProfileManager).when(mAdapterService).getProfileManager();
    }

    // ---------------------------------------------------------------------------------------------
    // Service Lifecycle & Initialization
    // ---------------------------------------------------------------------------------------------

    @Test
    public void initialize_registersReceiver() {
        startService();
    }

    @Test
    public void cleanup_unregistersReceiver() {
        startService();

        mService.cleanup();
        verify(mAdapterService).unregisterReceiver(mBroadcastReceiver);
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void initialize_whenNotWatch_startsConnectionService() {
        doReturn(false).when(mPackageManager).hasSystemFeature(FEATURE_WATCH);

        HeadsetClientService service = new HeadsetClientService(mAdapterService, mNativeInterface);

        verify(mAdapterService).startService(any(Intent.class));

        service.cleanup();
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void initialize_whenIsWatch_doesNotStartConnectionService() {
        doReturn(true).when(mPackageManager).hasSystemFeature(FEATURE_WATCH);

        HeadsetClientService service = new HeadsetClientService(mAdapterService, mNativeInterface);

        verify(mAdapterService, never()).startService(any(Intent.class));

        service.cleanup();
    }

    @Test
    public void initBinder_returnsBinder() {
        startService();

        assertThat(mService.initBinder()).isNotNull();
    }

    // ---------------------------------------------------------------------------------------------
    // Device Connection Management (Connect, Disconnect, getConnectedDevices, etc.)
    // ---------------------------------------------------------------------------------------------

    @Test
    public void connect_policyAllowed_requestsStateMachineConnect() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        doReturn(CONNECTION_POLICY_ALLOWED)
                .when(mAdapterService)
                .getProfileConnectionPolicy(mDevice, HEADSET_CLIENT);

        assertThat(mService.connect(mDevice)).isTrue();
        verify(mStateMachine).connect();
    }

    @Test
    public void connect_policyForbidden_requestRejected() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        doReturn(CONNECTION_POLICY_FORBIDDEN)
                .when(mAdapterService)
                .getProfileConnectionPolicy(mDevice, HEADSET_CLIENT);

        assertThat(mService.connect(mDevice)).isFalse();
        verify(mStateMachine, never()).connect();
    }

    @Test
    public void connect_policyUnknown_requestsStateMachineConnect() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        doReturn(CONNECTION_POLICY_UNKNOWN)
                .when(mAdapterService)
                .getProfileConnectionPolicy(mDevice, HEADSET_CLIENT);

        assertThat(mService.connect(mDevice)).isTrue();
        verify(mStateMachine).connect();
    }

    @Test
    public void connect_deviceAlreadyConnected_requestsStateMachineConnect() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        doReturn(CONNECTION_POLICY_ALLOWED)
                .when(mAdapterService)
                .getProfileConnectionPolicy(mDevice, HEADSET_CLIENT);

        assertThat(mService.connect(mDevice)).isTrue();
        verify(mStateMachine).connect();
    }

    @Test
    public void disconnect_deviceExists_requestStateMachineDisconnect() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.disconnect(mDevice)).isTrue();
        verify(mStateMachine).disconnect();
    }

    @Test
    public void disconnect_deviceDoesNotExist_doesNothing() {
        startService();

        assertThat(mService.disconnect(mDevice)).isFalse();
        verify(mStateMachine, never()).disconnect();
    }

    @Test
    public void getConnectedDevices_whenNoDevices_returnsEmptyList() {
        startService();

        assertThat(mService.getConnectedDevices()).isEmpty();
    }

    @Test
    public void getConnectedDevices_whenOneConnectedDevice_returnsDevice() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        List<BluetoothDevice> devices = mService.getConnectedDevices();
        assertThat(devices).containsExactly(mDevice);
    }

    @Test
    public void getConnectedDevices_whenOneDisconnectedDevice_returnsEmptyList() {
        startService();
        doReturn(STATE_DISCONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        List<BluetoothDevice> devices = mService.getConnectedDevices();
        assertThat(devices).isEmpty();
    }

    @Test
    public void getConnectedDevices_whenMultipleDevices_returnsOnlyConnectedDevices() {
        startService();
        BluetoothDevice connectedDevice1 = getTestDevice(0);
        HeadsetClientStateMachine sm1 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm1).getConnectionState();
        mService.getStateMachineMap().put(connectedDevice1, sm1);

        BluetoothDevice connectingDevice = getTestDevice(1);
        HeadsetClientStateMachine sm2 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTING).when(sm2).getConnectionState();
        mService.getStateMachineMap().put(connectingDevice, sm2);

        BluetoothDevice disconnectedDevice = getTestDevice(2);
        HeadsetClientStateMachine sm3 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_DISCONNECTED).when(sm3).getConnectionState();
        mService.getStateMachineMap().put(disconnectedDevice, sm3);

        BluetoothDevice connectedDevice2 = getTestDevice(3);
        HeadsetClientStateMachine sm4 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm4).getConnectionState();
        mService.getStateMachineMap().put(connectedDevice2, sm4);

        List<BluetoothDevice> devices = mService.getConnectedDevices();
        assertThat(devices).containsExactly(connectedDevice1, connectedDevice2);
    }

    @Test
    public void getDevicesMatchingConnectionStates_whenNoDevices_returnsEmptyList() {
        startService();
        int[] states = {STATE_CONNECTED, STATE_CONNECTING};
        assertThat(mService.getDevicesMatchingConnectionStates(states)).isEmpty();
    }

    @Test
    public void getDevicesMatchingConnectionStates_whenEmptyStates_returnsEmptyList() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        int[] states = {};
        assertThat(mService.getDevicesMatchingConnectionStates(states)).isEmpty();
    }

    @Test
    public void getDevicesMatchingConnectionStates_withSingleStateMatch_returnsMatchingDevice() {
        startService();
        BluetoothDevice connectedDevice = getTestDevice(0);
        HeadsetClientStateMachine sm1 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm1).getConnectionState();
        mService.getStateMachineMap().put(connectedDevice, sm1);

        BluetoothDevice connectingDevice = getTestDevice(1);
        HeadsetClientStateMachine sm2 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTING).when(sm2).getConnectionState();
        mService.getStateMachineMap().put(connectingDevice, sm2);

        int[] states = {STATE_CONNECTED};
        List<BluetoothDevice> devices = mService.getDevicesMatchingConnectionStates(states);
        assertThat(devices).containsExactly(connectedDevice);
    }

    @Test
    public void getDevicesMatchingConnectionStates_withMultipleStateMatch_returnsMatchingDevices() {
        startService();
        BluetoothDevice connectedDevice = getTestDevice(0);
        HeadsetClientStateMachine sm1 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm1).getConnectionState();
        mService.getStateMachineMap().put(connectedDevice, sm1);

        BluetoothDevice connectingDevice = getTestDevice(1);
        HeadsetClientStateMachine sm2 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTING).when(sm2).getConnectionState();
        mService.getStateMachineMap().put(connectingDevice, sm2);

        BluetoothDevice disconnectedDevice = getTestDevice(2);
        HeadsetClientStateMachine sm3 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_DISCONNECTED).when(sm3).getConnectionState();
        mService.getStateMachineMap().put(disconnectedDevice, sm3);

        int[] states = {STATE_CONNECTED, STATE_CONNECTING};
        List<BluetoothDevice> devices = mService.getDevicesMatchingConnectionStates(states);
        assertThat(devices).containsExactly(connectedDevice, connectingDevice);
    }

    @Test
    public void getDevicesMatchingConnectionStates_whenNoMatch_returnsEmptyList() {
        startService();
        BluetoothDevice connectedDevice = getTestDevice(0);
        HeadsetClientStateMachine sm1 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm1).getConnectionState();
        mService.getStateMachineMap().put(connectedDevice, sm1);

        BluetoothDevice connectingDevice = getTestDevice(1);
        HeadsetClientStateMachine sm2 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTING).when(sm2).getConnectionState();
        mService.getStateMachineMap().put(connectingDevice, sm2);

        int[] states = {STATE_DISCONNECTED, STATE_DISCONNECTING};
        List<BluetoothDevice> devices = mService.getDevicesMatchingConnectionStates(states);
        assertThat(devices).isEmpty();
    }

    @Test
    public void getConnectionState_deviceExists_returnsConnectionState() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.getConnectionState(mDevice)).isEqualTo(STATE_CONNECTED);
    }

    @Test
    public void getConnectionState_deviceDoesNotExist_returnsDisconnected() {
        startService();
        assertThat(mService.getConnectionState(mDevice)).isEqualTo(STATE_DISCONNECTED);
    }

    @Test
    public void setConnectionPolicy_toAllowed_deviceConnects() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        doAnswer(
                        invocation -> {
                            BluetoothDevice device = invocation.getArgument(0);
                            int policy = invocation.getArgument(2);
                            doReturn(policy)
                                    .when(mAdapterService)
                                    .getProfileConnectionPolicy(device, HEADSET_CLIENT);
                            return true;
                        })
                .when(mAdapterService)
                .setProfileConnectionPolicy(
                        any(BluetoothDevice.class), eq(HEADSET_CLIENT), anyInt());

        mService.setConnectionPolicy(mDevice, CONNECTION_POLICY_ALLOWED);
        verify(mAdapterService)
                .setProfileConnectionPolicy(mDevice, HEADSET_CLIENT, CONNECTION_POLICY_ALLOWED);
        verify(mStateMachine).connect();
    }

    @Test
    public void setConnectionPolicy_toForbidden_deviceDisconnects() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        doAnswer(
                        invocation -> {
                            BluetoothDevice device = invocation.getArgument(0);
                            int policy = invocation.getArgument(2);
                            doReturn(policy)
                                    .when(mAdapterService)
                                    .getProfileConnectionPolicy(device, HEADSET_CLIENT);
                            return true;
                        })
                .when(mAdapterService)
                .setProfileConnectionPolicy(
                        any(BluetoothDevice.class), eq(HEADSET_CLIENT), anyInt());

        mService.setConnectionPolicy(mDevice, CONNECTION_POLICY_FORBIDDEN);
        verify(mAdapterService)
                .setProfileConnectionPolicy(mDevice, HEADSET_CLIENT, CONNECTION_POLICY_FORBIDDEN);
        verify(mStateMachine).disconnect();
    }

    // ---------------------------------------------------------------------------------------------
    // Device State Queries
    // ---------------------------------------------------------------------------------------------

    @Test
    public void getNetworkServiceState_whenDeviceExists_returnsState() {
        startService();
        NetworkServiceState state = new NetworkServiceState(mDevice, true, "operator", 4, false);
        doReturn(state).when(mStateMachine).getNetworkServiceState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.getNetworkServiceState(mDevice)).isEqualTo(state);
    }

    @Test
    public void getNetworkServiceState_deviceDoesNotExist_returnsNull() {
        startService();

        assertThat(mService.getNetworkServiceState(mDevice)).isNull();
    }

    @Test
    public void getSubscriberInfo_deviceExists_returnsInfo() {
        startService();
        doReturn("1234567890").when(mStateMachine).getSubscriberInfo();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.getSubscriberInfo(mDevice)).isEqualTo("1234567890");
    }

    @Test
    public void getSubscriberInfo_deviceDoesNotExist_returnsNull() {
        startService();

        assertThat(mService.getSubscriberInfo(mDevice)).isNull();
    }

    @Test
    public void getRemoteBatteryLevel_deviceExists_returnsLevel() {
        startService();
        doReturn(5).when(mStateMachine).getRemoteBatteryLevel();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.getRemoteBatteryLevel(mDevice)).isEqualTo(5);
    }

    @Test
    public void getRemoteBatteryLevel_deviceDoesNotExist_returnsZero() {
        startService();

        assertThat(mService.getRemoteBatteryLevel(mDevice)).isEqualTo(0);
    }

    @Test
    public void getCurrentAgFeatures_deviceExists_returnsFeatures() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        HashSet<Integer> features = new HashSet<>();
        features.add(1); // Arbitrary, value doesn't exactly matter for the purpose of the test
        doReturn(features).when(mStateMachine).getCurrentAgFeatures();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.getCurrentAgFeatures(mDevice)).isEqualTo(features);
    }

    @Test
    public void getCurrentAgFeatures_deviceDoesNotExist_returnsEmptySet() {
        startService();

        assertThat(mService.getCurrentAgFeatures(mDevice)).isEmpty();
    }

    // ---------------------------------------------------------------------------------------------
    // SCO Audio Route Management (connectAudio, disconnectAudio, Policy)
    // ---------------------------------------------------------------------------------------------

    @Test
    public void getAudioState_deviceExists_returnsAudioState() {
        startService();
        doReturn(STATE_AUDIO_CONNECTED).when(mStateMachine).getAudioState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.getAudioState(mDevice)).isEqualTo(STATE_AUDIO_CONNECTED);
    }

    @Test
    public void getAudioState_deviceDoesNotExist_returnsDisconnected() {
        startService();

        assertThat(mService.getAudioState(mDevice)).isEqualTo(STATE_AUDIO_DISCONNECTED);
    }

    @Test
    public void connectAudio_deviceExists_requestsConnectAudio() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        doReturn(STATE_AUDIO_DISCONNECTED).when(mStateMachine).getAudioState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.connectAudio(mDevice)).isTrue();
        verify(mStateMachine).connectAudio();
    }

    @Test
    public void connectAudio_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.connectAudio(mDevice)).isFalse();
        verify(mStateMachine, never()).connectAudio();
    }

    @Test
    public void disconnectAudio_deviceExists_requestsDisconnectAudio() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        doReturn(STATE_AUDIO_CONNECTED).when(mStateMachine).getAudioState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.disconnectAudio(mDevice)).isTrue();
        verify(mStateMachine).disconnectAudio();
    }

    @Test
    public void disconnectAudio_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.disconnectAudio(mDevice)).isFalse();
        verify(mStateMachine, never()).disconnectAudio();
    }

    @Test
    public void isScoRouted_deviceConnectedAndScoOn_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        doReturn(STATE_AUDIO_CONNECTED).when(mStateMachine).getAudioState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.isScoRouted()).isTrue();
    }

    @Test
    public void isScoRouted_deviceConnectedAndScoOff_returnsFalse() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        doReturn(STATE_AUDIO_DISCONNECTED).when(mStateMachine).getAudioState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.isScoRouted()).isFalse();
    }

    @Test
    public void isScoRouted_noConnectedDevices_returnsFalse() {
        startService();
        assertThat(mService.isScoRouted()).isFalse();
    }

    @Test
    public void setAudioRouteAllowed_deviceExists_requestsSetAudioRouteAllowed() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        mService.setAudioRouteAllowed(mDevice, true);
        verify(mStateMachine).setLegacyAudioRouteAllowed(true);
    }

    @Test
    public void setAudioRouteAllowed_deviceDoesNotExist_doesNothing() {
        startService();

        mService.setAudioRouteAllowed(mDevice, true);
        verify(mStateMachine, never()).setLegacyAudioRouteAllowed(true);
    }

    @Test
    public void getAudioRouteAllowed_deviceExistsRouteAllowed_returnsTrue() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        doReturn(true).when(mStateMachine).getLegacyAudioRouteAllowed();

        assertThat(mService.getAudioRouteAllowed(mDevice)).isTrue();
    }

    @Test
    public void getAudioRouteAllowed_deviceExistsRouteNotAllowed_returnsFalse() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        doReturn(false).when(mStateMachine).getLegacyAudioRouteAllowed();

        assertThat(mService.getAudioRouteAllowed(mDevice)).isFalse();
    }

    @Test
    public void getAudioRouteAllowed_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.getAudioRouteAllowed(mDevice)).isFalse();
    }

    @Test
    public void setAudioPolicy_setsPolicyOnStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        BluetoothSinkAudioPolicy policy = new BluetoothSinkAudioPolicy.Builder().build();
        mService.setAudioPolicy(mDevice, policy);

        verify(mStateMachine).setAudioPolicy(eq(policy));
    }

    @Test
    public void getAudioPolicyRemoteSupported_deviceExistsPolicySupported_returnsSupported() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        doReturn(FEATURE_SUPPORTED).when(mStateMachine).getAudioPolicyRemoteSupported();

        assertThat(mService.getAudioPolicyRemoteSupported(mDevice)).isEqualTo(FEATURE_SUPPORTED);
    }

    @Test
    public void getAudioPolicyRemoteSupported_deviceExistsPolicyNotSupported_returnsFalse() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        doReturn(FEATURE_NOT_SUPPORTED).when(mStateMachine).getAudioPolicyRemoteSupported();

        assertThat(mService.getAudioPolicyRemoteSupported(mDevice))
                .isEqualTo(FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void
            getAudioPolicyRemoteSupported_deviceExistsPolicyNotConfigured_returnsNotConfigured() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        doReturn(FEATURE_NOT_CONFIGURED).when(mStateMachine).getAudioPolicyRemoteSupported();

        assertThat(mService.getAudioPolicyRemoteSupported(mDevice))
                .isEqualTo(FEATURE_NOT_CONFIGURED);
    }

    @Test
    public void getAudioPolicyRemoteSupported_deviceDoesNotExist_returnsNotConfigured() {
        startService();

        assertThat(mService.getAudioPolicyRemoteSupported(mDevice))
                .isEqualTo(FEATURE_NOT_CONFIGURED);
    }

    // ---------------------------------------------------------------------------------------------
    // Call & Conference Operations
    // ---------------------------------------------------------------------------------------------

    @Test
    public void acceptCall_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        int flags = 1;
        assertThat(mService.acceptCall(mDevice, flags)).isTrue();
        verify(mStateMachine).acceptCall(flags);
    }

    @Test
    public void acceptCall_twoDevicesExistsOneAlreadyInCall_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        BluetoothDevice device2 = getTestDevice(1);
        HeadsetClientStateMachine sm2 = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm2).getConnectionState();
        mService.getStateMachineMap().put(device2, sm2);

        int flags = 1;
        assertThat(mService.acceptCall(mDevice, flags)).isTrue();
        verify(mStateMachine).acceptCall(flags);
        verify(sm2).terminateCall(null);
    }

    @Test
    public void acceptCall_deviceDoesNotExist_returnsFalse() {
        startService();

        int flags = 1;
        assertThat(mService.acceptCall(mDevice, flags)).isFalse();
        verify(mStateMachine, never()).acceptCall(flags);
    }

    @Test
    public void holdCall_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.holdCall(mDevice)).isTrue();
        verify(mStateMachine).holdCall();
    }

    @Test
    public void holdCall_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.holdCall(mDevice)).isFalse();
        verify(mStateMachine, never()).holdCall();
    }

    @Test
    public void rejectCall_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.rejectCall(mDevice)).isTrue();
        verify(mStateMachine).rejectCall();
    }

    @Test
    public void rejectCall_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.rejectCall(mDevice)).isFalse();
        verify(mStateMachine, never()).rejectCall();
    }

    @Test
    public void terminateCall_deviceExistsUuidProvided_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        UUID uuid1 = UUID.randomUUID();
        assertThat(mService.terminateCall(mDevice, uuid1)).isTrue();
        verify(mStateMachine).terminateCall(uuid1);
    }

    @Test
    public void terminateCall_deviceExistsNullUuid_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.terminateCall(mDevice, null)).isTrue();
        verify(mStateMachine).terminateCall(null);
    }

    @Test
    public void terminateCall_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.terminateCall(mDevice, null)).isFalse();
        verify(mStateMachine, never()).terminateCall(any());
    }

    @Test
    public void enterPrivateMode_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        int callIndex = 1;
        assertThat(mService.enterPrivateMode(mDevice, callIndex)).isTrue();
        verify(mStateMachine).enterPrivateMode(callIndex);
    }

    @Test
    public void enterPrivateMode_deviceDoesNotExist_returnsFalse() {
        startService();

        int callIndex = 1;
        assertThat(mService.enterPrivateMode(mDevice, callIndex)).isFalse();
        verify(mStateMachine, never()).enterPrivateMode(anyInt());
    }

    @Test
    public void sendDTMF_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        byte dtmf = 0x1;
        assertThat(mService.sendDTMF(mDevice, dtmf)).isTrue();
        verify(mStateMachine).sendDtmf(dtmf);
    }

    @Test
    public void sendDTMF_deviceDoesNotExist_returnsFalse() {
        startService();

        byte dtmf = 0x1;
        assertThat(mService.sendDTMF(mDevice, dtmf)).isFalse();
        verify(mStateMachine, never()).sendDtmf(anyByte());
    }

    @Test
    public void explicitCallTransfer_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.explicitCallTransfer(mDevice)).isTrue();
        verify(mStateMachine).transferCall();
    }

    @Test
    public void explicitCallTransfer_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.explicitCallTransfer(mDevice)).isFalse();
        verify(mStateMachine, never()).transferCall();
    }

    @Test
    public void getCurrentCalls_deviceExistsAndHasCalls_returnsCalls() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        List<HfpClientCall> expectedCalls = new ArrayList<>();
        expectedCalls.add(createCall(1, CALL_STATE_ACTIVE));
        expectedCalls.add(createCall(2, CALL_STATE_HELD));
        expectedCalls.add(createCall(3, CALL_STATE_INCOMING));
        doReturn(expectedCalls).when(mStateMachine).getCurrentCalls();

        assertThat(mService.getCurrentCalls(mDevice)).isEqualTo(expectedCalls);
    }

    @Test
    public void getCurrentCalls_deviceDoesNotExist_returnsEmptyList() {
        startService();

        assertThat(mService.getCurrentCalls(mDevice)).isEmpty();
    }

    @Test
    public void getCurrentConferenceCalls_deviceExistsAndHasCalls_returnsCalls() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);
        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE);
        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);
        doReturn(conference).when(mStateMachine).getCurrentConferenceCall();

        assertThat(mService.getCurrentConferenceCalls(mDevice)).containsExactly(conference);
    }

    @Test
    public void getCurrentConferenceCalls_deviceDoesNotExist_returnsEmptyList() {
        startService();

        assertThat(mService.getCurrentConferenceCalls(mDevice)).isEmpty();
    }

    @Test
    public void dial_deviceExists_returnsDialingCall() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        HfpClientCall expectedCall = createCall(1, CALL_STATE_DIALING);
        doReturn(expectedCall).when(mStateMachine).dial(anyString());

        String number = "1234567890";
        assertThat(mService.dial(mDevice, number)).isEqualTo(expectedCall);
        verify(mStateMachine).dial(number);
    }

    @Test
    public void dial_deviceDoesNotExist_returnsNull() {
        startService();

        String number = "1234567890";
        assertThat(mService.dial(mDevice, number)).isNull();
        verify(mStateMachine, never()).dial(number);
    }

    @Test
    public void conference_whenDeviceExists_requestsConference() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        UUID uuid1 = UUID.randomUUID();
        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(mDevice, uuid1, uuid2);

        verify(mStateMachine).conference(uuid1, uuid2);
        assertThat(retVal).isTrue();
    }

    @Test
    public void conference_whenDeviceDoesNotExist_returnsFalse() {
        startService();

        UUID uuid1 = UUID.randomUUID();
        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(mDevice, uuid1, uuid2);

        assertThat(retVal).isFalse();
    }

    @Test
    public void conference_whenDeviceIsNull_returnsFalse() {
        startService();

        UUID uuid1 = UUID.randomUUID();
        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(null, uuid1, uuid2);

        assertThat(retVal).isFalse();
    }

    @Test
    public void conference_whenUuidOneIsNull_returnsFalse() {
        startService();

        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(mDevice, null, uuid2);

        assertThat(retVal).isFalse();
    }

    @Test
    public void conference_whenUuidTwoIsNull_returnsFalse() {
        startService();

        UUID uuid1 = UUID.randomUUID();
        boolean retVal = mService.conference(mDevice, uuid1, null);

        assertThat(retVal).isFalse();
    }

    // ---------------------------------------------------------------------------------------------
    // BVRA
    // ---------------------------------------------------------------------------------------------

    @Test
    public void startVoiceRecognition_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.startVoiceRecognition(mDevice)).isTrue();
        verify(mStateMachine).startVoiceRecognition();
    }

    @Test
    public void startVoiceRecognition_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.startVoiceRecognition(mDevice)).isFalse();
        verify(mStateMachine, never()).startVoiceRecognition();
    }

    @Test
    public void stopVoiceRecognition_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        assertThat(mService.stopVoiceRecognition(mDevice)).isTrue();
        verify(mStateMachine).stopVoiceRecognition();
    }

    @Test
    public void stopVoiceRecognition_deviceDoesNotExist_returnsFalse() {
        startService();

        assertThat(mService.stopVoiceRecognition(mDevice)).isFalse();
        verify(mStateMachine, never()).stopVoiceRecognition();
    }

    // ---------------------------------------------------------------------------------------------
    // Vendor AT Commands
    // ---------------------------------------------------------------------------------------------

    @Test
    public void sendVendorAtCommand_deviceExists_returnsTrue() {
        startService();
        doReturn(STATE_CONNECTED).when(mStateMachine).getConnectionState();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        int vendorId = 1;
        String command = "test";
        assertThat(mService.sendVendorAtCommand(mDevice, vendorId, command)).isTrue();
        verify(mStateMachine).sendVendorAtCommand(vendorId, command);
    }

    @Test
    public void sendVendorAtCommand_deviceDoesNotExist_returnsFalse() {
        startService();

        int vendorId = 1;
        String command = "test";
        assertThat(mService.sendVendorAtCommand(mDevice, vendorId, command)).isFalse();
        verify(mStateMachine, never()).sendVendorAtCommand(anyInt(), anyString());
    }

    // ---------------------------------------------------------------------------------------------
    // Native Message Routing
    // ---------------------------------------------------------------------------------------------

    @Test
    public void messageFromNative_isConnectionEvent_createsStateMachine() {
        startService();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING;
        mService.messageFromNative(event);

        assertThat(mService.getStateMachineMap().containsKey(mDevice)).isTrue();
    }

    @Test
    public void messageFromNative_isNotConnectionEvent_notifiesStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.device = mDevice;
        mService.messageFromNative(event);

        verify(mStateMachine).onStackEvent(event);
    }

    // ---------------------------------------------------------------------------------------------
    // Local Battery Level Changes
    // ---------------------------------------------------------------------------------------------

    @Test
    public void onBatteryLevelChanged_whenLevelChanges_notifiesStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        sendBatteryChangedIntent(50);

        verify(mStateMachine).onBatteryLevelChanged(eq(50));
    }

    @Test
    public void onBatteryLevelChanged_whenLevelUnchanged_doesNotNotifyStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        sendBatteryChangedIntent(50);
        sendBatteryChangedIntent(50);

        verify(mStateMachine).onBatteryLevelChanged(eq(50));
    }

    @Test
    public void updateBatteryLevel_notifiesStateMachine() {
        startService();
        setBatteryLevel(50);
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        mService.updateBatteryLevel();

        verify(mStateMachine).onBatteryLevelChanged(eq(50));
    }

    // ---------------------------------------------------------------------------------------------
    // Local Volume Level Changes
    // ---------------------------------------------------------------------------------------------

    @Test
    public void onVolumeChanged_forStreamTypeCall_notifiesStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        sendVolumeChangedIntent(AudioManager.STREAM_VOICE_CALL, 5);

        verify(mStateMachine).onVolumeChanged(eq(5));
    }

    @Test
    public void onVolumeChanged_forStreamTypeNotCall_doesNotNotifyStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        sendVolumeChangedIntent(AudioManager.STREAM_MUSIC, 5);

        verify(mStateMachine, never()).onVolumeChanged(anyInt());
    }

    // ---------------------------------------------------------------------------------------------
    // Local Microphone Mute State Changes
    // ---------------------------------------------------------------------------------------------

    @Test
    public void microphoneMuteStateChanged_toMuted_notifiesStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        sendMicrophoneMuteChangedIntent(true);

        verify(mStateMachine).onMicrophoneMuteChanged(true);
    }

    @Test
    public void microphoneMuteStateChanged_toUnmuted_notifiesStateMachine() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        sendMicrophoneMuteChangedIntent(false);

        verify(mStateMachine).onMicrophoneMuteChanged(false);
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities and Debug
    // ---------------------------------------------------------------------------------------------

    /**
     * Test AM to HF volume symmetric. The test takes the AM volume range 1-10 and HF 1-15. All the
     * AM values are mapped with corresponding HF values. After all collected, the test converts
     * back HF values and checks if they match AM. This proves that the conversion is symmetric.
     */
    @Test
    public void amToHfVol_andHfToAmVol_withAmLowerRange_isSymmetric() {
        int amMin = 1;
        int amMax = 10;
        Map<Integer, Integer> amToHfMap = new HashMap<>();

        assertThat(amMax).isLessThan(MAX_HFP_SCO_VOICE_CALL_VOLUME);

        doReturn(amMax).when(mMockAudioManager).getStreamMaxVolume(anyInt());
        doReturn(amMin).when(mMockAudioManager).getStreamMinVolume(anyInt());

        HeadsetClientService service = new HeadsetClientService(mAdapterService, mNativeInterface);

        for (int i = amMin; i <= amMax; i++) {
            // Collect AM to HF conversion
            amToHfMap.put(i, service.amToHfVol(i));
        }

        for (Map.Entry entry : amToHfMap.entrySet()) {
            // Convert back from collected HF to AM and check if equal the saved AM value
            assertThat(service.hfToAmVol((int) entry.getValue())).isEqualTo(entry.getKey());
        }
    }

    /**
     * Test HF to AM volume symmetric. The test takes the AM volume range 1-20 and HF 1-15. All the
     * HF values are mapped with corresponding AM values. After all collected, the test converts
     * back AM values and checks if they match HF. This proves that the conversion is symmetric.
     */
    @Test
    public void amToHfVol_andHfToAmVol_withHfLowerRange_isSymmetric() {
        int amMin = 1;
        int amMax = 20;
        Map<Integer, Integer> hfToAmMap = new HashMap<>();

        assertThat(amMax).isGreaterThan(MAX_HFP_SCO_VOICE_CALL_VOLUME);

        doReturn(amMax).when(mMockAudioManager).getStreamMaxVolume(anyInt());
        doReturn(amMin).when(mMockAudioManager).getStreamMinVolume(anyInt());

        HeadsetClientService service = new HeadsetClientService(mAdapterService, mNativeInterface);

        for (int i = MIN_HFP_SCO_VOICE_CALL_VOLUME; i <= MAX_HFP_SCO_VOICE_CALL_VOLUME; i++) {
            // Collect HF to AM conversion
            hfToAmMap.put(i, service.hfToAmVol(i));
        }

        for (Map.Entry entry : hfToAmMap.entrySet()) {
            // Convert back from collected AM to HF and check if equal the saved HF value
            assertThat(service.amToHfVol((int) entry.getValue())).isEqualTo(entry.getKey());
        }
    }

    @Test
    public void dump_withStateMachine_doesNotCrash() {
        startService();
        mService.getStateMachineMap().put(mDevice, mStateMachine);

        mService.dump(new StringBuilder());
    }

    // ---------------------------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------------------------

    private void startService() {
        mService = new HeadsetClientService(mAdapterService, mNativeInterface);
        mService.setAvailable(true);

        // Grab the registered broadcast receiver so that we can send intents to it in the tests
        // without leveraging the system
        ArgumentCaptor<BroadcastReceiver> captor = ArgumentCaptor.forClass(BroadcastReceiver.class);
        verify(mAdapterService).registerReceiver(captor.capture(), any(IntentFilter.class));
        mBroadcastReceiver = captor.getValue();
        assertThat(mBroadcastReceiver).isNotNull();
    }

    private static HfpClientCall createCall(int id, int state) {
        HfpClientCall call = mock(HfpClientCall.class);
        doReturn(id).when(call).getProtocolId();
        doReturn(state).when(call).getHfpState();
        return call;
    }

    private static HfpClientConferenceCall createConference(
            int state, List<HfpClientCall> members) {
        // Use -2 to match the internal constant for a conference call's ID
        HfpClientConferenceCall conference = mock(HfpClientConferenceCall.class);
        doReturn(-2).when(conference).getProtocolId();
        doReturn(state).when(conference).getHfpState();
        doReturn(members).when(conference).getConferencedCalls();
        return conference;
    }

    private void setBatteryLevel(int batteryLevel) {
        doReturn(batteryLevel)
                .when(mBatteryManager)
                .getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
    }

    private void sendBatteryChangedIntent(int batteryLevel) {
        Intent intent = new Intent(Intent.ACTION_BATTERY_CHANGED);
        intent.putExtra(BatteryManager.EXTRA_LEVEL, batteryLevel);
        mBroadcastReceiver.onReceive(mContext, intent);
    }

    private void sendVolumeChangedIntent(int streamType, int volume) {
        Intent intent = new Intent(AudioManager.ACTION_VOLUME_CHANGED);
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_TYPE, streamType);
        intent.putExtra(AudioManager.EXTRA_VOLUME_STREAM_VALUE, volume);
        mBroadcastReceiver.onReceive(mContext, intent);
    }

    private void sendMicrophoneMuteChangedIntent(boolean muted) {
        doReturn(muted).when(mMockAudioManager).isMicrophoneMute();
        Intent intent = new Intent(AudioManager.ACTION_MICROPHONE_MUTE_CHANGED);
        mBroadcastReceiver.onReceive(mContext, intent);
    }
}
