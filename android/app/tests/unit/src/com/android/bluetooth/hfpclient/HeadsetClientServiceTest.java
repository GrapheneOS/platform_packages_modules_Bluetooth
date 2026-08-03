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

import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;
import static android.content.pm.PackageManager.FEATURE_WATCH;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetSystemService;
import static com.android.bluetooth.hfpclient.HeadsetClientService.MAX_HFP_SCO_VOICE_CALL_VOLUME;
import static com.android.bluetooth.hfpclient.HeadsetClientService.MIN_HFP_SCO_VOICE_CALL_VOLUME;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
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

import java.util.HashMap;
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
    @Mock private PackageManager mPackageManager;
    @Mock private BatteryManager mBatteryManager;
    @Mock private AudioManager mMockAudioManager;

    private HeadsetClientService mService;

    private BroadcastReceiver mBroadcastReceiver;

    @Before
    public void setUp() {
        mockGetSystemService(mAdapterService, AudioManager.class, mMockAudioManager);
        mockGetSystemService(mAdapterService, BatteryManager.class, mBatteryManager);
        doReturn(mRemoteDevices).when(mAdapterService).getRemoteDevices();
        doReturn(Optional.of(mCallAudioServer)).when(mAdapterService).getCallAudioServer();
        doReturn(mPackageManager).when(mAdapterService).getPackageManager();
    }

    // ---------------------------------------------------------------------------------------------
    // Service Lifecycle & Initialization
    // ---------------------------------------------------------------------------------------------

    @Test
    public void initialize_registersReceiver() {
        startService();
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

    // ---------------------------------------------------------------------------------------------
    // Device Connection Management (Connect, Disconnect, getConnectedDevices, etc.)
    // ---------------------------------------------------------------------------------------------

    @Test
    public void getConnectedDevices_whenNoDevices_returnsEmptyList() {
        startService();
        assertThat(mService.getConnectedDevices()).isEmpty();
    }

    @Test
    public void getConnectedDevices_whenOneConnectedDevice_returnsDevice() {
        startService();
        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine sm = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm).getConnectionState();
        mService.getStateMachineMap().put(device, sm);

        List<BluetoothDevice> devices = mService.getConnectedDevices();
        assertThat(devices).containsExactly(device);
    }

    @Test
    public void getConnectedDevices_whenOneDisconnectedDevice_returnsEmptyList() {
        startService();
        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine sm = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_DISCONNECTED).when(sm).getConnectionState();
        mService.getStateMachineMap().put(device, sm);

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
        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine sm = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(STATE_CONNECTED).when(sm).getConnectionState();
        mService.getStateMachineMap().put(device, sm);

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

    // ---------------------------------------------------------------------------------------------
    // Device State Queries
    // ---------------------------------------------------------------------------------------------

    @Test
    public void getNetworkServiceState_whenDeviceExists_returnsState() {
        startService();
        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine sm = Mockito.mock(HeadsetClientStateMachine.class);
        NetworkServiceState state = new NetworkServiceState(device, true, "operator", 4, false);
        doReturn(state).when(sm).getNetworkServiceState();
        mService.getStateMachineMap().put(device, sm);

        assertThat(mService.getNetworkServiceState(device)).isEqualTo(state);
    }

    @Test
    public void getNetworkServiceState_deviceDoesNotExist_returnsNull() {
        startService();
        BluetoothDevice device = getTestDevice(0);

        assertThat(mService.getNetworkServiceState(device)).isNull();
    }

    @Test
    public void getSubscriberInfo_deviceExists_returnsInfo() {
        startService();
        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine sm = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn("1234567890").when(sm).getSubscriberInfo();
        mService.getStateMachineMap().put(device, sm);

        assertThat(mService.getSubscriberInfo(device)).isEqualTo("1234567890");
    }

    @Test
    public void getSubscriberInfo_deviceDoesNotExist_returnsNull() {
        startService();
        BluetoothDevice device = getTestDevice(0);

        assertThat(mService.getSubscriberInfo(device)).isNull();
    }

    @Test
    public void getRemoteBatteryLevel_deviceExists_returnsLevel() {
        startService();
        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine sm = Mockito.mock(HeadsetClientStateMachine.class);
        doReturn(5).when(sm).getRemoteBatteryLevel();
        mService.getStateMachineMap().put(device, sm);

        assertThat(mService.getRemoteBatteryLevel(device)).isEqualTo(5);
    }

    @Test
    public void getRemoteBatteryLevel_deviceDoesNotExist_returnsZero() {
        startService();
        BluetoothDevice device = getTestDevice(0);

        assertThat(mService.getRemoteBatteryLevel(device)).isEqualTo(0);
    }

    // ---------------------------------------------------------------------------------------------
    // SCO Audio Route Management (connectAudio, disconnectAudio, Policy)
    // ---------------------------------------------------------------------------------------------

    @Test
    public void setAudioPolicy_setsPolicyOnStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        BluetoothSinkAudioPolicy policy = new BluetoothSinkAudioPolicy.Builder().build();
        mService.setAudioPolicy(device, policy);

        verify(mStateMachine).setAudioPolicy(eq(policy));
    }

    // ---------------------------------------------------------------------------------------------
    // Call & Conference Operations
    // ---------------------------------------------------------------------------------------------

    @Test
    public void conference_whenDeviceExists_requestsConference() {
        startService();

        BluetoothDevice device = getTestDevice(0);
        HeadsetClientStateMachine stateMachine = Mockito.mock(HeadsetClientStateMachine.class);
        mService.getStateMachineMap().put(device, stateMachine);

        UUID uuid1 = UUID.randomUUID();
        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(device, uuid1, uuid2);

        verify(stateMachine).conference(uuid1, uuid2);
        assertThat(retVal).isTrue();
    }

    @Test
    public void conference_whenDeviceDoesNotExist_returnsFalse() {
        startService();

        BluetoothDevice device = getTestDevice(0);

        UUID uuid1 = UUID.randomUUID();
        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(device, uuid1, uuid2);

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

        BluetoothDevice device = getTestDevice(0);

        UUID uuid2 = UUID.randomUUID();
        boolean retVal = mService.conference(device, null, uuid2);

        assertThat(retVal).isFalse();
    }

    @Test
    public void conference_whenUuidTwoIsNull_returnsFalse() {
        startService();

        BluetoothDevice device = getTestDevice(0);

        UUID uuid1 = UUID.randomUUID();
        boolean retVal = mService.conference(device, uuid1, null);

        assertThat(retVal).isFalse();
    }

    // ---------------------------------------------------------------------------------------------
    // Native Message Routing
    // ---------------------------------------------------------------------------------------------

    @Test
    public void messageFromNative_notifiesStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = device;
        mService.messageFromNative(event);

        verify(mStateMachine).onStackEvent(event);
    }

    // ---------------------------------------------------------------------------------------------
    // Local Battery Level Changes
    // ---------------------------------------------------------------------------------------------

    @Test
    public void onBatteryLevelChanged_whenLevelChanges_notifiesStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        sendBatteryChangedIntent(50);

        verify(mStateMachine).onBatteryLevelChanged(eq(50));
    }

    @Test
    public void onBatteryLevelChanged_whenLevelUnchanged_doesNotNotifyStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        sendBatteryChangedIntent(50);
        sendBatteryChangedIntent(50);

        verify(mStateMachine).onBatteryLevelChanged(eq(50));
    }

    @Test
    public void updateBatteryLevel_notifiesStateMachine() {
        startService();

        setBatteryLevel(50);

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        mService.updateBatteryLevel();

        verify(mStateMachine).onBatteryLevelChanged(eq(50));
    }

    // ---------------------------------------------------------------------------------------------
    // Local Volume Level Changes
    // ---------------------------------------------------------------------------------------------

    @Test
    public void onVolumeChanged_forStreamTypeCall_notifiesStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        sendVolumeChangedIntent(AudioManager.STREAM_VOICE_CALL, 5);

        verify(mStateMachine).onVolumeChanged(eq(5));
    }

    @Test
    public void onVolumeChanged_forStreamTypeNotCall_doesNotNotifyStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        sendVolumeChangedIntent(AudioManager.STREAM_MUSIC, 5);

        verify(mStateMachine, never()).onVolumeChanged(anyInt());
    }

    // ---------------------------------------------------------------------------------------------
    // Local Microphone Mute State Changes
    // ---------------------------------------------------------------------------------------------

    @Test
    public void microphoneMuteStateChanged_toMuted_notifiesStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

        sendMicrophoneMuteChangedIntent(true);

        verify(mStateMachine).onMicrophoneMuteChanged(true);
    }

    @Test
    public void microphoneMuteStateChanged_toUnmuted_notifiesStateMachine() {
        startService();

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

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

        BluetoothDevice device = getTestDevice(3);
        mService.getStateMachineMap().put(device, mStateMachine);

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
