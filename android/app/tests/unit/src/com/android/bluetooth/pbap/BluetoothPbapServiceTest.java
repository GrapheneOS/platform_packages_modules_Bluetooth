/*
 * Copyright (C) 2018 The Android Open Source Project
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

package com.android.bluetooth.pbap;

import static android.bluetooth.BluetoothDevice.ACCESS_UNKNOWN;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.content.pm.PackageManager.FEATURE_TELEPHONY_SUBSCRIPTION;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetBluetoothManager;

import static com.google.common.truth.Truth.assertThat;

import static org.junit.Assume.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import android.app.Activity;
import android.app.NotificationManager;
import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Message;
import android.os.SystemProperties;
import android.os.UserManager;
import android.platform.test.flag.junit.SetFlagsRule;
import android.test.mock.MockContentResolver;

import androidx.test.filters.MediumTest;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.TestLooper;
import com.android.bluetooth.TestUtils;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.obex.ObexServerSockets;
import com.android.bluetooth.sdp.SdpManagerNativeInterface;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;

import java.util.List;
import java.util.Optional;

/** Test cases for {@link BluetoothPbapService}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BluetoothPbapServiceTest {
    @Rule
    public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(SystemProperties.class);

    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();

    @Mock private AdapterService mAdapterService;
    @Mock private NotificationManager mNotificationManager;
    @Mock private SharedPreferences mSharedPreferences;

    private final BluetoothDevice mRemoteDevice = getTestDevice(42);
    private final Context mContext = InstrumentationRegistry.getInstrumentation().getContext();
    private final MockContentResolver mMockContentResolver = new MockContentResolver(mContext);

    private BluetoothPbapService mService;
    private TestLooper mLooper;

    @Before
    public void setUp() throws Exception {
        assumeTrue(mContext.getPackageManager().hasSystemFeature(FEATURE_TELEPHONY_SUBSCRIPTION));

        doReturn(mSharedPreferences)
                .when(mAdapterService)
                .getSharedPreferences(anyString(), anyInt());
        doReturn(mContext.getPackageName()).when(mAdapterService).getPackageName();
        doReturn(mContext.getPackageManager()).when(mAdapterService).getPackageManager();
        doReturn(mMockContentResolver).when(mAdapterService).getContentResolver();
        doReturn(mAdapterService).when(mAdapterService).createAttributionContext(anyString());
        UserManager manager = TestUtils.mockGetSystemService(mAdapterService, UserManager.class);
        doReturn(List.of()).when(manager).getAllProfiles();

        mLooper = new TestLooper();
        mockGetBluetoothManager(mAdapterService);
        mService =
                new BluetoothPbapService(
                        mAdapterService, mNotificationManager, mLooper.getLooper());
        mService.setAvailable(true);
    }

    @Test
    public void init_cleanup() {
        mService.cleanup();
    }

    @Test
    public void disconnect() {
        PbapStateMachine sm = mock(PbapStateMachine.class);
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);

        mService.disconnect(mRemoteDevice);

        verify(sm).sendMessage(PbapStateMachine.DISCONNECT);
    }

    @Test
    public void getConnectedDevices() {
        PbapStateMachine sm = mock(PbapStateMachine.class);
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);

        assertThat(mService.getConnectedDevices()).contains(mRemoteDevice);
    }

    @Test
    public void getDevicesMatchingConnectionStates_whenStatesIsNull_returnsEmptyList() {
        assertThat(mService.getDevicesMatchingConnectionStates(null)).isEmpty();
    }

    @Test
    public void getDevicesMatchingConnectionStates() {
        PbapStateMachine sm = mock(PbapStateMachine.class);
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);
        doReturn(STATE_CONNECTED).when(sm).getConnectionState();

        int[] states = new int[] {STATE_CONNECTED};
        assertThat(mService.getDevicesMatchingConnectionStates(states)).contains(mRemoteDevice);
    }

    @Test
    public void onAcceptFailed() {
        PbapStateMachine sm = mock(PbapStateMachine.class);
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);

        mService.onAcceptFailed();

        mLooper.dispatchAll();
        assertThat(mService.mPbapStateMachineMap).isEmpty();
    }

    @Test
    public void broadcastReceiver_onReceive_withActionConnectionAccessReply() {
        Intent intent = new Intent(BluetoothDevice.ACTION_CONNECTION_ACCESS_REPLY);
        intent.putExtra(
                BluetoothDevice.EXTRA_ACCESS_REQUEST_TYPE,
                BluetoothDevice.REQUEST_TYPE_PHONEBOOK_ACCESS);
        intent.putExtra(
                BluetoothDevice.EXTRA_CONNECTION_ACCESS_RESULT,
                BluetoothDevice.CONNECTION_ACCESS_YES);
        intent.putExtra(BluetoothDevice.EXTRA_ALWAYS_ALLOWED, true);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, mRemoteDevice);
        PbapStateMachine sm = mock(PbapStateMachine.class);
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);

        mService.mPbapReceiver.onReceive(null, intent);

        verify(sm).sendMessage(PbapStateMachine.AUTHORIZED);
    }

    @Test
    public void broadcastReceiver_onReceive_withActionAuthResponse() {
        Intent intent = new Intent(BluetoothPbapService.AUTH_RESPONSE_ACTION);
        String sessionKey = "test_session_key";
        intent.putExtra(BluetoothPbapService.EXTRA_SESSION_KEY, sessionKey);
        intent.putExtra(BluetoothPbapService.EXTRA_DEVICE, mRemoteDevice);
        PbapStateMachine sm = mock(PbapStateMachine.class);
        doCallRealMethod().when(sm).obtainMessage(anyInt(), any());
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);

        mService.mPbapReceiver.onReceive(null, intent);

        ArgumentCaptor<Message> captor = ArgumentCaptor.forClass(Message.class);
        verify(sm).sendMessage(captor.capture());
        Message msg = captor.getValue();
        assertThat(msg.what).isEqualTo(PbapStateMachine.AUTH_KEY_INPUT);
        assertThat(msg.obj).isEqualTo(sessionKey);
        msg.recycle();
    }

    @Test
    public void broadcastReceiver_onReceive_withActionAuthCancelled() {
        Intent intent = new Intent(BluetoothPbapService.AUTH_CANCELLED_ACTION);
        intent.putExtra(BluetoothPbapService.EXTRA_DEVICE, mRemoteDevice);
        PbapStateMachine sm = mock(PbapStateMachine.class);
        mService.mPbapStateMachineMap.put(mRemoteDevice, sm);

        mService.mPbapReceiver.onReceive(null, intent);

        verify(sm).sendMessage(PbapStateMachine.AUTH_CANCELLED);
    }

    @Test
    public void broadcastReceiver_onReceive_withIllegalAction_doesNothing() {
        Intent intent = new Intent("test_random_action");

        mService.mPbapReceiver.onReceive(null, intent);
    }

    @Test
    public void checkOrGetPhonebookPermission_withDuplicateRequest_broadcastOnce() {
        mSetFlagsRule.enableFlags(Flags.FLAG_PBAP_OMIT_DUPLICATE_PERMISSION_BROADCAST);
        doReturn(ACCESS_UNKNOWN).when(mAdapterService).getPhonebookAccessPermission(any());

        PbapStateMachine sm1 = mock(PbapStateMachine.class);
        doReturn(mRemoteDevice).when(sm1).getRemoteDevice();
        mService.checkOrGetPhonebookPermission(sm1);

        PbapStateMachine sm2 = mock(PbapStateMachine.class);
        doReturn(mRemoteDevice).when(sm2).getRemoteDevice();
        mService.checkOrGetPhonebookPermission(sm2);

        verify(mAdapterService, times(1))
                .sendOrderedBroadcast(
                        any(),
                        anyString(),
                        any(Bundle.class),
                        isNull(),
                        isNull(),
                        eq(Activity.RESULT_OK),
                        isNull(),
                        isNull());
    }

    @Test
    public void createSdpRecord_withPbap11_createsPbap11Record() {
        mSetFlagsRule.enableFlags(Flags.FLAG_PBAP_VERSION_SELECTION);
        SdpManagerNativeInterface nativeInterface = mock(SdpManagerNativeInterface.class);
        doReturn(Optional.of(nativeInterface)).when(mAdapterService).getSdpManagerNativeInterface();
        ObexServerSockets serverSockets = mock(ObexServerSockets.class);
        doReturn(1).when(serverSockets).getRfcommChannel();
        doReturn(2).when(serverSockets).getL2capPsm();
        mService.mServerSockets = serverSockets;

        ExtendedMockito.doReturn(PbapVersion.PBAP_VERSION_1_1_STRING)
                .when(
                        () ->
                                SystemProperties.get(
                                        eq(PbapVersion.PBAP_VERSION_PROPERTY), anyString()));

        mService.createSdpRecord();

        verify(nativeInterface)
                .createPbapPseRecord(
                        anyString(),
                        eq(1),
                        eq(2),
                        eq(PbapVersion.PBAP_VERSION_1_1.getSdpVersion()),
                        anyInt(),
                        eq(PbapVersion.PBAP_VERSION_1_1.getSdpSupportedFeatures()));
    }

    @Test
    public void createSdpRecord_withPbap12_createsPbap12Record() {
        mSetFlagsRule.enableFlags(Flags.FLAG_PBAP_VERSION_SELECTION);
        SdpManagerNativeInterface nativeInterface = mock(SdpManagerNativeInterface.class);
        doReturn(Optional.of(nativeInterface)).when(mAdapterService).getSdpManagerNativeInterface();
        ObexServerSockets serverSockets = mock(ObexServerSockets.class);
        doReturn(1).when(serverSockets).getRfcommChannel();
        doReturn(2).when(serverSockets).getL2capPsm();
        mService.mServerSockets = serverSockets;

        ExtendedMockito.doReturn(PbapVersion.PBAP_VERSION_1_2_STRING)
                .when(
                        () ->
                                SystemProperties.get(
                                        eq(PbapVersion.PBAP_VERSION_PROPERTY), anyString()));

        mService.createSdpRecord();

        verify(nativeInterface)
                .createPbapPseRecord(
                        anyString(),
                        eq(1),
                        eq(2),
                        eq(PbapVersion.PBAP_VERSION_1_2.getSdpVersion()),
                        anyInt(),
                        eq(PbapVersion.PBAP_VERSION_1_2.getSdpSupportedFeatures()));
    }
}
