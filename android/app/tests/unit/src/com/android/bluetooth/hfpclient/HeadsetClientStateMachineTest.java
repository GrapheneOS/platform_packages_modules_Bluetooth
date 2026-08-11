/*
 * Copyright (C) 2016 The Android Open Source Project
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

import static android.bluetooth.BluetoothHeadsetClient.ACTION_AG_EVENT;
import static android.bluetooth.BluetoothHeadsetClient.ACTION_CALL_CHANGED;
import static android.bluetooth.BluetoothHeadsetClient.ACTION_VENDOR_SPECIFIC_HEADSETCLIENT_EVENT;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_CALL;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_IN_BAND_RING;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_VENDOR_EVENT_CODE;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_VENDOR_EVENT_FULL_ARGS;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_VENDOR_ID;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_VOICE_RECOGNITION;
import static android.bluetooth.BluetoothHeadsetClient.STATE_AUDIO_CONNECTED;
import static android.bluetooth.BluetoothHeadsetClient.STATE_AUDIO_CONNECTING;
import static android.bluetooth.BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.EXTRA_PREVIOUS_STATE;
import static android.bluetooth.BluetoothProfile.EXTRA_STATE;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;
import static android.content.pm.PackageManager.FEATURE_WATCH;

import static androidx.test.espresso.intent.matcher.IntentMatchers.hasAction;
import static androidx.test.espresso.intent.matcher.IntentMatchers.hasExtra;

import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.TestUtils.mockGetSystemService;
import static com.android.bluetooth.TestUtils.mockProfiles;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ACTIVE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_DIALING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_INCOMING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_TERMINATED;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_WAITING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_HOLD_AND_ACCEPT_CALL;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_MERGE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_MERGE_AND_DETACH;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_PRIVATE_CONSULTATION_MODE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_RELEASE_AND_ACCEPT_CALL;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CHLD_FEAT_RELEASE_SPECIFIC_CALL;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_3WAY_CALLING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_CODEC_NEGOTIATION;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_STATUS;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_ESCO_S4;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_EXTENDED_ERROR_CODES;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_HF_INDICATORS;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_IN_BAND_RINGTONE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_REJECT_CALL;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_VOICE_RECOGNITION;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.PEER_FEAT_VOICE_TAG;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.VOLUME_TYPE_MIC;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyByte;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import android.app.BroadcastOptions;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothAssignedNumbers;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClient.NetworkServiceState;
import android.bluetooth.BluetoothHeadsetClientCall;
import android.bluetooth.BluetoothSinkAudioPolicy;
import android.bluetooth.BluetoothStatusCodes;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Resources;
import android.media.AudioManager;
import android.os.Bundle;
import android.os.SystemProperties;
import android.platform.test.annotations.DisableFlags;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.flag.junit.SetFlagsRule;

import androidx.test.filters.SmallTest;

import com.android.bluetooth.TestLooper;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.btservice.RemoteDevices;
import com.android.bluetooth.call_audio.sink.Call;
import com.android.bluetooth.call_audio.sink.CallAudioServer;
import com.android.bluetooth.call_audio.sink.ConferenceCall;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hfp.HeadsetService;
import com.android.bluetooth.pbapclient.PbapClientService;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.hamcrest.Matcher;
import org.hamcrest.core.AllOf;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.hamcrest.MockitoHamcrest;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Test cases for {@link HeadsetClientStateMachine}. */
@SmallTest
@RunWith(BluetoothTestRunner.class)
public class HeadsetClientStateMachineTest {
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();

    @Rule
    public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(SystemProperties.class);

    @Mock private AdapterService mAdapterService;
    @Mock private CallAudioServer mCallAudioServer;
    @Mock private PbapClientService mPbapClientService;
    @Mock private Resources mMockHfpResources;
    @Mock private HeadsetService mHeadsetService;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private AudioManager mAudioManager;
    @Mock private RemoteDevices mRemoteDevices;
    @Mock private PackageManager mPackageManager;
    @Mock private HeadsetClientNativeInterface mNativeInterface;

    private final BluetoothDevice mDevice = getTestDevice(42);

    private static final int FIVE_MINUTES_MS = 5 * 60 * 1000;

    private HeadsetClientStateMachine mHeadsetClientStateMachine;
    private InOrder mInOrderOnService;
    private InOrder mInOrderOnNativeInterface;
    private TestLooper mTestLooper;

    @Before
    public void setUp() throws Exception {
        mInOrderOnService = inOrder(mHeadsetClientService);
        mInOrderOnNativeInterface = inOrder(mNativeInterface);

        // Set a valid volume
        doReturn(2).when(mAudioManager).getStreamVolume(anyInt());
        doReturn(10).when(mAudioManager).getStreamMaxVolume(anyInt());
        doReturn(1).when(mAudioManager).getStreamMinVolume(anyInt());
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        doReturn(AudioManager.AUDIOFOCUS_REQUEST_GRANTED)
                .when(mAudioManager)
                .requestAudioFocus(any());
        mockGetSystemService(mAdapterService, AudioManager.class, mAudioManager);

        doReturn(mMockHfpResources).when(mHeadsetClientService).getResources();
        doReturn(mPackageManager).when(mAdapterService).getPackageManager();
        doReturn(true).when(mHeadsetClientService).okToConnect(any());

        setCallsListPollDuringCallProperty(null /* Unset, use provided default */);

        setForceSetAudioPolicyProperty(null /* Unset, use provided default */);

        mockProfiles(mAdapterService, mPbapClientService);

        doReturn(mRemoteDevices).when(mAdapterService).getRemoteDevices();

        // Mock native interface methods to return true by default, individual tests can override
        // this as needed to test failure cases.
        doReturn(true).when(mNativeInterface).connect(any());
        doReturn(true).when(mNativeInterface).disconnect(any());
        doReturn(true).when(mNativeInterface).connectAudio(any());
        doReturn(true).when(mNativeInterface).disconnectAudio(any());
        doReturn(true).when(mNativeInterface).startVoiceRecognition(any());
        doReturn(true).when(mNativeInterface).stopVoiceRecognition(any());
        doReturn(true).when(mNativeInterface).setVolume(any(), anyInt(), anyInt());
        doReturn(true).when(mNativeInterface).dial(any(), anyString());
        doReturn(true).when(mNativeInterface).dialMemory(any(), anyInt());
        doReturn(true).when(mNativeInterface).handleCallAction(any(), anyInt(), anyInt());
        doReturn(true).when(mNativeInterface).queryCurrentCalls(any());
        doReturn(true).when(mNativeInterface).queryCurrentOperatorName(any());
        doReturn(true).when(mNativeInterface).retrieveSubscriberInfo(any());
        doReturn(true).when(mNativeInterface).sendDtmf(any(), anyByte());
        doReturn(true).when(mNativeInterface).requestLastVoiceTagNumber(any());
        doReturn(true)
                .when(mNativeInterface)
                .sendATCmd(any(), anyInt(), anyInt(), anyInt(), anyString());
        doReturn(true).when(mNativeInterface).sendAndroidAt(any(), anyString());

        mTestLooper = new TestLooper();
        setupClassUnderTest();
    }

    @After
    public void tearDown() throws Exception {
        mTestLooper.dispatchAll();
        mHeadsetClientStateMachine.doQuit();
        mTestLooper.dispatchAll();
    }

    // ---------------------------------------------------------------------------------------------
    // Connection State Changes
    // ---------------------------------------------------------------------------------------------
    @Test
    public void connect_whileInConnected_noOp() {
        initToConnectedState();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        verify(mHeadsetClientService, never())
                .sendBroadcastMultiplePermissions(
                        MockitoHamcrest.argThat(
                                AllOf.allOf(
                                        hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTED),
                                        hasExtra(EXTRA_STATE, STATE_CONNECTED))),
                        any(String[].class),
                        any(BroadcastOptions.class));
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    @Test
    public void connect_whileInDisconnected_deviceConnects() {
        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void connect_whileInConnecting_deferredAndProcessedUponConnectFailure() {
        initToConnectingState();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mNativeInterface, times(2)).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void connect_whileInDisconnecting_deferredAndProcessedInDisconnected() {
        initToDisconnectingState();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mNativeInterface).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void disconnect_whileRfcommAndAudioConnected_everythingDisconnects() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        // Send profile level disconnect
        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        // verify it disconnects audio and awaits an audio state of disconnected before requesting
        // an RFCOMM disconnect
        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);

        // Send audio state disconnected event
        sendAudioStateChanged(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);

        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_DISCONNECTED);

        // Verify that the RFCOMM disconnect is sent after audio is disconnected
        verify(mNativeInterface).disconnect(any(BluetoothDevice.class));
    }

    @Test
    public void disconnect_whileInConnected_transitionToDisconnecting() {
        initToDisconnectingState();
    }

    @Test
    public void disconnect_whileInDisconnecting_deferredAndProcessedInConnected() {
        initToDisconnectingState();

        // Enqueue a connect, disconnect
        mHeadsetClientStateMachine.connect();
        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        // Finish disconnecting
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));

        // Verify we request to connect
        verify(mNativeInterface).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Push us to the connected state
        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY)");
        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTING),
                hasExtra(EXTRA_STATE, STATE_CONNECTED));

        // Verify we request to disconnect after processing the connect request
        verify(mNativeInterface, times(2)).disconnect(mDevice);
    }

    @Test
    public void disconnect_whileInDisconnected_noOp() {
        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);
    }

    @Test
    public void onConnectionStateChanged_toConnectingWhileDisconnected_stateIsConnecting() {
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED);

        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void onConnectionStateChanged_toConnectingWhileConnecting_noOp() {
        initToConnectingState();
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING);

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    /**
     * Test that an incoming connection request for a device that's allowed to connect is accepted
     */
    @Test
    public void onConnectionStateChanged_toConnectedWhileDisconnectedOkToConnect_accepted() {
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);

        // Inject an event for when incoming connection is requested
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED);

        // Verify that one connection state broadcast is executed
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Send a message to trigger SLC connection
        sendConnectionStateChanged(
                HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED,
                PEER_FEAT_ENHANCED_CALL_STATUS);

        setUpAndroidAt(false);

        // Verify that one connection state broadcast is executed
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    /**
     * Test that an incoming connection request for a device that's *not* allowed to connect is
     * rejected
     */
    @Test
    public void onConnectionStateChanged_toConnectedWhileDisconnectedNotOkToConnect_rejected() {
        doReturn(false).when(mHeadsetClientService).okToConnect(mDevice);

        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED);

        verifyNoStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void onConnectionStateChanged_toConnectedWhileConnecting_awaitsAndroidSlcResponse() {
        initToConnectingState();

        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED);

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    @Test
    public void onConnectionStateChanged_toDisconnectedWhileAudioIsConnected_audioCleanedUp() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        // Assume audio is disconnected when the RFCOMM service level connection is torn down. Do
        // not call disconnectAudio. Just clean up audio state and progress to DISCONNECTED
        verify(mNativeInterface, never()).disconnectAudio(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_DISCONNECTED);
    }

    @Test
    public void onConnectionStateChanged_toDisconnectedWhileConnected_stateIsDisconnected() {
        initToConnectedState();
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifyStateChange(STATE_DISCONNECTING, STATE_DISCONNECTED);
    }

    @Test
    public void onConnectionStateChanged_toDisconnectedWhileConnecting_stateIsDisconnected() {
        initToConnectingState();
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifyStateChange(STATE_CONNECTING, STATE_DISCONNECTED);
    }

    @Test
    public void onConnectionStateChanged_toDisconnectedFromDisconnecting_stateIsDisconnected() {
        initToDisconnectingState();

        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifyStateChange(STATE_DISCONNECTING, STATE_DISCONNECTED);
    }

    @Test
    public void connect_connectionTimeout_transitionToDisconnected() {
        initToConnectingState();

        mTestLooper.moveTimeForward(FIVE_MINUTES_MS);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnect(mDevice);
        verifyStateChange(STATE_CONNECTING, STATE_DISCONNECTED);
    }

    @Test
    public void disconnect_disconnectionTimeout_transitionToDisconnected() {
        initToDisconnectingState();
        // Trigger timeout
        mTestLooper.moveTimeForward(FIVE_MINUTES_MS);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTING, STATE_DISCONNECTED);
    }

    // TODO(Flags.FLAG_CALL_AUDIO_SERVER): Roll these into the existing test helpers when we
    // transition to connected or disconnecting and remove these tests.

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void transitionToConnectedState_registersCallSource() {
        initToConnectedState();
        verify(mCallAudioServer).registerCallSource(any());
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void transitionToConnectedState_doesNotRegisterCallSource() {
        initToConnectedState();
        verify(mCallAudioServer, never()).registerCallSource(any());
    }

    @Test
    @EnableFlags({Flags.FLAG_CALL_AUDIO_SERVER})
    public void transitionToDisconnectingState_unregistersCallSource() {
        initToDisconnectingState();
        verify(mCallAudioServer).unregisterCallSource(any());
    }

    @Test
    @DisableFlags({Flags.FLAG_CALL_AUDIO_SERVER})
    public void transitionToDisconnectingState_doesNotUnregistersCallSource() {
        initToDisconnectingState();
        verify(mCallAudioServer, never()).unregisterCallSource(any());
    }

    // ---------------------------------------------------------------------------------------------
    // Android SLC
    // ---------------------------------------------------------------------------------------------

    @Test
    public void receiveEvent_whileAwaitingAndroidSlc_deferredAndProcessedInConnected() {
        initToConnectingState();

        sendActiveCallChangedNotification();

        verify(mNativeInterface, never()).queryCurrentCalls(any(BluetoothDevice.class));

        sendConnectionStateChanged(
                HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED,
                PEER_FEAT_ENHANCED_CALL_STATUS);

        setUpAndroidAt(false);

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        verify(mNativeInterface).queryCurrentCalls(any(BluetoothDevice.class));
    }

    @Test
    public void onAndroidSlcResponse_policySupported_connectedWithFeatureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY)");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_policySupportedWithList_connectedWithFeatureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY,,)");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_multipleFeaturesSupported_connectedWithFeatureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY),(OTHERFEATURE)");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    @Test
    public void
            onAndroidSlcResponse_multipleFeaturesSupportedWithList_connectedWithFeatureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY),(OTHERFEATURE,1,2,3),(1,2,3)");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_emptyFeature_connectedWithFeatureNotSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: ()");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_emptyFeatureWithList_connectedWithFeatureNotSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (,,,)");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_correctFormatEmptyResponse_connectedWithFeatureNotSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: ");

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_equalsNotColon_awaitsResponseInConnecting() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID= (SINKAUDIOPOLICY)");

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void onAndroidSlcResponse_veryWrongString_awaitsResponseInConnecting() {
        initToConnectingState();

        sendAndroidSlcResponse("RANDOM ^%$# STRING");

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void receiveOk_whileAwaitingAndroidSlcWithNoQueuedActions_noOp() {
        initToConnectingState();
        sendResultOk();

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    // ---------------------------------------------------------------------------------------------
    // Peer and CHLD Features
    // ---------------------------------------------------------------------------------------------

    // AG Features (Peer + CHLD)

    @Test
    public void getCurrentAgFeatures_whileDisconnected_returnsEmpty() {
        Set<Integer> features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features).isEmpty();
    }

    @Test
    public void getCurrentAgFeatures_whileConnected_returnsSupportedFeatures() {
        int chldFeatures = 0;
        int peerFeatures =
                PEER_FEAT_3WAY_CALLING
                        | PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION
                        | PEER_FEAT_VOICE_RECOGNITION
                        | PEER_FEAT_IN_BAND_RINGTONE
                        | PEER_FEAT_VOICE_TAG
                        | PEER_FEAT_REJECT_CALL
                        | PEER_FEAT_ENHANCED_CALL_STATUS
                        | PEER_FEAT_ENHANCED_CALL_CONTROL
                        | PEER_FEAT_EXTENDED_ERROR_CODES
                        | PEER_FEAT_CODEC_NEGOTIATION
                        | PEER_FEAT_HF_INDICATORS
                        | PEER_FEAT_ESCO_S4;

        initToConnectedState(peerFeatures, chldFeatures, false);

        assertThat(mHeadsetClientStateMachine.getCurrentAgFeatures())
                .containsExactly(
                        PEER_FEAT_3WAY_CALLING,
                        PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION,
                        PEER_FEAT_VOICE_RECOGNITION,
                        PEER_FEAT_IN_BAND_RINGTONE,
                        PEER_FEAT_VOICE_TAG,
                        PEER_FEAT_REJECT_CALL,
                        PEER_FEAT_ENHANCED_CALL_STATUS,
                        PEER_FEAT_ENHANCED_CALL_CONTROL,
                        PEER_FEAT_EXTENDED_ERROR_CODES,
                        PEER_FEAT_CODEC_NEGOTIATION,
                        PEER_FEAT_HF_INDICATORS,
                        PEER_FEAT_ESCO_S4);
    }

    @Test
    public void getCurrentAgChldFeatures_whileDisconnected_returnsEmpty() {
        Set<Integer> features = mHeadsetClientStateMachine.getCurrentAgChldFeatures();
        assertThat(features).isEmpty();
    }

    @Test
    public void getCurrentAgChldFeatures_whileConnected_returnsSupportedFeatures() {
        // Required to proceed to connected
        int peerFeatures = PEER_FEAT_ENHANCED_CALL_STATUS | PEER_FEAT_HF_INDICATORS;

        int chldFeatures =
                CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL
                        | CHLD_FEAT_RELEASE_AND_ACCEPT_CALL
                        | CHLD_FEAT_RELEASE_SPECIFIC_CALL
                        | CHLD_FEAT_HOLD_AND_ACCEPT_CALL
                        | CHLD_FEAT_PRIVATE_CONSULTATION_MODE
                        | CHLD_FEAT_MERGE
                        | CHLD_FEAT_MERGE_AND_DETACH;

        initToConnectedState(peerFeatures, chldFeatures, false);

        assertThat(mHeadsetClientStateMachine.getCurrentAgChldFeatures())
                .containsExactly(
                        CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL,
                        CHLD_FEAT_RELEASE_AND_ACCEPT_CALL,
                        CHLD_FEAT_RELEASE_SPECIFIC_CALL,
                        CHLD_FEAT_HOLD_AND_ACCEPT_CALL,
                        CHLD_FEAT_PRIVATE_CONSULTATION_MODE,
                        CHLD_FEAT_MERGE,
                        CHLD_FEAT_MERGE_AND_DETACH);
    }

    // ---------------------------------------------------------------------------------------------
    // Metadata Change Events (Network State, In-Band Ring, Battery, Volume, etc)
    // ---------------------------------------------------------------------------------------------

    // Local Battery Level

    @Test
    public void onLocalBatteryLevelChanged_whileConnected_sendBievCommand() {
        initToConnectedState();

        int indicator_id = 2;
        int indicator_value = 50;

        mHeadsetClientStateMachine.onBatteryLevelChanged(indicator_value);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .sendATCmd(
                        mDevice,
                        HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_BIEV,
                        indicator_id,
                        indicator_value,
                        null);
    }

    // Local Speaker Volume

    @Test
    public void onVolumeChanged_newVolume_setsRemoteSpeakerVolume() {
        initToConnectedState();
        doReturn(10).when(mHeadsetClientService).amToHfVol(5);

        mHeadsetClientStateMachine.onVolumeChanged(5);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).setVolume(mDevice, HeadsetClientHalConstants.VOLUME_TYPE_SPK, 10);
    }

    @Test
    public void onVolumeChanged_matchingCommandedVolume_doesNotSendAtCommand() {
        initToConnectedState();
        doReturn(5).when(mHeadsetClientService).hfToAmVol(10);

        // Receive volume change from remote AG (sets mCommandedSpeakerVolume = 5)
        sendRemoteVolumeChange(HeadsetClientHalConstants.VOLUME_TYPE_SPK, 10);
        clearInvocations(mNativeInterface);

        // Local volume change matching commanded volume should be ignored to avoid loop
        mHeadsetClientStateMachine.onVolumeChanged(5);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never())
                .setVolume(eq(mDevice), eq(HeadsetClientHalConstants.VOLUME_TYPE_SPK), anyInt());
    }

    // Local Microphone Volume

    @Test
    public void onConnectionStateChanged_toConnectedWithMicrophoneMuted_atVgmZeroSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 0);
    }

    @Test
    public void onConnectionStateChanged_toConnectedWithMicrophoneUnmuted_atVgmFifteenSent() {
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    @Test
    public void onMicrophoneMuteChanged_toMuted_atVgmZeroSent() {
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        doReturn(true).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(true);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 0);
    }

    @Test
    public void onMicrophoneMuteChanged_toUnmuted_atVgmFifteenSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        doReturn(false).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(false);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    // AG Speaker Volume

    @Test
    public void onRemoteSpeakerVolumeChanged_whileConnected_updatesAudioManagerVolume() {
        initToConnectedState();
        doReturn(7).when(mHeadsetClientService).hfToAmVol(12);

        sendRemoteVolumeChange(HeadsetClientHalConstants.VOLUME_TYPE_SPK, 12);

        verify(mAudioManager)
                .setStreamVolume(AudioManager.STREAM_VOICE_CALL, 7, AudioManager.FLAG_SHOW_UI);
    }

    // AG Microphone Volume

    @Test
    public void onRemoteMicrophoneVolumeChanged_toZero_microphoneMutedAtVgmNotSent() {
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        sendRemoteVolumeChange(VOLUME_TYPE_MIC, 0);

        verify(mAudioManager).setMicrophoneMute(true);

        doReturn(true).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(true);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).setVolume(mDevice, VOLUME_TYPE_MIC, 0);
    }

    @Test
    public void onRemoteMicrophoneVolumeChanged_toFifteen_microphoneUnmutedAtVgmNotSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        sendRemoteVolumeChange(VOLUME_TYPE_MIC, 15);

        verify(mAudioManager).setMicrophoneMute(false);

        doReturn(false).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(false);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    @Test
    public void
            onRemoteMicrophoneVolumeChanged_toOneThroughFourteen_microphoneUnmutedAtVgmNotSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        initToConnectedState();

        for (int i = 1; i <= 14; i++) {
            sendRemoteVolumeChange(VOLUME_TYPE_MIC, i);
            verify(mAudioManager, times(i)).setMicrophoneMute(false);
        }

        verify(mNativeInterface, never()).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    // AG In-band Ringtone

    @Test
    public void onConnectionStateChanged_toConnected_agNotifiedOfInBandRingingTrue() {
        initToConnectedState();
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void onConnectionStateChanged_toDisconnected_agNotifiedOfInBandRingingFalse() {
        initToDisconnectingState();
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void onInBandRingtoneChanged_toSupported_updatesAndNotifiesState() {
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isFalse();
        initToConnectedState();
        setInBandRingtoneSupported(false);

        // Enable In Band Ring and verify state gets propagated.
        setInBandRingtoneSupported(true);
        verifySendBroadcast(hasExtra(EXTRA_IN_BAND_RING, 1));
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isTrue();
    }

    @Test
    public void onInBandRingtoneChanged_toUnsupported_updatesAndNotifiesState() {
        onInBandRingtoneChanged_toSupported_updatesAndNotifiesState();

        // Disable In Band Ring and verify state gets propagated.
        setInBandRingtoneSupported(false);
        verifySendBroadcast(hasExtra(EXTRA_IN_BAND_RING, 0));
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isFalse();
    }

    @Test
    public void onInBandRingtoneChanged_toSupportedWithIncomingCall_callSupportsInBandRing() {
        onInBandRingtoneChanged_toSupported_updatesAndNotifiesState();

        sendIncomingCallNotification();
        sendCurrentCallsList(createCall(1, CALL_STATE_INCOMING, "5551212", false, false));

        HfpClientCall clientCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        assertThat(clientCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue();
    }

    @Test
    public void
            onInBandRingtoneChanged_toUnsupportedWithIncomingCall_callDoesntSupportInBandRing() {
        onInBandRingtoneChanged_toUnsupported_updatesAndNotifiesState();

        sendIncomingCallNotification();
        sendCurrentCallsList(createCall(1, CALL_STATE_INCOMING, "5551212", false, false));

        HfpClientCall clientCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        assertThat(clientCall.supportsFeature(Call.Feature.IN_BAND_RING)).isFalse();
    }

    @Test
    public void onInBandRingtoneChanged_whileInConnecting_deferredAndProcessedInConnected() {
        initToConnectingState();

        setInBandRingtoneSupported(true);

        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isFalse();

        sendConnectionStateChanged(
                HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED,
                PEER_FEAT_ENHANCED_CALL_STATUS);

        setUpAndroidAt(false);

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isTrue();
    }

    // AG Ring Indication -> does nothing

    @Test
    public void onRingIndication_ignoredToBeHandledByConnectionServiceViaCallListAndState() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        sendStackEvent(new StackEvent(StackEvent.EVENT_TYPE_RING_INDICATION));

        verifyNoMoreInteractions(mNativeInterface);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    // AG Subscriber Info

    @Test
    public void getSubscriberInfo_whileInDisconnected_returnsNullAsDefault() {
        assertThat(mHeadsetClientStateMachine.getSubscriberInfo()).isNull();
    }

    @Test
    public void setSubscriberInfo_whileInConnected_getSubscriberInfoReturnsSetValues() {
        initToConnectedState();
        setSubscriberInfo("1234567890");
        assertThat(mHeadsetClientStateMachine.getSubscriberInfo()).isEqualTo("1234567890");
    }

    // AG Battery Level

    @Test
    public void getRemoteBatteryLevel_whileInDisconnected_returnsZero() {
        assertThat(mHeadsetClientStateMachine.getRemoteBatteryLevel()).isEqualTo(0);
    }

    @Test
    public void setBatteryLevel_whileInConnected_getRemoteBatteryLevelReturnsSetValues() {
        initToConnectedState();
        setBatteryLevel(3);
        assertThat(mHeadsetClientStateMachine.getRemoteBatteryLevel()).isEqualTo(3);
    }

    // AG Network Service State

    @Test
    public void getNetworkServiceState_whileInDisconnected_returnsDefaults() {
        NetworkServiceState state = mHeadsetClientStateMachine.getNetworkServiceState();

        assertThat(state.getDevice()).isEqualTo(mDevice);
        assertThat(state.isServiceAvailable()).isFalse();
        assertThat(state.getNetworkOperatorName()).isNull();
        assertThat(state.getSignalStrength()).isEqualTo(0);
        assertThat(state.isRoaming()).isFalse();
    }

    @Test
    public void
            onNetworkServiceStateChanged_whileInConnected_getNetworkServiceStateReturnsSetValues() {
        initToConnectedState();

        setNetworkState(HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE);
        setRoamingState(HeadsetClientHalConstants.SERVICE_TYPE_ROAMING);
        setNetworkSignal(5);
        setOperatorName("Test Operator");

        NetworkServiceState state = mHeadsetClientStateMachine.getNetworkServiceState();

        assertThat(state.getDevice()).isEqualTo(mDevice);
        assertThat(state.isServiceAvailable()).isTrue();
        assertThat(state.getNetworkOperatorName()).isEqualTo("Test Operator");
        assertThat(state.getSignalStrength()).isEqualTo(5);
        assertThat(state.isRoaming()).isTrue();
    }

    // AG Service Type

    @Test
    public void onRoamingStateChanged_toRoaming_updatesState() {
        initToConnectedState();

        setRoamingState(HeadsetClientHalConstants.SERVICE_TYPE_ROAMING);

        NetworkServiceState state = mHeadsetClientStateMachine.getNetworkServiceState();
        assertThat(state.isRoaming()).isTrue();
    }

    @Test
    public void onRoamingStateChanged_toNotRoaming_updatesState() {
        initToConnectedState();

        setRoamingState(HeadsetClientHalConstants.SERVICE_TYPE_HOME);

        NetworkServiceState state = mHeadsetClientStateMachine.getNetworkServiceState();
        assertThat(state.isRoaming()).isFalse();
    }

    // AG Network Signal

    @Test
    public void onNetworkSignalChanged_signalStrengthChanged_updatesState() {
        initToConnectedState();

        setNetworkSignal(4);

        NetworkServiceState state = mHeadsetClientStateMachine.getNetworkServiceState();
        assertThat(state.getSignalStrength()).isEqualTo(4);
    }

    // AG Operator Name

    @Test
    public void onOperatorNameChanged_operatorNameReceived_updatesState() {
        initToConnectedState();

        setOperatorName("Google Fi");

        NetworkServiceState state = mHeadsetClientStateMachine.getNetworkServiceState();
        assertThat(state.getNetworkOperatorName()).isEqualTo("Google Fi");
    }

    // AG Network Status -> should trigger operator name queries _and_ state changes

    @Test
    public void onNetworkStatusChanged_toAvailable_queriesOperatorName() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        setNetworkState(HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE);

        verify(mNativeInterface).queryCurrentOperatorName(mDevice);
    }

    // ---------------------------------------------------------------------------------------------
    // Call Controls
    // ---------------------------------------------------------------------------------------------

    // Accept call

    @Test
    public void acceptCall_incomingCallWithPolicyNone_sendsAta() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_INCOMING, "5551212", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_ATA, 0);
    }

    @Test
    public void acceptCall_incomingCallWithInvalidPolicy_noCommandSent() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_INCOMING, "5551212", false, false));
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_HOLD);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void acceptCall_waitingCallNoActiveCallWithPolicyNone_sendsChld2() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_WAITING, "5551212", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);
    }

    @Test
    public void acceptCall_waitingCallWithActiveCallAndPolicyHold_sendsChld2() {
        initToConnectedState();
        addCalls(
                createCall(1, CALL_STATE_ACTIVE, "111", false, false),
                createCall(2, CALL_STATE_WAITING, "222", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_HOLD);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);
    }

    @Test
    public void acceptCall_waitingCallWithActiveCallAndPolicyTerminate_sendsChld1() {
        initToConnectedState();
        addCalls(
                createCall(1, CALL_STATE_ACTIVE, "111", false, false),
                createCall(2, CALL_STATE_WAITING, "222", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_TERMINATE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_1, 0);
    }

    @Test
    public void acceptCall_waitingCallWithInvalidPolicy_noCommandSent() {
        initToConnectedState();
        addCalls(
                createCall(1, CALL_STATE_ACTIVE, "111", false, false),
                createCall(2, CALL_STATE_WAITING, "222", false, false));
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.acceptCall(999);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void acceptCall_heldCallWithPolicyHold_sendsChld2() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD, "111", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_HOLD);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);
    }

    @Test
    public void acceptCall_heldCallWithPolicyTerminate_sendsChld1() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD, "111", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_TERMINATE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_1, 0);
    }

    @Test
    public void acceptCall_heldCallWithActiveCallPresent_sendsChld3() {
        initToConnectedState();
        addCalls(
                createCall(1, CALL_STATE_ACTIVE, "111", false, false),
                createCall(2, CALL_STATE_HELD, "222", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_3, 0);
    }

    @Test
    public void acceptCall_heldByRespAndHoldCall_sendsBtrh1() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD_BY_RESP_HOLD, "111", false, false));

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_1, 0);
    }

    @Test
    public void acceptCall_noCalls_noCommandSent() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void acceptCall_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.acceptCall(HeadsetClientHalConstants.CALL_ACCEPT_NONE);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // Reject call

    @Test
    public void rejectCall_incomingCall_sendsChup() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_INCOMING, "111", false, false));

        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHUP, 0);
    }

    @Test
    public void rejectCall_waitingCall_sendsChld0() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_WAITING, "111", false, false));

        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_0, 0);
    }

    @Test
    public void rejectCall_heldCall_sendsChld0() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD, "111", false, false));

        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_0, 0);
    }

    @Test
    public void rejectCall_heldByRespAndHoldCall_sendsBtrh2() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD_BY_RESP_HOLD, "111", false, false));

        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_2, 0);
    }

    @Test
    public void rejectCall_noCalls_noCommandSent() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void rejectCall_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // Hold call

    @Test
    public void holdCall_callIsActive_callHeld() {
        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);

        initToConnectedState();

        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);
    }

    @Test
    public void holdCall_callIsIncoming_callRespondedToAndHeld() {
        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_0, 0);

        initToConnectedState();

        HfpClientCall call = createCall(0, CALL_STATE_INCOMING, "1", true, false);
        addCalls(call);

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_0, 0);
    }

    @Test
    public void holdCall_noCalls_noCommandSent() {
        initToConnectedState();

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never())
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_0, 0);
    }

    @Test
    public void holdCall_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // Unhold call

    @Test
    public void unholdCall_heldCall_sendsChld2() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD, "111", false, false));

        mHeadsetClientStateMachine.unholdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);
    }

    // Terminate call

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_eccAndChld1xSupported_specificCallTerminated() {
        // ECS is mandatory for the connection to persist
        int peerFeatures = PEER_FEAT_ENHANCED_CALL_CONTROL | PEER_FEAT_ENHANCED_CALL_STATUS;
        int chldFeatures = CHLD_FEAT_RELEASE_SPECIFIC_CALL;
        initToConnectedState(peerFeatures, chldFeatures, false);

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        // Retrieve the actual call object managed by the State Machine to get the correct UUID
        HfpClientCall actualCall = getCallAtId(call2.getProtocolId());

        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(
                        mDevice,
                        HeadsetClientHalConstants.CALL_ACTION_CHLD_1X,
                        actualCall.getProtocolId());
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_eccNotSupported_fallsBack() {
        int peerFeatures = PEER_FEAT_ENHANCED_CALL_STATUS; // ECC not supported
        int chldFeatures = CHLD_FEAT_RELEASE_SPECIFIC_CALL;
        initToConnectedState(peerFeatures, chldFeatures, false);

        HfpClientCall call = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHUP, 0);
        verify(mNativeInterface, never())
                .handleCallAction(
                        eq(mDevice), eq(HeadsetClientHalConstants.CALL_ACTION_CHLD_1X), anyInt());
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_chld1xNotSupported_fallsBack() {
        int peerFeatures = PEER_FEAT_ENHANCED_CALL_CONTROL | PEER_FEAT_ENHANCED_CALL_STATUS;
        int chldFeatures = 0; // CHLD_FEAT_REL_X not supported
        initToConnectedState(peerFeatures, chldFeatures, false);

        HfpClientCall call = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHUP, 0);
        verify(mNativeInterface, never())
                .handleCallAction(
                        eq(mDevice), eq(HeadsetClientHalConstants.CALL_ACTION_CHLD_1X), anyInt());
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_uuidNotFound_fallsBack() {
        int peerFeatures = PEER_FEAT_ENHANCED_CALL_CONTROL | PEER_FEAT_ENHANCED_CALL_STATUS;
        int chldFeatures = CHLD_FEAT_RELEASE_SPECIFIC_CALL;
        initToConnectedState(peerFeatures, chldFeatures, false);

        HfpClientCall call = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(UUID.randomUUID());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHUP, 0);
    }

    @Test
    @DisableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_activeCall_chupSent() {
        initToConnectedState();
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHUP, 0);
    }

    @Test
    @DisableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_heldCall_chld0Sent() {
        initToConnectedState();
        HfpClientCall call = createCall(0, CALL_STATE_HELD, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_0, 0);
    }

    @Test
    @DisableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void terminateCall_noRelevantCall_noCommandSent() {
        initToConnectedState();
        HfpClientCall call = createCall(0, CALL_STATE_INCOMING, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(call.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void terminateCall_cmdResultOk_queriesCalls() {
        initToConnectedState();
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        doReturn(true).when(mNativeInterface).handleCallAction(any(), anyInt(), anyInt());

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        sendResultOk();

        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    @Test
    public void terminateCall_cmdResultError_doesNotQueryCalls() {
        initToConnectedState();
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        doReturn(true).when(mNativeInterface).handleCallAction(any(), anyInt(), anyInt());

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        sendResultError();

        verify(mNativeInterface, never()).queryCurrentCalls(mDevice);
    }

    @Test
    public void terminateCall_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.terminateCall(UUID.randomUUID());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // Enter private mode (pull group member to private 1:1)

    @Test
    public void enterPrivateMode_validCallIndex_sendsChld2X() {
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);

        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, 0);

        initToConnectedState();
        addCalls(call);

        mHeadsetClientStateMachine.enterPrivateMode(0);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, 0);
    }

    @Test
    public void enterPrivateMode_callNotFound_noCommandSent() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.enterPrivateMode(99);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void enterPrivateMode_callNotActive_noCommandSent() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_HELD, "111", true, false));
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.enterPrivateMode(1);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void enterPrivateMode_callNotMultiparty_noCommandSent() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_ACTIVE, "111", false, false));
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.enterPrivateMode(1);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // Call transfer

    @Test
    public void explicitCallTransfer_validCalls_sendsChld4() {
        HfpClientCall callOne = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall callTwo = createCall(2, CALL_STATE_ACTIVE, "2", true, false);

        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1);

        initToConnectedState();
        addCalls(callOne, callTwo);

        mHeadsetClientStateMachine.transferCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1);
    }

    @Test
    public void explicitCallTransfer_fewerThanTwoCalls_noCommandSent() {
        initToConnectedState();
        addCalls(createCall(1, CALL_STATE_ACTIVE, "111", false, false));
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.transferCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // DTMF codes

    @Test
    public void sendDtmf_whileConnected_dtmfSentAndActionQueued() {
        initToConnectedState();

        mHeadsetClientStateMachine.sendDtmf((byte) '1');
        mTestLooper.dispatchAll();

        verify(mNativeInterface).sendDtmf(mDevice, (byte) '1');
    }

    @Test
    public void sendDtmf_nativeSendDtmfFails_failsGracefully() {
        initToConnectedState();
        doReturn(false).when(mNativeInterface).sendDtmf(any(), anyByte());

        mHeadsetClientStateMachine.sendDtmf((byte) '1');
        mTestLooper.dispatchAll();

        verify(mNativeInterface).sendDtmf(mDevice, (byte) '1');
    }

    @Test
    public void sendDtmf_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.sendDtmf((byte) '1');
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).sendDtmf(any(), anyByte());
    }

    // dial

    @Test
    public void dial_validNumber_callCreatedAndDialCommandSent() {
        initToConnectedState();

        HfpClientCall call = mHeadsetClientStateMachine.dial("5551212");
        mTestLooper.dispatchAll();

        assertThat(call).isNotNull();
        assertThat(call.getUri()).isEqualTo("5551212");
        assertThat(call.isOutgoing()).isTrue();
        assertThat(call.getHfpState()).isEqualTo(CALL_STATE_DIALING);
        verify(mNativeInterface).dial(mDevice, "5551212");
        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    @Test
    public void dial_nullNumber_returnsNull() {
        initToConnectedState();

        HfpClientCall call = mHeadsetClientStateMachine.dial(null);
        mTestLooper.dispatchAll();

        assertThat(call).isNull();
        verify(mNativeInterface, never()).dial(any(), anyString());
    }

    @Test
    public void dial_emptyNumber_returnsNull() {
        initToConnectedState();

        HfpClientCall call = mHeadsetClientStateMachine.dial("");
        mTestLooper.dispatchAll();

        assertThat(call).isNull();
        verify(mNativeInterface, never()).dial(any(), anyString());
    }

    @Test
    public void dial_nativeDialFails_callTerminatedAndRemoved() {
        initToConnectedState();
        doReturn(false).when(mNativeInterface).dial(any(), anyString());

        HfpClientCall call = mHeadsetClientStateMachine.dial("5551212");
        mTestLooper.dispatchAll();

        assertThat(call.getHfpState()).isEqualTo(CALL_STATE_TERMINATED);
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).isEmpty();
    }

    @Test
    public void dial_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.dial("5551212");
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).dial(any(), anyString());
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).isEmpty();
    }

    // conference

    @Test
    public void conference_validCalls_sendsChld3() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        HfpClientCall actualCall1 = getCallAtId(call1.getProtocolId());
        HfpClientCall actualCall2 = getCallAtId(call2.getProtocolId());

        mHeadsetClientStateMachine.conference(actualCall1.getUuid(), actualCall2.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_3, 0);
    }

    @Test
    public void conference_missingCall_noCommandSent() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        addCalls(call1);

        HfpClientCall actualCall1 = getCallAtId(call1.getProtocolId());

        mHeadsetClientStateMachine.conference(actualCall1.getUuid(), UUID.randomUUID());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void conference_callAlreadyInConference_noCommandSent() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false); // multiparty=true
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        HfpClientCall actualCall1 = getCallAtId(call1.getProtocolId());
        HfpClientCall actualCall2 = getCallAtId(call2.getProtocolId());

        mHeadsetClientStateMachine.conference(actualCall1.getUuid(), actualCall2.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // merge

    @Test
    public void merge_activeConferenceAndHeldCall_sendsChld3() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_HELD, "3", false, false);
        addCalls(call1, call2, call3);

        HfpClientConferenceCall conference = mHeadsetClientStateMachine.getCurrentConferenceCall();
        assertThat(conference).isNotNull();
        assertThat(conference.getHfpState()).isEqualTo(CALL_STATE_ACTIVE);

        HfpClientCall actualCall3 = getCallAtId(call3.getProtocolId());

        mHeadsetClientStateMachine.merge(actualCall3.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_3, 0);
    }

    @Test
    public void merge_heldConferenceAndActiveCall_sendsChld3() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_HELD, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", true, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_ACTIVE, "3", false, false);
        addCalls(call1, call2, call3);

        HfpClientConferenceCall conference = mHeadsetClientStateMachine.getCurrentConferenceCall();
        assertThat(conference).isNotNull();
        assertThat(conference.getHfpState()).isEqualTo(CALL_STATE_HELD);

        HfpClientCall actualCall3 = getCallAtId(call3.getProtocolId());

        mHeadsetClientStateMachine.merge(actualCall3.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_3, 0);
    }

    @Test
    public void merge_noActiveConference_returnsFalse() {
        initToConnectedState();

        HfpClientCall call = createCall(1, CALL_STATE_HELD, "1", false, false);
        addCalls(call);

        assertThat(mHeadsetClientStateMachine.getCurrentConferenceCall()).isNull();

        HfpClientCall actualCall = getCallAtId(call.getProtocolId());

        mHeadsetClientStateMachine.merge(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void merge_callDoesNotExist_returnsFalse() {
        initToConnectedState();

        HfpClientCall call = createCall(1, CALL_STATE_HELD, "1", true, false);
        addCalls(call);

        assertThat(mHeadsetClientStateMachine.getCurrentConferenceCall()).isNotNull();

        mHeadsetClientStateMachine.merge(UUID.randomUUID());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void merge_invalidCallState_returnsFalse() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_INCOMING, "3", false, false);
        addCalls(call1, call2, call3);

        HfpClientConferenceCall conference = mHeadsetClientStateMachine.getCurrentConferenceCall();
        assertThat(conference).isNotNull();
        assertThat(conference.getHfpState()).isEqualTo(CALL_STATE_ACTIVE);

        HfpClientCall actualCall3 = getCallAtId(call3.getProtocolId());

        mHeadsetClientStateMachine.merge(actualCall3.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void merge_callAlreadyInConference_returnsFalse() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(call1, call2);

        HfpClientConferenceCall conference = mHeadsetClientStateMachine.getCurrentConferenceCall();
        assertThat(conference).isNotNull();

        HfpClientCall actualCall1 = getCallAtId(call1.getProtocolId());

        mHeadsetClientStateMachine.merge(actualCall1.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // ---------------------------------------------------------------------------------------------
    // Call and Conference List
    // ---------------------------------------------------------------------------------------------

    // Calls lists

    @Test
    public void getCurrentCalls_withACall_returnsCallsList() {
        HfpClientCall call = createCall(0, CALL_STATE_WAITING, "1", true, false);
        initToConnectedState();
        addCalls(call);

        List<HfpClientCall> currentCalls = mHeadsetClientStateMachine.getCurrentCalls();

        // UUIDs can differ, so just check the fields
        assertThat(currentCalls.get(0).getDevice()).isEqualTo(mDevice);
        assertThat(currentCalls.get(0).getProtocolId()).isEqualTo(0);
        assertThat(currentCalls.get(0).getHfpState()).isEqualTo(CALL_STATE_WAITING);
        assertThat(currentCalls.get(0).getUri()).isEqualTo("1");
        assertThat(currentCalls.get(0).isMultiparty()).isTrue();
        assertThat(currentCalls.get(0).isOutgoing()).isFalse();
    }

    @Test
    public void getCurrentCalls_whenNoCalls_returnsEmptyList() {
        initToConnectedState();

        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).isEmpty();
    }

    @Test
    public void getCurrentConferenceCall_whenConferencePresent_returnsConference() {
        initToConnectedState();
        addCalls(
                createCall(1, CALL_STATE_ACTIVE, "111", true, false),
                createCall(2, CALL_STATE_ACTIVE, "222", true, false));

        assertThat(mHeadsetClientStateMachine.getCurrentConferenceCall()).isNotNull();
    }

    @Test
    public void getCurrentConferenceCall_whenNoConference_returnsNull() {
        initToConnectedState();

        assertThat(mHeadsetClientStateMachine.getCurrentConferenceCall()).isNull();
    }

    // Events that trigger calls list requests

    @Test
    public void onCallHeldIndication_queriesCurrentCalls() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        sendStackEvent(StackEvent.EVENT_TYPE_CALLHELD, 1);

        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    @Test
    public void onRespAndHoldIndication_queriesCurrentCalls() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        sendStackEvent(StackEvent.EVENT_TYPE_RESP_AND_HOLD, 1);

        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallLineIdentificationIndication_queriesCurrentCalls() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        sendStackEvent(StackEvent.EVENT_TYPE_CLIP, "5551212");

        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallWaitingIndication_queriesCurrentCalls() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        sendStackEvent(StackEvent.EVENT_TYPE_CALL_WAITING, "5551212");

        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    // Calls list download polling and scheduling

    @Test
    public void queryCurrentCalls_noCalls_noQueryCallsListScheduled() {
        initToConnectedState();

        sendActiveCallChangedNotification();

        verify(mNativeInterface).queryCurrentCalls(mDevice);

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);
    }

    @Test
    public void queryCurrentCalls_withIncomingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        initToConnectedState();

        addCalls(createCall(0, CALL_STATE_INCOMING, "1", true, false));

        sendActiveCallChangedNotification();

        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // One call to queryCurrentCalls happens after seeding the calls list with an incoming call.
        // Another is _scheduled_ after processing the calls list. The EVENT_TYPE_CALL will happen
        // before the scheduled call and replace it, calling it once and scheduling a new one.
        // Forwaring time should result in exactly 3 queryCurrentCalls triggered
        verify(mNativeInterface, times(3)).queryCurrentCalls(mDevice);
    }

    @Test
    public void queryCurrentCalls_withOutgoingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        initToConnectedState();

        mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void queryCurrentCalls_withActiveCallPollingNotAllowed_noQueryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        initToConnectedState();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        sendActiveCallChangedNotification();

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // One call to queryCurrentCalls happens after seeding the calls list with an active call.
        // Another is called when processing EVENT_TYPE_CALL. This test asserts we don't schedule
        // another one. We don't want any _additional_ calls, i.e. times(2)
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void queryCurrentCalls_withActiveCallPollingAllowed_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(true);
        setupClassUnderTest();
        initToConnectedState();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        sendActiveCallChangedNotification();

        // One call to queryCurrentCalls happens after seeding the calls list with an active call.
        // Another is _scheduled_ after processing the calls list. The EVENT_TYPE_CALL will happen
        // before the scheduled call and replace it, calling it once and scheduling a new one.
        // Forwaring time should result in exactly 3 queryCurrentCalls triggered
        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();
        verify(mNativeInterface, times(3)).queryCurrentCalls(mDevice);
    }

    // Call list update processing

    @Test
    public void onCallsListUpdated_withPendingDialedCall_outgoingCall_callAssociated() {
        initToConnectedState();

        // place an outgoing call
        HfpClientCall dialedCall = mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface).queryCurrentCalls(mDevice);

        // Assert pending outgoing call with a request for the calls list too
        assertThat(dialedCall).isNotNull();
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID= */ -1);
        assertThat(dialedCall.getHfpState()).isEqualTo(CALL_STATE_DIALING);
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).contains(dialedCall);

        // Send an OK for dialing
        sendResultOk();

        // Send an outgoing call as a response to the CLCC request that comes from the dial
        sendCurrentCallsList(createCall(5, CALL_STATE_DIALING, "1", false, true));

        // Verify that the outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(5);
    }

    @Test
    public void onCallsListUpdated_withPendingDialedCall_incomingCall_callNotAssociated() {
        initToConnectedState();

        // place an outgoing call
        HfpClientCall dialedCall = mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface).queryCurrentCalls(mDevice);

        // Assert pending outgoing call with a request for the calls list too
        assertThat(dialedCall).isNotNull();
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID= */ -1);
        assertThat(dialedCall.getHfpState()).isEqualTo(CALL_STATE_DIALING);
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).contains(dialedCall);

        // Send an OK for dialing
        sendResultOk();

        // Send an incoming call as a response to the CLCC request that comes from the dial
        sendCurrentCallsList(createCall(5, CALL_STATE_INCOMING, "1", false, false));

        // Verify that the incoming call is not associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID */ -1);
    }

    @Test
    public void onCallsListUpdated_withPendingDialedCall_manyCalls_callAssociated() {
        initToConnectedState();

        // place an outgoing call
        HfpClientCall dialedCall = mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface).queryCurrentCalls(mDevice);

        // Assert pending outgoing call with a request for the calls list too
        assertThat(dialedCall).isNotNull();
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID= */ -1);
        assertThat(dialedCall.getHfpState()).isEqualTo(CALL_STATE_DIALING);
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).contains(dialedCall);

        // Send an OK for dialing
        sendResultOk();

        // Send an incoming and outgoing call as a response to the CLCC request that comes from the
        // dial
        sendCurrentCallsList(
                createCall(1, CALL_STATE_INCOMING, "2", false, false),
                createCall(5, CALL_STATE_ACTIVE, "1", false, true));

        // Verify that the outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(5);
    }

    @Test
    public void onCallsListUpdated_withPendingDialedCall_twoOutgoingCalls_firstIsAssociated() {
        initToConnectedState();

        // place an outgoing call
        HfpClientCall dialedCall = mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface).queryCurrentCalls(mDevice);

        // Assert pending outgoing call with a request for the calls list too
        assertThat(dialedCall).isNotNull();
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID= */ -1);
        assertThat(dialedCall.getHfpState()).isEqualTo(CALL_STATE_DIALING);
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).contains(dialedCall);

        // Send an OK for dialing
        sendResultOk();

        // Send two outgoing calls as a response to the CLCC request that comes from the dial
        sendCurrentCallsList(
                createCall(1, CALL_STATE_ACTIVE, "2", false, true),
                createCall(5, CALL_STATE_ACTIVE, "1", false, true));

        // Verify that the first outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(1);
    }

    @Test
    public void onCallsListUpdated_withPendingDialedCallAndExistingOutgoingCall_associateNew() {
        initToConnectedState();

        // Add an existing outgoing call. Note we do not have a dialed call pending
        HfpClientCall existingOutgoingCall = createCall(1, CALL_STATE_HELD, "1", true, true);
        addCalls(existingOutgoingCall);
        clearInvocations(mNativeInterface);

        // Now, place an outgoing call
        HfpClientCall dialedCall = mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface).queryCurrentCalls(mDevice);

        // Assert pending outgoing call with a request for the calls list too
        assertThat(dialedCall).isNotNull();
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID= */ -1);
        assertThat(dialedCall.getHfpState()).isEqualTo(CALL_STATE_DIALING);
        assertThat(mHeadsetClientStateMachine.getCurrentCalls()).contains(dialedCall);

        // Send an OK for dialing
        sendResultOk();

        // Send an a new outgoing call plus the existing call as a response to the CLCC request that
        // comes from the dial
        sendCurrentCallsList(
                createCall(1, CALL_STATE_HELD, "1", false, true),
                createCall(5, CALL_STATE_ACTIVE, "2", false, true));

        // Verify that the first outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(5);
    }

    @Test
    public void onCallsListUpdated_noMultipartyCalls_noConferenceCreated() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", false, false);
        addCalls(call1, call2);

        assertCallAndConferenceState(List.of(call1, call2), null);
    }

    @Test
    public void onCallsListUpdated_newActiveConference_createsConference() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);

        assertCallAndConferenceState(List.of(call1, call2), conference);
    }

    @Test
    public void onCallsListUpdated_newHeldConference_createsConference() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_HELD, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_HELD, members);

        assertCallAndConferenceState(List.of(call1, call2), conference);
    }

    @Test
    public void onCallsListUpdated_existingConferenceStateChanged_updatesConferenceState() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);

        assertCallAndConferenceState(List.of(call1, call2), conference);

        // Update state to held
        call1 = createCall(1, CALL_STATE_HELD, "1", true, false);
        call2 = createCall(2, CALL_STATE_HELD, "2", true, false);
        addCalls(call1, call2);

        conference.setHfpState(CALL_STATE_HELD);

        assertCallAndConferenceState(List.of(call1, call2), conference);
    }

    @Test
    public void onCallsListUpdated_existingConferenceMemberAdded_updatesMembers() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);

        assertCallAndConferenceState(List.of(call1, call2), conference);

        // Add a third member
        HfpClientCall call3 = createCall(3, CALL_STATE_ACTIVE, "3", true, false);
        addCalls(call1, call2, call3);

        conference.addCall(call3);

        assertCallAndConferenceState(List.of(call1, call2, call3), conference);
    }

    @Test
    public void onCallsListUpdated_existingConferenceMemberRemoved_updatesMembers() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_ACTIVE, "3", true, false);
        addCalls(call1, call2, call3);

        List<HfpClientCall> members = List.of(call1, call2, call3);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);
        assertCallAndConferenceState(List.of(call1, call2, call3), conference);

        // Remove call 3 from conference
        call3.setParent(null);
        call3.setHfpState(CALL_STATE_HELD);

        addCalls(call1, call2, call3);

        conference.removeCall(call3);

        assertCallAndConferenceState(List.of(call1, call2, call3), conference);
    }

    @Test
    public void onCallsListUpdated_existingConferenceMemberTerminated_updatesMembers() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_ACTIVE, "3", true, false);
        addCalls(call1, call2, call3);

        List<HfpClientCall> members = List.of(call1, call2, call3);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);
        assertCallAndConferenceState(List.of(call1, call2, call3), conference);

        // Remove call 3
        addCalls(call1, call2);

        conference.removeCall(call3);

        assertCallAndConferenceState(List.of(call1, call2), conference);
    }

    @Test
    public void onCallsListUpdated_existingConferenceLastMemberRemoved_removesConference() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);
        assertCallAndConferenceState(List.of(call1, call2), conference);

        // Send update with no multiparty calls
        call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        assertCallAndConferenceState(List.of(call1, call2), null);
    }

    @Test
    public void onCallsListUpdated_noMoreCalls_noQueryCallsListScheduled() {
        initToConnectedState();

        addCalls(/* empty list */ );

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallsListUpdated_withIncomingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        initToConnectedState();

        addCalls(createCall(0, CALL_STATE_INCOMING, "1", true, false));

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // Adding an incoming call will trigger one queryCurrentCalls to get the list. Another one
        // will be _scheduled_ because have an incoming call now (what we're testing). Moving time
        // forward should then invoke the scheduled queryCurrentCalls, for a total of two calls.
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallsListUpdated_withOutgoingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        initToConnectedState();

        mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);

        // Indicate empty list of calls, so outgoing call is still pending
        sendResultOk();

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // Dialing a call will trigger one queryCurrentCalls to get the list. Another one
        // will be _scheduled_ because have an outgoing call now (what we're testing). Moving time
        // forward should then invoke the scheduled queryCurrentCalls, for a total of two calls.
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallsListUpdated_withActiveCallPollingNotAllowed_noQueryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        initToConnectedState();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // Adding an active call will trigger one queryCurrentCalls to get the list. Since polling
        // is disabled and we don't have an incoming or outgoing call, no new queryCurrentCalls
        // should be scheduled. Moving forward time should not call queryCurrentCalls again.
        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallsListUpdated_withActiveCallPollingAllowed_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(true);
        setupClassUnderTest();
        initToConnectedState();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        // Adding an active call will trigger one queryCurrentCalls to get the list. Since polling
        // is enabled, we should schedule another update. Moving forward time should call
        // queryCurrentCalls again once that scheduled update is processed, for total of two calls
        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void onCallsListUpdated_singleCall_emptyConferenceables() {
        initToConnectedState();

        HfpClientCall call = createCall(1, CALL_STATE_ACTIVE, "123", false, false);
        addCalls(call);

        HfpClientCall actualCall = getCallAtId(1);
        assertConferenceables(actualCall, Collections.emptyList());
    }

    @Test
    public void onCallsListUpdated_twoCalls_mutuallyConferenceable() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        HfpClientCall actualCall1 = getCallAtId(1);
        HfpClientCall actualCall2 = getCallAtId(2);

        assertConferenceables(actualCall1, List.of(actualCall2));
        assertConferenceables(actualCall2, List.of(actualCall1));
    }

    @Test
    public void onCallsListUpdated_manyCalls_activeWithAllHeldAndHeldWithActive() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_HELD, "3", false, false);
        HfpClientCall call4 = createCall(4, CALL_STATE_HELD, "4", false, false);
        addCalls(call1, call2, call3, call4);

        HfpClientCall actualCall1 = getCallAtId(1);
        HfpClientCall actualCall2 = getCallAtId(2);
        HfpClientCall actualCall3 = getCallAtId(3);
        HfpClientCall actualCall4 = getCallAtId(4);

        assertConferenceables(actualCall1, List.of(actualCall2, actualCall3, actualCall4));
        assertConferenceables(actualCall2, List.of(actualCall1));
        assertConferenceables(actualCall3, List.of(actualCall1));
        assertConferenceables(actualCall4, List.of(actualCall1));
    }

    @Test
    public void onCallsListUpdated_conferenceAndCall_membersNoneCallAndConferenceConferenceable() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        HfpClientCall call3 = createCall(3, CALL_STATE_HELD, "3", false, false);
        addCalls(call1, call2, call3);

        HfpClientCall actualCall1 = getCallAtId(1);
        HfpClientCall actualCall2 = getCallAtId(2);
        HfpClientCall actualCall3 = getCallAtId(3);
        HfpClientConferenceCall actualConference =
                mHeadsetClientStateMachine.getCurrentConferenceCall();

        assertConferenceables(actualCall1, Collections.emptyList());
        assertConferenceables(actualCall2, Collections.emptyList());
        assertConferenceables(actualCall3, List.of(actualConference));
        assertConferenceables(actualConference, List.of(actualCall3));
    }

    @Test
    public void onCallsListUpdated_transitionToConference_allConferenceablesEmpty() {
        initToConnectedState();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        HfpClientCall actualCall1 = getCallAtId(1);
        HfpClientCall actualCall2 = getCallAtId(2);

        assertConferenceables(actualCall1, List.of(actualCall2));
        assertConferenceables(actualCall2, List.of(actualCall1));

        HfpClientCall confCall1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall confCall2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(confCall1, confCall2);

        actualCall1 = getCallAtId(1);
        actualCall2 = getCallAtId(2);
        HfpClientConferenceCall actualConference =
                mHeadsetClientStateMachine.getCurrentConferenceCall();

        assertConferenceables(actualCall1, Collections.emptyList());
        assertConferenceables(actualCall2, Collections.emptyList());
        assertConferenceables(actualConference, Collections.emptyList());
    }

    // Wear OS calls list processing should send the BluetoothHeadsetClientCall intent

    @Test
    public void onCallsListUpdated_onWearOs_useBluetoothHeadsetClientCallIntent() {
        // Specify the watch form factor when package manager is asked
        doReturn(true).when(mPackageManager).hasSystemFeature(FEATURE_WATCH);

        // Skip over the Android AT commands to test this code path
        doReturn(false).when(mNativeInterface).sendAndroidAt(any(), anyString());

        // Send an incoming connection event
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED);

        // Send a message to trigger service level connection using the required ECS feature
        sendConnectionStateChanged(
                HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED,
                PEER_FEAT_ENHANCED_CALL_STATUS);

        // Dial a phone call, which will fail as @{code dial} method is mocked to fail. This will
        // trigger a call state change broadcast for Wear OS devices, first for the add, then for
        // the remove
        doReturn(false).when(mNativeInterface).dial(any(), anyString());
        mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();

        // Verify that the dial command is sent to native interface
        verify(mNativeInterface).dial(mDevice, "1");

        // Verify the adding of a dialing call broadcast
        mInOrderOnService
                .verify(mHeadsetClientService)
                .sendBroadcast(
                        argThat(
                                intent -> {
                                    if (!ACTION_CALL_CHANGED.equals(intent.getAction())) {
                                        return false;
                                    }
                                    BluetoothHeadsetClientCall call =
                                            intent.getParcelableExtra(
                                                    EXTRA_CALL, BluetoothHeadsetClientCall.class);
                                    if (call == null) {
                                        return false;
                                    }
                                    return call.getState()
                                            == BluetoothHeadsetClientCall.CALL_STATE_DIALING;
                                }),
                        anyString(),
                        any(Bundle.class));

        // Verify the removal of the failed dialing call broadcast
        mInOrderOnService
                .verify(mHeadsetClientService)
                .sendBroadcast(
                        argThat(
                                intent -> {
                                    if (!ACTION_CALL_CHANGED.equals(intent.getAction())) {
                                        return false;
                                    }
                                    BluetoothHeadsetClientCall call =
                                            intent.getParcelableExtra(
                                                    EXTRA_CALL, BluetoothHeadsetClientCall.class);
                                    if (call == null) {
                                        return false;
                                    }
                                    return call.getState()
                                            == BluetoothHeadsetClientCall.CALL_STATE_TERMINATED;
                                }),
                        anyString(),
                        any(Bundle.class));
    }

    // ---------------------------------------------------------------------------------------------
    // Audio Route and State
    // ---------------------------------------------------------------------------------------------

    @Test
    public void connectAudio_whileRfcommConnectedAndAudioOff_updatesAudioStateToConnecting() {
        initToConnectedState();

        mHeadsetClientStateMachine.connectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).connectAudio(any(BluetoothDevice.class));
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_CONNECTING);
    }

    @Test
    public void connectAudio_whileInDisconnecting_deferredAndProcessedInConnected() {
        initToDisconnectingState();

        // Enqueue a connect and connect audio
        mHeadsetClientStateMachine.connect();
        mHeadsetClientStateMachine.connectAudio();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        // Finish disconnecting
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));

        // Verify we request to connect
        verify(mNativeInterface).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Push us to the connected state
        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY)");
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);

        // Verify we request to connect audio after processing the connect request
        verify(mNativeInterface).connectAudio(mDevice);
    }

    @Test
    public void disconnectAudio_whileRfcommConnectedAndAudioOff_disconnectAudioRequested() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
    }

    @Test
    public void disconnectAudio_whileRfcommAndAudioConnected_disconnectsAudio() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        // Requests to disconnect audio only, we remain connected
        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);

        // Send audio state disconnected event
        sendAudioStateChanged(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);

        // Audio is disconnect. We're still connected and did not issue a profile disconnect.
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_DISCONNECTED);
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    @Test
    public void disconnectAudio_whileInDisconnecting_deferredAndProcessedInConnected() {
        initToDisconnectingState();

        // Enqueue a connect, connect audio, disconnect audio
        mHeadsetClientStateMachine.connect();
        mHeadsetClientStateMachine.connectAudio();
        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        // Finish disconnecting
        sendConnectionStateChanged(HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED);

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));

        // Verify we request to connect
        verify(mNativeInterface).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Push us to the connected state
        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY)");
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);

        // Verify we request to connect audio after processing the connect request, then disconnect
        verify(mNativeInterface).connectAudio(mDevice);
        verify(mNativeInterface).disconnectAudio(mDevice);
    }

    @Test
    public void onAudioStateChanged_toConnectedUsingCodecCvsd_stateAndCodecSet() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
        mInOrderOnService.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void onAudioStateChanged_toConnectedUsingCodecMsbc_stateAndCodecSet() {
        initToAudioOnState(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC);
        mInOrderOnService.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void onAudioStateChanged_toConnectedUsingCodecLc3_stateAndCodecSet() {
        initToAudioOnState(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3);
        mInOrderOnService.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void onAudioStateChanged_toConnectedWhenCallEstablishNotAllowed_disconnectsAudio() {
        // Mock the call establishment setting and recreate the class under tests
        setCallEstablishAllowedPolicyProperty(false);
        setupClassUnderTest();

        initToConnectedState();
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);

        // Audio is connected, using the provided codec
        sendAudioStateChanged(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        // Verify that we disconnect audio because we're not allowed, but remain connected
        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    @Test
    public void onAudioStateChanged_toDisconnectedAudioIsConnected_stateUpdatedNoDisconnect() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        // Audio is disconnected
        sendAudioStateChanged(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);

        // Verify that we clean up audio state, but don't call disconnect again since it's already
        // disconnected at the stack level. We should remain connected
        verify(mNativeInterface, never()).disconnectAudio(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
    }

    @Test
    public void onAudioStateChanged_toDisconnectedWhileInAudioOn_transitionsToConnected() {
        initToAudioOnState(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        sendAudioStateChanged(HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED);

        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    // ---------------------------------------------------------------------------------------------
    // BVRA
    // ---------------------------------------------------------------------------------------------

    @Test
    public void startVoiceRecognition_whileInConnected_bvraStartRequested() {
        initToConnectedState();

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).startVoiceRecognition(any(BluetoothDevice.class));

        // Signal that the action was acknowledged
        sendResultOk();

        verifySendBroadcast(
                hasAction(ACTION_AG_EVENT),
                hasExtra(EXTRA_VOICE_RECOGNITION, HeadsetClientHalConstants.VR_STATE_STARTED));
    }

    @Test
    public void startVoiceRecognition_whileAlreadyStarted_noDuplicateCommandSent() {
        startVoiceRecognition_whileInConnected_bvraStartRequested();
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).startVoiceRecognition(any());
    }

    @Test
    public void startVoiceRecognition_nativeCallFails_actionNotQueued() {
        initToConnectedState();
        doReturn(false).when(mNativeInterface).startVoiceRecognition(any());

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).startVoiceRecognition(mDevice);

        // Receive OK - since action wasn't queued, no VR started broadcast is sent
        sendResultOk();

        verify(mHeadsetClientService, never())
                .sendBroadcast(
                        MockitoHamcrest.argThat(
                                hasExtra(
                                        EXTRA_VOICE_RECOGNITION,
                                        HeadsetClientHalConstants.VR_STATE_STARTED)),
                        anyString(),
                        any(Bundle.class));
    }

    @Test
    public void startVoiceRecognition_errorResultReceived_doesNotBroadcastStarted() {
        initToConnectedState();

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        sendResultError();

        verify(mHeadsetClientService, never())
                .sendBroadcast(
                        MockitoHamcrest.argThat(
                                hasExtra(
                                        EXTRA_VOICE_RECOGNITION,
                                        HeadsetClientHalConstants.VR_STATE_STARTED)),
                        anyString(),
                        any(Bundle.class));
    }

    @Test
    public void startVoiceRecognition_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).startVoiceRecognition(any());
    }

    @Test
    public void stopVoiceRecognition_whileInConnected_bvraStopRequested() {
        initToConnectedState();

        // Put voice recognition into started state
        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();
        sendResultOk();

        // Clear mock interactions from setup/start
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.stopVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).stopVoiceRecognition(any(BluetoothDevice.class));

        // Signal that the action was acknowledged
        sendResultOk();

        verifySendBroadcast(
                hasAction(ACTION_AG_EVENT),
                hasExtra(EXTRA_VOICE_RECOGNITION, HeadsetClientHalConstants.VR_STATE_STOPPED));
    }

    @Test
    public void stopVoiceRecognition_whileAlreadyStopped_noCommandSent() {
        initToConnectedState();
        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.stopVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).stopVoiceRecognition(any());
    }

    @Test
    public void stopVoiceRecognition_nativeCallFails_actionNotQueued() {
        initToConnectedState();
        doReturn(false).when(mNativeInterface).stopVoiceRecognition(any());

        // Put voice recognition into started state
        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();
        sendResultOk();

        mHeadsetClientStateMachine.stopVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).stopVoiceRecognition(mDevice);

        // Receive OK - since action wasn't queued, no VR stopped broadcast is sent
        sendResultOk();

        verify(mHeadsetClientService, never())
                .sendBroadcast(
                        MockitoHamcrest.argThat(
                                hasExtra(
                                        EXTRA_VOICE_RECOGNITION,
                                        HeadsetClientHalConstants.VR_STATE_STOPPED)),
                        anyString(),
                        any(Bundle.class));
    }

    @Test
    public void stopVoiceRecognition_errorResultReceived_doesNotBroadcastStopped() {
        initToConnectedState();

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();
        sendResultOk();

        mHeadsetClientStateMachine.stopVoiceRecognition();
        mTestLooper.dispatchAll();

        sendResultError();

        verify(mHeadsetClientService, never())
                .sendBroadcast(
                        MockitoHamcrest.argThat(
                                hasExtra(
                                        EXTRA_VOICE_RECOGNITION,
                                        HeadsetClientHalConstants.VR_STATE_STOPPED)),
                        anyString(),
                        any(Bundle.class));
    }

    @Test
    public void stopVoiceRecognition_whileDisconnected_noOp() {
        mHeadsetClientStateMachine.stopVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).stopVoiceRecognition(any());
    }

    // ---------------------------------------------------------------------------------------------
    // Vendor AT Commands
    // ---------------------------------------------------------------------------------------------

    /** Test: supported vendor specific command: set operation */
    @Test
    public void sendVendorAtCommand_supportedVendorAtCommandSet_atCommandSetIsSent() {
        initToConnectedState();

        // Note the usage of "=" indicating a set operation
        sendVendorSpecificCommand(BluetoothAssignedNumbers.APPLE, "+XAPL=ABCD-1234-0100,100");

        int commandCode = HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_VENDOR_SPECIFIC_CMD;
        verify(mNativeInterface).sendATCmd(mDevice, commandCode, 0, 0, "+XAPL=ABCD-1234-0100,100");
    }

    /** Test: supported vendor specific command: read operation */
    @Test
    public void sendVendorAtCommand_supportedVendorAtCommandRead_atCommandSetIsSent() {
        initToConnectedState();

        // Note the usage of "?" indicating a read operation
        sendVendorSpecificCommand(BluetoothAssignedNumbers.APPLE, "+APLSIRI?");

        int commandCode = HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_VENDOR_SPECIFIC_CMD;
        verify(mNativeInterface).sendATCmd(mDevice, commandCode, 0, 0, "+APLSIRI?");
    }

    /** Test: unsupported vendor specific command shall be filtered: bad command code */
    @Test
    public void sendVendorAtCommand_unsupportedVendorAtCommandBadCode_atCommandIgnored() {
        initToConnectedState();

        sendVendorSpecificCommand(BluetoothAssignedNumbers.APPLE, "+XAAPL=ABCD-1234-0100,100");

        verify(mNativeInterface, never()).sendATCmd(any(), anyInt(), anyInt(), anyInt(), any());
    }

    /** Test: unsupported vendor specific command shall be filtered: no back to back command */
    @Test
    public void sendVendorAtCommand_unsupportedVendorAtCommandBackToBack_atCommandIgnored() {
        initToConnectedState();

        sendVendorSpecificCommand(
                BluetoothAssignedNumbers.APPLE, "+XAPL=ABCD-1234-0100,100; +XAPL=ab");

        verify(mNativeInterface, never()).sendATCmd(any(), anyInt(), anyInt(), anyInt(), any());
    }

    /** Test: supported vendor specific response: response to read command */
    @Test
    public void sendVendorAtCommand_supportedVendorEventReadResponse_responseIsNotifiedOn() {
        initToConnectedState();

        sendVendorSpecificResponse("+XAPL=", "iPhone,2");

        verifySendBroadcast(
                hasAction(ACTION_VENDOR_SPECIFIC_HEADSETCLIENT_EVENT),
                hasExtra(EXTRA_VENDOR_ID, BluetoothAssignedNumbers.APPLE),
                hasExtra(EXTRA_VENDOR_EVENT_CODE, "+XAPL="),
                hasExtra(EXTRA_VENDOR_EVENT_FULL_ARGS, "+XAPL=iPhone,2"));
    }

    /** Test: supported vendor specific response: response to test command */
    @Test
    public void sendVendorAtCommand_supportedVendorEventTestResponse_responseIsNotifiedOn() {
        initToConnectedState();

        sendVendorSpecificResponse("+APLSIRI:", "  2");

        verifySendBroadcast(
                hasAction(ACTION_VENDOR_SPECIFIC_HEADSETCLIENT_EVENT),
                hasExtra(EXTRA_VENDOR_ID, BluetoothAssignedNumbers.APPLE),
                hasExtra(EXTRA_VENDOR_EVENT_CODE, "+APLSIRI:"),
                hasExtra(EXTRA_VENDOR_EVENT_FULL_ARGS, "+APLSIRI:  2"));
    }

    /** Test unsupported vendor response: bad read response */
    @Test
    public void sendVendorAtCommand_unsupportedVendorEventBadReadResponse_responseIgnored() {
        initToConnectedState();

        sendVendorSpecificResponse("+XAAPL=", "iPhone,2");

        verify(mHeadsetClientService, never())
                .sendBroadcast(
                        MockitoHamcrest.argThat(
                                AllOf.allOf(
                                        hasAction(ACTION_VENDOR_SPECIFIC_HEADSETCLIENT_EVENT),
                                        hasExtra(EXTRA_VENDOR_ID, BluetoothAssignedNumbers.APPLE),
                                        hasExtra(EXTRA_VENDOR_EVENT_CODE, "+XAAPL="))),
                        anyString(),
                        any(Bundle.class));
    }

    /** Test unsupported vendor response: bad test response */
    @Test
    public void sendVendorAtCommand_unsupportedVendorEventBadTestResponse_responseIgnored() {
        initToConnectedState();

        sendVendorSpecificResponse("+AAPLSIRI:", "2");

        verify(mHeadsetClientService, never())
                .sendBroadcast(
                        MockitoHamcrest.argThat(
                                AllOf.allOf(
                                        hasAction(ACTION_VENDOR_SPECIFIC_HEADSETCLIENT_EVENT),
                                        hasExtra(EXTRA_VENDOR_ID, BluetoothAssignedNumbers.APPLE),
                                        hasExtra(EXTRA_VENDOR_EVENT_CODE, "+AAPLSIRI:"))),
                        anyString(),
                        any(Bundle.class));
    }

    // ---------------------------------------------------------------------------------------------
    // Audio Route Policy
    // ---------------------------------------------------------------------------------------------

    // Case 1: if remote is not supported
    // Expect: Should not send +ANDROID to remote
    @Test
    public void legacySetAudioRouteAllowed_toTrue_remoteDoesntSupport_noCommandSent() {
        initToConnectedState(false);

        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface, never()).sendAndroidAt(eq(mDevice), anyString());
    }

    // Case 2: if remote is supported and mForceSetAudioPolicyProperty is false
    // Expect: Should send +ANDROID=SINKAUDIOPOLICY,1,0,0 to remote, using compatibility rules that
    //         ignore any set defaults. The existing BluetoothSinkAudioPolicy values should be used
    //         once call establishment has been set to the given value
    @Test
    public void legacySetAudioRouteAllowed_toTrue_remoteSupport_forceDisabled_commandSent() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        initToConnectedState(true);

        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,0,0");
    }

    // Case 3: if remote is supported and mForceSetAudioPolicyProperty is true
    // Expect: Should send +ANDROID=SINKAUDIOPOLICY,1,0,0 to remote
    @Test
    public void legacySetAudioRouteAllowed_remoteSupport_forceEnabled_commandSent() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        initToConnectedState(true);

        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,0,0");
    }

    // Case 4: Ensure that we can update from default -> true -> false
    @Test
    public void legacySetAudioRouteAllowed_changeValueTwice_remoteSupport_commandsSent() {
        legacySetAudioRouteAllowed_toTrue_remoteSupport_forceDisabled_commandSent();

        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(false);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isFalse();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,2,0,0");
    }

    // Case 5: Ensure that we follow compatibility rules with BluetoothSinkAudioPolicy method. Set
    //         a BluetoothSinkAudioPolicy. Then change the value using the legacy method with force
    //         enabled true.
    // Expected: With force enabled, the legacy method will update call establish always, update
    //           connecting time if its true, otherwise use the default, and update in-band to
    //           whatever the default value is
    @Test
    public void legacySetAudioRouteAllowed_toTrue_policyPreSet_forceEnabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        initToConnectedState(true);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // First setAudioPolicy
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,2,2,1");

        // Next use Legacy
        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        BluetoothSinkAudioPolicy expected =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_UNCONFIGURED)
                        .build();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(expected);
        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,1,0");
    }

    // Case 6: Ensure that we follow compatibility rules with BluetoothSinkAudioPolicy method. Set
    //         a BluetoothSinkAudioPolicy. Then change the value using the legacy method with force
    //         enabled false.
    // Expected: With force enabled, the legacy method will update call establish always, update
    //           connecting time if its true, otherwise use the default, and update in-band to
    //           whatever the default value is
    @Test
    public void legacySetAudioRouteAllowed_toFalse_policyPreSet_forceEnabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        initToConnectedState(true);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // First setAudioPolicy
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,1,1");

        // Next use Legacy
        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(false);
        mTestLooper.dispatchAll();

        BluetoothSinkAudioPolicy expected =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_UNCONFIGURED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_UNCONFIGURED)
                        .build();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(expected);
        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isFalse();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,2,0,0");
    }

    // Case 7: Ensure that we follow compatibility rules with BluetoothSinkAudioPolicy method. Set
    //         a BluetoothSinkAudioPolicy. Then change the value using the legacy method with force
    //         enabled true.
    // Expected: The legacy method only updates the call establish policy, others are unchanged
    @Test
    public void legacySetAudioRouteAllowed_toTrue_policyPreSet_forceDisabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        initToConnectedState(true);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // First setAudioPolicy
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,2,2,1");

        // Next use Legacy
        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        BluetoothSinkAudioPolicy expected =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(expected);
        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,2,1");
    }

    // Case 8: Ensure that we follow compatibility rules with BluetoothSinkAudioPolicy method. Set
    //         a BluetoothSinkAudioPolicy. Then change the value using the legacy method with force
    //         enabled false.
    // Expected: The legacy method only updates the call establish policy, others are unchanged
    @Test
    public void legacySetAudioRouteAllowed_toFalse_policyPreSet_forceDisabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        initToConnectedState(true);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // First setAudioPolicy
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,1,1");

        // Next use Legacy
        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(false);
        mTestLooper.dispatchAll();

        BluetoothSinkAudioPolicy expected =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(expected);
        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isFalse();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,2,1,1");
    }

    @Test
    public void defaultAudioPolicy_forceEnabled_policySentToRemote() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        initToConnectedState(true);

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();

        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,0,0");
    }

    @Test
    public void defaultAudioPolicy_forceNotEnabled_policyNotSentToRemote() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        initToConnectedState(true);

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();

        verify(mNativeInterface, never()).sendAndroidAt(eq(mDevice), anyString());
    }

    @Test
    public void getAudioPolicy_defaultValue() {
        BluetoothSinkAudioPolicy expected =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_UNCONFIGURED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_UNCONFIGURED)
                        .build();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(expected);
    }

    @Test
    public void setAudioPolicy_remoteSupportsIt_policySent() {
        initToConnectedState(true);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // Test setAudioPolicy
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,2,1");
        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(policy);
    }

    @Test
    public void setAudioPolicy_remoteDoesntSupportIt_policyNotSent() {
        initToConnectedState(false);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // Test if not support audio policy feature
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(policy);
        verify(mNativeInterface, never()).sendAndroidAt(eq(mDevice), anyString());
    }

    @Test
    public void setAudioPolicy_remoteSupportsItButSendFails_failsGracefully() {
        initToConnectedState(true);

        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // Test if fail to sendAndroidAt
        doReturn(false).when(mNativeInterface).sendAndroidAt(any(), anyString());
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,2,1");
        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(policy);
    }

    @Test
    public void setAudioPolicy_deviceNotFullyConnectedYet_policySetCommandNotSent() {
        BluetoothSinkAudioPolicy policy =
                new BluetoothSinkAudioPolicy.Builder()
                        .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .setActiveDevicePolicyAfterConnection(
                                BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED)
                        .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                        .build();

        // Test if fail to sendAndroidAt
        mHeadsetClientStateMachine.setAudioPolicy(policy);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioPolicy()).isEqualTo(policy);
        verify(mNativeInterface, never()).sendAndroidAt(eq(mDevice), anyString());
    }

    // ---------------------------------------------------------------------------------------------
    // Unhandled Messages and Other Error Cases
    // ---------------------------------------------------------------------------------------------

    @Test
    public void receiveUnexpectedMsg_whileInDisconnecting_NotHandled() {
        initToDisconnectingState();

        // Not processed in Disconnecting state
        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTING);
    }

    @Test
    public void receiveUnexpectedStackEvent_whileInDisconnecting_NotHandled() {
        initToDisconnectingState();

        // Not processed in Disconnecting state
        sendActiveCallChangedNotification();

        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTING);
    }

    // ---------------------------------------------------------------------------------------------
    // Utility and Debug Functions
    // ---------------------------------------------------------------------------------------------

    @Test
    public void getConnectionStateFromAudioState() {
        int state =
                HeadsetClientStateMachine.getConnectionStateFromAudioState(STATE_AUDIO_CONNECTED);
        assertThat(state).isEqualTo(BluetoothAdapter.STATE_CONNECTED);

        state = HeadsetClientStateMachine.getConnectionStateFromAudioState(STATE_AUDIO_CONNECTING);
        assertThat(state).isEqualTo(BluetoothAdapter.STATE_CONNECTING);

        state =
                HeadsetClientStateMachine.getConnectionStateFromAudioState(
                        STATE_AUDIO_DISCONNECTED);
        assertThat(state).isEqualTo(BluetoothAdapter.STATE_DISCONNECTED);

        state = HeadsetClientStateMachine.getConnectionStateFromAudioState(/* invalid= */ 3);
        assertThat(state).isEqualTo(BluetoothAdapter.STATE_DISCONNECTED);
    }

    @Test
    public void dump_doesNotCrash() {
        mHeadsetClientStateMachine.dump(new StringBuilder());
    }

    // ---------------------------------------------------------------------------------------------
    // Utilities
    // ---------------------------------------------------------------------------------------------

    private void setupClassUnderTest() {
        mHeadsetClientStateMachine =
                new HeadsetClientStateMachine(
                        mDevice,
                        mAdapterService,
                        mHeadsetClientService,
                        mCallAudioServer,
                        Optional.of(mHeadsetService),
                        mTestLooper.getLooper(),
                        mNativeInterface);
        mTestLooper.dispatchAll();
    }

    private void sendStackEvent(StackEvent event) {
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void sendStackEvent(int type, int valueInt) {
        StackEvent event = new StackEvent(type);
        event.valueInt = valueInt;
        sendStackEvent(event);
    }

    private void sendStackEvent(int type, String valueString) {
        StackEvent event = new StackEvent(type);
        event.valueString = valueString;
        sendStackEvent(event);
    }

    private void sendConnectionStateChanged(int state) {
        sendStackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED, state);
    }

    private void sendConnectionStateChanged(int state, int peerFeatures) {
        sendConnectionStateChanged(state, peerFeatures, 0);
    }

    private void sendConnectionStateChanged(int state, int peerFeatures, int chldFeatures) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = state;
        event.valueInt2 = peerFeatures;
        event.valueInt3 = chldFeatures;
        sendStackEvent(event);
    }

    private void sendAudioStateChanged(int state) {
        sendStackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED, state);
    }

    private void setInBandRingtoneSupported(boolean supported) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        event.valueInt =
                supported
                        ? HeadsetClientHalConstants.IN_BAND_RING_PROVIDED
                        : HeadsetClientHalConstants.IN_BAND_RING_NOT_PROVIDED;
        sendStackEvent(event);
    }

    private void sendRemoteVolumeChange(int type, int volume) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_VOLUME_CHANGED);
        event.valueInt = type;
        event.valueInt2 = volume;
        sendStackEvent(event);
    }

    private void sendActiveCallChangedNotification() {
        sendStackEvent(new StackEvent(StackEvent.EVENT_TYPE_CALL));
    }

    private void sendIncomingCallNotification() {
        sendStackEvent(new StackEvent(StackEvent.EVENT_TYPE_CLIP));
    }

    private void sendResultOk() {
        sendStackEvent(StackEvent.EVENT_TYPE_CMD_RESULT, StackEvent.CMD_RESULT_TYPE_OK);
    }

    private void sendResultError() {
        sendStackEvent(StackEvent.EVENT_TYPE_CMD_RESULT, StackEvent.CMD_RESULT_TYPE_CME_ERROR);
    }

    private void sendAndroidSlcResponse(String response) {
        sendStackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT, response);
    }

    private void sendVendorSpecificResponse(String code, String args) {
        sendStackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT, code + args);
    }

    private void sendVendorSpecificCommand(int vendorId, String command) {
        mHeadsetClientStateMachine.sendVendorAtCommand(vendorId, command);
        mTestLooper.dispatchAll();
    }

    private void initToConnectingState() {
        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    private void initToConnectedState() {
        initToConnectedState(true /* androidAtSupported */);
    }

    private void initToConnectedState(boolean androidAtSupported) {
        int peerFeatures = PEER_FEAT_ENHANCED_CALL_STATUS | PEER_FEAT_HF_INDICATORS;
        initToConnectedState(peerFeatures, 0, androidAtSupported);
    }

    private void initToConnectedState(
            int peerFeatures, int chldFeatures, boolean androidAtSupported) {
        initToConnectingState();

        // Trigger SLC connection
        sendConnectionStateChanged(
                HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED,
                peerFeatures,
                chldFeatures);

        // Trigger Android SLC connection
        setUpAndroidAt(androidAtSupported);

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);

        // Close out the speaker volume and subscriber info queries that happen after becoming
        // connected
        sendResultOk(); // SET_SPEAKER_VOLUME
        sendResultOk(); // SET_MIC_VOLUME
        sendResultOk(); // GET_SUBSCRIBER_INFO

        verify(mHeadsetClientService).updateBatteryLevel();
    }

    private void setUpAndroidAt(boolean androidAtSupported) {
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=?");

        // Remove the invocation for sending +ANDROID=? so verify + never() works
        clearInvocations(mNativeInterface);

        if (androidAtSupported) {
            // inject Android AT features
            sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY)");

            // receive CMD_RESULT OK after the Android AT command from remote
            sendResultOk();

            assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                    .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);
        } else {
            // receive CMD_RESULT CME_ERROR due to remote not supporting Android AT
            sendResultError();

            assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                    .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
        }
    }

    private void initToAudioOnState(int codecState) {
        int codec = HeadsetClientHalConstants.CODEC_NONE;
        if (codecState == HeadsetClientHalConstants.AUDIO_STATE_CONNECTED) {
            codec = HeadsetClientHalConstants.CODEC_CVSD;
        } else if (codecState == HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC) {
            codec = HeadsetClientHalConstants.CODEC_MSBC;
        } else if (codecState == HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3) {
            codec = HeadsetClientHalConstants.CODEC_LC3;
        }

        initToConnectedState();

        // Audio is connecting
        sendAudioStateChanged(HeadsetClientHalConstants.AUDIO_STATE_CONNECTING);

        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_CONNECTING);
        assertThat(mHeadsetClientStateMachine.getAudioCodec())
                .isEqualTo(HeadsetClientHalConstants.CODEC_NONE);

        // Audio is connected, using the provided codec
        sendAudioStateChanged(codecState);

        // Verify audio is connected
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(STATE_AUDIO_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioCodec()).isEqualTo(codec);
        verify(mAudioManager).setHfpEnabled(true);
    }

    private void initToDisconnectingState() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_CONNECTED, STATE_DISCONNECTING);
        verify(mNativeInterface).disconnect(any(BluetoothDevice.class));
    }

    private static void setCallsListPollDuringCallProperty(Boolean value) {
        String CALLS_LIST_POLL = "bluetooth.hfp.clcc_poll_during_call.enabled";
        if (value == null) {
            ExtendedMockito.doAnswer(
                            inv -> {
                                Object[] args = inv.getArguments();
                                return (Boolean) args[1];
                            })
                    .when(() -> SystemProperties.getBoolean(eq(CALLS_LIST_POLL), anyBoolean()));
        } else {
            ExtendedMockito.doReturn(value)
                    .when(() -> SystemProperties.getBoolean(eq(CALLS_LIST_POLL), anyBoolean()));
        }
    }

    private static void setCallEstablishAllowedPolicyProperty(Boolean value) {
        String CALL_ESTABLISH_PROP = "bluetooth.headset_client.initial_audio_route.enabled";
        if (value == null) {
            ExtendedMockito.doAnswer(
                            inv -> {
                                Object[] args = inv.getArguments();
                                return (Boolean) args[1];
                            })
                    .when(() -> SystemProperties.getBoolean(eq(CALL_ESTABLISH_PROP), anyBoolean()));
        } else {
            ExtendedMockito.doReturn(value)
                    .when(() -> SystemProperties.getBoolean(eq(CALL_ESTABLISH_PROP), anyBoolean()));
        }
    }

    private static void setForceSetAudioPolicyProperty(Boolean value) {
        String FORCE_ENABLED_PROP = "bluetooth.headset_client.audio_policy.force_enabled";
        if (value == null) {
            ExtendedMockito.doAnswer(
                            inv -> {
                                Object[] args = inv.getArguments();
                                return (Boolean) args[1];
                            })
                    .when(() -> SystemProperties.getBoolean(eq(FORCE_ENABLED_PROP), anyBoolean()));
        } else {
            ExtendedMockito.doReturn(value)
                    .when(() -> SystemProperties.getBoolean(eq(FORCE_ENABLED_PROP), anyBoolean()));
        }
    }

    private void setNetworkState(int state) {
        sendStackEvent(StackEvent.EVENT_TYPE_NETWORK_STATE, state);
    }

    private void setRoamingState(int state) {
        sendStackEvent(StackEvent.EVENT_TYPE_ROAMING_STATE, state);
    }

    private void setNetworkSignal(int state) {
        sendStackEvent(StackEvent.EVENT_TYPE_NETWORK_SIGNAL, state);
    }

    private void setSubscriberInfo(String info) {
        sendStackEvent(StackEvent.EVENT_TYPE_SUBSCRIBER_INFO, info);
    }

    private void setOperatorName(String name) {
        sendStackEvent(StackEvent.EVENT_TYPE_OPERATOR_NAME, name);
    }

    private void setBatteryLevel(int state) {
        sendStackEvent(StackEvent.EVENT_TYPE_BATTERY_LEVEL, state);
    }

    private void addCalls(HfpClientCall... calls) {
        // Simulate receiving a call list from AG
        sendActiveCallChangedNotification();
        mInOrderOnNativeInterface.verify(mNativeInterface).queryCurrentCalls(mDevice);
        sendCurrentCallsList(calls);
    }

    private void sendCurrentCallsList(HfpClientCall... calls) {
        // Send each call to the HF
        for (HfpClientCall call : calls) {
            StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
            event.valueInt = call.getProtocolId();
            event.valueInt3 = call.getHfpState();
            event.valueString = call.getUri();
            event.valueInt4 =
                    call.isMultiparty()
                            ? HeadsetClientHalConstants.CALL_MPTY_TYPE_MULTI
                            : HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
            event.valueInt2 =
                    call.isOutgoing()
                            ? HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING
                            : HeadsetClientHalConstants.CALL_DIRECTION_INCOMING;

            mHeadsetClientStateMachine.onStackEvent(event);
        }
        mTestLooper.dispatchAll();

        // Indicate that the complete list of calls was received with an AT_OK command result
        sendResultOk();
    }

    private HfpClientCall getCallAtId(int hfpId) {
        return mHeadsetClientStateMachine.getCurrentCalls().stream()
                .filter(c -> c.getProtocolId() == hfpId)
                .findFirst()
                .orElseThrow(() -> new AssertionError("Call not found with ID: " + hfpId));
    }

    private HfpClientCall createCall(
            int id, int state, String number, boolean isMultiparty, boolean isOutgoing) {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice, id, state, number, isOutgoing, false, mHeadsetClientStateMachine);
        if (isMultiparty) {
            HfpClientConferenceCall parent =
                    new HfpClientConferenceCall(
                            mDevice, -2, state, false, mHeadsetClientStateMachine);
            call.setParent(parent);
        }
        return call;
    }

    private HfpClientConferenceCall createConference(int state, List<HfpClientCall> members) {
        // Use -2 to match the internal constant for a conference call's ID
        HfpClientConferenceCall conference =
                new HfpClientConferenceCall(mDevice, -2, state, false, mHeadsetClientStateMachine);
        conference.setConferencedCalls(members);
        return conference;
    }

    private void verifySendBroadcastMultiplePermissions(Matcher<Intent>... matchers) {
        mInOrderOnService
                .verify(mHeadsetClientService)
                .sendBroadcastMultiplePermissions(
                        MockitoHamcrest.argThat(AllOf.allOf(matchers)),
                        any(String[].class),
                        any(BroadcastOptions.class));
    }

    private void verifySendBroadcast(Matcher<Intent>... matchers) {
        mInOrderOnService
                .verify(mHeadsetClientService)
                .sendBroadcast(
                        MockitoHamcrest.argThat(AllOf.allOf(matchers)),
                        anyString(),
                        any(Bundle.class));
    }

    private void verifyStateChange(int previousState, int newState) {
        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, previousState), hasExtra(EXTRA_STATE, newState));
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(newState);
    }

    private void verifyNoStateChange(int previousState, int newState) {
        verify(mHeadsetClientService, never())
                .sendBroadcastMultiplePermissions(
                        MockitoHamcrest.argThat(
                                AllOf.allOf(
                                        hasExtra(EXTRA_PREVIOUS_STATE, previousState),
                                        hasExtra(EXTRA_STATE, newState))),
                        any(String[].class),
                        any(BroadcastOptions.class));
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(previousState);
    }

    private static void assertCall(HfpClientCall expectedCall, HfpClientCall actualCall) {
        assertThat(actualCall).isNotNull();
        assertThat(expectedCall).isNotNull();

        assertThat(actualCall.getProtocolId()).isEqualTo(expectedCall.getProtocolId());
        assertThat(actualCall.getHfpState()).isEqualTo(expectedCall.getHfpState());
        assertThat(actualCall.getUri()).isEqualTo(expectedCall.getUri());
        assertThat(actualCall.isOutgoing()).isEqualTo(expectedCall.isOutgoing());
        assertThat(actualCall.isMultiparty()).isEqualTo(expectedCall.isMultiparty());

        // Assert parent relationship
        ConferenceCall expectedParent = expectedCall.getParent();
        ConferenceCall actualParent = actualCall.getParent();
        if (expectedParent != null) {
            assertThat(actualParent).isNotNull();
            assertThat(actualParent.getProtocolId()).isEqualTo(expectedParent.getProtocolId());
        } else {
            assertThat(actualParent).isNull();
        }
    }

    private static void assertConference(
            HfpClientConferenceCall expectedConference, HfpClientConferenceCall actualConference) {
        if (expectedConference == null) {
            assertThat(actualConference).isNull();
            return;
        }

        assertThat(actualConference).isNotNull();
        assertThat(actualConference.getHfpState()).isEqualTo(expectedConference.getHfpState());

        List<Call> expectedMembers = expectedConference.getConferencedCalls();
        List<Call> actualMembers = actualConference.getConferencedCalls();
        assertThat(actualMembers.size()).isEqualTo(expectedMembers.size());

        for (Call expectedMember : expectedMembers) {
            Call actualMember = null;
            for (Call member : actualMembers) {
                if (member.getProtocolId() == expectedMember.getProtocolId()) {
                    actualMember = member;
                    break;
                }
            }
            assertThat(actualMember).isNotNull();
        }
    }

    private void assertCallAndConferenceState(
            List<HfpClientCall> expectedCalls, HfpClientConferenceCall expectedConference) {
        // 1. Assert each call in expectedCalls exists in getCurrentCalls() and matches state
        List<HfpClientCall> currentCalls = mHeadsetClientStateMachine.getCurrentCalls();
        assertThat(currentCalls.size()).isEqualTo(expectedCalls.size());
        for (HfpClientCall expectedCall : expectedCalls) {
            HfpClientCall actualCall = null;
            for (HfpClientCall c : currentCalls) {
                if (c.getProtocolId() == expectedCall.getProtocolId()) {
                    actualCall = c;
                    break;
                }
            }
            assertCall(expectedCall, actualCall);
        }

        // 2. Assert conference existence
        HfpClientConferenceCall currentConference =
                mHeadsetClientStateMachine.getCurrentConferenceCall();
        assertConference(expectedConference, currentConference);
    }

    private static void assertConferenceables(
            Call call, List<? extends Call> expectedConferenceables) {
        List<Integer> actualIds =
                call.getConferenceableCalls().stream().map(Call::getProtocolId).toList();
        List<Integer> expectedIds =
                expectedConferenceables.stream().map(Call::getProtocolId).toList();
        assertThat(actualIds).containsExactlyElementsIn(expectedIds);
    }
}
