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
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_ACTIVE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_DIALING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_HELD;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_INCOMING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.CALL_STATE_WAITING;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.VOLUME_TYPE_MIC;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyByte;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atMost;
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
import android.bluetooth.BluetoothHeadsetClient;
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

import com.android.bluetooth.R;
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

        doReturn(mAudioManager).when(mHeadsetClientService).getAudioManager();
        doReturn(mMockHfpResources).when(mHeadsetClientService).getResources();
        doReturn(mPackageManager).when(mAdapterService).getPackageManager();
        doReturn(true).when(mHeadsetClientService).okToConnect(any());

        setCallsListPollDuringCallProperty(null /* Unset, use provided default */);

        setForceSetAudioPolicyProperty(null /* Unset, use provided default */);

        doReturn(Optional.of(mPbapClientService)).when(mAdapterService).getPbapClientService();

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
        verifyNoMoreInteractions(mHeadsetService);
    }

    private void sendAndroidSlcResponse(String response) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.valueString = response;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    @Test
    public void testProcessAndroidSlcResponse_sinkAudioPolicySupported_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY)");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_sinkAudioPolicySupportedWithList_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY,,)");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_multipleFeaturesSupported_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY),(OTHERFEATURE)");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_multipleFeaturesSupportedWithList_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (SINKAUDIOPOLICY),(OTHERFEATURE,1,2,3),(1,2,3)");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_emptyFeature_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: ()");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_emptyFeatureWithList_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: (,,,)");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_correctFormatEmptyResponse_featureSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID: ");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessAndroidSlcResponse_equalsNotColon_featureNotSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("+ANDROID= (SINKAUDIOPOLICY)");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    @Test
    public void testProcessAndroidSlcResponse_veryWrongString_featureNotSupported() {
        initToConnectingState();

        sendAndroidSlcResponse("RANDOM ^%$# STRING");

        assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
    }

    /** Test that In Band Ringtone information is relayed from phone. */
    @Test
    public void testInBandRingtone() {
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isFalse();

        setUpServiceLevelConnection();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        event.valueInt = HeadsetClientHalConstants.IN_BAND_RING_NOT_PROVIDED;
        event.device = mDevice;

        // Enable In Band Ring and verify state gets propagated.
        StackEvent eventInBandRing = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        eventInBandRing.valueInt = HeadsetClientHalConstants.IN_BAND_RING_PROVIDED;
        eventInBandRing.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(eventInBandRing);
        mTestLooper.dispatchAll();
        verifySendBroadcast(hasExtra(BluetoothHeadsetClient.EXTRA_IN_BAND_RING, 1));
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isTrue();

        // Simulate a new incoming phone call
        StackEvent eventCallStatusUpdated = new StackEvent(StackEvent.EVENT_TYPE_CLIP);
        mHeadsetClientStateMachine.onStackEvent(eventCallStatusUpdated);
        mTestLooper.dispatchAll();
        mInOrderOnService
                .verify(mHeadsetClientService, never())
                .sendBroadcast(any(Intent.class), anyString(), any(Bundle.class));

        // Provide information about the new call
        StackEvent eventIncomingCall = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        eventIncomingCall.valueInt = 1; // index
        eventIncomingCall.valueInt2 = 1; // direction
        eventIncomingCall.valueInt3 = 4; // state
        eventIncomingCall.valueInt4 = 0; // multi party
        eventIncomingCall.valueString = "5551212"; // phone number
        eventIncomingCall.device = mDevice;

        mHeadsetClientStateMachine.onStackEvent(eventIncomingCall);
        mTestLooper.dispatchAll();
        mInOrderOnService
                .verify(mHeadsetClientService, never())
                .sendBroadcast(any(Intent.class), anyString(), any(Bundle.class));

        // Signal that the complete list of calls was received.
        StackEvent eventCommandStatus = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        eventCommandStatus.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(eventCommandStatus);
        mTestLooper.dispatchAll();

        // Get the call added, assert it knows we're inband ringing
        HfpClientCall clientCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        assertThat(clientCall.supportsFeature(Call.Feature.IN_BAND_RING)).isTrue();

        // Disable In Band Ring and verify state gets propagated.
        eventInBandRing.valueInt = 0;
        mHeadsetClientStateMachine.onStackEvent(eventInBandRing);
        mTestLooper.dispatchAll();
        verifySendBroadcast(hasExtra(BluetoothHeadsetClient.EXTRA_IN_BAND_RING, 0));
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isFalse();
    }

    /** Test that wearables use {@code BluetoothHeadsetClientCall} in intent. */
    @Test
    public void testWearablesUseBluetoothHeadsetClientCallInIntent() {
        // Specify the watch form factor when package manager is asked
        doReturn(true).when(mPackageManager).hasSystemFeature(FEATURE_WATCH);

        // Skip over the Android AT commands to test this code path
        doReturn(false).when(mNativeInterface).sendAndroidAt(any(), anyString());

        // Send an incoming connection event
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Send a message to trigger service level connection using the required ECS feature
        event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        event.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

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
                                    if (!BluetoothHeadsetClient.ACTION_CALL_CHANGED.equals(
                                            intent.getAction())) {
                                        return false;
                                    }
                                    BluetoothHeadsetClientCall call =
                                            intent.getParcelableExtra(
                                                    BluetoothHeadsetClient.EXTRA_CALL,
                                                    BluetoothHeadsetClientCall.class);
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
                                    if (!BluetoothHeadsetClient.ACTION_CALL_CHANGED.equals(
                                            intent.getAction())) {
                                        return false;
                                    }
                                    BluetoothHeadsetClientCall call =
                                            intent.getParcelableExtra(
                                                    BluetoothHeadsetClient.EXTRA_CALL,
                                                    BluetoothHeadsetClientCall.class);
                                    if (call == null) {
                                        return false;
                                    }
                                    return call.getState()
                                            == BluetoothHeadsetClientCall.CALL_STATE_TERMINATED;
                                }),
                        anyString(),
                        any(Bundle.class));

        // To satisfy the @After verification
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    /* Utility function to simulate HfpClient is connected. */
    private void setUpHfpClientConnection() {
        // Trigger an incoming connection is requested
        StackEvent connStCh = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        connStCh.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        connStCh.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(connStCh);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    /* Utility function to simulate SLC connection. */
    private void setUpServiceLevelConnection() {
        setUpServiceLevelConnection(false);
    }

    private void setUpServiceLevelConnection(boolean androidAtSupported) {
        int peerFeatures =
                HeadsetClientHalConstants.PEER_FEAT_ECS
                        | HeadsetClientHalConstants.PEER_FEAT_HF_IND;
        setUpServiceLevelConnection(peerFeatures, 0, androidAtSupported);
    }

    private void setUpServiceLevelConnection(
            int peerFeatures, int chldFeatures, boolean androidAtSupported) {
        // Setup underlying connection
        setUpHfpClientConnection();

        // Trigger SLC connection
        StackEvent slcEvent = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        slcEvent.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        slcEvent.valueInt2 = peerFeatures;
        slcEvent.valueInt3 = chldFeatures;
        slcEvent.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(slcEvent);
        mTestLooper.dispatchAll();

        // Trigger Android SLC connection
        setUpAndroidAt(androidAtSupported);

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);

        // Close out the speaker volume and subscriber info queries that happen after becoming
        // connected
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.device = mDevice;
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event); // SET_SPEAKER_VOLUME
        mHeadsetClientStateMachine.onStackEvent(event); // SET_MIC_VOLUME
        mHeadsetClientStateMachine.onStackEvent(event); // GET_SUBSCRIBER_INFO
        mTestLooper.dispatchAll();

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    /**
     * Set up and verify AT Android related commands and events. Make sure this method is invoked
     * after SLC is setup.
     */
    private void setUpAndroidAt(boolean androidAtSupported) {
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=?");

        // Remove the invocation for sending +ANDROID=? so verify + never() works
        clearInvocations(mNativeInterface);

        if (androidAtSupported) {
            // inject Android AT features
            StackEvent unknownEvt = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
            unknownEvt.valueString = "+ANDROID: (SINKAUDIOPOLICY)";
            unknownEvt.device = mDevice;
            mHeadsetClientStateMachine.onStackEvent(unknownEvt);
            mTestLooper.dispatchAll();

            // receive CMD_RESULT OK after the Android AT command from remote
            StackEvent cmdResEvt = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
            cmdResEvt.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
            cmdResEvt.device = mDevice;
            mHeadsetClientStateMachine.onStackEvent(cmdResEvt);
            mTestLooper.dispatchAll();

            assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                    .isEqualTo(BluetoothStatusCodes.FEATURE_SUPPORTED);
        } else {
            // receive CMD_RESULT CME_ERROR due to remote not supporting Android AT
            StackEvent cmdResEvt = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
            cmdResEvt.valueInt = StackEvent.CMD_RESULT_TYPE_CME_ERROR;
            cmdResEvt.device = mDevice;
            mHeadsetClientStateMachine.onStackEvent(cmdResEvt);
            mTestLooper.dispatchAll();

            assertThat(mHeadsetClientStateMachine.getAudioPolicyRemoteSupported())
                    .isEqualTo(BluetoothStatusCodes.FEATURE_NOT_SUPPORTED);
        }
    }

    /** Test: supported vendor specific command: set operation */
    @Test
    public void testSupportedVendorAtCommandSet() {
        setUpServiceLevelConnection();

        // Note the usage of "=" indicating a set operation
        int vendorId = BluetoothAssignedNumbers.APPLE;
        String atCommand = "+XAPL=ABCD-1234-0100,100";
        mHeadsetClientStateMachine.sendVendorAtCommand(vendorId, atCommand);
        mTestLooper.dispatchAll();

        int commandCode = HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_VENDOR_SPECIFIC_CMD;
        verify(mNativeInterface).sendATCmd(mDevice, commandCode, 0, 0, atCommand);
    }

    /** Test: supported vendor specific command: read operation */
    @Test
    public void testSupportedVendorAtCommandRead() {
        setUpServiceLevelConnection();

        // Note the usage of "?" indicating a read operation
        int vendorId = BluetoothAssignedNumbers.APPLE;
        String atCommand = "+APLSIRI?";
        mHeadsetClientStateMachine.sendVendorAtCommand(vendorId, atCommand);
        mTestLooper.dispatchAll();

        int commandCode = HeadsetClientHalConstants.HANDSFREECLIENT_AT_CMD_VENDOR_SPECIFIC_CMD;
        verify(mNativeInterface).sendATCmd(mDevice, commandCode, 0, 0, atCommand);
    }

    /** Test: unsupported vendor specific command shall be filtered: bad command code */
    @Test
    public void testUnsupportedVendorAtCommandBadCode() {
        setUpServiceLevelConnection();

        String atCommand = "+XAAPL=ABCD-1234-0100,100";
        int vendorId = BluetoothAssignedNumbers.APPLE;
        mHeadsetClientStateMachine.sendVendorAtCommand(vendorId, atCommand);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).sendATCmd(any(), anyInt(), anyInt(), anyInt(), any());
    }

    /** Test: unsupported vendor specific command shall be filtered: no back to back command */
    @Test
    public void testUnsupportedVendorAtCommandBackToBack() {
        setUpServiceLevelConnection();

        String atCommand = "+XAPL=ABCD-1234-0100,100; +XAPL=ab";
        int vendorId = BluetoothAssignedNumbers.APPLE;
        mHeadsetClientStateMachine.sendVendorAtCommand(vendorId, atCommand);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).sendATCmd(any(), anyInt(), anyInt(), anyInt(), any());
    }

    /* Utility test function: supported vendor specific event
     * shall lead to broadcast intent
     */
    private void runSupportedVendorEvent(
            int vendorId, String vendorEventCode, String vendorEventArgument) {
        setUpServiceLevelConnection();

        // Simulate a known event arrive
        String vendorEvent = vendorEventCode + vendorEventArgument;
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.device = mDevice;
        event.valueString = vendorEvent;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Validate broadcast intent
        verifySendBroadcast(
                hasAction(BluetoothHeadsetClient.ACTION_VENDOR_SPECIFIC_HEADSETCLIENT_EVENT),
                hasExtra(BluetoothHeadsetClient.EXTRA_VENDOR_ID, vendorId),
                hasExtra(BluetoothHeadsetClient.EXTRA_VENDOR_EVENT_CODE, vendorEventCode),
                hasExtra(BluetoothHeadsetClient.EXTRA_VENDOR_EVENT_FULL_ARGS, vendorEvent));
    }

    /** Test: supported vendor specific response: response to read command */
    @Test
    public void testSupportedVendorEventReadResponse() {
        final int vendorId = BluetoothAssignedNumbers.APPLE;
        final String vendorResponseCode = "+XAPL=";
        final String vendorResponseArgument = "iPhone,2";
        runSupportedVendorEvent(vendorId, vendorResponseCode, vendorResponseArgument);
    }

    /** Test: supported vendor specific response: response to test command */
    @Test
    public void testSupportedVendorEventTestResponse() {
        final int vendorId = BluetoothAssignedNumbers.APPLE;
        final String vendorResponseCode = "+APLSIRI:";
        final String vendorResponseArgumentWithSpace = "  2";
        runSupportedVendorEvent(vendorId, vendorResponseCode, vendorResponseArgumentWithSpace);
    }

    /* Utility test function: unsupported vendor specific response shall be filtered out*/
    public void runUnsupportedVendorEvent(
            int vendorId, String vendorEventCode, String vendorEventArgument) {
        setUpServiceLevelConnection();

        // Simulate an unknown event arrive
        String vendorEvent = vendorEventCode + vendorEventArgument;
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.device = mDevice;
        event.valueString = vendorEvent;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Validate no broadcast intent
        verify(mHeadsetClientService, atMost(2))
                .sendBroadcast(any(), anyString(), any(Bundle.class));
    }

    /** Test unsupported vendor response: bad read response */
    @Test
    public void testUnsupportedVendorEventBadReadResponse() {
        final int vendorId = BluetoothAssignedNumbers.APPLE;
        final String vendorResponseCode = "+XAAPL=";
        final String vendorResponseArgument = "iPhone,2";
        runUnsupportedVendorEvent(vendorId, vendorResponseCode, vendorResponseArgument);
    }

    /** Test unsupported vendor response: bad test response */
    @Test
    public void testUnsupportedVendorEventBadTestResponse() {
        final int vendorId = BluetoothAssignedNumbers.APPLE;
        final String vendorResponseCode = "+AAPLSIRI:";
        final String vendorResponseArgument = "2";
        runUnsupportedVendorEvent(vendorId, vendorResponseCode, vendorResponseArgument);
    }

    /** Test voice recognition state change broadcast. */
    @Test
    public void testVoiceRecognitionStateChange() {
        setUpServiceLevelConnection();

        // Simulate a voice recognition start
        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        // Signal that the complete list of actions was received.
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.device = mDevice;
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcast(
                hasAction(BluetoothHeadsetClient.ACTION_AG_EVENT),
                hasExtra(
                        BluetoothHeadsetClient.EXTRA_VOICE_RECOGNITION,
                        HeadsetClientHalConstants.VR_STATE_STARTED));

        // Simulate a voice recognition stop
        mHeadsetClientStateMachine.stopVoiceRecognition();
        mTestLooper.dispatchAll();

        // Signal that the complete list of actions was received.
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.device = mDevice;
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcast(
                hasAction(BluetoothHeadsetClient.ACTION_AG_EVENT),
                hasExtra(
                        BluetoothHeadsetClient.EXTRA_VOICE_RECOGNITION,
                        HeadsetClientHalConstants.VR_STATE_STOPPED));
    }

    /** Test send BIEV command */
    @Test
    public void testSendBIEVCommand() {
        setUpServiceLevelConnection();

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

    /**
     * Test state machine shall try to send AT+BIEV command to AG to update an init battery level.
     */
    @Test
    public void testSendBatteryUpdateIndicatorWhenConnect() {
        setUpServiceLevelConnection();

        verify(mHeadsetClientService).updateBatteryLevel();
    }

    @Test
    public void testEnterPrivateMode() {
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);

        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, 0);

        setUpServiceLevelConnection();
        addCalls(call);

        mHeadsetClientStateMachine.enterPrivateMode(0);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, 0);
    }

    @Test
    public void testExplicitCallTransfer() {
        HfpClientCall callOne = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall callTwo = createCall(2, CALL_STATE_ACTIVE, "2", true, false);

        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1);

        setUpServiceLevelConnection();
        addCalls(callOne, callTwo);

        mHeadsetClientStateMachine.transferCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_TERMINATE_SPECIFIC_CALL)
    public void testTerminateCall_eccAndChld1xSupported_specificCallTerminated() {
        // ECS is mandatory for the connection to persist
        int peerFeatures =
                HeadsetClientHalConstants.PEER_FEAT_ECC | HeadsetClientHalConstants.PEER_FEAT_ECS;
        int chldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL_X;
        setUpServiceLevelConnection(peerFeatures, chldFeatures, false);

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
    public void testTerminateCall_eccNotSupported_fallsBack() {
        int peerFeatures = HeadsetClientHalConstants.PEER_FEAT_ECS; // ECC not supported
        int chldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL_X;
        setUpServiceLevelConnection(peerFeatures, chldFeatures, false);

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
    public void testTerminateCall_chld1xNotSupported_fallsBack() {
        int peerFeatures =
                HeadsetClientHalConstants.PEER_FEAT_ECC | HeadsetClientHalConstants.PEER_FEAT_ECS;
        int chldFeatures = 0; // CHLD_FEAT_REL_X not supported
        setUpServiceLevelConnection(peerFeatures, chldFeatures, false);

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
    public void testTerminateCall_uuidNotFound_fallsBack() {
        int peerFeatures =
                HeadsetClientHalConstants.PEER_FEAT_ECC | HeadsetClientHalConstants.PEER_FEAT_ECS;
        int chldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL_X;
        setUpServiceLevelConnection(peerFeatures, chldFeatures, false);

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
    public void testTerminateCall_activeCall_chupSent() {
        setUpServiceLevelConnection();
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
    public void testTerminateCall_heldCall_chld0Sent() {
        setUpServiceLevelConnection();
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
    public void testTerminateCall_noRelevantCall_noCommandSent() {
        setUpServiceLevelConnection();
        HfpClientCall call = createCall(0, CALL_STATE_INCOMING, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        clearInvocations(mNativeInterface);

        mHeadsetClientStateMachine.terminateCall(call.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void testTerminateCall_cmdResultOk_queriesCalls() {
        setUpServiceLevelConnection();
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        doReturn(true).when(mNativeInterface).handleCallAction(any(), anyInt(), anyInt());

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).queryCurrentCalls(mDevice);
    }

    @Test
    public void testTerminateCall_cmdResultError_doesNotQueryCalls() {
        setUpServiceLevelConnection();
        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);
        mTestLooper.dispatchAll();

        HfpClientCall actualCall = mHeadsetClientStateMachine.getCurrentCalls().get(0);
        clearInvocations(mNativeInterface);

        doReturn(true).when(mNativeInterface).handleCallAction(any(), anyInt(), anyInt());

        mHeadsetClientStateMachine.terminateCall(actualCall.getUuid());
        mTestLooper.dispatchAll();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_CME_ERROR;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).queryCurrentCalls(mDevice);
    }

    // Case 1: if remote is not supported
    // Expect: Should not send +ANDROID to remote
    @Test
    public void testLegacySetAudioRouteAllowed_toTrue_remoteDoesntSupport_noCommandSent() {
        setUpServiceLevelConnection(false);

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
    public void testLegacySetAudioRouteAllowed_toTrue_remoteSupport_forceDisabled_commandSent() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,0,0");
    }

    // Case 3: if remote is supported and mForceSetAudioPolicyProperty is true
    // Expect: Should send +ANDROID=SINKAUDIOPOLICY,1,0,0 to remote
    @Test
    public void testLegacySetAudioRouteAllowed_remoteSupport_forceEnabled_commandSent() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();
        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,0,0");
    }

    // Case 4: Ensure that we can update from default -> true -> false
    @Test
    public void testLegacySetAudioRouteAllowed_changeValueTwice_remoteSupport_commandsSent() {
        testLegacySetAudioRouteAllowed_toTrue_remoteSupport_forceDisabled_commandSent();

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
    public void
            testLegacySetAudioRouteAllowed_toTrue_policyPreSet_forceEnabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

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
    public void
            testLegacySetAudioRouteAllowed_toFalse_policyPreSet_forceEnabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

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
    public void
            testLegacySetAudioRouteAllowed_toTrue_policyPreSet_forceDisabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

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
    public void
            testLegacySetAudioRouteAllowed_toFalse_policyPreSet_forceDisabled_compatRulesApplied() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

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
    public void testGetConnectionState_withNonNullDevice() {
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);
    }

    @Test
    public void testGetConnectionStateFromAudioState() {
        assertThat(
                        HeadsetClientStateMachine.getConnectionStateFromAudioState(
                                BluetoothHeadsetClient.STATE_AUDIO_CONNECTED))
                .isEqualTo(BluetoothAdapter.STATE_CONNECTED);
        assertThat(
                        HeadsetClientStateMachine.getConnectionStateFromAudioState(
                                BluetoothHeadsetClient.STATE_AUDIO_CONNECTING))
                .isEqualTo(BluetoothAdapter.STATE_CONNECTING);
        assertThat(
                        HeadsetClientStateMachine.getConnectionStateFromAudioState(
                                BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED))
                .isEqualTo(BluetoothAdapter.STATE_DISCONNECTED);
        int invalidAudioState = 3;
        assertThat(HeadsetClientStateMachine.getConnectionStateFromAudioState(invalidAudioState))
                .isEqualTo(BluetoothAdapter.STATE_DISCONNECTED);
    }

    // AG Indicators for Network Service State

    @Test
    public void testDisconnected_getCurrentAgEvents_returnsDefaults() {
        Bundle bundle = mHeadsetClientStateMachine.getCurrentAgEvents();

        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_NETWORK_STATUS))
                .isEqualTo(HeadsetClientHalConstants.NETWORK_STATE_NOT_AVAILABLE);
        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_NETWORK_SIGNAL_STRENGTH))
                .isEqualTo(0);
        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_NETWORK_ROAMING))
                .isEqualTo(HeadsetClientHalConstants.SERVICE_TYPE_HOME);
        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_BATTERY_LEVEL)).isEqualTo(0);
        assertThat(bundle.getString(BluetoothHeadsetClient.EXTRA_OPERATOR_NAME)).isNull();
        assertThat(bundle.getString(BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO)).isNull();
    }

    @Test
    public void testConnected_setAllEvents_getCurrentAgEventsReturnsSetValues() {
        initToConnectedState();

        setNetworkState(HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE);
        setRoamingState(HeadsetClientHalConstants.SERVICE_TYPE_ROAMING);
        setNetworkSignal(5);
        setSubscriberInfo("Test Subscriber");
        setOperatorName("Test Operator");
        setBatteryLevel(3);

        Bundle bundle = mHeadsetClientStateMachine.getCurrentAgEvents();

        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_NETWORK_STATUS))
                .isEqualTo(HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE);
        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_NETWORK_ROAMING))
                .isEqualTo(HeadsetClientHalConstants.SERVICE_TYPE_ROAMING);
        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_NETWORK_SIGNAL_STRENGTH))
                .isEqualTo(5);
        assertThat(bundle.getString(BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO))
                .isEqualTo("Test Subscriber");
        assertThat(bundle.getString(BluetoothHeadsetClient.EXTRA_OPERATOR_NAME))
                .isEqualTo("Test Operator");
        assertThat(bundle.getInt(BluetoothHeadsetClient.EXTRA_BATTERY_LEVEL)).isEqualTo(3);
    }

    // AG Features (Peer + CHLD)

    @Test
    public void testDisconnected_getCurrentAgFeatures_returnsEmpty() {
        Set<Integer> features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features).isEmpty();
    }

    @Test
    public void testConnected_getCurrentAgFeatures_returnsSupportedFeatures() {
        int peerFeatures =
                HeadsetClientHalConstants.PEER_FEAT_3WAY
                        | HeadsetClientHalConstants.PEER_FEAT_ECNR
                        | HeadsetClientHalConstants.PEER_FEAT_VREC
                        | HeadsetClientHalConstants.PEER_FEAT_INBAND
                        | HeadsetClientHalConstants.PEER_FEAT_VTAG
                        | HeadsetClientHalConstants.PEER_FEAT_REJECT
                        | HeadsetClientHalConstants.PEER_FEAT_ECS
                        | HeadsetClientHalConstants.PEER_FEAT_ECC
                        | HeadsetClientHalConstants.PEER_FEAT_EXTERR
                        | HeadsetClientHalConstants.PEER_FEAT_CODEC
                        | HeadsetClientHalConstants.PEER_FEAT_HF_IND
                        | HeadsetClientHalConstants.PEER_FEAT_ESCO_S4;

        int chldFeatures =
                HeadsetClientHalConstants.CHLD_FEAT_REL
                        | HeadsetClientHalConstants.CHLD_FEAT_REL_ACC
                        | HeadsetClientHalConstants.CHLD_FEAT_REL_X
                        | HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC
                        | HeadsetClientHalConstants.CHLD_FEAT_PRIV_X
                        | HeadsetClientHalConstants.CHLD_FEAT_MERGE
                        | HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH;

        setUpServiceLevelConnection(peerFeatures, chldFeatures, false);

        Set<Integer> features = mHeadsetClientStateMachine.getCurrentAgFeatures();

        // TODO: Uncomment once bug is fixed
        // assertThat(features.size()).isEqualTo(9);

        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_3WAY)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_VREC)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_REJECT)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_ECC)).isTrue();

        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_REL)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_REL_ACC)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_MERGE)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH)).isTrue();
    }

    @Test
    public void testDisconnected_getCurrentAgFeaturesBundle_returnsEmpty() {
        Bundle bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();
        assertThat(bundle.isEmpty()).isTrue();
    }

    @Test
    public void testConnected_getCurrentAgFeaturesBundle_returnsSupportedFeatures() {
        int peerFeatures =
                HeadsetClientHalConstants.PEER_FEAT_3WAY
                        | HeadsetClientHalConstants.PEER_FEAT_ECNR
                        | HeadsetClientHalConstants.PEER_FEAT_VREC
                        | HeadsetClientHalConstants.PEER_FEAT_INBAND
                        | HeadsetClientHalConstants.PEER_FEAT_VTAG
                        | HeadsetClientHalConstants.PEER_FEAT_REJECT
                        | HeadsetClientHalConstants.PEER_FEAT_ECS
                        | HeadsetClientHalConstants.PEER_FEAT_ECC
                        | HeadsetClientHalConstants.PEER_FEAT_EXTERR
                        | HeadsetClientHalConstants.PEER_FEAT_CODEC
                        | HeadsetClientHalConstants.PEER_FEAT_HF_IND
                        | HeadsetClientHalConstants.PEER_FEAT_ESCO_S4;

        int chldFeatures =
                HeadsetClientHalConstants.CHLD_FEAT_REL
                        | HeadsetClientHalConstants.CHLD_FEAT_REL_ACC
                        | HeadsetClientHalConstants.CHLD_FEAT_REL_X
                        | HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC
                        | HeadsetClientHalConstants.CHLD_FEAT_PRIV_X
                        | HeadsetClientHalConstants.CHLD_FEAT_MERGE
                        | HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH;

        setUpServiceLevelConnection(peerFeatures, chldFeatures, false);

        Bundle bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();

        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_3WAY_CALLING))
                .isTrue();
        assertThat(
                        bundle.getBoolean(
                                BluetoothHeadsetClient
                                        .EXTRA_AG_FEATURE_ACCEPT_HELD_OR_WAITING_CALL))
                .isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_VOICE_RECOGNITION))
                .isTrue();
        assertThat(
                        bundle.getBoolean(
                                BluetoothHeadsetClient
                                        .EXTRA_AG_FEATURE_RELEASE_HELD_OR_WAITING_CALL))
                .isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_REJECT_CALL)).isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_RELEASE_AND_ACCEPT))
                .isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ECC)).isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE)).isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE_AND_DETACH))
                .isTrue();
    }

    @Test
    public void testGetCurrentCalls() {
        HfpClientCall call = createCall(0, CALL_STATE_WAITING, "1", true, false);
        setUpServiceLevelConnection();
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
    public void testDefaultAudioPolicy_forceEnabled_policySentToRemote() {
        setForceSetAudioPolicyProperty(true);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();

        verify(mNativeInterface).sendAndroidAt(mDevice, "+ANDROID=SINKAUDIOPOLICY,1,0,0");
    }

    @Test
    public void testDefaultAudioPolicy_forceNotEnabled_policyNotSentToRemote() {
        setForceSetAudioPolicyProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection(true);

        assertThat(mHeadsetClientStateMachine.getLegacyAudioRouteAllowed()).isTrue();

        verify(mNativeInterface, never()).sendAndroidAt(eq(mDevice), anyString());
    }

    @Test
    public void testGetAudioPolicy_defaultValue() {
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
    public void testSetAudioPolicy_remoteSupportsIt_policySent() {
        setUpServiceLevelConnection(true);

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
    public void testSetAudioPolicy_remoteDoesntSupportIt_policyNotSent() {
        setUpServiceLevelConnection(false);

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
    public void testSetAudioPolicy_remoteSupportsItButSendFails_failsGracefully() {
        setUpServiceLevelConnection(true);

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
    public void testSetAudioPolicy_deviceNotFullyConnectedYet_policySetCommandNotSent() {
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

    @Test
    public void testDumpDoesNotCrash() {
        mHeadsetClientStateMachine.dump(new StringBuilder());
    }

    @Test
    public void testProcessDisconnectMessage_onDisconnectedState() {
        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);
    }

    @Test
    public void testProcessConnectMessage_onDisconnectedState() {
        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void testStackEvent_toConnectingState_onDisconnectedState() {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    /**
     * Test that an incoming connection request for a device that's allowed to connect is accepted
     */
    @Test
    public void testOnConnectionStateChanged_toConnectedWhileDisconnectedOkToConnect_accepted() {
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);

        // Inject an event for when incoming connection is requested
        StackEvent connStCh = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        connStCh.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        connStCh.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(connStCh);
        mTestLooper.dispatchAll();

        // Verify that one connection state broadcast is executed
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Send a message to trigger SLC connection
        StackEvent slcEvent = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        slcEvent.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        slcEvent.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        slcEvent.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(slcEvent);
        mTestLooper.dispatchAll();

        setUpAndroidAt(false);

        // Verify that one connection state broadcast is executed
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    /**
     * Test that an incoming connection request for a device that's *not* allowed to connect is
     * rejected
     */
    @Test
    public void testOnConnectionStateChanged_toConnectedWhileDisconnectedNotOkToConnect_rejected() {
        doReturn(false).when(mHeadsetClientService).okToConnect(mDevice);

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void testConnecting_receiveConnectRequest_deferredAndProcessedUponConnectFailure() {
        initToConnectingState();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
        verify(mNativeInterface, times(2)).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void testProcessStackEvent_ConnectionStateChanged_Disconnected_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_CONNECTING, STATE_DISCONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testProcessStackEvent_ConnectionStateChanged_Connected_onConnectingState() {
        initToConnectingState();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    @Test
    public void testProcessStackEvent_ConnectionStateChanged_Connecting_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    @Test
    public void testConnecting_receiveEvent_deferredAndProcessedInConnected() {
        initToConnectingState();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        event.valueInt = StackEvent.EVENT_TYPE_CALL;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).queryCurrentCalls(any(BluetoothDevice.class));

        event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        event.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        setUpAndroidAt(false);

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
        verify(mNativeInterface).queryCurrentCalls(any(BluetoothDevice.class));
    }

    @Test
    public void testProcessStackEvent_CmdResultWithEmptyQueuedActions_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_CONNECTING, STATE_CONNECTED);
    }

    @Test
    public void testProcessStackEvent_Unknown_onConnectingState() {
        String atCommand = "+ANDROID: (SINKAUDIOPOLICY)";

        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.valueString = atCommand;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testConnecting_connectionTimeout_transistionToDisconnected() {
        initToConnectingState();

        mTestLooper.moveTimeForward(FIVE_MINUTES_MS);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnect(mDevice);
        verifyStateChange(STATE_CONNECTING, STATE_DISCONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testConnecting_receivedInBandRingToneEvent_deferredAndProcessedInConnected() {
        initToConnectingState();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.IN_BAND_RING_NOT_PROVIDED;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isFalse();

        event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.device = mDevice;
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        event.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        setUpAndroidAt(false);

        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessConnectMessage_onConnectedState() {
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
    public void testProcessDisconnectMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnect(any(BluetoothDevice.class));
    }

    @Test
    public void testConnectedState_ProcessDisconnectMessage_TransitionToDisconnecting() {
        initToDisconnectingState();
    }

    @Test
    public void testProcessStackEvent_ConnectionStateChanged_Disconnected_onConnectedState() {
        initToConnectedState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTING, STATE_DISCONNECTED);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testProcessVoiceRecognitionStartMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).startVoiceRecognition(any(BluetoothDevice.class));
    }

    @Test
    public void testConnectAudio_whileRfcommConnectedAndAudioOff_updatesAudioStateToConnecting() {
        initToConnectedState();

        mHeadsetClientStateMachine.connectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).connectAudio(any(BluetoothDevice.class));
        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_CONNECTING);
    }

    @Test
    public void testDisconnectAudio_whileRfcommConnectedAndAudioOff_disconnectAudioRequested() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
    }

    @Test
    public void testDisconnectAudio_whileRfcommAndAudioConnected_disconnectsAudio() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        // Requests to disconnect audio only, we remain connected
        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);

        // Send audio state disconnected event
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Audio is disconnect. We're still connected and did not issue a profile disconnect.
        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    @Test
    public void testDisconnect_whileRfcommAndAudioConnected_everythingDisconnects() {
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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);

        // Verify that the RFCOMM disconnect is sent after audio is disconnected
        verify(mNativeInterface).disconnect(any(BluetoothDevice.class));
    }

    @Test
    public void testHoldCall_callIsActive_callHeld() {
        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);

        setUpServiceLevelConnection();

        HfpClientCall call = createCall(0, CALL_STATE_ACTIVE, "1", true, false);
        addCalls(call);

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2, 0);
    }

    @Test
    public void testHoldCall_callIsIncoming_callRespondedToAndHeld() {
        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_0, 0);

        setUpServiceLevelConnection();

        HfpClientCall call = createCall(0, CALL_STATE_INCOMING, "1", true, false);
        addCalls(call);

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_0, 0);
    }

    @Test
    public void testHoldCall_noCalls_noCommandSent() {
        setUpServiceLevelConnection();

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never())
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_BTRH_0, 0);
    }

    @Test
    public void testQueryCurrentCalls_noCalls_noQueryCallsListScheduled() {
        setUpServiceLevelConnection();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).queryCurrentCalls(mDevice);

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testQueryCurrentCalls_withIncomingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        addCalls(createCall(0, CALL_STATE_INCOMING, "1", true, false));

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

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
    public void testQueryCurrentCalls_withOutgoingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testQueryCurrentCalls_withActiveCallPollingNotAllowed_noQueryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // One call to queryCurrentCalls happens after seeding the calls list with an active call.
        // Another is called when processing EVENT_TYPE_CALL. This test asserts we don't schedule
        // another one. We don't want any _additional_ calls, i.e. times(2)
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testQueryCurrentCalls_withActiveCallPollingAllowed_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(true);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // One call to queryCurrentCalls happens after seeding the calls list with an active call.
        // Another is _scheduled_ after processing the calls list. The EVENT_TYPE_CALL will happen
        // before the scheduled call and replace it, calling it once and scheduling a new one.
        // Forwaring time should result in exactly 3 queryCurrentCalls triggered
        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();
        verify(mNativeInterface, times(3)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testOnCallsListUpdated_withPendingDialedCall_outgoingCall_callAssociated() {
        setUpServiceLevelConnection();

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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send an outgoing call as a response to the CLCC request
        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 5;
        event.valueInt3 = CALL_STATE_DIALING;
        event.valueString = "1";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send the AT_OK to indicate the calls list is complete
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        mTestLooper.dispatchAll();

        // Verify that the outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(5);
    }

    @Test
    public void testOnCallsListUpdated_withPendingDialedCall_incomingCall_callNotAssociated() {
        setUpServiceLevelConnection();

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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send an incoming call as a response to the CLCC request
        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 5;
        event.valueInt3 = CALL_STATE_INCOMING;
        event.valueString = "1";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_INCOMING;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send the AT_OK to indicate the calls list is complete
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        mTestLooper.dispatchAll();

        // Verify that the incoming call is not associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(/* HF_ORIGINATED_CALL_ID */ -1);
    }

    @Test
    public void testOnCallsListUpdated_withPendingDialedCall_manyCalls_callAssociated() {
        setUpServiceLevelConnection();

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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send an incoming and outgoing call as a response to the CLCC request
        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 1;
        event.valueInt3 = CALL_STATE_INCOMING;
        event.valueString = "2";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_INCOMING;
        mHeadsetClientStateMachine.onStackEvent(event);

        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 5;
        event.valueInt3 = CALL_STATE_ACTIVE;
        event.valueString = "1";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send the AT_OK to indicate the calls list is complete
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        mTestLooper.dispatchAll();

        // Verify that the outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(5);
    }

    @Test
    public void testOnCallsListUpdated_withPendingDialedCall_twoOutgoingCalls_firstIsAssociated() {
        setUpServiceLevelConnection();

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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send two outgoing calls as a response to the CLCC request
        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 1;
        event.valueInt3 = CALL_STATE_ACTIVE;
        event.valueString = "2";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING;
        mHeadsetClientStateMachine.onStackEvent(event);

        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 5;
        event.valueInt3 = CALL_STATE_ACTIVE;
        event.valueString = "1";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send the AT_OK to indicate the calls list is complete
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        mTestLooper.dispatchAll();

        // Verify that the first outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(1);
    }

    @Test
    public void testOnCallsListUpdated_withPendingDialedCallAndExistingOutgoingCall_associateNew() {
        setUpServiceLevelConnection();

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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send an a new outgoing call plus the existing call as a response to the CLCC request
        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 1;
        event.valueInt3 = CALL_STATE_HELD;
        event.valueString = "1";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING;
        mHeadsetClientStateMachine.onStackEvent(event);

        event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
        event.valueInt = 5;
        event.valueInt3 = CALL_STATE_ACTIVE;
        event.valueString = "2";
        event.valueInt4 = HeadsetClientHalConstants.CALL_MPTY_TYPE_SINGLE;
        event.valueInt2 = HeadsetClientHalConstants.CALL_DIRECTION_OUTGOING;
        mHeadsetClientStateMachine.onStackEvent(event);

        // Send the AT_OK to indicate the calls list is complete
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);

        mTestLooper.dispatchAll();

        // Verify that the first outgoing call is associated with our pending dialed call
        assertThat(dialedCall.getProtocolId()).isEqualTo(5);
    }

    @Test
    public void testOnCallsListUpdated_noMultipartyCalls_noConferenceCreated() {
        setUpServiceLevelConnection();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", false, false);
        addCalls(call1, call2);

        assertCallAndConferenceState(List.of(call1, call2), null);
    }

    @Test
    public void testOnCallsListUpdated_newActiveConference_createsConference() {
        setUpServiceLevelConnection();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_ACTIVE, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_ACTIVE, members);

        assertCallAndConferenceState(List.of(call1, call2), conference);
    }

    @Test
    public void testOnCallsListUpdated_newHeldConference_createsConference() {
        setUpServiceLevelConnection();

        HfpClientCall call1 = createCall(1, CALL_STATE_HELD, "1", true, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", true, false);
        addCalls(call1, call2);

        List<HfpClientCall> members = List.of(call1, call2);
        HfpClientConferenceCall conference = createConference(CALL_STATE_HELD, members);

        assertCallAndConferenceState(List.of(call1, call2), conference);
    }

    @Test
    public void testOnCallsListUpdated_existingConferenceStateChanged_updatesConferenceState() {
        setUpServiceLevelConnection();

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
    public void testOnCallsListUpdated_existingConferenceMemberAdded_updatesMembers() {
        setUpServiceLevelConnection();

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
    public void testOnCallsListUpdated_existingConferenceMemberRemoved_updatesMembers() {
        setUpServiceLevelConnection();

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
    public void testOnCallsListUpdated_existingConferenceMemberTerminated_updatesMembers() {
        setUpServiceLevelConnection();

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
    public void testOnCallsListUpdated_existingConferenceLastMemberRemoved_removesConference() {
        setUpServiceLevelConnection();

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
    public void testOnCallsListUpdated_noMoreCalls_noQueryCallsListScheduled() {
        setUpServiceLevelConnection();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).queryCurrentCalls(mDevice);

        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testOnCallsListUpdated_withIncomingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        addCalls(createCall(0, CALL_STATE_INCOMING, "1", true, false));

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // Adding an incoming call will trigger one queryCurrentCalls to get the list. Another one
        // will be _scheduled_ because have an incoming call now (what we're testing). Moving time
        // forward should then invoke the scheduled queryCurrentCalls, for a total of two calls.
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testOnCallsListUpdated_withOutgoingCall_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();
        verify(mNativeInterface).dial(mDevice, "1");
        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);

        // Indicate empty list of calls, so outgoing call is still pending
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // Dialing a call will trigger one queryCurrentCalls to get the list. Another one
        // will be _scheduled_ because have an outgoing call now (what we're testing). Moving time
        // forward should then invoke the scheduled queryCurrentCalls, for a total of two calls.
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testOnCallsListUpdated_withActiveCallPollingNotAllowed_noQueryCallsListScheduled() {
        setCallsListPollDuringCallProperty(false);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();

        // Adding an active call will trigger one queryCurrentCalls to get the list. Since polling
        // is disabled and we don't have an incoming or outgoing call, no new queryCurrentCalls
        // should be scheduled. Moving forward time should not call queryCurrentCalls again.
        verify(mNativeInterface, times(1)).queryCurrentCalls(mDevice);
    }

    @Test
    public void testOnCallsListUpdated_withActiveCallPollingAllowed_queryCallsListScheduled() {
        setCallsListPollDuringCallProperty(true);
        setupClassUnderTest();
        setUpServiceLevelConnection();

        addCalls(createCall(0, CALL_STATE_ACTIVE, "1", true, false));

        // Adding an active call will trigger one queryCurrentCalls to get the list. Since polling
        // is enabled, we should schedule another update. Moving forward time should call
        // queryCurrentCalls again once that scheduled update is processed, for total of two calls
        mTestLooper.moveTimeForward(120_000);
        mTestLooper.dispatchAll();
        verify(mNativeInterface, times(2)).queryCurrentCalls(mDevice);
    }

    // conference -> requestConference

    @Test
    public void testConference_validCalls_sendsChld3() {
        setUpServiceLevelConnection();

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
    public void testConference_missingCall_noCommandSent() {
        setUpServiceLevelConnection();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        addCalls(call1);

        HfpClientCall actualCall1 = getCallAtId(call1.getProtocolId());

        mHeadsetClientStateMachine.conference(actualCall1.getUuid(), UUID.randomUUID());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void testConference_callAlreadyInConference_noCommandSent() {
        setUpServiceLevelConnection();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", true, false); // multiparty=true
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        HfpClientCall actualCall1 = getCallAtId(call1.getProtocolId());
        HfpClientCall actualCall2 = getCallAtId(call2.getProtocolId());

        mHeadsetClientStateMachine.conference(actualCall1.getUuid(), actualCall2.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    // merge -> requestMerge

    @Test
    public void testMerge_activeConferenceAndHeldCall_sendsChld3() {
        setUpServiceLevelConnection();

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
    public void testMerge_heldConferenceAndActiveCall_sendsChld3() {
        setUpServiceLevelConnection();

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
    public void testMerge_noActiveConference_returnsFalse() {
        setUpServiceLevelConnection();

        HfpClientCall call = createCall(1, CALL_STATE_HELD, "1", false, false);
        addCalls(call);

        assertThat(mHeadsetClientStateMachine.getCurrentConferenceCall()).isNull();

        HfpClientCall actualCall = getCallAtId(call.getProtocolId());

        mHeadsetClientStateMachine.merge(actualCall.getUuid());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void testMerge_callDoesNotExist_returnsFalse() {
        setUpServiceLevelConnection();

        HfpClientCall call = createCall(1, CALL_STATE_HELD, "1", true, false);
        addCalls(call);

        assertThat(mHeadsetClientStateMachine.getCurrentConferenceCall()).isNotNull();

        mHeadsetClientStateMachine.merge(UUID.randomUUID());
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).handleCallAction(any(), anyInt(), anyInt());
    }

    @Test
    public void testMerge_invalidCallState_returnsFalse() {
        setUpServiceLevelConnection();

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
    public void testMerge_callAlreadyInConference_returnsFalse() {
        setUpServiceLevelConnection();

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

    @Test
    public void testConferenceables_singleCall_emptyConferenceables() {
        setUpServiceLevelConnection();

        HfpClientCall call = createCall(1, CALL_STATE_ACTIVE, "123", false, false);
        addCalls(call);

        HfpClientCall actualCall = getCallAtId(1);
        assertConferenceables(actualCall, Collections.emptyList());
    }

    @Test
    public void testConferenceables_twoCalls_mutuallyConferenceable() {
        setUpServiceLevelConnection();

        HfpClientCall call1 = createCall(1, CALL_STATE_ACTIVE, "1", false, false);
        HfpClientCall call2 = createCall(2, CALL_STATE_HELD, "2", false, false);
        addCalls(call1, call2);

        HfpClientCall actualCall1 = getCallAtId(1);
        HfpClientCall actualCall2 = getCallAtId(2);

        assertConferenceables(actualCall1, List.of(actualCall2));
        assertConferenceables(actualCall2, List.of(actualCall1));
    }

    @Test
    public void testConferenceables_manyCalls_activeWithAllHeldAndHeldWithActive() {
        setUpServiceLevelConnection();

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
    public void testConferenceables_conferenceAndCall_membersNoneCallAndConferenceConferenceable() {
        setUpServiceLevelConnection();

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
    public void testConferenceables_transitionToConference_allConferenceablesEmpty() {
        setUpServiceLevelConnection();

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

    @Test
    public void testConnected_withMicrophoneMuted_atVgmZeroSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 0);
    }

    @Test
    public void testConnected_withMicrophoneUnmuted_atVgmFifteenSent() {
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    @Test
    public void testMicrophoneMuteChanged_toMuted_atVgmZeroSent() {
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        doReturn(true).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(true);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 0);
    }

    @Test
    public void testMicrophoneMuteChanged_toUnmuted_atVgmFifteenSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        doReturn(false).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(false);
        mTestLooper.dispatchAll();

        verify(mNativeInterface).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    @Test
    public void testRemoteMicrophoneVolumeChanged_toZero_microphoneMutedAtVgmNotSent() {
        doReturn(false).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_VOLUME_CHANGED);
        event.device = mDevice;
        event.valueInt = VOLUME_TYPE_MIC;
        event.valueInt2 = 0;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mAudioManager).setMicrophoneMute(true);

        doReturn(true).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(true);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).setVolume(mDevice, VOLUME_TYPE_MIC, 0);
    }

    @Test
    public void testRemoteMicrophoneVolumeChanged_toFifteen_microphoneUnmutedAtVgmNotSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_VOLUME_CHANGED);
        event.device = mDevice;
        event.valueInt = VOLUME_TYPE_MIC;
        event.valueInt2 = 15;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verify(mAudioManager).setMicrophoneMute(false);

        doReturn(false).when(mAudioManager).isMicrophoneMute();
        mHeadsetClientStateMachine.onMicrophoneMuteChanged(false);
        mTestLooper.dispatchAll();

        verify(mNativeInterface, never()).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    @Test
    public void
            testRemoteMicrophoneVolumeChanged_toOneThroughFourteen_microphoneUnmutedAtVgmNotSent() {
        doReturn(true).when(mAudioManager).isMicrophoneMute();
        setUpServiceLevelConnection();

        for (int i = 1; i <= 14; i++) {
            StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_VOLUME_CHANGED);
            event.device = mDevice;
            event.valueInt = VOLUME_TYPE_MIC;
            event.valueInt2 = i;
            mHeadsetClientStateMachine.onStackEvent(event);
            mTestLooper.dispatchAll();
            verify(mAudioManager, times(i)).setMicrophoneMute(false);
        }

        verify(mNativeInterface, never()).setVolume(mDevice, VOLUME_TYPE_MIC, 15);
    }

    @Test
    public void testOnConnectionStateChanged_toDisconnectedWhileAudioIsConnected_audioCleanedUp() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Assume audio is disconnected when the RFCOMM service level connection is torn down. Do
        // not call disconnectAudio. Just clean up audio state and progress to DISCONNECTED
        verify(mNativeInterface, never()).disconnectAudio(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testOnAudioStateChanged_toConnectedUsingCodecCvsd_stateAndCodecSet() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
        mInOrderOnService.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void testOnAudioStateChanged_toConnectedUsingCodecMsbc_stateAndCodecSet() {
        initToAudioOnState(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC);
        mInOrderOnService.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void testOnAudioStateChanged_toConnectedUsingCodecLc3_stateAndCodecSet() {
        initToAudioOnState(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3);
        mInOrderOnService.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void testOnAudioStateChanged_toConnectedWhenCallEstablishNotAllowed_disconnectsAudio() {
        // Mock the call establishment setting and recreate the class under tests
        setCallEstablishAllowedPolicyProperty(false);
        setupClassUnderTest();

        initToConnectedState();
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);

        // Audio is connected, using the provided codec
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Verify that we disconnect audio because we're not allowed, but remain connected
        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
    }

    @Test
    public void testOnAudioStateChanged_toDisconnectedAudioIsConnected_stateUpdatedNoDisconnect() {
        initToAudioOnState(/* codec=cvsd */ HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);

        // Audio is disconnected
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Verify that we clean up audio state, but don't call disconnect again since it's already
        // disconnected at the stack level. We should remain connected
        verify(mNativeInterface, never()).disconnectAudio(any(BluetoothDevice.class));
        verify(mAudioManager).setHfpEnabled(false);
        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED);
        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_CONNECTED);
        verify(mNativeInterface, never()).disconnect(any(BluetoothDevice.class));
    }

    @Test
    @EnableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void testConnectedState_registersCallSource() {
        setUpServiceLevelConnection();
        verify(mCallAudioServer).registerCallSource(any());
    }

    @Test
    @DisableFlags(Flags.FLAG_CALL_AUDIO_SERVER)
    public void testConnectedState_doesNotRegisterCallSource() {
        setUpServiceLevelConnection();
        verify(mCallAudioServer, never()).registerCallSource(any());
    }

    @Test
    @EnableFlags({Flags.FLAG_CALL_AUDIO_SERVER})
    public void testDisconnectingState_unregistersCallSource() {
        initToDisconnectingState();
        verify(mCallAudioServer).unregisterCallSource(any());
    }

    @Test
    @DisableFlags({Flags.FLAG_CALL_AUDIO_SERVER})
    public void testDisconnectingState_doesNotUnregistersCallSource() {
        initToDisconnectingState();
        verify(mCallAudioServer, never()).unregisterCallSource(any());
    }

    @Test
    public void testDisconnectingState_TransitionToDisconnected() {
        initToDisconnectingState();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTING, STATE_DISCONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testDisconnecting_receiveConnect_deferredAndProcessedInDisconnected() {
        initToDisconnectingState();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
        verify(mNativeInterface, times(2)).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void testDisconnecting_receiveConnectAudio_deferredAndProcessedInConnected() {
        initToDisconnectingState();

        // Enqueue a connect and connect audio
        mHeadsetClientStateMachine.connect();
        mHeadsetClientStateMachine.connectAudio();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        // Finish disconnecting
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));

        // Verify we request to connect
        verify(mNativeInterface, times(2)).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Push us to the connected state
        event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.valueString = "+ANDROID: (SINKAUDIOPOLICY)";
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        verify(mHeadsetService, times(2)).updateInbandRinging(eq(mDevice), eq(true));

        // Verify we request to connect audio after processing the connect request
        verify(mNativeInterface).connectAudio(mDevice);
    }

    @Test
    public void testDisconnecting_receiveDisconnect_deferredAndProcessedInConnected() {
        initToDisconnectingState();

        // Enqueue a connect, disconnect
        mHeadsetClientStateMachine.connect();
        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        // Finish disconnecting
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));

        // Verify we request to connect
        verify(mNativeInterface, times(2)).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Push us to the connected state
        event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.valueString = "+ANDROID: (SINKAUDIOPOLICY)";
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_CONNECTING),
                hasExtra(EXTRA_STATE, STATE_CONNECTED));
        verify(mHeadsetService, times(2)).updateInbandRinging(eq(mDevice), eq(true));

        // Verify we request to disconnect after processing the connect request
        verify(mNativeInterface, times(2)).disconnect(mDevice);
    }

    @Test
    public void testDisconnecting_receiveDisconnectAudio_deferredAndProcessedInConnected() {
        initToDisconnectingState();

        // Enqueue a connect, connect audio, disconnect audio
        mHeadsetClientStateMachine.connect();
        mHeadsetClientStateMachine.connectAudio();
        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTING, STATE_CONNECTING);

        // Finish disconnecting
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcastMultiplePermissions(
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTING),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));

        // Verify we request to connect
        verify(mNativeInterface, times(2)).connect(mDevice);
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);

        // Push us to the connected state
        event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.valueString = "+ANDROID: (SINKAUDIOPOLICY)";
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        verify(mHeadsetService, times(2)).updateInbandRinging(eq(mDevice), eq(true));

        // Verify we request to connect audio after processing the connect request, then disconnect
        verify(mNativeInterface).connectAudio(mDevice);
        verify(mNativeInterface).disconnectAudio(mDevice);
    }

    @Test
    public void testDisconnectingState_ReceiveUnexpectedMsg_NotHandled() {
        initToDisconnectingState();

        // Not processed in Disconnecting state
        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTING);
    }

    @Test
    public void testDisconnectingState_ReceiveUnexpectedStackEvent_NotHandled() {
        initToDisconnectingState();

        // Not processed in Disconnecting state
        mHeadsetClientStateMachine.onStackEvent(new StackEvent(StackEvent.EVENT_TYPE_CALL));
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getConnectionState()).isEqualTo(STATE_DISCONNECTING);
    }

    @Test
    public void testDisconnectingState_DisconnectingTimeout_TransitionToDisconnected() {
        initToDisconnectingState();
        // Trigger timeout
        mTestLooper.moveTimeForward(FIVE_MINUTES_MS);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_DISCONNECTING, STATE_DISCONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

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

    private void initToConnectingState() {
        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();
        verifyStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    private void initToConnectedState() {
        String atCommand = "+ANDROID: (SINKAUDIOPOLICY)";
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_UNKNOWN_EVENT);
        event.valueString = atCommand;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        verifyStateChange(STATE_CONNECTING, STATE_CONNECTED);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_CONNECTING;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_CONNECTING);
        assertThat(mHeadsetClientStateMachine.getAudioCodec())
                .isEqualTo(HeadsetClientHalConstants.CODEC_NONE);

        // Audio is connected, using the provided codec
        event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = codecState;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        // Verify audio is connected
        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(BluetoothHeadsetClient.STATE_AUDIO_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioCodec()).isEqualTo(codec);
        verify(mAudioManager).setHfpEnabled(true);
    }

    private void initToDisconnectingState() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_CONNECTED, STATE_DISCONNECTING);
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
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_NETWORK_STATE);
        event.valueInt = state;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void setRoamingState(int state) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_ROAMING_STATE);
        event.valueInt = state;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void setNetworkSignal(int state) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_NETWORK_SIGNAL);
        event.valueInt = state;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void setSubscriberInfo(String info) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_SUBSCRIBER_INFO);
        event.valueString = info;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void setOperatorName(String name) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_OPERATOR_NAME);
        event.valueString = name;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void setBatteryLevel(int state) {
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_BATTERY_LEVEL);
        event.valueInt = state;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
    }

    private void addCalls(HfpClientCall... calls) {
        // Simulate receiving a call list from AG
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        mInOrderOnNativeInterface.verify(mNativeInterface).queryCurrentCalls(mDevice);

        // Send each call to the HF
        for (HfpClientCall call : calls) {
            event = new StackEvent(StackEvent.EVENT_TYPE_CURRENT_CALLS);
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
        event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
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
