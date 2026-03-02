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

import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_FORBIDDEN;
import static android.bluetooth.BluetoothProfile.EXTRA_PREVIOUS_STATE;
import static android.bluetooth.BluetoothProfile.EXTRA_STATE;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTING;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTING;
import static android.content.pm.PackageManager.FEATURE_WATCH;

import static androidx.test.espresso.intent.matcher.IntentMatchers.hasAction;
import static androidx.test.espresso.intent.matcher.IntentMatchers.hasExtra;

import static com.android.bluetooth.TestUtils.mockSystemPropertyGet;
import static com.android.bluetooth.TestUtils.getTestDevice;
import static com.android.bluetooth.hfpclient.HeadsetClientStateMachine.AT_OK;
import static com.android.bluetooth.hfpclient.HeadsetClientStateMachine.ENTER_PRIVATE_MODE;
import static com.android.bluetooth.hfpclient.HeadsetClientStateMachine.EXPLICIT_CALL_TRANSFER;
import static com.android.bluetooth.hfpclient.HeadsetClientStateMachine.STACK_EVENT;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atMost;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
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
import android.os.Looper;
import android.os.Message;
import android.os.SystemProperties;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.flag.junit.SetFlagsRule;
import android.util.Pair;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.filters.SmallTest;

import com.android.bluetooth.R;
import com.android.bluetooth.TestLooper;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.btservice.RemoteDevices;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hfp.HeadsetService;
import com.android.bluetooth.pbapclient.PbapClientService;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.hamcrest.Matcher;
import org.hamcrest.core.AllOf;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.hamcrest.MockitoHamcrest;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Test cases for {@link HeadsetClientStateMachine}. */
@SmallTest
@RunWith(AndroidJUnit4.class)
public class HeadsetClientStateMachineTest {
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();
    @Rule
    public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(SystemProperties.class);

    @Mock private AdapterService mAdapterService;
    @Mock private PbapClientService mPbapClientService;
    @Mock private Resources mMockHfpResources;
    @Mock private HeadsetService mHeadsetService;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private AudioManager mAudioManager;
    @Mock private RemoteDevices mRemoteDevices;
    @Mock private PackageManager mPackageManager;
    @Mock private HeadsetClientNativeInterface mNativeInterface;

    private final BluetoothDevice mDevice = getTestDevice(42);

    private TestHeadsetClientStateMachine mHeadsetClientStateMachine;
    private InOrder mInOrder;
    private TestLooper mTestLooper;

    @Before
    public void setUp() throws Exception {
        mInOrder = inOrder(mHeadsetClientService);

        // Set a valid volume
        doReturn(2).when(mAudioManager).getStreamVolume(anyInt());
        doReturn(10).when(mAudioManager).getStreamMaxVolume(anyInt());
        doReturn(1).when(mAudioManager).getStreamMinVolume(anyInt());

        doReturn(mAudioManager).when(mHeadsetClientService).getAudioManager();
        doReturn(mMockHfpResources).when(mHeadsetClientService).getResources();
        doReturn(mPackageManager).when(mAdapterService).getPackageManager();
        doReturn(CONNECTION_POLICY_ALLOWED).when(mHeadsetClientService).getConnectionPolicy(any());

        setForceSetAudioPolicyProperty(null /* Unset, use provided default */);

        doReturn(true).when(mMockHfpResources).getBoolean(eq(R.bool.hfp_clcc_poll_during_call));
        doReturn(2000)
                .when(mMockHfpResources)
                .getInteger(eq(R.integer.hfp_clcc_poll_interval_during_call));

        doReturn(Optional.of(mPbapClientService)).when(mAdapterService).getPbapClientService();

        doReturn(mRemoteDevices).when(mAdapterService).getRemoteDevices();
        doReturn(true).when(mNativeInterface).sendAndroidAt(any(), anyString());

        doReturn(true).when(mNativeInterface).disconnect(any(BluetoothDevice.class));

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

    /** Test that an incoming connection with low priority is rejected */
    @Test
    public void testIncomingPriorityReject() {
        doReturn(CONNECTION_POLICY_FORBIDDEN)
                .when(mHeadsetClientService)
                .getConnectionPolicy(mDevice);

        // Inject an event for when incoming connection is requested
        StackEvent connStCh = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        connStCh.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        connStCh.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(connStCh);
        mTestLooper.dispatchAll();

        // Verify that only DISCONNECTED -> DISCONNECTED broadcast is fired
        verifySendBroadcastMultiplePermissions(
                hasAction(BluetoothHeadsetClient.ACTION_CONNECTION_STATE_CHANGED),
                hasExtra(EXTRA_STATE, STATE_DISCONNECTED),
                hasExtra(EXTRA_PREVIOUS_STATE, STATE_DISCONNECTED));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnected.class);
    }

    /** Test that an incoming connection with high priority is accepted */
    @Test
    public void testIncomingPriorityAccept() {
        // Inject an event for when incoming connection is requested
        StackEvent connStCh = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        connStCh.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        connStCh.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(connStCh);
        mTestLooper.dispatchAll();

        // Verify that one connection state broadcast is executed
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTING));

        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connecting.class);

        // Send a message to trigger SLC connection
        StackEvent slcEvent = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        slcEvent.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        slcEvent.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        slcEvent.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(slcEvent);
        mTestLooper.dispatchAll();

        setUpAndroidAt(false);

        // Verify that one connection state broadcast is executed
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTED));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    /** Test that an incoming connection that times out */
    @Test
    public void testIncomingTimeout() {
        // Inject an event for when incoming connection is requested
        StackEvent connStCh = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        connStCh.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        connStCh.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(connStCh);
        mTestLooper.dispatchAll();

        // Verify that one connection state broadcast is executed
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTING));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connecting.class);

        // Trigger timeout
        mTestLooper.moveTimeForward(HeadsetClientStateMachine.CONNECTING_TIMEOUT_MS);
        mTestLooper.dispatchAll();
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnected.class);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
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

        // Inject an event for when incoming connection is requested
        StackEvent connStCh = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        connStCh.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        connStCh.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(connStCh);
        mTestLooper.dispatchAll();

        // Verify that one connection state broadcast is executed
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTING));

        // Send a message to trigger SLC connection
        StackEvent slcEvent = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        slcEvent.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        slcEvent.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        slcEvent.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(slcEvent);
        mTestLooper.dispatchAll();

        setUpAndroidAt(false);

        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTED));

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        event.valueInt = 0;
        event.device = mDevice;

        // Enable In Band Ring and verify state gets propagated.
        StackEvent eventInBandRing = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        eventInBandRing.valueInt = 1;
        eventInBandRing.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(eventInBandRing);
        mTestLooper.dispatchAll();
        verifySendBroadcast(hasExtra(BluetoothHeadsetClient.EXTRA_IN_BAND_RING, 1));
        assertThat(mHeadsetClientStateMachine.isInBandRinging()).isTrue();

        // Simulate a new incoming phone call
        StackEvent eventCallStatusUpdated = new StackEvent(StackEvent.EVENT_TYPE_CLIP);
        mHeadsetClientStateMachine.onStackEvent(eventCallStatusUpdated);
        mTestLooper.dispatchAll();
        mInOrder.verify(mHeadsetClientService, never())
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
        mInOrder.verify(mHeadsetClientService, never())
                .sendBroadcast(any(Intent.class), anyString(), any(Bundle.class));

        // Signal that the complete list of calls was received.
        StackEvent eventCommandStatus = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        eventCommandStatus.valueInt = AT_OK;
        mHeadsetClientStateMachine.onStackEvent(eventCommandStatus);
        mTestLooper.dispatchAll();

        // Get the call added, assert it knows we're inband ringing
        HfpClientCall clientCall =
                (HfpClientCall) mHeadsetClientStateMachine.mCalls.values().toArray()[0];
        assertThat(clientCall.isInBandRing()).isTrue();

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

        // Dial a phone call, which will fail as @{code dial} method is not specified in @{code
        // mNativeInterface} mock and trigger a call state changed broadcast
        mHeadsetClientStateMachine.dial(/* phone number= */ "1");
        mTestLooper.dispatchAll();

        // Verify that the dial command is sent to native interface
        verify(mNativeInterface).dial(mDevice, "1");

        // Verify the broadcast
        ArgumentCaptor<Intent> intentArgument = ArgumentCaptor.forClass(Intent.class);
        mInOrder.verify(mHeadsetClientService)
                .sendBroadcast(intentArgument.capture(), anyString(), any(Bundle.class));

        // Verify that the parcelable extra has a legacy {@code BluetoothHeadsetClientCall} type for
        // wearables.
        Object clientCall =
                (Object)
                        intentArgument
                                .getValue()
                                .getParcelableExtra(BluetoothHeadsetClient.EXTRA_CALL);
        assertThat(clientCall).isInstanceOf(BluetoothHeadsetClientCall.class);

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
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTING));
    }

    /* Utility function to simulate SLC connection. */
    private void setUpServiceLevelConnection() {
        setUpServiceLevelConnection(false);
    }

    private void setUpServiceLevelConnection(boolean androidAtSupported) {
        // Setup underlying connection
        setUpHfpClientConnection();

        // Trigger SLC connection
        StackEvent slcEvent = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        slcEvent.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_SLC_CONNECTED;
        slcEvent.valueInt2 = HeadsetClientHalConstants.PEER_FEAT_ECS;
        slcEvent.valueInt2 |= HeadsetClientHalConstants.PEER_FEAT_HF_IND;
        slcEvent.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(slcEvent);
        mTestLooper.dispatchAll();

        // Trigger Android SLC connection
        setUpAndroidAt(androidAtSupported);

        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_CONNECTED));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);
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
        doReturn(true).when(mNativeInterface).startVoiceRecognition(any(BluetoothDevice.class));
        doReturn(true).when(mNativeInterface).stopVoiceRecognition(any(BluetoothDevice.class));

        setUpServiceLevelConnection();

        // Simulate a voice recognition start
        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        // Signal that the complete list of actions was received.
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.device = mDevice;
        event.valueInt = AT_OK;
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
        event.valueInt = AT_OK;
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
    public void testBroadcastAudioState() {
        mHeadsetClientStateMachine.broadcastAudioState(
                mDevice,
                BluetoothHeadsetClient.STATE_AUDIO_CONNECTED,
                BluetoothHeadsetClient.STATE_AUDIO_CONNECTING);

        mInOrder.verify(mHeadsetClientService).sendBroadcast(any(), any(), any());
    }

    @Test
    public void testCallsInState() {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_WAITING, "1", false, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, call);

        assertThat(mHeadsetClientStateMachine.callsInState(HfpClientCall.CALL_STATE_WAITING))
                .isEqualTo(1);
    }

    @Test
    public void testEnterPrivateMode() {
        setUpServiceLevelConnection();

        HfpClientCall call =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_ACTIVE, "1", true, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, call);
        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, 0);

        mHeadsetClientStateMachine.enterPrivateMode(0);
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_2X, 0);
    }

    @Test
    public void testExplicitCallTransfer() {
        HfpClientCall callOne =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_ACTIVE, "1", true, false, false);
        HfpClientCall callTwo =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_ACTIVE, "2", true, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, callOne);
        mHeadsetClientStateMachine.mCalls.put(1, callTwo);
        doReturn(true)
                .when(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1);

        setUpServiceLevelConnection();

        mHeadsetClientStateMachine.transferCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface)
                .handleCallAction(mDevice, HeadsetClientHalConstants.CALL_ACTION_CHLD_4, -1);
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
    public void testLegacySetAudioRouteAllowed_toTrue_policyPreSet_forceEnabled_compatRulesApplied() {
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
    public void testLegacySetAudioRouteAllowed_toFalse_policyPreSet_forceEnabled_compatRulesApplied() {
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
    public void testLegacySetAudioRouteAllowed_toTrue_policyPreSet_forceDisabled_compatRulesApplied() {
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
    public void testLegacySetAudioRouteAllowed_toFalse_policyPreSet_forceDisabled_compatRulesApplied() {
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
    public void testGetAudioState_withCurrentDeviceNotNull() {
        int audioState = 1;
        mHeadsetClientStateMachine.mAudioState = audioState;
        assertThat(mHeadsetClientStateMachine.getAudioState()).isEqualTo(audioState);
    }

    @Test
    public void testGetCall_withMatchingState() {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_ACTIVE, "1", true, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, call);
        int[] states = new int[1];
        states[0] = HfpClientCall.CALL_STATE_ACTIVE;

        assertThat(mHeadsetClientStateMachine.getCall(states)).isEqualTo(call);
    }

    @Test
    public void testGetCall_withNoMatchingState() {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_WAITING, "1", true, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, call);
        int[] states = new int[1];
        states[0] = HfpClientCall.CALL_STATE_ACTIVE;

        assertThat(mHeadsetClientStateMachine.getCall(states)).isNull();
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

    @Test
    public void testGetCurrentAgEvents() {
        Bundle bundle = mHeadsetClientStateMachine.getCurrentAgEvents();

        assertThat(bundle.getString(BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO))
                .isEqualTo(mHeadsetClientStateMachine.mSubscriberInfo);
    }

    @Test
    public void testGetCurrentAgFeatures() {
        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_3WAY;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC;
        Set<Integer> features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_3WAY)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC)).isTrue();

        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_VREC;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL;
        features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_VREC)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_REL)).isTrue();

        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_REJECT;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL_ACC;
        features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_REJECT)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_REL_ACC)).isTrue();

        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_ECC;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_MERGE;
        features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features.contains(HeadsetClientHalConstants.PEER_FEAT_ECC)).isTrue();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_MERGE)).isTrue();

        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH;
        features = mHeadsetClientStateMachine.getCurrentAgFeatures();
        assertThat(features.contains(HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH)).isTrue();
    }

    @Test
    public void testGetCurrentAgFeaturesBundle() {
        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_3WAY;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_HOLD_ACC;
        Bundle bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_3WAY_CALLING))
                .isTrue();
        assertThat(
                        bundle.getBoolean(
                                BluetoothHeadsetClient
                                        .EXTRA_AG_FEATURE_ACCEPT_HELD_OR_WAITING_CALL))
                .isTrue();

        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_VREC;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL;
        bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_VOICE_RECOGNITION))
                .isTrue();
        assertThat(
                        bundle.getBoolean(
                                BluetoothHeadsetClient
                                        .EXTRA_AG_FEATURE_RELEASE_HELD_OR_WAITING_CALL))
                .isTrue();

        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_REJECT;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_REL_ACC;
        bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_REJECT_CALL)).isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_RELEASE_AND_ACCEPT))
                .isTrue();

        mHeadsetClientStateMachine.mPeerFeatures = HeadsetClientHalConstants.PEER_FEAT_ECC;
        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_MERGE;
        bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ECC)).isTrue();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE)).isTrue();

        mHeadsetClientStateMachine.mChldFeatures = HeadsetClientHalConstants.CHLD_FEAT_MERGE_DETACH;
        bundle = mHeadsetClientStateMachine.getCurrentAgFeaturesBundle();
        assertThat(bundle.getBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_MERGE_AND_DETACH))
                .isTrue();
    }

    @Test
    public void testGetCurrentCalls() {
        HfpClientCall call =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_WAITING, "1", true, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, call);

        List<HfpClientCall> currentCalls = mHeadsetClientStateMachine.getCurrentCalls();

        assertThat(currentCalls.get(0)).isEqualTo(call);
    }

    private static void assertName(int message, String message_name) {
        assertThat(HeadsetClientStateMachine.getMessageName(message)).isEqualTo(message_name);
    }

    @Test
    public void testGetMessageName() {
        assertName(HeadsetClientStateMachine.STACK_EVENT, "STACK_EVENT");
        assertName(HeadsetClientStateMachine.CONNECT, "CONNECT");
        assertName(HeadsetClientStateMachine.DISCONNECT, "DISCONNECT");
        assertName(HeadsetClientStateMachine.CONNECT_AUDIO, "CONNECT_AUDIO");
        assertName(HeadsetClientStateMachine.DISCONNECT_AUDIO, "DISCONNECT_AUDIO");
        assertName(HeadsetClientStateMachine.VOICE_RECOGNITION_START, "VOICE_RECOGNITION_START");
        assertName(HeadsetClientStateMachine.VOICE_RECOGNITION_STOP, "VOICE_RECOGNITION_STOP");
        assertName(HeadsetClientStateMachine.SET_MIC_VOLUME, "SET_MIC_VOLUME");
        assertName(HeadsetClientStateMachine.SET_SPEAKER_VOLUME, "SET_SPEAKER_VOLUME");
        assertName(HeadsetClientStateMachine.DIAL_NUMBER, "DIAL_NUMBER");
        assertName(HeadsetClientStateMachine.ACCEPT_CALL, "ACCEPT_CALL");
        assertName(HeadsetClientStateMachine.REJECT_CALL, "REJECT_CALL");
        assertName(HeadsetClientStateMachine.HOLD_CALL, "HOLD_CALL");
        assertName(HeadsetClientStateMachine.TERMINATE_CALL, "TERMINATE_CALL");
        assertName(HeadsetClientStateMachine.ENTER_PRIVATE_MODE, "ENTER_PRIVATE_MODE");
        assertName(HeadsetClientStateMachine.SEND_DTMF, "SEND_DTMF");
        assertName(HeadsetClientStateMachine.EXPLICIT_CALL_TRANSFER, "EXPLICIT_CALL_TRANSFER");
        assertName(HeadsetClientStateMachine.DISABLE_NREC, "DISABLE_NREC");
        assertName(HeadsetClientStateMachine.SEND_VENDOR_AT_COMMAND, "SEND_VENDOR_AT_COMMAND");
        assertName(HeadsetClientStateMachine.SEND_BIEV, "SEND_BIEV");
        assertName(HeadsetClientStateMachine.QUERY_CURRENT_CALLS, "QUERY_CURRENT_CALLS");
        assertName(HeadsetClientStateMachine.QUERY_OPERATOR_NAME, "QUERY_OPERATOR_NAME");
        assertName(HeadsetClientStateMachine.SUBSCRIBER_INFO, "SUBSCRIBER_INFO");
        assertName(HeadsetClientStateMachine.CONNECTING_TIMEOUT, "CONNECTING_TIMEOUT");
        assertName(HeadsetClientStateMachine.DISCONNECTING_TIMEOUT, "DISCONNECTING_TIMEOUT");
        int unknownMessageInt = 55;
        assertName(unknownMessageInt, "UNKNOWN(" + unknownMessageInt + ")");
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
        doReturn(true).when(mNativeInterface).connect(any(BluetoothDevice.class));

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

    @Test
    public void testStackEvent_toConnectingState_disallowConnection_onDisconnectedState() {
        doReturn(CONNECTION_POLICY_FORBIDDEN)
                .when(mHeadsetClientService)
                .getConnectionPolicy(mDevice);

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifyNoStateChange(STATE_DISCONNECTED, STATE_CONNECTING);
    }

    @Test
    public void testProcessConnectMessage_onConnectingState() {
        initToConnectingState();
        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.CONNECT))
                .isFalse();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.CONNECT))
                .isTrue();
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
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connecting.class);
    }

    @Test
    public void testProcessStackEvent_ConnectionStateChanged_Connecting_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_CONNECTING;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connecting.class);
    }

    @Test
    public void testProcessStackEvent_Call_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CALL);
        event.valueInt = StackEvent.EVENT_TYPE_CALL;
        event.device = mDevice;
        assertThat(mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(STACK_EVENT))
                .isFalse();
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(STACK_EVENT))
                .isTrue();
    }

    @Test
    public void testProcessStackEvent_CmdResultWithEmptyQueuedActions_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CMD_RESULT);
        event.valueInt = StackEvent.CMD_RESULT_TYPE_OK;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connecting.class);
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
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    @Test
    public void testProcessConnectTimeoutMessage_onConnectingState() {
        initToConnectingState();

        mHeadsetClientStateMachine.sendMessage(HeadsetClientStateMachine.CONNECTING_TIMEOUT);
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_CONNECTING, STATE_DISCONNECTED);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testProcessStackEvent_inBandRingTone_onConnectingState() {
        initToConnectingState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_IN_BAND_RINGTONE);
        event.valueInt = StackEvent.EVENT_TYPE_IN_BAND_RINGTONE;
        event.device = mDevice;
        assertThat(mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(STACK_EVENT))
                .isFalse();
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(STACK_EVENT))
                .isTrue();
    }

    @Test
    public void testProcessConnectMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);
    }

    @Test
    public void testProcessDisconnectMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnect(any(BluetoothDevice.class));
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testConnectedState_ProcessDisconnectMessage_TransitionToDisconnecting() {
        initToDisconnectingState();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testProcessStackEvent_ConnectionStateChanged_Disconnected_onConnectedState() {
        initToConnectedState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnected.class);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testProcessConnectAudioMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.connectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).connectAudio(any(BluetoothDevice.class));
    }

    @Test
    public void testProcessDisconnectAudioMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
    }

    @Test
    public void testProcessVoiceRecognitionStartMessage_onConnectedState() {
        initToConnectedState();

        mHeadsetClientStateMachine.startVoiceRecognition();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).startVoiceRecognition(any(BluetoothDevice.class));
    }

    @Test
    public void testProcessDisconnectMessage_onAudioOnState() {
        initToAudioOnState();
        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT))
                .isFalse();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT))
                .isTrue();
    }

    @Test
    public void testProcessDisconnectAudioMessage_onAudioOnState() {
        initToAudioOnState();

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).disconnectAudio(any(BluetoothDevice.class));
    }

    @Test
    public void testProcessHoldCall_onAudioOnState() {
        initToAudioOnState();
        HfpClientCall call =
                new HfpClientCall(
                        mDevice, 0, HfpClientCall.CALL_STATE_ACTIVE, "1", true, false, false);
        mHeadsetClientStateMachine.mCalls.put(0, call);

        mHeadsetClientStateMachine.holdCall();
        mTestLooper.dispatchAll();

        verify(mNativeInterface).handleCallAction(any(BluetoothDevice.class), anyInt(), eq(0));
    }

    @Test
    public void testProcessStackEvent_ConnectionStateChanged_onAudioOnState() {
        initToAudioOnState();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.AudioOn.class);
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnected.class);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    public void testProcessStackEvent_AudioStateChanged_onAudioOnState() {
        initToAudioOnState();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.AudioOn.class);
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);
    }

    @Test
    public void testOnAudioStateChanged_toConnectedUsingCodecCvsd_stateAndCodecSet() {
        initToConnectedState();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);

        // Trigger a CVSD codec stack event
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioCodec())
                .isEqualTo(HeadsetClientHalConstants.CODEC_CVSD);
    }

    @Test
    public void testOnAudioStateChanged_toConnectedUsingCodecMsbc_stateAndCodecSet() {
        initToConnectedState();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);

        // Trigger a MSBC codec stack event
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_MSBC;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioCodec())
                .isEqualTo(HeadsetClientHalConstants.CODEC_MSBC);
    }

    @Test
    public void testOnAudioStateChanged_toConnectedUsingCodecLc3_stateAndCodecSet() {
        initToConnectedState();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);

        // Trigger a LC3 codec stack event
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_CONNECTED_LC3;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getAudioState())
                .isEqualTo(HeadsetClientHalConstants.AUDIO_STATE_CONNECTED);
        assertThat(mHeadsetClientStateMachine.getAudioCodec())
                .isEqualTo(HeadsetClientHalConstants.CODEC_LC3);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_TransitionToDisconnected() {
        initToDisconnectingState();

        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_CONNECTION_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.CONNECTION_STATE_DISCONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();

        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnected.class);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_ReceiveConnectMsg_DeferMessage() {
        // case CONNECT:
        initToDisconnectingState();
        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.CONNECT))
                .isFalse();

        mHeadsetClientStateMachine.connect();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.CONNECT))
                .isTrue();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_ReceiveConnectAudioMsg_DeferMessage() {
        // case CONNECT_AUDIO:
        initToDisconnectingState();
        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.CONNECT_AUDIO))
                .isFalse();

        mHeadsetClientStateMachine.connectAudio();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.CONNECT_AUDIO))
                .isTrue();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_ReceiveDisconnectMsg_DeferMessage() {
        // case DISCONNECT:
        initToDisconnectingState();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT))
                .isTrue();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_ReceiveDisconnectAudioMsg_DeferMessage() {
        // case DISCONNECT_AUDIO:
        initToDisconnectingState();
        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT_AUDIO))
                .isFalse();

        mHeadsetClientStateMachine.disconnectAudio();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT_AUDIO))
                .isTrue();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_ReceiveUnexpectedMsg_NotHandled() {
        initToDisconnectingState();

        // Not processed in Disconnecting state
        mHeadsetClientStateMachine.rejectCall();
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_ReceiveUnexpectedStackEvent_NotHandled() {
        initToDisconnectingState();

        // Not processed in Disconnecting state
        mHeadsetClientStateMachine.onStackEvent(new StackEvent(StackEvent.EVENT_TYPE_CALL));
        mTestLooper.dispatchAll();

        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnecting.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testAudioOnState_ReceiveDisconnectMsg_DeferMessage() {
        initToAudioOnState();
        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT))
                .isFalse();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        assertThat(
                        mHeadsetClientStateMachine.doesSuperHaveDeferredMessages(
                                HeadsetClientStateMachine.DISCONNECT))
                .isTrue();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.AudioOn.class);
    }

    @Test
    @EnableFlags(Flags.FLAG_HFP_CLIENT_DISCONNECTING_STATE)
    public void testDisconnectingState_DisconnectingTimeout_TransitionToDisconnected() {
        initToDisconnectingState();
        // Trigger timeout
        mTestLooper.moveTimeForward(HeadsetClientStateMachine.DISCONNECTING_TIMEOUT_MS);
        mTestLooper.dispatchAll();
        verifySendBroadcastMultiplePermissions(hasExtra(EXTRA_STATE, STATE_DISCONNECTED));
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Disconnected.class);

        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(false));
    }

    private void setupClassUnderTest() {
        mHeadsetClientStateMachine =
                new TestHeadsetClientStateMachine(
                        mDevice,
                        mAdapterService,
                        mHeadsetClientService,
                        Optional.of(mHeadsetService),
                        mTestLooper.getLooper(),
                        mNativeInterface);
        mTestLooper.dispatchAll();
    }

    private void initToConnectingState() {
        doReturn(true).when(mNativeInterface).connect(any(BluetoothDevice.class));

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
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.Connected.class);
        verify(mHeadsetService).updateInbandRinging(eq(mDevice), eq(true));
    }

    private void initToAudioOnState() {
        mHeadsetClientStateMachine.setLegacyAudioRouteAllowed(true);
        mTestLooper.dispatchAll();
        initToConnectedState();
        StackEvent event = new StackEvent(StackEvent.EVENT_TYPE_AUDIO_STATE_CHANGED);
        event.valueInt = HeadsetClientHalConstants.AUDIO_STATE_CONNECTED;
        event.device = mDevice;
        mHeadsetClientStateMachine.onStackEvent(event);
        mTestLooper.dispatchAll();
        assertThat(mHeadsetClientStateMachine.getCurrentState())
                .isInstanceOf(HeadsetClientStateMachine.AudioOn.class);
    }

    private void initToDisconnectingState() {
        initToConnectedState();

        mHeadsetClientStateMachine.disconnect();
        mTestLooper.dispatchAll();

        verifyStateChange(STATE_CONNECTED, STATE_DISCONNECTING);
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

    private void verifySendBroadcastMultiplePermissions(Matcher<Intent>... matchers) {
        mInOrder.verify(mHeadsetClientService)
                .sendBroadcastMultiplePermissions(
                        MockitoHamcrest.argThat(AllOf.allOf(matchers)),
                        any(String[].class),
                        any(BroadcastOptions.class));
    }

    private void verifySendBroadcast(Matcher<Intent>... matchers) {
        mInOrder.verify(mHeadsetClientService)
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

    public static class TestHeadsetClientStateMachine extends HeadsetClientStateMachine {

        boolean mForceSetAudioPolicyProperty = false;

        TestHeadsetClientStateMachine(
                BluetoothDevice device,
                AdapterService adapterService,
                HeadsetClientService context,
                Optional<HeadsetService> headset,
                Looper looper,
                HeadsetClientNativeInterface nativeInterface) {
            super(device, adapterService, context, headset, looper, nativeInterface);
        }

        public boolean doesSuperHaveDeferredMessages(int what) {
            return super.hasDeferredMessages(what);
        }
    }
}
