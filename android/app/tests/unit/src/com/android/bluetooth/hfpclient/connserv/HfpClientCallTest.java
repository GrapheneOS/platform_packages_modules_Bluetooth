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

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClientCall;

import com.android.bluetooth.call_audio.sink.Call;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;

/** Test cases for {@link HfpClientCall}. */
@RunWith(BluetoothTestRunner.class)
public class HfpClientCallTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    private static final int TEST_ID = 0;
    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";

    @Mock private HeadsetClientStateMachine mStateMachine;

    private final BluetoothDevice mDevice = getTestDevice(32);

    private static void assertCall(
            BluetoothDevice device,
            int id,
            int hfpState,
            String number,
            boolean isMultiparty,
            boolean isOutgoing,
            boolean isInBandRing,
            HfpClientCall call) {
        assertThat(call).isNotNull();
        assertThat(call.getDevice()).isEqualTo(device);
        assertThat(call.getProtocolId()).isEqualTo(id);
        assertThat(call.getUuid()).isNotNull();
        assertThat(call.getHfpState()).isEqualTo(hfpState);
        assertThat(call.getState()).isEqualTo(hfpStateToCallState(hfpState));
        assertThat(call.getUri()).isEqualTo(number);
        assertThat(call.isMultiparty()).isEqualTo(isMultiparty);
        assertThat(call.getParent() != null).isEqualTo(isMultiparty);
        assertThat(call.isOutgoing()).isEqualTo(isOutgoing);
        assertThat(call.getCreationElapsedMilli()).isGreaterThan(0);
        assertThat(call.supportsFeature(Call.Feature.IN_BAND_RING)).isEqualTo(isInBandRing);
        assertThat(call.toString()).isNotNull();

        // Assert transforming to a Legacy BluetoothHeadsetClientCall works for Wear OS devices
        BluetoothHeadsetClientCall legacyCall = call.toLegacyCall();
        assertThat(legacyCall.getDevice()).isEqualTo(device);
        assertThat(legacyCall.getId()).isEqualTo(id);
        assertThat(legacyCall.getUUID()).isNotNull();
        assertThat(legacyCall.getState()).isEqualTo(call.getHfpState());
        assertThat(legacyCall.getNumber()).isEqualTo(number);
        assertThat(legacyCall.isMultiParty()).isEqualTo(isMultiparty);
        assertThat(legacyCall.isOutgoing()).isEqualTo(isOutgoing);
        assertThat(legacyCall.getCreationElapsedMilli()).isGreaterThan(0);
        assertThat(legacyCall.isInBandRing()).isEqualTo(isInBandRing);
    }

    private static Call.State hfpStateToCallState(int state) {
        return switch (state) {
            case HeadsetClientHalConstants.CALL_STATE_ACTIVE -> Call.State.ACTIVE;
            case HeadsetClientHalConstants.CALL_STATE_HELD -> Call.State.HELD;
            case HeadsetClientHalConstants.CALL_STATE_DIALING -> Call.State.DIALING;
            case HeadsetClientHalConstants.CALL_STATE_ALERTING -> Call.State.ALERTING;
            case HeadsetClientHalConstants.CALL_STATE_INCOMING -> Call.State.INCOMING;
            case HeadsetClientHalConstants.CALL_STATE_WAITING -> Call.State.WAITING;
            case HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD -> Call.State.HELD;
            case HeadsetClientHalConstants.CALL_STATE_TERMINATED -> Call.State.TERMINATED;
            default -> Call.State.UNKNOWN;
        };
    }

    @Test
    public void testCreateActiveCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);
    }

    @Test
    public void testCreateHeldCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_HELD,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_HELD,
                TEST_NUMBER,
                false,
                true,
                false,
                call);
    }

    @Test
    public void testCreateDialingCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_DIALING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_DIALING,
                TEST_NUMBER,
                false,
                true,
                false,
                call);
    }

    @Test
    public void testCreateAlertingCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ALERTING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ALERTING,
                TEST_NUMBER,
                false,
                true,
                false,
                call);
    }

    @Test
    public void testCreateIncomingCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_INCOMING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_INCOMING,
                TEST_NUMBER,
                false,
                false,
                false,
                call);
    }

    @Test
    public void testCreateWaitingCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_WAITING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_WAITING,
                TEST_NUMBER,
                false,
                false,
                false,
                call);
    }

    @Test
    public void testCreateHeldByResponseAndHoldCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_HELD_BY_RESP_HOLD,
                TEST_NUMBER,
                false,
                false,
                false,
                call);
    }

    @Test
    public void testCreateTerminatedCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_TERMINATED,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_TERMINATED,
                TEST_NUMBER,
                false,
                false,
                false,
                call);
    }

    @Test
    public void testSetHfpState() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setHfpState(HeadsetClientHalConstants.CALL_STATE_HELD);

        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_HELD,
                TEST_NUMBER,
                false,
                true,
                false,
                call);
    }

    @Test
    public void testSetNumber() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setUri(TEST_NUMBER_2);

        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                TEST_NUMBER_2,
                false,
                true,
                false,
                call);
    }

    @Test
    public void testSetMultiParty() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setMultiparty(true);

        assertCall(
                mDevice,
                TEST_ID,
                HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                true,
                true,
                false,
                call);
    }

    @Test
    public void testSendDTMF() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);
        byte code = (byte) 0x0;
        call.sendDtmf(code);
        verify(mStateMachine).sendDtmf(code);
    }

    @Test
    public void testAccept() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.accept();

        verify(mStateMachine).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_NONE);
    }

    @Test
    public void testReject() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.reject();

        verify(mStateMachine).rejectCall();
    }

    @Test
    public void testTerminate() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.terminate();

        verify(mStateMachine).terminateCall(call.getUuid());
    }

    @Test
    public void testHold() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.hold();

        verify(mStateMachine).holdCall();
    }

    @Test
    public void testUnhold() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.unhold();

        verify(mStateMachine).acceptCall(HeadsetClientServiceInterface.CALL_ACCEPT_HOLD);
    }

    @Test
    public void testRequestAudioRoute_toLocal_connectAudioRequested() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.requestAudioRoute(HfpClientCall.AudioRoute.LOCAL);

        verify(mStateMachine).connectAudio();
    }

    @Test
    public void testRequestAudioRoute_toRemote_disconnectAudioRequested() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false,
                        /* stateMachine= */ mStateMachine);

        call.requestAudioRoute(HfpClientCall.AudioRoute.REMOTE);

        verify(mStateMachine).disconnectAudio();
    }
}
