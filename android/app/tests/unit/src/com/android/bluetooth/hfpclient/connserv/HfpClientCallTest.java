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

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClientCall;

import com.android.tests.bluetooth.BluetoothTestRunner;

import org.junit.Test;
import org.junit.runner.RunWith;

/** Test cases for {@link HfpClientCall}. */
@RunWith(BluetoothTestRunner.class)
public class HfpClientCallTest {
    private static final int TEST_ID = 0;
    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";

    private final BluetoothDevice mDevice = getTestDevice(32);

    private static void assertCall(
            BluetoothDevice device,
            int id,
            HfpClientCall.State state,
            String number,
            boolean isMultiparty,
            boolean isOutgoing,
            boolean isInBandRing,
            HfpClientCall call) {
        assertThat(call).isNotNull();
        assertThat(call.getDevice()).isEqualTo(device);
        assertThat(call.getId()).isEqualTo(id);
        assertThat(call.getUuid()).isNotNull();
        assertThat(call.getState()).isEqualTo(state);
        assertThat(call.getNumber()).isEqualTo(number);
        assertThat(call.isMultiparty()).isEqualTo(isMultiparty);
        assertThat(call.isOutgoing()).isEqualTo(isOutgoing);
        assertThat(call.getCreationElapsedMilli()).isGreaterThan(0);
        assertThat(call.isInBandRing()).isEqualTo(isInBandRing);
        assertThat(call.toString()).isNotNull();

        // Assert transforming to a Legacy BluetoothHeadsetClientCall works for Wear OS devices
        BluetoothHeadsetClientCall legacyCall = call.toLegacyCall();
        assertThat(legacyCall.getDevice()).isEqualTo(device);
        assertThat(legacyCall.getId()).isEqualTo(id);
        assertThat(legacyCall.getUUID()).isNotNull();
        assertThat(legacyCall.getState()).isEqualTo(callStateToHfpCallState(call.getState()));
        assertThat(legacyCall.getNumber()).isEqualTo(number);
        assertThat(legacyCall.isMultiParty()).isEqualTo(isMultiparty);
        assertThat(legacyCall.isOutgoing()).isEqualTo(isOutgoing);
        assertThat(legacyCall.getCreationElapsedMilli()).isGreaterThan(0);
        assertThat(legacyCall.isInBandRing()).isEqualTo(isInBandRing);
    }

    private static int callStateToHfpCallState(HfpClientCall.State state) {
        return switch (state) {
            case HfpClientCall.State.ACTIVE -> BluetoothHeadsetClientCall.CALL_STATE_ACTIVE;
            case HfpClientCall.State.HELD -> BluetoothHeadsetClientCall.CALL_STATE_HELD;
            case HfpClientCall.State.DIALING -> BluetoothHeadsetClientCall.CALL_STATE_DIALING;
            case HfpClientCall.State.ALERTING -> BluetoothHeadsetClientCall.CALL_STATE_ALERTING;
            case HfpClientCall.State.INCOMING -> BluetoothHeadsetClientCall.CALL_STATE_INCOMING;
            case HfpClientCall.State.WAITING -> BluetoothHeadsetClientCall.CALL_STATE_WAITING;
            case HfpClientCall.State.HELD_BY_RESPONSE_AND_HOLD ->
                   BluetoothHeadsetClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD;
            case HfpClientCall.State.TERMINATED -> BluetoothHeadsetClientCall.CALL_STATE_TERMINATED;
            case HfpClientCall.State.UNKNOWN -> -1;
        };
    }

    @Test
    public void testCreateActiveCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HfpClientCall.State.ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ACTIVE,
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
                        /* call state= */ HfpClientCall.State.HELD,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.HELD,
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
                        /* call state= */ HfpClientCall.State.DIALING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.DIALING,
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
                        /* call state= */ HfpClientCall.State.ALERTING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ALERTING,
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
                        /* call state= */ HfpClientCall.State.INCOMING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.INCOMING,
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
                        /* call state= */ HfpClientCall.State.WAITING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.WAITING,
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
                        /* call state= */ HfpClientCall.State.HELD_BY_RESPONSE_AND_HOLD,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.HELD_BY_RESPONSE_AND_HOLD,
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
                        /* call state= */ HfpClientCall.State.TERMINATED,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.TERMINATED,
                TEST_NUMBER,
                false,
                false,
                false,
                call);
    }

    @Test
    public void testSetState() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HfpClientCall.State.ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setState(HfpClientCall.State.HELD);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.HELD,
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
                        /* call state= */ HfpClientCall.State.ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setNumber(TEST_NUMBER_2);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ACTIVE,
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
                        /* call state= */ HfpClientCall.State.ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiparty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setMultiparty(true);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.State.ACTIVE,
                TEST_NUMBER,
                true,
                true,
                false,
                call);
    }
}
