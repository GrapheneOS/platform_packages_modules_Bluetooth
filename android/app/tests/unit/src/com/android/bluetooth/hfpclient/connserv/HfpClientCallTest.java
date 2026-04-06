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

import static com.android.bluetooth.TestUtils.getRealDevice;
import static com.android.bluetooth.TestUtils.getTestDevice;

import static com.google.common.truth.Truth.assertThat;

import android.bluetooth.BluetoothDevice;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

/** Test cases for {@link HfpClientCall}. */
@RunWith(AndroidJUnit4.class)
public class HfpClientCallTest {
    private static final int TEST_ID = 0;
    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";

    private final BluetoothDevice mDevice = getTestDevice(32);

    private static void assertCall(
            BluetoothDevice device,
            int id,
            int state,
            String number,
            boolean isMultiParty,
            boolean isOutgoing,
            boolean isInBandRing,
            HfpClientCall call) {
        assertThat(call).isNotNull();
        assertThat(call.getDevice()).isEqualTo(device);
        assertThat(call.getId()).isEqualTo(id);
        assertThat(call.getUUID()).isNotNull();
        assertThat(call.getState()).isEqualTo(state);
        assertThat(call.getNumber()).isEqualTo(number);
        assertThat(call.isMultiParty()).isEqualTo(isMultiParty);
        assertThat(call.isOutgoing()).isEqualTo(isOutgoing);
        assertThat(call.getCreationElapsedMilli()).isGreaterThan(0);
        assertThat(call.isInBandRing()).isEqualTo(isInBandRing);
        assertThat(call.toString()).isNotNull();
    }

    @Test
    public void testCreateActiveCall() {
        HfpClientCall call =
                new HfpClientCall(
                        /* device= */ mDevice,
                        /* call id= */ TEST_ID,
                        /* call state= */ HfpClientCall.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ACTIVE,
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
                        /* call state= */ HfpClientCall.CALL_STATE_HELD,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_HELD,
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
                        /* call state= */ HfpClientCall.CALL_STATE_DIALING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_DIALING,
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
                        /* call state= */ HfpClientCall.CALL_STATE_ALERTING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ALERTING,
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
                        /* call state= */ HfpClientCall.CALL_STATE_INCOMING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_INCOMING,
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
                        /* call state= */ HfpClientCall.CALL_STATE_WAITING,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_WAITING,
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
                        /* call state= */ HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_HELD_BY_RESPONSE_AND_HOLD,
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
                        /* call state= */ HfpClientCall.CALL_STATE_TERMINATED,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ false,
                        /* inBandRing= */ false);
        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_TERMINATED,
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
                        /* call state= */ HfpClientCall.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setState(HfpClientCall.CALL_STATE_HELD);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_HELD,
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
                        /* call state= */ HfpClientCall.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setNumber(TEST_NUMBER_2);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ACTIVE,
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
                        /* call state= */ HfpClientCall.CALL_STATE_ACTIVE,
                        /* phone number= */ TEST_NUMBER,
                        /* multiParty= */ false,
                        /* outgoing= */ true,
                        /* inBandRing= */ false);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                false,
                true,
                false,
                call);

        call.setMultiParty(true);

        assertCall(
                mDevice,
                TEST_ID,
                HfpClientCall.CALL_STATE_ACTIVE,
                TEST_NUMBER,
                true,
                true,
                false,
                call);
    }
}
