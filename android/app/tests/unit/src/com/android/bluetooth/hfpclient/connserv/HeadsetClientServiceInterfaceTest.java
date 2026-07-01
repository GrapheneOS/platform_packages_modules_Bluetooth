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

import static org.mockito.Mockito.doReturn;

import android.bluetooth.BluetoothDevice;
import android.os.Bundle;

import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.call_audio.sink.ConferenceCall;
import com.android.bluetooth.call_audio.sink.DirectCall;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Test cases for {@link HeadsetClientServiceInterface}. */
@RunWith(BluetoothTestRunner.class)
public class HeadsetClientServiceInterfaceTest {
    @Rule public final StaticMockitoRule mMockitoRule = new StaticMockitoRule(AdapterService.class);

    @Mock private AdapterService mAdapterService;
    @Mock private HeadsetClientService mHeadsetClientService;
    @Mock private HeadsetClientStateMachine mHeadsetClientStateMachine;

    private static final String TEST_NUMBER = "000-111-2222";
    private static final String TEST_NUMBER_2 = "111-222-3333";
    private static final Bundle TEST_BUNDLE = new Bundle();

    static {
        TEST_BUNDLE.putInt("test_int", 0);
    }

    private final BluetoothDevice mDevice = getTestDevice(54);
    private HfpClientCall mTestCall;
    private HfpClientCall mTestCall2;
    private HfpClientConferenceCall mTestConference;

    private HeadsetClientServiceInterface mServiceInterface;

    @Before
    public void setUp() {
        mTestCall =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 0,
                        HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* number= */ TEST_NUMBER,
                        /* outgoing= */ false,
                        /* inBandRing= */ true,
                        mHeadsetClientStateMachine);
        mTestCall2 =
                new HfpClientCall(
                        mDevice,
                        /* id= */ 1,
                        HeadsetClientHalConstants.CALL_STATE_HELD,
                        /* number= */ TEST_NUMBER_2,
                        /* outgoing= */ false,
                        /* inBandRing= */ true,
                        mHeadsetClientStateMachine);
        mTestConference =
                new HfpClientConferenceCall(
                        mDevice,
                        /* id= */ -2,
                        HeadsetClientHalConstants.CALL_STATE_ACTIVE,
                        /* inBandRing= */ true,
                        mHeadsetClientStateMachine);
        mServiceInterface = new HeadsetClientServiceInterface();
    }

    private void makeHeadsetClientServiceAvailable() {
        ExtendedMockito.doReturn(mAdapterService)
                .when(() -> AdapterService.deprecatedGetAdapterService());
        doReturn(Optional.of(mHeadsetClientService))
                .when(mAdapterService)
                .getHeadsetClientService();
    }

    @Test
    public void testDial() {
        assertThat(mServiceInterface.dial(mDevice, TEST_NUMBER)).isNull();
        makeHeadsetClientServiceAvailable();

        doReturn(mTestCall).when(mHeadsetClientService).dial(mDevice, TEST_NUMBER);
        assertThat(mServiceInterface.dial(mDevice, TEST_NUMBER)).isEqualTo(mTestCall);
    }

    @Test
    public void testConference() {
        UUID uuid1 = mTestCall.getUuid();
        UUID uuid2 = mTestCall2.getUuid();
        assertThat(mServiceInterface.conference(mDevice, mTestCall, mTestCall2)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(true).when(mHeadsetClientService).conference(mDevice, uuid1, uuid2);
        assertThat(mServiceInterface.conference(mDevice, mTestCall, mTestCall2)).isTrue();
        doReturn(false).when(mHeadsetClientService).conference(mDevice, uuid1, uuid2);
        assertThat(mServiceInterface.conference(mDevice, mTestCall, mTestCall2)).isFalse();
    }

    @Test
    public void testGetCurrentAgFeatures() {
        Set<Integer> features = Set.of(HeadsetClientHalConstants.PEER_FEAT_3WAY);
        assertThat(mServiceInterface.getCurrentAgFeatures(mDevice)).isNull();
        makeHeadsetClientServiceAvailable();

        doReturn(features).when(mHeadsetClientService).getCurrentAgFeatures(mDevice);
        assertThat(mServiceInterface.getCurrentAgFeatures(mDevice)).isEqualTo(features);
    }

    @Test
    public void testGetCurrentAgEvents() {
        assertThat(mServiceInterface.getCurrentAgEvents(mDevice)).isNull();
        makeHeadsetClientServiceAvailable();

        doReturn(TEST_BUNDLE).when(mHeadsetClientService).getCurrentAgEvents(mDevice);
        assertThat(mServiceInterface.getCurrentAgEvents(mDevice)).isEqualTo(TEST_BUNDLE);
    }

    @Test
    public void testGetConnectedDevices() {
        List<BluetoothDevice> devices = List.of(mDevice);
        assertThat(mServiceInterface.getConnectedDevices()).isNull();
        makeHeadsetClientServiceAvailable();

        doReturn(devices).when(mHeadsetClientService).getConnectedDevices();
        assertThat(mServiceInterface.getConnectedDevices()).isEqualTo(devices);
    }

    @Test
    public void testGetCurrentCalls() {
        assertThat(mServiceInterface.getCurrentCalls(mDevice)).isEmpty();
        makeHeadsetClientServiceAvailable();

        List<HfpClientCall> calls = List.of(mTestCall);
        List<DirectCall> expected = new ArrayList<DirectCall>(calls);
        doReturn(calls).when(mHeadsetClientService).getCurrentCalls(mDevice);
        assertThat(mServiceInterface.getCurrentCalls(mDevice)).isEqualTo(expected);
    }

    @Test
    public void testGetCurrentConferenceCalls() {
        assertThat(mServiceInterface.getCurrentConferenceCalls(mDevice)).isEmpty();
        makeHeadsetClientServiceAvailable();

        List<HfpClientConferenceCall> conferences = List.of(mTestConference);
        List<ConferenceCall> expected = new ArrayList<ConferenceCall>(conferences);
        doReturn(conferences).when(mHeadsetClientService).getCurrentConferenceCalls(mDevice);
        assertThat(mServiceInterface.getCurrentConferenceCalls(mDevice)).isEqualTo(expected);
    }
}
