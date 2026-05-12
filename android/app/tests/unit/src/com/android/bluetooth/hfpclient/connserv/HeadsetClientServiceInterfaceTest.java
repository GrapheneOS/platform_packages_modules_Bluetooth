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
    private static final byte TEST_CODE = 0;
    private static final int TEST_CALL_INDEX = 0;
    private static final int TEST_FLAGS = 0;
    private static final Bundle TEST_BUNDLE = new Bundle();

    static {
        TEST_BUNDLE.putInt("test_int", 0);
    }

    private final BluetoothDevice mDevice = getTestDevice(54);
    private HfpClientCall mTestCall;
    private HfpClientCall mTestCall2;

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
    public void testMerge() {
        UUID uuid = mTestCall.getUuid();
        assertThat(mServiceInterface.merge(mDevice, mTestCall)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(true).when(mHeadsetClientService).merge(mDevice, uuid);
        assertThat(mServiceInterface.merge(mDevice, mTestCall)).isTrue();
        doReturn(false).when(mHeadsetClientService).merge(mDevice, uuid);
        assertThat(mServiceInterface.merge(mDevice, mTestCall)).isFalse();
    }

    @Test
    public void testEnterPrivateMode() {
        assertThat(mServiceInterface.enterPrivateMode(mDevice, TEST_CALL_INDEX)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).enterPrivateMode(mDevice, TEST_CALL_INDEX);
        assertThat(mServiceInterface.enterPrivateMode(mDevice, TEST_CALL_INDEX)).isFalse();
        doReturn(true).when(mHeadsetClientService).enterPrivateMode(mDevice, TEST_CALL_INDEX);
        assertThat(mServiceInterface.enterPrivateMode(mDevice, TEST_CALL_INDEX)).isTrue();
    }

    @Test
    public void testSendDTMF() {
        assertThat(mServiceInterface.sendDTMF(mDevice, TEST_CODE)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).sendDTMF(mDevice, TEST_CODE);
        assertThat(mServiceInterface.sendDTMF(mDevice, TEST_CODE)).isFalse();
        doReturn(true).when(mHeadsetClientService).sendDTMF(mDevice, TEST_CODE);
        assertThat(mServiceInterface.sendDTMF(mDevice, TEST_CODE)).isTrue();
    }

    @Test
    public void testTerminateCall() {
        assertThat(mServiceInterface.terminateCall(mDevice, mTestCall)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(true).when(mHeadsetClientService).terminateCall(mDevice, mTestCall.getUuid());
        assertThat(mServiceInterface.terminateCall(mDevice, mTestCall)).isTrue();
        doReturn(false).when(mHeadsetClientService).terminateCall(mDevice, mTestCall.getUuid());
        assertThat(mServiceInterface.terminateCall(mDevice, mTestCall)).isFalse();
    }

    @Test
    public void testHoldCall() {
        assertThat(mServiceInterface.holdCall(mDevice)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).holdCall(mDevice);
        assertThat(mServiceInterface.holdCall(mDevice)).isFalse();
        doReturn(true).when(mHeadsetClientService).holdCall(mDevice);
        assertThat(mServiceInterface.holdCall(mDevice)).isTrue();
    }

    @Test
    public void testAcceptCall() {
        assertThat(mServiceInterface.acceptCall(mDevice, TEST_FLAGS)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).acceptCall(mDevice, TEST_FLAGS);
        assertThat(mServiceInterface.acceptCall(mDevice, TEST_CODE)).isFalse();
        doReturn(true).when(mHeadsetClientService).acceptCall(mDevice, TEST_FLAGS);
        assertThat(mServiceInterface.acceptCall(mDevice, TEST_CODE)).isTrue();
    }

    @Test
    public void testRejectCall() {
        assertThat(mServiceInterface.rejectCall(mDevice)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).rejectCall(mDevice);
        assertThat(mServiceInterface.rejectCall(mDevice)).isFalse();
        doReturn(true).when(mHeadsetClientService).rejectCall(mDevice);
        assertThat(mServiceInterface.rejectCall(mDevice)).isTrue();
    }

    @Test
    public void testConnectAudio() {
        assertThat(mServiceInterface.connectAudio(mDevice)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).connectAudio(mDevice);
        assertThat(mServiceInterface.connectAudio(mDevice)).isFalse();
        doReturn(true).when(mHeadsetClientService).connectAudio(mDevice);
        assertThat(mServiceInterface.connectAudio(mDevice)).isTrue();
    }

    @Test
    public void testDisconnectAudio() {
        assertThat(mServiceInterface.disconnectAudio(mDevice)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(false).when(mHeadsetClientService).disconnectAudio(mDevice);
        assertThat(mServiceInterface.disconnectAudio(mDevice)).isFalse();
        doReturn(true).when(mHeadsetClientService).disconnectAudio(mDevice);
        assertThat(mServiceInterface.disconnectAudio(mDevice)).isTrue();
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
    public void testHasHfpClientEcc() {
        Set<Integer> features = Set.of(HeadsetClientHalConstants.PEER_FEAT_3WAY);
        assertThat(mServiceInterface.hasHfpClientEcc(mDevice)).isFalse();
        makeHeadsetClientServiceAvailable();

        doReturn(features).when(mHeadsetClientService).getCurrentAgFeatures(mDevice);
        assertThat(mServiceInterface.hasHfpClientEcc(mDevice)).isFalse();

        Set<Integer> featuresWithEcc = Set.of(HeadsetClientHalConstants.PEER_FEAT_ECC);
        doReturn(featuresWithEcc).when(mHeadsetClientService).getCurrentAgFeatures(mDevice);
        assertThat(mServiceInterface.hasHfpClientEcc(mDevice)).isTrue();
    }
}
