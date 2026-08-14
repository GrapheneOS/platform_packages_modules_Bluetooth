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

package com.android.bluetooth.btservice;

import static android.bluetooth.BluetoothDevice.BOND_BONDED;
import static android.bluetooth.BluetoothDevice.BOND_BONDING;
import static android.bluetooth.BluetoothDevice.BOND_NONE;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN;
import static android.platform.test.flag.junit.DeviceFlagsValueProvider.createCheckFlagsRule;

import static androidx.test.espresso.intent.matcher.IntentMatchers.hasAction;
import static androidx.test.espresso.intent.matcher.IntentMatchers.hasExtra;
import static androidx.test.espresso.intent.matcher.IntentMatchers.hasExtraWithKey;

import static com.android.bluetooth.TestUtils.getRealDevice;
import static com.android.bluetooth.TestUtils.mockGetBluetoothManager;
import static com.android.bluetooth.TestUtils.mockGetSystemService;
import static com.android.bluetooth.TestUtils.mockProfiles;

import static com.google.common.truth.Truth.assertThat;

import static org.hamcrest.core.IsNot.not;
import static org.junit.Assume.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothClass;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BondStatus;
import android.companion.CompanionDeviceManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.os.UserHandle;
import android.os.UserManager;
import android.platform.test.annotations.DisableFlags;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.annotations.RequiresFlagsDisabled;
import android.platform.test.annotations.RequiresFlagsEnabled;
import android.platform.test.flag.junit.CheckFlagsRule;
import android.platform.test.flag.junit.SetFlagsRule;

import androidx.test.filters.MediumTest;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.BluetoothDeviceEventLogger;
import com.android.bluetooth.TestLooper;
import com.android.bluetooth.TestUtils;
import com.android.bluetooth.Util;
import com.android.bluetooth.a2dp.A2dpService;
import com.android.bluetooth.a2dpsink.A2dpSinkService;
import com.android.bluetooth.csip.CsipSetCoordinatorService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hap.HapClientService;
import com.android.bluetooth.hfp.HeadsetService;
import com.android.bluetooth.hfpclient.HeadsetClientService;
import com.android.bluetooth.hid.HidHostService;
import com.android.bluetooth.le_audio.LeAudioService;
import com.android.bluetooth.pbapclient.PbapClientService;
import com.android.bluetooth.vc.VolumeControlService;
import com.android.modules.utils.build.SdkLevel;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.FlagsWrapper;
import com.android.tests.bluetooth.MockitoRule;

import org.hamcrest.Matcher;
import org.hamcrest.core.AllOf;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.hamcrest.MockitoHamcrest;

import platform.test.runner.parameterized.Parameters;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Test cases for {@link BondStateMachine}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class BondStateMachineTest {
    @Rule public final SetFlagsRule mSetFlagsRule;
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();
    @Rule public final CheckFlagsRule mCheckFlagsRule = createCheckFlagsRule();

    @Mock private AdapterService mAdapterService;
    @Mock private AdapterNativeInterface mNativeInterface;
    @Mock private PackageManager mPackageManager;
    @Mock private UserHandle mUser;

    @Mock HidHostService mHidHostService;
    @Mock A2dpService mA2dpService;
    @Mock HeadsetService mHeadsetService;
    @Mock HeadsetClientService mHeadsetClientService;
    @Mock A2dpSinkService mA2dpSinkService;
    @Mock PbapClientService mPbapClientService;
    @Mock LeAudioService mLeAudioService;
    @Mock CsipSetCoordinatorService mCsipSetCoordinatorService;
    @Mock VolumeControlService mVolumeControlService;
    @Mock HapClientService mHapClientService;
    @Mock BluetoothDeviceEventLogger mMockBondingLogger;

    private static final int TEST_BOND_REASON = BluetoothDevice.BOND_SUCCESS;
    private static final byte[] TEST_BT_ADDR_BYTES = {00, 11, 22, 33, 44, 55};
    private static final byte[] TEST_BT_ADDR_BYTES_2 = {00, 11, 22, 33, 44, 66};
    private static final int[] DEVICE_TYPES = {
        BluetoothDevice.DEVICE_TYPE_CLASSIC,
        BluetoothDevice.DEVICE_TYPE_DUAL,
        BluetoothDevice.DEVICE_TYPE_LE
    };
    private static final ParcelUuid[] TEST_UUIDS = {
        ParcelUuid.fromString("0000111E-0000-1000-8000-00805F9B34FB")
    };

    private AdapterProperties mAdapterProperties;
    private BluetoothDevice mDevice;
    private RemoteDevices mRemoteDevices;
    private BondStateMachine mStateMachine;
    private TestLooper mLooper;
    private DeviceProperties mDeviceProperties;
    private InOrder mInOrder;

    @Parameters(name = "{0}")
    public static List<FlagsWrapper> getParams() {
        return FlagsWrapper.progressionOf();
    }

    public BondStateMachineTest(FlagsWrapper flags) {
        mSetFlagsRule = new SetFlagsRule(flags.getFlags());
    }

    @Before
    public void setUp() throws Exception {
        mLooper = new TestLooper();
        mInOrder = inOrder(mAdapterService);

        doReturn(mNativeInterface).when(mAdapterService).getNative();
        doReturn(mPackageManager).when(mAdapterService).getPackageManager();

        mockGetBluetoothManager(mAdapterService);
        mockGetSystemService(mAdapterService, CompanionDeviceManager.class);
        var userManager = mockGetSystemService(mAdapterService, UserManager.class);
        doReturn(List.of(mUser)).when(userManager).getUserProfiles();

        doReturn(mMockBondingLogger).when(mAdapterService).getBondingLogger();

        mRemoteDevices = new RemoteDevices(mAdapterService, mLooper.getLooper());

        var context = InstrumentationRegistry.getInstrumentation().getContext();
        doReturn(context.getResources()).when(mAdapterService).getResources();
        mAdapterProperties =
                new AdapterProperties(mAdapterService, mRemoteDevices, mLooper.getLooper());
        mAdapterProperties.init();
        mStateMachine =
                new BondStateMachine(
                        mAdapterService, mLooper.getLooper(), mAdapterProperties, mRemoteDevices);
    }

    @SafeVarargs
    private void verifyIntentSent(Matcher<Intent>... matchers) {
        mInOrder.verify(mAdapterService)
                .sendBroadcastAsUser(
                        MockitoHamcrest.argThat(AllOf.allOf(matchers)),
                        eq(mUser),
                        anyString(),
                        any(Bundle.class));
    }

    @Test
    public void testCreateBondAfterRemoveBond() {
        // Set up two devices already bonded.
        DeviceProperties deviceProperties1, deviceProperties2;
        deviceProperties1 = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        deviceProperties2 = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES_2);
        BluetoothDevice device1, device2;
        device1 = mRemoteDevices.getDevice(TEST_BT_ADDR_BYTES);
        device2 = mRemoteDevices.getDevice(TEST_BT_ADDR_BYTES_2);
        deviceProperties1.setBondState(BOND_BONDED);
        deviceProperties2.setBondState(BOND_BONDED);

        mockProfiles(mAdapterService, mA2dpService);
        doReturn(AbstractionLayer.BT_STATUS_SUCCESS).when(mNativeInterface).removeBond(any());
        doReturn(true).when(mNativeInterface).createBond(any(), anyInt());

        // The removeBond() request for a bonded device should invoke the removeBondNative() call.
        sendAndDispatchMessage(BondStateMachine.MESSAGE_REMOVE_BOND, device1);
        sendAndDispatchMessage(BondStateMachine.MESSAGE_REMOVE_BOND, device2);

        verify(mNativeInterface).removeBond(eq(device1));
        verify(mNativeInterface).removeBond(eq(device2));

        mStateMachine.bondStateChangeCallback(
                AbstractionLayer.BT_STATUS_SUCCESS,
                TEST_BT_ADDR_BYTES,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                0);
        syncHandler(BondStateMachine.MESSAGE_BOND_STATE_CHANGE);
        mStateMachine.bondStateChangeCallback(
                AbstractionLayer.BT_STATUS_SUCCESS,
                TEST_BT_ADDR_BYTES_2,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                0);
        syncHandler(BondStateMachine.MESSAGE_BOND_STATE_CHANGE);

        // Try to pair these two devices again, createBondNative() should be invoked.
        sendAndDispatchMessage(BondStateMachine.MESSAGE_CREATE_BOND, device1);
        sendAndDispatchMessage(BondStateMachine.MESSAGE_CREATE_BOND, device2);

        verify(mNativeInterface).createBond(eq(device1), anyInt());
        verify(mNativeInterface).createBond(eq(device2), anyInt());
    }

    @Test
    public void testCreateBondWithLeDevice() {
        mStateMachine.mDevicesWaitingForUuids.clear();

        BluetoothDevice device1 =
                getRealDevice(
                        Util.getAddressStringFromByte(TEST_BT_ADDR_BYTES),
                        BluetoothDevice.ADDRESS_TYPE_PUBLIC);
        BluetoothDevice device2 =
                getRealDevice(
                        Util.getAddressStringFromByte(TEST_BT_ADDR_BYTES_2),
                        BluetoothDevice.ADDRESS_TYPE_RANDOM);

        // The createBond() request for two devices with different address types.
        sendAndDispatchMessage(BondStateMachine.MESSAGE_CREATE_BOND, device1);
        sendAndDispatchMessage(BondStateMachine.MESSAGE_CREATE_BOND, device2);

        verify(mNativeInterface).createBond(eq(device1), anyInt());
        verify(mNativeInterface).createBond(eq(device2), anyInt());
    }

    @Test
    @DisableFlags(Flags.FLAG_PAIRING_DECOUPLED)
    public void testUuidUpdateWithPendingDevice() {
        mRemoteDevices.reset();
        mStateMachine.mDevicesWaitingForUuids.clear();

        DeviceProperties pendingDeviceProperties =
                mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES_2);
        BluetoothDevice pendingDevice = pendingDeviceProperties.getDevice();
        assertThat(pendingDevice).isNotNull();
        mStateMachine.handleBondStateChanged(
                pendingDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        DeviceProperties testDeviceProperties =
                mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        testDeviceProperties.setUuidsBrEdr(TEST_UUIDS);
        BluetoothDevice testDevice = testDeviceProperties.getDevice();
        assertThat(testDevice).isNotNull();

        sendAndDispatchMessage(
                BondStateMachine.MESSAGE_BOND_STATE_CHANGE,
                BOND_BONDING,
                AbstractionLayer.BT_STATUS_RMT_DEV_DOWN,
                testDevice);

        pendingDeviceProperties.setUuidsBrEdr(TEST_UUIDS);
        syncHandler(BondStateMachine.MESSAGE_BOND_STATE_CHANGE); // message was deferred

        sendAndDispatchMessage(BondStateMachine.MESSAGE_UUID_UPDATE, pendingDevice);
        sendAndDispatchMessage(
                BondStateMachine.MESSAGE_BOND_STATE_CHANGE,
                BOND_BONDED,
                AbstractionLayer.BT_STATUS_SUCCESS,
                testDevice);

        syncHandler(BondStateMachine.MESSAGE_UUID_UPDATE); // message was deferred

        assertThat(mLooper.nextMessage()).isNull();
        assertThat(mStateMachine.mDevicesWaitingForUuids).isEmpty();
    }

    private void resetRemoteDevice(int deviceType) {
        // Reset mRemoteDevices for the test.
        mRemoteDevices.reset();
        mDeviceProperties = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        mDevice = mDeviceProperties.getDevice();
        assertThat(mDevice).isNotNull();
        mDeviceProperties.setDeviceType(deviceType);
        mStateMachine.mDevicesWaitingForUuids.clear();
    }

    @Test
    public void testSendIntent() {
        int badBondState = 42;

        // Uuid not available, mPendingBondedDevice is empty.
        testSendIntentNoPendingDevice(
                BOND_NONE, BOND_NONE, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);

        testSendIntentNoPendingDevice(
                BOND_NONE, BOND_BONDING, false, BOND_BONDING, true, BOND_NONE, BOND_BONDING, false);
        testSendIntentNoPendingDevice(
                BOND_NONE, BOND_BONDED, false, BOND_BONDED, true, BOND_NONE, BOND_BONDING, true);
        testSendIntentNoPendingDevice(
                BOND_NONE, badBondState, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDING, BOND_NONE, false, BOND_NONE, true, BOND_BONDING, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDING,
                BOND_BONDING,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentNoPendingDevice(
                BOND_BONDING, BOND_BONDED, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, true);
        testSendIntentNoPendingDevice(
                BOND_BONDING,
                badBondState,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, BOND_NONE, false, BOND_NONE, true, BOND_BONDED, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDED,
                BOND_BONDING,
                false,
                BOND_BONDING,
                true,
                BOND_BONDED,
                BOND_BONDING,
                false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, BOND_BONDED, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, badBondState, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);

        testSendIntentNoPendingDevice(
                BOND_NONE, BOND_NONE, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_NONE, BOND_BONDING, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_NONE, BOND_BONDED, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_NONE, badBondState, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDING, BOND_NONE, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDING, BOND_BONDING, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDING, BOND_BONDED, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDING, badBondState, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, BOND_NONE, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, BOND_BONDING, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, BOND_BONDED, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDevice(
                BOND_BONDED, badBondState, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);

        // Uuid not available, mPendingBondedDevice contains a remote device.
        testSendIntentPendingDevice(
                BOND_NONE, BOND_NONE, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, BOND_BONDING, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, BOND_BONDED, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, badBondState, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING, BOND_NONE, false, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING,
                BOND_BONDING,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentPendingDevice(
                BOND_BONDING, BOND_BONDED, false, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING,
                badBondState,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentPendingDevice(
                BOND_BONDED, BOND_NONE, false, BOND_NONE, true, BOND_BONDING, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDED, BOND_BONDING, false, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDED, BOND_BONDED, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, true);
        testSendIntentPendingDevice(
                BOND_BONDED, badBondState, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, BOND_NONE, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, BOND_BONDING, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, BOND_BONDED, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_NONE, badBondState, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING, BOND_NONE, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING, BOND_BONDING, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING, BOND_BONDED, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDING, badBondState, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDevice(
                BOND_BONDED,
                BOND_BONDED,
                true,
                BOND_BONDED,
                true,
                BOND_BONDING,
                BOND_BONDED,
                false);

        // Uuid available, mPendingBondedDevice is empty.
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, BOND_NONE, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDING, false, BOND_BONDING, true, BOND_NONE, BOND_BONDING, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDED, false, BOND_BONDED, true, BOND_NONE, BOND_BONDED, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, badBondState, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING, BOND_NONE, false, BOND_NONE, true, BOND_BONDING, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING,
                BOND_BONDING,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING,
                BOND_BONDED,
                false,
                BOND_BONDED,
                true,
                BOND_BONDING,
                BOND_BONDED,
                false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING,
                badBondState,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, BOND_NONE, false, BOND_NONE, true, BOND_BONDED, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED,
                BOND_BONDING,
                false,
                BOND_BONDING,
                true,
                BOND_BONDED,
                BOND_BONDING,
                false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, BOND_BONDED, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, badBondState, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);

        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, BOND_NONE, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDING, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDED, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_NONE, badBondState, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING, BOND_NONE, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING, BOND_BONDING, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING, BOND_BONDED, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDING, badBondState, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, BOND_NONE, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, BOND_BONDING, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, BOND_BONDED, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);
        testSendIntentNoPendingDeviceWithUuid(
                BOND_BONDED, badBondState, true, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);

        // Uuid available, mPendingBondedDevice contains a remote device.
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, BOND_NONE, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDING, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDED, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, badBondState, false, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING, BOND_NONE, false, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING,
                BOND_BONDING,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING, BOND_BONDED, false, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING,
                badBondState,
                false,
                BOND_BONDING,
                false,
                BOND_NONE,
                BOND_NONE,
                false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDED, BOND_NONE, false, BOND_NONE, true, BOND_BONDING, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDED, BOND_BONDING, false, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDED,
                BOND_BONDED,
                false,
                BOND_BONDED,
                true,
                BOND_BONDING,
                BOND_BONDED,
                false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDED, badBondState, false, BOND_BONDED, false, BOND_NONE, BOND_NONE, false);

        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, BOND_NONE, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDING, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, BOND_BONDED, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_NONE, badBondState, true, BOND_NONE, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING, BOND_NONE, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING, BOND_BONDING, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING, BOND_BONDED, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDING, badBondState, true, BOND_BONDING, false, BOND_NONE, BOND_NONE, false);
        testSendIntentPendingDeviceWithUuid(
                BOND_BONDED,
                BOND_BONDED,
                true,
                BOND_BONDED,
                true,
                BOND_BONDING,
                BOND_BONDED,
                false);
    }

    @Test
    public void handleBondStateChanged_fromBondingToNone_resetsKeyMissingCount() {
        // Set up a device and set its initial state to BONDING
        mDeviceProperties = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        mDevice = mDeviceProperties.getDevice();
        mDeviceProperties.setBondState(BOND_BONDING);

        // Trigger the state change from BONDING to NONE
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0, // pairingAlgorithm
                0, // pairingVariant
                AbstractionLayer.BT_PAIRING_INITIATOR_APP, // pairingInitiator
                TEST_BOND_REASON,
                0); // hciReason

        // Verify that the key missing count is reset. This is crucial for scenarios like
        // autonomous repair, where a failed pairing attempt (BONDING -> NONE) should clear
        // the bond-loss state.
        verify(mAdapterService).updateKeyMissingCount(eq(mDevice), eq(false));
    }

    @Test
    @EnableFlags(Flags.FLAG_PAIRING_DECOUPLED)
    public void
            handleBondStateChanged_fromBondingToNone_pairingDecoupledEnabled_resetsBondLostCount() {
        // Set up a device and set its initial state to BONDING
        mDeviceProperties = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        mDevice = mDeviceProperties.getDevice();
        mDeviceProperties.setBondState(BOND_BONDING);

        // Trigger the state change from BONDING to NONE
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0, // pairingAlgorithm
                0, // pairingVariant
                AbstractionLayer.BT_PAIRING_INITIATOR_APP, // pairingInitiator
                TEST_BOND_REASON,
                0); // hciReason

        // Verify that the key missing count is reset.
        verify(mAdapterService).updateKeyMissingCount(eq(mDevice), eq(false));
    }

    @Test
    @EnableFlags(Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT)
    @DisableFlags(Flags.FLAG_PAIRING_DECOUPLED)
    public void
            handleBondStateChanged_fromBondingToNone_withTransportBonded_resetsKeyMissingCount() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_BONDING);

        // Simulate the device being bonded on LE transport
        mDeviceProperties.setBondStatus(
                BluetoothDevice.TRANSPORT_LE,
                BluetoothDevice.PAIRING_ALGORITHM_SC,
                BluetoothDevice.PAIRING_VARIANT_CONSENT);

        // Trigger the state change from BONDING to NONE on BREDR
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0, // pairingAlgorithm
                0, // pairingVariant
                AbstractionLayer.BT_PAIRING_INITIATOR_APP, // pairingInitiator
                TEST_BOND_REASON,
                0); // hciReason

        // Verify that the key missing count is reset even if the device is bonded on
        // another transport.
        // This is crucial for scenarios like autonomous repair where a failed pairing attempt
        // (BONDING -> NONE) should clear the bond-loss state for both transports.
        verify(mAdapterService).updateKeyMissingCount(eq(mDevice), eq(false));
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT, Flags.FLAG_PAIRING_DECOUPLED})
    public void handleBondStateChanged_withTransportBonded_flagsEnabled_resetBondLostCount() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_BONDING);

        // Simulate the device being bonded on LE transport
        mDeviceProperties.setBondStatus(
                BluetoothDevice.TRANSPORT_LE,
                BluetoothDevice.PAIRING_ALGORITHM_SC,
                BluetoothDevice.PAIRING_VARIANT_CONSENT);

        // Trigger the state change from BONDING to NONE on BREDR
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0, // pairingAlgorithm
                0, // pairingVariant
                AbstractionLayer.BT_PAIRING_INITIATOR_APP, // pairingInitiator
                TEST_BOND_REASON,
                0); // hciReason

        // Verify that the key missing count is reset even if the device is bonded on
        // another transport.
        verify(mAdapterService).updateKeyMissingCount(eq(mDevice), eq(false));
    }

    @Test
    public void clearProfilePriority() {
        var profileManager =
                mockProfiles(
                        mAdapterService,
                        mA2dpService,
                        mA2dpSinkService,
                        mCsipSetCoordinatorService,
                        mHeadsetClientService,
                        mHidHostService,
                        mLeAudioService,
                        mVolumeControlService);
        // Random profile intentionally left out to test empty case
        doReturn(Optional.empty()).when(profileManager).getHeadset();
        // Random profile intentionally left out to test empty case
        doReturn(Optional.empty()).when(profileManager).getPbapClient();
        // Random profile intentionally left out to test empty case
        doReturn(Optional.empty()).when(profileManager).getHapClient();

        mStateMachine.clearPermissionsAndPolicies(mDevice, BluetoothDevice.TRANSPORT_AUTO);

        verify(mHidHostService).setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mA2dpService).setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mHeadsetClientService)
                .setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mA2dpSinkService).setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mLeAudioService).setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mCsipSetCoordinatorService)
                .setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mVolumeControlService)
                .setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));

        verify(mHeadsetService, never()).setConnectionPolicy(any(), anyInt());
        verify(mPbapClientService, never()).setConnectionPolicy(any(), anyInt());
        verify(mHapClientService, never()).setConnectionPolicy(any(), anyInt());
    }

    private void testSendIntentCase(
            int oldState,
            int newState,
            boolean uuidUpdate,
            int expectedNewState,
            boolean shouldBroadcast,
            int broadcastOldState,
            int broadcastNewState,
            boolean shouldDelayMessageExist,
            ParcelUuid[] uuids) {
        // Setup old state before start test.
        mDeviceProperties.setBondStateForTesting(oldState);
        if (uuids != null) {
            // Add dummy UUID for the device.
            mDeviceProperties.setUuidsBrEdr(uuids);
        }

        try {
            if (uuidUpdate) {
                mStateMachine.handlePendingUuids(mDevice);
            } else {
                mStateMachine.handleBondStateChanged(
                        mDevice,
                        BluetoothDevice.TRANSPORT_BREDR,
                        newState,
                        0,
                        0,
                        AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                        TEST_BOND_REASON,
                        0);
            }
        } catch (IllegalArgumentException e) {
            // Do nothing.
        }

        // Properties are removed when bond is removed
        if (newState != BluetoothDevice.BOND_NONE) {
            assertThat(mDeviceProperties.getBondState()).isEqualTo(expectedNewState);
        }

        // Check for bond state Intent status.
        if (shouldBroadcast) {
            List<Matcher<Intent>> matchers = new ArrayList<>();
            matchers.add(hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED));
            matchers.add(hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice));
            matchers.add(hasExtra(BluetoothDevice.EXTRA_BOND_STATE, broadcastNewState));
            matchers.add(hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, broadcastOldState));

            if (broadcastNewState == BluetoothDevice.BOND_NONE) {
                matchers.add(hasExtra(BluetoothDevice.EXTRA_UNBOND_REASON, TEST_BOND_REASON));
            }

            if (Flags.manageBondsByTransport()) {
                int expectedTransport =
                        uuidUpdate
                                ? BluetoothDevice.TRANSPORT_AUTO
                                : BluetoothDevice.TRANSPORT_BREDR;
                matchers.add(hasExtra(BluetoothDevice.EXTRA_TRANSPORT, expectedTransport));
            } else {
                matchers.add(not(hasExtraWithKey(BluetoothDevice.EXTRA_TRANSPORT)));
            }

            verifyIntentSent(matchers.toArray(new Matcher[0]));
        } else {
            mInOrder.verify(mAdapterService, never())
                    .sendBroadcastAsUser(any(Intent.class), any(), anyString(), any(Bundle.class));
        }

        if (shouldDelayMessageExist) {
            assertThat(mStateMachine.hasMessage(mStateMachine.MESSAGE_SERVICE_DISCOVERY_TIMEOUT))
                    .isTrue();
            mStateMachine.removeMessage(mStateMachine.MESSAGE_SERVICE_DISCOVERY_TIMEOUT);
        } else {
            assertThat(mStateMachine.hasMessage(mStateMachine.MESSAGE_SERVICE_DISCOVERY_TIMEOUT))
                    .isFalse();
        }
    }

    private void testSendIntentForAllDeviceTypes(
            int oldState,
            int newState,
            boolean uuidUpdate,
            int expectedNewState,
            boolean shouldBroadcast,
            int broadcastOldState,
            int broadcastNewState,
            boolean shouldDelayMessageExist,
            BluetoothDevice pendingBondedDevice,
            ParcelUuid[] uuids) {
        for (int deviceType : DEVICE_TYPES) {
            resetRemoteDevice(deviceType);
            if (deviceType == BluetoothDevice.DEVICE_TYPE_LE) {
                // Add audio support to validate tests.
                mDeviceProperties.setBluetoothClass(BluetoothClass.Service.LE_AUDIO);
            }
            if (pendingBondedDevice != null) {
                mStateMachine.mDevicesWaitingForUuids.add(mDevice);
            }
            testSendIntentCase(
                    oldState,
                    newState,
                    uuidUpdate,
                    expectedNewState,
                    shouldBroadcast,
                    broadcastOldState,
                    broadcastNewState,
                    shouldDelayMessageExist,
                    uuids);
        }
    }

    private void testSendIntentNoPendingDeviceWithUuid(
            int oldState,
            int newState,
            boolean uuidUpdate,
            int expectedNewState,
            boolean shouldBroadcast,
            int broadcastOldState,
            int broadcastNewState,
            boolean shouldDelayMessageExist) {
        testSendIntentForAllDeviceTypes(
                oldState,
                newState,
                uuidUpdate,
                expectedNewState,
                shouldBroadcast,
                broadcastOldState,
                broadcastNewState,
                shouldDelayMessageExist,
                null,
                TEST_UUIDS);
    }

    private void testSendIntentPendingDeviceWithUuid(
            int oldState,
            int newState,
            boolean uuidUpdate,
            int expectedNewState,
            boolean shouldBroadcast,
            int broadcastOldState,
            int broadcastNewState,
            boolean shouldDelayMessageExist) {
        testSendIntentForAllDeviceTypes(
                oldState,
                newState,
                uuidUpdate,
                expectedNewState,
                shouldBroadcast,
                broadcastOldState,
                broadcastNewState,
                shouldDelayMessageExist,
                mDevice,
                TEST_UUIDS);
    }

    private void testSendIntentPendingDevice(
            int oldState,
            int newState,
            boolean uuidUpdate,
            int expectedNewState,
            boolean shouldBroadcast,
            int broadcastOldState,
            int broadcastNewState,
            boolean shouldDelayMessageExist) {
        testSendIntentForAllDeviceTypes(
                oldState,
                newState,
                uuidUpdate,
                expectedNewState,
                shouldBroadcast,
                broadcastOldState,
                broadcastNewState,
                shouldDelayMessageExist,
                mDevice,
                null);
    }

    private void testSendIntentNoPendingDevice(
            int oldState,
            int newState,
            boolean uuidUpdate,
            int expectedNewState,
            boolean shouldBroadcast,
            int broadcastOldState,
            int broadcastNewState,
            boolean shouldDelayMessageExist) {
        testSendIntentForAllDeviceTypes(
                oldState,
                newState,
                uuidUpdate,
                expectedNewState,
                shouldBroadcast,
                broadcastOldState,
                broadcastNewState,
                shouldDelayMessageExist,
                null,
                null);
    }

    private void syncHandler(int what) {
        TestUtils.syncHandler(mLooper, what);
    }

    private void sendAndDispatchMessage(int what, Object obj) {
        sendAndDispatchMessage(what, 0, 0, obj);
    }

    private void sendAndDispatchMessage(int what, int arg1, int arg2, Object obj) {
        mStateMachine.sendMessage(what, arg1, arg2, obj);
        syncHandler(what);
    }

    @Test
    @EnableFlags(Flags.FLAG_REMOVE_BOND_IN_IDLE_STATE)
    public void testRemoveBondInIdleState_concurrentRequests() {
        // Set up two devices that are bonded
        DeviceProperties deviceProperties1 = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        BluetoothDevice device1 = mRemoteDevices.getDevice(TEST_BT_ADDR_BYTES);
        deviceProperties1.setBondState(BOND_BONDED);

        DeviceProperties deviceProperties2 =
                mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES_2);
        BluetoothDevice device2 = mRemoteDevices.getDevice(TEST_BT_ADDR_BYTES_2);
        deviceProperties2.setBondState(BOND_BONDED);

        mockProfiles(mAdapterService, mA2dpService);
        doReturn(AbstractionLayer.BT_STATUS_SUCCESS).when(mNativeInterface).removeBond(any());

        // Send remove bond message for device 1
        sendAndDispatchMessage(BondStateMachine.MESSAGE_REMOVE_BOND, device1);

        // Verify native removeBond called for device 1
        verify(mNativeInterface).removeBond(eq(device1));

        // Verify we are still in StateIdle
        assertThat(mStateMachine.getCurrentState().getName()).isEqualTo("StateIdle");

        // Send remove bond message for device 2 BEFORE callback for device 1
        sendAndDispatchMessage(BondStateMachine.MESSAGE_REMOVE_BOND, device2);

        // Verify native removeBond called for device 2
        verify(mNativeInterface).removeBond(eq(device2));
        assertThat(mStateMachine.getCurrentState().getName()).isEqualTo("StateIdle");

        // Now simulate callbacks
        // Callback for device 1
        mStateMachine.bondStateChangeCallback(
                AbstractionLayer.BT_STATUS_SUCCESS,
                TEST_BT_ADDR_BYTES,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                0);
        syncHandler(BondStateMachine.MESSAGE_BOND_STATE_CHANGE);

        // Callback for device 2
        mStateMachine.bondStateChangeCallback(
                AbstractionLayer.BT_STATUS_SUCCESS,
                TEST_BT_ADDR_BYTES_2,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                0);
        syncHandler(BondStateMachine.MESSAGE_BOND_STATE_CHANGE);

        // Verify state remains idle
        assertThat(mStateMachine.getCurrentState().getName()).isEqualTo("StateIdle");
        assertThat(mRemoteDevices.getBondState(device1)).isEqualTo(BOND_NONE);
        assertThat(mRemoteDevices.getBondState(device2)).isEqualTo(BOND_NONE);
    }

    @Test
    @EnableFlags(Flags.FLAG_REMOVE_BOND_IN_IDLE_STATE)
    public void testBondStateChangeInIdleState_clearsPermissionsAndSetsReason() {
        // Set up a device that is bonded
        DeviceProperties deviceProperties = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        BluetoothDevice device = mRemoteDevices.getDevice(TEST_BT_ADDR_BYTES);
        deviceProperties.setBondState(BOND_BONDED);

        // Mock profile services to be present
        mockProfiles(
                mAdapterService,
                mA2dpService,
                mA2dpSinkService,
                mCsipSetCoordinatorService,
                mHapClientService,
                mHeadsetService,
                mHeadsetClientService,
                mHidHostService,
                mLeAudioService,
                mPbapClientService,
                mVolumeControlService);

        // Simulate native callback for bond removal success
        mStateMachine.bondStateChangeCallback(
                AbstractionLayer.BT_STATUS_SUCCESS,
                TEST_BT_ADDR_BYTES,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                0);
        syncHandler(BondStateMachine.MESSAGE_BOND_STATE_CHANGE);

        // Verify permissions are cleared
        verify(mAdapterService)
                .setPhonebookAccessPermission(eq(device), eq(BluetoothDevice.ACCESS_UNKNOWN));
        verify(mAdapterService)
                .setMessageAccessPermission(eq(device), eq(BluetoothDevice.ACCESS_UNKNOWN));
        verify(mAdapterService)
                .setSimAccessPermission(eq(device), eq(BluetoothDevice.ACCESS_UNKNOWN));

        // Verify profile policies are cleared
        verify(mHidHostService).setConnectionPolicy(eq(device), eq(CONNECTION_POLICY_UNKNOWN));
        verify(mA2dpService).setConnectionPolicy(eq(device), eq(CONNECTION_POLICY_UNKNOWN));

        List<Matcher<Intent>> matchers = new ArrayList<>();
        matchers.add(hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED));
        matchers.add(hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_NONE));
        matchers.add(
                hasExtra(
                        BluetoothDevice.EXTRA_UNBOND_REASON,
                        BluetoothDevice.UNBOND_REASON_REMOVED));

        if (Flags.manageBondsByTransport()) {
            matchers.add(
                    hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_BREDR));
        } else {
            matchers.add(not(hasExtraWithKey(BluetoothDevice.EXTRA_TRANSPORT)));
        }

        verifyIntentSent(matchers.toArray(new Matcher[0]));
    }

    @Test
    @EnableFlags(Flags.FLAG_REMOVE_BOND_IN_IDLE_STATE)
    public void testDuplicateRemoveBondRequests_doesNotBlockCreateBond() {
        // Set up a device that is bonded
        DeviceProperties deviceProperties = mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES);
        BluetoothDevice device = mRemoteDevices.getDevice(TEST_BT_ADDR_BYTES);
        deviceProperties.setBondState(BOND_BONDED);

        doReturn(AbstractionLayer.BT_STATUS_SUCCESS).when(mNativeInterface).removeBond(any());
        doReturn(true).when(mNativeInterface).createBond(any(), anyInt());

        // Send first remove bond message
        sendAndDispatchMessage(BondStateMachine.MESSAGE_REMOVE_BOND, device);
        verify(mNativeInterface).removeBond(eq(device));

        // Send second remove bond message (duplicate)
        sendAndDispatchMessage(BondStateMachine.MESSAGE_REMOVE_BOND, device);
        verify(mNativeInterface, times(2)).removeBond(eq(device));

        // Verify state is still Idle
        assertThat(mStateMachine.getCurrentState().getName()).isEqualTo("StateIdle");

        // Now send create bond for another device.
        // We do NOT simulate a bond state change callback for the remove operations.
        // This simulates the "native stack does not respond" scenario.
        DeviceProperties deviceProperties2 =
                mRemoteDevices.addDeviceProperties(TEST_BT_ADDR_BYTES_2);
        BluetoothDevice device2 = deviceProperties2.getDevice();

        sendAndDispatchMessage(BondStateMachine.MESSAGE_CREATE_BOND, device2);

        // Verify createBond is called immediately
        verify(mNativeInterface).createBond(eq(device2), anyInt());
    }

    @Test
    public void testGetPairingVariant() {
        // Verifies correct conversion for valid BR/EDR Legacy pairing variants
        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_BREDR,
                                BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY,
                                AbstractionLayer.BT_LEGACY_PAIRING_VARIANT_PIN))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_DISPLAY_PIN);

        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_BREDR,
                                BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY,
                                AbstractionLayer.BT_LEGACY_PAIRING_VARIANT_PIN_16))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_PIN_16_DIGITS);

        // Verifies fallback to DISPLAY_PIN for invalid BR/EDR Legacy pairing variants
        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_BREDR,
                                BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY,
                                999))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_DISPLAY_PIN);

        // Verifies correct conversion for valid non-legacy pairing variants
        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_LE,
                                BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY,
                                AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_CONFIRMATION))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_PASSKEY_CONFIRMATION);

        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_LE,
                                BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY,
                                AbstractionLayer.BT_PAIRING_VARIANT_CONSENT))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_CONSENT);

        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_LE,
                                BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY,
                                AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_ENTRY))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_PASSKEY);

        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_LE,
                                BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY,
                                AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_NOTIFICATION))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_DISPLAY_PASSKEY);

        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_LE,
                                BluetoothDevice.PAIRING_ALGORITHM_SC,
                                AbstractionLayer.BT_PAIRING_VARIANT_OOB))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_OOB_CONSENT);

        // Verifies fallback to CONSENT for invalid non-legacy pairing variants
        assertThat(
                        BondStateMachine.getPairingVariant(
                                BluetoothDevice.TRANSPORT_LE,
                                BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY,
                                999))
                .isEqualTo(BluetoothDevice.PAIRING_VARIANT_CONSENT);
    }

    @Test
    public void testGetPairingAlgorithm() {
        // Verifies correct conversion for valid LE pairing algorithms
        assertThat(
                        BondStateMachine.getPairingAlgorithm(
                                BluetoothDevice.TRANSPORT_LE,
                                AbstractionLayer.BT_PAIRING_ALGORITHM_LE_LEGACY))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY);

        assertThat(
                        BondStateMachine.getPairingAlgorithm(
                                BluetoothDevice.TRANSPORT_LE,
                                AbstractionLayer.BT_PAIRING_ALGORITHM_SC))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_SC);

        // Verifies fallback to LE_LEGACY for invalid LE pairing algorithms
        assertThat(BondStateMachine.getPairingAlgorithm(BluetoothDevice.TRANSPORT_LE, 999))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY);

        // Verifies correct conversion for valid BR/EDR pairing algorithms
        assertThat(
                        BondStateMachine.getPairingAlgorithm(
                                BluetoothDevice.TRANSPORT_BREDR,
                                AbstractionLayer.BT_PAIRING_ALGORITHM_BREDR_LEGACY))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY);

        assertThat(
                        BondStateMachine.getPairingAlgorithm(
                                BluetoothDevice.TRANSPORT_BREDR,
                                AbstractionLayer.BT_PAIRING_ALGORITHM_SSP))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_BREDR_SSP);

        assertThat(
                        BondStateMachine.getPairingAlgorithm(
                                BluetoothDevice.TRANSPORT_BREDR,
                                AbstractionLayer.BT_PAIRING_ALGORITHM_SC))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_SC);

        // Verifies fallback to BREDR_LEGACY for invalid BR/EDR pairing algorithms
        assertThat(BondStateMachine.getPairingAlgorithm(BluetoothDevice.TRANSPORT_BREDR, 999))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY);

        // Verifies fallback to BREDR_LEGACY for invalid transports
        assertThat(
                        BondStateMachine.getPairingAlgorithm(
                                999, AbstractionLayer.BT_PAIRING_ALGORITHM_SC))
                .isEqualTo(BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY);
    }

    @Test
    @RequiresFlagsEnabled(Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT)
    public void testBroadcastIntentWithTransport_Bredr() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_BREDR));
    }

    @Test
    @RequiresFlagsEnabled(Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT)
    public void testBroadcastIntentWithTransport_Le() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_LE));
    }

    @Test
    @RequiresFlagsEnabled(Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT)
    public void testBroadcastIntentWithTransport_Auto() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_AUTO,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_AUTO));
    }

    @Test
    @RequiresFlagsDisabled(Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT)
    public void testBroadcastIntentWithTransport_FlagsDisabled() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                not(hasExtraWithKey(BluetoothDevice.EXTRA_TRANSPORT)));
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT})
    public void testBondRecordRetention_UnbondOneTransport() {
        // Setup device as bonded on both LE and BREDR
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        // Simulate bonding on both transports
        mDeviceProperties.setBondStatus(
                BluetoothDevice.TRANSPORT_LE,
                BluetoothDevice.PAIRING_ALGORITHM_SC,
                BluetoothDevice.PAIRING_VARIANT_CONSENT);
        mDeviceProperties.setBondStatus(
                BluetoothDevice.TRANSPORT_BREDR,
                BluetoothDevice.PAIRING_ALGORITHM_BREDR_SSP,
                BluetoothDevice.PAIRING_VARIANT_PASSKEY_CONFIRMATION);

        // Add device to AdapterProperties bonded list
        mAdapterProperties.onBondStateChanged(mDevice, BOND_BONDED);
        assertThat(mAdapterProperties.getBondedDevices()).contains(mDevice);

        // Simulate unbonding LE
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_NONE,
                null,
                null,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                AbstractionLayer.BT_STATUS_SUCCESS,
                0);

        // Verify device is still in AdapterProperties bonded devices list (retained)
        assertThat(mAdapterProperties.getBondedDevices()).contains(mDevice);
        // Verify device properties are retained in RemoteDevices
        assertThat(mRemoteDevices.getDeviceProperties(mDevice)).isNotNull();

        // Simulate unbonding BREDR
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_NONE,
                null,
                null,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                AbstractionLayer.BT_STATUS_SUCCESS,
                0);

        // Verify device is removed from AdapterProperties bonded devices list
        assertThat(mAdapterProperties.getBondedDevices()).doesNotContain(mDevice);

        // Verify device properties are either removed or set to BOND_NONE in RemoteDevices
        // (RemoteDevices may retain non-bonded devices in cache)
        DeviceProperties finalProp = mRemoteDevices.getDeviceProperties(mDevice);
        if (finalProp != null) {
            assertThat(finalProp.getBondState()).isEqualTo(BOND_NONE);
        }
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT})
    public void testClearPermissionsAndPolicies_LeTransport() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mockProfiles(mAdapterService, mA2dpService, mLeAudioService);

        // Simulate device is bonded on BREDR
        doReturn(mock(BondStatus.class))
                .when(mAdapterService)
                .getBondStatus(mDevice, BluetoothDevice.TRANSPORT_BREDR);

        mStateMachine.clearPermissionsAndPolicies(mDevice, BluetoothDevice.TRANSPORT_LE);

        // Verify LE profiles are cleared
        verify(mLeAudioService).setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        // Verify BREDR profiles are NOT cleared
        verify(mA2dpService, never())
                .setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT})
    public void testClearPermissionsAndPolicies_BredrTransport() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mockProfiles(mAdapterService, mA2dpService, mLeAudioService);

        // Simulate device is bonded on LE
        doReturn(mock(BondStatus.class))
                .when(mAdapterService)
                .getBondStatus(mDevice, BluetoothDevice.TRANSPORT_LE);

        mStateMachine.clearPermissionsAndPolicies(mDevice, BluetoothDevice.TRANSPORT_BREDR);

        // Verify BREDR profiles are cleared
        verify(mA2dpService).setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
        // Verify LE profiles are NOT cleared
        verify(mLeAudioService, never())
                .setConnectionPolicy(eq(mDevice), eq(CONNECTION_POLICY_UNKNOWN));
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT})
    public void testCreateBond_OnLostTransport_WhileOtherTransportIsBonded() {
        // Setup device as bonded on both LE and BREDR
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        mDeviceProperties.setBondStatus(
                BluetoothDevice.TRANSPORT_LE,
                BluetoothDevice.PAIRING_ALGORITHM_SC,
                BluetoothDevice.PAIRING_VARIANT_CONSENT);
        mDeviceProperties.setBondStatus(
                BluetoothDevice.TRANSPORT_BREDR,
                BluetoothDevice.PAIRING_ALGORITHM_BREDR_SSP,
                BluetoothDevice.PAIRING_VARIANT_PASSKEY_CONFIRMATION);

        // Add device to AdapterProperties bonded list
        mAdapterProperties.onBondStateChanged(mDevice, BOND_BONDED);
        assertThat(mAdapterProperties.getBondedDevices()).contains(mDevice);

        // Simulate local bond loss on LE transport via BondStateMachine callback
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_NONE,
                null,
                null,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                AbstractionLayer.BT_STATUS_SUCCESS,
                0);

        // Verify device is still in AdapterProperties bonded devices list because BREDR is still
        // bonded
        assertThat(mAdapterProperties.getBondedDevices()).contains(mDevice);

        // Now simulate a createBond request coming on the transport that lost bond (LE)
        sendAndDispatchMessage(
                BondStateMachine.MESSAGE_CREATE_BOND, BluetoothDevice.TRANSPORT_LE, 0, mDevice);

        // Verify that native createBond is called with LE transport
        verify(mNativeInterface).createBond(eq(mDevice), eq(BluetoothDevice.TRANSPORT_LE));
    }

    @Test
    public void handleBondStateChanged_whenRepairing_skipsBondStateUpdateAndUUID() {
        assumeTrue(SdkLevel.isAtLeastC());
        // Setup device as repairing (isBondLost returns true)
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        doReturn(true).when(mAdapterService).isBondLost(mDevice);
        mDeviceProperties.setBondState(BOND_BONDING);

        // Handle bond state change to BOND_BONDED while repairing
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_REPAIRING,
                TEST_BOND_REASON,
                0);

        // Verify service discovery UUID wait is skipped (no MESSAGE_SERVICE_DISCOVERY_TIMEOUT
        // scheduled)
        assertThat(mStateMachine.hasMessage(mStateMachine.MESSAGE_SERVICE_DISCOVERY_TIMEOUT))
                .isFalse();

        // Verify bond state change intent is not broadcast
        verify(mAdapterService, never())
                .sendBroadcastAsUser(any(Intent.class), any(), anyString(), any(Bundle.class));
    }

    @Test
    public void handleBondStateChanged_whenNotRepairing_waitsForUuidsAndBroadcasts() {
        // Setup device as not repairing (isBondLost returns false)
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        doReturn(false).when(mAdapterService).isBondLost(mDevice);
        mDeviceProperties.setBondState(BOND_BONDING);

        // Handle bond state change to BOND_BONDED when not repairing and missing UUIDs
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        // Verify service discovery UUID wait is initiated
        assertThat(mStateMachine.hasMessage(mStateMachine.MESSAGE_SERVICE_DISCOVERY_TIMEOUT))
                .isTrue();

        // Clean up message from looper
        mStateMachine.removeMessage(mStateMachine.MESSAGE_SERVICE_DISCOVERY_TIMEOUT);
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT})
    public void testDualTransportBondingSequence_LeThenBredr() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        // 1. BOND_BONDING comes for LE TRANSPORT -> ACTION_BOND_STATE_CHANGED with transport LE
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_NONE),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_LE));

        // 2. BOND_BONDED comes for LE Transport -> ACTION_BOND_STATE_CHANGED with transport LE.
        doReturn(mock(BondStatus.class))
                .when(mAdapterService)
                .getBondStatus(mDevice, BluetoothDevice.TRANSPORT_LE);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        assertThat(mStateMachine.mDevicesWaitingForUuids).contains(mDevice);

        // Post 1st BOND_BONDED, call handlePendingUuids so mDevicesWaitingForUuids doesn't contain device
        mStateMachine.handlePendingUuids(mDevice);

        assertThat(mStateMachine.mDevicesWaitingForUuids).doesNotContain(mDevice);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDED),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_LE));

        // 3. On the same device BOND_BONDING comes on BREDR transport -> ACTION_BOND_STATE_CHANGED with transport BREDR.
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_BONDED),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_BREDR));

        // 4. And then BOND_BONDED comes on BREDR transport -> ACTION_BOND_STATE_CHANGED with transport AUTO.
        doReturn(mock(BondStatus.class))
                .when(mAdapterService)
                .getBondStatus(mDevice, BluetoothDevice.TRANSPORT_BREDR);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        assertThat(mStateMachine.mDevicesWaitingForUuids).contains(mDevice);

        mStateMachine.handlePendingUuids(mDevice);

        assertThat(mStateMachine.mDevicesWaitingForUuids).doesNotContain(mDevice);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDED),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_AUTO));
    }

    @Test
    @EnableFlags({Flags.FLAG_MANAGE_BONDS_BY_TRANSPORT})
    public void testDualTransportBondingSequence_BredrThenLe() {
        resetRemoteDevice(BluetoothDevice.DEVICE_TYPE_DUAL);
        mDeviceProperties.setBondState(BOND_NONE);

        // 1. BOND_BONDING comes for BREDR TRANSPORT -> ACTION_BOND_STATE_CHANGED with transport BREDR
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_NONE),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_BREDR));

        // 2. BOND_BONDED comes for BREDR Transport -> ACTION_BOND_STATE_CHANGED with transport BREDR.
        doReturn(mock(BondStatus.class))
                .when(mAdapterService)
                .getBondStatus(mDevice, BluetoothDevice.TRANSPORT_BREDR);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_BREDR,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        assertThat(mStateMachine.mDevicesWaitingForUuids).contains(mDevice);

        // Post 1st BOND_BONDED, call handlePendingUuids so mDevicesWaitingForUuids doesn't contain device
        mStateMachine.handlePendingUuids(mDevice);

        assertThat(mStateMachine.mDevicesWaitingForUuids).doesNotContain(mDevice);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDED),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_BREDR));

        // 3. On the same device BOND_BONDING comes on LE transport -> ACTION_BOND_STATE_CHANGED with transport LE.
        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_BONDING,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_BONDED),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_LE));

        // 4. And then BOND_BONDED comes on LE transport -> ACTION_BOND_STATE_CHANGED with transport AUTO.
        doReturn(mock(BondStatus.class))
                .when(mAdapterService)
                .getBondStatus(mDevice, BluetoothDevice.TRANSPORT_LE);

        mStateMachine.handleBondStateChanged(
                mDevice,
                BluetoothDevice.TRANSPORT_LE,
                BOND_BONDED,
                0,
                0,
                AbstractionLayer.BT_PAIRING_INITIATOR_APP,
                TEST_BOND_REASON,
                0);

        assertThat(mStateMachine.mDevicesWaitingForUuids).contains(mDevice);

        mStateMachine.handlePendingUuids(mDevice);

        assertThat(mStateMachine.mDevicesWaitingForUuids).doesNotContain(mDevice);

        verifyIntentSent(
                hasAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                hasExtra(BluetoothDevice.EXTRA_DEVICE, mDevice),
                hasExtra(BluetoothDevice.EXTRA_BOND_STATE, BOND_BONDED),
                hasExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, BOND_BONDING),
                hasExtra(BluetoothDevice.EXTRA_TRANSPORT, BluetoothDevice.TRANSPORT_AUTO));
    }
}

