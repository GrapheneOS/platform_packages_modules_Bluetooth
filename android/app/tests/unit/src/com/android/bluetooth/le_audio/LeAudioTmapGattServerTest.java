/*
 * Copyright (C) 2022 The Android Open Source Project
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

package com.android.bluetooth.le_audio;

import static android.bluetooth.BluetoothGattCharacteristic.FORMAT_UINT16;
import static android.bluetooth.BluetoothGattCharacteristic.PERMISSION_READ;
import static android.bluetooth.BluetoothGattCharacteristic.PROPERTY_READ;

import static com.google.common.truth.Truth.assertThat;

import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;

import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothUuid;
import android.os.SystemProperties;

import androidx.test.filters.MediumTest;

import com.android.bluetooth.btservice.Config;
import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;

/** Test cases for {@link LeAudioTmapGattServer}. */
@MediumTest
@RunWith(BluetoothTestRunner.class)
public class LeAudioTmapGattServerTest {
    @Rule
    public final StaticMockitoRule mMockitoRule =
            new StaticMockitoRule(Config.class, SystemProperties.class);

    @Mock private LeAudioTmapGattServer.BluetoothGattServerProxy mGattServerProxy;

    private LeAudioTmapGattServer mServer;

    private static final int TEST_ROLE_MASK =
            LeAudioTmapGattServer.TMAP_ROLE_FLAG_CG | LeAudioTmapGattServer.TMAP_ROLE_FLAG_UMS;

    @Before
    public void setUp() {
        doReturn(true).when(mGattServerProxy).open(any());
        doReturn(true).when(mGattServerProxy).addService(any());

        ExtendedMockito.doReturn(true)
                .when(() -> Config.isProfileSupported(BluetoothProfile.LE_CALL_CONTROL));
        ExtendedMockito.doReturn(true)
                .when(() -> Config.isProfileSupported(BluetoothProfile.MCP_SERVER));
        ExtendedMockito.doReturn(false)
                .when(() -> Config.isProfileSupported(BluetoothProfile.LE_AUDIO_BROADCAST));
        ExtendedMockito.doReturn(true)
                .when(() -> Config.isProfileSupported(BluetoothProfile.LE_AUDIO_PERIPHERAL));
        ExtendedMockito.doReturn(true)
                .when(
                        () ->
                                SystemProperties.getBoolean(
                                        "bluetooth.profile.tmap.call_terminal.enabled", false));
        ExtendedMockito.doReturn(true)
                .when(
                        () ->
                                SystemProperties.getBoolean(
                                        "bluetooth.profile.tmap.unicast_media_receiver.enabled",
                                        false));
    }

    @After
    public void tearDown() {
        mServer = null;
    }

    @Test
    public void testStartStopService() {
        ArgumentCaptor<BluetoothGattService> captor =
                ArgumentCaptor.forClass(BluetoothGattService.class);
        mServer = new LeAudioTmapGattServer(mGattServerProxy);
        verify(mGattServerProxy).open(any());
        verify(mGattServerProxy).addService(captor.capture());

        // verify primary service with TMAP UUID
        BluetoothGattService service = captor.getValue();
        assertThat(service).isNotNull();
        assertThat(service.getUuid()).isEqualTo(BluetoothUuid.TMAP.getUuid());
        assertThat(service.getType()).isEqualTo(BluetoothGattService.SERVICE_TYPE_PRIMARY);

        // verify characteristic UUID, permission and property
        BluetoothGattCharacteristic characteristic =
                service.getCharacteristic(LeAudioTmapGattServer.UUID_TMAP_ROLE);
        assertThat(characteristic).isNotNull();
        assertThat(characteristic.getProperties()).isEqualTo(PROPERTY_READ);
        assertThat(characteristic.getPermissions()).isEqualTo(PERMISSION_READ);

        int expected_role_mask = TEST_ROLE_MASK;
        if (SystemProperties.getBoolean("bluetooth.profile.tmap.call_terminal.enabled", false)) {
            expected_role_mask |= LeAudioTmapGattServer.TMAP_ROLE_FLAG_CT;
        }
        if (SystemProperties.getBoolean(
                "bluetooth.profile.tmap.unicast_media_receiver.enabled", false)) {
            expected_role_mask |= LeAudioTmapGattServer.TMAP_ROLE_FLAG_UMR;
        }

        // verify characteristic value
        int value = characteristic.getIntValue(FORMAT_UINT16, 0);
        assertThat(value).isEqualTo(expected_role_mask);

        // verify stop triggers stop method call
        mServer.close();
        verify(mGattServerProxy).close();
    }

    @Test
    public void testStartServiceFailed() {
        // Verify throw exception when failed to open GATT server
        doReturn(false).when(mGattServerProxy).open(any());
        assertThrows(
                IllegalStateException.class,
                () -> mServer = new LeAudioTmapGattServer(mGattServerProxy));
    }
}
