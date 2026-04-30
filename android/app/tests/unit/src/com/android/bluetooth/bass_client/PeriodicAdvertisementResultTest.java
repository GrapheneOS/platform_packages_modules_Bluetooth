/*
 * Copyright (C) 2023 The Android Open Source Project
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

package com.android.bluetooth.bass_client;

import static com.android.bluetooth.TestUtils.getTestDevice;

import static com.google.common.truth.Truth.assertThat;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothLeBroadcastMetadata;

import androidx.test.filters.SmallTest;

import com.android.tests.bluetooth.BluetoothTestRunner;

import org.junit.Test;
import org.junit.runner.RunWith;

/** Test cases for {@link PeriodicAdvertisementResult}. */
@SmallTest
@RunWith(BluetoothTestRunner.class)
public class PeriodicAdvertisementResultTest {
    private static final String TEST_BROADCAST_NAME = "Test";

    private final BluetoothDevice mDevice = getTestDevice(80);

    @Test
    public void constructor() {
        int syncHandle = 2;
        int advSid = 3;
        int paInterval = 4;
        int broadcastId = 5;
        int rssi = 6;
        PublicBroadcastData pbData = generatePublicBroadcastData();
        String broadcastName = TEST_BROADCAST_NAME;
        PeriodicAdvertisementResult result =
                new PeriodicAdvertisementResult(
                        mDevice,
                        syncHandle,
                        advSid,
                        paInterval,
                        broadcastId,
                        rssi,
                        pbData,
                        broadcastName);

        assertThat(result.getDevice()).isEqualTo(mDevice);
        assertThat(result.getSyncHandle()).isEqualTo(syncHandle);
        assertThat(result.getAdvSid()).isEqualTo(advSid);
        assertThat(result.getAdvInterval()).isEqualTo(paInterval);
        assertThat(result.getBroadcastId()).isEqualTo(broadcastId);
        assertThat(result.getRssi()).isEqualTo(rssi);
        assertThat(result.getPublicBroadcastData()).isEqualTo(pbData);
        assertThat(result.getBroadcastName()).isEqualTo(broadcastName);
    }

    @Test
    public void updateMethods() {
        int syncHandle = 2;
        int advSid = 3;
        int paInterval = 4;
        int broadcastId = 5;
        int rssi = 6;
        PublicBroadcastData pbData = null;
        String broadcastName = null;
        PeriodicAdvertisementResult result =
                new PeriodicAdvertisementResult(
                        mDevice,
                        syncHandle,
                        advSid,
                        paInterval,
                        broadcastId,
                        rssi,
                        pbData,
                        broadcastName);

        int newSyncHandle = 7;
        result.updateSyncHandle(newSyncHandle);
        assertThat(result.getSyncHandle()).isEqualTo(newSyncHandle);

        int newAdvSid = 8;
        result.updateAdvSid(newAdvSid);
        assertThat(result.getAdvSid()).isEqualTo(newAdvSid);

        int newAdvInterval = 9;
        result.updateAdvInterval(newAdvInterval);
        assertThat(result.getAdvInterval()).isEqualTo(newAdvInterval);

        int newBroadcastId = 10;
        result.updateBroadcastId(newBroadcastId);
        assertThat(result.getBroadcastId()).isEqualTo(newBroadcastId);

        int newRssi = 11;
        result.updateRssi(newRssi);
        assertThat(result.getRssi()).isEqualTo(newRssi);

        PublicBroadcastData newPbData = generatePublicBroadcastData();
        result.updatePublicBroadcastData(newPbData);
        assertThat(result.getPublicBroadcastData()).isEqualTo(newPbData);

        String newBroadcastName = TEST_BROADCAST_NAME;
        result.updateBroadcastName(newBroadcastName);
        assertThat(result.getBroadcastName()).isEqualTo(newBroadcastName);
    }

    @Test
    public void print_doesNotCrash() {
        int syncHandle = 2;
        int advSid = 3;
        int paInterval = 4;
        int broadcastId = 5;
        int rssi = 6;
        PublicBroadcastData pbData = generatePublicBroadcastData();
        String broadcastName = TEST_BROADCAST_NAME;
        PeriodicAdvertisementResult result =
                new PeriodicAdvertisementResult(
                        mDevice,
                        syncHandle,
                        advSid,
                        paInterval,
                        broadcastId,
                        rssi,
                        pbData,
                        broadcastName);

        result.print();
    }

    /** Helper to generate test data for public broadcast. */
    private static PublicBroadcastData generatePublicBroadcastData() {
        PublicBroadcastData.PublicBroadcastInfo info =
                new PublicBroadcastData.PublicBroadcastInfo();
        info.isEncrypted = true;
        info.audioConfigQuality =
                (BluetoothLeBroadcastMetadata.AUDIO_CONFIG_QUALITY_STANDARD
                        | BluetoothLeBroadcastMetadata.AUDIO_CONFIG_QUALITY_HIGH);
        info.metaData = new byte[] {0x06, 0x07, 0x08};
        return new PublicBroadcastData(info);
    }
}
