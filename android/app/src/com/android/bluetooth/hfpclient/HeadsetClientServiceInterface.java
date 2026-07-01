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

import android.annotation.Nullable;
import android.bluetooth.BluetoothDevice;
import android.os.Bundle;
import android.util.Log;

import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.call_audio.sink.Call;
import com.android.bluetooth.call_audio.sink.ConferenceCall;
import com.android.bluetooth.call_audio.sink.DirectCall;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * Interface for talking to the HeadsetClientService
 *
 * <p>Deals with service lifecycle and returns consistent error values
 */
public class HeadsetClientServiceInterface {
    private static final String TAG = HeadsetClientServiceInterface.class.getSimpleName();

    HeadsetClientServiceInterface() {}

    private static <T> T withHeadsetClient(
            Function<HeadsetClientService, T> action, T defaultValue) {
        var headsetClient =
                Optional.ofNullable(AdapterService.deprecatedGetAdapterService())
                        .flatMap(AdapterService::getHeadsetClientService)
                        .orElse(null);
        if (headsetClient == null) {
            Log.w(TAG, "HeadsetClientService is not available");
            return defaultValue;
        }
        return action.apply(headsetClient);
    }

    public DirectCall dial(BluetoothDevice device, String number) {
        return withHeadsetClient(hC -> hC.dial(device, number), null);
    }

    public boolean conference(BluetoothDevice device, Call call1, Call call2) {
        var uuid1 = call1 != null ? call1.getUuid() : null;
        var uuid2 = call2 != null ? call2.getUuid() : null;
        return withHeadsetClient(hC -> hC.conference(device, uuid1, uuid2), false);
    }

    public @Nullable Set<Integer> getCurrentAgFeatures(BluetoothDevice device) {
        return withHeadsetClient(hC -> hC.getCurrentAgFeatures(device), null);
    }

    public Bundle getCurrentAgEvents(BluetoothDevice device) {
        return withHeadsetClient(hC -> hC.getCurrentAgEvents(device), null);
    }

    public List<BluetoothDevice> getConnectedDevices() {
        return withHeadsetClient(HeadsetClientService::getConnectedDevices, null);
    }

    public List<DirectCall> getCurrentCalls(BluetoothDevice device) {
        return withHeadsetClient(
                hC -> Collections.unmodifiableList(hC.getCurrentCalls(device)),
                Collections.emptyList());
    }

    public List<ConferenceCall> getCurrentConferenceCalls(BluetoothDevice device) {
        return withHeadsetClient(
                hC -> Collections.unmodifiableList(hC.getCurrentConferenceCalls(device)),
                Collections.emptyList());
    }

    public int getAudioState(BluetoothDevice device) {
        return withHeadsetClient(hC -> hC.getAudioState(device), -1);
    }
}
