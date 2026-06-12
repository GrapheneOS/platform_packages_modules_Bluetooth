/*
 * Copyright (C) 2026 The Android Open Source Project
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

package android.bluetooth;

import android.bluetooth.BluetoothLeBroadcastMetadata;

/**
 * AIDL callback interface for the Bluetooth LE Broadcast Sink profile.
 */
@JavaPassthrough(annotation="@android.annotation.Hide")
interface IBluetoothLeBroadcastSinkCallback {
    void onSearchStarted();
    void onSearchStartFailed(int reason);
    void onSearchStopped(int reason);
    void onSearchStopFailed(int reason);
    void onSourceFound(in BluetoothLeBroadcastMetadata metadata);
    void onSourceLost(int broadcastId);
    void onSourceStreamSynced(int broadcastId, int reason);
    void onSourceStreamSyncFailed(int broadcastId, int reason);
    void onSourceStreamUnsynced(int broadcastId, int reason);
    void onSourceStreamUnsyncFailed(int broadcastId, int reason);
    void onSourceMetadataChanged(int broadcastId, in BluetoothLeBroadcastMetadata metadata);
}
