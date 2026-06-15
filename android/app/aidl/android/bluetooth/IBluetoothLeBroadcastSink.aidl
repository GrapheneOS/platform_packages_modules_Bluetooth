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
import android.bluetooth.BluetoothLeBroadcastSinkSettings;
import android.bluetooth.BluetoothLeBroadcastSinkSyncStatus;
import android.bluetooth.IBluetoothLeBroadcastSinkCallback;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanSettings;
import android.content.AttributionSource;
import java.util.List;

/**
 * AIDL interface for the Bluetooth LE Broadcast Sink profile.
 */
@JavaPassthrough(annotation="@android.annotation.Hide")
interface IBluetoothLeBroadcastSink {
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_PRIVILEGED, android.Manifest.permission.BLUETOOTH_SCAN})")
    int startSearchingForSources(in List<ScanFilter> filters, in @nullable ScanSettings preferredScanSettings, in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_PRIVILEGED, android.Manifest.permission.BLUETOOTH_SCAN})")
    int stopSearchingForSources(in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_CONNECT, android.Manifest.permission.BLUETOOTH_PRIVILEGED})")
    void registerCallback(in IBluetoothLeBroadcastSinkCallback callback, in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_CONNECT, android.Manifest.permission.BLUETOOTH_PRIVILEGED})")
    void unregisterCallback(in IBluetoothLeBroadcastSinkCallback callback, in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_PRIVILEGED, android.Manifest.permission.BLUETOOTH_SCAN})")
    boolean isSearchInProgress(in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_CONNECT, android.Manifest.permission.BLUETOOTH_PRIVILEGED})")
    int syncSourceStream(in BluetoothLeBroadcastSinkSettings.InnerParcel settings, in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_CONNECT, android.Manifest.permission.BLUETOOTH_PRIVILEGED})")
    int unsyncSourceStream(int broadcastId, in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_CONNECT, android.Manifest.permission.BLUETOOTH_PRIVILEGED})")
    BluetoothLeBroadcastSinkSyncStatus.InnerParcel[] getSyncedSources(in AttributionSource source);
    @JavaPassthrough(annotation="@android.annotation.RequiresPermission(allOf = {android.Manifest.permission.BLUETOOTH_CONNECT, android.Manifest.permission.BLUETOOTH_PRIVILEGED})")
    BluetoothLeBroadcastMetadata getSourceMetadata(int broadcastId, in AttributionSource source);
}
