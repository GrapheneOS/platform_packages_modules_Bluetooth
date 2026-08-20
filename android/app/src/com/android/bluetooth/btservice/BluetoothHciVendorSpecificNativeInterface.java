/*
 * Copyright (C) 2024 The Android Open Source Project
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

import android.annotation.NonNull;

public class BluetoothHciVendorSpecificNativeInterface {

    private final BluetoothHciVendorSpecificDispatcher mDispatcher;

    BluetoothHciVendorSpecificNativeInterface(BluetoothHciVendorSpecificDispatcher dispatcher) {
        mDispatcher = dispatcher;
    }

    void init() {
        initNative();
    }

    void cleanup() {
        cleanupNative();
    }

    void sendCommand(int ocf, @NonNull byte[] parameters, @NonNull byte[] cookie) {
        sendCommandNative(ocf, parameters, cookie);
    }

    private void onCommandStatus(int ocf, int status, @NonNull byte[] cookie) {
        mDispatcher.dispatchCommandStatusOrComplete(
                cookie, (cb) -> cb.onCommandStatus(ocf, status));
    }

    private void onCommandComplete(
            int ocf, @NonNull byte[] returnParameters, @NonNull byte[] cookie) {
        mDispatcher.dispatchCommandStatusOrComplete(
                cookie, (cb) -> cb.onCommandComplete(ocf, returnParameters));
    }

    private void onEvent(int code, @NonNull byte[] data) {
        mDispatcher.broadcastEvent(code, (cb) -> cb.onEvent(code, data));
    }

    private void onAclEvent(int handle, @NonNull byte[] data) {
        mDispatcher.broadcastAclEvent(handle, (cb) -> cb.onAclEvent(handle, data));
    }

    private native void initNative();

    private native void cleanupNative();

    private native void sendCommandNative(
            int ocf, @NonNull byte[] parameters, @NonNull byte[] cookie);
}
