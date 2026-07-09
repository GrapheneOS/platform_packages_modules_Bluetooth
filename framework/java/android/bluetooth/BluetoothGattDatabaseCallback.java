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

import android.annotation.FlaggedApi;
import android.annotation.Hide;
import android.annotation.NonNull;
import android.annotation.SystemApi;

import com.android.bluetooth.flags.Flags;

/** Callback interface for {@link BluetoothAdapter#preloadGattDatabase}. */
@Hide
@SystemApi
@FlaggedApi(Flags.FLAG_PRELOAD_GATT_DATABASE)
public interface BluetoothGattDatabaseCallback {
    /**
     * Callback reporting that the GATT database has been successfully preloaded.
     *
     * @param hash The 16-byte hash of the preloaded GATT database, as defined in the Bluetooth Core
     *     Specification.
     */
    @Hide
    @SystemApi
    void onGattDatabasePreloaded(@NonNull byte[] hash);

    /**
     * Callback reporting an error during a GATT database preloading request.
     *
     * @param status The GATT error status code, such as {@link BluetoothGatt#GATT_FAILURE}.
     */
    @Hide
    @SystemApi
    void onError(@BluetoothGatt.GattStatus int status);
}
