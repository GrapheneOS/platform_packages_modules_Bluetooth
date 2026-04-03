/*
 * Copyright (C) 2012 The Android Open Source Project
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

package com.android.bluetooth;

import static android.bluetooth.BluetoothUtils.USER_HANDLE_NULL;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class Utils {
    private static final String TAG = Util.BT_PREFIX + Utils.class.getSimpleName();

    /** Thread pool to handle background and outgoing blocking task */
    public static final ExecutorService BackgroundExecutor = Executors.newSingleThreadExecutor();

    public static final String PAIRING_UI_PROPERTY = "bluetooth.pairing_ui_package.name";

    private static int sSystemUiUid = USER_HANDLE_NULL.getIdentifier();

    private Utils() {}

    static int getSystemUiUid() {
        return sSystemUiUid;
    }

    public static void setSystemUiUid(int uid) {
        sSystemUiUid = uid;
    }
}
