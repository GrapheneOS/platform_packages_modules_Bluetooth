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
import android.annotation.SystemApi;

import com.android.bluetooth.flags.Flags;

/** Callbacks to notify Suspend client when we have suspended or resumed adapter operations. */
@SystemApi(client = SystemApi.Client.MODULE_LIBRARIES)
@FlaggedApi(Flags.FLAG_POWERED_OFF_FINDING_CALLBACKS)
@Hide
public interface AdapterSuspendCallback {
    /** The adapter has suspended operation. */
    @FlaggedApi(Flags.FLAG_POWERED_OFF_FINDING_CALLBACKS)
    void onSuspended();

    /** The adapter has resumed operation. */
    @FlaggedApi(Flags.FLAG_POWERED_OFF_FINDING_CALLBACKS)
    void onResumed();
}
