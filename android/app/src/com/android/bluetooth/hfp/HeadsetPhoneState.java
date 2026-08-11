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

package com.android.bluetooth.hfp;

import android.bluetooth.BluetoothDevice;
import android.telephony.ServiceState;

/** Interface that manages Telephony or Network states for HFP */
public interface HeadsetPhoneState {
    /** Cleanup this instance. Instance can no longer be used after calling this method. */
    void cleanup();

    /**
     * Start or stop listening for phone state change
     *
     * @param device remote device that subscribes to this phone state update
     * @param events events in {@link android.telephony.PhoneStateListener} to listen to
     */
    void listenForPhoneState(BluetoothDevice device, int events);

    /**
     * Get CIND service availability indicator value
     *
     * @return CIND service indicator value (0 for not available, 1 for available)
     */
    int getCindService();

    /**
     * Get the number of active calls
     *
     * @return number of active calls
     */
    int getNumActiveCall();

    /**
     * Set the number of active calls
     *
     * @param numActive number of active calls
     */
    void setNumActiveCall(int numActive);

    /**
     * Get current call setup state
     *
     * @return call setup state
     */
    int getCallState();

    /**
     * Set current call setup state
     *
     * @param callState call setup state
     */
    void setCallState(int callState);

    /**
     * Get the number of held calls
     *
     * @return number of held calls
     */
    int getNumHeldCall();

    /**
     * Set the number of held calls
     *
     * @param numHeldCall number of held calls
     */
    void setNumHeldCall(int numHeldCall);

    /**
     * Get current ServiceState
     *
     * @return current ServiceState
     */
    ServiceState getServiceState();

    /**
     * Get CIND signal strength indicator value
     *
     * @return signal strength indicator value (0 to 5)
     */
    int getCindSignal();

    /**
     * Get CIND roaming indicator value
     *
     * @return roaming indicator value
     */
    int getCindRoam();

    /**
     * Set battery level value used for +CIND result
     *
     * @param batteryLevel battery level value
     */
    void setCindBatteryCharge(int batteryLevel);

    /**
     * Get CIND battery charge indicator value
     *
     * @return battery charge indicator value
     */
    int getCindBatteryCharge();

    /**
     * Check if there is an active call
     *
     * @return true if there is at least one active call
     */
    boolean isInCall();
}
