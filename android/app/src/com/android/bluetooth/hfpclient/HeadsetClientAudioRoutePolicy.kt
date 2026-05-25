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

package com.android.bluetooth.hfpclient

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothSinkAudioPolicy
import android.bluetooth.BluetoothSinkAudioPolicy.HFP_SET_SINK_AUDIO_POLICY_ID
import android.bluetooth.BluetoothSinkAudioPolicy.POLICY_ALLOWED
import android.bluetooth.BluetoothSinkAudioPolicy.POLICY_NOT_ALLOWED
import android.bluetooth.BluetoothSinkAudioPolicy.POLICY_UNCONFIGURED
import android.content.Context
import android.os.SystemProperties
import android.util.Log
import com.android.bluetooth.Util.isWatch

/**
 * Maintains the audio routing policy for a Headset Client device.
 *
 * There are three policy values that can be configured for device:
 * - Call Establish Policy: whether call audio can be routed to the HF device
 * - Connecting Time Policy: whether audio should be routed to the HF device when it connects
 * - In Band Ringtone Policy: whether in band ringtone audio can be routed to the HF
 *
 * Management of these policies is spread across two methods. The currently preferred method is
 * exposed via the BluetoothHeadsetClient#setAudioPolicy(BluetoothSinkAudioPolicy) function. A
 * Legacy method also exists, exposed via the BluetoothHeadsetClient#setAudioRouteAllowed()
 * function.
 *
 * The BluetoothSinkAudioPolicy based method uses the BluetoothSinkAudioPolicy class to encapsulate
 * the above three policy values, and is the recommended way to set audio policies. Framework exists
 * to allow system apps to set all values at once. A BluetoothSinkAudioPolicy can be set using
 * BluetoothDevice#requestAudioPolicyAsSink(), which will forward the requested policy from the
 * framework caller, through system server, to AdapterService, to HeadsetClientService, and finally
 * to the state machine, who updates this object.
 *
 * The legacy method only allows for setting whether call-based audio routing is allowed or not. A
 * hidden API exists on the BluetoothHeadsetClient to allow system apps to set this legacy value.
 * BluetoothHeadsetClient#setAudioRouteAllowed() will set whether audio routing is allowed or not.
 * Note that the legacy method does not have specific callouts for the connecting time or in band
 * ringtone policies.
 *
 * Instead, the legacy method defined system properties that were used to configure audio routing
 * behavior, as well as a default value for the high level audio route allowed value:
 * - bluetooth.headset_client.initial_audio_route.enabled: Default value for audio route allowed
 * - bluetooth.headset_client.audio_policy.connecting_time.config: the connecting time policy
 * - bluetooth.headset_client.audio_policy.in_band_ringtone.config: the in band ringtone policy
 *
 * The legacy method also has a config to enable forcing the audio policy to be sent to the remote
 * device at connection time. If this is not set, the value is simply set any time the API is called
 * - bluetooth.headset_client.audio_policy.force_enabled: whether to force set audio policy from the
 *   below system properties. If this is not set, the properties above should not be used
 *
 * This class maintains the current audio policy values for a given device, properly applying any
 * required compatibility rules between the legacy and new policies, and exposing a single
 * consistent interface.
 *
 * Each state machine will own an instance of this class and set the values on it.
 */
class HeadsetClientAudioRoutePolicy(val device: BluetoothDevice, context: Context) {

    // -------------------------------------------------------------------------------------------//
    // STATE                                                                                      //
    // -------------------------------------------------------------------------------------------//

    /**
     * Get or set the current audio policy for this device. This value will replace any legacy
     * system properties values set.
     */
    var audioPolicy: BluetoothSinkAudioPolicy = BluetoothSinkAudioPolicy.Builder().build()
        set(value) {
            debug("setAudioPolicy(policies=$value)")
            field = value
        }

    // Indicates whether to force set audio policy from system properties
    val legacyForceSendAudioPolicy: Boolean

    // System property defaults, used in legacy method compatibility policy. Note the default
    // for route enabled is loaded into the call establishment config in BluetoothSinkAudioPolicy
    private val connectingTimePolicyDefault: Int
    private val inBandRingtonePolicyDefault: Int

    // -------------------------------------------------------------------------------------------//
    // LIFECYCLE                                                                                  //
    // -------------------------------------------------------------------------------------------//

    init {
        // Initialize legacy boolean and map it directly into the policy. Default to true for
        // non-watch devices, and false for watches, but allow for override with a system property.
        val callEstablishAllowedDefault =
            SystemProperties.getBoolean(
                "bluetooth.headset_client.initial_audio_route.enabled",
                !context.isWatch(),
            )
        connectingTimePolicyDefault =
            getAudioPolicySystemProp("bluetooth.headset_client.audio_policy.connecting_time.config")
        inBandRingtonePolicyDefault =
            getAudioPolicySystemProp(
                "bluetooth.headset_client.audio_policy.in_band_ringtone.config"
            )
        legacyForceSendAudioPolicy =
            SystemProperties.getBoolean(
                "bluetooth.headset_client.audio_policy.force_enabled",
                false,
            )

        // Resolve the initial policy values (always set defaults if present)
        val callEstablishPolicy =
            if (callEstablishAllowedDefault) POLICY_ALLOWED else POLICY_NOT_ALLOWED
        val connectingTimePolicy = connectingTimePolicyDefault
        val inBandRingtonePolicy = inBandRingtonePolicyDefault

        audioPolicy =
            BluetoothSinkAudioPolicy.Builder(audioPolicy)
                .setCallEstablishPolicy(callEstablishPolicy)
                .setActiveDevicePolicyAfterConnection(connectingTimePolicy)
                .setInBandRingtonePolicy(inBandRingtonePolicy)
                .build()
    }

    // -------------------------------------------------------------------------------------------//
    // PUBLIC INTERFACES                                                                          //
    // -------------------------------------------------------------------------------------------//

    /** Check if call audio routing is allowed by the current policy values */
    val isCallEstablishAllowed: Boolean
        get() = audioPolicy.getCallEstablishPolicy() != POLICY_NOT_ALLOWED

    /** Covert the current policy value to a string representation for use with HFP */
    fun toAndroidAtCommand(): String {
        val command =
            "+ANDROID=${HFP_SET_SINK_AUDIO_POLICY_ID}," +
                "${audioPolicy.callEstablishPolicy}," +
                "${audioPolicy.activeDevicePolicyAfterConnection}," +
                "${audioPolicy.inBandRingtonePolicy}"
        debug("toAndroidAtCommand(): $command")
        return command
    }

    // -------------------------------------------------------------------------------------------//
    // LEGACY AUDIO ROUTE POLICY                                                                  //
    // -------------------------------------------------------------------------------------------//

    /**
     * Get or Set the legacy audio route allowed value.
     *
     * This represents whether audio routing to the HF device is allowed at all.
     *
     * For backward compatibility with the new BluetoothHeadsetClient#setAudioRouteAllowed() APIs we
     * map this legacy audio route allowed value to the new call establish policy. This allows tje
     * two values to be used interchangeably, while still allowing for more fine grained control
     * with the new audio policy. The most recent write, via either mechanism, wins.
     *
     * Additional compatibility rules apply to update the connecting time and in band ringtone
     * policies when this value is set, which are described in the method implementation.
     */
    var isLegacyAudioRouteAllowed: Boolean
        get() = isCallEstablishAllowed
        set(allowed) {
            debug("setLegacyAudioRouteAllowed(allowed=$allowed)")

            val establishPolicy = if (allowed) POLICY_ALLOWED else POLICY_NOT_ALLOWED

            /*
             * Backward compatibility for BluetoothHeadsetClient#setAudioRouteAllowed()
             *
             * Set default policies if
             *  1. need to set audio policy from system props
             *  2. remote device supports audio policy
             */
            if (legacyForceSendAudioPolicy) {
                // set connecting policy to POLICY_ALLOWED if allowed=true, otherwise set to the
                // default value. Use the default value for in band ringtone
                val connectingTimePolicy =
                    if (allowed) POLICY_ALLOWED else connectingTimePolicyDefault

                audioPolicy =
                    BluetoothSinkAudioPolicy.Builder(audioPolicy)
                        .setCallEstablishPolicy(establishPolicy)
                        .setActiveDevicePolicyAfterConnection(connectingTimePolicy)
                        .setInBandRingtonePolicy(inBandRingtonePolicyDefault)
                        .build()
            } else {
                audioPolicy =
                    BluetoothSinkAudioPolicy.Builder(audioPolicy)
                        .setCallEstablishPolicy(establishPolicy)
                        .build()
            }
        }

    // -------------------------------------------------------------------------------------------//
    // DEBUG / UTILITIES                                                                          //
    // -------------------------------------------------------------------------------------------//

    private fun debug(message: String) {
        Log.d(TAG, "[$device]: $message")
    }

    override fun toString(): String {
        return "HeadsetClientAudioRoutePolicy{" +
            "device=$device, " +
            "audioPolicy=$audioPolicy, " +
            "isLegacyAudioRouteAllowed=$isLegacyAudioRouteAllowed, " +
            "legacyForceSendAudioPolicy=$legacyForceSendAudioPolicy}"
    }

    companion object {
        private val TAG: String = HeadsetClientAudioRoutePolicy::class.java.getSimpleName()

        /** handles the value of [BluetoothSinkAudioPolicy] from system property */
        private fun getAudioPolicySystemProp(propKey: String): Int {
            var prop = SystemProperties.getInt(propKey, POLICY_UNCONFIGURED)
            if (prop < POLICY_UNCONFIGURED || prop > POLICY_NOT_ALLOWED) {
                prop = POLICY_UNCONFIGURED
            }
            return prop
        }
    }
}
