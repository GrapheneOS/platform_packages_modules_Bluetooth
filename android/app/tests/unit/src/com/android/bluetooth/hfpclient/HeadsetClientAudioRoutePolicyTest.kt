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
import android.content.pm.PackageManager
import android.content.pm.PackageManager.FEATURE_WATCH
import android.os.SystemProperties
import com.android.bluetooth.TestUtils
import com.android.dx.mockito.inline.extended.ExtendedMockito
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.StaticMockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentMatchers.anyBoolean
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mock
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.whenever

// Note: Ensure you have the correct import for StaticMockitoRule based on your branch.
// It is usually found at com.android.modules.utils.testing.StaticMockitoRule
// or com.android.bluetooth.testing.StaticMockitoRule.

@RunWith(BluetoothTestRunner::class)
class HeadsetClientAudioRoutePolicyTest {
    @get:Rule val mockitoRule = StaticMockitoRule(SystemProperties::class.java)

    private final val INITIAL_ROUTE_ENABLED_PROP: String =
        "bluetooth.headset_client.initial_audio_route.enabled"

    @Mock private lateinit var mockDevice: BluetoothDevice
    @Mock private lateinit var mockContext: Context
    @Mock private lateinit var mockPackageManager: PackageManager

    private final val FORCE_ENABLED_PROP: String =
        "bluetooth.headset_client.audio_policy.force_enabled"
    private final val CONNECTING_TIME_PROP: String =
        "bluetooth.headset_client.audio_policy.connecting_time.config"
    private final val INBAND_RING_PROP: String =
        "bluetooth.headset_client.audio_policy.in_band_ringtone.config"
    private final val UNSET: Int = -1
    private final val FALSE: Int = 0
    private final val TRUE: Int = 1

    @Before
    fun setup() {
        // Not a watch by default
        doReturn(mockPackageManager).whenever(mockContext).getPackageManager()
        doReturn(false).whenever(mockPackageManager).hasSystemFeature(FEATURE_WATCH)
    }

    // ---------------------------------------------------------------------------------------------
    // INIT
    // ---------------------------------------------------------------------------------------------

    // is watch

    @Test
    fun testInit_isWatch_callEstablishAllowed() {
        setupPreconditions(isWatch = true, initialRouteEnabled = TRUE)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        assertThat(policy.isCallEstablishAllowed).isTrue()
        assertThat(policy.isLegacyAudioRouteAllowed).isTrue()
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInit_isWatch_callEstablishNotAllowed() {
        setupPreconditions(isWatch = true, initialRouteEnabled = FALSE)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        assertThat(policy.isCallEstablishAllowed).isFalse()
        assertThat(policy.isLegacyAudioRouteAllowed).isFalse()
        assertAudioPolicy(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInit_isWatch_callEstablishNotSet() {
        setupPreconditions(isWatch = true, initialRouteEnabled = UNSET)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        assertThat(policy.isCallEstablishAllowed).isFalse()
        assertThat(policy.isLegacyAudioRouteAllowed).isFalse()
        assertAudioPolicy(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    // not watch

    @Test
    fun testInit_isNotWatch_callEstablishAllowed() {
        setupPreconditions(isWatch = false, initialRouteEnabled = TRUE)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        assertThat(policy.isCallEstablishAllowed).isTrue()
        assertThat(policy.isLegacyAudioRouteAllowed).isTrue()
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInit_isNotWatch_callEstablishNotAllowed() {
        setupPreconditions(isWatch = false, initialRouteEnabled = FALSE)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        assertThat(policy.isCallEstablishAllowed).isFalse()
        assertThat(policy.isLegacyAudioRouteAllowed).isFalse()
        assertAudioPolicy(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInit_isNotWatch_callEstablishNotSet() {
        setupPreconditions(isWatch = false, initialRouteEnabled = UNSET)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        assertThat(policy.isCallEstablishAllowed).isTrue()
        assertThat(policy.isLegacyAudioRouteAllowed).isTrue()
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    // Setting other defaults for the legacy method doesn't impact the policy

    @Test
    fun testInitConnectingTimePolicyAllowed() {
        setupPreconditions(connectingTimePolicy = POLICY_ALLOWED)
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_ALLOWED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInitConnectingTimePolicyNotAllowed() {
        setupPreconditions(connectingTimePolicy = POLICY_NOT_ALLOWED)
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInitConnectingTimePolicyUnset() {
        setupPreconditions(connectingTimePolicy = UNSET)
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testInitInBandRingtonePolicyAllowed() {
        setupPreconditions(inBandRingtonePolicy = POLICY_ALLOWED)
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_ALLOWED, policy)
    }

    @Test
    fun testInitInBandRingtonePolicyNotAllowed() {
        setupPreconditions(inBandRingtonePolicy = POLICY_NOT_ALLOWED)
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_NOT_ALLOWED, policy)
    }

    @Test
    fun testInitInBandRingtonePolicyUnset() {
        setupPreconditions(inBandRingtonePolicy = UNSET)
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    // ---------------------------------------------------------------------------------------------
    // UPDATE POLICY (BluetoothSinkAudioPolicy)
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testSetAudioPolicy_updatesState() {
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)

        for (callEstablishPolicy in POLICY_UNCONFIGURED..POLICY_NOT_ALLOWED) {
            for (connectingTimePolicy in POLICY_UNCONFIGURED..POLICY_NOT_ALLOWED) {
                for (inBandRingtonePolicy in POLICY_UNCONFIGURED..POLICY_NOT_ALLOWED) {
                    val newPolicy =
                        BluetoothSinkAudioPolicy.Builder()
                            .setCallEstablishPolicy(callEstablishPolicy)
                            .setActiveDevicePolicyAfterConnection(connectingTimePolicy)
                            .setInBandRingtonePolicy(inBandRingtonePolicy)
                            .build()

                    policy.audioPolicy = newPolicy

                    val expected = callEstablishPolicy != POLICY_NOT_ALLOWED
                    assertThat(policy.isCallEstablishAllowed).isEqualTo(expected)
                    assertThat(policy.isLegacyAudioRouteAllowed).isEqualTo(expected)
                    assertAudioPolicy(
                        callEstablishPolicy,
                        connectingTimePolicy,
                        inBandRingtonePolicy,
                        policy,
                    )
                    assertAtCommand(
                        callEstablishPolicy,
                        connectingTimePolicy,
                        inBandRingtonePolicy,
                        policy,
                    )
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // UPDATE POLICY (LEGACY)
    // ---------------------------------------------------------------------------------------------

    // force => true
    //  - establish and legacy route enabled: use given value
    //  - connecting time: use true if given true, else default sysprop
    //  - inband: use default sysprop always

    @Test
    fun testLegacyAudioRouteAllowed_forceEnabled_setTrue_updatesValuesWithCompatibility() {
        setupPreconditions(
            isWatch = false,
            forceEnabled = TRUE,
            connectingTimePolicy = POLICY_NOT_ALLOWED,
        )

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        policy.isLegacyAudioRouteAllowed = true

        assertThat(policy.isCallEstablishAllowed).isTrue()
        assertThat(policy.isLegacyAudioRouteAllowed).isTrue()
        assertAudioPolicy(POLICY_ALLOWED, POLICY_ALLOWED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_ALLOWED, POLICY_ALLOWED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testLegacyAudioRouteAllowed_forceEnabled_setFalse_updatesValuesWithCompatibility() {
        setupPreconditions(
            isWatch = false,
            forceEnabled = TRUE,
            connectingTimePolicy = POLICY_ALLOWED,
        )

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        policy.isLegacyAudioRouteAllowed = false

        assertThat(policy.isCallEstablishAllowed).isFalse()
        assertThat(policy.isLegacyAudioRouteAllowed).isFalse()

        assertAudioPolicy(POLICY_NOT_ALLOWED, POLICY_ALLOWED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_NOT_ALLOWED, POLICY_ALLOWED, POLICY_UNCONFIGURED, policy)
    }

    // force => false
    //  - establish and legacy route enabled: use given value
    //  - connecting time: use existing value
    //  - inband: use existing value

    @Test
    fun testLegacyAudioRouteAllowed_forceNotEnabled_setTrue_onlyUpdatesCallEstablishmentPolicy() {
        setupPreconditions(isWatch = false, forceEnabled = FALSE, initialRouteEnabled = FALSE)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)

        policy.isLegacyAudioRouteAllowed = true

        assertThat(policy.isCallEstablishAllowed).isTrue()
        assertThat(policy.isLegacyAudioRouteAllowed).isTrue()
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    @Test
    fun testLegacyAudioRouteAllowed_forceNotEnabled_setFalse_onlyUpdatesCallEstablishmentPolicy() {
        setupPreconditions(isWatch = false, forceEnabled = FALSE)

        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)
        assertAudioPolicy(POLICY_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)

        policy.isLegacyAudioRouteAllowed = false

        assertThat(policy.isCallEstablishAllowed).isFalse()
        assertThat(policy.isLegacyAudioRouteAllowed).isFalse()
        assertAudioPolicy(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
        assertAtCommand(POLICY_NOT_ALLOWED, POLICY_UNCONFIGURED, POLICY_UNCONFIGURED, policy)
    }

    // ---------------------------------------------------------------------------------------------
    // AT COMMAND
    // ---------------------------------------------------------------------------------------------

    @Test
    fun testToAndroidAtCommand_formatsCorrectly() {
        val policy = HeadsetClientAudioRoutePolicy(mockDevice, mockContext)

        policy.audioPolicy =
            BluetoothSinkAudioPolicy.Builder()
                .setCallEstablishPolicy(POLICY_ALLOWED)
                .setActiveDevicePolicyAfterConnection(POLICY_NOT_ALLOWED)
                .setInBandRingtonePolicy(POLICY_UNCONFIGURED)
                .build()

        val expectedString =
            "+ANDROID=$HFP_SET_SINK_AUDIO_POLICY_ID," +
                "$POLICY_ALLOWED,$POLICY_NOT_ALLOWED,$POLICY_UNCONFIGURED"

        assertThat(policy.toAndroidAtCommand()).isEqualTo(expectedString)
    }

    // ---------------------------------------------------------------------------------------------
    // UTILITIES
    // ---------------------------------------------------------------------------------------------

    private fun setupPreconditions(
        isWatch: Boolean = false,
        initialRouteEnabled: Int = UNSET,
        connectingTimePolicy: Int = UNSET,
        inBandRingtonePolicy: Int = UNSET,
        forceEnabled: Int = UNSET,
    ) {
        doReturn(isWatch).whenever(mockPackageManager).hasSystemFeature(FEATURE_WATCH)

        // Mock all system property calls to return the default value by default, as if they're all
        // unset
        ExtendedMockito.`when`(SystemProperties.getBoolean(anyString(), anyBoolean())).thenAnswer {
            invocation ->
            invocation.getArgument<Boolean>(1)
        }
        ExtendedMockito.`when`(SystemProperties.getInt(anyString(), anyInt())).thenAnswer {
            invocation ->
            invocation.getArgument<Int>(1)
        }

        // If explicit values were given, use them
        if (initialRouteEnabled != UNSET) {
            TestUtils.mockSystemPropertyGet(
                INITIAL_ROUTE_ENABLED_PROP,
                (initialRouteEnabled == TRUE),
            )
        }

        if (connectingTimePolicy != UNSET) {
            ExtendedMockito.doReturn(connectingTimePolicy).`when` {
                SystemProperties.getInt(eq(CONNECTING_TIME_PROP), anyInt())
            }
        }

        if (inBandRingtonePolicy != UNSET) {
            ExtendedMockito.doReturn(inBandRingtonePolicy).`when` {
                SystemProperties.getInt(eq(INBAND_RING_PROP), anyInt())
            }
        }

        if (forceEnabled != UNSET) {
            TestUtils.mockSystemPropertyGet(FORCE_ENABLED_PROP, (forceEnabled == TRUE))
        }
    }

    private fun assertAudioPolicy(
        callEstablishPolicy: Int,
        connectingTimePolicy: Int,
        inBandRingtonePolicy: Int,
        policy: HeadsetClientAudioRoutePolicy,
    ) {
        val expected =
            BluetoothSinkAudioPolicy.Builder()
                .setCallEstablishPolicy(callEstablishPolicy)
                .setActiveDevicePolicyAfterConnection(connectingTimePolicy)
                .setInBandRingtonePolicy(inBandRingtonePolicy)
                .build()
        assertThat(policy).isNotNull()
        assertThat(policy.audioPolicy).isEqualTo(expected)
    }

    private fun assertAtCommand(
        callEstablishPolicy: Int,
        connectingTimePolicy: Int,
        inBandRingtonePolicy: Int,
        policy: HeadsetClientAudioRoutePolicy,
    ) {
        val atCommand = policy.toAndroidAtCommand()
        val expected =
            "+ANDROID=$HFP_SET_SINK_AUDIO_POLICY_ID," +
                "$callEstablishPolicy,$connectingTimePolicy,$inBandRingtonePolicy"
        assertThat(atCommand).isEqualTo(expected)
    }
}
