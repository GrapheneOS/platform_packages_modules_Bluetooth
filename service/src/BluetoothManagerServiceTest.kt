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

package com.android.server.bluetooth.test

import android.app.Application
import android.content.ComponentName
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.os.Looper
import android.os.UserHandle
import android.provider.Settings.Global
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.truth.content.IntentSubject.assertThat
import com.android.server.bluetooth.BluetoothAdapterState
import com.android.server.bluetooth.BluetoothManagerServiceNew
import com.android.server.bluetooth.SharingRestriction
import com.android.server.bluetooth.airplane.test.ModeListenerTest as AirplaneModeListenerTest
import com.android.server.bluetooth.satellite.test.ModeListenerTest as SatelliteModeListenerTest
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.AfterClass
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowSystemProperties

@RunWith(RobolectricTestRunner::class)
@ExperimentalCoroutinesApi
@kotlin.time.ExperimentalTime
class BluetoothManagerServiceTest {
    private val context = ApplicationProvider.getApplicationContext<Application>()
    private val looper = Looper.getMainLooper()

    private val user = UserHandle.of(10)
    private val userContext = context.createContextAsUser(user, 0)
    private val resolver = context.contentResolver

    @Before
    fun setup() {
        com.android.server.bluetooth.airplane.initialize(looper, resolver) {}
        com.android.server.bluetooth.satellite.initialize(looper, resolver) {}
        BleScanSettingListenerTest.startListener(looper, resolver) {}
        BluetoothRestrictionTest.setup()
    }

    private fun enableBleScanSetting() {
        BleScanSettingListenerTest.enableSetting(resolver, looper)
    }

    private fun disableBleScanSetting() {
        BleScanSettingListenerTest.disableSetting(resolver, looper)
    }

    private fun enableAirplaneMode() {
        AirplaneModeListenerTest.setupAirplaneModeToOn(resolver, looper)
    }

    private fun enableSatelliteMode() {
        SatelliteModeListenerTest.setupSatelliteModeToOn(resolver, looper)
    }

    private fun createBms() =
        BluetoothManagerServiceNew(
            userContext,
            looper,
            user,
            BluetoothComponentTest.setupComponent(),
            false,
        )

    @Test
    fun initialize_fetchProperName() = runTest {
        ShadowSystemProperties.override("ro.product.model", "")
        var m = createBms()
        assertThat(m.getName()).isEqualTo("Android")

        ShadowSystemProperties.override("ro.product.model", "product_model")
        m = createBms()
        assertThat(m.getName()).isEqualTo("product_model")

        Global.putString(context.contentResolver, Global.DEVICE_NAME, "global_name")
        m = createBms()
        assertThat(m.getName()).isEqualTo("global_name")

        ShadowSystemProperties.override("bluetooth.device.default_name", "bluetooth_default_name")
        m = createBms()
        assertThat(m.getName()).isEqualTo("bluetooth_default_name")
    }

    @Test
    fun setName_thenReboot() = runTest {
        val name = "What a wonderful name"
        var m = createBms()
        m.setName(name)
        assertThat(m.getName()).isEqualTo(name)

        // reboot
        m = createBms()
        assertThat(m.getName()).isEqualTo(name)
    }

    @Test
    fun setNameTwice_onlySentIntentOnce() = runTest {
        val name = "What a wonderful name"
        var m = createBms()
        m.setName(name)
        m.setName(name)
        assertThat(m.getName()).isEqualTo(name)
        val intentBroadcasted = shadowOf(context as ContextWrapper).getBroadcastIntentsForUser(user)
        // TODO add sendBroadcastAsUser(_, _, _, BroadcastOptions) to Robolectric framework
        // assertThat(intentBroadcasted).hasSize(1)
        // assertThat(intentBroadcasted.get(0)).run {
        //     hasAction(ACTION_LOCAL_NAME_CHANGED)
        //     extras().string(EXTRA_LOCAL_NAME).isEqualTo(name)
        // }
    }

    @Test
    fun resetName_useDefault() = runTest {
        val defaultName = "bluetooth_default_name"
        val name = "What a wonderful name"
        var m = createBms()
        m.setName(name)
        assertThat(m.getName()).isEqualTo(name)

        ShadowSystemProperties.override("bluetooth.device.default_name", defaultName)
        m.setName(null)
        assertThat(m.getName()).isEqualTo(defaultName)

        // reboot
        m = createBms()
        assertThat(m.getName()).isEqualTo(defaultName)
    }

    @Test
    fun isBleScanAvailable_default_false() = runTest {
        val m = createBms()
        assertThat(m.isBleScanAvailable()).isFalse()
    }

    @Test
    fun isBleScanAvailable_whenScanAllowed_true() = runTest {
        val m = createBms()
        enableBleScanSetting()
        assertThat(m.isBleScanAvailable()).isTrue()
    }

    @Test
    fun isBleScanAvailable_whenAirplaneModeOn_false() = runTest {
        val m = createBms()
        enableBleScanSetting()
        enableAirplaneMode()
        assertThat(m.isBleScanAvailable()).isFalse()
    }

    @Test
    fun isBleScanAvailable_whenAirplaneModeOnButEnabled_true() = runTest {
        val m = createBms()
        enableBleScanSetting()
        enableAirplaneMode()
        m.enable(0, "test")
        assertThat(m.isBleScanAvailable()).isTrue()
    }

    @Test
    fun isBleScanAvailable_whenSatelliteModeOn_false() = runTest {
        val m = createBms()
        enableBleScanSetting()
        enableSatelliteMode()
        assertThat(m.isBleScanAvailable()).isFalse()
    }

    @Test
    fun onRestrictionChange_whenBluetoothDisallowed_disablesSharing() = runTest {
        val m = createBms()

        BluetoothRestrictionTest.disallowBluetooth()

        m.onRestrictionChange()

        val pm = context.packageManager
        val bluetoothPackageName = "com.android.bluetooth"

        SharingRestriction.oppActivities.forEach { activityName ->
            val state =
                pm.getComponentEnabledSetting(ComponentName(bluetoothPackageName, activityName))
            assertThat(state).isEqualTo(PackageManager.COMPONENT_ENABLED_STATE_DISABLED)
        }
    }

    @Test
    fun getBluetoothPersistedState_default_returnsOne() = runTest {
        val m = createBms()
        assertThat(m.getBluetoothPersistedState())
            .isEqualTo(BluetoothManagerServiceNew.BLUETOOTH_ON)
    }

    @Test
    fun getBluetoothPersistedState_whenSet_returnsValue() = runTest {
        val m = createBms()
        Global.putInt(resolver, Global.BLUETOOTH_ON, BluetoothManagerServiceNew.BLUETOOTH_OFF)
        assertThat(m.getBluetoothPersistedState())
            .isEqualTo(BluetoothManagerServiceNew.BLUETOOTH_OFF)
    }

    @Test
    fun setBluetoothPersistedState_updatesSettings() = runTest {
        val m = createBms()
        m.setBluetoothPersistedState(BluetoothManagerServiceNew.BLUETOOTH_OFF)
        assertThat(Global.getInt(resolver, Global.BLUETOOTH_ON, -1))
            .isEqualTo(BluetoothManagerServiceNew.BLUETOOTH_OFF)
    }

    @Test
    fun isBluetoothPersistedStateOn_whenZero_false() = runTest {
        val m = createBms()
        Global.putInt(resolver, Global.BLUETOOTH_ON, BluetoothManagerServiceNew.BLUETOOTH_OFF)
        assertThat(m.isBluetoothPersistedStateOn()).isFalse()
    }

    @Test
    fun isBluetoothPersistedStateOn_whenOne_true() = runTest {
        val m = createBms()
        Global.putInt(resolver, Global.BLUETOOTH_ON, BluetoothManagerServiceNew.BLUETOOTH_ON)
        assertThat(m.isBluetoothPersistedStateOn()).isTrue()
    }

    @Test
    fun isBluetoothPersistedStateOn_whenTwo_true_forwardCompatibility() = runTest {
        val BLUETOOTH_ON_AIRPLANE = 2 // Legacy value that is no longer used
        val m = createBms()
        Global.putInt(resolver, Global.BLUETOOTH_ON, BLUETOOTH_ON_AIRPLANE)
        assertThat(m.isBluetoothPersistedStateOn()).isTrue()
    }

    companion object {
        @BeforeClass
        @JvmStatic
        fun beforeClass() {
            BluetoothAdapterState.disableCacheForTesting = true
        }

        @AfterClass
        @JvmStatic
        fun afterClass() {
            BluetoothAdapterState.disableCacheForTesting = false
        }
    }
}
