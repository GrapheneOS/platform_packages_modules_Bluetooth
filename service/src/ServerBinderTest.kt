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

import android.Manifest.permission.DUMP
import android.Manifest.permission.LOCAL_MAC_ADDRESS
import android.app.Application
import android.bluetooth.IBluetoothManager.BT_SNOOP_LOG_MODE_DISABLED
import android.bluetooth.IBluetoothManager.BT_SNOOP_LOG_MODE_FILTERED
import android.bluetooth.IBluetoothManager.BT_SNOOP_LOG_MODE_FULL
import android.bluetooth.IBluetoothManagerCallback
import android.content.AttributionSource
import android.content.Context
import android.os.HandlerThread
import android.os.IBinder
import android.os.Process
import android.os.UserManager
import android.permission.PermissionManager
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.core.app.ApplicationProvider
import androidx.test.filters.SmallTest
import com.android.modules.utils.build.SdkLevel
import com.android.server.bluetooth.BluetoothManagerServiceApi
import com.android.server.bluetooth.ChangeIds.ENFORCE_LOCAL_MAC_ADDRESS
import com.android.server.bluetooth.ServerBinder
import com.android.tests.bluetooth.FlagsWrapper
import com.google.common.truth.Truth.assertThat
import java.io.FileDescriptor
import kotlin.test.assertFailsWith
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.MockedStatic
import org.mockito.Mockito.mockStatic
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.ParameterizedRobolectricTestRunner.Parameters
import org.robolectric.Shadows.shadowOf

@SmallTest
@RunWith(ParameterizedRobolectricTestRunner::class)
@kotlinx.coroutines.ExperimentalCoroutinesApi
class ServerBinderTest(private val flags: FlagsWrapper) {
    @get:Rule val setFlagsRule = SetFlagsRule(flags.flags)

    private val callback: IBluetoothManagerCallback.Stub = mock()
    private val tokenBinder: IBinder = mock()
    private val api: BluetoothManagerServiceApi = mock()

    private val application: Application = ApplicationProvider.getApplicationContext()
    private val context: Context = application
    private val source = AttributionSource.myAttributionSource()
    private val looper = HandlerThread("ServerBinderTest").apply { start() }.looper

    private val userManager = context.getSystemService(UserManager::class.java)

    private lateinit var permissionManager: PermissionManager
    private lateinit var binder: ServerBinder
    private lateinit var sdkLevelMock: MockedStatic<SdkLevel>

    @Before
    fun setUp() {
        sdkLevelMock = mockStatic(SdkLevel::class.java)

        BluetoothComponentTest.setupComponent()
        BluetoothRestrictionTest.setup()

        permissionManager = PermissionCheckerTest.initializePermissionManager()
        binder = ServerBinder(looper, api, context, permissionManager)
    }

    @After
    fun tearDown() {
        sdkLevelMock.close()
    }

    @Test
    fun registerAdapter() {
        binder.registerAdapter(callback)
        verify(api).registerAdapter(any())
    }

    @Test
    fun unregisterAdapter() {
        binder.unregisterAdapter(callback)
        verify(api).unregisterAdapter(any())
    }

    @Test
    fun enable() {
        grantBluetoothConnect()
        binder.enable(source)
        verify(api).enable(any(), eq(source.packageName!!))

        enforceFalseReturnWhenBluetoothDisallowed { binder.enable(source) }
    }

    @Test
    fun enableNoAutoConnectAsNfc() {
        shadowOf(context.packageManager).setPackagesForUid(Process.NFC_UID, "nfc")
        val sourceFromNfc = AttributionSource.Builder(Process.NFC_UID).setPackageName("nfc").build()

        grantBluetoothConnect()
        binder.enableNoAutoConnect(sourceFromNfc)
        verify(api).enableNoAutoConnect(eq(sourceFromNfc.packageName!!))

        enforceFalseReturnWhenBluetoothDisallowed { binder.enableNoAutoConnect(sourceFromNfc) }
    }

    @Test
    fun enableNoAutoConnect_failsWhenNotNfc() {
        grantBluetoothConnect()
        assertFailsWith<SecurityException> { binder.enableNoAutoConnect(source) }
    }

    @Test
    fun disable() {
        assertFailsWith<SecurityException> { binder.disable(source, true) }
        grantBluetoothConnect()
        binder.disable(source, true)
        verify(api).disable(eq(source.packageName!!), eq(true))

        assertFailsWith<SecurityException> { binder.disable(source, false) }
        PermissionCheckerTest.grantBluetoothPrivileged()
        binder.disable(source, false)
        verify(api).disable(eq(source.packageName!!), eq(false))

        enforceFalseReturnWhenBluetoothDisallowed { binder.disable(source, true) }
    }

    @Test
    fun getStateFromSystemServer() {
        binder.getState()
    }

    @Test
    fun isBleScanAvailable() {
        binder.isBleScanAvailable()
    }

    @Test
    fun enableBle() {
        enforceFalseReturnWhenBluetoothDisallowed { binder.enableBle(source, tokenBinder) }
    }

    @Test
    fun factoryReset() {
        PermissionCheckerTest.grantBluetoothPrivileged()
        grantBluetoothConnect()
        binder.factoryReset(source)
    }

    @Test
    fun disableBle() {
        enforceFalseReturnWhenBluetoothDisallowed { binder.disableBle(source, tokenBinder) }
    }

    @Test
    fun setGetBtHciSnoopLogMode() {
        assertFailsWith<SecurityException> { binder.setBtHciSnoopLogMode(BT_SNOOP_LOG_MODE_FULL) }
        assertFailsWith<SecurityException> { binder.getBtHciSnoopLogMode() }

        PermissionCheckerTest.grantBluetoothPrivileged()

        binder.setBtHciSnoopLogMode(BT_SNOOP_LOG_MODE_DISABLED)
        assertThat(binder.getBtHciSnoopLogMode()).isEqualTo(BT_SNOOP_LOG_MODE_DISABLED)
        binder.setBtHciSnoopLogMode(BT_SNOOP_LOG_MODE_FILTERED)
        assertThat(binder.getBtHciSnoopLogMode()).isEqualTo(BT_SNOOP_LOG_MODE_FILTERED)
        binder.setBtHciSnoopLogMode(BT_SNOOP_LOG_MODE_FULL)
        assertThat(binder.getBtHciSnoopLogMode()).isEqualTo(BT_SNOOP_LOG_MODE_FULL)
        binder.setBtHciSnoopLogMode(99)
        assertThat(binder.getBtHciSnoopLogMode()).isEqualTo(BT_SNOOP_LOG_MODE_DISABLED)
    }

    @Test
    // @DisableCompatChanges(ChangeIds.ENFORCE_LOCAL_MAC_ADDRESS) // Doesn't work in robolectric
    fun getAddressOldSdk() {
        PermissionCheckerTest.DisableCompatChanges(ENFORCE_LOCAL_MAC_ADDRESS, source.uid)
        grantBluetoothConnect()
        binder.getAddress(source)
        grantLocalMacAddress()
        binder.getAddress(source)
    }

    @Test
    // @EnableCompatChanges(ChangeIds.ENFORCE_LOCAL_MAC_ADDRESS) // Doesn't work in robolectric
    fun getAddress() {
        PermissionCheckerTest.EnableCompatChanges(ENFORCE_LOCAL_MAC_ADDRESS, source.uid)
        grantBluetoothConnect()
        assertFailsWith<SecurityException> { binder.getAddress(source) }
        grantLocalMacAddress()
        binder.getAddress(source)
        denyBluetoothConnect()
        assertFailsWith<SecurityException> { binder.getAddress(source) }
    }

    @Test
    fun name() {
        grantBluetoothConnect()
        assertFailsWith<IllegalArgumentException> { binder.setName("hey".repeat(300), source) }
        binder.setName(null, source)
        binder.setName("hey", source)
        binder.getName(source)
    }

    @Test
    fun name_permissionDenied() {
        doReturn(PermissionManager.PERMISSION_SOFT_DENIED)
            .whenever(permissionManager)
            .checkPermissionForDataDeliveryFromDataSource(any(), any(), any())

        assertThat(binder.getName(source)).isNull()
        binder.setName("name", source)
    }

    @Test
    fun factoryReset_permissionDenied() {
        PermissionCheckerTest.grantBluetoothPrivileged()
        doReturn(PermissionManager.PERMISSION_SOFT_DENIED)
            .whenever(permissionManager)
            .checkPermissionForDataDeliveryFromDataSource(any(), any(), any())

        assertThat(binder.factoryReset(source)).isFalse()
    }

    @Test
    fun enable_nullPackage() {
        val nullPkgSource =
            AttributionSource.Builder(Process.SYSTEM_UID).setPackageName(null).build()

        assertFailsWith<IllegalArgumentException> { binder.enable(nullPkgSource) }
    }

    @Test
    fun enable_androidWithoutTag_AfterCinnamon() {
        sdkLevelMock.`when`<Boolean> { SdkLevel.isAtLeastC() }.thenReturn(true)
        shadowOf(context.packageManager).setPackagesForUid(Process.SYSTEM_UID, "android")
        grantBluetoothConnect()

        val sourceNoTag =
            AttributionSource.Builder(Process.SYSTEM_UID)
                .setPackageName("android")
                .setAttributionTag(null)
                .build()

        assertFailsWith<IllegalArgumentException> { binder.enable(sourceNoTag) }
    }

    @Test
    fun enable_androidWithTag_AfterCinnamon() {
        sdkLevelMock.`when`<Boolean> { SdkLevel.isAtLeastC() }.thenReturn(true)
        shadowOf(context.packageManager).setPackagesForUid(Process.SYSTEM_UID, "android")
        grantBluetoothConnect()

        val sourceWithTag =
            AttributionSource.Builder(Process.SYSTEM_UID)
                .setPackageName("android")
                .setAttributionTag("tag")
                .build()

        binder.enable(sourceWithTag)
        verify(api).enable(any(), eq("android/tag"))
    }

    @Test
    fun enable_androidWithoutTag_BeforeCinnamon() {
        sdkLevelMock.`when`<Boolean> { SdkLevel.isAtLeastC() }.thenReturn(false)
        shadowOf(context.packageManager).setPackagesForUid(Process.SYSTEM_UID, "android")
        grantBluetoothConnect()

        val sourceNoTag =
            AttributionSource.Builder(Process.SYSTEM_UID)
                .setPackageName("android")
                .setAttributionTag(null)
                .build()

        binder.enable(sourceNoTag)
        verify(api).enable(any(), eq("android"))
    }

    @Test
    fun enable_androidWithTag_BeforeCinnamon() {
        sdkLevelMock.`when`<Boolean> { SdkLevel.isAtLeastC() }.thenReturn(false)
        shadowOf(context.packageManager).setPackagesForUid(Process.SYSTEM_UID, "android")
        grantBluetoothConnect()

        val sourceTag =
            AttributionSource.Builder(Process.SYSTEM_UID)
                .setPackageName("android")
                .setAttributionTag("tag")
                .build()

        binder.enable(sourceTag)
        verify(api).enable(any(), eq("android/tag"))
    }

    @Test
    fun autoOn() {
        assertFailsWith<SecurityException> { binder.isAutoOnSupported() }
        assertFailsWith<SecurityException> { binder.isAutoOnEnabled() }
        assertFailsWith<SecurityException> { binder.setAutoOnEnabled(true) }

        PermissionCheckerTest.grantBluetoothPrivileged()

        binder.isAutoOnSupported()
        binder.isAutoOnEnabled()
        binder.setAutoOnEnabled(true)
    }

    @Test
    fun constructor_defaultPermissionManager() {
        assertThat(ServerBinder(looper, api, context)).isNotNull()
    }

    @Test
    fun dump() {
        val fd = FileDescriptor.out
        val args = emptyArray<String>()

        assertFailsWith<SecurityException> { binder.dump(fd, args) }

        shadowOf(application).grantPermissions(DUMP)

        binder.dump(fd, args)
        verify(api).dump(eq(fd), any(), any())
    }

    private fun enforceFalseReturnWhenBluetoothDisallowed(binderCall: () -> Boolean) {
        BluetoothRestrictionTest.disallowBluetooth()
        assertThat(binderCall()).isFalse()
        BluetoothRestrictionTest.allowBluetooth()
    }

    private fun grantBluetoothConnect() {
        PermissionCheckerTest.grantBluetoothConnect(permissionManager)
    }

    private fun denyBluetoothConnect() {
        PermissionCheckerTest.denyBluetoothConnect(permissionManager)
    }

    private fun grantLocalMacAddress() = shadowOf(application).grantPermissions(LOCAL_MAC_ADDRESS)

    companion object {
        @JvmStatic @Parameters(name = "{0}") fun getParams() = FlagsWrapper.progressionOf()
    }
}
