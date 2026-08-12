/*
 * Copyright (C) 2025 The Android Open Source Project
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

package com.android.bluetooth

import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.annotation.IntRange
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.AddressType
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Resources
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.btservice.ProfileManager
import com.android.bluetooth.le_scan.ScannerId
import com.android.bluetooth.profile.ProfileService
import com.google.common.truth.Truth.assertThat
import java.util.Optional
import org.hamcrest.Matcher
import org.hamcrest.core.AllOf.allOf
import org.mockito.Mockito
import org.mockito.Mockito.lenient
import org.mockito.hamcrest.MockitoHamcrest
import org.mockito.kotlin.KStubbing
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.spy
import org.mockito.kotlin.whenever

private val context: Context
    get() = InstrumentationRegistry.getInstrumentation().context

internal val manager: BluetoothManager
    get() = context.getSystemService(BluetoothManager::class.java)

internal val adapter: BluetoothAdapter
    get() = manager.adapter

internal fun getTestDevice(@IntRange(from = 0x00, to = 0xFF) id: Int): BluetoothDevice {
    assertThat(id).isAtMost(0xFF)
    val address = "00:01:02:03:04:${String.format("%02X", id)}"
    return getTestDevice(address)
}

internal fun getTestDevice(
    address: String,
    addressType: Int = BluetoothDevice.ADDRESS_TYPE_PUBLIC,
): BluetoothDevice =
    mock<BluetoothDevice>().apply {
        doReturn(address).whenever(this).address
        doReturn(address).whenever(this).toString()
        doReturn(addressType).whenever(this).addressType
    }

internal fun getRealDevice(@IntRange(from = 0x00, to = 0xFF) id: Int): BluetoothDevice {
    assertThat(id).isAtMost(0xFF)
    val address = "00:01:02:03:04:${String.format("%02X", id)}"
    return getRealDevice(address)
}

internal fun getRealDevice(
    address: String,
    @AddressType type: Int = BluetoothDevice.ADDRESS_TYPE_PUBLIC,
): BluetoothDevice {
    assertThat(BluetoothAdapter.checkBluetoothAddress(address)).isTrue()
    return adapter.getRemoteLeDevice(address, type)
}

internal fun Context.mockBluetoothManager() = mockGetSystemService(manager)

internal inline fun <reified T : Any> Context.mockGetSystemService(service: T = mock()) {
    val serviceClass = T::class.java
    val serviceName = context.getSystemServiceName(serviceClass)!!
    doReturn(service).whenever(this).getSystemService(serviceClass)
    doReturn(service).whenever(this).getSystemService(serviceName)
    doReturn(serviceName).whenever(this).getSystemServiceName(serviceClass)
}

/** Extension property that provides a clean entry point for getSystemService stubbing. */
internal val KStubbing<Context>.onGetSystemService: SystemServiceBuilder
    get() = SystemServiceBuilder(this)

/** Fluent builder allowing clean assignment syntax inside the mock initialization block. */
internal class SystemServiceBuilder(private val kStubbing: KStubbing<Context>) {
    infix fun <S : Any> doReturn(serviceInstance: S) {
        val serviceClass = serviceInstance::class.java
        val serviceName = context.getSystemServiceName(serviceClass)!!
        kStubbing.on { getSystemService(serviceClass) } doReturn serviceInstance
        kStubbing.on { getSystemService(serviceName) } doReturn serviceInstance
        kStubbing.on { getSystemServiceName(serviceClass) } doReturn serviceName
    }
}

internal fun Context.mockPackageManager(packageManager: PackageManager = mock<PackageManager>()) =
    doReturn(packageManager).whenever(this).packageManager

internal fun Context.mockResources(resources: Resources = mock<Resources>()) =
    doReturn(resources).whenever(this).resources

internal fun AdapterService.mockGetRemoteDevice(vararg devices: BluetoothDevice) =
    devices.forEach { device ->
        val address = device.address
        val addressType = device.addressType
        lenient().doReturn(device).whenever(this).getRemoteDevice(eq(address))
        lenient().doReturn(device).whenever(this).getRemoteDevice(eq(address), eq(addressType))
    }

internal fun Context.mockPrivilegedPermission(granted: Boolean) {
    val res = if (granted) PackageManager.PERMISSION_GRANTED else PackageManager.PERMISSION_DENIED
    doReturn(res).whenever(this).checkPermission(eq(BLUETOOTH_PRIVILEGED), any(), any())
    doReturn(res).whenever(this).checkCallingOrSelfPermission(eq(BLUETOOTH_PRIVILEGED))
}

internal fun AdapterService.mockProfiles(vararg profiles: ProfileService): ProfileManager {
    val profileManager = spy(ProfileManager())
    doReturn(profileManager).whenever(this).profileManager
    profiles.forEach { profile ->
        val klass = profile.javaClass
        doReturn(Optional.of(profile)).whenever(profileManager).findStarted(klass)
    }
    return profileManager
}

/**
 * Workarounds to support equality matching of value classes in Mockito-Kotlin < 6.2.0.
 * https://github.com/mockito/mockito-kotlin/issues/456
 * https://github.com/mockito/mockito-kotlin/pull/569
 */
inline fun <Outer, reified Inner> eqValueClass(
    expected: Outer,
    crossinline access: (Outer) -> Inner,
): Outer {
    val assertion: (Any) -> Boolean = { actual ->
        // Compare the unboxed actual value against the expected unboxed value
        if (actual is Inner) {
            access(expected) == actual
        } else {
            expected == actual
        }
    }

    @Suppress("UNCHECKED_CAST")
    return org.mockito.kotlin.argWhere(assertion) as Outer? ?: expected
}

fun anyScannerId(): ScannerId {
    Mockito.anyInt()
    return ScannerId(0)
}

fun intentThat(vararg matchers: Matcher<Intent>) = MockitoHamcrest.argThat(allOf(*matchers))
