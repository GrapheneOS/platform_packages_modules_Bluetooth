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

import android.Manifest
import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothStatusCodes
import android.content.AttributionSource
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.ParcelUuid
import android.os.UserHandle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.PermissionUtil.blockedByLocationOff
import com.android.bluetooth.PermissionUtil.callerHasCoarseLocation
import com.android.bluetooth.PermissionUtil.callerHasCoarseOrFineLocation
import com.android.bluetooth.PermissionUtil.callerHasFineLocation
import com.android.bluetooth.PermissionUtil.callerHasWriteSms
import com.android.bluetooth.PermissionUtil.callerIsSystemOrActiveOrManagedUser
import com.android.bluetooth.PermissionUtil.enforceAdvertiseForDataDelivery
import com.android.bluetooth.PermissionUtil.enforceCallingUidIsNotPcc
import com.android.bluetooth.PermissionUtil.enforceConnectForPreflight
import com.android.bluetooth.PermissionUtil.hasDisavowedLocationForScan
import com.android.bluetooth.TestUtils.getTestDevice
import com.android.bluetooth.Util.checkProfileAvailable
import com.android.bluetooth.Util.formatSimple
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.profile.ProfileService
import com.android.bluetooth.util.truncateUtf8String
import com.android.modules.utils.build.SdkLevel
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Expect
import com.google.common.truth.Truth.assertThat
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.UUID
import org.junit.Assert.assertThrows
import org.junit.Assume
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

private const val TAG = "UtilTest"

/** Test cases for [Util]. */
@SmallTest
@RunWith(AndroidJUnit4::class)
class UtilTest {
    @get:Rule val mockitoRule = MockitoRule()

    @get:Rule val expect = Expect.create()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var packageManager: PackageManager

    private val context = InstrumentationRegistry.getInstrumentation().context

    private val device = getTestDevice(1)

    @Test
    fun byteArrayToLong() {
        val valueBuf =
            byteArrayOf(
                0x01.toByte(),
                0x02.toByte(),
                0x03.toByte(),
                0x04.toByte(),
                0x05.toByte(),
                0x06.toByte(),
                0x07.toByte(),
                0x08.toByte(),
            )
        assertThat(Util.byteArrayToLong(valueBuf)).isEqualTo(0x0807060504030201L)
    }

    @Test
    fun uuidsToByteArray() {
        val uuids = arrayOf(ParcelUuid(UUID(10, 20)), ParcelUuid(UUID(30, 40)))
        val converter = ByteBuffer.allocate(uuids.size * 16)
        converter.order(ByteOrder.BIG_ENDIAN)
        converter.putLong(0, 10)
        converter.putLong(8, 20)
        converter.putLong(16, 30)
        converter.putLong(24, 40)
        assertThat(Util.uuidsToByteArray(uuids)).isEqualTo(converter.array())
    }

    @Test
    fun checkPermissionMethod_doesNotCrash() {
        try {
            val source = context.attributionSource
            context.enforceAdvertiseForDataDelivery(source, "message")
            context.callerHasWriteSms()
            context.enforceConnectForPreflight(source)
        } catch (e: SecurityException) {
            // SecurityException could happen.
        }
    }

    @Test
    fun enforceCallingUidIsNotPcc_whenNotPccUid_doesNotThrow() {
        Assume.assumeTrue(SdkLevel.isAtLeastC())
        enforceCallingUidIsNotPcc("testMethod")
    }

    @Test
    fun truncateUtf8_toZeroLength_isEmpty() {
        assertThat("abc".truncateUtf8String(0)).isEmpty()
    }

    @Test
    fun truncateUtf8_longCase_isExpectedResult() {
        val builder = StringBuilder()

        val n = 50
        for (i in 0 until 2 * n) {
            builder.append("哈")
        }
        val initial = builder.toString()
        val result = initial.truncateUtf8String(n)

        // Result should be the beginning of initial
        assertThat(initial.startsWith(result)).isTrue()

        // Result should take less than n bytes in UTF-8
        assertThat(result.toByteArray(StandardCharsets.UTF_8).size).isAtMost(n)

        // result + the next codePoint should take strictly more than n bytes in UTF-8
        assertThat(
                initial
                    .substring(0, initial.offsetByCodePoints(result.length, 1))
                    .toByteArray(StandardCharsets.UTF_8)
                    .size
            )
            .isGreaterThan(n)
    }

    @Test
    fun truncateUtf8_untruncatedString_isEqual() {
        val s = "sf\u20ACgk\u00E9ls\u00E9fg"
        assertThat(s.truncateUtf8String(100)).isEqualTo(s)
    }

    @Test
    fun truncateUtf8_inMiddleOfSurrogate_isStillUtf8() {
        val builder = StringBuilder()
        val beginning = "a"
        builder.append(beginning)
        builder.append(Character.toChars(0x1D11E))

        // \u1D11E is a surrogate and needs 4 bytes in UTF-8. beginning == "a" uses only 1 bytes in
        // UTF8. As we allow only 3 bytes for the whole string, so just 2 for this codePoint, there
        // is not enough place and the string will be truncated just before it
        assertThat(builder.toString().truncateUtf8String(3)).isEqualTo(beginning)
    }

    @Test
    fun truncateUtf8_inMiddleOfChar_isStillUtf8() {
        val builder = StringBuilder()
        val beginning = "a"
        builder.append(beginning)
        builder.append(Character.toChars(0x20AC))

        // Like above, \u20AC uses 3 bytes in UTF-8, with "beginning", that makes
        // 4 bytes so it is too big and should be truncated
        assertThat(builder.toString().truncateUtf8String(3)).isEqualTo(beginning)
    }

    @Test(expected = IllegalArgumentException::class)
    fun truncateUtf8_toNegativeSize_ThrowsException() {
        "abc".truncateUtf8String(-1)
    }

    @Test
    fun testFormatSimple_Types() {
        expect.that(formatSimple("%b", true)).isEqualTo("true")
        expect.that(formatSimple("%b", false)).isEqualTo("false")
        expect.that(formatSimple("%b", this)).isEqualTo("true")
        expect.that(formatSimple("%b", null)).isEqualTo("false")

        expect.that(formatSimple("%c", '!')).isEqualTo("!")

        expect.that(formatSimple("%d", 42)).isEqualTo("42")
        expect.that(formatSimple("%d", 281474976710656L)).isEqualTo("281474976710656")

        expect.that(formatSimple("%f", 3.14159)).isEqualTo("3.14159")
        expect.that(formatSimple("%f", Float.NaN)).isEqualTo("NaN")

        expect.that(formatSimple("%s", "example")).isEqualTo("example")
        expect.that(formatSimple("%s", null)).isEqualTo("null")

        expect.that(formatSimple("%x", 42)).isEqualTo("2a")
        expect.that(formatSimple("%x", 281474976710656L)).isEqualTo("1000000000000")
        val myByte: Byte = 0x42
        expect.that(formatSimple("%x", myByte)).isEqualTo("42")

        expect.that(formatSimple("%%")).isEqualTo("%")
    }

    @Test
    fun testFormatSimple_Empty() {
        expect.that(formatSimple("")).isEqualTo("")
    }

    @Test
    fun testFormatSimple_Typical() {
        assertThat(formatSimple("String %s%s and %%%% number %d%d together", "foo", "bar", -4, 2))
            .isEqualTo("String foobar and %% number -42 together")
    }

    @Test
    fun testFormatSimple_Mismatch() {
        assertThrows(IllegalArgumentException::class.java) { formatSimple("%s") }
        assertThrows(IllegalArgumentException::class.java) { formatSimple("%s", "foo", "bar") }
    }

    @Test
    fun checkProfileAvailable() {
        assertThat(null.checkProfileAvailable(TAG)).isFalse()

        val mockProfile = mock<ProfileService>()
        doReturn(false).whenever(mockProfile).isAvailable
        assertThat(mockProfile.checkProfileAvailable(TAG)).isFalse()

        doReturn(true).whenever(mockProfile).isAvailable
        assertThat(mockProfile.checkProfileAvailable(TAG)).isTrue()
    }

    @Test
    fun hasDisavowedLocationForScan() {
        val sourceStart = mock<AttributionSource>()
        val sourceEnd = mock<AttributionSource>()
        doReturn(packageManager).whenever(adapterService).packageManager
        doReturn(adapterService)
            .whenever(adapterService)
            .createPackageContextAsUser(any(), any(), any())

        // We create a chain: SourceStart -> SourceEnd -> null
        doReturn(sourceEnd).whenever(sourceStart).next
        doReturn(null).whenever(sourceEnd).next

        doReturn(emptySet<String>()).whenever(sourceStart).renouncedPermissions
        doReturn(emptySet<String>()).whenever(sourceEnd).renouncedPermissions

        val packageName = "com.example.bluetooth"
        doReturn(packageName).whenever(sourceStart).packageName
        doReturn(packageName).whenever(sourceEnd).packageName

        val packageInfo = PackageInfo()
        packageInfo.requestedPermissions =
            arrayOf(
                Manifest.permission.INTERNET,
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.ACCESS_FINE_LOCATION,
            )
        packageInfo.requestedPermissionsFlags = intArrayOf(0, 0, 0)
        doReturn(packageInfo).whenever(packageManager).getPackageInfo(eq(packageName), any<Int>())

        // The flag REQUESTED_PERMISSION_NEVER_FOR_LOCATION has not yet been set
        assertThat(hasDisavowedLocationForScan(adapterService, sourceStart, false)).isFalse()

        // Set the flag for BLUETOOTH_SCAN (Index 1)
        packageInfo.requestedPermissionsFlags =
            intArrayOf(0, PackageInfo.REQUESTED_PERMISSION_NEVER_FOR_LOCATION, 0)
        assertThat(hasDisavowedLocationForScan(adapterService, sourceStart, false)).isTrue()
    }

    @Test
    fun remoteDeviceIsWatch() {
        assertThat(Util.remoteDeviceIsWatch(adapterService, device)).isFalse()

        doReturn(BluetoothClass.Device.WEARABLE_WRIST_WATCH)
            .whenever(adapterService)
            .getRemoteClass(device)
        assertThat(Util.remoteDeviceIsWatch(adapterService, device)).isTrue()

        // IS a watch (Metadata matches, even if CoD doesn't)
        doReturn(BluetoothClass.Device.WEARABLE_UNCATEGORIZED)
            .whenever(adapterService)
            .getRemoteClass(device)
        doReturn(BluetoothDevice.DEVICE_TYPE_WATCH.toByteArray())
            .whenever(adapterService)
            .getMetadata(device, BluetoothDevice.METADATA_DEVICE_TYPE)

        assertThat(Util.remoteDeviceIsWatch(adapterService, device)).isTrue()
    }

    @Test
    fun hciToAndroidDisconnectReason() {
        val params =
            mapOf(
                0x00 to BluetoothStatusCodes.ERROR_UNKNOWN,
                0x1F to BluetoothStatusCodes.ERROR_UNKNOWN,
                0xff to BluetoothStatusCodes.ERROR_UNKNOWN,
                0x01 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL,
                0x02 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL,
                0x03 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL,
                0x2A to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL,
                0x32 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL,
                0x35 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL,
                0x04 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT,
                0x08 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT,
                0x10 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT,
                0x22 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT,
                0x3C to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT,
                0x3E to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT,
                0x05 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x06 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x0E to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x17 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x18 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x25 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x26 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x29 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x2F to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x38 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY,
                0x07 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED,
                0x09 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED,
                0x0A to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED,
                0x0C to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED,
                0x0D to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED,
                0x43 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED,
                0x0B to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_CONNECTION_ALREADY_EXISTS,
                0x0F to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SYSTEM_POLICY,
                0x12 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_BAD_PARAMETERS,
                0x13 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_REMOTE_REQUEST,
                0x15 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_REMOTE_REQUEST,
                0x16 to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL_REQUEST,
                0x1A to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_REMOTE,
                0x3B to BluetoothStatusCodes.ERROR_DISCONNECT_REASON_BAD_PARAMETERS,
            )

        params.forEach { (hci, expected) ->
            assertThat(Util.hciToAndroidDisconnectReason(hci)).isEqualTo(expected)
        }

        assertThat(Util.hciToAndroidDisconnectReason(0x9999))
            .isEqualTo(BluetoothStatusCodes.ERROR_UNKNOWN)
    }

    @Test
    fun blockedByLocationOff() {
        val userHandle = UserHandle.SYSTEM
        val locationManager = context.getSystemService(LocationManager::class.java)
        val enableStatus = locationManager.isLocationEnabledForUser(userHandle)
        assertThat(context.blockedByLocationOff(userHandle)).isEqualTo(!enableStatus)

        locationManager.setLocationEnabledForUser(!enableStatus, userHandle)
        assertThat(context.blockedByLocationOff(userHandle)).isEqualTo(enableStatus)

        locationManager.setLocationEnabledForUser(enableStatus, userHandle)
    }

    @Test
    fun checkCallerHasCoarseLocation() {
        val userHandle = UserHandle.SYSTEM
        val locationManager = context.getSystemService(LocationManager::class.java)
        val enableStatus = locationManager.isLocationEnabledForUser(userHandle)
        val source = context.attributionSource

        locationManager.setLocationEnabledForUser(false, userHandle)
        assertThat(context.callerHasCoarseLocation(source, userHandle)).isFalse()

        locationManager.setLocationEnabledForUser(true, userHandle)
        context.callerHasCoarseLocation(source, userHandle)
        if (!enableStatus) {
            locationManager.setLocationEnabledForUser(false, userHandle)
        }
    }

    @Test
    fun checkCallerHasCoarseOrFineLocation() {
        val userHandle = UserHandle.SYSTEM
        val locationManager = context.getSystemService(LocationManager::class.java)
        val enableStatus = locationManager.isLocationEnabledForUser(userHandle)
        val source = context.attributionSource

        locationManager.setLocationEnabledForUser(false, userHandle)
        assertThat(context.callerHasCoarseOrFineLocation(source, userHandle)).isFalse()

        locationManager.setLocationEnabledForUser(true, userHandle)
        context.callerHasCoarseOrFineLocation(source, userHandle)
        if (!enableStatus) {
            locationManager.setLocationEnabledForUser(false, userHandle)
        }
    }

    @Test
    fun checkCallerHasFineLocation() {
        val userHandle = UserHandle.SYSTEM
        val locationManager = context.getSystemService(LocationManager::class.java)
        val enableStatus = locationManager.isLocationEnabledForUser(userHandle)
        val source = context.attributionSource

        locationManager.setLocationEnabledForUser(false, userHandle)
        assertThat(context.callerHasFineLocation(source, userHandle)).isFalse()

        locationManager.setLocationEnabledForUser(true, userHandle)
        context.callerHasFineLocation(source, userHandle)
        if (!enableStatus) {
            locationManager.setLocationEnabledForUser(false, userHandle)
        }
    }

    @Test
    fun checkCallerIsSystemOrActiveOrManagedUser() {
        // In Instrumentation mode, this is expected to return true
        assertThat(context.callerIsSystemOrActiveOrManagedUser(TAG)).isTrue()
        assertThat(context.callerIsSystemOrActiveOrManagedUser(TAG, "testMethod")).isTrue()
    }
}
