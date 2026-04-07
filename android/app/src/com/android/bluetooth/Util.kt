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

import android.Manifest.permission.ACCESS_COARSE_LOCATION
import android.Manifest.permission.ACCESS_FINE_LOCATION
import android.Manifest.permission.BLUETOOTH_ADVERTISE
import android.Manifest.permission.BLUETOOTH_CONNECT
import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.Manifest.permission.BLUETOOTH_SCAN
import android.Manifest.permission.NETWORK_SETTINGS
import android.Manifest.permission.NETWORK_SETUP_WIZARD
import android.Manifest.permission.RADIO_SCAN_WITHOUT_LOCATION
import android.Manifest.permission.RENOUNCE_PERMISSIONS
import android.Manifest.permission.WRITE_SMS
import android.annotation.PermissionMethod
import android.annotation.PermissionName
import android.annotation.RequiresPermission
import android.app.BroadcastOptions
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.METADATA_DEVICE_TYPE
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.BluetoothUtils
import android.bluetooth.BluetoothUtils.RemoteExceptionIgnoringRunnable
import android.bluetooth.BluetoothUtils.USER_HANDLE_NULL
import android.companion.CompanionDeviceManager
import android.content.AttributionSource
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PackageManager.GET_PERMISSIONS
import android.location.LocationManager
import android.net.Uri
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.ParcelUuid
import android.os.PowerExemptionManager
import android.os.Process
import android.os.RemoteException
import android.os.SystemClock
import android.os.SystemProperties
import android.os.UserHandle
import android.os.UserManager
import android.permission.PermissionManager
import android.permission.PermissionManager.PERMISSION_GRANTED
import android.permission.PermissionManager.PERMISSION_HARD_DENIED
import android.provider.DeviceConfig
import android.provider.Telephony
import android.sysprop.bluetooth.Ble
import android.util.Log
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.profile.ProfileService
import com.android.modules.utils.build.SdkLevel
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.Charset
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserException

private const val TAG = Util.BT_PREFIX + "Util"

object Util {
    const val BT_PREFIX = "Bluetooth"

    private const val KEY_TEMP_ALLOW_LIST_DURATION_MS = "temp_allow_list_duration_ms"
    private const val DEFAULT_TEMP_ALLOW_LIST_DURATION_MS = 20_000L

    const val BD_ADDR_LEN = 6 // bytes
    const val TYPED_BD_ADDR_LEN = 7 // bytes
    private const val BD_UUID_LEN = 16 // bytes

    /** Thread pool to handle background and outgoing blocking task */
    @JvmField val BackgroundExecutor: ExecutorService = Executors.newSingleThreadExecutor()

    const val PAIRING_UI_PROPERTY = "bluetooth.pairing_ui_package.name"

    private const val MICROS_PER_UNIT = 625

    private const val ENABLE_DUAL_MODE_AUDIO = "persist.bluetooth.enable_dual_mode_audio"

    // See https://en.wikipedia.org/wiki/Initialization-on-demand_holder_idiom
    private object DualModeAudioSetting {
        var sEnabled = SystemProperties.getBoolean(ENABLE_DUAL_MODE_AUDIO, false)
    }

    @JvmStatic var systemUiUid = USER_HANDLE_NULL.identifier

    /**
     * Check if we are running in `BluetoothInstrumentationTest` context by trying to load
     * `com.android.bluetooth.TestUtils`. If we are not in Instrumentation test mode, this class
     * should not be found. If `TestUtils` is removed in the future, another test class in
     * BluetoothInstrumentationTest should be used instead
     */
    @JvmStatic
    val isInstrumentationTestMode: Boolean by lazy {
        runCatching { Class.forName("com.android.bluetooth.TestUtils") }.isSuccess
    }

    /**
     * Throws [IllegalStateException] if we are not in BluetoothInstrumentationTest. Useful for
     * ensuring certain methods only get called in BluetoothInstrumentationTest
     */
    @JvmStatic
    fun enforceInstrumentationTestMode() {
        check(isInstrumentationTestMode) { "Not in BluetoothInstrumentationTest" }
    }

    @JvmStatic
    fun ProfileService?.checkProfileAvailable(tag: String): Boolean {
        if (this == null) {
            Log.w(TAG, "$tag - Not present")
            return false
        }
        if (!this.isAvailable) {
            Log.w(TAG, "$tag - Not available")
            return false
        }
        return true
    }

    /**
     * Check if the given profile is related to LE Audio.
     *
     * @param profile the profile to check
     * @return true if the profile is LE Audio related, false otherwise
     */
    @JvmStatic
    fun isLeAudioRelatedProfile(profile: Int) =
        profile == BluetoothProfile.LE_AUDIO ||
            profile == BluetoothProfile.CSIP_SET_COORDINATOR ||
            profile == BluetoothProfile.LE_AUDIO_BROADCAST_ASSISTANT ||
            profile == BluetoothProfile.HAP_CLIENT ||
            profile == BluetoothProfile.VOLUME_CONTROL

    /**
     * Check if the given profile is a classic audio fallback profile.
     *
     * @param profile the profile to check
     * @return true if the profile is a classic audio fallback profile, false otherwise
     */
    @JvmStatic
    fun isClassicAudioFallbackProfile(profile: Int) =
        profile == BluetoothProfile.HEADSET ||
            profile == BluetoothProfile.A2DP ||
            profile == BluetoothProfile.HEARING_AID

    /**
     * Get uid/pid string in a binder call
     *
     * @return "uid/pid=xxxx/yyyy"
     */
    @JvmStatic fun getUidPidString() = "uid/pid=${Binder.getCallingUid()}/${Binder.getCallingPid()}"

    @JvmStatic
    fun AdapterService.appNameOrUnknown(uid: Int) =
        packageManager.getNameForUid(uid) ?: "Unknown App (UID: $uid)"

    @JvmStatic
    fun addressTypeToString(addressType: Int) =
        when (addressType) {
            BluetoothDevice.ADDRESS_TYPE_PUBLIC -> "Public "
            BluetoothDevice.ADDRESS_TYPE_RANDOM -> "Random "
            else -> "Unknown"
        }

    @JvmStatic
    fun deviceTypeToString(deviceType: Int) =
        when (deviceType) {
            BluetoothDevice.DEVICE_TYPE_UNKNOWN -> " ???? "
            BluetoothDevice.DEVICE_TYPE_CLASSIC -> "BR/EDR"
            BluetoothDevice.DEVICE_TYPE_LE -> "  LE  "
            BluetoothDevice.DEVICE_TYPE_DUAL -> " DUAL "
            else -> "Invalid device type: $deviceType"
        }

    @JvmInline
    internal value class Transport(val value: Int) {
        override fun toString() = transportToString(value)
    }

    @JvmStatic
    fun transportToString(transport: Int) =
        when (transport) {
            BluetoothDevice.TRANSPORT_AUTO -> "AUTO"
            BluetoothDevice.TRANSPORT_BREDR -> "BR/EDR"
            BluetoothDevice.TRANSPORT_LE -> "LE"
            else -> "Unknown transport ($transport)"
        }

    @JvmStatic
    fun pairingVariantToString(pairingVariant: Int) =
        when (pairingVariant) {
            BluetoothDevice.PAIRING_VARIANT_PIN -> "PIN_CODE"
            BluetoothDevice.PAIRING_VARIANT_PASSKEY -> "PASSKEY_ENTRY"
            BluetoothDevice.PAIRING_VARIANT_PASSKEY_CONFIRMATION -> "PASSKEY_CONFIRMATION"
            BluetoothDevice.PAIRING_VARIANT_CONSENT -> "CONSENT"
            BluetoothDevice.PAIRING_VARIANT_DISPLAY_PASSKEY -> "DISPLAY_PASSKEY"
            BluetoothDevice.PAIRING_VARIANT_DISPLAY_PIN -> "DISPLAY_PIN"
            BluetoothDevice.PAIRING_VARIANT_OOB_CONSENT -> "OOB_CONSENT"
            BluetoothDevice.PAIRING_VARIANT_PIN_16_DIGITS -> "PIN_16_DIGITS"
            else -> "Unknown pairing variant ($pairingVariant)"
        }

    @JvmStatic
    fun pairingAlgorithmToString(pairingAlgorithm: Int) =
        when (pairingAlgorithm) {
            BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY -> "LE_LEGACY"
            BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY -> "BREDR_LEGACY"
            BluetoothDevice.PAIRING_ALGORITHM_BREDR_SSP -> "BREDR_SSP"
            BluetoothDevice.PAIRING_ALGORITHM_SC -> "SC"
            else -> "Unknown pairing algorithm ($pairingAlgorithm)"
        }

    @JvmStatic
    fun encryptionAlgorithmToString(encryptionAlgo: Int) =
        when (encryptionAlgo) {
            BluetoothDevice.ENCRYPTION_ALGORITHM_NONE -> "NONE"
            BluetoothDevice.ENCRYPTION_ALGORITHM_E0 -> "E0"
            BluetoothDevice.ENCRYPTION_ALGORITHM_AES -> "AES"
            else -> "Unknown encryption algorithm ($encryptionAlgo)"
        }

    @JvmStatic
    fun pairingContextToString(pairingContext: Int) =
        when (pairingContext) {
            BluetoothDevice.PAIRING_CONTEXT_USER_PARTICIPATION_REQUESTED ->
                "USER_PARTICIPATION_REQUESTED"
            BluetoothDevice.PAIRING_CONTEXT_USER_APPROVAL_REQUESTED -> "USER_APPROVAL_REQUESTED"
            BluetoothDevice.PAIRING_CONTEXT_REPAIRING -> "REPAIRING"
            else -> "Unknown pairing context ($pairingContext)"
        }

    @JvmStatic
    fun bondLossReasonToString(bondLossReason: Int) =
        when (bondLossReason) {
            BluetoothDevice.BOND_LOSS_REASON_BREDR_AUTH_FAILURE -> "BREDR_AUTH_FAILURE"
            BluetoothDevice.BOND_LOSS_REASON_BREDR_INCOMING_PAIRING -> "BREDR_INCOMING_PAIRING"
            BluetoothDevice.BOND_LOSS_REASON_LE_ENCRYPT_FAILURE -> "LE_ENCRYPT_FAILURE"
            BluetoothDevice.BOND_LOSS_REASON_LE_INCOMING_PAIRING -> "LE_INCOMING_PAIRING"
            else -> "Unknown bond loss reason ($bondLossReason)"
        }

    @JvmStatic
    fun getRedactedAddressStringFromByte(address: ByteArray?): String? {
        if (address == null || address.size != BD_ADDR_LEN) {
            return null
        }

        return String.format("XX:XX:XX:XX:%02X:%02X", address[4], address[5])
    }

    @JvmStatic fun BluetoothDevice.getByteAddress() = getBytesFromAddress(address)

    @JvmStatic
    fun getBytesFromAddress(address: String) =
        address.split(":").map { it.toInt(16).toByte() }.toByteArray()

    /**
     * Converts HCI disconnect reasons to Android disconnect reasons.
     *
     * The HCI Error Codes used for ACL disconnect reasons propagated up from native code were
     * copied from: packages/modules/Bluetooth/system/stack/include/hci_error_code.h
     *
     * These error codes are specified and described in Bluetooth Core Spec v5.1, Vol 2, Part D.
     *
     * @param hciReason is the raw HCI disconnect reason from native.
     * @return the Android disconnect reason for apps.
     */
    @JvmStatic
    @BluetoothAdapter.BluetoothConnectionCallback.DisconnectReason
    fun hciToAndroidDisconnectReason(hciReason: Int) =
        when (hciReason) {
            0x00 /* HCI_SUCCESS */,
            0x1F /* HCI_ERR_UNSPECIFIED */,
            0xff /* HCI_ERR_UNDEFINED */ -> {
                BluetoothStatusCodes.ERROR_UNKNOWN
            }
            0x01 /* HCI_ERR_ILLEGAL_COMMAND */,
            0x02 /* HCI_ERR_NO_CONNECTION */,
            0x03 /* HCI_ERR_HW_FAILURE */,
            0x2A /* HCI_ERR_DIFF_TRANSACTION_COLLISION */,
            0x32 /* HCI_ERR_ROLE_SWITCH_PENDING */,
            0x35 /* HCI_ERR_ROLE_SWITCH_FAILED */ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL
            0x04 /* HCI_ERR_PAGE_TIMEOUT */,
            0x08 /* HCI_ERR_CONNECTION_TOUT */,
            0x10 /* HCI_ERR_HOST_TIMEOUT */,
            0x22 /* HCI_ERR_LMP_RESPONSE_TIMEOUT */,
            0x3C /* HCI_ERR_ADVERTISING_TIMEOUT */,
            0x3E /* HCI_ERR_CONN_FAILED_ESTABLISHMENT */ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_TIMEOUT
            0x05 /* HCI_ERR_AUTH_FAILURE */,
            0x06 /* HCI_ERR_KEY_MISSING */,
            0x0E /* HCI_ERR_HOST_REJECT_SECURITY */,
            0x17 /* HCI_ERR_REPEATED_ATTEMPTS */,
            0x18 /* HCI_ERR_PAIRING_NOT_ALLOWED */,
            0x25 /* HCI_ERR_ENCRY_MODE_NOT_ACCEPTABLE */,
            0x26 /* HCI_ERR_UNIT_KEY_USED */,
            0x29 /* HCI_ERR_PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED */,
            0x2F /* HCI_ERR_INSUFFICIENT_SECURITY */,
            0x38 /* HCI_ERR_HOST_BUSY_PAIRING */ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SECURITY
            0x07 /* HCI_ERR_MEMORY_FULL */,
            0x09 /* HCI_ERR_MAX_NUM_OF_CONNECTIONS */,
            0x0A /* HCI_ERR_MAX_NUM_OF_SCOS */,
            0x0C /* HCI_ERR_COMMAND_DISALLOWED */,
            0x0D /* HCI_ERR_HOST_REJECT_RESOURCES */,
            0x43 /* HCI_ERR_LIMIT_REACHED */ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_RESOURCE_LIMIT_REACHED
            0x0B /*HCI_ERR_CONNECTION_EXISTS*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_CONNECTION_ALREADY_EXISTS
            0x0F /*HCI_ERR_HOST_REJECT_DEVICE*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_SYSTEM_POLICY
            0x12 /*HCI_ERR_ILLEGAL_PARAMETER_FMT*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_BAD_PARAMETERS
            0x13 /*HCI_ERR_PEER_USER*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_REMOTE_REQUEST
            0x15 /*HCI_ERR_REMOTE_POWER_OFF*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_REMOTE_REQUEST
            0x16 /*HCI_ERR_CONN_CAUSE_LOCAL_HOST*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_LOCAL_REQUEST
            0x1A /*HCI_ERR_UNSUPPORTED_REM_FEATURE*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_REMOTE
            0x3B /*HCI_ERR_UNACCEPT_CONN_INTERVAL*/ ->
                BluetoothStatusCodes.ERROR_DISCONNECT_REASON_BAD_PARAMETERS
            else -> {
                Log.e(TAG, "Invalid HCI disconnect reason: $hciReason")
                BluetoothStatusCodes.ERROR_UNKNOWN
            }
        }

    /**
     * Check if BLE is supported by this platform
     *
     * @param context current device context
     * @return `true` if BLE is supported, `false` otherwise
     */
    @JvmStatic
    fun Context.isBleSupported() =
        packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

    /** @return `true` if this Android device is an automotive device, `false` otherwise */
    @JvmStatic
    fun Context.isAutomotive() = packageManager.hasSystemFeature(PackageManager.FEATURE_AUTOMOTIVE)

    /** @return `true` if this Android device is an IoT device, `false` otherwise */
    @JvmStatic
    fun Context.isIotDevice() = packageManager.hasSystemFeature(PackageManager.FEATURE_EMBEDDED)

    /** @return `true` if this Android device is a TV device, `false` otherwise */
    @Suppress("DEPRECATION") // Checking deprecated PackageManager.FEATURE_TELEVISION
    @JvmStatic
    fun Context.isTv() =
        packageManager.hasSystemFeature(PackageManager.FEATURE_TELEVISION) ||
            packageManager.hasSystemFeature(PackageManager.FEATURE_LEANBACK)

    /** @return `true` if this Android device is a watch device, `false` otherwise */
    @JvmStatic fun Context.isWatch() = packageManager.hasSystemFeature(PackageManager.FEATURE_WATCH)

    /** @return `true` if this Android device is an XR device, `false` otherwise */
    fun Context.isXrDevice() = packageManager.hasSystemFeature(PackageManager.FEATURE_XR_PERIPHERAL)

    /**
     * Returns true if the specified package has disavowed the use of bluetooth scans for location,
     * that is, if they have specified the `neverForLocation` flag on the [BLUETOOTH_SCAN]
     * permission.
     */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun hasDisavowedLocationForScan(
        context: Context,
        source: AttributionSource,
        inTestMode: Boolean,
    ): Boolean {
        // Check every step along the attribution chain for a renouncement.
        // If location has been renounced anywhere in the chain we treat it as a disavowal.
        var currentAttrib = source
        while (true) {
            if (
                currentAttrib.renouncedPermissions.contains(ACCESS_FINE_LOCATION) &&
                    (inTestMode ||
                        (context.checkPermission(RENOUNCE_PERMISSIONS, -1, currentAttrib.uid) ==
                            PackageManager.PERMISSION_GRANTED))
            ) {
                return true
            }
            val nextAttrib = currentAttrib.next ?: break
            currentAttrib = nextAttrib
        }

        // Check the last attribution in the chain for a neverForLocation disavowal.
        val packageName = currentAttrib.packageName

        // Previous check must have enforced isSameProfileGroup(currentAttrib.uid, myUserHandle)
        val packageInfo =
            try {
                val userHandle = UserHandle.getUserHandleForUid(currentAttrib.uid)
                val contextAsUser = context.createPackageContextAsUser(packageName!!, 0, userHandle)
                contextAsUser.packageManager.getPackageInfo(packageName, GET_PERMISSIONS)
            } catch (e: PackageManager.NameNotFoundException) {
                Log.w(TAG, "Could not find package for disavowal check: $packageName")
                return false
            }

        val index = packageInfo.requestedPermissions?.indexOf(BLUETOOTH_SCAN) ?: -1
        if (index == -1) {
            return false
        }

        val flags = packageInfo.requestedPermissionsFlags?.get(index) ?: 0
        return (flags and PackageInfo.REQUESTED_PERMISSION_NEVER_FOR_LOCATION) != 0
    }

    /**
     * Checks CoD and metadata to determine if the remote device is a watch
     *
     * @return whether it's a watch or not
     */
    @JvmStatic
    fun remoteDeviceIsWatch(adapterService: AdapterService, device: BluetoothDevice): Boolean {
        // Check CoD
        val deviceClass = BluetoothClass(adapterService.getRemoteClass(device))
        if (deviceClass.deviceClass == BluetoothClass.Device.WEARABLE_WRIST_WATCH) {
            return true
        }

        // Check metadata
        val deviceType = adapterService.getMetadata(device, METADATA_DEVICE_TYPE) ?: return false
        return String(deviceType) == BluetoothDevice.DEVICE_TYPE_WATCH
    }

    /** Checks whether location is off and must be on for us to perform some operation */
    @JvmStatic
    fun Context.blockedByLocationOff(userHandle: UserHandle) =
        !getSystemService(LocationManager::class.java).isLocationEnabledForUser(userHandle)

    /** Checks that calling process has ACCESS_COARSE_LOCATION and OP_COARSE_LOCATION is allowed */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkCallerHasCoarseLocation(
        source: AttributionSource,
        userHandle: UserHandle,
    ): Boolean {
        if (blockedByLocationOff(userHandle)) {
            Log.e(TAG, "Permission denial: Location is off")
            return false
        }
        val currentAttribution =
            AttributionSource.Builder(attributionSource).setNext(source).build()
        val permissionManager = getSystemService(PermissionManager::class.java) ?: return false
        val result =
            permissionManager.checkPermissionForDataDeliveryFromDataSource(
                ACCESS_COARSE_LOCATION,
                currentAttribution,
                "Bluetooth location check",
            )
        if (result == PERMISSION_GRANTED) {
            return true
        }

        Log.e(TAG, "Need ACCESS_COARSE_LOCATION permission for $currentAttribution")
        return false
    }

    /**
     * Checks that calling process has ACCESS_COARSE_LOCATION and OP_COARSE_LOCATION is allowed or
     * ACCESS_FINE_LOCATION and OP_FINE_LOCATION is allowed
     */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkCallerHasCoarseOrFineLocation(
        source: AttributionSource,
        userHandle: UserHandle,
    ): Boolean {
        if (blockedByLocationOff(userHandle)) {
            Log.e(TAG, "Permission denial: Location is off.")
            return false
        }

        val currentAttribution =
            AttributionSource.Builder(attributionSource).setNext(source).build()
        val permissionManager = getSystemService(PermissionManager::class.java) ?: return false
        val fineResult =
            permissionManager.checkPermissionForDataDeliveryFromDataSource(
                ACCESS_FINE_LOCATION,
                currentAttribution,
                "Bluetooth location check",
            )
        if (fineResult == PackageManager.PERMISSION_GRANTED) {
            return true
        }

        val coarseResult =
            permissionManager.checkPermissionForDataDeliveryFromDataSource(
                ACCESS_COARSE_LOCATION,
                currentAttribution,
                "Bluetooth location check",
            )
        if (coarseResult == PackageManager.PERMISSION_GRANTED) {
            return true
        }

        Log.e(
            TAG,
            "Need ACCESS_COARSE_LOCATION or ACCESS_FINE_LOCATION permission for $currentAttribution",
        )
        return false
    }

    /** Checks that calling process has ACCESS_FINE_LOCATION and OP_FINE_LOCATION is allowed */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkCallerHasFineLocation(
        source: AttributionSource,
        userHandle: UserHandle,
    ): Boolean {
        if (blockedByLocationOff(userHandle)) {
            Log.e(TAG, "Permission denial: Location is off.")
            return false
        }

        val currentAttribution =
            AttributionSource.Builder(attributionSource).setNext(source).build()
        val permissionManager = getSystemService(PermissionManager::class.java) ?: return false
        val result =
            permissionManager.checkPermissionForDataDeliveryFromDataSource(
                ACCESS_FINE_LOCATION,
                currentAttribution,
                "Bluetooth location check",
            )
        if (result == PackageManager.PERMISSION_GRANTED) {
            return true
        }

        Log.e(TAG, "Need ACCESS_FINE_LOCATION permission for $currentAttribution")
        return false
    }

    /**
     * Checks that the target sdk of the app corresponding to the provided package name is greater
     * than or equal to the passed in target sdk.
     *
     * For example, if the calling app has target SDK [Build.VERSION_CODES.S] and we pass in the
     * targetSdk [Build.VERSION_CODES.R], the API will return true because S >= R.
     *
     * @param source caller's [AttributionSource]
     * @param expectedMinimumTargetSdk one of the values from [Build.VERSION_CODES]
     * @return `true` if the caller's target sdk is greater than or equal to
     *   expectedMinimumTargetSdk, `false` otherwise
     */
    @JvmStatic
    fun Context.checkCallerTargetSdk(source: AttributionSource, expectedMinimumTargetSdk: Int) =
        try {
            packageManager.getApplicationInfo(source.packageName!!, 0).targetSdkVersion >=
                expectedMinimumTargetSdk
        } catch (e: PackageManager.NameNotFoundException) {
            // In case of exception, assume true
            true
        }

    /** Returns `true` if the caller holds [NETWORK_SETTINGS] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkCallerHasNetworkSettingsPermission() =
        checkCallerHasPermission(NETWORK_SETTINGS)

    /** Returns `true` if the caller holds [NETWORK_SETUP_WIZARD] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkCallerHasNetworkSetupWizardPermission() =
        checkCallerHasPermission(NETWORK_SETUP_WIZARD)

    /** Returns `true` if the caller holds [RADIO_SCAN_WITHOUT_LOCATION] */
    @JvmStatic
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    fun Context.checkCallerHasScanWithoutLocationPermission() =
        checkCallerHasPermission(RADIO_SCAN_WITHOUT_LOCATION)

    /** Returns `true` if the caller holds [BLUETOOTH_PRIVILEGED] */
    @JvmStatic
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    fun Context.checkCallerHasPrivilegedPermission() =
        checkCallerHasPermission(BLUETOOTH_PRIVILEGED)

    /** Returns `true` if the uid holds [BLUETOOTH_PRIVILEGED] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkPrivilegedPermission(uid: Int) =
        checkPermission(BLUETOOTH_PRIVILEGED, -1, uid) == PackageManager.PERMISSION_GRANTED

    private fun Context.getPackageInfoAsUser(packageName: String, uid: Int): PackageInfo? {
        return try {
            val user = UserHandle.getUserHandleForUid(uid)
            val pm = createContextAsUser(user, 0).packageManager
            pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
        } catch (e: PackageManager.NameNotFoundException) {
            Log.e(TAG, "NameNotFoundException $packageName")
            null
        }
    }

    /** Returns `true` if the caller holds [WRITE_SMS] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.checkCallerHasWriteSmsPermission() = checkCallerHasPermission(WRITE_SMS)

    @PermissionMethod
    private fun Context.checkCallerHasPermission(@PermissionName permission: String) =
        checkCallingOrSelfPermission(permission) == PERMISSION_GRANTED

    @JvmStatic fun getTempBroadcastBundle() = getTempBroadcastOptions().toBundle()

    @JvmStatic
    fun getTempBroadcastOptions(): BroadcastOptions {
        val broadcastOptions = BroadcastOptions.makeBasic()
        // Use the Bluetooth process identity to pass permission check when reading DeviceConfig
        val identity = Binder.clearCallingIdentity()
        try {
            val durationMs =
                DeviceConfig.getLong(
                    DeviceConfig.NAMESPACE_BLUETOOTH,
                    KEY_TEMP_ALLOW_LIST_DURATION_MS,
                    DEFAULT_TEMP_ALLOW_LIST_DURATION_MS,
                )
            broadcastOptions.setTemporaryAppAllowlist(
                durationMs,
                PowerExemptionManager.TEMPORARY_ALLOW_LIST_TYPE_FOREGROUND_SERVICE_ALLOWED,
                PowerExemptionManager.REASON_BLUETOOTH_BROADCAST,
                "",
            )
        } finally {
            Binder.restoreCallingIdentity(identity)
        }
        return broadcastOptions
    }

    /**
     * Verifies whether the calling package name matches the calling app uid
     *
     * @param context the Bluetooth AdapterService context
     * @param callingPackage the calling application package name
     * @param callingUid the calling application uid
     * @return `true` if the package name matches the calling app uid, `false` otherwise
     */
    @JvmStatic
    fun Context.isPackageNameAccurate(callingPackage: String, callingUid: Int): Boolean {
        val header = "isPackageNameAccurate: App with package name $callingPackage"
        val callingUser = UserHandle.getUserHandleForUid(callingUid)

        // Verifies the integrity of the calling package name
        try {
            val packageUid =
                createContextAsUser(callingUser, 0).packageManager.getPackageUid(callingPackage, 0)
            if (packageUid != callingUid) {
                Log.e(TAG, "$header is UID $packageUid but caller is $callingUid")
                return false
            }
        } catch (_: PackageManager.NameNotFoundException) {
            Log.e(TAG, "$header does not exist")
            return false
        }
        return true
    }

    /**
     * Checks if the caller to the method is system server.
     *
     * @param tag the log tag to use in case the caller is not system server
     * @param method the API method name
     * @return `true` if the caller is system server, `false` otherwise
     */
    @JvmStatic
    fun callerIsSystem(tag: String, method: String): Boolean {
        if (isInstrumentationTestMode) {
            return true
        }
        val res = checkCallerIsSystem()
        if (!res) {
            Log.w(TAG, "$tag.$method() - Not allowed outside system server")
        }
        return res
    }

    private fun checkCallerIsSystem() =
        UserHandle.getAppId(Process.SYSTEM_UID) == UserHandle.getAppId(Binder.getCallingUid())

    @JvmStatic
    fun Context.callerIsSystemOrActiveOrManagedUser(tag: String, method: String) =
        checkCallerIsSystemOrActiveOrManagedUser("$tag.$method()")

    @JvmStatic
    fun Context.checkCallerIsSystemOrActiveOrManagedUser(tag: String): Boolean {
        if (isInstrumentationTestMode) {
            return true
        }
        val res = checkCallerIsAllowed()
        if (!res) {
            Log.w(TAG, "$tag - Not allowed for non-active user and non-system and non-managed user")
        }
        return res
    }

    // Allowed caller should be:
    // * Current user
    // * Any profile in the same group of the current user (work profile, private space, clone, …)
    //
    // Then, for broader compatibility, we need to add some special situation that are miss-handling
    // the multi-user scenario:
    // * SystemUiUid because global UI is running under user 0
    // * System user in case we are in HSUM mode
    // * System uid for any request from the system server
    private fun Context.checkCallerIsAllowed(): Boolean {
        val currentUser = Process.myUserHandle()
        val callingUid = Binder.getCallingUid()
        val callingUser = UserHandle.getUserHandleForUid(callingUid)

        val identity = Binder.clearCallingIdentity()
        try {
            return currentUser == callingUser ||
                UserHandle.getAppId(Process.SYSTEM_UID) == UserHandle.getAppId(callingUid) ||
                // SystemUiUid wrongfully run and request for User 0. It needs dedicated exception
                UserHandle.getAppId(systemUiUid) == UserHandle.getAppId(callingUid) ||
                // In HSUM, UserHandle.SYSTEM is only for System, not human
                (UserManager.isHeadlessSystemUserMode() && callingUser == UserHandle.SYSTEM) ||
                // Allow any users in the same group (Managed, clone, private...)
                getSystemService(UserManager::class.java)
                    .isSameProfileGroup(currentUser, callingUser) // Requires Bluetooth Identity
        } finally {
            Binder.restoreCallingIdentity(identity)
        }
    }

    /**
     * Returns `true` if the [BLUETOOTH_ADVERTISE] permission is granted for the calling app.
     * Returns `false` if the result is a soft denial. Throws [SecurityException] if the result is a
     * hard denial.
     *
     * Should be used in situations where data will be delivered and hence the app op should be
     * noted.
     */
    @JvmStatic
    @RequiresPermission(BLUETOOTH_ADVERTISE)
    fun Context.enforceAdvertisePermissionForDataDelivery(
        source: AttributionSource,
        message: String,
    ) = enforcePermissionForDataDelivery(BLUETOOTH_ADVERTISE, source, message)

    /**
     * Returns `true` if the [BLUETOOTH_CONNECT] permission is granted for the calling app. Returns
     * `false` if the result is a soft denial. Throws [SecurityException] if the result is a hard
     * denial.
     *
     * Should be used in situations where data will be delivered and hence the app op should be
     * noted.
     */
    @JvmOverloads
    @JvmStatic
    @RequiresPermission(BLUETOOTH_CONNECT)
    fun Context.enforceConnectPermissionForDataDelivery(
        source: AttributionSource,
        tagOrMessage: String,
        method: String? = null,
        allowPccBypass: Boolean = false,
    ): Boolean {
        if (isPccUid() && !allowPccBypass) {
            throw SecurityException("PCC UIDs are blocked by default from Bluetooth APIs.")
        }
        val message = if (method == null) tagOrMessage else "$tagOrMessage.$method()"
        return enforcePermissionForDataDelivery(BLUETOOTH_CONNECT, source, message)
    }

    /**
     * Returns `true` if the [BLUETOOTH_SCAN] permission is granted for the calling app. Returns
     * `false` if the result is a soft denial. Throws [SecurityException] if the result is a hard
     * denial.
     *
     * Should be used in situations where data will be delivered and hence the app op should be
     * noted.
     */
    @JvmStatic
    @RequiresPermission(BLUETOOTH_SCAN)
    fun Context.enforceScanPermissionForDataDelivery(
        source: AttributionSource,
        tag: String,
        method: String,
    ) = enforcePermissionForDataDelivery(BLUETOOTH_SCAN, source, "$tag.$method()")

    /**
     * Returns `true` if the [BLUETOOTH_CONNECT] permission is granted for the calling app. Returns
     * `false` if the result is a soft denial. Throws [SecurityException] if the result is a hard
     * denial.
     *
     * Should be used in situations where the app op should not be noted.
     */
    @JvmOverloads
    @JvmStatic
    @RequiresPermission(BLUETOOTH_CONNECT)
    fun Context.enforceConnectPermissionForPreflight(
        source: AttributionSource,
        allowPccBypass: Boolean = false,
    ): Boolean {
        if (isPccUid() && !allowPccBypass) {
            throw SecurityException("PCC UIDs are blocked by default from Bluetooth APIs.")
        }
        return enforcePermissionForPreflight(BLUETOOTH_CONNECT, source)
    }

    @PermissionMethod
    fun Context.enforcePermissionForDataDelivery(
        @PermissionName permission: String,
        source: AttributionSource,
        message: String?,
    ): Boolean {
        if (isInstrumentationTestMode) {
            return true
        }
        val currentAttribution =
            AttributionSource.Builder(attributionSource).setNext(source).build()
        val permissionManager = getSystemService(PermissionManager::class.java) ?: return false
        val result =
            permissionManager.checkPermissionForDataDeliveryFromDataSource(
                permission,
                currentAttribution,
                message,
            )
        if (result == PERMISSION_GRANTED) {
            return true
        }

        val msg = "Need $permission permission for $currentAttribution: $message"
        if (result == PERMISSION_HARD_DENIED) {
            throw SecurityException(msg)
        } else {
            Log.w(TAG, msg)
            return false
        }
    }

    @PermissionMethod
    private fun Context.enforcePermissionForPreflight(
        @PermissionName permission: String,
        source: AttributionSource,
    ): Boolean {
        val permissionManager = getSystemService(PermissionManager::class.java) ?: return false
        val result = permissionManager.checkPermissionForPreflight(permission, source)
        if (result == PERMISSION_GRANTED) {
            return true
        }

        val msg = "Need $permission permission"
        if (result == PERMISSION_HARD_DENIED) {
            throw SecurityException(msg)
        } else {
            Log.w(TAG, msg)
            return false
        }
    }

    /** Checks if the calling UID is a Private Compute Core (PCC) UID. */
    @JvmStatic
    fun isPccUid(): Boolean {
        if (!android.app.privatecompute.flags.Flags.enablePccFrameworkSupport()) {
            return false
        }
        if (!SdkLevel.isAtLeastC()) {
            return false
        }
        return Process.isPrivateComputeCoreUid(Binder.getCallingUid())
    }

    /**
     * Checks if the calling UID is a Private Compute Core (PCC) UID.
     *
     * PCC UIDs are restricted from performing certain egress operations to maintain data privacy
     * boundaries.
     *
     * @param methodName the name of the method being checked, used for the exception message
     * @throws SecurityException if the caller is a PCC UID
     */
    @JvmStatic
    fun enforceCallingUidIsNotPcc(methodName: String) {
        if (isPccUid()) {
            throw SecurityException(
                "PCC UIDs are not allowed to perform Bluetooth egress operation: $methodName"
            )
        }
    }

    /** Execute a remote callback without propagating the [RemoteException] of a dead app */
    internal inline fun callbackToApp(block: () -> Unit) =
        try {
            block()
        } catch (e: RemoteException) {
            BluetoothUtils.logRemoteException(TAG, e)
        }

    /** Checks if the value is present in the array (null-safe). Convenient usage from Java. */
    @JvmStatic
    fun <T> Array<T>?.arrayContains(value: T): Boolean {
        return this?.contains(value) ?: false
    }

    /**
     * Check if dual mode audio is enabled. This is set via the system property
     * persist.bluetooth.enable_dual_mode_audio.
     *
     * When set to `false`, we will not connect A2DP and HFP on a dual mode (BR/EDR + BLE) device.
     * We will only attempt to use BLE Audio in this scenario.
     *
     * When set to `true`, we will connect all the supported audio profiles (A2DP, HFP, and LE
     * Audio) at the same time. In this state, we will respect calls to profile-specific APIs (e.g.
     * if a SCO API is invoked, we will route audio over HFP). If no profile-specific API is invoked
     * to route audio (e.g. Telecom routed phone calls, media, game audio, etc.), then audio will be
     * routed in accordance with the preferred audio profiles for the remote device. You can get the
     * preferred audio profiles for a remote device by calling
     * [BluetoothAdapter.getPreferredAudioProfiles].
     *
     * @return true if dual mode audio is enabled, false otherwise
     */
    @JvmStatic
    fun isDualModeAudioEnabled(): Boolean {
        Log.i(TAG, "Dual mode enable state is: ${DualModeAudioSetting.sEnabled}")
        return DualModeAudioSetting.sEnabled
    }

    /**
     * Only exposed for testing, do not invoke this method outside of tests.
     *
     * @param enabled true if the dual mode state is enabled, false otherwise
     */
    @JvmStatic
    fun setDualModeAudioStateForTesting(enabled: Boolean) {
        Log.i(TAG, "Updating dual mode audio state for testing to: $enabled")
        DualModeAudioSetting.sEnabled = enabled
    }

    @JvmStatic
    fun getAddressStringFromByte(address: ByteArray?): String? {
        if (address == null || address.size != BD_ADDR_LEN) {
            return null
        }

        return String.format(
            "%02X:%02X:%02X:%02X:%02X:%02X",
            address[0],
            address[1],
            address[2],
            address[3],
            address[4],
            address[5],
        )
    }

    @JvmStatic fun byteArrayToInt(valueBuf: ByteArray) = byteArrayToInt(valueBuf, 0)

    @JvmStatic fun byteArrayToLong(valueBuf: ByteArray) = byteArrayToLong(valueBuf, 0)

    @JvmStatic
    fun byteArrayToInt(valueBuf: ByteArray, offset: Int): Int {
        val converter = ByteBuffer.wrap(valueBuf)
        converter.order(ByteOrder.nativeOrder())
        return converter.getInt(offset)
    }

    @JvmStatic
    fun byteArrayToLong(valueBuf: ByteArray, offset: Int): Long {
        val converter = ByteBuffer.wrap(valueBuf)
        converter.order(ByteOrder.nativeOrder())
        return converter.getLong(offset)
    }

    /**
     * A parser to transfer a byte array to a UTF8 string
     *
     * @param valueBuf the byte array to transfer
     * @return the transferred UTF8 string
     */
    @JvmStatic
    fun byteArrayToUtf8String(valueBuf: ByteArray): String {
        val decoder = Charset.forName("UTF8").newDecoder()
        val byteBuffer = ByteBuffer.wrap(valueBuf)
        var valueStr = ""
        try {
            valueStr = decoder.decode(byteBuffer).toString()
        } catch (ex: Exception) {
            Log.e(TAG, "Error when parsing byte array to UTF8 String. $ex")
        }
        return valueStr
    }

    @JvmStatic
    fun intToByteArray(value: Int): ByteArray {
        val converter = ByteBuffer.allocate(4)
        converter.order(ByteOrder.nativeOrder())
        converter.putInt(value)
        return converter.array()
    }

    @JvmStatic
    fun uuidToByteArray(pUuid: ParcelUuid): ByteArray {
        val length = BD_UUID_LEN
        val converter = ByteBuffer.allocate(length)
        converter.order(ByteOrder.BIG_ENDIAN)
        val msb: Long
        val lsb: Long
        val uuid = pUuid.uuid
        msb = uuid.mostSignificantBits
        lsb = uuid.leastSignificantBits
        converter.putLong(msb)
        converter.putLong(8, lsb)
        return converter.array()
    }

    @JvmStatic
    fun uuidsToByteArray(uuids: Array<ParcelUuid>): ByteArray {
        val length = uuids.size * BD_UUID_LEN
        val converter = ByteBuffer.allocate(length)
        converter.order(ByteOrder.BIG_ENDIAN)
        var uuid: UUID
        var msb: Long
        var lsb: Long
        for (i in uuids.indices) {
            uuid = uuids[i].uuid
            msb = uuid.mostSignificantBits
            lsb = uuid.leastSignificantBits
            converter.putLong(i * BD_UUID_LEN, msb)
            converter.putLong(i * BD_UUID_LEN + 8, lsb)
        }
        return converter.array()
    }

    @JvmStatic
    fun byteArrayToUuid(valByteArray: ByteArray): Array<ParcelUuid> {
        val numUuids = valByteArray.size / BD_UUID_LEN
        val puuids = Array(numUuids) { ParcelUuid(UUID(0, 0)) }
        var offset = 0

        val converter = ByteBuffer.wrap(valByteArray)
        converter.order(ByteOrder.BIG_ENDIAN)

        for (i in 0 until numUuids) {
            puuids[i] = ParcelUuid(UUID(converter.getLong(offset), converter.getLong(offset + 8)))
            offset += BD_UUID_LEN
        }
        return puuids
    }

    @JvmStatic
    @RequiresPermission(value = BLUETOOTH_PRIVILEGED, conditional = true)
    fun enforceCdmAssociationIfNotBluetoothPrivileged(
        context: Context,
        cdm: CompanionDeviceManager,
        source: AttributionSource,
        device: BluetoothDevice,
    ) {
        if (
            context.checkCallingOrSelfPermission(BLUETOOTH_PRIVILEGED) !=
                PackageManager.PERMISSION_GRANTED
        ) {
            enforceCdmAssociation(cdm, context, source.packageName!!, device)
        }
    }

    /**
     * Enforces that a Companion Device Manager (CDM) association exists between the calling
     * application and the Bluetooth Device.
     *
     * @param cdm the CompanionDeviceManager object
     * @param context the Bluetooth AdapterService context
     * @param callingPackage the calling package
     * @param device the remote BluetoothDevice
     * @return `true` if there is a CDM association
     * @throws SecurityException if the package name does not match the uid or the association
     *   doesn't exist
     */
    private fun enforceCdmAssociation(
        cdm: CompanionDeviceManager,
        context: Context,
        callingPackage: String,
        device: BluetoothDevice,
    ): Boolean {
        val callingUid = Binder.getCallingUid()
        if (!context.isPackageNameAccurate(callingPackage, callingUid)) {
            throw SecurityException(
                "hasCdmAssociation: Package name $callingPackage is" +
                    " inaccurate for calling uid $callingUid"
            )
        }

        for (association in cdm.allAssociations) {
            if (
                association.packageName == callingPackage &&
                    !association.isSelfManaged &&
                    device.address != null &&
                    association.deviceMacAddress != null &&
                    device.address.equals(
                        association.deviceMacAddress.toString(),
                        ignoreCase = true,
                    )
            ) {
                return true
            }
        }
        throw SecurityException(
            "The application with package name $callingPackage" +
                " does not have a CDM association with the Bluetooth Device"
        )
    }

    /** Converts `milliseconds` to unit. Each unit is 0.625 millisecond. */
    @JvmStatic
    fun millsToUnit(milliseconds: Int) =
        (TimeUnit.MILLISECONDS.toMicros(milliseconds.toLong()) / MICROS_PER_UNIT).toInt()

    private val DATE_TIME_FORMATTER =
        DateTimeFormatter.ofPattern("MM-dd HH:mm:ss.SSS").withZone(ZoneId.systemDefault())

    /**
     * Get the current system local time as a formatted string.
     *
     * @return A formatted string representing the current time ("MM-dd HH:mm:ss.SSS")
     */
    @JvmStatic fun getLocalTimeString() = formatInstant(Instant.now())

    /**
     * Converts a time value from [android.os.SystemClock.elapsedRealtime] to a human-readable
     * string.
     *
     * To get a `long` time value, see [SystemClockTimeProvider.elapsedRealtime]
     *
     * @param elapsedRealtimeMillis The timestamp from elapsedRealtime() to convert.
     * @return A formatted string representing the given time ("MM-dd HH:mm:ss.SSS").
     */
    @JvmStatic
    fun formatElapsedRealtime(elapsedRealtimeMillis: Long): String {
        val timeDeltaMillis = elapsedRealtimeMillis - SystemClock.elapsedRealtime()
        val eventTimeEpochMillis = System.currentTimeMillis() + timeDeltaMillis
        return formatInstant(Instant.ofEpochMilli(eventTimeEpochMillis))
    }

    /**
     * Formats a specific Instant into a system local time string.
     *
     * @param instant The Instant to format
     * @return A formatted string representing the given Instant ("MM-dd HH:mm:ss.SSS")
     */
    @JvmStatic fun formatInstant(instant: Instant) = DATE_TIME_FORMATTER.format(instant)

    @JvmStatic
    @Throws(XmlPullParserException::class, IOException::class)
    fun skipCurrentTag(parser: XmlPullParser) {
        val outerDepth = parser.depth
        while (true) {
            when (parser.next()) {
                XmlPullParser.END_DOCUMENT -> return
                XmlPullParser.END_TAG if (parser.depth <= outerDepth) -> return
            }
        }
    }

    /**
     * Converts pause and tonewait pause characters to Android representation. RFC 3601 says pause
     * is 'p' and tonewait is 'w'.
     */
    @JvmStatic
    fun formatPhoneNumber(phoneNumber: String) =
        phoneNumber
            .map { c ->
                when (c) {
                    'p',
                    'P' -> ','
                    'w',
                    'W' -> ';'
                    else -> c
                }
            }
            .joinToString(separator = "")

    /**
     * Move a message to the given folder.
     *
     * @param context the context to use
     * @param uri the message to move
     * @param messageSent if the message is SENT or FAILED
     * @return true if the operation succeeded
     */
    @JvmStatic
    fun moveMessageToFolder(context: Context, uri: Uri?, messageSent: Boolean): Boolean {
        if (uri == null) {
            return false
        }

        val values = ContentValues(3)
        if (messageSent) {
            values.put(Telephony.Sms.READ, 1)
            values.put(Telephony.Sms.TYPE, Telephony.Sms.MESSAGE_TYPE_SENT)
        } else {
            values.put(Telephony.Sms.READ, 0)
            values.put(Telephony.Sms.TYPE, Telephony.Sms.MESSAGE_TYPE_FAILED)
        }
        values.put(Telephony.Sms.ERROR_CODE, 0)

        return 1 ==
            BluetoothMethodProxy.getInstance()
                .contentResolverUpdate(context.contentResolver, uri, values, null, null)
    }

    /**
     * CCC descriptor short integer value to string.
     *
     * @param cccValue the short value of CCC descriptor
     * @return String value representing CCC state
     */
    @JvmStatic
    fun cccIntToStr(cccValue: Short): String {
        val NOTIFICATION_FLAG = 1 shl 0
        val INDICATION_FLAG = 1 shl 1

        val value = cccValue.toInt()

        if (value == 0) {
            return "NO SUBSCRIPTION"
        }

        val relevantBits = value and (NOTIFICATION_FLAG or INDICATION_FLAG)

        return when (relevantBits) {
            NOTIFICATION_FLAG or INDICATION_FLAG -> "NOTIFICATION|INDICATION"
            NOTIFICATION_FLAG -> "NOTIFICATION"
            INDICATION_FLAG -> "INDICATION"
            else -> ""
        }
    }

    /**
     * Reverses the elements of `array`. This is equivalent to
     * `Collections.reverse(Bytes.asList(array))`, but is likely to be more efficient.
     */
    @JvmStatic
    fun reverse(array: ByteArray) {
        var i = 0
        var j = array.size - 1
        while (i < j) {
            val tmp = array[i]
            array[i] = array[j]
            array[j] = tmp
            i++
            j--
        }
    }

    /** @see BluetoothUtils.formatSimple */
    @JvmStatic
    fun formatSimple(format: String, vararg args: Any?) = BluetoothUtils.formatSimple(format, *args)

    /** Execute a remote callback without propagating the RemoteException of a dead app */
    @JvmStatic fun callbackToApp(callback: RemoteExceptionIgnoringRunnable) = callback.run()

    /** Invokes `toJoin.`[join()][Thread.join] uninterruptibly. */
    @JvmStatic
    fun joinUninterruptibly(toJoin: Thread) {
        var interrupted = false
        try {
            while (true) {
                try {
                    toJoin.join()
                    return
                } catch (e: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    @JvmStatic
    fun enforceMainLooperIsUsed() {
        if (isInstrumentationTestMode) {
            return
        }
        if (!Looper.getMainLooper().isCurrentThread) {
            throw IllegalThreadStateException("Must be called on main thread")
        }
    }

    @JvmStatic
    fun enforceMainLooperIsNotUsed() {
        if (isInstrumentationTestMode) {
            return
        }
        if (Looper.getMainLooper().isCurrentThread) {
            throw IllegalThreadStateException("Must NOT be called on main thread")
        }
    }

    @JvmStatic
    fun isAutonomousRepairingSupported() =
        // TODO (b/440298497): Change this to flag and android check once the SDK check CL is in.
        Flags.autonomousRepairingInitiation() &&
            android.bluetooth.platform.flags.Flags.autonomousRepairingInitiation()

    @JvmStatic
    fun isBluetoothPairingHardeningSupported() =
        Flags.apairing26q2PermissionImprovements() &&
            android.bluetooth.platform.flags.Flags.bluetoothPairingHardening()

    private const val MAX_SUPPORTED_TX_POWER_DBM = 10

    /** Determines the maximum TX power (in dBm) that's allowed for the system. */
    @JvmStatic
    fun getMaxTxPowerDbm(): Int {
        if (!Flags.allowMoreTxPower()) {
            return 1
        }
        return Ble.max_tx_power_dbm().coerceAtMost(MAX_SUPPORTED_TX_POWER_DBM)
    }
}

class ActionOnDeathRecipient(
    private val tag: String,
    private val message: String,
    private val action: () -> Unit,
) : IBinder.DeathRecipient {
    constructor(
        tag: String,
        message: String,
        actionRunnable: Runnable,
    ) : this(tag, message, { actionRunnable.run() })

    override fun binderDied() {
        Log.d(tag, "binderDied(): $message")
        action()
    }
}
