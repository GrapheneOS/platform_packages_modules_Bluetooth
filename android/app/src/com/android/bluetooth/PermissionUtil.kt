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
import android.bluetooth.BluetoothDevice
import android.companion.CompanionDeviceManager
import android.content.AttributionSource
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PackageManager.GET_PERMISSIONS
import android.location.LocationManager
import android.os.Binder
import android.os.Build
import android.os.Process
import android.os.UserHandle
import android.os.UserManager
import android.permission.PermissionManager
import android.permission.PermissionManager.PERMISSION_GRANTED
import android.permission.PermissionManager.PERMISSION_HARD_DENIED
import android.util.Log
import com.android.bluetooth.Util.isInstrumentationTestMode
import com.android.bluetooth.Util.systemUiUid
import com.android.modules.utils.build.SdkLevel

private const val TAG = Util.BT_PREFIX + "PermissionUtil"

object PermissionUtil {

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

    /** Checks whether location is off and must be on for us to perform some operation */
    fun Context.blockedByLocationOff(userHandle: UserHandle) =
        !getSystemService(LocationManager::class.java).isLocationEnabledForUser(userHandle)

    /** Checks that calling process has ACCESS_COARSE_LOCATION and OP_COARSE_LOCATION is allowed */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.callerHasCoarseLocation(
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
    fun Context.callerHasCoarseOrFineLocation(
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
    fun Context.callerHasFineLocation(source: AttributionSource, userHandle: UserHandle): Boolean {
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

    /** Returns `true` if the caller holds [NETWORK_SETTINGS] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.callerHasNetworkSettings() = callerHas(NETWORK_SETTINGS)

    /** Returns `true` if the caller holds [NETWORK_SETUP_WIZARD] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.callerHasNetworkSetupWizard() = callerHas(NETWORK_SETUP_WIZARD)

    /** Returns `true` if the caller holds [RADIO_SCAN_WITHOUT_LOCATION] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.callerHasScanWithoutLocation() = callerHas(RADIO_SCAN_WITHOUT_LOCATION)

    /** Returns `true` if the caller holds [BLUETOOTH_PRIVILEGED] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.callerHasPrivileged() = callerHas(BLUETOOTH_PRIVILEGED)

    /** Returns `true` if the uid holds [BLUETOOTH_PRIVILEGED] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.hasPrivileged(uid: Int) =
        checkPermission(BLUETOOTH_PRIVILEGED, -1, uid) == PackageManager.PERMISSION_GRANTED

    /** Returns `true` if the caller holds [WRITE_SMS] */
    @Suppress("IncorrectRequiresPermissionPropagation") // This method checks the permission
    @JvmStatic
    fun Context.callerHasWriteSms() = callerHas(WRITE_SMS)

    @PermissionMethod
    private fun Context.callerHas(@PermissionName permission: String) =
        checkCallingOrSelfPermission(permission) == PERMISSION_GRANTED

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
        val res = callerIsSystem()
        if (!res) {
            Log.w(TAG, "$tag.$method() - Not allowed outside system server")
        }
        return res
    }

    private fun callerIsSystem() =
        UserHandle.getAppId(Process.SYSTEM_UID) == UserHandle.getAppId(Binder.getCallingUid())

    @JvmStatic
    fun Context.callerIsSystemOrActiveOrManagedUser(tag: String, method: String) =
        callerIsSystemOrActiveOrManagedUser("$tag.$method()")

    @JvmStatic
    fun Context.callerIsSystemOrActiveOrManagedUser(tag: String): Boolean {
        if (isInstrumentationTestMode) {
            return true
        }
        val res = callerIsAllowed()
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
    private fun Context.callerIsAllowed(): Boolean {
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
    @RequiresPermission(BLUETOOTH_ADVERTISE)
    @JvmStatic
    fun Context.enforceAdvertiseForDataDelivery(source: AttributionSource, message: String) =
        enforceForDataDelivery(BLUETOOTH_ADVERTISE, source, message)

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
    fun Context.enforceConnectForDataDelivery(
        source: AttributionSource,
        tagOrMessage: String,
        method: String? = null,
        allowPccBypass: Boolean = false,
    ): Boolean {
        if (isPccUid() && !allowPccBypass) {
            throw SecurityException("PCC UIDs are blocked by default from Bluetooth APIs.")
        }
        val message = if (method == null) tagOrMessage else "$tagOrMessage.$method()"
        return enforceForDataDelivery(BLUETOOTH_CONNECT, source, message)
    }

    /**
     * Returns `true` if the [BLUETOOTH_SCAN] permission is granted for the calling app. Returns
     * `false` if the result is a soft denial. Throws [SecurityException] if the result is a hard
     * denial.
     *
     * Should be used in situations where data will be delivered and hence the app op should be
     * noted.
     */
    @RequiresPermission(BLUETOOTH_SCAN)
    @JvmStatic
    fun Context.enforceScanForDataDelivery(source: AttributionSource, tag: String, method: String) =
        enforceForDataDelivery(BLUETOOTH_SCAN, source, "$tag.$method()")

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
    fun Context.enforceConnectForPreflight(
        source: AttributionSource,
        allowPccBypass: Boolean = false,
    ): Boolean {
        if (isPccUid() && !allowPccBypass) {
            throw SecurityException("PCC UIDs are blocked by default from Bluetooth APIs.")
        }
        return enforceForPreflight(BLUETOOTH_CONNECT, source)
    }

    @PermissionMethod
    fun Context.enforceForDataDelivery(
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
    private fun Context.enforceForPreflight(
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
    fun Context.callerTargetSdk(source: AttributionSource, expectedMinimumTargetSdk: Int) =
        try {
            packageManager.getApplicationInfo(source.packageName!!, 0).targetSdkVersion >=
                expectedMinimumTargetSdk
        } catch (e: PackageManager.NameNotFoundException) {
            // In case of exception, assume true
            true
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

    /** Checks if the calling UID is a Private Compute Core (PCC) UID. */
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

    @RequiresPermission(value = BLUETOOTH_PRIVILEGED, conditional = true)
    @JvmStatic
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
}
