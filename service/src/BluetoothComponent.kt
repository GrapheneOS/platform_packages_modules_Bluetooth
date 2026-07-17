/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may
 * obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.server.bluetooth

import android.bluetooth.IAdapter
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.content.pm.Signature
import android.os.Environment
import android.os.Process
import android.util.Xml
import com.android.bluetooth.beta.flags.Flags
import com.android.modules.utils.build.SdkLevel
import java.io.File
import java.io.FileReader
import org.xmlpull.v1.XmlPullParser

private const val TAG = "BluetoothComponent"

/** Stores the package and component name of the Bluetooth application */
class BluetoothComponent(context: Context) {
    /** The component name for the Bluetooth AdapterService */
    val componentName = validateComponentName(context)

    /**
     * The package name of the Bluetooth application.
     *
     * Can be either `com.android.bluetooth` or `com.google.android.bluetooth`
     */
    val packageName = componentName.packageName

    init {
        if (Flags.systemServerEnforceSignature()) {
            validateSignature(context)
        }
        if (SdkLevel.isAtLeastC()) {
            validateSystemOverlay(context)
        }
        Log.i(TAG, "Successfully found Bluetooth component: $componentName")
    }

    /**
     * Deduce the Bluetooth ComponentName based on installed applications
     *
     * Bluetooth APK name is different when packaged as a mainline module. To manage the Bluetooth
     * lifecycle, we need to know which package contains the service that expose [IAdapter]
     *
     * This code only run if [PackageManager.hasSystemFeature(FEATURE_BLUETOOTH)] is true, cf code
     * at com.android.server.SystemServer.java (frameworks/base/services)
     *
     * A missing service indicates that there are no Bluetooth apk installed. This is an invalid
     * configuration.
     *
     * A disabled service is also an invalid configuration. To disable Bluetooth for some user, see
     * [UserManager.setUserRestriction]. This can also be configured for work-profile using
     * [bluetoothDisabled] option.
     *
     * Handling of the user restriction can be found at [BluetoothRestriction]
     *
     * @throws IllegalStateException If no service can handle the IAdapter intent
     */
    @Throws(IllegalStateException::class)
    private fun validateComponentName(context: Context): ComponentName {
        val pm = context.packageManager
        val intent = Intent(IAdapter::class.java.name)

        // The Bluetooth UID is shared by a very limited number of packages.
        // We can optimize the resolveService lookup by only considering those packages.
        val bluetoothPackages = pm.getPackagesForUid(Process.BLUETOOTH_UID)
        if (bluetoothPackages?.size == 1) {
            intent.setPackage(bluetoothPackages[0])
        }

        val flags = PackageManager.MATCH_SYSTEM_ONLY or PackageManager.MATCH_DISABLED_COMPONENTS
        val resolveInfo = pm.resolveService(intent, flags)

        if (resolveInfo == null) {
            // The APK is physically missing from the device. This is a fatal error no matter what.
            val msg =
                """
            Conflicting system configuration detected.
            - Device is starting with `hasSystemFeature(FEATURE_BLUETOOTH) == true`.
            - No services installed on the device can handle: $intent.

            Resolution (One of):
            - Change device configuration to not support the FEATURE_BLUETOOTH.
            - Make sure the Bluetooth APK is installed"""
                    .trimIndent()
            throw IllegalStateException("FATAL: $msg")
        }

        val serviceInfo = resolveInfo.serviceInfo
        val component = ComponentName(serviceInfo.packageName, serviceInfo.name)

        if (isComponentEffectivelyEnabled(pm, serviceInfo, component)) {
            // Component is found and is correct. Proceed
            return component
        }

        val msg =
            """
        Conflicting system configuration detected.
        - Device is starting with `hasSystemFeature(FEATURE_BLUETOOTH) == true`.
        - The service responsible to handle $intent is disabled.

        Resolution (One of):
        - Change device configuration to not support the FEATURE_BLUETOOTH.
        - Enable the APK that can handle $intent

        Note:
        To restrict Bluetooth usage from work profile, use [bluetoothDisabled] option."""
                .trimIndent()
        // Downgrade fatal exception to a log when the device boot in Safe Mode
        if (!pm.isSafeMode) {
            throw IllegalStateException("FATAL: $msg")
        }

        Log.e(TAG, "Bypass FATAL due to SafeMode. Original message: $msg")
        return component
    }

    private fun isComponentEffectivelyEnabled(
        pm: PackageManager,
        serviceInfo: ServiceInfo,
        component: ComponentName,
    ): Boolean {
        // If the entire application is disabled, all of its components are effectively disabled.
        if (!serviceInfo.applicationInfo.enabled) {
            return false
        }

        val componentState = pm.getComponentEnabledSetting(component)

        return when (componentState) {
            // Explicitly enabled at runtime
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED -> true

            // Explicitly disabled at runtime
            PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
            PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER,
            PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED -> false

            // No runtime overrides exist, so we defer to whatever is in the AndroidManifest.xml.
            // This includes PackageManager.COMPONENT_ENABLED_STATE_DEFAULT,
            else -> serviceInfo.enabled
        }
    }

    /**
     * Validate detected Bluetooth package name match the declared configuration.
     *
     * Bluetooth APK name is different when packaged as a mainline module. Some components of the
     * system (permission, telephony) will rely on a global resource to know the name of the
     * Bluetooth package and grant some permissions.
     *
     * If the config is missing, permission may be missing and Bluetooth may not work. If there is a
     * mismatch, an exception will be thrown and prevent boot.
     *
     * To help debugging, booting in safe mode will never throw an exception.
     *
     * The name is most likely to be
     * - `com.android.bluetooth` on a non-mainline device (It may be customized by OEM)
     * - `com.google.android.bluetooth` on a mainline device
     *
     * @throws IllegalStateException If the device configuration is invalid
     */
    @Throws(IllegalStateException::class)
    private fun validateSystemOverlay(ctx: Context) {
        val resId = ctx.resources.getIdentifier("config_systemBluetoothStack", "string", "android")
        if (resId == 0) {
            Log.w(TAG, "No Device configuration. Bluetooth is expected not to work properly")
            return
        }
        val configPackageName = ctx.resources.getString(resId)
        if (configPackageName == packageName) {
            // Config overlay is correct. Proceed
            return
        }

        val msg =
            """
        The system config does not match the installed Bluetooth APK. Bluetooth will not work.
            - Installed APK: [$packageName]
            - System Config: config_systemBluetoothStack=[$configPackageName]
            These values must match to grant correct permissions.

        Resolution:
            Override `config_systemBluetoothStack` to match the installed APK package name.

        Workarounds:
             Reboot into Safe Mode to temporarily bypass this check (Bluetooth will be disabled)."""
                .trimIndent()
        // Downgrade fatal exception to a log when the device boot in Safe Mode
        if (!ctx.packageManager.isSafeMode) {
            throw IllegalStateException("FATAL: $msg")
        }
        Log.e(TAG, "Bypass FATAL due to SafeMode. Original message: $msg")
    }

    private fun validateSignature(ctx: Context) {
        if (verifySignature(ctx)) {
            // Signature is correct. Proceed
            return
        }
        val msg =
            """
        Conflicting signature configuration detected for Bluetooth package.
            - Package Name: $packageName
            - The signature does not match any signature mapped to 'bluetooth' seinfo in mac_permissions.xml.
            - This will cause SELinux denials as the process will not run in the correct domain.

        Resolution:
            Ensure the Bluetooth APK is signed with the correct certificate that matches the
            @BLUETOOTH configuration in mac_permissions.xml (typically the bluetooth signature).
            If this is a development build, ensure you are using the correct test keys.

        Workarounds:
            Reboot into Safe Mode to temporarily bypass this check (Bluetooth will be disabled).
            """
                .trimIndent()

        if (!ctx.packageManager.isSafeMode()) {
            throw IllegalStateException("FATAL: $msg")
        }
        Log.e(TAG, "Bypass FATAL due to SafeMode. Original message: $msg")
    }

    private fun verifySignature(ctx: Context): Boolean {
        val file = File(Environment.getRootDirectory(), "etc/selinux/plat_mac_permissions.xml")
        if (!file.exists()) {
            Log.e(TAG, "FATAL: Policy file missing: ${file.absolutePath}")
            return false
        }

        return hasMatchingSignatureInPolicy(file, getPackageSignatures(ctx))
    }

    private fun getPackageSignatures(ctx: Context): List<Signature> {
        // no need to check for NameNotFoundException since the packageName just got validated
        val packageInfo =
            ctx.packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        return packageInfo.signingInfo!!.signingCertificateHistory.toList()
    }

    private fun hasMatchingSignatureInPolicy(
        file: File,
        packageSignatures: List<Signature>,
    ): Boolean {
        try {
            val parser = Xml.newPullParser()
            FileReader(file).use { reader ->
                parser.setInput(reader)
                var eventType = parser.eventType
                var currentSignature: String? = null
                while (eventType != XmlPullParser.END_DOCUMENT) {
                    if (eventType != XmlPullParser.START_TAG) {
                        eventType = parser.next()
                        continue
                    }
                    when (parser.name) {
                        "signer" -> currentSignature = parser.getAttributeValue(null, "signature")
                        "seinfo" -> {
                            if (
                                parser.getAttributeValue(null, "value") == "bluetooth" &&
                                    currentSignature != null
                            ) {
                                try {
                                    val policySig = Signature(currentSignature)
                                    if (packageSignatures.contains(policySig)) {
                                        return true // Match found, stop parsing!
                                    }
                                } catch (e: IllegalArgumentException) {
                                    Log.w(TAG, "Invalid signature in policy: $currentSignature", e)
                                }
                            }
                        }
                    }
                    eventType = parser.next()
                }
            }
            Log.e(TAG, "No matching signature found")
        } catch (e: Exception) {
            Log.e(TAG, "Error parsing ${file.absolutePath}", e)
        }
        return false // Finished parsing, no match found
    }
}
