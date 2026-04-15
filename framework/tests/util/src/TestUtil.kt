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

package android.bluetooth.test_utils

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanRecord
import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.Condition
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

private const val TAG = "TestUtil"

/** Utility class for Bluetooth CTS test. */
object TestUtil {

    /**
     * Checks whether this device has Bluetooth feature
     *
     * @return true if this device has Bluetooth feature
     */
    @JvmStatic
    fun hasBluetooth(): Boolean {
        val context = InstrumentationRegistry.getInstrumentation().context
        return context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH)
    }

    /**
     * Check if BLE is supported by this platform
     *
     * @param context current device context
     * @return true if BLE is supported, false otherwise
     */
    @JvmStatic
    fun isBleSupported(context: Context) =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

    /**
     * Check if this is an automotive device
     *
     * @param context current device context
     * @return true if this Android device is an automotive device, false otherwise
     */
    @JvmStatic
    fun isAutomotive(context: Context) =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_AUTOMOTIVE)

    /**
     * Check if this is a watch device
     *
     * @param context current device context
     * @return true if this Android device is a watch device, false otherwise
     */
    @JvmStatic
    fun isWatch(context: Context) =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_WATCH)

    /**
     * Check if this is a TV device
     *
     * @param context current device context
     * @return true if this Android device is a TV device, false otherwise
     */
    @JvmStatic
    fun isTv(context: Context): Boolean {
        val pm = context.packageManager
        return pm.hasSystemFeature(PackageManager.FEATURE_TELEVISION) ||
            pm.hasSystemFeature(PackageManager.FEATURE_LEANBACK)
    }

    /**
     * Adopt shell UID's permission via [android.app.UiAutomation]
     *
     * @param permissions permissions to adopt
     */
    @JvmStatic
    fun adoptPermissionAsShellUid(vararg permissions: String?) =
        InstrumentationRegistry.getInstrumentation()
            .uiAutomation
            .adoptShellPermissionIdentity(*permissions)

    /** Drop all permissions adopted as shell UID */
    @JvmStatic
    fun dropPermissionAsShellUid() =
        InstrumentationRegistry.getInstrumentation().uiAutomation.dropShellPermissionIdentity()

    /** @return permissions adopted from Shell on this process */
    @JvmStatic
    fun getAdoptedShellPermissions(): Set<String> =
        InstrumentationRegistry.getInstrumentation().uiAutomation.getAdoptedShellPermissions()

    /**
     * Utility method to call hidden ScanRecord.parseFromBytes method.
     *
     * @param bytes Raw bytes from BLE payload
     * @return parsed [ScanRecord], null if parsing failed
     */
    @JvmStatic
    fun parseScanRecord(bytes: ByteArray): ScanRecord? =
        try {
            val method =
                ScanRecord::class.java.getDeclaredMethod("parseFromBytes", ByteArray::class.java)
            method.invoke(null, bytes) as ScanRecord
        } catch (e: Exception) {
            null
        }

    /** Boilerplate class for profile listener */
    class BluetoothCtsServiceConnector(
        private val logTag: String,
        private val profileId: Int,
        private val adapter: BluetoothAdapter,
        private val context: Context,
    ) {

        var profileProxy: BluetoothProfile? = null
            private set

        private var isProfileReady = false
        private var isProfileConnecting = false
        private val profileConnectionLock = ReentrantLock()
        private val conditionProfileConnection: Condition = profileConnectionLock.newCondition()

        /** Close profile proxy */
        fun closeProfileProxy() {
            profileProxy?.let {
                adapter.closeProfileProxy(profileId, it)
                profileProxy = null
                isProfileReady = false
            }
        }

        /**
         * Open profile proxy
         *
         * @return true if the profile proxy is opened successfully
         */
        fun openProfileProxyAsync(): Boolean {
            isProfileConnecting = adapter.getProfileProxy(context, serviceListener, profileId)
            return isProfileConnecting
        }

        /**
         * Wait for profile service to connect
         *
         * @return true if the service is connected on time
         */
        fun waitForProfileConnect() = waitForProfileConnect(PROXY_CONNECTION_TIMEOUT)

        /**
         * Wait for profile service to connect with timeouts
         *
         * @param timeout duration of the timeout
         * @return true if the service is connected on time
         */
        private fun waitForProfileConnect(timeout: Duration): Boolean {
            if (!isProfileConnecting) {
                isProfileConnecting = adapter.getProfileProxy(context, serviceListener, profileId)
            }
            if (!isProfileConnecting) {
                return false
            }
            profileConnectionLock.withLock {
                try {
                    // Wait for the Adapter to be disabled
                    while (!isProfileReady) {
                        if (
                            !conditionProfileConnection.await(
                                timeout.toMillis(),
                                TimeUnit.MILLISECONDS,
                            )
                        ) {
                            // Timeout
                            Log.e(logTag, "Timeout while waiting for Profile Connect")
                            break
                        } // else spurious wake-ups
                    }
                } catch (e: InterruptedException) {
                    Log.e(logTag, "waitForProfileConnect: interrupted")
                }
            }
            isProfileConnecting = false
            return isProfileReady
        }

        private val serviceListener: BluetoothProfile.ServiceListener =
            object : BluetoothProfile.ServiceListener {
                override fun onServiceConnected(profile: Int, proxy: BluetoothProfile) {
                    profileConnectionLock.withLock {
                        profileProxy = proxy
                        isProfileReady = true
                        conditionProfileConnection.signal()
                    }
                }

                override fun onServiceDisconnected(profile: Int) {
                    profileConnectionLock.withLock {
                        isProfileReady = false
                        conditionProfileConnection.signal()
                    }
                }
            }

        companion object {
            // Timeout for Proxy Connect
            private val PROXY_CONNECTION_TIMEOUT = Duration.ofMillis(500)
        }
    }
}
