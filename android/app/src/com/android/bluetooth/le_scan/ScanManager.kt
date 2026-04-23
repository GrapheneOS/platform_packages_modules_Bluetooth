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

package com.android.bluetooth.le_scan

import android.app.ActivityManager
import android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED
import android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
import android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE
import android.app.AlarmManager
import android.app.PendingIntent
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothProfile.STATE_CONNECTED
import android.bluetooth.BluetoothProfile.STATE_CONNECTING
import android.bluetooth.BluetoothProfile.STATE_DISCONNECTING
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.location.LocationManager
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.util.SparseBooleanArray
import android.util.SparseIntArray
import com.android.bluetooth.PermissionUtil.hasPrivileged
import com.android.bluetooth.Util
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.BatchScanUtil.ACTION_REFRESH_BATCHED_SCAN
import com.android.bluetooth.le_scan.ScanUtil.SCAN_RESULT_TYPE_FULL
import com.android.bluetooth.le_scan.ScanUtil.SCAN_RESULT_TYPE_TRUNCATED
import com.android.bluetooth.le_scan.ScanUtil.clearAutoBatchScanClient
import com.android.bluetooth.le_scan.ScanUtil.getAggressiveClient
import com.android.bluetooth.le_scan.ScanUtil.isAutoBatchScanClientEnabled
import com.android.bluetooth.le_scan.ScanUtil.isBatchClient
import com.android.bluetooth.le_scan.ScanUtil.isExemptFromAutoBatchScanUpdate
import com.android.bluetooth.le_scan.ScanUtil.isExemptFromScanTimeout
import com.android.bluetooth.le_scan.ScanUtil.isOpportunisticScanClient
import com.android.bluetooth.le_scan.ScanUtil.minScanMode
import com.android.bluetooth.le_scan.ScanUtil.priorityForScanMode
import com.android.bluetooth.le_scan.ScanUtil.requiresLocationOn
import com.android.bluetooth.le_scan.ScanUtil.requiresScreenOn
import com.android.bluetooth.le_scan.ScanUtil.scanModeToString
import com.android.bluetooth.le_scan.ScanUtil.setAutoBatchScanClient
import com.android.bluetooth.le_scan.ScanUtil.setOpportunisticScanClient
import com.android.bluetooth.le_scan.ScanUtil.shouldUpdateScan
import com.android.bluetooth.le_scan.ScanUtil.upgradeScanModeByOneLevel
import com.android.bluetooth.util.TimeProvider
import com.android.internal.annotations.VisibleForTesting
import java.time.Duration
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

private const val TAG = ScanUtil.TAG_PREFIX + "ScanManager"

/** Class that handles Bluetooth LE scan related operations. */
class ScanManager {

    private val regularScanClients = ConcurrentHashMap.newKeySet<ScanClient>()
    private val batchClients = ConcurrentHashMap.newKeySet<ScanClient>()
    val suspendedScanClients = ConcurrentHashMap.newKeySet<ScanClient>()
    private val uidImportanceMap = SparseIntArray()
    private val isUidPrivilegedPermissionMap = SparseBooleanArray()

    // Filter indices that are available to user. It's sad we need to maintain filter index.
    private val filterIndexStack = ArrayDeque<Int>()

    // Map of scannerId and Filter indices used by client.
    private val clientFilterIndexMap = mutableMapOf<Int, ArrayDeque<Int>>()

    // Keep track of the clients that uses ALL_PASS filters.
    private val allPassRegularClients = mutableSetOf<Int>()
    private val allPassBatchClients = mutableSetOf<Int>()

    // TODO(b/503452212): Delete on flag cleanup
    private val batchAlarmReceiver = AtomicReference<BroadcastReceiver>()
    private val batchScanIntervalIntent: PendingIntent?

    @VisibleForTesting val scanTimeoutRunnables = mutableMapOf<ScanClient, Runnable>()

    private val revertScanModeUpgradeRunnables = mutableMapOf<ScanClient, Runnable>()

    @VisibleForTesting val backgroundUidThrottleRunnables = mutableMapOf<Int, Runnable>()

    @VisibleForTesting val screenOffTask = Runnable { onScreenOff() }

    private var clearConnectingStateRunnable: Runnable? = null

    // List of merged MSFT patterns
    private val msftAdvMonitorMergedFilterList = MsftAdvMonitorMergedFilterList()

    private val adapterService: AdapterService
    private val scanController: ScanController
    private val nativeCallback: ScanNativeCallback
    private val nativeInterface: ScanNativeInterface
    private val scanRadioStats: ScanRadioStats
    private val timeProvider: TimeProvider
    private val alarmManager: AlarmManager
    private val batchAlarmListener: AlarmManager.OnAlarmListener?
    private val activityManager: ActivityManager?
    private val locationManager: LocationManager

    @VisibleForTesting val scanThrottler: ScanThrottler

    private val batchScanThrottler: BatchScanThrottler

    // Whether or not to use MSFT-based scan filtering
    private val useMsftFiltering: Boolean

    @VisibleForTesting val handler: Handler

    private val foregroundServiceImportanceListener: ActivityManager.OnUidImportanceListener
    private val foregroundUiImportanceListener: ActivityManager.OnUidImportanceListener

    private val locationReceiver: BroadcastReceiver

    @Volatile private var isAvailable = true

    @VisibleForTesting var isConnecting = false

    @VisibleForTesting var profilesConnecting = 0

    private var lastConfiguredScanSetting1m = Int.MIN_VALUE
    private var lastConfiguredScanSettingCoded = Int.MIN_VALUE

    @VisibleForTesting var batchScanParams: BatchScanParams? = null

    // TODO(b/397863857) Rename to `curUsedTrackableAdvertisements` on flag cleanup
    private var curUsedTrackableAdvertisementsScanThread = 0

    private var screenOn = false
    private var profilesConnected = 0
    private var profilesDisconnecting = 0

    // Whether or not MSFT-based scanning is currently enabled in the controller
    private var scanEnabledMsft = false

    @VisibleForTesting data class UidImportance(val uid: Int, val importance: Int)

    constructor(
        service: AdapterService,
        scanController: ScanController,
        nativeInterface: ScanNativeInterface?,
        scanRadioStats: ScanRadioStats,
        looper: Looper,
        timeProvider: TimeProvider,
    ) : this(
        service,
        scanController,
        ScanNativeCallback(service, scanController),
        nativeInterface,
        scanRadioStats,
        looper,
        timeProvider,
    )

    constructor(
        adapterServiceParam: AdapterService,
        scanControllerParam: ScanController,
        nativeCallbackParam: ScanNativeCallback,
        nativeInterfaceParam: ScanNativeInterface?,
        scanRadioStatsParam: ScanRadioStats,
        looper: Looper,
        timeProviderParam: TimeProvider,
    ) {
        adapterService = adapterServiceParam
        scanController = scanControllerParam
        nativeCallback = nativeCallbackParam
        nativeInterface = nativeInterfaceParam ?: ScanNativeInterface(nativeCallback)
        nativeInterface.init()
        timeProvider = timeProviderParam
        alarmManager = adapterService.getSystemService(AlarmManager::class.java)
        if (Flags.batchScanUsesOnAlarmListener()) {
            batchAlarmListener = AlarmManager.OnAlarmListener {
                val elapsed = timeProvider.elapsedRealtime()
                val time = Util.formatElapsedRealtime(elapsed)
                Log.d(TAG, "Awakened up at=$time (${elapsed}ms)")
                if (batchClients.isNotEmpty()) {
                    // Note this actually flushes all pending batch data.
                    flushBatchScanResults(batchClients.iterator().next())
                }
            }
            batchScanIntervalIntent = null
        } else {
            batchAlarmListener = null
            val batchIntent = Intent(ACTION_REFRESH_BATCHED_SCAN, null)
            batchScanIntervalIntent =
                PendingIntent.getBroadcast(
                    adapterService,
                    0,
                    batchIntent,
                    PendingIntent.FLAG_IMMUTABLE,
                )
            val filter =
                IntentFilter().apply {
                    priority = IntentFilter.SYSTEM_HIGH_PRIORITY
                    addAction(ACTION_REFRESH_BATCHED_SCAN)
                }
            val receiver =
                object : BroadcastReceiver() {
                    override fun onReceive(context: Context, intent: Intent) {
                        val elapsed = timeProvider.elapsedRealtime()
                        val time = Util.formatElapsedRealtime(elapsed)
                        Log.d(TAG, "Awakened up at=$time (${elapsed}ms)")
                        val isActionRefreshBatchedScan =
                            intent.action == ACTION_REFRESH_BATCHED_SCAN
                        scanController.doOnScanThread {
                            if (isActionRefreshBatchedScan && batchClients.isNotEmpty()) {
                                // Note this actually flushes all pending batch data.
                                flushBatchScanResults(batchClients.iterator().next())
                            }
                        }
                    }
                }
            batchAlarmReceiver.set(receiver)
            adapterService.registerReceiver(receiver, filter)
        }
        // Whether or not MSFT-based scanning hardware offload is available on this device
        val isMsftSupported = nativeInterface.isMsftSupported()
        // Prefer APCF filtering over MSFT if both are available
        useMsftFiltering = !isFilteringSupported() && isMsftSupported
        activityManager = adapterService.getSystemService(ActivityManager::class.java)
        locationManager = adapterService.getSystemService(LocationManager::class.java)
        isConnecting = false
        handler = Handler(looper)
        screenOn = adapterService.displayListener.isScreenOn()
        scanRadioStats = scanRadioStatsParam
        scanController.doOnScanThread {
            AppScanStats.setScreenState(screenOn)
            scanRadioStats.setScreenState(screenOn)
        }
        foregroundServiceImportanceListener = getUidImportanceListener()
        foregroundUiImportanceListener = getUidImportanceListener()
        locationReceiver =
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    val action = intent.action
                    if (LocationManager.MODE_CHANGED_ACTION == action) {
                        val locationEnabled = locationManager.isLocationEnabled
                        scanController.doOnScanThread {
                            if (locationEnabled) resumeScans() else suspendScans()
                        }
                    }
                }
            }
        activityManager?.addOnUidImportanceListener(
            foregroundServiceImportanceListener,
            FOREGROUND_SERVICE_IMPORTANCE_CUTOFF,
        )
        val locationIntentFilter =
            IntentFilter(LocationManager.MODE_CHANGED_ACTION).apply {
                priority = IntentFilter.SYSTEM_HIGH_PRIORITY
            }
        adapterService.registerReceiver(locationReceiver, locationIntentFilter)
        scanThrottler = ScanThrottler(this, adapterService, handler, timeProvider)
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            activityManager?.addOnUidImportanceListener(
                foregroundUiImportanceListener,
                FOREGROUND_UI_IMPORTANCE_CUTOFF,
            )
        }
        batchScanThrottler = BatchScanThrottler(timeProvider, screenOn)
        Log.d(TAG, "MSFT: isSupported=$isMsftSupported, useFiltering=$useMsftFiltering")
    }

    fun cleanup() {
        Log.i(TAG, "cleanup()")
        isAvailable = false
        regularScanClients.clear()
        batchClients.clear()
        suspendedScanClients.clear()

        activityManager?.let {
            try {
                it.removeOnUidImportanceListener(foregroundServiceImportanceListener)
                if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
                    it.removeOnUidImportanceListener(foregroundUiImportanceListener)
                }
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "exception when invoking removeOnUidImportanceListener", e)
            }
        }

        if (Flags.batchScanUsesOnAlarmListener()) {
            batchAlarmListener?.let { alarmManager.cancel(it) }
        } else {
            batchScanIntervalIntent?.let { alarmManager.cancel(it) }
            // Protect against multiple calls of cleanup.
            batchAlarmReceiver.getAndSet(null)?.let {
                try {
                    adapterService.unregisterReceiver(it)
                } catch (e: IllegalArgumentException) {
                    Log.w(TAG, "exception when invoking unregisterReceiver()", e)
                }
            }
        }

        nativeInterface.cleanup()

        try {
            adapterService.unregisterReceiver(locationReceiver)
        } catch (e: IllegalArgumentException) {
            Log.w(TAG, "exception when invoking unregisterReceiver(locationReceiver)", e)
        }
    }

    fun getRegularScanQueue(): Set<ScanClient> {
        return regularScanClients
    }

    fun getBatchScanQueue(): Set<ScanClient> {
        return batchClients
    }

    fun registerScanner(uuid: UUID) {
        nativeInterface.registerScanner(uuid)
    }

    fun unregisterScanner(scannerId: Int) {
        nativeInterface.unregisterScanner(scannerId)
    }

    fun getFullBatchScanQueue(): Set<ScanClient> {
        // TODO: split full batch scan clients and truncated batch clients so we don't need to
        // construct this every time.
        return batchClients
            .filter { it.settings.scanResultType == ScanSettings.SCAN_RESULT_TYPE_FULL }
            .toSet()
    }

    fun startScan(client: ScanClient) {
        Log.d(TAG, "startScan($client)")
        fetchAppForegroundState(client)
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            fetchUidPermission(client)
        }

        if (!isScanSupported(client)) {
            Log.e(TAG, "Scan settings not supported")
            return
        }

        if (regularScanClients.contains(client) || batchClients.contains(client)) {
            Log.e(TAG, "Scan already started for $client")
            return
        }

        if (scanController.isSystemSuspended()) {
            Log.w(
                TAG,
                "Cannot start LE scan in system-suspend." +
                    " This scan will be resumed later for $client",
            )
            suspendedScanClients.add(client)
            client.appScanStats.recordScanSuspend(client.scannerId)
            return
        }

        if (requiresScreenOn(client) && !screenOn) {
            Log.w(
                TAG,
                "Cannot start unfiltered scan in screen-off." +
                    " This scan will be resumed later for $client",
            )
            suspendedScanClients.add(client)
            client.appScanStats.recordScanSuspend(client.scannerId)
            return
        }

        val locationEnabled = locationManager.isLocationEnabled
        if (requiresLocationOn(client) && !locationEnabled) {
            Log.i(
                TAG,
                "Cannot start unfiltered scan in location-off." +
                    " This scan will be resumed when location is on for $client",
            )
            suspendedScanClients.add(client)
            client.appScanStats.recordScanSuspend(client.scannerId)
            return
        }

        if (!isExemptFromAutoBatchScanUpdate(client)) {
            if (screenOn) {
                clearAutoBatchScanClient(client)
            } else {
                setAutoBatchScanClient(client)
            }
        }
        if (
            scanThrottler.isScanAllowanceThrottlingEnabled() &&
                scanThrottler.recordInflightAllowanceUsage(client.appUid)
        ) {
            scanAllowanceConsumed(setOf(client.appUid))
        }

        // Begin scan operations.
        if (isBatchClient(client) || isAutoBatchScanClientEnabled(client)) {
            batchClients.add(client)
            if (
                scanThrottler.isScanAllowanceThrottlingEnabled() &&
                    scanThrottler.applyAllowanceThrottling(client, client.settings.scanMode)
            ) {
                val scanModeString = scanModeToString(client.settings.scanMode)
                Log.d(TAG, "Throttled batch scan mode for $client scanMode=$scanModeString")
            }
            startBatchScan(client)
        } else {
            updateScanModeBeforeStart(client)
            updateScanModeConcurrency(client)
            regularScanClients.add(client)
            startRegularScan(client)
            if (!isOpportunisticScanClient(client)) {
                configureRegularScanParams()
                configureTimeout(client)
            }
        }
        client.started = true
    }

    fun stopScan(scannerId: Int) {
        val client =
            ScanUtil.findById(batchClients, scannerId)
                ?: ScanUtil.findById(regularScanClients, scannerId)
                ?: ScanUtil.findById(suspendedScanClients, scannerId)
                ?: run {
                    Log.d(TAG, "stopScan(): No client found for scannerId=$scannerId")
                    return
                }
        stopScan(client)
    }

    fun flushBatchScanResults(client: ScanClient) {
        Log.d(TAG, "flushBatchScanResults($client)")
        handleFlushBatchResults(client)
    }

    fun batchScanResultDelivered() {
        batchScanThrottler.resetBackoff()
    }

    private fun isFilteringSupported() = ScanUtil.isOffloadedFilteringSupported(adapterService)

    fun getCurrentUsedTrackingAdvertisement() = curUsedTrackableAdvertisementsScanThread

    fun fetchAppForegroundState(client: ScanClient) {
        val packageManager = adapterService.packageManager
        if (activityManager == null || packageManager == null) {
            return
        }
        val packages = packageManager.getPackagesForUid(client.appUid)
        if (packages.isNullOrEmpty()) {
            return
        }
        var importance = IMPORTANCE_CACHED
        for (packageName in packages) {
            importance = importance.coerceAtMost(activityManager.getPackageImportance(packageName))
        }
        uidImportanceMap.put(client.appUid, importance)
        client.appScanStats.appImportance = importance
    }

    private fun fetchUidPermission(client: ScanClient) {
        isUidPrivilegedPermissionMap.put(client.appUid, adapterService.hasPrivileged(client.appUid))
    }

    private fun configureTimeout(client: ScanClient) {
        if (scanThrottler.isScanAllowanceThrottlingEnabled() && client.app.callback == null) {
            // Skip scan time out for PI scan when allowance based throttling is enabled
            return
        }
        if (isExemptFromScanTimeout(client)) {
            return
        }
        // Ensure only one timeout runnable exists per client
        scanTimeoutRunnables.remove(client)?.let { handler.removeCallbacks(it) }

        val timeoutRunnable = Runnable {
            if (!isAvailable) return@Runnable
            scanTimeoutRunnables.remove(client)
            regularScanTimeout(client)
        }
        scanTimeoutRunnables[client] = timeoutRunnable
        handler.postDelayed(timeoutRunnable, adapterService.scanTimeout.toMillis())
        Log.d(TAG, "Apply scan timeout (${adapterService.scanTimeout}) to $client")
    }

    private fun stopScan(client: ScanClient) {
        val header = "stopScan(): "
        Log.d(TAG, "$header For $client")
        val appDied = client.appDied
        val scannerId = client.scannerId

        if (suspendedScanClients.contains(client)) {
            suspendedScanClients.remove(client)
        }
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            if (scanThrottler.recordInflightAllowanceUsage(client.appUid)) {
                scanAllowanceConsumed(setOf(client.appUid))
            }
            scanThrottler.removeRecordUsageRunnable(client)
        }
        scanTimeoutRunnables.remove(client)?.let { handler.removeCallbacks(it) }
        revertScanModeUpgradeRunnables.remove(client)?.let { handler.removeCallbacks(it) }
        if (regularScanClients.contains(client)) {
            stopRegularScan(client)

            if (!isOpportunisticScanClient(client)) {
                configureRegularScanParams()
            }
        } else if (batchClients.contains(client)) {
            if (isAutoBatchScanClientEnabled(client)) {
                handleFlushBatchResults(client)
            }
            stopBatchScan(client)
        }
        if (appDied) {
            Log.d(TAG, "${header}App died, unregister scannerId=$scannerId")
            scanController.unregisterScanner(scannerId)
        }
    }

    private fun handleFlushBatchResults(client: ScanClient) {
        if (!batchClients.contains(client)) {
            Log.d(TAG, "There is no batch scan client to flush for $client")
            return
        }
        flushBatchResults(client)
    }

    private fun isScanSupported(client: ScanClient?): Boolean {
        if (client == null) {
            return true
        }
        if (isFilteringSupported()) {
            return true
        }
        if (useMsftFiltering && !isBatchClient(client)) {
            return true
        }
        return (client.settings.callbackType == ScanSettings.CALLBACK_TYPE_ALL_MATCHES &&
            client.settings.reportDelayMillis == 0L)
    }

    fun screenOff() {
        // use the scan_allowance_throttling_enabled flag to gate the screen off delayed
        // throttling, which prevents frequent scan mode change when user quickly turn on/off
        // the screen. This prevents unnecessary power consumption caused by rapid change of
        // bluetooth radio.
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            handler.postDelayed(screenOffTask, ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY.toMillis())
        } else {
            onScreenOff()
        }
    }

    private fun onScreenOff() {
        if (!screenOn) {
            return
        }
        screenOn = false
        Log.d(TAG, "onScreenOff()")
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            scanThrottler.recordInflightAllowanceUsage()
        }
        batchScanThrottler.onScreenOn(false)
        suspendScans()
        updateRegularScanClientsScreenOff()
        updateRegularScanToBatchScanClients()
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            updateBatchScanClients()
        }
    }

    @VisibleForTesting
    fun connectingState() {
        if (adapterService.scanDowngradeDuration == Duration.ZERO) {
            return
        }
        var updatedScanParams = false
        isConnecting = true
        Log.d(TAG, "connectingState()")
        recordAllowanceUsageAndUpdateScanClients()
        for (client in regularScanClients) {
            if (scanThrottler.downgradeScanModeFromMaxDuty(client)) {
                updatedScanParams = true
                Log.d(TAG, "scanMode is downgraded by connecting for $client")
            }
        }
        if (updatedScanParams) {
            configureRegularScanParams()
        }
        // Cancel any previously scheduled runnable to ensure only one is pending.
        clearConnectingStateRunnable?.let { handler.removeCallbacks(it) }
        val task = Runnable {
            if (!isAvailable) return@Runnable
            clearConnectingState()
        }
        clearConnectingStateRunnable = task
        handler.postDelayed(task, adapterService.scanDowngradeDuration.toMillis())
    }

    @VisibleForTesting
    fun clearConnectingState() {
        if (!isConnecting) {
            Log.e(TAG, "clearConnectingState(): Not connecting state")
            return
        }
        Log.d(TAG, "clearConnectingState()")
        var updatedScanParams = false
        recordAllowanceUsageAndUpdateScanClients()
        for (client in regularScanClients) {
            if (scanThrottler.revertDowngradeScanModeFromMaxDuty(client, screenOn)) {
                updatedScanParams = true
                Log.d(TAG, "downgraded scanMode is reverted for $client")
            }
        }
        if (updatedScanParams) {
            configureRegularScanParams()
        }
        clearConnectingStateRunnable?.let {
            handler.removeCallbacks(it)
            clearConnectingStateRunnable = null
        }
        isConnecting = false
    }

    @VisibleForTesting
    fun suspendScans() {
        val locationEnabled = locationManager.isLocationEnabled
        for (client in regularScanClients) {
            val screenRequirementUnmet = requiresScreenOn(client) && !screenOn
            val locationRequirementUnmet = requiresLocationOn(client) && !locationEnabled
            if (screenRequirementUnmet || locationRequirementUnmet) {
                client.appScanStats.recordScanSuspend(client.scannerId)
                Log.d(TAG, "Suspending scan for $client")
                stopScan(client)
                suspendedScanClients.add(client)
            }
        }
    }

    private fun updateRegularScanToBatchScanClients() {
        var updatedScanParams = false
        for (client in regularScanClients) {
            if (!isExemptFromAutoBatchScanUpdate(client)) {
                Log.d(TAG, "Updating regular scan to batch scan for $client")
                stopScan(client)
                setAutoBatchScanClient(client)
                startScan(client)
                updatedScanParams = true
            }
        }
        if (updatedScanParams) {
            configureRegularScanParams()
        }
    }

    private fun updateBatchScanToRegularScanClients() {
        var updatedScanParams = false
        for (client in batchClients) {
            if (!isExemptFromAutoBatchScanUpdate(client)) {
                Log.d(TAG, "Updating batch scan to regular scan for $client")
                stopScan(client)
                clearAutoBatchScanClient(client)
                startScan(client)
                updatedScanParams = true
            }
        }
        if (updatedScanParams) {
            configureRegularScanParams()
        }
    }

    private fun updateRegularScanClientsScreenOff() {
        var updatedScanParams = false
        for (client in regularScanClients) {
            if (scanThrottler.throttleScanModeScreenOff(client)) {
                updatedScanParams = true
            }
        }
        if (updatedScanParams) {
            configureRegularScanParams()
        }
    }

    private fun updateBatchScanClients(uid: Int) {
        updateBatchScanClients(getUidScanClients(batchClients, setOf(uid)))
    }

    private fun updateBatchScanClients() {
        updateBatchScanClients(batchClients)
    }

    private fun updateBatchScanClients(batchClients: Set<ScanClient>) {
        var changed = false
        for (client in batchClients) {
            if (isOpportunisticScanClient(client)) {
                continue
            }
            changed =
                changed or scanThrottler.applyAllowanceThrottling(client, client.settings.scanMode)
        }
        // Use first batch client as representive client, and attribute scheduled alarm to it
        if (changed && !batchClients.isEmpty()) {
            resetBatchScan(batchClients.iterator().next())
        }
    }

    /**
     * Services and Apps are assumed to be in the foreground by default unless it changes to the
     * background triggering onUidImportance().
     */
    fun isAppForeground(client: ScanClient) = isAppForeground(client.appUid)

    private fun isAppForeground(uid: Int): Boolean {
        if (uidImportanceMap.indexOfKey(uid) < 0) {
            return DEFAULT_UID_IS_FOREGROUND
        }
        return uidImportanceMap.get(uid) <= IMPORTANCE_FOREGROUND_SERVICE
    }

    fun isAppForegroundUi(client: ScanClient): Boolean {
        if (uidImportanceMap.indexOfKey(client.appUid) < 0) {
            return DEFAULT_UID_IS_FOREGROUND_UI
        }
        return uidImportanceMap.get(client.appUid) <= IMPORTANCE_FOREGROUND
    }

    fun hasPrivilegedPermission(client: ScanClient) =
        isUidPrivilegedPermissionMap.get(client.appUid, DEFAULT_UID_HAS_PRIVILEGED_PERMISSION)

    private fun updateScanModeBeforeStart(client: ScanClient): Boolean {
        if (upgradeScanModeBeforeStart(client)) {
            return true
        }
        return if (screenOn) {
            scanThrottler.throttleScanModeScreenOn(client)
        } else {
            scanThrottler.throttleScanModeScreenOff(client)
        }
    }

    private fun updateScanModeConcurrency(client: ScanClient): Boolean {
        return if (isConnecting) {
            scanThrottler.downgradeScanModeFromMaxDuty(client)
        } else {
            false
        }
    }

    private fun upgradeScanModeBeforeStart(client: ScanClient): Boolean {
        if (client.started || adapterService.scanUpgradeDuration == Duration.ZERO) {
            return false
        }
        if (client.appScanStats.hasRecentScan()) {
            return false
        }
        if (!isAppForeground(client) || isBatchClient(client)) {
            return false
        }
        if (!screenOn) {
            return false
        }

        if (upgradeScanModeByOneLevel(client)) {
            val revertRunnable = Runnable {
                if (!isAvailable) return@Runnable
                revertScanModeUpgradeRunnables.remove(client)
                revertScanModeUpgrade(client)
            }
            revertScanModeUpgradeRunnables[client] = revertRunnable
            handler.postDelayed(revertRunnable, adapterService.scanUpgradeDuration.toMillis())
            val scanModeString = scanModeToString(client.settings.scanMode)
            Log.d(TAG, "upgradeScanModeBeforeStart(): for $client to=$scanModeString")
            return true
        }
        return false
    }

    private fun revertScanModeUpgrade(client: ScanClient) {
        val scanModeApp = client.scanModeApp
        if (priorityForScanMode(client.settings.scanMode) <= priorityForScanMode(scanModeApp)) {
            return
        }
        val isUpdated =
            if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
                scanThrottler.throttleScanMode(client, scanModeApp, screenOn)
            } else {
                client.updateScanMode(scanModeApp)
            }
        if (isUpdated) {
            Log.d(TAG, "revertScanModeUpgrade($client) to=${scanModeToString(scanModeApp)}")
            configureRegularScanParams()
        }
    }

    private fun getUidScanClients(clients: Set<ScanClient>, uids: Set<Int>) =
        clients.filter { uids.contains(it.appUid) }.toSet()

    @VisibleForTesting
    fun onImportanceChange(imp: UidImportance?) {
        if (imp == null) {
            return
        }
        val uid = imp.uid
        val importance = imp.importance

        // There can be multiple importance changed listeners registered for multiple
        // cut point like IMPORTANCE_FOREGROUND_SERVICES and IMPORTANCE_FOREGROUND. Skip
        // duplicate event if importance is already up to date.
        if (uidImportanceMap.get(uid) == importance) {
            return
        }

        if (uidImportanceMap.size() < MAX_UID_IMPORTANCE_MAP_SIZE) {
            uidImportanceMap.put(uid, importance)
        }

        // use the scan_allowance_throttling_enabled flag to gate the background uid delayed
        // throttling which prevents frequent scan mode change when user quickly change app
        // foreground/background. This prevents unnecessary power consumption caused by rapid
        // change of bluetooth radio.
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            val isForeground = importance <= IMPORTANCE_FOREGROUND_SERVICE
            backgroundUidThrottleRunnables.remove(uid)?.let { handler.removeCallbacks(it) }

            if (isForeground) {
                importanceChange(uid, importance)
            } else {
                val task = Runnable {
                    backgroundUidThrottleRunnables.remove(uid)
                    importanceChange(uid, importance)
                }
                backgroundUidThrottleRunnables[uid] = task
                handler.postDelayed(task, ScanUtil.DEFAULT_SCAN_THROTTLE_DELAY.toMillis())
            }
            return
        }
        importanceChange(uid, importance)
    }

    fun importanceChange(uid: Int, importance: Int) {
        val isForeground = importance <= IMPORTANCE_FOREGROUND_SERVICE

        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            scanThrottler.recordInflightAllowanceUsage(uid)
        }

        val uidScanClients = regularScanClients.filter {
            it.appUid == uid && !isOpportunisticScanClient(it)
        }

        var updatedScanParams = false
        for (client in uidScanClients) {
            client.appScanStats.appImportance = importance
            if (isForeground) {
                if (scanThrottler.throttleScanModeForegroundUid(client, uid, screenOn)) {
                    updatedScanParams = true
                }
            } else {
                if (scanThrottler.throttleScanModeBackgroundUid(client, uid, screenOn)) {
                    updatedScanParams = true
                }
            }
        }

        if (updatedScanParams) {
            configureRegularScanParams()
        }

        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            updateBatchScanClients(uid)
        }
    }

    fun screenOn() {
        // use the scan_allowance_throttling_enabled flag to gate the screen off delayed
        // throttling
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            // cancel any pending delayed screen off throttle job
            handler.removeCallbacks(screenOffTask)
        }
        if (screenOn) {
            return
        }
        screenOn = true
        Log.d(TAG, "screenOn()")
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            scanThrottler.recordInflightAllowanceUsage()
        }
        batchScanThrottler.onScreenOn(true)
        updateBatchScanToRegularScanClients()
        resumeScans()
        updateRegularScanClientsScreenOn()
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            updateBatchScanClients()
        }
    }

    @VisibleForTesting
    fun resumeScans() {
        val iterator = suspendedScanClients.iterator()
        while (iterator.hasNext()) {
            val client = iterator.next()
            if (
                (!requiresScreenOn(client) || screenOn) &&
                    (!requiresLocationOn(client) || locationManager.isLocationEnabled)
            ) {
                client.appScanStats.recordScanResume(client.scannerId)
                Log.d(TAG, "Resume scan for $client")
                startScan(client)
                iterator.remove()
            }
        }
    }

    private fun updateRegularScanClientsScreenOn() {
        var updatedScanParams = false
        for (client in regularScanClients) {
            if (scanThrottler.throttleScanModeScreenOn(client)) {
                updatedScanParams = true
            }
        }
        if (updatedScanParams) {
            configureRegularScanParams()
        }
    }

    private fun recordAllowanceUsageAndUpdateScanClients() {
        if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
            scanAllowanceConsumed(scanThrottler.recordInflightAllowanceUsage())
        }
    }

    fun profileConnectionStateChanged(profile: Int, fromState: Int, toState: Int) {
        val updatedConnectingState = updateCountersAndCheckForConnectingState(toState, fromState)
        Log.d(
            TAG,
            "PROFILE_CONNECTION_STATE_CHANGE: profile=${BluetoothProfile.getProfileName(profile)}" +
                " prevState=$fromState state=$toState updatedConnectingState=$updatedConnectingState",
        )
        if (updatedConnectingState) {
            if (!isConnecting) {
                connectingState()
            }
        } else {
            if (isConnecting) {
                clearConnectingState()
            }
        }
    }

    fun scanAllowanceConsumed(uids: Set<Int>) {
        var changed = false
        for (client in getUidScanClients(regularScanClients, uids)) {
            changed =
                changed or scanThrottler.applyAllowanceThrottling(client, client.settings.scanMode)
        }
        if (changed) {
            configureRegularScanParams()
        }
        updateBatchScanClients(getUidScanClients(batchClients, uids))
    }

    fun scanAllowanceRefilled(uids: Set<Int>) {
        var changed = false
        for (client in getUidScanClients(regularScanClients, uids)) {
            changed =
                changed or scanThrottler.throttleScanMode(client, client.scanModeApp, screenOn)
        }
        if (changed) {
            configureRegularScanParams()
        }
        changed = false
        val uidBatchClients: Set<ScanClient> = getUidScanClients(batchClients, uids)
        for (client in uidBatchClients) {
            // auto batch scan should stay unchanged before it is changed back to the normal scan
            if (!isExemptFromAutoBatchScanUpdate(client)) {
                continue
            }
            if (isOpportunisticScanClient(client)) {
                continue
            }
            changed = changed or scanThrottler.applyAllowanceThrottling(client, client.scanModeApp)
        }
        // Use first batch client as representive client, and attribute scheduled alarm to it
        if (changed && !uidBatchClients.isEmpty()) {
            resetBatchScan(uidBatchClients.iterator().next())
        }
    }

    private fun configureRegularScanParams() {
        val header = "configureRegularScanParams(): "
        var newScanSetting1m = Int.MIN_VALUE
        var newScanSettingCoded = Int.MIN_VALUE
        val client1m = getAggressiveClient(regularScanClients, use1mPhy = true, isBatch = false)
        val clientCoded = getAggressiveClient(regularScanClients, use1mPhy = false, isBatch = false)
        if (client1m != null) {
            newScanSetting1m = client1m.settings.scanMode
        }
        if (clientCoded != null) {
            newScanSettingCoded = clientCoded.settings.scanMode
        }

        val curPhyMask =
            ScanUtil.scanPhyMask(
                lastConfiguredScanSetting1m != Int.MIN_VALUE,
                lastConfiguredScanSettingCoded != Int.MIN_VALUE,
            )
        val scanPhyMask = ScanUtil.scanPhyMask(client1m != null, clientCoded != null)

        // Only update scan parameters if at least one of the following is true:
        // 1. The 1M PHY mode has changed and is a valid value
        val has1mPhyChanged = shouldUpdateScan(newScanSetting1m, lastConfiguredScanSetting1m)
        // 2. The coded PHY mode has changed and is a valid value
        val hasCodedPhyChanged =
            shouldUpdateScan(newScanSettingCoded, lastConfiguredScanSettingCoded)
        // 3. The PHYs to scan on have changed and the new setting is valid (not 0)
        val hasPhyMaskChanged = scanPhyMask != 0 && curPhyMask != scanPhyMask
        Log.d(
            TAG,
            "$header queueSize=${regularScanClients.size}" +
                " has1mPhyChanged=$has1mPhyChanged" +
                " hasCodedPhyChanged=$hasCodedPhyChanged" +
                " hasPhyMaskChanged=$hasPhyMaskChanged",
        )
        if (has1mPhyChanged || hasCodedPhyChanged || hasPhyMaskChanged) {
            val scanWindow1m = ScanUtil.scanWindow(adapterService, client1m)
            val scanInterval1m = ScanUtil.scanInterval(adapterService, client1m)
            val scanWindowCoded = ScanUtil.scanWindow(adapterService, clientCoded)
            val scanIntervalCoded = ScanUtil.scanInterval(adapterService, clientCoded)
            nativeInterface.scan(false, "configureRegularScanParams")
            scanRadioStats.recordScanRadioStop("configureRegularScanParams")
            Log.d(
                TAG,
                "$header Set Scan Parameters Native" +
                    " old 1M scanMode=$lastConfiguredScanSetting1m" +
                    ", new 1M scanMode=$newScanSetting1m" +
                    " (in scan unit=$scanInterval1m / $scanWindow1m)" +
                    ", old coded scanMode=$lastConfiguredScanSettingCoded" +
                    ", new coded scanMode=$newScanSettingCoded" +
                    " (in scan unit=$scanIntervalCoded / $scanWindowCoded" +
                    ", scanPhyMask=$scanPhyMask )" +
                    ", $client1m / $clientCoded",
            )
            nativeInterface.setScanParameters(
                client1m?.scannerId ?: 0,
                scanInterval1m,
                scanWindow1m,
                clientCoded?.scannerId ?: 0,
                scanIntervalCoded,
                scanWindowCoded,
                scanPhyMask,
            )
            nativeInterface.scan(true, "configureRegularScanParams")
            recordScanRadioStart(client1m, clientCoded, newScanSetting1m, newScanSettingCoded)
        } else {
            Log.d(TAG, header + "Queue empty, scan stopped")
        }
        lastConfiguredScanSetting1m = newScanSetting1m
        lastConfiguredScanSettingCoded = newScanSettingCoded
    }

    private fun recordScanRadioStart(
        client1m: ScanClient?,
        clientCoded: ScanClient?,
        setting1m: Int,
        settingCoded: Int,
    ) {
        val chosenClient =
            when {
                client1m == null -> clientCoded
                clientCoded == null -> client1m
                priorityForScanMode(setting1m) >= priorityForScanMode(settingCoded) -> client1m
                else -> clientCoded
            }
        chosenClient?.let {
            val chosenClientSettings = it.settings
            scanRadioStats.recordScanRadioStart(
                it.scanModeApp,
                it.scannerId,
                it.appScanStats,
                ScanUtil.windowMillis(adapterService, chosenClientSettings),
                ScanUtil.intervalMillis(adapterService, chosenClientSettings),
            )
        }
    }

    private fun startRegularScan(client: ScanClient) {
        if (
            (isFilteringSupported() || useMsftFiltering) &&
                filterIndexStack.isEmpty() &&
                clientFilterIndexMap.isEmpty()
        ) {
            initFilterIndexStack()
        }
        if (isFilteringSupported()) {
            configureScanFilters(client)
        } else if (useMsftFiltering) {
            addFiltersMsft(client)
        }

        // Start scan native only for the first client.
        if (
            numRegularScanClients() == 1 &&
                client.settings.scanMode != ScanSettings.SCAN_MODE_OPPORTUNISTIC
        ) {
            nativeInterface.scan(true, "startRegularScan")
        }
    }

    private fun numRegularScanClients(): Int {
        var num = 0
        for (client in regularScanClients) {
            if (client.settings.scanMode != ScanSettings.SCAN_MODE_OPPORTUNISTIC) {
                num++
            }
        }
        return num
    }

    private fun startBatchScan(client: ScanClient) {
        if (
            filterIndexStack.isEmpty() && isFilteringSupported() && clientFilterIndexMap.isEmpty()
        ) {
            initFilterIndexStack()
        }
        configureScanFilters(client)
        if (!isOpportunisticScanClient(client)) {
            // Reset batch scan. May need to stop the existing batch scan and update scan params
            resetBatchScan(client)
        }
    }

    private fun resetBatchScan(client: ScanClient) {
        val header = "resetBatchScan($client):"
        val scannerId = client.scannerId
        val currentBatchScanParams = fetchBatchScanParams()
        // Stop batch if batch scan params changed and previous params is not null.
        if (batchScanParams != null && batchScanParams != currentBatchScanParams) {
            Log.d(TAG, "$header Stopping BLE Batch")
            nativeInterface.stopBatchScan(scannerId)
            // Clear pending results as it's illegal to config storage if there are still
            // pending results.
            flushBatchResults(client)
        }
        // Start batch if batchScanParams changed and current params is not null.
        if (currentBatchScanParams != null && currentBatchScanParams != batchScanParams) {
            val notifyThreshold = 95
            val resultType = BatchScanUtil.resultType(currentBatchScanParams)
            val fullScanPercent = BatchScanUtil.fullScanStoragePercent(resultType)
            Log.d(TAG, "$header Configuring batch scan storage")
            nativeInterface.configBatchScanStorage(
                client.scannerId,
                fullScanPercent,
                100 - fullScanPercent,
                notifyThreshold,
            )
            val scanMode = currentBatchScanParams.scanMode
            val scanInterval =
                Util.millsToUnit(BatchScanUtil.intervalMillis(adapterService, scanMode))
            val scanWindow = Util.millsToUnit(BatchScanUtil.windowMillis(adapterService, scanMode))
            Log.d(
                TAG,
                "$header Start BLE batch scan with scanIntervalMs=$scanInterval" +
                    ", windowIntervalMs=$scanWindow",
            )
            nativeInterface.startBatchScan(
                scannerId,
                resultType,
                scanInterval,
                scanWindow,
                0,
                DISCARD_OLDEST_WHEN_BUFFER_FULL,
            )
        }
        batchScanParams = currentBatchScanParams
        setBatchAlarm(client)
    }

    private fun fetchBatchScanParams(): BatchScanParams? {
        if (batchClients.isEmpty()) {
            return null
        }

        var scanMode = -1
        var fullScanScannerId = -1
        var truncatedScanScannerId = -1

        val winner = getAggressiveClient(batchClients, use1mPhy = true, isBatch = true)
        if (winner != null) {
            scanMode = winner.settings.scanMode
        }

        // TODO: split full batch scan results and truncated batch scan results to different
        // collections.
        for (client in batchClients) {
            if (client.settings.scanResultType == ScanSettings.SCAN_RESULT_TYPE_FULL) {
                fullScanScannerId = client.scannerId
            } else {
                truncatedScanScannerId = client.scannerId
            }
        }

        return BatchScanParams(scanMode, fullScanScannerId, truncatedScanScannerId)
    }

    // Set the batch alarm to be triggered within a short window after batch interval. This
    // allows system to optimize wakeup time while still allows a degree of precise control.
    private fun setBatchAlarm(client: ScanClient) {
        val header = "setBatchAlarm($client): "
        Log.d(TAG, header + "Canceling pending batch scan alarm")
        if (Flags.batchScanUsesOnAlarmListener()) {
            batchAlarmListener?.let { alarmManager.cancel(it) }
        } else {
            batchScanIntervalIntent?.let { alarmManager.cancel(it) }
        }

        if (batchClients.isEmpty()) {
            Log.d(TAG, header + "No batch clients; Skipping alarm setup")
            return
        }
        val batchTriggerIntervalMillis =
            batchScanThrottler.getBatchTriggerIntervalMillis(batchClients)
        // Allows the alarm to be triggered within
        // [batchTriggerIntervalMillis, 1.1 * batchTriggerIntervalMillis]
        val windowLengthMillis = batchTriggerIntervalMillis / 10
        val windowStartMs = timeProvider.elapsedRealtime() + batchTriggerIntervalMillis
        val windowStartReadable = Util.formatElapsedRealtime(windowStartMs)
        Log.d(TAG, "$header For=$windowStartReadable (${windowStartMs}ms)")
        client.appScanStats.recordBatchAlarmScheduled()
        if (Flags.batchScanUsesOnAlarmListener()) {
            batchAlarmListener?.let {
                alarmManager.setWindow(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    windowStartMs,
                    windowLengthMillis,
                    BatchScanUtil.ALARM_TAG,
                    it,
                    handler,
                )
            }
        } else {
            batchScanIntervalIntent?.let {
                alarmManager.setWindow(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    windowStartMs,
                    windowLengthMillis,
                    it,
                )
            }
        }
    }

    private fun stopRegularScan(client: ScanClient?) {
        // Remove scan filters and recycle filter indices.
        if (client == null) {
            return
        }
        val deliveryMode = ScanUtil.deliveryMode(client)
        if (deliveryMode == ScanUtil.DELIVERY_MODE_ON_FOUND_LOST) {
            // Decrement the count of trackable advertisements in use
            val entriesToFreePerFilter = getNumOfTrackingAdvertisements(client.settings)
            for (i in client.filters.indices) {
                if (!manageAllocationOfTrackingAdvertisement(entriesToFreePerFilter, false)) {
                    Log.e(
                        TAG,
                        "Error freeing for onfound/onlost filter resources $entriesToFreePerFilter",
                    )
                    scanController.onScanManagerErrorCallback(
                        client.scannerId,
                        ScanCallback.SCAN_FAILED_INTERNAL_ERROR,
                    )
                }
            }
        }
        regularScanClients.remove(client)
        if (numRegularScanClients() == 0) {
            nativeInterface.scan(false, "stopRegularScan")
            scanRadioStats.recordScanRadioStop("stopRegularScan")
        }

        if (useMsftFiltering) {
            removeFiltersMsft(client)
        } else {
            removeScanFilters(client.scannerId)
        }
    }

    private fun regularScanTimeout(client: ScanClient) {
        if (scanThrottler.isScanAllowanceThrottlingEnabled() && client.app.callback == null) {
            // skip scan timeout for PI scan when allowance based throttling is enabled
            return
        }
        recordAllowanceUsageAndUpdateScanClients()
        val header = "regularScanTimeout($client): "
        val isScanningTooLong = client.appScanStats.isScanningTooLong()
        if (!isExemptFromScanTimeout(client) && isScanningTooLong) {
            Log.d(TAG, header + "Scan time was too long")
            if (!client.isFiltered) {
                Log.w(TAG, header + "Moving unfiltered scan to opportunistic scan")
                setOpportunisticScanClient(client)
                removeScanFilters(client.scannerId)
            } else {
                Log.w(TAG, header + "Moving filtered scan to downgraded scan")
                val scanMode = minScanMode(client.settings.scanMode, SCAN_MODE_FORCE_DOWNGRADED)
                if (scanThrottler.isScanAllowanceThrottlingEnabled()) {
                    scanThrottler.applyAllowanceThrottling(client, scanMode)
                } else {
                    client.updateScanMode(scanMode)
                }
            }
            client.appScanStats.setScanTimeout(client.scannerId)
            client.appScanStats.recordScanTimeoutCountMetrics(
                client.scannerId,
                adapterService.scanTimeout.toMillis(),
            )
        }

        // The scan should continue for background scans
        configureRegularScanParams()
        if (numRegularScanClients() == 0) {
            nativeInterface.scan(false, "regularScanTimeout")
            scanRadioStats.recordScanRadioStop("regularScanTimeout")
        }
    }

    private fun stopBatchScan(client: ScanClient) {
        batchClients.remove(client)
        removeScanFilters(client.scannerId)
        if (!isOpportunisticScanClient(client)) {
            resetBatchScan(client)
        }
    }

    private fun flushBatchResults(client: ScanClient) {
        batchScanParams?.let {
            val fullScanScannerId = it.fullScanScannerId
            if (fullScanScannerId != -1) {
                nativeInterface.readScanReports(fullScanScannerId, SCAN_RESULT_TYPE_FULL)
            }
            val truncatedScanScannerId = it.truncatedScanScannerId
            if (truncatedScanScannerId != -1) {
                nativeInterface.readScanReports(truncatedScanScannerId, SCAN_RESULT_TYPE_TRUNCATED)
            }
        }
        setBatchAlarm(client)
    }

    // Add scan filters. The logic is:
    // If no offload filter can/needs to be set, set ALL_PASS filter.
    // Otherwise offload all filters to hardware and enable all filters.
    private fun configureScanFilters(client: ScanClient) {
        val scannerId = client.scannerId
        val deliveryMode = ScanUtil.deliveryMode(client)
        var trackEntries = 0

        // Do not add any filters set by opportunistic scan clients
        if (isOpportunisticScanClient(client)) {
            return
        }

        if (!shouldAddAllPassFilterToController(client, deliveryMode)) {
            return
        }

        nativeInterface.scanFilterEnable(scannerId, true)

        if (shouldUseAllPassFilter(client)) {
            val filterIndex =
                if (deliveryMode == ScanUtil.DELIVERY_MODE_BATCH) {
                    ALL_PASS_FILTER_INDEX_BATCH_SCAN
                } else {
                    ALL_PASS_FILTER_INDEX_REGULAR_SCAN
                }
            // Don't allow Onfound/onlost with all pass
            configureFilterParameter(scannerId, client, ALL_PASS_FILTER_SELECTION, filterIndex, 0)
        } else {
            val clientFilterIndices = ArrayDeque<Int>()
            for (filter in client.filters) {
                val queue = ScanFilterQueue()
                queue.addScanFilter(filter)
                val featureSelection = queue.getFeatureSelection()
                val filterIndex = filterIndexStack.pop()

                nativeInterface.scanFilterAdd(scannerId, queue.toArray(), filterIndex)

                if (deliveryMode == ScanUtil.DELIVERY_MODE_ON_FOUND_LOST) {
                    trackEntries = getNumOfTrackingAdvertisements(client.settings)
                    if (!manageAllocationOfTrackingAdvertisement(trackEntries, true)) {
                        Log.e(TAG, "No hardware resources for onfound/onlost filter $trackEntries")
                        val mumOfOffloadedScanFilterSupported =
                            adapterService.numOfOffloadedScanFilterSupported.toLong()
                        client.appScanStats.recordHwFilterNotAvailableCountMetrics(
                            scannerId,
                            mumOfOffloadedScanFilterSupported,
                        )
                        scanController.onScanManagerErrorCallback(
                            scannerId,
                            ScanCallback.SCAN_FAILED_INTERNAL_ERROR,
                        )
                    }
                }
                configureFilterParameter(
                    scannerId,
                    client,
                    featureSelection,
                    filterIndex,
                    trackEntries,
                )
                clientFilterIndices.add(filterIndex)
            }
            clientFilterIndexMap[scannerId] = clientFilterIndices
        }
    }

    // Check whether the filter should be added to controller.
    // Note only on ALL_PASS filter should be added.
    private fun shouldAddAllPassFilterToController(client: ScanClient, deliveryMode: Int): Boolean {
        // Not an ALL_PASS client, need to add filter.
        if (!shouldUseAllPassFilter(client)) {
            return true
        }

        return if (deliveryMode == ScanUtil.DELIVERY_MODE_BATCH) {
            allPassBatchClients.add(client.scannerId)
            allPassBatchClients.size == 1
        } else {
            allPassRegularClients.add(client.scannerId)
            allPassRegularClients.size == 1
        }
    }

    private fun removeScanFilters(scannerId: Int) {
        val filterIndices = clientFilterIndexMap.remove(scannerId)
        if (filterIndices != null) {
            filterIndexStack.addAll(filterIndices)
            for (filterIndex in filterIndices) {
                nativeInterface.scanFilterParamDelete(scannerId, filterIndex)
            }
        }
        // Remove if ALL_PASS filters are used.
        removeFilterIfExists(allPassRegularClients, scannerId, ALL_PASS_FILTER_INDEX_REGULAR_SCAN)
        removeFilterIfExists(allPassBatchClients, scannerId, ALL_PASS_FILTER_INDEX_BATCH_SCAN)
    }

    private fun removeFilterIfExists(clients: MutableSet<Int>, scannerId: Int, filterIndex: Int) {
        if (!clients.contains(scannerId)) {
            return
        }
        clients.remove(scannerId)
        // Remove ALL_PASS filter iff no app is using it.
        if (clients.isEmpty()) {
            nativeInterface.scanFilterParamDelete(scannerId, filterIndex)
        }
    }

    // Check if ALL_PASS filter should be used for the client.
    private fun shouldUseAllPassFilter(client: ScanClient?): Boolean {
        if (client == null) {
            return true
        }
        if (!client.isFiltered) {
            return true
        }
        if (client.filters.size > filterIndexStack.size) {
            client.appScanStats.recordHwFilterNotAvailableCountMetrics(
                client.scannerId,
                adapterService.numOfOffloadedScanFilterSupported.toLong(),
            )
            return true
        }
        return false
    }

    private fun initFilterIndexStack() {
        var maxFiltersSupported = adapterService.numOfOffloadedScanFilterSupported
        if (useMsftFiltering) {
            // Hardcoded minimum number of hardware adv monitor slots, because this value
            // cannot be queried from the controller for MSFT enabled devices
            maxFiltersSupported = MIN_NUM_MSFT_MONITOR_SLOTS
        }
        // Start from index 4 as:
        // index 0 is reserved for ALL_PASS filter in Settings app.
        // index 1 is reserved for ALL_PASS filter for regular scan apps.
        // index 2 is reserved for ALL_PASS filter for batch scan apps.
        // index 3 is reserved for BAP/CAP Announcements
        for (i in 4 until maxFiltersSupported) {
            filterIndexStack.add(i)
        }
    }

    private fun configureFilterParameter(
        scannerId: Int,
        client: ScanClient,
        featureSelection: Int,
        filterIndex: Int,
        numOfTrackingEntries: Int,
    ) {
        val deliveryMode = ScanUtil.deliveryMode(client)
        val settings = client.settings
        val rssiThreshold = settings.rssiThreshold
        val onFoundTimeout = ScanUtil.onFoundOnLostTimeoutMillis(settings, true)
        val onFoundCount = ScanUtil.onFoundOnLostSightings(settings)
        val onLostTimeout = 10000
        Log.d(
            TAG,
            "configureFilterParameter(): onFoundTimeout=$onFoundTimeout" +
                " onLostTimeout=$onLostTimeout onFoundCount=$onFoundCount" +
                " numOfTrackingEntries=$numOfTrackingEntries",
        )
        val filtValue =
            FilterParams(
                scannerId,
                filterIndex,
                featureSelection,
                LIST_LOGIC_TYPE,
                FILTER_LOGIC_TYPE,
                rssiThreshold,
                rssiThreshold,
                deliveryMode,
                onFoundTimeout,
                onLostTimeout,
                onFoundCount,
                numOfTrackingEntries,
            )
        nativeInterface.scanFilterParamAdd(filtValue)
    }

    @VisibleForTesting
    fun getNumOfTrackingAdvertisements(settings: ScanSettings?): Int {
        if (settings == null) {
            return 0
        }
        val maxTotalTrackableAdvertisements = adapterService.totalNumOfTrackableAdvertisements
        // controller based onfound onlost resources are scarce commodity; the
        // assignment of filters to num of beacons to track is configurable based
        // on hw capabilities. Apps give an intent and allocation of onfound
        // resources or failure there of is done based on availability - FCFS model
        return when (settings.numOfMatches) {
            ScanSettings.MATCH_NUM_ONE_ADVERTISEMENT -> 1
            ScanSettings.MATCH_NUM_FEW_ADVERTISEMENT -> 2
            ScanSettings.MATCH_NUM_MAX_ADVERTISEMENT -> maxTotalTrackableAdvertisements / 4
            else -> {
                Log.d(TAG, "Invalid setting for getNumOfMatches() ${settings.numOfMatches}")
                1
            }
        }
    }

    private fun manageAllocationOfTrackingAdvertisement(
        numOfTrackableAdvertisement: Int,
        allocate: Boolean,
    ): Boolean {
        val maxTotalTrackableAdvertisements = adapterService.totalNumOfTrackableAdvertisements
        val availableEntries =
            maxTotalTrackableAdvertisements - curUsedTrackableAdvertisementsScanThread
        return if (allocate) {
            if (availableEntries >= numOfTrackableAdvertisement) {
                curUsedTrackableAdvertisementsScanThread += numOfTrackableAdvertisement
                true
            } else {
                false
            }
        } else {
            if (numOfTrackableAdvertisement > curUsedTrackableAdvertisementsScanThread) {
                false
            } else {
                curUsedTrackableAdvertisementsScanThread -= numOfTrackableAdvertisement
                true
            }
        }
    }

    private fun addFiltersMsft(client: ScanClient) {
        // Do not add any filters set by opportunistic scan clients
        if (isOpportunisticScanClient(client)) {
            return
        }

        if (!client.isFiltered || client.filters.size > filterIndexStack.size) {
            // Use all-pass filter
            updateScanMsft()
            return
        }

        val clientFilterIndices = ArrayDeque<Int>()
        for (filter in client.filters) {
            val monitor = MsftAdvMonitor(filter)

            if (monitor.monitor.condition_type == MsftAdvMonitor.MSFT_CONDITION_TYPE_INVALID) {
                Log.e(TAG, "No MSFT monitor was translated from client filter: $filter")
                continue
            }

            val filterIndex = filterIndexStack.pop()
            var existingFilterIndex = filterIndex
            // Some chipsets don't support multiple monitors with the same pattern. Skip
            // creating a new monitor if the pattern has already been registered
            when (monitor.monitor.condition_type) {
                MsftAdvMonitor.MSFT_CONDITION_TYPE_ADDRESS -> {
                    existingFilterIndex =
                        msftAdvMonitorMergedFilterList.addAddress(filterIndex, monitor.address)
                }
                MsftAdvMonitor.MSFT_CONDITION_TYPE_UUID -> {
                    existingFilterIndex =
                        msftAdvMonitorMergedFilterList.addUuid(filterIndex, monitor.uuid)
                }
                else -> {
                    existingFilterIndex =
                        msftAdvMonitorMergedFilterList.addPattern(
                            filterIndex,
                            monitor.getPatterns(),
                        )
                }
            }

            if (filterIndex == existingFilterIndex) {
                nativeInterface.msftAdvMonitorAdd(
                    monitor.monitor,
                    monitor.getPatterns(),
                    monitor.uuid,
                    monitor.address,
                    filterIndex,
                )
            } else {
                filterIndexStack.add(filterIndex)
            }

            clientFilterIndices.add(existingFilterIndex)
        }
        clientFilterIndexMap[client.scannerId] = clientFilterIndices

        updateScanMsft()
    }

    private fun removeFiltersMsft(client: ScanClient) {
        val clientFilterIndices = clientFilterIndexMap.remove(client.scannerId)
        if (clientFilterIndices != null) {
            for (filterIndex in clientFilterIndices) {
                if (msftAdvMonitorMergedFilterList.remove(filterIndex)) {
                    val monitorHandle = scanController.msftMonitorHandleFromFilterIndex(filterIndex)
                    if (monitorHandle >= 0) {
                        nativeInterface.msftAdvMonitorRemove(filterIndex, monitorHandle)
                    }
                    filterIndexStack.add(filterIndex)
                }
            }
        }

        updateScanMsft()
    }

    private fun updateScanMsft() {
        val shouldEnableScanMsft =
            !regularScanClients.any {
                it.settings.scanMode != ScanSettings.SCAN_MODE_OPPORTUNISTIC &&
                    !clientFilterIndexMap.containsKey(it.scannerId)
            }
        if (scanEnabledMsft != shouldEnableScanMsft) {
            nativeInterface.msftAdvMonitorEnable(shouldEnableScanMsft)
            scanEnabledMsft = shouldEnableScanMsft
            // Restart LE scan in callback to apply filter policy change.
        }
    }

    fun restartScan(caller: String) {
        Log.d(TAG, "restartScan($caller)")
        nativeInterface.scan(false, caller)
        if (numRegularScanClients() > 0) {
            nativeInterface.scan(true, caller)
        }
    }

    private fun getUidImportanceListener(): ActivityManager.OnUidImportanceListener {
        return ActivityManager.OnUidImportanceListener { uid, importance ->
            scanController.doOnScanThread {
                if (scanController.getScannerMap().getAppScanStatsByUid(uid) != null) {
                    onImportanceChange(UidImportance(uid, importance))
                }
            }
        }
    }

    private fun updateCountersAndCheckForConnectingState(state: Int, prevState: Int): Boolean {
        when (prevState) {
            STATE_CONNECTING -> {
                if (profilesConnecting > 0) {
                    profilesConnecting--
                } else {
                    Log.e(TAG, "profilesConnecting $profilesConnecting")
                    throw IllegalStateException("Invalid state transition, $prevState -> $state")
                }
            }
            STATE_CONNECTED -> {
                if (profilesConnected > 0) {
                    profilesConnected--
                } else {
                    Log.e(TAG, "profilesConnected $profilesConnected")
                    throw IllegalStateException("Invalid state transition, $prevState -> $state")
                }
            }
            STATE_DISCONNECTING -> {
                if (profilesDisconnecting > 0) {
                    profilesDisconnecting--
                } else {
                    Log.e(TAG, "profilesDisconnecting $profilesDisconnecting")
                    throw IllegalStateException("Invalid state transition, $prevState -> $state")
                }
            }
        }
        when (state) {
            STATE_CONNECTING -> profilesConnecting++
            STATE_CONNECTED -> profilesConnected++
            STATE_DISCONNECTING -> profilesDisconnecting++
        }
        Log.d(
            TAG,
            "profilesConnecting $profilesConnecting, profilesConnected $profilesConnected, " +
                "profilesDisconnecting $profilesDisconnecting",
        )
        return profilesConnecting > 0
    }

    companion object {
        private const val FOREGROUND_SERVICE_IMPORTANCE_CUTOFF = IMPORTANCE_FOREGROUND_SERVICE
        private const val FOREGROUND_UI_IMPORTANCE_CUTOFF = IMPORTANCE_FOREGROUND
        private const val DEFAULT_UID_IS_FOREGROUND = true
        private const val DEFAULT_UID_IS_FOREGROUND_UI = false
        private const val SCAN_MODE_FORCE_DOWNGRADED = ScanSettings.SCAN_MODE_LOW_POWER
        private const val DEFAULT_UID_HAS_PRIVILEGED_PERMISSION = false

        // Timeout for each controller operation.
        private const val MAX_UID_IMPORTANCE_MAP_SIZE = 500

        private const val ALL_PASS_FILTER_INDEX_REGULAR_SCAN = 1
        private const val ALL_PASS_FILTER_INDEX_BATCH_SCAN = 2
        private const val ALL_PASS_FILTER_SELECTION = 0

        private const val DISCARD_OLDEST_WHEN_BUFFER_FULL = 0

        // The logic is AND for each filter field.
        private const val LIST_LOGIC_TYPE = 0x1111111
        private const val FILTER_LOGIC_TYPE = 1

        // Hardcoded min number of hardware adv monitor slots for MSFT-enabled controllers
        private const val MIN_NUM_MSFT_MONITOR_SLOTS = 20
    }
}
