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

import android.app.AppOpsManager
import android.app.PendingIntent
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothUtils
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.IPeriodicAdvertisingCallback
import android.bluetooth.le.IScannerCallback
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanCallback.SCAN_FAILED_SCANNING_TOO_FREQUENTLY
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_FIRST_MATCH
import android.bluetooth.le.ScanSettings.CALLBACK_TYPE_MATCH_LOST
import android.companion.CompanionDeviceManager
import android.content.AttributionSource
import android.content.Intent
import android.net.MacAddress
import android.os.BatteryStatsManager
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.RemoteException
import android.os.SystemClock
import android.os.WorkSource
import android.text.format.DateUtils
import android.util.Log
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.bluetooth.PermissionUtil
import com.android.bluetooth.PermissionUtil.callerHasCoarseOrFineLocation
import com.android.bluetooth.PermissionUtil.callerHasFineLocation
import com.android.bluetooth.PermissionUtil.callerHasNetworkSettings
import com.android.bluetooth.PermissionUtil.callerHasNetworkSetupWizard
import com.android.bluetooth.PermissionUtil.callerHasScanWithoutLocation
import com.android.bluetooth.PermissionUtil.callerTargetSdk
import com.android.bluetooth.R
import com.android.bluetooth.Util
import com.android.bluetooth.Util.callbackToApp
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.BatchScanUtil.permittedResults
import com.android.bluetooth.le_scan.ScanTestUtil.runTestCycle
import com.android.bluetooth.le_scan.ScanUtil.SCAN_RESULT_TYPE_TRUNCATED
import com.android.bluetooth.le_scan.ScanUtil.toStringShort
import com.android.bluetooth.util.TimeProvider
import com.android.internal.annotations.VisibleForTesting
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.function.Predicate
import java.util.function.Supplier

private const val TAG = ScanUtil.TAG_PREFIX + "ScanController"

class ScanController {

    private val scanIntentCancelListener = PendingIntent.CancelListener { intent ->
        Log.d(TAG, "onCanceled(): Scanning PendingIntent canceled")
        doOnScanThread { stopScanForIntent(intent) }
    }

    private val filterIndexToMsftAdvMonitorMap = mutableMapOf<Int, Int>()

    private val testModeLock = Any()

    private val adapterService: AdapterService
    private val companionManager: CompanionDeviceManager?
    private val timeProvider: TimeProvider
    private val appOps: AppOpsManager
    private val binder: ScanBinder
    private val scannerMap: ScannerMap
    private val scanRadioStats: ScanRadioStats
    private val exposureNotificationPackage: String?
    private val locationDenylistPredicate: Predicate<ScanResult>

    private val handlerThread: HandlerThread
    private val handler: Handler
    private val scanManager: ScanManager
    private val scanSuspendManager: ScanSuspendManager
    private val periodicScanManager: PeriodicScanManager

    @Volatile private var isAvailable = true
    @Volatile private var isTestModeEnabled = false
    @Volatile private var isMsftAdvMonitorEnabled = false
    private var testModeHandler: Handler? = null

    private val deferredScanResults = mutableMapOf<String, DeferredScanResult>()

    constructor(
        adapterService: AdapterService,
        scanNativeInterface: ScanNativeInterface?,
        periodicScanNativeInterface: PeriodicScanNativeInterface?,
        batteryStatsManager: BatteryStatsManager,
        companionDeviceManager: CompanionDeviceManager?,
    ) : this(
        adapterService,
        scanManagerParam = null,
        scanNativeInterface,
        periodicScanManagerParam = null,
        periodicScanNativeInterface,
        batteryStatsManager,
        companionDeviceManager,
        looperParam = null,
        TimeProvider.systemClock,
    )

    @VisibleForTesting
    constructor(
        adapterServiceParam: AdapterService,
        scanManagerParam: ScanManager?,
        scanNativeInterface: ScanNativeInterface?,
        periodicScanManagerParam: PeriodicScanManager?,
        periodicScanNativeInterface: PeriodicScanNativeInterface?,
        batteryStatsManager: BatteryStatsManager,
        companionManagerParam: CompanionDeviceManager?,
        looperParam: Looper?,
        timeProviderParam: TimeProvider,
    ) {
        Log.i(TAG, "Created in Kotlin")
        adapterService = adapterServiceParam
        appOps = adapterServiceParam.getSystemService(AppOpsManager::class.java)
        companionManager = companionManagerParam
        binder = ScanBinder(adapterServiceParam, this, isTestModeEnabled)
        scannerMap = ScannerMap(adapterServiceParam, batteryStatsManager)
        scanRadioStats = ScanRadioStats(timeProviderParam)
        exposureNotificationPackage =
            adapterService.getString(R.string.exposure_notification_package)
        locationDenylistPredicate = Predicate { scanResult ->
            val parsedAddress = MacAddress.fromString(scanResult.device.address)
            if (adapterService.locationDenylistMac.test(parsedAddress.toByteArray())) {
                Log.v(TAG, "Skipping device matching denylist: ${scanResult.device}")
                true
            } else {
                val scanRecord = scanResult.scanRecord
                if (
                    scanRecord != null &&
                        scanRecord.matchesAnyField(adapterService.locationDenylistAdvertisingData)
                ) {
                    Log.v(TAG, "Skipping data matching denylist: $scanRecord")
                    true
                } else {
                    false
                }
            }
        }
        handlerThread = HandlerThread("BluetoothScanManager")
        handlerThread.start()
        val looper = looperParam ?: handlerThread.looper
        handler = Handler(looper)
        timeProvider = timeProviderParam
        scanManager =
            scanManagerParam
                ?: ScanManager(
                    adapterService,
                    this,
                    scanNativeInterface,
                    scanRadioStats,
                    looper,
                    timeProvider,
                )
        scanSuspendManager = ScanSuspendManager(scanManager)
        periodicScanManager =
            periodicScanManagerParam
                ?: PeriodicScanManager(adapterService, this, periodicScanNativeInterface)
    }

    @VisibleForTesting
    fun processDeferredScanResults() {
        if (!Flags.scanResultWithoutScanResponse()) {
            return
        }

        val currentTime = timeProvider.elapsedRealtime()
        val it = deferredScanResults.entries.iterator()
        while (it.hasNext()) {
            val scanResult = it.next().value
            if (scanResult.timestampMs + SCAN_RESPONSE_TIMEOUT_MS < currentTime) {
                if (scanResult.timestampMs + SCAN_RESPONSE_STALE_MS > currentTime) {
                    onScanResultInternal(
                        scanResult.eventType,
                        scanResult.addressType,
                        scanResult.address,
                        scanResult.primaryPhy,
                        scanResult.secondaryPhy,
                        scanResult.advertisingSid,
                        scanResult.txPower,
                        scanResult.rssi,
                        scanResult.periodicAdvInt,
                        scanResult.advData,
                        scanResult.originalAddress,
                        true,
                    )
                }
                it.remove()
            }
        }
    }

    fun cleanup() {
        Log.i(TAG, "cleanup()")
        isAvailable = false
        handler.removeCallbacksAndMessages(null)
        forceRunSyncOnScanThread {
            binder.cleanup()
            scannerMap.clear()
            deferredScanResults.clear()
            scanManager.cleanup()
            periodicScanManager.cleanup()
            handlerThread.quitSafely()
        }
    }

    /** Notify Scan manager of bluetooth profile connection state changes */
    fun notifyProfileConnectionStateChange(profile: Int, fromState: Int, toState: Int) {
        enforceScanThread()
        scanManager.profileConnectionStateChanged(profile, fromState, toState)
    }

    fun getBinder(): IBinder = binder

    fun getScannerMap(): ScannerMap {
        enforceScanThread()
        return scannerMap
    }

    /** onDisplayChanged notifies ScanManager when the screen status changes. */
    fun onDisplayChanged(screenOn: Boolean) {
        enforceScanThread()
        Log.d(TAG, "onDisplayChanged(): Screen on=$screenOn")
        AppScanStats.setScreenState(screenOn)
        scanRadioStats.setScreenState(screenOn)
        if (screenOn) {
            scanManager.screenOn()
        } else {
            scanManager.screenOff()
        }
    }

    /** onSystemSuspendChanged notifies ScanSuspendManager when the system suspends and resumes. */
    fun onSystemSuspendChanged(suspended: Boolean) {
        enforceScanThread()
        Log.d(TAG, "onSystemSuspendChanged(): Suspended=$suspended")
        scanSuspendManager.onSystemSuspendChanged(suspended)
    }

    fun isSystemSuspended(): Boolean = scanSuspendManager.systemSuspended

    fun setTestModeEnabled(enableTestMode: Boolean) {
        synchronized(testModeLock) {
            if (testModeHandler == null) {
                testModeHandler =
                    object : Handler(handler.looper) {
                        override fun handleMessage(msg: Message) {
                            synchronized(testModeLock) {
                                if (!isTestModeEnabled) {
                                    return
                                }
                                runTestCycle()
                                sendEmptyMessageDelayed(0, DateUtils.SECOND_IN_MILLIS)
                            }
                        }
                    }
            }
            if (enableTestMode == isTestModeEnabled) {
                return
            }
            isTestModeEnabled = enableTestMode
            testModeHandler?.removeMessages(0)
            if (enableTestMode) {
                testModeHandler?.sendEmptyMessageDelayed(0, DateUtils.SECOND_IN_MILLIS)
            } else {
                testModeHandler?.sendEmptyMessageDelayed(0, 0)
            }
        }
    }

    @Suppress("ArrayInDataClass")
    data class DeferredScanResult(
        val eventType: Int,
        val addressType: Int,
        val address: String,
        val primaryPhy: Int,
        val secondaryPhy: Int,
        val advertisingSid: Int,
        val txPower: Int,
        val rssi: Int,
        val periodicAdvInt: Int,
        val advData: ByteArray,
        val originalAddress: String,
        val timestampMs: Long,
    )

    /** Callback method for a scan result. */
    fun onScanResult(
        eventType: Int,
        addressType: Int,
        address: String,
        primaryPhy: Int,
        secondaryPhy: Int,
        advertisingSid: Int,
        txPower: Int,
        rssi: Int,
        periodicAdvInt: Int,
        advData: ByteArray,
        originalAddress: String,
    ) {
        // When in testing mode, ignore all real-world events
        if (isTestModeEnabled) return

        enforceScanThread()

        scanRadioStats.recordScanRadioResultCount()
        onScanResultInternal(
            eventType,
            addressType,
            address,
            primaryPhy,
            secondaryPhy,
            advertisingSid,
            txPower,
            rssi,
            periodicAdvInt,
            advData,
            originalAddress,
            isDeferredResult = false,
        )

        if (Flags.scanResultWithoutScanResponse()) {
            processDeferredScanResults()
        }
    }

    fun onScanResultInternal(
        eventType: Int,
        addressType: Int,
        address: String,
        primaryPhy: Int,
        secondaryPhy: Int,
        advertisingSid: Int,
        txPower: Int,
        rssi: Int,
        periodicAdvInt: Int,
        advData: ByteArray,
        originalAddress: String,
        isDeferredResult: Boolean,
    ) {
        var mutableOriginalAddress = originalAddress
        // isDeferredResult is true when a buffered scannable advertisement is being
        // dispatched because the scan response timeout (SCAN_RESPONSE_TIMEOUT_MS) has expired.
        Log.v(
            TAG,
            "onScanResult(): eventType=0x${Integer.toHexString(eventType)}" +
                ", addressType=$addressType" +
                ", address=${BluetoothUtils.toAnonymizedAddress(address)}" +
                ", primaryPhy=$primaryPhy" +
                ", secondaryPhy=$secondaryPhy" +
                ", advertisingSid=0x${Integer.toHexString(advertisingSid)}" +
                ", txPower=$txPower" +
                ", rssi=$rssi" +
                ", periodicAdvInt=0x${Integer.toHexString(periodicAdvInt)}" +
                ", originalAddress=$mutableOriginalAddress",
        )

        // Retain the original behavior of returning bluetoothAddress when identityAddress is null
        val identityAddress = adapterService.getBrEdrAddress(address)

        if (address != identityAddress) {
            Log.v(
                TAG,
                "Found identityAddress of ${BluetoothUtils.toAnonymizedAddress(address)}" +
                    ", replace originalAddress as ${
                            BluetoothUtils.toAnonymizedAddress(identityAddress)
                        }",
            )
            mutableOriginalAddress = identityAddress
        }

        val legacyAdvData = advData.copyOf(62)
        val device = adapterService.getRemoteDevice(address, addressType)
        // Aggregate skipped clients to reduce log spam
        val scanTypeMismatch = mutableListOf<ScanClient>()
        val legacyScanNonLegacyResult = mutableListOf<ScanClient>()
        val locationDenyList = mutableListOf<ScanClient>()
        val noPermission = mutableListOf<ScanClient>()
        val noFilterMatched = mutableListOf<ScanClient>()
        val notAllMatches = mutableListOf<ScanClient>()

        // When a timeout occurs, treat it as if it were a scan response.
        val isScanResponse = (eventType and ET_SCAN_RESPONSE_MASK) != 0 || isDeferredResult
        val requiresScanResponse =
            (eventType and ET_SCANNABLE_MASK) != 0 && !isScanResponse && !isMsftAdvMonitorEnabled

        if (Flags.scanResultWithoutScanResponse() && !isDeferredResult) {
            if (isScanResponse) {
                // If this is a scan response, remove it from the buffer
                deferredScanResults.remove(address)
            } else if (requiresScanResponse) {
                // If this is a scannable advertisement, add it to the buffer
                deferredScanResults.putIfAbsent(
                    address,
                    DeferredScanResult(
                        eventType,
                        addressType,
                        address,
                        primaryPhy,
                        secondaryPhy,
                        advertisingSid,
                        txPower,
                        rssi,
                        periodicAdvInt,
                        advData,
                        mutableOriginalAddress,
                        timeProvider.elapsedRealtime(),
                    ),
                )
            }
        }

        for (client in scanManager.regularScanQueue) {
            val app = scannerMap.getById(client.scannerId)
            if (app == null) {
                Log.v(TAG, "App not found for $client; Skip")
                continue
            }

            val settings = client.settings
            val scanRecordData: ByteArray

            if (
                (settings.scanType == ScanSettings.SCAN_TYPE_ACTIVE && requiresScanResponse) ||
                    (settings.scanType == ScanSettings.SCAN_TYPE_PASSIVE &&
                        (isDeferredResult || isScanResponse))
            ) {
                scanTypeMismatch.add(client)
                continue
            }

            // This is for compatibility with applications that assume fixed size scan data.
            if (settings.legacy) {
                if ((eventType and ET_LEGACY_MASK) == 0) {
                    // If this is legacy scan, but nonlegacy result - skip.
                    legacyScanNonLegacyResult.add(client)
                    continue
                } else {
                    // Some apps are used to fixed-size advertise data.
                    scanRecordData = legacyAdvData
                }
            } else {
                scanRecordData = advData
            }

            val scanRecord = ScanRecord.parseFromBytes(scanRecordData)
            var result =
                ScanResult(
                    device,
                    eventType,
                    primaryPhy,
                    secondaryPhy,
                    advertisingSid,
                    txPower,
                    rssi,
                    periodicAdvInt,
                    scanRecord,
                    SystemClock.elapsedRealtimeNanos(),
                )

            if (client.hasDisavowedLocation) {
                if (locationDenylistPredicate.test(result)) {
                    locationDenyList.add(client)
                    continue
                }
            }

            var hasPermission = ScanUtil.hasScanResultPermission(adapterService, client)
            if (!hasPermission) {
                for (associatedDevice in client.associatedDevices) {
                    if (associatedDevice.equals(address, ignoreCase = true)) {
                        hasPermission = true
                        break
                    }
                }
            }
            if (!hasPermission && client.isEligibleForSanitizedExposureNotification) {
                val sanitized = ScanUtil.getSanitizedExposureNotification(scanRecord, rssi)
                if (sanitized != null) {
                    hasPermission = true
                    result = sanitized
                }
            }
            if (!hasPermission) {
                noPermission.add(client)
                continue
            }
            if (!matchesFilters(client, result, mutableOriginalAddress)) {
                noFilterMatched.add(client)
                continue
            }

            val callbackType = settings.callbackType
            if (
                !(callbackType == CALLBACK_TYPE_ALL_MATCHES ||
                    callbackType == CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH)
            ) {
                notAllMatches.add(client)
                continue
            }

            try {
                app.appScanStats.addResults(client.scannerId, 1, isBatch = false)
                if (app.callback != null) {
                    app.callback.onScanResult(result)
                } else {
                    Log.v(TAG, "Callback null for $client; Send results by pendingIntent")
                    val results = listOf(result)
                    sendResultsByPendingIntent(
                        app.pendingIntent!!,
                        results,
                        CALLBACK_TYPE_ALL_MATCHES,
                    )
                }
            } catch (e: Exception) {
                when (e) {
                    is RemoteException,
                    is PendingIntent.CanceledException -> {
                        Log.e(TAG, "onScanResult(): Exception: $e")
                        onDeadScanClient(client)
                    }
                    else -> throw e
                }
            }
        }
        if (scanTypeMismatch.isNotEmpty()) {
            Log.v(TAG, "Scan type mismatch for $scanTypeMismatch; Skip")
        }
        if (legacyScanNonLegacyResult.isNotEmpty()) {
            Log.v(TAG, "Legacy scan, non legacy result for $legacyScanNonLegacyResult; Skip")
        }
        if (locationDenyList.isNotEmpty()) {
            Log.i(TAG, "Location deny list for $locationDenyList; Skip")
        }
        if (noPermission.isNotEmpty()) {
            Log.v(TAG, "No permission for $noPermission; Skip")
        }
        if (noFilterMatched.isNotEmpty()) {
            Log.v(TAG, "No filter match for $noFilterMatched; Skip")
        }
        if (notAllMatches.isNotEmpty()) {
            Log.v(TAG, "Not CALLBACK_TYPE_ALL_MATCHES for $notAllMatches; Skip")
        }
    }

    private fun sendResultByPendingIntent(
        pendingIntent: PendingIntent,
        result: ScanResult,
        callbackType: Int,
        client: ScanClient,
    ) {
        val results = listOf(result)
        try {
            sendResultsByPendingIntent(pendingIntent, results, callbackType)
        } catch (e: PendingIntent.CanceledException) {
            val token = Binder.clearCallingIdentity()
            try {
                onDeadScanClient(client)
            } finally {
                Binder.restoreCallingIdentity(token)
            }
        }
    }

    private fun sendResultsByPendingIntent(
        pendingIntent: PendingIntent,
        results: List<ScanResult>,
        callbackType: Int,
    ) {
        val extrasIntent =
            Intent().apply {
                putParcelableArrayListExtra(
                    BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT,
                    ArrayList(results),
                )
                putExtra(BluetoothLeScanner.EXTRA_CALLBACK_TYPE, callbackType)
            }
        pendingIntent.send(adapterService, 0, extrasIntent)
    }

    private fun sendErrorByPendingIntent(pendingIntent: PendingIntent, errorCode: Int) {
        val extrasIntent =
            Intent().apply { putExtra(BluetoothLeScanner.EXTRA_ERROR_CODE, errorCode) }
        pendingIntent.send(adapterService, 0, extrasIntent)
    }

    /** Callback method for scanner registration. */
    fun onScannerRegistered(status: Int, scannerId: Int, uuid: UUID) {
        enforceScanThread()
        // TODO: Inlined in next CL
        val statusStr = ScanUtil.statusToString(status)
        val header = "onScannerRegistered(status=$statusStr, scannerId=$scannerId, uuid=$uuid):"

        val app = scannerMap.findAwaitingRegistration(uuid)
        if (app == null) {
            Log.e(TAG, "$header Awaiting registration app not found")
            unregisterScanner(scannerId)
            return
        }
        if (status != ScanCallback.NO_ERROR) {
            Log.e(TAG, "$header Removing awaiting registration $app")
            scannerMap.removeAwaitingRegistration(uuid)
            callbackToApp(app.callback) { cb: IScannerCallback ->
                cb.onError(ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)
            }
            unregisterScanner(scannerId)
            return
        }
        Log.d(TAG, header)
        app.scannerId = scannerId
        // If app is callback based, setup a death recipient and start scan.
        // Otherwise, if PendingIntent based, start the scan directly.
        if (app.callback != null) {
            val message = "Unregister $scannerId for $app"
            val onDeathAction = Runnable { doOnScanThread { onDeadScanClient(scannerId) } }
            app.linkToDeath(ActionOnDeathRecipient(TAG, message, onDeathAction))
            if (app.isInternal) {
                startScanInternal(app)
            } else {
                startScan(app)
            }
        } else {
            dispatchPendingIntentStartScan(app)
        }
    }

    // Check if a scan record matches a specific filters.
    @VisibleForTesting
    fun matchesFilters(client: ScanClient, scanResult: ScanResult): Boolean {
        return matchesFilters(client, scanResult, null)
    }

    // Check if a scan record matches a specific filters or original address
    @VisibleForTesting
    fun matchesFilters(
        client: ScanClient,
        scanResult: ScanResult,
        originalAddress: String?,
    ): Boolean {
        val settings = client.settings
        if (scanResult.rssi < settings.rssiThreshold) {
            return false
        }
        if (!client.isFiltered) {
            // TODO: Do we really wanna return true here?
            return true
        }
        for (filter in client.filters) {
            // Need to check the filter matches, and the original address without changing the
            // API
            if (filter.matches(scanResult)) {
                return true
            }
            if (
                originalAddress != null &&
                    originalAddress.equals(filter.deviceAddress, ignoreCase = true) &&
                    filter.matchesWithoutAddress(scanResult)
            ) {
                return true
            }
        }
        return false
    }

    private fun onDeadScanClient(scannerId: Int) {
        val client =
            sequenceOf(scanManager.regularScanQueue, scanManager.batchScanQueue).flatten().find {
                it.scannerId == scannerId
            }
        if (client != null) {
            onDeadScanClient(client)
        }
    }

    private fun onDeadScanClient(client: ScanClient) {
        if (client.appDied) {
            Log.w(TAG, "Already dead $client")
            return
        }
        client.appDied = true
        client.appScanStats.isAppDead = true
        stopScan(client.scannerId)
    }

    /** Callback method for batch scan reports */
    fun onBatchScanReports(
        status: Int,
        scannerId: Int,
        reportType: Int,
        numRecords: Int,
        recordData: ByteArray,
    ) {
        // When in testing mode, ignore all real-world events
        if (isTestModeEnabled) return

        enforceScanThread()
        scanRadioStats.recordBatchScanRadioResultCount(numRecords)
        onBatchScanReportsInternal(status, scannerId, reportType, numRecords, recordData)
    }

    @VisibleForTesting
    fun onBatchScanReportsInternal(
        status: Int,
        scannerId: Int,
        reportType: Int,
        numRecords: Int,
        recordData: ByteArray,
    ) {
        val results = BatchScanUtil.parseResults(adapterService, numRecords, reportType, recordData)
        if (reportType == SCAN_RESULT_TYPE_TRUNCATED) {
            // We only support single client for truncated mode.
            val header = "onBatchScanReportsInternal(): "
            val app = scannerMap.getById(scannerId)
            if (app == null) {
                Log.e(TAG, "${header}App not found for scannerId=$scannerId")
                return
            }

            val client = scanManager.batchScanQueue.find { it.scannerId == scannerId } ?: return

            val permittedResults = permittedResults(adapterService, client, results).toMutableList()
            if (client.hasDisavowedLocation) {
                permittedResults.removeIf(locationDenylistPredicate)
            }
            if (permittedResults.isEmpty()) {
                return
            }

            if (app.callback != null) {
                callbackToApp(app.callback) { cb: IScannerCallback ->
                    cb.onBatchScanResults(permittedResults)
                }
                scanManager.batchScanResultDelivered()
            } else {
                // PendingIntent based
                try {
                    sendResultsByPendingIntent(
                        app.pendingIntent!!,
                        permittedResults,
                        CALLBACK_TYPE_ALL_MATCHES,
                    )
                } catch (e: PendingIntent.CanceledException) {
                    Log.e(TAG, "${header}Error sending result via PendingIntent: $e")
                    onDeadScanClient(client)
                }
            }
        } else {
            for (client in scanManager.getFullBatchScanQueue()) {
                // Deliver results for each client.
                deliverBatchScan(client, results)
            }
        }
    }

    // Check and deliver scan results for different scan clients.
    private fun deliverBatchScan(client: ScanClient, allResults: Set<ScanResult>) {
        val app = scannerMap.getById(client.scannerId)
        if (app == null) {
            Log.e(TAG, "deliverBatchScan(): App not found for scannerId=${client.scannerId}")
            return
        }

        val permittedResults = permittedResults(adapterService, client, allResults)
        if (!client.isFiltered) {
            sendBatchScanResults(app, client, permittedResults)
            return
        }
        // Reconstruct the scan results.
        val results = permittedResults.filter { matchesFilters(client, it) }
        sendBatchScanResults(app, client, results)
    }

    private fun sendBatchScanResults(
        app: ScannerApp,
        client: ScanClient,
        results: List<ScanResult>,
    ) {
        if (results.isEmpty()) {
            return
        }
        try {
            app.appScanStats.addResults(client.scannerId, results.size, isBatch = true)
            if (app.callback != null) {
                if (ScanUtil.isAutoBatchScanClientEnabled(client)) {
                    Log.d(TAG, "sendBatchScanResults() to onScanResult() for $client")
                    for (result in results) {
                        app.callback.onScanResult(result)
                    }
                } else {
                    Log.d(TAG, "sendBatchScanResults() to onBatchScanResults() for $client")
                    app.callback.onBatchScanResults(results)
                }
            } else {
                sendResultsByPendingIntent(app.pendingIntent!!, results, CALLBACK_TYPE_ALL_MATCHES)
            }
        } catch (e: Exception) {
            when (e) {
                is RemoteException,
                is PendingIntent.CanceledException -> {
                    Log.e(TAG, "sendBatchScanResults(): Exception: $e")
                    onDeadScanClient(client)
                }
                else -> throw e
            }
        }
        scanManager.batchScanResultDelivered()
    }

    fun onBatchScanThresholdCrossed(scannerId: Int) {
        enforceScanThread()
        Log.d(TAG, "onBatchScanThresholdCrossed(scannerId=$scannerId)")
        flushPendingBatchResults(scannerId)
    }

    fun onTrackAdvFoundLost(trackingInfo: AdvtFilterOnFoundOnLostInfo) {
        enforceScanThread()
        val scannerId = trackingInfo.scannerId
        val address = trackingInfo.address
        Log.d(
            TAG,
            "onTrackAdvFoundLost(): scannerId=$scannerId, address=$address" +
                ", addressType=${trackingInfo.addressType}" +
                ", adv_state=${trackingInfo.advState}",
        )

        val app = scannerMap.getById(scannerId)
        if (app == null) {
            Log.e(TAG, "onTrackAdvFoundLost(): App not found for scannerId=$scannerId")
            return
        }

        val device = adapterService.getRemoteDevice(address, trackingInfo.addressType)
        val advertiserState = trackingInfo.advState
        val result =
            ScanResult(
                device,
                ScanRecord.parseFromBytes(trackingInfo.getResult()),
                trackingInfo.rssiValue,
                SystemClock.elapsedRealtimeNanos(),
            )

        for (client in scanManager.regularScanQueue) {
            if (client.scannerId == scannerId) {
                val settings = client.settings
                if (
                    advertiserState == ADVT_STATE_ONFOUND &&
                        (settings.callbackType and CALLBACK_TYPE_FIRST_MATCH) != 0
                ) {
                    if (app.callback != null) {
                        callbackToApp(app.callback) { cb: IScannerCallback ->
                            cb.onFoundOrLost(true, result)
                        }
                    } else {
                        sendResultByPendingIntent(
                            app.pendingIntent!!,
                            result,
                            CALLBACK_TYPE_FIRST_MATCH,
                            client,
                        )
                    }
                } else if (
                    advertiserState == ADVT_STATE_ONLOST &&
                        (settings.callbackType and CALLBACK_TYPE_MATCH_LOST) != 0
                ) {
                    if (app.callback != null) {
                        callbackToApp(app.callback) { cb: IScannerCallback ->
                            cb.onFoundOrLost(false, result)
                        }
                    } else {
                        sendResultByPendingIntent(
                            app.pendingIntent!!,
                            result,
                            CALLBACK_TYPE_MATCH_LOST,
                            client,
                        )
                    }
                } else {
                    Log.d(
                        TAG,
                        "Not reporting onlost/onfound - advertiserState=$advertiserState" +
                            ", scannerId=${client.scannerId}" +
                            ", callbackType=${settings.callbackType}",
                    )
                }
            }
        }
    }

    // callback from ScanManager for dispatch of errors apps.
    fun onScanManagerErrorCallback(scannerId: Int, errorCode: Int) {
        enforceScanThread()
        val header = "onScanManagerErrorCallback(): "
        val app = scannerMap.getById(scannerId)
        if (app == null) {
            Log.e(TAG, "${header}App not found for scannerId=$scannerId")
            return
        }
        if (app.callback != null) {
            callbackToApp(app.callback) { cb: IScannerCallback -> cb.onError(errorCode) }
        } else {
            try {
                sendErrorByPendingIntent(app.pendingIntent!!, errorCode)
            } catch (e: PendingIntent.CanceledException) {
                Log.e(TAG, "${header}Error sending error code via PendingIntent: $e")
                onDeadScanClient(scannerId)
            }
        }
    }

    fun msftMonitorHandleFromFilterIndex(filterIndex: Int): Int {
        enforceScanThread()
        val monitorHandle =
            filterIndexToMsftAdvMonitorMap[filterIndex]
                ?: run {
                    Log.e(TAG, "Monitor with filterIndex'$filterIndex' does not exist")
                    return -1
                }
        return monitorHandle
    }

    fun onMsftAdvMonitorAdd(filterIndex: Int, monitorHandle: Int, status: Int) {
        enforceScanThread()
        if (status != 0) {
            Log.e(TAG, "Error adding advertisement monitor with filter index '$filterIndex'")
            return
        }
        if (filterIndexToMsftAdvMonitorMap.containsKey(filterIndex)) {
            Log.e(TAG, "Monitor with filterIndex'$filterIndex' already added")
            return
        }
        filterIndexToMsftAdvMonitorMap[filterIndex] = monitorHandle
    }

    fun onMsftAdvMonitorRemove(filterIndex: Int, status: Int) {
        enforceScanThread()
        if (status != 0) {
            Log.e(TAG, "Error removing advertisement monitor with filter index '$filterIndex'")
        }
        if (!filterIndexToMsftAdvMonitorMap.containsKey(filterIndex)) {
            Log.e(TAG, "Monitor with filterIndex'$filterIndex' does not exist")
            return
        }
        filterIndexToMsftAdvMonitorMap.remove(filterIndex)
    }

    fun onMsftAdvMonitorEnable(enable: Boolean, status: Int) {
        enforceScanThread()
        if (status != 0) {
            Log.e(TAG, "Error enabling advertisement monitor")
        } else {
            isMsftAdvMonitorEnabled = enable
            scanManager.restartScan("onMsftAdvMonitorEnable")
        }
    }

    fun registerAndStartScan(
        source: AttributionSource,
        callback: IScannerCallback,
        filters: List<ScanFilter>,
        settings: ScanSettings,
        workSource: WorkSource?,
        hasPrivilegedPermission: Boolean,
    ) {
        enforceScanThread()
        val appScanStats = scannerMap.getAppScanStatsByUid(source.uid)
        if (
            appScanStats != null &&
                appScanStats.isScanningTooFrequently() &&
                !hasPrivilegedPermission
        ) {
            Log.e(TAG, "registerAndStartScan(): $appScanStats is scanning too frequently")
            callbackToApp(callback) { cb: IScannerCallback ->
                cb.onError(SCAN_FAILED_SCANNING_TOO_FREQUENTLY)
            }
            return
        }
        registerAndStartScan(callback, workSource, source, settings, filters, isInternal = false)
    }

    /** Intended for internal use within the Bluetooth app. Bypass permission check */
    fun registerAndStartScanInternal(
        callback: IScannerCallback,
        source: AttributionSource,
        settings: ScanSettings,
        filters: List<ScanFilter>,
    ) {
        enforceScanThread()
        registerAndStartScan(callback, workSource = null, source, settings, filters, true)
    }

    private fun registerAndStartScan(
        callback: IScannerCallback,
        workSource: WorkSource?,
        source: AttributionSource,
        settings: ScanSettings,
        filters: List<ScanFilter>,
        isInternal: Boolean,
    ) {
        Log.d(
            TAG,
            "registerAndStartScan(): source=$source" +
                ", settings=${settings.toStringShort()}" +
                ", filters=$filters, isInternal=$isInternal",
        )
        val app =
            scannerMap.addWithCallback(source, workSource, callback, settings, filters, isInternal)
        scanManager.registerScanner(app.uuid)
    }

    fun unregisterScanner(callback: IScannerCallback) {
        enforceScanThread()
        Log.d(TAG, "unregisterScanner(callback=$callback)")
        val app = scannerMap.getByCallback(callback)
        if (app != null) {
            unregisterScanner(app.scannerId)
        }
    }

    fun unregisterScanner(scannerId: Int) {
        enforceScanThread()
        Log.d(TAG, "unregisterScanner(scannerId=$scannerId)")
        scanManager.stopScan(scannerId)
        scannerMap.remove(scannerId)
        scanManager.unregisterScanner(scannerId)
    }

    private fun getAssociatedDevices(callingPackage: String): List<String> {
        if (companionManager == null) {
            return listOf()
        }

        val identity = Binder.clearCallingIdentity()
        return try {
            companionManager.allAssociations
                .stream()
                .filter { info ->
                    info.packageName == callingPackage &&
                        !info.isSelfManaged &&
                        info.deviceMacAddress != null
                }
                .map { info -> info.deviceMacAddress.toString() }
                .toList()
        } catch (se: SecurityException) {
            // Not an app with associated devices
            listOf()
        } catch (e: Exception) {
            Log.e(TAG, "Cannot check device associations for $callingPackage", e)
            listOf()
        } finally {
            Binder.restoreCallingIdentity(identity)
        }
    }

    private fun startScan(app: ScannerApp) {
        Log.d(TAG, "startScan($app)")
        val callingPackage = app.source.packageName!!
        val settings = BatchScanUtil.enforceReportDelayFloor(app.settings)
        appOps.checkPackage(app.uid, callingPackage)
        val hasDisavowedLocation =
            PermissionUtil.hasDisavowedLocationForScan(
                adapterService,
                app.source,
                isTestModeEnabled,
            )
        val isQApp = adapterService.callerTargetSdk(app.source, Build.VERSION_CODES.Q)
        val userHandle = Binder.getCallingUserHandle()
        var hasLocationPermission = false // Unacted upon if `hasDisavowedLocation` is true
        if (!hasDisavowedLocation) {
            hasLocationPermission =
                if (isQApp) {
                    adapterService.callerHasFineLocation(app.source, userHandle)
                } else {
                    adapterService.callerHasCoarseOrFineLocation(app.source, userHandle)
                }
        }
        val client =
            ScanClient(
                app,
                settings,
                userHandle,
                callingPackage == exposureNotificationPackage,
                hasDisavowedLocation,
                hasLocationPermission, // Unacted upon if `hasDisavowedLocation` is true
                adapterService.callerHasNetworkSettings(),
                adapterService.callerHasNetworkSetupWizard(),
                adapterService.callerHasScanWithoutLocation(),
                getAssociatedDevices(callingPackage),
            )
        dispatchStartScan(app, client)
    }

    /** Intended for internal use within the Bluetooth app. Bypass permission check */
    private fun startScanInternal(app: ScannerApp) {
        // This ScanClient will be billed to the Bluetooth app due to its internal usage
        val client =
            ScanClient(
                app,
                Binder.getCallingUid(),
                Binder.getCallingUserHandle(),
                adapterService.callerHasNetworkSettings(),
                adapterService.callerHasNetworkSetupWizard(),
                adapterService.callerHasScanWithoutLocation(),
            )
        dispatchStartScan(app, client)
    }

    private fun dispatchStartScan(app: ScannerApp, client: ScanClient) {
        scanManager.fetchAppForegroundState(client)
        client.appScanStats.recordScanStart(
            client.settings,
            client.filters,
            client.isFiltered,
            app.callback != null,
            client.scannerId,
            app.attributionTag,
        )
        scanManager.startScan(client)
    }

    fun startScanPendingIntent(
        source: AttributionSource,
        pendingIntent: PendingIntent,
        filters: List<ScanFilter>,
        settings: ScanSettings,
    ) {
        enforceScanThread()
        val header = "startScanPendingIntent():"
        val enforcedSettings = BatchScanUtil.enforceReportDelayFloor(settings)
        val callingPackage = source.packageName!!
        Log.d(TAG, "$header source=$source")

        // Don't start scan if `pendingIntent` is already in `scannerMap`
        if (scannerMap.getByPendingIntent(pendingIntent) != null) {
            Log.d(TAG, "$header Scan already started for intent=$pendingIntent")
            return
        }

        val app = scannerMap.addWithPendingIntent(source, pendingIntent, enforcedSettings, filters)
        appOps.checkPackage(source.uid, callingPackage)
        app.eligibleForSanitizedExposureNotification = callingPackage == exposureNotificationPackage
        app.hasDisavowedLocation =
            PermissionUtil.hasDisavowedLocationForScan(adapterService, source, isTestModeEnabled)
        if (!app.hasDisavowedLocation) {
            try {
                if (adapterService.callerTargetSdk(source, Build.VERSION_CODES.Q)) {
                    app.hasLocationPermission =
                        adapterService.callerHasFineLocation(source, app.userHandle!!)
                } else {
                    app.hasLocationPermission =
                        adapterService.callerHasCoarseOrFineLocation(source, app.userHandle!!)
                }
            } catch (se: SecurityException) {
                // No need to throw here. Just mark as not granted.
                app.hasLocationPermission = false
            }
        }
        app.hasNetworkSettingsPermission = adapterService.callerHasNetworkSettings()
        app.hasNetworkSetupWizardPermission = adapterService.callerHasNetworkSetupWizard()
        app.hasScanWithoutLocationPermission = adapterService.callerHasScanWithoutLocation()
        app.associatedDevices = getAssociatedDevices(callingPackage).toMutableList()

        scanManager.registerScanner(app.uuid)
        // If this fails, we should stop the scan immediately.
        if (!pendingIntent.addCancelListener(Runnable::run, scanIntentCancelListener)) {
            Log.d(TAG, "$header Stopping scan as the PI scan is already cancelled")
            stopScanForIntent(pendingIntent)
        }
    }

    private fun dispatchPendingIntentStartScan(app: ScannerApp) {
        val client = ScanClient(app)
        scanManager.fetchAppForegroundState(client)
        client.appScanStats.recordScanStart(
            app.settings,
            app.filters,
            client.isFiltered,
            false,
            app.scannerId,
            app.attributionTag,
        )
        scanManager.startScan(client)
    }

    fun flushPendingBatchResults(callback: IScannerCallback) {
        enforceScanThread()
        val app = scannerMap.getByCallback(callback)
        if (app != null) {
            flushPendingBatchResults(app.scannerId)
        }
    }

    fun flushPendingBatchResults(scannerId: Int) {
        enforceScanThread()
        val client = scanManager.batchScanQueue.find { it.scannerId == scannerId }
        if (client == null) {
            Log.e(TAG, "Unexpectedly cannot find batch scan client for scannerId=$scannerId")
            return
        }
        scanManager.flushBatchScanResults(client)
    }

    fun stopScan(callback: IScannerCallback) {
        enforceScanThread()
        val app = scannerMap.getByCallback(callback)
        if (app != null) {
            stopScan(app.scannerId)
        }
    }

    private fun stopScan(scannerId: Int) {
        enforceScanThread()
        Log.d(
            TAG,
            "stopScan(scannerId=$scannerId): " +
                "regularScanQueueSize=${scanManager.regularScanQueue.size}" +
                ", batchScanQueueSize=${scanManager.batchScanQueue.size}",
        )
        val appScanStats = scannerMap.getAppScanStatsById(scannerId)
        appScanStats?.recordScanStop(scannerId)
        scanManager.stopScan(scannerId)
    }

    fun stopScanForIntent(intent: PendingIntent) {
        enforceScanThread()
        val app = scannerMap.getByPendingIntent(intent)
        if (app == null) {
            Log.e(TAG, "stopScanForIntent(intent=$intent): App not found")
            return
        }
        Log.v(TAG, "stopScanForIntent(): For $app")
        intent.removeCancelListener(scanIntentCancelListener)
        stopScan(app.scannerId)
        unregisterScanner(app.scannerId)
    }

    fun numHwTrackFiltersAvailable(): Int {
        enforceScanThread()
        return (adapterService.totalNumOfTrackableAdvertisements -
            scanManager.getCurrentUsedTrackingAdvertisement())
    }

    /** PERIODIC SCANNING */
    fun registerSync(
        device: BluetoothDevice,
        sid: Int,
        skip: Int,
        timeout: Int,
        callback: IPeriodicAdvertisingCallback,
    ) {
        enforceScanThread()
        periodicScanManager.startSync(device, sid, skip, timeout, callback)
    }

    fun registerSync(
        scanResult: ScanResult,
        skip: Int,
        timeout: Int,
        callback: IPeriodicAdvertisingCallback,
    ) {
        enforceScanThread()
        periodicScanManager.startSync(scanResult, skip, timeout, callback)
    }

    fun unregisterSync(callback: IPeriodicAdvertisingCallback) {
        enforceScanThread()
        periodicScanManager.stopSync(callback)
    }

    fun transferSync(device: BluetoothDevice, serviceData: Int, syncHandle: Int) {
        enforceScanThread()
        periodicScanManager.transferSync(device, serviceData, syncHandle)
    }

    fun transferSetInfo(
        device: BluetoothDevice,
        serviceData: Int,
        advHandle: Int,
        callback: IPeriodicAdvertisingCallback,
    ) {
        enforceScanThread()
        periodicScanManager.transferSetInfo(device, serviceData, advHandle, callback)
    }

    /** THREADING */
    fun enforceScanThread() {
        if (Util.isInstrumentationTestMode) return

        if (!handler.looper.isCurrentThread) {
            throw IllegalStateException("Not on scan thread")
        }
    }

    private fun enforceScanThreadIsNotUsed() {
        if (Util.isInstrumentationTestMode) return

        if (handler.looper.isCurrentThread) {
            throw IllegalStateException("Must NOT be on scan thread")
        }
    }

    fun isOnScanThread(): Boolean {
        if (Util.isInstrumentationTestMode) return false
        return handler.looper.isCurrentThread
    }

    fun doOnScanThread(r: Runnable) {
        enforceScanThreadIsNotUsed()

        if (!isAvailable) return

        val posted = handler.post {
            if (isAvailable) {
                r.run()
            }
        }
        if (!posted) {
            Log.w(TAG, "Failed to post async task\n" + Log.getStackTraceString(Throwable()))
        }
    }

    fun forceRunSyncOnScanThread(r: Runnable) {
        if (Util.isInstrumentationTestMode) {
            r.run()
            return
        }

        enforceScanThreadIsNotUsed()

        val future = CompletableFuture<Void?>()
        val posted = handler.postAtFrontOfQueue {
            r.run()
            future.complete(null)
        }
        if (!posted) {
            Log.w(TAG, "Failed to post sync task\n" + Log.getStackTraceString(Throwable()))
            return
        }
        try {
            future.get(RUN_SYNC_WAIT_TIME_MS, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            when (e) {
                is InterruptedException,
                is TimeoutException,
                is ExecutionException -> {
                    Log.w(TAG, "Failed to complete sync task: $e")
                }
                else -> throw e
            }
        }
    }

    fun <T> fetchOnScanThread(supplier: Supplier<T>, defaultValue: T): T {
        enforceScanThreadIsNotUsed()

        if (!isAvailable) return defaultValue

        val task = FutureTask {
            if (!isAvailable) {
                return@FutureTask defaultValue
            }
            supplier.get()
        }
        if (!handler.post(task)) {
            Log.w(TAG, "Failed to post async task\n" + Log.getStackTraceString(Throwable()))
            return defaultValue
        }
        return try {
            task.get(RUN_SYNC_WAIT_TIME_MS, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            when (e) {
                is InterruptedException,
                is ExecutionException,
                is TimeoutException -> {
                    Log.w(TAG, "Failed to complete fetch sync task: $e")
                    if (e is InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                    task.cancel(true)
                    defaultValue
                }
                else -> throw e
            }
        }
    }

    fun dump(sb: StringBuilder) {
        enforceScanThread()
        scannerMap.dump(sb)
    }

    companion object {
        private const val RUN_SYNC_WAIT_TIME_MS = 2000L

        @VisibleForTesting const val SCAN_RESPONSE_TIMEOUT_MS = 5000L
        private const val SCAN_RESPONSE_STALE_MS = 30000L

        // onFoundLost related constants
        @VisibleForTesting const val ADVT_STATE_ONFOUND = 0
        private const val ADVT_STATE_ONLOST = 1

        private const val ET_SCANNABLE_MASK = 0x02
        private const val ET_SCAN_RESPONSE_MASK = 0x08
        private const val ET_LEGACY_MASK = 0x10
    }
}
