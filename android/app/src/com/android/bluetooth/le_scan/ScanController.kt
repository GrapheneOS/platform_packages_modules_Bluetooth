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
import android.os.UserHandle
import android.os.WorkSource
import android.text.format.DateUtils
import android.util.Log
import com.android.bluetooth.PermissionUtil.callerHasCoarseOrFineLocation
import com.android.bluetooth.PermissionUtil.callerHasFineLocation
import com.android.bluetooth.PermissionUtil.callerHasNetworkSettings
import com.android.bluetooth.PermissionUtil.callerHasNetworkSetupWizard
import com.android.bluetooth.PermissionUtil.callerHasScanWithoutLocation
import com.android.bluetooth.PermissionUtil.callerTargetSdk
import com.android.bluetooth.PermissionUtil.hasDisavowedLocationForScan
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
import com.android.bluetooth.util.getLastAttributionTag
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

class ScanController
@JvmOverloads
constructor(
    private val adapterService: AdapterService,
    scanNativeInterface: ScanNativeInterface?,
    legacyPeriodicScanNativeInterface: PeriodicScanNativeInterface?,
    batteryStatsManager: BatteryStatsManager,
    private val companionManager: CompanionDeviceManager?,
    scanManagerParam: ScanManager? = null,
    periodicScanManagerParam: PeriodicScanManager? = null,
    looperParam: Looper? = null,
    private val timeProvider: TimeProvider = TimeProvider.systemClock,
) {

    private val scanIntentCancelListener = PendingIntent.CancelListener { intent ->
        Log.d(TAG, "onCanceled(): Scanning PendingIntent canceled")
        post { stopScanForIntent(intent) }
    }

    private val filterIndexToMsftAdvMonitorMap = mutableMapOf<Int, Int>()

    private val deferredScanResults = mutableMapOf<String, DeferredScanResult>()

    private val testModeLock = Any()

    private val appOps = adapterService.getSystemService(AppOpsManager::class.java)
    private val binder = ScanBinder(adapterService, this)
    private val scannerMap = ScannerMap(adapterService, batteryStatsManager)
    private val scanRadioStats = ScanRadioStats(timeProvider)
    private val exposureNotificationPackage =
        adapterService.getString(R.string.exposure_notification_package)

    private val locationDenylistPredicate =
        Predicate<ScanResult> { scanResult ->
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

    private val handlerThread = HandlerThread("bluetooth-scan").apply { start() }
    internal val handler = Handler(looperParam ?: handlerThread.looper)
    private val scanManager =
        scanManagerParam
            ?: ScanManager(
                adapterService,
                this,
                scanNativeInterface,
                scanRadioStats,
                handler.looper,
                timeProvider,
            )
    private val scanSuspendManager = ScanSuspendManager(scanManager)
    private val periodicScanManager =
        periodicScanManagerParam
            ?: PeriodicScanManager(adapterService, this, legacyPeriodicScanNativeInterface)

    @Volatile private var isAvailable = true
    @Volatile private var isMsftAdvMonitorEnabled = false

    @Volatile internal var isTestModeEnabled = false
    private var testModeHandler: Handler? = null

    init {
        Log.i(TAG, "Created in Kotlin")
        post { onDisplayChanged(adapterService.displayListener.isScreenOn()) }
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
        postSync {
            binder.cleanup()
            scannerMap.clear()
            deferredScanResults.clear()
            scanManager.cleanup()
            periodicScanManager.cleanup()
            handlerThread.quitSafely()
        }
    }

    /** Notify Scan manager of bluetooth profile connection state changes */
    fun notifyProfileConnectionStateChange(profile: Int, from: Int, to: Int) = enforceThread {
        scanManager.profileConnectionStateChanged(profile, from, to)
    }

    fun getBinder(): IBinder = binder

    fun getScannerMap(): ScannerMap = enforceThread {
        return scannerMap
    }

    /** onDisplayChanged notifies ScanManager when the screen status changes. */
    fun onDisplayChanged(screenOn: Boolean) = enforceThread {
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
    fun onSystemSuspendChanged(suspended: Boolean) = enforceThread {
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
    ) = enforceThread {
        // When in testing mode, ignore all real-world events
        if (isTestModeEnabled) return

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
            val app = scannerMap.findApp(client.scannerId)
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

            if (client.hasDisavowedLocation && locationDenylistPredicate.test(result)) {
                locationDenyList.add(client)
                continue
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
                if (app.type is ScannerApp.Type.Callback) {
                    app.type.callback.onScanResult(result)
                } else if (app.type is ScannerApp.Type.PendingIntent) {
                    val results = listOf(result)
                    sendResultsByPendingIntent(app.type.intent, results, CALLBACK_TYPE_ALL_MATCHES)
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
    fun onScannerRegistered(status: Int, scannerId: ScannerId, uuid: UUID) = enforceThread {
        val header = "onScannerRegistered(${ScanCallbackStatus(status)}, $scannerId, UUID=$uuid)"

        val app = scannerMap.findAppAwaitingRegistration(uuid)
        if (app == null) {
            Log.e(TAG, "$header: Awaiting registration app not found")
            unregisterScanner(scannerId)
            return
        }
        if (status != ScanCallback.NO_ERROR) {
            Log.e(TAG, "$header: Removing awaiting registration $app")
            scannerMap.removeAppAwaitingRegistration(uuid)
            if (app.type is ScannerApp.Type.Callback) {
                callbackToApp(app.type.callback) { cb: IScannerCallback ->
                    cb.onError(ScanCallback.SCAN_FAILED_APPLICATION_REGISTRATION_FAILED)
                }
            }
            unregisterScanner(scannerId)
            return
        }
        Log.d(TAG, header)
        app.scannerId = scannerId
        val type = app.type
        if (type is ScannerApp.Type.Callback) {
            type.linkToDeath(app.toString()) { post { onDeadScanClient(scannerId) } }
        }
        when (type) {
            is ScannerApp.Type.Callback.Internal -> startScanInternal(app)
            is ScannerApp.Type.Callback.External -> startScan(app)
            is ScannerApp.Type.PendingIntent -> dispatchPendingIntentStartScan(app)
        }
    }

    // Check if a scan record matches a specific filters or original address (defaults to `null`)
    @VisibleForTesting
    fun matchesFilters(
        client: ScanClient,
        scanResult: ScanResult,
        originalAddress: String? = null,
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
            // Need to check the filter matches, and the originalAddress without changing the API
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

    private fun onDeadScanClient(scannerId: ScannerId) {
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
        scannerId: ScannerId,
        reportType: Int,
        numRecords: Int,
        recordData: ByteArray,
    ) = enforceThread {
        // When in testing mode, ignore all real-world events
        if (isTestModeEnabled) return

        scanRadioStats.recordBatchScanRadioResultCount(numRecords)
        onBatchScanReportsInternal(status, scannerId, reportType, numRecords, recordData)
    }

    @VisibleForTesting
    fun onBatchScanReportsInternal(
        status: Int,
        scannerId: ScannerId,
        reportType: Int,
        numRecords: Int,
        recordData: ByteArray,
    ) {
        val results = BatchScanUtil.parseResults(adapterService, numRecords, reportType, recordData)
        if (reportType == SCAN_RESULT_TYPE_TRUNCATED) {
            // We only support single client for truncated mode.
            val header = "onBatchScanReportsInternal():"
            val app = scannerMap.findApp(scannerId)
            if (app == null) {
                Log.e(TAG, "$header App not found for $scannerId")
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

            if (app.type is ScannerApp.Type.Callback) {
                callbackToApp(app.type.callback) { cb: IScannerCallback ->
                    cb.onBatchScanResults(permittedResults)
                }
                scanManager.batchScanResultDelivered()
            } else if (app.type is ScannerApp.Type.PendingIntent) {
                try {
                    sendResultsByPendingIntent(
                        app.type.intent,
                        permittedResults,
                        CALLBACK_TYPE_ALL_MATCHES,
                    )
                } catch (e: PendingIntent.CanceledException) {
                    Log.e(TAG, "$header Error sending result via PendingIntent: $e")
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
        val app = scannerMap.findApp(client.scannerId)
        if (app == null) {
            Log.e(TAG, "deliverBatchScan(): App not found for ${client.scannerId}")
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
            if (app.type is ScannerApp.Type.Callback) {
                if (ScanUtil.isAutoBatchScanClientEnabled(client)) {
                    Log.d(TAG, "sendBatchScanResults() to onScanResult() for $client")
                    for (result in results) {
                        app.type.callback.onScanResult(result)
                    }
                } else {
                    Log.d(TAG, "sendBatchScanResults() to onBatchScanResults() for $client")
                    app.type.callback.onBatchScanResults(results)
                }
            } else if (app.type is ScannerApp.Type.PendingIntent) {
                sendResultsByPendingIntent(app.type.intent, results, CALLBACK_TYPE_ALL_MATCHES)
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

    fun onBatchScanThresholdCrossed(scannerId: ScannerId) = enforceThread {
        Log.d(TAG, "onBatchScanThresholdCrossed($scannerId)")
        flushPendingBatchResults(scannerId)
    }

    fun onTrackAdvFoundLost(trackingInfo: AdvtFilterOnFoundOnLostInfo) = enforceThread {
        val scannerId = ScannerId(trackingInfo.scannerId)
        val address = trackingInfo.address
        Log.d(
            TAG,
            "onTrackAdvFoundLost(): $scannerId" +
                ", address=${BluetoothUtils.toAnonymizedAddress(address)}" +
                ", addressType=${trackingInfo.addressType}, advState=${trackingInfo.advState}",
        )

        val app = scannerMap.findApp(scannerId)
        if (app == null) {
            Log.e(TAG, "onTrackAdvFoundLost(): App not found for $scannerId")
            return
        }

        val device = adapterService.getRemoteDevice(address, trackingInfo.addressType)
        val advertiserState = trackingInfo.advState
        val scanRecord = ScanRecord.parseFromBytes(trackingInfo.getResult())
        @Suppress("DEPRECATION") // TODO(b/508004006) Replace deprecated ScanResult#constructor
        var result =
            ScanResult(
                device,
                scanRecord,
                trackingInfo.rssiValue,
                SystemClock.elapsedRealtimeNanos(),
            )

        for (client in scanManager.regularScanQueue) {
            if (client.scannerId != scannerId) {
                continue
            }

            // TODO(b/509370007): Extract these to code-reuse here and in #onScanResultInternal
            if (Flags.enforceLocationPermissionsForTrackAdv()) {
                if (client.hasDisavowedLocation && locationDenylistPredicate.test(result)) {
                    Log.i(TAG, "onTrackAdvFoundLost(): Location deny list for $client; Skip")
                    continue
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
                    val sanitized =
                        ScanUtil.getSanitizedExposureNotification(scanRecord, result.rssi)
                    if (sanitized != null) {
                        hasPermission = true
                        result = sanitized
                    }
                }

                if (!hasPermission) {
                    Log.v(TAG, "onTrackAdvFoundLost(): No permission for $client; Skip")
                    continue
                }
            }
            // TODO(b/509370007): Extract end of duplicated section

            val settings = client.settings
            if (
                advertiserState == ADVT_STATE_ONFOUND &&
                    (settings.callbackType and CALLBACK_TYPE_FIRST_MATCH) != 0
            ) {
                if (app.type is ScannerApp.Type.Callback) {
                    callbackToApp(app.type.callback) { cb: IScannerCallback ->
                        cb.onFoundOrLost(true, result)
                    }
                } else if (app.type is ScannerApp.Type.PendingIntent) {
                    sendResultByPendingIntent(
                        app.type.intent,
                        result,
                        CALLBACK_TYPE_FIRST_MATCH,
                        client,
                    )
                }
            } else if (
                advertiserState == ADVT_STATE_ONLOST &&
                    (settings.callbackType and CALLBACK_TYPE_MATCH_LOST) != 0
            ) {
                if (app.type is ScannerApp.Type.Callback) {
                    callbackToApp(app.type.callback) { cb: IScannerCallback ->
                        cb.onFoundOrLost(false, result)
                    }
                } else if (app.type is ScannerApp.Type.PendingIntent) {
                    sendResultByPendingIntent(
                        app.type.intent,
                        result,
                        CALLBACK_TYPE_MATCH_LOST,
                        client,
                    )
                }
            } else {
                Log.d(
                    TAG,
                    "Not reporting onlost/onfound - advertiserState=$advertiserState" +
                        ", ${client.scannerId}, callbackType=${settings.callbackType}",
                )
            }
        }
    }

    // callback from ScanManager for dispatch of errors apps.
    fun onScanManagerErrorCallback(scannerId: ScannerId, errorCode: Int) = enforceThread {
        val header = "onScanManagerErrorCallback():"
        val app = scannerMap.findApp(scannerId)
        if (app == null) {
            Log.e(TAG, "$header App not found for $scannerId")
            return
        }
        if (app.type is ScannerApp.Type.Callback) {
            callbackToApp(app.type.callback) { cb: IScannerCallback -> cb.onError(errorCode) }
        } else if (app.type is ScannerApp.Type.PendingIntent) {
            try {
                sendErrorByPendingIntent(app.type.intent, errorCode)
            } catch (e: PendingIntent.CanceledException) {
                Log.e(TAG, "$header Error sending error code via PendingIntent: $e")
                onDeadScanClient(scannerId)
            }
        }
    }

    fun msftMonitorHandleFromFilterIndex(filterIndex: Int): Int = enforceThread {
        val monitorHandle =
            filterIndexToMsftAdvMonitorMap[filterIndex]
                ?: run {
                    Log.e(TAG, "Monitor with filterIndex'$filterIndex' does not exist")
                    return -1
                }
        return monitorHandle
    }

    fun onMsftAdvMonitorAdd(filterIndex: Int, monitorHandle: Int, status: Int) = enforceThread {
        if (status != 0) {
            Log.e(TAG, "MSFT: Error adding advertisement monitor with filter index '$filterIndex'")
            return
        }
        if (filterIndexToMsftAdvMonitorMap.containsKey(filterIndex)) {
            Log.e(TAG, "Monitor with filterIndex'$filterIndex' already added")
            return
        }
        filterIndexToMsftAdvMonitorMap[filterIndex] = monitorHandle
    }

    fun onMsftAdvMonitorRemove(filterIndex: Int, status: Int): Unit = enforceThread {
        if (status != 0) {
            Log.e(
                TAG,
                "MSFT: Error removing advertisement monitor with filter index '$filterIndex'",
            )
        }
        if (!filterIndexToMsftAdvMonitorMap.containsKey(filterIndex)) {
            Log.e(TAG, "Monitor with filterIndex'$filterIndex' does not exist")
            return
        }
        filterIndexToMsftAdvMonitorMap.remove(filterIndex)
    }

    fun onMsftAdvMonitorEnable(enable: Boolean, status: Int) = enforceThread {
        if (status != 0) {
            val action = if (enable) "enabling" else "disabling"
            Log.e(TAG, "MSFT: Error $action advertisement monitor, state: $isMsftAdvMonitorEnabled")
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
    ) = enforceThread {
        if (!hasPrivilegedPermission) {
            val appScanStats = scannerMap.findAppScanStats(source.uid)
            if (appScanStats != null && appScanStats.isScanningTooFrequently()) {
                Log.e(TAG, "registerAndStartScan(): $appScanStats is scanning too frequently")
                callbackToApp(callback) { cb: IScannerCallback ->
                    cb.onError(SCAN_FAILED_SCANNING_TOO_FREQUENTLY)
                }
                return
            }
        }
        Log.d(TAG, "registerAndStartScan($source, ${settings.toStringShort()}, filters=$filters)")

        val callingPackage = source.packageName!!
        val enforcedSettings = BatchScanUtil.enforceReportDelayFloor(settings)
        if (!Flags.enforceCorrectPackageInScanBinder()) {
            @Suppress("DEPRECATION") // TODO(b/507238988) Being removed
            appOps.checkPackage(source.uid, callingPackage)
        }
        val hasDisavowedLocation =
            adapterService.hasDisavowedLocationForScan(source, isTestModeEnabled)
        val isQApp = adapterService.callerTargetSdk(source, Build.VERSION_CODES.Q)
        val userHandle = Binder.getCallingUserHandle() // TODO: Retrieve before post on scan thread
        var hasLocationPermission = false // Unacted upon if `hasDisavowedLocation` is true
        if (!hasDisavowedLocation) {
            hasLocationPermission =
                if (isQApp) {
                    adapterService.callerHasFineLocation(source, userHandle)
                } else {
                    adapterService.callerHasCoarseOrFineLocation(source, userHandle)
                }
        }

        val app =
            scannerMap.add(
                ScannerApp.Type.Callback(source, callback),
                source.uid,
                source.pid,
                workSource,
                source.getLastAttributionTag(),
                enforcedSettings,
                filters,
                userHandle,
                hasLocationPermission, // Unacted upon if `hasDisavowedLocation` is true
                hasNetworkSettingsPermission = adapterService.callerHasNetworkSettings(),
                hasNetworkSetupWizardPermission = adapterService.callerHasNetworkSetupWizard(),
                hasScanWithoutLocationPermission = adapterService.callerHasScanWithoutLocation(),
                hasDisavowedLocation = hasDisavowedLocation,
                eligibleForSanitizedExposureNotification =
                    callingPackage == exposureNotificationPackage,
                associatedDevices = getAssociatedDevices(callingPackage),
            )
        scanManager.registerScanner(app.uuid)
    }

    /** Intended for internal use within the Bluetooth app. Bypass permission check */
    fun registerAndStartScanInternal(
        uid: Int,
        pid: Int,
        attributionTag: String,
        callback: IScannerCallback,
        settings: ScanSettings,
        filters: List<ScanFilter>,
    ) = enforceThread {
        Log.d(
            TAG,
            "registerAndStartScanInternal(uid=$uid, pid=$pid, attributionTag=$attributionTag" +
                ", ${settings.toStringShort()}, filters=$filters)",
        )
        val app =
            scannerMap.add(
                ScannerApp.Type.Callback.Internal(callback),
                uid,
                pid,
                workSource = null,
                attributionTag,
                settings,
                filters,
                Binder.getCallingUserHandle(), // TODO: Retrieve before post on scan thread
                hasNetworkSettingsPermission = adapterService.callerHasNetworkSettings(),
                hasNetworkSetupWizardPermission = adapterService.callerHasNetworkSetupWizard(),
                hasScanWithoutLocationPermission = adapterService.callerHasScanWithoutLocation(),
            )
        scanManager.registerScanner(app.uuid)
    }

    fun unregisterScanner(scannerId: ScannerId) = enforceThread {
        Log.d(TAG, "unregisterScanner($scannerId)")
        scanManager.stopScan(scannerId)
        scannerMap.removeApp(scannerId)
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
        val client = ScanClient(app)
        dispatchStartScan(app, client)
    }

    /** Intended for internal use within the Bluetooth app. Bypass permission check */
    private fun startScanInternal(app: ScannerApp) {
        // This ScanClient will be billed to the Bluetooth app due to its internal usage
        val client = ScanClient(app, isInternal = true)
        dispatchStartScan(app, client)
    }

    private fun dispatchStartScan(app: ScannerApp, client: ScanClient) {
        scanManager.fetchAppForegroundState(client)
        client.appScanStats.recordScanStart(
            client.settings,
            client.filters,
            client.isFiltered,
            app.type is ScannerApp.Type.Callback,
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
    ) = enforceThread {
        val header = "startScanPendingIntent():"
        val enforcedSettings = BatchScanUtil.enforceReportDelayFloor(settings)
        val packageName = source.packageName!!
        Log.d(TAG, "$header source=$source")

        // Don't start scan if `pendingIntent` is already in `scannerMap`
        if (scannerMap.findApp(pendingIntent) != null) {
            Log.d(TAG, "$header Scan already started for intent=$pendingIntent")
            return
        }

        if (!Flags.enforceCorrectPackageInScanBinder()) {
            @Suppress("DEPRECATION") // TODO(b/507238988) Being removed
            appOps.checkPackage(source.uid, packageName)
        }

        val hasDisavowedLocation =
            adapterService.hasDisavowedLocationForScan(source, isTestModeEnabled)
        var hasLocationPermission = false // Unacted upon if `hasDisavowedLocation` is true
        if (!hasDisavowedLocation) {
            val userHandle = UserHandle.getUserHandleForUid(source.uid)
            hasLocationPermission =
                try {
                    if (adapterService.callerTargetSdk(source, Build.VERSION_CODES.Q)) {
                        adapterService.callerHasFineLocation(source, userHandle)
                    } else {
                        adapterService.callerHasCoarseOrFineLocation(source, userHandle)
                    }
                } catch (se: SecurityException) {
                    // No need to throw here. Just mark as not granted.
                    false
                }
        }

        val app =
            scannerMap.add(
                ScannerApp.Type.PendingIntent(pendingIntent),
                source.uid,
                source.pid,
                source.getLastAttributionTag(),
                enforcedSettings,
                filters,
                hasLocationPermission =
                    hasLocationPermission, // Unacted upon if `hasDisavowedLocation` is true
                hasNetworkSettingsPermission = adapterService.callerHasNetworkSettings(),
                hasNetworkSetupWizardPermission = adapterService.callerHasNetworkSetupWizard(),
                hasScanWithoutLocationPermission = adapterService.callerHasScanWithoutLocation(),
                hasDisavowedLocation = hasDisavowedLocation,
                eligibleForSanitizedExposureNotification =
                    packageName == exposureNotificationPackage,
                associatedDevices = getAssociatedDevices(packageName),
            )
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

    fun flushPendingBatchResults(callback: IScannerCallback) = enforceThread {
        val app = scannerMap.findApp(callback)
        if (app != null) {
            flushPendingBatchResults(app.scannerId)
        }
    }

    fun flushPendingBatchResults(scannerId: ScannerId) = enforceThread {
        val client = scanManager.batchScanQueue.find { it.scannerId == scannerId }
        if (client == null) {
            Log.e(TAG, "Unexpectedly cannot find batch scan client for $scannerId")
            return
        }
        scanManager.flushBatchScanResults(client)
    }

    fun stopScanAndUnregister(callback: IScannerCallback) = enforceThread {
        val app = scannerMap.findApp(callback)
        if (app == null) {
            Log.e(TAG, "stopScanAndUnregister(callback=$callback): App not found")
            return
        }
        Log.v(TAG, "stopScanAndUnregister(callback=$callback): For $app")
        stopScan(app.scannerId)
        unregisterScanner(app.scannerId)
    }

    fun stopScanForIntent(intent: PendingIntent): Unit = enforceThread {
        val app = scannerMap.findApp(intent)
        if (app == null) {
            Log.e(TAG, "stopScanForIntent(intent=$intent): App not found")
            return
        }
        Log.v(TAG, "stopScanForIntent(intent=$intent): For $app")
        intent.removeCancelListener(scanIntentCancelListener)
        stopScan(app.scannerId)
        unregisterScanner(app.scannerId)
    }

    private fun stopScan(scannerId: ScannerId) = enforceThread {
        Log.d(
            TAG,
            "stopScan($scannerId): regularScanQueueSize=${scanManager.regularScanQueue.size}" +
                ", batchScanQueueSize=${scanManager.batchScanQueue.size}",
        )
        val appScanStats = scannerMap.findAppScanStats(scannerId)
        appScanStats?.recordScanStop(scannerId)
        scanManager.stopScan(scannerId)
    }

    fun numHwTrackFiltersAvailable(): Int = enforceThread {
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
    ) = enforceThread { periodicScanManager.startSync(device, sid, skip, timeout, callback) }

    fun registerSync(
        scanResult: ScanResult,
        skip: Int,
        timeout: Int,
        callback: IPeriodicAdvertisingCallback,
    ) = enforceThread { periodicScanManager.startSync(scanResult, skip, timeout, callback) }

    fun unregisterSync(callback: IPeriodicAdvertisingCallback) = enforceThread {
        periodicScanManager.stopSync(callback)
    }

    fun transferSync(device: BluetoothDevice, serviceData: Int, syncHandle: Int) = enforceThread {
        periodicScanManager.transferSync(device, serviceData, syncHandle)
    }

    fun transferSetInfo(
        device: BluetoothDevice,
        serviceData: Int,
        advHandle: Int,
        callback: IPeriodicAdvertisingCallback,
    ) = enforceThread {
        periodicScanManager.transferSetInfo(device, serviceData, advHandle, callback)
    }

    fun isOnScanThread(): Boolean {
        if (Util.isInstrumentationTestMode) return false
        return handler.looper.isCurrentThread
    }

    fun post(runnable: Runnable) = post { runnable.run() } // Helper function for Java callers

    fun post(block: ScanController.() -> Unit) {
        enforceThreadIsNotUsed()

        if (!isAvailable) {
            Log.w(TAG, "post() called while ScanController is unavailable")
            return
        }

        val posted = handler.post {
            if (isAvailable) {
                block()
            }
        }
        if (!posted) {
            Log.w(TAG, "Failed to post async task\n" + Log.getStackTraceString(Throwable()))
        }
    }

    fun postSync(r: Runnable) {
        if (Util.isInstrumentationTestMode) {
            r.run()
            return
        }

        enforceThreadIsNotUsed()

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

    fun <T> fetchSync(supplier: Supplier<T>, defaultValue: T): T {
        enforceThreadIsNotUsed()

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

    fun dump(sb: StringBuilder) = enforceThread { scannerMap.dump(sb) }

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

internal inline fun <T> ScanController.enforceThread(block: () -> T): T {
    enforceThread()
    return block()
}

private fun ScanController.enforceThread() {
    if (Util.isInstrumentationTestMode) return
    check(handler.looper.isCurrentThread) { "Thread mismatch: Must be on dedicated thread" }
}

private fun ScanController.enforceThreadIsNotUsed() {
    if (Util.isInstrumentationTestMode) return
    check(!handler.looper.isCurrentThread) { "Thread violation: Must NOT be dedicated thread" }
}
