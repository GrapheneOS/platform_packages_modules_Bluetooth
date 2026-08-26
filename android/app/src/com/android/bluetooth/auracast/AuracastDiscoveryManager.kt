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

package com.android.bluetooth.auracast

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeBroadcastMetadata
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import com.android.bluetooth.BluetoothStatsLog
import com.android.bluetooth.R
import com.android.bluetooth.bass_client.BassClientService
import com.android.bluetooth.bass_client.BassClientService.BassClientScanCallback
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.storage.BluetoothStorageManager
import com.android.internal.annotations.VisibleForTesting
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Manages discovery of Auracast sources based on system events and broadcasts findings.
 *
 * This class acts as a policy layer, telling the BassClientService when to perform BLE scans based
 * on system events like screen unlock. It also listens for scan results from BassClientService and
 * creates notifications when appropriate.
 */
class AuracastDiscoveryManager
@JvmOverloads
constructor(
    private val context: AdapterService,
    private val bassClientService: BassClientService,
    private val storageManager: BluetoothStorageManager,
    looper: Looper? = null,
    private val scope: CoroutineScope? = null,
) {
    private var isStarted = false
    private var isScanRequested = false
    private val cachedMetadata = HashMap<Int, BluetoothLeBroadcastMetadata>()
    private val handler = Handler(looper ?: Looper.getMainLooper())
    private var notificationRunnable: Runnable? = null
    private var notificationRepeatTime: Long = 0

    private val blocklistedBroadcastNames = LinkedHashMap<String, Long>()
    private val ioScope = scope ?: CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val notifiedSourcesInCurrentSession = HashSet<String>()

    private val actionReceiver: BroadcastReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    ACTION_CONNECT_TO_STREAM -> {
                        val broadcastId = intent.getIntExtra(EXTRA_BROADCAST_ID, -1)
                        if (broadcastId == -1) {
                            logDiscoveryEvent(
                                BluetoothStatsLog
                                    .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION,
                                BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL,
                            )
                            return
                        }

                        logDiscoveryEvent(
                            BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION,
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SUCCESS,
                        )

                        val metadata = cachedMetadata[broadcastId]

                        if (metadata != null) {
                            Log.d(
                                TAG,
                                "Connecting to stream via addAuracastSource " +
                                    "for broadcastId: $broadcastId",
                            )
                            /* User connected to this source, remove it from the pending
                             * blocklist so it remains unblocklisted. */
                            metadata.broadcastName?.let {
                                notifiedSourcesInCurrentSession.remove(it)
                            }
                            bassClientService.addAuracastSource(metadata, null)
                        }
                        dismissNotification()
                    }
                    ACTION_NOTIFICATION_TAPPED_SETTINGS -> {
                        logDiscoveryEvent(
                            BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION,
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SUCCESS,
                        )
                        onNotificationTapped(ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS)
                    }
                    ACTION_NOTIFICATION_DISMISSED -> {
                        Log.d(TAG, "Notification dismissed.")
                        logDiscoveryEvent(
                            BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION,
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__END,
                        )
                        notificationRepeatTime =
                            android.os.SystemClock.elapsedRealtime() +
                                NOTIFICATION_REPEAT_DELAY.inWholeMilliseconds
                        blocklistSessionSourcesAndStopScan()
                    }
                }
            }
        }

    private val screenStateReceiver: BroadcastReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    Intent.ACTION_USER_PRESENT -> {
                        if (!hasLeAudioConnected()) {
                            Log.d(TAG, "No LE Audio device connected, skipping scan.")
                            return
                        }
                        // Power optimization: Skip starting a scan if the repeat delay is still
                        // active, as we won't notify the user anyway.
                        if (android.os.SystemClock.elapsedRealtime() < notificationRepeatTime) {
                            Log.d(
                                TAG,
                                "User unlocked screen, but scan suppressed due to repeat delay.",
                            )
                            return
                        }
                        Log.i(TAG, "User unlocked screen, starting Auracast scan.")
                        startScan()
                    }
                    Intent.ACTION_SCREEN_OFF -> {
                        Log.i(TAG, "Screen off, stopping Auracast scan.")
                        blocklistSessionSourcesAndStopScan()
                    }
                }
            }
        }

    // Callback to receive scan results from BassClientService
    private val scanCallback: BassClientScanCallback =
        object : BassClientScanCallback {
            override fun onScanStarted() {
                handler.post {
                    Log.v(TAG, "onScanStarted")
                    notificationRunnable?.let { handler.removeCallbacks(it) }
                    notificationRunnable = null
                    cachedMetadata.clear()
                    val nm = context.getSystemService(NotificationManager::class.java)
                    if (nm != null && !AuracastUtils.isNotificationPostedByNfc(nm)) {
                        dismissNotification()
                    }
                }
            }

            override fun onScanStartFailed(reason: Int) {
                logDiscoveryEvent(
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN,
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL,
                )
                handler.post {
                    Log.v(TAG, "onScanStartFailed: reason=$reason")
                    isScanRequested = false
                }
            }

            override fun onScanStopped() {
                logDiscoveryEvent(
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN,
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__END,
                )
                handler.post {
                    Log.v(TAG, "onScanStopped")
                    notificationRunnable?.let { handler.removeCallbacks(it) }
                    notificationRunnable = null
                    isScanRequested = false
                }
            }

            override fun onScanStopFailed(reason: Int) {
                logDiscoveryEvent(
                    BluetoothStatsLog
                        .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN,
                    BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL,
                )
                handler.post {
                    Log.v(TAG, "onScanStopFailed: reason=$reason")
                    isScanRequested = true
                }
            }

            override fun onSourceFound(
                sourceDevice: BluetoothDevice,
                metadata: BluetoothLeBroadcastMetadata,
            ) {
                handler.post {
                    Log.v(TAG, "onSourceFound: sourceDevice=$sourceDevice, metadata=$metadata")
                    cachedMetadata[metadata.broadcastId] = metadata

                    if (!isScanRequested) {
                        return@post
                    }

                    if (cachedMetadata.size == 1) {
                        if (notificationRunnable == null) {
                            Log.i(
                                TAG,
                                "First source found. " +
                                    "Starting $NOTIFICATION_DELAY delay before notifying.",
                            )
                            notificationRunnable = Runnable {
                                Log.d(
                                    TAG,
                                    "Delay of $NOTIFICATION_DELAY finished." +
                                        " Executing notification update.",
                                )
                                notifySourceUpdate(sourceDevice, metadata, RESULT_TYPE_FOUND)
                                notificationRunnable = null
                            }
                            handler.postDelayed(
                                notificationRunnable!!,
                                NOTIFICATION_DELAY.inWholeMilliseconds,
                            )
                        }
                    } else {
                        notificationRunnable?.let {
                            Log.i(TAG, "Additional source found. Cancelling notification delay.")
                            handler.removeCallbacks(it)
                            notificationRunnable = null
                        }
                        notifySourceUpdate(sourceDevice, metadata, RESULT_TYPE_FOUND)
                    }
                }
            }

            override fun onSourceUpdated(
                sourceDevice: BluetoothDevice,
                metadata: BluetoothLeBroadcastMetadata,
            ) {
                handler.post {
                    Log.v(TAG, "onSourceUpdated: sourceDevice=$sourceDevice, metadata=$metadata")
                    cachedMetadata[metadata.broadcastId] = metadata
                    notifySourceUpdate(sourceDevice, metadata, RESULT_TYPE_UPDATED)
                }
            }

            override fun onSourceLost(broadcastId: Int) {
                handler.post {
                    Log.v(TAG, "onSourceLost: broadcastId=$broadcastId")
                    val metadata = cachedMetadata.remove(broadcastId)
                    if (cachedMetadata.isEmpty()) {
                        notificationRunnable?.let {
                            handler.removeCallbacks(it)
                            notificationRunnable = null
                        }
                    }
                    if (metadata != null) {
                        notifySourceUpdate(metadata.sourceDevice, metadata, RESULT_TYPE_LOST)
                    }
                }
            }
        }

    fun start() {
        if (isStarted) {
            return
        }
        val savedBlocklist = storageManager.getAuracastBlocklistedBroadcastNames()
        val currentTime = System.currentTimeMillis()
        // Sort by expiration time (value) to restore insertion order
        val sortedBlocklist = savedBlocklist.entries.sortedBy { it.value }
        val loadedMap = LinkedHashMap<String, Long>()
        for ((name, expirationTime) in sortedBlocklist) {
            if (
                currentTime < expirationTime &&
                    expirationTime <= currentTime + BLOCKLIST_DURATION.inWholeMilliseconds
            ) {
                loadedMap[name] = expirationTime
            } else {
                Log.d(TAG, "Ignored expired or invalid blocklist item: $name")
            }
        }
        handler.post {
            blocklistedBroadcastNames.clear()
            blocklistedBroadcastNames.putAll(loadedMap)
        }

        val filter = IntentFilter()
        filter.addAction(Intent.ACTION_USER_PRESENT)
        filter.addAction(Intent.ACTION_SCREEN_OFF)
        context.registerReceiver(screenStateReceiver, filter, Context.RECEIVER_EXPORTED)

        // Register callback with BassClientService
        bassClientService.registerInternalScanCallback(scanCallback)

        val actionFilter =
            IntentFilter().apply {
                addAction(ACTION_CONNECT_TO_STREAM)
                addAction(ACTION_NOTIFICATION_TAPPED_SETTINGS)
                addAction(ACTION_NOTIFICATION_DISMISSED)
            }
        context.registerReceiver(actionReceiver, actionFilter, Context.RECEIVER_NOT_EXPORTED)

        val nm = context.getSystemService(NotificationManager::class.java)
        if (nm != null) {
            val channelName = context.getString(R.string.auracast_notification_channel)
            val channel =
                NotificationChannel(
                    AuracastUtils.CHANNEL_ID,
                    channelName,
                    NotificationManager.IMPORTANCE_HIGH,
                )
            nm.createNotificationChannel(channel)
        }

        isStarted = true
        Log.v(TAG, "Started")
    }

    fun stop() {
        if (!isStarted) {
            return
        }
        stopScan() // Ensure scan is stopped
        context.unregisterReceiver(screenStateReceiver)
        context.unregisterReceiver(actionReceiver)
        notifiedSourcesInCurrentSession.clear()
        // Unregister callback from BassClientService
        bassClientService.unregisterInternalScanCallback(scanCallback)
        handler.removeCallbacksAndMessages(null)
        notificationRunnable = null
        isStarted = false
        Log.v(TAG, "Stopped")
    }

    @VisibleForTesting
    fun clearRepeatDelayForTesting() {
        notificationRepeatTime = 0L
    }

    private fun blocklistSources(names: Collection<String>, duration: kotlin.time.Duration) {
        val toAdd = HashMap<String, Long>()
        val toRemove = HashSet<String>()
        for (name in names) {
            val existingExpiration = blocklistedBroadcastNames[name] ?: 0L
            val expirationTime = System.currentTimeMillis() + duration.inWholeMilliseconds

            if (expirationTime > existingExpiration) {
                blocklistedBroadcastNames.remove(name)
                if (blocklistedBroadcastNames.size >= MAX_BLOCKLIST_SIZE) {
                    val oldest = blocklistedBroadcastNames.keys.iterator().next()
                    blocklistedBroadcastNames.remove(oldest)
                    toRemove.add(oldest)
                    toAdd.remove(oldest)
                    Log.d(TAG, "Evicted oldest stream from blocklist: $oldest")
                }
                blocklistedBroadcastNames[name] = expirationTime
                toAdd[name] = expirationTime
                toRemove.remove(name)
                val formattedTime =
                    EXPIRED_TIME_FORMATTER.format(Instant.ofEpochMilli(expirationTime))
                Log.d(TAG, "Blocklisted stream: $name until $formattedTime")
            } else {
                Log.d(
                    TAG,
                    "Stream $name already blocklisted for longer: " +
                        "$existingExpiration > $expirationTime",
                )
            }
        }

        if (toAdd.isNotEmpty() || toRemove.isNotEmpty()) {
            ioScope.launch {
                storageManager.updateAuracastBlocklistedBroadcastNames(toAdd, toRemove)
            }
        }
    }

    private fun isInCall(): Boolean {
        val audioManager = context.getSystemService(AudioManager::class.java) ?: return false
        val mode = audioManager.mode
        return mode == AudioManager.MODE_IN_CALL ||
            mode == AudioManager.MODE_IN_COMMUNICATION ||
            mode == AudioManager.MODE_RINGTONE
    }

    private fun startScan() {
        if (isScanRequested) {
            return
        }
        if (isInCall()) {
            Log.d(TAG, "Suppressing Auracast scan during call/ringtone")
            return
        }
        logDiscoveryEvent(
            BluetoothStatsLog
                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN,
            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START,
        )
        Log.d(TAG, "Requesting BassClientService to start low power scan.")
        isScanRequested = true
        notifiedSourcesInCurrentSession.clear()
        bassClientService.startLowPowerSearchingForSources(emptyList())
    }

    private fun stopScan() {
        if (!isScanRequested) {
            return
        }
        Log.d(TAG, "Requesting BassClientService to stop scan.")
        isScanRequested = false
        bassClientService.stopSearchingForSources()
    }

    private fun blocklistSessionSourcesAndStopScan() {
        if (notifiedSourcesInCurrentSession.isNotEmpty()) {
            Log.i(
                TAG,
                "Blocklisting notified sources: " +
                    "$notifiedSourcesInCurrentSession for $BLOCKLIST_DURATION",
            )
            blocklistSources(notifiedSourcesInCurrentSession, BLOCKLIST_DURATION)
            notifiedSourcesInCurrentSession.clear()
        }
        stopScan()
    }

    private fun dismissNotification() {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm?.cancel(AuracastUtils.NOTIFICATION_ID)
    }

    private fun onNotificationTapped(settingsAction: String) {
        Log.d(TAG, "Notification tapped and launching settings: $settingsAction")
        /* User interacted with notification; clear session list to
         * prevent blocklisting these sources on lock. */
        notifiedSourcesInCurrentSession.clear()
        dismissNotification()
        val launchIntent =
            Intent(settingsAction).apply {
                setPackage(SETTINGS_PACKAGE)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
        try {
            context.startActivity(launchIntent)
        } catch (e: android.content.ActivityNotFoundException) {
            Log.e(TAG, "Activity not found for intent: $settingsAction", e)
            if (settingsAction != ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS) {
                return
            }
            val fallbackIntent =
                Intent(Settings.ACTION_BLUETOOTH_SETTINGS).apply {
                    setPackage(SETTINGS_PACKAGE)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
            try {
                context.startActivity(fallbackIntent)
            } catch (ex: android.content.ActivityNotFoundException) {
                Log.e(TAG, "Fallback activity also not found", ex)
            }
        }
    }

    private fun addNotifiedSessionSources(sources: Collection<BluetoothLeBroadcastMetadata>) {
        val namesToBlocklist = sources.mapNotNull { it.broadcastName }
        if (namesToBlocklist.isNotEmpty()) {
            notifiedSourcesInCurrentSession.addAll(namesToBlocklist)
        }
    }

    private fun isBlocklisted(name: String?): Boolean {
        if (name == null) return false
        val expirationTime = blocklistedBroadcastNames[name] ?: return false
        val currentTime = System.currentTimeMillis()
        if (
            currentTime < expirationTime &&
                expirationTime <= currentTime + BLOCKLIST_DURATION.inWholeMilliseconds
        ) {
            return true
        }
        // Clean it up if expired or invalid
        blocklistedBroadcastNames.remove(name)
        ioScope.launch { storageManager.removeAuracastBlocklistedBroadcastName(name) }
        return false
    }

    private fun hasLeAudioConnected(): Boolean {
        return bassClientService.findTargetGroupDevicesForAuracastJoin().devices().isNotEmpty()
    }

    private fun notifySourceUpdate(
        sourceDevice: BluetoothDevice?,
        metadata: BluetoothLeBroadcastMetadata,
        resultType: Int,
    ) {
        // Only show a notification for newly found sources.
        if (resultType != RESULT_TYPE_FOUND) {
            return
        }

        if (isInCall()) {
            Log.d(TAG, "Suppressing Auracast notification during call/ringtone")
            return
        }

        if (android.os.SystemClock.elapsedRealtime() < notificationRepeatTime) {
            Log.i(TAG, "Auracast notification suppressed: repeat delay active")
            return
        }

        Log.d(
            TAG,
            "Displaying notification: ${actionToString(resultType)} for sourceDevice $sourceDevice",
        )

        val nm = context.getSystemService(NotificationManager::class.java)!!

        val target = bassClientService.findTargetGroupDevicesForAuracastJoin()
        val devices = target.devices()

        if (devices.isEmpty()) {
            Log.d(TAG, "No connected LE Audio device found, suppressing notification.")
            dismissNotification()
            return
        }

        val unblocklistedSources =
            cachedMetadata.values.filter {
                it.broadcastName == null || !isBlocklisted(it.broadcastName)
            }

        val unjoinedSources = unblocklistedSources.filterNot { source ->
            devices.any { device ->
                bassClientService.getAllSources(device).any { it.broadcastId == source.broadcastId }
            }
        }

        val numSources = unjoinedSources.size

        if (numSources == 0) {
            Log.d(TAG, "Auracast notification suppressed: no unjoined sources")
            return
        }

        val hasUnencryptedStream = unjoinedSources.any { !it.isEncrypted }
        if (!hasUnencryptedStream) {
            return
        }

        val dismissIntent =
            Intent(ACTION_NOTIFICATION_DISMISSED).apply { setPackage(context.packageName) }
        val deleteIntent =
            PendingIntent.getBroadcast(
                context,
                0,
                dismissIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

        addNotifiedSessionSources(unjoinedSources)

        val deviceName = target.deviceName()

        val title: String
        val message: String
        var connectPending: PendingIntent? = null

        val launchIntent =
            Intent(ACTION_NOTIFICATION_TAPPED_SETTINGS).apply { setPackage(context.packageName) }

        val contentIntent =
            PendingIntent.getBroadcast(
                context,
                1,
                launchIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

        if (numSources > 1) {
            title = context.getString(R.string.auracast_multiple_notification_title)
            message =
                context.getString(R.string.auracast_multiple_listen_on_device_message, deviceName)
            Log.i(
                TAG,
                "Multiple sources found: " +
                    unjoinedSources.joinToString(", ") {
                        "${it.broadcastName ?: "null"} (${it.broadcastId})"
                    },
            )
        } else {
            val singleSource = unjoinedSources.first()
            val streamName =
                singleSource.broadcastName
                    ?: context.getString(R.string.auracast_unknown_stream_name)
            title = context.getString(R.string.auracast_notification_title, streamName)
            message =
                context.getString(
                    R.string.auracast_listen_on_device_message,
                    streamName,
                    deviceName,
                )
            Log.i(TAG, "Single source found.")

            val connectIntent =
                Intent(ACTION_CONNECT_TO_STREAM).apply {
                    setPackage(context.packageName)
                    putExtra(EXTRA_BROADCAST_ID, singleSource.broadcastId)
                }

            connectPending =
                PendingIntent.getBroadcast(
                    context,
                    singleSource.broadcastId,
                    connectIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
        }

        logDiscoveryEvent(
            BluetoothStatsLog
                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION,
            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START,
        )

        AuracastUtils.showNotification(
            context,
            nm,
            title,
            message,
            connectPending = connectPending,
            contentIntent = contentIntent,
            deleteIntent = deleteIntent,
        )
    }

    private fun logDiscoveryEvent(eventType: Int, state: Int) {
        BluetoothStatsLog.write(
            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED,
            eventType,
            state,
            android.os.Process.myUid(),
            0, // Metric ID (optional/0 if not needed)
            ByteArray(0), // Remote device info (optional)
        )
    }

    companion object {
        private const val TAG = "AuracastDiscoveryManager"
        @VisibleForTesting
        const val ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS =
            "android.settings.BLUETOOTH_AUDIO_STREAMS_SETTINGS"
        @VisibleForTesting const val SETTINGS_PACKAGE = "com.android.settings"

        @VisibleForTesting
        const val ACTION_CONNECT_TO_STREAM =
            "com.android.bluetooth.auracast.action.CONNECT_TO_STREAM"
        @VisibleForTesting
        const val ACTION_NOTIFICATION_TAPPED_SETTINGS =
            "com.android.bluetooth.auracast.action.NOTIFICATION_TAPPED_SETTINGS"
        @VisibleForTesting
        const val ACTION_NOTIFICATION_DISMISSED =
            "com.android.bluetooth.auracast.action.NOTIFICATION_DISMISSED"
        @VisibleForTesting const val EXTRA_BROADCAST_ID = "extra_broadcast_id"

        private val NOTIFICATION_DELAY = 30.seconds
        private val NOTIFICATION_REPEAT_DELAY = 900.seconds
        private const val MAX_BLOCKLIST_SIZE = 20
        private val BLOCKLIST_DURATION
            get() = 48.hours

        private val EXPIRED_TIME_FORMATTER =
            DateTimeFormatter.ISO_LOCAL_DATE_TIME.withZone(ZoneId.systemDefault())

        private const val RESULT_TYPE_FOUND = 0
        private const val RESULT_TYPE_UPDATED = 1
        private const val RESULT_TYPE_LOST = 2

        private fun actionToString(resultType: Int) =
            when (resultType) {
                RESULT_TYPE_FOUND -> "FOUND"
                RESULT_TYPE_UPDATED -> "UPDATED"
                RESULT_TYPE_LOST -> "LOST"
                else -> "UNKNOWN($resultType)"
            }
    }
}
