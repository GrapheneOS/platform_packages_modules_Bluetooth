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
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import com.android.bluetooth.R
import com.android.bluetooth.bass_client.BassClientService
import com.android.bluetooth.bass_client.BassClientService.BassClientScanCallback
import com.android.internal.annotations.VisibleForTesting
import kotlin.time.Duration.Companion.seconds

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
    private val context: Context,
    private val bassClientService: BassClientService,
    looper: Looper? = null,
) {
    private var isStarted = false
    private var isScanRequested = false
    private var dismissCount = 0
    private val cachedMetadata = HashMap<Int, BluetoothLeBroadcastMetadata>()
    private val handler = Handler(looper ?: Looper.getMainLooper())
    private var notificationRunnable: Runnable? = null

    private val actionReceiver: BroadcastReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    ACTION_CONNECT_TO_STREAM -> {
                        val broadcastId = intent.getIntExtra(EXTRA_BROADCAST_ID, -1)
                        if (broadcastId == -1) return

                        val metadata = cachedMetadata[broadcastId]

                        if (metadata != null) {
                            Log.d(
                                TAG,
                                "Connecting to stream via addAuracastSource " +
                                    "for broadcastId: $broadcastId",
                            )
                            bassClientService.addAuracastSource(metadata, null)
                        }
                        dismissNotification()
                        stopScan()
                    }
                    ACTION_NOTIFICATION_TAPPED_CONNECT_DEVICE -> {
                        Log.d(
                            TAG,
                            "Notification tapped, stopping scan and launching Bluetooth settings.",
                        )
                        dismissNotification()
                        stopScan()
                        val launchIntent =
                            Intent(Settings.ACTION_BLUETOOTH_SETTINGS).apply {
                                `package` = SETTINGS_PACKAGE
                                addFlags(
                                    Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                                )
                            }
                        context.startActivity(launchIntent)
                    }
                    ACTION_NOTIFICATION_TAPPED_SETTINGS -> {
                        Log.d(TAG, "Notification tapped, stopping scan and launching settings.")
                        dismissNotification()
                        stopScan()
                        val launchIntent =
                            Intent(ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS).apply {
                                `package` = SETTINGS_PACKAGE
                                addFlags(
                                    Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                                )
                            }
                        try {
                            context.startActivity(launchIntent)
                        } catch (e: ActivityNotFoundException) {
                            Log.e(TAG, "ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS not found.", e)
                        }
                    }
                    ACTION_NOTIFICATION_DISMISSED -> {
                        dismissCount++
                        Log.d(TAG, "Notification dismissed. Total dismissCount: $dismissCount")
                        cachedMetadata.clear()
                        stopScan()
                    }
                }
            }
        }

    private val screenStateReceiver: BroadcastReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    Intent.ACTION_USER_PRESENT -> {
                        if (dismissCount >= MAX_NOTIFICATION_DISMISS_COUNT) {
                            Log.d(
                                TAG,
                                "User unlocked screen, but scan suppressed because " +
                                    "dismissCount has reached max: $dismissCount",
                            )
                            return
                        }
                        Log.i(TAG, "User unlocked screen, starting Auracast scan.")
                        startScan()
                    }
                    Intent.ACTION_SCREEN_OFF -> {
                        Log.i(TAG, "Screen off, stopping Auracast scan.")
                        stopScan()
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
                }
            }

            override fun onScanStartFailed(reason: Int) {
                handler.post { Log.v(TAG, "onScanStartFailed: reason=$reason") }
            }

            override fun onScanStopped() {
                handler.post {
                    Log.v(TAG, "onScanStopped")
                    notificationRunnable?.let { handler.removeCallbacks(it) }
                    notificationRunnable = null
                    isScanRequested = false
                }
            }

            override fun onScanStopFailed(reason: Int) {
                handler.post { Log.v(TAG, "onScanStopFailed: reason=$reason") }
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
        val filter = IntentFilter()
        filter.addAction(Intent.ACTION_USER_PRESENT)
        filter.addAction(Intent.ACTION_SCREEN_OFF)
        context.registerReceiver(screenStateReceiver, filter, Context.RECEIVER_EXPORTED)

        // Register callback with BassClientService
        bassClientService.registerInternalScanCallback(scanCallback)

        val actionFilter =
            IntentFilter().apply {
                addAction(ACTION_CONNECT_TO_STREAM)
                addAction(ACTION_NOTIFICATION_TAPPED_CONNECT_DEVICE)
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
        // Unregister callback from BassClientService
        bassClientService.unregisterInternalScanCallback(scanCallback)
        handler.removeCallbacksAndMessages(null)
        notificationRunnable = null
        isStarted = false
        Log.v(TAG, "Stopped")
    }

    private fun startScan() {
        Log.d(TAG, "Requesting BassClientService to start low power scan.")
        isScanRequested = true
        bassClientService.startLowPowerSearchingForSources(emptyList())
    }

    private fun stopScan() {
        Log.d(TAG, "Requesting BassClientService to stop scan.")
        isScanRequested = false
        bassClientService.stopSearchingForSources()
    }

    private fun dismissNotification() {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm?.cancel(AuracastUtils.NOTIFICATION_ID)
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

        if (dismissCount >= MAX_NOTIFICATION_DISMISS_COUNT) {
            Log.i(TAG, "Auracast notification suppressed: dismissCount is $dismissCount")
            return
        }

        Log.d(
            TAG,
            "Displaying notification: ${actionToString(resultType)} for sourceDevice $sourceDevice",
        )

        val nm = context.getSystemService(NotificationManager::class.java)!!

        val numSources = cachedMetadata.size
        val hasUnencryptedStream = cachedMetadata.values.any { !it.isEncrypted }

        if (!hasUnencryptedStream) {
            return
        }

        val target = bassClientService.findTargetGroupDevicesForAuracastJoin()

        val dismissIntent =
            Intent(ACTION_NOTIFICATION_DISMISSED).apply { setPackage(context.packageName) }
        val deleteIntent =
            PendingIntent.getBroadcast(
                context,
                0,
                dismissIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

        if (target.devices().isNotEmpty()) {
            val isAlreadyJoined =
                target.devices().any { device ->
                    bassClientService.getAllSources(device).any {
                        cachedMetadata.containsKey(it.broadcastId)
                    }
                }
            if (isAlreadyJoined) {
                Log.d(
                    TAG,
                    "Device group is already joined to a discovered stream, skipping notification.",
                )
                return
            }
        } else {
            val title =
                if (numSources > 1) {
                    context.getString(R.string.auracast_multiple_notification_title)
                } else {
                    val streamName =
                        metadata.broadcastName
                            ?: context.getString(R.string.auracast_unknown_stream_name)
                    context.getString(R.string.auracast_notification_title, streamName)
                }
            val message = context.getString(R.string.auracast_connect_device_message)

            val intent =
                Intent(ACTION_NOTIFICATION_TAPPED_CONNECT_DEVICE).apply {
                    setPackage(context.packageName)
                }
            val contentIntent =
                PendingIntent.getBroadcast(
                    context,
                    0,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )

            AuracastUtils.showNotification(
                context,
                nm,
                title,
                message,
                connectPending = null,
                contentIntent = contentIntent,
                deleteIntent = deleteIntent,
            )
            return
        }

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
            Log.i(TAG, "Multiple sources found.")
        } else {
            val streamName =
                metadata.broadcastName ?: context.getString(R.string.auracast_unknown_stream_name)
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
                    putExtra(EXTRA_BROADCAST_ID, metadata.broadcastId)
                }

            connectPending =
                PendingIntent.getBroadcast(
                    context,
                    metadata.broadcastId,
                    connectIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
        }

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

    companion object {
        private const val TAG = "AuracastDiscoveryManager"
        private const val MAX_NOTIFICATION_DISMISS_COUNT = 2
        @VisibleForTesting
        const val ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS =
            "android.settings.BLUETOOTH_AUDIO_STREAMS_SETTINGS"
        @VisibleForTesting const val SETTINGS_PACKAGE = "com.android.settings"

        @VisibleForTesting
        const val ACTION_CONNECT_TO_STREAM =
            "com.android.bluetooth.auracast.action.CONNECT_TO_STREAM"
        @VisibleForTesting
        const val ACTION_NOTIFICATION_TAPPED_CONNECT_DEVICE =
            "com.android.bluetooth.auracast.action.NOTIFICATION_TAPPED_CONNECT_DEVICE"
        @VisibleForTesting
        const val ACTION_NOTIFICATION_TAPPED_SETTINGS =
            "com.android.bluetooth.auracast.action.NOTIFICATION_TAPPED_SETTINGS"
        @VisibleForTesting
        const val ACTION_NOTIFICATION_DISMISSED =
            "com.android.bluetooth.auracast.action.NOTIFICATION_DISMISSED"
        @VisibleForTesting const val EXTRA_BROADCAST_ID = "extra_broadcast_id"

        private val NOTIFICATION_DELAY = 10.seconds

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
