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

package com.android.bluetooth.mcp

import android.Manifest.permission.BLUETOOTH_CONNECT
import android.annotation.RequiresPermission
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothProfile
import android.net.Uri
import android.os.Looper
import android.os.Message
import android.util.Log
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.media_audio.sink.MediaAudioServer
import com.android.bluetooth.media_audio.sink.MediaSource
import com.android.internal.annotations.VisibleForTesting
import com.android.internal.util.State
import com.android.internal.util.StateMachine
import java.time.Duration
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap

private const val TAG = "McpClientStateMachine"

class McpClientStateMachine(
    private val service: McpClientService,
    private val device: BluetoothDevice,
    private val nativeInterface: McpClientNativeInterface,
    // TODO(Flags.mediaAudioServer): Remove ? when flag is cleaned up
    private val mediaAudioServer: MediaAudioServer?,
    looper: Looper,
    internal val imageStore: McpImageStore = McpImageStore(service),
) : StateMachine(TAG, looper) {

    private val disconnected = Disconnected()
    private val connecting = Connecting()
    private val disconnecting = Disconnecting()
    private val connected = Connected()

    private var connectionState = BluetoothProfile.STATE_DISCONNECTED
    private val mediaPlayers = ConcurrentHashMap<Int, MediaPlayerState>()
    private val mediaSource = McpClientMediaSource()
    private val browseTree = McpBrowseTree()
    private val rootMediaId = "root_${device.address}_${java.util.UUID.randomUUID()}"

    private sealed class OtsOperation {
        data class Read(val mediaControllerId: Int, val objectId: Long) : OtsOperation()

        data class DiscoverMetadata(val mediaControllerId: Int) : OtsOperation()
    }

    private val pendingOtsOperations = ArrayDeque<OtsOperation>()
    private var activeOtsOperation: OtsOperation? = null

    private fun enqueueOtsOperation(operation: OtsOperation) {
        logd("enqueueOtsOperation: $operation")
        pendingOtsOperations.add(operation)
        processNextOtsOperation()
    }

    private fun processNextOtsOperation() {
        if (activeOtsOperation != null) {
            logd("processNextOtsOperation: OTS is busy with $activeOtsOperation, waiting...")
            return
        }
        val nextOp = pendingOtsOperations.poll() ?: return
        logd("processNextOtsOperation: Executing $nextOp")
        activeOtsOperation = nextOp
        when (nextOp) {
            is OtsOperation.Read -> {
                nativeInterface.readObject(device, nextOp.mediaControllerId, nextOp.objectId)
            }
            is OtsOperation.DiscoverMetadata -> {
                nativeInterface.discoverAllObjectsMetadata(device, nextOp.mediaControllerId)
            }
        }
    }

    private fun onOtsOperationComplete(completedOp: OtsOperation) {
        logd("onOtsOperationComplete: $completedOp")
        if (activeOtsOperation == completedOp) {
            activeOtsOperation = null
        } else {
            logw(
                "onOtsOperationComplete: Completed operation $completedOp does not match " +
                    "active $activeOtsOperation"
            )
        }
        processNextOtsOperation()
    }

    private fun clearOtsQueue() {
        logd("clearOtsQueue()")
        pendingOtsOperations.clear()
        activeOtsOperation = null
    }

    init {
        addState(disconnected)
        addState(connecting)
        addState(disconnecting)
        addState(connected)
        setInitialState(disconnected)
        start()
    }

    fun doQuit() {
        quitNow()
    }

    fun cleanup() {
        // No cleanup required
    }

    fun getConnectionState(): Int {
        return connectionState
    }

    @VisibleForTesting
    fun getMediaPlayerIcon(mediaControllerId: Int): ByteArray? {
        return mediaPlayers[mediaControllerId]?.mediaPlayerIcon
    }

    private inner class Disconnected : State() {
        override fun enter() {
            setMostRecentState(BluetoothProfile.STATE_DISCONNECTED)
            logi("Enter: ${messageWhatToString(currentMessage?.what)}")
            removeDeferredMessages(MESSAGE_DISCONNECT)
            clearOtsQueue()
        }

        override fun exit() {
            logi("Exit: ${messageWhatToString(currentMessage?.what)}")
        }

        override fun processMessage(message: Message): Boolean {
            logd("Process message: ${messageWhatToString(message.what)}")
            when (message.what) {
                MESSAGE_CONNECT -> {
                    logi("Connecting")
                    nativeInterface.connect(device)
                    transitionTo(connecting)
                }
                MESSAGE_DISCONNECT -> {
                    logw("DISCONNECT ignored")
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    processConnectionEvent(message.arg1)
                }
                MESSAGE_STACK_EVENT -> {
                    val event = message.obj as McpStackEvent
                    logw("Stack event not handled in Disconnected state: $event")
                }
                else -> return NOT_HANDLED
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            when (state) {
                BluetoothProfile.STATE_CONNECTING -> {
                    if (service.okToConnect(device)) {
                        logi("Incoming Connecting request accepted")
                        transitionTo(connecting)
                    } else {
                        logw("Incoming Connecting request rejected")
                        nativeInterface.disconnect(device)
                    }
                }
                BluetoothProfile.STATE_CONNECTED -> {
                    logw("Connected from Disconnected state")
                    if (service.okToConnect(device)) {
                        logi("Incoming Connected request accepted")
                        setMostRecentState(BluetoothProfile.STATE_CONNECTING)
                        transitionTo(connected)
                    } else {
                        logw("Incoming Connected request rejected")
                        nativeInterface.disconnect(device)
                    }
                }
            }
        }
    }

    private inner class Connecting : State() {
        override fun enter() {
            setMostRecentState(BluetoothProfile.STATE_CONNECTING)
            logi("Enter: ${messageWhatToString(currentMessage?.what)}")
            sendMessageDelayed(MESSAGE_CONNECT_TIMEOUT, CONNECT_TIMEOUT.toMillis())
            imageStore.removeImagesForDevice(device)
        }

        override fun exit() {
            logi("Exit: ${messageWhatToString(currentMessage?.what)}")
            removeMessages(MESSAGE_CONNECT_TIMEOUT)
        }

        override fun processMessage(message: Message): Boolean {
            logd("Process message: ${messageWhatToString(message.what)}")
            when (message.what) {
                MESSAGE_CONNECT -> logw("CONNECT ignored")
                MESSAGE_CONNECT_TIMEOUT -> {
                    logw("Connection timeout")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
                MESSAGE_DISCONNECT -> {
                    logi("Connection canceled")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    processConnectionEvent(message.arg1)
                }
                MESSAGE_STACK_EVENT -> {
                    val event = message.obj as McpStackEvent
                    logw("Stack event not handled in Connecting state: $event")
                }
                else -> return NOT_HANDLED
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            when (state) {
                BluetoothProfile.STATE_DISCONNECTED -> {
                    logw("Device disconnected")
                    transitionTo(disconnected)
                }
                BluetoothProfile.STATE_CONNECTED -> transitionTo(connected)
                BluetoothProfile.STATE_DISCONNECTING -> {
                    logw("Interrupted: device is disconnecting")
                    transitionTo(disconnecting)
                }
            }
        }
    }

    private inner class Connected : State() {
        override fun enter() {
            setMostRecentState(BluetoothProfile.STATE_CONNECTED)
            logi("Enter: ${messageWhatToString(currentMessage?.what)}")
            removeDeferredMessages(MESSAGE_CONNECT)
            // TODO(Flags.mediaAudioServer): Remove ? when flag is cleaned up
            mediaAudioServer?.registerMediaSource(mediaSource)
        }

        override fun exit() {
            logi("Exit: ${messageWhatToString(currentMessage?.what)}")
            // TODO(Flags.mediaAudioServer): Remove ? when flag is cleaned up
            mediaAudioServer?.unregisterMediaSource(mediaSource)
        }

        override fun processMessage(message: Message): Boolean {
            logd("Process message: ${messageWhatToString(message.what)}")
            when (message.what) {
                MESSAGE_CONNECT -> logw("CONNECT ignored")
                MESSAGE_DISCONNECT -> {
                    logi("Disconnecting")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnecting)
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    processConnectionEvent(message.arg1)
                }
                MESSAGE_STACK_EVENT -> {
                    val event = message.obj as McpStackEvent
                    logd("Stack event: $event")
                    processMcpEvent(event)
                }
                else -> return NOT_HANDLED
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            when (state) {
                BluetoothProfile.STATE_DISCONNECTED -> {
                    logi("Disconnected")
                    setMostRecentState(BluetoothProfile.STATE_DISCONNECTING)
                    transitionTo(disconnected)
                }
                BluetoothProfile.STATE_DISCONNECTING -> {
                    logi("Disconnecting")
                    transitionTo(disconnecting)
                }
            }
        }
    }

    private inner class Disconnecting : State() {
        override fun enter() {
            setMostRecentState(BluetoothProfile.STATE_DISCONNECTING)
            logi("Enter: ${messageWhatToString(currentMessage?.what)}")
            sendMessageDelayed(MESSAGE_CONNECT_TIMEOUT, CONNECT_TIMEOUT.toMillis())
            clearOtsQueue()
        }

        override fun exit() {
            logi("Exit: ${messageWhatToString(currentMessage?.what)}")
            removeMessages(MESSAGE_CONNECT_TIMEOUT)
        }

        override fun processMessage(message: Message): Boolean {
            logd("Process message: ${messageWhatToString(message.what)}")
            when (message.what) {
                MESSAGE_CONNECT -> {
                    if (!hasDeferredMessages(MESSAGE_CONNECT)) {
                        deferMessage(message)
                    } else {
                        logd("Connect already scheduled")
                    }
                }
                MESSAGE_DISCONNECT -> {
                    logi("Disconnect is ongoing")
                    if (hasDeferredMessages(MESSAGE_CONNECT)) {
                        logd("Removing scheduled connect")
                        removeDeferredMessages(MESSAGE_CONNECT)
                    }
                }
                MESSAGE_CONNECT_TIMEOUT -> {
                    logw("Connection timeout")
                    nativeInterface.disconnect(device)
                    transitionTo(disconnected)
                }
                MESSAGE_CONNECTION_STATE_CHANGED -> {
                    processConnectionEvent(message.arg1)
                }
                MESSAGE_STACK_EVENT -> {
                    val event = message.obj as McpStackEvent
                    logw("Stack event not handled in Disconnecting state: $event")
                }
                else -> return NOT_HANDLED
            }
            return HANDLED
        }

        private fun processConnectionEvent(state: Int) {
            when (state) {
                BluetoothProfile.STATE_DISCONNECTED -> {
                    logi("Disconnected")
                    transitionTo(disconnected)
                }
                BluetoothProfile.STATE_CONNECTED -> {
                    if (service.okToConnect(device)) {
                        logw("Interrupted: device is connected")
                        transitionTo(connected)
                    } else {
                        logw("Incoming Connected request rejected")
                        nativeInterface.disconnect(device)
                    }
                }
                BluetoothProfile.STATE_CONNECTING -> {
                    if (service.okToConnect(device)) {
                        logi("Interrupted: try to reconnect")
                        transitionTo(connecting)
                    } else {
                        logw("Incoming Connecting request rejected")
                        nativeInterface.disconnect(device)
                    }
                }
            }
        }
    }

    private fun processMcpEvent(event: McpStackEvent) {
        when (event) {
            is McpStackEvent.Discovered -> {
                mediaPlayers.clear()
                browseTree.clear()
                clearOtsQueue()
            }
            is McpStackEvent.PlayerEvent -> {
                val id = event.mediaControllerId
                val state = mediaPlayers.getOrPut(id) { MediaPlayerState(id) }

                when (event) {
                    is McpStackEvent.MediaPlayerNameChanged -> {
                        state.name = event.name
                        mediaSource.onBrowseNodeChanged(rootMediaId)
                    }
                    is McpStackEvent.TrackTitleChanged -> state.trackTitle = event.title
                    is McpStackEvent.TrackDurationChanged -> state.trackDuration = event.duration
                    is McpStackEvent.TrackPositionChanged -> state.trackPosition = event.position
                    is McpStackEvent.PlaybackSpeedChanged -> state.playbackSpeed = event.speed
                    is McpStackEvent.PlayingOrderChanged ->
                        state.playingOrder = PlayingOrder.fromInt(event.playingOrder)
                    is McpStackEvent.PlayingOrdersSupportedChanged ->
                        state.supportedPlayingOrders = event.playingOrders
                    is McpStackEvent.SeekingSpeedChanged -> state.seekingSpeed = event.speed
                    is McpStackEvent.MediaStateChanged ->
                        state.state = MediaState.fromInt(event.state)
                    is McpStackEvent.OpcodesSupportedChanged ->
                        state.supportedOpcodes = event.opcodes
                    is McpStackEvent.CurrentTrackSegmentsObjectIdChanged -> {
                        state.currentTrackSegmentsObjectId = event.objectId
                    }
                    is McpStackEvent.CurrentTrackObjectIdChanged -> {
                        state.currentTrackObjectId = event.objectId
                        if (state.currentTrackObjectId != 0L) {
                            val existing = state.metadataCache[state.currentTrackObjectId]
                            if (existing?.hasRichMetadata == true) {
                                logd(
                                    "Skipping Read for current track as rich metadata is already cached"
                                )
                                state.trackTitle = existing.name
                                state.trackArtist = existing.artist
                                state.trackAlbum = existing.album
                                state.trackNumber = existing.trackNumber
                                state.totalNumberOfTracks = existing.totalNumberOfTracks
                                state.trackGenre = existing.genre
                                state.trackDuration = existing.duration.toInt()
                                state.trackImageUri = existing.imageUri
                            } else {
                                enqueueOtsOperation(
                                    OtsOperation.Read(id, state.currentTrackObjectId)
                                )
                            }
                        }
                    }
                    is McpStackEvent.NextTrackObjectIdChanged -> {
                        state.nextTrackObjectId = event.objectId
                    }
                    is McpStackEvent.ParentGroupObjectIdChanged -> {
                        state.parentGroupObjectId = event.objectId
                    }
                    is McpStackEvent.CurrentGroupObjectIdChanged -> {
                        state.currentGroupObjectId = event.objectId
                        // Notify the browsing framework that the player folder has changed contents
                        mediaSource.onBrowseNodeChanged("player_${device.address}_$id")
                    }
                    is McpStackEvent.MediaPlayerIconObjectIdChanged -> {
                        state.mediaPlayerIconObjectId = event.objectId
                        if (state.mediaPlayerIconObjectId != 0L) {
                            enqueueOtsOperation(
                                OtsOperation.Read(id, state.mediaPlayerIconObjectId)
                            )
                        }
                    }
                    is McpStackEvent.ObjectDiscoveryComplete -> {
                        val status = event.status
                        val flatMetadata = event.flatMetadata
                        onOtsOperationComplete(OtsOperation.DiscoverMetadata(id))
                        if (status == OtsTransferStatus.SUCCESS.value && flatMetadata != null) {
                            state.hasCompletedDiscovery = true
                            state.isOtsSupported = true
                            processFlatMetadata(id, flatMetadata)
                        } else if (status == OtsTransferStatus.UNSUPPORTED_FEATURES.value) {
                            state.hasCompletedDiscovery = true
                            state.isOtsSupported = false
                            logd("Object discovery failed: OTS unsupported for player $id")
                            mediaSource.onBrowseNodeChanged("player_${device.address}_$id")
                            mediaSource.onBrowseNodeChanged(rootMediaId)
                        } else {
                            loge("Object discovery failed with status $status")
                        }
                    }
                    is McpStackEvent.ObjectReadResult -> {
                        val objectId = event.objectId
                        val status = event.status
                        val data = event.data
                        onOtsOperationComplete(OtsOperation.Read(id, objectId))
                        if (status == OtsTransferStatus.SUCCESS.value && data != null) {
                            val name = event.name ?: ""
                            val typeUuid = event.typeUuid ?: java.util.UUID(0, 0)
                            val currentSize = event.currentSize
                            val properties = event.properties
                            val objectMetadata =
                                ObjectMetadata(objectId, name, typeUuid, currentSize, properties)
                            processObjectReadResult(id, objectId, objectMetadata, data)
                        } else {
                            loge(
                                "Object read failed for ID 0x${java.lang.Long.toHexString(objectId)} " +
                                    "with status $status"
                            )
                        }
                    }
                    is McpStackEvent.TrackChanged,
                    is McpStackEvent.MediaControlResult -> {}
                }

                if (id == GMCS_ID) {
                    updateMediaSource(state)
                }
            }
        }
    }

    private fun setMostRecentState(newState: Int) {
        if (connectionState != newState) {
            val oldState = connectionState
            connectionState = newState
            logd(
                "Connection state changed: ${BluetoothProfile.getConnectionStateName(oldState)}" +
                    " -> ${BluetoothProfile.getConnectionStateName(newState)}"
            )
            service.connectionStateChanged(device, oldState, newState)
        }
    }

    private fun getLogMessage(message: String): String {
        return "[$device] ${BluetoothProfile.getConnectionStateName(connectionState)}: $message"
    }

    override fun logv(message: String) {
        Log.v(TAG, getLogMessage(message))
    }

    override fun logd(message: String) {
        Log.d(TAG, getLogMessage(message))
    }

    override fun logi(message: String) {
        Log.i(TAG, getLogMessage(message))
    }

    override fun logw(message: String) {
        Log.w(TAG, getLogMessage(message))
    }

    override fun loge(message: String) {
        Log.e(TAG, getLogMessage(message))
    }

    fun dump(sb: StringBuilder) {
        sb.appendLine("  Device: $device")
        sb.appendLine("  Connection State: $connectionState")
        sb.appendLine("  Media Players: ${mediaPlayers.size}")
        for ((id, player) in mediaPlayers) {
            // Player states:
            sb.appendLine("    Player ID: $id")
            sb.appendLine("      Name: ${player.name}")
            sb.appendLine("      State: ${player.state}")
            sb.appendLine("      Playback Speed: ${player.playbackSpeed}")
            sb.appendLine("      Playing Order: ${player.playingOrder}")
            sb.appendLine("      Icon Size: ${player.mediaPlayerIcon?.size ?: 0}")
            sb.appendLine("      Icon URI: ${player.mediaPlayerIconUri}")
            val parentGroupIdHex = java.lang.Long.toHexString(player.parentGroupObjectId)
            sb.appendLine("      Parent Group Object ID: 0x$parentGroupIdHex")
            val currentGroupIdHex = java.lang.Long.toHexString(player.currentGroupObjectId)
            sb.appendLine("      Current Group Object ID: 0x$currentGroupIdHex")

            // Track elements:
            sb.appendLine("      Track Information:")
            sb.appendLine("        Track Title: ${player.trackTitle}")
            sb.appendLine("        Track Artist: ${player.trackArtist}")
            sb.appendLine("        Track Album: ${player.trackAlbum}")
            sb.appendLine("        Track Image URI: ${player.trackImageUri}")
            sb.appendLine("        Track Duration: ${player.trackDuration}")
            sb.appendLine("        Track Position: ${player.trackPosition}")
            sb.appendLine("        Track Number: ${player.trackNumber}")
            sb.appendLine("        Total Number of Tracks: ${player.totalNumberOfTracks}")
            sb.appendLine("        Track Genre: ${player.trackGenre}")
            val trackIdHex = java.lang.Long.toHexString(player.currentTrackObjectId)
            sb.appendLine("        Current Track Object ID: 0x$trackIdHex")
            val nextTrackIdHex = java.lang.Long.toHexString(player.nextTrackObjectId)
            sb.appendLine("        Next Track Object ID: 0x$nextTrackIdHex")
            val segmentsIdHex = java.lang.Long.toHexString(player.currentTrackSegmentsObjectId)
            sb.appendLine("        Current Track Segments Object ID: 0x$segmentsIdHex")
            sb.appendLine("      Metadata Cache Size: ${player.metadataCache.size}")
            for ((objId, meta) in player.metadataCache) {
                val objIdHex = java.lang.Long.toHexString(objId)
                sb.appendLine(
                    "        0x$objIdHex: name=\"${meta.name}\", typeUuid=${meta.typeUuid}, " +
                        "currentSize=${meta.currentSize}, properties=0x${Integer.toHexString(meta.properties)}, " +
                        "artist=\"${meta.artist}\", album=\"${meta.album}\", duration=${meta.duration}, " +
                        "trackNumber=${meta.trackNumber}/${meta.totalNumberOfTracks}, " +
                        "genre=\"${meta.genre}\", imageUri=${meta.imageUri}, " +
                        "hasRichMetadata=${meta.hasRichMetadata}"
                )
            }
        }
    }

    companion object {
        const val MESSAGE_CONNECT = 1
        const val MESSAGE_DISCONNECT = 2
        const val MESSAGE_CONNECTION_STATE_CHANGED = 101
        const val MESSAGE_STACK_EVENT = 102
        const val MESSAGE_CONNECT_TIMEOUT = 201

        private val CONNECT_TIMEOUT = Duration.ofSeconds(30)

        // Metadata serialization sizes (must match C++ SerializeMetadataList)
        private const val SIZE_OBJECT_ID = 8
        private const val SIZE_NAME_LEN = 4
        private const val SIZE_UUID = 16
        private const val SIZE_CURRENT_SIZE = 4
        private const val SIZE_PROPERTIES = 4

        // OTS Group Object parsing constants
        private const val SIZE_OTS_OBJECT_TYPE = 1
        private const val SIZE_OTS_OBJECT_ID = 6
        private const val SIZE_GROUP_ENTRY = SIZE_OTS_OBJECT_TYPE + SIZE_OTS_OBJECT_ID

        // Image Type Signatures
        private val PNG_SIGNATURE =
            byteArrayOf(0x89.toByte(), 0x50.toByte(), 0x4E.toByte(), 0x47.toByte())
        private val JPEG_SIGNATURE = byteArrayOf(0xFF.toByte(), 0xD8.toByte())
        private val GIF_SIGNATURE = byteArrayOf(0x47.toByte(), 0x49.toByte(), 0x46.toByte())

        private fun messageWhatToString(what: Int?): String {
            return when (what) {
                MESSAGE_CONNECT -> "CONNECT"
                MESSAGE_DISCONNECT -> "DISCONNECT"
                MESSAGE_CONNECTION_STATE_CHANGED -> "CONNECTION_STATE_CHANGED"
                MESSAGE_STACK_EVENT -> "STACK_EVENT"
                MESSAGE_CONNECT_TIMEOUT -> "CONNECT_TIMEOUT"
                null -> "null"
                else -> what.toString()
            }
        }
    }

    data class ObjectMetadata(
        val objectId: Long,
        val name: String,
        val typeUuid: java.util.UUID,
        val currentSize: Int,
        val properties: Int,
        var artist: String? = null,
        var album: String? = null,
        var duration: Long = 0L,
        var imageUri: Uri? = null,
        var trackNumber: Long = 0L,
        var totalNumberOfTracks: Long = 0L,
        var genre: String? = null,
        var hasRichMetadata: Boolean = false,
    )

    class McpBrowseTree {
        // Map from Parent Media ID to a list of (Child Object ID, isGroup) pairs
        val browseMap = ConcurrentHashMap<String, MutableList<Pair<Long, Boolean>>>()

        fun putChildren(mediaId: String, children: List<Pair<Long, Boolean>>) {
            browseMap[mediaId] = children.toMutableList()
        }

        fun getChildren(mediaId: String): List<Pair<Long, Boolean>>? {
            return browseMap[mediaId]
        }

        fun findParents(childObjectId: Long): List<String> {
            return browseMap.entries
                .filter { entry -> entry.value.any { it.first == childObjectId } }
                .map { it.key }
        }

        fun clear() {
            browseMap.clear()
        }
    }

    private data class MediaPlayerState(
        // Player states:
        val id: Int,
        var name: String? = null,
        var state: MediaState? = null,
        var playbackSpeed: Int? = null,
        var seekingSpeed: Int? = null,
        var playingOrder: PlayingOrder? = null,
        var supportedPlayingOrders: Int? = null,
        var supportedOpcodes: Int? = null,
        var mediaPlayerIcon: ByteArray? = null,
        var mediaPlayerIconUri: Uri? = null,
        var mediaPlayerIconObjectId: Long = 0L,
        var parentGroupObjectId: Long = 0L,
        var currentGroupObjectId: Long = 0L,

        // Track elements:
        var trackTitle: String? = null,
        var trackArtist: String? = null,
        var trackAlbum: String? = null,
        var trackImageUri: Uri? = null,
        var trackDuration: Int? = null,
        var trackPosition: Int? = null,
        var trackNumber: Long = 0L,
        var totalNumberOfTracks: Long = 0L,
        var trackGenre: String? = null,
        var currentTrackObjectId: Long = 0L,
        var nextTrackObjectId: Long = 0L,
        var currentTrackSegmentsObjectId: Long = 0L,
        val metadataCache: ConcurrentHashMap<Long, ObjectMetadata> = ConcurrentHashMap(),
        var hasCompletedDiscovery: Boolean = false,
        var isOtsSupported: Boolean = true,
    )

    private fun updateMediaSource(state: MediaPlayerState) {
        if (!Flags.mediaAudioServer()) {
            return
        }

        val mediaSourceMetadata =
            MediaSource.Metadata(
                title = state.trackTitle,
                artist = state.trackArtist,
                album = state.trackAlbum,
                trackNumber = state.trackNumber,
                totalNumberOfTracks = state.totalNumberOfTracks,
                genre = state.trackGenre,
                duration = state.trackDuration?.toLong() ?: 0L,
                imageUri = state.trackImageUri,
            )
        if (mediaSourceMetadata != mediaSource.getMetadata()) {
            mediaSource.setMetadata(mediaSourceMetadata)
        }

        val playbackStatus =
            MediaSource.PlaybackStatus(
                state =
                    state.state?.let { mediaStateToPlaybackState(it) }
                        ?: MediaSource.PlaybackState.UNKNOWN,
                playbackPosition = state.trackPosition?.toLong() ?: 0L,
                playbackSpeed = (state.playbackSpeed?.toFloat() ?: 100f) / 100f,
                activeQueueId = -1L,
                availableActions = getAvailableActions(state),
                shuffleMode =
                    state.playingOrder?.let { playingOrderToShuffleMode(it) }
                        ?: MediaSource.ShuffleMode.OFF,
                repeatMode =
                    state.playingOrder?.let { playingOrderToRepeatMode(it) }
                        ?: MediaSource.RepeatMode.OFF,
            )
        if (playbackStatus != mediaSource.getPlaybackStatus()) {
            mediaSource.setPlaybackStatus(playbackStatus)
        }
    }

    private fun mediaStateToPlaybackState(state: MediaState): MediaSource.PlaybackState {
        return when (state) {
            MediaState.INACTIVE -> MediaSource.PlaybackState.STOPPED
            MediaState.PLAYING -> MediaSource.PlaybackState.PLAYING
            MediaState.PAUSED -> MediaSource.PlaybackState.PAUSED
            MediaState.SEEKING -> MediaSource.PlaybackState.FAST_FORWARDING
        }
    }

    private fun getAvailableActions(state: MediaPlayerState): List<MediaSource.PlayerAction> {
        val actions = mutableListOf<MediaSource.PlayerAction>()
        val opcodes = state.supportedOpcodes ?: 0
        if (opcodes and (1 shl McpOpcode.PLAY.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.PLAY)
        if (opcodes and (1 shl McpOpcode.PAUSE.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.PAUSE)
        if (opcodes and (1 shl McpOpcode.FAST_REWIND.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.REWIND)
        if (opcodes and (1 shl McpOpcode.FAST_FORWARD.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.FAST_FORWARD)
        if (opcodes and (1 shl McpOpcode.STOP.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.STOP)
        if (opcodes and (1 shl McpOpcode.NEXT_TRACK.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.NEXT)
        if (opcodes and (1 shl McpOpcode.PREVIOUS_TRACK.supportedOpcodeBit) != 0)
            actions.add(MediaSource.PlayerAction.PREVIOUS)

        val playingOrders = state.supportedPlayingOrders ?: 0
        val repeatMask =
            (1 shl (PlayingOrder.SINGLE_REPEAT.value - 1)) or
                (1 shl (PlayingOrder.IN_ORDER_REPEAT.value - 1)) or
                (1 shl (PlayingOrder.OLDEST_REPEAT.value - 1)) or
                (1 shl (PlayingOrder.NEWEST_REPEAT.value - 1)) or
                (1 shl (PlayingOrder.SHUFFLE_REPEAT.value - 1))
        if (playingOrders and repeatMask != 0) {
            actions.add(MediaSource.PlayerAction.REPEAT)
        }
        val shuffleMask =
            (1 shl (PlayingOrder.SHUFFLE_ONCE.value - 1)) or
                (1 shl (PlayingOrder.SHUFFLE_REPEAT.value - 1))
        if (playingOrders and shuffleMask != 0) {
            actions.add(MediaSource.PlayerAction.SHUFFLE)
        }
        return actions
    }

    private fun playingOrderToShuffleMode(order: PlayingOrder): MediaSource.ShuffleMode {
        return when (order) {
            PlayingOrder.SHUFFLE_ONCE,
            PlayingOrder.SHUFFLE_REPEAT -> MediaSource.ShuffleMode.ALL
            else -> MediaSource.ShuffleMode.OFF
        }
    }

    private fun playingOrderToRepeatMode(order: PlayingOrder): MediaSource.RepeatMode {
        return when (order) {
            PlayingOrder.SINGLE_REPEAT -> MediaSource.RepeatMode.ONE
            PlayingOrder.IN_ORDER_REPEAT,
            PlayingOrder.OLDEST_REPEAT,
            PlayingOrder.NEWEST_REPEAT,
            PlayingOrder.SHUFFLE_REPEAT -> MediaSource.RepeatMode.ALL
            else -> MediaSource.RepeatMode.OFF
        }
    }

    private fun resolvePlayingOrder(
        current: PlayingOrder,
        reqRepeat: MediaSource.RepeatMode?,
        reqShuffle: MediaSource.ShuffleMode?,
    ): PlayingOrder {
        var isRepeatOne = false
        var isRepeatAll = false
        var isShuffle = false

        if (reqRepeat != null) {
            isRepeatOne = (reqRepeat == MediaSource.RepeatMode.ONE)
            isRepeatAll =
                (reqRepeat == MediaSource.RepeatMode.ALL ||
                    reqRepeat == MediaSource.RepeatMode.GROUP)

            isShuffle =
                when (current) {
                    PlayingOrder.SHUFFLE_ONCE,
                    PlayingOrder.SHUFFLE_REPEAT -> true
                    else -> false
                }
        } else if (reqShuffle != null) {
            isShuffle =
                (reqShuffle == MediaSource.ShuffleMode.ALL ||
                    reqShuffle == MediaSource.ShuffleMode.GROUP)

            isRepeatOne = current == PlayingOrder.SINGLE_REPEAT
            isRepeatAll =
                when (current) {
                    PlayingOrder.IN_ORDER_REPEAT,
                    PlayingOrder.OLDEST_REPEAT,
                    PlayingOrder.NEWEST_REPEAT,
                    PlayingOrder.SHUFFLE_REPEAT -> true
                    else -> false
                }
        }

        if (isRepeatOne) return PlayingOrder.SINGLE_REPEAT
        if (isShuffle) {
            return if (isRepeatAll) PlayingOrder.SHUFFLE_REPEAT else PlayingOrder.SHUFFLE_ONCE
        }
        return if (isRepeatAll) PlayingOrder.IN_ORDER_REPEAT else PlayingOrder.IN_ORDER_ONCE
    }

    private inner class McpClientMediaSource :
        MediaSource(device, MediaSource.Protocol.MCP_CLIENT) {
        @RequiresPermission(BLUETOOTH_CONNECT)
        override fun onGetRoot(): BrowseNode? {
            logd("MediaSource: onGetRoot")
            return BrowseNode(
                mediaId = rootMediaId,
                metadata =
                    Metadata(
                        title = device.name ?: device.address,
                        artist = null,
                        album = null,
                        trackNumber = 0,
                        totalNumberOfTracks = 0,
                        genre = null,
                        duration = 0L,
                        imageUri = null,
                    ),
                isPlayable = false,
                isBrowsable = true,
            )
        }

        override fun onBrowseRequest(request: BrowseRequest): BrowseResult {
            var mediaId = request.mediaId
            logd("MediaSource: onBrowseRequest mediaId=$mediaId")

            if (mediaId == rootMediaId) {
                val nodes =
                    mediaPlayers.values.map { player ->
                        MediaSource.BrowseNode(
                            mediaId = "player_${device.address}_${player.id}",
                            metadata =
                                MediaSource.Metadata(
                                    title = player.name ?: "Unknown Player",
                                    artist = null,
                                    album = null,
                                    trackNumber = 0L,
                                    totalNumberOfTracks = 0L,
                                    genre = null,
                                    duration = 0L,
                                    imageUri = player.mediaPlayerIconUri,
                                ),
                            isPlayable = false,
                            isBrowsable = !player.hasCompletedDiscovery || player.isOtsSupported,
                        )
                    }
                return BrowseResult(nodes, BrowseStatus.SUCCESS)
            }

            val player: MediaPlayerState
            val objectId: Long
            val playerPrefix = "player_${device.address}_"
            val groupPrefix = "group_${device.address}_"
            if (mediaId.startsWith(playerPrefix)) {
                val playerIdStr = mediaId.substringAfter(playerPrefix)
                val playerId = playerIdStr.toIntOrNull()
                player =
                    (if (playerId != null) mediaPlayers[playerId] else null)
                        ?: return BrowseResult(null, BrowseStatus.ERROR_MEDIA_ID_INVALID)
                if (player.hasCompletedDiscovery && !player.isOtsSupported) {
                    logd("MediaSource: Player ${player.id} does not support OTS browsing")
                    return BrowseResult(null, BrowseStatus.ERROR_BROWSE_NOT_SUPPORTED)
                }
                objectId = player.currentGroupObjectId
                mediaId = "group_${device.address}_${player.id}_$objectId"
            } else if (mediaId.startsWith(groupPrefix)) {
                val suffix = mediaId.substringAfter(groupPrefix)
                val playerIdStr = suffix.substringBefore("_")
                val objectIdStr = suffix.substringAfter("_")
                val playerId = playerIdStr.toIntOrNull()
                objectId =
                    objectIdStr.toLongOrNull()
                        ?: return BrowseResult(null, BrowseStatus.ERROR_MEDIA_ID_INVALID)
                player =
                    (if (playerId != null) mediaPlayers[playerId] else null)
                        ?: return BrowseResult(null, BrowseStatus.ERROR_MEDIA_ID_INVALID)
            } else {
                return BrowseResult(null, BrowseStatus.ERROR_MEDIA_ID_INVALID)
            }

            val cachedChildren = browseTree.getChildren(mediaId)
            if (cachedChildren != null) {
                logd("MediaSource: returning cached children size=${cachedChildren.size}")
                val nodes = cachedChildren.map { (childId, isGroup) ->
                    val meta = player.metadataCache[childId]
                    MediaSource.BrowseNode(
                        mediaId =
                            if (isGroup) "group_${device.address}_${player.id}_$childId"
                            else "track_${device.address}_${player.id}_$childId",
                        metadata =
                            MediaSource.Metadata(
                                title = meta?.name ?: "Unknown Item",
                                artist = meta?.artist,
                                album = meta?.album,
                                trackNumber = meta?.trackNumber ?: 0L,
                                totalNumberOfTracks = meta?.totalNumberOfTracks ?: 0L,
                                genre = meta?.genre,
                                duration = meta?.duration ?: 0L,
                                imageUri = meta?.imageUri,
                            ),
                        isPlayable = !isGroup,
                        isBrowsable = isGroup,
                    )
                }
                return BrowseResult(nodes, BrowseStatus.SUCCESS)
            }

            if (!player.hasCompletedDiscovery) {
                logw(
                    "MediaSource: Metadata discovery not completed, " +
                        "triggering discoverAllObjectsMetadata first"
                )
                enqueueOtsOperation(OtsOperation.DiscoverMetadata(player.id))
            }

            if (objectId == 0L) {
                if (player.hasCompletedDiscovery && player.isOtsSupported) {
                    logd(
                        "MediaSource: Player ${player.id} supports OTS but has no group object ID; returning empty list"
                    )
                    return BrowseResult(emptyList(), BrowseStatus.SUCCESS)
                }
            } else {
                enqueueOtsOperation(OtsOperation.Read(player.id, objectId))
            }

            return BrowseResult(null, BrowseStatus.DOWNLOAD_PENDING)
        }

        override fun onPrepare() {
            logd("MediaSource: onPrepare; not used")
        }

        override fun onPlay() {
            logd("MediaSource: onPlay")
            nativeInterface.play(device, GMCS_ID)
        }

        override fun onPause() {
            logd("MediaSource: onPause")
            nativeInterface.pause(device, GMCS_ID)
        }

        override fun onSkipToNext() {
            logd("MediaSource: onSkipToNext")
            nativeInterface.nextTrack(device, GMCS_ID)
        }

        override fun onSkipToPrevious() {
            logd("MediaSource: onSkipToPrevious")
            nativeInterface.previousTrack(device, GMCS_ID)
        }

        override fun onSkipToQueueItem(id: Long) {
            logd("MediaSource: onSkipToQueueItem id=$id; not supported")
            // Not supported by McpClientNativeInterface
        }

        override fun onStop() {
            logd("MediaSource: onStop")
            nativeInterface.stop(device, GMCS_ID)
        }

        override fun onFastForward() {
            logd("MediaSource: onFastForward")
            nativeInterface.fastForward(device, GMCS_ID)
        }

        override fun onRewind() {
            logd("MediaSource: onRewind")
            nativeInterface.fastRewind(device, GMCS_ID)
        }

        override fun onPlayFromMediaId(id: String) {
            logd("MediaSource: onPlayFromMediaId id=$id; not supported")
            // Not supported by McpClientNativeInterface
        }

        override fun onSetRepeatMode(mode: MediaSource.RepeatMode) {
            logd("MediaSource: onSetRepeatMode mode=$mode")
            val currentOrder = mediaPlayers[GMCS_ID]?.playingOrder ?: PlayingOrder.IN_ORDER_ONCE
            val newOrder = resolvePlayingOrder(currentOrder, mode, null)
            nativeInterface.setPlayingOrder(device, GMCS_ID, newOrder)
        }

        override fun onSetShuffleMode(mode: MediaSource.ShuffleMode) {
            logd("MediaSource: onSetShuffleMode mode=$mode")
            val currentOrder = mediaPlayers[GMCS_ID]?.playingOrder ?: PlayingOrder.IN_ORDER_ONCE
            val newOrder = resolvePlayingOrder(currentOrder, null, mode)
            nativeInterface.setPlayingOrder(device, GMCS_ID, newOrder)
        }
    }

    private fun processFlatMetadata(mediaControllerId: Int, flatMetadata: ByteArray) {
        val buffer = java.nio.ByteBuffer.wrap(flatMetadata).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val discoveredMetadata = mutableMapOf<Long, ObjectMetadata>()

        val minHeaderSize = SIZE_OBJECT_ID + SIZE_NAME_LEN
        val remainingRecordSize = SIZE_UUID + SIZE_CURRENT_SIZE + SIZE_PROPERTIES

        while (buffer.hasRemaining()) {
            if (buffer.remaining() < minHeaderSize) break
            val objectId = buffer.getLong()
            val nameLen = buffer.getInt()
            if (nameLen < 0 || nameLen > buffer.remaining() - remainingRecordSize) break

            val nameBytes = ByteArray(nameLen)
            buffer.get(nameBytes)
            val name = String(nameBytes, java.nio.charset.StandardCharsets.UTF_8)

            val uuidLeast = buffer.getLong()
            val uuidMost = buffer.getLong()
            val typeUuid = java.util.UUID(uuidMost, uuidLeast)

            val currentSize = buffer.getInt()
            val properties = buffer.getInt()

            discoveredMetadata[objectId] =
                ObjectMetadata(objectId, name, typeUuid, currentSize, properties)
        }

        logd("Discovered ${discoveredMetadata.size} objects metadata")
        mediaPlayers[mediaControllerId]?.let { player ->
            for ((id, metadata) in discoveredMetadata) {
                val existing = player.metadataCache[id]
                // Do not overwrite if we already fetched the rich ID3 tag metadata for this track
                if (existing?.hasRichMetadata != true) {
                    player.metadataCache[id] = metadata
                }
            }
        }
    }

    private fun processObjectReadResult(
        mediaControllerId: Int,
        objectId: Long,
        objectMetadata: ObjectMetadata,
        data: ByteArray,
    ) {
        val player = mediaPlayers[mediaControllerId] ?: return
        val typeUuid = objectMetadata.typeUuid

        if (typeUuid == UUID_TRACK_OBJECT_TYPE) {
            val existing = player.metadataCache[objectId]
            if (existing?.hasRichMetadata == true) {
                logd(
                    "Skipping ID3 parsing for track 0x${java.lang.Long.toHexString(objectId)} as rich metadata is already cached"
                )
                if (objectId == player.currentTrackObjectId) {
                    player.trackTitle = existing.name
                    player.trackArtist = existing.artist
                    player.trackAlbum = existing.album
                    player.trackNumber = existing.trackNumber
                    player.totalNumberOfTracks = existing.totalNumberOfTracks
                    player.trackGenre = existing.genre
                    player.trackDuration = existing.duration.toInt()
                    player.trackImageUri = existing.imageUri
                    updateMediaSource(player)
                }
                return
            }
        }

        player.metadataCache.put(objectId, objectMetadata)

        if (typeUuid == UUID_MEDIA_PLAYER_ICON_OBJECT_TYPE) {
            player.mediaPlayerIcon = data
            player.mediaPlayerIconUri = imageStore.savePlayerIcon(device, mediaControllerId, data)
            mediaSource.onBrowseNodeChanged(rootMediaId)
        } else if (typeUuid == UUID_GROUP_OBJECT_TYPE) {
            parseGroupObject(mediaControllerId, objectId, data)
        } else if (typeUuid == UUID_TRACK_OBJECT_TYPE) {
            parseId3v2TrackObject(mediaControllerId, objectId, data)
        } else {
            loge(
                "Unknown object type UUID $typeUuid or ID 0x${java.lang.Long.toHexString(objectId)}"
            )
        }
    }

    private fun parseGroupObject(mediaControllerId: Int, objectId: Long, data: ByteArray) {
        val buffer = java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val children = mutableListOf<Pair<Long, Boolean>>()

        while (buffer.remaining() >= SIZE_GROUP_ENTRY) {
            val type = buffer.get().toInt() and 0xFF
            var childId = 0L
            for (i in 0 until SIZE_OTS_OBJECT_ID) {
                childId = childId or ((buffer.get().toLong() and 0xFF) shl (i * 8))
            }

            val isGroup = (type == OtsObjectType.GROUP.value)
            children.add(Pair(childId, isGroup))

            // Queue reading ID3 tags for tracks if we haven't already
            val cachedMetadata = mediaPlayers[mediaControllerId]?.metadataCache?.get(childId)
            val hasRichMetadata = cachedMetadata?.hasRichMetadata == true
            if (!isGroup && !hasRichMetadata) {
                enqueueOtsOperation(OtsOperation.Read(mediaControllerId, childId))
            }
        }

        logd("Parsed ${children.size} children for group 0x${java.lang.Long.toHexString(objectId)}")
        val parentMediaId = "group_${device.address}_${mediaControllerId}_$objectId"
        browseTree.putChildren(parentMediaId, children)
        mediaSource.onBrowseNodeChanged(parentMediaId)

        val player = mediaPlayers[mediaControllerId]
        if (player?.currentGroupObjectId == objectId) {
            mediaSource.onBrowseNodeChanged("player_${device.address}_$mediaControllerId")
        }
    }

    private fun startsWithSignature(data: ByteArray, signature: ByteArray): Boolean {
        if (data.size < signature.size) return false
        for (i in signature.indices) {
            if (data[i] != signature[i]) return false
        }
        return true
    }

    private fun getImageExtension(data: ByteArray?): String {
        if (data == null) return "png"
        if (startsWithSignature(data, PNG_SIGNATURE)) return "png"
        if (startsWithSignature(data, JPEG_SIGNATURE)) return "jpg"
        if (startsWithSignature(data, GIF_SIGNATURE)) return "gif"
        return "png"
    }

    private fun parseId3v2TrackObject(mediaControllerId: Int, objectId: Long, data: ByteArray) {
        logd("Parsing Track Object ID3v2 for 0x${java.lang.Long.toHexString(objectId)}")
        val player = mediaPlayers[mediaControllerId] ?: return
        val id3Metadata = Id3Parser.parseId3v2Metadata(data)
        if (id3Metadata == null) {
            logd("No valid ID3v2 tags found for track 0x${java.lang.Long.toHexString(objectId)}")
            val cached = player.metadataCache[objectId]
            if (cached != null) {
                player.metadataCache[objectId] = cached.copy(hasRichMetadata = true)
                if (objectId == player.currentTrackObjectId) {
                    player.trackTitle = cached.name
                }
            }
            return
        }

        var imageUri: Uri? = null
        if (id3Metadata.artBytes != null) {
            val extension = getImageExtension(id3Metadata.artBytes)
            imageUri =
                imageStore.saveTrackArtwork(
                    device,
                    mediaControllerId,
                    objectId,
                    extension,
                    id3Metadata.artBytes,
                )
        }

        val cached = player.metadataCache[objectId]
        if (cached != null) {
            player.metadataCache[objectId] =
                ObjectMetadata(
                    objectId = cached.objectId,
                    name = id3Metadata.title ?: cached.name,
                    typeUuid = cached.typeUuid,
                    currentSize = cached.currentSize,
                    properties = cached.properties,
                    artist = id3Metadata.artist,
                    album = id3Metadata.album,
                    duration = id3Metadata.duration,
                    imageUri = imageUri,
                    trackNumber = id3Metadata.trackNumber,
                    totalNumberOfTracks = id3Metadata.totalNumberOfTracks,
                    genre = id3Metadata.genre,
                    hasRichMetadata = true,
                )
            mediaSource.onBrowseNodeChanged(
                "track_${device.address}_${mediaControllerId}_$objectId"
            )
            // Also notify any parent groups so the UI folder list refreshes
            browseTree.findParents(objectId).forEach { parentId ->
                if (parentId.startsWith("group_${device.address}_${mediaControllerId}_")) {
                    mediaSource.onBrowseNodeChanged(parentId)
                    if (
                        parentId ==
                            "group_${device.address}_${mediaControllerId}_${player.currentGroupObjectId}"
                    ) {
                        mediaSource.onBrowseNodeChanged(
                            "player_${device.address}_$mediaControllerId"
                        )
                    }
                }
            }
        }

        if (objectId == player.currentTrackObjectId) {
            player.trackTitle = id3Metadata.title ?: cached?.name ?: player.trackTitle
            player.trackArtist = id3Metadata.artist
            player.trackAlbum = id3Metadata.album
            player.trackDuration = id3Metadata.duration.toInt()
            player.trackImageUri = imageUri
            player.trackNumber = id3Metadata.trackNumber
            player.totalNumberOfTracks = id3Metadata.totalNumberOfTracks
            player.trackGenre = id3Metadata.genre
            updateMediaSource(player)
        }
    }

    private fun ByteArray.toLongOrNull(): Long? {
        if (this.size != 8 && this.size != 6) return null
        var res = 0L
        for (i in 0 until this.size) {
            res = res or ((this[i].toLong() and 0xFF) shl (i * 8))
        }
        return res
    }
}
