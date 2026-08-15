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

import android.bluetooth.BluetoothProfile
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.media_audio.sink.MediaAudioServer
import com.android.bluetooth.media_audio.sink.MediaSource
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.clearInvocations
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class McpClientStateMachineTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var service: McpClientService
    @Mock private lateinit var nativeInterface: McpClientNativeInterface
    @Mock private lateinit var mediaAudioServer: MediaAudioServer
    @Mock private lateinit var imageStore: McpImageStore

    private lateinit var stateMachine: McpClientStateMachine
    private lateinit var looper: TestLooper

    private val device = TestUtils.getTestDevice(0)

    @Before
    fun setUp() {
        looper = TestLooper()

        val context =
            androidx.test.platform.app.InstrumentationRegistry.getInstrumentation()
                .getTargetContext()
        doReturn(context.cacheDir).whenever(service).cacheDir
        doReturn(context.packageName).whenever(service).packageName
        doReturn(context.packageManager).whenever(service).packageManager
        doReturn(context.applicationContext).whenever(service).applicationContext

        // Default: Service allows connections
        doReturn(true).whenever(service).okToConnect(any())

        stateMachine =
            McpClientStateMachine(
                service,
                device,
                nativeInterface,
                mediaAudioServer,
                looper.looper,
                imageStore = imageStore,
            )
        looper.dispatchAll() // Enter Initial State
    }

    @After
    fun tearDown() {
        stateMachine.doQuit()
        stateMachine.cleanup()
    }

    @Test
    fun initialState_isDisconnected() {
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun outgoingConnect_transitionsToConnecting() {
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_CONNECT)

        verify(nativeInterface).connect(device)
        verify(imageStore).removeImagesForDevice(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)
    }

    @Test
    fun outgoingConnect_whenTimeOut_isDisconnected() {
        // 1. Start connecting
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_CONNECT)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)

        // 2. Simulate Timeout (30s)
        looper.moveTimeForward(30_001) // 30s + 1ms
        looper.dispatchAll()

        // 3. Should trigger disconnect and return to Disconnected state
        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun outgoingConnect_whenDisconnectRequest_isDisconnected() {
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_CONNECT)

        // User cancels connection before it completes
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT)

        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun incomingConnect_whenOkToConnect_isConnected() {
        // Native stack reports connecting -> connected
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTING,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)

        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
    }

    @Test
    fun incomingConnect_whenNotOkToConnect_disconnects() {
        // Service forbids connection
        doReturn(false).whenever(service).okToConnect(any())

        // Native stack reports connecting
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTING,
        )

        // Should reject and disconnect
        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun incomingConnected_whenOkToConnect_isConnected() {
        // Native stack reports connected
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )

        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
    }

    @Test
    fun incomingConnected_whenNotOkToConnect_disconnects() {
        // Service forbids connection
        doReturn(false).whenever(service).okToConnect(any())

        // Native stack reports connected
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )

        // Should reject and disconnect
        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun connect_whenConnected_doNothing() {
        transitionToConnected()

        // Sending Connect while already connected should be ignored
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_CONNECT)

        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
        // Verify we didn't call native connect again
        verify(nativeInterface, never()).connect(device)
    }

    @Test
    fun disconnect_whenConnected_transitionsToDisconnecting() {
        transitionToConnected()

        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT)

        verify(nativeInterface).disconnect(device)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)
    }

    @Test
    fun remoteDisconnect_whenConnected_isDisconnected() {
        transitionToConnected()

        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        verify(nativeInterface, never()).disconnect(device)
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun disconnect_whenDisconnecting_doNothing() {
        transitionToConnected()
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT) // Enter Disconnecting
        clearInvocations(nativeInterface)

        // Send another disconnect
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT)

        // Should not call native disconnect again
        verify(nativeInterface, never()).disconnect(device)
    }

    @Test
    fun outgoingConnect_whenDisconnecting_isDeferred() {
        // 1. Move to Disconnecting state
        transitionToConnected()
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // 2. User tries to Connect immediately (before disconnect finishes)
        // This message should be DEFERRED
        stateMachine.sendMessage(McpClientStateMachine.MESSAGE_CONNECT)
        looper.dispatchAll()

        // Ensure we haven't tried to connect yet (still disconnecting)
        verify(nativeInterface, never()).connect(device)

        // 3. Finish the Disconnection (Native callback)
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        // 4. Now the deferred CONNECT message should be processed automatically
        // State should transition: Disconnected -> Connecting
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTING)
        verify(nativeInterface).connect(device)
    }

    @Test
    fun timeout_whenDisconnecting_forceDisconnected() {
        transitionToConnected()
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT)
        assertThat(stateMachine.getConnectionState())
            .isEqualTo(BluetoothProfile.STATE_DISCONNECTING)

        // Simulate Timeout waiting for native disconnect callback
        looper.moveTimeForward(30_001)
        looper.dispatchAll()

        // Should be forced to Disconnected
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_DISCONNECTED)
    }

    @Test
    fun dump_outputsExpectedMetadata() {
        transitionToConnected()

        // Send events to populate media player details
        val titleEvent = McpStackEvent.TrackTitleChanged(device, GMCS_ID, "Test Track Title")
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, titleEvent)

        val durationEvent = McpStackEvent.TrackDurationChanged(device, GMCS_ID, 240000)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, durationEvent)

        // Populate object discovery to add some item in metadata cache
        val trackObjectId = 0x1234567890abL
        val typeUuid = java.util.UUID.fromString("00002BAB-0000-1000-8000-00805F9B34FB")
        val metaBytes = serializeMetadata(trackObjectId, "Cached Song", typeUuid, 1000, 0x01)
        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                metaBytes,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        val sb = StringBuilder()
        stateMachine.dump(sb)
        val dumpStr = sb.toString()

        assertThat(dumpStr).contains("Device: $device")
        assertThat(dumpStr).contains("Player ID: $GMCS_ID")
        assertThat(dumpStr).contains("Track Title: Test Track Title")
        assertThat(dumpStr).contains("Track Duration: 240000")
        assertThat(dumpStr).contains("Total Number of Tracks: 0")
        assertThat(dumpStr).contains("Metadata Cache Size: 1")
        assertThat(dumpStr).contains("Cached Song")
    }

    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    @Test
    fun transitionToConnected_registersMediaSource() {
        transitionToConnected()

        verify(mediaAudioServer).registerMediaSource(any())
    }

    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    @Test
    fun transitionToDisconnected_unregistersMediaSource() {
        transitionToConnected()

        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_DISCONNECT)
        // Move to Disconnecting...
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_DISCONNECTED,
        )

        verify(mediaAudioServer).unregisterMediaSource(any())
    }

    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    @Test
    fun mediaSource_callbacks_triggerNativeInterface() {
        transitionToConnected()

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        registeredSource.onPlay()
        verify(nativeInterface).play(device, GMCS_ID)

        registeredSource.onPause()
        verify(nativeInterface).pause(device, GMCS_ID)

        registeredSource.onSkipToNext()
        verify(nativeInterface).nextTrack(device, GMCS_ID)

        registeredSource.onSkipToPrevious()
        verify(nativeInterface).previousTrack(device, GMCS_ID)

        registeredSource.onFastForward()
        verify(nativeInterface).fastForward(device, GMCS_ID)

        registeredSource.onRewind()
        verify(nativeInterface).fastRewind(device, GMCS_ID)

        registeredSource.onStop()
        verify(nativeInterface).stop(device, GMCS_ID)

        registeredSource.onSetRepeatMode(MediaSource.RepeatMode.ONE)
        // Default PlayingOrder is IN_ORDER_ONCE. resolvePlayingOrder(IN_ORDER_ONCE, ONE, null) ->
        // SINGLE_REPEAT
        verify(nativeInterface)
            .setPlayingOrder(eq(device), eq(GMCS_ID), eq(PlayingOrder.SINGLE_REPEAT))

        registeredSource.onSetShuffleMode(MediaSource.ShuffleMode.ALL)
        // Default IN_ORDER_ONCE. resolvePlayingOrder(IN_ORDER_ONCE, null, ALL) -> SHUFFLE_ONCE
        verify(nativeInterface)
            .setPlayingOrder(eq(device), eq(GMCS_ID), eq(PlayingOrder.SHUFFLE_ONCE))
    }

    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    @Test
    fun stackEvent_updatesMediaSource_Metadata_and_PlaybackStatus() {
        transitionToConnected()

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        // 1. Update Title
        val titleEvent = McpStackEvent.TrackTitleChanged(device, GMCS_ID, "New Title")
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, titleEvent)
        assertThat(registeredSource.getMetadata()?.title).isEqualTo("New Title")

        // 2. Update Duration
        val durationEvent = McpStackEvent.TrackDurationChanged(device, GMCS_ID, 60000)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, durationEvent)
        assertThat(registeredSource.getMetadata()?.duration).isEqualTo(60000L)

        // 3. Update State (Playing)
        val stateEvent = McpStackEvent.MediaStateChanged(device, GMCS_ID, MediaState.PLAYING.value)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, stateEvent)
        assertThat(registeredSource.getPlaybackStatus()?.state)
            .isEqualTo(MediaSource.PlaybackState.PLAYING)

        // 4. Update Position
        val posEvent = McpStackEvent.TrackPositionChanged(device, GMCS_ID, 5000)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, posEvent)
        assertThat(registeredSource.getPlaybackStatus()?.playbackPosition).isEqualTo(5000L)

        // 5. Update Playback Speed
        val speedEvent = McpStackEvent.PlaybackSpeedChanged(device, GMCS_ID, 150)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, speedEvent)
        assertThat(registeredSource.getPlaybackStatus()?.playbackSpeed).isEqualTo(1.5f)

        // 6. Update Supported Opcodes -> PlayerActions
        val opcodeEvent =
            McpStackEvent.OpcodesSupportedChanged(
                device,
                GMCS_ID,
                (1 shl McpOpcode.PLAY.supportedOpcodeBit) or
                    (1 shl McpOpcode.PAUSE.supportedOpcodeBit) or
                    (1 shl McpOpcode.STOP.supportedOpcodeBit),
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, opcodeEvent)
        val actions = registeredSource.getPlaybackStatus()?.availableActions
        assertThat(actions).contains(MediaSource.PlayerAction.PLAY)
        assertThat(actions).contains(MediaSource.PlayerAction.PAUSE)
        assertThat(actions).contains(MediaSource.PlayerAction.STOP)
        assertThat(actions).doesNotContain(MediaSource.PlayerAction.NEXT)

        // 7. Update Playing Order -> Shuffle/Repeat Mode
        val orderEvent =
            McpStackEvent.PlayingOrderChanged(device, GMCS_ID, PlayingOrder.SHUFFLE_REPEAT.value)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, orderEvent)
        assertThat(registeredSource.getPlaybackStatus()?.shuffleMode)
            .isEqualTo(MediaSource.ShuffleMode.ALL)
        assertThat(registeredSource.getPlaybackStatus()?.repeatMode)
            .isEqualTo(MediaSource.RepeatMode.ALL)
    }

    @Test
    fun stackEvent_mediaPlayerIconObjectIdChanged_isStoredInStateAndTriggersRead() {
        transitionToConnected()

        val iconObjectId = 0x1234567890abL
        val event = McpStackEvent.MediaPlayerIconObjectIdChanged(device, GMCS_ID, iconObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, event)

        verify(nativeInterface).readObject(device, GMCS_ID, iconObjectId)
    }

    @Test
    fun stackEvent_currentTrackObjectIdChanged_isStoredInStateAndTriggersRead() {
        transitionToConnected()

        val trackObjectId = 0x1234567890abL
        val event = McpStackEvent.CurrentTrackObjectIdChanged(device, GMCS_ID, trackObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, event)

        verify(nativeInterface).readObject(device, GMCS_ID, trackObjectId)
    }

    @Test
    fun stackEvent_nextTrackObjectIdChanged_isStoredInStateAndDoesNotTriggerRead() {
        transitionToConnected()

        val trackObjectId = 0x1234567890acL
        val event = McpStackEvent.NextTrackObjectIdChanged(device, GMCS_ID, trackObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, event)

        verify(nativeInterface, never()).readObject(device, GMCS_ID, trackObjectId)
    }

    @Test
    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    fun stackEvent_mediaPlayerIconReadResult_savesFileAndMetadataImageUriIsLeftNull() {
        transitionToConnected()

        val mediaSourceCaptor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(mediaSourceCaptor.capture())
        val capturedMediaSource = mediaSourceCaptor.firstValue

        val iconObjectId = 0x1234567890abL
        val iconObjectIdEvent =
            McpStackEvent.MediaPlayerIconObjectIdChanged(device, GMCS_ID, iconObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, iconObjectIdEvent)

        val iconBytes = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val readEvent =
            McpStackEvent.ObjectReadResult(
                device = device,
                mediaControllerId = GMCS_ID,
                status = OtsTransferStatus.SUCCESS.value,
                objectId = iconObjectId,
                name = null,
                typeUuid = UUID_MEDIA_PLAYER_ICON_OBJECT_TYPE,
                currentSize = iconBytes.size,
                properties = 0,
                data = iconBytes,
            )

        val testUri = android.net.Uri.parse("content://test/player_icon")
        doReturn(testUri).whenever(imageStore).savePlayerIcon(any(), any(), any())

        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, readEvent)

        assertThat(stateMachine.getMediaPlayerIcon(GMCS_ID)).isEqualTo(iconBytes)

        val metadata = requireNotNull(capturedMediaSource.getMetadata())
        assertThat(metadata.imageUri).isNull()
        verify(imageStore).savePlayerIcon(eq(device), eq(GMCS_ID), eq(iconBytes))
    }

    @Test
    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    fun stackEvent_objectDiscoveryComplete_populatesMetadataCache() {
        transitionToConnected()

        val trackObjectId = 0x1234567890abL
        val typeUuid =
            java.util.UUID.fromString(
                "00002BAB-0000-1000-8000-00805F9B34FB"
            ) // UUID_TRACK_OBJECT_TYPE
        val metaBytes = serializeMetadata(trackObjectId, "Song Name", typeUuid, 1000, 0x01)

        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                metaBytes,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        // Set currentTrackObjectId and trigger a read, which will update the media source.
        val currentTrackEvent =
            McpStackEvent.CurrentTrackObjectIdChanged(device, GMCS_ID, trackObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, currentTrackEvent)

        // Now, read the object with the ID3v2 tag.
        val id3Bytes =
            serializeId3v2Tag(
                mapOf(
                    "TIT2" to "Real Title",
                    "TPE1" to "Real Artist",
                    "TALB" to "Real Album",
                    "TLEN" to "180000",
                    "TRCK" to "4/12",
                    "TCON" to "Rock",
                )
            )

        val readEvent =
            McpStackEvent.ObjectReadResult(
                device = device,
                mediaControllerId = GMCS_ID,
                status = OtsTransferStatus.SUCCESS.value,
                objectId = trackObjectId,
                name = null,
                typeUuid = UUID_TRACK_OBJECT_TYPE,
                currentSize = id3Bytes.size,
                properties = 0,
                data = id3Bytes,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, readEvent)

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        assertThat(registeredSource.getMetadata()?.title).isEqualTo("Real Title")
        assertThat(registeredSource.getMetadata()?.artist).isEqualTo("Real Artist")
        assertThat(registeredSource.getMetadata()?.album).isEqualTo("Real Album")
        assertThat(registeredSource.getMetadata()?.duration).isEqualTo(180000L)
        assertThat(registeredSource.getMetadata()?.trackNumber).isEqualTo(4L)
        assertThat(registeredSource.getMetadata()?.totalNumberOfTracks).isEqualTo(12L)
        assertThat(registeredSource.getMetadata()?.genre).isEqualTo("Rock")
    }

    @Test
    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    fun stackEvent_objectDiscoveryComplete_preservesRichMetadata() {
        transitionToConnected()

        val trackObjectId = 0x9999L
        // 1. Set this track as current. This matches reality: the stack tells us the current track
        // ID first.
        val currentTrackEvent =
            McpStackEvent.CurrentTrackObjectIdChanged(device, GMCS_ID, trackObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, currentTrackEvent)

        // 2. The Read operation completes, providing rich ID3 metadata.
        val id3Bytes = serializeId3v2Tag(mapOf("TIT2" to "Rich Title", "TPE1" to "Rich Artist"))

        val readEvent =
            McpStackEvent.ObjectReadResult(
                device = device,
                mediaControllerId = GMCS_ID,
                status = OtsTransferStatus.SUCCESS.value,
                objectId = trackObjectId,
                name = null,
                typeUuid = UUID_TRACK_OBJECT_TYPE,
                currentSize = id3Bytes.size,
                properties = 0,
                data = id3Bytes,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, readEvent)

        // 3. Later, discovery completes providing flat metadata for the SAME object
        val metaBytes =
            serializeMetadata(trackObjectId, "Flat Title", UUID_TRACK_OBJECT_TYPE, 1000, 0x01)

        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                metaBytes,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        assertThat(registeredSource.getMetadata()?.title).isEqualTo("Rich Title")
        assertThat(registeredSource.getMetadata()?.artist).isEqualTo("Rich Artist")
    }

    @Test
    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    fun stackEvent_objectReadResult_parsesApicTrackArt() {
        transitionToConnected()

        val trackObjectId = 0x1234567890abL
        val typeUuid = java.util.UUID.fromString("00002BAB-0000-1000-8000-00805F9B34FB")
        val metaBytes = serializeMetadata(trackObjectId, "Song Name", typeUuid, 1000, 0x01)

        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                metaBytes,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        val currentTrackEvent =
            McpStackEvent.CurrentTrackObjectIdChanged(device, GMCS_ID, trackObjectId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, currentTrackEvent)

        // APIC payload: encoding=0, mime="image/png\0", type=0x03 (Front Cover), desc="\0",
        // data=1,2,3
        val apicPayload =
            byteArrayOf(
                0,
                'i'.code.toByte(),
                'm'.code.toByte(),
                'a'.code.toByte(),
                'g'.code.toByte(),
                'e'.code.toByte(),
                '/'.code.toByte(),
                'p'.code.toByte(),
                'n'.code.toByte(),
                'g'.code.toByte(),
                0,
                0x03,
                0,
                1,
                2,
                3,
            )

        val id3Bytes = serializeId3v2Tag(mapOf("TIT2" to "Art Title"), apicPayload)

        val readEvent =
            McpStackEvent.ObjectReadResult(
                device = device,
                mediaControllerId = GMCS_ID,
                status = OtsTransferStatus.SUCCESS.value,
                objectId = trackObjectId,
                name = null,
                typeUuid = UUID_TRACK_OBJECT_TYPE,
                currentSize = id3Bytes.size,
                properties = 0,
                data = id3Bytes,
            )

        val testUri = android.net.Uri.parse("content://test/track_art")
        doReturn(testUri).whenever(imageStore).saveTrackArtwork(any(), any(), any(), any(), any())

        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, readEvent)

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        assertThat(registeredSource.getMetadata()?.title).isEqualTo("Art Title")
        assertThat(registeredSource.getMetadata()?.imageUri).isEqualTo(testUri)
        verify(imageStore)
            .saveTrackArtwork(
                eq(device),
                eq(GMCS_ID),
                eq(trackObjectId),
                eq("png"),
                eq(byteArrayOf(1, 2, 3)),
            )
    }

    @Test
    fun stackEvent_objectReadResult_parsesGroupObject() {
        transitionToConnected()

        // 1. Populate metadata cache for child folder and child track
        val childFolderId = 0x111111111111L
        val childTrackId = 0x222222222222L

        val folderUuid =
            java.util.UUID.fromString(
                "00002BAC-0000-1000-8000-00805F9B34FB"
            ) // UUID_GROUP_OBJECT_TYPE
        val trackUuid =
            java.util.UUID.fromString(
                "00002BAB-0000-1000-8000-00805F9B34FB"
            ) // UUID_TRACK_OBJECT_TYPE

        val folderMeta = serializeMetadata(childFolderId, "Sub Folder", folderUuid, 0, 0)
        val trackMeta = serializeMetadata(childTrackId, "Sub Song", trackUuid, 5000, 0x01)

        val discoveryEvent1 =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                folderMeta,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent1)

        val discoveryEvent2 =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                trackMeta,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent2)

        // 2. Read the parent group object
        val parentGroupId = 0x999999999999L

        // Set the player's current group object ID to parentGroupId so it matches the group
        // fallback
        val groupEvent = McpStackEvent.CurrentGroupObjectIdChanged(device, GMCS_ID, parentGroupId)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, groupEvent)

        // Children list: Pair(type, ID) -> type 1 = GROUP, type 0 = TRACK
        val groupData = serializeGroupObject(listOf(Pair(1, childFolderId), Pair(0, childTrackId)))

        val readEvent =
            McpStackEvent.ObjectReadResult(
                device = device,
                mediaControllerId = GMCS_ID,
                status = OtsTransferStatus.SUCCESS.value,
                objectId = parentGroupId,
                name = null,
                typeUuid = UUID_GROUP_OBJECT_TYPE,
                currentSize = groupData.size,
                properties = 0,
                data = groupData,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, readEvent)

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        // Trigger onBrowseRequest on the media source to fetch the children of the group
        val browseRequest =
            MediaSource.BrowseRequest(mediaId = "group_${device.address}_${GMCS_ID}_$parentGroupId")
        val browseResult = registeredSource.onBrowseRequest(browseRequest)

        assertThat(browseResult.status).isEqualTo(MediaSource.BrowseStatus.SUCCESS)
        val results = requireNotNull(browseResult.results)
        assertThat(results).hasSize(2)

        val node1 = results[0]
        assertThat(node1.mediaId).isEqualTo("group_${device.address}_${GMCS_ID}_$childFolderId")
        assertThat(node1.isBrowsable).isTrue()
        assertThat(node1.isPlayable).isFalse()
        assertThat(node1.metadata?.title).isEqualTo("Sub Folder")

        val node2 = results[1]
        assertThat(node2.mediaId).isEqualTo("track_${device.address}_${GMCS_ID}_$childTrackId")
        assertThat(node2.isBrowsable).isFalse()
        assertThat(node2.isPlayable).isTrue()
        assertThat(node2.metadata?.title).isEqualTo("Sub Song")

        // Verify that parsing the group triggered a read operation for the child track
        verify(nativeInterface).readObject(device, GMCS_ID, childTrackId)
    }

    @Test
    fun otsOperations_areSerializedAndQueued() {
        transitionToConnected()

        val trackObjectId1 = 0x1111L
        val trackObjectId2 = 0x2222L

        // 1. Send first track change event. It should run immediately.
        val event1 = McpStackEvent.CurrentTrackObjectIdChanged(device, GMCS_ID, trackObjectId1)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, event1)

        verify(nativeInterface).readObject(device, GMCS_ID, trackObjectId1)
        verify(nativeInterface, never()).readObject(device, GMCS_ID, trackObjectId2)

        // 2. Send second track change event. It should be queued, not executed.
        val event2 = McpStackEvent.CurrentTrackObjectIdChanged(device, GMCS_ID, trackObjectId2)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, event2)

        // Verify still not called for track 2
        verify(nativeInterface, never()).readObject(device, GMCS_ID, trackObjectId2)

        // 3. Complete first read. It should trigger the queued second read.
        val readResultEvent1 =
            McpStackEvent.ObjectReadResult(
                device = device,
                mediaControllerId = GMCS_ID,
                status = OtsTransferStatus.SUCCESS.value,
                objectId = trackObjectId1,
                name = null,
                typeUuid = UUID_TRACK_OBJECT_TYPE,
                currentSize = 0,
                properties = 0,
                data = byteArrayOf(),
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, readResultEvent1)

        verify(nativeInterface).readObject(device, GMCS_ID, trackObjectId2)
    }

    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    @Test
    fun onBrowseRequest_whenCacheEmpty_triggersDiscoveryThenRead() {
        transitionToConnected()

        // Initialize the player state in the map so player is not null
        val playerEvent = McpStackEvent.MediaPlayerNameChanged(device, GMCS_ID, "Test Player")
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, playerEvent)

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        val parentGroupId = 0x9999L

        // 1. Trigger browse request. Since cache is empty, it should trigger discovery, not read.
        val browseRequest =
            MediaSource.BrowseRequest(mediaId = "group_${device.address}_${GMCS_ID}_$parentGroupId")
        val browseResult = registeredSource.onBrowseRequest(browseRequest)

        assertThat(browseResult.status).isEqualTo(MediaSource.BrowseStatus.DOWNLOAD_PENDING)
        verify(nativeInterface).discoverAllObjectsMetadata(device, GMCS_ID)
        verify(nativeInterface, never()).readObject(device, GMCS_ID, parentGroupId)

        // 2. Complete discovery. It should trigger the queued group read.
        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                byteArrayOf(),
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        verify(nativeInterface).readObject(device, GMCS_ID, parentGroupId)
    }

    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    @Test
    fun onGetRoot_returnsStaticRootAndPlayerNodeMapsToCurrentGroup() {
        transitionToConnected()

        // Set current group object id to 0x5555L
        val currentGroupEvent = McpStackEvent.CurrentGroupObjectIdChanged(device, GMCS_ID, 0x5555L)
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, currentGroupEvent)

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        // 1. Verify onGetRoot returns static root ID with device name or address as title
        val rootNode = requireNotNull(registeredSource.onGetRoot())
        assertThat(rootNode.mediaId).startsWith("root_${device.address}")
        assertThat(rootNode.metadata?.title).isEqualTo(device.name ?: device.address)

        // 2. Trigger browse request for the static root (should return player node)
        val rootBrowseRequest = MediaSource.BrowseRequest(mediaId = rootNode.mediaId)
        val rootBrowseResult = registeredSource.onBrowseRequest(rootBrowseRequest)
        assertThat(rootBrowseResult.status).isEqualTo(MediaSource.BrowseStatus.SUCCESS)
        val results = requireNotNull(rootBrowseResult.results)
        assertThat(results).hasSize(1)
        val playerNode = results[0]
        assertThat(playerNode.mediaId).isEqualTo("player_${device.address}_$GMCS_ID")

        // 3. Trigger browse request for the player node (should map to current group 0x5555L)
        val playerBrowseRequest = MediaSource.BrowseRequest(mediaId = playerNode.mediaId)
        val playerBrowseResult = registeredSource.onBrowseRequest(playerBrowseRequest)

        // It should queue discovery first if cache is empty
        assertThat(playerBrowseResult.status).isEqualTo(MediaSource.BrowseStatus.DOWNLOAD_PENDING)
        verify(nativeInterface).discoverAllObjectsMetadata(device, GMCS_ID)

        // Simulate discovery complete
        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                byteArrayOf(),
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        // It should then trigger read for current group 0x5555L
        verify(nativeInterface).readObject(device, GMCS_ID, 0x5555L)
    }

    @Test
    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    fun onBrowseRequest_whenOtsUnsupported_returnsErrorBrowseNotSupportedAndMakesPlayerUnbrowsable() {
        transitionToConnected()

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        // Simulate discovery complete with UNSUPPORTED_FEATURES (no OTS)
        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.UNSUPPORTED_FEATURES.value,
                null,
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        // 1. Browsing player node should return ERROR_BROWSE_NOT_SUPPORTED
        val playerBrowseRequest =
            MediaSource.BrowseRequest(mediaId = "player_${device.address}_$GMCS_ID")
        val playerBrowseResult = registeredSource.onBrowseRequest(playerBrowseRequest)
        assertThat(playerBrowseResult.status)
            .isEqualTo(MediaSource.BrowseStatus.ERROR_BROWSE_NOT_SUPPORTED)

        // 2. Browsing root node should return player node with isBrowsable = false
        val rootNode = requireNotNull(registeredSource.onGetRoot())
        val rootBrowseResult =
            registeredSource.onBrowseRequest(MediaSource.BrowseRequest(mediaId = rootNode.mediaId))
        assertThat(rootBrowseResult.status).isEqualTo(MediaSource.BrowseStatus.SUCCESS)
        val results = requireNotNull(rootBrowseResult.results)
        assertThat(results).hasSize(1)
        val playerNode = results[0]
        assertThat(playerNode.isBrowsable).isFalse()
    }

    @Test
    @EnableFlags(Flags.FLAG_MEDIA_AUDIO_SERVER)
    fun onBrowseRequest_whenDiscoveryCompleteAndNoGroup_returnsEmptyList() {
        transitionToConnected()

        val captor = argumentCaptor<MediaSource>()
        verify(mediaAudioServer).registerMediaSource(captor.capture())
        val registeredSource = captor.firstValue

        // Simulate discovery complete with SUCCESS (OTS supported, but group ID is still 0L)
        val discoveryEvent =
            McpStackEvent.ObjectDiscoveryComplete(
                device,
                GMCS_ID,
                OtsTransferStatus.SUCCESS.value,
                byteArrayOf(),
            )
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_STACK_EVENT, discoveryEvent)

        // Browsing player node should return SUCCESS with empty list instead of DOWNLOAD_PENDING
        val playerBrowseRequest =
            MediaSource.BrowseRequest(mediaId = "player_${device.address}_$GMCS_ID")
        val playerBrowseResult = registeredSource.onBrowseRequest(playerBrowseRequest)
        assertThat(playerBrowseResult.status).isEqualTo(MediaSource.BrowseStatus.SUCCESS)
        assertThat(playerBrowseResult.results).isEmpty()
    }

    private fun serializeMetadata(
        objectId: Long,
        name: String,
        typeUuid: java.util.UUID,
        currentSize: Int,
        properties: Int,
    ): ByteArray {
        val nameBytes = name.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
        val size = 8 + 4 + nameBytes.size + 16 + 4 + 4
        val buffer = java.nio.ByteBuffer.allocate(size).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        buffer.putLong(objectId)
        buffer.putInt(nameBytes.size)
        buffer.put(nameBytes)
        buffer.putLong(typeUuid.leastSignificantBits)
        buffer.putLong(typeUuid.mostSignificantBits)
        buffer.putInt(currentSize)
        buffer.putInt(properties)
        return buffer.array()
    }

    private fun serializeId3v2Tag(
        frames: Map<String, String>,
        apicData: ByteArray? = null,
    ): ByteArray {
        val frameBytesList = mutableListOf<ByteArray>()
        var totalFrameSize = 0
        for ((frameId, value) in frames) {
            val valueBytes = value.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
            val frameData = ByteArray(1 + valueBytes.size)
            frameData[0] = 3 // UTF-8 encoding
            System.arraycopy(valueBytes, 0, frameData, 1, valueBytes.size)

            val frameHeader = java.nio.ByteBuffer.allocate(10).order(java.nio.ByteOrder.BIG_ENDIAN)
            frameHeader.put(frameId.toByteArray(java.nio.charset.StandardCharsets.US_ASCII))

            // Version 4 frame sizes are synchsafe
            val size = frameData.size
            val fb1 = (size shr 21) and 0x7F
            val fb2 = (size shr 14) and 0x7F
            val fb3 = (size shr 7) and 0x7F
            val fb4 = size and 0x7F
            frameHeader.put(fb1.toByte())
            frameHeader.put(fb2.toByte())
            frameHeader.put(fb3.toByte())
            frameHeader.put(fb4.toByte())

            frameHeader.putShort(0) // Flags

            frameBytesList.add(frameHeader.array() + frameData)
            totalFrameSize += 10 + frameData.size
        }

        if (apicData != null) {
            val frameHeader = java.nio.ByteBuffer.allocate(10).order(java.nio.ByteOrder.BIG_ENDIAN)
            frameHeader.put("APIC".toByteArray(java.nio.charset.StandardCharsets.US_ASCII))
            val size = apicData.size
            frameHeader.put(((size shr 21) and 0x7F).toByte())
            frameHeader.put(((size shr 14) and 0x7F).toByte())
            frameHeader.put(((size shr 7) and 0x7F).toByte())
            frameHeader.put((size and 0x7F).toByte())
            frameHeader.putShort(0)
            frameBytesList.add(frameHeader.array() + apicData)
            totalFrameSize += 10 + apicData.size
        }

        val header = java.nio.ByteBuffer.allocate(10).order(java.nio.ByteOrder.BIG_ENDIAN)
        header.put("ID3".toByteArray(java.nio.charset.StandardCharsets.US_ASCII))
        header.put(0x04) // version 4
        header.put(0x00) // revision
        header.put(0x00) // flags
        // Synchsafe integer conversion of totalFrameSize
        val b1 = (totalFrameSize shr 21) and 0x7F
        val b2 = (totalFrameSize shr 14) and 0x7F
        val b3 = (totalFrameSize shr 7) and 0x7F
        val b4 = totalFrameSize and 0x7F
        header.put(b1.toByte())
        header.put(b2.toByte())
        header.put(b3.toByte())
        header.put(b4.toByte())

        var result = header.array()
        for (fb in frameBytesList) {
            result += fb
        }
        return result
    }

    private fun serializeGroupObject(children: List<Pair<Int, Long>>): ByteArray {
        val buffer =
            java.nio.ByteBuffer.allocate(children.size * 7).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        for ((type, childId) in children) {
            buffer.put(type.toByte())
            for (i in 0 until 6) {
                buffer.put(((childId shr (i * 8)) and 0xFF).toByte())
            }
        }
        return buffer.array()
    }

    private fun transitionToConnected() {
        sendAndDispatchMessage(McpClientStateMachine.MESSAGE_CONNECT)
        sendAndDispatchMessage(
            McpClientStateMachine.MESSAGE_CONNECTION_STATE_CHANGED,
            BluetoothProfile.STATE_CONNECTED,
        )
        assertThat(stateMachine.getConnectionState()).isEqualTo(BluetoothProfile.STATE_CONNECTED)
        clearInvocations(nativeInterface) // Reset mocks for clean state
        // NOTE: We do NOT clear mediaAudioServer here, as registration verification depends on it
    }

    private fun sendAndDispatchMessage(what: Int) {
        stateMachine.sendMessage(what)
        looper.dispatchAll()
    }

    private fun sendAndDispatchMessage(what: Int, arg1: Int) {
        stateMachine.sendMessage(what, arg1)
        looper.dispatchAll()
    }

    private fun sendAndDispatchMessage(what: Int, obj: Any) {
        stateMachine.sendMessage(what, obj)
        looper.dispatchAll()
    }
}
