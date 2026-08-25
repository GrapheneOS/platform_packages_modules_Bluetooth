/*
 * Copyright (C) 2022 The Android Open Source Project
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

package com.android.pandora

import android.content.Context
import android.content.Intent
import android.media.*
import android.support.v4.media.session.PlaybackStateCompat.REPEAT_MODE_ALL
import android.support.v4.media.session.PlaybackStateCompat.REPEAT_MODE_GROUP
import android.support.v4.media.session.PlaybackStateCompat.REPEAT_MODE_NONE
import android.support.v4.media.session.PlaybackStateCompat.REPEAT_MODE_ONE
import android.support.v4.media.session.PlaybackStateCompat.SHUFFLE_MODE_ALL
import android.support.v4.media.session.PlaybackStateCompat.SHUFFLE_MODE_GROUP
import android.support.v4.media.session.PlaybackStateCompat.SHUFFLE_MODE_NONE
import com.google.protobuf.Empty
import io.grpc.stub.StreamObserver
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import pandora.LeAudioProto.AudioUsage
import pandora.MediaPlayerGrpc.MediaPlayerImplBase
import pandora.MediaPlayerProto.*
import pandora.MediaPlayerProto.GetRepeatModeResponse
import pandora.MediaPlayerProto.GetShuffleModeResponse
import pandora.MediaPlayerProto.RepeatMode
import pandora.MediaPlayerProto.SetRepeatModeRequest
import pandora.MediaPlayerProto.SetShuffleModeRequest
import pandora.MediaPlayerProto.ShuffleMode

@kotlinx.coroutines.ExperimentalCoroutinesApi
class MediaPlayer(val context: Context) : MediaPlayerImplBase(), Closeable {
    private val scope: CoroutineScope

    init {
        // Init the CoroutineScope
        scope = CoroutineScope(Dispatchers.Default.limitedParallelism(1))
        if (!MediaPlayerBrowserService.isInitialized()) {
            context.startService(Intent(context, MediaPlayerBrowserService::class.java))
        }
    }

    override fun play(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.play()
            Empty.getDefaultInstance()
        }
    }

    override fun playUpdated(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.playUpdated()
            Empty.getDefaultInstance()
        }
    }

    override fun stop(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.stop()
            Empty.getDefaultInstance()
        }
    }

    override fun pause(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.pause()
            Empty.getDefaultInstance()
        }
    }

    override fun rewind(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.rewind()
            Empty.getDefaultInstance()
        }
    }

    override fun fastForward(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.fastForward()
            Empty.getDefaultInstance()
        }
    }

    override fun forward(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.forward()
            Empty.getDefaultInstance()
        }
    }

    override fun backward(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.backward()
            Empty.getDefaultInstance()
        }
    }

    override fun setLargeMetadata(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.setLargeMetadata()
            Empty.getDefaultInstance()
        }
    }

    override fun updateQueue(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.updateQueue()
            Empty.getDefaultInstance()
        }
    }

    override fun resetQueue(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.resetQueue()
            Empty.getDefaultInstance()
        }
    }

    override fun getShuffleMode(
        request: Empty,
        responseObserver: StreamObserver<GetShuffleModeResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val mode: Int = MediaPlayerBrowserService.instance.getShuffleMode()
            val shuffleMode =
                when (mode) {
                    SHUFFLE_MODE_NONE -> ShuffleMode.NONE
                    SHUFFLE_MODE_ALL -> ShuffleMode.ALL
                    SHUFFLE_MODE_GROUP -> ShuffleMode.GROUP
                    else -> ShuffleMode.NONE
                }
            GetShuffleModeResponse.newBuilder().setMode(shuffleMode).build()
        }
    }

    override fun setShuffleMode(
        request: SetShuffleModeRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            when (request.mode) {
                ShuffleMode.NONE ->
                    MediaPlayerBrowserService.instance.setShuffleMode(SHUFFLE_MODE_NONE)
                ShuffleMode.ALL ->
                    MediaPlayerBrowserService.instance.setShuffleMode(SHUFFLE_MODE_ALL)
                ShuffleMode.GROUP ->
                    MediaPlayerBrowserService.instance.setShuffleMode(SHUFFLE_MODE_GROUP)
                else -> MediaPlayerBrowserService.instance.setShuffleMode(SHUFFLE_MODE_NONE)
            }
            Empty.getDefaultInstance()
        }
    }

    override fun getRepeatMode(
        request: Empty,
        responseObserver: StreamObserver<GetRepeatModeResponse>,
    ) {
        grpcUnary(scope, responseObserver) {
            val mode: Int = MediaPlayerBrowserService.instance.getRepeatMode()
            val repeatMode =
                when (mode) {
                    REPEAT_MODE_NONE -> RepeatMode.REPEAT_NONE
                    REPEAT_MODE_ONE -> RepeatMode.REPEAT_ONE
                    REPEAT_MODE_ALL -> RepeatMode.REPEAT_ALL
                    REPEAT_MODE_GROUP -> RepeatMode.REPEAT_GROUP
                    else -> RepeatMode.REPEAT_NONE
                }
            GetRepeatModeResponse.newBuilder().setMode(repeatMode).build()
        }
    }

    override fun setRepeatMode(
        request: SetRepeatModeRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary(scope, responseObserver) {
            val mode =
                when (request.mode) {
                    RepeatMode.REPEAT_NONE -> REPEAT_MODE_NONE
                    RepeatMode.REPEAT_ONE -> REPEAT_MODE_ONE
                    RepeatMode.REPEAT_ALL -> REPEAT_MODE_ALL
                    RepeatMode.REPEAT_GROUP -> REPEAT_MODE_GROUP
                    else -> REPEAT_MODE_NONE
                }
            MediaPlayerBrowserService.instance.setRepeatMode(mode)
            Empty.getDefaultInstance()
        }
    }

    private fun mapAudioUsage(audioUsage: AudioUsage): Int =
        when (audioUsage) {
            AudioUsage.AUDIO_USAGE_MEDIA -> AudioAttributes.USAGE_MEDIA
            AudioUsage.AUDIO_USAGE_VOICE_COMMUNICATION -> AudioAttributes.USAGE_VOICE_COMMUNICATION
            AudioUsage.AUDIO_USAGE_VOICE_COMMUNICATION_SIGNALLING ->
                AudioAttributes.USAGE_VOICE_COMMUNICATION_SIGNALLING
            AudioUsage.AUDIO_USAGE_ALARM -> AudioAttributes.USAGE_ALARM
            AudioUsage.AUDIO_USAGE_NOTIFICATION -> AudioAttributes.USAGE_NOTIFICATION
            AudioUsage.AUDIO_USAGE_NOTIFICATION_RINGTONE ->
                AudioAttributes.USAGE_NOTIFICATION_RINGTONE
            AudioUsage.AUDIO_USAGE_NOTIFICATION_COMMUNICATION_REQUEST ->
                AudioAttributes.USAGE_NOTIFICATION
            AudioUsage.AUDIO_USAGE_NOTIFICATION_COMMUNICATION_INSTANT ->
                AudioAttributes.USAGE_NOTIFICATION
            AudioUsage.AUDIO_USAGE_NOTIFICATION_COMMUNICATION_DELAYED ->
                AudioAttributes.USAGE_NOTIFICATION
            AudioUsage.AUDIO_USAGE_NOTIFICATION_EVENT -> AudioAttributes.USAGE_NOTIFICATION_EVENT
            AudioUsage.AUDIO_USAGE_ASSISTANCE_ACCESSIBILITY ->
                AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY
            AudioUsage.AUDIO_USAGE_ASSISTANCE_NAVIGATION_GUIDANCE ->
                AudioAttributes.USAGE_ASSISTANCE_NAVIGATION_GUIDANCE
            AudioUsage.AUDIO_USAGE_ASSISTANCE_SONIFICATION ->
                AudioAttributes.USAGE_ASSISTANCE_SONIFICATION
            AudioUsage.AUDIO_USAGE_GAME -> AudioAttributes.USAGE_GAME
            AudioUsage.AUDIO_USAGE_VIRTUAL_SOURCE -> AudioAttributes.USAGE_VIRTUAL_SOURCE
            AudioUsage.AUDIO_USAGE_ASSISTANT -> AudioAttributes.USAGE_ASSISTANT
            AudioUsage.AUDIO_USAGE_CALL_ASSISTANT -> AudioAttributes.USAGE_CALL_ASSISTANT
            else -> AudioAttributes.USAGE_MEDIA
        }

    override fun startTestPlayback(
        request: StartTestPlaybackRequest,
        responseObserver: StreamObserver<Empty>,
    ) {
        grpcUnary<Empty>(scope, responseObserver) {
            val audioUsage = mapAudioUsage(request.audioUsage)
            val metadataTag = if (request.metadataTag.isNotEmpty()) request.metadataTag else null
            MediaPlayerBrowserService.instance.startTestPlayback(audioUsage, metadataTag)
            Empty.getDefaultInstance()
        }
    }

    override fun stopTestPlayback(request: Empty, responseObserver: StreamObserver<Empty>) {
        grpcUnary<Empty>(scope, responseObserver) {
            MediaPlayerBrowserService.instance.stopTestPlayback()
            Empty.getDefaultInstance()
        }
    }

    override fun close() {
        // Deinit the CoroutineScope
        scope.cancel()
    }

    private companion object {
        const val TAG = "PandoraMediaPlayer"
    }
}
