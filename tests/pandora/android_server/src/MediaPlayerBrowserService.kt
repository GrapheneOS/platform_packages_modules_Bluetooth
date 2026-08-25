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

import android.content.Intent
import android.graphics.Bitmap
import android.media.MediaPlayer
import android.os.Bundle
import android.support.v4.media.*
import android.support.v4.media.MediaBrowserCompat.MediaItem
import android.support.v4.media.MediaMetadataCompat
import android.support.v4.media.session.*
import android.support.v4.media.session.MediaSessionCompat
import android.support.v4.media.session.PlaybackStateCompat
import android.support.v4.media.session.PlaybackStateCompat.SHUFFLE_MODE_ALL
import android.support.v4.media.session.PlaybackStateCompat.SHUFFLE_MODE_GROUP
import android.support.v4.media.session.PlaybackStateCompat.SHUFFLE_MODE_NONE
import android.util.Log
import androidx.media.MediaBrowserServiceCompat
import androidx.media.MediaBrowserServiceCompat.BrowserRoot

/* MediaBrowserService to handle MediaButton and Browsing */
class MediaPlayerBrowserService : MediaBrowserServiceCompat() {
    private lateinit var mediaSession: MediaSessionCompat
    private lateinit var playbackStateBuilder: PlaybackStateCompat.Builder
    private var mMediaPlayer: MediaPlayer? = null
    private val mediaIdToChildren = mutableMapOf<String, MutableList<MediaItem>>()
    private var metadataItems = mutableMapOf<String, MediaMetadataCompat>()
    private var queue = mutableListOf<MediaSessionCompat.QueueItem>()
    private var currentTrack = -1
    private val testIcon = Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888)

    override fun onCreate() {
        super.onCreate()
        initBrowseFolderList()
        setupMediaSession()
        instance = this
    }

    private fun setupMediaSession() {
        mediaSession = MediaSessionCompat(this, "MediaSession")
        mediaSession.setCallback(mSessionCallback)
        initQueue()
        mediaSession.setQueue(queue)
        playbackStateBuilder =
            PlaybackStateCompat.Builder()
                .setState(PlaybackStateCompat.STATE_NONE, 0, 1.0f)
                .setActions(getAvailableActions())
                .setActiveQueueItemId(QUEUE_START_INDEX.toLong())
        mediaSession.setPlaybackState(playbackStateBuilder.build())
        mediaSession.setMetadata(null)
        mediaSession.setQueueTitle(NOW_PLAYING_PREFIX)
        mediaSession.setActive(true)
        setSessionToken(mediaSession.getSessionToken())
    }

    private fun getAvailableActions(): Long =
        PlaybackStateCompat.ACTION_SKIP_TO_PREVIOUS or
            PlaybackStateCompat.ACTION_SKIP_TO_NEXT or
            PlaybackStateCompat.ACTION_FAST_FORWARD or
            PlaybackStateCompat.ACTION_REWIND or
            PlaybackStateCompat.ACTION_PLAY or
            PlaybackStateCompat.ACTION_STOP or
            PlaybackStateCompat.ACTION_PAUSE or
            PlaybackStateCompat.ACTION_SET_SHUFFLE_MODE or
            PlaybackStateCompat.ACTION_SET_REPEAT_MODE or
            PlaybackStateCompat.ACTION_SEEK_TO

    private fun setPlaybackState(state: Int) {
        val position =
            mMediaPlayer?.currentPosition?.toLong() ?: PlaybackStateCompat.PLAYBACK_POSITION_UNKNOWN
        playbackStateBuilder
            .setState(state, position, 1.0f)
            .setActiveQueueItemId(currentTrack.toLong())
        mediaSession.setPlaybackState(playbackStateBuilder.build())
    }

    fun startTestPlayback(
        audioUsage: Int = android.media.AudioAttributes.USAGE_MEDIA,
        metadataTag: String? = null,
    ) {
        if (mMediaPlayer != null) {
            stopTestPlayback()
        }
        val resourceId: Int = getResources().getIdentifier("test_cbr", "raw", getPackageName())
        val contentType =
            when (audioUsage) {
                android.media.AudioAttributes.USAGE_VOICE_COMMUNICATION,
                android.media.AudioAttributes.USAGE_VOICE_COMMUNICATION_SIGNALLING,
                android.media.AudioAttributes.USAGE_CALL_ASSISTANT ->
                    android.media.AudioAttributes.CONTENT_TYPE_SPEECH
                else -> android.media.AudioAttributes.CONTENT_TYPE_MUSIC
            }
        val attributesBuilder =
            android.media.AudioAttributes.Builder().setUsage(audioUsage).setContentType(contentType)
        if (!metadataTag.isNullOrEmpty()) {
            attributesBuilder.addTag(metadataTag)
        }
        val attributes = attributesBuilder.build()

        try {
            val player = MediaPlayer()
            val afd = resources.openRawResourceFd(resourceId)
            if (afd != null) {
                player.setDataSource(afd.fileDescriptor, afd.startOffset, afd.length)
                afd.close()
                player.setAudioAttributes(attributes)
                player.prepare()
                mMediaPlayer = player
            } else {
                Log.e(TAG, "Failed to open raw resource test_cbr")
                return
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to initialize MediaPlayer: $e")
            mMediaPlayer = MediaPlayer.create(this, resourceId)
            mMediaPlayer?.setAudioAttributes(attributes)
        }

        val isRepeating = getRepeatMode() != PlaybackStateCompat.REPEAT_MODE_NONE
        mMediaPlayer?.isLooping = isRepeating
        if (!isRepeating) {
            mMediaPlayer?.setOnCompletionListener { stopTestPlayback() }
        } else {
            mMediaPlayer?.setOnCompletionListener(null)
        }

        mMediaPlayer?.start()
        setPlaybackState(PlaybackStateCompat.STATE_PLAYING)
        updateDuration()
    }

    fun stopTestPlayback() {
        mMediaPlayer?.stop()
        mMediaPlayer?.setOnCompletionListener(null)
        mMediaPlayer?.release()
        mMediaPlayer = null
    }

    fun play() {
        if (currentTrack == -1 || currentTrack == QUEUE_SIZE) currentTrack = QUEUE_START_INDEX
        else currentTrack += 1
        setPlaybackState(PlaybackStateCompat.STATE_PLAYING)
        mediaSession.setMetadata(metadataItems.get("" + currentTrack))
    }

    fun playUpdated() {
        currentTrack = NEW_QUEUE_ITEM_INDEX
        setPlaybackState(PlaybackStateCompat.STATE_PLAYING)
        mediaSession.setMetadata(metadataItems.get("" + currentTrack))
    }

    fun stop() {
        setPlaybackState(PlaybackStateCompat.STATE_STOPPED)
        mediaSession.setMetadata(null)
    }

    fun pause() {
        setPlaybackState(PlaybackStateCompat.STATE_PAUSED)
    }

    fun rewind() {
        setPlaybackState(PlaybackStateCompat.STATE_REWINDING)
    }

    fun fastForward() {
        setPlaybackState(PlaybackStateCompat.STATE_FAST_FORWARDING)
    }

    fun forward() {
        if (currentTrack == QUEUE_SIZE || currentTrack == -1) currentTrack = QUEUE_START_INDEX
        else currentTrack += 1
        setPlaybackState(PlaybackStateCompat.STATE_SKIPPING_TO_NEXT)
        mediaSession.setMetadata(metadataItems.get("" + currentTrack))
        setPlaybackState(PlaybackStateCompat.STATE_PLAYING)
    }

    fun backward() {
        if (currentTrack == QUEUE_START_INDEX || currentTrack == -1) currentTrack = QUEUE_SIZE
        else currentTrack -= 1
        setPlaybackState(PlaybackStateCompat.STATE_SKIPPING_TO_PREVIOUS)
        mediaSession.setMetadata(metadataItems.get("" + currentTrack))
        setPlaybackState(PlaybackStateCompat.STATE_PLAYING)
    }

    fun setLargeMetadata() {
        currentTrack = QUEUE_SIZE
        mediaSession.setMetadata(metadataItems.get("" + currentTrack))
        setPlaybackState(PlaybackStateCompat.STATE_PLAYING)
    }

    fun updateDuration() {
        val metadata = mediaSession.controller.metadata ?: MediaMetadataCompat.Builder().build()
        mediaSession.setMetadata(
            MediaMetadataCompat.Builder(metadata)
                .putLong(
                    MediaMetadataCompat.METADATA_KEY_DURATION,
                    mMediaPlayer?.duration?.toLong() ?: -1L,
                )
                .build()
        )
    }

    fun updateQueue() {
        val metaData: MediaMetadataCompat =
            MediaMetadataCompat.Builder()
                .putString(
                    MediaMetadataCompat.METADATA_KEY_MEDIA_ID,
                    NOW_PLAYING_PREFIX + NEW_QUEUE_ITEM_INDEX,
                )
                .putString(MediaMetadataCompat.METADATA_KEY_TITLE, "Title" + NEW_QUEUE_ITEM_INDEX)
                .putString(MediaMetadataCompat.METADATA_KEY_ARTIST, "Artist" + NEW_QUEUE_ITEM_INDEX)
                .putString(MediaMetadataCompat.METADATA_KEY_ALBUM, "Album" + NEW_QUEUE_ITEM_INDEX)
                .putLong(
                    MediaMetadataCompat.METADATA_KEY_TRACK_NUMBER,
                    NEW_QUEUE_ITEM_INDEX.toLong(),
                )
                .putLong(MediaMetadataCompat.METADATA_KEY_NUM_TRACKS, NEW_QUEUE_ITEM_INDEX.toLong())
                .build()
        val mediaItem = MediaItem(metaData.description, MediaItem.FLAG_PLAYABLE)
        metadataItems.put("" + NEW_QUEUE_ITEM_INDEX, metaData)
        queue.add(
            MediaSessionCompat.QueueItem(mediaItem.description, NEW_QUEUE_ITEM_INDEX.toLong())
        )
        mediaSession.setQueue(queue)
    }

    fun resetQueue() {
        if (metadataItems.contains("" + NEW_QUEUE_ITEM_INDEX)) {
            metadataItems.remove("" + NEW_QUEUE_ITEM_INDEX)
            queue.removeLast()
            mediaSession.setQueue(queue)
            stop()
            currentTrack = QUEUE_START_INDEX
        }
    }

    fun getShuffleMode(): Int {
        val controller = mediaSession.getController()
        return controller.getShuffleMode()
    }

    fun setShuffleMode(shuffleMode: Int) {
        val controller = mediaSession.getController()
        val transportControls = controller.getTransportControls()
        when (shuffleMode) {
            SHUFFLE_MODE_NONE,
            SHUFFLE_MODE_ALL,
            SHUFFLE_MODE_GROUP -> transportControls.setShuffleMode(shuffleMode)
            else -> transportControls.setShuffleMode(SHUFFLE_MODE_NONE)
        }
    }

    fun getRepeatMode(): Int {
        val controller = mediaSession.getController()
        return controller.getRepeatMode()
    }

    fun setRepeatMode(repeatMode: Int) {
        val controller = mediaSession.getController()
        val transportControls = controller.getTransportControls()
        when (repeatMode) {
            PlaybackStateCompat.REPEAT_MODE_NONE,
            PlaybackStateCompat.REPEAT_MODE_ONE,
            PlaybackStateCompat.REPEAT_MODE_ALL,
            PlaybackStateCompat.REPEAT_MODE_GROUP -> transportControls.setRepeatMode(repeatMode)
            else -> transportControls.setRepeatMode(PlaybackStateCompat.REPEAT_MODE_NONE)
        }
    }

    fun seekTo(position: Long) {
        mMediaPlayer?.seekTo(position.toInt())
        setPlaybackState(mediaSession.controller.playbackState.state)
    }

    private val mSessionCallback: MediaSessionCompat.Callback =
        object : MediaSessionCompat.Callback() {
            override fun onPlay() {
                Log.i(TAG, "onPlay")
                play()
            }

            override fun onPause() {
                Log.i(TAG, "onPause")
                pause()
            }

            override fun onSkipToPrevious() {
                Log.i(TAG, "onSkipToPrevious")
                // TODO : Need to handle to play previous audio in the list
            }

            override fun onSkipToNext() {
                Log.i(TAG, "onSkipToNext")
                // TODO : Need to handle to play next audio in the list
            }

            override fun onMediaButtonEvent(mediaButtonEvent: Intent): Boolean {
                Log.i(TAG, "MediaSessionCallback——》onMediaButtonEvent $mediaButtonEvent")
                return super.onMediaButtonEvent(mediaButtonEvent)
            }

            override fun onSetShuffleMode(shuffleMode: Int) {
                Log.i(TAG, "MediaSessionCallback——》onSetShuffleMode $shuffleMode")
                mediaSession.setShuffleMode(shuffleMode)
            }

            override fun onSetRepeatMode(repeatMode: Int) {
                Log.i(TAG, "MediaSessionCallback——》onSetRepeatMode $repeatMode")
                mediaSession.setRepeatMode(repeatMode)
                mMediaPlayer?.isLooping = (repeatMode != PlaybackStateCompat.REPEAT_MODE_NONE)
            }

            override fun onSeekTo(pos: Long) {
                Log.i(TAG, "onSeekTo")
                seekTo(pos)
            }
        }

    override fun onGetRoot(p0: String, clientUid: Int, rootHints: Bundle?): BrowserRoot? {
        Log.i(TAG, "onGetRoot")
        return BrowserRoot(ROOT, null)
    }

    override fun onLoadChildren(parentId: String, result: Result<MutableList<MediaItem>>) {
        Log.i(TAG, "onLoadChildren")
        if (parentId == ROOT) {
            val map = mediaIdToChildren[ROOT]
            Log.i(TAG, "onloadchildren $map")
            result.sendResult(map)
        } else if (parentId == NOW_PLAYING_PREFIX) {
            result.sendResult(mediaIdToChildren[NOW_PLAYING_PREFIX])
        } else {
            Log.i(TAG, "onloadchildren inside else")
            result.sendResult(mediaIdToChildren[ROOT])
        }
    }

    private fun initMediaItems() {
        var mediaItems = mutableListOf<MediaItem>()
        for (item in QUEUE_START_INDEX..QUEUE_SIZE) {
            val metaData: MediaMetadataCompat =
                MediaMetadataCompat.Builder()
                    .putString(MediaMetadataCompat.METADATA_KEY_MEDIA_ID, NOW_PLAYING_PREFIX + item)
                    .putString(MediaMetadataCompat.METADATA_KEY_TITLE, "Title$item")
                    .putString(
                        MediaMetadataCompat.METADATA_KEY_ARTIST,
                        if (item != QUEUE_SIZE) "Artist$item" else generateAlphanumericString(512),
                    )
                    .putString(
                        MediaMetadataCompat.METADATA_KEY_ALBUM,
                        if (item != QUEUE_SIZE) "Album$item" else generateAlphanumericString(512),
                    )
                    .putLong(MediaMetadataCompat.METADATA_KEY_TRACK_NUMBER, item.toLong())
                    .putLong(MediaMetadataCompat.METADATA_KEY_NUM_TRACKS, QUEUE_SIZE.toLong())
                    .putBitmap(MediaMetadataCompat.METADATA_KEY_ALBUM_ART, testIcon)
                    .build()
            val mediaItem = MediaItem(metaData.description, MediaItem.FLAG_PLAYABLE)
            mediaItems.add(mediaItem)
            metadataItems.put("" + item, metaData)
        }
        mediaIdToChildren[NOW_PLAYING_PREFIX] = mediaItems
    }

    private fun initQueue() {
        for ((key, value) in metadataItems.entries) {
            val mediaItem = MediaItem(value.description, MediaItem.FLAG_PLAYABLE)
            queue.add(MediaSessionCompat.QueueItem(mediaItem.description, key.toLong()))
        }
    }

    private fun initBrowseFolderList() {
        var rootList = mediaIdToChildren[ROOT] ?: mutableListOf()

        val emptyFolderMetaData =
            MediaMetadataCompat.Builder()
                .putString(MediaMetadataCompat.METADATA_KEY_MEDIA_ID, EMPTY_FOLDER)
                .putString(MediaMetadataCompat.METADATA_KEY_TITLE, EMPTY_FOLDER)
                .putLong(
                    MediaMetadataCompat.METADATA_KEY_BT_FOLDER_TYPE,
                    MediaDescriptionCompat.BT_FOLDER_TYPE_PLAYLISTS,
                )
                .build()
        val emptyFolderMediaItem =
            MediaItem(emptyFolderMetaData.description, MediaItem.FLAG_BROWSABLE)

        val playlistMetaData =
            MediaMetadataCompat.Builder()
                .apply {
                    putString(MediaMetadataCompat.METADATA_KEY_MEDIA_ID, NOW_PLAYING_PREFIX)
                    putString(MediaMetadataCompat.METADATA_KEY_TITLE, NOW_PLAYING_PREFIX)
                    putLong(
                        MediaMetadataCompat.METADATA_KEY_BT_FOLDER_TYPE,
                        MediaDescriptionCompat.BT_FOLDER_TYPE_PLAYLISTS,
                    )
                }
                .build()

        val playlistsMediaItem = MediaItem(playlistMetaData.description, MediaItem.FLAG_BROWSABLE)

        rootList += emptyFolderMediaItem
        rootList += playlistsMediaItem
        mediaIdToChildren[ROOT] = rootList
        initMediaItems()
    }

    companion object {
        private const val TAG = "PandoraMediaPlayerBrowserService"

        lateinit var instance: MediaPlayerBrowserService
        const val ROOT = "__ROOT__"
        const val EMPTY_FOLDER = "@empty@"
        const val NOW_PLAYING_PREFIX = "NowPlayingId"
        const val QUEUE_START_INDEX = 1
        const val QUEUE_SIZE = 6
        const val NEW_QUEUE_ITEM_INDEX = 7

        fun isInitialized(): Boolean = this::instance.isInitialized
    }
}
