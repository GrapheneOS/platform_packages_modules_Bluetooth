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

package com.android.bluetooth.avrcpcontroller

import android.support.v4.media.session.PlaybackStateCompat

/** A package global set of utilities for the AVRCP Controller implementation to leverage */
object AvrcpControllerUtils {
    const val TAG_PREFIX_AVRCP = "Avrcp"
    const val TAG_PREFIX_AVRCP_CONTROLLER = "${TAG_PREFIX_AVRCP}Controller."

    /** Convert an AVRCP Passthrough command id to a human readable version of the key */
    @JvmStatic
    fun passThruIdToString(id: Int): String {
        val cmdStr =
            when (id) {
                AvrcpControllerService.PASS_THRU_CMD_ID_PLAY -> "PLAY"
                AvrcpControllerService.PASS_THRU_CMD_ID_PAUSE -> "PAUSE"
                AvrcpControllerService.PASS_THRU_CMD_ID_VOL_UP -> "VOL_UP"
                AvrcpControllerService.PASS_THRU_CMD_ID_VOL_DOWN -> "VOL_DOWN"
                AvrcpControllerService.PASS_THRU_CMD_ID_STOP -> "STOP"
                AvrcpControllerService.PASS_THRU_CMD_ID_FF -> "FF"
                AvrcpControllerService.PASS_THRU_CMD_ID_REWIND -> "REWIND"
                AvrcpControllerService.PASS_THRU_CMD_ID_FORWARD -> "FORWARD"
                AvrcpControllerService.PASS_THRU_CMD_ID_BACKWARD -> "BACKWARD"
                else -> "UNKNOWN_CMD"
            }
        return "$cmdStr ($id)"
    }

    /** Convert an entire PlaybackStateCompat to a string that contains human readable states */
    @JvmStatic
    fun playbackStateCompatToString(playbackState: PlaybackStateCompat?): String? {
        if (playbackState == null) {
            return null
        }

        return "PlaybackState {" +
            "state=${playbackStateToString(playbackState.state)}" +
            ", position=${playbackState.position}" +
            ", buffered position=${playbackState.bufferedPosition}" +
            ", speed=${playbackState.playbackSpeed}" +
            ", updated=${playbackState.lastPositionUpdateTime}" +
            ", actions=${playbackState.actions}" +
            ", error code=${playbackState.errorCode}" +
            ", error message=${playbackState.errorMessage}" +
            ", custom actions=${playbackState.customActions}" +
            ", active item id=${playbackState.activeQueueItemId}" +
            "}"
    }

    /** Convert a playback state constant to a human readable version of the state */
    @JvmStatic
    fun playbackStateToString(playbackState: Int): String {
        val stateStr =
            when (playbackState) {
                PlaybackStateCompat.STATE_NONE -> "STATE_NONE"
                PlaybackStateCompat.STATE_STOPPED -> "STATE_STOPPED"
                PlaybackStateCompat.STATE_PAUSED -> "STATE_PAUSED"
                PlaybackStateCompat.STATE_PLAYING -> "STATE_PLAYING"
                PlaybackStateCompat.STATE_FAST_FORWARDING -> "STATE_FAST_FORWARDING"
                PlaybackStateCompat.STATE_REWINDING -> "STATE_REWINDING"
                PlaybackStateCompat.STATE_BUFFERING -> "STATE_BUFFERING"
                PlaybackStateCompat.STATE_ERROR -> "STATE_ERROR"
                PlaybackStateCompat.STATE_CONNECTING -> "STATE_CONNECTING"
                PlaybackStateCompat.STATE_SKIPPING_TO_PREVIOUS -> "STATE_SKIPPING_TO_PREVIOUS"
                PlaybackStateCompat.STATE_SKIPPING_TO_NEXT -> "STATE_SKIPPING_TO_NEXT"
                PlaybackStateCompat.STATE_SKIPPING_TO_QUEUE_ITEM -> "STATE_SKIPPING_TO_QUEUE_ITEM"
                else -> "UNKNOWN_PLAYBACK_STATE"
            }
        return "$stateStr ($playbackState)"
    }
}
