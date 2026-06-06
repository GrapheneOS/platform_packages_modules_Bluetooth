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

package com.android.bluetooth.avrcp

import android.bluetooth.BluetoothAvrcp
import android.view.KeyEvent

object AvrcpPassthrough {

    @JvmStatic
    fun toKeyCode(operation: Int) =
        when (operation) {
            BluetoothAvrcp.PASSTHROUGH_ID_UP -> KeyEvent.KEYCODE_DPAD_UP
            BluetoothAvrcp.PASSTHROUGH_ID_DOWN -> KeyEvent.KEYCODE_DPAD_DOWN
            BluetoothAvrcp.PASSTHROUGH_ID_LEFT -> KeyEvent.KEYCODE_DPAD_LEFT
            BluetoothAvrcp.PASSTHROUGH_ID_RIGHT -> KeyEvent.KEYCODE_DPAD_RIGHT
            BluetoothAvrcp.PASSTHROUGH_ID_RIGHT_UP -> KeyEvent.KEYCODE_DPAD_UP_RIGHT
            BluetoothAvrcp.PASSTHROUGH_ID_RIGHT_DOWN -> KeyEvent.KEYCODE_DPAD_DOWN_RIGHT
            BluetoothAvrcp.PASSTHROUGH_ID_LEFT_UP -> KeyEvent.KEYCODE_DPAD_UP_LEFT
            BluetoothAvrcp.PASSTHROUGH_ID_LEFT_DOWN -> KeyEvent.KEYCODE_DPAD_DOWN_LEFT
            BluetoothAvrcp.PASSTHROUGH_ID_0 -> KeyEvent.KEYCODE_NUMPAD_0
            BluetoothAvrcp.PASSTHROUGH_ID_1 -> KeyEvent.KEYCODE_NUMPAD_1
            BluetoothAvrcp.PASSTHROUGH_ID_2 -> KeyEvent.KEYCODE_NUMPAD_2
            BluetoothAvrcp.PASSTHROUGH_ID_3 -> KeyEvent.KEYCODE_NUMPAD_3
            BluetoothAvrcp.PASSTHROUGH_ID_4 -> KeyEvent.KEYCODE_NUMPAD_4
            BluetoothAvrcp.PASSTHROUGH_ID_5 -> KeyEvent.KEYCODE_NUMPAD_5
            BluetoothAvrcp.PASSTHROUGH_ID_6 -> KeyEvent.KEYCODE_NUMPAD_6
            BluetoothAvrcp.PASSTHROUGH_ID_7 -> KeyEvent.KEYCODE_NUMPAD_7
            BluetoothAvrcp.PASSTHROUGH_ID_8 -> KeyEvent.KEYCODE_NUMPAD_8
            BluetoothAvrcp.PASSTHROUGH_ID_9 -> KeyEvent.KEYCODE_NUMPAD_9
            BluetoothAvrcp.PASSTHROUGH_ID_DOT -> KeyEvent.KEYCODE_NUMPAD_DOT
            BluetoothAvrcp.PASSTHROUGH_ID_ENTER -> KeyEvent.KEYCODE_NUMPAD_ENTER
            BluetoothAvrcp.PASSTHROUGH_ID_CLEAR -> KeyEvent.KEYCODE_CLEAR
            BluetoothAvrcp.PASSTHROUGH_ID_CHAN_UP -> KeyEvent.KEYCODE_CHANNEL_UP
            BluetoothAvrcp.PASSTHROUGH_ID_CHAN_DOWN -> KeyEvent.KEYCODE_CHANNEL_DOWN
            BluetoothAvrcp.PASSTHROUGH_ID_PREV_CHAN -> KeyEvent.KEYCODE_LAST_CHANNEL
            BluetoothAvrcp.PASSTHROUGH_ID_INPUT_SEL -> KeyEvent.KEYCODE_TV_INPUT
            BluetoothAvrcp.PASSTHROUGH_ID_DISP_INFO -> KeyEvent.KEYCODE_INFO
            BluetoothAvrcp.PASSTHROUGH_ID_HELP -> KeyEvent.KEYCODE_HELP
            BluetoothAvrcp.PASSTHROUGH_ID_PAGE_UP -> KeyEvent.KEYCODE_PAGE_UP
            BluetoothAvrcp.PASSTHROUGH_ID_PAGE_DOWN -> KeyEvent.KEYCODE_PAGE_DOWN
            BluetoothAvrcp.PASSTHROUGH_ID_POWER -> KeyEvent.KEYCODE_POWER
            BluetoothAvrcp.PASSTHROUGH_ID_VOL_UP -> KeyEvent.KEYCODE_VOLUME_UP
            BluetoothAvrcp.PASSTHROUGH_ID_VOL_DOWN -> KeyEvent.KEYCODE_VOLUME_DOWN
            BluetoothAvrcp.PASSTHROUGH_ID_MUTE -> KeyEvent.KEYCODE_MUTE
            BluetoothAvrcp.PASSTHROUGH_ID_PLAY -> KeyEvent.KEYCODE_MEDIA_PLAY
            BluetoothAvrcp.PASSTHROUGH_ID_STOP -> KeyEvent.KEYCODE_MEDIA_STOP
            BluetoothAvrcp.PASSTHROUGH_ID_PAUSE -> KeyEvent.KEYCODE_MEDIA_PAUSE
            BluetoothAvrcp.PASSTHROUGH_ID_RECORD -> KeyEvent.KEYCODE_MEDIA_RECORD
            BluetoothAvrcp.PASSTHROUGH_ID_REWIND -> KeyEvent.KEYCODE_MEDIA_REWIND
            BluetoothAvrcp.PASSTHROUGH_ID_FAST_FOR -> KeyEvent.KEYCODE_MEDIA_FAST_FORWARD
            BluetoothAvrcp.PASSTHROUGH_ID_EJECT -> KeyEvent.KEYCODE_MEDIA_EJECT
            BluetoothAvrcp.PASSTHROUGH_ID_FORWARD -> KeyEvent.KEYCODE_MEDIA_NEXT
            BluetoothAvrcp.PASSTHROUGH_ID_BACKWARD -> KeyEvent.KEYCODE_MEDIA_PREVIOUS
            BluetoothAvrcp.PASSTHROUGH_ID_F1 -> KeyEvent.KEYCODE_F1
            BluetoothAvrcp.PASSTHROUGH_ID_F2 -> KeyEvent.KEYCODE_F2
            BluetoothAvrcp.PASSTHROUGH_ID_F3 -> KeyEvent.KEYCODE_F3
            BluetoothAvrcp.PASSTHROUGH_ID_F4 -> KeyEvent.KEYCODE_F4
            BluetoothAvrcp.PASSTHROUGH_ID_F5 -> KeyEvent.KEYCODE_F5
            // Fallthrough for all unknown key mappings
            BluetoothAvrcp.PASSTHROUGH_ID_SELECT,
            BluetoothAvrcp.PASSTHROUGH_ID_ROOT_MENU,
            BluetoothAvrcp.PASSTHROUGH_ID_SETUP_MENU,
            BluetoothAvrcp.PASSTHROUGH_ID_CONT_MENU,
            BluetoothAvrcp.PASSTHROUGH_ID_FAV_MENU,
            BluetoothAvrcp.PASSTHROUGH_ID_EXIT,
            BluetoothAvrcp.PASSTHROUGH_ID_SOUND_SEL,
            BluetoothAvrcp.PASSTHROUGH_ID_ANGLE,
            BluetoothAvrcp.PASSTHROUGH_ID_SUBPICT,
            BluetoothAvrcp.PASSTHROUGH_ID_VENDOR -> KeyEvent.KEYCODE_UNKNOWN
            else -> KeyEvent.KEYCODE_UNKNOWN
        }
}
