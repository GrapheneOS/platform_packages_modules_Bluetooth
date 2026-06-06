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

package com.android.bluetooth.hfp

object HeadsetHalConstants {
    // Do not modify without updating the HAL bt_hf.h files.

    // match up with bthf_connection_state_t enum of bt_hf.h
    const val CONNECTION_STATE_DISCONNECTED = 0
    const val CONNECTION_STATE_CONNECTING = 1
    const val CONNECTION_STATE_CONNECTED = 2
    const val CONNECTION_STATE_SLC_CONNECTED = 3
    const val CONNECTION_STATE_DISCONNECTING = 4

    // match up with bthf_audio_state_t enum of bt_hf.h
    const val AUDIO_STATE_DISCONNECTED = 0
    const val AUDIO_STATE_CONNECTING = 1
    const val AUDIO_STATE_CONNECTED = 2
    const val AUDIO_STATE_DISCONNECTING = 3

    // match up with bthf_vr_state_t enum of bt_hf.h
    const val VR_STATE_STOPPED = 0
    const val VR_STATE_STARTED = 1

    // match up with bthf_volume_type_t enum of bt_hf.h
    const val VOLUME_TYPE_SPK = 0
    const val VOLUME_TYPE_MIC = 1

    // match up with bthf_network_state_t enum of bt_hf.h
    const val NETWORK_STATE_NOT_AVAILABLE = 0
    const val NETWORK_STATE_AVAILABLE = 1

    // match up with bthf_service_type_t enum of bt_hf.h
    const val SERVICE_TYPE_HOME = 0
    const val SERVICE_TYPE_ROAMING = 1

    // match up with bthf_at_response_t of bt_hf.h
    const val AT_RESPONSE_ERROR = 0
    const val AT_RESPONSE_OK = 1

    // match up with bthf_call_state_t of bt_hf.h
    const val CALL_STATE_ACTIVE = 0
    const val CALL_STATE_HELD = 1
    const val CALL_STATE_DIALING = 2
    const val CALL_STATE_ALERTING = 3
    const val CALL_STATE_INCOMING = 4
    const val CALL_STATE_WAITING = 5
    const val CALL_STATE_IDLE = 6
    const val CALL_STATE_DISCONNECTED = 7

    // match up with bthf_hf_ind_type_t of bt_hf.h
    const val HF_INDICATOR_ENHANCED_DRIVER_SAFETY = 1
    const val HF_INDICATOR_BATTERY_LEVEL_STATUS = 2

    // match up with bthf_wbs_config_t of bt_hf.h
    const val BTHF_WBS_NONE = 0
    const val BTHF_WBS_NO = 1
    const val BTHF_WBS_YES = 2

    // match up with bthf_swb_codec_t of bt_hf.h
    const val BTHF_SWB_CODEC_LC3 = 0
    const val BTHF_SWB_CODEC_VENDOR_APTX = 1

    // match up with bthf_swb_config_t of bt_hf.h
    const val BTHF_SWB_NONE = 0
    const val BTHF_SWB_NO = 1
    const val BTHF_SWB_YES = 2

    @JvmStatic
    fun getConnectionStateName(state: Int) =
        when (state) {
            CONNECTION_STATE_DISCONNECTED -> "CONNECTION_STATE_DISCONNECTED"
            CONNECTION_STATE_CONNECTING -> "CONNECTION_STATE_CONNECTING"
            CONNECTION_STATE_CONNECTED -> "CONNECTION_STATE_CONNECTED"
            CONNECTION_STATE_SLC_CONNECTED -> "CONNECTION_STATE_SLC_CONNECTED"
            CONNECTION_STATE_DISCONNECTING -> "CONNECTION_STATE_DISCONNECTING"
            else -> "UNKNOWN STATE!!!"
        }
}
