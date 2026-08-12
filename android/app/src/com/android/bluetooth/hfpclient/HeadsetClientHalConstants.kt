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

package com.android.bluetooth.hfpclient

object HeadsetClientHalConstants {
    // Do not modify without updating the HAL bt_hf_client.h files.

    // match up with bthf_client_connection_state_t enum of bt_hf_client.h
    const val CONNECTION_STATE_DISCONNECTED = 0
    const val CONNECTION_STATE_CONNECTING = 1
    const val CONNECTION_STATE_CONNECTED = 2
    const val CONNECTION_STATE_SLC_CONNECTED = 3
    const val CONNECTION_STATE_DISCONNECTING = 4

    // match up with bthf_client_audio_state_t enum of bt_hf_client.h
    const val AUDIO_STATE_DISCONNECTED = 0
    const val AUDIO_STATE_CONNECTING = 1
    const val AUDIO_STATE_CONNECTED = 2
    const val AUDIO_STATE_CONNECTED_MSBC = 3
    const val AUDIO_STATE_CONNECTED_LC3 = 4

    // match up with btm_api_types.h #defines.
    // Note: There doesn't appear to be a central definition used everywhere, so we've arbitrarily
    // picked this one. Update this if we pick or create a widely used central definition for codecs
    const val CODEC_NONE = 0
    const val CODEC_CVSD = 1
    const val CODEC_MSBC = 2
    const val CODEC_LC3 = 3

    // match up with bthf_client_vr_state_t enum of bt_hf_client.h
    const val VR_STATE_STOPPED = 0
    const val VR_STATE_STARTED = 1

    // match up with bthf_client_volume_type_t enum of bt_hf_client.h
    const val VOLUME_TYPE_SPK = 0
    const val VOLUME_TYPE_MIC = 1

    // match up with bthf_client_network_state_t enum of bt_hf_client.h
    const val NETWORK_STATE_NOT_AVAILABLE = 0
    const val NETWORK_STATE_AVAILABLE = 1

    // match up with bthf_client_service_type_t enum of bt_hf_client.h
    const val SERVICE_TYPE_HOME = 0
    const val SERVICE_TYPE_ROAMING = 1

    // match up with bthf_client_call_state_t enum of bt_hf_client.h
    const val CALL_STATE_ACTIVE = 0
    const val CALL_STATE_HELD = 1
    const val CALL_STATE_DIALING = 2
    const val CALL_STATE_ALERTING = 3
    const val CALL_STATE_INCOMING = 4
    const val CALL_STATE_WAITING = 5
    const val CALL_STATE_HELD_BY_RESP_HOLD = 6
    const val CALL_STATE_TERMINATED = 7

    // match up with bthf_client_call_t enum of bt_hf_client.h
    const val CALL_NO_CALLS_IN_PROGRESS = 0
    const val CALL_CALLS_IN_PROGRESS = 1

    // match up with bthf_client_callsetup_t enum of bt_hf_client.h
    const val CALLSETUP_NONE = 0
    const val CALLSETUP_INCOMING = 1
    const val CALLSETUP_OUTGOING = 2
    const val CALLSETUP_ALERTING = 3

    // match up with bthf_client_callheld_t enum of bt_hf_client.h
    const val CALLHELD_NONE = 0
    const val CALLHELD_HOLD_AND_ACTIVE = 1
    const val CALLHELD_HOLD = 2

    // match up with btrh_client_resp_and_hold_t of bt_hf_client.h
    const val RESP_AND_HOLD_HELD = 0
    const val RESP_AND_HOLD_ACCEPT = 1
    const val RESP_AND_HOLD_REJECT = 2

    // match up with bthf_client_call_direction_t enum of bt_hf_client.h
    const val CALL_DIRECTION_OUTGOING = 0
    const val CALL_DIRECTION_INCOMING = 1

    // match up with bthf_client_call_mpty_type_t enum of bt_hf_client.h
    const val CALL_MPTY_TYPE_SINGLE = 0
    const val CALL_MPTY_TYPE_MULTI = 1

    // match up with bthf_client_cmd_complete_t enum of bt_hf_client.h
    const val CMD_COMPLETE_OK = 0
    const val CMD_COMPLETE_ERROR = 1
    const val CMD_COMPLETE_ERROR_NO_CARRIER = 2
    const val CMD_COMPLETE_ERROR_BUSY = 3
    const val CMD_COMPLETE_ERROR_NO_ANSWER = 4
    const val CMD_COMPLETE_ERROR_DELAYED = 5
    const val CMD_COMPLETE_ERROR_REJECTLISTED = 6
    const val CMD_COMPLETE_ERROR_CME = 7

    // match up with bthf_client_call_action_t enum of bt_hf_client.h
    const val CALL_ACTION_CHLD_0 = 0
    const val CALL_ACTION_CHLD_1 = 1
    const val CALL_ACTION_CHLD_2 = 2
    const val CALL_ACTION_CHLD_3 = 3
    const val CALL_ACTION_CHLD_4 = 4
    const val CALL_ACTION_CHLD_1X = 5
    const val CALL_ACTION_CHLD_2X = 6
    const val CALL_ACTION_ATA = 7
    const val CALL_ACTION_CHUP = 8
    const val CALL_ACTION_BTRH_0 = 9
    const val CALL_ACTION_BTRH_1 = 10
    const val CALL_ACTION_BTRH_2 = 11

    // match up with bthf_client_subscriber_service_type_t enum of
    // bt_hf_client.h
    const val SUBSCRIBER_SERVICE_TYPE_UNKNOWN = 0
    const val SUBSCRIBER_SERVICE_TYPE_VOICE = 1
    const val SUBSCRIBER_SERVICE_TYPE_FAX = 2

    // match up with bthf_client_in_band_ring_state_t enum in bt_hf_client.h
    const val IN_BAND_RING_NOT_PROVIDED = 0
    const val IN_BAND_RING_PROVIDED = 1

    // Accept call policies
    const val CALL_ACCEPT_NONE = 0
    const val CALL_ACCEPT_HOLD = 1
    const val CALL_ACCEPT_TERMINATE = 2

    // AG features masks
    // match up with masks in bt_hf_client.h
    // Three-way calling
    const val PEER_FEAT_3WAY_CALLING = 0x00000001
    // Echo cancellation and/or noise reduction
    const val PEER_FEAT_ECHO_CANCELLATION_NOISE_REDUCTION = 0x00000002
    // Voice recognition
    const val PEER_FEAT_VOICE_RECOGNITION = 0x00000004
    // In-band ring tone
    const val PEER_FEAT_IN_BAND_RINGTONE = 0x00000008
    // Attach a phone number to a voice tag
    const val PEER_FEAT_VOICE_TAG = 0x00000010
    // Ability to reject incoming call
    const val PEER_FEAT_REJECT_CALL = 0x00000020
    // Enhanced Call Status
    const val PEER_FEAT_ENHANCED_CALL_STATUS = 0x00000040
    // Enhanced Call Control
    const val PEER_FEAT_ENHANCED_CALL_CONTROL = 0x00000080
    // Extended error codes
    const val PEER_FEAT_EXTENDED_ERROR_CODES = 0x00000100
    // Codec Negotiation
    const val PEER_FEAT_CODEC_NEGOTIATION = 0x00000200
    // HF Indicators
    const val PEER_FEAT_HF_INDICATORS = 0x00000400
    // ESCO S4 link setting
    const val PEER_FEAT_ESCO_S4 = 0x00000800

    // AG's 3WC features masks
    // match up with masks in bt_hf_client.h
    // (CHLD=0)  Release waiting call or held calls
    const val CHLD_FEAT_RELEASE_HELD_OR_WAITING_CALL = 0x00000001
    // (CHLD=1)  Release active calls and accept other (waiting or held) call
    const val CHLD_FEAT_RELEASE_AND_ACCEPT_CALL = 0x00000002
    // (CHLD=1x) Release specified active call only
    const val CHLD_FEAT_RELEASE_SPECIFIC_CALL = 0x00000004
    // (CHLD=2)  Active calls on hold and accept other (waiting or held) call
    const val CHLD_FEAT_HOLD_AND_ACCEPT_CALL = 0x00000008
    // (CHLD=2x) Request private mode with specified call (put the rest on hold)
    const val CHLD_FEAT_PRIVATE_CONSULTATION_MODE = 0x00000010
    // (CHLD=3)  Add held call to multiparty
    const val CHLD_FEAT_MERGE = 0x00000020
    // (CHLD=4)  Connect two calls and leave (disconnect from) multiparty
    const val CHLD_FEAT_MERGE_AND_DETACH = 0x00000040

    // AT Commands
    // These Commands values must match with Constants defined in
    // tBTA_HF_CLIENT_AT_CMD_TYPE in bta_hf_client_api.h
    // used for sending vendor specific AT cmds to AG.

    const val HANDSFREECLIENT_AT_CMD_NREC = 15
    const val HANDSFREECLIENT_AT_CMD_VENDOR_SPECIFIC_CMD = 16
    const val HANDSFREECLIENT_AT_CMD_BIEV = 17
}
