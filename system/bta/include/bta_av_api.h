/******************************************************************************
 *
 *  Copyright 2004-2012 Broadcom Corporation
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at:
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

/******************************************************************************
 *
 *  This is the public interface file for the advanced audio/video streaming
 *  (AV) subsystem of BTA, Broadcom's Bluetooth application layer for mobile
 *  phones.
 *
 ******************************************************************************/
#ifndef BTA_AV_API_H
#define BTA_AV_API_H

#include <bluetooth/types/address.h>

#include <cstdint>
#include <format>
#include <string>
#include <string_view>

#include "bitmask_enum.h"
#include "bta/include/bta_api.h"
#include "stack/include/avdt_api.h"
#include "stack/include/avrc_defs.h"
#include "stack/include/bt_hdr.h"

/*****************************************************************************
 *  Constants and data types
 ****************************************************************************/

/* AV status values */
#define BTA_AV_SUCCESS 0        /* successful operation */
#define BTA_AV_FAIL 1           /* generic failure */
#define BTA_AV_FAIL_SDP 2       /* service not found */
#define BTA_AV_FAIL_STREAM 3    /* stream connection failed */
#define BTA_AV_FAIL_RESOURCES 4 /* no resources */
#define BTA_AV_FAIL_ROLE 5      /* failed due to role management related issues */
#define BTA_AV_FAIL_GET_CAP 6   /* get capability failed due to no SEP availale on the peer  */

typedef uint8_t tBTA_AV_STATUS;

// AV features masks. Used to represent the supported features of the local
// AV service and the discovered features of the remote peer AV service
// (via SDP). Typically configured during initialization and service discovery.
enum tBTA_AV_FEAT : uint16_t {
  BTA_AV_FEAT_NONE = 0x0000,      // Empty feature set
  BTA_AV_FEAT_RCTG = 0x0001,      // AVRCP Target Role
  BTA_AV_FEAT_RCCT = 0x0002,      // AVRCP Controller Role
  BTA_AV_FEAT_PROTECT = 0x0004,   // A2DP Streaming Media Content Protection
  BTA_AV_FEAT_VENDOR = 0x0008,    // AVRCP Vendor Dependent Commands
  BTA_AV_FEAT_BROWSE = 0x0010,    // AVRCP 1.4 Browsing Channel Support
  BTA_AV_FEAT_REPORT = 0x0020,    // VDP Reporting Service Specification
  BTA_AV_FEAT_METADATA = 0x0040,  // AVRCP 1.3 Metadata Transfer
  BTA_AV_FEAT_MULTI_AV = 0x0080,  // INTERNAL Multi-AV Connection Support
  // UNUSED = 0x100
  BTA_AV_FEAT_ADV_CTRL = 0x0200,       // AVRCP 1.4 Advanced Control
  BTA_AV_FEAT_DELAY_RPT = 0x0400,      // A2DP Delay Reporting
  BTA_AV_FEAT_ACP_START = 0x0800,      // INTERNAL Start Stream When 2nd SNK is Accepted
  BTA_AV_FEAT_COVER_ARTWORK = 0x1000,  // AVRCP 1.6 Cover Art
  BTA_AV_FEAT_APP_SETTING = 0x2000,    // AVRCP 1.3 Player Application Settings
  BTA_AV_FEAT_SRC = 0x4000,            // INTERNAL Indicates the Feature is for AV Source
  BTA_AV_FEAT_NO_SCO_SSPD = 0x8000,    // INTERNAL Do Not Suspend AV Streaming During SCO/Call

  // Helper mask containing all known features
  BTA_AV_FEAT_ALL_MSK = BTA_AV_FEAT_RCTG | BTA_AV_FEAT_RCCT | BTA_AV_FEAT_PROTECT |
                        BTA_AV_FEAT_VENDOR | BTA_AV_FEAT_BROWSE | BTA_AV_FEAT_REPORT |
                        BTA_AV_FEAT_METADATA | BTA_AV_FEAT_MULTI_AV | BTA_AV_FEAT_ADV_CTRL |
                        BTA_AV_FEAT_DELAY_RPT | BTA_AV_FEAT_ACP_START | BTA_AV_FEAT_COVER_ARTWORK |
                        BTA_AV_FEAT_APP_SETTING | BTA_AV_FEAT_SRC | BTA_AV_FEAT_NO_SCO_SSPD,
};

template <>
struct is_bitmask_enum<tBTA_AV_FEAT> : std::true_type {};

inline std::string bta_av_feat_text(const tBTA_AV_FEAT& feat) {
  if (feat == BTA_AV_FEAT_NONE) {
    return "NONE";
  }
  std::string s;
  auto append = [&](std::string_view name) {
    if (!s.empty()) {
      s += '|';
    }
    s += name;
  };
  if (feat & BTA_AV_FEAT_RCTG) {
    append("RCTG");
  }
  if (feat & BTA_AV_FEAT_RCCT) {
    append("RCCT");
  }
  if (feat & BTA_AV_FEAT_PROTECT) {
    append("PROTECT");
  }
  if (feat & BTA_AV_FEAT_VENDOR) {
    append("VENDOR");
  }
  if (feat & BTA_AV_FEAT_BROWSE) {
    append("BROWSE");
  }
  if (feat & BTA_AV_FEAT_REPORT) {
    append("REPORT");
  }
  if (feat & BTA_AV_FEAT_METADATA) {
    append("METADATA");
  }
  if (feat & BTA_AV_FEAT_MULTI_AV) {
    append("MULTI_AV");
  }
  if (feat & BTA_AV_FEAT_ADV_CTRL) {
    append("ADV_CTRL");
  }
  if (feat & BTA_AV_FEAT_DELAY_RPT) {
    append("DELAY_RPT");
  }
  if (feat & BTA_AV_FEAT_ACP_START) {
    append("ACP_START");
  }
  if (feat & BTA_AV_FEAT_COVER_ARTWORK) {
    append("COVER_ARTWORK");
  }
  if (feat & BTA_AV_FEAT_APP_SETTING) {
    append("APP_SETTING");
  }
  if (feat & BTA_AV_FEAT_SRC) {
    append("SRC");
  }
  if (feat & BTA_AV_FEAT_NO_SCO_SSPD) {
    append("NO_SCO_SSPD");
  }

  tBTA_AV_FEAT unknown = feat & ~BTA_AV_FEAT_ALL_MSK;
  if (unknown != BTA_AV_FEAT_NONE) {
    append(std::format("UNKNOWN(0x{:x})", static_cast<uint16_t>(unknown)));
  }
  return s;
}

/* AV channel values */
#define BTA_AV_CHNL_MSK 0xC0
#define BTA_AV_CHNL_AUDIO 0x40 /* audio channel */
#define BTA_AV_CHNL_VIDEO 0x80 /* video channel */
typedef uint8_t tBTA_AV_CHNL;

#define BTA_AV_HNDL_MSK 0x3F
typedef uint8_t tBTA_AV_HNDL;
/* handle index to mask */
#define BTA_AV_HNDL_TO_MSK(h) ((uint8_t)(1 << (h)))
#define BTA_AV_INVALID_HANDLE 0x00

/* maximum number of streams created */
#ifndef BTA_AV_NUM_STRS
#define BTA_AV_NUM_STRS 6
#endif

/* operation id list for BTA_AvPassThruCmd */
typedef uint8_t tBTA_AV_RC;

/* state flag for pass through command */
typedef uint8_t tBTA_AV_STATE;

/* command codes for BTA_AvVendorCmd */
typedef uint8_t tBTA_AV_CMD;

/* response codes for BTA_AvVendorRsp */
typedef uint8_t tBTA_AV_CODE;

/* error codes for BTA_AvProtectRsp */
typedef uint8_t tBTA_AV_ERR;

/* AV callback events */
enum class tBTA_AV_EVT : uint8_t {
  ENABLE = 0,              // AV enabled
  REGISTER = 1,            // registered to AVDT
  OPEN = 2,                // connection opened
  CLOSE = 3,               // connection closed
  START = 4,               // stream data transfer started
  STOP = 5,                // stream data transfer stopped
  PROTECT_REQ = 6,         // content protection request
  PROTECT_RSP = 7,         // content protection response
  RC_OPEN = 8,             // remote control channel open
  RC_CLOSE = 9,            // remote control channel closed
  PASS_THRU_CMD = 10,      // remote control pass through command
  PASS_THRU_RSP = 11,      // remote control pass through response
  VENDOR_CMD = 12,         // vendor dependent remote control command
  VENDOR_RSP = 13,         // vendor dependent remote control response
  RECONFIG = 14,           // reconfigure response
  SUSPEND = 15,            // suspend response
  PENDING = 16,            // incoming connection pending:
                           // signal channel is open and stream is
                           // not open after
                           // BTA_AV_SIGNALLING_TIMEOUT_MS
  META_MSG = 17,           // metadata messages
  REJECT = 18,             // incoming connection rejected
  RC_FEAT = 19,            // remote control channel peer supported features update
  SINK_MEDIA_CFG = 20,     // command to configure codec
  SINK_MEDIA_DATA = 21,    // sending data to Media Task
  OFFLOAD_START_RSP = 22,  // a2dp offload start response
  RC_BROWSE_OPEN = 23,     // remote control channel open
  RC_BROWSE_CLOSE = 24,    // remote control channel closed
  RC_PSM = 25,             // cover art psm update

  /* BTIF AV events */
  CONNECT_REQ = 26,         // connection request
  DISCONNECT_REQ = 27,      // disconnection request
  START_STREAM_REQ = 28,    // stream start request
  STOP_STREAM_REQ = 29,     // stream stop request
  SUSPEND_STREAM_REQ = 30,  // stream suspend request
  SINK_CONFIG_REQ = 31,     // sink configuration request
  ACL_DISCONNECTED = 32,    // ACL disconnected
  OFFLOAD_START_REQ = 33,   // offload start request
  AVRCP_OPEN = 34,          // AVRCP opened
  AVRCP_CLOSE = 35,         // AVRCP closed
  AVRCP_REMOTE_PLAY = 36,   // remote play command
  SET_LATENCY_REQ = 37,     // latency mode request
  RECONFIGURE_REQ = 38,     // reconfigure request

  INVALID = 0xff,  // invalid event
};

#define CASE_RETURN_EVT(evt) \
  case tBTA_AV_EVT::evt:     \
    return #evt

static inline std::string btaAvEventToString(const tBTA_AV_EVT& event) {
  switch (event) {
    CASE_RETURN_EVT(ENABLE);
    CASE_RETURN_EVT(REGISTER);
    CASE_RETURN_EVT(OPEN);
    CASE_RETURN_EVT(CLOSE);
    CASE_RETURN_EVT(START);
    CASE_RETURN_EVT(STOP);
    CASE_RETURN_EVT(PROTECT_REQ);
    CASE_RETURN_EVT(PROTECT_RSP);
    CASE_RETURN_EVT(RC_OPEN);
    CASE_RETURN_EVT(RC_CLOSE);
    CASE_RETURN_EVT(PASS_THRU_CMD);
    CASE_RETURN_EVT(PASS_THRU_RSP);
    CASE_RETURN_EVT(VENDOR_CMD);
    CASE_RETURN_EVT(VENDOR_RSP);
    CASE_RETURN_EVT(RECONFIG);
    CASE_RETURN_EVT(SUSPEND);
    CASE_RETURN_EVT(PENDING);
    CASE_RETURN_EVT(META_MSG);
    CASE_RETURN_EVT(REJECT);
    CASE_RETURN_EVT(RC_FEAT);
    CASE_RETURN_EVT(SINK_MEDIA_CFG);
    CASE_RETURN_EVT(SINK_MEDIA_DATA);
    CASE_RETURN_EVT(OFFLOAD_START_RSP);
    CASE_RETURN_EVT(RC_BROWSE_OPEN);
    CASE_RETURN_EVT(RC_BROWSE_CLOSE);
    CASE_RETURN_EVT(RC_PSM);
    CASE_RETURN_EVT(INVALID);

    CASE_RETURN_EVT(CONNECT_REQ);
    CASE_RETURN_EVT(DISCONNECT_REQ);
    CASE_RETURN_EVT(START_STREAM_REQ);
    CASE_RETURN_EVT(STOP_STREAM_REQ);
    CASE_RETURN_EVT(SUSPEND_STREAM_REQ);
    CASE_RETURN_EVT(SINK_CONFIG_REQ);
    CASE_RETURN_EVT(ACL_DISCONNECTED);
    CASE_RETURN_EVT(OFFLOAD_START_REQ);
    CASE_RETURN_EVT(AVRCP_OPEN);
    CASE_RETURN_EVT(AVRCP_CLOSE);
    CASE_RETURN_EVT(AVRCP_REMOTE_PLAY);
    CASE_RETURN_EVT(SET_LATENCY_REQ);
    CASE_RETURN_EVT(RECONFIGURE_REQ);

    default:
      return std::format("UNKNOWN EVT(0x{:x})", static_cast<uint8_t>(event));
  }
}
#undef CASE_RETURN_EVT

namespace std {
template <>
struct formatter<tBTA_AV_EVT> : string_formatter<tBTA_AV_EVT, &btaAvEventToString> {};
}  // namespace std

typedef enum {
  BTA_AV_CODEC_TYPE_UNKNOWN = 0x00,
  BTA_AV_CODEC_TYPE_SBC = 0x01,
  BTA_AV_CODEC_TYPE_AAC = 0x02,
  BTA_AV_CODEC_TYPE_APTX = 0x04,
  BTA_AV_CODEC_TYPE_APTXHD = 0x08,
  BTA_AV_CODEC_TYPE_LDAC = 0x10,
  BTA_AV_CODEC_TYPE_OPUS = 0x20
} tBTA_AV_CODEC_TYPE;

/* Event associated with BTA_AV_ENABLE_EVT */
typedef struct {
  tBTA_AV_FEAT features;
} tBTA_AV_ENABLE;

/* Event associated with BTA_AV_REGISTER_EVT */
typedef struct {
  tBTA_AV_CHNL chnl; /* audio/video */
  tBTA_AV_HNDL hndl; /* Handle associated with the stream. */
  uint8_t app_id;    /* ID associated with call to BTA_AvRegister() */
  tBTA_AV_STATUS status;
  tAVDT_TSEP peer_sep; /* peer sep type */
} tBTA_AV_REGISTER;

/* data associated with BTA_AV_OPEN_EVT */
#define BTA_AV_EDR_2MBPS 0x01
#define BTA_AV_EDR_3MBPS 0x02
typedef uint8_t tBTA_AV_EDR;

typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
  RawAddress bd_addr;
  tBTA_AV_STATUS status;
  bool starting;
  tBTA_AV_EDR edr; /* 0, if peer device does not support EDR */
  tAVDT_TSEP sep;  /*  sep type of peer device */
} tBTA_AV_OPEN;

/* data associated with BTA_AV_CLOSE_EVT */
typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
} tBTA_AV_CLOSE;

/* data associated with BTA_AV_START_EVT */
typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
  tBTA_AV_STATUS status;
  bool initiator; /* true, if local device initiates the START */
  bool suspending;
} tBTA_AV_START;

/* data associated with BTA_AV_SUSPEND_EVT, BTA_AV_STOP_EVT */
typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
  bool initiator; /* true, if local device initiates the SUSPEND */
  tBTA_AV_STATUS status;
} tBTA_AV_SUSPEND;

/* data associated with BTA_AV_RECONFIG_EVT */
typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
  tBTA_AV_STATUS status;
  bool restart_output; /* true if stream restart required; false if local update only or failed */
} tBTA_AV_RECONFIG;

/* data associated with BTA_AV_PROTECT_REQ_EVT */
typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
  uint8_t* p_data;
  uint16_t len;
} tBTA_AV_PROTECT_REQ;

/* data associated with BTA_AV_PROTECT_RSP_EVT */
typedef struct {
  tBTA_AV_CHNL chnl;
  tBTA_AV_HNDL hndl;
  uint8_t* p_data;
  uint16_t len;
  tBTA_AV_ERR err_code;
} tBTA_AV_PROTECT_RSP;

/* data associated with BTA_AV_RC_OPEN_EVT */
typedef struct {
  uint8_t rc_handle;
  RawAddress peer_addr;
  uint16_t cover_art_psm;
  tBTA_AV_FEAT peer_features;
  tBTA_AV_FEAT peer_ct_features;
  tBTA_AV_FEAT peer_tg_features;
  tBTA_AV_STATUS status;
} tBTA_AV_RC_OPEN;

/* data associated with BTA_AV_RC_CLOSE_EVT */
typedef struct {
  uint8_t rc_handle;
  RawAddress peer_addr;
} tBTA_AV_RC_CLOSE;

/* data associated with BTA_AV_RC_BROWSE_OPEN_EVT */
typedef struct {
  uint8_t rc_handle;
  RawAddress peer_addr;
  tBTA_AV_STATUS status;
} tBTA_AV_RC_BROWSE_OPEN;

/* data associated with BTA_AV_RC_BROWSE_CLOSE_EVT */
typedef struct {
  uint8_t rc_handle;
  RawAddress peer_addr;
} tBTA_AV_RC_BROWSE_CLOSE;

/* data associated with BTA_AV_RC_FEAT_EVT */
typedef struct {
  uint8_t rc_handle;
  RawAddress peer_addr;
  tBTA_AV_FEAT peer_features;
  tBTA_AV_FEAT peer_ct_features;
  tBTA_AV_FEAT peer_tg_features;
} tBTA_AV_RC_FEAT;

/* data associated with BTA_AV_RC_PSM_EVT */
typedef struct {
  uint8_t rc_handle;
  RawAddress peer_addr;
  uint16_t cover_art_psm;
} tBTA_AV_RC_PSM;

/* data associated with tBTA_AV_EVT::PASS_THRU_CMD */
typedef struct {
  uint8_t rc_handle;
  tBTA_AV_RC rc_id;
  tBTA_AV_STATE key_state;
  uint8_t len;
  uint8_t* p_data;
  tAVRC_HDR hdr; /* Message header. */
  uint8_t label;
} tBTA_AV_PASS_THRU_CMD;

/* data associated with tBTA_AV_EVT::PASS_THRU_RSP */
typedef struct {
  uint8_t rc_handle;
  tBTA_AV_RC rc_id;
  tBTA_AV_STATE key_state;
  uint8_t len;
  uint8_t* p_data;
  tBTA_AV_CODE rsp_code;
  uint8_t label;
} tBTA_AV_PASS_THRU_RSP;

/* data associated with BTA_AV_VENDOR_CMD_EVT, BTA_AV_VENDOR_RSP_EVT */
typedef struct {
  uint8_t rc_handle;
  uint16_t len; /* Max vendor dependent message is 512 */
  uint8_t label;
  tBTA_AV_CODE code;
  uint32_t company_id;
  uint8_t* p_data;
} tBTA_AV_VENDOR;

/* data associated with BTA_AV_META_MSG_EVT */
typedef struct {
  uint8_t rc_handle;
  uint16_t len;
  uint8_t label;
  tBTA_AV_CODE code;
  uint32_t company_id;
  uint8_t* p_data;
  tAVRC_MSG* p_msg;
} tBTA_AV_META_MSG;

/* data associated with BTA_AV_PENDING_EVT */
typedef struct {
  RawAddress bd_addr;
} tBTA_AV_PEND;

/* data associated with BTA_AV_REJECT_EVT */
typedef struct {
  RawAddress bd_addr;
  tBTA_AV_HNDL hndl; /* Handle associated with the stream that rejected the
                        connection. */
} tBTA_AV_REJECT;

/* union of data associated with AV callback */
typedef union {
  tBTA_AV_CHNL chnl;
  tBTA_AV_ENABLE enable;
  tBTA_AV_REGISTER reg;
  tBTA_AV_OPEN open;
  tBTA_AV_CLOSE close;
  tBTA_AV_START start;
  tBTA_AV_PROTECT_REQ protect_req;
  tBTA_AV_PROTECT_RSP protect_rsp;
  tBTA_AV_RC_OPEN rc_open;
  tBTA_AV_RC_CLOSE rc_close;
  tBTA_AV_RC_BROWSE_OPEN rc_browse_open;
  tBTA_AV_RC_BROWSE_CLOSE rc_browse_close;
  tBTA_AV_PASS_THRU_CMD pass_thru_cmd;
  tBTA_AV_PASS_THRU_RSP pass_thru_rsp;
  tBTA_AV_VENDOR vendor_cmd;
  tBTA_AV_VENDOR vendor_rsp;
  tBTA_AV_RECONFIG reconfig;
  tBTA_AV_SUSPEND suspend;
  tBTA_AV_PEND pend;
  tBTA_AV_META_MSG meta_msg;
  tBTA_AV_REJECT reject;
  tBTA_AV_RC_FEAT rc_feat;
  tBTA_AV_RC_PSM rc_cover_art_psm;
  tBTA_AV_STATUS status;
} tBTA_AV;

typedef struct {
  uint8_t* codec_info;
  RawAddress bd_addr;
} tBTA_AVK_CONFIG;

/* union of data associated with AV Media callback */
typedef union {
  BT_HDR* p_data;
  tBTA_AVK_CONFIG avk_config;
} tBTA_AV_MEDIA;

#define BTA_GROUP_NAVI_MSG_OP_DATA_LEN 5

/* AV callback */
typedef void(tBTA_AV_CBACK)(tBTA_AV_EVT event, tBTA_AV* p_data);
typedef void(tBTA_AV_SINK_DATA_CBACK)(const RawAddress&, tBTA_AV_EVT event, tBTA_AV_MEDIA* p_data);

/* type for stream state machine action functions */
struct tBTA_AV_SCB;
union tBTA_AV_DATA;
typedef void (*tBTA_AV_ACT)(tBTA_AV_SCB* p_cb, tBTA_AV_DATA* p_data);

/* AV configuration structure */
typedef struct {
  uint32_t company_id;             /* AVRCP Company ID */
  uint16_t avrc_ct_cat;            /* AVRCP controller categories */
  uint16_t avrc_tg_cat;            /* AVRCP target categories */
  uint16_t audio_mqs;              /* AVDTP audio channel max data queue size */
  bool avrc_group;                 /* true, to accept AVRC 1.3 group nevigation command */
  uint8_t num_co_ids;              /* company id count in p_meta_co_ids */
  uint8_t num_evt_ids;             /* event id count in p_meta_evt_ids */
  tBTA_AV_CODE rc_pass_rsp;        /* the default response code for pass through commands */
  const uint32_t* p_meta_co_ids;   /* the metadata Get Capabilities response for company id */
  const tAVRC_EVT* p_meta_evt_ids; /* the metadata Get Capabilities response for event id */
  char avrc_controller_name[BTA_SERVICE_NAME_LEN]; /* Default AVRCP controller name */
  char avrc_target_name[BTA_SERVICE_NAME_LEN];     /* Default AVRCP target name*/
} tBTA_AV_CFG;

// A2DP offload VSC parameters
class tBT_A2DP_OFFLOAD {
public:
  uint32_t codec_type;                  /* codec types ex: SBC/AAC/LDAC/APTx */
  uint16_t max_latency;                 /* maximum latency */
  std::array<uint8_t, 2> scms_t_enable; /* SCMS-T enable */
  uint32_t sample_rate;                 /* Sample rates ex: 44.1/48/88.2/96 Khz */
  uint8_t bits_per_sample;              /* bits per sample ex: 16/24/32 */
  uint8_t ch_mode;                      /* None:0 Left:1 Right:2 */
  uint32_t encoded_audio_bitrate;       /* encoder audio bitrates */
  uint16_t acl_hdl;                     /* connection handle */
  uint16_t l2c_rcid;                    /* l2cap channel id */
  uint16_t mtu;                         /* MTU size */
  uint8_t codec_info[32];               /* Codec specific information */
};

/*****************************************************************************
 *  External Function Declarations
 ****************************************************************************/

/*******************************************************************************
 *
 * Function         BTA_AvEnable
 *
 * Description      Enable the advanced audio/video service. When the enable
 *                  operation is complete the callback function will be
 *                  called with a BTA_AV_ENABLE_EVT. This function must
 *                  be called before other function in the AV API are
 *                  called.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvEnable(tBTA_AV_FEAT features, tBTA_AV_CBACK* p_cback);

/*******************************************************************************
 *
 * Function         BTA_AvDisable
 *
 * Description      Disable the advanced audio/video service.
 *
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvDisable(void);

/*******************************************************************************
 *
 * Function         BTA_AvRegister
 *
 * Description      Register the audio or video service to stack. When the
 *                  operation is complete the callback function will be
 *                  called with a BTA_AV_REGISTER_EVT. This function must
 *                  be called before AVDT stream is open.
 *
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvRegister(tBTA_AV_CHNL chnl, const char* p_service_name, uint8_t app_id,
                    tBTA_AV_SINK_DATA_CBACK* p_sink_data_cback, uint16_t service_uuid);

/*******************************************************************************
 *
 * Function         BTA_AvDeregister
 *
 * Description      Deregister the audio or video service
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvDeregister(tBTA_AV_HNDL hndl);

/*******************************************************************************
 *
 * Function         BTA_AvOpen
 *
 * Description      Opens an advanced audio/video connection to a peer device.
 *                  When connection is open callback function is called
 *                  with a BTA_AV_OPEN_EVT.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvOpen(const RawAddress& bd_addr, tBTA_AV_HNDL handle, bool use_rc, uint16_t uuid);

/*******************************************************************************
 *
 * Function         BTA_AvClose
 *
 * Description      Close the current streams.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvClose(tBTA_AV_HNDL handle);

/*******************************************************************************
 *
 * Function         BTA_AvDisconnect
 *
 * Description      Close the connection to the address.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvDisconnect(tBTA_AV_HNDL handle);

/*******************************************************************************
 *
 * Function         BTA_AvStart
 *
 * Description      Start audio/video stream data transfer.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvStart(tBTA_AV_HNDL handle, bool use_latency_mode);

/*******************************************************************************
 *
 * Function         BTA_AvStop
 *
 * Description      Stop audio/video stream data transfer.
 *                  If suspend is true, this function sends AVDT suspend signal
 *                  to the connected peer(s).
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvStop(tBTA_AV_HNDL handle, bool suspend);

/*******************************************************************************
 *
 * Function         BTA_AvReconfig
 *
 * Description      Reconfigure the audio/video stream.
 *                  If suspend is true, this function tries the
 *                  suspend/reconfigure procedure first.
 *                  If suspend is false or when suspend/reconfigure fails,
 *                  this function closes and re-opens the AVDT connection.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvReconfig(tBTA_AV_HNDL hndl, bool suspend, uint8_t sep_info_idx, uint8_t* p_codec_info,
                    uint8_t num_protect, const uint8_t* p_protect_info);

/*******************************************************************************
 *
 * Function         BTA_AvProtectReq
 *
 * Description      Send a content protection request.  This function can only
 *                  be used if AV is enabled with feature BTA_AV_FEAT_PROTECT.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvProtectReq(tBTA_AV_HNDL hndl, uint8_t* p_data, uint16_t len);

/*******************************************************************************
 *
 * Function         BTA_AvProtectRsp
 *
 * Description      Send a content protection response.  This function must
 *                  be called if a BTA_AV_PROTECT_REQ_EVT is received.
 *                  This function can only be used if AV is enabled with
 *                  feature BTA_AV_FEAT_PROTECT.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvProtectRsp(tBTA_AV_HNDL hndl, uint8_t error_code, uint8_t* p_data, uint16_t len);

/*******************************************************************************
 *
 * Function         BTA_AvPassThruCmd
 *
 * Description      Send a remote control pass-through command.  This function
 *                  can only be used if AV is enabled with feature
 *                  BTA_AV_FEAT_RCCT.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvPassThruCmd(uint8_t rc_handle, uint8_t label, tBTA_AV_RC rc_id, tBTA_AV_STATE key_state);

/*******************************************************************************
 *
 * Function         BTA_AvPassThruVendorUniqueCmd
 *
 * Description      Send a remote control pass-through command with Vendor
 *                  Unique rc_id. This function can only be used if AV is
 *                  enabled with feature BTA_AV_FEAT_RCCT.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvPassThruVendorUniqueCmd(uint8_t rc_handle, uint8_t label, tBTA_AV_STATE key_state,
                                   uint8_t* p_msg, uint8_t buf_len);

/*******************************************************************************
 *
 * Function         BTA_AvVendorCmd
 *
 * Description      Send a vendor dependent remote control command.  This
 *                  function can only be used if AV is enabled with feature
 *                  BTA_AV_FEAT_VENDOR.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvVendorCmd(uint8_t rc_handle, uint8_t label, tBTA_AV_CODE cmd_code, uint8_t* p_data,
                     uint16_t len);

/*******************************************************************************
 *
 * Function         BTA_AvVendorRsp
 *
 * Description      Send a vendor dependent remote control response.
 *                  This function must be called if a BTA_AV_VENDOR_CMD_EVT
 *                  is received. This function can only be used if AV is
 *                  enabled with feature BTA_AV_FEAT_VENDOR.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvVendorRsp(uint8_t rc_handle, uint8_t label, tBTA_AV_CODE rsp_code, uint8_t* p_data,
                     uint16_t len, uint32_t company_id);

/*******************************************************************************
 *
 * Function         BTA_AvOpenRc
 *
 * Description      Open an AVRCP connection toward the device with the
 *                  specified handle
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvOpenRc(tBTA_AV_HNDL handle);

/*******************************************************************************
 *
 * Function         BTA_AvCloseRc
 *
 * Description      Close an AVRCP connection
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvCloseRc(uint8_t rc_handle);

/*******************************************************************************
 *
 * Function         BTA_AvMetaRsp
 *
 * Description      Send a Metadata command/response. The message contained
 *                  in p_pkt can be composed with AVRC utility functions.
 *                  This function can only be used if AV is enabled with feature
 *                  BTA_AV_FEAT_METADATA.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvMetaRsp(uint8_t rc_handle, uint8_t label, tBTA_AV_CODE rsp_code, BT_HDR* p_pkt);

/*******************************************************************************
 *
 * Function         BTA_AvMetaCmd
 *
 * Description      Send a Metadata/Advanced Control command. The message
 *contained
 *                  in p_pkt can be composed with AVRC utility functions.
 *                  This function can only be used if AV is enabled with feature
 *                  BTA_AV_FEAT_METADATA.
 *                  This message is sent only when the peer supports the TG
 *role.
 *8                  The only command makes sense right now is the absolute
 *volume command.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvMetaCmd(uint8_t rc_handle, uint8_t label, tBTA_AV_CMD cmd_code, BT_HDR* p_pkt);

/*******************************************************************************
 *
 * Function         BTA_AvSetLatency
 *
 * Description      Set audio/video stream latency.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvSetLatency(tBTA_AV_HNDL handle, bool is_low_latency);

/*******************************************************************************
 *
 * Function         BTA_AvOffloadStart
 *
 * Description      Request Starting of A2DP Offload.
 *                  This function is used to start A2DP offload if vendor lib
 *                  has the feature enabled.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTA_AvOffloadStart(tBTA_AV_HNDL hndl);

/**
 * Obtain the Channel Index for a peer.
 * If the peer already has associated internal state, the corresponding
 * Channel Index for that state is returned. Otherwise, the Channel Index
 * for unused internal state is returned instead.
 *
 * @param peer_address the peer address
 * @return the peer Channel Index index if obtained, otherwise -1
 */
int BTA_AvObtainPeerChannelIndex(const RawAddress& peer_address);

/**
 * Dump debug-related information for the BTA AV module.
 *
 * @param fd the file descriptor to use for writing the ASCII formatted
 * information
 */
void bta_debug_av_dump(int fd);

/**
 * Set peer sep in order to delete wrong avrcp handle
 * there are may be two avrcp handle at start, delete the wrong when a2dp
 * connected
 *
 * @param peer_address the peer address
 * @param sep the peer sep
 */
void BTA_AvSetPeerSep(const RawAddress& bdaddr, tAVDT_TSEP sep);

/**
 * Check if optional codecs are enabled for device.
 *
 * @param peer_address device address
 * @return true if optional codecs are enabled for device
 */
bool bta_av_optional_codecs_enabled(const RawAddress& peer_address);

namespace std {
template <>
struct formatter<tBTA_AV_FEAT> : string_formatter<tBTA_AV_FEAT, bta_av_feat_text> {};
}  // namespace std

#endif /* BTA_AV_API_H */
