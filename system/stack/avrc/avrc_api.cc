/******************************************************************************
 *
 *  Copyright 2003-2016 Broadcom Corporation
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
 *  Interface to AVRCP mandatory commands
 *
 ******************************************************************************/
#include "stack/include/avrc_api.h"

#include <bluetooth/log.h>
#include <bluetooth/storage/btif_config.h>
#include <bluetooth/storage/config_keys.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/address.h>
#include <string.h>

#include <array>
#include <cstdint>

#include "avrc_int.h"
#include "avrcp_controller.sysprop.h"
#include "avrcp_target.sysprop.h"
#include "internal_include/bt_target.h"
#include "osi/include/alarm.h"
#include "osi/include/allocator.h"
#include "osi/include/fixed_queue.h"
#include "stack/avct/avct_defs.h"
#include "stack/include/avct_api.h"
#include "stack/include/avrc_defs.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/bt_types.h"
#include "stack/include/bt_uuid16.h"

using namespace bluetooth;

namespace {

enum class tAVRC_DROP_CODE : uint8_t {
  NONE = 0,                // Do not drop; message is complete and valid.
  CMD = 1,                 // Drop; command processed and dropped, buffer not freed.
  REQ_CONT = 2,            // Drop; continuation pending, request sent to peer.
  HANDLED_INTERNALLY = 3,  // Drop; handled and responded to internally.
  FREE = 4,                // Drop and free buffer.
  MISSING_START = 5,       // Drop; fragment received without start fragment.
};

}  // namespace

/*****************************************************************************
 *  Global data
 ****************************************************************************/

#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif

/* use this unused opcode to indication no need to call the callback function */
#define AVRC_OP_DROP 0xFE
/* use this unused opcode to indication no need to call the callback function &
 * free buffer */
#define AVRC_OP_DROP_N_FREE 0xFD

#define AVRC_OP_UNIT_INFO_RSP_LEN 8
#define AVRC_OP_SUB_UNIT_INFO_RSP_LEN 8
#define AVRC_OP_REJ_MSG_LEN 11

/* Flags definitions for AVRC_MsgReq */
#define AVRC_MSG_MASK_IS_VENDOR_CMD 0x01
#define AVRC_MSG_MASK_IS_CONTINUATION_RSP 0x02

static void avrc_start_cmd_timer(uint8_t handle, uint8_t label, uint8_t msg_mask);

/******************************************************************************
 *
 * Function         avrcp_controller_cover_art_enabled
 *
 * Description      Check if Cover Art is enabled in config
 *
 * Returns          return true if Cover Art is enabled
 *
 *****************************************************************************/
bool avrcp_controller_cover_art_enabled() {
  return android::sysprop::bluetooth::AvrcpController::IsCoverArtEnabled();
}

/******************************************************************************
 *
 * Function         avrcp_controller_browsing_enabled
 *
 * Description      Check if Browsing is enabled in config
 *
 * Returns          return true if Browsing is enabled
 *
 *****************************************************************************/
bool avrcp_controller_browsing_enabled() {
  return android::sysprop::bluetooth::AvrcpController::IsBrowsingEnabled();
}

/******************************************************************************
 *
 * Function         avrcp_controller_absolute_volume_enabled
 *
 * Description      Check if absolute volume is enabled for controller in config
 *
 * Returns          return true if absolute volume is enabled for controller
 *
 *****************************************************************************/
bool avrcp_controller_absolute_volume_enabled() {
  android::sysprop::bluetooth::AvrcpController::GetVolumeStrategy_values strategy =
          android::sysprop::bluetooth::AvrcpController::GetVolumeStrategy();
  return strategy !=
         android::sysprop::bluetooth::AvrcpController::GetVolumeStrategy_values::RELATIVE;
}

/******************************************************************************
 *
 * Function         avrcp_target_absolute_volume_enabled
 *
 * Description      Check if absolute volume is enabled for target in config
 *
 * Returns          return true if absolute volume is enabled for target
 *
 *****************************************************************************/
bool avrcp_target_absolute_volume_enabled() {
  return android::sysprop::bluetooth::AvrcpTarget::IsAbsoluteVolumeEnabled();
}

static const std::array<tAVRC_EVENT, 12> avrc_ctrl_event_map = {
        AVRC_OPEN_IND_EVT,          // tAVCT_EVENT::CONNECT_CFM
        AVRC_OPEN_IND_EVT,          // tAVCT_EVENT::CONNECT_IND
        AVRC_CLOSE_IND_EVT,         // tAVCT_EVENT::DISCONNECT_CFM
        AVRC_CLOSE_IND_EVT,         // tAVCT_EVENT::DISCONNECT_IND
        AVRC_CONG_IND_EVT,          // tAVCT_EVENT::CONG_IND
        AVRC_UNCONG_IND_EVT,        // tAVCT_EVENT::UNCONG_IND
        AVRC_BROWSE_OPEN_IND_EVT,   // tAVCT_EVENT::BROWSE_CONN_CFM
        AVRC_BROWSE_OPEN_IND_EVT,   // tAVCT_EVENT::BROWSE_CONN_IND
        AVRC_BROWSE_CLOSE_IND_EVT,  // tAVCT_EVENT::BROWSE_DISCONN_CFM
        AVRC_BROWSE_CLOSE_IND_EVT,  // tAVCT_EVENT::BROWSE_DISCONN_IND
        AVRC_BROWSE_CONG_IND_EVT,   // tAVCT_EVENT::BROWSE_CONG_IND
        AVRC_BROWSE_UNCONG_IND_EVT  // tAVCT_EVENT::BROWSE_UNCONG_IND
};

/******************************************************************************
 *
 * Function         avrc_ctrl_cback
 *
 * Description      This is the callback function used by AVCTP to report
 *                  received link events.
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
static void avrc_ctrl_cback(uint8_t handle, tAVCT_EVENT event, AvctResult result,
                            const RawAddress* peer_addr) {
  size_t event_idx = static_cast<size_t>(event);
  if (event_idx >= avrc_ctrl_event_map.size()) {
    log::warn("Received unknown avct event:{}", event);
    return;
  }
  tAVRC_EVENT avrc_event = avrc_ctrl_event_map[event_idx];

  if (avrc_cb.ccb[handle].ctrl_cback) {
    if (event == tAVCT_EVENT::CONNECT_CFM) {
      if (result != AvctResult::kSuccess) { /* failed */
        avrc_event = AVRC_CLOSE_IND_EVT;
      }
    }
    avrc_cb.ccb[handle].ctrl_cback.Run(handle, avrc_event, result, peer_addr);
  }

  if ((event == tAVCT_EVENT::DISCONNECT_CFM) || (event == tAVCT_EVENT::DISCONNECT_IND)) {
    avrc_flush_cmd_q(handle);
    alarm_free(avrc_cb.ccb_int[handle].tle);
    avrc_cb.ccb_int[handle].tle = nullptr;
  }
}

/******************************************************************************
 *
 * Function         avrc_flush_cmd_q
 *
 * Description      Flush command queue for the specified avrc handle
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
void avrc_flush_cmd_q(uint8_t handle) {
  log::verbose("AVRC: Flushing command queue for handle=0x{:02x}", handle);
  avrc_cb.ccb_int[handle].flags &= ~AVRC_CB_FLAGS_RSP_PENDING;

  alarm_cancel(avrc_cb.ccb_int[handle].tle);
  fixed_queue_free(avrc_cb.ccb_int[handle].cmd_q, osi_free);
  avrc_cb.ccb_int[handle].cmd_q = nullptr;
}

/******************************************************************************
 *
 * Function         avrc_process_timeout
 *
 * Description      Handle avrc command timeout
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
static void avrc_process_timeout(void* data) {
  tAVRC_PARAM* param = (tAVRC_PARAM*)data;

  log::verbose("AVRC: command timeout (handle=0x{:02x}, label=0x{:02x})", param->handle,
               param->label);

  /* Notify app */
  if (avrc_cb.ccb[param->handle].ctrl_cback) {
    avrc_cb.ccb[param->handle].ctrl_cback.Run(param->handle, AVRC_CMD_TIMEOUT_EVT,
                                              AvctResult::kFail, nullptr);
  }

  /* If vendor command timed-out, then send next command in the queue */
  if (param->msg_mask & AVRC_MSG_MASK_IS_VENDOR_CMD) {
    avrc_send_next_vendor_cmd(param->handle);
  }
  osi_free(param);
}

/******************************************************************************
 *
 * Function         avrc_send_next_vendor_cmd
 *
 * Description      Dequeue and send next vendor command for given handle
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
void avrc_send_next_vendor_cmd(uint8_t handle) {
  BT_HDR* p_next_cmd;
  uint8_t next_label;

  while ((p_next_cmd = (BT_HDR*)fixed_queue_try_dequeue(avrc_cb.ccb_int[handle].cmd_q)) !=
         nullptr) {
    p_next_cmd->event &= 0xFF;                      /* opcode */
    next_label = (p_next_cmd->layer_specific) >> 8; /* extract label */
    p_next_cmd->layer_specific &= 0xFF;             /* AVCT_DATA_CTRL or AVCT_DATA_BROWSE */

    log::verbose("AVRC: Dequeuing command 0x{} (handle=0x{:02x}, label=0x{:02x})",
                 std::format_ptr(p_next_cmd), handle, next_label);

    /* Send the message */
    if ((AVCT_MsgReq(handle, next_label, AVCT_CMD, p_next_cmd)) == AvctResult::kSuccess) {
      /* Start command timer to wait for response */
      avrc_start_cmd_timer(handle, next_label, AVRC_MSG_MASK_IS_VENDOR_CMD);
      return;
    }
  }

  if (p_next_cmd == nullptr) {
    /* cmd queue empty */
    avrc_cb.ccb_int[handle].flags &= ~AVRC_CB_FLAGS_RSP_PENDING;
  }
}

/******************************************************************************
 *
 * Function         avrc_start_cmd_timer
 *
 * Description      Start timer for waiting for responses
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
static void avrc_start_cmd_timer(uint8_t handle, uint8_t label, uint8_t msg_mask) {
  if (!avrc_cb.ccb_int[handle].tle) {
    log::warn("Unable to start response timer handle=0x{:02x} label=0x{:02x} msg_mask:0x{:02x}",
              handle, label, msg_mask);
    return;
  }

  tAVRC_PARAM* param = static_cast<tAVRC_PARAM*>(osi_malloc(sizeof(tAVRC_PARAM)));
  param->handle = handle;
  param->label = label;
  param->msg_mask = msg_mask;

  log::verbose("AVRC: starting timer (handle=0x{:02x} label=0x{:02x})", handle, label);
  alarm_set_on_mloop(avrc_cb.ccb_int[handle].tle, AVRC_CMD_TOUT_MS, avrc_process_timeout, param);
}

/******************************************************************************
 *
 * Function         avrc_get_data_ptr
 *
 * Description      Gets a pointer to the data payload in the packet.
 *
 * Returns          A pointer to the data payload.
 *
 *****************************************************************************/
static uint8_t* avrc_get_data_ptr(BT_HDR* p_pkt) { return (uint8_t*)(p_pkt + 1) + p_pkt->offset; }

/******************************************************************************
 *
 * Function         avrc_allocate_packet
 *
 * Description      Allocates and initializes a BT_HDR buffer.
 *
 * Returns          A pointer to the allocated BT_HDR buffer.
 *
 *****************************************************************************/
static BT_HDR* avrc_allocate_packet(size_t buf_size = BT_DEFAULT_BUFFER_SIZE, uint16_t offset = 0,
                                    uint16_t len = 0, uint16_t layer_specific = 0,
                                    uint16_t event = 0) {
  BT_HDR* p_pkt = static_cast<BT_HDR*>(osi_calloc(buf_size));
  log::assert_that(p_pkt != nullptr, "Unable to allocate avrc packet memory");
  p_pkt->offset = offset;
  p_pkt->len = len;
  p_pkt->layer_specific = layer_specific;
  p_pkt->event = event;
  return p_pkt;
}

/******************************************************************************
 *
 * Function         avrc_copy_packet
 *
 * Description      Copies an AVRC packet to a new buffer. In the new buffer,
 *                  the payload offset is at least AVCT_MSG_OFFSET octets.
 *
 * Returns          The buffer with the copied data.
 *
 *****************************************************************************/
static BT_HDR* avrc_copy_packet(BT_HDR* p_pkt, int rsp_pkt_len) {
  const int offset = MAX(AVCT_MSG_OFFSET, p_pkt->offset);
  const int pkt_len = MAX(rsp_pkt_len, p_pkt->len);
  BT_HDR* p_pkt_copy = avrc_allocate_packet(BT_HDR_SIZE + offset + pkt_len, offset, p_pkt->len,
                                            p_pkt->layer_specific, p_pkt->event);

  // Copy the payload
  uint8_t* p_data = avrc_get_data_ptr(p_pkt);
  uint8_t* p_data_copy = avrc_get_data_ptr(p_pkt_copy);
  memcpy(p_data_copy, p_data, p_pkt->len);

  return p_pkt_copy;
}

/******************************************************************************
 *
 * Function         avrc_prep_end_frag
 *
 * Description      This function prepares an end response fragment
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
static void avrc_prep_end_frag(uint8_t handle) {
  tAVRC_FRAG_CB* p_fcb;
  BT_HDR* p_pkt_new;
  uint8_t *p_data, *p_orig_data;
  uint8_t rsp_type;

  log::verbose("");
  p_fcb = &avrc_cb.fcb[handle];

  /* The response type of the end fragment should be the same as the the PDU of
   * "End Fragment Response" Errata:
   * https://www.bluetooth.org/errata/errata_view.cfm?errata_id=4383
   */
  p_orig_data = avrc_get_data_ptr(p_fcb->p_fmsg);
  rsp_type = ((*p_orig_data) & AVRC_CTYPE_MASK);

  p_pkt_new = p_fcb->p_fmsg;
  p_pkt_new->len -= (AVRC_MAX_CTRL_DATA_LEN - AVRC_VENDOR_HDR_SIZE - AVRC_MIN_META_HDR_SIZE);
  p_pkt_new->offset += (AVRC_MAX_CTRL_DATA_LEN - AVRC_VENDOR_HDR_SIZE - AVRC_MIN_META_HDR_SIZE);
  p_data = avrc_get_data_ptr(p_pkt_new);
  *p_data++ = rsp_type;
  *p_data++ = (AVRC_SUB_PANEL << AVRC_SUBTYPE_SHIFT);
  *p_data++ = AVRC_OP_VENDOR;
  AVRC_CO_ID_TO_BE_STREAM(p_data, AVRC_CO_METADATA);
  *p_data++ = p_fcb->frag_pdu;
  *p_data++ = AVRC_PKT_END;

  /* 4=pdu, pkt_type & len */
  UINT16_TO_BE_STREAM(p_data, (p_pkt_new->len - AVRC_VENDOR_HDR_SIZE - AVRC_MIN_META_HDR_SIZE));
}

/******************************************************************************
 *
 * Function         avrc_send_continue_frag
 *
 * Description      This function sends a continue response fragment
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kBadHandle if handle is invalid.
 *
 *****************************************************************************/
static AvctResult avrc_send_continue_frag(uint8_t handle, uint8_t label) {
  tAVRC_FRAG_CB* p_fcb;
  BT_HDR *p_pkt_old, *p_pkt;
  uint8_t *p_old, *p_data;
  uint8_t cr = AVCT_RSP;

  p_fcb = &avrc_cb.fcb[handle];
  p_pkt = p_fcb->p_fmsg;

  log::verbose("handle = {} label = {} len = {}", handle, label, p_pkt->len);
  if (p_pkt->len > AVRC_MAX_CTRL_DATA_LEN) {
    int offset_len = MAX(AVCT_MSG_OFFSET, p_pkt->offset);
    p_pkt_old = p_fcb->p_fmsg;
    p_pkt = avrc_allocate_packet(AVRC_PACKET_LEN + offset_len + BT_HDR_SIZE, AVCT_MSG_OFFSET,
                                 AVRC_MAX_CTRL_DATA_LEN, p_pkt_old->layer_specific,
                                 p_pkt_old->event);
    p_old = avrc_get_data_ptr(p_pkt_old);
    p_data = avrc_get_data_ptr(p_pkt);
    memcpy(p_data, p_old, AVRC_MAX_CTRL_DATA_LEN);
    /* use AVRC continue packet type */
    p_data += AVRC_VENDOR_HDR_SIZE;
    p_data++; /* pdu */
    *p_data++ = AVRC_PKT_CONTINUE;
    /* 4=pdu, pkt_type & len */
    UINT16_TO_BE_STREAM(p_data, (AVRC_MAX_CTRL_DATA_LEN - AVRC_VENDOR_HDR_SIZE - 4));

    /* prepare the left over for as an end fragment */
    avrc_prep_end_frag(handle);
  } else {
    /* end fragment. clean the control block */
    p_fcb->frag_enabled = false;
    p_fcb->p_fmsg = nullptr;
  }
  return AVCT_MsgReq(handle, label, cr, p_pkt);
}

/******************************************************************************
 *
 * Function         avrc_proc_vendor_command
 *
 * Description      This function processes received vendor command.
 *
 * Returns          if not nullptr, the response to send right away.
 *
 *****************************************************************************/
static BT_HDR* avrc_proc_vendor_command(uint8_t handle, uint8_t label, BT_HDR* p_pkt,
                                        tAVRC_MSG_VENDOR* p_msg) {
  BT_HDR* p_rsp = nullptr;
  uint8_t* p_data;
  uint8_t* p_begin;
  uint8_t pkt_type;
  bool abort_frag = false;
  tAVRC_STS status = AVRC_STS_NO_ERROR;
  tAVRC_FRAG_CB* p_fcb;

  p_begin = avrc_get_data_ptr(p_pkt);
  p_data = p_begin + AVRC_VENDOR_HDR_SIZE;
  pkt_type = *(p_data + 1) & AVRC_PKT_TYPE_MASK;

  if (pkt_type != AVRC_PKT_SINGLE) {
    /* reject - commands can only be in single packets at AVRCP level */
    log::error("commands must be in single packet pdu:0x{:x}", *p_data);
    /* use the current GKI buffer to send the reject */
    status = AVRC_STS_BAD_CMD;
  } else if (avrc_cb.fcb[handle].frag_enabled) {
    /* check if there are fragments waiting to be sent */
    p_fcb = &avrc_cb.fcb[handle];
    if (p_msg->company_id == AVRC_CO_METADATA) {
      switch (*p_data) {
        case AVRC_PDU_ABORT_CONTINUATION_RSP:
          /* aborted by CT - send accept response */
          abort_frag = true;
          p_begin = avrc_get_data_ptr(p_pkt);
          *p_begin = (AVRC_RSP_ACCEPT & AVRC_CTYPE_MASK);
          if (*(p_data + 4) != p_fcb->frag_pdu) {
            *p_begin = (AVRC_RSP_REJ & AVRC_CTYPE_MASK);
            *(p_data + 4) = AVRC_STS_BAD_PARAM;
          } else {
            p_data = (p_begin + AVRC_VENDOR_HDR_SIZE + 2);
            UINT16_TO_BE_STREAM(p_data, 0);
            p_pkt->len = (p_data - p_begin);
          }
          AVCT_MsgReq(handle, label, AVCT_RSP, p_pkt);
          p_msg->hdr.opcode = AVRC_OP_DROP; /* used the p_pkt to send response */
          break;

        case AVRC_PDU_REQUEST_CONTINUATION_RSP:
          if (*(p_data + 4) == p_fcb->frag_pdu) {
            avrc_send_continue_frag(handle, label);
            p_msg->hdr.opcode = AVRC_OP_DROP_N_FREE;
          } else {
            /* the pdu id does not match - reject the command using the current
             * GKI buffer */
            log::error("continue pdu: 0x{:x} does not match the current pdu: 0x{:x}", *(p_data + 4),
                       p_fcb->frag_pdu);
            status = AVRC_STS_BAD_PARAM;
            abort_frag = true;
          }
          break;

        default:
          /* implicit abort */
          abort_frag = true;
      }
    } else {
      abort_frag = true;
      /* implicit abort */
    }

    if (abort_frag) {
      osi_free_and_reset((void**)&p_fcb->p_fmsg);
      p_fcb->frag_enabled = false;
    }
  }

  if (status != AVRC_STS_NO_ERROR) {
    p_rsp = avrc_allocate_packet(BT_DEFAULT_BUFFER_SIZE, p_pkt->offset, AVRC_VENDOR_HDR_SIZE + 5);
    p_data = avrc_get_data_ptr(p_rsp);
    *p_data++ = AVRC_RSP_REJ;
    p_data += AVRC_VENDOR_HDR_SIZE; /* pdu */
    *p_data++ = 0;                  /* pkt_type */
    UINT16_TO_BE_STREAM(p_data, 1); /* len */
    *p_data++ = status;             /* error code */
  }

  return p_rsp;
}

/******************************************************************************
 *
 * Function         avrc_proc_far_msg
 *
 * Description      This function processes metadata fragmenation
 *                  and reassembly
 *
 * Returns          tAVRC_DROP_CODE::NONE, to report the message with msg_cback .
 *
 *****************************************************************************/
static tAVRC_DROP_CODE avrc_proc_far_msg(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR** pp_pkt,
                                         tAVRC_MSG_VENDOR* p_msg) {
  BT_HDR* p_pkt = *pp_pkt;
  uint8_t* p_data;
  tAVRC_DROP_CODE drop_code = tAVRC_DROP_CODE::NONE;
  bool buf_overflow = false;
  BT_HDR* p_rsp = nullptr;
  BT_HDR* p_cmd = nullptr;
  bool req_continue = false;
  BT_HDR* p_pkt_new = nullptr;
  uint8_t pkt_type;
  tAVRC_RASM_CB* p_rcb;
  tAVRC_NEXT_CMD avrc_cmd;
  tAVRC_STS status;

  p_data = avrc_get_data_ptr(p_pkt);

  /* Skip over vendor header (ctype, subunit*, opcode, CO_ID) */
  p_data += AVRC_VENDOR_HDR_SIZE;

  pkt_type = *(p_data + 1) & AVRC_PKT_TYPE_MASK;
  log::verbose("pkt_type {}", pkt_type);
  p_rcb = &avrc_cb.rcb[handle];

  /* check if the message needs to be re-assembled */
  if (pkt_type == AVRC_PKT_SINGLE || pkt_type == AVRC_PKT_START) {
    /* previous fragments need to be dropped, when received another new message
     */
    p_rcb->rasm_offset = 0;
    osi_free_and_reset((void**)&p_rcb->p_rmsg);
  }

  if (pkt_type != AVRC_PKT_SINGLE && cr == AVCT_RSP) {
    /* not a single response packet - need to re-assemble metadata messages */
    if (pkt_type == AVRC_PKT_START) {
      /* Allocate buffer for re-assembly */
      p_rcb->rasm_pdu = *p_data;
      p_rcb->p_rmsg = avrc_allocate_packet(BT_DEFAULT_BUFFER_SIZE, 0, p_pkt->len,
                                           p_pkt->layer_specific, p_pkt->event);

      /* Copy metadata message */
      memcpy(avrc_get_data_ptr(p_rcb->p_rmsg), avrc_get_data_ptr(p_pkt), p_pkt->len);

      /* offset of start of metadata response in reassembly buffer */
      p_rcb->rasm_offset = 0;

      /*
       * Free original START packet, replace with pointer to
       * reassembly buffer.
       */
      osi_free(p_pkt);
      *pp_pkt = p_rcb->p_rmsg;

      /*
       * Set offset to point to where to copy next - use the same
       * reassembly logic as AVCT.
       */
      p_rcb->p_rmsg->offset += p_rcb->p_rmsg->len;
      req_continue = true;
    } else if (p_rcb->p_rmsg == nullptr) {
      /* Received a CONTINUE/END, but no corresponding START
                      (or previous fragmented response was dropped) */
      log::verbose(
              "Received a CONTINUE/END without a corresponding START (or previous "
              "fragmented response was dropped)");
      drop_code = tAVRC_DROP_CODE::MISSING_START;
      osi_free(p_pkt);
      *pp_pkt = nullptr;
    } else {
      /* get size of buffer holding assembled message */
      /*
       * NOTE: The buffer is allocated above at the beginning of the
       * reassembly, and is always of size BT_DEFAULT_BUFFER_SIZE.
       */
      uint16_t buf_len = BT_DEFAULT_BUFFER_SIZE - sizeof(BT_HDR);
      /* adjust offset and len of fragment for header byte */
      p_pkt->offset += (AVRC_VENDOR_HDR_SIZE + AVRC_MIN_META_HDR_SIZE);
      p_pkt->len -= (AVRC_VENDOR_HDR_SIZE + AVRC_MIN_META_HDR_SIZE);
      /* verify length */
      if ((p_rcb->p_rmsg->offset + p_pkt->len) > buf_len) {
        log::warn("Fragmented message too big! - report the partial message");
        p_pkt->len = buf_len - p_rcb->p_rmsg->offset;
        pkt_type = AVRC_PKT_END;
        buf_overflow = true;
      }

      /* copy contents of p_pkt to p_rx_msg */
      memcpy(avrc_get_data_ptr(p_rcb->p_rmsg), avrc_get_data_ptr(p_pkt), p_pkt->len);

      if (pkt_type == AVRC_PKT_END) {
        p_rcb->p_rmsg->offset = p_rcb->rasm_offset;
        p_rcb->p_rmsg->len += p_pkt->len;
        p_pkt_new = p_rcb->p_rmsg;
        p_rcb->rasm_offset = 0;
        p_rcb->p_rmsg = nullptr;
        p_msg->p_vendor_data = avrc_get_data_ptr(p_pkt_new);
        p_msg->hdr.ctype = p_msg->p_vendor_data[0] & AVRC_CTYPE_MASK;
        /* 6 = ctype, subunit*, opcode & CO_ID */
        p_msg->p_vendor_data += AVRC_VENDOR_HDR_SIZE;
        p_msg->vendor_len = p_pkt_new->len - AVRC_VENDOR_HDR_SIZE;
        p_data = p_msg->p_vendor_data + 1; /* skip pdu */
        *p_data++ = AVRC_PKT_SINGLE;
        UINT16_TO_BE_STREAM(p_data, (p_msg->vendor_len - AVRC_MIN_META_HDR_SIZE));
        log::verbose("end frag:{}, total len:{}, offset:{}", p_pkt->len, p_pkt_new->len,
                     p_pkt_new->offset);
      } else {
        p_rcb->p_rmsg->offset += p_pkt->len;
        p_rcb->p_rmsg->len += p_pkt->len;
        p_pkt_new = nullptr;
        req_continue = true;
      }
      osi_free(p_pkt);
      *pp_pkt = p_pkt_new;
    }
  }

  if (cr == AVCT_CMD) {
    p_rsp = avrc_proc_vendor_command(handle, label, *pp_pkt, p_msg);
    if (p_rsp) {
      AVCT_MsgReq(handle, label, AVCT_RSP, p_rsp);
      osi_free_and_reset((void**)pp_pkt);
      drop_code = tAVRC_DROP_CODE::HANDLED_INTERNALLY;
    } else if (p_msg->hdr.opcode == AVRC_OP_DROP) {
      drop_code = tAVRC_DROP_CODE::CMD;
    } else if (p_msg->hdr.opcode == AVRC_OP_DROP_N_FREE) {
      drop_code = tAVRC_DROP_CODE::FREE;
    }

  } else if (cr == AVCT_RSP) {
    if (req_continue) {
      avrc_cmd.pdu = AVRC_PDU_REQUEST_CONTINUATION_RSP;
      drop_code = tAVRC_DROP_CODE::REQ_CONT;
    } else if (buf_overflow) {
      /* Incoming message too big to fit in BT_DEFAULT_BUFFER_SIZE. Send abort
       * to peer  */
      avrc_cmd.pdu = AVRC_PDU_ABORT_CONTINUATION_RSP;
      drop_code = tAVRC_DROP_CODE::FREE;
    } else {
      return drop_code;
    }
    avrc_cmd.status = AVRC_STS_NO_ERROR;
    avrc_cmd.opcode = AVRC_OP_INVALID;
    avrc_cmd.target_pdu = p_rcb->rasm_pdu;

    tAVRC_COMMAND avrc_command;
    avrc_command.continu = avrc_cmd;
    status = AVRC_BldCommand(&avrc_command, &p_cmd);
    if (status == AVRC_STS_NO_ERROR) {
      AVRC_MsgReq(handle, (uint8_t)(label), AVRC_CMD_CTRL, p_cmd, false);
    }
  }

  return drop_code;
}

/******************************************************************************
 *
 * Function         avrc_msg_browse_cback
 *
 * Description      This is the callback function used by AVCTP to report
 *                  received AVRCP browsing messages.
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
static void avrc_msg_browse_cback(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
  if (cr == AVCT_REJ) {
    log::warn("Browse message rejected by peer (handle={}). Removing connection.", handle);
    osi_free(p_pkt);
    AVCT_RemoveConn(handle);
    return;
  } else if (cr == AVCT_RSP) {
    log::verbose("AVRC: stopping timer (handle=0x{:02x})", handle);
    alarm_cancel(avrc_cb.ccb_int[handle].tle);
  }

  if (cr == AVCT_RSP && avrc_cb.ccb[handle].is_controller) {
    // If browse response received and operating as a controller, then
    // check queue for additional commands to send
    avrc_send_next_vendor_cmd(handle);
  }

  uint8_t* p_data = avrc_get_data_ptr(p_pkt);
  tAVRC_MSG msg = {
          .browse =
                  {
                          .hdr.ctype = cr,
                          .hdr.opcode = AVRC_OP_BROWSE,
                          .p_browse_data = p_data,
                          .browse_len = p_pkt->len,
                          .p_browse_pkt = p_pkt,
                  },
  };
  if (avrc_cb.ccb[handle].msg_browse_cback) {
    avrc_cb.ccb[handle].msg_browse_cback.Run(handle, label, AVRC_OP_BROWSE, &msg);
  } else {
    log::warn("No browse callback registered for handle {}", handle);
  }

  osi_free_and_reset(reinterpret_cast<void**>(&msg.browse.p_browse_pkt));
}

/******************************************************************************
 *
 * Function         avrc_msg_control_cback
 *
 * Description      This is the callback function used by AVCTP to report
 *                  received AV control messages.
 *
 * Returns          Nothing.
 *
 *****************************************************************************/
static void avrc_msg_control_cback(uint8_t handle, uint8_t label, uint8_t cr, BT_HDR* p_pkt) {
  uint8_t opcode;
  tAVRC_MSG msg;
  uint8_t* p_data;
  uint8_t* p_begin;
  bool drop = false;
  bool do_free = true;
  BT_HDR* p_rsp = nullptr;
  uint8_t* p_rsp_data;
  int xx;
  bool reject = false;
  const char* p_drop_msg = "dropped";
  tAVRC_MSG_VENDOR* p_msg = &msg.vendor;

  if (cr == AVCT_CMD && (p_pkt->layer_specific & AVCT_DATA_CTRL && p_pkt->len > AVRC_PACKET_LEN)) {
    log::warn("Command length {} too long: must be at most {}", p_pkt->len, AVRC_PACKET_LEN);
    osi_free(p_pkt);
    return;
  }

  if (cr == AVCT_REJ) {
    /* The peer thinks that this PID is no longer open - remove this handle */
    /*  */
    osi_free(p_pkt);
    AVCT_RemoveConn(handle);
    return;
  } else if (cr == AVCT_RSP) {
    /* Received response. Stop command timeout timer */
    log::verbose("AVRC: stopping timer (handle=0x{:02x})", handle);
    alarm_cancel(avrc_cb.ccb_int[handle].tle);
  }

  p_data = avrc_get_data_ptr(p_pkt);
  memset(&msg, 0, sizeof(tAVRC_MSG));

  if (p_pkt->len < AVRC_AVC_HDR_SIZE) {
    log::warn("message length {} too short: must be at least {}", p_pkt->len, AVRC_AVC_HDR_SIZE);
    osi_free(p_pkt);
    return;
  }
  msg.hdr.ctype = p_data[0] & AVRC_CTYPE_MASK;
  log::verbose("handle:{}, ctype:{}, offset:{}, len: {}", handle, msg.hdr.ctype, p_pkt->offset,
               p_pkt->len);
  msg.hdr.subunit_type = (p_data[1] & AVRC_SUBTYPE_MASK) >> AVRC_SUBTYPE_SHIFT;
  msg.hdr.subunit_id = p_data[1] & AVRC_SUBID_MASK;
  opcode = p_data[2];

  if ((avrc_cb.ccb[handle].is_target && (cr == AVCT_CMD)) ||
      (avrc_cb.ccb[handle].is_controller && (cr == AVCT_RSP))) {
    switch (opcode) {
      case AVRC_OP_UNIT_INFO:
        if (cr == AVCT_CMD) {
          /* send the response to the peer */
          p_rsp = avrc_copy_packet(p_pkt, AVRC_OP_UNIT_INFO_RSP_LEN);
          p_rsp_data = avrc_get_data_ptr(p_rsp);
          *p_rsp_data = AVRC_RSP_IMPL_STBL;
          /* check & set the offset. set response code, set subunit_type &
             subunit_id,
             set AVRC_OP_UNIT_INFO */
          /* 3 bytes: ctype, subunit*, opcode */
          p_rsp_data += AVRC_AVC_HDR_SIZE;
          *p_rsp_data++ = 7;
          /* Panel subunit & id=0 */
          *p_rsp_data++ = (AVRC_SUB_PANEL << AVRC_SUBTYPE_SHIFT);
          AVRC_CO_ID_TO_BE_STREAM(p_rsp_data, avrc_cb.ccb[handle].company_id);
          p_rsp->len = (uint16_t)(p_rsp_data - avrc_get_data_ptr(p_rsp));
          cr = AVCT_RSP;
          p_drop_msg = "auto respond";
        } else {
          /* parse response */
          if (p_pkt->len < AVRC_OP_UNIT_INFO_RSP_LEN) {
            log::warn("message length {} too short: must be at least {}", p_pkt->len,
                      AVRC_OP_UNIT_INFO_RSP_LEN);
            drop = true;
            p_drop_msg = "UNIT_INFO_RSP too short";
            break;
          }
          p_data += 4; /* 3 bytes: ctype, subunit*, opcode + octet 3 (is 7)*/
          msg.unit.unit_type = (*p_data & AVRC_SUBTYPE_MASK) >> AVRC_SUBTYPE_SHIFT;
          msg.unit.unit = *p_data & AVRC_SUBID_MASK;
          p_data++;
          AVRC_BE_STREAM_TO_CO_ID(msg.unit.company_id, p_data);
        }
        break;

      case AVRC_OP_SUB_INFO:
        if (cr == AVCT_CMD) {
          /* send the response to the peer */
          p_rsp = avrc_copy_packet(p_pkt, AVRC_OP_SUB_UNIT_INFO_RSP_LEN);
          p_rsp_data = avrc_get_data_ptr(p_rsp);
          *p_rsp_data = AVRC_RSP_IMPL_STBL;
          /* check & set the offset. set response code, set (subunit_type &
             subunit_id),
             set AVRC_OP_SUB_INFO, set (page & extention code) */
          p_rsp_data += 4;
          /* Panel subunit & id=0 */
          *p_rsp_data++ = (AVRC_SUB_PANEL << AVRC_SUBTYPE_SHIFT);
          memset(p_rsp_data, AVRC_CMD_OPRND_PAD, AVRC_SUBRSP_OPRND_BYTES);
          p_rsp_data += AVRC_SUBRSP_OPRND_BYTES;
          p_rsp->len = (uint16_t)(p_rsp_data - avrc_get_data_ptr(p_rsp));
          cr = AVCT_RSP;
          p_drop_msg = "auto responded";
        } else {
          /* parse response */
          if (p_pkt->len < AVRC_OP_SUB_UNIT_INFO_RSP_LEN) {
            log::warn("message length {} too short: must be at least {}", p_pkt->len,
                      AVRC_OP_SUB_UNIT_INFO_RSP_LEN);
            drop = true;
            p_drop_msg = "SUB_UNIT_INFO_RSP too short";
            break;
          }
          p_data += AVRC_AVC_HDR_SIZE; /* 3 bytes: ctype, subunit*, opcode */
          msg.sub.page = (*p_data++ >> AVRC_SUB_PAGE_SHIFT) & AVRC_SUB_PAGE_MASK;
          xx = 0;
          while (xx < AVRC_SUB_TYPE_LEN && *p_data != AVRC_CMD_OPRND_PAD) {
            msg.sub.subunit_type[xx] = *p_data++ >> AVRC_SUBTYPE_SHIFT;
            if (msg.sub.subunit_type[xx] == AVRC_SUB_PANEL) {
              msg.sub.panel = true;
            }
            xx++;
          }
        }
        break;

      case AVRC_OP_VENDOR: {
        p_data = avrc_get_data_ptr(p_pkt);
        p_begin = p_data;
        if (p_pkt->len < AVRC_VENDOR_HDR_SIZE) /* 6 = ctype, subunit*, opcode & CO_ID */
        {
          if (cr == AVCT_CMD) {
            reject = true;
          } else {
            drop = true;
          }
          break;
        }
        p_data += AVRC_AVC_HDR_SIZE; /* skip the first 3 bytes: ctype, subunit*,
                                        opcode */
        AVRC_BE_STREAM_TO_CO_ID(p_msg->company_id, p_data);
        p_msg->p_vendor_data = p_data;
        p_msg->vendor_len = p_pkt->len - (p_data - p_begin);

        tAVRC_DROP_CODE drop_code = tAVRC_DROP_CODE::NONE;
        if (p_msg->company_id == AVRC_CO_METADATA) {
          /* Validate length for metadata message */
          if (p_pkt->len < (AVRC_VENDOR_HDR_SIZE + AVRC_MIN_META_HDR_SIZE)) {
            if (cr == AVCT_CMD) {
              reject = true;
            } else {
              drop = true;
            }
            break;
          }

          /* Check+handle fragmented messages */
          drop_code = avrc_proc_far_msg(handle, label, cr, &p_pkt, p_msg);
          if (drop_code != tAVRC_DROP_CODE::NONE) {
            drop = true;
          }
        }
        if (drop_code != tAVRC_DROP_CODE::NONE) {
          if (drop_code != tAVRC_DROP_CODE::FREE) {
            do_free = false;
          }
          switch (drop_code) {
            case tAVRC_DROP_CODE::CMD:
              p_drop_msg = "sent_frag";
              break;
            case tAVRC_DROP_CODE::REQ_CONT:
              p_drop_msg = "req_cont";
              break;
            case tAVRC_DROP_CODE::HANDLED_INTERNALLY:
              p_drop_msg = "sent_frag3";
              break;
            case tAVRC_DROP_CODE::FREE:
              p_drop_msg = "sent_frag_free";
              break;
            case tAVRC_DROP_CODE::MISSING_START:
              p_drop_msg = "sent_fragd";
              break;
            default:
              p_drop_msg = "sent_fragd";
          }
        }
        /* If vendor response received, and did not ask for continuation */
        /* then check queue for additional commands to send */
        if ((cr == AVCT_RSP) && (drop_code != tAVRC_DROP_CODE::REQ_CONT)) {
          avrc_send_next_vendor_cmd(handle);
        }
      } break;

      case AVRC_OP_PASS_THRU:
        if (p_pkt->len < 5) /* 3 bytes: ctype, subunit*, opcode & op_id & len */
        {
          if (cr == AVCT_CMD) {
            reject = true;
          } else {
            drop = true;
          }
          break;
        }
        p_data += AVRC_AVC_HDR_SIZE; /* skip the first 3 bytes: ctype, subunit*,
                                        opcode */
        msg.pass.op_id = (AVRC_PASS_OP_ID_MASK & *p_data);
        if (AVRC_PASS_STATE_MASK & *p_data) {
          msg.pass.state = true;
        } else {
          msg.pass.state = false;
        }
        p_data++;
        msg.pass.pass_len = *p_data++;
        if (msg.pass.pass_len != p_pkt->len - 5) {
          msg.pass.pass_len = p_pkt->len - 5;
        }
        if (msg.pass.pass_len) {
          msg.pass.p_pass_data = p_data;
        } else {
          msg.pass.p_pass_data = nullptr;
        }
        break;

      default:
        if (avrc_cb.ccb[handle].is_target && (cr == AVCT_CMD)) {
          /* reject unsupported opcode */
          reject = true;
        }
        drop = true;
        break;
    }
  } else /* drop the event */
  {
    drop = true;
  }

  if (reject) {
    /* reject unsupported opcode */
    p_rsp = avrc_copy_packet(p_pkt, AVRC_OP_REJ_MSG_LEN);
    p_rsp_data = avrc_get_data_ptr(p_rsp);
    *p_rsp_data = AVRC_RSP_REJ;
    p_drop_msg = "rejected";
    cr = AVCT_RSP;
    drop = true;
  }

  if (p_rsp) {
    /* set to send response right away */
    AVCT_MsgReq(handle, label, cr, p_rsp);
    drop = true;
  }

  if (!drop) {
    msg.hdr.opcode = opcode;
    avrc_cb.ccb[handle].msg_control_cback.Run(handle, label, opcode, &msg);
  } else {
    log::warn("{} msg handle:{}, target:{}, controller:{}, cr:{}, opcode:x{:x}", p_drop_msg, handle,
              avrc_cb.ccb[handle].is_target, avrc_cb.ccb[handle].is_controller, cr, opcode);
  }

  if (do_free) {
    osi_free(p_pkt);
  }
}

/******************************************************************************
 *
 * Function         avrc_pass_msg
 *
 * Description      Compose a PASS THROUGH command according to p_msg
 *
 *                  Input Parameters:
 *                      p_msg: Pointer to PASS THROUGH message structure.
 *
 *                  Output Parameters:
 *                      None.
 *
 * Returns          pointer to a valid GKI buffer if successful.
 *                  nullptr if p_msg is nullptr.
 *
 *****************************************************************************/
static BT_HDR* avrc_pass_msg(tAVRC_MSG_PASS* p_msg) {
  log::assert_that(p_msg != nullptr, "assert failed: p_msg != nullptr");
  log::assert_that(AVRC_CMD_BUF_SIZE > (AVRC_MIN_CMD_LEN + p_msg->pass_len),
                   "assert failed: AVRC_CMD_BUF_SIZE > (AVRC_MIN_CMD_LEN + p_msg->pass_len)");

  BT_HDR* p_cmd = avrc_allocate_packet(AVRC_CMD_BUF_SIZE, AVCT_MSG_OFFSET, 0, AVCT_DATA_CTRL);

  uint8_t* p_data = avrc_get_data_ptr(p_cmd);
  *p_data++ = (p_msg->hdr.ctype & AVRC_CTYPE_MASK);
  *p_data++ = (AVRC_SUB_PANEL << AVRC_SUBTYPE_SHIFT); /* Panel subunit & id=0 */
  *p_data++ = AVRC_OP_PASS_THRU;
  *p_data = (AVRC_PASS_OP_ID_MASK & p_msg->op_id);
  if (p_msg->state) {
    *p_data |= AVRC_PASS_STATE_MASK;
  }
  p_data++;

  if (p_msg->op_id == AVRC_ID_VENDOR) {
    *p_data++ = p_msg->pass_len;
    if (p_msg->pass_len && p_msg->p_pass_data) {
      memcpy(p_data, p_msg->p_pass_data, p_msg->pass_len);
      p_data += p_msg->pass_len;
    }
  } else {
    /* set msg len to 0 for other op_id */
    *p_data++ = 0;
  }
  p_cmd->len = (uint16_t)(p_data - avrc_get_data_ptr(p_cmd));

  return p_cmd;
}

/******************************************************************************
 *
 * Function         ARVC_GetControlProfileVersion
 *
 * Description      Get the AVRCP profile version
 *
 * Returns          The AVRCP control profile version
 *
 *****************************************************************************/
uint16_t AVRC_GetControlProfileVersion() {
  uint16_t profile_version = AVRC_REV_1_4;
  std::string avrcp_version =
          bluetooth::os::GetSystemProperty(AVRC_CONTROL_VERSION_PROPERTY).value_or(AVRC_1_4_STRING);

  if (avrcp_version == AVRC_1_6_STRING) {
    profile_version = AVRC_REV_1_6;
  } else if (avrcp_version == AVRC_1_5_STRING) {
    profile_version = AVRC_REV_1_5;
  } else if (avrcp_version == AVRC_1_4_STRING) {
    profile_version = AVRC_REV_1_4;
  }

  return profile_version;
}

/******************************************************************************
 *
 * Function         ARVC_GetProfileVersion
 *
 * Description      Get the user assigned AVRCP profile version
 *
 * Returns          The AVRCP profile version
 *
 *****************************************************************************/
uint16_t AVRC_GetProfileVersion() {
  uint16_t profile_version = AVRC_REV_1_4;
  std::string avrcp_version;

  avrcp_version =
          bluetooth::os::GetSystemProperty(AVRC_VERSION_PROPERTY).value_or(AVRC_1_6_STRING);

  if (avrcp_version == AVRC_1_6_STRING) {
    profile_version = AVRC_REV_1_6;
  } else if (avrcp_version == AVRC_1_5_STRING) {
    profile_version = AVRC_REV_1_5;
  } else if (avrcp_version == AVRC_1_3_STRING) {
    profile_version = AVRC_REV_1_3;
  }

  return profile_version;
}

/******************************************************************************
 *
 * Function         AVRC_Open
 *
 * Description      This function is called to open a connection to AVCTP.
 *                  The connection can be either an initiator or acceptor, as
 *                  determined by the p_ccb->stream parameter.
 *                  The connection can be a target, a controller or for both
 *                  role, as determined by the p_ccb->control parameter.
 *                  By definition, a target connection is an acceptor connection
 *                  that waits for an incoming AVCTP connection from the peer.
 *                  The connection remains available to the application until
 *                  the application closes it by calling AVRC_Close().  The
 *                  application does not need to reopen the connection after an
 *                  AVRC_CLOSE_IND_EVT is received.
 *
 *                  Input Parameters:
 *                      p_ccb->company_id: Company Identifier.
 *
 *                      p_ccb->p_ctrl_cback:  Pointer to control callback
 *                                            function.
 *
 *                      p_ccb->msg_control_cback:  Pointer to message callback
 *                                                 function.
 *
 *                      p_ccb->conn: AVCTP connection role.  This is set to
 *                      AVCTP_INT for initiator connections and AVCTP_ACP
 *                      for acceptor connections.
 *
 *                      p_ccb->is_target: Target role supported.
 *                      p_ccb->is_controller: Controller role supported.
 *
 *                      peer_addr: BD address of peer device.  This value is
 *                      only used for initiator connections; for acceptor
 *                      connections it can be set to nullptr.
 *
 *                  Output Parameters:
 *                      p_handle: Pointer to handle.  This parameter is only
 *                                valid if AvctResult::kSuccess is returned.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kNoResources if there are not enough resources to open
 *                  the connection.
 *
 *****************************************************************************/
AvctResult AVRC_Open(uint8_t* p_handle, tAVRC_CONN_CB* p_ccb, const RawAddress& peer_addr) {
  tAVCT_CC cc = {
          .p_ctrl_cback = avrc_ctrl_cback,               /* Control callback */
          .p_msg_control_cback = avrc_msg_control_cback, /* Control message callback */
          .p_msg_browse_cback = avrc_msg_browse_cback,   /* Browse message callback */
          .pid = UUID_SERVCLASS_AV_REMOTE_CONTROL,       /* Profile ID */
          .role = p_ccb->conn,                           /* Initiator/acceptor role */
          .is_controller = p_ccb->is_controller,
          .is_target = p_ccb->is_target,
          .is_passive = p_ccb->is_passive, /* If conflict, allow the other side to succeed */
  };

  AvctResult status = AVCT_CreateConn(p_handle, &cc, peer_addr);
  if (status == AvctResult::kSuccess) {
    avrc_cb.ccb[*p_handle] = *p_ccb;
    memset(&avrc_cb.ccb_int[*p_handle], 0, sizeof(tAVRC_CONN_INT_CB));
    memset(&avrc_cb.fcb[*p_handle], 0, sizeof(tAVRC_FRAG_CB));
    memset(&avrc_cb.rcb[*p_handle], 0, sizeof(tAVRC_RASM_CB));
    avrc_cb.ccb_int[*p_handle].tle = alarm_new("avrcp.commandTimer");
    avrc_cb.ccb_int[*p_handle].cmd_q = fixed_queue_new(SIZE_MAX);
  }
  log::verbose("role: {}, target:{}, controller:{} status:{}, handle:{}", avct_role_text(cc.role),
               cc.is_target, cc.is_controller, status, *p_handle);

  return status;
}

/******************************************************************************
 *
 * Function         AVRC_Close
 *
 * Description      Close a connection opened with AVRC_Open().
 *                  This function is called when the
 *                  application is no longer using a connection.
 *
 *                  Input Parameters:
 *                      handle: Handle of this connection.
 *
 *                  Output Parameters:
 *                      None.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kBadHandle if handle is invalid.
 *
 *****************************************************************************/
AvctResult AVRC_Close(uint8_t handle) {
  log::verbose("handle:{}", handle);
  avrc_flush_cmd_q(handle);
  return AVCT_RemoveConn(handle);
}

/******************************************************************************
 *
 * Function         AVRC_OpenBrowse
 *
 * Description      This function is called to open a browsing connection to
 *                  AVCTP. The connection can be either an initiator or
 *                  acceptor, as determined by the p_conn_role.
 *                  The handle is returned by a previous call to AVRC_Open.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kNoResources if there are not enough resources to open
 *                  the connection.
 *
 *****************************************************************************/
AvctResult AVRC_OpenBrowse(uint8_t handle, tAVCT_ROLE conn_role) {
  return AVCT_CreateBrowse(handle, conn_role);
}

/******************************************************************************
 *
 * Function         AVRC_CloseBrowse
 *
 * Description      Close a connection opened with AVRC_OpenBrowse().
 *                  This function is called when the
 *                  application is no longer using a connection.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kBadHandle if handle is invalid.
 *
 *****************************************************************************/
AvctResult AVRC_CloseBrowse(uint8_t handle) { return AVCT_RemoveBrowse(handle); }

/******************************************************************************
 *
 * Function         AVRC_MsgReq
 *
 * Description      This function is used to send the AVRCP byte stream in p_pkt
 *                  down to AVCTP.
 *
 *                  It is expected that p_pkt->offset is at least
 *                  AVCT_MSG_OFFSET
 *                  p_pkt->layer_specific is AVCT_DATA_CTRL or AVCT_DATA_BROWSE
 *                  p_pkt->event is AVRC_OP_VENDOR, AVRC_OP_PASS_THRU or
 *                  AVRC_OP_BROWSE
 *                  The above BT_HDR settings are set by the AVRC_Bld*
 *                  functions.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kBadHandle if handle is invalid.
 *
 *****************************************************************************/
/* legacy and new avrcp send the different packet format for VENDOR op */
AvctResult AVRC_MsgReq(uint8_t handle, uint8_t label, uint8_t ctype, BT_HDR* p_pkt,
                       bool is_new_avrcp) {
  uint8_t* p_data;
  uint8_t cr = AVCT_CMD;
  bool chk_frag = true;
  uint8_t* p_start = nullptr;
  tAVRC_FRAG_CB* p_fcb;
  uint16_t len;
  AvctResult status;
  uint8_t msg_mask = 0;
  uint16_t peer_mtu;

  if (!p_pkt) {
    return AvctResult::kBadParam;
  }

  log::verbose("handle = {} label = {} ctype = {} len = {}", handle, label, ctype, p_pkt->len);
  if (ctype >= AVRC_RSP_NOT_IMPL) {
    cr = AVCT_RSP;
  }

  if (p_pkt->event == AVRC_OP_VENDOR) {
    if (is_new_avrcp) {
      p_start = avrc_get_data_ptr(p_pkt) + AVRC_VENDOR_HDR_SIZE;
    } else {
      /* add AVRCP Vendor Dependent headers */
      p_start = avrc_get_data_ptr(p_pkt);
      p_pkt->offset -= AVRC_VENDOR_HDR_SIZE;
      p_pkt->len += AVRC_VENDOR_HDR_SIZE;
      p_data = avrc_get_data_ptr(p_pkt);
      *p_data++ = (ctype & AVRC_CTYPE_MASK);
      *p_data++ = (AVRC_SUB_PANEL << AVRC_SUBTYPE_SHIFT);
      *p_data++ = AVRC_OP_VENDOR;
      AVRC_CO_ID_TO_BE_STREAM(p_data, AVRC_CO_METADATA);

      /* Check if this is a AVRC_PDU_REQUEST_CONTINUATION_RSP */
      if (cr == AVCT_CMD) {
        msg_mask |= AVRC_MSG_MASK_IS_VENDOR_CMD;

        if ((*p_start == AVRC_PDU_REQUEST_CONTINUATION_RSP) ||
            (*p_start == AVRC_PDU_ABORT_CONTINUATION_RSP)) {
          msg_mask |= AVRC_MSG_MASK_IS_CONTINUATION_RSP;
        }
      }
    }
  } else if (p_pkt->event == AVRC_OP_PASS_THRU) {
    /* add AVRCP Pass Through headers */
    p_start = avrc_get_data_ptr(p_pkt);
    p_pkt->offset -= AVRC_PASS_THRU_SIZE;
    p_pkt->len += AVRC_PASS_THRU_SIZE;
    p_data = avrc_get_data_ptr(p_pkt);
    *p_data++ = (ctype & AVRC_CTYPE_MASK);
    *p_data++ = (AVRC_SUB_PANEL << AVRC_SUBTYPE_SHIFT);
    *p_data++ = AVRC_OP_PASS_THRU; /* opcode */
    *p_data++ = AVRC_ID_VENDOR;    /* operation id */
    *p_data++ = 5;                 /* operation data len */
    AVRC_CO_ID_TO_BE_STREAM(p_data, AVRC_CO_METADATA);
  } else {
    chk_frag = false;
    if (p_pkt->layer_specific == AVCT_DATA_BROWSE) {
      peer_mtu = AVCT_GetBrowseMtu(handle);
    } else {
      peer_mtu = AVCT_GetPeerMtu(handle);
    }
    if (p_pkt->len > (peer_mtu - AVCT_HDR_LEN_SINGLE)) {
      log::error("bigger than peer mtu (p_pkt->len({}) > peer_mtu({}-{}))", p_pkt->len, peer_mtu,
                 AVCT_HDR_LEN_SINGLE);
      osi_free(p_pkt);
      return AvctResult::kMsgTooBig;
    }
  }

  /* abandon previous fragments */
  p_fcb = &avrc_cb.fcb[handle];

  if (p_fcb == nullptr) {
    log::error("p_fcb is nullptr");
    osi_free(p_pkt);
    return AvctResult::kNotOpen;
  }

  if (p_fcb->frag_enabled) {
    p_fcb->frag_enabled = false;
  }

  osi_free_and_reset((void**)&p_fcb->p_fmsg);

  /* AVRCP spec has not defined any control channel commands that needs
   * fragmentation at this level
   * check for fragmentation only on the response */
  if ((cr == AVCT_RSP) && (chk_frag)) {
    if (p_pkt->len > AVRC_MAX_CTRL_DATA_LEN) {
      if (p_start != nullptr) {
        p_fcb->frag_enabled = true;
        p_fcb->p_fmsg = p_pkt;
        p_fcb->frag_pdu = *p_start;

        int offset_len = MAX(AVCT_MSG_OFFSET, p_pkt->offset);
        BT_HDR* p_pkt_new =
                avrc_allocate_packet(AVRC_PACKET_LEN + offset_len + BT_HDR_SIZE, p_pkt->offset,
                                     AVRC_MAX_CTRL_DATA_LEN, p_pkt->layer_specific, p_pkt->event);
        p_pkt = p_pkt_new;
        p_data = avrc_get_data_ptr(p_pkt);
        p_start -= AVRC_VENDOR_HDR_SIZE;
        memcpy(p_data, p_start, AVRC_MAX_CTRL_DATA_LEN);
        /* use AVRC start packet type */
        p_data += AVRC_VENDOR_HDR_SIZE;
        p_data++; /* pdu */
        *p_data++ = AVRC_PKT_START;

        /* 4 pdu, pkt_type & len */
        len = (AVRC_MAX_CTRL_DATA_LEN - AVRC_VENDOR_HDR_SIZE - AVRC_MIN_META_HDR_SIZE);
        UINT16_TO_BE_STREAM(p_data, len);

        /* prepare the left over for as an end fragment */
        avrc_prep_end_frag(handle);
        log::verbose("p_pkt len:{}/{}, next len:{}", p_pkt->len, len, p_fcb->p_fmsg->len);
      } else {
        /* TODO: Is this "else" block valid? Remove it? */
        log::error("no buffers for fragmentation");
        osi_free(p_pkt);
        return AvctResult::kNoResources;
      }
    }
  } else if ((p_pkt->event == AVRC_OP_VENDOR) && (cr == AVCT_CMD) &&
             (avrc_cb.ccb_int[handle].flags & AVRC_CB_FLAGS_RSP_PENDING) &&
             !(msg_mask & AVRC_MSG_MASK_IS_CONTINUATION_RSP)) {
    /* If we are sending a vendor specific command, and a response is pending,
     * then enqueue the command until the response has been received.
     * This is to interop with TGs that abort sending responses whenever a new
     * command
     * is received (exception is continuation request command
     * must sent that to get additional response frags) */
    log::verbose("AVRC: Enqueuing command 0x{} (handle=0x{:02x}, label=0x{:02x})",
                 std::format_ptr(p_pkt), handle, label);

    /* label in BT_HDR (will need this later when the command is dequeued) */
    p_pkt->layer_specific = (label << 8) | (p_pkt->layer_specific & 0xFF);

    /* Enqueue the command */
    fixed_queue_enqueue(avrc_cb.ccb_int[handle].cmd_q, p_pkt);
    return AvctResult::kSuccess;
  }

  /* Send the message */
  status = AVCT_MsgReq(handle, label, cr, p_pkt);
  if ((status == AvctResult::kSuccess) && (cr == AVCT_CMD)) {
    /* If a command was successfully sent, indicate that a response is pending
     */
    avrc_cb.ccb_int[handle].flags |= AVRC_CB_FLAGS_RSP_PENDING;

    /* Start command timer to wait for response */
    avrc_start_cmd_timer(handle, label, msg_mask);
  }

  return status;
}

/******************************************************************************
 *
 * Function         AVRC_PassCmd
 *
 * Description      Send a PASS THROUGH command to the peer device.  This
 *                  function can only be called for controller role connections.
 *                  Any response message from the peer is passed back through
 *                  the tAVRC_MSG_CBACK callback function.
 *
 *                  Input Parameters:
 *                      handle: Handle of this connection.
 *
 *                      label: Transaction label.
 *
 *                      p_msg: Pointer to PASS THROUGH message structure.
 *
 *                  Output Parameters:
 *                      None.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kBadHandle if handle is invalid.
 *
 *****************************************************************************/
AvctResult AVRC_PassCmd(uint8_t handle, uint8_t label, tAVRC_MSG_PASS* p_msg) {
  BT_HDR* p_buf;
  AvctResult status = AvctResult::kNoResources;
  if (!p_msg) {
    return AvctResult::kBadParam;
  }

  p_msg->hdr.ctype = AVRC_CMD_CTRL;
  p_buf = avrc_pass_msg(p_msg);
  if (p_buf) {
    status = AVCT_MsgReq(handle, label, AVCT_CMD, p_buf);
    if (status == AvctResult::kSuccess) {
      /* Start command timer to wait for response */
      avrc_start_cmd_timer(handle, label, 0);
    }
  }
  return status;
}

/******************************************************************************
 *
 * Function         AVRC_PassRsp
 *
 * Description      Send a PASS THROUGH response to the peer device.  This
 *                  function can only be called for target role connections.
 *                  This function must be called when a PASS THROUGH command
 *                  message is received from the peer through the
 *                  tAVRC_MSG_CBACK callback function.
 *
 *                  Input Parameters:
 *                      handle: Handle of this connection.
 *
 *                      label: Transaction label.  Must be the same value as
 *                      passed with the command message in the callback
 *                      function.
 *
 *                      p_msg: Pointer to PASS THROUGH message structure.
 *
 *                  Output Parameters:
 *                      None.
 *
 * Returns          AvctResult::kSuccess if successful.
 *                  AvctResult::kBadHandle if handle is invalid.
 *
 *****************************************************************************/
AvctResult AVRC_PassRsp(uint8_t handle, uint8_t label, tAVRC_MSG_PASS* p_msg) {
  BT_HDR* p_buf;
  if (!p_msg) {
    return AvctResult::kBadParam;
  }

  p_buf = avrc_pass_msg(p_msg);
  if (p_buf) {
    return AVCT_MsgReq(handle, label, AVCT_RSP, p_buf);
  }
  return AvctResult::kNoResources;
}

/******************************************************************************
 *
 * Function         AVRC_SaveControllerVersion
 *
 * Description      Save AVRC controller version of peer device into bt_config.
 *                  This version is used to send same AVRC target version to
 *                  peer device to avoid version mismatch IOP issue.
 *
 *                  Input Parameters:
 *                      bdaddr: BD address of peer device.
 *
 *                      version: AVRC controller version of peer device.
 *
 *                  Output Parameters:
 *                      None.
 *
 * Returns          Nothing
 *
 *****************************************************************************/
void AVRC_SaveControllerVersion(const RawAddress& bdaddr, uint16_t new_version) {
  // store AVRC controller version into BT config
  uint16_t old_version = 0;
  size_t version_value_size = sizeof(old_version);
  if (btif_config_get_bin(bdaddr.ToString(), BTIF_STORAGE_KEY_AVRCP_CONTROLLER_VERSION,
                          (uint8_t*)&old_version, &version_value_size) &&
      new_version == old_version) {
    log::info("AVRC controller version same as cached config");
  } else if (btif_config_set_bin(bdaddr.ToString(), BTIF_STORAGE_KEY_AVRCP_CONTROLLER_VERSION,
                                 (const uint8_t*)&new_version, sizeof(new_version))) {
    log::info("store AVRC controller version {:x} for {} into config.", new_version, bdaddr);
  } else {
    log::warn("Failed to store AVRC controller version for {}", bdaddr);
  }
}

void AVRC_UpdateCcb(RawAddress addr, uint32_t company_id) {
  for (uint8_t i = 0; i < AVCT_NUM_CONN; i++) {
    log::info("handle:{}, update cback:0x{:0x}", i, company_id);
    if (avrc_cb.ccb[i].company_id == company_id) {
      avrc_cb.ccb[i].ctrl_cback.Run(i, AVRC_CLOSE_IND_EVT, AvctResult::kSuccess, &addr);
    }
  }
}
