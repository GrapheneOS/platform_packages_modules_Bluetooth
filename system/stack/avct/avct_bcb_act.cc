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

/*****************************************************************************
 *
 *  Name:           avct_bcb_act.cc
 *
 *  Description:    This module contains action functions of the browsing
 *                  control state machine.
 *
 *****************************************************************************/

#include <bluetooth/log.h>
#include <com_android_bluetooth_flags.h>
#include <string.h>

#include <cstdint>

#include "btif/include/btif_av.h"
#include "internal_include/bt_target.h"
#include "osi/include/allocator.h"
#include "stack/avct/avct_defs.h"
#include "stack/avct/avct_int.h"
#include "stack/include/avct_api.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/l2cap_interface.h"

using namespace bluetooth;

static void avct_bcb_chnl_open(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_chnl_disc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_send_msg(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_open_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_open_fail(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_close_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_close_cfm(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_msg_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_cong_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_bind_conn(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_bind_fail(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_unbind_disc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_chk_disc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_discard_msg(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_dealloc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);
static void avct_bcb_free_msg_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data);

/* action function list */
const tAVCT_BCB_ACTION avct_bcb_action[] = {
        avct_bcb_chnl_open,   /* AVCT_LCB_CHNL_OPEN */
        avct_bcb_chnl_disc,   /* AVCT_LCB_CHNL_DISC */
        avct_bcb_send_msg,    /* AVCT_LCB_SEND_MSG */
        avct_bcb_open_ind,    /* AVCT_LCB_OPEN_IND */
        avct_bcb_open_fail,   /* AVCT_LCB_OPEN_FAIL */
        avct_bcb_close_ind,   /* AVCT_LCB_CLOSE_IND */
        avct_bcb_close_cfm,   /* AVCT_LCB_CLOSE_CFM */
        avct_bcb_msg_ind,     /* AVCT_LCB_MSG_IND */
        avct_bcb_cong_ind,    /* AVCT_LCB_CONG_IND */
        avct_bcb_bind_conn,   /* AVCT_LCB_BIND_CONN */
        avct_bcb_bind_fail,   /* AVCT_LCB_BIND_FAIL */
        avct_bcb_unbind_disc, /* AVCT_LCB_UNBIND_DISC */
        avct_bcb_chk_disc,    /* AVCT_LCB_CHK_DISC */
        avct_bcb_discard_msg, /* AVCT_LCB_DISCARD_MSG */
        avct_bcb_dealloc,     /* AVCT_LCB_DEALLOC */
        avct_bcb_free_msg_ind /* AVCT_LCB_FREE_MSG_IND */
};

/*******************************************************************************
 *
 * Function         is_packet_fragment
 *
 * Description      Check if the packet is fragmented.
 *
 * Returns          true if the packet is fragmented; otherwise false.
 *
 ******************************************************************************/
static bool is_packet_fragment(BT_HDR* p_buf) {
  uint8_t* p = (uint8_t*)(p_buf + 1) + p_buf->offset;
  uint8_t pkt_type = AVCT_PKT_TYPE(p);
  return pkt_type != AVCT_PKT_TYPE_SINGLE;
}

/*******************************************************************************
 *
 * Function         avct_bcb_chnl_open
 *
 * Description      Open L2CAP channel to peer
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_chnl_open(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* /* p_data */) {
  tAVCT_LCB* p_lcb = avct_lcb_by_bcb(p_bcb);

  /* call l2cap connect req */
  p_bcb->ch_state = AVCT_CH_CONN;
  p_bcb->ch_lcid = stack::l2cap::get_interface().L2CA_ConnectReqWithSecurity(
          BT_PSM_AVCTP_BROWSE, p_lcb->peer_addr, BTM_SEC_AUTHENTICATE | BTM_SEC_ENCRYPT);
  if (p_bcb->ch_lcid == 0) {
    /* if connect req failed, send ourselves close event */
    tAVCT_LCB_EVT avct_lcb_evt = {
            .result = tL2CAP_CONN::OTHER_ERROR,
    };
    avct_bcb_event(p_bcb, AVCT_LCB_LL_CLOSE_EVT, &avct_lcb_evt);
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_unbind_disc
 *
 * Description      call callback with disconnect event.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_unbind_disc(tAVCT_BCB* /* p_bcb */, tAVCT_LCB_EVT* p_data) {
  p_data->p_ccb->p_bcb = nullptr;
  if (p_data->p_ccb->p_lcb == nullptr) {
    p_data->p_ccb->allocated = 0;
  }
  (*p_data->p_ccb->cc.p_ctrl_cback)(avct_ccb_to_idx(p_data->p_ccb), tAVCT_EVENT::BROWSE_DISCONN_CFM,
                                    AvctResult::kSuccess, nullptr);
}

/*******************************************************************************
 *
 * Function         avct_bcb_open_ind
 *
 * Description      Handle an LL_OPEN event.
 *                  For the allocated ccb already bound to the bcb, send a
 *                  connect event. For the unbound ccb with a new profile ID,
 *                  bind that ccb to the bcb with the same bd_addr and send a
 *                  connect event.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_open_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];
  tAVCT_CCB* p_ccb_bind = nullptr;

  for (uint8_t idx = 0; idx < AVCT_NUM_CONN; idx++, p_ccb++) {
    if (!p_ccb->allocated) {
      continue;
    }

    /* if ccb allocated and bound to this bcb send connect confirm event */
    if (p_ccb->p_bcb == p_bcb) {
      p_ccb_bind = p_ccb;
      p_ccb->cc.p_ctrl_cback(idx, tAVCT_EVENT::BROWSE_CONN_CFM, AvctResult::kSuccess,
                             &p_ccb->p_lcb->peer_addr);
    } else if ((p_ccb->p_bcb == nullptr) && (p_ccb->p_lcb != nullptr) &&
               p_bcb->peer_addr == p_ccb->p_lcb->peer_addr) {
      /* if unbound acceptor and lcb allocated and bd_addr are the same for bcb
         and lcb */
      /* bind bcb to ccb and send connect ind event */
      p_ccb_bind = p_ccb;
      p_ccb->p_bcb = p_bcb;
      p_ccb->cc.p_ctrl_cback(idx, tAVCT_EVENT::BROWSE_CONN_IND, AvctResult::kSuccess,
                             &p_ccb->p_lcb->peer_addr);
    }
  }

  /* if no ccbs bound to this lcb, disconnect */
  if (p_ccb_bind == nullptr) {
    log::warn("Ignoring incoming browse request and closing channel from peer:{} lcid:0x{:04x}",
              p_bcb->peer_addr, p_bcb->ch_lcid);
    avct_bcb_event(p_bcb, AVCT_LCB_INT_CLOSE_EVT, p_data);
    return;
  }

  if (!p_bcb->p_tx_msg) {
    log::warn("Received browse packet with no browse data peer:{} lcid:0x{:04x}", p_bcb->peer_addr,
              p_bcb->ch_lcid);
    return;
  }

  tAVCT_UL_MSG ul_msg = {
          .p_buf = p_bcb->p_tx_msg,
          .p_ccb = p_ccb_bind,
          .label = (uint8_t)(p_bcb->p_tx_msg->layer_specific & 0xFF),
          .cr = (uint8_t)((p_bcb->p_tx_msg->layer_specific & 0xFF00) >> 8),
  };
  p_bcb->p_tx_msg->layer_specific = AVCT_DATA_BROWSE;
  p_bcb->p_tx_msg = nullptr;

  /* send msg event to bcb */
  tAVCT_LCB_EVT avct_lcb_evt = {
          .ul_msg = ul_msg,
  };
  avct_bcb_event(p_bcb, AVCT_LCB_UL_MSG_EVT, &avct_lcb_evt);
}

/*******************************************************************************
 *
 * Function         avct_bcb_open_fail
 *
 * Description      L2CAP channel open attempt failed.  Mark the ccbs
 *                  as nullptr bcb.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_open_fail(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* /* p_data */) {
  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];

  for (uint8_t idx = 0; idx < AVCT_NUM_CONN; idx++, p_ccb++) {
    if (p_ccb->allocated && (p_ccb->p_bcb == p_bcb)) {
      p_ccb->p_bcb = nullptr;
    }
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_close_ind
 *
 * Description      L2CAP channel closed by peer.  Deallocate any initiator
 *                  ccbs on this lcb and send disconnect ind event.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_close_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* /* p_data */) {
  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];
  tAVCT_LCB* p_lcb = avct_lcb_by_bcb(p_bcb);

  for (uint8_t idx = 0; idx < AVCT_NUM_CONN; idx++, p_ccb++) {
    if (p_ccb->allocated && (p_ccb->p_bcb == p_bcb)) {
      if (p_ccb->cc.role == AVCT_ROLE_INITIATOR) {
        (*p_ccb->cc.p_ctrl_cback)(idx, tAVCT_EVENT::BROWSE_DISCONN_CFM, AvctResult::kSuccess,
                                  &p_lcb->peer_addr);
      } else {
        (*p_ccb->cc.p_ctrl_cback)(idx, tAVCT_EVENT::BROWSE_DISCONN_IND, AvctResult::kSuccess,
                                  &p_lcb->peer_addr);
      }
      p_ccb->p_bcb = nullptr;
    }
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_close_cfm
 *
 * Description      L2CAP channel closed by us.  Deallocate any initiator
 *                  ccbs on this lcb and send disconnect ind or cfm event.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_close_cfm(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  /* Whether BCB initiated channel close */
  const bool ch_close = p_bcb->ch_close;
  p_bcb->ch_close = false;
  p_bcb->allocated = 0;

  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];
  for (uint8_t idx = 0; idx < AVCT_NUM_CONN; idx++, p_ccb++) {
    if (p_ccb->allocated && (p_ccb->p_bcb == p_bcb)) {
      /* if this ccb initiated close send disconnect cfm otherwise ind */
      tAVCT_EVENT event =
              ch_close ? tAVCT_EVENT::BROWSE_DISCONN_CFM : tAVCT_EVENT::BROWSE_DISCONN_IND;
      tAVCT_CTRL_CBACK* p_cback = p_ccb->cc.p_ctrl_cback;
      p_ccb->p_bcb = nullptr;
      if (p_ccb->p_lcb == nullptr) {
        avct_ccb_dealloc(p_ccb);
      }
      (*p_cback)(idx, event, l2cap_to_avct_result(p_data->result), &p_bcb->peer_addr);
    }
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_bind_conn
 *
 * Description      Bind ccb to lcb and send connect cfm event.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_bind_conn(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  tAVCT_LCB* p_lcb = avct_lcb_by_bcb(p_bcb);
  p_data->p_ccb->p_bcb = p_bcb;
  (*p_data->p_ccb->cc.p_ctrl_cback)(avct_ccb_to_idx(p_data->p_ccb), tAVCT_EVENT::BROWSE_CONN_CFM,
                                    AvctResult::kSuccess, &p_lcb->peer_addr);
}

/*******************************************************************************
 *
 * Function         avct_bcb_chk_disc
 *
 * Description      A ccb wants to close; if it is the last ccb on this lcb,
 *                  close channel.  Otherwise just deallocate and call
 *                  callback.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_chk_disc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  p_bcb->ch_close = avct_bcb_get_last_ccb_index(p_bcb, p_data->p_ccb);
  if (p_bcb->ch_close) {
    avct_bcb_event(p_bcb, AVCT_LCB_INT_CLOSE_EVT, p_data);
    return;
  }

  avct_bcb_unbind_disc(p_bcb, p_data);
}

/*******************************************************************************
 *
 * Function         avct_bcb_chnl_disc
 *
 * Description      Disconnect L2CAP channel.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_chnl_disc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* /* p_data */) {
  avct_l2c_br_disconnect(p_bcb->ch_lcid);
}

/*******************************************************************************
 *
 * Function         avct_bcb_bind_fail
 *
 * Description      Deallocate ccb and call callback with connect event
 *                  with failure result.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_bind_fail(tAVCT_BCB* /* p_bcb */, tAVCT_LCB_EVT* p_data) {
  p_data->p_ccb->p_bcb = nullptr;
  (*p_data->p_ccb->cc.p_ctrl_cback)(avct_ccb_to_idx(p_data->p_ccb), tAVCT_EVENT::BROWSE_CONN_CFM,
                                    AvctResult::kFail, nullptr);
}

/*******************************************************************************
 *
 * Function         avct_bcb_cong_ind
 *
 * Description      Handle congestion indication from L2CAP.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_cong_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];
  tAVCT_LCB* p_lcb = avct_lcb_by_bcb(p_bcb);

  /* set event */
  tAVCT_EVENT event =
          (p_data->cong) ? tAVCT_EVENT::BROWSE_CONG_IND : tAVCT_EVENT::BROWSE_UNCONG_IND;

  /* send event to all ccbs on this lcb */
  for (uint8_t idx = 0; idx < AVCT_NUM_CONN; idx++, p_ccb++) {
    if (p_ccb->allocated && (p_ccb->p_bcb == p_bcb)) {
      (*p_ccb->cc.p_ctrl_cback)(idx, event, AvctResult::kSuccess, &p_lcb->peer_addr);
    }
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_discard_msg
 *
 * Description      Discard a message sent in from the API.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_discard_msg(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  osi_free_and_reset((void**)&p_bcb->p_tx_msg);

  /* if control channel is up, save the message and open the browsing channel */
  if (p_data->ul_msg.p_ccb->p_lcb == nullptr) {
    osi_free_and_reset((void**)&p_data->ul_msg.p_buf);
    return;
  }
  p_bcb->p_tx_msg = p_data->ul_msg.p_buf;

  if (p_bcb->p_tx_msg) {
    p_bcb->p_tx_msg->layer_specific = (p_data->ul_msg.cr << 8) + p_data->ul_msg.label;

    /* the channel is closed, opening or closing - open it again */
    log::verbose("ch_state:{} bcb_allocated:{} ccb_lcb_allocated:{}",
                 avct_ch_state_text(p_bcb->ch_state), p_bcb->allocated,
                 p_data->ul_msg.p_ccb->p_lcb->allocated);
    p_bcb->allocated = p_data->ul_msg.p_ccb->p_lcb->allocated;
    avct_bcb_event(p_bcb, AVCT_LCB_UL_BIND_EVT, (tAVCT_LCB_EVT*)&(p_data->ul_msg.p_ccb));
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_send_msg_internal
 *
 * Description      Build and send an AVCTP message on the browse channel.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
static void avct_bcb_send_msg_internal(tAVCT_BCB* p_bcb, BT_HDR* p_buf, uint8_t label, uint8_t cr,
                                       uint16_t pid) {
  const uint8_t pkt_type = AVCT_PKT_TYPE_SINGLE;
  uint8_t hdr_len = avct_lcb_pkt_type_len[pkt_type];

  p_buf->len += hdr_len;
  p_buf->offset -= hdr_len;
  uint8_t* p = (uint8_t*)(p_buf + 1) + p_buf->offset;

  AVCT_BUILD_HDR(p, label, pkt_type, cr);
  UINT16_TO_BE_STREAM(p, pid);

  p_buf->layer_specific = AVCT_DATA_BROWSE;

  if (stack::l2cap::get_interface().L2CA_DataWrite(p_bcb->ch_lcid, p_buf) !=
      tL2CAP_DW_RESULT::SUCCESS) {
    log::warn("Unable to write L2CAP data peer:{} cid:0x{:04x}", p_bcb->peer_addr, p_bcb->ch_lcid);
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_send_msg
 *
 * Description      Build and send an AVCTP message.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_send_msg(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  // store msg len
  uint16_t curr_msg_len = p_data->ul_msg.p_buf->len;

  // initialize packet type and other stuff
  if (curr_msg_len > (p_bcb->peer_mtu - AVCT_HDR_LEN_SINGLE)) {
    log::error("peer:{} msg_len:{} exceeds peer mtu:{} header-{}", p_bcb->peer_addr, curr_msg_len,
               p_bcb->peer_mtu, AVCT_HDR_LEN_SINGLE);
    osi_free_and_reset((void**)&p_data->ul_msg.p_buf);
    return;
  }

  avct_bcb_send_msg_internal(p_bcb, p_data->ul_msg.p_buf, p_data->ul_msg.label, p_data->ul_msg.cr,
                             p_data->ul_msg.p_ccb->cc.profile_id);
}

/*******************************************************************************
 *
 * Function         avct_bcb_free_msg_ind
 *
 * Description      Discard an incoming AVCTP message.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_free_msg_ind(tAVCT_BCB* /* p_bcb */, tAVCT_LCB_EVT* p_data) {
  if (p_data) {
    osi_free_and_reset((void**)&p_data->p_buf);
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_msg_ind
 *
 * Description      Handle an incoming AVCTP browse message.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_bcb_msg_ind(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* p_data) {
  if ((p_data == nullptr) || (p_data->p_buf == nullptr)) {
    log::warn("Event or user data is nullptr dropping packet peer:{}", p_bcb->peer_addr);
    return;
  }

  // this p_buf is to be reported through p_msg_browse_cback. The layer_specific
  // needs to be set properly to indicate that it is received through
  // browsing channel
  p_data->p_buf->layer_specific = AVCT_DATA_BROWSE;

  if (p_data->p_buf->len == 0) {
    osi_free_and_reset((void**)&p_data->p_buf);
    return;
  }

  // check for fragmented packet; browse packets cannot be fragmented
  // Only the single packet type is allowed for the browsing channel.
  // Primary citation: A/V Remote Control Profile 1.6.3, Section 5.1.2
  // Supporting citation: A/V Remote Control Profile 1.6.3, Section 4.1.6
  if (is_packet_fragment(p_data->p_buf)) {
    log::warn("Fragmentation not allowed. drop it");
    osi_free_and_reset((void**)&p_data->p_buf);
    return;
  }

  if (p_data->p_buf->len < AVCT_HDR_LEN_SINGLE) {
    log::warn("Invalid AVCTP packet peer:{} length:{} must be at least:{}", p_bcb->peer_addr,
              p_data->p_buf->len, AVCT_HDR_LEN_SINGLE);
    osi_free_and_reset((void**)&p_data->p_buf);
    return;
  }

  const uint8_t* p = (uint8_t*)(p_data->p_buf + 1) + p_data->p_buf->offset;

  // parse header byte
  uint8_t label, type, cr_ipid;
  AVCT_PARSE_HDR(p, label, type, cr_ipid);

  // parse profile ID
  uint16_t profile_id;
  BE_STREAM_TO_UINT16(profile_id, p);

  // check for invalid cr_ipid
  if (cr_ipid == AVCT_CR_IPID_INVALID) {
    log::warn("Invalid cr_ipid:{} peer:{}", cr_ipid, p_bcb->peer_addr);
    osi_free_and_reset((void**)&p_data->p_buf);
    return;
  }

  tAVCT_LCB* p_lcb = avct_lcb_by_bcb(p_bcb);

  if (btif_av_src_sink_coexist_enabled()) {
    bool bind = avct_msg_ind_for_src_sink_coexist(p_lcb, p_data, label, cr_ipid, profile_id, true);
    osi_free_and_reset((void**)&p_data->p_buf);
    if (bind) {
      return;
    }
  } else {
    // lookup profile ID
    tAVCT_CCB* p_ccb = avct_lcb_has_profile_id(p_lcb, profile_id);
    if (p_ccb) {
      // profile ID found; send msg up, adjust bt hdr and call msg callback
      p_data->p_buf->offset += AVCT_HDR_LEN_SINGLE;
      p_data->p_buf->len -= AVCT_HDR_LEN_SINGLE;
      tAVCT_MSG_CBACK* p_cback = p_ccb->cc.p_msg_browse_cback;
      if (p_cback) {
        (*p_cback)(avct_ccb_to_idx(p_ccb), label, cr_ipid, p_data->p_buf);
      } else {
        log::warn("Received browse packet but browse callback is null. Dropping.");
        osi_free_and_reset((void**)&p_data->p_buf);
      }
      return;
    }
  }

  // profile ID not found; drop message
  log::warn("No ccb for profile_id=0x{:04x} peer:{}", profile_id, p_bcb->peer_addr);
  osi_free_and_reset((void**)&p_data->p_buf);

  // if command send reject
  if (cr_ipid == AVCT_CMD) {
    BT_HDR* p_buf = (BT_HDR*)osi_malloc(AVRC_CMD_BUF_SIZE);
    p_buf->len = 0;
    p_buf->offset = AVCT_MSG_OFFSET;

    avct_bcb_send_msg_internal(p_bcb, p_buf, label, AVCT_REJ, profile_id);
  }
}

/*******************************************************************************
 *
 * Function         avct_bcb_dealloc
 *
 * Description      Deallocate a browse control block.
 *
 *
 * Returns          void.
 *
 ******************************************************************************/
void avct_bcb_dealloc(tAVCT_BCB* p_bcb, tAVCT_LCB_EVT* /* p_data */) {
  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];

  log::verbose("BCB allocated:{}", p_bcb->allocated);

  for (uint8_t idx = 0; idx < AVCT_NUM_CONN; idx++, p_ccb++) {
    /* if ccb allocated and */
    if ((p_ccb->allocated) && (p_ccb->p_bcb == p_bcb)) {
      p_ccb->p_bcb = nullptr;
      log::verbose("used by ccb idx:{}", idx);
      break;
    }
  }

  /* the browsing channel is down. Check if we have pending messages */
  osi_free_and_reset((void**)&p_bcb->p_tx_msg);
  memset(p_bcb, 0, sizeof(tAVCT_BCB));
}

/*******************************************************************************
 *
 * Function         avct_close_bcb
 *
 * Description      this function is called right before LCB disconnects.
 *
 *
 * Returns          Nothing.
 *
 ******************************************************************************/
void avct_close_bcb(tAVCT_LCB* p_lcb, tAVCT_LCB_EVT* p_data) {
  tAVCT_BCB* p_bcb = avct_bcb_by_lcb(p_lcb);
  if (p_bcb->allocated) {
    avct_bcb_event(p_bcb, AVCT_LCB_UL_UNBIND_EVT, p_data);
  }
}

/*******************************************************************************
 *
 * Function         avct_lcb_by_bcb
 *
 * Description      This lookup function finds the lcb for a bcb.
 *
 * Returns          pointer to the lcb.
 *
 ******************************************************************************/
tAVCT_LCB* avct_lcb_by_bcb(tAVCT_BCB* p_bcb) { return &avct_cb.lcb[p_bcb->allocated - 1]; }

/*******************************************************************************
 *
 * Function         avct_bcb_by_lcb
 *
 * Description      This lookup function finds the bcb for a lcb.
 *
 * Returns          pointer to the lcb.
 *
 ******************************************************************************/
tAVCT_BCB* avct_bcb_by_lcb(tAVCT_LCB* p_lcb) { return &avct_cb.bcb[p_lcb->allocated - 1]; }

/*******************************************************************************
 *
 * Function         avct_bcb_get_last_ccb_index
 *
 * Description      See if given ccb is only one on the bcb.
 *
 *
 * Returns          0, if ccb is last,  (ccb index + 1) otherwise.
 *
 ******************************************************************************/
uint8_t avct_bcb_get_last_ccb_index(tAVCT_BCB* p_bcb, tAVCT_CCB* p_ccb_last) {
  tAVCT_CCB* p_ccb = &avct_cb.ccb[0];
  uint8_t idx = 0;

  for (uint8_t i = 0; i < AVCT_NUM_CONN; i++, p_ccb++) {
    if (p_ccb->allocated && (p_ccb->p_bcb == p_bcb)) {
      if (p_ccb != p_ccb_last) {
        return 0;
      }
      idx = i + 1;
    }
  }
  return idx;
}

/*******************************************************************************
 *
 * Function         avct_bcb_by_lcid
 *
 * Description      Find the BCB associated with the L2CAP LCID
 *
 *
 * Returns          pointer to the lcb, or nullptr if none found.
 *
 ******************************************************************************/
tAVCT_BCB* avct_bcb_by_lcid(uint16_t lcid) {
  tAVCT_BCB* p_bcb = &avct_cb.bcb[0];
  int idx;

  for (idx = 0; idx < AVCT_NUM_LINKS; idx++, p_bcb++) {
    if (p_bcb->allocated && ((p_bcb->ch_lcid == lcid) || (p_bcb->conflict_lcid == lcid))) {
      return p_bcb;
    }
  }

  /* out of lcbs */
  log::warn("No bcb for lcid 0x{:04x}", lcid);
  return nullptr;
}
