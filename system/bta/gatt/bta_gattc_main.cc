/******************************************************************************
 *
 *  Copyright 2003-2012 Broadcom Corporation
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
 *  This file contains the GATT client main functions and state machine.
 *
 ******************************************************************************/
#define LOG_TAG "bta_gattc_main"

#include <base/functional/bind.h>
#include <bluetooth/log.h>

#include "bta/gatt/bta_gattc_int.h"
#include "internal_include/bt_target.h"
#include "osi/include/allocator.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/main_thread.h"

using namespace bluetooth;

/*****************************************************************************
 * Global data
 ****************************************************************************/

/* GATTC control block */
tBTA_GATTC_CB bta_gattc_cb;

/* State machine event handling function for GATTC */
void bta_gattc_sm_execute(tBTA_GATTC_CLCB* p_clcb, tBTA_GATTC_DATA data) {
  tBTA_GATTC_STATE in_state = p_clcb->p_srcb->state;
  uint16_t event = data.event;

  log::verbose("State {:#x} [{}], Event {:#x}[{}], Addr {}", in_state,
               bta_clcb_state_text(in_state), event, bta_gattc_evt_code_text(event), p_clcb->bda);

  /* if service discovery is in progress, queue commands, don't send them */
  if (in_state == BTA_GATTC_DISCOVER_ST) {
    bta_gattc_q_cmd(p_clcb, std::move(data));
    return;
  }

  switch (event) {
    case BTA_GATTC_API_READ_EVT:
      bta_gattc_read(p_clcb, std::move(data));
      break;
    case BTA_GATTC_API_WRITE_EVT:
      bta_gattc_write(p_clcb, std::move(data));
      break;
    case BTA_GATTC_API_EXEC_EVT:
      bta_gattc_execute(p_clcb, std::move(data));
      break;
    case BTA_GATTC_API_CFG_MTU_EVT:
      bta_gattc_cfg_mtu(p_clcb, std::move(data));
      break;
    case BTA_GATTC_API_SEARCH_EVT:
      bta_gattc_search(p_clcb, std::move(data));
      break;
  }
}

/* GATT client main event handling function. */
static void bta_gattc_hdl_event(tCONN_ID conn_id, tBTA_GATTC_DATA data) {
  log::verbose("Event:{}, conn_id: {:#x} ", bta_gattc_evt_code_text(data.event), conn_id);
  tBTA_GATTC_CLCB* p_clcb = bta_gattc_find_clcb_by_conn_id(conn_id);

  if (p_clcb == nullptr) {
    log::error("Ignore unknown conn ID: {}", conn_id);
    return;
  }

  bta_gattc_sm_execute(p_clcb, std::move(data));
}

static void bta_gatt_event(tCONN_ID conn_id, tBTA_GATTC_DATA data) {
  log::verbose("Event 0x{:x}", data.event);
  /* get subsystem id from event */
  uint8_t id = (uint8_t)(data.event >> 8);

  /* verify id and call subsystem event handler */
  if (id == BTA_ID_GATTC && bta_gattc_cb.state == BTA_GATTC_STATE_ENABLED) {
    bta_gattc_hdl_event(conn_id, std::move(data));
  } else {
    log::error("Ignoring receipt of unregistered event id:{}", id);
  }
}

void bta_gatt_handle_msg(tCONN_ID conn_id, tBTA_GATTC_DATA data) {
  if (!do_in_main_thread(base::BindOnce(&bta_gatt_event, conn_id, std::move(data)))) {
    log::error("do_in_main_thread failed");
  }
}
