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
  tBTA_GATTC_STATE state = p_clcb->p_srcb->state;
  uint16_t event = data.event;

  log::verbose("State {}, Event {:#x}[{}], Addr {}", bta_clcb_state_text(state), event,
               bta_gattc_evt_code_text(event), p_clcb->bda);

  /* if service discovery is in progress, queue commands, don't send them */
  if (state == BTA_GATTC_DISCOVER_ST) {
    bta_gattc_enqueue(p_clcb, std::move(data));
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
    case BTA_GATTC_API_SEARCH_EVT:
      bta_gattc_search(p_clcb, std::move(data));
      break;
  }
}

tBTA_GATTC_CLCB* bta_gattc_find_connected_clcb(tCONN_ID conn_id) {
  tBTA_GATTC_CLCB* p_clcb = bta_gattc_find_clcb_by_conn_id(conn_id);
  if (p_clcb == nullptr || p_clcb->bta_conn_id == 0) {
    return nullptr;
  }
  return p_clcb;
}

static void bta_gatt_event(tCONN_ID conn_id, tBTA_GATTC_DATA data) {
  if (bta_gattc_cb.state != BTA_GATTC_STATE_ENABLED) {
    return;
  }

  tBTA_GATTC_CLCB* p_clcb = bta_gattc_find_clcb_by_conn_id(conn_id);
  if (!p_clcb) {
    log::error("Ignore unknown conn_id: {}, for event {}", conn_id,
               bta_gattc_evt_code_text(data.event));
    return;
  }

  bta_gattc_sm_execute(p_clcb, std::move(data));
}

void bta_gatt_handle_msg(tCONN_ID conn_id, tBTA_GATTC_DATA data) {
  if (!do_in_main_thread(base::BindOnce(&bta_gatt_event, conn_id, std::move(data)))) {
    log::error("do_in_main_thread failed");
  }
}
