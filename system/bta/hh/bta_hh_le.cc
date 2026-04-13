/******************************************************************************
 *
 *  Copyright 2009-2013 Broadcom Corporation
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

#define LOG_TAG "ble_bta_hh"

#include <base/functional/bind.h>
#include <base/functional/callback.h>
#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/bt_transport.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>
#include <string.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <list>
#include <utility>
#include <vector>

#include "bta/hh/bta_hh_int.h"
#include "bta/include/bta_gatt_queue.h"
#include "bta/include/bta_hh_co.h"
#include "bta/include/bta_le_audio_api.h"
#include "bta_api.h"
#include "bta_gatt_api.h"
#include "bta_hh_api.h"
#include "device/include/interop.h"
#include "gatt/database.h"
#include "hardware/bt_gatt_types.h"
#include "osi/include/allocator.h"
#include "osi/include/osi.h"    // ARRAY_SIZE
#include "stack/btm/btm_sec.h"  // BTM_
#include "stack/include/bt_hdr.h"
#include "stack/include/bt_types.h"
#include "stack/include/bt_uuid16.h"
#include "stack/include/btm_ble_api_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_log_history.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/btm_status.h"
#include "stack/include/gatt_api.h"
#include "stack/include/gattdefs.h"
#include "stack/include/hiddefs.h"
#include "stack/include/l2cap_interface.h"
#include "stack/include/main_thread.h"
#include "stack/include/srvc_api.h"  // tDIS_VALUE

using bluetooth::Uuid;
using std::vector;
using namespace bluetooth;

#define BTA_HH_APP_ID_LE 0xff

#define BTA_HH_LE_PROTO_BOOT_MODE 0x00
#define BTA_HH_LE_PROTO_REPORT_MODE 0x01

#define BTA_LE_HID_RTP_UUID_MAX 5

#define HID_PREFERRED_SERVICE_INDEX_3 3

namespace {

constexpr char kBtmLogTag[] = "LE HIDH";
}

static const uint16_t bta_hh_uuid_to_rtp_type[BTA_LE_HID_RTP_UUID_MAX][2] = {
        {GATT_UUID_HID_REPORT, BTA_HH_RPTT_INPUT},
        {GATT_UUID_HID_BT_KB_INPUT, BTA_HH_RPTT_INPUT},
        {GATT_UUID_HID_BT_KB_OUTPUT, BTA_HH_RPTT_OUTPUT},
        {GATT_UUID_HID_BT_MOUSE_INPUT, BTA_HH_RPTT_INPUT},
        {GATT_UUID_BATTERY_LEVEL, BTA_HH_RPTT_INPUT}};

extern const tBTA_GATTC_CBACK bta_hh_le_callbacks;
static void bta_hh_le_add_dev_bg_conn(tBTA_HH_DEV_CB* p_cb);
static void bta_hh_process_cache_rpt(tBTA_HH_DEV_CB* p_cb, tBTA_HH_RPT_CACHE_ENTRY* p_rpt_cache,
                                     uint8_t num_rpt);
static bool bta_hh_le_iso_data_callback(const RawAddress& addr, uint16_t cis_conn_hdl,
                                        uint8_t* data, uint16_t size, uint32_t timestamp);

static const char* bta_hh_le_rpt_name[4] = {"UNKNOWN", "INPUT", "OUTPUT", "FEATURE"};

/*******************************************************************************
 *
 * Function         bta_hh_le_hid_report_dbg
 *
 * Description      debug function to print out all HID report available on
 *                  remote device.
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_hh_le_hid_report_dbg(tBTA_HH_DEV_CB* p_cb) {
  log::verbose("HID Report DB");

  if (p_cb->hid_srvc.state < BTA_HH_SERVICE_DISCOVERED) {
    return;
  }

  tBTA_HH_LE_RPT* p_rpt = &p_cb->hid_srvc.report[0];

  for (int j = 0; j < BTA_HH_LE_RPT_MAX; j++, p_rpt++) {
    const char* rpt_name = "Unknown";

    if (!p_rpt->in_use) {
      break;
    }

    if (p_rpt->uuid == GATT_UUID_HID_REPORT) {
      rpt_name = "Report";
    }
    if (p_rpt->uuid == GATT_UUID_HID_BT_KB_INPUT) {
      rpt_name = "Boot KB Input";
    }
    if (p_rpt->uuid == GATT_UUID_HID_BT_KB_OUTPUT) {
      rpt_name = "Boot KB Output";
    }
    if (p_rpt->uuid == GATT_UUID_HID_BT_MOUSE_INPUT) {
      rpt_name = "Boot MI Input";
    }

    log::verbose(
            "\t\t[{}-0x{:04x}] [Type:{}], [ReportID:{}] [srvc_inst_id:{}] "
            "[char_inst_id:{}] [Clt_cfg:{}]",
            rpt_name, p_rpt->uuid,
            ((p_rpt->rpt_type < 4) ? bta_hh_le_rpt_name[p_rpt->rpt_type] : "UNKNOWN"),
            p_rpt->rpt_id, p_rpt->srvc_inst_id, p_rpt->char_inst_id, p_rpt->client_cfg_value);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_uuid_to_str
 *
 * Description
 *
 * Returns          void
 *
 ******************************************************************************/
static const char* bta_hh_uuid_to_str(uint16_t uuid) {
  switch (uuid) {
    case GATT_UUID_HID_INFORMATION:
      return "GATT_UUID_HID_INFORMATION";
    case GATT_UUID_HID_REPORT_MAP:
      return "GATT_UUID_HID_REPORT_MAP";
    case GATT_UUID_HID_CONTROL_POINT:
      return "GATT_UUID_HID_CONTROL_POINT";
    case GATT_UUID_HID_REPORT:
      return "GATT_UUID_HID_REPORT";
    case GATT_UUID_HID_PROTO_MODE:
      return "GATT_UUID_HID_PROTO_MODE";
    case GATT_UUID_HID_BT_KB_INPUT:
      return "GATT_UUID_HID_BT_KB_INPUT";
    case GATT_UUID_HID_BT_KB_OUTPUT:
      return "GATT_UUID_HID_BT_KB_OUTPUT";
    case GATT_UUID_HID_BT_MOUSE_INPUT:
      return "GATT_UUID_HID_BT_MOUSE_INPUT";
    case GATT_UUID_CHAR_CLIENT_CONFIG:
      return "GATT_UUID_CHAR_CLIENT_CONFIG";
    case GATT_UUID_EXT_RPT_REF_DESCR:
      return "GATT_UUID_EXT_RPT_REF_DESCR";
    case GATT_UUID_RPT_REF_DESCR:
      return "GATT_UUID_RPT_REF_DESCR";
    default:
      return "Unknown UUID";
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_enable
 *
 * Description      initialize LE HID related functionality
 *
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_enable(void) {
  uint8_t xx;

  bta_hh_cb.gatt_if = BTA_GATTS_INVALID_IF;

  for (xx = 0; xx < ARRAY_SIZE(bta_hh_cb.le_cb_index); xx++) {
    bta_hh_cb.le_cb_index[xx] = BTA_HH_IDX_INVALID;
  }

  BTA_GATTC_AppRegister("hid", &bta_hh_le_callbacks,
                        base::Bind([](tGATT_IF client_id, uint8_t r_status) {
                          tBTA_HH bta_hh;
                          bta_hh.status = BTHH_ERR;

                          if (r_status == GATT_SUCCESS) {
                            bta_hh_cb.gatt_if = client_id;
                            bta_hh.status = BTHH_OK;
                          } else {
                            bta_hh_cb.gatt_if = BTA_GATTS_INVALID_IF;
                          }

                          /* null check is needed in case HID profile is shut
                           * down before BTA_GATTC_AppRegister is done */
                          if (bta_hh_cb.p_cback) {
                            /* signal BTA call back event */
                            (*bta_hh_cb.p_cback)(BTA_HH_ENABLE_EVT, &bta_hh);
                          }
                        }),
                        false);

  LeAudioClient::RegisterIsoDataConsumer(bta_hh_le_iso_data_callback);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_deregister
 *
 * Description      De-register BTA HH from BTA GATTC
 *
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_deregister(void) {
  BTA_GATTC_AppDeregister(bta_hh_cb.gatt_if);
  bta_hh_cleanup_disable(static_cast<bthh_status_t>(GATT_SUCCESS));
}

/******************************************************************************
 *
 * Function         bta_hh_le_get_le_cb
 *
 * Description      Allocate bta_hh_cb.le_cb_index
 *
 * Parameters:
 *
 ******************************************************************************/
static uint8_t bta_hh_le_get_le_dev_hdl(uint8_t cb_index) {
  uint8_t available_handle = BTA_HH_IDX_INVALID;
  for (uint8_t i = 0; i < ARRAY_SIZE(bta_hh_cb.le_cb_index); i++) {
    if (bta_hh_cb.le_cb_index[i] == cb_index) {
      return BTA_HH_GET_LE_DEV_HDL(i);
    } else if (available_handle == BTA_HH_IDX_INVALID &&
               bta_hh_cb.le_cb_index[i] == BTA_HH_IDX_INVALID) {
      available_handle = BTA_HH_GET_LE_DEV_HDL(i);
    }
  }
  return available_handle;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_open_conn
 *
 * Description      open a GATT connection first.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_hh_le_open_conn(tBTA_HH_DEV_CB* p_cb, bool direct) {
  p_cb->hid_handle = bta_hh_le_get_le_dev_hdl(p_cb->index);
  if (p_cb->hid_handle == BTA_HH_IDX_INVALID) {
    bthh_status_t status = BTHH_ERR_NO_RES;
    bta_hh_sm_execute(p_cb, BTA_HH_SDP_CMPL_EVT, (tBTA_HH_DATA*)&status);
    return;
  }

  bta_hh_cb.le_cb_index[BTA_HH_GET_LE_CB_IDX(p_cb->hid_handle)] = p_cb->index;  // Update index map
  if (!direct) {
    // don't reconnect unbonded device
    if (!get_security_client_interface().BTM_IsBonded(p_cb->link_spec.addrt.bda,
                                                          BT_TRANSPORT_LE)) {
      return;
    }
    log::debug("Add {} to background connection list", p_cb->link_spec);
    bta_hh_le_add_dev_bg_conn(p_cb);
    return;
  }

  BTA_GATTC_Open(bta_hh_cb.gatt_if, p_cb->link_spec.addrt.bda, BTM_BLE_DIRECT_CONNECTION);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_find_dev_cb_by_conn_id
 *
 * Description      Utility function find a device control block by connection
 *                  ID.
 *
 ******************************************************************************/
static tBTA_HH_DEV_CB* bta_hh_le_find_dev_cb_by_conn_id(tCONN_ID conn_id) {
  for (uint8_t i = 0; i < BTA_HH_MAX_DEVICE; i++) {
    tBTA_HH_DEV_CB* p_dev_cb = &bta_hh_cb.kdev[i];
    if (p_dev_cb->in_use && p_dev_cb->conn_id == conn_id) {
      return p_dev_cb;
    }
  }
  return nullptr;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_find_dev_cb_by_addr_transport
 *
 * Description      Utility function find a device control block by ACL link
 *                  specification.
 *
 ******************************************************************************/
static tBTA_HH_DEV_CB* bta_hh_le_find_dev_cb_by_bda(const AclLinkSpec& link_spec) {
  for (uint8_t i = 0; i < BTA_HH_MAX_DEVICE; i++) {
    tBTA_HH_DEV_CB* p_dev_cb = &bta_hh_cb.kdev[i];
    if (p_dev_cb->in_use && p_dev_cb->link_spec.addrt.bda == link_spec.addrt.bda &&
        p_dev_cb->link_spec.transport == BT_TRANSPORT_LE) {
      return p_dev_cb;
    }
  }
  return nullptr;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_find_service_inst_by_battery_inst_id
 *
 * Description      find HID service instance ID by battery service instance ID
 *
 ******************************************************************************/
static uint8_t bta_hh_le_find_service_inst_by_battery_inst_id(tBTA_HH_DEV_CB* p_cb,
                                                              uint8_t ba_inst_id) {
  if (p_cb->hid_srvc.state >= BTA_HH_SERVICE_DISCOVERED &&
      p_cb->hid_srvc.incl_srvc_inst == ba_inst_id) {
    return p_cb->hid_srvc.srvc_inst_id;
  }
  return BTA_HH_IDX_INVALID;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_find_report_entry
 *
 * Description      find the report entry by service instance and report UUID
 *                  and instance ID
 *
 ******************************************************************************/
static tBTA_HH_LE_RPT* bta_hh_le_find_report_entry(tBTA_HH_DEV_CB* p_cb,
                                                   uint8_t srvc_inst_id, /* service instance ID */
                                                   uint16_t rpt_uuid, uint16_t char_inst_id) {
  uint8_t i;
  uint8_t hid_inst_id = srvc_inst_id;
  tBTA_HH_LE_RPT* p_rpt;

  if (rpt_uuid == GATT_UUID_BATTERY_LEVEL) {
    hid_inst_id = bta_hh_le_find_service_inst_by_battery_inst_id(p_cb, srvc_inst_id);

    if (hid_inst_id == BTA_HH_IDX_INVALID) {
      return NULL;
    }
  }

  p_rpt = &p_cb->hid_srvc.report[0];

  for (i = 0; i < BTA_HH_LE_RPT_MAX; i++, p_rpt++) {
    if (p_rpt->uuid == rpt_uuid && p_rpt->srvc_inst_id == srvc_inst_id &&
        p_rpt->char_inst_id == char_inst_id) {
      return p_rpt;
    }
  }
  return NULL;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_find_rpt_by_idtype
 *
 * Description      find a report entry by report ID and protocol mode
 *
 * Returns          void
 *
 ******************************************************************************/
static tBTA_HH_LE_RPT* bta_hh_le_find_rpt_by_idtype(tBTA_HH_LE_RPT* p_head, uint8_t mode,
                                                    tBTA_HH_RPT_TYPE r_type, uint8_t rpt_id) {
  tBTA_HH_LE_RPT* p_rpt = p_head;
  uint8_t i;

  log::verbose("r_type:{} rpt_id:{}", r_type, rpt_id);

  for (i = 0; i < BTA_HH_LE_RPT_MAX; i++, p_rpt++) {
    if (p_rpt->in_use && p_rpt->rpt_id == rpt_id && r_type == p_rpt->rpt_type) {
      /* return battery report w/o condition */
      if (p_rpt->uuid == GATT_UUID_BATTERY_LEVEL) {
        return p_rpt;
      }

      if (mode == BTA_HH_PROTO_RPT_MODE && p_rpt->uuid == GATT_UUID_HID_REPORT) {
        return p_rpt;
      }

      if (mode == BTA_HH_PROTO_BOOT_MODE && (p_rpt->uuid >= GATT_UUID_HID_BT_KB_INPUT &&
                                             p_rpt->uuid <= GATT_UUID_HID_BT_MOUSE_INPUT)) {
        return p_rpt;
      }
    }
  }
  return NULL;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_find_alloc_report_entry
 *
 * Description      find or allocate a report entry in the HID service report
 *                  list.
 *
 ******************************************************************************/
tBTA_HH_LE_RPT* bta_hh_le_find_alloc_report_entry(tBTA_HH_DEV_CB* p_cb, uint8_t srvc_inst_id,
                                                  uint16_t rpt_uuid, uint16_t inst_id) {
  uint8_t i, hid_inst_id = srvc_inst_id;
  tBTA_HH_LE_RPT* p_rpt;

  if (rpt_uuid == GATT_UUID_BATTERY_LEVEL) {
    hid_inst_id = bta_hh_le_find_service_inst_by_battery_inst_id(p_cb, srvc_inst_id);

    if (hid_inst_id == BTA_HH_IDX_INVALID) {
      return NULL;
    }
  }
  p_rpt = &p_cb->hid_srvc.report[0];

  for (i = 0; i < BTA_HH_LE_RPT_MAX; i++, p_rpt++) {
    if (!p_rpt->in_use || (p_rpt->uuid == rpt_uuid && p_rpt->srvc_inst_id == srvc_inst_id &&
                           p_rpt->char_inst_id == inst_id)) {
      if (!p_rpt->in_use) {
        p_rpt->in_use = true;
        p_rpt->index = i;
        p_rpt->srvc_inst_id = srvc_inst_id;
        p_rpt->char_inst_id = inst_id;
        p_rpt->uuid = rpt_uuid;

        /* assign report type */
        for (i = 0; i < BTA_LE_HID_RTP_UUID_MAX; i++) {
          if (bta_hh_uuid_to_rtp_type[i][0] == rpt_uuid) {
            p_rpt->rpt_type = (tBTA_HH_RPT_TYPE)bta_hh_uuid_to_rtp_type[i][1];

            if (rpt_uuid == GATT_UUID_HID_BT_KB_INPUT || rpt_uuid == GATT_UUID_HID_BT_KB_OUTPUT) {
              p_rpt->rpt_id = BTA_HH_KEYBD_RPT_ID;
            }

            if (rpt_uuid == GATT_UUID_HID_BT_MOUSE_INPUT) {
              p_rpt->rpt_id = BTA_HH_MOUSE_RPT_ID;
            }

            break;
          }
        }
      }
      return p_rpt;
    }
  }
  return NULL;
}

static const gatt::Descriptor* find_descriptor_by_short_uuid(tCONN_ID conn_id, uint16_t char_handle,
                                                             uint16_t short_uuid) {
  const gatt::Characteristic* p_char = BTA_GATTC_GetCharacteristic(conn_id, char_handle);

  if (!p_char) {
    log::warn("No such characteristic:{}", char_handle);
    return NULL;
  }

  for (const gatt::Descriptor& desc : p_char->descriptors) {
    if (desc.uuid == Uuid::From16Bit(short_uuid)) {
      return &desc;
    }
  }

  return NULL;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_read_char_descriptor
 *
 * Description      read characteristic descriptor
 *
 ******************************************************************************/
static bthh_status_t bta_hh_le_read_char_descriptor(tBTA_HH_DEV_CB* p_cb, uint16_t char_handle,
                                                    uint16_t short_uuid, GATT_READ_OP_CB cb,
                                                    void* cb_data) {
  const gatt::Descriptor* p_desc =
          find_descriptor_by_short_uuid(p_cb->conn_id, char_handle, short_uuid);
  if (!p_desc) {
    return BTHH_ERR;
  }

  BtaGattQueue::ReadDescriptor(p_cb->conn_id, p_desc->handle, cb, cb_data);
  return BTHH_OK;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_save_report_ref
 *
 * Description      save report reference information and move to next one.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_hh_le_save_report_ref(tBTA_HH_DEV_CB* p_dev_cb, tBTA_HH_LE_RPT* p_rpt, uint8_t rpt_type,
                               uint8_t rpt_id) {
  log::verbose("report ID:{}, report type: {}", rpt_id, rpt_type);
  p_rpt->rpt_id = rpt_id;
  p_rpt->rpt_type = rpt_type;

  if (p_rpt->rpt_type > BTA_HH_RPTT_FEATURE) { /* invalid report type */
    p_rpt->rpt_type = BTA_HH_RPTT_RESRV;
  }

  tBTA_HH_RPT_CACHE_ENTRY rpt_entry;
  rpt_entry.rpt_id = p_rpt->rpt_id;
  rpt_entry.rpt_type = p_rpt->rpt_type;
  rpt_entry.rpt_uuid = p_rpt->uuid;
  rpt_entry.srvc_inst_id = p_rpt->srvc_inst_id;
  rpt_entry.char_inst_id = p_rpt->char_inst_id;

  bta_hh_le_co_rpt_info(p_dev_cb->link_spec, &rpt_entry, p_dev_cb->app_id);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_register_input_notif
 *
 * Description      Register for all notifications for the report applicable
 *                  for the protocol mode.
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_register_input_notif(tBTA_HH_DEV_CB* p_dev_cb, uint8_t proto_mode,
                                           bool register_ba) {
  tBTA_HH_LE_RPT* p_rpt = &p_dev_cb->hid_srvc.report[0];

  log::verbose("mode:{}", proto_mode);

  for (int i = 0; i < BTA_HH_LE_RPT_MAX; i++, p_rpt++) {
    if (p_rpt->rpt_type == BTA_HH_RPTT_INPUT) {
      if (register_ba && p_rpt->uuid == GATT_UUID_BATTERY_LEVEL) {
        BTA_GATTC_RegisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                           p_rpt->char_inst_id);
      } else if (proto_mode == BTA_HH_PROTO_BOOT_MODE) {
        /* boot mode, deregister report input notification */
        if (p_rpt->uuid == GATT_UUID_HID_REPORT &&
            p_rpt->client_cfg_value == GATT_CLT_CONFIG_NOTIFICATION) {
          log::verbose("---> Deregister Report ID:{}", p_rpt->rpt_id);
          BTA_GATTC_DeregisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                               p_rpt->char_inst_id);
        } else if (p_rpt->uuid == GATT_UUID_HID_BT_KB_INPUT ||
                   /* register boot reports notification */
                   p_rpt->uuid == GATT_UUID_HID_BT_MOUSE_INPUT) {
          log::verbose("<--- Register Boot Report ID:{}", p_rpt->rpt_id);
          BTA_GATTC_RegisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                             p_rpt->char_inst_id);
        }
      } else if (proto_mode == BTA_HH_PROTO_RPT_MODE) {
        if ((p_rpt->uuid == GATT_UUID_HID_BT_KB_INPUT ||
             p_rpt->uuid == GATT_UUID_HID_BT_MOUSE_INPUT) &&
            p_rpt->client_cfg_value == GATT_CLT_CONFIG_NOTIFICATION) {
          log::verbose("--> Deregister Boot Report ID:{}", p_rpt->rpt_id);
          BTA_GATTC_DeregisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                               p_rpt->char_inst_id);
        } else if (p_rpt->uuid == GATT_UUID_HID_REPORT &&
                   p_rpt->client_cfg_value == GATT_CLT_CONFIG_NOTIFICATION) {
          log::verbose("<--- Register Report ID:{}", p_rpt->rpt_id);
          BTA_GATTC_RegisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                             p_rpt->char_inst_id);
        }
      }
      /* else unknown protocol mode */
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_deregister_input_notif
 *
 * Description      Deregister all notifications
 *
 ******************************************************************************/
static void bta_hh_le_deregister_input_notif(tBTA_HH_DEV_CB* p_dev_cb) {
  tBTA_HH_LE_RPT* p_rpt = &p_dev_cb->hid_srvc.report[0];

  for (uint8_t i = 0; i < BTA_HH_LE_RPT_MAX; i++, p_rpt++) {
    if (p_rpt->rpt_type == BTA_HH_RPTT_INPUT) {
      if (p_rpt->uuid == GATT_UUID_HID_REPORT &&
          p_rpt->client_cfg_value == GATT_CLT_CONFIG_NOTIFICATION) {
        log::verbose("---> Deregister Report ID:{}", p_rpt->rpt_id);
        BTA_GATTC_DeregisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                             p_rpt->char_inst_id);
      } else if ((p_rpt->uuid == GATT_UUID_HID_BT_KB_INPUT ||
                  p_rpt->uuid == GATT_UUID_HID_BT_MOUSE_INPUT) &&
                 p_rpt->client_cfg_value == GATT_CLT_CONFIG_NOTIFICATION) {
        log::verbose("---> Deregister Boot Report ID:{}", p_rpt->rpt_id);
        BTA_GATTC_DeregisterForNotifications(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda,
                                             p_rpt->char_inst_id);
      }
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_open_cmpl
 *
 * Description      HID over GATT connection sucessfully opened
 *
 ******************************************************************************/
static void bta_hh_le_open_cmpl(tBTA_HH_DEV_CB* p_cb) {
  if (p_cb->disc_active == BTA_HH_LE_DISC_NONE) {
    bta_hh_le_hid_report_dbg(p_cb);
    bta_hh_le_register_input_notif(p_cb, p_cb->mode, true);
    bta_hh_sm_execute(p_cb, BTA_HH_OPEN_CMPL_EVT, NULL);

    // TODO(b/444476206): Remove INTEROP_HOGP_FORCE_MTU_EXCHANGE from interop database when
    // hogp_host_mtu_exchange flag is shipped.
    if (!com_android_bluetooth_flags_hogp_host_mtu_exchange()) {
      // Some HOGP devices requires MTU exchange be part of the initial setup to function. The size
      // of the requested MTU does not matter as long as the procedure is triggered.
      if (interop_match_vendor_product_ids(INTEROP_HOGP_FORCE_MTU_EXCHANGE,
                                           p_cb->dscp_info.vendor_id, p_cb->dscp_info.product_id)) {
        BTA_GATTC_ConfigureMTU(p_cb->conn_id, GATT_MAX_MTU_SIZE);
      }
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_write_ccc
 *
 * Description      Utility function to find and write client configuration of
 *                  a characteristic
 *
 ******************************************************************************/
static bool bta_hh_le_write_ccc(tBTA_HH_DEV_CB* p_cb, uint16_t char_handle, uint16_t clt_cfg_value,
                                GATT_WRITE_OP_CB cb, void* cb_data) {
  const gatt::Descriptor* p_desc =
          find_descriptor_by_short_uuid(p_cb->conn_id, char_handle, GATT_UUID_CHAR_CLIENT_CONFIG);
  if (!p_desc) {
    return false;
  }

  vector<uint8_t> value(2);
  uint8_t* ptr = value.data();
  UINT16_TO_STREAM(ptr, clt_cfg_value);

  BtaGattQueue::WriteDescriptor(p_cb->conn_id, p_desc->handle, std::move(value), GATT_WRITE, cb,
                                cb_data);
  return true;
}

static bool bta_hh_le_write_rpt_clt_cfg(tBTA_HH_DEV_CB* p_cb);

static void write_rpt_clt_cfg_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                                 uint16_t /*len*/, const uint8_t* /*value*/, void* data) {
  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  const gatt::Characteristic* characteristic = BTA_GATTC_GetOwningCharacteristic(conn_id, handle);
  if (characteristic == nullptr) {
    log::error("Characteristic with handle {} not found clt cfg", handle);
    return;
  }

  uint16_t char_uuid = bta_hh_get_uuid16(p_dev_cb, characteristic->uuid);
  switch (char_uuid) {
    case GATT_UUID_BATTERY_LEVEL: /* battery level clt cfg registered */ {
      uint8_t srvc_inst_id = BTA_GATTC_GetOwningService(conn_id, handle)->handle;
      bta_hh_le_find_service_inst_by_battery_inst_id(p_dev_cb, srvc_inst_id);
    }
      FALLTHROUGH_INTENDED; /* FALLTHROUGH */
    case GATT_UUID_HID_BT_KB_INPUT:
    case GATT_UUID_HID_BT_MOUSE_INPUT:
    case GATT_UUID_HID_REPORT:
      if (status == GATT_SUCCESS) {
        p_dev_cb->hid_srvc.report[p_dev_cb->clt_cfg_idx].client_cfg_value =
                GATT_CLT_CONFIG_NOTIFICATION;
      }
      p_dev_cb->clt_cfg_idx++;
      bta_hh_le_write_rpt_clt_cfg(p_dev_cb);
      break;

    default:
      log::error("Unknown char ID clt cfg:{}", characteristic->uuid.ToString());
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_write_rpt_clt_cfg
 *
 * Description      write client configuration. This is only for input report
 *                  enable all input notification upon connection open.
 *
 ******************************************************************************/
static bool bta_hh_le_write_rpt_clt_cfg(tBTA_HH_DEV_CB* p_cb) {
  uint8_t i;
  tBTA_HH_LE_RPT* p_rpt = &p_cb->hid_srvc.report[p_cb->clt_cfg_idx];

  for (i = p_cb->clt_cfg_idx; i < BTA_HH_LE_RPT_MAX && p_rpt->in_use; i++, p_rpt++) {
    /* enable notification for all input report, regardless mode */
    if (p_rpt->rpt_type == BTA_HH_RPTT_INPUT) {
      if (bta_hh_le_write_ccc(p_cb, p_rpt->char_inst_id, GATT_CLT_CONFIG_NOTIFICATION,
                              write_rpt_clt_cfg_cb, p_cb)) {
        p_cb->clt_cfg_idx = i;
        return true;
      }
    }
  }
  p_cb->clt_cfg_idx = 0;

  /* client configuration is completed, send open callback */
  if (p_cb->state == BTA_HH_W4_CONN_ST) {
    p_cb->disc_active &= ~BTA_HH_LE_DISC_HIDS;

    bta_hh_le_open_cmpl(p_cb);
  }
  return false;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_service_parsed
 *
 * Description      Continue after discovered services are parsed.
 *
 ******************************************************************************/
void bta_hh_le_service_parsed(tBTA_HH_DEV_CB* p_dev_cb, tGATT_STATUS status) {
  if (p_dev_cb->state == BTA_HH_CONN_ST) {
    /* Set protocol finished in CONN state*/

    uint16_t cb_evt = p_dev_cb->w4_evt;
    if (cb_evt == BTA_HH_EMPTY_EVT) {
      return;
    }

    tBTA_HH_CBDATA cback_data;

    cback_data.handle = p_dev_cb->hid_handle;
    cback_data.status = (status == GATT_SUCCESS) ? BTHH_OK : BTHH_ERR;

    if (status == GATT_SUCCESS) {
      bta_hh_le_register_input_notif(p_dev_cb, p_dev_cb->mode, false);
    }

    p_dev_cb->w4_evt = BTA_HH_EMPTY_EVT;
    (*bta_hh_cb.p_cback)(cb_evt, (tBTA_HH*)&cback_data);
  } else if (p_dev_cb->state == BTA_HH_W4_CONN_ST) {
    p_dev_cb->status = (status == GATT_SUCCESS) ? BTHH_OK : BTHH_ERR_PROTO;

    if ((p_dev_cb->disc_active & BTA_HH_LE_DISC_HIDS) == 0) {
      bta_hh_le_open_cmpl(p_dev_cb);
    }
  }
}

static void write_proto_mode_cb(tCONN_ID /*conn_id*/, tGATT_STATUS status, uint16_t /*handle*/,
                                uint16_t /*len*/, const uint8_t* /*value*/, void* data) {
  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  bta_hh_le_service_parsed(p_dev_cb, status);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_set_protocol_mode
 *
 * Description      Set remote device protocol mode.
 *
 ******************************************************************************/
static bool bta_hh_le_set_protocol_mode(tBTA_HH_DEV_CB* p_cb, tBTA_HH_PROTO_MODE mode) {
  tBTA_HH_CBDATA cback_data;

  log::verbose("attempt mode:{}", (mode == BTA_HH_PROTO_RPT_MODE) ? "Report" : "Boot");

  cback_data.handle = p_cb->hid_handle;
  /* boot mode is not supported in the remote device */
  if (p_cb->hid_srvc.proto_mode_handle == 0 || bta_hh_headtracker_supported(p_cb)) {
    p_cb->mode = BTA_HH_PROTO_RPT_MODE;

    if (mode == BTA_HH_PROTO_BOOT_MODE) {
      log::error("Set Boot Mode failed!! No PROTO_MODE Char!");
      cback_data.status = BTHH_ERR;
    } else {
      /* if set to report mode, need to de-register all input report
       * notification */
      bta_hh_le_register_input_notif(p_cb, p_cb->mode, false);
      cback_data.status = BTHH_OK;
    }
    if (p_cb->state == BTA_HH_W4_CONN_ST) {
      p_cb->status = (cback_data.status == BTHH_OK) ? BTHH_OK : BTHH_ERR_PROTO;
    } else {
      (*bta_hh_cb.p_cback)(BTA_HH_SET_PROTO_EVT, (tBTA_HH*)&cback_data);
    }
  } else if (p_cb->mode != mode) {
    p_cb->mode = mode;
    mode = (mode == BTA_HH_PROTO_BOOT_MODE) ? BTA_HH_LE_PROTO_BOOT_MODE
                                            : BTA_HH_LE_PROTO_REPORT_MODE;

    BtaGattQueue::WriteCharacteristic(p_cb->conn_id, p_cb->hid_srvc.proto_mode_handle, {mode},
                                      GATT_WRITE_NO_RSP, write_proto_mode_cb, p_cb);
    return true;
  }

  return false;
}

/*******************************************************************************
 * Function         get_protocol_mode_cb
 *
 * Description      Process the Read protocol mode, send GET_PROTO_EVT to
 *                  application with the protocol mode.
 *
 ******************************************************************************/
static void get_protocol_mode_cb(tCONN_ID /*conn_id*/, tGATT_STATUS status, uint16_t /*handle*/,
                                 uint16_t len, uint8_t* value, void* data) {
  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  tBTA_HH_HSDATA hs_data;

  hs_data.status = BTHH_ERR;
  hs_data.handle = p_dev_cb->hid_handle;
  hs_data.rsp_data.proto_mode = p_dev_cb->mode;

  if (status == GATT_SUCCESS && len) {
    hs_data.status = BTHH_OK;
    /* match up BTE/BTA report/boot mode def*/
    hs_data.rsp_data.proto_mode = *(value);
    /* LE repot mode is the opposite value of BR/EDR report mode, flip it here
     */
    if (hs_data.rsp_data.proto_mode == 0) {
      hs_data.rsp_data.proto_mode = BTA_HH_PROTO_BOOT_MODE;
    } else {
      hs_data.rsp_data.proto_mode = BTA_HH_PROTO_RPT_MODE;
    }

    p_dev_cb->mode = hs_data.rsp_data.proto_mode;
  }

  log::verbose("LE GET_PROTOCOL Mode=[{}]",
               (hs_data.rsp_data.proto_mode == BTA_HH_PROTO_RPT_MODE) ? "Report" : "Boot");

  p_dev_cb->w4_evt = BTA_HH_EMPTY_EVT;
  (*bta_hh_cb.p_cback)(BTA_HH_GET_PROTO_EVT, (tBTA_HH*)&hs_data);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_get_protocol_mode
 *
 * Description      Get remote device protocol mode.
 *
 ******************************************************************************/
static void bta_hh_le_get_protocol_mode(tBTA_HH_DEV_CB* p_cb) {
  tBTA_HH_HSDATA hs_data;
  p_cb->w4_evt = BTA_HH_GET_PROTO_EVT;

  if (p_cb->hid_srvc.state >= BTA_HH_SERVICE_DISCOVERED && p_cb->hid_srvc.proto_mode_handle != 0 &&
      !bta_hh_headtracker_supported(p_cb)) {
    BtaGattQueue::ReadCharacteristic(p_cb->conn_id, p_cb->hid_srvc.proto_mode_handle,
                                     get_protocol_mode_cb, p_cb);
    return;
  }

  /* no service support protocol_mode, by default report mode */
  hs_data.status = BTHH_OK;
  hs_data.handle = p_cb->hid_handle;
  hs_data.rsp_data.proto_mode = BTA_HH_PROTO_RPT_MODE;
  p_cb->w4_evt = BTA_HH_EMPTY_EVT;
  (*bta_hh_cb.p_cback)(BTA_HH_GET_PROTO_EVT, (tBTA_HH*)&hs_data);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_dis_cback
 *
 * Description      DIS read complete callback
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_dis_cback(const RawAddress& addr, tDIS_VALUE* p_dis_value) {
  AclLinkSpec link_spec = {
          .addrt = {.type = BLE_ADDR_PUBLIC, .bda = addr},
          .transport = BT_TRANSPORT_LE,
  };
  tBTA_HH_DEV_CB* p_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);

  if (p_cb == nullptr) {
    log::warn("Unknown address");
    return;
  }

  if (p_cb->status == BTHH_ERR_SDP) {
    log::warn("HID service was not found");
    return;
  }

  if (p_dis_value == nullptr) {
    log::warn("Invalid value");
    return;
  }

  p_cb->disc_active &= ~BTA_HH_LE_DISC_DIS;
  /* plug in the PnP info for this device */
  if (p_dis_value->attr_mask & DIS_ATTR_PNP_ID_BIT) {
    log::verbose("Plug in PnP info: product_id={:02x}, vendor_id={:04x}, version={:04x}",
                 p_dis_value->pnp_id.product_id, p_dis_value->pnp_id.vendor_id,
                 p_dis_value->pnp_id.product_version);
    p_cb->dscp_info.product_id = p_dis_value->pnp_id.product_id;
    p_cb->dscp_info.vendor_id = p_dis_value->pnp_id.vendor_id;
    p_cb->dscp_info.version = p_dis_value->pnp_id.product_version;
  }

  BTA_GATTC_ServiceSearchRequest(p_cb->conn_id);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_pri_service_discovery
 *
 * Description      Initialize GATT discovery on the remote LE HID device by
 *                  opening a GATT connection first.
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_pri_service_discovery(tBTA_HH_DEV_CB* p_cb) {
  bta_hh_le_co_reset_rpt_cache(p_cb->link_spec, p_cb->app_id);

  p_cb->disc_active |= (BTA_HH_LE_DISC_HIDS | BTA_HH_LE_DISC_DIS);

  /* read DIS info. If failed, continue to discover HoGP services. */
  if (!DIS_ReadDISInfo(p_cb->link_spec.addrt.bda, bta_hh_le_dis_cback, DIS_ATTR_PNP_ID_BIT)) {
    log::error("read DIS failed");
    p_cb->disc_active &= ~BTA_HH_LE_DISC_DIS;
    BTA_GATTC_ServiceSearchRequest(p_cb->conn_id);
    return;
  }

  log::debug("Waiting for DIS result before starting HoGP service discovery");
}

/*******************************************************************************
 *
 * Function         bta_hh_le_encrypt_cback
 *
 * Description      link encryption complete callback for bond verification.
 *
 * Returns          None
 *
 ******************************************************************************/
static void bta_hh_le_encrypt_cback(RawAddress bd_addr, tBT_TRANSPORT transport,
                                    void* /* p_ref_data */, tBTM_STATUS result) {
  AclLinkSpec link_spec = {
          .addrt = {.type = BLE_ADDR_PUBLIC, .bda = bd_addr},
          .transport = transport,
  };

  tBTA_HH_DEV_CB* p_dev_cb = bta_hh_find_cb(link_spec);
  if (p_dev_cb == nullptr) {
    log::error("Unexpected encryption callback for {}", bd_addr);
    return;
  }

  // TODO Collapse the duplicated status values
  p_dev_cb->status = (result == tBTM_STATUS::BTM_SUCCESS) ? BTHH_OK : BTHH_ERR_SEC;
  p_dev_cb->btm_status = result;

  bta_hh_sm_execute(p_dev_cb, BTA_HH_ENC_CMPL_EVT, NULL);
}

/*******************************************************************************
 *
 * Function         bta_hh_security_cmpl
 *
 * Description      Security check completed, start the service discovery
 *                  if no cache available, otherwise report connection open
 *                  completed
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_hh_security_cmpl(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* /* p_buf */) {
  log::verbose("addr:{}, status:{}", p_cb->link_spec, p_cb->status);
  if (p_cb->status == BTHH_OK) {
    if (p_cb->hid_srvc.state < BTA_HH_SERVICE_DISCOVERED) {
      log::debug("No reports loaded, try to load");

      /* start loading the cache if not in stack */
      tBTA_HH_RPT_CACHE_ENTRY* p_rpt_cache;
      uint8_t num_rpt = 0;
      if ((p_rpt_cache = bta_hh_le_co_cache_load(p_cb->link_spec, &num_rpt, p_cb->app_id)) !=
          NULL) {
        log::debug("Cache found, no need to perform service discovery");
        bta_hh_process_cache_rpt(p_cb, p_rpt_cache, num_rpt);
      }
    }

    /*  discovery has been done for HID service */
    if (p_cb->app_id != 0 && p_cb->hid_srvc.state >= BTA_HH_SERVICE_DISCOVERED) {
      log::verbose("discovery has been done for HID service");
      /* configure protocol mode */
      if (!bta_hh_le_set_protocol_mode(p_cb, p_cb->mode)) {
        bta_hh_le_open_cmpl(p_cb);
      }
    } else {
      /* start primary service discovery for HID service */
      log::verbose("Starting service discovery");
      bta_hh_le_pri_service_discovery(p_cb);
    }
  } else if (p_cb->btm_status == tBTM_STATUS::BTM_ERR_KEY_MISSING) {
    log::error("Received encryption failed status:{} btm_status:{}", p_cb->status,
               btm_status_text(p_cb->btm_status));
    bta_hh_le_api_disc_act(p_cb);
  } else {
    log::error("Encryption failed status:{} btm_status:{}", p_cb->status,
               btm_status_text(p_cb->btm_status));
    if (!(p_cb->status == BTHH_ERR_SEC &&
          (p_cb->btm_status == tBTM_STATUS::BTM_ERR_PROCESSING ||
           p_cb->btm_status == tBTM_STATUS::BTM_FAILED_ON_SECURITY ||
           p_cb->btm_status == tBTM_STATUS::BTM_WRONG_MODE))) {
      bta_hh_le_api_disc_act(p_cb);
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_notify_enc_cmpl
 *
 * Description      process GATT encryption complete event
 *
 * Returns
 *
 ******************************************************************************/
void bta_hh_le_notify_enc_cmpl(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* p_buf) {
  if (p_cb == NULL) {
    log::error("p_cb is NULL");
    return;
  }

  if (!p_cb->security_pending) {
    log::error("Not waiting for security for {}", p_cb->link_spec);
    return;
  }

  if (p_buf == NULL) {
    log::error("Empty payload for {}", p_cb->link_spec);
    return;
  }

  if (p_buf->le_enc_cmpl.client_if != bta_hh_cb.gatt_if) {
    log::error("Unexpected client_if:{}", p_buf->le_enc_cmpl.client_if);
    return;
  }

  p_cb->security_pending = false;
  bta_hh_start_security(p_cb, NULL);
}

/*******************************************************************************
 *
 * Function         bta_hh_clear_service_cache
 *
 * Description      clear the service cache
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_clear_service_cache(tBTA_HH_DEV_CB* p_cb) {
  tBTA_HH_LE_HID_SRVC* p_hid_srvc = &p_cb->hid_srvc;

  p_cb->app_id = 0;
  p_cb->dscp_info.descriptor.dsc_list = NULL;

  osi_free_and_reset((void**)&p_hid_srvc->rpt_map);
  memset(p_hid_srvc, 0, sizeof(tBTA_HH_LE_HID_SRVC));
}

/*******************************************************************************
 *
 * Function         bta_hh_start_security
 *
 * Description      start the security check of the established connection
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_hh_start_security(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* /* p_buf */) {
  if (get_security_client_interface().BTM_IsEncrypted(p_cb->link_spec.addrt.bda,
                                                          BT_TRANSPORT_LE)) {
    log::debug("{} is already encrypted", p_cb->link_spec);
    p_cb->status = BTHH_OK;
    bta_hh_sm_execute(p_cb, BTA_HH_ENC_CMPL_EVT, NULL);
  } else if (get_security_client_interface().BTM_SecIsLeSecurityPending(
                     p_cb->link_spec.addrt.bda)) {
    log::warn("Some security procedure already pending for {}", p_cb->link_spec);
    p_cb->security_pending = true;  // Wait for encryption to complete
  } else if (get_security_client_interface().BTM_IsBonded(p_cb->link_spec.addrt.bda,
                                                              BT_TRANSPORT_LE)) {
    log::info("{} is bonded, but not encrypted", p_cb->link_spec);
    p_cb->status = BTHH_ERR_AUTH_FAILED;
    get_security_client_interface().BTM_SetEncryption(p_cb->link_spec.addrt.bda,
                                                          BT_TRANSPORT_LE, bta_hh_le_encrypt_cback,
                                                          NULL, BTM_BLE_SEC_ENCRYPT);
  } else {
    log::error("{} is not bonded", p_cb->link_spec);
    p_cb->status = BTHH_ERR_AUTH_FAILED;
    bta_hh_clear_service_cache(p_cb);
    get_security_client_interface().BTM_SetEncryption(p_cb->link_spec.addrt.bda,
                                                          BT_TRANSPORT_LE, bta_hh_le_encrypt_cback,
                                                          NULL, BTM_BLE_SEC_ENCRYPT_NO_MITM);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_gatt_open
 *
 * Description      process GATT open event.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_hh_gatt_open(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* p_buf) {
  const tBTA_GATTC_OPEN* p_data = &p_buf->le_open;

  /* if received invalid callback data , ignore it */
  if (p_cb == NULL || p_data == NULL) {
    return;
  }

  log::verbose("bda={} status={}", p_data->remote_bda, p_data->status);

  if (p_data->status == GATT_SUCCESS) {
    p_cb->hid_handle = bta_hh_le_get_le_dev_hdl(p_cb->index);
    if (p_cb->hid_handle == BTA_HH_IDX_INVALID) {
      log::warn("Invalid HID handle, closing connection {}, conn_id={}", p_cb->link_spec,
                p_data->conn_id);
      p_cb->conn_id = p_data->conn_id;
      bta_hh_le_api_disc_act(p_cb);
      return;
    }
    p_cb->in_use = true;
    p_cb->conn_id = p_data->conn_id;

    bta_hh_cb.le_cb_index[BTA_HH_GET_LE_CB_IDX(p_cb->hid_handle)] = p_cb->index;

    BtaGattQueue::Clean(p_cb->conn_id);

    log::verbose("hid_handle=0x{:2x} conn_id=0x{:04x} cb_index={}", p_cb->hid_handle, p_cb->conn_id,
                 p_cb->index);

    if (com_android_bluetooth_flags_hogp_host_mtu_exchange()) {
      // Ensure that the MTU is set to the maximum size
      BTA_GATTC_ConfigureMTU(p_cb->conn_id, GATT_MAX_MTU_SIZE);
    }
    bta_hh_sm_execute(p_cb, BTA_HH_START_ENC_EVT, NULL);
  } else {
    /* open failure */
    tBTA_HH_DATA bta_hh_data;
    bta_hh_data.status = BTHH_ERR;
    bta_hh_sm_execute(p_cb, BTA_HH_SDP_CMPL_EVT, &bta_hh_data);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_close
 *
 * Description      This function converts the GATT close event and post it as a
 *                  BTA HH internal event.
 *
 ******************************************************************************/
static void bta_hh_le_close(tCONN_ID conn_id, tGATT_STATUS /*status*/, tGATT_IF /*client_if*/,
                            const RawAddress& remote_bda, tBT_TRANSPORT /*transport*/,
                            tGATT_DISCONN_REASON reason) {
  AclLinkSpec link_spec = {
          .addrt = {.type = BLE_ADDR_PUBLIC, .bda = remote_bda},
          .transport = BT_TRANSPORT_LE,
  };

  tBTA_HH_DEV_CB* p_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);
  if (p_cb == nullptr) {
    log::warn("unknown device:{}", remote_bda);
    return;
  }

  // remove bg conn here so hogp connection can be re-armed when acl is disconnected.
  bta_hh_le_remove_dev_bg_conn(p_cb);

  if (p_cb->hid_srvc.state == BTA_HH_SERVICE_CHANGED) {
    /* Service change would have already prompted a local disconnection */
    log::warn("Disconnected after service changed indication:{}", remote_bda);
    return;
  }

  p_cb->conn_id = GATT_INVALID_CONN_ID;
  p_cb->security_pending = false;

  post_on_bt_main([=]() {
    const tBTA_HH_DATA data = {
            .le_close =
                    {
                            .hdr =
                                    {
                                            .event = BTA_HH_GATT_CLOSE_EVT,
                                            .layer_specific =
                                                    static_cast<uint16_t>(p_cb->hid_handle),
                                    },
                            .conn_id = conn_id,
                            .reason = reason,
                    },
    };
    bta_hh_sm_execute(p_cb, BTA_HH_GATT_CLOSE_EVT, &data);
  });
}

/*******************************************************************************
 *
 * Function         bta_hh_le_gatt_disc_cmpl
 *
 * Description      Check to see if the remote device is a LE only device
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_gatt_disc_cmpl(tBTA_HH_DEV_CB* p_cb, bthh_status_t status) {
  log::verbose("status:{}", status);

  /* if open sucessful or protocol mode not desired, keep the connection open
   * but inform app */
  if (status == BTHH_OK || status == BTHH_ERR_PROTO) {
    /* assign a special APP ID temp, since device type unknown */
    p_cb->app_id = BTA_HH_APP_ID_LE;

    /* set report notification configuration */
    p_cb->clt_cfg_idx = 0;
    bta_hh_le_write_rpt_clt_cfg(p_cb);
  } else /* error, close the GATT connection */
  {
    /* close GATT connection if it's on */
    bta_hh_le_api_disc_act(p_cb);
  }
}

static void read_hid_info_cb(tCONN_ID /*conn_id*/, tGATT_STATUS status, uint16_t /*handle*/,
                             uint16_t len, uint8_t* value, void* data) {
  if (status != GATT_SUCCESS) {
    log::error("error:{}", status);
    return;
  }

  if (len != 4) {
    log::error("wrong length:{}", len);
    return;
  }

  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  uint8_t* pp = value;
  /* save device information */
  STREAM_TO_UINT16(p_dev_cb->dscp_info.version, pp);
  STREAM_TO_UINT8(p_dev_cb->dscp_info.ctry_code, pp);
  STREAM_TO_UINT8(p_dev_cb->dscp_info.flag, pp);
}

static void get_iop_device_rpt_map(tBTA_HH_LE_HID_SRVC* p_srvc, uint16_t* len, uint8_t* desc) {
  static const uint8_t residual_report_map[] = {
          0x31, 0x81, 0x02, 0xC0, 0x05, 0x0D, 0x09, 0x54, 0x25, 0x05, 0x75, 0x07, 0x95, 0x01,
          0x81, 0x02, 0x05, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x01, 0x15, 0x00, 0x25, 0x01,
          0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x05, 0x0D, 0x55, 0x0C, 0x66, 0x01, 0x10, 0x47,
          0xFF, 0xFF, 0x00, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00, 0x75, 0x10, 0x95, 0x01, 0x09,
          0x56, 0x81, 0x02, 0x85, 0x12, 0x09, 0x55, 0x09, 0x59, 0x25, 0x0F, 0x75, 0x08, 0x95,
          0x01, 0xB1, 0x02, 0x06, 0x00, 0xFF, 0x85, 0x11, 0x09, 0xC5, 0x15, 0x00, 0x26, 0xFF,
          0x00, 0x75, 0x08, 0x96, 0x00, 0x01, 0xB1, 0x02, 0xC0};

  p_srvc->rpt_map = (uint8_t*)osi_malloc(*len + sizeof(residual_report_map));
  STREAM_TO_ARRAY(p_srvc->rpt_map, desc, *len);
  memcpy(&(p_srvc->rpt_map[*len]), residual_report_map, sizeof(residual_report_map));
  *len = *len + sizeof(residual_report_map);
}
void bta_hh_le_save_report_map(tBTA_HH_DEV_CB* p_dev_cb, uint16_t len, uint8_t* desc) {
  tBTA_HH_LE_HID_SRVC* p_srvc = &p_dev_cb->hid_srvc;

  osi_free_and_reset((void**)&p_srvc->rpt_map);

  if (len > 0) {
    // Workaround for HID report maps exceeding 512 bytes. The HID spec allows for large report
    // maps, but Bluetooth GATT attributes have a maximum size of 512 bytes. This interop workaround
    // extended a received truncated report map with stored values.
    // TODO: The workaround is specific to one device, if more devices need the similar interop
    // workaround in the future, the “cached” report mapped should be stored in a separate file.
    if (len == GATT_MAX_ATTR_LEN &&
        interop_match_vendor_product_ids(INTEROP_HOGP_LONG_REPORT, p_dev_cb->dscp_info.vendor_id,
                                         p_dev_cb->dscp_info.product_id)) {
      get_iop_device_rpt_map(p_srvc, &len, desc);
    } else {
      p_srvc->rpt_map = (uint8_t*)osi_malloc(len);

      uint8_t* pp = desc;
      STREAM_TO_ARRAY(p_srvc->rpt_map, pp, len);
    }

    p_srvc->descriptor.dl_len = len;
    p_srvc->descriptor.dsc_list = p_dev_cb->hid_srvc.rpt_map;
  }
}

static void read_hid_report_map_cb(tCONN_ID /*conn_id*/, tGATT_STATUS status, uint16_t /*handle*/,
                                   uint16_t len, uint8_t* value, void* data) {
  if (status != GATT_SUCCESS) {
    log::error("error reading characteristic:{}", status);
    return;
  }

  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  bta_hh_le_save_report_map(p_dev_cb, len, value);
}

static void read_ext_rpt_ref_desc_cb(tCONN_ID /*conn_id*/, tGATT_STATUS status, uint16_t /*handle*/,
                                     uint16_t len, uint8_t* value, void* data) {
  if (status != GATT_SUCCESS) {
    log::error("error:{}", status);
    return;
  }

  /* if the length of the descriptor value is right, parse it assume it's a 16
   * bits UUID */
  if (len != Uuid::kNumBytes16) {
    log::error("we support only 16bit UUID {}", len);
    return;
  }

  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  uint8_t* pp = value;

  STREAM_TO_UINT16(p_dev_cb->hid_srvc.ext_rpt_ref, pp);

  log::verbose("External Report Reference UUID 0x{:04x}", p_dev_cb->hid_srvc.ext_rpt_ref);
}

static void read_report_ref_desc_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                                    uint16_t len, uint8_t* value, void* data) {
  if (status != GATT_SUCCESS) {
    log::error("error:{}", status);
    return;
  }

  if (value == nullptr || len != 2) {
    log::error("Invalid report reference");
    return;
  }

  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  const gatt::Descriptor* p_desc = BTA_GATTC_GetDescriptor(conn_id, handle);

  if (!p_desc) {
    log::error("error: descriptor is null!");
    return;
  }

  const gatt::Characteristic* characteristic = BTA_GATTC_GetOwningCharacteristic(conn_id, handle);
  const gatt::Service* service = BTA_GATTC_GetOwningService(conn_id, characteristic->value_handle);

  tBTA_HH_LE_RPT* p_rpt;
  p_rpt = bta_hh_le_find_report_entry(p_dev_cb, service->handle, GATT_UUID_HID_REPORT,
                                      characteristic->value_handle);
  if (p_rpt == nullptr) {
    log::error("No such report");
    return;
  }

  uint8_t* pp = value;
  uint8_t rpt_id;
  uint8_t rpt_type;
  STREAM_TO_UINT8(rpt_id, pp);
  STREAM_TO_UINT8(rpt_type, pp);

  bta_hh_le_save_report_ref(p_dev_cb, p_rpt, rpt_type, rpt_id);
}

static void read_pref_conn_params_cb(tCONN_ID /*conn_id*/, tGATT_STATUS status, uint16_t /*handle*/,
                                     uint16_t len, uint8_t* value, void* data) {
  if (status != GATT_SUCCESS) {
    log::error("error:{}", status);
    return;
  }

  if (len != 8) {
    log::error("we support only 16bit UUID:{}", len);
    return;
  }

  // TODO(jpawlowski): this should be done by GAP profile, remove when GAP is
  // fixed.
  uint8_t* pp = value;
  uint16_t min_interval, max_interval, latency, timeout;
  STREAM_TO_UINT16(min_interval, pp);
  STREAM_TO_UINT16(max_interval, pp);
  STREAM_TO_UINT16(latency, pp);
  STREAM_TO_UINT16(timeout, pp);

  // Make sure both min, and max are bigger than 11.25ms, lower values can
  // introduce audio issues if A2DP is also active.
  stack::l2cap::get_interface().L2CA_AdjustConnectionIntervals(&min_interval, &max_interval,
                                                               BTM_BLE_CONN_INT_MIN_LIMIT);

  // If the device has no preferred connection timeout, use the default.
  if (timeout == BTM_BLE_CONN_PARAM_UNDEF) {
    timeout = BTM_BLE_CONN_TIMEOUT_DEF;
  }

  if (min_interval < BTM_BLE_CONN_INT_MIN || min_interval > BTM_BLE_CONN_INT_MAX ||
      max_interval < BTM_BLE_CONN_INT_MIN || max_interval > BTM_BLE_CONN_INT_MAX ||
      latency > BTM_BLE_CONN_LATENCY_MAX || timeout < BTM_BLE_CONN_SUP_TOUT_MIN ||
      timeout > BTM_BLE_CONN_SUP_TOUT_MAX || max_interval < min_interval) {
    log::error("Invalid connection parameters. min={}, max={}, latency={}, timeout={}",
               min_interval, max_interval, latency, timeout);
    return;
  }

  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;

  if (interop_match_addr(INTEROP_HID_PREF_CONN_SUP_TIMEOUT_3S, p_dev_cb->link_spec.addrt.bda)) {
    if (timeout < 300) {
      timeout = 300;
    }
  }

  if (interop_match_addr(INTEROP_HID_PREF_CONN_ZERO_LATENCY, p_dev_cb->link_spec.addrt.bda)) {
    latency = 0;
  }

  get_btm_client_interface().ble.BTM_BleSetPpcp(p_dev_cb->link_spec.addrt.bda, min_interval,
                                                max_interval, latency, timeout);
  if (!stack::l2cap::get_interface().L2CA_UpdateBleConnParams(
              p_dev_cb->link_spec.addrt.bda, min_interval, max_interval, latency, timeout, 0, 0)) {
    log::warn("Unable to update L2CAP ble connection params peer:{}",
              p_dev_cb->link_spec.addrt.bda);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_parse_hogp_service
 *
 * Description      This function discover all characteristics a service and
 *                  all descriptors available.
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_parse_hogp_service(tBTA_HH_DEV_CB* p_dev_cb, const gatt::Service* service) {
  tBTA_HH_LE_RPT* p_rpt;

  bta_hh_le_srvc_init(p_dev_cb, service->handle);

  for (const gatt::Characteristic& charac : service->characteristics) {
    if (!charac.uuid.Is16Bit()) {
      continue;
    }

    uint16_t uuid16 = charac.uuid.As16Bit();
    log::info("{} {}", bta_hh_uuid_to_str(uuid16), charac.uuid.ToString());

    switch (uuid16) {
      case GATT_UUID_HID_CONTROL_POINT:
        p_dev_cb->hid_srvc.control_point_handle = charac.value_handle;
        break;
      case GATT_UUID_HID_INFORMATION:
        /* only one instance per HID service */
        BtaGattQueue::ReadCharacteristic(p_dev_cb->conn_id, charac.value_handle, read_hid_info_cb,
                                         p_dev_cb);
        break;
      case GATT_UUID_HID_REPORT_MAP:
        /* only one instance per HID service */
        BtaGattQueue::ReadCharacteristic(p_dev_cb->conn_id, charac.value_handle,
                                         read_hid_report_map_cb, p_dev_cb);
        /* descriptor is optional */
        bta_hh_le_read_char_descriptor(p_dev_cb, charac.value_handle, GATT_UUID_EXT_RPT_REF_DESCR,
                                       read_ext_rpt_ref_desc_cb, p_dev_cb);
        break;

      case GATT_UUID_HID_REPORT:
        p_rpt = bta_hh_le_find_alloc_report_entry(p_dev_cb, p_dev_cb->hid_srvc.srvc_inst_id,
                                                  GATT_UUID_HID_REPORT, charac.value_handle);
        if (p_rpt == NULL) {
          log::error("Add report entry failed !!!");
          break;
        }

        if (p_rpt->rpt_type != BTA_HH_RPTT_INPUT) {
          break;
        }

        bta_hh_le_read_char_descriptor(p_dev_cb, charac.value_handle, GATT_UUID_RPT_REF_DESCR,
                                       read_report_ref_desc_cb, p_dev_cb);
        break;

      /* found boot mode report types */
      case GATT_UUID_HID_BT_KB_OUTPUT:
      case GATT_UUID_HID_BT_MOUSE_INPUT:
      case GATT_UUID_HID_BT_KB_INPUT:
        if (bta_hh_le_find_alloc_report_entry(p_dev_cb, service->handle, uuid16,
                                              charac.value_handle) == NULL) {
          log::error("Add report entry failed !!!");
        }

        break;

      default:
        log::verbose("not processing {} 0x{:04d}", bta_hh_uuid_to_str(uuid16), uuid16);
    }
  }

  /* Make sure PROTO_MODE is processed as last */
  for (const gatt::Characteristic& charac : service->characteristics) {
    if (charac.uuid == Uuid::From16Bit(GATT_UUID_HID_PROTO_MODE)) {
      p_dev_cb->hid_srvc.proto_mode_handle = charac.value_handle;
      bta_hh_le_set_protocol_mode(p_dev_cb, p_dev_cb->mode);
      break;
    }
  }
}

void bta_hh_le_srvc_init(tBTA_HH_DEV_CB* p_dev_cb, uint16_t handle) {
  p_dev_cb->hid_srvc.state = BTA_HH_SERVICE_DISCOVERED;
  p_dev_cb->hid_srvc.srvc_inst_id = handle;
  p_dev_cb->hid_srvc.proto_mode_handle = 0;
  p_dev_cb->hid_srvc.control_point_handle = 0;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_srvc_search_cmpl
 *
 * Description      This function process the GATT service search complete.
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_srvc_search_cmpl(tCONN_ID conn_id, tGATT_STATUS status) {
  tBTA_HH_DEV_CB* p_dev_cb = bta_hh_le_find_dev_cb_by_conn_id(conn_id);

  /* service search exception or no HID service is supported on remote */
  if (p_dev_cb == NULL) {
    return;
  }

  if (status != GATT_SUCCESS) {
    log::error("Service discovery failed {}", status);
    p_dev_cb->status = BTHH_ERR_SDP;
    bta_hh_le_api_disc_act(p_dev_cb);
    return;
  }

  const std::list<gatt::Service>* services = BTA_GATTC_GetServices(conn_id);
  const gatt::Service* hogp_service = nullptr;
  const gatt::Service* gap_service = nullptr;
  const gatt::Service* scp_service = nullptr;
  const gatt::Service* headtracker_service = nullptr;

  int num_hid_service = 0;
  for (const gatt::Service& service : *services) {
    if (service.uuid == Uuid::From16Bit(UUID_SERVCLASS_LE_HID) && service.is_primary &&
        hogp_service == nullptr) {
      // TODO(b/286413526): The current implementation connects to the first HID
      // service, in the case of multiple HID services being present. As a
      // temporary mitigation, connect to the third HID service for some
      // particular devices. The long-term fix should refactor HID stack to
      // connect to multiple HID services simultaneously.
      if (interop_match_vendor_product_ids(INTEROP_MULTIPLE_HOGP_SERVICE_CHOOSE_THIRD,
                                           p_dev_cb->dscp_info.vendor_id,
                                           p_dev_cb->dscp_info.product_id)) {
        num_hid_service++;
        if (num_hid_service < HID_PREFERRED_SERVICE_INDEX_3) {
          continue;
        }
      }

      /* found HID primamry service */
      hogp_service = &service;
    } else if (service.uuid == Uuid::From16Bit(UUID_SERVCLASS_SCAN_PARAM)) {
      scp_service = &service;
    } else if (service.uuid == Uuid::From16Bit(UUID_SERVCLASS_GAP_SERVER)) {
      gap_service = &service;
    } else if (service.uuid == ANDROID_HEADTRACKER_SERVICE_UUID) {
      headtracker_service = &service;
    }
  }

  if (hogp_service != nullptr) {
    log::verbose("have HOGP service inst_id={}", p_dev_cb->hid_srvc.srvc_inst_id);
    bta_hh_le_parse_hogp_service(p_dev_cb, hogp_service);
  } else if (headtracker_service != nullptr) {
    log::verbose("have Android Headtracker service inst_id={}", p_dev_cb->hid_srvc.srvc_inst_id);
    bta_hh_headtracker_parse_service(p_dev_cb, headtracker_service);
  } else {
    log::error("HID service not found");
    p_dev_cb->status = BTHH_ERR_SDP;
    bta_hh_le_api_disc_act(p_dev_cb);
    return;
  }

  if (gap_service != nullptr) {
    // TODO: This should be done by GAP profile, remove when GAP is fixed.
    for (const gatt::Characteristic& charac : gap_service->characteristics) {
      if (charac.uuid == Uuid::From16Bit(GATT_UUID_GAP_PREF_CONN_PARAM)) {
        /* read the char value */
        BtaGattQueue::ReadCharacteristic(p_dev_cb->conn_id, charac.value_handle,
                                         read_pref_conn_params_cb, p_dev_cb);
        break;
      }
    }
  }

  if (scp_service != nullptr) {
    for (const gatt::Characteristic& charac : scp_service->characteristics) {
      if (charac.uuid == Uuid::From16Bit(GATT_UUID_SCAN_REFRESH)) {
        if (charac.properties & GATT_CHAR_PROP_BIT_NOTIFY) {
          p_dev_cb->scps_notify |= BTA_HH_LE_SCPS_NOTIFY_SPT;
        } else {
          p_dev_cb->scps_notify = BTA_HH_LE_SCPS_NOTIFY_NONE;
        }
        break;
      }
    }
  }

  bta_hh_le_gatt_disc_cmpl(p_dev_cb, p_dev_cb->status);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_input_rpt_notify
 *
 * Description      process the notificaton event, most likely for input report.
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_le_input_rpt_notify(tCONN_ID conn_id, const RawAddress& /*remote_bda*/,
                                       uint16_t handle, uint16_t len, const uint8_t* value,
                                       bool /*is_notify*/, uint16_t /*cid*/) {
  tBTA_HH_DEV_CB* p_dev_cb = bta_hh_le_find_dev_cb_by_conn_id(conn_id);
  uint8_t* p_buf;
  tBTA_HH_LE_RPT* p_rpt;

  if (p_dev_cb == NULL) {
    log::error("Unknown device, conn_id: 0x{:04x}", conn_id);
    return;
  }

  const gatt::Characteristic* p_char = BTA_GATTC_GetCharacteristic(p_dev_cb->conn_id, handle);
  if (p_char == NULL) {
    log::error("Unknown Characteristic, conn_id:0x{:04x}, handle:0x{:04x}", p_dev_cb->conn_id,
               handle);
    return;
  }

  const gatt::Service* p_svc = BTA_GATTC_GetOwningService(p_dev_cb->conn_id, p_char->value_handle);

  p_rpt = bta_hh_le_find_report_entry(
          p_dev_cb, p_svc->handle, bta_hh_get_uuid16(p_dev_cb, p_char->uuid), p_char->value_handle);
  if (p_rpt == NULL) {
    log::error("Unknown Report, uuid:{}, handle:0x{:04x}", p_char->uuid.ToString(),
               p_char->value_handle);
    return;
  }

  log::verbose("report ID: {}", p_rpt->rpt_id);

  /* need to append report ID to the head of data */
  uint16_t data_len = len;
  if (p_rpt->rpt_id != 0) {
    p_buf = (uint8_t*)osi_malloc(data_len + 1);

    p_buf[0] = p_rpt->rpt_id;
    memcpy(&p_buf[1], value, data_len);
    ++data_len;
  } else {
    p_buf = const_cast<uint8_t*>(value);
  }

  bta_hh_co_data((uint8_t)p_dev_cb->hid_handle, p_buf, data_len);

  if (p_buf != value) {
    osi_free(p_buf);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_gatt_open_fail
 *
 * Description      action function to process the open fail
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_open_fail(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* p_data) {
  const tBTA_HH_LE_CLOSE* le_close = &p_data->le_close;

  BTM_LogHistory(kBtmLogTag, p_cb->link_spec.addrt.bda, "Open failed",
                 std::format("{} reason {}", bt_transport_text(p_cb->link_spec.transport),
                             gatt_disconnection_reason_text(le_close->reason)));
  log::warn("Open failed for device:{}", p_cb->link_spec.addrt.bda);

  /* open failure in the middle of service discovery, clear all services */
  if (p_cb->disc_active & BTA_HH_LE_DISC_HIDS) {
    bta_hh_clear_service_cache(p_cb);
  }

  if (p_cb->status != BTHH_ERR_SDP) {
    log::debug("gd_acl: Re-adding HID device to acceptlist");
    // gd removes from bg list after failed connection
    // Correct the cached state to allow re-add to acceptlist.
    bta_hh_le_add_dev_bg_conn(p_cb);
  }

  p_cb->disc_active = BTA_HH_LE_DISC_NONE;
  /* Failure in opening connection or GATT discovery failure */
  tBTA_HH data = {
          .conn =
                  {
                          .link_spec = p_cb->link_spec,
                          .status = (le_close->reason != GATT_CONN_OK) ? BTHH_ERR : p_cb->status,
                          .handle = p_cb->hid_handle,
                          .scps_supported = p_cb->scps_supported,
                  },
  };

  /* Report OPEN fail event */
  (*bta_hh_cb.p_cback)(BTA_HH_OPEN_EVT, &data);
}

/*******************************************************************************
 *
 * Function         bta_hh_gatt_close
 *
 * Description      action function to process the GATT close in the state
 *                  machine.
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_gatt_close(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* p_data) {
  const tBTA_HH_LE_CLOSE* le_close = &p_data->le_close;

  BTM_LogHistory(kBtmLogTag, p_cb->link_spec.addrt.bda, "Closed",
                 std::format("{} reason {}", bt_transport_text(p_cb->link_spec.transport),
                             gatt_disconnection_reason_text(le_close->reason)));

  /* deregister all notification */
  bta_hh_le_deregister_input_notif(p_cb);

  /* update total conn number */
  bta_hh_cb.cnt_num--;

  tBTA_HH_CBDATA disc_dat = {
          .status = p_cb->status,
          .handle = p_cb->hid_handle,
  };
  p_cb->status = BTHH_OK;  // Reset status since it has been used now
  (*bta_hh_cb.p_cback)(BTA_HH_CLOSE_EVT, (tBTA_HH*)&disc_dat);

  /* if no connection is active and HH disable is signaled, disable service */
  if (bta_hh_cb.cnt_num == 0 && bta_hh_cb.w4_disable) {
    bta_hh_disc_cmpl();
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_api_disc_act
 *
 * Description      initaite a Close API to a remote HID device
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_api_disc_act(tBTA_HH_DEV_CB* p_cb) {
  if (p_cb->conn_id == GATT_INVALID_CONN_ID) {
    log::error("Tried to disconnect HID device with invalid id");
    return;
  }

  BtaGattQueue::Clean(p_cb->conn_id);
  BTA_GATTC_Close(p_cb->conn_id);
}

/*******************************************************************************
 *
 * Function         send_read_report_reply
 *
 * Description      send GET_REPORT_EVT to application with the report data
 *
 * Returns          void
 *
 ******************************************************************************/
static void send_read_report_reply(uint8_t hid_handle, bthh_status_t status, BT_HDR* rpt_data) {
  tBTA_HH_HSDATA hs_data = {
          .status = status,
          .handle = hid_handle,
          .rsp_data.p_rpt_data = rpt_data,
  };
  (*bta_hh_cb.p_cback)(BTA_HH_GET_RPT_EVT, (tBTA_HH*)&hs_data);
}

/*******************************************************************************
 *
 * Function         read_report_cb
 *
 * Description      Process the Read report complete, send GET_REPORT_EVT to
 *                  application with the report data.
 *
 * Parameters:
 *
 ******************************************************************************/
static void read_report_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle, uint16_t len,
                           uint8_t* value, void* data) {
  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  if (p_dev_cb->w4_evt != BTA_HH_GET_RPT_EVT) {
    log::warn("Unexpected Read response, w4_evt={}", bta_hh_event_text(p_dev_cb->w4_evt));
    return;
  }
  p_dev_cb->w4_evt = BTA_HH_EMPTY_EVT;

  uint8_t hid_handle = p_dev_cb->hid_handle;
  const gatt::Characteristic* p_char = BTA_GATTC_GetCharacteristic(conn_id, handle);
  if (p_char == nullptr) {
    log::error("Unknown handle");
    send_read_report_reply(hid_handle, BTHH_ERR, nullptr);
    return;
  }

  uint16_t char_uuid = bta_hh_get_uuid16(p_dev_cb, p_char->uuid);
  switch (char_uuid) {
    case GATT_UUID_HID_REPORT:
    case GATT_UUID_HID_BT_KB_INPUT:
    case GATT_UUID_HID_BT_KB_OUTPUT:
    case GATT_UUID_HID_BT_MOUSE_INPUT:
    case GATT_UUID_BATTERY_LEVEL:
      break;
    default:
      log::error("Unexpected Read UUID: {}", p_char->uuid.ToString());
      send_read_report_reply(hid_handle, BTHH_ERR, nullptr);
      return;
  }

  if (status != GATT_SUCCESS) {
    send_read_report_reply(hid_handle, BTHH_ERR, nullptr);
    return;
  }

  const gatt::Service* p_svc = BTA_GATTC_GetOwningService(conn_id, p_char->value_handle);
  const tBTA_HH_LE_RPT* p_rpt =
          bta_hh_le_find_report_entry(p_dev_cb, p_svc->handle, char_uuid, p_char->value_handle);
  if (p_rpt == nullptr || len == 0) {
    send_read_report_reply(hid_handle, BTHH_ERR, nullptr);
    return;
  }

  BT_HDR* p_buf = (BT_HDR*)osi_malloc(sizeof(BT_HDR) + len + 1);
  p_buf->len = len + 1;
  p_buf->layer_specific = 0;
  p_buf->offset = 0;

  uint8_t* pp = (uint8_t*)(p_buf + 1);
  /* attach report ID as the first byte of the report before sending it to
   * USB HID driver */
  UINT8_TO_STREAM(pp, p_rpt->rpt_id);
  memcpy(pp, value, len);

  send_read_report_reply(hid_handle, BTHH_OK, p_buf);
  osi_free(p_buf);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_get_rpt
 *
 * Description      GET_REPORT on a LE HID Report
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_hh_le_get_rpt(tBTA_HH_DEV_CB* p_cb, tBTA_HH_RPT_TYPE r_type, uint8_t rpt_id) {
  tBTA_HH_LE_RPT* p_rpt =
          bta_hh_le_find_rpt_by_idtype(p_cb->hid_srvc.report, p_cb->mode, r_type, rpt_id);

  if (p_rpt == nullptr) {
    log::error("no matching report");
    send_read_report_reply(p_cb->hid_handle, BTHH_ERR, nullptr);
    return;
  }

  p_cb->w4_evt = BTA_HH_GET_RPT_EVT;
  BtaGattQueue::ReadCharacteristic(p_cb->conn_id, p_rpt->char_inst_id, read_report_cb, p_cb);
}

/*******************************************************************************
 *
 * Function         send_write_report_reply
 *
 * Description      send SET_REPORT_EVT to application with the report data
 *
 * Returns          void
 *
 ******************************************************************************/
static void send_write_report_reply(uint8_t hid_handle, bthh_status_t status, uint16_t event) {
  tBTA_HH_CBDATA cback_data = {
          .status = status,
          .handle = hid_handle,
  };
  (*bta_hh_cb.p_cback)(event, (tBTA_HH*)&cback_data);
}

/*******************************************************************************
 *
 * Function         write_report_cb
 *
 * Description      Process the Write report complete.
 *
 * Returns          void
 *
 ******************************************************************************/
static void write_report_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                            uint16_t /*len*/, const uint8_t* /*value*/, void* data) {
  tBTA_HH_DEV_CB* p_dev_cb = (tBTA_HH_DEV_CB*)data;
  uint16_t cb_evt = p_dev_cb->w4_evt;
  if (cb_evt == BTA_HH_EMPTY_EVT) {
    return;
  }

  log::verbose("w4_evt:{}", bta_hh_event_text(p_dev_cb->w4_evt));
  p_dev_cb->w4_evt = BTA_HH_EMPTY_EVT;

  uint8_t hid_handle = p_dev_cb->hid_handle;
  const gatt::Characteristic* p_char = BTA_GATTC_GetCharacteristic(conn_id, handle);
  if (p_char == nullptr) {
    log::error("Unknown characteristic handle: {}", handle);
    send_write_report_reply(hid_handle, BTHH_ERR, cb_evt);
    return;
  }

  uint16_t uuid16 = bta_hh_get_uuid16(p_dev_cb, p_char->uuid);
  if (uuid16 != GATT_UUID_HID_REPORT && uuid16 != GATT_UUID_HID_BT_KB_INPUT &&
      uuid16 != GATT_UUID_HID_BT_MOUSE_INPUT && uuid16 != GATT_UUID_HID_BT_KB_OUTPUT) {
    log::error("Unexpected characteristic UUID: {}", p_char->uuid.ToString());
    send_write_report_reply(hid_handle, BTHH_ERR, cb_evt);
    return;
  }

  if (status == GATT_SUCCESS) {
    send_write_report_reply(hid_handle, BTHH_OK, cb_evt);
  } else {
    send_write_report_reply(hid_handle, BTHH_ERR, cb_evt);
  }
}
/*******************************************************************************
 *
 * Function         bta_hh_le_write_rpt
 *
 * Description      SET_REPORT/or DATA output on a LE HID Report
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_hh_le_write_rpt(tBTA_HH_DEV_CB* p_cb, tBTA_HH_RPT_TYPE r_type, BT_HDR* p_buf,
                                uint16_t w4_evt) {
  tBTA_HH_LE_RPT* p_rpt;
  uint8_t rpt_id;

  if (p_buf == NULL || p_buf->len == 0) {
    log::error("Illegal data");
    send_write_report_reply(p_cb->hid_handle, BTHH_ERR, w4_evt);
    return;
  }

  /* strip report ID from the data */
  uint8_t* vec_start = (uint8_t*)(p_buf + 1) + p_buf->offset;
  STREAM_TO_UINT8(rpt_id, vec_start);
  vector<uint8_t> value(vec_start, vec_start + p_buf->len - 1);

  p_rpt = bta_hh_le_find_rpt_by_idtype(p_cb->hid_srvc.report, p_cb->mode, r_type, rpt_id);
  if (p_rpt == NULL) {
    log::error("no matching report");
    send_write_report_reply(p_cb->hid_handle, BTHH_ERR, w4_evt);
    osi_free(p_buf);
    return;
  }

  p_cb->w4_evt = w4_evt;

  const gatt::Characteristic* p_char =
          BTA_GATTC_GetCharacteristic(p_cb->conn_id, p_rpt->char_inst_id);

  tGATT_WRITE_TYPE write_type = GATT_WRITE;
  if (p_char && (p_char->properties & GATT_CHAR_PROP_BIT_WRITE_NR)) {
    write_type = GATT_WRITE_NO_RSP;
  }

  BtaGattQueue::WriteCharacteristic(p_cb->conn_id, p_rpt->char_inst_id, std::move(value),
                                    write_type, write_report_cb, p_cb);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_suspend
 *
 * Description      send LE suspend or exit suspend mode to remote device.
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_hh_le_suspend(tBTA_HH_DEV_CB* p_cb, tBTA_HH_TRANS_CTRL_TYPE ctrl_type) {
  if (bta_hh_headtracker_supported(p_cb)) {
    log::warn("Suspend not applicable for headtracker service");
    return;
  }

  ctrl_type -= BTA_HH_CTRL_SUSPEND;

  // We don't care about response
  BtaGattQueue::WriteCharacteristic(p_cb->conn_id, p_cb->hid_srvc.control_point_handle,
                                    {(uint8_t)ctrl_type}, GATT_WRITE_NO_RSP, NULL, NULL);
}

/*******************************************************************************
 *
 * Function         bta_hh_le_write_dev_act
 *
 * Description      Write LE device action. can be SET/GET/DATA transaction.
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_write_dev_act(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_DATA* p_data) {
  switch (p_data->api_sndcmd.t_type) {
    case HID_TRANS_SET_PROTOCOL:
      p_cb->w4_evt = BTA_HH_SET_PROTO_EVT;
      bta_hh_le_set_protocol_mode(p_cb, p_data->api_sndcmd.param);
      break;

    case HID_TRANS_GET_PROTOCOL:
      bta_hh_le_get_protocol_mode(p_cb);
      break;

    case HID_TRANS_GET_REPORT:
      bta_hh_le_get_rpt(p_cb, p_data->api_sndcmd.param, p_data->api_sndcmd.rpt_id);
      break;

    case HID_TRANS_SET_REPORT:
      bta_hh_le_write_rpt(p_cb, p_data->api_sndcmd.param, p_data->api_sndcmd.p_data,
                          BTA_HH_SET_RPT_EVT);
      break;

    case HID_TRANS_DATA: /* output report */

      bta_hh_le_write_rpt(p_cb, p_data->api_sndcmd.param, p_data->api_sndcmd.p_data,
                          BTA_HH_DATA_EVT);
      break;

    case HID_TRANS_CONTROL:
      /* no handshake event will be generated */
      /* if VC_UNPLUG is issued, set flag */
      if (p_data->api_sndcmd.param == BTA_HH_CTRL_SUSPEND ||
          p_data->api_sndcmd.param == BTA_HH_CTRL_EXIT_SUSPEND) {
        bta_hh_le_suspend(p_cb, p_data->api_sndcmd.param);
      }
      break;

    default:
      log::error("unsupported transaction for BLE HID device:{}", p_data->api_sndcmd.t_type);
      break;
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_get_dscp_act
 *
 * Description      Send ReportDescriptor to application for all HID services.
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_get_dscp_act(tBTA_HH_DEV_CB* p_cb) {
  if (p_cb->hid_srvc.state >= BTA_HH_SERVICE_DISCOVERED) {
    if (p_cb->hid_srvc.descriptor.dl_len != 0) {
      p_cb->dscp_info.descriptor.dl_len = p_cb->hid_srvc.descriptor.dl_len;
      p_cb->dscp_info.descriptor.dsc_list = p_cb->hid_srvc.descriptor.dsc_list;
    } else {
      log::warn("hid_srvc.descriptor.dl_len is 0");
    }

    (*bta_hh_cb.p_cback)(BTA_HH_GET_DSCP_EVT, (tBTA_HH*)&p_cb->dscp_info);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_le_add_dev_bg_conn
 *
 * Description      Remove a LE HID device from back ground connection
 *                  procedure.
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_hh_le_add_dev_bg_conn(tBTA_HH_DEV_CB* p_cb) {
  if (p_cb->in_bg_conn) {
    return;
  }

  /* Add device into BG connection to accept remote initiated connection */
  BTA_GATTC_Open(bta_hh_cb.gatt_if, p_cb->link_spec.addrt.bda, BTM_BLE_BKG_CONNECT_ALLOW_LIST);
  p_cb->in_bg_conn = true;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_add_device
 *
 * Description      Add a LE HID device as a known device, and also add the
 *                  address
 *                  into back ground connection WL for incoming connection.
 *
 * Returns          void
 *
 ******************************************************************************/
uint8_t bta_hh_le_add_device(tBTA_HH_DEV_CB* p_cb, const tBTA_HH_MAINT_DEV* p_dev_info) {
  p_cb->hid_handle = bta_hh_le_get_le_dev_hdl(p_cb->index);
  if (p_cb->hid_handle == BTA_HH_INVALID_HANDLE) {
    return BTA_HH_INVALID_HANDLE;
  }
  bta_hh_cb.le_cb_index[BTA_HH_GET_LE_CB_IDX(p_cb->hid_handle)] = p_cb->index;

  /* update DI information */
  bta_hh_update_di_info(p_cb, p_dev_info->dscp_info.vendor_id, p_dev_info->dscp_info.product_id,
                        p_dev_info->dscp_info.version, p_dev_info->dscp_info.flag,
                        p_dev_info->dscp_info.ctry_code);

  /* add to BTA device list */
  bta_hh_add_device_to_list(p_cb, p_cb->hid_handle, p_dev_info->attr_mask,
                            &p_dev_info->dscp_info.descriptor, p_dev_info->sub_class,
                            p_dev_info->dscp_info.ssr_max_latency,
                            p_dev_info->dscp_info.ssr_min_tout, p_dev_info->app_id);

  if (!com_android_bluetooth_flags_hogp_cancel_gatt_if_policy_forbidden()) {
    bta_hh_le_add_dev_bg_conn(p_cb);
  }

  return p_cb->hid_handle;
}

/*******************************************************************************
 *
 * Function         bta_hh_le_remove_dev_bg_conn
 *
 * Description      Remove a LE HID device from back ground connection
 *                  procedure.
 *
 * Returns          void
 *
 ******************************************************************************/
void bta_hh_le_remove_dev_bg_conn(tBTA_HH_DEV_CB* p_dev_cb) {
  if (p_dev_cb->in_bg_conn) {
    log::debug("Removing from background connection device:{}", p_dev_cb->link_spec);
    p_dev_cb->in_bg_conn = false;

    BTA_GATTC_CancelOpen(bta_hh_cb.gatt_if, p_dev_cb->link_spec.addrt.bda, false);
  }

  /* deregister all notifications */
  bta_hh_le_deregister_input_notif(p_dev_cb);
}

static void bta_hh_le_service_changed(const RawAddress& remote_bda, tCONN_ID /*conn_id*/) {
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = remote_bda},
                           .transport = BT_TRANSPORT_LE};

  tBTA_HH_DEV_CB* p_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);
  if (p_cb == nullptr) {
    log::warn("Received close event with unknown device:{}", link_spec);
    return;
  }

  /* Forget the cached reports */
  bta_hh_le_co_reset_rpt_cache(p_cb->link_spec, p_cb->app_id);
  p_cb->dscp_info.descriptor.dsc_list = NULL;
  osi_free_and_reset((void**)&p_cb->hid_srvc.rpt_map);
  p_cb->hid_srvc = {};
  p_cb->hid_srvc.state = BTA_HH_SERVICE_CHANGED;
  p_cb->status = BTHH_ERR_SERVICE_CHANGED;

  /* Pretend that the HOGP device disconnected so that higher layers don't
     try to communicate with it while the GATT database is rediscovered. */
  const tBTA_HH_DATA data = {
          .le_close =
                  {
                          .hdr =
                                  {
                                          .event = BTA_HH_GATT_CLOSE_EVT,
                                          .layer_specific = static_cast<uint16_t>(p_cb->hid_handle),
                                  },
                          .conn_id = p_cb->conn_id,
                          .reason = GATT_CONN_OK,
                  },
  };
  bta_hh_sm_execute(p_cb, BTA_HH_GATT_CLOSE_EVT, &data);
}

static void bta_hh_le_service_discovery_done(const RawAddress& remote_bda) {
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = remote_bda},
                           .transport = BT_TRANSPORT_LE};
  tBTA_HH_DEV_CB* p_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);
  if (p_cb == nullptr) {
    log::warn("unknown device:{}", link_spec);
    return;
  }

  if (p_cb->hid_srvc.state == BTA_HH_SERVICE_CHANGED) {
    /* Service rediscovery completed after service change.
       Pretend to have connected with a new HOGP device. */
    p_cb->hid_srvc.state = BTA_HH_SERVICE_UNKNOWN;
    const tBTA_GATTC_OPEN open = {
            .status = GATT_SUCCESS,
            .conn_id = p_cb->conn_id,
            .client_if = bta_hh_cb.gatt_if,
            .remote_bda = link_spec.addrt.bda,
            .transport = BT_TRANSPORT_LE,
            .mtu = 0,
    };
    bta_hh_sm_execute(p_cb, BTA_HH_GATT_OPEN_EVT, (tBTA_HH_DATA*)&open);
  } else {
    log::info("Discovery done, service state:{}", p_cb->hid_srvc.state);
  }
}

/*******************************************************************************
 *
 * Function         bta_hh_gattc_callback
 *
 * Description      This is GATT client callback function used in BTA HH.
 *
 * Parameters:
 *
 ******************************************************************************/
const tBTA_GATTC_CBACK bta_hh_le_callbacks = {
        .p_open_cb =
                [](tCONN_ID conn_id, tGATT_STATUS status, tGATT_IF client_if,
                   const RawAddress& remote_bda, tBT_TRANSPORT transport, uint16_t mtu) {
                  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = remote_bda},
                                           .transport = transport};
                  tBTA_HH_DEV_CB* p_dev_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);
                  if (p_dev_cb) {
                    tBTA_GATTC_OPEN open = {
                            .status = status,
                            .conn_id = conn_id,
                            .client_if = client_if,
                            .remote_bda = remote_bda,
                            .transport = transport,
                            .mtu = mtu,
                    };
                    bta_hh_sm_execute(p_dev_cb, BTA_HH_GATT_OPEN_EVT, (tBTA_HH_DATA*)&open);
                  }
                },
        .p_close_cb = bta_hh_le_close,
        .p_search_cmpl_cb = bta_hh_le_srvc_search_cmpl,
        .p_srvc_disc_done_cb = bta_hh_le_service_discovery_done,
        .p_notif_cb = bta_hh_le_input_rpt_notify,
        .p_srvc_chg_cb = bta_hh_le_service_changed,
        .p_enc_cmpl_cb =
                [](tGATT_IF client_if, const RawAddress& remote_bda) {
                  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = remote_bda},
                                           .transport = BT_TRANSPORT_LE};
                  tBTA_HH_DEV_CB* p_dev_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);
                  if (p_dev_cb) {
                    tBTA_HH_ENC_CMPL_CB enc_cmpl = {
                            .client_if = client_if,
                            .remote_bda = remote_bda,
                    };
                    bta_hh_sm_execute(p_dev_cb, BTA_HH_GATT_ENC_CMPL_EVT, (tBTA_HH_DATA*)&enc_cmpl);
                  }
                },
};

/*******************************************************************************
 *
 * Function         bta_hh_process_cache_rpt
 *
 * Description      Process the cached reports
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_hh_process_cache_rpt(tBTA_HH_DEV_CB* p_cb, tBTA_HH_RPT_CACHE_ENTRY* p_rpt_cache,
                                     uint8_t num_rpt) {
  uint8_t i = 0;
  tBTA_HH_LE_RPT* p_rpt;

  if (num_rpt != 0) /* no cache is found */
  {
    p_cb->hid_srvc.state = BTA_HH_SERVICE_DISCOVERED;

    /* set the descriptor info */
    p_cb->hid_srvc.descriptor.dl_len = p_cb->dscp_info.descriptor.dl_len;
    p_cb->hid_srvc.descriptor.dsc_list = p_cb->dscp_info.descriptor.dsc_list;

    for (; i < num_rpt; i++, p_rpt_cache++) {
      if ((p_rpt = bta_hh_le_find_alloc_report_entry(p_cb, p_rpt_cache->srvc_inst_id,
                                                     p_rpt_cache->rpt_uuid,
                                                     p_rpt_cache->char_inst_id)) == NULL) {
        log::error("allocation report entry failure");
        break;
      } else {
        p_rpt->rpt_type = p_rpt_cache->rpt_type;
        p_rpt->rpt_id = p_rpt_cache->rpt_id;

        if (p_rpt->uuid == GATT_UUID_HID_BT_KB_INPUT ||
            p_rpt->uuid == GATT_UUID_HID_BT_MOUSE_INPUT ||
            (p_rpt->uuid == GATT_UUID_HID_REPORT && p_rpt->rpt_type == BTA_HH_RPTT_INPUT)) {
          p_rpt->client_cfg_value = GATT_CLT_CONFIG_NOTIFICATION;
        }
      }
    }
  }
}

static bool bta_hh_le_iso_data_callback(const RawAddress& addr, uint16_t /*cis_conn_hdl*/,
                                        uint8_t* data, uint16_t size, uint32_t /*timestamp*/) {
  AclLinkSpec link_spec = {.addrt.bda = addr, .transport = BT_TRANSPORT_LE};

  tBTA_HH_DEV_CB* p_dev_cb = bta_hh_le_find_dev_cb_by_bda(link_spec);
  if (p_dev_cb == nullptr) {
    log::warn("Device not connected: {}", link_spec);
    return false;
  }

  uint8_t* report = data;
  uint8_t len = size;
  if (size == ANDROID_HEADTRACKER_DATA_SIZE) {
    report = (uint8_t*)osi_malloc(size + 1);
    report[0] = ANDROID_HEADTRACKER_REPORT_ID;
    mempcpy(&report[1], data, size);
    len = size + 1;
  } else if (size != ANDROID_HEADTRACKER_DATA_SIZE + 1) {
    log::warn("Unexpected headtracker data size {} from {}", size, addr);
  }

  bta_hh_co_data(p_dev_cb->hid_handle, report, len);

  if (report != data) {
    osi_free(report);
  }
  return true;
}
