/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/******************************************************************************
 *
 *  This file contains the GATT service discovery related functions
 *
 ******************************************************************************/

#define LOG_TAG "bt_bta_gattc"

#include <base/functional/bind.h>
#include <base/functional/callback.h>
#include <base/strings/string_number_conversions.h>
#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>

#include <cstdint>
#include <cstdio>
#include <sstream>
#include <vector>

#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_gatt_database.h"
#include "device/include/interop.h"
#include "gd/os/rand.h"
#include "internal_include/bt_target.h"
#include "osi/include/allocator.h"
#include "stack/btm/btm_sec.h"
#include "stack/include/bt_types.h"
#include "stack/include/bt_uuid16.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_sec_api.h"
#include "stack/include/gatt_api.h"
#include "stack/include/l2cap_interface.h"
#include "stack/include/sdp_api.h"

using namespace bluetooth::legacy::stack::sdp;
using namespace bluetooth;

using bluetooth::Uuid;
using gatt::DatabaseBuilder;

static AppId central_client_app_id = bluetooth::stack::APP_ID_INVALID;

static void bta_gattc_explore_srvc_finished(tBTA_GATTC_SERV* p_srvc_cb);

static void bta_gattc_read_db_hash_cmpl(tBTA_GATTC_SERV* p_srcb, const tBTA_GATTC_OP_CMPL* p_data,
                                        bool is_svc_chg);

static void bta_gattc_read_ext_prop_desc_cmpl(tBTA_GATTC_SERV* p_srcb,
                                              const tBTA_GATTC_OP_CMPL* p_data);

static void bta_gattc_start_discover_internal(tBTA_GATTC_SERV* p_srcb);

static void bta_gattc_continue_with_version_and_cache_known(tBTA_GATTC_SERV* p_srcb,
                                                            RobustCachingSupport cache_support,
                                                            bool is_svc_chg);

// Define the max retry count for DATABASE_OUT_OF_SYNC
#define BTA_GATTC_DISCOVER_RETRY_COUNT 2

#if (BTA_GATT_DEBUG == TRUE)  // Utility functions

/* debug function to display the server cache */
static void bta_gattc_display_cache_server(const gatt::Database& database) {
  log::info("<=--------------=Start Server Cache =-----------=>");
  std::istringstream iss(database.ToString());
  for (std::string line; std::getline(iss, line);) {
    log::info("{}", line);
  }
  log::info("<=--------------=End Server Cache =-----------=>");
}

/** debug function to display the exploration list */
static void bta_gattc_display_explore_record(const DatabaseBuilder& database) {
  log::info("<=--------------=Start Explore Queue =-----------=>");
  std::istringstream iss(database.ToString());
  for (std::string line; std::getline(iss, line);) {
    log::info("{}", line);
  }
  log::info("<=--------------= End Explore Queue =-----------=>");
}
#endif  // BTA_GATT_DEBUG == TRUE

/** Start primary service discovery */
static tGATT_STATUS bta_gattc_discover_pri_service(tBTA_GATTC_SERV* p_srcb,
                                                   tGATT_DISC_TYPE disc_type) {
  if (com_android_bluetooth_flags_gatt_service_changed_subscription() &&
      p_srcb->discovery_transport == BT_TRANSPORT_LE) {
    // Subscribing to service changed indication before discovering services, so that we can
    // restart service discovery if remote database changes during database discovery.
    log::info("Subscribing to service changed indication before discovering services");
    GATT_LE_ConfigServiceChangeCCC(p_srcb->server_bda, true);
  }

  return GATTC_Discover(p_srcb->discovery_conn_id, disc_type, 0x0001, 0xFFFF);
}

/** start exploring next service, or finish discovery if no more services left */
static void bta_gattc_explore_next_service(tBTA_GATTC_SERV* p_srvc_cb) {
  tCONN_ID conn_id = p_srvc_cb->discovery_conn_id;
  if (p_srvc_cb->pending_discovery.StartNextServiceExploration()) {
    const auto& service = p_srvc_cb->pending_discovery.CurrentlyExploredService();
    log::verbose("Start service discovery");

    /* start discovering included services */
    if (GATTC_Discover(conn_id, GATT_DISC_INC_SRVC, service.first, service.second) !=
        GATT_SUCCESS) {
      log::warn("Unable to discover GATT client conn_id:{}", conn_id);
    }
    return;
  }
  // No more services to discover

  // As part of service discovery, read the values of "Characteristic Extended properties"
  // descriptor
  const auto& descriptors = p_srvc_cb->pending_discovery.DescriptorHandlesToRead();
  if (!descriptors.empty()) {
    // Set request field to READ_EXT_PROP_DESC
    p_srvc_cb->request_during_discovery = BTA_GATTC_DISCOVER_REQ_READ_EXT_PROP_DESC;

    if (p_srvc_cb->read_multiple_not_supported || descriptors.size() == 1) {
      tGATT_READ_PARAM read_param{
              .by_handle = {.auth_req = tGATT_AUTH_REQ::NONE, .handle = descriptors.front()}};
      if (GATTC_Read(conn_id, GATT_READ_BY_HANDLE, &read_param) != GATT_SUCCESS) {
        log::warn("Unable to read GATT client conn_id:{}", conn_id);
      }
      // Asynchronous continuation in bta_gattc_op_cmpl_during_discovery
      return;
    }

    // TODO(jpawlowski): as a limit we should use MTU/2 rather than
    // GATT_MAX_READ_MULTI_HANDLES
    // Each descriptor contains just 2 bytes, so response size is same as request size
    size_t num_handles = std::min(descriptors.size(), (size_t)GATT_MAX_READ_MULTI_HANDLES);

    tGATT_READ_PARAM read_param;
    memset(&read_param, 0, sizeof(tGATT_READ_PARAM));

    read_param.read_multiple.num_handles = num_handles;
    read_param.read_multiple.auth_req = tGATT_AUTH_REQ::NONE;
    memcpy(&read_param.read_multiple.handles, descriptors.data(), sizeof(uint16_t) * num_handles);
    if (GATTC_Read(conn_id, GATT_READ_MULTIPLE, &read_param) != GATT_SUCCESS) {
      log::warn("Unable to read GATT client conn_id:{}", conn_id);
    }

    // Asynchronous continuation in bta_gattc_op_cmpl_during_discovery
    return;
  }

  bta_gattc_explore_srvc_finished(p_srvc_cb);
}

static void bta_gattc_explore_srvc_finished(tBTA_GATTC_SERV* p_srvc_cb) {
  // No service found at all, the end of server discovery
  log::info("service discovery finished");

  p_srvc_cb->gatt_database = p_srvc_cb->pending_discovery.Build();

#if (BTA_GATT_DEBUG == TRUE)
  bta_gattc_display_cache_server(p_srvc_cb->gatt_database);
#endif

  // If robust caching is enabled, do something optimized
  Octet16 hash = p_srvc_cb->gatt_database.Hash();
  bool success = bta_gattc_hash_write(hash, p_srvc_cb->gatt_database);

  // If the device is trusted, link the addr file to hash file
  if (success &&
      get_security_client_interface().BTM_IsBonded(p_srvc_cb->server_bda, BT_TRANSPORT_AUTO)) {
    log::debug("Linking db hash to address {}", p_srvc_cb->server_bda);
    bta_gattc_cache_link(p_srvc_cb->server_bda, hash);
  }

  // After success, reset the count.
  log::debug("service discovery succeed, reset count to zero, conn_id=0x{:04x}",
             p_srvc_cb->discovery_conn_id);
  p_srvc_cb->srvc_disc_count = 0;

  bta_gattc_reset_discover_st(p_srvc_cb, GATT_SUCCESS);
}

/** Start discovery for characteristic descriptor */
static void bta_gattc_start_disc_char_dscp(tBTA_GATTC_SERV* p_srvc_cb) {
  tCONN_ID conn_id = p_srvc_cb->discovery_conn_id;
  log::verbose("starting discover characteristics descriptor");

  std::pair<uint16_t, uint16_t> range = p_srvc_cb->pending_discovery.NextDescriptorRangeToExplore();
  if (range == DatabaseBuilder::EXPLORE_END) {
    goto descriptor_discovery_done;
  }

  if (GATTC_Discover(conn_id, GATT_DISC_CHAR_DSCPT, range.first, range.second) != GATT_SUCCESS) {
    goto descriptor_discovery_done;
  }
  return;

descriptor_discovery_done:
  // All characteristic has been explored, start with next service if any
  bta_gattc_explore_next_service(p_srvc_cb);
  return;
}

/** operation completed */
void bta_gattc_op_cmpl_during_discovery(tBTA_GATTC_CLCB* p_clcb, tBTA_GATTC_DATA data) {
  tBTA_GATTC_SERV* p_srcb = p_clcb->p_srcb;

  // As early MTU exchange related response can arrive when discovery in progress, this enables
  // pushing the callback to application when MTU response arrives while GATT discovery is in
  // progress
  auto& op_cmpl = std::get<tBTA_GATTC_OP_CMPL>(data.data);

  if (!p_clcb->p_q_cmd.has_value()) {
    if (op_cmpl.op_code == GATTC_OPTYPE_CONFIG) {
      bta_gattc_op_cmpl(p_clcb, std::move(data));
      return;
    }
    log::warn("No pending gatt client command, fall thru");
  }

  if (p_srcb->discovery_conn_id != p_clcb->bta_conn_id) {
    // For clients in "discovery" state that are not actually performing discovery, let the commands
    // pass through
    if (p_clcb->p_q_cmd.has_value()) {
      bta_gattc_op_cmpl(p_clcb, std::move(data));
    }
    return;
  }

  // Currently, there are two cases needed to be handled.
  //   1. Read ext prop descriptor value after service discovery
  //   2. Read db hash before starting service discovery
  switch (p_srcb->request_during_discovery) {
    case BTA_GATTC_DISCOVER_REQ_READ_EXT_PROP_DESC:
      bta_gattc_read_ext_prop_desc_cmpl(p_srcb, &op_cmpl);
      break;
    case BTA_GATTC_DISCOVER_REQ_READ_DB_HASH:
    case BTA_GATTC_DISCOVER_REQ_READ_DB_HASH_FOR_SVC_CHG: {
      bool is_svc_chg =
              (p_srcb->request_during_discovery == BTA_GATTC_DISCOVER_REQ_READ_DB_HASH_FOR_SVC_CHG);
      bta_gattc_read_db_hash_cmpl(p_srcb, &op_cmpl, is_svc_chg);
      break;
    }
    case BTA_GATTC_DISCOVER_REQ_NONE:
      if (com_android_bluetooth_flags_gatt_op_completion_during_discovery_fix()) {
        if (p_clcb->p_q_cmd.has_value()) {
          bta_gattc_op_cmpl(p_clcb, std::move(data));
        }
      }
      break;
    default:
      break;
  }
}

/** callback function to GATT client stack */
void bta_gattc_disc_res_cback(tCONN_ID conn_id, tGATT_DISC_TYPE disc_type, tGATT_DISC_RES* p_data) {
  tBTA_GATTC_CLCB* p_clcb = bta_gattc_find_clcb_by_conn_id(conn_id);
  tBTA_GATTC_SERV* p_srvc_cb = bta_gattc_find_scb_by_cid(conn_id);

  if (!p_srvc_cb || !p_clcb || p_clcb->state != BTA_GATTC_DISCOVER_ST) {
    return;
  }

  switch (disc_type) {
    case GATT_DISC_SRVC_ALL:
    case GATT_DISC_SRVC_BY_UUID:
      p_srvc_cb->pending_discovery.AddService(p_data->handle, p_data->value.group_value.e_handle,
                                              p_data->value.group_value.service_type, true);
      break;

    case GATT_DISC_INC_SRVC:
      p_srvc_cb->pending_discovery.AddIncludedService(
              p_data->handle, p_data->value.incl_service.service_type,
              p_data->value.incl_service.s_handle, p_data->value.incl_service.e_handle);
      break;

    case GATT_DISC_CHAR:
      p_srvc_cb->pending_discovery.AddCharacteristic(
              p_data->handle, p_data->value.dclr_value.val_handle,
              p_data->value.dclr_value.char_uuid, p_data->value.dclr_value.char_prop);
      break;

    case GATT_DISC_CHAR_DSCPT:
      p_srvc_cb->pending_discovery.AddDescriptor(p_data->handle, p_data->type);
      break;

    case GATT_DISC_MAX:
    default:
      log::error("Received illegal discovery item");
      break;
  }
}

void bta_gattc_disc_cmpl_cback(tCONN_ID conn_id, tGATT_DISC_TYPE disc_type, tGATT_STATUS status) {
  tBTA_GATTC_CLCB* p_clcb = bta_gattc_find_clcb_by_conn_id(conn_id);
  tBTA_GATTC_SERV* p_srvc_cb = bta_gattc_find_scb_by_cid(conn_id);
  if (!p_srvc_cb) {
    return;
  }

  if (p_clcb && (status != GATT_SUCCESS || p_clcb->status != GATT_SUCCESS)) {
    if (status == GATT_SUCCESS) {
      p_clcb->status = status;
    }

    // If db out of sync is received, try to start service discovery if possible
    if (status == GATT_DATABASE_OUT_OF_SYNC) {
      if (p_srvc_cb->srvc_disc_count < BTA_GATTC_DISCOVER_RETRY_COUNT) {
        p_srvc_cb->srvc_disc_count++;
        p_srvc_cb->auto_update = BTA_GATTC_DISC_WAITING;
      } else {
        log::error("retry limit exceeds for db out of sync, conn_id={}", conn_id);
      }
    }

    bta_gattc_reset_discover_st(p_srvc_cb, status);
    return;
  }

  switch (disc_type) {
    case GATT_DISC_SRVC_ALL:
    case GATT_DISC_SRVC_BY_UUID:
// Definition of all services are discovered, now it's time to discover their content
#if (BTA_GATT_DEBUG == TRUE)
      bta_gattc_display_explore_record(p_srvc_cb->pending_discovery);
#endif
      bta_gattc_explore_next_service(p_srvc_cb);
      break;

    case GATT_DISC_INC_SRVC: {
      auto& service = p_srvc_cb->pending_discovery.CurrentlyExploredService();
      // Start discovering characteristic
      if (GATTC_Discover(conn_id, GATT_DISC_CHAR, service.first, service.second) != GATT_SUCCESS) {
        log::warn("Unable to discover GATT client conn_id:{}", conn_id);
      }
      break;
    }

    case GATT_DISC_CHAR: {
#if (BTA_GATT_DEBUG == TRUE)
      bta_gattc_display_explore_record(p_srvc_cb->pending_discovery);
#endif
      bta_gattc_start_disc_char_dscp(p_srvc_cb);
      break;
    }

    case GATT_DISC_CHAR_DSCPT:
      // Start discovering next characteristic for char descriptor
      bta_gattc_start_disc_char_dscp(p_srvc_cb);
      break;

    case GATT_DISC_MAX:
    default:
      log::error("Received illegal discovery item");
      break;
  }
}

/* request reading database hash */
static bool bta_gattc_read_db_hash(tBTA_GATTC_SERV* p_srcb, bool is_svc_chg) {
  tGATT_READ_PARAM read_param;
  memset(&read_param, 0, sizeof(tGATT_READ_BY_TYPE));

  read_param.char_type.s_handle = 0x0001;
  read_param.char_type.e_handle = 0xFFFF;
  read_param.char_type.uuid = Uuid::From16Bit(GATT_UUID_DATABASE_HASH);
  read_param.char_type.auth_req = tGATT_AUTH_REQ::NONE;
  tGATT_STATUS status = GATTC_Read(p_srcb->discovery_conn_id, GATT_READ_BY_TYPE, &read_param);

  if (status != GATT_SUCCESS) {
    return false;
  }

  if (is_svc_chg) {
    p_srcb->request_during_discovery = BTA_GATTC_DISCOVER_REQ_READ_DB_HASH_FOR_SVC_CHG;
  } else {
    p_srcb->request_during_discovery = BTA_GATTC_DISCOVER_REQ_READ_DB_HASH;
  }

  return true;
}

/* handle response of reading database hash */
static void bta_gattc_read_db_hash_cmpl(tBTA_GATTC_SERV* p_srcb, const tBTA_GATTC_OP_CMPL* p_data,
                                        bool is_svc_chg) {
  uint8_t op = (uint8_t)p_data->op_code;
  if (op != GATTC_OPTYPE_READ) {
    log::verbose("op = {}", op);
    return;
  }

  p_srcb->request_during_discovery = BTA_GATTC_DISCOVER_REQ_NONE;

  // Run match flow only if the status is success
  bool matched = false;
  bool found = false;
  if (p_data->status == GATT_SUCCESS && p_data->cmpl) {
    // Start to compare local hash and remote hash
    uint16_t len = p_data->cmpl->att_value.len;
    const uint8_t* data = p_data->cmpl->att_value.value;

    Octet16 remote_hash;
    if (len == remote_hash.max_size()) {
      std::copy(data, data + len, remote_hash.begin());

      Octet16 local_hash = p_srcb->gatt_database.Hash();
      matched = (local_hash == remote_hash);

      log::debug("lhash={}", base::HexEncode(local_hash.data(), local_hash.size()));
      log::debug("rhash={}", base::HexEncode(remote_hash.data(), remote_hash.size()));

      if (!matched) {
        gatt::Database db = bta_gattc_hash_load(remote_hash);
        if (!db.IsEmpty()) {
          p_srcb->gatt_database = db;
          found = true;
        }
        // If the device is trusted, link addr file to correct hash file
        if (found && get_security_client_interface().BTM_IsBonded(p_srcb->server_bda,
                                                                  BT_TRANSPORT_AUTO)) {
          bta_gattc_cache_link(p_srcb->server_bda, remote_hash);
        }
      }
    }
  } else {
    // Only load cache for trusted device if no database hash on server side.
    // If is_svc_chg is true, do not read the existing cache.
    bool is_a_bonded_dev = get_security_client_interface().BTM_IsBonded(p_srcb->server_bda,
                                                                        BT_TRANSPORT_AUTO);
    if (!is_svc_chg && is_a_bonded_dev) {
      gatt::Database db = bta_gattc_cache_load(p_srcb->server_bda);
      if (!db.IsEmpty()) {
        p_srcb->gatt_database = db;
        found = true;
      }
      log::debug("load cache directly, result={}", found);
    } else {
      log::debug("skip read cache, is_svc_chg={}, is_a_bonded_dev={}", is_svc_chg, is_a_bonded_dev);
    }
  }

  if (matched) {
    log::debug("hash is the same, skip service discovery");
    p_srcb->discovery_in_progress = false;
    bta_gattc_reset_discover_st(p_srcb, GATT_SUCCESS);
  } else {
    if (found) {
      log::debug("hash found in cache, skip service discovery");

#if (BTA_GATT_DEBUG == TRUE)
      bta_gattc_display_cache_server(p_srcb->gatt_database);
#endif

      p_srcb->discovery_in_progress = false;
      bta_gattc_reset_discover_st(p_srcb, GATT_SUCCESS);
    } else {
      log::debug("hash is not the same, start service discovery");
      bta_gattc_start_discover_internal(p_srcb);
    }
  }
}

/* handle response of reading extended properties descriptor */
static void bta_gattc_read_ext_prop_desc_cmpl(tBTA_GATTC_SERV* p_srvc_cb,
                                              const tBTA_GATTC_OP_CMPL* p_data) {
  uint8_t op = (uint8_t)p_data->op_code;
  if (op != GATTC_OPTYPE_READ) {
    log::verbose("op = {}", op);
    return;
  }

  if (!p_srvc_cb->discovery_in_progress) {
    log::verbose("not active in discover state");
    return;
  }
  p_srvc_cb->request_during_discovery = BTA_GATTC_DISCOVER_REQ_NONE;
  const uint8_t status = p_data->status;

  if (status == GATT_REQ_NOT_SUPPORTED && !p_srvc_cb->read_multiple_not_supported) {
    // Can't do "read multiple request", fall back to "read request"
    p_srvc_cb->read_multiple_not_supported = true;
    bta_gattc_explore_next_service(p_srvc_cb);
    return;
  }

  if (status != GATT_SUCCESS) {
    log::warn("Discovery on server failed: 0x{:x}", status);
    bta_gattc_reset_discover_st(p_srvc_cb, GATT_ERROR);
    return;
  }

  const tGATT_VALUE& att_value = p_data->cmpl->att_value;
  if (p_srvc_cb->read_multiple_not_supported && att_value.len != 2) {
    // Just one Characteristic Extended Properties value at a time in Read Response
    log::warn("Read Response should be just 2 bytes!");
    bta_gattc_reset_discover_st(p_srvc_cb, GATT_INVALID_PDU);
    return;
  }

  // Parsing is same for "Read Multiple Response", and for "Read Response"
  const uint8_t* p = att_value.value;
  std::vector<uint16_t> value_of_descriptors;
  while (p < att_value.value + att_value.len) {
    uint16_t extended_properties;
    STREAM_TO_UINT16(extended_properties, p);
    value_of_descriptors.push_back(extended_properties);
  }

  bool ret = p_srvc_cb->pending_discovery.SetValueOfDescriptors(value_of_descriptors);
  if (!ret) {
    log::warn("Problem setting Extended Properties descriptors values");
    bta_gattc_reset_discover_st(p_srvc_cb, GATT_ERROR);
    return;
  }

  // Continue service discovery
  bta_gattc_explore_next_service(p_srvc_cb);
}

/** close a GATTC connection while in discovery state */
void bta_gattc_disc_close(tBTA_GATTC_CLCB* p_clcb, tBTA_GATTC_DATA data) {
  log::verbose("Discovery cancel conn_id=0x{:x}", p_clcb->bta_conn_id);

  if (p_clcb->p_srcb->discovery_in_progress &&
      p_clcb->bta_conn_id == p_clcb->p_srcb->discovery_conn_id) {
    bta_gattc_reset_discover_st(p_clcb->p_srcb, GATT_ERROR);
  } else {
    bta_gattc_set_state(p_clcb, BTA_GATTC_CONN_ST);
  }

  // This function only gets called as the result of a BTA_GATTC_API_CLOSE_EVT while in the
  // BTA_GATTC_DISCOVER_ST state. Once the state changes, the connection itself still needs to be
  // closed to resolve the original event.
  if (p_clcb->state == BTA_GATTC_CONN_ST) {
    log::verbose("State is back to BTA_GATTC_CONN_ST. Trigger connection close");
    bta_gattc_close(p_clcb, std::move(data));
  }
}

/** when a SRCB start discovery, tell all related clcb and set the state */
static void bta_gattc_set_discover_st(tBTA_GATTC_SERV* p_srcb) {
  p_srcb->request_during_discovery = BTA_GATTC_DISCOVER_REQ_NONE;
  for (auto& p_clcb : bta_gattc_cb.clcb_set) {
    if (p_clcb->p_srcb != p_srcb) {
      continue;
    }

    if (p_clcb->state == BTA_GATTC_DISCOVER_ST) {
      // Do not reset state if already discovering
      if (com_android_bluetooth_flags_gatt_op_completion_during_discovery_fix()) {
        continue;
      }
      break;
    }

    p_clcb->status = GATT_SUCCESS;
    bta_gattc_set_state(p_clcb.get(), BTA_GATTC_DISCOVER_ST);
  }
}

/** Process service change in discovery state, mark up the auto update flag */
void bta_gattc_restart_discover(tBTA_GATTC_CLCB* p_clcb, tBTA_GATTC_DATA /* data */) {
  p_clcb->p_srcb->auto_update = BTA_GATTC_DISC_WAITING;
}

static void bta_gattc_start_discover_internal(tBTA_GATTC_SERV* p_srcb) {
  if (p_srcb->discovery_transport == BT_TRANSPORT_LE) {
    bluetooth::stack::l2cap::get_interface().L2CA_LockBleConnParamsForServiceDiscovery(
            p_srcb->server_bda, true);
  }

  bta_gattc_init_cache(p_srcb);
  auto status = bta_gattc_discover_pri_service(p_srcb, GATT_DISC_SRVC_ALL);
  if (status != GATT_SUCCESS) {
    log::error("discovery on server failed");
    bta_gattc_reset_discover_st(p_srcb, status);
  }
}

void bta_gattc_initiate_discover(tBTA_GATTC_CLCB* p_clcb, bool force_discover) {
  tBTA_GATTC_SERV* p_srcb = p_clcb->p_srcb;
  if (!p_srcb) {
    log::error("unknown device, can not start discovery");
    return;
  }

  log::verbose("conn_id:0x{:x} p_srcb->discovery_in_progress:{}", p_clcb->bta_conn_id,
               p_srcb->discovery_in_progress);

  if (force_discover ||
      ((!p_clcb->p_q_cmd.has_value() || p_srcb->auto_update == BTA_GATTC_REQ_WAITING) &&
       !p_srcb->discovery_in_progress)) {
    p_srcb->auto_update = BTA_GATTC_NO_SCHEDULE;

    // Set all srcb related clcb into discovery ST
    bta_gattc_set_discover_st(p_srcb);

    // Before clear mask, set is_svc_chg to
    //   1. true, invoked by service changed indication
    //   2. false, invoked by connect API
    bool is_svc_chg = p_srcb->srvc_hdl_chg;

    // Clear the service change mask
    p_srcb->srvc_hdl_chg = false;
    p_srcb->discovery_conn_id = p_clcb->bta_conn_id;
    p_srcb->discovery_transport = p_clcb->transport;
    p_srcb->update_count = 0;
    p_srcb->discovery_in_progress = true;
    p_srcb->disc_blocked_waiting_on_version = false;

    auto cache_support =
            GetRobustCachingSupport(p_srcb->server_bda, p_srcb->discovery_transport, p_srcb->gatt_database);
    if (cache_support == RobustCachingSupport::W4_REMOTE_VERSION) {
      log::info("service_discovery({}): Pausing till remote version is read", p_srcb->server_bda);
      p_srcb->disc_blocked_waiting_on_version = true;
      return;
    }

    bta_gattc_continue_with_version_and_cache_known(p_srcb, cache_support, is_svc_chg);
  } else {
    // Pending operation, wait until it finishes
    p_srcb->auto_update = BTA_GATTC_DISC_WAITING;

    if (!p_srcb->discovery_in_progress) {
      bta_gattc_set_state(p_clcb, BTA_GATTC_CONN_ST);
    }
  }
}

/** Start a discovery on server */
void bta_gattc_start_discover(tBTA_GATTC_CLCB* p_clcb, tBTA_GATTC_DATA /* data */) {
  bta_gattc_initiate_discover(p_clcb, false);
}

void bta_gattc_continue_discovery_if_needed(const RawAddress& bda, uint16_t /* acl_handle */) {
  // This method is invoked just for BT_TRANSPORT_LE
  tBTA_GATTC_SERV* p_srcb = bta_gattc_find_srvr_cache(bda);
  if (!p_srcb || !p_srcb->disc_blocked_waiting_on_version) {
    return;
  }

  p_srcb->disc_blocked_waiting_on_version = false;

  log::info("service_discovery({}): Received remote version, continue", bda);

  bool is_svc_chg = p_srcb->srvc_hdl_chg;

  auto cache_support =
          GetRobustCachingSupport(bda, p_srcb->discovery_transport, p_srcb->gatt_database);
  bta_gattc_continue_with_version_and_cache_known(p_srcb, cache_support, is_svc_chg);
}

static void bta_gattc_continue_with_version_and_cache_known(tBTA_GATTC_SERV* p_srcb,
                                                            RobustCachingSupport cache_support,
                                                            bool is_svc_chg) {
  // Skip initial DB hash read if:
  //   * No DB hash is known
  //   * We have strong reason to believe that it is unsupported (interop, or a prior discovery)
  //   * Full service discovery is forced
  if (cache_support == RobustCachingSupport::UNSUPPORTED ||
      (com_android_bluetooth_flags_skip_unknown_robust_caching() &&
       cache_support == RobustCachingSupport::UNKNOWN) ||
      p_srcb->force_full_discovery) {
    p_srcb->force_full_discovery = false;
    bta_gattc_start_discover_internal(p_srcb);
    return;
  }

  if (!bta_gattc_read_db_hash(p_srcb, is_svc_chg)) {
    // Do full discovery if db hash read fails to start
    p_srcb->force_full_discovery = false;
    bta_gattc_start_discover_internal(p_srcb);
    return;
  }

  log::info("service_discovery({}): read db hash first", p_srcb->server_bda);
}

/** when a SRCB finished discovery, tell all related clcb */
void bta_gattc_reset_discover_st(tBTA_GATTC_SERV* p_srcb, tGATT_STATUS status) {
  log::verbose("service_discovery({}): finished", p_srcb->server_bda);

  if (p_srcb->discovery_transport == BT_TRANSPORT_LE) {
    bluetooth::stack::l2cap::get_interface().L2CA_LockBleConnParamsForServiceDiscovery(
            p_srcb->server_bda, false);
  }
  p_srcb->discovery_in_progress = false;

  if (status != GATT_SUCCESS) {
    // Clean up cache
    p_srcb->gatt_database.Clear();

    // Used to reset cache in application
    bta_gattc_cache_reset(p_srcb->server_bda);
  }

  p_srcb->pending_discovery.Clear();

  if (p_srcb->auto_update == BTA_GATTC_DISC_WAITING) {
    p_srcb->auto_update = BTA_GATTC_REQ_WAITING;
    tBTA_GATTC_CLCB* p_restart_clcb = nullptr;
    for (auto& p_clcb : bta_gattc_cb.clcb_set) {
      if (p_clcb->p_srcb == p_srcb) {
        p_restart_clcb = p_clcb.get();
        break;
      }
    }

    if (p_restart_clcb) {
      // Start discovery again
      bta_gattc_set_state(p_restart_clcb, BTA_GATTC_CONN_ST);
      bta_gattc_sm_execute(p_restart_clcb, tBTA_GATTC_DATA{.event = BTA_GATTC_INT_DISCOVER_EVT});
      return;
    } else {
      log::error("No client to restart service discovery to {}", p_srcb->server_bda);
    }
  }

  for (auto& p_clcb : bta_gattc_cb.clcb_set) {
    if (p_clcb->p_srcb != p_srcb) {
      continue;
    }
    p_clcb->status = status;

    bta_gattc_set_state(p_clcb.get(), BTA_GATTC_CONN_ST);

    if (p_clcb->p_q_cmd.has_value()) {
      // Get any queued command to proceed
      tBTA_GATTC_DATA q_cmd = std::move(*p_clcb->p_q_cmd);
      p_clcb->p_q_cmd.reset();
      // Execute pending operation of link block still present
      if (bluetooth::stack::l2cap::get_interface().L2CA_IsLinkEstablished(p_srcb->server_bda,
                                                                          p_clcb->transport)) {
        bta_gattc_sm_execute(p_clcb.get(), std::move(q_cmd));
      }
    }

    // Make sure that if there is any queued GATT command. If it is, let's execute it.
    bta_gattc_continue(p_clcb.get());

    if (!p_clcb->in_use || !p_clcb->p_rcb || !p_clcb->p_rcb->cback.p_srvc_disc_done_cb) {
      continue;
    }

    p_clcb->p_rcb->cback.p_srvc_disc_done_cb(p_srcb->server_bda);
  }
}

/** process refresh API to delete cache and start a new discovery if currently connected */
void bta_gattc_process_api_refresh(AppId app_id, const RawAddress& remote_bda) {
  tBTA_GATTC_SERV* p_srvc_cb = bta_gattc_find_srvr_cache(remote_bda);
  if (p_srvc_cb) {
    // Service discovery is in progress, ignore the request.
    if (p_srvc_cb->discovery_in_progress) {
      return;
    }
    // Try to find a CLCB
    if (p_srvc_cb->connected && p_srvc_cb->num_clcb != 0) {
      bool found = false;
      tBTA_GATTC_CLCB* p_clcb = nullptr;
      for (auto& p_clcb_i : bta_gattc_cb.clcb_set) {
        if (p_clcb_i->in_use && p_clcb_i->p_srcb == p_srvc_cb &&
            (app_id == 0 || p_clcb_i->p_rcb->app_id == app_id)) {
          p_clcb = p_clcb_i.get();
          found = true;
          break;
        }
      }
      if (found) {
        p_srvc_cb->force_full_discovery = true;
        bta_gattc_sm_execute(p_clcb, tBTA_GATTC_DATA{.event = BTA_GATTC_INT_DISCOVER_EVT});
        return;
      }
    }
    // In all other cases, mark it and delete the cache

    p_srvc_cb->gatt_database.Clear();
  }

  // Used to reset cache in application
  bta_gattc_cache_reset(remote_bda);
}

static void central_conn_cback(AppId /* app_id */, const RawAddress& bda, tCONN_ID /* conn_id */,
                               bool connected, tGATT_DISCONN_REASON /* reason */,
                               tBT_TRANSPORT /* transport */) {
  if (!connected) {
    log::warn("Central discovery client disconnected from {}", bda);
  }
}

void bta_gattc_service_discovery_client_init(void) {
  if (central_client_app_id != bluetooth::stack::APP_ID_INVALID) {
    return;
  }

  bluetooth::stack::AppCallbacks local_gattc_cback = {
          .p_conn_cb = central_conn_cback,
          .p_cmpl_cb = nullptr,
          .p_disc_res_cb = bta_gattc_disc_res_cback,
          .p_disc_cmpl_cb = bta_gattc_disc_cmpl_cback,
          .p_req_cb = nullptr,
          .p_enc_cmpl_cb = nullptr,
          .p_congestion_cb = nullptr,
          .p_phy_update_cb = nullptr,
          .p_conn_update_cb = nullptr,
          .p_subrate_chg_cb = nullptr,
          .p_characteristics_unoffloaded_cb = nullptr,
          .p_offloaded_service_chg_cb = nullptr,
  };

  Uuid app_uuid = Uuid::From128BitBE(bluetooth::os::GenerateRandom<Uuid::kNumBytes128>());
  central_client_app_id = bluetooth::stack::appRegister(app_uuid, "GattServiceDiscovery",
                                                        &local_gattc_cback, false);
}

void bta_gattc_service_discovery_client_deinit(void) {
  if (central_client_app_id != bluetooth::stack::APP_ID_INVALID) {
    bluetooth::stack::appDeregister(central_client_app_id);
    central_client_app_id = bluetooth::stack::APP_ID_INVALID;
  }
}
