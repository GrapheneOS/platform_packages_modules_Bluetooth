/******************************************************************************
 *
 *  Copyright 2010-2012 Broadcom Corporation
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
 *  This is the implementation of the API for GATT module of BTA.
 *
 ******************************************************************************/

#define LOG_TAG "bta_gattc_api"

#include <base/functional/bind.h>
#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/bt_transport.h>
#include <bluetooth/types/uuid.h>
#include <frameworks/proto_logging/stats/enums/bluetooth/gatt/enums.pb.h>

#include <ios>
#include <list>
#include <vector>

#include "bluetooth/metrics/os_metrics.h"
#include "bta/gatt/bta_gattc_int.h"
#include "hci/address.h"
#include "osi/include/allocator.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/main_thread.h"

using bluetooth::Uuid;
using namespace bluetooth;

/*****************************************************************************
 *  Constants
 ****************************************************************************/

void BTA_GATTC_Disable(void) {
  if (!bta_sys_is_register(BTA_ID_GATTC)) {
    log::warn("GATTC Module not enabled/already disabled");
    return;
  }

  do_in_main_thread(base::BindOnce(&bta_gattc_disable));
  bta_sys_deregister(BTA_ID_GATTC);
}

void BTA_GATTC_AppDeregister(AppId app_id) {
  tBTA_GATTC_RCB* p_clreg = bta_gattc_cl_get_regcb(app_id);

  if (p_clreg != nullptr) {
    bta_gattc_deregister(p_clreg);
  } else {
    log::error("Unknown GATT ID: {}, state: {}", app_id, bta_gattc_cb.state);
  }
}

void BTA_GATTC_ConfigureMTU(tCONN_ID conn_id, uint16_t mtu) {
  BTA_GATTC_ConfigureMTU(conn_id, mtu, NULL, NULL);
}

void BTA_GATTC_ConfigureMTU(tCONN_ID conn_id, uint16_t mtu, GATT_CONFIGURE_MTU_OP_CB callback,
                            void* cb_data) {
  tBTA_GATTC_DATA data{
          .event = BTA_GATTC_API_CFG_MTU_EVT,
          .data = tBTA_GATTC_API_CFG_MTU{.mtu = mtu, .mtu_cb = callback, .mtu_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_ServiceSearchRequest(tCONN_ID conn_id) {
  tBTA_GATTC_DATA data{.event = BTA_GATTC_API_SEARCH_EVT, .data = tBTA_GATTC_API_SEARCH{}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_DiscoverServiceByUuid(tCONN_ID conn_id, const Uuid& srvc_uuid) {
  do_in_main_thread(base::BindOnce(
          base::IgnoreResult<tGATT_STATUS (*)(tCONN_ID, tGATT_DISC_TYPE, uint16_t, uint16_t,
                                              const Uuid&)>(&GATTC_Discover),
          conn_id, GATT_DISC_SRVC_BY_UUID, 0x0001, 0xFFFF, srvc_uuid));
}

const std::list<gatt::Service>* BTA_GATTC_GetServices(tCONN_ID conn_id) {
  return bta_gattc_get_services(conn_id);
}

const gatt::Characteristic* BTA_GATTC_GetCharacteristic(tCONN_ID conn_id, uint16_t handle) {
  return bta_gattc_get_characteristic(conn_id, handle);
}

const gatt::Descriptor* BTA_GATTC_GetDescriptor(tCONN_ID conn_id, uint16_t handle) {
  return bta_gattc_get_descriptor(conn_id, handle);
}

const gatt::Characteristic* BTA_GATTC_GetOwningCharacteristic(tCONN_ID conn_id, uint16_t handle) {
  return bta_gattc_get_owning_characteristic(conn_id, handle);
}

const gatt::Service* BTA_GATTC_GetOwningService(tCONN_ID conn_id, uint16_t handle) {
  return bta_gattc_get_service_for_handle(conn_id, handle);
}

void BTA_GATTC_GetGattDb(tCONN_ID conn_id, uint16_t start_handle, uint16_t end_handle,
                         btgatt_db_element_t** db, int* count) {
  bta_gattc_get_gatt_db(conn_id, start_handle, end_handle, db, count);
}

tGATT_STATUS BTA_GATTC_PreloadGattDb(const std::vector<btgatt_db_element_t>& db, Octet16* p_hash) {
  if (db.empty() || p_hash == nullptr) {
    log::error("Invalid parameters for GATT preloading (empty db or null hash pointer).");
    return GATT_ILLEGAL_PARAMETER;
  }

  return bta_gattc_preload_gatt_db(db, p_hash);
}

void BTA_GATTC_ReadCharacteristic(tCONN_ID conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req,
                                  GATT_READ_OP_CB callback, void* cb_data) {
  tBTA_GATTC_DATA data{
          .event = BTA_GATTC_API_READ_EVT,
          .data = tBTA_GATTC_API_READ{.read_type = GATT_READ_BY_HANDLE,
                                      .read_param = {.by_handle =
                                                             {
                                                                     .auth_req = auth_req,
                                                                     .handle = handle,
                                                             }},
                                      .read_cb = callback,
                                      .read_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_ReadUsingCharUuid(tCONN_ID conn_id, const Uuid& uuid, uint16_t s_handle,
                                 uint16_t e_handle, tGATT_AUTH_REQ auth_req,
                                 GATT_READ_OP_CB callback, void* cb_data) {
  tBTA_GATTC_DATA data{
          .event = BTA_GATTC_API_READ_EVT,
          .data = tBTA_GATTC_API_READ{.read_type = GATT_READ_BY_TYPE,
                                      .read_param = {.char_type =
                                                             {
                                                                     .auth_req = auth_req,
                                                                     .s_handle = s_handle,
                                                                     .e_handle = e_handle,
                                                                     .uuid = uuid,
                                                             }},
                                      .read_cb = callback,
                                      .read_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_ReadCharDescr(tCONN_ID conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req,
                             GATT_READ_OP_CB callback, void* cb_data) {
  tBTA_GATTC_DATA data{
          .event = BTA_GATTC_API_READ_EVT,
          .data = tBTA_GATTC_API_READ{.read_type = GATT_READ_BY_HANDLE,
                                      .read_param = {.by_handle =
                                                             {
                                                                     .auth_req = auth_req,
                                                                     .handle = handle,
                                                             }},
                                      .read_cb = callback,
                                      .read_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_ReadMultiple(tCONN_ID conn_id, tBTA_GATTC_MULTI& handles, bool variable_len,
                            tGATT_AUTH_REQ auth_req, GATT_READ_MULTI_OP_CB callback,
                            void* cb_data) {
  if (handles.num_attr > GATT_MAX_READ_MULTI_HANDLES) {
    log::error("handles.num_attr > GATT_MAX_READ_MULTI_HANDLES");
    return;
  }

  tBTA_GATTC_DATA data{
          .event = BTA_GATTC_API_READ_EVT,
          .data = tBTA_GATTC_API_READ{
                  .read_type = static_cast<tGATT_READ_TYPE>(
                          variable_len ? GATT_READ_MULTIPLE_VAR_LEN : GATT_READ_MULTIPLE),
                  .read_param = {.read_multiple =
                                         {
                                                 .auth_req = auth_req,
                                                 .num_handles = handles.num_attr,
                                                 .variable_len = variable_len,
                                         }},
                  .read_multi_cb = callback,
                  .read_cb_data = cb_data}};

  auto& multi = std::get<tBTA_GATTC_API_READ>(data.data);
  std::copy_n(handles.handles, handles.num_attr, multi.read_param.read_multiple.handles);

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_WriteCharValue(tCONN_ID conn_id, uint16_t handle, tGATT_WRITE_TYPE write_type,
                              std::vector<uint8_t> value, tGATT_AUTH_REQ auth_req,
                              GATT_WRITE_OP_CB callback, void* cb_data) {
  tBTA_GATTC_DATA data{.event = BTA_GATTC_API_WRITE_EVT,
                       .data = tBTA_GATTC_API_WRITE{.auth_req = auth_req,
                                                    .handle = handle,
                                                    .write_type = write_type,
                                                    .value = std::move(value),
                                                    .write_cb = callback,
                                                    .write_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_WriteCharDescr(tCONN_ID conn_id, uint16_t handle, std::vector<uint8_t> value,
                              tGATT_AUTH_REQ auth_req, GATT_WRITE_OP_CB callback, void* cb_data) {
  tBTA_GATTC_DATA data{.event = BTA_GATTC_API_WRITE_EVT,
                       .data = tBTA_GATTC_API_WRITE{.auth_req = auth_req,
                                                    .handle = handle,
                                                    .write_type = GATT_WRITE,
                                                    .value = std::move(value),
                                                    .write_cb = callback,
                                                    .write_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_PrepareWrite(tCONN_ID conn_id, uint16_t handle, uint16_t offset,
                            std::vector<uint8_t> value, tGATT_AUTH_REQ auth_req,
                            GATT_WRITE_OP_CB callback, void* cb_data) {
  tBTA_GATTC_DATA data{.event = BTA_GATTC_API_WRITE_EVT,
                       .data = tBTA_GATTC_API_WRITE{.auth_req = auth_req,
                                                    .handle = handle,
                                                    .write_type = BTA_GATTC_WRITE_PREPARE,
                                                    .offset = offset,
                                                    .value = std::move(value),
                                                    .write_cb = callback,
                                                    .write_cb_data = cb_data}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_ExecuteWrite(tCONN_ID conn_id, bool is_execute) {
  tBTA_GATTC_DATA data{.event = BTA_GATTC_API_EXEC_EVT,
                       .data = tBTA_GATTC_API_EXEC{.is_execute = is_execute}};

  bta_gatt_handle_msg(conn_id, std::move(data));
}

void BTA_GATTC_SendIndConfirm(tCONN_ID conn_id, uint16_t cid) {
  do_in_main_thread(base::BindOnce(
          [](tCONN_ID conn_id, uint16_t cid) {
            if (GATTC_SendHandleValueConfirm(conn_id, cid) != GATT_SUCCESS) {
              log::error("BTA_GATTC_SendIndConfirm to cid=0x{:x} failed", cid);
            }
          },
          conn_id, cid));
}

tGATT_STATUS BTA_GATTC_RegisterForNotifications(AppId app_id, const RawAddress& bda,
                                                uint16_t handle) {
  tBTA_GATTC_RCB* p_clreg;
  tGATT_STATUS status = GATT_ILLEGAL_PARAMETER;
  uint8_t i;

  if (!handle) {
    log::error("registration failed, handle is 0");
    return status;
  }

  p_clreg = bta_gattc_cl_get_regcb(app_id);
  if (p_clreg != NULL) {
    for (i = 0; i < BTA_GATTC_NOTIF_REG_MAX; i++) {
      if (p_clreg->notif_reg[i].in_use && p_clreg->notif_reg[i].remote_bda == bda &&
          p_clreg->notif_reg[i].handle == handle) {
        log::warn("notification already registered");
        status = GATT_SUCCESS;
        break;
      }
    }
    if (status != GATT_SUCCESS) {
      for (i = 0; i < BTA_GATTC_NOTIF_REG_MAX; i++) {
        if (!p_clreg->notif_reg[i].in_use) {
          memset((void*)&p_clreg->notif_reg[i], 0, sizeof(tBTA_GATTC_NOTIF_REG));

          p_clreg->notif_reg[i].in_use = true;
          p_clreg->notif_reg[i].remote_bda = bda;

          p_clreg->notif_reg[i].handle = handle;
          status = GATT_SUCCESS;
          break;
        }
      }
      if (i == BTA_GATTC_NOTIF_REG_MAX) {
        status = GATT_NO_RESOURCES;
        log::error("Max Notification Reached, registration failed.");
      }
    }
  } else {
    log::error("app_id={} Not Registered", app_id);
  }
  if (status == GATT_SUCCESS) {
    GATTC_InformNotificationHandle(bda, handle);
  }

  return status;
}

tGATT_STATUS BTA_GATTC_DeregisterForNotifications(AppId app_id, const RawAddress& bda,
                                                  uint16_t handle) {
  if (!handle) {
    log::error("deregistration failed, handle is 0");
    return GATT_ILLEGAL_PARAMETER;
  }

  tBTA_GATTC_RCB* p_clreg = bta_gattc_cl_get_regcb(app_id);
  if (p_clreg == NULL) {
    log::error("app_id={} not registered bd_addr={}", app_id, bda);
    return GATT_ILLEGAL_PARAMETER;
  }

  for (int i = 0; i < BTA_GATTC_NOTIF_REG_MAX; i++) {
    if (p_clreg->notif_reg[i].in_use && p_clreg->notif_reg[i].remote_bda == bda &&
        p_clreg->notif_reg[i].handle == handle) {
      log::verbose("deregistered bd_addr={}", bda);
      memset(&p_clreg->notif_reg[i], 0, sizeof(tBTA_GATTC_NOTIF_REG));
      return GATT_SUCCESS;
    }
  }

  log::error("registration not found bd_addr={}", bda);
  return GATT_ERROR;
}

void BTA_GATTC_Refresh(AppId app_id, const RawAddress& remote_bda) {
  do_in_main_thread(base::BindOnce(&bta_gattc_process_api_refresh, app_id, remote_bda));
}

void BTA_GATTC_OffloadCharacteristics(tCONN_ID conn_id, std::vector<btgatt_db_element_t> service,
                                      uint64_t endpoint_id, uint64_t hub_id, int uid,
                                      std::string attribution_tag,
                                      std::promise<btgatt_offload_result_t> promise) {
  log::verbose("conn_id: {}, endpoint_id: {}, hub_id: {}, uid: {}, attribution_tag: {}", conn_id,
               endpoint_id, hub_id, uid, attribution_tag);

  RawAddress remote_bda;
  AppId app_id;
  tBT_TRANSPORT transport;

  if (!GATT_GetConnectionInfor(conn_id, &app_id, remote_bda, &transport)) {
    log::error("Invalid conn_id: {}", conn_id);
    promise.set_value(btgatt_offload_result_t{BTGATT_OFFLOAD_SESSION_ID_UNKNOWN,
                                              tGATT_STATUS::GATT_INVALID_HANDLE});
    return;
  }
  int32_t characteristic_properties_bitmask = 0;
  for (auto const& element : service) {
    if (element.type != BTGATT_DB_CHARACTERISTIC) {
      continue;
    }
    characteristic_properties_bitmask |= element.properties;
    if (bta_gattc_get_regcb_by_notification_handle(element.attribute_handle, remote_bda)) {
      log::error("Handle 0x{:x} was already registered for notification", element.attribute_handle);
      bluetooth::metrics::LogGattOffloadSessionStateChanged(
              bluetooth::hci::Address{remote_bda.address}, conn_id,
              android::bluetooth::gatt::GattRoleEnum::GATT_ROLE_CLIENT,
              android::bluetooth::gatt::GattOffloadSessionStateEnum::
                      GATT_OFFLOAD_SESSION_STATE_FAILED,
              characteristic_properties_bitmask, /*session_duration_ms=*/0,
              android::bluetooth::gatt::GattOffloadErrorEnum::
                      GATT_OFFLOAD_ERROR_CONCURRENT_NOTIFICATION_INDICATION,
              uid, attribution_tag);
      promise.set_value(
              btgatt_offload_result_t{BTGATT_OFFLOAD_SESSION_ID_UNKNOWN, tGATT_STATUS::GATT_BUSY});
      return;
    }
  }
  GATTC_OffloadCharacteristics(conn_id, service.data(), service.size(), endpoint_id, hub_id, uid,
                               std::move(attribution_tag), std::move(promise));
}

void BTA_GATTC_UnoffloadCharacteristics(tCONN_ID conn_id, int session_id) {
  do_in_main_thread(base::BindOnce(&GATTC_UnoffloadCharacteristics, conn_id, session_id));
}
