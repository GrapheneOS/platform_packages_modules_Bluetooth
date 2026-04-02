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
#include <com_android_bluetooth_flags.h>
#include <frameworks/proto_logging/stats/enums/bluetooth/gatt/enums.pb.h>

#include <ios>
#include <list>
#include <vector>

#include "bluetooth/metrics/os_metrics.h"
#include "bta/gatt/bta_gattc_int.h"
#include "gd/os/rand.h"
#include "hci/address.h"
#include "osi/include/allocator.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/main_thread.h"

using bluetooth::Uuid;
using namespace bluetooth;

/*****************************************************************************
 *  Constants
 ****************************************************************************/

static const tBTA_SYS_REG bta_gattc_reg = {bta_gattc_hdl_event, BTA_GATTC_Disable};

void BTA_GATTC_Disable(void) {
  if (!bta_sys_is_register(BTA_ID_GATTC)) {
    log::warn("GATTC Module not enabled/already disabled");
    return;
  }

  do_in_main_thread(base::BindOnce(&bta_gattc_disable));
  bta_sys_deregister(BTA_ID_GATTC);
}

void BTA_GATTC_AppRegister(const std::string& name, tBTA_GATTC_CBACK* p_client_cb,
                           BtaAppRegisterCallback cb, bool eatt_support) {
  log::debug("eatt_support={}", eatt_support);
  if (!bta_sys_is_register(BTA_ID_GATTC)) {
    log::debug("BTA_ID_GATTC not registered in BTA, registering it");
    bta_sys_register(BTA_ID_GATTC, &bta_gattc_reg);
  }

  Uuid uuid = Uuid::From128BitBE(bluetooth::os::GenerateRandom<Uuid::kNumBytes128>());

  do_in_main_thread(base::BindOnce(&bta_gattc_register, uuid, name, p_client_cb, std::move(cb),
                                   eatt_support));
}

void BTA_GATTC_AppDeregister(tGATT_IF client_if) {
  tBTA_GATTC_RCB* p_clreg = bta_gattc_cl_get_regcb(client_if);

  if (p_clreg != nullptr) {
    bta_gattc_deregister(p_clreg);
  } else {
    log::error("Unknown GATT ID: {}, state: {}", client_if, bta_gattc_cb.state);
  }
}

void BTA_GATTC_ConfigureMTU(tCONN_ID conn_id, uint16_t mtu) {
  BTA_GATTC_ConfigureMTU(conn_id, mtu, NULL, NULL);
}

void BTA_GATTC_ConfigureMTU(tCONN_ID conn_id, uint16_t mtu, GATT_CONFIGURE_MTU_OP_CB callback,
                            void* cb_data) {
  tBTA_GATTC_API_CFG_MTU* p_buf =
          (tBTA_GATTC_API_CFG_MTU*)osi_malloc(sizeof(tBTA_GATTC_API_CFG_MTU));

  p_buf->hdr.event = BTA_GATTC_API_CFG_MTU_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->mtu = mtu;
  p_buf->mtu_cb = callback;
  p_buf->mtu_cb_data = cb_data;

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_ServiceSearchRequest(tCONN_ID conn_id) {
  const size_t len = sizeof(tBTA_GATTC_API_SEARCH);
  tBTA_GATTC_API_SEARCH* p_buf = (tBTA_GATTC_API_SEARCH*)osi_calloc(len);

  p_buf->hdr.event = BTA_GATTC_API_SEARCH_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);

  bta_sys_sendmsg(p_buf);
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

void BTA_GATTC_ReadCharacteristic(tCONN_ID conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req,
                                  GATT_READ_OP_CB callback, void* cb_data) {
  tBTA_GATTC_API_READ* p_buf = (tBTA_GATTC_API_READ*)osi_calloc(sizeof(tBTA_GATTC_API_READ));

  p_buf->hdr.event = BTA_GATTC_API_READ_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->is_multi_read = false;
  p_buf->auth_req = auth_req;
  p_buf->handle = handle;
  p_buf->read_cb = callback;
  p_buf->read_cb_data = cb_data;

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_ReadUsingCharUuid(tCONN_ID conn_id, const Uuid& uuid, uint16_t s_handle,
                                 uint16_t e_handle, tGATT_AUTH_REQ auth_req,
                                 GATT_READ_OP_CB callback, void* cb_data) {
  tBTA_GATTC_API_READ* p_buf = (tBTA_GATTC_API_READ*)osi_calloc(sizeof(tBTA_GATTC_API_READ));

  p_buf->hdr.event = BTA_GATTC_API_READ_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->is_multi_read = false;
  p_buf->auth_req = auth_req;
  p_buf->handle = 0;
  p_buf->uuid = uuid;
  p_buf->s_handle = s_handle;
  p_buf->e_handle = e_handle;
  p_buf->read_cb = callback;
  p_buf->read_cb_data = cb_data;

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_ReadCharDescr(tCONN_ID conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req,
                             GATT_READ_OP_CB callback, void* cb_data) {
  tBTA_GATTC_API_READ* p_buf = (tBTA_GATTC_API_READ*)osi_calloc(sizeof(tBTA_GATTC_API_READ));

  p_buf->hdr.event = BTA_GATTC_API_READ_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->is_multi_read = false;
  p_buf->auth_req = auth_req;
  p_buf->handle = handle;
  p_buf->read_cb = callback;
  p_buf->read_cb_data = cb_data;

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_ReadMultiple(tCONN_ID conn_id, tBTA_GATTC_MULTI& handles, bool variable_len,
                            tGATT_AUTH_REQ auth_req, GATT_READ_MULTI_OP_CB callback,
                            void* cb_data) {
  tBTA_GATTC_API_READ_MULTI* p_buf =
          (tBTA_GATTC_API_READ_MULTI*)osi_calloc(sizeof(tBTA_GATTC_API_READ_MULTI));

  p_buf->hdr.event = BTA_GATTC_API_READ_MULTI_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->is_multi_read = true;
  p_buf->auth_req = auth_req;
  p_buf->handles = handles;
  p_buf->variable_len = variable_len;
  p_buf->read_cb = callback;
  p_buf->read_cb_data = cb_data;
  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_WriteCharValue(tCONN_ID conn_id, uint16_t handle, tGATT_WRITE_TYPE write_type,
                              std::vector<uint8_t> value, tGATT_AUTH_REQ auth_req,
                              GATT_WRITE_OP_CB callback, void* cb_data) {
  tBTA_GATTC_API_WRITE* p_buf =
          (tBTA_GATTC_API_WRITE*)osi_calloc(sizeof(tBTA_GATTC_API_WRITE) + value.size());

  p_buf->hdr.event = BTA_GATTC_API_WRITE_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->auth_req = auth_req;
  p_buf->handle = handle;
  p_buf->write_type = write_type;
  p_buf->len = value.size();
  p_buf->write_cb = callback;
  p_buf->write_cb_data = cb_data;

  if (value.size() > 0) {
    p_buf->p_value = (uint8_t*)(p_buf + 1);
    memcpy(p_buf->p_value, value.data(), value.size());
  }

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_WriteCharDescr(tCONN_ID conn_id, uint16_t handle, std::vector<uint8_t> value,
                              tGATT_AUTH_REQ auth_req, GATT_WRITE_OP_CB callback, void* cb_data) {
  tBTA_GATTC_API_WRITE* p_buf =
          (tBTA_GATTC_API_WRITE*)osi_calloc(sizeof(tBTA_GATTC_API_WRITE) + value.size());

  p_buf->hdr.event = BTA_GATTC_API_WRITE_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->auth_req = auth_req;
  p_buf->handle = handle;
  p_buf->write_type = GATT_WRITE;
  p_buf->write_cb = callback;
  p_buf->write_cb_data = cb_data;

  if (value.size() != 0) {
    p_buf->p_value = (uint8_t*)(p_buf + 1);
    p_buf->len = value.size();
    memcpy(p_buf->p_value, value.data(), value.size());
  }

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_PrepareWrite(tCONN_ID conn_id, uint16_t handle, uint16_t offset,
                            std::vector<uint8_t> value, tGATT_AUTH_REQ auth_req,
                            GATT_WRITE_OP_CB callback, void* cb_data) {
  tBTA_GATTC_API_WRITE* p_buf =
          (tBTA_GATTC_API_WRITE*)osi_calloc(sizeof(tBTA_GATTC_API_WRITE) + value.size());

  p_buf->hdr.event = BTA_GATTC_API_WRITE_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->auth_req = auth_req;
  p_buf->handle = handle;
  p_buf->write_cb = callback;
  p_buf->write_cb_data = cb_data;

  p_buf->write_type = BTA_GATTC_WRITE_PREPARE;
  p_buf->offset = offset;
  p_buf->len = value.size();

  if (value.size() > 0) {
    p_buf->p_value = (uint8_t*)(p_buf + 1);
    memcpy(p_buf->p_value, value.data(), value.size());
  }

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_ExecuteWrite(tCONN_ID conn_id, bool is_execute) {
  tBTA_GATTC_API_EXEC* p_buf = (tBTA_GATTC_API_EXEC*)osi_calloc(sizeof(tBTA_GATTC_API_EXEC));

  p_buf->hdr.event = BTA_GATTC_API_EXEC_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->is_execute = is_execute;

  bta_sys_sendmsg(p_buf);
}

void BTA_GATTC_SendIndConfirm(tCONN_ID conn_id, uint16_t cid) {
  tBTA_GATTC_API_CONFIRM* p_buf =
          (tBTA_GATTC_API_CONFIRM*)osi_calloc(sizeof(tBTA_GATTC_API_CONFIRM));

  log::verbose("conn_id={} cid=0x{:x}", conn_id, cid);

  p_buf->hdr.event = BTA_GATTC_API_CONFIRM_EVT;
  p_buf->hdr.layer_specific = static_cast<uint16_t>(conn_id);
  p_buf->cid = cid;

  bta_sys_sendmsg(p_buf);
}

tGATT_STATUS BTA_GATTC_RegisterForNotifications(tGATT_IF client_if, const RawAddress& bda,
                                                uint16_t handle) {
  tBTA_GATTC_RCB* p_clreg;
  tGATT_STATUS status = GATT_ILLEGAL_PARAMETER;
  uint8_t i;

  if (!handle) {
    log::error("registration failed, handle is 0");
    return status;
  }

  p_clreg = bta_gattc_cl_get_regcb(client_if);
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
    log::error("client_if={} Not Registered", client_if);
  }
  if (com_android_bluetooth_flags_gatt_offload_api() && status == GATT_SUCCESS) {
    GATTC_InformNotificationHandle(bda, handle);
  }

  return status;
}

tGATT_STATUS BTA_GATTC_DeregisterForNotifications(tGATT_IF client_if, const RawAddress& bda,
                                                  uint16_t handle) {
  if (!handle) {
    log::error("deregistration failed, handle is 0");
    return GATT_ILLEGAL_PARAMETER;
  }

  tBTA_GATTC_RCB* p_clreg = bta_gattc_cl_get_regcb(client_if);
  if (p_clreg == NULL) {
    log::error("client_if={} not registered bd_addr={}", client_if, bda);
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

void BTA_GATTC_Refresh(tGATT_IF clientIf, const RawAddress& remote_bda) {
  do_in_main_thread(base::BindOnce(&bta_gattc_process_api_refresh, clientIf, remote_bda));
}

void BTA_GATTC_OffloadCharacteristics(tCONN_ID conn_id, std::vector<btgatt_db_element_t> service,
                                      uint64_t endpoint_id, uint64_t hub_id, int uid,
                                      std::string attribution_tag,
                                      std::promise<btgatt_offload_result_t> promise) {
  log::verbose("conn_id: {}, endpoint_id: {}, hub_id: {}, uid: {}, attribution_tag: {}", conn_id,
               endpoint_id, hub_id, uid, attribution_tag);

  RawAddress remote_bda;
  tGATT_IF gatt_if;
  tBT_TRANSPORT transport;

  if (!GATT_GetConnectionInfor(conn_id, &gatt_if, remote_bda, &transport)) {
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
