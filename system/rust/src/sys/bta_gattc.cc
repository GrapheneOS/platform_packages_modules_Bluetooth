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

#define LOG_TAG "bluetooth-rs-sys"

#include "bta_gattc.h"

#include <base/functional/bind.h>
#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/uuid.h>
#include <stdlib.h>

#include <cstdint>
#include <vector>

#include "bta_gatt_api.h"
#include "main_thread.h"
#include "stack/include/stack_le_connection.h"

using bluetooth::Uuid;

static void bta_gattc_open_cb(tCONN_ID conn_id, tGATT_STATUS status, AppId app_id,
                              const RawAddress& remote_bda, tBT_TRANSPORT transport, uint16_t mtu) {
  bluetooth::log::info("Connection established {}", conn_id);
  bta_gattc_sys_on_open(conn_id, status, app_id, remote_bda.ToUint64(), transport, mtu);
}

static void bta_gattc_close_cb(tCONN_ID conn_id, tGATT_STATUS status, AppId app_id,
                               const RawAddress& remote_bda, tBT_TRANSPORT transport,
                               tGATT_DISCONN_REASON reason) {
  bta_gattc_sys_on_close(conn_id, status, app_id, remote_bda.ToUint64(), transport, reason);
}

// Invoked on the main thread.
static void bta_gattc_search_cmpl_cb(tCONN_ID conn_id, tGATT_STATUS status) {
  if (status == GATT_SUCCESS) {
    btgatt_db_element_t* db = nullptr;
    int count = 0;
    BTA_GATTC_GetGattDb(conn_id, 0, 0xffff, &db, &count);
    bta_gattc_sys_on_search_complete(conn_id, status, db, uint32_t(count));
    free(db);
  } else {
    bta_gattc_sys_on_search_complete(conn_id, status, nullptr, 0);
  }
}

static void bta_gattc_notif_cb(tCONN_ID conn_id, const RawAddress& remote_bda, uint16_t handle,
                               uint16_t len, const uint8_t* value, bool is_notify, uint16_t cid,
                               bool /* maybe_truncated */) {
  bta_gattc_sys_on_notification(conn_id, remote_bda.ToUint64(), handle, len, value, is_notify, cid);
}

static void bta_gattc_service_changed_cb(const RawAddress& remote_bda, tCONN_ID conn_id) {
  bta_gattc_sys_on_service_changed(conn_id, remote_bda.ToUint64());
}

static void bta_gattc_cfg_mtu_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t mtu) {
  bta_gattc_sys_on_configure_mtu(conn_id, status, mtu);
}

static void bta_gattc_congest_cb(tCONN_ID conn_id, bool congested) {
  bta_gattc_sys_on_congestion(conn_id, congested);
}

static void bta_gattc_phy_update_cb(AppId /*server_if*/, tCONN_ID conn_id, uint8_t tx_phy,
                                    uint8_t rx_phy, tGATT_STATUS status) {
  bta_gattc_sys_on_phy_update(conn_id, tx_phy, rx_phy, status);
}

static void bta_gattc_conn_update_cb(AppId /*server_if*/, tCONN_ID conn_id, uint16_t interval,
                                     uint16_t latency, uint16_t timeout, tGATT_STATUS status) {
  bta_gattc_sys_on_connection_update(conn_id, interval, latency, timeout, status);
}

static const tBTA_GATTC_CBACK bta_gattc_callbacks = {
        .p_open_cb = bta_gattc_open_cb,
        .p_close_cb = bta_gattc_close_cb,
        .p_search_cmpl_cb = bta_gattc_search_cmpl_cb,
        .p_srvc_disc_done_cb = nullptr,
        .p_notif_cb = bta_gattc_notif_cb,
        .p_exec_cb = nullptr,
        .p_srvc_chg_cb = bta_gattc_service_changed_cb,
        .p_enc_cmpl_cb = nullptr,
        .p_cfg_mtu_cb = bta_gattc_cfg_mtu_cb,
        .p_congest_cb = bta_gattc_congest_cb,
        .p_phy_update_cb = bta_gattc_phy_update_cb,
        .p_conn_update_cb = bta_gattc_conn_update_cb,
        .p_subrate_chg_cb = nullptr,
        .p_characteristics_unoffloaded_cb = nullptr,
};

extern "C" {

void bta_gattc_sys_app_register(bool eatt_support) {
  bluetooth::log::info("");
  do_in_main_thread(base::BindOnce(
          [](bool eatt_support) {
            // Returns GATT_IF_INVALID on failure.
            auto gatt_if = BTA_GATTC_AppRegister("rs-app", &bta_gattc_callbacks, eatt_support);
            bta_gattc_sys_on_app_registered(gatt_if);
          },
          eatt_support));
}

void bta_gattc_sys_app_deregister(AppId app_id) {
  bluetooth::log::info("app_id:{}", app_id);
  do_in_main_thread(base::BindOnce([](AppId app_id) { BTA_GATTC_AppDeregister(app_id); }, app_id));
}

void bta_gattc_sys_open(AppId app_id, uint64_t remote_bda, bool direct, uint8_t transport,
                        bool opportunistic) {
  bluetooth::log::info("app_id:{} bd_addr:{}", app_id, RawAddress::FromUint64(remote_bda));
  BTA_GATTC_Open(app_id, RawAddress::FromUint64(remote_bda), BLE_ADDR_PUBLIC,
                 direct ? BTM_BLE_DIRECT_CONNECTION : BTM_BLE_BKG_CONNECT_ALLOW_LIST,
                 static_cast<tBT_TRANSPORT>(transport), !opportunistic);
}

void bta_gattc_sys_close(uint16_t conn_id) {
  bluetooth::log::info("conn_id:{}", conn_id);
  BTA_GATTC_Close(conn_id);
}

void bta_gattc_sys_service_search_request(uint16_t conn_id) {
  bluetooth::log::info("conn_id:{}", conn_id);
  BTA_GATTC_ServiceSearchRequest(conn_id);
}

static void bta_gattc_read_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle, uint16_t len,
                              uint8_t* value, void* /*data*/) {
  bta_gattc_sys_on_read_complete(conn_id, status, handle, len, value);
}

static void bta_gattc_write_cb(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                               uint16_t /*len*/, const uint8_t* /*value*/, void* /*data*/) {
  bta_gattc_sys_on_write_complete(conn_id, status, handle);
}

void bta_gattc_sys_read_characteristic(uint16_t conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req) {
  bluetooth::log::info("conn_id:{}", conn_id);
  BTA_GATTC_ReadCharacteristic(conn_id, handle, auth_req, bta_gattc_read_cb, nullptr);
}

void bta_gattc_sys_read_descriptor(uint16_t conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req) {
  bluetooth::log::info("conn_id:{}", conn_id);
  BTA_GATTC_ReadCharDescr(conn_id, handle, auth_req, nullptr, nullptr);
}

void bta_gattc_sys_write_characteristic(uint16_t conn_id, uint16_t handle, uint8_t write_type,
                                        const uint8_t* value, uint16_t len,
                                        tGATT_AUTH_REQ auth_req) {
  bluetooth::log::info("conn_id:{}", conn_id);
  std::vector<uint8_t> val(value, value + len);
  BTA_GATTC_WriteCharValue(conn_id, handle, static_cast<tGATT_WRITE_TYPE>(write_type),
                           std::move(val), auth_req, bta_gattc_write_cb, nullptr);
}

void bta_gattc_sys_write_descriptor(uint16_t conn_id, uint16_t handle, const uint8_t* value,
                                    uint16_t len, tGATT_AUTH_REQ auth_req) {
  bluetooth::log::info("conn_id:{}", conn_id);
  std::vector<uint8_t> val(value, value + len);
  BTA_GATTC_WriteCharDescr(conn_id, handle, std::move(val), auth_req, bta_gattc_write_cb, nullptr);
}

void bta_gattc_sys_register_for_notifications(AppId app_id, uint64_t remote_bda, uint16_t handle) {
  bluetooth::log::info("app_id:{} bd_addr:{} handle:{}", app_id, RawAddress::FromUint64(remote_bda),
                       handle);
  BTA_GATTC_RegisterForNotifications(app_id, RawAddress::FromUint64(remote_bda), handle);
}

void bta_gattc_sys_deregister_for_notifications(AppId app_id, uint64_t remote_bda,
                                                uint16_t handle) {
  bluetooth::log::info("app_id:{} bd_addr:{} handle:{}", app_id, RawAddress::FromUint64(remote_bda),
                       handle);
  BTA_GATTC_DeregisterForNotifications(app_id, RawAddress::FromUint64(remote_bda), handle);
}

void bta_gattc_sys_configure_mtu(uint16_t conn_id, uint16_t mtu) {
  bluetooth::log::info("conn_id:{} mtu:{}", conn_id, mtu);
  BTA_GATTC_ConfigureMTU(conn_id, mtu);
}

void bta_gattc_sys_set_phy(uint64_t address, uint8_t tx_phy, uint8_t rx_phy, uint16_t phy_options) {
  bluetooth::log::info("address:{}", RawAddress::FromUint64(address));
  do_in_main_thread(base::BindOnce(&bluetooth::stack::leConnectionSetPhy,
                                   RawAddress::FromUint64(address), tx_phy, rx_phy, phy_options));
}

void bta_gattc_sys_set_connection_parameters(uint64_t address, uint16_t min_interval,
                                             uint16_t max_interval, uint16_t latency,
                                             uint16_t timeout, uint16_t min_ce_len,
                                             uint16_t max_ce_len) {
  bluetooth::log::info("address:{}", RawAddress::FromUint64(address));
  do_in_main_thread(base::BindOnce(&bluetooth::stack::leConnectionUpdate,
                                   RawAddress::FromUint64(address), min_interval, max_interval,
                                   latency, timeout, min_ce_len, max_ce_len));
}
}
