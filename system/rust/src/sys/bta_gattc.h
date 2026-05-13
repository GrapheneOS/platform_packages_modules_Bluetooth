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

#pragma once

#include <cstdint>

#include "bta_gatt_api.h"

extern "C" {

// Functions implemented in C++ and called from Rust
void bta_gattc_sys_app_register(bool eatt_support);
void bta_gattc_sys_app_deregister(AppId client_if);
void bta_gattc_sys_open(AppId client_if, uint64_t address, bool direct, uint8_t transport,
                        bool opportunistic);
void bta_gattc_sys_close(uint16_t conn_id);
void bta_gattc_sys_service_search_request(uint16_t conn_id);
void bta_gattc_sys_read_characteristic(uint16_t conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req);
void bta_gattc_sys_read_descriptor(uint16_t conn_id, uint16_t handle, tGATT_AUTH_REQ auth_req);
void bta_gattc_sys_write_characteristic(uint16_t conn_id, uint16_t handle, uint8_t write_type,
                                        const uint8_t* value, uint16_t len,
                                        tGATT_AUTH_REQ auth_req);
void bta_gattc_sys_write_descriptor(uint16_t conn_id, uint16_t handle, const uint8_t* value,
                                    uint16_t len, tGATT_AUTH_REQ auth_req);
void bta_gattc_sys_register_for_notifications(AppId client_if, uint64_t address, uint16_t handle);
void bta_gattc_sys_deregister_for_notifications(AppId client_if, uint64_t address, uint16_t handle);
void bta_gattc_sys_configure_mtu(uint16_t conn_id, uint16_t mtu);
void bta_gattc_sys_set_phy(uint64_t address, uint8_t tx_phy, uint8_t rx_phy, uint16_t phy_options);
void bta_gattc_sys_set_connection_parameters(uint64_t address, uint16_t min_interval,
                                             uint16_t max_interval, uint16_t latency,
                                             uint16_t timeout, uint16_t min_ce_len,
                                             uint16_t max_ce_len);

// Callbacks implemented in Rust and called from C++
#ifndef BINDGEN
void bta_gattc_sys_on_app_registered(uint8_t gatt_if);
void bta_gattc_sys_on_open(uint16_t conn_id, GattStatus status, uint8_t client_if, uint64_t address,
                           uint8_t transport, uint16_t mtu);
void bta_gattc_sys_on_close(uint16_t conn_id, GattStatus status, uint8_t client_if,
                            uint64_t address, uint8_t transport, uint16_t reason);
void bta_gattc_sys_on_search_complete(uint16_t conn_id, GattStatus status,
                                      btgatt_db_element_t const* db, uint32_t count);
void bta_gattc_sys_on_read_complete(uint16_t conn_id, GattStatus status, uint16_t handle,
                                    uint16_t len, const uint8_t* value);
void bta_gattc_sys_on_write_complete(uint16_t conn_id, GattStatus status, uint16_t handle);
void bta_gattc_sys_on_notification(uint16_t conn_id, uint64_t address, uint16_t handle,
                                   uint16_t len, const uint8_t* value, bool is_notify,
                                   uint16_t cid);
void bta_gattc_sys_on_configure_mtu(uint16_t conn_id, GattStatus status, uint16_t mtu);
void bta_gattc_sys_on_congestion(uint16_t conn_id, bool congested);
void bta_gattc_sys_on_phy_update(uint16_t conn_id, uint8_t tx_phy, uint8_t rx_phy,
                                 GattStatus status);
void bta_gattc_sys_on_connection_update(uint16_t conn_id, uint16_t interval, uint16_t latency,
                                        uint16_t timeout, GattStatus status);
void bta_gattc_sys_on_service_changed(uint16_t conn_id, uint64_t address);
#endif

}  // extern "C"
