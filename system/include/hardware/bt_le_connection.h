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

#ifndef ANDROID_INCLUDE_BT_LE_CONNECTION_H
#define ANDROID_INCLUDE_BT_LE_CONNECTION_H

#include <base/functional/callback.h>
#include <bluetooth/types/address.h>
#include <stdint.h>

#include "bt_common_types.h"
#include "bt_status.h"

__BEGIN_DECLS

/** Callback triggered in response to read_remote_rssi */
typedef void (*read_remote_rssi_callback)(int app_id, const RawAddress& bda, int rssi, int status);

/** Callback invoked when the PHY for a given connection changes */
typedef void (*phy_updated_callback)(int conn_id, uint8_t tx_phy, uint8_t rx_phy, uint8_t status);

/** Callback invoked when the connection parameters for a given connection changes */
typedef void (*conn_updated_callback)(int conn_id, uint16_t interval, uint16_t latency,
                                      uint16_t timeout, uint8_t status);

/** Callback invoked when the subrate change event for a given connection is received */
typedef void (*subrate_change_callback)(int conn_id, uint16_t subrate_factor, uint16_t latency,
                                        uint16_t cont_num, uint16_t timeout, uint8_t subrate_mode,
                                        uint8_t status);

typedef struct {
  read_remote_rssi_callback read_remote_rssi_cb;
  phy_updated_callback phy_updated_cb;
  conn_updated_callback conn_updated_cb;
  subrate_change_callback subrate_chg_cb;
} bt_le_connection_callbacks_t;

typedef struct {
  /** Request RSSI for a given remote device */
  BtStatus (*read_remote_rssi)(int app_id, const RawAddress& bd_addr);

  /** Determine the type of the remote device (LE, BR/EDR, Dual-mode) */
  int (*get_device_type)(const RawAddress& bd_addr);

  /** Request a connection parameter update */
  BtStatus (*conn_parameter_update)(const RawAddress& bd_addr, int min_interval, int max_interval,
                                    int latency, int timeout, uint16_t min_ce_len,
                                    uint16_t max_ce_len);

  BtStatus (*set_preferred_phy)(const RawAddress& bd_addr, uint8_t tx_phy, uint8_t rx_phy,
                                uint16_t phy_options);

  BtStatus (*read_phy)(const RawAddress& bd_addr,
                       base::OnceCallback<void(uint8_t tx_phy, uint8_t rx_phy, uint8_t status)> cb);

  /** Request a BLE subrate request procedure */
  BtStatus (*subrate_request)(const RawAddress& bd_addr, int subrate_min, int subrate_max,
                              int max_latency, int cont_num, int timeout);

  /** Request a BLE subrate mode request procedure */
  BtStatus (*subrate_mode_request)(int app_id, const RawAddress& bd_addr, uint8_t subrate_mode);
} bt_le_connection_interface_t;

__END_DECLS

#endif /* ANDROID_INCLUDE_BT_LE_CONNECTION_H */
