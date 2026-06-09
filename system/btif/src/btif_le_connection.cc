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

#define LOG_TAG "bt_btif_le_conn"

#include <base/functional/bind.h>
#include <bluetooth/log.h>
#include <bluetooth/storage/btif_config.h>
#include <bluetooth/types/address.h>
#include <com_android_bluetooth_flags.h>
#include <hardware/bluetooth.h>
#include <hardware/bt_gatt.h>
#include <hardware/bt_le_connection.h>

#include <future>

#include "btif/include/btif_common.h"
#include "btif/include/btif_dm.h"
#include "btif/include/btif_gatt.h"
#include "btif_status.h"
#include "hci/controller.h"
#include "main/shim/entry.h"
#include "stack/include/acl_api.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/main_thread.h"
#include "stack/include/stack_le_connection.h"
#include "storage/config_keys.h"

using base::BindOnce;
using namespace bluetooth;

extern const btgatt_callbacks_t* bt_gatt_callbacks;

namespace {

uint8_t rssi_request_app_id;

void btm_read_rssi_cb(tBTM_STATUS status, int8_t rssi, RawAddress address) {
  if (status != tBTM_STATUS::BTM_SUCCESS) {
    log::error("Read RSSI failed with status {}", status);
  }
  auto callbacks = bt_gatt_callbacks;
  if (callbacks && callbacks->le_connection && callbacks->le_connection->read_remote_rssi_cb) {
    do_in_jni_thread(BindOnce(callbacks->le_connection->read_remote_rssi_cb, rssi_request_app_id,
                              address, rssi, static_cast<uint8_t>(tBTM_STATUS::BTM_SUCCESS)));
  }
}

#define CHECK_BTGATT_INIT()                \
  do {                                     \
    if (bt_gatt_callbacks == NULL) {       \
      log::warn("BTGATT not initialized"); \
      return BtifStatus(NOT_READY);        \
    } else {                               \
      log::debug("");                      \
    }                                      \
  } while (0)

BtStatus btif_le_connection_read_remote_rssi(int app_id, const RawAddress& bd_addr) {
  CHECK_BTGATT_INIT();
  rssi_request_app_id = app_id;

  return do_in_main_thread(base::BindOnce(
          [](int app_id, const RawAddress& bd_addr) {
            if (get_btm_client_interface().link_controller.BTM_ReadRSSI(
                        bd_addr, btm_read_rssi_cb) != tBTM_STATUS::BTM_CMD_STARTED) {
              log::warn("Unable to read RSSI peer:{} app_id:{}", bd_addr, app_id);
            }
          },
          app_id, bd_addr));
}

int btif_le_connection_get_device_type(const RawAddress& bd_addr) {
  int device_type = 0;

  if (btif_config_get_int(bd_addr.ToString().c_str(), BTIF_STORAGE_KEY_DEV_TYPE, &device_type)) {
    return device_type;
  }
  return 0;
}

BtStatus btif_le_connection_conn_parameter_update(const RawAddress& bd_addr, int min_interval,
                                                  int max_interval, int latency, int timeout,
                                                  uint16_t min_ce_len, uint16_t max_ce_len) {
  CHECK_BTGATT_INIT();
  do_in_main_thread(BindOnce(&stack::leConnectionUpdate, bd_addr, (uint16_t)min_interval,
                             (uint16_t)max_interval, (uint16_t)latency, (uint16_t)timeout,
                             min_ce_len, max_ce_len));
  return BtifStatus();
}

BtStatus btif_le_connection_set_preferred_phy(const RawAddress& bd_addr, uint8_t tx_phy,
                                              uint8_t rx_phy, uint16_t phy_options) {
  CHECK_BTGATT_INIT();
  do_in_main_thread(BindOnce(&stack::leConnectionSetPhy, bd_addr, tx_phy, rx_phy, phy_options));
  return BtifStatus();
}

BtStatus btif_le_connection_read_phy(
        const RawAddress& bd_addr,
        base::OnceCallback<void(uint8_t tx_phy, uint8_t rx_phy, uint8_t status)> cb) {
  CHECK_BTGATT_INIT();
  do_in_main_thread(
          BindOnce(&stack::leConnectionReadPhy, bd_addr, jni_thread_wrapper(std::move(cb))));
  return BtifStatus();
}

BtStatus btif_le_connection_subrate_request(const RawAddress& bd_addr, int subrate_min,
                                            int subrate_max, int max_latency, int cont_num,
                                            int sup_timeout) {
  CHECK_BTGATT_INIT();
  if (com_android_bluetooth_flags_gatt_return_unsupported_when_not_support_subrating()) {
    if (!bluetooth::shim::GetController()->SupportsBleConnectionSubrating() ||
        !acl_peer_supports_ble_connection_subrating(bd_addr) ||
        !acl_peer_supports_ble_connection_subrating_host(bd_addr)) {
      return BtifStatus(UNSUPPORTED);
    }
  }
  return do_in_main_thread(BindOnce(base::IgnoreResult(&stack::leConnectionSubrateRequest), bd_addr,
                                    subrate_min, subrate_max, max_latency, cont_num, sup_timeout));
}

BtStatus btif_le_connection_subrate_mode_request(int app_id, const RawAddress& bd_addr,
                                                 uint8_t subrate_mode) {
  CHECK_BTGATT_INIT();
  if (!bluetooth::shim::GetController()->SupportsBleConnectionSubrating() ||
      !acl_peer_supports_ble_connection_subrating(bd_addr) ||
      !acl_peer_supports_ble_connection_subrating_host(bd_addr)) {
    return BtifStatus(UNSUPPORTED);
  }
  return do_in_main_thread(BindOnce(base::IgnoreResult(&stack::leConnectionUpdateSubrateConfig),
                                    app_id, bd_addr, (tGATT_SUBRATE_MODE)subrate_mode, 0, 0, 0));
}

}  // namespace

const bt_le_connection_interface_t btLeConnectionInterface = {
        btif_le_connection_read_remote_rssi,
        btif_le_connection_get_device_type,
        btif_le_connection_conn_parameter_update,
        btif_le_connection_set_preferred_phy,
        btif_le_connection_read_phy,
        btif_le_connection_subrate_request,
        btif_le_connection_subrate_mode_request,
};
