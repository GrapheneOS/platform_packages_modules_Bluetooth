/******************************************************************************
 *
 *  Copyright 2003-2014 Broadcom Corporation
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
 *  This file contains the action functions for device manager state
 *  machine.
 *
 ******************************************************************************/

#define LOG_TAG "bt_bta_dm"

#include "bta/dm/bta_dm_act.h"

#include <base/location.h>
#include <bluetooth/log.h>
#include <bluetooth/metrics/os_metrics.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>

#include <cstdint>
#include <vector>

#include "bta/dm/bta_dm_device_search.h"
#include "bta/dm/bta_dm_disc.h"
#include "bta/dm/bta_dm_int.h"
#include "bta/dm/bta_dm_pm_offload.h"
#include "bta/dm/bta_dm_sec_int.h"
#include "bta/include/bta_api.h"
#include "bta/include/bta_dm_acl.h"
#include "bta/include/bta_dm_api.h"
#include "bta/include/bta_le_audio_api.h"
#include "bta/include/bta_sdp_api.h"
#include "bta/include/bta_sec_api.h"
#include "bta/sys/bta_sys.h"
#include "btif/include/btif_dm.h"
#include "btif/include/stack_manager_t.h"
#include "gd/os/rand.h"
#include "hci/controller.h"
#include "internal_include/bt_target.h"
#include "main/shim/acl_api.h"
#include "main/shim/btm_api.h"
#include "main/shim/entry.h"
#include "osi/include/allocator.h"
#include "stack/acl/acl.h"
#include "stack/connection_manager/connection_manager.h"
#include "stack/include/acl_api.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/bt_types.h"
#include "stack/include/bt_uuid16.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_inq.h"
#include "stack/include/btm_status.h"
#include "stack/include/l2cap_interface.h"
#include "stack/include/main_thread.h"
#include "stack/include/stack_le_connection.h"

using bluetooth::Uuid;
using namespace bluetooth;

static void bta_dm_check_av();

/* Extended Inquiry Response */
static void bta_dm_set_eir(char* local_name);

static void bta_dm_disable_conn_down_timer(std::promise<void> disable_promise);
static void bta_dm_disable_conn_down_timer_cback(void* data);
static void bta_dm_rm_cback(tBTA_SYS_CONN_STATUS status, tBTA_SYS_ID id, uint8_t app_id,
                            const RawAddress& peer_addr);
static void bta_dm_adjust_roles();
static void bta_dm_adjust_roles_delayed();
static void bta_dm_ctrl_features_rd_cmpl_cback(tHCI_STATUS result);
static tBTA_DM_CONNECTION_INFO bta_dm_get_conn_info(const RawAddress& target);
static std::optional<std::promise<void>> local_disable_promise = std::nullopt;

static const char kPropertySniffOffloadEnabled[] = "persist.bluetooth.sniff_offload.enabled";

/* Disable timer interval (in milliseconds) */
#define DISABLE_TIMER_MS 2000ULL

/* Disable timer retrial interval (in milliseconds) */
#define DISABLE_TIMER_RETRIAL_MS 1500ULL

/* Disable connection down timer (in milliseconds) */
#define DISABLE_CONN_DOWN_TIMER_MS 100

/* Swich delay values (in milliseconds) */
#define MAX_SWITCH_DELAY_MS 1500
#define MIN_SWITCH_DELAY_MS 1000

namespace {

struct WaitForAllAclConnectionsToDrain {
  uint64_t time_to_wait_in_ms;
  uint64_t TimeToWaitInMs() const { return time_to_wait_in_ms; }
  void* AlarmCallbackData() const { return const_cast<void*>(static_cast<const void*>(this)); }

  static const WaitForAllAclConnectionsToDrain* FromAlarmCallbackData(void* data);
  static bool IsFirstPass(const WaitForAllAclConnectionsToDrain*);
};
static const WaitForAllAclConnectionsToDrain first_pass = {
        .time_to_wait_in_ms = DISABLE_TIMER_MS,
};
static const WaitForAllAclConnectionsToDrain second_pass = {
        .time_to_wait_in_ms = DISABLE_TIMER_RETRIAL_MS,
};

bool WaitForAllAclConnectionsToDrain::IsFirstPass(const WaitForAllAclConnectionsToDrain* pass) {
  return pass == &first_pass;
}

const WaitForAllAclConnectionsToDrain* WaitForAllAclConnectionsToDrain::FromAlarmCallbackData(
        void* data) {
  return const_cast<const WaitForAllAclConnectionsToDrain*>(
          static_cast<WaitForAllAclConnectionsToDrain*>(data));
}

}  // namespace

static void bta_dm_delay_role_switch_cback(void* data);
static void bta_dm_wait_for_acl_to_drain_cback(void* data);

/** Initialises the BT device manager */
void bta_dm_enable(const tBTA_DM_SEC_CBACK& sec_cback, tBTA_DM_ACL_CBACK* p_acl_cback) {
  if (p_acl_cback != NULL) {
    bta_dm_acl_cb.p_acl_cback = p_acl_cback;
  }

  bta_dm_sec_enable(sec_cback);
}

/*******************************************************************************
 *
 * Function         bta_dm_init_cb
 *
 * Description      Initializes the bta_dm_cb control block
 *
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_init_cb(void) {
  bta_dm_cb = {};

  bta_dm_cb.disable_timer = alarm_new("bta_dm.disable_timer");
  bta_dm_cb.switch_delay_timer = alarm_new("bta_dm.switch_delay_timer");
  for (size_t i = 0; i < BTA_DM_NUM_PM_TIMER; i++) {
    for (size_t j = 0; j < BTA_DM_PM_MODE_TIMER_MAX; j++) {
      bta_dm_cb.pm_timer[i].timer[j] = alarm_new("bta_dm.pm_timer");
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_deinit_cb
 *
 * Description      De-initializes the bta_dm_cb control block
 *
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_deinit_cb(void) {
  alarm_free(bta_dm_cb.disable_timer);
  alarm_free(bta_dm_cb.switch_delay_timer);
  bta_dm_cb.switch_delay_timer = nullptr;
  bta_dm_cb.disable_timer = nullptr;

  for (size_t i = 0; i < BTA_DM_NUM_PM_TIMER; i++) {
    for (size_t j = 0; j < BTA_DM_PM_MODE_TIMER_MAX; j++) {
      alarm_free(bta_dm_cb.pm_timer[i].timer[j]);
      bta_dm_cb.pm_timer[i].timer[j] = nullptr;
    }
  }
  bta_dm_cb.pending_removals.clear();
  bta_dm_cb = {};
}

void BTA_dm_on_hw_off() {
  BTIF_dm_disable();

  // reinitialize the control block
  bta_dm_deinit_cb();

  bta_dm_disc_stop();
  bta_dm_search_stop();
}

void BTA_dm_on_hw_on(const std::string local_name, std::promise<void> enable_promise) {
  uint8_t key_mask = 0;
  tBTA_BLE_LOCAL_ID_KEYS id_key;

  // make sure the control block is properly initialized
  bta_dm_init_cb();

  bta_dm_disc_start(
          bluetooth::os::GetSystemPropertyBool("bluetooth.gatt.delay_close.enabled", true));

  memset(&bta_dm_conn_srvcs, 0, sizeof(bta_dm_conn_srvcs));
  memset(&bta_dm_di_cb, 0, sizeof(tBTA_DM_DI_CB));

  DEV_CLASS dev_class = btif_dm_get_local_class_of_device();
  log::info("Read default class of device [0x{:x}, 0x{:x}, 0x{:x}]", dev_class[0], dev_class[1],
            dev_class[2]);

  if (get_btm_client_interface().local.BTM_SetDeviceClass(dev_class) != tBTM_STATUS::BTM_SUCCESS) {
    log::warn("Unable to set local device class:{}", dev_class_text(dev_class));
  }

  // load BLE local information: ID keys, ER if available
  Octet16 er;
  btif_dm_get_ble_local_keys(&key_mask, &er, &id_key);

  if (key_mask & BTA_BLE_LOCAL_KEY_TYPE_ER) {
    get_security_client_interface().BTM_BleLoadLocalKeys(BTA_BLE_LOCAL_KEY_TYPE_ER,
                                                             (tBTM_BLE_LOCAL_KEYS*)&er);
  }
  if (key_mask & BTA_BLE_LOCAL_KEY_TYPE_ID) {
    get_security_client_interface().BTM_BleLoadLocalKeys(BTA_BLE_LOCAL_KEY_TYPE_ID,
                                                             (tBTM_BLE_LOCAL_KEYS*)&id_key);
  }

  btm_dm_sec_init();
  btm_sec_on_hw_on();

  get_btm_client_interface().link_policy.BTM_WritePageTimeout(
          android::sysprop::bluetooth::Core::getClassicPageTimeout().value_or(
                  p_bta_dm_cfg->page_timeout));

  if (android::sysprop::bluetooth::Ble::vnd_included()) {
    get_btm_client_interface().ble.BTM_BleReadControllerFeatures(
            bta_dm_ctrl_features_rd_cmpl_cback);
  } else {
    // Set controller features even if vendor support is not included
    if (bta_dm_acl_cb.p_acl_cback) {
      bta_dm_acl_cb.p_acl_cback(BTA_DM_LE_FEATURES_READ, NULL);
    }
  }

  // Read low power processor offload features
  if (bta_dm_acl_cb.p_acl_cback) {
    bta_dm_acl_cb.p_acl_cback(BTA_DM_LPP_OFFLOAD_FEATURES_READ, NULL);
  }

  bta_sys_rm_register(bta_dm_rm_cback);

  // If sniff is offload, no need to handle it in the stack
  if (bluetooth::os::GetSystemPropertyBool(kPropertySniffOffloadEnabled, false)) {
    log::info("Sniff offloaded. Skip bta_dm_init_pm.");
    bta_dm_init_pm_offload();
  } else {
    // Initialize bluetooth low power manager
    bta_dm_init_pm();
  }

  bta_dm_disc_gattc_register();

  // Synchronize with the controller before continuing.
  // In test this can be imeediate, so keep it at end of this function.
  bta_dm_le_rand(get_main_thread()->BindOnce(
          [](const std::string local_name, std::promise<void> enable_promise, uint64_t /*value*/) {
            BTIF_dm_enable(std::move(local_name));
            enable_promise.set_value();
          },
          std::move(local_name), std::move(enable_promise)));
}

/** Disables the BT device manager */
void bta_dm_disable(std::promise<void> disable_promise) {
  // Set l2cap idle timeout to 0 (so BTE immediately disconnects ACL link after last channel is
  // closed)
  if (!stack::l2cap::get_interface().L2CA_SetIdleTimeoutByBdAddr(RawAddress::kAny, 0,
                                                                 BT_TRANSPORT_BR_EDR)) {
    log::warn("Unable to set L2CAP idle timeout peer:{} transport:{} timeout:{}", RawAddress::kAny,
              BT_TRANSPORT_BR_EDR, 0);
  }
  if (!stack::l2cap::get_interface().L2CA_SetIdleTimeoutByBdAddr(RawAddress::kAny, 0,
                                                                 BT_TRANSPORT_LE)) {
    log::warn("Unable to set L2CAP idle timeout peer:{} transport:{} timeout:{}", RawAddress::kAny,
              BT_TRANSPORT_LE, 0);
  }

  // disable all active subsystems
  bta_sys_disable();

  if (BTM_SetDiscoverability(BTM_NON_DISCOVERABLE) != tBTM_STATUS::BTM_SUCCESS) {
    log::warn("Unable to disable classic BR/EDR discoverability");
  }
  if (BTM_SetConnectability(BTM_NON_CONNECTABLE) != tBTM_STATUS::BTM_SUCCESS) {
    log::warn("Unable to disable classic BR/EDR connectability");
  }

  // if sniff is offload, no need to handle it in the stack
  if (bluetooth::os::GetSystemPropertyBool(kPropertySniffOffloadEnabled, false)) {
    log::info("Sniff offloaded. Skip bta_dm_disable_pm.");
  } else {
    // Disable bluetooth low power manager
    bta_dm_disable_pm();
  }

  bta_dm_disc_disable_search();
  bta_dm_disc_disable_disc();

  bta_dm_cb.disabling = true;

  connection_manager::reset(false);

  // We can shut down faster if there are no ACL links
  if (BTM_GetNumAclLinks() == 0) {
    // Time to wait after receiving shutdown request to delay the actual
    // shutdown process. This time may be zero which invokes immediate shutdown.
    const uint64_t disable_delay_ms = android::sysprop::bluetooth::Bta::disable_delay_ms();
    switch (disable_delay_ms) {
      case 0:
        log::debug("Immediately disabling device manager");
        bta_dm_disable_conn_down_timer(std::move(disable_promise));
        break;
      default:
        log::debug("Set timer to delay disable initiation:{} ms", disable_delay_ms);
        local_disable_promise = std::move(disable_promise);
        alarm_set_on_mloop(bta_dm_cb.disable_timer, disable_delay_ms,
                           bta_dm_disable_conn_down_timer_cback, nullptr);
    }
  } else {
    log::debug("Set timer to wait for all ACL connections to close:{} ms",
               first_pass.TimeToWaitInMs());
    local_disable_promise = std::move(disable_promise);
    alarm_set_on_mloop(bta_dm_cb.disable_timer, first_pass.time_to_wait_in_ms,
                       bta_dm_wait_for_acl_to_drain_cback, first_pass.AlarmCallbackData());
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_wait_for_all_acl_to_drain
 *
 * Description      Called if the disable timer expires
 *                  Used to close ACL connections which are still active
 *
 * Returns          true if there is a device being forcefully disconnected
 *
 ******************************************************************************/
static bool force_disconnect_all_acl_connections() {
  const bool is_force_disconnect_needed = (bta_dm_cb.link_db.count > 0);

  for (auto i = 0; i < bta_dm_cb.link_db.count; i++) {
    btm_remove_acl(bta_dm_cb.link_db.links[i].addr, bta_dm_cb.link_db.links[i].transport);
  }
  return is_force_disconnect_needed;
}

static void bta_dm_wait_for_acl_to_drain_cback(void* data) {
  log::assert_that(data != nullptr, "assert failed: data != nullptr");
  const WaitForAllAclConnectionsToDrain* pass =
          WaitForAllAclConnectionsToDrain::FromAlarmCallbackData(data);

  if (BTM_GetNumAclLinks() && force_disconnect_all_acl_connections() &&
      WaitForAllAclConnectionsToDrain::IsFirstPass(pass)) {
    // DISABLE_EVT still need to be sent out to avoid java layer disable timeout
    log::debug("Set timer for second pass to wait for all ACL connections to close:{} ms",
               second_pass.TimeToWaitInMs());
    alarm_set_on_mloop(bta_dm_cb.disable_timer, second_pass.time_to_wait_in_ms,
                       bta_dm_wait_for_acl_to_drain_cback, second_pass.AlarmCallbackData());
  } else {
    // No ACL links to close were up or is second pass at ACL closure
    log::info("Ensuring all ACL connections have been properly flushed");
    bluetooth::shim::ACL_Shutdown();

    // disable the power management module
    bta_dm_disable_pm();

    bta_dm_cb.disabling = false;

    bta_sys_remove_uuid(UUID_SERVCLASS_PNP_INFORMATION);
    BTIF_dm_disable();

    log::info("Stack device manager shutdown completed");
    std::promise<void> disable_promise = std::move(*local_disable_promise);
    local_disable_promise.reset();
    disable_promise.set_value();
  }
}

/** Sets local device name */
void bta_dm_set_dev_name(const std::vector<uint8_t>& name) {
  if (get_btm_client_interface().local.BTM_SetLocalDeviceName((const char*)name.data()) !=
      tBTM_STATUS::BTM_CMD_STARTED) {
    log::warn("Unable to set local device name");
  }
  bta_dm_set_eir((char*)name.data());
}

/** Sets discoverability, connectability and pairability */
bool BTA_DmSetVisibility(bt_scan_mode_t mode) {
  tBTA_DM_DISC disc_mode_param;
  tBTA_DM_CONN conn_mode_param;

  switch (mode) {
    case BT_SCAN_MODE_NONE:
      disc_mode_param = BTM_NON_DISCOVERABLE;
      conn_mode_param = BTM_NON_CONNECTABLE;
      break;

    case BT_SCAN_MODE_CONNECTABLE:
      disc_mode_param = BTM_NON_DISCOVERABLE;
      conn_mode_param = BTM_CONNECTABLE;
      break;

    case BT_SCAN_MODE_CONNECTABLE_DISCOVERABLE:
      disc_mode_param = BTM_GENERAL_DISCOVERABLE;
      conn_mode_param = BTM_CONNECTABLE;
      break;

    case BT_SCAN_MODE_CONNECTABLE_LIMITED_DISCOVERABLE:
      disc_mode_param = BTM_LIMITED_DISCOVERABLE;
      conn_mode_param = BTM_CONNECTABLE;
      break;

    default:
      return false;
  }

  if (BTM_SetDiscoverability(disc_mode_param) != tBTM_STATUS::BTM_SUCCESS) {
    log::warn("Unable to set classic BR/EDR discoverability 0x{:04x}", disc_mode_param);
  }
  if (BTM_SetConnectability(conn_mode_param) != tBTM_STATUS::BTM_SUCCESS) {
    log::warn("Unable to set classic BR/EDR connectability 0x{:04x}", conn_mode_param);
  }
  return true;
}
void bta_dm_process_remove_device_no_callback(const RawAddress& bd_addr) {
  // need to remove all pending background connection before unpair
  bta_dm_disc_gatt_cancel_open(bd_addr);

  get_security_client_interface().BTM_SecDeleteDevice(bd_addr);

  // remove all cached GATT information
  bta_dm_disc_gatt_refresh(bd_addr);
}

void bta_dm_process_remove_device(const RawAddress& bd_addr) {
  bta_dm_process_remove_device_no_callback(bd_addr);

  // Conclude service search if it was pending
  bta_dm_disc_remove_device(bd_addr);

  if (bta_dm_sec_cb.sec_cback) {
    tBTA_DM_SEC sec_event;
    sec_event.dev_unpair.bd_addr = bd_addr;
    bta_dm_sec_cb.sec_cback(BTA_DM_DEV_UNPAIRED_EVT, &sec_event);
  }
}

/** Removes device, disconnects ACL link if required */
void bta_dm_remove_device(const RawAddress& target) {
  tBTA_DM_CONNECTION_INFO conn_info;
  if (bta_dm_removal_pending(target)) {
    log::warn("{} already getting removed", target);
    return;
  }

  conn_info = bta_dm_get_conn_info(target);
  const RawAddress& pseudo_addr = conn_info.pseudo_addr;
  const RawAddress& identity_addr = conn_info.identity_addr;
  bool& le_connected = conn_info.le_connected;
  bool& bredr_connected = conn_info.bredr_connected;

  // Remove from LE allowlist
  if (!stack::leConnectionCancelConnect(0, pseudo_addr, false)) {
    if (identity_addr != pseudo_addr &&
        !stack::leConnectionCancelConnect(0, identity_addr, false)) {
      log::warn("Unable to cancel GATT connect peer:{}", pseudo_addr);
    }
  }

  // Disconnect LE transport
  if (le_connected) {
    tBTM_STATUS status = btm_remove_acl(pseudo_addr, BT_TRANSPORT_LE);
    if (status != tBTM_STATUS::BTM_SUCCESS && identity_addr != pseudo_addr) {
      status = btm_remove_acl(identity_addr, BT_TRANSPORT_LE);
    }

    if (status != tBTM_STATUS::BTM_SUCCESS) {
      le_connected = false;
      log::error("Unable to disconnect LE connection {}", pseudo_addr);
    }
  }

  // Disconnect BR/EDR transport
  if (bredr_connected) {
    tBTM_STATUS status = btm_remove_acl(identity_addr, BT_TRANSPORT_BR_EDR);
    if (status != tBTM_STATUS::BTM_SUCCESS && identity_addr != pseudo_addr) {
      status = btm_remove_acl(pseudo_addr, BT_TRANSPORT_BR_EDR);
    }

    if (status != tBTM_STATUS::BTM_SUCCESS) {
      bredr_connected = false;
      log::error("Unable to disconnect BR/EDR connection {}", identity_addr);
    }
  }

  if (le_connected || bredr_connected) {
    // Wait for all transports to be disconnected
    bta_dm_cb.pending_removals.push_back(conn_info);
    log::info(
            "Waiting for disconnection over LE:{}, BR/EDR:{} for pseudo address: {}, identity "
            "address: {}",
            le_connected, bredr_connected, pseudo_addr, identity_addr);
  } else {
    // No existing connection, remove the device right away
    log::verbose("Not connected, remove the device {}", target);
    bta_dm_process_remove_device(identity_addr);
    if (identity_addr != pseudo_addr) {
      bta_dm_process_remove_device(pseudo_addr);
    }
  }
}

static void bta_dm_remove_on_disconnect(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  for (auto it = bta_dm_cb.pending_removals.begin(); it != bta_dm_cb.pending_removals.end(); it++) {
    if (bd_addr == it->identity_addr || bd_addr == it->pseudo_addr) {
      if (transport == BT_TRANSPORT_BR_EDR) {
        it->bredr_connected = false;
      } else {
        it->le_connected = false;
      }

      if (!it->bredr_connected && !it->le_connected) {
        log::info("All transports disconnected, remove the device {}", bd_addr);
        bta_dm_process_remove_device(it->identity_addr);
        if (it->identity_addr != it->pseudo_addr) {
          bta_dm_process_remove_device(it->pseudo_addr);
        }
        bta_dm_cb.pending_removals.erase(it);
      } else {
        log::info("Awaiting {} disconnection over {}", it->le_connected ? "LE" : "BR/EDR", bd_addr);
      }
      break;
    }
  }
}

bool bta_dm_removal_pending(const RawAddress& bd_addr) {
  for (auto it : bta_dm_cb.pending_removals) {
    if (bd_addr == it.pseudo_addr || bd_addr == it.identity_addr) {
      return true;
    }
  }

  return false;
}

static void handle_role_change(const RawAddress& bd_addr, tHCI_ROLE new_role,
                               tHCI_STATUS hci_status) {
  BtaDmLink* p_link = bta_dm_find_link(bd_addr);
  if (!p_link) {
    log::warn("Unable to find device for role change peer:{} new_role:{} hci_status:{}", bd_addr,
              RoleText(new_role), hci_error_code_text(hci_status));
    return;
  }

  log::info("Role change callback peer:{} info:{} new_role:{} dev count:{} hci_status:{}", bd_addr,
            p_link->info_text(), RoleText(new_role), bta_dm_cb.link_db.count,
            hci_error_code_text(hci_status));

  if (p_link->is_av_active()) {
    bool need_policy_change = false;

    // There is AV activity on this link
    if (new_role == HCI_ROLE_PERIPHERAL && bta_dm_cb.link_db.count > 1 &&
        hci_status == HCI_SUCCESS) {
      // More than one connections and the AV connection is role switched to peripheral switch it
      // back to central and remove the switch policy
      const tBTM_STATUS status =
              get_btm_client_interface().link_policy.BTM_SwitchRoleToCentral(bd_addr);
      switch (status) {
        case tBTM_STATUS::BTM_SUCCESS:
          log::debug("Role policy already set to central peer:{}", bd_addr);
          break;
        case tBTM_STATUS::BTM_CMD_STARTED:
          log::debug("Role policy started to central peer:{}", bd_addr);
          break;
        default:
          log::warn("Unable to set role policy to central peer:{}", bd_addr);
          break;
      }
      need_policy_change = true;
    } else if (p_bta_dm_cfg->avoid_scatter && (new_role == HCI_ROLE_CENTRAL)) {
      // If the link updated to be central include AV activities, remove the switch policy
      need_policy_change = true;
    }

    if (need_policy_change) {
      get_btm_client_interface().link_policy.BTM_block_role_switch_for(p_link->addr);
    }
  } else {
    // there's AV no activity on this link and role switch happened check if AV is active if so,
    // make sure the AV link is central
    bta_dm_check_av();
  }
  bta_sys_notify_role_chg(bd_addr, new_role, hci_status);
}

void BTA_dm_report_role_change(const RawAddress bd_addr, tHCI_ROLE new_role,
                               tHCI_STATUS hci_status) {
  do_in_main_thread(base::BindOnce(handle_role_change, bd_addr, new_role, hci_status));
}

static void handle_remote_features_complete(const RawAddress& bd_addr) {
  BtaDmLink* p_link = bta_dm_find_link(bd_addr);
  if (!p_link) {
    log::warn("Unable to find device peer:{}", bd_addr);
    return;
  }

  if (bluetooth::shim::GetController()->SupportsSniffSubrating() &&
      acl_peer_supports_sniff_subrating(bd_addr)) {
    log::debug("Device supports sniff subrating peer:{}", bd_addr);
    p_link->set_both_device_ssr_capable();
  } else {
    log::debug("Device does NOT support sniff subrating peer:{}", bd_addr);
  }
}

void BTA_dm_notify_remote_features_complete(const RawAddress bd_addr) {
  do_in_main_thread(base::BindOnce(handle_remote_features_complete, bd_addr));
}

static BtaDmLink* allocate_link_for(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  for (uint8_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    auto link = &bta_dm_cb.link_db.links[i];
    if (link->addr == bd_addr && link->transport == transport) {
      return link;
    }
  }

  if (bta_dm_cb.link_db.count < bta_dm_cb.link_db.links.size()) {
    auto link = &bta_dm_cb.link_db.links[bta_dm_cb.link_db.count];
    link->addr = bd_addr;
    bta_dm_cb.link_db.count++;
    if (transport == BT_TRANSPORT_LE) {
      bta_dm_cb.link_db.le_count++;
    }
    return link;
  }
  return nullptr;
}

static tBTA_PREF_ROLES get_preferred_role() {
  if (!com_android_bluetooth_flags_role_contention_policy()) {
    return BTA_ANY_ROLE;
  }

  auto sysprop_value = android::sysprop::bluetooth::Core::getClassicPreferredRole();
  if (!sysprop_value.has_value()) {
    return BTA_ANY_ROLE;
  }

  if (sysprop_value.value() ==
      android::sysprop::bluetooth::Core::getClassicPreferredRole_values::CENTRAL) {
    return BTA_CENTRAL_ROLE_ONLY;
  }

  return BTA_PERIPHERAL_ROLE_ONLY;
}

static void bta_dm_acl_up(const AclLinkSpec& link_spec, uint16_t acl_handle,
                          bool locally_initiated) {
  const RawAddress& bd_addr = link_spec.addrt.bda;
  tBT_TRANSPORT transport = link_spec.transport;

  // Disconnect if the device is being removed
  for (auto& it : bta_dm_cb.pending_removals) {
    if (bd_addr == it.identity_addr || bd_addr == it.pseudo_addr) {
      log::warn("ACL connected while removing the device {} transport: {}", bd_addr, transport);
      if (transport == BT_TRANSPORT_BR_EDR) {
        it.bredr_connected = true;
      } else {
        it.le_connected = true;
      }

      btm_remove_acl(bd_addr, transport);
      return;
    }
  }

  auto p_link = allocate_link_for(bd_addr, transport);
  if (p_link == nullptr) {
    log::error("Unable to allocate device resources for new connection {}", link_spec);
    bluetooth::metrics::Counter(bluetooth::metrics::CounterKey::BTA_DM_MAX_LINKS_REACHED);
    return;
  }
  log::info("Acl connected peer:{} transport:{} handle:{}", bd_addr, bt_transport_text(transport),
            acl_handle);

  p_link->pref_role = get_preferred_role();
  p_link->reset_device_info();
  p_link->transport = transport;

  if (bluetooth::shim::GetController()->SupportsSniffSubrating() &&
      acl_peer_supports_sniff_subrating(bd_addr)) {
    // NOTE: This callback assumes upon ACL connection that
    // the read remote features has completed and is valid.
    // The only guaranteed contract for valid read remote features
    // data is when the BTA_dm_notify_remote_features_complete()
    // callback has completed.  The below assignment is kept for
    // transitional informational purposes only.
    p_link->set_both_device_ssr_capable();
  }

  if (bta_dm_acl_cb.p_acl_cback) {
    tBTA_DM_ACL conn{};
    conn.link_up.link_spec = link_spec;
    conn.link_up.acl_handle = acl_handle;
    conn.link_up.locally_initiated = locally_initiated;
    bta_dm_acl_cb.p_acl_cback(BTA_DM_LINK_UP_EVT, &conn);
    log::debug("Executed security callback for new connection available");
  }
  bta_dm_adjust_roles_delayed();
}

void BTA_dm_acl_up(const AclLinkSpec& link_spec, uint16_t acl_handle, bool locally_initiated) {
  do_in_main_thread(base::BindOnce(bta_dm_acl_up, link_spec, acl_handle, locally_initiated));
}

static void bta_dm_acl_up_failed(const AclLinkSpec& link_spec, tHCI_STATUS status,
                                 bool locally_initiated) {
  if (bta_dm_acl_cb.p_acl_cback) {
    tBTA_DM_ACL conn = {};
    conn.link_up_failed.link_spec = link_spec;
    conn.link_up_failed.status = status;
    conn.link_up_failed.locally_initiated = locally_initiated;

    bta_dm_acl_cb.p_acl_cback(BTA_DM_LINK_UP_FAILED_EVT, &conn);
  }
}

void BTA_dm_acl_up_failed(const AclLinkSpec& link_spec, tHCI_STATUS status,
                          bool locally_initiated) {
  do_in_main_thread(base::BindOnce(bta_dm_acl_up_failed, link_spec, status, locally_initiated));
}

static void bta_dm_acl_down(const AclLinkSpec& link_spec) {
  const RawAddress& bd_addr = link_spec.addrt.bda;
  tBT_TRANSPORT transport = link_spec.transport;

  log::info("Device {} disconnected over transport {}", bd_addr, bt_transport_text(transport));
  for (uint8_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    auto p_link = &bta_dm_cb.link_db.links[i];
    if (p_link->addr == bd_addr && p_link->transport == transport) {
      // Move the last item into its place
      if (i + 1 < bta_dm_cb.link_db.count) {
        *p_link = bta_dm_cb.link_db.links[bta_dm_cb.link_db.count - 1];
      }
      bta_dm_cb.link_db.links[bta_dm_cb.link_db.count - 1] = {};
      break;
    }
  }

  if (bta_dm_cb.link_db.count > 0) {
    bta_dm_cb.link_db.count--;
  }
  if (transport == BT_TRANSPORT_LE && bta_dm_cb.link_db.le_count > 0) {
    bta_dm_cb.link_db.le_count--;
  }

  if (bta_dm_cb.disabling && !BTM_GetNumAclLinks()) {
    // Start a timer to make sure that the profiles get the disconnect event.
    alarm_set_on_mloop(bta_dm_cb.disable_timer, DISABLE_CONN_DOWN_TIMER_MS,
                       bta_dm_disable_conn_down_timer_cback, NULL);
  }

  if (bta_dm_acl_cb.p_acl_cback) {
    tBTA_DM_ACL conn{};
    conn.link_down.link_spec = link_spec;

    bta_dm_acl_cb.p_acl_cback(BTA_DM_LINK_DOWN_EVT, &conn);
  }

  bta_dm_adjust_roles_delayed();
  bta_dm_remove_on_disconnect(bd_addr, transport);
}

void BTA_dm_acl_down(const AclLinkSpec& link_spec) {
  do_in_main_thread(base::BindOnce(bta_dm_acl_down, link_spec));
}

/*******************************************************************************
 *
 * Function         bta_dm_check_av
 *
 * Description      This function checks if AV is active
 *                  if yes, make sure the AV link is central
 *
 ******************************************************************************/
static void bta_dm_check_av() {
  if (bta_dm_cb.cur_av_count == 0) {
    return;
  }

  log::info("av_count:{}", bta_dm_cb.cur_av_count);

  for (uint8_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    BtaDmLink* p_link = &bta_dm_cb.link_db.links[i];
    log::warn("[{}]: info:{}, pending removal:{}", i, p_link->info_text(), p_link->is_active());
    if (p_link->is_active() && p_link->is_av_active()) {
      // make central and take away the role switch policy
      const tBTM_STATUS status =
              get_btm_client_interface().link_policy.BTM_SwitchRoleToCentral(p_link->addr);
      switch (status) {
        case tBTM_STATUS::BTM_SUCCESS:
          log::debug("Role policy already set to central peer:{}", p_link->addr);
          break;
        case tBTM_STATUS::BTM_CMD_STARTED:
          log::debug("Role policy started to central peer:{}", p_link->addr);
          break;
        default:
          log::warn("Unable to set role policy to central peer:{}", p_link->addr);
          break;
      }

      get_btm_client_interface().link_policy.BTM_block_role_switch_for(p_link->addr);
      return;
    }
  }
}

static void bta_dm_disable_conn_down_timer(std::promise<void> disable_promise) {
  // disable the power management module
  bta_dm_disable_pm();

  bta_dm_cb.disabling = false;
  log::info("Stack device manager shutdown completed");
  disable_promise.set_value();
}
/*******************************************************************************
 *
 * Function         bta_dm_disable_conn_down_timer_cback
 *
 * Description      Sends disable event to application
 *
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_disable_conn_down_timer_cback(void* /* data */) {
  log::assert_that(local_disable_promise.has_value(), "Disabling Bluetooth without promise set");
  std::promise<void> disable_promise = std::move(*local_disable_promise);
  local_disable_promise.reset();
  bta_dm_disable_conn_down_timer(std::move(disable_promise));
}

/*******************************************************************************
 *
 * Function         bta_dm_rm_cback
 *
 * Description      Role management callback from sys
 *
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_rm_cback(tBTA_SYS_CONN_STATUS status, tBTA_SYS_ID id, uint8_t app_id,
                            const RawAddress& peer_addr) {
  log::debug("BTA Role management callback count:{} status:{} peer:{}", bta_dm_cb.cur_av_count,
             bta_sys_conn_status_text(status), peer_addr);

  BtaDmLink* p_link = bta_dm_find_link(peer_addr);

  if (status == BTA_SYS_CONN_OPEN) {
    if (p_link) {
      for (uint8_t i = 1; i <= p_bta_dm_rm_cfg[0].app_id; i++) {
        if ((p_bta_dm_rm_cfg[i].app_id == app_id || p_bta_dm_rm_cfg[i].app_id == BTA_ALL_APP_ID) &&
            p_bta_dm_rm_cfg[i].id == id) {
          log::assert_that(p_bta_dm_rm_cfg[i].cfg <= BTA_PERIPHERAL_ROLE_ONLY,
                           "Passing illegal preferred role:0x{:02x} [0x{:02x}<=>0x{:02x}]",
                           p_bta_dm_rm_cfg[i].cfg, BTA_ANY_ROLE, BTA_PERIPHERAL_ROLE_ONLY);

          tBTA_PREF_ROLES role = static_cast<tBTA_PREF_ROLES>(p_bta_dm_rm_cfg[i].cfg);
          if (role > p_link->pref_role) {
            p_link->pref_role = role;
          }
          break;
        }
      }
    }
  }

  if (BTA_ID_AV == id) {
    if (status == BTA_SYS_CONN_BUSY) {
      if (p_link) {
        p_link->set_av_active();
      }
      // AV calls bta_sys_conn_open with the A2DP stream count as app_id
      if (BTA_ID_AV == id) {
        bta_dm_cb.cur_av_count = bta_dm_get_av_count();
      }
    } else if (status == BTA_SYS_CONN_IDLE) {
      if (p_link) {
        p_link->reset_av_active();
      }

      // get cur_av_count from connected services
      if (BTA_ID_AV == id) {
        bta_dm_cb.cur_av_count = bta_dm_get_av_count();
      }
    }
  }

  // Don't adjust roles for each busy/idle state transition to avoid excessive switch requests when
  // individual profile busy/idle status changes
  if (status != BTA_SYS_CONN_BUSY && status != BTA_SYS_CONN_IDLE) {
    bta_dm_adjust_roles();
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_delay_role_switch_cback
 *
 * Description      Callback from btm to delay a role switch
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_delay_role_switch_cback(void* /* data */) { bta_dm_adjust_roles(); }

// TODO (b/472561734): Remove this function once the flag role_contention_policy is shipped
static void adjust_roles(bool delay_role_switch) {
  for (uint8_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    auto& link = bta_dm_cb.link_db.links[i];

    // Ignore non-connected or non-BR/EDR devices
    if (!link.is_active() || link.transport != BT_TRANSPORT_BR_EDR) {
      continue;
    }

    // If there is only one connection, switch roles is not needed unless central role is preferred
    if (bta_dm_cb.link_db.count <= 1 && link.pref_role != BTA_CENTRAL_ROLE_ONLY) {
      continue;
    }

    // Initiating immediate role switch with certain remote devices has caused issues due to role
    // switch colliding with link encryption setup and causing encryption and in turn link loss.
    if (link.pref_role != BTA_PERIPHERAL_ROLE_ONLY && !delay_role_switch) {
      const tBTM_STATUS status =
              get_btm_client_interface().link_policy.BTM_SwitchRoleToCentral(link.addr);
      switch (status) {
        case tBTM_STATUS::BTM_SUCCESS:
          log::debug("Role policy already set to central peer:{}", link.addr);
          break;
        case tBTM_STATUS::BTM_CMD_STARTED:
          log::debug("Role policy started to central peer:{}", link.addr);
          break;
        default:
          log::warn("Unable to set role policy to central peer:{}", link.addr);
          break;
      }
    } else {
      uint64_t delay =
              bluetooth::os::GenerateRandom() % (MAX_SWITCH_DELAY_MS - MIN_SWITCH_DELAY_MS) +
              MIN_SWITCH_DELAY_MS;
      log::debug("Set timer to delay role switch:{}", delay);
      alarm_set_on_mloop(bta_dm_cb.switch_delay_timer, delay, bta_dm_delay_role_switch_cback, NULL);
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_adjust_roles
 *
 * Description      Adjust roles
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_adjust_roles() {
  if (!com_android_bluetooth_flags_role_contention_policy()) {
    adjust_roles(false);
    return;
  }

  if (alarm_is_scheduled(bta_dm_cb.switch_delay_timer)) {
    alarm_cancel(bta_dm_cb.switch_delay_timer);
  }

  auto& link_db = bta_dm_cb.link_db;

  // Ignore when there are only two connections and both are to the same device
  if (link_db.count == 2 && link_db.le_count == 1 &&
      link_db.links[0].addr == link_db.links[1].addr) {
    log::debug("Skipping role switch because both connections are to the same device {}",
               link_db.links[0].addr);
    return;
  }

  for (uint8_t i = 0; i < link_db.count; i++) {
    auto& link = link_db.links[i];

    // Ignore non-BR/EDR connections and connections which prefer peripheral role
    if (!link.is_active() || link.transport != BT_TRANSPORT_BR_EDR ||
        link.pref_role == BTA_PERIPHERAL_ROLE_ONLY) {
      continue;
    }

    // If there is only one connection, switch roles is not needed unless central role is
    // preferred
    if (link.pref_role != BTA_CENTRAL_ROLE_ONLY && link_db.count <= 1) {
      continue;
    }

    const tBTM_STATUS status =
            get_btm_client_interface().link_policy.BTM_SwitchRoleToCentral(link.addr);
    switch (status) {
      case tBTM_STATUS::BTM_SUCCESS:
        log::debug("Role policy already set to central peer:{}", link.addr);
        break;
      case tBTM_STATUS::BTM_CMD_STARTED:
        log::debug("Role policy started to central peer:{}", link.addr);
        break;
      default:
        log::warn("Unable to set role policy to central peer:{}", link.addr);
        break;
    }
  }
}

static void bta_dm_adjust_roles_delayed() {
  // Initiating immediate role switch with certain remote devices has caused issues due to role
  // switch colliding with link encryption setup and causing encryption and in turn link loss.
  if (!com_android_bluetooth_flags_role_contention_policy()) {
    adjust_roles(true);
    return;
  }

  if (alarm_is_scheduled(bta_dm_cb.switch_delay_timer)) {
    alarm_cancel(bta_dm_cb.switch_delay_timer);
  }

  uint64_t delay = bluetooth::os::GenerateRandom() % (MAX_SWITCH_DELAY_MS - MIN_SWITCH_DELAY_MS) +
                   MIN_SWITCH_DELAY_MS;
  log::debug("Set timer to delay role switch:{}", delay);
  alarm_set_on_mloop(bta_dm_cb.switch_delay_timer, delay, bta_dm_delay_role_switch_cback, NULL);
}

/*******************************************************************************
 *
 * Function         find_utf8_char_boundary
 *
 * Description      This function checks a UTF8 string |utf8str| starting at
 *                  |offset|, moving backwards and returns the offset of the
 *                  next valid UTF8 character boundary found.
 *
 * Returns          Offset of UTF8 character boundary
 *
 ******************************************************************************/
static size_t find_utf8_char_boundary(const char* utf8str, size_t offset) {
  log::assert_that(utf8str != nullptr, "assert failed: utf8str != nullptr");
  log::assert_that(offset > 0, "assert failed: offset > 0");

  while (--offset) {
    uint8_t ch = (uint8_t)utf8str[offset];
    if ((ch & 0x80) == 0x00) {  // ASCII
      return offset + 1;
    }
    if ((ch & 0xC0) == 0xC0) {  // Multi-byte sequence start
      return offset;
    }
  }

  return 0;
}

/*******************************************************************************
 *
 * Function         bta_dm_set_eir
 *
 * Description      This function creates EIR tagged data and writes it to
 *                  controller.
 *
 * Returns          None
 *
 ******************************************************************************/
static void bta_dm_set_eir(char* local_name) {
  uint8_t* p;
  uint8_t* p_length;
  uint8_t* p_type;
  uint8_t max_num_uuid;
#if (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)
  uint8_t custom_uuid_idx;
#endif  // BTA_EIR_SERVER_NUM_CUSTOM_UUID
  uint8_t free_eir_length = HCI_DM5_PACKET_SIZE;
  uint8_t num_uuid;
  uint8_t data_type;
  uint8_t local_name_len;

  // wait until complete to disable
  if (alarm_is_scheduled(bta_dm_cb.disable_timer)) {
    return;
  }

  // if local name is not provided, get it from controller
  if (local_name == NULL) {
    if (get_btm_client_interface().local.BTM_ReadLocalDeviceName((const char**)&local_name) !=
        tBTM_STATUS::BTM_SUCCESS) {
      log::error("Fail to read local device name for EIR");
    }
  }

  // Allocate a buffer to hold HCI command
  BT_HDR* p_buf = (BT_HDR*)osi_malloc(BTM_CMD_BUF_SIZE);
  log::assert_that(p_buf != nullptr, "assert failed: p_buf != nullptr");
  p = (uint8_t*)p_buf + BTM_HCI_EIR_OFFSET;

  memset(p, 0x00, HCI_EXT_INQ_RESPONSE_LEN);

  log::info("Generating extended inquiry response packet EIR");

  if (local_name) {
    local_name_len = strlen(local_name);
  } else {
    local_name_len = 0;
  }

  data_type = HCI_EIR_COMPLETE_LOCAL_NAME_TYPE;
  // If local name is longer than minimum length of shortened name check whether it needs to be
  // shortened or not
  if (local_name_len > p_bta_dm_eir_cfg->bta_dm_eir_min_name_len) {
    // get number of UUID 16-bit list
    max_num_uuid = (free_eir_length - 2) / Uuid::kNumBytes16;
    data_type = get_btm_client_interface().eir.BTM_GetEirSupportedServices(bta_dm_cb.eir_uuid, &p,
                                                                           max_num_uuid, &num_uuid);
    p = (uint8_t*)p_buf + BTM_HCI_EIR_OFFSET;  // reset p

    // if UUID doesn't fit remaining space, shorten local name
    if (local_name_len > (free_eir_length - 4 - num_uuid * Uuid::kNumBytes16)) {
      local_name_len =
              find_utf8_char_boundary(local_name, p_bta_dm_eir_cfg->bta_dm_eir_min_name_len);
      log::warn("local name is shortened ({})", local_name_len);
      data_type = HCI_EIR_SHORTENED_LOCAL_NAME_TYPE;
    } else {
      data_type = HCI_EIR_COMPLETE_LOCAL_NAME_TYPE;
    }
  }

  UINT8_TO_STREAM(p, local_name_len + 1);
  UINT8_TO_STREAM(p, data_type);

  if (local_name != NULL) {
    memcpy(p, local_name, local_name_len);
    p += local_name_len;
  }
  free_eir_length -= local_name_len + 2;

  // if UUID list is dynamic
  if (free_eir_length >= 2) {
    p_length = p++;
    p_type = p++;
    num_uuid = 0;

    max_num_uuid = (free_eir_length - 2) / Uuid::kNumBytes16;
    data_type = get_btm_client_interface().eir.BTM_GetEirSupportedServices(bta_dm_cb.eir_uuid, &p,
                                                                           max_num_uuid, &num_uuid);

    if (data_type == HCI_EIR_MORE_16BITS_UUID_TYPE) {
      log::warn("BTA EIR: UUID 16-bit list is truncated");
    }
#if (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)
    else {
      for (custom_uuid_idx = 0; custom_uuid_idx < BTA_EIR_SERVER_NUM_CUSTOM_UUID;
           custom_uuid_idx++) {
        const Uuid& curr = bta_dm_cb.bta_custom_uuid[custom_uuid_idx].custom_uuid;
        if (bta_dm_cb.bta_custom_uuid[custom_uuid_idx].handle != 0 && curr.IsValid() &&
            curr.GetShortestRepresentationSize() == Uuid::kNumBytes16) {
          if (num_uuid < max_num_uuid) {
            UINT16_TO_STREAM(p, curr.As16Bit());
            num_uuid++;
          } else {
            data_type = HCI_EIR_MORE_16BITS_UUID_TYPE;
            log::warn("BTA EIR: UUID 16-bit list is truncated");
            break;
          }
        }
      }
    }
#endif  // (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)

    UINT8_TO_STREAM(p_length, num_uuid * Uuid::kNumBytes16 + 1);
    UINT8_TO_STREAM(p_type, data_type);
    free_eir_length -= num_uuid * Uuid::kNumBytes16 + 2;
  }

#if (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)
  // Adding 32-bit UUID list
  if (free_eir_length >= 2) {
    p_length = p++;
    p_type = p++;
    num_uuid = 0;
    data_type = HCI_EIR_COMPLETE_32BITS_UUID_TYPE;

    max_num_uuid = (free_eir_length - 2) / Uuid::kNumBytes32;

    for (custom_uuid_idx = 0; custom_uuid_idx < BTA_EIR_SERVER_NUM_CUSTOM_UUID; custom_uuid_idx++) {
      const Uuid& curr = bta_dm_cb.bta_custom_uuid[custom_uuid_idx].custom_uuid;
      if (bta_dm_cb.bta_custom_uuid[custom_uuid_idx].handle != 0 && curr.IsValid() &&
          curr.GetShortestRepresentationSize() == Uuid::kNumBytes32) {
        if (num_uuid < max_num_uuid) {
          UINT32_TO_STREAM(p, curr.As32Bit());
          num_uuid++;
        } else {
          data_type = HCI_EIR_MORE_32BITS_UUID_TYPE;
          log::warn("BTA EIR: UUID 32-bit list is truncated");
          break;
        }
      }
    }

    UINT8_TO_STREAM(p_length, num_uuid * Uuid::kNumBytes32 + 1);
    UINT8_TO_STREAM(p_type, data_type);
    free_eir_length -= num_uuid * Uuid::kNumBytes32 + 2;
  }

  // Adding 128-bit UUID list
  if (free_eir_length >= 2) {
    p_length = p++;
    p_type = p++;
    num_uuid = 0;
    data_type = HCI_EIR_COMPLETE_128BITS_UUID_TYPE;

    max_num_uuid = (free_eir_length - 2) / Uuid::kNumBytes128;

    for (custom_uuid_idx = 0; custom_uuid_idx < BTA_EIR_SERVER_NUM_CUSTOM_UUID; custom_uuid_idx++) {
      const Uuid& curr = bta_dm_cb.bta_custom_uuid[custom_uuid_idx].custom_uuid;
      if (bta_dm_cb.bta_custom_uuid[custom_uuid_idx].handle != 0 && curr.IsValid() &&
          curr.GetShortestRepresentationSize() == Uuid::kNumBytes128) {
        if (num_uuid < max_num_uuid) {
          ARRAY16_TO_STREAM(p, curr.To128BitBE().data());
          num_uuid++;
        } else {
          data_type = HCI_EIR_MORE_128BITS_UUID_TYPE;
          log::warn("BTA EIR: UUID 128-bit list is truncated");
          break;
        }
      }
    }

    UINT8_TO_STREAM(p_length, num_uuid * Uuid::kNumBytes128 + 1);
    UINT8_TO_STREAM(p_type, data_type);
    free_eir_length -= num_uuid * Uuid::kNumBytes128 + 2;
  }
#endif  // BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0

  // if Flags are provided in configuration
  if ((p_bta_dm_eir_cfg->bta_dm_eir_flag_len > 0) && (p_bta_dm_eir_cfg->bta_dm_eir_flags) &&
      (free_eir_length >= p_bta_dm_eir_cfg->bta_dm_eir_flag_len + 2)) {
    UINT8_TO_STREAM(p, p_bta_dm_eir_cfg->bta_dm_eir_flag_len + 1);
    UINT8_TO_STREAM(p, HCI_EIR_FLAGS_TYPE);
    memcpy(p, p_bta_dm_eir_cfg->bta_dm_eir_flags, p_bta_dm_eir_cfg->bta_dm_eir_flag_len);
    p += p_bta_dm_eir_cfg->bta_dm_eir_flag_len;
    free_eir_length -= p_bta_dm_eir_cfg->bta_dm_eir_flag_len + 2;
  }

  // if Manufacturer Specific are provided in configuration
  if ((p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec_len > 0) &&
      (p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec) &&
      (free_eir_length >= p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec_len + 2)) {
    p_length = p;

    UINT8_TO_STREAM(p, p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec_len + 1);
    UINT8_TO_STREAM(p, HCI_EIR_MANUFACTURER_SPECIFIC_TYPE);
    memcpy(p, p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec,
           p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec_len);
    p += p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec_len;
    free_eir_length -= p_bta_dm_eir_cfg->bta_dm_eir_manufac_spec_len + 2;

  } else {
    p_length = NULL;
  }

  // if Inquiry Tx Resp Power compiled
  if ((p_bta_dm_eir_cfg->bta_dm_eir_inq_tx_power) && (free_eir_length >= 3)) {
    UINT8_TO_STREAM(p, 2);  // Length field
    UINT8_TO_STREAM(p, HCI_EIR_TX_POWER_LEVEL_TYPE);
    UINT8_TO_STREAM(p, *(p_bta_dm_eir_cfg->bta_dm_eir_inq_tx_power));
    free_eir_length -= 3;
  }

  if (free_eir_length) {
    UINT8_TO_STREAM(p, 0);  // terminator of significant part
  }

  if (get_btm_client_interface().eir.BTM_WriteEIR(p_buf) != tBTM_STATUS::BTM_SUCCESS) {
    log::warn("Unable to write EIR data");
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_get_cust_uuid_index
 *
 * Description      Get index of custom uuid from list
 *                  Note, handle equals to 0 means to find a vacant
 *                  from list.
 *
 * Returns          Index of array
 *                  bta_dm_cb.bta_custom_uuid[BTA_EIR_SERVER_NUM_CUSTOM_UUID]
 *
 ******************************************************************************/
static uint8_t bta_dm_get_cust_uuid_index(uint32_t handle) {
#if (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)
  uint8_t c_uu_idx = 0;

  while (c_uu_idx < BTA_EIR_SERVER_NUM_CUSTOM_UUID &&
         bta_dm_cb.bta_custom_uuid[c_uu_idx].handle != handle) {
    c_uu_idx++;
  }

  return c_uu_idx;
#else
  return 0;
#endif
}

/*******************************************************************************
 *
 * Function         bta_dm_update_cust_uuid
 *
 * Description      Update custom uuid with given value
 *
 * Returns          None
 *
 ******************************************************************************/
static void bta_dm_update_cust_uuid(uint8_t c_uu_idx, const Uuid& uuid, uint32_t handle) {
#if (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)
  if (c_uu_idx < BTA_EIR_SERVER_NUM_CUSTOM_UUID) {
    tBTA_CUSTOM_UUID& curr = bta_dm_cb.bta_custom_uuid[c_uu_idx];
    curr.custom_uuid = uuid;
    curr.handle = handle;
  } else {
    log::error("invalid uuid index {}", c_uu_idx);
  }
#endif
}

/*******************************************************************************
 *
 * Function         bta_dm_eir_update_cust_uuid
 *
 * Description      This function adds or removes custom service UUID in EIR database.
 *
 * Returns          None
 *
 ******************************************************************************/
void bta_dm_eir_update_cust_uuid(const tBTA_CUSTOM_UUID& curr, bool adding) {
  log::verbose("");
#if (BTA_EIR_SERVER_NUM_CUSTOM_UUID > 0)
  uint8_t c_uu_idx = 0;
  if (adding) {
    c_uu_idx = bta_dm_get_cust_uuid_index(0);  // find a vacant from uuid list
    bta_dm_update_cust_uuid(c_uu_idx, curr.custom_uuid, curr.handle);
  } else {
    c_uu_idx = bta_dm_get_cust_uuid_index(curr.handle);  // find the uuid from uuid list
    bta_dm_update_cust_uuid(c_uu_idx, curr.custom_uuid, 0);
  }

  // Update EIR when UUIDs are changed
  if (c_uu_idx <= BTA_EIR_SERVER_NUM_CUSTOM_UUID) {
    bta_dm_set_eir(NULL);
  }
#endif
}

/*******************************************************************************
 *
 * Function         bta_dm_eir_update_uuid
 *
 * Description      This function adds or removes service UUID in EIR database.
 *
 * Returns          None
 *
 ******************************************************************************/
void bta_dm_eir_update_uuid(uint16_t uuid16, bool adding) {
  // if this UUID is not advertised in EIR
  if (!BTM_HasEirService(p_bta_dm_eir_cfg->uuid_mask, uuid16)) {
    return;
  }

  if (adding) {
    log::info("EIR Adding UUID=0x{:04X} into extended inquiry response", uuid16);

    get_btm_client_interface().eir.BTM_AddEirService(bta_dm_cb.eir_uuid, uuid16);
  } else {
    log::info("EIR Removing UUID=0x{:04X} from extended inquiry response", uuid16);

    get_btm_client_interface().eir.BTM_RemoveEirService(bta_dm_cb.eir_uuid, uuid16);
  }

  bta_dm_set_eir(NULL);
}

BtaDmLink* find_link(const RawAddress& bd_addr, tBT_TRANSPORT /* transport */) {
  for (uint8_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    if (bta_dm_cb.link_db.links[i].addr == bd_addr && bta_dm_cb.link_db.links[i].is_active()) {
      return &bta_dm_cb.link_db.links[i];
    }
  }
  return nullptr;
}

/*******************************************************************************
 *
 * Function         bta_dm_dev_connected
 *
 * Description      This function checks if the device is connected by the
 *                  given transport.
 *
 * Returns          true if Peer device found, false otherwise.
 *
 ******************************************************************************/
static bool bta_dm_dev_connected(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  for (uint8_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    if (bta_dm_cb.link_db.links[i].addr == bd_addr &&
        bta_dm_cb.link_db.links[i].transport == transport &&
        bta_dm_cb.link_db.links[i].is_active()) {
      return true;
    }
  }
  return false;
}

/*******************************************************************************
 *
 * Function         bta_dm_get_conn_info
 *
 * Description      This function retrieves the connection information.
 *
 * Returns          connection information
 *
 ******************************************************************************/
static tBTA_DM_CONNECTION_INFO bta_dm_get_conn_info(const RawAddress& target) {
  // Find all aliases and connection status on all transports
  RawAddress pseudo_addr = target;
  RawAddress identity_addr = target;
  bool le_connected = false;
  bool bredr_connected = false;
  tBTA_DM_CONNECTION_INFO conn_info;

  // Get identity and pseudo address
  std::pair<RawAddress, RawAddress> pseudo_identity_addr_pair =
          get_btm_client_interface().peer.BTM_GetConnectedTransportAddress(target);
  pseudo_addr = pseudo_identity_addr_pair.first;
  identity_addr = pseudo_identity_addr_pair.second;
  if (identity_addr.IsEmpty()) {
    identity_addr = target;
  }
  if (pseudo_addr.IsEmpty()) {
    pseudo_addr = target;
  }

  // Check if LE is connected with pseudo address
  le_connected = bta_dm_dev_connected(pseudo_addr, BT_TRANSPORT_LE);
  // If connection not found with pseudo address, check with identity address if different
  if (!le_connected && pseudo_addr != identity_addr) {
    le_connected = bta_dm_dev_connected(identity_addr, BT_TRANSPORT_LE);
  }

  // Check if BR/EDR is connected with identity address
  bredr_connected = bta_dm_dev_connected(identity_addr, BT_TRANSPORT_BR_EDR);
  // If connection not found with identity address, check with pseudo address if different
  if (!bredr_connected && identity_addr != pseudo_addr) {
    bredr_connected = bta_dm_dev_connected(pseudo_addr, BT_TRANSPORT_BR_EDR);
  }

  conn_info = {pseudo_addr, identity_addr, le_connected, bredr_connected};
  return conn_info;
}

bool bta_dm_check_if_only_hd_connected(const RawAddress& peer_addr) {
  log::verbose("count({})", bta_dm_conn_srvcs.count);

  for (uint8_t j = 0; j < bta_dm_conn_srvcs.count; j++) {
    // Check if profiles other than hid are connected
    if ((bta_dm_conn_srvcs.conn_srvc[j].id != BTA_ID_HD) &&
        bta_dm_conn_srvcs.conn_srvc[j].peer_bdaddr == peer_addr) {
      log::verbose("Another profile (id={}) is connected", bta_dm_conn_srvcs.conn_srvc[j].id);
      return false;
    }
  }

  return true;
}

/** This function set the maximum transmission packet size */
void bta_dm_ble_set_data_length(const RawAddress& bd_addr) {
  uint16_t max_tx_octets = 0;
  if (bluetooth::shim::GetController()->IsLeHdtSupported() &&
      bluetooth::shim::GetController()->IsSupported(
              bluetooth::hci::OpCode::LE_READ_MAXIMUM_DATA_LENGTH_V2)) {
    max_tx_octets = bluetooth::shim::GetController()
                            ->GetLeMaximumDataLengthV2(bluetooth::hci::Controller::kNoPhySelected)
                            .supported_max_tx_octets_;
  } else {
    max_tx_octets =
            bluetooth::shim::GetController()->GetLeMaximumDataLength().supported_max_tx_octets_;
  }

  if (get_btm_client_interface().ble.BTM_SetBleDataLength(bd_addr, max_tx_octets,
                                                          /* is_privileged_client */ false) !=
      tBTM_STATUS::BTM_SUCCESS) {
    log::info("Unable to set ble data length:{}", max_tx_octets);
  }
}

/** This function returns system context info */
static tBTM_CONTRL_STATE bta_dm_obtain_system_context() {
  uint32_t total_acl_num = bta_dm_cb.link_db.count;
  uint32_t sniff_acl_num = BTM_PM_ReadSniffLinkCount();
  uint32_t le_acl_num = BTM_PM_ReadBleLinkCount();
  uint32_t active_acl_num = total_acl_num - sniff_acl_num - le_acl_num;
  uint32_t le_adv_num = bluetooth::shim::BTM_BleGetNumberOfAdvertisingInstancesInUse();
  uint32_t le_scan_duty_cycle = BTM_PM_ReadBleScanDutyCycle();
  bool is_inquiry_active = BTM_PM_DeviceInScanState();
  bool is_le_audio_active = LeAudioClient::IsLeAudioClientInStreaming();
  bool is_av_active = false;
  bool is_sco_active = false;

  for (int i = 0; i < bta_dm_cb.link_db.count; i++) {
    BtaDmLink* p_link = &bta_dm_cb.link_db.links[i];
    if (p_link->is_active() && p_link->is_av_active()) {
      is_av_active = true;
      break;
    }
  }
  for (int j = 0; j < bta_dm_conn_srvcs.count; j++) {
    // check for SCO connected index
    if (bta_dm_conn_srvcs.conn_srvc[j].id == BTA_ID_AG ||
        bta_dm_conn_srvcs.conn_srvc[j].id == BTA_ID_HS) {
      if (bta_dm_conn_srvcs.conn_srvc[j].state == BTA_SYS_SCO_OPEN) {
        is_sco_active = true;
        break;
      }
    }
  }

  tBTM_CONTRL_STATE ctrl_state = 0;
  set_num_acl_active_to_ctrl_state(active_acl_num, ctrl_state);
  set_num_acl_sniff_to_ctrl_state(sniff_acl_num, ctrl_state);
  set_num_acl_le_to_ctrl_state(le_acl_num, ctrl_state);
  set_num_le_adv_to_ctrl_state(le_adv_num, ctrl_state);
  set_le_scan_mode_to_ctrl_state(le_scan_duty_cycle, ctrl_state);

  if (is_inquiry_active) {
    ctrl_state |= BTM_CONTRL_INQUIRY;
  }
  if (is_sco_active) {
    ctrl_state |= BTM_CONTRL_SCO;
  }
  if (is_av_active) {
    ctrl_state |= BTM_CONTRL_A2DP;
  }
  if (is_le_audio_active) {
    ctrl_state |= BTM_CONTRL_LE_AUDIO;
  }
  log::debug(
          "active_acl_num {} sniff_acl_num {} le_acl_num {} le_adv_num {} "
          "le_scan_duty {} inquiry {} sco {} a2dp {} le_audio {} ctrl_state 0x{:x}",
          active_acl_num, sniff_acl_num, le_acl_num, le_adv_num, le_scan_duty_cycle,
          is_inquiry_active, is_sco_active, is_av_active, is_le_audio_active, ctrl_state);
  return ctrl_state;
}

/*******************************************************************************
 *
 * Function         bta_ble_enable_scan_cmpl
 *
 * Description      ADV payload filtering enable / disable complete callback
 *
 *
 * Returns          None
 *
 ******************************************************************************/
static void bta_ble_energy_info_cmpl(tBTM_BLE_TX_TIME_MS tx_time, tBTM_BLE_RX_TIME_MS rx_time,
                                     tBTM_BLE_IDLE_TIME_MS idle_time,
                                     tBTM_BLE_ENERGY_USED energy_used, tHCI_STATUS status) {
  tBTA_STATUS st = (status == HCI_SUCCESS) ? BTA_SUCCESS : BTA_FAILURE;
  tBTM_CONTRL_STATE ctrl_state = BTM_CONTRL_UNKNOWN;

  if (BTA_SUCCESS == st) {
    ctrl_state = bta_dm_obtain_system_context();
  }

  if (bta_dm_cb.p_energy_info_cback) {
    bta_dm_cb.p_energy_info_cback(tx_time, rx_time, idle_time, energy_used, ctrl_state, st);
  }
}

/** This function obtains the energy info */
void bta_dm_ble_get_energy_info(tBTA_BLE_ENERGY_INFO_CBACK* p_energy_info_cback) {
  bta_dm_cb.p_energy_info_cback = p_energy_info_cback;
  tBTM_STATUS btm_status =
          get_btm_client_interface().ble.BTM_BleGetEnergyInfo(bta_ble_energy_info_cmpl);
  if (btm_status != tBTM_STATUS::BTM_CMD_STARTED) {
    bta_ble_energy_info_cmpl(0, 0, 0, 0, HCI_ERR_UNSPECIFIED);
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_clear_event_filter
 *
 * Description      clears out the event filter.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_dm_clear_event_filter(void) {
  log::verbose("bta_dm_clear_event_filter in bta_dm_act");
  bluetooth::shim::BTM_ClearEventFilter();
}

/*******************************************************************************
 *
 * Function         bta_dm_clear_event_mask
 *
 * Description      Clears out the event mask in the controller.
 *
 ******************************************************************************/
void bta_dm_clear_event_mask(void) {
  log::verbose("bta_dm_clear_event_mask in bta_dm_act");
  bluetooth::shim::BTM_ClearEventMask();
}

/*******************************************************************************
 *
 * Function         bta_dm_clear_filter_accept_list
 *
 * Description      Clears out the connect list in the controller.
 *
 ******************************************************************************/
void bta_dm_clear_filter_accept_list(void) {
  log::verbose("bta_dm_clear_filter_accept_list in bta_dm_act");
  bluetooth::shim::BTM_ClearFilterAcceptList();
}

/*******************************************************************************
 *
 * Function         bta_dm_disconnect_all_acls
 *
 * Description      Disconnects all ACL connections.
 *
 ******************************************************************************/
void bta_dm_disconnect_all_acls(void) {
  log::verbose("bta_dm_disconnect_all_acls in bta_dm_act");
  bluetooth::shim::BTM_DisconnectAllAcls();
}

/*******************************************************************************
 *
 * Function         bta_dm_le_rand
 *
 * Description      Generates a random number from the controller.
 *
 * Parameters:      |cb| Callback to receive the random number.
 *
 ******************************************************************************/
void bta_dm_le_rand(bluetooth::hci::LeRandCallback cb) {
  log::verbose("bta_dm_le_rand in bta_dm_act");
  bluetooth::shim::GetController()->LeRand(std::move(cb));
}

/*******************************************************************************
 *
 * Function        BTA_DmSetEventFilterConnectionSetupAllDevices
 *
 * Description    Tell the controller to allow all devices
 *
 * Parameters
 *
 *******************************************************************************/
void bta_dm_set_event_filter_connection_setup_all_devices() {
  // Autoplumbed
  bluetooth::shim::BTM_SetEventFilterConnectionSetupAllDevices();
}

/*******************************************************************************
 *
 * Function        BTA_DmAllowWakeByHid
 *
 * Description     Allow the device to be woken by HID devices
 *
 * Parameters      std::vector of Classic Address and LE (Address, Address Type)
 *
 *******************************************************************************/
void bta_dm_allow_wake_by_hid(std::vector<RawAddress> classic_hid_devices,
                              std::vector<std::pair<RawAddress, uint8_t>> le_hid_devices) {
  // If there are any entries in the classic hid list, we should also make
  // the adapter connectable for classic.
  if (classic_hid_devices.size() > 0) {
    if (BTM_SetConnectability(BTM_CONNECTABLE) != tBTM_STATUS::BTM_SUCCESS) {
      log::warn("Unable to enable classic BR/EDR connectability");
    }
  }

  bluetooth::shim::BTM_AllowWakeByHid(std::move(classic_hid_devices), std::move(le_hid_devices));
}

/*******************************************************************************
 *
 * Function        BTA_DmRestoreFilterAcceptList
 *
 * Description    Floss: Restore the state of the for the filter accept list
 *
 * Parameters
 *
 *******************************************************************************/
void bta_dm_restore_filter_accept_list(std::vector<std::pair<RawAddress, uint8_t>> le_devices) {
  // Autoplumbed
  bluetooth::shim::BTM_RestoreFilterAcceptList(le_devices);
}

/*******************************************************************************
 *
 * Function       BTA_DmSetDefaultEventMaskExcept
 *
 * Description    Floss: Set the default event mask for Classic and LE except
 *                the given values (they will be disabled in the final set
 *                mask).
 *
 * Parameters     Bits set for event mask and le event mask that should be
 *                disabled in the final value.
 *
 *******************************************************************************/
void bta_dm_set_default_event_mask_except(uint64_t mask, uint64_t le_mask) {
  // Autoplumbed
  bluetooth::shim::BTM_SetDefaultEventMaskExcept(mask, le_mask);
}

/*******************************************************************************
 *
 * Function        BTA_DmSetEventFilterInquiryResultAllDevices
 *
 * Description    Floss: Set the event filter to inquiry result device all
 *
 * Parameters
 *
 *******************************************************************************/
void bta_dm_set_event_filter_inquiry_result_all_devices() {
  // Autoplumbed
  bluetooth::shim::BTM_SetEventFilterInquiryResultAllDevices();
}

/*******************************************************************************
 *
 * Function         bta_dm_set_suspend_state
 *
 * Description      Set the suspend state
 *
 * Parameters       whether we're suspending or not
 *
 *******************************************************************************/
void bta_dm_set_suspend_state(bool suspend) {
  // Autoplumbed
  bluetooth::shim::BTM_SetSuspendState(suspend);
}

/*******************************************************************************
 *
 * Function         bta_dm_ble_reset_id
 *
 * Description      Reset the local adapter BLE keys.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_dm_ble_reset_id(void) {
  log::verbose("bta_dm_ble_reset_id in bta_dm_act");
  bluetooth::shim::BTM_BleResetId();
}

/*******************************************************************************
 *
 * Function         bta_dm_ctrl_features_rd_cmpl_cback
 *
 * Description      callback to handle controller feature read complete
 *
 * Parameters:
 *
 ******************************************************************************/
static void bta_dm_ctrl_features_rd_cmpl_cback(tHCI_STATUS result) {
  log::verbose("status = {}", result);
  if (result == HCI_SUCCESS) {
    if (bta_dm_acl_cb.p_acl_cback) {
      bta_dm_acl_cb.p_acl_cback(BTA_DM_LE_FEATURES_READ, NULL);
    }
  } else {
    log::error("Ctrl BLE feature read failed: status :{}", result);
  }
}

namespace bluetooth {
namespace legacy {
namespace testing {
BtaDmLink* allocate_link_for(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  return ::allocate_link_for(bd_addr, transport);
}

void bta_dm_acl_up(const AclLinkSpec& link_spec, uint16_t acl_handle, bool locally_initiated) {
  ::bta_dm_acl_up(link_spec, acl_handle, locally_initiated);
}
void bta_dm_acl_down(const AclLinkSpec& link_spec) { ::bta_dm_acl_down(link_spec); }
void bta_dm_init_cb() { ::bta_dm_init_cb(); }
void bta_dm_deinit_cb() { ::bta_dm_deinit_cb(); }

}  // namespace testing
}  // namespace legacy
}  // namespace bluetooth
