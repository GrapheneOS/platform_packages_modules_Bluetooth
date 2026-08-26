/******************************************************************************
 *
 *  Copyright 2018 The Android Open Source Project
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

#include "connection_manager.h"

#include <base/functional/bind.h>
#include <base/functional/callback.h>
#include <base/location.h>
#include <bluetooth/log.h>
#include <bluetooth/metrics/bluetooth_event.h>
#include <bluetooth/metrics/os_metrics.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/address.h>
#include <com_android_bluetooth_flags.h>

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>

#include "gd/hci/acl_manager/acl_manager_le.h"
#include "gd/hci/controller.h"
#include "main/shim/entry.h"
#include "main/shim/helpers.h"
#include "main/shim/le_scanning_manager.h"
#include "osi/include/alarm.h"
#include "stack/btm/btm_dev.h"
#include "stack/include/advertise_data_parser.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_log_history.h"
#include "stack/include/main_thread.h"

constexpr uint32_t kCreateConnectionTimeoutMs = 30 * 1000;

using namespace bluetooth;

constexpr char kBtmLogTagACL[] = "ACL";
constexpr char kBtmLogTagTA[] = "TA";

struct closure_data {
  base::OnceClosure user_task;
};

extern std::string get_client_name(uint8_t app_id);

static void alarm_closure_cb(void* p) {
  closure_data* data = (closure_data*)p;
  std::move(data->user_task).Run();
  delete data;
}

// Periodic alarms are not supported, because we clean up data in callback
static void alarm_set_closure(alarm_t* alarm, uint64_t interval_ms, base::OnceClosure user_task) {
  closure_data* data = new closure_data;
  data->user_task = std::move(user_task);
  alarm_set_on_mloop(alarm, interval_ms, alarm_closure_cb, data);
}

using unique_alarm_ptr = std::unique_ptr<alarm_t, decltype(&alarm_free)>;

namespace {
static void ACL_AcceptLeConnectionFrom(
        const tBLE_BD_ADDR& legacy_address_with_type, bool is_direct, bool prefer_relax_mode,
        int8_t path_loss_threshold = BTM_BLE_PATH_LOSS_THRESHOLD_NO_FILTERING,
        int8_t rssi_threshold = BTM_BLE_RSSI_THRESHOLD_NO_FILTERING) {
  BTM_LogHistory(kBtmLogTagACL, legacy_address_with_type, "Allow connection from", "Le");
  bluetooth::shim::GetAclManagerLe()->CreateLeConnection(
          bluetooth::ToAddressWithTypeFromLegacy(legacy_address_with_type), is_direct,
          prefer_relax_mode, path_loss_threshold, rssi_threshold);
}

static void ACL_IgnoreLeConnectionFrom(const tBLE_BD_ADDR& legacy_address_with_type) {
  BTM_LogHistory(kBtmLogTagACL, legacy_address_with_type, "Ignore connection from", "Le");
  bluetooth::shim::GetAclManagerLe()->CancelLeConnect(
          bluetooth::ToAddressWithTypeFromLegacy(legacy_address_with_type));
}

static void ACL_CancelDirectConnect(const tBLE_BD_ADDR& legacy_address_with_type) {
  BTM_LogHistory(kBtmLogTagACL, legacy_address_with_type, "Ignore connection from", "Le");
  bluetooth::shim::GetAclManagerLe()->CancelDirectConnect(
          bluetooth::ToAddressWithTypeFromLegacy(legacy_address_with_type));
}
}  // namespace

namespace connection_manager {

struct tAPPS_CONNECTING {
  // ids of clients doing background connection to given device with their thresholds
  std::map<tAPP_ID, ProximityThresholds> doing_bg_conn;
  std::set<tAPP_ID> doing_targeted_announcements_conn;
  bool is_in_accept_list;
  ProximityThresholds active_proximity_thresholds = ProximityThresholds::NoFiltering();

  // Apps trying to do direct connection.
  std::map<tAPP_ID, unique_alarm_ptr> doing_direct_conn;
};

static ProximityThresholds resolve_proximity_thresholds(const tAPPS_CONNECTING& entry) {
  if (entry.doing_bg_conn.empty()) {
    return ProximityThresholds::NoFiltering();
  }

  auto it = entry.doing_bg_conn.begin();
  int8_t resolved_pathloss = it->second.pathloss;
  int8_t resolved_rssi = it->second.rssi;

  for (++it; it != entry.doing_bg_conn.end(); ++it) {
    const auto& thresholds = it->second;

    // Resolve pathloss: we want the MAXIMUM (least restrictive) threshold.
    // Since NO_FILTERING is 127 (max int8_t value), std::max automatically yields 127 if any client
    // has NO_FILTERING.
    resolved_pathloss = std::max(resolved_pathloss, thresholds.pathloss);

    // Resolve rssi: we want the MINIMUM (most permissive/least restrictive) threshold.
    // If any client has "no filtering" (127), then resolved must be "no filtering" (127).
    if (thresholds.rssi == BTM_BLE_RSSI_THRESHOLD_NO_FILTERING ||
        resolved_rssi == BTM_BLE_RSSI_THRESHOLD_NO_FILTERING) {
      resolved_rssi = BTM_BLE_RSSI_THRESHOLD_NO_FILTERING;
    } else {
      resolved_rssi = std::min(resolved_rssi, thresholds.rssi);
    }
  }

  return {resolved_pathloss, resolved_rssi};
}

namespace {
// Maps address to apps trying to connect to it
std::map<RawAddress, tAPPS_CONNECTING> bgconn_dev;  // Guarded by bgconn_dev_mutex
std::recursive_mutex bgconn_dev_mutex;

static void sync_proximity_thresholds_locked(const RawAddress& address, tAPPS_CONNECTING& entry) {
  if (!com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl()) {
    return;
  }

  ProximityThresholds target_thresholds = entry.doing_bg_conn.empty()
                                                  ? ProximityThresholds::NoFiltering()
                                                  : resolve_proximity_thresholds(entry);

  if (entry.active_proximity_thresholds != target_thresholds) {
    if (!entry.doing_direct_conn.empty()) {
      log::debug("deferring proximity threshold update for {} due to ongoing direct connect",
                 address);
    } else {
      log::debug("updating proximity thresholds for {}: pathloss={}, rssi={}", address,
                 static_cast<int>(target_thresholds.pathloss),
                 static_cast<int>(target_thresholds.rssi));
      ACL_AcceptLeConnectionFrom(BTM_Sec_GetAddressWithType(address), false, false,
                                 target_thresholds.pathloss, target_thresholds.rssi);
      entry.active_proximity_thresholds = target_thresholds;
    }
  }
}

int num_of_targeted_announcements_users(void) {
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  return std::count_if(bgconn_dev.begin(), bgconn_dev.end(), [](const auto& pair) {
    return !pair.second.is_in_accept_list && !pair.second.doing_targeted_announcements_conn.empty();
  });
}

bool is_anyone_interested_to_use_accept_list(
        const std::map<RawAddress, tAPPS_CONNECTING>::iterator it) {
  if (!it->second.doing_targeted_announcements_conn.empty()) {
    return !it->second.doing_direct_conn.empty();
  }
  return !it->second.doing_bg_conn.empty() || !it->second.doing_direct_conn.empty();
}

bool is_anyone_connecting(const std::map<RawAddress, tAPPS_CONNECTING>::iterator it) {
  return !it->second.doing_bg_conn.empty() || !it->second.doing_direct_conn.empty() ||
         !it->second.doing_targeted_announcements_conn.empty();
}

static bool accept_list_is_full() {
  uint8_t accept_list_size = shim::GetController()->GetLeFilterAcceptListSize();

  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);

  int num_entries = 0;
  for (const auto& entry : bgconn_dev) {
    if (entry.second.is_in_accept_list) {
      num_entries++;
    }
  }

  if (num_entries >= accept_list_size) {
    return true;
  }

  return false;
}

}  // namespace

/** Return all apps interested in device, or empty set if not found. */
std::set<tAPP_ID> get_apps_connecting_to(const RawAddress& address) {
  log::debug("address={}", address);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    return std::set<tAPP_ID>();
  }

  std::set<tAPP_ID> result;
  for (const auto& entry : it->second.doing_bg_conn) {
    result.insert(entry.first);
  }
  result.insert(it->second.doing_targeted_announcements_conn.begin(),
                it->second.doing_targeted_announcements_conn.end());

  for (const auto& entry : it->second.doing_direct_conn) {
    result.insert(entry.first);
  }
  return result;
}

static bool IsTargetedAnnouncement(const uint8_t* p_eir, uint16_t eir_len) {
  if (p_eir == nullptr) {
    return false;
  }

  if (com_android_bluetooth_flags_improve_advertise_data_parser_api()) {
    std::span<const uint8_t> ad(p_eir, eir_len);
    bool found = false;
    AdvertiseDataParser::ForEachField(ad, BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE,
                                      [&found](std::span<const uint8_t> fieldData) -> bool {
                                        if (fieldData.size() < 3) {
                                          return true;  // Continue
                                        }
                                        uint16_t uuid = fieldData[0] | (fieldData[1] << 8);
                                        log::debug("Found UUID 0x{:04x}", uuid);

                                        if (uuid != 0x184E && uuid != 0x1853) {
                                          return true;  // Continue
                                        }

                                        uint8_t announcement_type = fieldData[2];
                                        log::debug("Found announcement_type 0x{:02x}",
                                                   announcement_type);
                                        if (announcement_type == 0x01) {
                                          found = true;
                                          return false;  // Break
                                        }
                                        return true;  // Continue
                                      });
    return found;
  } else {
    const uint8_t* p_service_data = nullptr;
    uint8_t service_data_len = 0;
    size_t position = 0;

    while ((p_service_data = AdvertiseDataParser::GetFieldByType(p_eir, eir_len,
                                                                 BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE,
                                                                 &service_data_len, &position))) {
      uint16_t uuid;
      uint8_t announcement_type;
      const uint8_t* p_tmp = p_service_data;

      if (service_data_len < 3) {
        continue;
      }

      STREAM_TO_UINT16(uuid, p_tmp);
      log::debug("Found UUID 0x{:04x}", uuid);

      if (uuid != 0x184E && uuid != 0x1853) {
        continue;
      }

      STREAM_TO_UINT8(announcement_type, p_tmp);
      log::debug("Found announcement_type 0x{:02x}", announcement_type);
      if (announcement_type == 0x01) {
        return true;
      }
    }
    return false;
  }
}

static void schedule_direct_connect_add(uint8_t app_id, const RawAddress& address);

static void target_announcement_observe_results_cb(tBTM_INQ_RESULTS* p_inq, const uint8_t* p_eir,
                                                   uint16_t eir_len) {
  auto addr = p_inq->remote_bd_addr;
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(addr);
  if (it == bgconn_dev.end() || it->second.doing_targeted_announcements_conn.empty()) {
    return;
  }

  if (!IsTargetedAnnouncement(p_eir, eir_len)) {
    log::debug("Not a targeted announcement for device {}", addr);
    return;
  }

  log::info("Found targeted announcement for device {}", addr);

  if (it->second.is_in_accept_list) {
    log::info("Device {} is already connecting", addr);
    return;
  }

  if (get_btm_client_interface().peer.BTM_GetHCIConnHandle(addr, BT_TRANSPORT_LE) != 0xFFFF) {
    log::debug("Device {} already connected", addr);
    return;
  }

  BTM_LogHistory(kBtmLogTagTA, addr, "Found TA from");

  /* Take fist app_id and use it for direct_connect */
  auto app_id = *(it->second.doing_targeted_announcements_conn.begin());

  /* If scan is ongoing lets stop it */
  do_in_main_thread(base::BindOnce(schedule_direct_connect_add, app_id, addr));
}

static void target_announcements_filtering_set(bool enable) {
  log::debug("enable {}", enable);
  BTM_LogHistory(kBtmLogTagTA, RawAddress::kEmpty, (enable ? "Start filtering" : "Stop filtering"));

  /* Safe to call as if there is no support for filtering, this call will be
   * ignored. */
  bluetooth::shim::set_target_announcements_filter(enable);
  BTM_BleTargetAnnouncementObserve(enable, target_announcement_observe_results_cb);
}

/** Add a device to the background connection list for targeted announcements.
 * Returns
 *   true if device added to the list, or already in list,
 *   false otherwise
 */
bool background_connect_targeted_announcement_add(tAPP_ID app_id, const RawAddress& address) {
  log::info("app_id={}, address={}", static_cast<int>(app_id), address);

  bool disable_accept_list = false;
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it != bgconn_dev.end()) {
    // check if filtering already enabled
    if (it->second.doing_targeted_announcements_conn.count(app_id)) {
      log::info("app_id={}, already doing targeted announcement filtering to address={}",
                static_cast<int>(app_id), address);
      return true;
    }

    bool targeted_filtering_enabled = !it->second.doing_targeted_announcements_conn.empty();

    // Check if connecting
    if (!it->second.doing_direct_conn.empty()) {
      log::info("app_id={}, address={}, already in direct connection", static_cast<int>(app_id),
                address);

    } else if (!targeted_filtering_enabled && !it->second.doing_bg_conn.empty()) {
      // device is already in the acceptlist so we would have to remove it
      log::info("already doing background connection to address={}. Need to disable it.", address);
      disable_accept_list = true;
    }
  }

  if (disable_accept_list) {
    ACL_IgnoreLeConnectionFrom(BTM_Sec_GetAddressWithType(address));
    bgconn_dev[address].is_in_accept_list = false;
  }

  bgconn_dev[address].doing_targeted_announcements_conn.insert(app_id);
  if (bgconn_dev[address].doing_targeted_announcements_conn.size() == 1) {
    BTM_LogHistory(kBtmLogTagTA, address, "Allow connection from");
  }

  if (num_of_targeted_announcements_users() == 1) {
    target_announcements_filtering_set(true);
  }

  return true;
}

/** Add a device from the background connection list.  Returns true if device
 * added to the list, or already in list, false otherwise */
// TODO(b/519732669): Delete this legacy function when the flag is removed.
static bool background_connect_add_legacy(uint8_t app_id, const RawAddress& address) {
  log::debug("app_id={}, address={}", static_cast<int>(app_id), address);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  bool in_acceptlist = false;
  bool bg_connection_active = false;
  bool is_targeted_announcement_enabled = false;
  if (it != bgconn_dev.end()) {
    // device already in the acceptlist, just add interested app to the list
    if (it->second.doing_bg_conn.count(app_id)) {
      // if the device is not in the accept list, retry
      if (it->second.is_in_accept_list) {
        log::info(
                "app_id={}, address={}, app already doing background connection to device already "
                "in accept list",
                static_cast<int>(app_id), address);
        return true;
      }
    }

    // Already in acceptlist ?
    if (!it->second.doing_bg_conn.empty() && it->second.is_in_accept_list) {
      log::info("app_id={}, address={}, device already doing background connection",
                static_cast<int>(app_id), address);
      bg_connection_active = true;
    } else {
      is_targeted_announcement_enabled = !it->second.doing_targeted_announcements_conn.empty();
    }
    in_acceptlist = it->second.is_in_accept_list;
  }

  if (!bg_connection_active) {
    // the device is not in the acceptlist
    if (is_targeted_announcement_enabled) {
      log::info("app_id={}, address={}, targeted announcement enabled, do not add to accept list",
                static_cast<int>(app_id), address);
    } else {
      if (!in_acceptlist && accept_list_is_full()) {
        log::warn("accept list is full ({}), can't add {}",
                  shim::GetController()->GetLeFilterAcceptListSize(), address);
        return false;
      }

      log::info("app_id={}, address={}, adding to accept list", static_cast<int>(app_id), address);
      ACL_AcceptLeConnectionFrom(BTM_Sec_GetAddressWithType(address), false, false);

      bgconn_dev[address].is_in_accept_list = true;
    }
  }

  // create entry for address, and insert app_id.
  // new tAPPS_CONNECTING will be default constructed if not exist
  bgconn_dev[address].doing_bg_conn[app_id] = ProximityThresholds::NoFiltering();
  return true;
}

// TODO(b/519732669): Remove the flag check and legacy forwarding when the flag is removed.
bool background_connect_add(uint8_t app_id, const RawAddress& address, int8_t path_loss_threshold,
                            int8_t rssi_threshold) {
  if (!com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl()) {
    return background_connect_add_legacy(app_id, address);
  }
  log::debug("app_id={}, address={}, pathloss={}, rssi={} (with thresholds)",
             static_cast<int>(app_id), address, static_cast<int>(path_loss_threshold),
             static_cast<int>(rssi_threshold));
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  bool in_acceptlist = false;
  bool bg_connection_active = false;
  bool is_targeted_announcement_enabled = false;
  if (it != bgconn_dev.end()) {
    if (it->second.doing_bg_conn.contains(app_id)) {
      auto old_proximity_thresholds = it->second.doing_bg_conn[app_id];
      ProximityThresholds new_proximity_thresholds{path_loss_threshold, rssi_threshold};
      if (old_proximity_thresholds == new_proximity_thresholds && it->second.is_in_accept_list) {
        log::info(
                "app_id={}, address={}, app already doing background connection with same "
                "thresholds",
                static_cast<int>(app_id), address);
        return true;
      }
    }

    if (!it->second.doing_bg_conn.empty() && it->second.is_in_accept_list) {
      bg_connection_active = true;
    } else {
      is_targeted_announcement_enabled = !it->second.doing_targeted_announcements_conn.empty();
    }
    in_acceptlist = it->second.is_in_accept_list;
  } else {
    it = bgconn_dev.insert({address, tAPPS_CONNECTING()}).first;
  }

  it->second.doing_bg_conn[app_id] = {path_loss_threshold, rssi_threshold};
  auto resolved_proximity_thresholds = resolve_proximity_thresholds(it->second);

  if (!bg_connection_active) {
    if (is_targeted_announcement_enabled) {
      log::info("app_id={}, address={}, targeted announcement enabled, do not add to accept list",
                static_cast<int>(app_id), address);
    } else {
      if (!in_acceptlist && accept_list_is_full()) {
        log::warn("accept list is full ({}), can't add {}",
                  shim::GetController()->GetLeFilterAcceptListSize(), address);
        it->second.doing_bg_conn.erase(app_id);
        if (it->second.doing_bg_conn.empty() &&
            it->second.doing_targeted_announcements_conn.empty() &&
            it->second.doing_direct_conn.empty()) {
          bgconn_dev.erase(it);
        }
        return false;
      }

      log::info("app_id={}, address={}, adding to accept list with pathloss={}, rssi={}",
                static_cast<int>(app_id), address,
                static_cast<int>(resolved_proximity_thresholds.pathloss),
                static_cast<int>(resolved_proximity_thresholds.rssi));
      ACL_AcceptLeConnectionFrom(BTM_Sec_GetAddressWithType(address), false, false,
                                 resolved_proximity_thresholds.pathloss,
                                 resolved_proximity_thresholds.rssi);

      it->second.is_in_accept_list = true;
      it->second.active_proximity_thresholds = resolved_proximity_thresholds;
    }
  } else {
    sync_proximity_thresholds_locked(address, it->second);
  }
  return true;
}

/** Removes all registrations for connection for given device.
 * Returns true if anything was removed, false otherwise */
bool remove_unconditional(const RawAddress& address) {
  log::debug("address={}", address);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  int count = bgconn_dev.erase(address);
  if (count == 0) {
    log::info("address {} is not found", address);
  }

  ACL_IgnoreLeConnectionFrom(BTM_Sec_GetAddressWithType(address));
  return count > 0;
}

/** Marks the specified address as removed from the Accept List, enabling reconnection */
void on_removed_from_accept_list(const RawAddress& address) {
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    log::warn("address {} is not found", address);
    return;
  }
  it->second.is_in_accept_list = false;
}

/** Remove device from the background connection device list or listening to
 * advertising list.  Returns true if device was on the list and was
 * successfully removed */
/// TODO(b/519732669): Delete this legacy function when the flag is removed.
static bool background_connect_remove_legacy(uint8_t app_id, const RawAddress& address) {
  log::debug("app_id={}, address={}", static_cast<int>(app_id), address);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    log::warn("address {} is not found", address);
    return false;
  }

  bool accept_list_enabled = it->second.is_in_accept_list;
  auto num_of_targeted_announcements_before_remove =
          it->second.doing_targeted_announcements_conn.size();

  bool removed_from_bg_conn = (it->second.doing_bg_conn.erase(app_id) > 0);
  bool removed_from_ta = (it->second.doing_targeted_announcements_conn.erase(app_id) > 0);
  if (!removed_from_bg_conn && !removed_from_ta) {
    log::warn("Failed to remove background connection app {} for address {}",
              static_cast<int>(app_id), address);
    return false;
  }

  if (removed_from_ta && it->second.doing_targeted_announcements_conn.size() == 0) {
    BTM_LogHistory(kBtmLogTagTA, address, "Ignore connection from");
  }

  log::debug(
          "num_of_targeted_announcements_before_remove : {}, num_of_targeted_announcements_users : "
          "{}",
          num_of_targeted_announcements_before_remove, num_of_targeted_announcements_users());
  if ((num_of_targeted_announcements_before_remove > 0) &&
      num_of_targeted_announcements_users() == 0) {
    target_announcements_filtering_set(false);
  }

  if (is_anyone_connecting(it)) {
    log::debug("some app is still connecting, app_id={}, address={}", static_cast<int>(app_id),
               address);
    /* Check which method should be used now.*/
    if (!accept_list_enabled) {
      /* Accept list was not used */
      if (!it->second.doing_targeted_announcements_conn.empty()) {
        /* Keep using filtering */
        log::debug("Keep using target announcement filtering");
      } else if (!it->second.doing_bg_conn.empty()) {
        ACL_AcceptLeConnectionFrom(BTM_Sec_GetAddressWithType(address), false, false);
        bgconn_dev[address].is_in_accept_list = true;
      }
    }
    return true;
  }

  bgconn_dev.erase(it);

  // no more apps interested - remove from accept list and delete record
  if (accept_list_enabled) {
    ACL_IgnoreLeConnectionFrom(BTM_Sec_GetAddressWithType(address));
    return true;
  }

  return true;
}

// TODO(b/519732669): Remove the flag check and legacy forwarding when the flag is removed.
bool background_connect_remove(uint8_t app_id, const RawAddress& address) {
  if (!com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl()) {
    return background_connect_remove_legacy(app_id, address);
  }
  log::debug("app_id={}, address={} (with thresholds)", static_cast<int>(app_id), address);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    log::warn("address {} is not found", address);
    return false;
  }

  bool accept_list_enabled = it->second.is_in_accept_list;
  auto num_of_targeted_announcements_before_remove =
          it->second.doing_targeted_announcements_conn.size();

  bool removed_from_bg_conn = (it->second.doing_bg_conn.erase(app_id) > 0);
  bool removed_from_ta = (it->second.doing_targeted_announcements_conn.erase(app_id) > 0);
  if (!removed_from_bg_conn && !removed_from_ta) {
    log::warn("Failed to remove background connection app {} for address {}",
              static_cast<int>(app_id), address);
    return false;
  }

  if (removed_from_ta && it->second.doing_targeted_announcements_conn.size() == 0) {
    BTM_LogHistory(kBtmLogTagTA, address, "Ignore connection from");
  }

  log::debug(
          "num_of_targeted_announcements_before_remove : {}, num_of_targeted_announcements_users : "
          "{}",
          num_of_targeted_announcements_before_remove, num_of_targeted_announcements_users());
  if ((num_of_targeted_announcements_before_remove > 0) &&
      num_of_targeted_announcements_users() == 0) {
    target_announcements_filtering_set(false);
  }

  if (is_anyone_connecting(it)) {
    log::debug("some app is still connecting, app_id={}, address={}", static_cast<int>(app_id),
               address);
    if (!accept_list_enabled) {
      if (!it->second.doing_targeted_announcements_conn.empty()) {
        log::debug("Keep using target announcement filtering");
      } else if (!it->second.doing_bg_conn.empty()) {
        auto resolved_proximity_thresholds = resolve_proximity_thresholds(it->second);
        ACL_AcceptLeConnectionFrom(BTM_Sec_GetAddressWithType(address), false, false,
                                   resolved_proximity_thresholds.pathloss,
                                   resolved_proximity_thresholds.rssi);
        it->second.is_in_accept_list = true;
        it->second.active_proximity_thresholds = resolved_proximity_thresholds;
      }
    } else {
      sync_proximity_thresholds_locked(address, it->second);
    }
    return true;
  }

  bgconn_dev.erase(it);

  // no more apps interested - remove from accept list and delete record
  if (accept_list_enabled) {
    ACL_IgnoreLeConnectionFrom(BTM_Sec_GetAddressWithType(address));
    return true;
  }

  return true;
}

bool is_background_connection(const RawAddress& address) {
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    return false;
  }
  return it->second.is_in_accept_list;
}

bool is_direct_connection(const RawAddress& address) {
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    return false;
  }
  return !it->second.doing_direct_conn.empty();
}

/** deregister all related background connection device. */
void on_app_deregistered(uint8_t app_id) {
  log::debug("app_id={}", static_cast<int>(app_id));
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.begin();
  auto end = bgconn_dev.end();
  /* update the BG conn device list */
  while (it != end) {
    bool removed_bg = (it->second.doing_bg_conn.erase(app_id) > 0);
    bool removed_direct = (it->second.doing_direct_conn.erase(app_id) > 0);

    it->second.doing_direct_conn.erase(app_id);

    if (is_anyone_connecting(it)) {
      if (removed_bg || removed_direct) {
        sync_proximity_thresholds_locked(it->first, it->second);
      }
      it++;
      continue;
    }

    ACL_IgnoreLeConnectionFrom(BTM_Sec_GetAddressWithType(it->first));
    it = bgconn_dev.erase(it);
  }
}

static void remove_all_clients_with_pending_connections(const RawAddress& address,
                                                        bool connection_timeout = false) {
  log::debug("address={}", address);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  while (it != bgconn_dev.end() && !it->second.doing_direct_conn.empty()) {
    uint8_t app_id = it->second.doing_direct_conn.begin()->first;
    direct_connect_remove(app_id, address, connection_timeout);
    it = bgconn_dev.find(address);
  }
}

void on_connection_complete(const RawAddress& address) {
  log::info("Le connection completed to device:{}", address);

  remove_all_clients_with_pending_connections(address);
}

void on_connection_maybe(const RawAddress& address) {
  /* We received signal that connection is established, so stop the direct connect timer.
   *
   * Later we would check connection establishment success/failure by either configuring it or
   * receiving data through it, before sending callbacks that it's ready */

  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    return;
  }

  for (auto& [key, value] : it->second.doing_direct_conn) {
    value.reset();
  }
}

void on_connection_failed(const RawAddress& address) {
  log::info("Connection failed {}", address);
  on_connection_timed_out(0x00, address);

  if (com_android_bluetooth_flags_move_conn_mgr_callbacks()) {
    remove_all_clients_with_pending_connections(address);
  }
}

/** Reset bg device list. If called after controller reset, set |after_reset|
 * to true, as there is no need to wipe controller acceptlist in this case. */
void reset(bool after_reset) {
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  bgconn_dev.clear();
  if (!after_reset) {
    target_announcements_filtering_set(false);
    bluetooth::shim::GetAclManagerLe()->ClearFilterAcceptList();
  }
}

static void wl_direct_connect_timeout_cb(uint8_t app_id, const RawAddress& address) {
  log::debug("app_id={}, address={}", static_cast<int>(app_id), address);
  /* Clear internal direct connect state and make sure device is back on accept
   * list if needed */
  if (com_android_bluetooth_flags_move_conn_mgr_callbacks()) {
    remove_all_clients_with_pending_connections(address, true /* connection_timeout */);
  } else {
    direct_connect_remove(app_id, address, true /* connection_timeout */);
  }

  // Notify others about timeout
  on_connection_timed_out(app_id, address);

  // Temporary mapping the error code to PAGE_TIMEOUT
  bluetooth::metrics::LogLeAclCompletionEvent(address, bluetooth::hci::ErrorCode::PAGE_TIMEOUT,
                                              true /* is locally initiated */);
}

static void find_in_device_record(const RawAddress& bd_addr, tBLE_BD_ADDR* address_with_type) {
  const BtmDevice* p_device = btm_find_dev(bd_addr);
  if (p_device == nullptr) {
    return;
  }

  if (p_device->device_type & BT_DEVICE_TYPE_BLE) {
    if (p_device->ble.identity_address_with_type.bda.IsEmpty()) {
      *address_with_type = {.type = p_device->ble.AddressType(), .bda = bd_addr};
      return;
    }
    *address_with_type = p_device->ble.identity_address_with_type;
    return;
  }
  *address_with_type = {.type = BLE_ADDR_PUBLIC, .bda = bd_addr};
  return;
}

bool direct_connect_add(uint8_t app_id, const RawAddress& address, tBLE_ADDR_TYPE addr_type,
                        bool prefer_relax_mode) {
  tBLE_BD_ADDR address_with_type{
          .type = addr_type,
          .bda = address,
  };

  find_in_device_record(address, &address_with_type);

  if (address_with_type.type == BLE_ADDR_ANONYMOUS) {
    log::warn("Can't use anonymous address for connection: {}", address_with_type);
    return false;
  }

  log::debug("app_id=0x{:x}, address={} (initial type: {})", static_cast<int>(app_id),
             address_with_type, AddressTypeText(addr_type));

  bool in_acceptlist = false;
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it != bgconn_dev.end()) {
    const tAPPS_CONNECTING& info = it->second;
    // app already trying to connect to this particular device
    if (info.doing_direct_conn.count(app_id)) {
      log::info("attempt from app_id=0x{:x} to {} already in progress", app_id, address_with_type);
      return true;
    }

    if (!info.doing_direct_conn.empty()) {
      log::info("app_id=0x{:x}: attempt from other app in progress {}", app_id, address_with_type);
      if (com_android_bluetooth_flags_cancel_pending_le_conn_on_socket_close()) {
        // Add it to direct connection queue so that device is not removed from direct connection
        // list until all clients triggers cancel
        uint32_t connection_timeout =
                android::sysprop::bluetooth::Core::getLeDirectConnectionTimeout().value_or(
                        kCreateConnectionTimeoutMs);
        alarm_t* timeout = alarm_new("direct_connect_tout_30s");
        alarm_set_closure(timeout, connection_timeout,
                          base::BindOnce(&wl_direct_connect_timeout_cb, app_id, address));
        bgconn_dev[address].doing_direct_conn.emplace(app_id,
                                                      unique_alarm_ptr(timeout, &alarm_free));
      }
      return true;
    }

    // are we already in the acceptlist ?
    if (info.is_in_accept_list) {
      log::warn("background connect attempt already in progress app_id=0x{:x} {}", app_id,
                address_with_type);
      in_acceptlist = true;
    }
  }

  if (!in_acceptlist) {
    if (accept_list_is_full()) {
      log::warn("accept list is full ({}), can't add {}",
                shim::GetController()->GetLeFilterAcceptListSize(), address_with_type);
      return false;
    }

    ACL_AcceptLeConnectionFrom(address_with_type, true /* is_direct */, prefer_relax_mode);
    bgconn_dev[address].is_in_accept_list = true;
  } else {
    // if already in accept list, we should just bump parameters up for direct
    // connection. There is no API for that yet, so use API that's adding to accept list.
    ACL_AcceptLeConnectionFrom(address_with_type, true /* is_direct */, prefer_relax_mode);
  }

  // Setup a timer
  uint32_t connection_timeout =
          android::sysprop::bluetooth::Core::getLeDirectConnectionTimeout().value_or(
                  kCreateConnectionTimeoutMs);
  alarm_t* timeout = alarm_new("direct_connect_tout_30s");
  alarm_set_closure(timeout, connection_timeout,
                    base::BindOnce(&wl_direct_connect_timeout_cb, app_id, address));

  bgconn_dev[address].doing_direct_conn.emplace(app_id, unique_alarm_ptr(timeout, &alarm_free));
  return true;
}

static void schedule_direct_connect_add(uint8_t app_id, const RawAddress& address) {
  direct_connect_add(app_id, address, false);
}

bool direct_connect_remove(uint8_t app_id, const RawAddress& address, bool connection_timeout) {
  log::debug("app_id={}, address={}, connection_timeout={}", static_cast<int>(app_id), address,
             connection_timeout);
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  auto it = bgconn_dev.find(address);
  if (it == bgconn_dev.end()) {
    log::warn("unable to find entry to remove: {}", address);
    return false;
  }

  auto app_it = it->second.doing_direct_conn.find(app_id);
  if (app_it == it->second.doing_direct_conn.end()) {
    log::warn("unable to find direct connection to remove: {}", address);
    return false;
  }

  /* Let see if the device was connected due to Target Announcements.*/
  bool is_targeted_announcement_enabled = !it->second.doing_targeted_announcements_conn.empty();

  // this will free the alarm
  it->second.doing_direct_conn.erase(app_it);

  if (com_android_bluetooth_flags_cancel_pending_le_conn_on_socket_close() &&
      !it->second.doing_direct_conn.empty()) {
    log::verbose("some app is still interested in direct connection ");
    return true;
  }

  if (is_anyone_interested_to_use_accept_list(it)) {
    log::debug("There is somebody interested in accept list for {}", address);
    if (connection_timeout) {
      /* Cancel direct connect. Any pending background connect will be preserved. */
      ACL_CancelDirectConnect(BTM_Sec_GetAddressWithType(address));
    }

    sync_proximity_thresholds_locked(address, it->second);
    return true;
  }

  log::debug("Nobody interested to use accept list for {}", address);

  // no more apps interested - remove from acceptlist
  ACL_IgnoreLeConnectionFrom(BTM_Sec_GetAddressWithType(address));

  if (!is_targeted_announcement_enabled) {
    bgconn_dev.erase(it);
  } else {
    it->second.is_in_accept_list = false;
  }

  return true;
}

void dump(int fd) {
  dprintf(fd, "\nconnection_manager state:\n");
  std::lock_guard<std::recursive_mutex> lock(bgconn_dev_mutex);
  if (bgconn_dev.empty()) {
    dprintf(fd, "    no Low Energy connection attempts\n");
    return;
  }

  dprintf(fd, "\tdevices attempting connection: %d", (int)bgconn_dev.size());
  for (const auto& entry : bgconn_dev) {
    // TODO: confirm whether we need to replace this
    dprintf(fd, "\n\t * %s:\t\tin_accept_list: %s\t cap_targeted_announcements: %s",
            entry.first.ToRedactedStringForLogging().c_str(),
            entry.second.is_in_accept_list ? "true" : "false",
            entry.second.doing_targeted_announcements_conn.empty() ? "false" : "true");

    if (!entry.second.doing_direct_conn.empty()) {
      dprintf(fd, "\n\t\tapps doing direct connect: ");
      for (const auto& id : entry.second.doing_direct_conn) {
        dprintf(fd, "%s (%d), ", get_client_name(id.first).c_str(), id.first);
      }
    }

    if (!entry.second.doing_bg_conn.empty()) {
      dprintf(fd, "\n\t\tapps doing background connect: ");
      for (const auto& id : entry.second.doing_bg_conn) {
        if (id.second.IsFiltering()) {
          dprintf(fd, "%s (%d): pathloss=%d, rssi=%d, ", get_client_name(id.first).c_str(),
                  id.first, static_cast<int>(id.second.pathloss), static_cast<int>(id.second.rssi));
        } else {
          dprintf(fd, "%s (%d), ", get_client_name(id.first).c_str(), id.first);
        }
      }
      if (entry.second.active_proximity_thresholds.IsFiltering()) {
        dprintf(fd, "\n\t\tactive thresholds: pathloss=%d, rssi=%d",
                static_cast<int>(entry.second.active_proximity_thresholds.pathloss),
                static_cast<int>(entry.second.active_proximity_thresholds.rssi));
      }
    }
  }
  dprintf(fd, "\n");
}

}  // namespace connection_manager
