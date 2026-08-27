/******************************************************************************
 *
 *  Copyright (C) 2016-2017 The Linux Foundation
 *  Copyright 2009-2012 Broadcom Corporation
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

/*******************************************************************************
 *
 *  Filename:      btif_dm.c
 *
 *  Description:   Contains Device Management (DM) related functionality
 *
 *
 ******************************************************************************/

#define LOG_TAG "bt_btif_dm"

#include "btif_dm.h"

#include <base/functional/bind.h>
#include <bluetooth/log.h>
#include <bluetooth/metrics/bluetooth_event.h>
#include <bluetooth/metrics/metric_id_api.h>
#include <bluetooth/metrics/os_metrics.h>
#include <bluetooth/sdk_level.h>
#include <bluetooth/storage/btif_config.h>
#include <bluetooth/storage/config_keys.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/string_helpers.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>
#include <hardware/bluetooth.h>
#include <hardware/bt_csis.h>
#include <hardware/bt_hearing_aid.h>
#include <hardware/bt_le_audio.h>
#include <hardware/bt_vcp_controller.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <mutex>
#include <optional>
#include <span>
#include <utility>

#include "bluetooth/types/bt_transport.h"
#include "bta/dm/bta_dm_device_search.h"
#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_api.h"
#include "bta/include/bta_hh_api.h"
#include "btif/include/stack_manager.h"
#include "btif_api.h"
#include "btif_bqr.h"
#include "btif_iot_config.h"
#include "btif_sdp.h"
#include "btif_storage.h"
#include "btif_util.h"
#include "common/lru_cache.h"
#include "device/include/interop.h"
#include "hci/acl_manager/acl_manager_le.h"
#include "hci/controller.h"
#include "hci/hci_packets.h"
#include "hci/le_rand_callback.h"
#include "internal_include/bt_target.h"
#include "internal_include/stack_config.h"
#include "main/shim/entry.h"
#include "main/shim/helpers.h"
#include "main/shim/le_advertising_manager.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_sec_utils.h"
#include "stack/include/acl_api.h"
#include "stack/include/acl_api_types.h"
#include "stack/include/advertise_data_parser.h"
#include "stack/include/bt_dev_class.h"
#include "stack/include/bt_name.h"
#include "stack/include/bt_types.h"
#include "stack/include/bt_uuid16.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/btm_ble_sec_api_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_log_history.h"
#include "stack/include/btm_sec_api.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/l2cap_interface.h"
#include "stack/include/main_thread.h"
#include "stack/include/rnr_interface.h"
#include "stack/include/smp_api.h"
#include "stack/include/srvc_api.h"  // tDIS_VALUE

#ifdef __ANDROID__
#include <android/sysprop/BluetoothProperties.sysprop.h>
#endif

using bluetooth::Uuid;
using namespace bluetooth;
using namespace std::chrono_literals;

namespace {
constexpr char kBtmLogTag[] = "API";
constexpr char kBtmLogTagCallback[] = "CBACK";
constexpr char kBtmLogTagSdp[] = "SDP";
}  // namespace

/******************************************************************************
 *  Constants & Macros
 *****************************************************************************/

static constinit Uuid UUID_HEARING_AID("FDF0");
static constinit Uuid UUID_VC("1844");
static constinit Uuid UUID_CSIS("1846");
static constinit Uuid UUID_GMCS("1849");
static constinit Uuid UUID_LE_AUDIO("184E");
static constinit Uuid UUID_LE_MIDI("03B80E5A-EDE8-4B33-A751-6CE34EC4C700");
static constinit Uuid UUID_HAS("1854");
static constinit Uuid UUID_BASS("184F");
static constinit Uuid UUID_BATTERY("180F");
static constinit Uuid UUID_A2DP_SINK("110B");
static constinit Uuid UUID_GMAP("1858");

#define BTIF_DM_MAX_SDP_ATTEMPTS_AFTER_PAIRING 2

#ifndef PROPERTY_CLASS_OF_DEVICE
#define PROPERTY_CLASS_OF_DEVICE "bluetooth.device.class_of_device"
#endif

#define NUM_TIMEOUT_RETRIES 5
#define DEFAULT_LOCAL_NAME_MAX 31
#if (DEFAULT_LOCAL_NAME_MAX > BD_NAME_LEN)
#error "default btif local name size exceeds stack supported length"
#endif

#ifndef PROPERTY_BLE_PRIVACY_ENABLED
#define PROPERTY_BLE_PRIVACY_ENABLED "bluetooth.core.gap.le.privacy.enabled"
#endif

#define ENCRYPTED_BREDR 2
#define ENCRYPTED_LE 4

struct btif_dm_pairing_cb_t {
  bt_bond_state_t state;
  RawAddress static_bdaddr;
  RawAddress bd_addr;
  bool auto_accepted;  // Whether pairing is auto accepted or user approved
  uint8_t pin_code_len;
  uint8_t is_ssp;
  uint8_t auth_req;
  BtIoCap io_cap;
  uint8_t autopair_attempts;
  uint8_t timeout_retries;
  uint8_t is_local_initiated;
  // TODO b/474029825: Remove sdp_attempts when doing flag cleanup
  // for com_android_bluetooth_flags_pairing_decoupled
  uint8_t sdp_attempts;
  tBT_TRANSPORT transport;
  bool is_le_nc; /* LE Numeric comparison */
  BtifDmBleKeys ble_keys;
  uint8_t fail_reason;
  bool is_ctkd;
  bool is_le_to_bredr_ctkd;  // This is a temp field, will be merged into is_ctkd later.
  PairingType pairing_type;
  bool is_repairing;

  // TODO b/474029825: Remove ServiceDiscoveryState entirely when doing flag cleanup
  // for com_android_bluetooth_flags_pairing_decoupled
  enum ServiceDiscoveryState { NOT_STARTED, SCHEDULED, FINISHED };

  ServiceDiscoveryState gatt_over_le;
  ServiceDiscoveryState sdp_over_classic;
};

static inline std::string ServiceDiscoveryStateText(
        const btif_dm_pairing_cb_t::ServiceDiscoveryState& state) {
  switch (state) {
    CASE_RETURN_STRING(btif_dm_pairing_cb_t::ServiceDiscoveryState::NOT_STARTED);
    CASE_RETURN_STRING(btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED);
    CASE_RETURN_STRING(btif_dm_pairing_cb_t::ServiceDiscoveryState::FINISHED);
    default:
      RETURN_UNKNOWN_TYPE_STRING(btif_dm_pairing_cb_t::ServiceDiscoveryState, state);
  }
}

namespace std {
template <>
struct formatter<btif_dm_pairing_cb_t::ServiceDiscoveryState>
    : string_formatter<btif_dm_pairing_cb_t::ServiceDiscoveryState, &ServiceDiscoveryStateText> {};
}  // namespace std

// TODO(jpawlowski): unify ?
// btif_dm_local_key_id_t == tBTM_BLE_LOCAL_ID_KEYS == tBTA_BLE_LOCAL_ID_KEYS
typedef struct {
  Octet16 ir;
  Octet16 irk;
  Octet16 dhk;
} btif_dm_local_key_id_t;

typedef struct {
  bool is_er_rcvd;
  Octet16 er;
  bool is_id_keys_rcvd;
  btif_dm_local_key_id_t id_keys; /* ID keys */
} btif_dm_local_key_cb_t;

/* this structure holds optional OOB data for remote device */
typedef struct {
  RawAddress bdaddr;       /* peer bdaddr */
  tBT_TRANSPORT transport; /* BR/EDR or LE */
  int data_present;        /* What type(s) of OOB Data present */
  bt_oob_data_t p192_data; /* P192 Data or empty */
  bt_oob_data_t p256_data; /* P256 Data or empty */
} btif_dm_oob_cb_t;

typedef struct {
  unsigned int manufact_id;
} skip_sdp_entry_t;

typedef struct {
  bluetooth::common::LruCache<RawAddress, std::vector<uint8_t>> le_audio_cache;
} btif_dm_metadata_cb_t;

typedef enum {
  BTIF_DM_FUNC_CREATE_BOND,
  BTIF_DM_FUNC_CANCEL_BOND,
  BTIF_DM_FUNC_REMOVE_BOND,
  BTIF_DM_FUNC_BOND_STATE_CHANGED,
} bt_bond_function_t;

typedef struct {
  RawAddress bd_addr;
  bt_bond_function_t function;
  bt_bond_state_t state;
  struct timespec timestamp;
} btif_bond_event_t;

#define BTA_SERVICE_ID_TO_SERVICE_MASK(id) (1 << (id))

#define MAX_BTIF_BOND_EVENT_ENTRIES 31

#define MAX_NUM_DEVICES_IN_EIR_UUID_CACHE 128

static bluetooth::common::LruCache<RawAddress, std::set<Uuid>> eir_uuids_cache(
        MAX_NUM_DEVICES_IN_EIR_UUID_CACHE);

static skip_sdp_entry_t sdp_rejectlist[] = {{76}};  // Apple Mouse and Keyboard

/* This flag will be true if HCI_Inquiry is in progress */
static bool btif_dm_inquiry_in_progress = false;

/* This variable is used to track the discovery state to be passed to the upper layer */
static bt_discovery_state_t btif_dm_discovery_state = BT_DISCOVERY_STOPPED;

/*******************************************************************************
 *  Static variables
 ******************************************************************************/
static uid_set_t* uid_set = nullptr;

/* A circular array to keep track of the most recent bond events */
static btif_bond_event_t btif_dm_bond_events[MAX_BTIF_BOND_EVENT_ENTRIES + 1];

static std::mutex bond_event_lock;

/* |btif_num_bond_events| keeps track of the total number of events and can be
   greater than |MAX_BTIF_BOND_EVENT_ENTRIES| */
static size_t btif_num_bond_events = 0;
static size_t btif_events_start_index = 0;
static size_t btif_events_end_index = 0;

/******************************************************************************
 *  Static functions
 *****************************************************************************/
static void btif_dm_ble_key_evt(const tBTA_DM_BLE_KEY& ble_key);
static void btif_dm_ble_sec_req_evt(tBTA_DM_BLE_SEC_REQ* p_ble_req, bool consent);
static void btif_dm_remove_ble_bonding_keys(void);
static void btif_dm_save_ble_keys(const RawAddress& bd_addr);
static btif_dm_pairing_cb_t pairing_cb;
static btif_dm_oob_cb_t oob_cb;
static btif_dm_metadata_cb_t metadata_cb{.le_audio_cache{40}};
static void btif_dm_cb_create_bond(const RawAddress bd_addr, tBT_TRANSPORT transport);
static void btif_dm_cb_create_bond_le(const RawAddress bd_addr, tBLE_ADDR_TYPE addr_type);
static btif_dm_local_key_cb_t ble_local_key_cb;
static void btif_dm_ble_passkey_notif_evt(tBTA_DM_SP_KEY_NOTIF* p_ssp_key_notif);
static void btif_dm_ble_auth_cmpl_evt(tBTA_DM_AUTH_CMPL* p_auth_cmpl);
static void btif_dm_ble_passkey_req_evt(tBTA_DM_PIN_REQ* p_pin_req);
static void btif_dm_ble_key_nc_req_evt(tBTA_DM_SP_KEY_NOTIF* p_notif_req);
static void btif_dm_ble_oob_req_evt(tBTA_DM_SP_RMT_OOB* req_oob_type);
static void btif_dm_ble_sc_oob_req_evt(tBTA_DM_SP_RMT_OOB* req_oob_type);

static void btif_stats_add_bond_event(const RawAddress& bd_addr, bt_bond_function_t function,
                                      bt_bond_state_t state);

static void btif_on_name_read(const RawAddress& bd_addr, tHCI_ERROR_CODE hci_status,
                              const BD_NAME& bd_name, bool during_device_search);

static void btif_dm_report_discovery_state_change(bt_discovery_state_t state);
static bool btif_extract_uuids_in_adv_data(const uint8_t* p_ad, size_t ad_len,
                                           const RawAddress& bdaddr, std::list<Uuid>* p_uuid_list);

static void add_advertised_uuids_to_properties(std::vector<bt_property_t>& bt_properties,
                                               tBTA_DM_INQ_RES& inq_res,
                                               std::vector<uint8_t>& uuids_value);

static void btif_dm_repair_success_cb(const RawAddress& bd_addr, tBT_TRANSPORT transport,
                                      PairingType pairing_type, uint8_t fail_reason,
                                      PairingInitiator pairing_initiator);
/******************************************************************************
 *  Functions
 *****************************************************************************/

static bool is_empty_128bit(uint8_t* data) {
  static const uint8_t zero[16] = {0};
  return !memcmp(zero, data, sizeof(zero));
}

static bool is_pairing() {
  return pairing_cb.state == BT_BOND_STATE_BONDING ||
         (pairing_cb.state == BT_BOND_STATE_BONDED && pairing_cb.sdp_attempts);
}

static bool is_repairing(const RawAddress& bd_addr) {
  if (!os::sdk_level::IsAtLeastC()) {
    return false;
  }

  bool bond_lost = btm_is_bond_lost(bd_addr);
  if (com_android_bluetooth_flags_reset_bond_loss_status()) {
    if (pairing_cb.bd_addr == bd_addr || pairing_cb.static_bdaddr == bd_addr) {
      return pairing_cb.is_repairing || bond_lost;
    }
  }

  return bond_lost;
}

void btif_dm_init(uid_set_t* set) { uid_set = set; }

void btif_dm_cleanup(void) {
  if (uid_set) {
    uid_set_destroy(uid_set);
    uid_set = nullptr;
  }
}

static bt_status_t btif_in_execute_service_request(tBTA_SERVICE_ID service_id, bool b_enable) {
  log::verbose("service_id:{}", service_id);

  if (service_id == BTA_SDP_SERVICE_ID) {
    btif_sdp_execute_service(b_enable);
    return BT_STATUS_SUCCESS;
  }

  return GetInterfaceToProfiles()->toggleProfile(service_id, b_enable);
}

/**
 * Helper method to get asha advertising service data
 * @param inq_res {@code tBTA_DM_INQ_RES} inquiry result
 * @param asha_capability value will be updated as non-negative if found,
 * otherwise return -1
 * @param asha_truncated_hi_sync_id value will be updated if found, otherwise no
 * change
 */
static void get_asha_service_data(const tBTA_DM_INQ_RES& inq_res, int16_t& asha_capability,
                                  uint32_t& asha_truncated_hi_sync_id) {
  asha_capability = -1;
  if (inq_res.p_eir) {
    const RawAddress& bdaddr = inq_res.bd_addr;

    if (com_android_bluetooth_flags_improve_advertise_data_parser_api()) {
      std::span<const uint8_t> ad(inq_res.p_eir, inq_res.eir_len);
      AdvertiseDataParser::ForEachField(ad, BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE,
                                        [&asha_capability, &asha_truncated_hi_sync_id,
                                         &bdaddr](std::span<const uint8_t> fieldData) -> bool {
                                          if (fieldData.size() < 2) {
                                            return true;  // Continue
                                          }
                                          uint16_t uuid = fieldData[0] | (fieldData[1] << 8);
                                          if (uuid == 0xfdf0 /* ASHA service*/) {
                                            log::info("ASHA found in {}", bdaddr);
                                            if (fieldData.size() < 8) {
                                              log::warn("ASHA device service_data_len too short");
                                            } else {
                                              asha_capability = fieldData[3];
                                              log::info("asha_capability: {}", asha_capability);
                                              asha_truncated_hi_sync_id =
                                                      static_cast<uint32_t>(fieldData[4]) |
                                                      (static_cast<uint32_t>(fieldData[5]) << 8) |
                                                      (static_cast<uint32_t>(fieldData[6]) << 16) |
                                                      (static_cast<uint32_t>(fieldData[7]) << 24);
                                            }
                                            return false;  // Break
                                          }
                                          return true;  // Continue
                                        });
    } else {
      // iterate through advertisement service data
      const uint8_t* p_service_data = nullptr;
      uint8_t service_data_len = 0;
      size_t position = 0;
      while ((p_service_data = AdvertiseDataParser::GetFieldByType(
                      inq_res.p_eir, inq_res.eir_len, BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE,
                      &service_data_len, &position))) {
        if (service_data_len < 2) {
          continue;
        }
        uint16_t uuid;
        const uint8_t* p_uuid = p_service_data;
        STREAM_TO_UINT16(uuid, p_uuid);

        if (uuid == 0xfdf0 /* ASHA service*/) {
          log::info("ASHA found in {}", bdaddr);

          // ASHA advertisement service data length should be at least 8
          if (service_data_len < 8) {
            log::warn("ASHA device service_data_len too short");
          } else {
            // It is intended to save ASHA capability byte to int16_t
            asha_capability = p_service_data[3];
            log::info("asha_capability: {}", asha_capability);

            const uint8_t* p_truncated_hisyncid = &(p_service_data[4]);
            STREAM_TO_UINT32(asha_truncated_hi_sync_id, p_truncated_hisyncid);
          }
          break;
        }
      }
    }
  }
}

/*******************************************************************************
 *
 * Function         check_eir_remote_name
 *
 * Description      Check if remote name is in the EIR data
 *
 * Returns          true if remote name found
 *                  Populate p_remote_name, if provided and remote name found
 *
 ******************************************************************************/
static bool check_eir_remote_name(tBTA_DM_SEARCH* p_search_data, uint8_t* p_remote_name,
                                  uint8_t* p_remote_name_len) {
  /* Check EIR for remote name and services */
  if (p_search_data->inq_res.p_eir) {
    if (com_android_bluetooth_flags_improve_advertise_data_parser_api()) {
      std::span<const uint8_t> ad(p_search_data->inq_res.p_eir, p_search_data->inq_res.eir_len);
      auto name_field = AdvertiseDataParser::GetField(ad, HCI_EIR_COMPLETE_LOCAL_NAME_TYPE);
      if (!name_field.has_value()) {
        name_field = AdvertiseDataParser::GetField(ad, HCI_EIR_SHORTENED_LOCAL_NAME_TYPE);
      }

      if (name_field.has_value()) {
        size_t remote_name_len = name_field->size();
        if (remote_name_len > BD_NAME_LEN) {
          remote_name_len = BD_NAME_LEN;
        }

        if (p_remote_name && p_remote_name_len) {
          std::copy_n(name_field->data(), remote_name_len, p_remote_name);
          p_remote_name[remote_name_len] = 0;
          *p_remote_name_len = static_cast<uint8_t>(remote_name_len);
        }
        return true;
      }
    } else {
      const uint8_t* p_eir_remote_name = nullptr;
      uint8_t remote_name_len = 0;
      p_eir_remote_name = AdvertiseDataParser::GetFieldByType(
              p_search_data->inq_res.p_eir, p_search_data->inq_res.eir_len,
              HCI_EIR_COMPLETE_LOCAL_NAME_TYPE, &remote_name_len);
      if (!p_eir_remote_name) {
        p_eir_remote_name = AdvertiseDataParser::GetFieldByType(
                p_search_data->inq_res.p_eir, p_search_data->inq_res.eir_len,
                HCI_EIR_SHORTENED_LOCAL_NAME_TYPE, &remote_name_len);
      }

      if (p_eir_remote_name) {
        if (remote_name_len > BD_NAME_LEN) {
          remote_name_len = BD_NAME_LEN;
        }

        if (p_remote_name && p_remote_name_len) {
          memcpy(p_remote_name, p_eir_remote_name, remote_name_len);
          *(p_remote_name + remote_name_len) = 0;
          *p_remote_name_len = remote_name_len;
        }

        return true;
      }
    }
  }

  return false;
}

/*******************************************************************************
 *
 * Function         check_eir_appearance
 *
 * Description      Check if appearance is in the EIR data
 *
 * Returns          true if appearance found
 *                  Populate p_appearance, if provided and appearance found
 *
 ******************************************************************************/
static bool check_eir_appearance(tBTA_DM_SEARCH* p_search_data, LeAppearance* p_appearance) {
  /* Check EIR for remote name and services */
  if (p_search_data->inq_res.p_eir) {
    if (com_android_bluetooth_flags_improve_advertise_data_parser_api()) {
      std::span<const uint8_t> ad(p_search_data->inq_res.p_eir, p_search_data->inq_res.eir_len);
      auto app_field = AdvertiseDataParser::GetField(ad, HCI_EIR_APPEARANCE_TYPE);
      if (app_field.has_value() && app_field->size() >= 2) {
        if (p_appearance) {
          *p_appearance = app_field->data()[0] | (app_field->data()[1] << 8);
        }
        return true;
      }
    } else {
      const uint8_t* p_eir_appearance = nullptr;
      uint8_t appearance_len = 0;
      p_eir_appearance = AdvertiseDataParser::GetFieldByType(
              p_search_data->inq_res.p_eir, p_search_data->inq_res.eir_len, HCI_EIR_APPEARANCE_TYPE,
              &appearance_len);

      if (p_eir_appearance && appearance_len >= 2) {
        if (p_appearance) {
          *p_appearance = *((LeAppearance*)p_eir_appearance);
        }

        return true;
      }
    }
  }

  return false;
}

/*******************************************************************************
 *
 * Function         get_cached_remote_name
 *
 * Description      Check if remote name is in the NVRAM cache
 *
 * Returns          true if remote name found
 *                  Populate p_remote_name, if provided and remote name found
 *
 ******************************************************************************/
static bool get_cached_remote_name(const RawAddress& bd_addr, bt_bdname_t* p_remote_name,
                                   uint8_t* p_remote_name_len) {
  bt_bdname_t bdname;
  bt_property_t prop_name;

  /* check if we already have it in our btif_storage cache */

  BTIF_STORAGE_FILL_PROPERTY(&prop_name, BT_PROPERTY_BDNAME, sizeof(bt_bdname_t), &bdname);
  if (btif_storage_get_remote_device_property(bd_addr, &prop_name) == BT_STATUS_SUCCESS) {
    if (p_remote_name && p_remote_name_len) {
      snprintf((char*)p_remote_name->name, sizeof(p_remote_name->name), "%s", (char*)bdname.name);
      *p_remote_name_len = strlen((char*)p_remote_name);
    }
    return true;
  }

  return false;
}

static LeAppearance btif_get_appearance(const RawAddress remote_bdaddr) {
  LeAppearance appearance;
  if (!btif_storage_get_appearance(remote_bdaddr, &appearance)) {
    appearance = LE_APPEARANCE_UNKNOWN;
  }
  return appearance;
}

static uint32_t btif_get_cod(const RawAddress remote_bdaddr) {
  uint32_t remote_cod = 0;
  if (!btif_storage_get_cod(remote_bdaddr, &remote_cod)) {
    remote_cod = 0;
  }

  return remote_cod;
}

static bool btif_check_cod(const RawAddress remote_bdaddr, uint32_t cod) {
  return (btif_get_cod(remote_bdaddr) & COD_DEVICE_MASK) == cod;
}

static bool btif_check_cod_phone(const RawAddress bd_addr) {
  return (btif_get_cod(bd_addr) & PHONE_COD_MAJOR_CLASS_MASK) == (BTM_COD_MAJOR_PHONE << 8);
}

bool btif_check_cod_hid(const RawAddress bd_addr) {
  return (btif_get_cod(bd_addr) & COD_HID_MASK) == COD_HID_MAJOR;
}

bool btif_check_cod_hid_major(const RawAddress bd_addr, uint32_t cod) {
  uint32_t remote_cod = btif_get_cod(bd_addr);
  return (remote_cod & COD_HID_MASK) == COD_HID_MAJOR &&
         (remote_cod & COD_HID_SUB_MAJOR) == (cod & COD_HID_SUB_MAJOR);
}

static bool btif_check_cod_le_audio(const RawAddress bd_addr) {
  return (btif_get_cod(bd_addr) & COD_CLASS_LE_AUDIO) == COD_CLASS_LE_AUDIO;
}

/*****************************************************************************
 *
 * Function        check_sdp_bl
 *
 * Description     Checks if a given device is rejectlisted to skip sdp
 *
 * Parameters     skip_sdp_entry
 *
 * Returns         true if the device is present in rejectlist, else false
 *
 ******************************************************************************/
static bool check_sdp_bl(RawAddress remote_bdaddr) {
  bt_property_t prop_name;
  bt_remote_version_t info;

  /* if not available yet, try fetching from config database */
  BTIF_STORAGE_FILL_PROPERTY(&prop_name, BT_PROPERTY_REMOTE_VERSION_INFO,
                             sizeof(bt_remote_version_t), &info);

  if (btif_storage_get_remote_device_property(remote_bdaddr, &prop_name) != BT_STATUS_SUCCESS) {
    return false;
  }
  uint16_t manufacturer = info.manufacturer;

  for (unsigned int i = 0; i < ARRAY_SIZE(sdp_rejectlist); i++) {
    if (manufacturer == sdp_rejectlist[i].manufact_id) {
      return true;
    }
  }
  return false;
}

static void wipe_le_audio_metadata_cache_for_pairing_device() {
  if (!pairing_cb.static_bdaddr.IsEmpty()) {
    metadata_cb.le_audio_cache.extract(pairing_cb.static_bdaddr);
  }
  metadata_cb.le_audio_cache.extract(pairing_cb.bd_addr);
}

static void clear_pairing_cb() {
  log::info("clearing btif pairing_cb");

  if (!pairing_cb.bd_addr.IsEmpty()) {
    bool success = (pairing_cb.state == BT_BOND_STATE_BONDED);
    bluetooth::metrics::LogMetricBluetoothPairingTypeEvent(
            pairing_cb.bd_addr, pairing_cb.transport, pairing_cb.pairing_type, pairing_cb.is_ctkd,
            success, pairing_cb.fail_reason);
  }

  wipe_le_audio_metadata_cache_for_pairing_device();
  pairing_cb = {};
}

static void bond_state_changed(bt_status_t status, const RawAddress& bd_addr,
                               tBT_TRANSPORT transport, bt_bond_state_t state,
                               PairingType pairing_type = kPairingTypeNone) {
  bool bond_loss_scenario = is_repairing(bd_addr);
  // TODO (b/472924859): Use appropriate pairing initiator value which will be passed through the
  // callers.
  PairingInitiator pairing_initiator = PairingInitiator::APP;

  btif_stats_add_bond_event(bd_addr, BTIF_DM_FUNC_BOND_STATE_CHANGED, state);

  if (bond_loss_scenario) {
    /**
     * For ACTION_BOND_STATE_CHANGED, the `EXTRA_PAIRING_CONTEXT` should only hold
     * `PAIRING_CONTEXT_REPAIRING` (if applicable), as otherwise its pairing which is not
     * required to be set.
     * Set the initiator as `REPAIRING` which indicates repairing the bond.
     */
    pairing_initiator = PairingInitiator::REPAIRING;
  }

  if ((pairing_cb.state == state) && (state == BT_BOND_STATE_BONDING)) {
    // Cross key pairing so send callback for static address
    if (!pairing_cb.static_bdaddr.IsEmpty()) {
      BTM_LogHistory(
              kBtmLogTagCallback, bd_addr, "Bond state changed",
              std::format("Crosskey bt_status:{} bond_state:{} reason:{}", bt_status_text(status),
                          state, hci_reason_code_text(to_hci_reason_code(pairing_cb.fail_reason))));
      GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
              status, bd_addr, transport, state, pairing_type, pairing_cb.fail_reason,
              pairing_initiator);
    }
    return;
  }

  if (pairing_cb.auto_accepted && state != BT_BOND_STATE_BONDING) {
    state = BT_BOND_STATE_NONE;
  } else if (state == BT_BOND_STATE_NONE) {
    log::warn("Clearing security flags for {} on pairing failure", bd_addr);
    get_security_client_interface().BTM_SecClearSecurityFlags(bd_addr);
  }

  log::info(
          "{}[{}] Bond state changed to state={}[0:none, 1:bonding, "
          "2:bonded],prev_state={}, sdp_attempts={}, (native_)pairing_algorithm={}, "
          "(API_)pairing_algorithm={}",
          bd_addr, bt_transport_text(transport), state, pairing_cb.state, pairing_cb.sdp_attempts,
          pairing_type.algorithm, pairing_type.algorithm);

  if (bond_loss_scenario) {
    if (state == BT_BOND_STATE_BONDED || state == BT_BOND_STATE_NONE) {
      bluetooth::metrics::LogBondRepairComplete(bd_addr, state, pairing_cb.fail_reason);
    }
    if (state == BT_BOND_STATE_BONDED) {
      bluetooth::metrics::Counter(bluetooth::metrics::CounterKey::BOND_REPAIR_SUCCESS);

      // This indicates that re-pairing was successful, send the bond_state_change sequence.
      btif_dm_repair_success_cb(bd_addr, transport, pairing_type, pairing_cb.fail_reason,
                                pairing_initiator);
    } else if (state == BT_BOND_STATE_NONE) {
      bluetooth::metrics::Counter(bluetooth::metrics::CounterKey::BOND_REPAIR_FAILURE);
      btif_in_load_bonded_device(bd_addr, /*add=*/true);  // refresh the device information

      log::debug(
              "Re-pairing attempt, changing the bond state from BOND_NONE to BOND_BONDED, fetching "
              "device details from persistent storage.");
      status = BT_STATUS_SUCCESS;
      state = BT_BOND_STATE_BONDED;
    }
  }

  if (state == BT_BOND_STATE_NONE) {
    bluetooth::metrics::ForgetDeviceFromMetricIdAllocator(bd_addr);
    btif_config_remove_device(bd_addr.ToString());
  } else if (state == BT_BOND_STATE_BONDED) {
    bluetooth::metrics::AllocateIdFromMetricIdAllocator(bd_addr);
    if (!bluetooth::metrics::SaveDeviceOnMetricIdAllocator(bd_addr)) {
      log::error("Fail to save metric id for device:{}", bd_addr);
    }
    bta_gattc_link_cache_for_bonded_device(bd_addr);
  }

  if (pairing_cb.transport == BT_TRANSPORT_AUTO) {  // Update pairing transport if it is not known
    pairing_cb.transport = transport;
  } else if (pairing_cb.transport != transport) {
    log::warn("Transport mismatch for pairing_cb:{} transport:{}",
              bt_transport_text(pairing_cb.transport), bt_transport_text(transport));
  }

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Bond state changed",
                 std::format("bt_status:{} bond_state:{} reason:{}", bt_status_text(status), state,
                             hci_reason_code_text(to_hci_reason_code(pairing_cb.fail_reason))));
  GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
          status, bd_addr, transport, state, pairing_type, pairing_cb.fail_reason,
          pairing_initiator);

  if (pairing_cb.is_le_to_bredr_ctkd && transport == BT_TRANSPORT_LE &&
      state == BT_BOND_STATE_BONDED) {
    // For LE to BREDR CTKD, we need to notify Java regarding the bond_state update.
    // This is required separately because we cannot reset the pairing_cb (gets reset once we report
    // BOND_BONDED), and in our stack code LE auth always gets completed post BREDR pairing (in
    // CTKD). So, we should post the BREDR bond update to Java without resetting pairing_cb, hence
    // doing it here.

    log::debug("LE to BREDR CTKD success, sending bond state changes for BREDR transport.");
    GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
            status, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDING, pairing_type,
            pairing_cb.fail_reason, pairing_initiator);
    GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
            status, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDED, pairing_type,
            pairing_cb.fail_reason, pairing_initiator);
  }

  if ((state == BT_BOND_STATE_NONE) && (pairing_cb.bd_addr != bd_addr) && is_pairing()) {
    log::warn("Ignoring bond state changed for unexpected device: {} pairing: {}", bd_addr,
              pairing_cb.bd_addr);
    return;
  }

  if (state == BT_BOND_STATE_BONDING && bd_addr != pairing_cb.bd_addr &&
      bd_addr != pairing_cb.static_bdaddr) {
    pairing_cb.ble_keys = {};
    pairing_cb.static_bdaddr = {};
  }

  if (com_android_bluetooth_flags_pairing_decoupled()) {
    if (state == BT_BOND_STATE_BONDING) {
      // Save state for the device if it is bonding
      pairing_cb.state = state;
      pairing_cb.bd_addr = bd_addr;
      pairing_cb.is_repairing = btm_is_bond_lost(bd_addr);
    } else {
      clear_pairing_cb();
    }
  } else {
    if (state == BT_BOND_STATE_BONDING ||
        (state == BT_BOND_STATE_BONDED &&
         (pairing_cb.sdp_attempts > 0 ||
          pairing_cb.gatt_over_le == btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED))) {
      // Save state for the device is bonding or SDP or GATT over LE discovery
      pairing_cb.state = state;
      pairing_cb.bd_addr = bd_addr;
      pairing_cb.is_repairing = btm_is_bond_lost(bd_addr);
    } else {
      clear_pairing_cb();
    }
  }
}

/* store remote version in bt config to always have access
   to it post pairing*/
static void btif_update_remote_version_property(RawAddress bd) {
  bt_property_t property;
  uint8_t lmp_ver = 0;
  uint16_t lmp_subver = 0;
  uint16_t mfct_set = 0;
  bt_remote_version_t info;
  bt_status_t status;

  const bool version_info_valid = get_btm_client_interface().peer.BTM_ReadRemoteVersion(
          bd, &lmp_ver, &mfct_set, &lmp_subver);

  log::info("Remote version info valid:{} [{}]:0x{:x},0x{:x},0x{:x}", version_info_valid, bd,
            lmp_ver, mfct_set, lmp_subver);

  if (version_info_valid) {
    // Always update cache to ensure we have availability whenever BTM API is
    // not populated
    info.manufacturer = mfct_set;
    info.sub_ver = lmp_subver;
    info.version = lmp_ver;
    BTIF_STORAGE_FILL_PROPERTY(&property, BT_PROPERTY_REMOTE_VERSION_INFO,
                               sizeof(bt_remote_version_t), &info);
    status = btif_storage_set_remote_device_property(bd, &property);
    ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote version", status);
  }
}

void btif_update_remote_properties(const RawAddress& bdaddr, BD_NAME bd_name, DEV_CLASS dev_class,
                                   tBT_DEVICE_TYPE device_type) {
  std::vector<bt_property_t> properties;
  bt_status_t status = BT_STATUS_UNHANDLED;
  uint32_t cod;
  uint32_t dev_type;

  /* remote name */
  if (strlen((const char*)bd_name)) {
    properties.push_back(bt_property_t{BT_PROPERTY_BDNAME, strlen((char*)bd_name), bd_name});
    status = btif_storage_set_remote_device_property(bdaddr, &properties.back());
    ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote device name", status);
  }

  uint32_t old_cod = btif_get_cod(bdaddr);

  /* class of device */
  cod = devclass2uint(dev_class);
  if ((cod == 0 || cod == COD_UNCLASSIFIED) && old_cod != 0) {
    cod = old_cod;
  }

  if (cod == 0) {
    /* Spec says UNCLASSIFIED is default value */
    log::info("CoD from storage was zero");
    cod = COD_UNCLASSIFIED;
  }

  properties.push_back(bt_property_t{BT_PROPERTY_CLASS_OF_DEVICE, sizeof(cod), &cod});

  status = btif_storage_set_remote_device_property(bdaddr, &properties.back());
  ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote device class", status);

  /* device type */
  bt_property_t prop_name;
  uint32_t remote_dev_type;
  BTIF_STORAGE_FILL_PROPERTY(&prop_name, BT_PROPERTY_TYPE_OF_DEVICE, sizeof(uint32_t),
                             &remote_dev_type);
  if (btif_storage_get_remote_device_property(bdaddr, &prop_name) == BT_STATUS_SUCCESS) {
    dev_type = remote_dev_type | device_type;
  } else {
    dev_type = device_type;
  }

  properties.push_back(bt_property_t{BT_PROPERTY_TYPE_OF_DEVICE, sizeof(dev_type), &dev_type});
  status = btif_storage_set_remote_device_property(bdaddr, &properties.back());
  ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote device type", status);

  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
  btif_storage_get_remote_device_property(bdaddr, &addr_type_prop);
  properties.push_back(addr_type_prop);

  if (old_cod != cod) {
    log::info("{}[{}] CoD: 0x{:06x} -> 0x{:06x}", bdaddr, AddressTypeText(addr_type), old_cod, cod);
  }

  GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
          status, bdaddr, addr_type, properties.size(), properties.data());
}

void btif_dm_update_appearance(const RawAddress& bd_addr, LeAppearance appearance) {
  if (appearance == LE_APPEARANCE_UNKNOWN) {
    log::info("Incoming LE Appearance from advertisement is unknown");
  }

  LeAppearance old_appearance = btif_get_appearance(bd_addr);
  if (old_appearance == appearance) {
    return;
  }

  bt_property_t property = {BT_PROPERTY_APPEARANCE, sizeof(appearance), &appearance};
  bt_status_t status = btif_storage_set_remote_device_property(bd_addr, &property);
  ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote appearance", status);
  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
  btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);
  log::info("{}[{}] Appearance: 0x{:04x} -> 0x{:04x}", bd_addr, AddressTypeText(addr_type),
            old_appearance, appearance);
  GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
          status, bd_addr, addr_type, 1 /*one_property*/, &property);
}

/* If device is LE Audio capable, we prefer LE connection first, this speeds
 * up LE profile connection, and limits all possible service discovery
 * ordering issues (first Classic, GATT over SDP, etc) */
bool is_device_le_audio_capable(const RawAddress bd_addr) {
  if (!GetInterfaceToProfiles()->profileSpecific_HACK->IsLeAudioClientRunning()) {
    /* If LE Audio profile is not enabled, do nothing. */
    return false;
  }

  if (!btif_check_cod_le_audio(bd_addr) && !BTA_DmCheckLeAudioCapable(bd_addr)) {
    /* LE Audio not present in CoD or in LE Advertisement, do nothing.*/
    return false;
  }

  /* First try reading device type from BTIF - it persists over multiple
   * inquiry sessions */
  int dev_type = 0;
  if (btif_get_device_type(bd_addr, &dev_type) &&
      (dev_type & BT_DEVICE_TYPE_BLE) == BT_DEVICE_TYPE_BLE) {
    /* LE Audio capable device is discoverable over both LE and Classic using
     * same address. Prefer to use LE transport, as we don't know if it can do
     * CTKD from Classic to LE */
    return true;
  }

  auto dev_info = get_btm_client_interface().peer.BTM_ReadDevInfo(bd_addr);
  if (dev_info.device_type & BT_DEVICE_TYPE_BLE) {
    /* LE Audio capable device is discoverable over both LE and Classic using
     * same address. Prefer to use LE transport, as we don't know if it can do
     * CTKD from Classic to LE */
    return true;
  }

  return false;
}

/* use to check if device is LE Audio Capable during pairing or service discovery */
bool is_le_audio_capable(const RawAddress& bd_addr) {
  if (!GetInterfaceToProfiles()->profileSpecific_HACK->IsLeAudioClientRunning()) {
    /* If LE Audio profile is not enabled, do nothing. */
    return false;
  }

  RawAddress identity_addr = bd_addr;
  bool identity_addr_found = false;

  if (!pairing_cb.bd_addr.IsEmpty()) {
    if (bd_addr == pairing_cb.bd_addr) {
      identity_addr = !pairing_cb.static_bdaddr.IsEmpty() ? pairing_cb.static_bdaddr : bd_addr;
      identity_addr_found = true;
    } else if (!pairing_cb.static_bdaddr.IsEmpty() && bd_addr == pairing_cb.static_bdaddr) {
      identity_addr = pairing_cb.static_bdaddr;
      identity_addr_found = true;
    }
  }

  if (!identity_addr_found) {
    const BtmDevice* btm_device = btm_find_dev(bd_addr);
    if (btm_device != nullptr && !btm_device->ble.identity_address_with_type.bda.IsEmpty()) {
      identity_addr = btm_device->ble.identity_address_with_type.bda;
      identity_addr_found = true;
    }
  }

  if (metadata_cb.le_audio_cache.contains(bd_addr) ||
      (identity_addr_found && metadata_cb.le_audio_cache.contains(identity_addr))) {
    return true;
  }

  if (btif_check_cod_le_audio(bd_addr)) {
    return true;
  }

  if (BTA_DmCheckLeAudioCapable(bd_addr) ||
      (identity_addr_found && BTA_DmCheckLeAudioCapable(identity_addr))) {
    return true;
  }

  return false;
}

/*******************************************************************************
 *
 * Function         btif_dm_cb_create_bond
 *
 * Description      Create bond initiated from the BTIF thread context
 *                  Special handling for HID devices
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_cb_create_bond(const RawAddress bd_addr, tBT_TRANSPORT transport) {
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, transport, BT_BOND_STATE_BONDING);

  if (transport == BT_TRANSPORT_AUTO && is_device_le_audio_capable(bd_addr) &&
      !btif_check_cod_phone(bd_addr)) {
    log::debug("LE Audio capable,forcing LE transport for Bonding");
    transport = BT_TRANSPORT_LE;
  }

  int device_type = 0;
  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  std::string addrstr = bd_addr.ToString();
  const char* bdstr = addrstr.c_str();
  if (transport == BT_TRANSPORT_LE) {
    if (!btif_config_get_int(bdstr, BTIF_STORAGE_KEY_DEV_TYPE, &device_type)) {
      btif_config_set_int(bdstr, BTIF_STORAGE_KEY_DEV_TYPE, BT_DEVICE_TYPE_BLE);
    }
    if (btif_storage_get_remote_addr_type(bd_addr, &addr_type) != BT_STATUS_SUCCESS) {
      // Try to read address type. OOB pairing might have set it earlier, but
      // didn't store it, it defaults to BLE_ADDR_PUBLIC
      auto dev_info = get_btm_client_interface().peer.BTM_ReadDevInfo(bd_addr);
      addr_type = dev_info.addr_type;

      btif_storage_set_remote_addr_type(bd_addr, addr_type);
    }
  }
  if ((btif_config_get_int(bdstr, BTIF_STORAGE_KEY_DEV_TYPE, &device_type) &&
       btif_storage_get_remote_addr_type(bd_addr, &addr_type) == BT_STATUS_SUCCESS &&
       (device_type & BT_DEVICE_TYPE_BLE) == BT_DEVICE_TYPE_BLE) ||
      (transport == BT_TRANSPORT_LE)) {
    BTA_DmAddBleDevice(bd_addr, addr_type, static_cast<tBT_DEVICE_TYPE>(device_type));
  }

  /*  Track originator of bond creation  */
  pairing_cb.is_local_initiated = true;
  BTA_DmBond(bd_addr, addr_type, transport);
}

/*******************************************************************************
 *
 * Function         btif_dm_cb_create_bond_le
 *
 * Description      Create bond initiated with le device from the BTIF thread
 *                  context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_cb_create_bond_le(const RawAddress bd_addr, tBLE_ADDR_TYPE addr_type) {
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING);
  /* Handle only LE create bond with random address case */
  BTA_DmAddBleDevice(bd_addr, addr_type, BT_DEVICE_TYPE_BLE);
  BTA_DmBond(bd_addr, addr_type, BT_TRANSPORT_LE);
  /*  Track  originator of bond creation  */
  pairing_cb.is_local_initiated = true;

  // Store address type if not already stored
  tBLE_ADDR_TYPE stored_addr_type;
  if (btif_storage_get_remote_addr_type(bd_addr, &stored_addr_type) != BT_STATUS_SUCCESS) {
    btif_storage_set_remote_addr_type(bd_addr, addr_type);
  } else if (stored_addr_type != addr_type) {
    log::warn("Address type does not match for {}, stored: {}, requested:{}", bd_addr,
              AddressTypeText(stored_addr_type), AddressTypeText(addr_type));
  }
}

#ifdef TARGET_FLOSS
/*******************************************************************************
 *
 * Function         btif_dm_get_connection_state
 *
 * Description      Returns whether the remote device is currently connected
 *                  and whether encryption is active for the connection
 *
 * Returns          0 if not connected; 1 if connected and > 1 if connection is
 *                  encrypted
 *
 ******************************************************************************/
uint16_t btif_dm_get_connection_state(const RawAddress& bd_addr) {
  uint16_t rc = 0;
  if (BTA_DmGetConnectionState(bd_addr)) {
    rc = (uint16_t)true;
    if (get_security_client_interface().BTM_IsEncrypted(bd_addr, BT_TRANSPORT_BR_EDR)) {
      rc |= ENCRYPTED_BREDR;
    }
    if (get_security_client_interface().BTM_IsEncrypted(bd_addr, BT_TRANSPORT_LE)) {
      rc |= ENCRYPTED_LE;
    }
  } else {
    log::info("Acl is not connected to peer:{}", bd_addr);
  }
  return rc;
}
#endif

/******************************************************************************
 *
 *  BTIF DM callback events
 *
 ****************************************************************************/

/*******************************************************************************
 *
 * Function         btif_dm_pin_req_evt
 *
 * Description      Executes pin request event in btif context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_pin_req_evt(tBTA_DM_PIN_REQ* p_pin_req) {
  bt_bdname_t bd_name;
  uint32_t cod;
  bt_pin_code_t pin_code;
  int dev_type;

  /* Remote properties update */
  if (get_btm_client_interface().peer.BTM_GetPeerDeviceTypeFromFeatures(p_pin_req->bd_addr) ==
      BT_DEVICE_TYPE_DUMO) {
    dev_type = BT_DEVICE_TYPE_DUMO;
  } else if (!btif_get_device_type(p_pin_req->bd_addr, &dev_type)) {
    // Failed to get device type, defaulting to BR/EDR.
    dev_type = BT_DEVICE_TYPE_BREDR;
  }
  btif_update_remote_properties(p_pin_req->bd_addr, p_pin_req->bd_name, p_pin_req->dev_class,
                                (tBT_DEVICE_TYPE)dev_type);

  const RawAddress& bd_addr = p_pin_req->bd_addr;
  bd_name_copy(bd_name.name, p_pin_req->bd_name);

  if (pairing_cb.state == BT_BOND_STATE_BONDING && bd_addr != pairing_cb.bd_addr) {
    log::warn("already in bonding state, reject request");
    return;
  }

  pairing_cb.transport = BT_TRANSPORT_BR_EDR;
  pairing_cb.pairing_type = {.algorithm = p_pin_req->pairing_algorithm,
                             .legacy_variant = p_pin_req->min_16_digit
                                                       ? LegacyPairingVariant::PIN_16
                                                       : LegacyPairingVariant::PIN};
  pairing_cb.auto_accepted = false;
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);

  cod = devclass2uint(p_pin_req->dev_class);

  if (cod == 0) {
    log::warn("cod is 0, set as unclassified");
    cod = COD_UNCLASSIFIED;
  }

  if (!com_android_bluetooth_flags_btsec_disable_legacy_auto_pair()) {
    /* check for auto pair possibility only if bond was initiated by local device
     */
    if (!is_repairing(bd_addr) && pairing_cb.is_local_initiated && !p_pin_req->min_16_digit) {
      if (btif_check_cod(bd_addr, COD_AV_HEADSETS) || btif_check_cod(bd_addr, COD_AV_HEADPHONES) ||
          btif_check_cod(bd_addr, COD_AV_PORTABLE_AUDIO) ||
          btif_check_cod(bd_addr, COD_AV_HIFI_AUDIO) ||
          btif_check_cod_hid_major(bd_addr, COD_HID_POINTING)) {
        /*  Check if this device can be auto paired  */
        if (!interop_match_addr(INTEROP_DISABLE_AUTO_PAIRING, bd_addr) &&
            !interop_match_name(INTEROP_DISABLE_AUTO_PAIRING, (const char*)bd_name.name) &&
            (pairing_cb.autopair_attempts == 0)) {
          log::debug("Attempting auto pair w/ IOP");
          pin_code.pin[0] = 0x30;
          pin_code.pin[1] = 0x30;
          pin_code.pin[2] = 0x30;
          pin_code.pin[3] = 0x30;

          pairing_cb.autopair_attempts++;
          BTA_DmPinReply(bd_addr, true, 4, pin_code.pin);
          return;
        }
      } else if (btif_check_cod_hid_major(bd_addr, COD_HID_KEYBOARD) ||
                 btif_check_cod_hid_major(bd_addr, COD_HID_COMBO)) {
        if ((interop_match_addr(INTEROP_KEYBOARD_REQUIRES_FIXED_PIN, bd_addr) == true) &&
            (pairing_cb.autopair_attempts == 0)) {
          log::debug("Attempting auto pair w/ IOP");
          pin_code.pin[0] = 0x30;
          pin_code.pin[1] = 0x30;
          pin_code.pin[2] = 0x30;
          pin_code.pin[3] = 0x30;

          pairing_cb.autopair_attempts++;
          BTA_DmPinReply(bd_addr, true, 4, pin_code.pin);
          return;
        }
      }
    }
  }

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Pin request",
                 std::format("name:\"{}\" min16:{:c}", reinterpret_cast<char const*>(bd_name.name),
                             p_pin_req->min_16_digit ? 'T' : 'F'));
  // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
  // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
  // doesn't store variant, and have nothing for BLE only devices.
  std::optional<PairingType> existing_pairing_type = btif_storage_get_bredr_pairing_type(bd_addr);
  if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
      compare_pairing_type_for_downgrade(existing_pairing_type.value(), pairing_cb.pairing_type)) {
    // Reject the re-pairing.
    btif_dm_pin_reply(bd_addr, /*accept=*/0, 0, bt_pin_code_t{});
    return;
  }

  GetInterfaceToProfiles()->events->invoke_pin_request_cb(
          bd_addr, bd_name, cod, p_pin_req->min_16_digit,
          static_cast<int>(pairing_cb.pairing_type.algorithm));
}

static bool btif_dm_auto_accepted_pairing(const RawAddress& bd_addr, const bool just_works,
                                          const uint8_t loc_auth_req, const uint8_t rmt_auth_req) {
  // Just works pairing without bonding bit is treated as temporary
  if (just_works && !(loc_auth_req & BTM_AUTH_BONDS) && !(rmt_auth_req & BTM_AUTH_BONDS)) {
    if (!(btif_check_cod_hid_major(bd_addr, COD_HID_POINTING))) {
      return true;
    }
  }
  return false;
}

/*******************************************************************************
 *
 * Function         btif_dm_ssp_cfm_req_evt
 *
 * Description      Executes SSP confirm request event in btif context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_ssp_cfm_req_evt(tBTA_DM_SP_CFM_REQ* p_ssp_cfm_req) {
  int dev_type;

  log::info("addr:{}, CoD: {}, just_works:{}, loc_auth_req={}, rmt_auth_req={}",
            p_ssp_cfm_req->bd_addr, dev_class_text(p_ssp_cfm_req->dev_class),
            p_ssp_cfm_req->just_works, p_ssp_cfm_req->loc_auth_req, p_ssp_cfm_req->rmt_auth_req);
  /* Remote properties update */
  if (get_btm_client_interface().peer.BTM_GetPeerDeviceTypeFromFeatures(p_ssp_cfm_req->bd_addr) ==
      BT_DEVICE_TYPE_DUMO) {
    dev_type = BT_DEVICE_TYPE_DUMO;
  } else if (!btif_get_device_type(p_ssp_cfm_req->bd_addr, &dev_type)) {
    // Failed to get device type, defaulting to BR/EDR.
    dev_type = BT_DEVICE_TYPE_BREDR;
  }
  btif_update_remote_properties(p_ssp_cfm_req->bd_addr, p_ssp_cfm_req->bd_name,
                                p_ssp_cfm_req->dev_class, (tBT_DEVICE_TYPE)dev_type);

  RawAddress bd_addr = p_ssp_cfm_req->bd_addr;

  if (pairing_cb.state == BT_BOND_STATE_BONDING && bd_addr != pairing_cb.bd_addr) {
    log::warn("already in bonding state, reject request");
    btif_dm_ssp_reply(bd_addr, PairingVariant::PASSKEY_CONFIRMATION, 0);
    return;
  }

  bool api_initiated_bonding = (pairing_cb.state == BT_BOND_STATE_BONDING);
  pairing_cb.transport = BT_TRANSPORT_BR_EDR;
  pairing_cb.pairing_type = {.algorithm = p_ssp_cfm_req->pairing_algorithm,
                             .variant = p_ssp_cfm_req->just_works
                                                ? PairingVariant::CONSENT
                                                : PairingVariant::PASSKEY_CONFIRMATION};
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);

  pairing_cb.is_ssp = true;
  pairing_cb.sdp_attempts = 0;

  pairing_cb.auto_accepted =
          btif_dm_auto_accepted_pairing(p_ssp_cfm_req->bd_addr, p_ssp_cfm_req->just_works,
                                        p_ssp_cfm_req->loc_auth_req, p_ssp_cfm_req->rmt_auth_req);
  if (!api_initiated_bonding && pairing_cb.auto_accepted) {
    // Pairing without bonding either initiated by local service or remote device
    log::info("Auto-accept temporary pairing {}", bd_addr);
    btif_dm_ssp_reply(bd_addr, PairingVariant::CONSENT, true);
    return;
  }

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Ssp request",
                 std::format("just_works:{:c} pin:{}", (p_ssp_cfm_req->just_works) ? 'T' : 'F',
                             p_ssp_cfm_req->num_val));

  // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
  // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
  // doesn't store variant, and have nothing for BLE only devices.
  std::optional<PairingType> existing_pairing_type = btif_storage_get_bredr_pairing_type(bd_addr);
  if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
      compare_pairing_type_for_downgrade(existing_pairing_type.value(), pairing_cb.pairing_type)) {
    // Reject the re-pairing.
    btif_dm_ssp_reply(bd_addr, PairingVariant::PASSKEY_CONFIRMATION, /*accept=*/0);
    return;
  }

  GetInterfaceToProfiles()->events->invoke_ssp_request_cb(
          bd_addr, BT_TRANSPORT_BR_EDR, pairing_cb.pairing_type.variant, p_ssp_cfm_req->num_val,
          static_cast<int>(pairing_cb.pairing_type.algorithm));
}

static void btif_dm_ssp_key_notif_evt(tBTA_DM_SP_KEY_NOTIF* p_ssp_key_notif) {
  int dev_type;

  log::verbose("addr:{}", p_ssp_key_notif->bd_addr);

  /* Remote properties update */
  if (get_btm_client_interface().peer.BTM_GetPeerDeviceTypeFromFeatures(p_ssp_key_notif->bd_addr) ==
      BT_DEVICE_TYPE_DUMO) {
    dev_type = BT_DEVICE_TYPE_DUMO;
  } else if (!btif_get_device_type(p_ssp_key_notif->bd_addr, &dev_type)) {
    // Failed to get device type, defaulting to BR/EDR.
    dev_type = BT_DEVICE_TYPE_BREDR;
  }
  btif_update_remote_properties(p_ssp_key_notif->bd_addr, p_ssp_key_notif->bd_name,
                                p_ssp_key_notif->dev_class, (tBT_DEVICE_TYPE)dev_type);

  RawAddress bd_addr = p_ssp_key_notif->bd_addr;

  pairing_cb.transport = BT_TRANSPORT_BR_EDR;
  pairing_cb.pairing_type = {.algorithm = p_ssp_key_notif->pairing_algorithm,
                             .variant = PairingVariant::PASSKEY_NOTIFICATION};
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);
  pairing_cb.is_ssp = true;
  pairing_cb.auto_accepted = false;

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Ssp request",
                 std::format("passkey:{}", p_ssp_key_notif->passkey));
  // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
  // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
  // doesn't store variant, and have nothing for BLE only devices.
  std::optional<PairingType> existing_pairing_type = btif_storage_get_bredr_pairing_type(bd_addr);
  if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
      compare_pairing_type_for_downgrade(existing_pairing_type.value(), pairing_cb.pairing_type)) {
    // Reject the re-pairing.
    btif_dm_ssp_reply(bd_addr, PairingVariant::PASSKEY_CONFIRMATION, /*accept=*/0);
    return;
  }

  GetInterfaceToProfiles()->events->invoke_ssp_request_cb(
          bd_addr, BT_TRANSPORT_BR_EDR, pairing_cb.pairing_type.variant, p_ssp_key_notif->passkey,
          static_cast<int>(pairing_cb.pairing_type.algorithm));
}

/*******************************************************************************
 *
 * Function         btif_dm_auth_cmpl_evt
 *
 * Description      Executes authentication complete event in btif context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_auth_cmpl_evt(tBTA_DM_AUTH_CMPL* p_auth_cmpl) {
  bt_status_t status = BT_STATUS_FAIL;
  bt_bond_state_t state = BT_BOND_STATE_NONE;
  bool skip_sdp = false;
  RawAddress bd_addr = p_auth_cmpl->bd_addr;
  tBLE_ADDR_TYPE addr_type = p_auth_cmpl->addr_type;

  pairing_cb.fail_reason = p_auth_cmpl->fail_reason;
  pairing_cb.is_ctkd = (pairing_cb.is_ctkd || p_auth_cmpl->is_ctkd);
  log::info("device={}, bond state={}, success={}, key_present={}", bd_addr, pairing_cb.state,
            p_auth_cmpl->success, p_auth_cmpl->key_present);

  if (pairing_cb.state == BT_BOND_STATE_BONDING) {
    bluetooth::metrics::LogPairingType(bd_addr, pairing_cb.pairing_type.algorithm, false);
  }

  if (p_auth_cmpl->success) {
    pairing_cb.is_le_to_bredr_ctkd = p_auth_cmpl->is_ctkd;  // Update the flag for LE to BR/EDR CTKD
    if (p_auth_cmpl->is_ctkd) {
      // As we are doing LE to BREDR CTKD here, we need to set the bond type to persistent.
      pairing_cb.auto_accepted = false;
    }

    btm_set_bredr_bond_persistence(bd_addr, !pairing_cb.auto_accepted /*persistent*/);

    if (p_auth_cmpl->key_present) {
      if ((p_auth_cmpl->key_type < HCI_LKEY_TYPE_DEBUG_COMB) ||
          (p_auth_cmpl->key_type == HCI_LKEY_TYPE_AUTH_COMB) ||
          (p_auth_cmpl->key_type == HCI_LKEY_TYPE_CHANGED_COMB) ||
          (p_auth_cmpl->key_type == HCI_LKEY_TYPE_AUTH_COMB_P_256) || !pairing_cb.auto_accepted) {
        ASSERTC(!bd_addr.IsEmpty(), "bd_addr is empty", BT_STATUS_PARM_INVALID);
        log::debug("Storing link key. key_type=0x{:x}, auto_accepted={}", p_auth_cmpl->key_type,
                   pairing_cb.auto_accepted);
        bt_status_t ret =
                btif_storage_add_bredr_keys(bd_addr, pairing_cb.pairing_type, p_auth_cmpl->key,
                                            p_auth_cmpl->key_type, pairing_cb.pin_code_len);
        ASSERTC(ret == BT_STATUS_SUCCESS, "storing link key failed", ret);
      } else {
        log::debug("Temporary key. Not storing. key_type=0x{:x}, auto_accepted={}",
                   p_auth_cmpl->key_type, pairing_cb.auto_accepted);
        if (pairing_cb.auto_accepted) {
          log::debug("sending BT_BOND_STATE_NONE for Temp pairing");
          btif_storage_remove_bonded_device(bd_addr);
          bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_NONE,
                             pairing_cb.pairing_type);
          return;
        }
      }
    }

    // save remote info to iot conf file
    btif_iot_update_remote_info(p_auth_cmpl, false, pairing_cb.is_ssp);

    // We could have received a new link key without going through the pairing
    // flow.  If so, we don't want to perform SDP or any other operations on the
    // authenticated device. Also, make sure that the link key is not derived
    // from secure LTK, because we will need to perform SDP in case of link key
    // derivation to allow bond state change notification for the BR/EDR
    // transport so that the subsequent BR/EDR connections to the remote can use
    // the derived link key.
    if (p_auth_cmpl->bd_addr != pairing_cb.bd_addr && (!pairing_cb.ble_keys.penc_key.has_value())) {
      log::warn("skipping SDP for unknown device {}", p_auth_cmpl->bd_addr);
      return;
    }

    btif_storage_set_remote_addr_type(bd_addr, p_auth_cmpl->addr_type);

    int dev_type;
    if (get_btm_client_interface().peer.BTM_GetPeerDeviceTypeFromFeatures(bd_addr) ==
        BT_DEVICE_TYPE_DUMO) {
      dev_type = BT_DEVICE_TYPE_DUMO;
    } else {
      dev_type = p_auth_cmpl->dev_type;
    }

    bool is_crosskey = false;
    if (pairing_cb.state == BT_BOND_STATE_BONDING && p_auth_cmpl->is_ctkd) {
      log::debug("bonding initiated due to cross key pairing");
      is_crosskey = true;
      pairing_cb.pairing_type.algorithm = PairingAlgorithm::SC;

      pairing_cb.pairing_type.variant = p_auth_cmpl->ctkd_pairing_variant;
    }

    if (!is_crosskey) {
      btif_update_remote_properties(p_auth_cmpl->bd_addr, p_auth_cmpl->bd_name, kDevClassEmpty,
                                    dev_type);
    }

    pairing_cb.timeout_retries = 0;
    status = BT_STATUS_SUCCESS;
    state = BT_BOND_STATE_BONDED;
    bd_addr = p_auth_cmpl->bd_addr;

    if (check_sdp_bl(bd_addr) && btif_check_cod_hid(bd_addr)) {
      log::warn("skip SDP");
      skip_sdp = true;
    }
    if (!pairing_cb.is_local_initiated && skip_sdp) {
      bond_state_changed(status, bd_addr, BT_TRANSPORT_BR_EDR, state, pairing_cb.pairing_type);

      log::warn("Incoming HID Connection");
      bt_property_t prop;
      Uuid uuid = Uuid::From16Bit(UUID_SERVCLASS_HUMAN_INTERFACE);

      prop.type = BT_PROPERTY_UUIDS;
      prop.val = &uuid;
      prop.len = Uuid::kNumBytes128;

      GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
              BT_STATUS_SUCCESS, bd_addr, p_auth_cmpl->addr_type, 1, &prop);
    } else {
      /* If bonded due to cross-key, save the static address too*/
      if (is_crosskey) {
        log::debug("bonding initiated due to cross key, adding static address");
        pairing_cb.static_bdaddr = bd_addr;
        pairing_cb.is_repairing = pairing_cb.is_repairing || btm_is_bond_lost(bd_addr);
      }
      if (!is_crosskey || !(stack_config_get_interface()->get_pts_crosskey_sdp_disable())) {
        // Ensure inquiry is stopped before attempting service discovery
        btif_dm_cancel_discovery();

        /* Trigger SDP on the device */
        pairing_cb.sdp_attempts = 1;

        if (is_crosskey) {
          // If bonding occurred due to cross-key pairing, send address
          // consolidate callback
          BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Consolidate",
                         std::format("<=> {}", pairing_cb.bd_addr));
          GetInterfaceToProfiles()->events->invoke_address_consolidate_cb(pairing_cb.bd_addr,
                                                                          bd_addr);
        } else {
          bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDED,
                             pairing_cb.pairing_type);
        }

        if (!com_android_bluetooth_flags_pairing_decoupled() &&
            pairing_cb.sdp_over_classic ==
                    btif_dm_pairing_cb_t::ServiceDiscoveryState::NOT_STARTED) {
          pairing_cb.sdp_over_classic = btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED;

          /*  Check SDP needs to be delayed for this device  */
          if (com_android_bluetooth_flags_delay_sdp_after_pair() &&
              interop_match_addr(INTEROP_DELAY_SDP_AFTER_PAIR, bd_addr)) {
            log::warn("scheduling SDP for {} with 1000ms delay", bd_addr);
            do_in_main_thread_delayed(
                    base::BindOnce(
                            [](RawAddress bd_addr) {
                              if (get_security_client_interface().BTM_IsBonded(
                                          bd_addr, BT_TRANSPORT_BR_EDR)) {
                                btif_dm_get_remote_services(bd_addr, BT_TRANSPORT_BR_EDR);
                              } else {
                                log::info("device {} is no longer bonded, skipping SDP", bd_addr);
                              }
                            },
                            bd_addr),
                    1000ms);
          } else {
            log::info("scheduling SDP for {}", bd_addr);
            btif_dm_get_remote_services(bd_addr, BT_TRANSPORT_BR_EDR);
          }
        }
      }
    }
    // Do not call bond_state_changed_cb yet. Wait until remote service
    // discovery is complete
  } else {
    log::warn("Bonding failed with failure reason:{}",
              hci_reason_code_text(p_auth_cmpl->fail_reason));
    // Map the HCI fail reason  to  bt status
    switch (p_auth_cmpl->fail_reason) {
      case HCI_ERR_PAGE_TIMEOUT:
      case HCI_ERR_LMP_RESPONSE_TIMEOUT:
        if (interop_match_addr(INTEROP_AUTO_RETRY_PAIRING, bd_addr) && pairing_cb.timeout_retries) {
          log::warn("Pairing timeout; retrying ({}) ...", pairing_cb.timeout_retries);
          --pairing_cb.timeout_retries;
          if (addr_type == BLE_ADDR_RANDOM) {
            btif_dm_cb_create_bond_le(bd_addr, addr_type);
          } else {
            btif_dm_cb_create_bond(bd_addr, BT_TRANSPORT_AUTO);
          }
          return;
        }
        FALLTHROUGH_INTENDED; /* FALLTHROUGH */
      case HCI_ERR_CONNECTION_TOUT:
        status = BT_STATUS_RMT_DEV_DOWN;
        break;

      case HCI_ERR_PAIRING_NOT_ALLOWED:
        status = BT_STATUS_AUTH_REJECTED;
        break;

      /* map the auth failure codes, so we can retry pairing if necessary */
      case HCI_ERR_AUTH_FAILURE:
      case HCI_ERR_KEY_MISSING:
      case HCI_ERR_HOST_REJECT_SECURITY:
      case HCI_ERR_ENCRY_MODE_NOT_ACCEPTABLE:
      case HCI_ERR_UNIT_KEY_USED:
      case HCI_ERR_PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED:
      case HCI_ERR_INSUFFICIENT_SECURITY:
      case HCI_ERR_PEER_USER:
      case HCI_ERR_UNSPECIFIED:
        log::warn("Authentication fail:{}", hci_reason_code_text(p_auth_cmpl->fail_reason));
        if (pairing_cb.autopair_attempts == 1) {
          /* Create the Bond once again */
          log::warn("auto pair failed. Reinitiate Bond");
          if (addr_type == BLE_ADDR_RANDOM) {
            btif_dm_cb_create_bond_le(bd_addr, addr_type);
          } else {
            btif_dm_cb_create_bond(bd_addr, BT_TRANSPORT_AUTO);
          }
          return;
        } else {
          /* if autopair attempts are more than 1, or not attempted */
          status = BT_STATUS_AUTH_FAILURE;
        }
        break;

      default:
        status = BT_STATUS_UNHANDLED;
    }
    /* Special Handling for HID Devices */
    if (btif_check_cod_hid_major(bd_addr, COD_HID_POINTING)) {
      /* Remove Device as bonded in nvram as authentication failed */
      log::verbose("removing hid pointing device from nvram");
    }

    if (com_android_bluetooth_flags_reset_bond_loss_status()) {
      // Disconnect the link if repairing could not be started
      if (is_repairing(bd_addr) && p_auth_cmpl->fail_reason == HCI_ERR_ILLEGAL_COMMAND) {
        log::warn("Repairing could not be started, disconnecting the link");
        btif_dm_disconnect_acl(bd_addr,
                               BT_TRANSPORT_AUTO);  // Disconnect all connected transports
      }
    }

    // Report bond state change to java only if we are bonding to a device or
    // a device is removed from the pairing list.
    if (pairing_cb.state == BT_BOND_STATE_BONDING) {
      bond_state_changed(status, bd_addr, BT_TRANSPORT_BR_EDR, state, pairing_cb.pairing_type);
    }

    if (!com_android_bluetooth_flags_reset_bond_loss_status()) {
      // Disconnect the link if repairing failed to start. This should be done at the end, as if the
      // auth_cmpl failed because of any reason, it will be handled above (such as re-pairing
      // attempt). This reason: HCI_ERR_ILLEGAL_COMMAND is used to report AUTH_COMPL from
      // BTM_SecBond().
      if (is_repairing(bd_addr) && p_auth_cmpl->fail_reason == HCI_ERR_ILLEGAL_COMMAND) {
        log::info("Disconnecting the link, because create bond failed.");
        btif_dm_disconnect_acl(
                bd_addr,
                BT_TRANSPORT_AUTO);  // `btif_dm_disconnect_acl` will identify the transport.
      }
    }
  }
}

inline static bool ble_evt_type_is_connectable(uint16_t evt_type) {
  constexpr uint8_t BLE_EVT_CONNECTABLE_BIT = 0;
  return evt_type & (1 << BLE_EVT_CONNECTABLE_BIT);
}

/******************************************************************************
 *
 * Function         btif_dm_search_devices_evt
 *
 * Description      Executes search devices callback events in btif context
 *
 * Returns          void
 *
 *****************************************************************************/
static void btif_dm_search_devices_evt(tBTA_DM_SEARCH_EVT event, tBTA_DM_SEARCH* p_search_data) {
  log::verbose("event={}", dump_dm_search_event(event));

  switch (event) {
    case BTA_DM_NAME_READ_EVT: {
      btif_on_name_read(p_search_data->name_res.bd_addr, HCI_SUCCESS,
                        p_search_data->name_res.bd_name, true /* during_device_search */);
    } break;

    case BTA_DM_INQ_RES_EVT: {
      RawAddress& bdaddr = p_search_data->inq_res.bd_addr;
      tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
      if ((p_search_data->inq_res.device_type & BT_DEVICE_TYPE_BLE) != 0) {
        addr_type = p_search_data->inq_res.ble_addr_type;
      }

      // Do not update device properties of already bonded devices.
      if (get_security_client_interface().BTM_IsBonded(bdaddr, BT_TRANSPORT_AUTO)) {
        log::debug("Ignore device properties from discovery results for the bonded device: {}[{}]",
                   bdaddr, AddressTypeText(addr_type));

        bool restrict_report = bluetooth::os::GetSystemPropertyBool(
                "bluetooth.restrict_discovered_device.enabled", false);
        if (restrict_report && p_search_data->inq_res.device_type == BT_DEVICE_TYPE_BLE &&
            !ble_evt_type_is_connectable(p_search_data->inq_res.ble_evt_type)) {
          log::debug("Ble device {}[{}] is not connectable", bdaddr, AddressTypeText(addr_type));
          break;
        }

        std::vector<bt_property_t> bt_properties;
        bt_properties.push_back(bt_property_t{BT_PROPERTY_BDADDR, sizeof(bdaddr), &bdaddr});
        bt_properties.push_back(bt_property_t{BT_PROPERTY_REMOTE_RSSI,
                                              sizeof(p_search_data->inq_res.rssi),
                                              &(p_search_data->inq_res.rssi)});
        bt_properties.push_back(
                bt_property_t{BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type});

        // Report the advertised Service UUIDs.
        std::vector<uint8_t> uuids_value;
        add_advertised_uuids_to_properties(bt_properties, p_search_data->inq_res, uuids_value);
        GetInterfaceToProfiles()->events->invoke_device_found_cb(bt_properties.size(),
                                                                 bt_properties.data());
        break;
      }

      /* inquiry result */
      bt_bdname_t bdname;
      uint8_t remote_name_len = 0;
      uint8_t num_uuids = 0, max_num_uuid = 32;
      uint8_t uuid_list[32 * Uuid::kNumBytes16];

      if (p_search_data->inq_res.inq_result_type != BT_DEVICE_TYPE_BLE) {
        p_search_data->inq_res.remt_name_not_required =
                check_eir_remote_name(p_search_data, nullptr, nullptr);
      }

      log::verbose("addr:{}[{}] device_type=0x{:x}", bdaddr, AddressTypeText(addr_type),
                   p_search_data->inq_res.device_type);
      bdname.name[0] = 0;

      if (!check_eir_remote_name(p_search_data, bdname.name, &remote_name_len)) {
        get_cached_remote_name(p_search_data->inq_res.bd_addr, &bdname, &remote_name_len);
      }

      /* Check EIR for services */
      if (p_search_data->inq_res.p_eir) {
        if (!get_btm_client_interface().eir.BTM_GetEirUuidList(
                    p_search_data->inq_res.p_eir, p_search_data->inq_res.eir_len, Uuid::kNumBytes16,
                    &num_uuids, uuid_list, max_num_uuid)) {
          log::debug("Unable to find service uuids in EIR peer:{}[{}]", bdaddr,
                     AddressTypeText(addr_type));
        }
      }

      {
        std::vector<bt_property_t> bt_properties;
        uint32_t dev_type;
        bt_status_t status;

        /* RawAddress */
        bt_properties.push_back(bt_property_t{BT_PROPERTY_BDADDR, sizeof(bdaddr), &bdaddr});
        bt_properties.push_back(
                bt_property_t{BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type});

        /* BD_NAME */
        /* Don't send BDNAME if it is empty */
        if (bdname.name[0]) {
          bt_properties.push_back(
                  bt_property_t{BT_PROPERTY_BDNAME, strlen((char*)bdname.name), &bdname});
        }

        /* DEV_CLASS */
        uint32_t cod = devclass2uint(p_search_data->inq_res.dev_class);

        if (cod != 0) {
          /* Use the existing class of device when the one reported from inquiry
             is unclassified. Inquiry results coming from BLE can have an
             inferred device class based on the service uuids or appearance. We
             don't want this to replace the existing value below when we call
             btif_storage_add_remote_device */
          uint32_t old_cod = btif_get_cod(bdaddr);
          if (cod == COD_UNCLASSIFIED && old_cod != 0) {
            cod = old_cod;
          }

          if (old_cod != cod) {
            log::info("{}[{}] CoD: 0x{:06x} -> 0x{:06x}", bdaddr, AddressTypeText(addr_type),
                      old_cod, cod);
          }
          bt_properties.push_back(bt_property_t{BT_PROPERTY_CLASS_OF_DEVICE, sizeof(cod), &cod});
        }

        log::verbose("clock_offset is 0x{:x}", p_search_data->inq_res.clock_offset);
        if (p_search_data->inq_res.clock_offset & BTM_CLOCK_OFFSET_VALID) {
          btif_set_device_clockoffset(bdaddr, (int)p_search_data->inq_res.clock_offset);
        }

        /* DEV_TYPE */
        /* FixMe: Assumption is that bluetooth.h and BTE enums match */

        /* Verify if the device is dual mode in NVRAM */
        int stored_device_type = 0;
        if (btif_get_device_type(bdaddr, &stored_device_type) &&
            ((stored_device_type != BT_DEVICE_TYPE_BREDR &&
              p_search_data->inq_res.device_type == BT_DEVICE_TYPE_BREDR) ||
             (stored_device_type != BT_DEVICE_TYPE_BLE &&
              p_search_data->inq_res.device_type == BT_DEVICE_TYPE_BLE))) {
          dev_type = (bt_device_type_t)BT_DEVICE_TYPE_DUMO;
        } else {
          dev_type = (bt_device_type_t)p_search_data->inq_res.device_type;
        }

        bt_properties.push_back(
                bt_property_t{BT_PROPERTY_TYPE_OF_DEVICE, sizeof(dev_type), &dev_type});
        /* RSSI */
        bt_properties.push_back(bt_property_t{BT_PROPERTY_REMOTE_RSSI, sizeof(int8_t),
                                              &(p_search_data->inq_res.rssi)});

        /* CSIP supported device */
        bt_properties.push_back(bt_property_t{BT_PROPERTY_REMOTE_IS_COORDINATED_SET_MEMBER,
                                              sizeof(bool), &(p_search_data->inq_res.include_rsi)});

        // The default negative value means ASHA capability not found.
        // A non-negative value represents ASHA capability information is valid.
        // Because ASHA's capability is 1 byte, so int16_t is large enough.
        int16_t asha_capability = -1;

        // contains ASHA truncated HiSyncId if asha_capability is non-negative
        uint32_t asha_truncated_hi_sync_id = 0;

        get_asha_service_data(p_search_data->inq_res, asha_capability, asha_truncated_hi_sync_id);

        bt_properties.push_back(bt_property_t{BT_PROPERTY_REMOTE_ASHA_CAPABILITY, sizeof(int16_t),
                                              &asha_capability});

        bt_properties.push_back(bt_property_t{BT_PROPERTY_REMOTE_ASHA_TRUNCATED_HISYNCID,
                                              sizeof(uint32_t), &asha_truncated_hi_sync_id});

        /* Cache EIR queried services */
        if (num_uuids > 0) {
          uint16_t* p_uuid16 = (uint16_t*)uuid_list;
          auto uuid_iter = eir_uuids_cache.find(bdaddr);
          if (uuid_iter == eir_uuids_cache.end()) {
            auto triple = eir_uuids_cache.try_emplace(bdaddr, std::set<Uuid>{});
            uuid_iter = std::get<0>(triple);
          }
          log::info("EIR UUIDs for {}[{}]", bdaddr, AddressTypeText(addr_type));
          for (int i = 0; i < num_uuids; ++i) {
            Uuid uuid = Uuid::From16Bit(p_uuid16[i]);
            log::info("{}", uuid.ToString());
            uuid_iter->second.insert(uuid);
          }
        }

        // Scope needs to persist until `invoke_device_found_cb` below.
        std::vector<uint8_t> uuids_value;
        add_advertised_uuids_to_properties(bt_properties, p_search_data->inq_res, uuids_value);

        LeAppearance appearance = LE_APPEARANCE_UNKNOWN;
        if (check_eir_appearance(p_search_data, &appearance)) {
          bt_properties.push_back(
                  bt_property_t{BT_PROPERTY_APPEARANCE, sizeof(appearance), &appearance});
        }

        status = btif_storage_add_remote_device(bdaddr, bt_properties.size(), bt_properties.data());
        ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote device (inquiry)", status);
        status = btif_storage_set_remote_addr_type(bdaddr, addr_type);
        ASSERTC(status == BT_STATUS_SUCCESS, "failed to save remote addr type (inquiry)", status);

        bool restrict_report = bluetooth::os::GetSystemPropertyBool(
                "bluetooth.restrict_discovered_device.enabled", false);
        if (restrict_report && p_search_data->inq_res.device_type == BT_DEVICE_TYPE_BLE &&
            !ble_evt_type_is_connectable(p_search_data->inq_res.ble_evt_type)) {
          log::debug("Ble device {}[{}] is not connectable", bdaddr, AddressTypeText(addr_type));
          break;
        }

        /* Callback to notify upper layer of device */
        GetInterfaceToProfiles()->events->invoke_device_found_cb(bt_properties.size(),
                                                                 bt_properties.data());
      }
    } break;

    case BTA_DM_DISC_CMPL_EVT: {
      btif_dm_report_discovery_state_change(BT_DISCOVERY_STOPPED);
    } break;
    case BTA_DM_SEARCH_CANCEL_CMPL_EVT: {
      /* if inquiry is not in progress and we get a cancel event, then
       * it means we are done with inquiry, but remote_name fetches are in
       * progress
       *
       * if inquiry  is in progress, then we don't want to act on this
       * cancel_cmpl_evt
       * but instead wait for the cancel_cmpl_evt via the Busy Level
       *
       */
      if (!btif_dm_inquiry_in_progress) {
        btif_dm_report_discovery_state_change(BT_DISCOVERY_STOPPED);
      }
    } break;
    default:
      log::warn("Unhandled event:{}", bta_dm_search_evt_text(event));
      break;
  }
}

/*******************************************************************************
 *
 * Function         add_advertised_uuids_to_properties
 *
 * Description      This function adds two properties into the given BT properties:
 *                  - Discovery result type (BT_PROPERTY_DISCOVERY_RESULT_TYPE)
 *                  - UUID data if it exists, or reason why it doesn't exist
 *
 * Parameters       bt_properties - The vector to store the properties
 *                  inq_res - Inquiry result for the device
 *                  uuids_value - An empty list to store uuid values
 *                                (To maintain variable scope until invoke_device_found_cb)
 ******************************************************************************/
static void add_advertised_uuids_to_properties(std::vector<bt_property_t>& bt_properties,
                                               tBTA_DM_INQ_RES& inq_res,
                                               std::vector<uint8_t>& uuids_value) {
  if (!uuids_value.empty()) {
    log::error("uuids_value is not empty!");
    return;
  }

  const RawAddress bdaddr = inq_res.bd_addr;
  log::debug("Inquiry result type: {} ({})", inq_res.inq_result_type, bdaddr);
  bt_properties.push_back(bt_property_t{BT_PROPERTY_DISCOVERY_RESULT_TYPE,
                                        sizeof(inq_res.inq_result_type), &inq_res.inq_result_type});

  if (inq_res.p_eir) {
    std::list<Uuid> uuids;
    bool uuid_type_exists =
            btif_extract_uuids_in_adv_data(inq_res.p_eir, inq_res.eir_len, bdaddr, &uuids);

    for (auto uuid : uuids) {
      auto uuid_128bit = uuid.To128BitBE();
      uuids_value.insert(uuids_value.end(), uuid_128bit.begin(), uuid_128bit.end());
    }

    if (uuids_value.empty()) {
      if (uuid_type_exists) {
        log::debug("UUID types exist, but uuid list is empty");
        uuids_value.push_back(BT_REASON_FOR_NO_UUIDS_EMPTY_UUID_LIST);
      } else {
        log::debug("No UUID types exist");
        uuids_value.push_back(BT_REASON_FOR_NO_UUIDS_NO_UUID_TYPES_EXIST);
      }
    }

    tBT_TRANSPORT last_inq_result_transport = inq_res.last_inq_result_transport;
    log::debug("last_inq_result_transport={}", bt_transport_text(last_inq_result_transport));

    bt_property_type_t property_type = (last_inq_result_transport == BT_TRANSPORT_LE)
                                               ? BT_PROPERTY_UUIDS_FROM_LE_ADVERTISING_DATA
                                               : BT_PROPERTY_UUIDS_FROM_EXTENDED_INQUIRY_RESPONSE;

    bt_properties.push_back(
            bt_property_t{property_type, uuids_value.size(), (void*)uuids_value.data()});
  }
}

/*******************************************************************************
 *
 * Function         btif_extract_uuids_in_adv_data
 *
 * Description      This function parses BLE advertising data (AD) or EIR and returns UUID list.
 *                  The list is merged list of 'Service UUID' and 'Service Data (AD only)',
 *                  for all types of UUID length (16/32/128 bit).
 *                  Maximum 32 UUIDs will be returned.
 *
 * Parameters       p_ad - BLE Advertising data or EIR
 *                  ad_len - AD or EIR length
 *                  bdaddr - Address of the BLE device
 *                  p_uuid_list - An empty list to return uuids
 *
 * Returns          Whether it contains 'Service UUID' and 'Service Data' type or not,
 *                  regardless of whether the actual UUID list is empty.
 *                  Also returns false if p_uuid_list is invalid (i.e. not empty or points to null).
 *
 ******************************************************************************/
static bool btif_extract_uuids_in_adv_data(const uint8_t* p_ad, size_t ad_len,
                                           const RawAddress& bdaddr, std::list<Uuid>* p_uuid_list) {
  if (p_uuid_list == nullptr || !p_uuid_list->empty()) {
    log::error("p_uuid_list is null or not empty");
    return false;
  }

  const size_t kMaxNumOfUuids = 32;
  size_t remaining_uuid_slots = kMaxNumOfUuids;

  bool uuid_type_exists = false;

  // UUIDs from Service UUID
  // 16bit UUIDs
  {
    uint8_t num_of_uuids = 0;
    uint8_t uuid_list[kMaxNumOfUuids * Uuid::kNumBytes16];

    if (get_btm_client_interface().eir.BTM_GetEirUuidList(p_ad, ad_len, Uuid::kNumBytes16,
                                                          &num_of_uuids, uuid_list,
                                                          remaining_uuid_slots) != 0) {
      uuid_type_exists = true;

      uint16_t* p_uuid16 = (uint16_t*)uuid_list;
      log::debug("16-bit UUIDs for {} (from Service UUID)", bdaddr);
      for (int i = 0; i < num_of_uuids; i++) {
        Uuid uuid = Uuid::From16Bit(p_uuid16[i]);
        log::debug("{}", uuid.ToString());
        if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) != p_uuid_list->end()) {
          log::debug("Ignoring duplicate UUID: {}", uuid);
        } else {
          p_uuid_list->push_back(uuid);
          remaining_uuid_slots--;
        }
      }
    }
  }

  // 32bit UUIDs
  if (remaining_uuid_slots > 0) {
    uint8_t num_uuids = 0;
    uint8_t uuid_list[kMaxNumOfUuids * Uuid::kNumBytes32];

    if (get_btm_client_interface().eir.BTM_GetEirUuidList(p_ad, ad_len, Uuid::kNumBytes32,
                                                          &num_uuids, uuid_list,
                                                          remaining_uuid_slots) != 0) {
      uuid_type_exists = true;

      uint32_t* p_uuid32 = (uint32_t*)uuid_list;
      log::debug("32-bit UUIDs for {} (from Service UUID)", bdaddr);
      for (int i = 0; i < num_uuids; i++) {
        Uuid uuid = Uuid::From32Bit(p_uuid32[i]);
        log::debug("{}", uuid.ToString());
        if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) != p_uuid_list->end()) {
          log::debug("Ignoring duplicate UUID: {}", uuid);
        } else {
          p_uuid_list->push_back(uuid);
          remaining_uuid_slots--;
        }
      }
    }
  }

  // 128bit UUIDs
  if (remaining_uuid_slots > 0) {
    uint8_t num_uuids = 0;
    uint8_t uuid_list[kMaxNumOfUuids * Uuid::kNumBytes128];

    if (get_btm_client_interface().eir.BTM_GetEirUuidList(p_ad, ad_len, Uuid::kNumBytes128,
                                                          &num_uuids, uuid_list,
                                                          remaining_uuid_slots) != 0) {
      uuid_type_exists = true;

      uint8_t* p_uuid128 = (uint8_t*)uuid_list;
      log::debug("128-bit UUIDs for {} (from Service UUID)", bdaddr);
      for (int i = 0; i < num_uuids; i++) {
        // Reversed to big-endian format in BTM_GetEirUuidList, so use Uuid::From128BitBE.
        Uuid uuid = Uuid::From128BitBE(p_uuid128 + 16 * i);
        log::debug("{}", uuid.ToString());
        if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) != p_uuid_list->end()) {
          log::debug("Ignoring duplicate UUID: {}", uuid);
        } else {
          p_uuid_list->push_back(uuid);
          remaining_uuid_slots--;
        }
      }
    }
  }

  // UUIDs from Service Data (Only for AD)
  if (remaining_uuid_slots > 0) {
    if (com_android_bluetooth_flags_improve_advertise_data_parser_api()) {
      std::span<const uint8_t> ad(p_ad, ad_len);

      // 16bit UUIDs
      {
        bool found = false;
        AdvertiseDataParser::ForEachField(
                ad, HCI_EIR_SERVICE_DATA_16BITS_UUID_TYPE,
                [&found, &uuid_type_exists, &bdaddr, p_uuid_list,
                 &remaining_uuid_slots](std::span<const uint8_t> fieldData) -> bool {
                  if (remaining_uuid_slots == 0) {
                    return false;  // Break
                  }
                  if (fieldData.size() < 2) {
                    return true;  // Continue
                  }
                  if (!found) {
                    log::debug("16-bit UUIDs for {} (from Service Data)", bdaddr);
                    found = true;
                    uuid_type_exists = true;
                  }
                  Uuid uuid = Uuid::From16Bit(fieldData[0] | (fieldData[1] << 8));
                  log::debug("{}", uuid.ToString());
                  if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) !=
                      p_uuid_list->end()) {
                    log::debug("Ignoring duplicate UUID: {}", uuid);
                  } else {
                    p_uuid_list->push_back(uuid);
                    remaining_uuid_slots--;
                  }
                  return true;  // Continue
                });
      }

      // 32bit UUIDs
      if (remaining_uuid_slots > 0) {
        bool found = false;
        AdvertiseDataParser::ForEachField(
                ad, HCI_EIR_SERVICE_DATA_32BITS_UUID_TYPE,
                [&found, &uuid_type_exists, &bdaddr, p_uuid_list,
                 &remaining_uuid_slots](std::span<const uint8_t> fieldData) -> bool {
                  if (remaining_uuid_slots == 0) {
                    return false;  // Break
                  }
                  if (fieldData.size() < 4) {
                    return true;  // Continue
                  }
                  if (!found) {
                    log::debug("32-bit UUIDs for {} (from Service Data)", bdaddr);
                    found = true;
                    uuid_type_exists = true;
                  }
                  uint32_t uuid_val = static_cast<uint32_t>(fieldData[0]) |
                                      (static_cast<uint32_t>(fieldData[1]) << 8) |
                                      (static_cast<uint32_t>(fieldData[2]) << 16) |
                                      (static_cast<uint32_t>(fieldData[3]) << 24);
                  Uuid uuid = Uuid::From32Bit(uuid_val);
                  log::debug("{}", uuid.ToString());
                  if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) !=
                      p_uuid_list->end()) {
                    log::debug("Ignoring duplicate UUID: {}", uuid);
                  } else {
                    p_uuid_list->push_back(uuid);
                    remaining_uuid_slots--;
                  }
                  return true;  // Continue
                });
      }

      // 128bit UUIDs
      if (remaining_uuid_slots > 0) {
        bool found = false;
        AdvertiseDataParser::ForEachField(
                ad, HCI_EIR_SERVICE_DATA_128BITS_UUID_TYPE,
                [&found, &uuid_type_exists, &bdaddr, p_uuid_list,
                 &remaining_uuid_slots](std::span<const uint8_t> fieldData) -> bool {
                  if (remaining_uuid_slots == 0) {
                    return false;  // Break
                  }
                  if (fieldData.size() < 16) {
                    return true;  // Continue
                  }
                  if (!found) {
                    log::debug("128-bit UUIDs for {} (from Service Data)", bdaddr);
                    found = true;
                    uuid_type_exists = true;
                  }
                  Uuid uuid = Uuid::From128BitLE(fieldData.data());
                  log::debug("{}", uuid.ToString());
                  if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) !=
                      p_uuid_list->end()) {
                    log::debug("Ignoring duplicate UUID: {}", uuid);
                  } else {
                    p_uuid_list->push_back(uuid);
                    remaining_uuid_slots--;
                  }
                  return true;  // Continue
                });
      }
    } else {
      // 16bit UUIDs
      {
        const uint8_t* p_service_data = nullptr;
        uint8_t service_data_len = 0;
        size_t position = 0;

        bool found = false;
        while ((p_service_data = AdvertiseDataParser::GetFieldByType(
                        p_ad, ad_len, HCI_EIR_SERVICE_DATA_16BITS_UUID_TYPE, &service_data_len,
                        &position)) &&
               remaining_uuid_slots > 0) {
          if (service_data_len < 2) {
            continue;
          }

          if (!found) {
            log::debug("16-bit UUIDs for {} (from Service Data)", bdaddr);
            found = true;
            uuid_type_exists = true;
          }

          uint16_t* p_uuid16 = (uint16_t*)p_service_data;
          Uuid uuid = Uuid::From16Bit(p_uuid16[0]);
          log::debug("{}", uuid.ToString());
          if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) != p_uuid_list->end()) {
            log::debug("Ignoring duplicate UUID: {}", uuid);
          } else {
            p_uuid_list->push_back(uuid);
            remaining_uuid_slots--;
          }
        }
      }

      // 32bit UUIDs
      {
        const uint8_t* p_service_data = nullptr;
        uint8_t service_data_len = 0;
        size_t position = 0;

        bool found = false;
        while ((p_service_data = AdvertiseDataParser::GetFieldByType(
                        p_ad, ad_len, HCI_EIR_SERVICE_DATA_32BITS_UUID_TYPE, &service_data_len,
                        &position)) &&
               remaining_uuid_slots > 0) {
          if (service_data_len < 4) {
            continue;
          }

          if (!found) {
            log::debug("32-bit UUIDs for {} (from Service Data)", bdaddr);
            found = true;
            uuid_type_exists = true;
          }

          uint32_t* p_uuid32 = (uint32_t*)p_service_data;
          Uuid uuid = Uuid::From32Bit(p_uuid32[0]);
          log::debug("{}", uuid.ToString());
          if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) != p_uuid_list->end()) {
            log::debug("Ignoring duplicate UUID: {}", uuid);
          } else {
            p_uuid_list->push_back(uuid);
            remaining_uuid_slots--;
          }
        }
      }

      // 128bit UUIDs
      {
        const uint8_t* p_service_data = nullptr;
        uint8_t service_data_len = 0;
        size_t position = 0;

        bool found = false;
        while ((p_service_data = AdvertiseDataParser::GetFieldByType(
                        p_ad, ad_len, HCI_EIR_SERVICE_DATA_128BITS_UUID_TYPE, &service_data_len,
                        &position)) &&
               remaining_uuid_slots > 0) {
          if (service_data_len < 16) {
            continue;
          }

          if (!found) {
            log::debug("128-bit UUIDs for {} (from Service Data)", bdaddr);
            found = true;
            uuid_type_exists = true;
          }

          uint8_t* p_uuid128 = (uint8_t*)p_service_data;
          Uuid uuid = Uuid::From128BitLE(p_uuid128);
          log::debug("{}", uuid.ToString());
          if (std::find(p_uuid_list->begin(), p_uuid_list->end(), uuid) != p_uuid_list->end()) {
            log::debug("Ignoring duplicate UUID: {}", uuid);
          } else {
            p_uuid_list->push_back(uuid);
            remaining_uuid_slots--;
          }
        }
      }
    }
  }

  log::debug("Remaining UUID slots: {}", remaining_uuid_slots);
  return uuid_type_exists;
}

/* Returns true if |uuid| should be passed as device property */
bool btif_is_interesting_le_service(const bluetooth::Uuid& uuid) {
  return uuid.As16Bit() == UUID_SERVCLASS_LE_HID || uuid == UUID_HEARING_AID || uuid == UUID_VC ||
         uuid == UUID_CSIS ||
         (uuid == UUID_GMCS &&
          com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer()) ||
         uuid == UUID_LE_AUDIO || uuid == UUID_LE_MIDI || uuid == UUID_HAS || uuid == UUID_BASS ||
         uuid == UUID_BATTERY || uuid == ANDROID_HEADTRACKER_SERVICE_UUID || uuid == UUID_GMAP;
}

static bool btif_should_ignore_uuid(const Uuid& uuid) { return uuid.IsEmpty() || uuid.IsBase(); }

static bool btif_is_gatt_service_discovery_post_pairing(const RawAddress bd_addr) {
  return (bd_addr == pairing_cb.bd_addr || bd_addr == pairing_cb.static_bdaddr) &&
         (pairing_cb.gatt_over_le == btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED);
}

static void btif_merge_existing_uuids(const RawAddress& addr, std::set<Uuid>* uuids,
                                      tBT_TRANSPORT transport = BT_TRANSPORT_BR_EDR) {
  std::vector<Uuid> existing_uuids = btif_storage_get_services(addr, transport);

  for (const auto& uuid : existing_uuids) {
    if (btif_should_ignore_uuid(uuid)) {
      continue;
    }

    uuids->insert(uuid);
  }
}

static void btif_on_service_discovery_results_(RawAddress bd_addr,
                                               const std::vector<bluetooth::Uuid>& uuids_param,
                                               tBTA_STATUS result) {
  std::set<Uuid> uuids;
  bool a2dp_sink_capable = false;

  bool results_for_bonding_device =
          (bd_addr == pairing_cb.bd_addr || bd_addr == pairing_cb.static_bdaddr);

  if (results_for_bonding_device && result != BTA_SUCCESS &&
      (pairing_cb.state == BT_BOND_STATE_BONDED || pairing_cb.sdp_attempts) &&
      pairing_cb.sdp_attempts < BTIF_DM_MAX_SDP_ATTEMPTS_AFTER_PAIRING) {
    if (pairing_cb.sdp_attempts) {
      log::warn("SDP failed after bonding re-attempting for {}", bd_addr);
      pairing_cb.sdp_attempts++;
      bluetooth::metrics::LogSDPComplete(bd_addr, result);
      btif_dm_get_remote_services(bd_addr, BT_TRANSPORT_BR_EDR);
    } else {
      log::warn("SDP triggered by someone failed when bonding");
    }
    return;
  }

  if (results_for_bonding_device) {
    // success for SDP
    bluetooth::metrics::LogSDPComplete(bd_addr, tBTA_STATUS::BTA_SUCCESS);
    log::info("SDP finished for {}", bd_addr);
    if (pairing_cb.sdp_over_classic == btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED) {
      pairing_cb.sdp_over_classic = btif_dm_pairing_cb_t::ServiceDiscoveryState::FINISHED;
    }
  }

  std::vector<uint8_t> bredr_property_value;
  std::vector<uint8_t> le_property_value;
  bt_property_t uuid_props[2] = {};
  bt_property_t& bredr_prop = uuid_props[0];
  bt_property_t& le_prop = uuid_props[1];

  if ((result == BTA_SUCCESS) && !uuids_param.empty()) {
    log::info("New UUIDs for {}", bd_addr);
    for (const auto& uuid : uuids_param) {
      if (btif_should_ignore_uuid(uuid)) {
        continue;
      }
      log::info("uuid:{}", uuid.ToString());
      uuids.insert(uuid);
    }

    if (results_for_bonding_device) {
      btif_merge_existing_uuids(pairing_cb.static_bdaddr, &uuids);
      btif_merge_existing_uuids(pairing_cb.bd_addr, &uuids);
    } else {
      btif_merge_existing_uuids(bd_addr, &uuids);
    }

    for (auto& uuid : uuids) {
      auto uuid_128bit = uuid.To128BitBE();
      bredr_property_value.insert(bredr_property_value.end(), uuid_128bit.begin(),
                                  uuid_128bit.end());
      if (uuid == UUID_A2DP_SINK) {
        a2dp_sink_capable = true;
      }
    }

    bredr_prop = {BT_PROPERTY_UUIDS, (Uuid::kNumBytes128 * uuids.size()),
                  (void*)bredr_property_value.data()};

    bt_status_t ret = btif_storage_set_remote_device_property(bd_addr, &bredr_prop);
    ASSERTC(ret == BT_STATUS_SUCCESS, "storing remote classic services failed", ret);

    std::set<Uuid> le_uuids;
    if (results_for_bonding_device) {
      btif_merge_existing_uuids(pairing_cb.static_bdaddr, &le_uuids, BT_TRANSPORT_LE);
      btif_merge_existing_uuids(pairing_cb.bd_addr, &le_uuids, BT_TRANSPORT_LE);
    } else {
      btif_merge_existing_uuids(bd_addr, &le_uuids, BT_TRANSPORT_LE);
    }

    for (auto& uuid : le_uuids) {
      auto uuid_128bit = uuid.To128BitBE();
      le_property_value.insert(le_property_value.end(), uuid_128bit.begin(), uuid_128bit.end());
    }
    le_prop = {BT_PROPERTY_UUIDS_LE, (Uuid::kNumBytes128 * le_uuids.size()),
               (void*)le_property_value.data()};
  }

  bool skip_reporting_wait_for_le = false;
  /* If we are doing service discovery for device that just bonded, that is
   * capable of a2dp, and both sides can do LE Audio, and it haven't
   * finished GATT over LE yet, then wait for LE service discovery to finish
   * before before passing services to upper layers. */
  if (results_for_bonding_device && a2dp_sink_capable &&
      pairing_cb.gatt_over_le != btif_dm_pairing_cb_t::ServiceDiscoveryState::FINISHED &&
      is_le_audio_capable(bd_addr)) {
    skip_reporting_wait_for_le = true;
  }

  /* onUuidChanged requires getBondedDevices to be populated.
  ** bond_state_changed needs to be sent prior to remote_device_property
  */
  size_t num_eir_uuids = 0U;
  Uuid uuid = {};
  if (results_for_bonding_device && pairing_cb.state == BT_BOND_STATE_BONDED &&
      pairing_cb.sdp_attempts) {
    log::info("SDP search done for {}", bd_addr);
    pairing_cb.sdp_attempts = 0;

    // Send UUIDs discovered through EIR to Java to unblock pairing intent
    // when SDP failed
    if (result != BTA_SUCCESS) {
      auto uuids_iter = eir_uuids_cache.find(bd_addr);
      if (uuids_iter != eir_uuids_cache.end()) {
        num_eir_uuids = uuids_iter->second.size();
        log::info("SDP failed, send {} EIR UUIDs to unblock bonding {}", num_eir_uuids, bd_addr);
        for (auto eir_uuid : uuids_iter->second) {
          auto uuid_128bit = eir_uuid.To128BitBE();
          bredr_property_value.insert(bredr_property_value.end(), uuid_128bit.begin(),
                                      uuid_128bit.end());
        }
        eir_uuids_cache.erase(uuids_iter);
      }
      if (num_eir_uuids > 0) {
        bredr_prop.val = (void*)bredr_property_value.data();
        bredr_prop.len = num_eir_uuids * Uuid::kNumBytes128;
      } else {
        log::warn("SDP failed and we have no EIR UUIDs to report either");
        bredr_prop.val = &uuid;
        bredr_prop.len = Uuid::kNumBytes128;
      }
    }

    if (!skip_reporting_wait_for_le) {
      // Both SDP and bonding are done, clear pairing control block in case
      // it is not already cleared
      clear_pairing_cb();
    }
  }

  const tBTA_STATUS bta_status = result;
  BTM_LogHistory(kBtmLogTagSdp, bd_addr, "Discovered services",
                 std::format("bta_status:{} sdp_uuids:{} eir_uuids:{}", bta_status_text(bta_status),
                             uuids_param.size(), num_eir_uuids));

  if (!uuids_param.empty() || num_eir_uuids != 0) {
    if (skip_reporting_wait_for_le) {
      log::info(
              "Bonding LE Audio sink - must wait for le services discovery to pass "
              "all services to java {}",
              bd_addr);
      /* For LE Audio capable devices, we care more about passing GATT LE
       * services than about just finishing pairing. Service discovery
       * should be scheduled when LE pairing finishes, by call to
       * btif_dm_get_remote_services(bd_addr, BT_TRANSPORT_LE) */
      return;
    }

    tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
    bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
    btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);

    /* Send the event to the BTIF */
    GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
            BT_STATUS_SUCCESS, bd_addr, addr_type, ARRAY_SIZE(uuid_props), uuid_props);
  }
}

static void btif_on_service_discovery_results(RawAddress bd_addr,
                                              const std::vector<bluetooth::Uuid>& uuids_param,
                                              tBTA_STATUS result) {
  if (!com_android_bluetooth_flags_pairing_decoupled()) {
    btif_on_service_discovery_results_(bd_addr, uuids_param, result);
    return;
  }

  std::set<Uuid> uuids;

  std::vector<uint8_t> bredr_property_value;
  std::vector<uint8_t> le_property_value;
  bt_property_t uuid_props[2] = {};
  bt_property_t& bredr_prop = uuid_props[0];
  bt_property_t& le_prop = uuid_props[1];

  if (result == BTA_SUCCESS && !uuids_param.empty()) {
    log::info("New UUIDs for {}", bd_addr);
    for (const auto& uuid : uuids_param) {
      if (btif_should_ignore_uuid(uuid)) {
        continue;
      }
      log::info("uuid:{}", uuid.ToString());
      uuids.insert(uuid);
    }

    RawAddress identity_addr = bd_addr;
    const BtmDevice* btm_device = btm_find_dev(bd_addr);
    if (btm_device != nullptr && !btm_device->ble.identity_address_with_type.bda.IsEmpty()) {
      identity_addr = btm_device->ble.identity_address_with_type.bda;
    }

    btif_merge_existing_uuids(bd_addr, &uuids);
    if (bd_addr != identity_addr) {
      btif_merge_existing_uuids(identity_addr, &uuids);
    }

    bredr_property_value.reserve(Uuid::kNumBytes128 * uuids.size());
    for (auto& uuid : uuids) {
      auto uuid_128bit = uuid.To128BitBE();
      bredr_property_value.insert(bredr_property_value.end(), uuid_128bit.begin(),
                                  uuid_128bit.end());
    }

    bredr_prop = {BT_PROPERTY_UUIDS, (Uuid::kNumBytes128 * uuids.size()),
                  (void*)bredr_property_value.data()};

    bt_status_t ret = btif_storage_set_remote_device_property(bd_addr, &bredr_prop);
    ASSERTC(ret == BT_STATUS_SUCCESS, "storing remote classic services failed", ret);

    std::set<Uuid> le_uuids;
    btif_merge_existing_uuids(bd_addr, &le_uuids, BT_TRANSPORT_LE);
    if (bd_addr != identity_addr) {
      btif_merge_existing_uuids(identity_addr, &le_uuids, BT_TRANSPORT_LE);
    }

    le_property_value.reserve(Uuid::kNumBytes128 * le_uuids.size());
    for (auto& uuid : le_uuids) {
      auto uuid_128bit = uuid.To128BitBE();
      le_property_value.insert(le_property_value.end(), uuid_128bit.begin(), uuid_128bit.end());
    }
    le_prop = {BT_PROPERTY_UUIDS_LE, (Uuid::kNumBytes128 * le_uuids.size()),
               (void*)le_property_value.data()};

    tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
    bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
    btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);

    /* Send the event to the BTIF */
    GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
            BT_STATUS_SUCCESS, bd_addr, addr_type, ARRAY_SIZE(uuid_props), uuid_props);
  }

  const tBTA_STATUS bta_status = result;
  BTM_LogHistory(kBtmLogTagSdp, bd_addr, "Discovered services",
                 std::format("bta_status:{} sdp_uuids:{}", bta_status_text(bta_status),
                             uuids_param.size()));
}

static void btif_on_gatt_results_(RawAddress bd_addr, std::vector<bluetooth::Uuid>& services,
                                  bool is_transport_le) {
  RawAddress static_addr_copy = pairing_cb.static_bdaddr;
  bool lea_supported = is_le_audio_capable(bd_addr);

  if (is_transport_le) {
    log::info("New GATT over LE UUIDs for {}", bd_addr);
    BTM_LogHistory(kBtmLogTag, bd_addr, "Discovered GATT services using LE transport");
    if (btif_is_gatt_service_discovery_post_pairing(bd_addr)) {
      pairing_cb.gatt_over_le = btif_dm_pairing_cb_t::ServiceDiscoveryState::FINISHED;

      if (pairing_cb.sdp_over_classic != btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED) {
        // Both SDP and bonding are either done, or not scheduled,
        // we are safe to clear the service discovery part of CB.
        clear_pairing_cb();
      }

      if (lea_supported) {
        /* LE Audio profile should relax parameters when it connects. If
         * profile is not enabled, relax parameters after timeout. */
        log::debug("Scheduling conn params unlock for {}", bd_addr);
        do_in_main_thread_delayed(
                base::BindOnce(
                        [](RawAddress bd_addr) {
                          if (!stack_is_running()) {
                            log::info("Stack is not running, skipping conn params unlock for {}",
                                      bd_addr);
                            return;
                          }
                          stack::l2cap::get_interface().L2CA_LockBleConnParamsForProfileConnection(
                                  bd_addr, false);
                        },
                        bd_addr),
                15s);
      }
    }
  } else {
    log::debug("New GATT over SDP UUIDs for {}", bd_addr);
    BTM_LogHistory(kBtmLogTag, bd_addr, "Discovered GATT services using SDP transport");
  }

  std::set<Uuid> uuids;
  for (Uuid uuid : services) {
    if (btif_is_interesting_le_service(uuid)) {
      if (btif_should_ignore_uuid(uuid)) {
        continue;
      }
      log::info("index:{} uuid:{}", static_cast<int>(uuids.size()), uuid.ToString());
      uuids.insert(uuid);
    }
  }

  if (uuids.empty()) {
    log::info("No well known GATT services discovered");

    /* If services were returned as part of SDP discovery, we will
     * immediately send them with rest of SDP results in
     * on_service_discovery_results
     */
    if (!is_transport_le) {
      return;
    }

    if (!lea_supported) {
      log::info("LE audio not supported, no need to report any UUIDs");
      return;
    }
    log::info("Will return Classic SDP results, if done, to unblock bonding");
  }

  std::vector<bt_property_t> prop;
  std::vector<uint8_t> property_value;

  for (auto& uuid : uuids) {
    auto uuid_128bit = uuid.To128BitBE();
    property_value.insert(property_value.end(), uuid_128bit.begin(), uuid_128bit.end());
  }

  prop.push_back(bt_property_t{(is_transport_le) ? BT_PROPERTY_UUIDS_LE : BT_PROPERTY_UUIDS,
                               (Uuid::kNumBytes128 * uuids.size()), (void*)property_value.data()});

  /* Also write this to the NVRAM */
  bt_status_t ret = btif_storage_set_remote_device_property(bd_addr, &prop[0]);
  ASSERTC(ret == BT_STATUS_SUCCESS, "storing remote services failed", ret);

  if (!is_transport_le) {
    /* If services were returned as part of SDP discovery, we will immediately
     * send them with rest of SDP results in on_service_discovery_results */
    return;
  } else {
    if (pairing_cb.sdp_over_classic == btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED) {
      /* Don't report services yet, they will be reported together once SDP
       * finishes. */
      log::info("will report services later, with SDP results {}", bd_addr);
      return;
    }
  }

  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
  btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);

  std::set<Uuid> bredr_uuids;
  // Look up UUIDs using pseudo address (either RPA or static address)
  btif_merge_existing_uuids(bd_addr, &bredr_uuids);
  if (bd_addr != static_addr_copy) {
    // Look up UUID using static address, if different than sudo address
    btif_merge_existing_uuids(static_addr_copy, &bredr_uuids);
  }

  std::vector<uint8_t> bredr_property_value;

  for (auto& uuid : bredr_uuids) {
    auto uuid_128bit = uuid.To128BitBE();
    bredr_property_value.insert(bredr_property_value.end(), uuid_128bit.begin(), uuid_128bit.end());
  }

  prop.push_back(bt_property_t{BT_PROPERTY_UUIDS, (Uuid::kNumBytes128 * bredr_uuids.size()),
                               (void*)bredr_property_value.data()});

  /* Send the event to the BTIF */
  GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
          BT_STATUS_SUCCESS, bd_addr, addr_type, prop.size(), prop.data());
}

static void btif_on_gatt_results(RawAddress bd_addr, std::vector<bluetooth::Uuid>& services,
                                 bool is_transport_le) {
  if (!com_android_bluetooth_flags_pairing_decoupled()) {
    btif_on_gatt_results_(bd_addr, services, is_transport_le);
    return;
  }

  bool lea_supported = is_le_audio_capable(bd_addr);

  if (!is_transport_le) {
    log::debug("New GATT over SDP UUIDs for {}", bd_addr);
    BTM_LogHistory(kBtmLogTag, bd_addr, "Discovered GATT services using SDP transport");
  } else {
    log::info("New GATT over LE UUIDs for {}", bd_addr);
    BTM_LogHistory(kBtmLogTag, bd_addr, "Discovered GATT services using LE transport");

    if (lea_supported) {
      /* LE Audio profile should relax parameters when it connects. If
       * profile is not enabled, relax parameters after timeout. */
      log::debug("Scheduling conn params unlock for {}", bd_addr);
      do_in_main_thread_delayed(
              base::BindOnce(
                      [](RawAddress bd_addr) {
                        stack::l2cap::get_interface().L2CA_LockBleConnParamsForProfileConnection(
                                bd_addr, false);
                      },
                      bd_addr),
              15s);
    }
  }

  std::set<Uuid> uuids;
  std::string discovered_services_log;
  for (Uuid uuid : services) {
    if (btif_is_interesting_le_service(uuid) && !btif_should_ignore_uuid(uuid)) {
      discovered_services_log +=
              std::format("[index:{} uuid:{}] ", static_cast<int>(uuids.size()), uuid.ToString());
      uuids.insert(uuid);
    }
  }

  if (uuids.empty()) {
    log::info("No well known GATT services discovered");

    /* If services were returned as part of SDP discovery, we will
     * immediately send them with rest of SDP results in
     * on_service_discovery_results
     */
    if (!is_transport_le) {
      return;
    }

    if (!lea_supported) {
      log::info("LE audio not supported, no need to report any UUIDs");
      return;
    }
    log::info("Will return Classic SDP results, if done, to unblock bonding");
  } else {
    log::info("Well known GATT services discovered: {}", discovered_services_log);
  }

  std::vector<bt_property_t> prop;
  std::vector<uint8_t> property_value;

  property_value.reserve(Uuid::kNumBytes128 * uuids.size());
  for (auto& uuid : uuids) {
    auto uuid_128bit = uuid.To128BitBE();
    property_value.insert(property_value.end(), uuid_128bit.begin(), uuid_128bit.end());
  }

  prop.push_back(bt_property_t{(is_transport_le) ? BT_PROPERTY_UUIDS_LE : BT_PROPERTY_UUIDS,
                               (Uuid::kNumBytes128 * uuids.size()), (void*)property_value.data()});

  /* Also write this to the NVRAM */
  bt_status_t ret = btif_storage_set_remote_device_property(bd_addr, &prop[0]);
  ASSERTC(ret == BT_STATUS_SUCCESS, "storing remote services failed", ret);

  if (!is_transport_le) {
    /* If services were returned as part of SDP discovery, we will immediately
     * send them with rest of SDP results in on_service_discovery_results */
    return;
  }

  RawAddress static_addr_copy = bd_addr;
  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;

  const BtmDevice* btm_device = btm_find_dev(bd_addr);

  if (btm_device != nullptr) {
    addr_type = btm_device->ble.AddressType();
    if (!btm_device->ble.identity_address_with_type.bda.IsEmpty()) {
      static_addr_copy = btm_device->ble.identity_address_with_type.bda;
    }
  } else if (!pairing_cb.bd_addr.IsEmpty() && bd_addr == pairing_cb.bd_addr) {
    if (!pairing_cb.static_bdaddr.IsEmpty()) {
      static_addr_copy = pairing_cb.static_bdaddr;
    }
  } else {
    bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
    btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);
  }

  std::set<Uuid> bredr_uuids;
  // Look up UUIDs using pseudo address (either RPA or static address)
  btif_merge_existing_uuids(bd_addr, &bredr_uuids);
  if (bd_addr != static_addr_copy) {
    // Look up UUID using static address, if different than pseudo address
    btif_merge_existing_uuids(static_addr_copy, &bredr_uuids);
  }

  std::vector<uint8_t> bredr_property_value;
  bredr_property_value.reserve(Uuid::kNumBytes128 * bredr_uuids.size());
  for (auto& uuid : bredr_uuids) {
    auto uuid_128bit = uuid.To128BitBE();
    bredr_property_value.insert(bredr_property_value.end(), uuid_128bit.begin(), uuid_128bit.end());
  }

  prop.push_back(bt_property_t{BT_PROPERTY_UUIDS, (Uuid::kNumBytes128 * bredr_uuids.size()),
                               (void*)bredr_property_value.data()});

  /* Send the event to the BTIF */
  GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
          BT_STATUS_SUCCESS, bd_addr, addr_type, prop.size(), prop.data());
}

static void btif_on_name_read(const RawAddress& bd_addr, tHCI_ERROR_CODE hci_status,
                              const BD_NAME& bd_name, bool during_device_search) {
  if (hci_status != HCI_SUCCESS) {
    log::warn("Received RNR event with bad status addr:{} hci_status:{}", bd_addr,
              hci_error_code_text(hci_status));
    return;
  }
  if (bd_name[0] == '\0') {
    log::warn("Received RNR event without valid name addr:{}", bd_addr);
    return;
  }

  // Needs 3 properties if during_device_search is true
  std::vector<bt_property_t> properties;

  properties.push_back(bt_property_t{BT_PROPERTY_BDNAME, strnlen((char*)bd_name, BD_NAME_LEN),
                                     (void*)(bd_name)});

  const bt_status_t status = btif_storage_set_remote_device_property(bd_addr, properties.data());
  log::assert_that(status == BT_STATUS_SUCCESS, "Failed to save remote device property status:{}",
                   bt_status_text(status));

  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
  btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);
  properties.push_back(addr_type_prop);

  GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(
          status, bd_addr, addr_type, properties.size(), properties.data());
  log::info("Callback for read name event addr:{}[{}] name:{}", bd_addr, AddressTypeText(addr_type),
            reinterpret_cast<char const*>(bd_name));

  if (!during_device_search) {
    return;
  }

  uint32_t cod = btif_get_cod(bd_addr);
  if (!com_android_bluetooth_flags_report_le_appearance_to_apps()) {
    if (cod != 0) {
      RawAddress addr = bd_addr;
      properties.push_back(bt_property_t{BT_PROPERTY_BDADDR, sizeof(addr), &addr});
      properties.push_back(bt_property_t{BT_PROPERTY_CLASS_OF_DEVICE, sizeof(uint32_t), &cod});
      log::debug("report new device to JNI");
      GetInterfaceToProfiles()->events->invoke_device_found_cb(properties.size(),
                                                               properties.data());
      return;
    }
    log::info("Skipping device found callback because cod is zero addr:{} name:{}", bd_addr,
              reinterpret_cast<char const*>(bd_name));
  } else {
    LeAppearance appearance = btif_get_appearance(bd_addr);
    RawAddress addr = bd_addr;
    if (appearance == LE_APPEARANCE_UNKNOWN && cod == 0) {
      log::info(
              "Skipping device found callback because cod and appearance are zero addr:{} name:{}",
              bd_addr, reinterpret_cast<char const*>(bd_name));
      return;
    }
    properties.push_back(bt_property_t{BT_PROPERTY_BDADDR, sizeof(addr), &addr});
    if (appearance != LE_APPEARANCE_UNKNOWN) {
      properties.push_back(
              bt_property_t{BT_PROPERTY_APPEARANCE, sizeof(LeAppearance), &appearance});
    }
    if (cod != 0) {
      properties.push_back(bt_property_t{BT_PROPERTY_CLASS_OF_DEVICE, sizeof(uint32_t), &cod});
    }
    log::debug("report new device to JNI");
    GetInterfaceToProfiles()->events->invoke_device_found_cb(properties.size(), properties.data());
  }
}

static void btif_on_name_read_from_btm(const RawAddress& bd_addr, const BD_NAME& bd_name) {
  log::info("{} {}", bd_addr, reinterpret_cast<char const*>(bd_name));
  btif_on_name_read(bd_addr, HCI_SUCCESS, bd_name, false /* during_device_search */);
}

static void btif_on_did_received(RawAddress bd_addr, uint8_t vendor_id_src, uint16_t vendor_id,
                                 uint16_t product_id, uint16_t version) {
  bt_vendor_product_info_t vp_info{
          .vendor_id_src = vendor_id_src,
          .vendor_id = vendor_id,
          .product_id = product_id,
          .version = version,
  };

  bt_property_t prop_did{
          .type = BT_PROPERTY_VENDOR_PRODUCT_INFO,
          .len = sizeof(vp_info),
          .val = &vp_info,
  };

  bt_status_t ret = btif_storage_set_remote_device_property(bd_addr, &prop_did);
  ASSERTC(ret == BT_STATUS_SUCCESS, "storing remote services failed", ret);

  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
  btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);

  /* Send the event to the BTIF */
  GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(BT_STATUS_SUCCESS, bd_addr,
                                                                       addr_type, 1, &prop_did);
}

void BTIF_dm_report_inquiry_status_change(tBTM_INQUIRY_STATE status) {
  btif_dm_inquiry_in_progress = (status == tBTM_INQUIRY_STATE::BTM_INQUIRY_STARTED);

  if (status == tBTM_INQUIRY_STATE::BTM_INQUIRY_STARTED) {
    btif_dm_report_discovery_state_change(BT_DISCOVERY_STARTED);
  } else if (status == tBTM_INQUIRY_STATE::BTM_INQUIRY_CANCELLED) {
    btif_dm_report_discovery_state_change(BT_DISCOVERY_STOPPED);
  }
}

static void btif_dm_report_discovery_state_change(bt_discovery_state_t state) {
  if (state == btif_dm_discovery_state) {
    log::info("Skipping discovery state change broadcast, already in the current state");
    return;
  }
  btif_dm_discovery_state = state;
  GetInterfaceToProfiles()->events->invoke_discovery_state_changed_cb(state);
}

static void btif_add_local_irk_to_resolving_list() {
  /* Bluetooth Core Specification version 5.4
   *   7.8.5 LE Set Advertising Parameters command
   *   7.8.53 LE Set Extended Advertising Parameters command
   *   7.8.64 LE Set Extended Scan Parameters command
   *   7.8.12 LE Create Connection command
   *   7.8.66 LE Extended Create Connection command
   * Set all-zero set to resolving list to make controller generate RPA for
   * un-direct (broadcast) advertising RPA */
  if (bluetooth::shim::GetController()->IsRpaGenerationSupported()) {
    const Octet16 all_zero_peer_irk = {0};

    if (ble_local_key_cb.id_keys.irk == all_zero_peer_irk) {
      log::debug("Local IRK is all-zero, wait for it be generated");
      return;
    }
    log::info("RPA offload is supported, add local IRK to resolving list");
    bluetooth::shim::GetAclManagerLe()->AddDeviceToResolvingList(
            {bluetooth::hci::Address::kEmpty, bluetooth::hci::AddressType::PUBLIC_DEVICE_ADDRESS},
            all_zero_peer_irk, ble_local_key_cb.id_keys.irk);
  }
}

void btif_remove_local_irk_from_resolving_list() {
  if (bluetooth::shim::GetController() &&
      bluetooth::shim::GetController()->IsRpaGenerationSupported()) {
    log::info("Removing local IRK from resolving list before reset");
    bluetooth::shim::GetAclManagerLe()->RemoveDeviceFromResolvingList(
            {bluetooth::hci::Address::kEmpty, bluetooth::hci::AddressType::PUBLIC_DEVICE_ADDRESS});
  }
}

void BTIF_dm_enable(std::string local_name) {
  btif_storage_prune_devices();

  log::debug("Adapter local name is {}", local_name);
  BTA_DmSetDeviceName(local_name.c_str());

  /* Enable or disable local privacy */
  bool ble_privacy_enabled =
          bluetooth::os::GetSystemPropertyBool(PROPERTY_BLE_PRIVACY_ENABLED, /*default=*/true);

  log::info("Local BLE Privacy enabled:{}", ble_privacy_enabled);
  BTA_DmBleConfigLocalPrivacy(ble_privacy_enabled);

  get_stack_rnr_interface().BTM_SecAddRmtNameNotifyCallback(btif_on_name_read_from_btm);

  /* for each of the enabled services in the mask, trigger the profile
   * enable */
  tBTA_SERVICE_MASK service_mask = btif_get_enabled_services_mask();
  for (uint32_t i = 0; i <= BTA_MAX_SERVICE_ID; i++) {
    if (service_mask & (tBTA_SERVICE_MASK)(BTA_SERVICE_ID_TO_SERVICE_MASK(i))) {
      btif_in_execute_service_request(i, true);
    }
  }
  /* clear control blocks */
  clear_pairing_cb();
  pairing_cb.auto_accepted = false;

  btif_add_local_irk_to_resolving_list();

  // Enable address consolidation and load bonded devices.
  /* This function will also trigger the adapter_properties_cb
  ** and bonded_devices_info_cb
  */
  btif_storage_load_bonded_devices();
  bluetooth::bqr::EnableBtQualityReport(get_main());
  btif_enable_bluetooth_evt();
}

void BTIF_dm_disable() {
  /* For each of the enabled services in the mask, trigger the profile disable */
  tBTA_SERVICE_MASK service_mask = btif_get_enabled_services_mask();
  for (uint32_t i = 0; i <= BTA_MAX_SERVICE_ID; i++) {
    if (service_mask & (tBTA_SERVICE_MASK)(BTA_SERVICE_ID_TO_SERVICE_MASK(i))) {
      btif_in_execute_service_request(i, false);
    }
  }
  bluetooth::bqr::DisableBtQualityReport();
  log::info("Stack device manager shutdown finished");
}

/*******************************************************************************
 *
 * Function         btif_dm_sec_evt
 *
 * Description      Executes security related events
 *
 * Returns          void
 *
 ******************************************************************************/
void btif_dm_sec_evt(tBTA_DM_SEC_EVT event, tBTA_DM_SEC* p_data) {
  RawAddress bd_addr;

  log::verbose("ev:{}", dump_dm_event(event));

  switch (event) {
    case BTA_DM_PIN_REQ_EVT:
      btif_dm_pin_req_evt(&p_data->pin_req);
      break;

    case BTA_DM_AUTH_CMPL_EVT:
      btif_dm_auth_cmpl_evt(&p_data->auth_cmpl);
      break;

    case BTA_DM_BOND_CANCEL_CMPL_EVT:
      if (is_pairing()) {
        bd_addr = pairing_cb.bd_addr;
        btm_set_bredr_bond_persistence(pairing_cb.bd_addr, false /* persistent */);
        bond_state_changed((bt_status_t)p_data->bond_cancel_cmpl.result, bd_addr, BT_TRANSPORT_AUTO,
                           BT_BOND_STATE_NONE);
      }
      break;

    case BTA_DM_SP_CFM_REQ_EVT:
      btif_dm_ssp_cfm_req_evt(&p_data->cfm_req);
      break;
    case BTA_DM_SP_KEY_NOTIF_EVT:
      btif_dm_ssp_key_notif_evt(&p_data->key_notif);
      break;

    case BTA_DM_DEV_UNPAIRED_EVT:
      bd_addr = p_data->dev_unpair.bd_addr;
      btm_set_bredr_bond_persistence(p_data->dev_unpair.bd_addr, false /* persistent */);

      GetInterfaceToProfiles()->removeDeviceFromProfiles(bd_addr);
      btif_storage_remove_bonded_device(bd_addr);
      bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_AUTO, BT_BOND_STATE_NONE);
      break;

    case BTA_DM_BLE_KEY_EVT:
      btif_dm_ble_key_evt(p_data->ble_key);
      break;
    case BTA_DM_BLE_CONSENT_REQ_EVT:
      log::verbose("BTA_DM_BLE_CONSENT_REQ_EVT");
      btif_dm_ble_sec_req_evt(&p_data->ble_req, true);
      break;
    case BTA_DM_BLE_SEC_REQ_EVT:
      log::verbose("BTA_DM_BLE_SEC_REQ_EVT");
      btif_dm_ble_sec_req_evt(&p_data->ble_req, false);
      break;
    case BTA_DM_BLE_PASSKEY_NOTIF_EVT:
      log::verbose("BTA_DM_BLE_PASSKEY_NOTIF_EVT");
      btif_dm_ble_passkey_notif_evt(&p_data->key_notif);
      break;
    case BTA_DM_BLE_PASSKEY_REQ_EVT:
      log::verbose("BTA_DM_BLE_PASSKEY_REQ_EVT");
      btif_dm_ble_passkey_req_evt(&p_data->pin_req);
      break;
    case BTA_DM_BLE_NC_REQ_EVT:
      log::verbose("BTA_DM_BLE_PASSKEY_REQ_EVT");
      btif_dm_ble_key_nc_req_evt(&p_data->key_notif);
      break;
    case BTA_DM_BLE_OOB_REQ_EVT:
      log::verbose("BTA_DM_BLE_OOB_REQ_EVT");
      btif_dm_ble_oob_req_evt(&p_data->rmt_oob);
      break;
    case BTA_DM_BLE_SC_OOB_REQ_EVT:
      log::verbose("BTA_DM_BLE_SC_OOB_REQ_EVT");
      btif_dm_ble_sc_oob_req_evt(&p_data->rmt_oob);
      break;
    case BTA_DM_BLE_SC_CR_LOC_OOB_EVT:
      log::verbose("BTA_DM_BLE_SC_CR_LOC_OOB_EVT");
      btif_dm_proc_loc_oob(BT_TRANSPORT_LE, true, p_data->local_oob_data.local_oob_c,
                           p_data->local_oob_data.local_oob_r);
      break;

    case BTA_DM_BLE_LOCAL_IR_EVT:
      log::verbose("BTA_DM_BLE_LOCAL_IR_EVT");
      ble_local_key_cb.is_id_keys_rcvd = true;
      ble_local_key_cb.id_keys.irk = p_data->ble_id_keys.irk;
      ble_local_key_cb.id_keys.ir = p_data->ble_id_keys.ir;
      ble_local_key_cb.id_keys.dhk = p_data->ble_id_keys.dhk;
      btif_storage_add_ble_local_key(ble_local_key_cb.id_keys.irk, BTIF_DM_LE_LOCAL_KEY_IRK);
      btif_storage_add_ble_local_key(ble_local_key_cb.id_keys.ir, BTIF_DM_LE_LOCAL_KEY_IR);
      btif_storage_add_ble_local_key(ble_local_key_cb.id_keys.dhk, BTIF_DM_LE_LOCAL_KEY_DHK);
      btif_add_local_irk_to_resolving_list();
      break;
    case BTA_DM_BLE_LOCAL_ER_EVT:
      log::verbose("BTA_DM_BLE_LOCAL_ER_EVT");
      ble_local_key_cb.is_er_rcvd = true;
      ble_local_key_cb.er = p_data->ble_er;
      btif_storage_add_ble_local_key(ble_local_key_cb.er, BTIF_DM_LE_LOCAL_KEY_ER);
      break;

    case BTA_DM_BLE_AUTH_CMPL_EVT:
      log::verbose("BTA_DM_BLE_AUTH_CMPL_EVT");
      btif_dm_ble_auth_cmpl_evt(&p_data->auth_cmpl);
      break;

    case BTA_DM_LE_ADDR_ASSOC_EVT:
      GetInterfaceToProfiles()->events->invoke_le_address_associate_cb(
              p_data->proc_id_addr.pairing_bda, p_data->proc_id_addr.id_addr,
              p_data->proc_id_addr.id_addr_type);
      break;

    case BTA_DM_SIRK_VERIFICATION_REQ_EVT:
      GetInterfaceToProfiles()->events->invoke_le_address_associate_cb(
              p_data->proc_id_addr.pairing_bda, p_data->proc_id_addr.id_addr,
              p_data->proc_id_addr.id_addr_type);
      break;

    case BTA_DM_BOND_LOSS_EVT:
      GetInterfaceToProfiles()->events->invoke_bond_loss_cb(p_data->bond_loss.bd_addr,
                                                            p_data->bond_loss.reason);
      break;

    case BTA_DM_ENCRYPTION_CHANGE_EVT:
      GetInterfaceToProfiles()->events->invoke_encryption_change_cb(p_data->encryption_change);
      break;

    case BTA_DM_TAK_STATE_CHANGE_EVT:
      if (p_data->tak_state_change.status != tBTM_STATUS::BTM_SUCCESS) {
        bluetooth::metrics::LogTakSessionFailEvent(p_data->tak_state_change.bd_addr,
                                                   p_data->tak_state_change.status);
      }
      GetInterfaceToProfiles()->events->invoke_tak_session_status_change_cb(
              p_data->tak_state_change.bd_addr, p_data->tak_state_change.state,
              static_cast<int>(p_data->tak_state_change.status));
      break;

    default:
      log::warn("unhandled event({})", event);
      break;
  }
}

/*******************************************************************************
 *
 * Function         bte_dm_acl_evt
 *
 * Description      BTIF handler for ACL up/down, identity address report events
 *
 * Returns          void
 *
 ******************************************************************************/
void btif_dm_acl_evt(tBTA_DM_ACL_EVT event, tBTA_DM_ACL* p_data) {
  switch (event) {
    case BTA_DM_LINK_UP_EVT: {
      AclLinkSpec& link_spec = p_data->link_up.link_spec;
      log::verbose("BTA_DM_LINK_UP_EVT: Sending BT_ACL_STATE_CONNECTED {}", link_spec);

      btif_update_remote_version_property(link_spec.addrt.bda);

      GetInterfaceToProfiles()->events->invoke_acl_state_changed_cb(
              BT_STATUS_SUCCESS, link_spec, BT_ACL_STATE_CONNECTED, HCI_SUCCESS,
              p_data->link_up.locally_initiated ? bt_conn_direction_t::BT_CONN_DIRECTION_OUTGOING
                                                : bt_conn_direction_t::BT_CONN_DIRECTION_INCOMING,
              p_data->link_up.acl_handle);

      if (link_spec.transport == BT_TRANSPORT_LE && pairing_cb.bd_addr == link_spec.addrt.bda &&
          is_device_le_audio_capable(link_spec.addrt.bda)) {
        stack::l2cap::get_interface().L2CA_LockBleConnParamsForProfileConnection(
                link_spec.addrt.bda, true);
      }
    } break;

    case BTA_DM_LINK_UP_FAILED_EVT:
      GetInterfaceToProfiles()->events->invoke_acl_state_changed_cb(
              hci_error_to_bt_status(p_data->link_up_failed.status),
              p_data->link_up_failed.link_spec, BT_ACL_STATE_DISCONNECTED,
              p_data->link_up_failed.status,
              p_data->link_up_failed.locally_initiated
                      ? bt_conn_direction_t::BT_CONN_DIRECTION_OUTGOING
                      : bt_conn_direction_t::BT_CONN_DIRECTION_INCOMING,
              INVALID_ACL_HANDLE);
      break;

    case BTA_DM_LINK_DOWN_EVT: {
      AclLinkSpec& link_spec = p_data->link_down.link_spec;
      GetInterfaceToProfiles()->onLinkDown(link_spec.addrt.bda, link_spec.transport);

      bt_conn_direction_t direction;
      switch (btm_get_acl_disc_reason_code()) {
        case HCI_ERR_PEER_USER:
        case HCI_ERR_REMOTE_LOW_RESOURCE:
        case HCI_ERR_REMOTE_POWER_OFF:
          direction = bt_conn_direction_t::BT_CONN_DIRECTION_INCOMING;
          break;
        case HCI_ERR_CONN_CAUSE_LOCAL_HOST:
        case HCI_ERR_HOST_REJECT_SECURITY:
          direction = bt_conn_direction_t::BT_CONN_DIRECTION_OUTGOING;
          break;
        default:
          direction = bt_conn_direction_t::BT_CONN_DIRECTION_UNKNOWN;
      }
      GetInterfaceToProfiles()->events->invoke_acl_state_changed_cb(
              BT_STATUS_SUCCESS, link_spec, BT_ACL_STATE_DISCONNECTED,
              static_cast<bt_hci_error_code_t>(btm_get_acl_disc_reason_code()), direction,
              INVALID_ACL_HANDLE);
      log::debug("Sent BT_ACL_STATE_DISCONNECTED upward as ACL link down event device:{} reason:{}",
                 link_spec,
                 hci_reason_code_text(static_cast<tHCI_REASON>(btm_get_acl_disc_reason_code())));
    } break;
    case BTA_DM_LE_FEATURES_READ:
      btif_get_adapter_property(BT_PROPERTY_LOCAL_LE_FEATURES);
      break;
    case BTA_DM_LPP_OFFLOAD_FEATURES_READ:
      btif_get_adapter_property(BT_PROPERTY_LPP_OFFLOAD_FEATURES);
      break;

    default: {
      log::error("Unexpected tBTA_DM_ACL_EVT:{}", event);
    } break;
  }
}

/*******************************************************************************
 *
 * Function         bta_energy_info_cb
 *
 * Description      Switches context from BTE to BTIF for DM energy info event
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_energy_info_cb(tBTM_BLE_TX_TIME_MS tx_time, tBTM_BLE_RX_TIME_MS rx_time,
                               tBTM_BLE_IDLE_TIME_MS idle_time, tBTM_BLE_ENERGY_USED energy_used,
                               tBTM_CONTRL_STATE ctrl_state, tBTA_STATUS status) {
  log::verbose("energy_info_cb-Status:{},state={},tx_t={}, rx_t={}, idle_time={},used={}", status,
               ctrl_state, tx_time, rx_time, idle_time, energy_used);

  if (uid_set != nullptr) {
    bt_activity_energy_info energy_info;
    energy_info.status = status;
    energy_info.ctrl_state = ctrl_state;
    energy_info.rx_time = rx_time;
    energy_info.tx_time = tx_time;
    energy_info.idle_time = idle_time;
    energy_info.energy_used = energy_used;

    bt_uid_traffic_t* data = uid_set_read_and_clear(uid_set);
    GetInterfaceToProfiles()->events->invoke_energy_info_cb(energy_info, data);
  } else {
    log::warn("Energy info event dropped as module is inactive");
  }
}

/*****************************************************************************
 *
 *   btif api functions (no context switch)
 *
 ****************************************************************************/

/*******************************************************************************
 *
 * Function         btif_dm_start_discovery
 *
 * Description      Start device discovery/inquiry
 *
 ******************************************************************************/
void btif_dm_start_discovery(void) {
  log::verbose("start device discover/inquiry");

  BTM_LogHistory(
          kBtmLogTag, RawAddress::kEmpty, "Device discovery",
          std::format("is_request_queued:{:c}", bta_dm_is_search_request_queued() ? 'T' : 'F'));

  /* no race here because we're guaranteed to be in the main thread */
  if (bta_dm_is_search_request_queued()) {
    log::info("skipping start discovery because a request is queued");
    return;
  }

  /* Will be enabled to true once inquiry busy level has been received */
  btif_dm_inquiry_in_progress = false;
  /* find nearby devices */
  BTA_DmSearch(btif_dm_search_devices_evt);
}

/*******************************************************************************
 *
 * Function         btif_dm_cancel_discovery
 *
 * Description      Cancels search
 *
 ******************************************************************************/
void btif_dm_cancel_discovery(void) {
  log::info("Cancel search");
  BTM_LogHistory(kBtmLogTag, RawAddress::kEmpty, "Cancel discovery");

  BTA_DmSearchCancel();
}

bool btif_dm_pairing_is_busy() { return pairing_cb.state != BT_BOND_STATE_NONE; }

bool btif_dm_is_pairing(const RawAddress& bdaddr) {
  return btif_dm_pairing_is_busy() &&
         (pairing_cb.bd_addr == bdaddr || pairing_cb.static_bdaddr == bdaddr);
}

/*******************************************************************************
 *
 * Function         btif_dm_create_bond
 *
 * Description      Initiate bonding with the specified device
 *
 ******************************************************************************/
void btif_dm_create_bond(const RawAddress bd_addr, tBT_TRANSPORT transport) {
  log::verbose("bd_addr={}, transport={}", bd_addr, transport);

  BTM_LogHistory(kBtmLogTag, bd_addr, "Create bond",
                 std::format("transport:{}", bt_transport_text(transport)));

  btif_stats_add_bond_event(bd_addr, BTIF_DM_FUNC_CREATE_BOND, pairing_cb.state);

  pairing_cb.timeout_retries = NUM_TIMEOUT_RETRIES;
  btif_dm_cb_create_bond(bd_addr, transport);
}

/*******************************************************************************
 *
 * Function         btif_dm_create_bond_le
 *
 * Description      Initiate bonding with the specified device over le transport
 *
 ******************************************************************************/
void btif_dm_create_bond_le(const RawAddress bd_addr, tBLE_ADDR_TYPE addr_type) {
  log::verbose("bd_addr={}, addr_type={}", bd_addr, addr_type);
  const tBLE_BD_ADDR ble_bd_addr{
          .type = addr_type,
          .bda = bd_addr,
  };
  BTM_LogHistory(kBtmLogTag, ble_bd_addr, "Create bond",
                 std::format("transport:{}", bt_transport_text(BT_TRANSPORT_LE)));

  btif_stats_add_bond_event(bd_addr, BTIF_DM_FUNC_CREATE_BOND, pairing_cb.state);

  pairing_cb.timeout_retries = NUM_TIMEOUT_RETRIES;
  btif_dm_cb_create_bond_le(bd_addr, addr_type);
}

/*******************************************************************************
 *
 * Function         btif_dm_create_bond_out_of_band
 *
 * Description      Initiate bonding with the specified device using out of band
 *                  data
 *
 ******************************************************************************/
void btif_dm_create_bond_out_of_band(const RawAddress bd_addr, tBT_TRANSPORT transport,
                                     const bt_oob_data_t p192_data, const bt_oob_data_t p256_data) {
  bt_oob_data_t empty_data;
  memset(&empty_data, 0, sizeof(empty_data));

  oob_cb.bdaddr = bd_addr;
  oob_cb.transport = transport;
  oob_cb.data_present = (int)BTM_OOB_NONE;
  if (memcmp(&p192_data, &empty_data, sizeof(p192_data)) != 0) {
    memcpy(&oob_cb.p192_data, &p192_data, sizeof(bt_oob_data_t));
    oob_cb.data_present = (int)BTM_OOB_PRESENT_192;
  }

  if (memcmp(&p256_data, &empty_data, sizeof(p256_data)) != 0) {
    memcpy(&oob_cb.p256_data, &p256_data, sizeof(bt_oob_data_t));
    if (oob_cb.data_present == (int)BTM_OOB_PRESENT_192) {
      oob_cb.data_present = (int)BTM_OOB_PRESENT_192_AND_256;
    } else {
      oob_cb.data_present = (int)BTM_OOB_PRESENT_256;
    }
  }

  BTM_LogHistory(kBtmLogTag, bd_addr, "Create bond",
                 std::format("transport:{} oob:{}", bt_transport_text(transport),
                             btm_oob_data_text(oob_cb.data_present)));

  uint8_t empty[] = {0, 0, 0, 0, 0, 0, 0};
  switch (transport) {
    case BT_TRANSPORT_BR_EDR:
      // TODO(182162589): Flesh out classic impl in legacy BTMSec
      // Nothing to do yet, but not an error

      // The controller only supports P192
      switch (oob_cb.data_present) {
        case BTM_OOB_PRESENT_192_AND_256:
          log::info("Have both P192 and  P256");
          [[fallthrough]];
        case BTM_OOB_PRESENT_192:
          log::info("Using P192");
          break;
        case BTM_OOB_PRESENT_256:
          log::info("Using P256");
          // TODO(181889116):
          // Upgrade to support p256 (for now we just ignore P256)
          // because the controllers do not yet support it.
          bond_state_changed(BT_STATUS_UNSUPPORTED, bd_addr, BT_TRANSPORT_BR_EDR,
                             BT_BOND_STATE_NONE);
          return;
        default:
          log::error("Invalid data present for controller:{}", oob_cb.data_present);
          bond_state_changed(BT_STATUS_PARM_INVALID, bd_addr, BT_TRANSPORT_BR_EDR,
                             BT_BOND_STATE_NONE);
          return;
      }
      pairing_cb.is_local_initiated = true;
      log::error("Classic not implemented yet");
      bond_state_changed(BT_STATUS_UNSUPPORTED, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_NONE);
      return;
    case BT_TRANSPORT_LE: {
      // Guess default RANDOM for address type for LE
      tBLE_ADDR_TYPE address_type = BLE_ADDR_RANDOM;
      log::info("Using LE Transport");
      switch (oob_cb.data_present) {
        case BTM_OOB_PRESENT_192_AND_256:
          log::info("Have both P192 and  P256");
          [[fallthrough]];
        // Always prefer 256 for LE
        case BTM_OOB_PRESENT_256:
          log::info("Using P256");
          // If we have an address, lets get the type
          if (memcmp(p256_data.address, empty, 7) != 0) {
            /* byte no 7 is address type in LE Bluetooth Address OOB data */
            address_type = static_cast<tBLE_ADDR_TYPE>(p256_data.address[6]);
          }
          break;
        case BTM_OOB_PRESENT_192:
          log::info("Using P192");
          // If we have an address, lets get the type
          if (memcmp(p192_data.address, empty, 7) != 0) {
            /* byte no 7 is address type in LE Bluetooth Address OOB data */
            address_type = static_cast<tBLE_ADDR_TYPE>(p192_data.address[6]);
          }
          break;
      }
      pairing_cb.is_local_initiated = true;
      get_security_client_interface().BTM_SecAddBleDevice(bd_addr, BT_DEVICE_TYPE_BLE,
                                                          address_type);
      BTA_DmBond(bd_addr, address_type, transport);
      break;
    }
    default:
      log::error("Invalid transport: {}", transport);
      bond_state_changed(BT_STATUS_PARM_INVALID, bd_addr, BT_TRANSPORT_AUTO, BT_BOND_STATE_NONE);
      return;
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_cancel_bond
 *
 * Description      Initiate bonding with the specified device
 *
 ******************************************************************************/
void btif_dm_cancel_bond(const RawAddress bd_addr) {
  log::verbose("bd_addr={}", bd_addr);

  BTM_LogHistory(kBtmLogTag, bd_addr, "Cancel bond");

  btif_stats_add_bond_event(bd_addr, BTIF_DM_FUNC_CANCEL_BOND, pairing_cb.state);

  /* TODO:
  **  1. Restore scan modes
  **  2. special handling for HID devices
  */
  if (is_pairing()) {
    // clear sdp_attempts
    pairing_cb.sdp_attempts = 0;

    if (pairing_cb.bd_addr != bd_addr) {
      log::warn("Ignoring bond cancel for unrelated device: {} pairing: {}", bd_addr,
                pairing_cb.bd_addr);
      return;
    }
    if (pairing_cb.is_ssp) {
      if (pairing_cb.transport == BT_TRANSPORT_LE) {
        BTA_DmBleSecurityGrant(bd_addr, tBTA_DM_BLE_SEC_GRANT::BTA_DM_SEC_PAIR_NOT_SPT);
      } else {
        BTA_DmConfirm(bd_addr, false);
        BTA_DmBondCancel(bd_addr);
        if (!is_repairing(bd_addr)) {
          btif_storage_remove_bonded_device(bd_addr);
        }
      }
    } else {
      if (pairing_cb.transport == BT_TRANSPORT_LE) {
        BTA_DmBondCancel(bd_addr);
      } else {
        BTA_DmPinReply(bd_addr, false, 0, nullptr);
      }
      /* Cancel bonding, in case it is in ACL connection setup state */
      BTA_DmBondCancel(bd_addr);
    }
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_remove_bond
 *
 * Description      Removes bonding with the specified device
 *
 ******************************************************************************/

void btif_dm_remove_bond(const RawAddress bd_addr) {
  log::verbose("bd_addr={}", bd_addr);

  // reset the bond lost status first
  if (os::sdk_level::IsAtLeastC() && !com_android_bluetooth_flags_reset_bond_loss_status()) {
    btm_reset_bond_loss_state(bd_addr);
  }

  // Take the bond state before any other operations, as cancel_bond may change the bond state.
  bool is_bonded = get_security_client_interface().BTM_IsBonded(bd_addr, BT_TRANSPORT_AUTO);
  if (is_pairing() && pairing_cb.bd_addr == bd_addr) {
    log::warn("Ongoing pairing/sdp detected, cancelling it first before removing bond.");
    btif_dm_cancel_bond(bd_addr);
  }
  if (!is_bonded) {
    log::warn("Device is not bonded on any transport, skipping remove bond!!");
    // TODO (b/489217572): Remove when the flag remove_bond_in_idle_state is shipped
    // Without the flag remove_bond_in_idle_state, BondStateMachine tracks each remove bond
    // request separately and expects a bond state changed callback for each remove bond request.
    // If duplicate remove bond requests are received in quick succession, not sending bond state
    // changed callback for each request may leave the BondStateMachine stuck in BONDING state.
    GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
            BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_AUTO, BT_BOND_STATE_NONE, kPairingTypeNone,
            HCI_SUCCESS, PairingInitiator::APP);
    return;
  }

  BTM_LogHistory(kBtmLogTag, bd_addr, "Remove bond");

  btif_stats_add_bond_event(bd_addr, BTIF_DM_FUNC_REMOVE_BOND, pairing_cb.state);

  // special handling for HID devices
  // VUP needs to be sent if its a HID Device. The HID HOST module will check if
  // there is a valid hid connection with this bd_addr. If yes VUP will be
  // issued.
#if (BTA_HH_INCLUDED == TRUE)
  AclLinkSpec link_spec;
  link_spec.addrt.bda = bd_addr;
  link_spec.transport = BT_TRANSPORT_AUTO;
  link_spec.addrt.type = BLE_ADDR_PUBLIC;

  if (!GetInterfaceToProfiles()->profileSpecific_HACK->btif_hh_virtual_unplug(link_spec))
#endif
  {
    log::debug("Removing HH device");
    BTA_DmRemoveDevice(bd_addr);
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_pin_reply
 *
 * Description      BT legacy pairing - PIN code reply
 *
 ******************************************************************************/

void btif_dm_pin_reply(const RawAddress bd_addr, uint8_t accept, uint8_t pin_len,
                       bt_pin_code_t pin_code) {
  log::verbose("{}({}) accept:{}", bd_addr, bt_transport_text(pairing_cb.transport), accept);

  if (pairing_cb.transport == BT_TRANSPORT_LE) {
    int i;
    uint32_t passkey = 0;
    int len = pin_len;
    if (len > 6) {
      // BLE specifies 6 digits for passkey.  However, it's possible for callers to
      // pass in a longer or shorter PIN code.  In that case, we
      // truncate the passkey to the first 6 digits.
      log::warn("Received {} digit passkey, truncating to 6 digits", len);
      len = 6;
    }
    if (len < 6) {
      log::warn("Received {} digit passkey, BLE calls for 6 digits", len);
    }
    int multi[] = {100000, 10000, 1000, 100, 10, 1};
    for (i = 0; i < len; i++) {
      passkey += (multi[i] * (pin_code.pin[i] - '0'));
    }
    BTA_DmBlePasskeyReply(bd_addr, accept, passkey);

  } else {
    BTA_DmPinReply(bd_addr, accept, pin_len, pin_code.pin);
    if (accept) {
      pairing_cb.pin_code_len = pin_len;
    }
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_ssp_reply
 *
 * Description      BT SSP Reply - Just Works, Numeric Comparison & Passkey
 *                  Entry
 *
 ******************************************************************************/
void btif_dm_ssp_reply(const RawAddress bd_addr, PairingVariant variant, uint8_t accept) {
  log::verbose("accept={}", accept);
  BTM_LogHistory(
          kBtmLogTag, bd_addr, "Ssp reply",
          std::format("originator:{} variant:{} accept:{:c} le:{:c} numeric_comparison:{:c}",
                      pairing_cb.is_local_initiated ? "local" : "remote", variant,
                      accept ? 'Y' : 'N', pairing_cb.transport == BT_TRANSPORT_LE ? 'T' : 'F',
                      pairing_cb.is_le_nc ? 'T' : 'F'));
  if (pairing_cb.transport == BT_TRANSPORT_LE) {
    if (pairing_cb.is_le_nc) {
      BTA_DmBleConfirmReply(bd_addr, accept);
    } else {
      if (accept) {
        BTA_DmBleSecurityGrant(bd_addr, tBTA_DM_BLE_SEC_GRANT::BTA_DM_SEC_GRANTED);
      } else {
        BTA_DmBleSecurityGrant(bd_addr, tBTA_DM_BLE_SEC_GRANT::BTA_DM_SEC_PAIR_NOT_SPT);
      }
    }
  } else {
    BTA_DmConfirm(bd_addr, accept);
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_get_local_class_of_device
 *
 * Description      Reads the system property configured class of device
 *
 * Returns          A DEV_CLASS containing the current class of device.
 *                  If no value is present, or the value is malformed
 *                  the default kEmpty value will be used
 *
 ******************************************************************************/
DEV_CLASS btif_dm_get_local_class_of_device() {
  /* A class of device is a {SERVICE_CLASS, MAJOR_CLASS, MINOR_CLASS}
   *
   * The input is expected to be a string of the following format:
   * <decimal number>,<decimal number>,<decimal number>
   *
   * For example, "90,2,12" (Hex: 0x5A, 0x2, 0xC)
   *
   * Notice there is always two commas and no spaces.
   */
  std::string prop_cod = bluetooth::os::GetSystemProperty(PROPERTY_CLASS_OF_DEVICE).value_or("");

  // If the property is empty, use the default
  if (prop_cod.empty()) {
    log::error("COD property is empty");
    return kDevClassUnclassified;
  }

  // Start reading the contents of the property string. If at any point anything
  // is malformed, use the default.
  DEV_CLASS temp_device_class;
  int i = 0;
  int j = 0;
  for (;;) {
    // Build a string of all the chars until the next comma, null, or end of the
    // buffer is reached. If any char is not a digit, then return the default.
    std::string value;
    while (i < (int)prop_cod.size() && prop_cod[i] != ',' && prop_cod[i] != '\0') {
      char c = prop_cod[i++];
      if (!std::isdigit(c)) {
        log::error("COD malformed, '{:c}' is a non-digit", c);
        return kDevClassUnclassified;
      }
      value += c;
    }

    // Each number in the list must be one byte, meaning 0 (0x00) -> 255 (0xFF)
    if (value.size() > 3 || value.size() == 0) {
      log::error("COD malformed, '{}' must be between [0, 255]", value);
      return kDevClassUnclassified;
    }

    // Grab the value. If it's too large, then return the default
    uint32_t uint32_val = static_cast<uint32_t>(std::stoul(value.c_str()));
    if (uint32_val > 0xFF) {
      log::error("COD malformed, '{}' must be between [0, 255]", value);
      return kDevClassUnclassified;
    }

    // Otherwise, it's safe to use
    temp_device_class[j++] = uint32_val;

    // If we've reached 3 numbers then make sure we're at the end
    if (j >= 3) {
      if (i < (int)prop_cod.size() && prop_cod[i] != '\0') {
        log::error("COD malformed, more than three numbers");
        return kDevClassUnclassified;
      }
      break;
    }

    // If we're at the end then we're done
    if (i >= (int)prop_cod.size() || prop_cod[i] == '\0') {
      break;
    }

    // Otherwise, skip over the comma
    ++i;
  }

  // We must have read exactly 3 numbers
  DEV_CLASS device_class = kDevClassUnclassified;
  if (j == 3) {
    device_class[0] = temp_device_class[0];
    device_class[1] = temp_device_class[1];
    device_class[2] = temp_device_class[2];
  } else {
    log::error("COD malformed, fewer than three numbers");
  }

  log::debug("Using class of device '0x{:x}, 0x{:x}, 0x{:x}' from CoD system property",
             device_class[0], device_class[1], device_class[2]);

#ifdef __ANDROID__
  // Per BAP 1.0.1, 8.2.3. Device discovery, the stack needs to set Class of
  // Device (CoD) field Major Service Class bit 14 to 0b1 when Unicast Server,
  // Unicast Client, Broadcast Source, Broadcast Sink, Scan Delegator, or
  // Broadcast Assistant is supported on this device
  if (android::sysprop::BluetoothProperties::isProfileBapUnicastClientEnabled().value_or(false) ||
      android::sysprop::BluetoothProperties::isProfileBapBroadcastAssistEnabled().value_or(false) ||
      android::sysprop::BluetoothProperties::isProfileBapBroadcastSourceEnabled().value_or(false)) {
    device_class[1] |= 0x01 << 6;
  } else {
    device_class[1] &= ~(0x01 << 6);
  }
  log::debug("Check LE audio enabled status, update class of device to '0x{:x}, 0x{:x}, 0x{:x}'",
             device_class[0], device_class[1], device_class[2]);
#endif
  return device_class;
}

/*******************************************************************************
 *
 * Function         btif_dm_get_adapter_property
 *
 * Description     Queries the BTA for the adapter property
 *
 * Returns          bt_status_t
 *
 ******************************************************************************/
bt_status_t btif_dm_get_adapter_property(bt_property_t* prop) {
  log::verbose("type=0x{:x}", prop->type);
  switch (prop->type) {
    case BT_PROPERTY_ADAPTER_DISCOVERABLE_TIMEOUT: {
      uint32_t* tmt = (uint32_t*)prop->val;
      *tmt = 120; /* default to 120s, if not found in NV */
      prop->len = sizeof(uint32_t);
    } break;

    default:
      prop->len = 0;
      return BT_STATUS_FAIL;
  }
  return BT_STATUS_SUCCESS;
}

/*******************************************************************************
 *
 * Function         btif_dm_get_remote_services
 *
 * Description      Start SDP to get remote services by transport
 *
 * Returns          bt_status_t
 *
 ******************************************************************************/
void btif_dm_get_remote_services(RawAddress remote_addr, const tBT_TRANSPORT transport) {
  log::verbose("transport={}, remote_addr={}", bt_transport_text(transport), remote_addr);

  BTM_LogHistory(kBtmLogTag, remote_addr, "Service discovery",
                 std::format("transport:{}", bt_transport_text(transport)));

  BTA_DmDiscover(remote_addr,
                 service_discovery_callbacks{
                         .on_gatt_results = btif_on_gatt_results,
                         .on_did_received = btif_on_did_received,
                         .on_service_discovery_results = btif_on_service_discovery_results},
                 transport);
}

void btif_dm_enable_service(tBTA_SERVICE_ID service_id, bool enable) {
  bt_status_t status = btif_in_execute_service_request(service_id, enable);
  if (status == BT_STATUS_SUCCESS) {
    bt_property_t property;
    Uuid local_uuids[BT_MAX_NUM_UUIDS];

    /* Now send the UUID_PROPERTY_CHANGED event to the upper layer */
    BTIF_STORAGE_FILL_PROPERTY(&property, BT_PROPERTY_UUIDS, sizeof(local_uuids), local_uuids);
    btif_storage_get_adapter_property(&property);
    GetInterfaceToProfiles()->events->invoke_adapter_properties_cb(BT_STATUS_SUCCESS, 1, &property);
  }
  return;
}

void btif_dm_proc_io_req(tBTM_AUTH_REQ* p_auth_req, bool is_orig) {
  uint8_t yes_no_bit = BTA_AUTH_SP_YES & *p_auth_req;
  /* if local initiated:
  **      1. set DD + MITM
  ** if remote initiated:
  **      1. Copy over the auth_req from peer's io_rsp
  **      2. Set the MITM if peer has it set or if peer has DisplayYesNo
  *(iPhone)
  ** as a fallback set MITM+GB if peer had MITM set
  */

  log::verbose("original p_auth_req={}", *p_auth_req);
  if (pairing_cb.is_local_initiated) {
    /* if initing/responding to a dedicated bonding, use dedicate bonding bit */
    *p_auth_req = BTA_AUTH_DD_BOND | BTA_AUTH_SP_YES;
  } else if (!is_orig) {
    /* peer initiated paring. They probably know what they want.
    ** Copy the mitm from peer device.
    */
    log::debug("peer initiated, setting p_auth_req to peer's: {}", pairing_cb.auth_req);
    *p_auth_req = (pairing_cb.auth_req & BTA_AUTH_BONDS);

    /* copy over the MITM bit as well. In addition if the peer has DisplayYesNo,
     * force MITM */
    if (yes_no_bit || pairing_cb.io_cap == BtIoCap::DISPLAY_YES_NO) {
      *p_auth_req |= BTA_AUTH_SP_YES;
    }
  } else if (yes_no_bit) {
    /* set the general bonding bit for stored device */
    *p_auth_req = BTA_AUTH_GEN_BOND | yes_no_bit;
  }
  log::verbose("updated p_auth_req={}", *p_auth_req);
}

void btif_dm_proc_io_rsp(const RawAddress& /* bd_addr */, BtIoCap io_cap,
                         tBTM_OOB_DATA /* oob_data */, tBTM_AUTH_REQ auth_req) {
  if (auth_req & BTA_AUTH_BONDS) {
    log::debug("auth_req:{}", auth_req);
    pairing_cb.auth_req = auth_req;
    pairing_cb.io_cap = io_cap;
  }
}

void btif_dm_set_oob_for_io_req(tBTM_OOB_DATA* p_has_oob_data) {
  if (is_empty_128bit(oob_cb.p192_data.c)) {
    *p_has_oob_data = false;
  } else {
    *p_has_oob_data = true;
  }
  log::verbose("*p_has_oob_data={}", *p_has_oob_data);
}

std::optional<tBTM_LE_AUTH_REQ> btif_dm_le_oob_auth_req(const RawAddress& bd_addr,
                                                        tBTM_LE_AUTH_REQ auth_req) {
  if (bd_addr != oob_cb.bdaddr) {
    log::warn("Remote address didn't match OOB data address {} {}", bd_addr, oob_cb.bdaddr);
    return std::nullopt;
  }

  log::verbose("bd_addr={}, auth_req={}, oob_cb.data_present={}, oob_cb.bdaddr={}", bd_addr,
               auth_req, btm_oob_data_text(oob_cb.data_present), oob_cb.bdaddr);
  switch (oob_cb.data_present) {
    case BTM_OOB_PRESENT_192_AND_256:
      [[fallthrough]];
    // Always prefer 256 for LE
    case BTM_OOB_PRESENT_256:
      if (!is_empty_128bit(oob_cb.p256_data.c) && !is_empty_128bit(oob_cb.p256_data.r)) {
        /* make sure OOB data is for this particular device */
        return auth_req | BTM_LE_AUTH_REQ_SC_ONLY;
      } else if (!is_empty_128bit(oob_cb.p256_data.sm_tk)) {  // We have security manager TK
        // When using OOB with TK, SC Secure Connections bit must be disabled.
        return auth_req & ~BTM_LE_AUTH_REQ_SC_ONLY;
      }
      return std::nullopt;

    case BTM_OOB_PRESENT_192:
      if (!is_empty_128bit(oob_cb.p192_data.c) && !is_empty_128bit(oob_cb.p192_data.r)) {
        return auth_req | BTM_LE_AUTH_REQ_SC_ONLY;
      } else if (!is_empty_128bit(oob_cb.p192_data.sm_tk)) {  // We have security manager TK
        // When using OOB with TK, SC Secure Connections bit must be disabled.
        return auth_req & ~BTM_LE_AUTH_REQ_SC_ONLY;
      }
      return std::nullopt;
  }

  return std::nullopt;
}

void btif_dm_load_local_oob(void) {
  std::string prop_oob = bluetooth::os::GetSystemProperty("service.brcm.bt.oob").value_or("3");
  log::verbose("prop_oob = {}", prop_oob);
  if (prop_oob != "3") {
    if (is_empty_128bit(oob_cb.p192_data.c)) {
      log::verbose("read OOB, call BTA_DmLocalOob()");
      BTA_DmLocalOob();
    }
  }
}

static bool waiting_on_oob_advertiser_start = false;
static std::optional<uint8_t> oob_advertiser_id_;
static void stop_oob_advertiser() {
  // For chasing an advertising bug b/237023051
  log::debug("oob_advertiser_id: {}", oob_advertiser_id_.value());
  auto advertiser = bluetooth::shim::get_ble_advertiser_instance();
  advertiser->Unregister(oob_advertiser_id_.value());
  oob_advertiser_id_ = {};
}

/*******************************************************************************
 *
 * Function         btif_dm_generate_local_oob_data
 *
 * Description      Initiate oob data fetch from controller
 *
 * Parameters       transport; Classic or LE
 *
 ******************************************************************************/
void btif_dm_generate_local_oob_data(tBT_TRANSPORT transport) {
  log::debug("Transport {}", bt_transport_text(transport));
  if (transport == BT_TRANSPORT_BR_EDR) {
    get_security_client_interface().BTM_ReadLocalOobData();
  } else if (transport == BT_TRANSPORT_LE) {
    // Call create data first, so we don't have to hold on to the address for
    // the state machine lifecycle.  Rather, lets create the data, then start
    // advertising then request the address.
    if (!waiting_on_oob_advertiser_start) {
      // For chasing an advertising bug b/237023051
      log::debug("oob_advertiser_id: {}", oob_advertiser_id_.value_or(255));
      if (oob_advertiser_id_.has_value()) {
        stop_oob_advertiser();
      }
      waiting_on_oob_advertiser_start = true;
      if (!SMP_CrLocScOobData()) {
        waiting_on_oob_advertiser_start = false;
        GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(transport, false, Octet16{},
                                                                     Octet16{}, RawAddress{}, 0x00);
      }
    } else {
      GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(transport, false, Octet16{},
                                                                   Octet16{}, RawAddress{}, 0x00);
    }
  }
}

// Step Four: CallBack from Step Three
static void get_address_callback(tBT_TRANSPORT transport, bool is_valid, const Octet16& c,
                                 const Octet16& r, uint8_t address_type, RawAddress address) {
  GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(transport, is_valid, c, r, address,
                                                               address_type);
  waiting_on_oob_advertiser_start = false;
}

// Step Three: CallBack from Step Two, advertise and get address
static void start_advertising_callback(uint8_t id, tBT_TRANSPORT transport, bool is_valid,
                                       const Octet16& c, const Octet16& r,
                                       uint8_t advertising_status) {
  if (advertising_status != 0) {
    log::info("OOB get advertiser ID failed with status {}", advertising_status);
    GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(transport, false, c, r,
                                                                 RawAddress{}, 0x00);
    SMP_ClearLocScOobData();
    waiting_on_oob_advertiser_start = false;
    oob_advertiser_id_ = {};
    return;
  }
  log::debug("OOB advertiser with id {}", id);
  auto advertiser = bluetooth::shim::get_ble_advertiser_instance();
  advertiser->GetOwnAddress(id, base::Bind(&get_address_callback, transport, is_valid, c, r));
}

static void timeout_cb(uint8_t id, uint8_t advertising_status) {
  log::info("OOB advertiser with id {} timed out with status {}", id, advertising_status);
  auto advertiser = bluetooth::shim::get_ble_advertiser_instance();
  advertiser->Unregister(id);
  SMP_ClearLocScOobData();
  waiting_on_oob_advertiser_start = false;
  oob_advertiser_id_ = {};
}

// Step Two: CallBack from Step One, advertise and get address
static void id_status_callback(tBT_TRANSPORT transport, bool is_valid, const Octet16& c,
                               const Octet16& r, uint8_t id, uint8_t advertising_status) {
  if (advertising_status != 0) {
    log::info("OOB get advertiser ID failed with status {}", advertising_status);
    GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(transport, false, c, r,
                                                                 RawAddress{}, 0x00);
    SMP_ClearLocScOobData();
    waiting_on_oob_advertiser_start = false;
    oob_advertiser_id_ = {};
    return;
  }

  oob_advertiser_id_ = id;
  log::info("oob_advertiser_id: {}", id);

  auto advertiser = bluetooth::shim::get_ble_advertiser_instance();
  ::AdvertiseParameters parameters{};
  parameters.advertising_event_properties = 0x0041 /* connectable, tx power */;
  parameters.min_interval = 0xa0;   // 100 ms
  parameters.max_interval = 0x500;  // 800 ms
  parameters.channel_map = 0x7;     // Use all the channels
  parameters.tx_power = 0;          // 0 dBm
  parameters.primary_advertising_phy = 1;
  parameters.secondary_advertising_phy = 2;
  parameters.scan_request_notification_enable = 0;
  parameters.own_address_type = BLE_ADDR_RANDOM;
  parameters.discoverable = true;

  std::vector<uint8_t> advertisement{0x02, 0x01 /* Flags */, 0x02 /* Connectable */};
  std::vector<uint8_t> scan_data{};

  advertiser->StartAdvertising(
          id, base::Bind(&start_advertising_callback, id, transport, is_valid, c, r), parameters,
          advertisement, scan_data, 120 /* timeout_s */, base::Bind(&timeout_cb, id));
}

// Step One: Start the advertiser
static void start_oob_advertiser(tBT_TRANSPORT transport, bool is_valid, const Octet16& c,
                                 const Octet16& r) {
  auto advertiser = bluetooth::shim::get_ble_advertiser_instance();
  advertiser->RegisterAdvertiser(base::Bind(&id_status_callback, transport, is_valid, c, r));
}

void btif_dm_proc_loc_oob(tBT_TRANSPORT transport, bool is_valid, const Octet16& c,
                          const Octet16& r) {
  // is_valid is important for deciding which OobDataCallback function to use
  if (!is_valid) {
    GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(transport, false, c, r,
                                                                 RawAddress{}, 0x00);
    waiting_on_oob_advertiser_start = false;
    return;
  }
  if (transport == BT_TRANSPORT_LE) {
    // Now that we have the data, lets start advertising and get the address.
    start_oob_advertiser(transport, is_valid, c, r);
    if (com_android_bluetooth_flags_add_oob_pairing_variant()) {
      // TODO (b/477754633): Set the pairing variant and algorithm from SMP instead of here.
      pairing_cb.pairing_type = {.algorithm = PairingAlgorithm::SC, .variant = PairingVariant::OOB};
    }
  } else {
    GetInterfaceToProfiles()->events->invoke_oob_data_request_cb(
            transport, is_valid, c, r,
            bluetooth::ToRawAddress(bluetooth::shim::GetController()->GetMacAddress()), 0x00);
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_get_smp_config
 *
 * Description      Retrieve the SMP pairing options from the bt_stack.conf
 *                  file. To provide specific pairing options for the host
 *                  add a node with label "SmpOptions" to the config file
 *                  and assign it a comma separated list of 5 values in the
 *                  format: auth, io, ikey, rkey, ksize, oob
 *                  eg: PTS_SmpOptions=0xD,0x4,0xf,0xf,0x10
 *
 * Parameters:      tBTE_APPL_CFG*: pointer to struct defining pairing options
 *
 * Returns          true if the options were successfully read, else false
 *
 ******************************************************************************/
bool btif_dm_get_smp_config(tBTE_APPL_CFG* p_cfg) {
  const std::string* recv = stack_config_get_interface()->get_pts_smp_options();
  if (!recv) {
    log::warn("SMP pairing options not found in stack configuration");
    return false;
  }

  char conf[64];
  char* pch;
  char* endptr;
  char* saveptr;

  strncpy(conf, recv->c_str(), 64);
  conf[63] = 0;  // null terminate

  pch = strtok_r(conf, ",", &saveptr);
  if (pch != nullptr) {
    p_cfg->ble_auth_req = (uint8_t)strtoul(pch, &endptr, 16);
  } else {
    return false;
  }

  pch = strtok_r(nullptr, ",", &saveptr);
  if (pch != nullptr) {
    p_cfg->ble_io_cap = (uint8_t)strtoul(pch, &endptr, 16);
  } else {
    return false;
  }

  pch = strtok_r(nullptr, ",", &saveptr);
  if (pch != nullptr) {
    p_cfg->ble_init_key = (uint8_t)strtoul(pch, &endptr, 16);
  } else {
    return false;
  }

  pch = strtok_r(nullptr, ",", &saveptr);
  if (pch != nullptr) {
    p_cfg->ble_resp_key = (uint8_t)strtoul(pch, &endptr, 16);
  } else {
    return false;
  }

  pch = strtok_r(nullptr, ",", &saveptr);
  if (pch != nullptr) {
    p_cfg->ble_max_key_size = (uint8_t)strtoul(pch, &endptr, 16);
  } else {
    return false;
  }

  return true;
}

bool btif_dm_proc_rmt_oob(const RawAddress& bd_addr, Octet16* p_c, Octet16* p_r,
                          PairingAlgorithm pairing_algorithm) {
  const char* path_a = "/data/misc/bluedroid/LOCAL/a.key";
  const char* path_b = "/data/misc/bluedroid/LOCAL/b.key";
  const char* path = nullptr;
  std::string prop_oob = bluetooth::os::GetSystemProperty("service.brcm.bt.oob").value_or("3");
  log::debug("prop_oob = {}", prop_oob);
  if (prop_oob == "1") {
    path = path_b;
  } else if (prop_oob == "2") {
    path = path_a;
  }
  if (!path) {
    log::debug("can't open path!");
    return false;
  }

  FILE* fp = fopen(path, "rbe");
  if (fp == nullptr) {
    log::debug("failed to read OOB keys from {}", path);
    return false;
  }

  log::verbose("read OOB data from {}", path);
  (void)fread(p_c->data(), 1, kOctet16Length, fp);
  (void)fread(p_r->data(), 1, kOctet16Length, fp);
  fclose(fp);

  if (com_android_bluetooth_flags_add_oob_pairing_variant()) {
    // Checking the pairing_alorithm just to be sure that this is only applied to SSP and SC
    pairing_cb.pairing_type = {
            .algorithm = (pairing_algorithm == PairingAlgorithm::SC ? PairingAlgorithm::SC
                                                                    : PairingAlgorithm::SSP),
            .variant = PairingVariant::OOB};

    bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDING,
                       pairing_cb.pairing_type);
  } else {
    // let bond_state_changed() decide the default/unknown pairing type
    bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_BR_EDR, BT_BOND_STATE_BONDING);
  }
  return true;
}

static void btif_dm_ble_passkey_notif_evt(tBTA_DM_SP_KEY_NOTIF* p_ssp_key_notif) {
  RawAddress bd_addr;
  int dev_type;

  log::verbose("addr:{}", p_ssp_key_notif->bd_addr);

  /* Remote name update */
  if (!btif_get_device_type(p_ssp_key_notif->bd_addr, &dev_type)) {
    dev_type = BT_DEVICE_TYPE_BLE;
  }
  btif_update_remote_properties(p_ssp_key_notif->bd_addr, p_ssp_key_notif->bd_name,
                                p_ssp_key_notif->dev_class, (tBT_DEVICE_TYPE)dev_type);
  bd_addr = p_ssp_key_notif->bd_addr;

  pairing_cb.transport = BT_TRANSPORT_LE;
  pairing_cb.pairing_type = {.algorithm = p_ssp_key_notif->pairing_algorithm,
                             .variant = PairingVariant::PASSKEY_NOTIFICATION};
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);
  pairing_cb.is_ssp = false;

  pairing_cb.is_le_nc = false;
  pairing_cb.auto_accepted = false;

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Ssp request",
                 std::format("passkey:{}", p_ssp_key_notif->passkey));
  // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
  // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
  // doesn't store variant, and have nothing for BLE only devices.
  std::optional<PairingType> existing_pairing_type = btif_storage_get_ble_pairing_type(bd_addr);
  if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
      compare_pairing_type_for_downgrade(existing_pairing_type.value(), pairing_cb.pairing_type)) {
    // Reject the re-pairing.
    btif_dm_ssp_reply(bd_addr, PairingVariant::PASSKEY_CONFIRMATION, /*accept=*/0);
    return;
  }

  GetInterfaceToProfiles()->events->invoke_ssp_request_cb(
          bd_addr, BT_TRANSPORT_LE, pairing_cb.pairing_type.variant, p_ssp_key_notif->passkey,
          static_cast<int>(pairing_cb.pairing_type.algorithm));
}

static bool btif_model_name_known(const RawAddress& bd_addr) {
  bt_property_t prop;
  bt_bdname_t model_name;
  BTIF_STORAGE_FILL_PROPERTY(&prop, BT_PROPERTY_REMOTE_MODEL_NUM, sizeof(model_name), &model_name);

  if (btif_storage_get_remote_device_property(bd_addr, &prop) != BT_STATUS_SUCCESS ||
      prop.len == 0) {
    log::info("Device {} no cached model name", bd_addr);
    return false;
  }

  return true;
}

static void read_dis_cback(const RawAddress& bd_addr, tDIS_VALUE* p_dis_value) {
  if (p_dis_value == nullptr) {
    log::warn("received unexpected/error DIS callback");
    return;
  }

  if (!(p_dis_value->attr_mask & DIS_ATTR_MODEL_NUM_BIT)) {
    log::warn("unknown bit, mask: {}", (int)p_dis_value->attr_mask);
    return;
  }

  for (int i = 0; i < DIS_MAX_STRING_DATA; i++) {
    if (p_dis_value->data_string[i] == nullptr) {
      continue;
    }

    bt_property_t prop;
    prop.type = BT_PROPERTY_REMOTE_MODEL_NUM;
    prop.val = p_dis_value->data_string[i];
    prop.len = strlen((char*)prop.val);

    log::info("Device {}, model name: {}", bd_addr, (char*)prop.val);

    btif_storage_set_remote_device_property(bd_addr, &prop);

    tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
    bt_property_t addr_type_prop = {BT_PROPERTY_REMOTE_ADDR_TYPE, sizeof(addr_type), &addr_type};
    btif_storage_get_remote_device_property(bd_addr, &addr_type_prop);

    GetInterfaceToProfiles()->events->invoke_remote_device_properties_cb(BT_STATUS_SUCCESS, bd_addr,
                                                                         addr_type, 1, &prop);
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_ble_auth_cmpl_evt
 *
 * Description      Executes authentication complete event in btif context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_ble_auth_cmpl_evt(tBTA_DM_AUTH_CMPL* p_auth_cmpl) {
  bt_status_t status = BT_STATUS_FAIL;
  bt_bond_state_t state = BT_BOND_STATE_NONE;

  const RawAddress& bd_addr = p_auth_cmpl->bd_addr;
  pairing_cb.is_ctkd = (pairing_cb.is_ctkd || p_auth_cmpl->is_ctkd);
  if (pairing_cb.is_ctkd) {
    pairing_cb.pairing_type.algorithm = PairingAlgorithm::SC;

    // Apply the BR/EDR pairing variant in case of CTKD
    std::optional<PairingType> bredr_pairing_type = btif_storage_get_bredr_pairing_type(bd_addr);
    if (p_auth_cmpl->is_ctkd && bredr_pairing_type.has_value()) {
      pairing_cb.pairing_type.variant = bredr_pairing_type.value().variant;
    }
  }

  pairing_cb.fail_reason = p_auth_cmpl->fail_reason;
  pairing_cb.auto_accepted = false;  // LE pairing is never auto-approved

  if (pairing_cb.state == BT_BOND_STATE_BONDING) {
    bluetooth::metrics::LogPairingType(bd_addr, pairing_cb.pairing_type.algorithm, true);
  }
  oob_cb = {};  // Clear OOB data

  if (p_auth_cmpl->success) {
    status = BT_STATUS_SUCCESS;
    state = BT_BOND_STATE_BONDED;
    tBLE_ADDR_TYPE addr_type;

    if (btif_storage_get_remote_addr_type(bd_addr, &addr_type) != BT_STATUS_SUCCESS) {
      btif_storage_set_remote_addr_type(bd_addr, p_auth_cmpl->addr_type);
    }

    btif_dm_save_ble_keys(bd_addr);

    if (is_le_audio_capable(bd_addr) && !btif_model_name_known(bd_addr) &&
        get_btm_client_interface().peer.BTM_IsAclConnectionUp(bd_addr, BT_TRANSPORT_LE)) {
      log::info("Read model name for le audio capable device");
      if (!DIS_ReadDISInfo(bd_addr, read_dis_cback, DIS_ATTR_MODEL_NUM_BIT)) {
        log::warn("Read DIS failed");
      }
    }

    if (!com_android_bluetooth_flags_pairing_decoupled() &&
        pairing_cb.gatt_over_le == btif_dm_pairing_cb_t::ServiceDiscoveryState::NOT_STARTED) {
      log::info("scheduling GATT discovery over LE for {}", bd_addr);
      pairing_cb.gatt_over_le = btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED;
      btif_dm_get_remote_services(bd_addr, BT_TRANSPORT_LE);
    } else {
      log::info(
              "skipping GATT discovery over LE - was already scheduled or "
              "finished for {}, state: {}",
              bd_addr, pairing_cb.gatt_over_le);
    }
  } else if (is_repairing(bd_addr)) {
    log::info("Re-pairing failed for {}, will not remove the keys", bd_addr);
    status = BT_STATUS_AUTH_FAILURE;  // this will be overwritten by the bond_state_changed anyways.
  } else {
    /* Map the HCI fail reason  to  bt status  */
    // TODO This is not a proper use of the type
    uint8_t fail_reason = static_cast<uint8_t>(p_auth_cmpl->fail_reason);
    bool is_ble_keys_removed = false;
    log::error("LE authentication for {} failed with reason {}", bd_addr, p_auth_cmpl->fail_reason);
    switch (fail_reason) {
      case BTA_DM_AUTH_SMP_PAIR_AUTH_FAIL:
      case BTA_DM_AUTH_SMP_CONFIRM_VALUE_FAIL:
      case BTA_DM_AUTH_SMP_UNKNOWN_ERR:
      case BTA_DM_AUTH_SMP_UNSPECIFIED_FAIL:
      case BTA_DM_AUTH_SMP_DHKEY_CHK_FAIL:
        btif_dm_remove_ble_bonding_keys();
        status = BT_STATUS_AUTH_FAILURE;
        is_ble_keys_removed = true;
        break;

      case BTA_DM_AUTH_SMP_CONN_TOUT: {
        bool during_bonding =
                (bd_addr == pairing_cb.bd_addr || bd_addr == pairing_cb.static_bdaddr);

        if (during_bonding || p_auth_cmpl->is_ctkd ||
            !get_security_client_interface().BTM_IsBonded(bd_addr, BT_TRANSPORT_AUTO)) {
          log::info("Removing ble bonding keys on SMP_CONN_TOUT during_bonding: {}, is_ctkd: {}",
                    during_bonding, p_auth_cmpl->is_ctkd);
          btif_dm_remove_ble_bonding_keys();
          status = BT_STATUS_AUTH_FAILURE;
          is_ble_keys_removed = true;
        } else {
          log::warn("Bonded device addr={}, timed out - will not remove the keys", bd_addr);
          // Don't send state change to upper layers - otherwise Java think we
          // unbonded, and will disconnect HID profile.
          return;
        }
        break;
      }
      case BTA_DM_AUTH_SMP_PAIR_NOT_SUPPORT:
        status = BT_STATUS_AUTH_REJECTED;
        break;
      default:
        btif_dm_remove_ble_bonding_keys();
        status = BT_STATUS_UNHANDLED;
        is_ble_keys_removed = true;
        break;
    }
    if (is_ble_keys_removed && pairing_cb.is_ctkd) {
      log::info("Removing device info for both transports");
      BTA_DmRemoveDevice(bd_addr);
    }
  }
  if (state == BT_BOND_STATE_BONDED && !pairing_cb.static_bdaddr.IsEmpty() &&
      bd_addr != pairing_cb.static_bdaddr) {
    // Report RPA bonding state to Java in crosskey paring
    bond_state_changed(status, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                       pairing_cb.pairing_type);
  }

  // If the bonding is initiated by local device (on a bond loss device) and it fails, we should
  // disconnect the link. This should be done at the end, as if the auth_cmpl failed because of
  // any reason, it will be handled above (such as re-pairing attempt).
  // Disconnect the link only when the device didn't recover from bond-loss as repairing failed.
  bool disconnect = state == BT_BOND_STATE_NONE;
  if (com_android_bluetooth_flags_reset_bond_loss_status()) {
    if (is_repairing(bd_addr) && disconnect) {
      log::warn("Repairing could not be started, disconnecting the link");
      btif_dm_disconnect_acl(bd_addr, BT_TRANSPORT_AUTO);  // Disconnect all connected transports
    }
  }

  bond_state_changed(status, bd_addr, BT_TRANSPORT_LE, state, pairing_cb.pairing_type);

  if (!com_android_bluetooth_flags_reset_bond_loss_status()) {
    if (is_repairing(bd_addr) && disconnect) {
      log::info("Disconnecting the link, because create bond failed.");
      btif_dm_disconnect_acl(
              bd_addr, BT_TRANSPORT_AUTO);  // `btif_dm_disconnect_acl` will identify the transport.
    }
  }
  // TODO(240451061): Calling `stop_oob_advertiser();` gets command
  // disallowed...
}

void btif_dm_load_ble_local_keys(void) {
  memset(&ble_local_key_cb, 0, sizeof(btif_dm_local_key_cb_t));

  if (btif_storage_get_ble_local_key(BTIF_DM_LE_LOCAL_KEY_ER, &ble_local_key_cb.er) ==
      BT_STATUS_SUCCESS) {
    ble_local_key_cb.is_er_rcvd = true;
    log::verbose("BLE ER key loaded");
  }

  if ((btif_storage_get_ble_local_key(BTIF_DM_LE_LOCAL_KEY_IR, &ble_local_key_cb.id_keys.ir) ==
       BT_STATUS_SUCCESS) &&
      (btif_storage_get_ble_local_key(BTIF_DM_LE_LOCAL_KEY_IRK, &ble_local_key_cb.id_keys.irk) ==
       BT_STATUS_SUCCESS) &&
      (btif_storage_get_ble_local_key(BTIF_DM_LE_LOCAL_KEY_DHK, &ble_local_key_cb.id_keys.dhk) ==
       BT_STATUS_SUCCESS)) {
    ble_local_key_cb.is_id_keys_rcvd = true;
    log::verbose("BLE ID keys loaded");
  }
}
void btif_dm_get_ble_local_keys(tBTA_DM_BLE_LOCAL_KEY_MASK* p_key_mask, Octet16* p_er,
                                tBTA_BLE_LOCAL_ID_KEYS* p_id_keys) {
  log::assert_that(p_key_mask != nullptr, "assert failed: p_key_mask != nullptr");
  if (ble_local_key_cb.is_er_rcvd) {
    log::assert_that(p_er != nullptr, "assert failed: p_er != nullptr");
    *p_er = ble_local_key_cb.er;
    *p_key_mask |= BTA_BLE_LOCAL_KEY_TYPE_ER;
  }

  if (ble_local_key_cb.is_id_keys_rcvd) {
    log::assert_that(p_id_keys != nullptr, "assert failed: p_id_keys != nullptr");
    p_id_keys->ir = ble_local_key_cb.id_keys.ir;
    p_id_keys->irk = ble_local_key_cb.id_keys.irk;
    p_id_keys->dhk = ble_local_key_cb.id_keys.dhk;
    *p_key_mask |= BTA_BLE_LOCAL_KEY_TYPE_ID;
  }
  log::verbose("*p_key_mask=0x{:02x}", *p_key_mask);
}

static void btif_dm_save_ble_keys(const RawAddress& bd_addr) {
  log::verbose("{}", bd_addr);

  if (bd_addr.IsEmpty()) {
    log::warn("bd_addr is empty");
    return;
  }

  btif_storage_set_ble_pairing_type(bd_addr, pairing_cb.pairing_type);

  if (pairing_cb.ble_keys.penc_key.has_value()) {
    btif_storage_add_ble_keys(bd_addr, (uint8_t*)&pairing_cb.ble_keys.penc_key.value(),
                              BTM_LE_KEY_PENC, sizeof(tBTM_LE_PENC_KEYS));
  }

  if (pairing_cb.ble_keys.pid_key.has_value()) {
    btif_storage_add_ble_keys(bd_addr, (uint8_t*)&pairing_cb.ble_keys.pid_key.value(),
                              BTM_LE_KEY_PID, sizeof(tBTM_LE_PID_KEYS));
  }

  if (pairing_cb.ble_keys.pcsrk_key.has_value()) {
    btif_storage_add_ble_keys(bd_addr, (uint8_t*)&pairing_cb.ble_keys.pcsrk_key.value(),
                              BTM_LE_KEY_PCSRK, sizeof(tBTM_LE_PCSRK_KEYS));
  }

  if (pairing_cb.ble_keys.lenc_key.has_value()) {
    btif_storage_add_ble_keys(bd_addr, (uint8_t*)&pairing_cb.ble_keys.lenc_key.value(),
                              BTM_LE_KEY_LENC, sizeof(tBTM_LE_LENC_KEYS));
  }

  if (pairing_cb.ble_keys.lcsrk_key.has_value()) {
    btif_storage_add_ble_keys(bd_addr, (uint8_t*)&pairing_cb.ble_keys.lcsrk_key.value(),
                              BTM_LE_KEY_LCSRK, sizeof(tBTM_LE_LCSRK_KEYS));
  }

  if (pairing_cb.ble_keys.local_identity_shared) {
    uint8_t empty[] = {};
    btif_storage_add_ble_keys(bd_addr, empty, BTM_LE_KEY_LID, 0);
  }

  pairing_cb.ble_keys = {};  // Clear the keys as they are transferred to persistent storage
}

static void btif_dm_remove_ble_bonding_keys(void) {
  log::verbose("removing ble bonding keys");

  RawAddress bd_addr = pairing_cb.bd_addr;
  btif_storage_remove_ble_bonding_keys(bd_addr);
}

/*******************************************************************************
 *
 * Function         btif_dm_ble_key_evt
 *
 * Description      Caches the BLE keys received from BTA
 *
 * Returns          void
 *
 * ******************************************************************************/
static void btif_dm_ble_key_evt(const tBTA_DM_BLE_KEY& ble_key) {
  if (pairing_cb.state != BT_BOND_STATE_BONDING) {
    // Device may not be in bonding state due to CTKD. LE to BR/EDR CTKD generated BR/EDR pairing
    // complete event prior to this event. That may change the state to BONDED. Also, BR/EDR to LE
    // CTKD would generate LE keys without the device being in bonding state.
    log::info("LE key (0x{:02x}) received for {} but not in bonding state, change state to BONDING",
              ble_key.key_type, ble_key.bd_addr);
    bond_state_changed(BT_STATUS_SUCCESS, ble_key.bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING);
  } else if (pairing_cb.bd_addr != ble_key.bd_addr) {
    log::error("Key (0x{:02x}) received for {} while pairing with {}", ble_key.key_type,
               ble_key.bd_addr, pairing_cb.bd_addr);
    return;
  }

  switch (ble_key.key_type) {
    case BTM_LE_KEY_PENC:
      log::verbose("Rcv BTM_LE_KEY_PENC");
      pairing_cb.ble_keys.penc_key = ble_key.p_key_value->penc_key;
      break;

    case BTM_LE_KEY_PID:
      log::verbose("Rcv BTM_LE_KEY_PID");
      pairing_cb.ble_keys.pid_key = ble_key.p_key_value->pid_key;
      break;

    case BTM_LE_KEY_PCSRK:
      log::verbose("Rcv BTM_LE_KEY_PCSRK");
      pairing_cb.ble_keys.pcsrk_key = ble_key.p_key_value->pcsrk_key;
      break;

    case BTM_LE_KEY_LENC:
      log::verbose("Rcv BTM_LE_KEY_LENC");
      pairing_cb.ble_keys.lenc_key = ble_key.p_key_value->lenc_key;
      break;

    case BTM_LE_KEY_LCSRK:
      log::verbose("Rcv BTM_LE_KEY_LCSRK");
      pairing_cb.ble_keys.lcsrk_key = ble_key.p_key_value->lcsrk_key;
      break;

    case BTM_LE_KEY_LID:
      log::verbose("Rcv BTM_LE_KEY_LID");
      pairing_cb.ble_keys.local_identity_shared = true;
      break;

    default:
      log::error("unknown BLE key type (0x{:02x})", ble_key.key_type);
      break;
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_ble_sec_req_evt
 *
 * Description      Eprocess security request event in btif context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_ble_sec_req_evt(tBTA_DM_BLE_SEC_REQ* p_ble_req, bool consent) {
  if (!consent && pairing_cb.state == BT_BOND_STATE_BONDING) {
    log::warn("Discard security request from {}", p_ble_req->bd_addr);
    return;
  }
  log::verbose("addr:{} consent={}", p_ble_req->bd_addr, consent);

  /* Remote name update */
  int dev_type;
  if (!btif_get_device_type(p_ble_req->bd_addr, &dev_type)) {
    dev_type = BT_DEVICE_TYPE_BLE;
  }
  btif_update_remote_properties(p_ble_req->bd_addr, p_ble_req->bd_name, p_ble_req->dev_class,
                                (tBT_DEVICE_TYPE)dev_type);

  RawAddress bd_addr = p_ble_req->bd_addr;

  pairing_cb.pairing_type = {
          .algorithm = p_ble_req->pairing_algorithm,
          .variant = consent ? PairingVariant::CONSENT : PairingVariant::PARTICIPATION};
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);

  pairing_cb.auto_accepted = false;
  pairing_cb.transport = BT_TRANSPORT_LE;
  pairing_cb.is_le_nc = false;
  pairing_cb.is_ssp = false;

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "SSP ble request",
                 consent ? "PairingVariant::CONSENT" : "PairingVariant::PARTICIPATION");

  // Skip for PARTICIPATION, as the algorithm is not final yet and is NONE, so downgrade check is
  // not applicable.
  if (pairing_cb.pairing_type.variant != PairingVariant::PARTICIPATION) {
    // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
    // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
    // doesn't store variant, and have nothing for BLE only devices.
    std::optional<PairingType> existing_pairing_type = btif_storage_get_ble_pairing_type(bd_addr);
    if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
        compare_pairing_type_for_downgrade(existing_pairing_type.value(),
                                           pairing_cb.pairing_type)) {
      // Reject the re-pairing.
      btif_dm_ssp_reply(bd_addr, PairingVariant::PASSKEY_CONFIRMATION, /*accept=*/0);
      return;
    }
  }

  GetInterfaceToProfiles()->events->invoke_ssp_request_cb(
          bd_addr, BT_TRANSPORT_LE, pairing_cb.pairing_type.variant, 0,
          static_cast<int>(pairing_cb.pairing_type.algorithm));
}

/*******************************************************************************
 *
 * Function         btif_dm_ble_passkey_req_evt
 *
 * Description      Executes pin request event in btif context
 *
 * Returns          void
 *
 ******************************************************************************/
static void btif_dm_ble_passkey_req_evt(tBTA_DM_PIN_REQ* p_passkey_req) {
  bt_bdname_t bd_name;
  uint32_t cod;
  int dev_type;

  /* Remote name update */
  if (!btif_get_device_type(p_passkey_req->bd_addr, &dev_type)) {
    dev_type = BT_DEVICE_TYPE_BLE;
  }
  btif_update_remote_properties(p_passkey_req->bd_addr, p_passkey_req->bd_name,
                                p_passkey_req->dev_class, (tBT_DEVICE_TYPE)dev_type);

  RawAddress bd_addr = p_passkey_req->bd_addr;
  bd_name_copy(bd_name.name, p_passkey_req->bd_name);

  pairing_cb.pairing_type = {.algorithm = p_passkey_req->pairing_algorithm,
                             .variant = PairingVariant::PASSKEY_ENTRY};
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);
  pairing_cb.transport = BT_TRANSPORT_LE;
  pairing_cb.auto_accepted = false;

  cod = COD_UNCLASSIFIED;

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "PIN request",
                 std::format("name:'{}'", reinterpret_cast<char const*>(bd_name.name)));
  // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
  // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
  // doesn't store variant, and have nothing for BLE only devices.
  std::optional<PairingType> existing_pairing_type = btif_storage_get_ble_pairing_type(bd_addr);
  if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
      compare_pairing_type_for_downgrade(existing_pairing_type.value(), pairing_cb.pairing_type)) {
    // Reject the re-pairing.
    btif_dm_pin_reply(bd_addr, /*accept=*/0, 0, bt_pin_code_t{});
    return;
  }

  GetInterfaceToProfiles()->events->invoke_pin_request_cb(
          bd_addr, bd_name, cod, false, static_cast<int>(pairing_cb.pairing_type.algorithm));
}

static void btif_dm_ble_key_nc_req_evt(tBTA_DM_SP_KEY_NOTIF* p_notif_req) {
  /* TODO implement key notification for numeric comparison */

  RawAddress bd_addr = p_notif_req->bd_addr;
  log::verbose("addr:{}", bd_addr);

  /* Remote name update */
  btif_update_remote_properties(p_notif_req->bd_addr, p_notif_req->bd_name, p_notif_req->dev_class,
                                BT_DEVICE_TYPE_BLE);

  pairing_cb.pairing_type = {.algorithm = p_notif_req->pairing_algorithm,
                             .variant = PairingVariant::PASSKEY_CONFIRMATION};
  bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                     pairing_cb.pairing_type);
  pairing_cb.is_ssp = false;
  pairing_cb.transport = BT_TRANSPORT_LE;
  pairing_cb.is_le_nc = true;
  pairing_cb.auto_accepted = false;

  BTM_LogHistory(kBtmLogTagCallback, bd_addr, "Ssp request",
                 std::format("passkey:{}", p_notif_req->passkey));
  // Check for a downgrade? If yes, do not send to the user for approval and instead reject it.
  // TODO (b/476882345): Query from device record (instead of persistent storage), currently it
  // doesn't store variant, and have nothing for BLE only devices.
  std::optional<PairingType> existing_pairing_type = btif_storage_get_ble_pairing_type(bd_addr);
  if (is_repairing(bd_addr) && existing_pairing_type.has_value() &&
      compare_pairing_type_for_downgrade(existing_pairing_type.value(), pairing_cb.pairing_type)) {
    // Reject the re-pairing.
    btif_dm_ssp_reply(bd_addr, PairingVariant::PASSKEY_CONFIRMATION, /*accept=*/0);
    return;
  }

  GetInterfaceToProfiles()->events->invoke_ssp_request_cb(
          bd_addr, BT_TRANSPORT_LE, pairing_cb.pairing_type.variant, p_notif_req->passkey,
          static_cast<int>(pairing_cb.pairing_type.algorithm));
}

static void btif_dm_ble_oob_req_evt(tBTA_DM_SP_RMT_OOB* req_oob_type) {
  log::verbose("addr:{}", req_oob_type->bd_addr);

  RawAddress bd_addr = req_oob_type->bd_addr;
  /* We already checked if OOB data is present in btif_dm_le_oob_auth_req, but check here
   * again. If it's not present do nothing, pairing will timeout. */
  if (is_empty_128bit(oob_cb.p192_data.sm_tk)) {
    return;
  }

  /* make sure OOB data is for this particular device */
  if (req_oob_type->bd_addr != oob_cb.bdaddr) {
    log::warn("remote address didn't match OOB data address");
    return;
  }

  /* Remote name update */
  btif_update_remote_properties(req_oob_type->bd_addr, req_oob_type->bd_name,
                                req_oob_type->dev_class, BT_DEVICE_TYPE_BLE);

  if (com_android_bluetooth_flags_add_oob_pairing_variant()) {
    pairing_cb.pairing_type = {.algorithm = PairingAlgorithm::LE_LEGACY,
                               .variant = PairingVariant::OOB};

    bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                       pairing_cb.pairing_type);
  } else {
    bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING);
  }
  pairing_cb.is_ssp = false;
  pairing_cb.transport = BT_TRANSPORT_LE;
  pairing_cb.is_le_nc = false;
  pairing_cb.auto_accepted = false;

  // TODO (b/268380987): Update the pairing algorithm in Java for OOB.

  get_security_client_interface().BTM_BleOobDataReply(
          req_oob_type->bd_addr, tBTM_STATUS::BTM_SUCCESS, 16, oob_cb.p192_data.sm_tk);
}

static void btif_dm_ble_sc_oob_req_evt(tBTA_DM_SP_RMT_OOB* req_oob_type) {
  RawAddress bd_addr = req_oob_type->bd_addr;
  log::verbose("bd_addr: {}", bd_addr);
  log::verbose("oob_cb.bdaddr: {}", oob_cb.bdaddr);

  /* make sure OOB data is for this particular device */
  if (req_oob_type->bd_addr != oob_cb.bdaddr) {
    log::error("remote address didn't match OOB data address");
    return;
  }

  /* We already checked if OOB data is present in btif_dm_le_oob_auth_req, but check here
   * again. If it's not present do nothing, pairing will timeout. */
  bt_oob_data_t oob_data_to_use = {};
  switch (oob_cb.data_present) {
    case BTM_OOB_PRESENT_192_AND_256:
      log::info("Have both P192 and  P256");
      [[fallthrough]];
    // Always prefer 256 for LE
    case BTM_OOB_PRESENT_256:
      log::info("Using P256");
      if (is_empty_128bit(oob_cb.p256_data.c) && is_empty_128bit(oob_cb.p256_data.r)) {
        log::warn("P256 LE SC OOB data is empty");
        return;
      }
      oob_data_to_use = oob_cb.p256_data;
      break;
    case BTM_OOB_PRESENT_192:
      log::info("Using P192");
      if (is_empty_128bit(oob_cb.p192_data.c) && is_empty_128bit(oob_cb.p192_data.r)) {
        log::warn("P192 LE SC OOB data is empty");
        return;
      }
      oob_data_to_use = oob_cb.p192_data;
      break;
  }

  /* Remote name update */
  btif_update_remote_properties(req_oob_type->bd_addr, oob_data_to_use.device_name,
                                req_oob_type->dev_class, BT_DEVICE_TYPE_BLE);

  if (com_android_bluetooth_flags_add_oob_pairing_variant()) {
    pairing_cb.pairing_type = {.algorithm = PairingAlgorithm::SC, .variant = PairingVariant::OOB};

    bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING,
                       pairing_cb.pairing_type);
  } else {
    bond_state_changed(BT_STATUS_SUCCESS, bd_addr, BT_TRANSPORT_LE, BT_BOND_STATE_BONDING);
  }
  pairing_cb.is_ssp = false;
  // TODO: we can derive classic pairing from this one
  pairing_cb.transport = BT_TRANSPORT_LE;
  pairing_cb.is_le_nc = false;
  pairing_cb.auto_accepted = false;

  // TODO (b/268380987): Update the pairing algorithm to Java for OOB.

  get_security_client_interface().BTM_BleSecureConnectionOobDataReply(
          req_oob_type->bd_addr, oob_data_to_use.c, oob_data_to_use.r);
}

static void btif_dm_ble_tx_test_cback(bluetooth::hci::CommandCompleteView view) {
  auto complete_view = bluetooth::hci::LeTransmitterTestCompleteView::Create(std::move(view));
  bt_status_t status = BT_STATUS_FAIL;
  if (complete_view.IsValid() && complete_view.GetStatus() == bluetooth::hci::ErrorCode::SUCCESS) {
    status = BT_STATUS_SUCCESS;
  }
  GetInterfaceToProfiles()->events->invoke_le_test_mode_cb(status, 0);
}

static void btif_dm_ble_rx_test_cback(bluetooth::hci::CommandCompleteView view) {
  auto complete_view = bluetooth::hci::LeReceiverTestCompleteView::Create(std::move(view));
  bt_status_t status = BT_STATUS_FAIL;
  if (complete_view.IsValid() && complete_view.GetStatus() == bluetooth::hci::ErrorCode::SUCCESS) {
    status = BT_STATUS_SUCCESS;
  }
  GetInterfaceToProfiles()->events->invoke_le_test_mode_cb(status, 0);
}

static void btif_dm_ble_test_end_cback(bluetooth::hci::CommandCompleteView view) {
  auto complete_view = bluetooth::hci::LeTestEndCompleteView::Create(std::move(view));
  bt_status_t status = BT_STATUS_FAIL;
  if (complete_view.IsValid() && complete_view.GetStatus() == bluetooth::hci::ErrorCode::SUCCESS) {
    status = BT_STATUS_SUCCESS;
  }
  GetInterfaceToProfiles()->events->invoke_le_test_mode_cb(status, 0);
}

void btif_ble_transmitter_test(uint8_t tx_freq, uint8_t test_data_len, uint8_t packet_payload) {
  BTM_BleTransmitterTest(tx_freq, test_data_len, packet_payload, btif_dm_ble_tx_test_cback);
}

void btif_ble_receiver_test(uint8_t rx_freq) {
  BTM_BleReceiverTest(rx_freq, btif_dm_ble_rx_test_cback);
}

void btif_ble_test_end() { BTM_BleTestEnd(btif_dm_ble_test_end_cback); }

void btif_dm_on_disable() {
  /* cancel any pending pairing requests */
  if (is_pairing()) {
    log::verbose("Cancel pending pairing request");
    btif_dm_cancel_bond(pairing_cb.bd_addr);
  }
}

/*******************************************************************************
 *
 * Function         btif_dm_read_energy_info
 *
 * Description     Reads the energy info from controller
 *
 * Returns         void
 *
 ******************************************************************************/
void btif_dm_read_energy_info() { BTA_DmBleGetEnergyInfo(bta_energy_info_cb); }

static void btif_stats_add_bond_event(const RawAddress& bd_addr, bt_bond_function_t function,
                                      bt_bond_state_t state) {
  std::unique_lock<std::mutex> lock(bond_event_lock);

  btif_bond_event_t* event = &btif_dm_bond_events[btif_events_end_index];
  event->bd_addr = bd_addr;
  event->function = function;
  event->state = state;
  clock_gettime(CLOCK_REALTIME, &event->timestamp);

  btif_num_bond_events++;
  btif_events_end_index = (btif_events_end_index + 1) % (MAX_BTIF_BOND_EVENT_ENTRIES + 1);
  if (btif_events_end_index == btif_events_start_index) {
    btif_events_start_index = (btif_events_start_index + 1) % (MAX_BTIF_BOND_EVENT_ENTRIES + 1);
  }
}

void btif_debug_bond_event_dump(int fd) {
  std::unique_lock<std::mutex> lock(bond_event_lock);
  dprintf(fd, "\nBond Events:\n");
  dprintf(fd, "  Total Number of events: %zu\n", btif_num_bond_events);
  if (btif_num_bond_events > 0) {
    dprintf(fd, "  Time          address            Function             State\n");
  }

  for (size_t i = btif_events_start_index; i != btif_events_end_index;
       i = (i + 1) % (MAX_BTIF_BOND_EVENT_ENTRIES + 1)) {
    btif_bond_event_t* event = &btif_dm_bond_events[i];

    char eventtime[20];
    char temptime[20];
    struct tm buf;
    struct tm* tstamp = localtime_r(&event->timestamp.tv_sec, &buf);
    strftime(temptime, sizeof(temptime), "%H:%M:%S", tstamp);
    snprintf(eventtime, sizeof(eventtime), "%s.%03ld", temptime,
             event->timestamp.tv_nsec / 1000000);

    const char* func_name;
    switch (event->function) {
      case BTIF_DM_FUNC_CREATE_BOND:
        func_name = "btif_dm_create_bond";
        break;
      case BTIF_DM_FUNC_REMOVE_BOND:
        func_name = "btif_dm_remove_bond";
        break;
      case BTIF_DM_FUNC_BOND_STATE_CHANGED:
        func_name = "bond_state_changed ";
        break;
      case BTIF_DM_FUNC_CANCEL_BOND:
        func_name = "btif_dm_cancel_bond";
        break;
      default:
        func_name = "Invalid value      ";
        break;
    }

    dprintf(fd, "  %s  %s  %s  %s\n", eventtime,
            event->bd_addr.ToRedactedStringForLogging().c_str(), func_name,
            bt_bond_state_text(event->state).c_str());
  }

  // Dump pairing state
  if (is_pairing()) {
    dprintf(fd,
            "\nPairing state:%s device:%s[%s] auto_accepted:%s is_locally_initiated:%s io_cap:%s "
            "is_ssp:%s transport:%s is_le_nc:%s sdp_attempts:%d is_ctkd:%s pairing_type:%s "
            "gatt_over_le:%s sdp_over_classic:%s\n",
            bt_bond_state_text(pairing_cb.state).c_str(),
            pairing_cb.bd_addr.ToRedactedStringForLogging().c_str(),
            pairing_cb.static_bdaddr.ToRedactedStringForLogging().c_str(),
            pairing_cb.auto_accepted ? "true" : "false",
            pairing_cb.is_local_initiated ? "true" : "false",
            BtIoCapText(pairing_cb.io_cap).c_str(), pairing_cb.is_ssp ? "true" : "false",
            bt_transport_text(pairing_cb.transport).c_str(), pairing_cb.is_le_nc ? "true" : "false",
            pairing_cb.sdp_attempts, pairing_cb.is_ctkd ? "true" : "false",
            pairing_type_text(pairing_cb.pairing_type).c_str(),
            ServiceDiscoveryStateText(pairing_cb.gatt_over_le).c_str(),
            ServiceDiscoveryStateText(pairing_cb.sdp_over_classic).c_str());
  }
}

bool btif_get_device_type(const RawAddress& bda, int* p_device_type) {
  if (p_device_type == nullptr) {
    return false;
  }

  std::string addrstr = bda.ToString();
  const char* bd_addr_str = addrstr.c_str();

  if (!btif_config_get_int(bd_addr_str, BTIF_STORAGE_KEY_DEV_TYPE, p_device_type)) {
    return false;
  }
  tBT_DEVICE_TYPE device_type = static_cast<tBT_DEVICE_TYPE>(*p_device_type);
  log::debug("bd_addr:{} device_type:{}", bda, DeviceTypeText(device_type));

  return true;
}

bool btif_get_address_type(const RawAddress& bda, tBLE_ADDR_TYPE* p_addr_type) {
  if (p_addr_type == nullptr) {
    return false;
  }

  std::string addrstr = bda.ToString();
  const char* bd_addr_str = addrstr.c_str();

  int val = 0;
  if (!btif_config_get_int(bd_addr_str, BTIF_STORAGE_KEY_ADDR_TYPE, &val)) {
    return false;
  }
  *p_addr_type = static_cast<tBLE_ADDR_TYPE>(val);
  log::debug("bd_addr:{}[{}]", bda, AddressTypeText(*p_addr_type));
  return true;
}

void btif_check_device_in_inquiry_db(const RawAddress& address) {
  tBLE_ADDR_TYPE addr_type = BLE_ADDR_PUBLIC;
  int device_type = 0;

  if (btif_get_address_type(address, &addr_type) && btif_get_device_type(address, &device_type) &&
      device_type != BT_DEVICE_TYPE_BREDR) {
    BTA_DmAddBleDevice(address, addr_type, device_type);
  }
}

void btif_dm_clear_event_filter() { BTA_DmClearEventFilter(); }

void btif_dm_disconnect_all_acls() { BTA_DmDisconnectAllAcls(); }

void btif_dm_disconnect_acl(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  log::debug(" {}, transport {}", bd_addr, transport);

  if (transport == BT_TRANSPORT_LE || transport == BT_TRANSPORT_AUTO) {
    uint16_t acl_handle =
            get_btm_client_interface().peer.BTM_GetHCIConnHandle(bd_addr, BT_TRANSPORT_LE);

    log::debug("{}, le_acl_handle: {:#x}", bd_addr, acl_handle);
    if (acl_handle != HCI_INVALID_HANDLE) {
      acl_disconnect_from_handle(acl_handle, HCI_ERR_PEER_USER, "bt_btif_dm disconnect");
    }
  }

  if (transport == BT_TRANSPORT_BR_EDR || transport == BT_TRANSPORT_AUTO) {
    uint16_t acl_handle =
            get_btm_client_interface().peer.BTM_GetHCIConnHandle(bd_addr, BT_TRANSPORT_BR_EDR);

    log::debug("{}, bredr_acl_handle: {:#x}", bd_addr, acl_handle);
    if (acl_handle != HCI_INVALID_HANDLE) {
      acl_disconnect_from_handle(acl_handle, HCI_ERR_PEER_USER, "bt_btif_dm disconnect");
    }
  }
}

void btif_dm_allow_wake_by_hid(std::vector<RawAddress> classic_addrs,
                               std::vector<std::pair<RawAddress, uint8_t>> le_addrs) {
  BTA_DmAllowWakeByHid(std::move(classic_addrs), std::move(le_addrs));
}

void btif_dm_set_suspend_state(bool suspend) {
  // Autoplumbed
  BTA_DmSetSuspendState(suspend);
}

void btif_dm_start_tak_session(const RawAddress& bd_addr, const Tak& key) {
  BTA_DmBleStartTak(bd_addr, key);
}

void btif_dm_metadata_changed(const RawAddress& remote_bd_addr, int key,
                              std::vector<uint8_t> value) {
  static const int METADATA_LE_AUDIO = 26;
  /* If METADATA_LE_AUDIO is present, device is LE Audio capable */
  if (key == METADATA_LE_AUDIO) {
    log::info("Device is LE Audio Capable {}", remote_bd_addr);
    metadata_cb.le_audio_cache.insert_or_assign(remote_bd_addr, std::move(value));

    // TODO(b/334067583): Remove this DIS read when b/334067583 is fixed
    if (!btif_model_name_known(remote_bd_addr) &&
        get_btm_client_interface().peer.BTM_IsAclConnectionUp(remote_bd_addr, BT_TRANSPORT_LE)) {
      log::info("Read model name for le audio capable device");
      if (!DIS_ReadDISInfo(remote_bd_addr, read_dis_cback, DIS_ATTR_MODEL_NUM_BIT)) {
        log::warn("Read DIS failed");
      }
    }
  }
}

static void btif_dm_repair_success_cb(const RawAddress& bd_addr, tBT_TRANSPORT transport,
                                      PairingType pairing_type, uint8_t fail_reason,
                                      PairingInitiator pairing_initiator) {
  if (!com_android_bluetooth_flags_reset_bond_loss_status()) {
    if (!is_repairing(bd_addr)) {
      log::error("Autonomous repairing not supported or bond loss not detected");
      return;
    }
    log::info("Reset the bond lost status, re-pairing was successful.");
    btm_reset_bond_loss_state(bd_addr);
  }

  // BOND_BONDED -> BOND_NONE
  GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
          BT_STATUS_SUCCESS, bd_addr, transport, BT_BOND_STATE_NONE, pairing_type, fail_reason,
          pairing_initiator);

  // BOND_NONE -> BOND_BONDING
  GetInterfaceToProfiles()->events->invoke_bond_state_changed_cb(
          BT_STATUS_SUCCESS, bd_addr, transport, BT_BOND_STATE_BONDING, pairing_type, fail_reason,
          pairing_initiator);

  // BOND_BONDING -> BOND_BONDED, will be sent by the usual process in the caller itself.
}

namespace bluetooth {
namespace legacy {
namespace testing {

void bta_energy_info_cb(tBTM_BLE_TX_TIME_MS tx_time, tBTM_BLE_RX_TIME_MS rx_time,
                        tBTM_BLE_IDLE_TIME_MS idle_time, tBTM_BLE_ENERGY_USED energy_used,
                        tBTM_CONTRL_STATE ctrl_state, tBTA_STATUS status) {
  ::bta_energy_info_cb(tx_time, rx_time, idle_time, energy_used, ctrl_state, status);
}

void btif_on_name_read(const RawAddress& bd_addr, tHCI_ERROR_CODE hci_status,
                       const BD_NAME& bd_name, bool during_device_search) {
  ::btif_on_name_read(bd_addr, hci_status, bd_name, during_device_search);
}

void set_pairing_cb_gatt_over_le_scheduled() {
  pairing_cb.gatt_over_le = btif_dm_pairing_cb_t::ServiceDiscoveryState::SCHEDULED;
}

void clear_pairing_cb() { ::clear_pairing_cb(); }

}  // namespace testing
}  // namespace legacy
}  // namespace bluetooth
