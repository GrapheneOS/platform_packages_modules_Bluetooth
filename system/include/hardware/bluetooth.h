/*
 * Copyright (C) 2016 The Linux Foundation
 * Copyright (C) 2012 The Android Open Source Project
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

#ifndef ANDROID_INCLUDE_BLUETOOTH_H
#define ANDROID_INCLUDE_BLUETOOTH_H

#include <bluetooth/types/acl_link_spec.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/bt_octets.h>
#include <bluetooth/types/uuid.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <vector>

#include "avrcp/avrcp.h"

/**
 * The Bluetooth Hardware Module ID
 */

#define BT_HARDWARE_MODULE_ID "bluetooth"
#define BT_STACK_MODULE_ID "bluetooth"

/** Bluetooth profile interface IDs */
#define BT_BQR_ID "bqr"
#define BT_PROFILE_ADVANCED_AUDIO_ID "a2dp"
#define BT_PROFILE_ADVANCED_AUDIO_SINK_ID "a2dp_sink"
#define BT_PROFILE_AV_RC_CTRL_ID "avrcp_ctrl"
#define BT_PROFILE_LE_AUDIO_PERIPHERAL_ID "le_audio_peripheral"
#define BT_PROFILE_CSIS_CLIENT_ID "csis_client"
#define BT_PROFILE_GATT_ID "gatt"
#define BT_PROFILE_HANDSFREE_CLIENT_ID "handsfree_client"
#define BT_PROFILE_HANDSFREE_ID "handsfree"
#define BT_PROFILE_HAP_CLIENT_ID "has_client"
#define BT_PROFILE_HEARING_AID_ID "hearing_aid"
#define BT_PROFILE_HIDDEV_ID "hiddev"
#define BT_PROFILE_HIDHOST_ID "hidhost"
#define BT_PROFILE_LE_AUDIO_BROADCASTER_ID "le_audio_broadcaster"
#define BT_PROFILE_LE_AUDIO_ID "le_audio"
#define BT_PROFILE_MAP_CLIENT_ID "map_client"
#define BT_PROFILE_MCP_CLIENT_ID "mcp_client"
#define BT_PROFILE_PAN_ID "pan"
#define BT_PROFILE_SDP_CLIENT_ID "sdp"
#define BT_PROFILE_SOCKETS_ID "socket"
#define BT_PROFILE_VAP_SERVER_ID "vap_server"
#define BT_PROFILE_VCP_CONTROLLER_ID "volume_control"
#define BT_PROFILE_VCP_RENDERER_ID "vcp_renderer"

/** Bluetooth Device Name */
typedef struct {
  uint8_t name[249];
} __attribute__((packed)) bt_bdname_t;

/** Bluetooth Adapter Visibility Modes*/
typedef enum {
  BT_SCAN_MODE_NONE,
  BT_SCAN_MODE_CONNECTABLE,
  BT_SCAN_MODE_CONNECTABLE_DISCOVERABLE,
  BT_SCAN_MODE_CONNECTABLE_LIMITED_DISCOVERABLE
} bt_scan_mode_t;

/** Bluetooth Adapter State */
typedef enum { BT_STATE_OFF, BT_STATE_ON } bt_state_t;

/** Bluetooth Adapter Input Output Capabilities which determine pairing association model */
enum BtIoCap : uint8_t {
  DISPLAY_ONLY = 0,
  DISPLAY_YES_NO = 1,
  KEYBOARD_ONLY = 2,
  NO_INPUT_NO_OUTPUT = 3,
  KEYBOARD_DISPLAY = 4,  // Not applicable for BR/EDR
  IO_CAP_UNKNOWN = 0xFF,
};
constexpr BtIoCap kBtIoCapClassicMax = BtIoCap::NO_INPUT_NO_OUTPUT;
constexpr BtIoCap kBtIoCapLeMax = BtIoCap::KEYBOARD_DISPLAY;

inline std::string BtIoCapText(const BtIoCap& io_cap) {
  switch (io_cap) {
    case BtIoCap::DISPLAY_ONLY:
      return std::string("DisplayOnly");
    case BtIoCap::DISPLAY_YES_NO:
      return std::string("DisplayYesNo");
    case BtIoCap::KEYBOARD_ONLY:
      return std::string("KeyboardOnly");
    case BtIoCap::NO_INPUT_NO_OUTPUT:
      return std::string("NoInputNoOutput");
    case BtIoCap::KEYBOARD_DISPLAY:
      return std::string("KeyboardDisplay");
    default:
      return std::format("Unknown IO capability[{}]", static_cast<uint8_t>(io_cap));
  }
}

/** Bluetooth Error Status */
/** We need to build on this */

typedef enum {
  BT_STATUS_SUCCESS = 0,
  BT_STATUS_FAIL,
  BT_STATUS_NOT_READY,
  BT_STATUS_NOMEM,
  BT_STATUS_BUSY, /* retryable error */
  BT_STATUS_DONE, /* request already completed */
  BT_STATUS_UNSUPPORTED,
  BT_STATUS_PARM_INVALID,
  BT_STATUS_UNHANDLED,
  BT_STATUS_AUTH_FAILURE,
  BT_STATUS_RMT_DEV_DOWN,
  BT_STATUS_AUTH_REJECTED,
  BT_STATUS_JNI_ENVIRONMENT_ERROR,
  BT_STATUS_JNI_THREAD_ATTACH_ERROR,
  BT_STATUS_WAKELOCK_ERROR,
  BT_STATUS_TIMEOUT,
  BT_STATUS_DEVICE_NOT_FOUND,
  BT_STATUS_UNEXPECTED_STATE,
  BT_STATUS_SOCKET_ERROR
} bt_status_t;

typedef enum : uint8_t {
  BT_REASON_FOR_NO_UUIDS_EMPTY_UUID_LIST = 0x01,
  BT_REASON_FOR_NO_UUIDS_NO_UUID_TYPES_EXIST = 0x02,
} bt_reason_for_no_uuids;

inline std::string bt_status_text(const bt_status_t& status) {
  switch (status) {
    case BT_STATUS_SUCCESS:
      return std::string("success");
    case BT_STATUS_FAIL:
      return std::string("fail");
    case BT_STATUS_NOT_READY:
      return std::string("not_ready");
    case BT_STATUS_NOMEM:
      return std::string("no_memory");
    case BT_STATUS_BUSY:
      return std::string("busy");
    case BT_STATUS_DONE:
      return std::string("already_done");
    case BT_STATUS_UNSUPPORTED:
      return std::string("unsupported");
    case BT_STATUS_PARM_INVALID:
      return std::string("parameter_invalid");
    case BT_STATUS_UNHANDLED:
      return std::string("unhandled");
    case BT_STATUS_AUTH_FAILURE:
      return std::string("auth_failure");
    case BT_STATUS_RMT_DEV_DOWN:
      return std::string("remote_device_down");
    case BT_STATUS_AUTH_REJECTED:
      return std::string("auth_rejected");
    case BT_STATUS_JNI_ENVIRONMENT_ERROR:
      return std::string("jni_env_error");
    case BT_STATUS_JNI_THREAD_ATTACH_ERROR:
      return std::string("jni_thread_error");
    case BT_STATUS_WAKELOCK_ERROR:
      return std::string("wakelock_error");
    case BT_STATUS_TIMEOUT:
      return std::string("timeout_error");
    case BT_STATUS_DEVICE_NOT_FOUND:
      return std::string("device_not_found");
    case BT_STATUS_UNEXPECTED_STATE:
      return std::string("unexpected_state");
    case BT_STATUS_SOCKET_ERROR:
      return std::string("socket_error");
    default:
      return std::string("UNKNOWN");
  }
}

/** Bluetooth HCI Error Codes */
/** Corresponding to [Vol 2] Part D, "Error Codes" of Core_v5.1 specs */
typedef uint8_t bt_hci_error_code_t;

/** Bluetooth PinKey Code */
typedef struct {
  uint8_t pin[16];
} __attribute__((packed)) bt_pin_code_t;

typedef struct {
  uint8_t status;
  uint32_t ctrl_state;  /* stack reported state */
  uint64_t tx_time;     /* in ms */
  uint64_t rx_time;     /* in ms */
  uint64_t idle_time;   /* in ms */
  uint64_t energy_used; /* a product of mA, V and ms */
} __attribute__((packed)) bt_activity_energy_info;

typedef struct {
  int32_t app_uid;
  uint64_t tx_bytes;
  uint64_t rx_bytes;
} __attribute__((packed)) bt_uid_traffic_t;

/** Bluetooth Adapter Discovery state */
typedef enum { BT_DISCOVERY_STOPPED, BT_DISCOVERY_STARTED } bt_discovery_state_t;

/** Bluetooth ACL connection state */
typedef enum { BT_ACL_STATE_CONNECTED, BT_ACL_STATE_DISCONNECTED } bt_acl_state_t;

/** Bluetooth ACL connection direction */
typedef enum {
  BT_CONN_DIRECTION_UNKNOWN,
  BT_CONN_DIRECTION_OUTGOING,
  BT_CONN_DIRECTION_INCOMING
} bt_conn_direction_t;

constexpr uint16_t INVALID_ACL_HANDLE = 0xFFFF;

/** Bluetooth LE Appearance */
// The values are defined in the Bluetooth Assigned Numbers :
// https://www.bluetooth.com/specifications/assigned-numbers/.
using LeAppearance = uint16_t;
constexpr LeAppearance LE_APPEARANCE_UNKNOWN = 0x0000;

/** Bluetooth SDP service record */
typedef struct {
  bluetooth::Uuid uuid;
  uint16_t channel;
  char name[256];  // what's the maximum length
} bt_service_record_t;

/** Bluetooth Remote Version info */
typedef struct {
  int version;
  int sub_ver;
  int manufacturer;
} bt_remote_version_t;

typedef struct {
  uint16_t version_supported;
  uint8_t local_privacy_enabled;
  uint8_t max_adv_instance;
  uint8_t rpa_offload_supported;
  uint8_t max_irk_list_size;
  uint8_t max_adv_filter_supported;
  uint8_t activity_energy_info_supported;
  uint16_t scan_result_storage_size;
  uint16_t total_trackable_advertisers;
  bool extended_scan_support;
  bool debug_logging_supported;
  bool le_2m_phy_supported;
  bool le_coded_phy_supported;
  bool le_extended_advertising_supported;
  bool le_periodic_advertising_supported;
  uint16_t le_maximum_advertising_data_length;
  uint32_t dynamic_audio_buffer_supported;
  bool le_periodic_advertising_sync_transfer_sender_supported;
  bool le_connected_isochronous_stream_central_supported;
  bool le_isochronous_broadcast_supported;
  bool le_periodic_advertising_sync_transfer_recipient_supported;
  uint16_t adv_filter_extended_features_mask;
  bool le_channel_sounding_supported;
  bool le_high_data_rate_throughput_supported;
  bool le_connected_isochronous_stream_peripheral_supported;
  bool le_big_set_channel_map_classification_support;
} __attribute__((packed)) bt_local_le_features_t;

typedef struct {
  uint8_t number_of_supported_offloaded_le_coc_sockets;
  uint8_t number_of_supported_offloaded_rfcomm_sockets;
  uint8_t supported_offloaded_gatt_client_properties;
  uint8_t supported_offloaded_gatt_server_properties;
} bt_lpp_offload_features_t;

/** Bluetooth Vendor and Product ID info */
typedef struct {
  uint8_t vendor_id_src;
  uint16_t vendor_id;
  uint16_t product_id;
  uint16_t version;
} bt_vendor_product_info_t;

/* Stored the default/maximum/minimum buffer time for dynamic audio buffer.
 * For A2DP offload usage, the unit is millisecond.
 * For A2DP legacy usage, the unit is buffer queue size*/
typedef struct {
  uint16_t default_buffer_time;
  uint16_t maximum_buffer_time;
  uint16_t minimum_buffer_time;
} bt_dynamic_audio_buffer_type_t;

typedef struct {
  bt_dynamic_audio_buffer_type_t dab_item[32];
} bt_dynamic_audio_buffer_item_t;

/* Bluetooth Adapter and Remote Device property types */
typedef enum {
  /* Properties common to both adapter and remote device */
  /**
   * Description - Bluetooth Device Name
   * Access mode - Adapter name can be GET/SET. Remote device can be GET
   * Data type   - bt_bdname_t
   */
  BT_PROPERTY_BDNAME = 0x1,
  /**
   * Description - Bluetooth Device Address
   * Access mode - Only GET.
   * Data type   - RawAddress
   */
  BT_PROPERTY_BDADDR,
  /**
   * Description - Bluetooth Service 128-bit UUIDs
   * Access mode - Only GET.
   * Data type   - Array of bluetooth::Uuid (Array size inferred from property
   *               length).
   */
  BT_PROPERTY_UUIDS,
  /**
   * Description - Bluetooth Class of Device as found in Assigned Numbers
   * Access mode - Only GET.
   * Data type   - uint32_t.
   */
  BT_PROPERTY_CLASS_OF_DEVICE,
  /**
   * Description - Device Type - BREDR, BLE or DUAL Mode
   * Access mode - Only GET.
   * Data type   - bt_device_type_t
   */
  BT_PROPERTY_TYPE_OF_DEVICE,
  /**
   * Description - Bluetooth Service Record, UUIDs on BREDR transport
   * Access mode - Only GET.
   * Data type   - bt_service_record_t
   */
  BT_PROPERTY_SERVICE_RECORD,

  /* Properties unique to adapter */
  BT_PROPERTY_RESERVED_07,
  /**
   * Description - List of bonded devices
   * Access mode - Only GET.
   * Data type   - Array of RawAddress of the bonded remote devices
   *               (Array size inferred from property length).
   */
  BT_PROPERTY_ADAPTER_BONDED_DEVICES,
  /**
   * Description - Bluetooth Adapter Discoverable timeout (in seconds)
   * Access mode - GET and SET
   * Data type   - uint32_t
   */
  BT_PROPERTY_ADAPTER_DISCOVERABLE_TIMEOUT,

  /* Properties unique to remote device */
  /**
   * Description - User defined friendly name of the remote device
   * Access mode - GET and SET
   * Data type   - bt_bdname_t.
   */
  BT_PROPERTY_REMOTE_FRIENDLY_NAME,
  /**
   * Description - RSSI value of the inquired remote device
   * Access mode - Only GET.
   * Data type   - int8_t.
   */
  BT_PROPERTY_REMOTE_RSSI,
  /**
   * Description - Remote version info
   * Access mode - SET/GET.
   * Data type   - bt_remote_version_t.
   */

  BT_PROPERTY_REMOTE_VERSION_INFO,

  /**
   * Description - Local LE features
   * Access mode - GET.
   * Data type   - bt_local_le_features_t.
   */
  BT_PROPERTY_LOCAL_LE_FEATURES,

  BT_PROPERTY_RESERVED_0E,

  BT_PROPERTY_RESERVED_0F,

  BT_PROPERTY_DYNAMIC_AUDIO_BUFFER,

  /**
   * Description - True if Remote is a Member of a Coordinated Set.
   * Access mode - GET.
   * Data Type - bool.
   */
  BT_PROPERTY_REMOTE_IS_COORDINATED_SET_MEMBER,

  /**
   * Description - Appearance as specified in Assigned Numbers.
   * Access mode - GET.
   * Data Type - LeAppearance.
   */
  BT_PROPERTY_APPEARANCE,

  /**
   * Description - Peer devices' vendor and product ID.
   * Access mode - GET.
   * Data Type - bt_vendor_product_info_t.
   */
  BT_PROPERTY_VENDOR_PRODUCT_INFO,

  BT_PROPERTY_RESERVED_0x14,

  /**
   * Description - ASHA capability.
   * Access mode - GET.
   * Data Type - int16_t.
   */
  BT_PROPERTY_REMOTE_ASHA_CAPABILITY,

  /**
   * Description - ASHA truncated HiSyncID.
   * Access mode - GET.
   * Data Type - uint32_t.
   */
  BT_PROPERTY_REMOTE_ASHA_TRUNCATED_HISYNCID,

  /**
   * Description - Model name read from Device Information Service(DIS).
   * Access mode - GET and SET.
   * Data Type - char array.
   */
  BT_PROPERTY_REMOTE_MODEL_NUM,

  /**
   * Description - Address type of the remote device - PUBLIC or REMOTE
   * Access mode - GET.
   * Data Type - uint8_t.
   */
  BT_PROPERTY_REMOTE_ADDR_TYPE,

  BT_PROPERTY_RESERVED_0x19,

  /**
   * Description - Maximum observed session key for remote device
   * Access mode - GET and SET.
   * Data Type - uint8_t.
   */
  BT_PROPERTY_REMOTE_MAX_SESSION_KEY_SIZE,

  /**
   * Description - Low power processor offload features
   * Access mode - GET.
   * Data Type   - bt_lpp_offload_features_t.
   */
  BT_PROPERTY_LPP_OFFLOAD_FEATURES,

  /**
   * Description - Bluetooth Service 128-bit UUIDs on LE transport
   * Access mode - Only GET.
   * Data type   - Array of bluetooth::Uuid (Array size inferred from property
   *               length).
   */
  BT_PROPERTY_UUIDS_LE,

  /**
   * Description - Bluetooth discovery result type (i.e. inquiry result type)
   * Access mode - Only GET.
   * Data type   - uint8_t
   */
  BT_PROPERTY_DISCOVERY_RESULT_TYPE,

  /**
   * Description - Bluetooth Service 128-bit UUIDs in Extended inquiry result (EIR).
   * Access mode - Only GET.
   * Data type   - The data type should be inferred from the property length:
   *   - If the length is 1, bt_reason_for_no_uuids (uint8_t):
   *     - BT_REASON_FOR_NO_UUIDS_EMPTY_UUID_LIST: UUID type exists, but the UUID list is empty.
   *     - BT_REASON_FOR_NO_UUIDS_NO_UUID_TYPES_EXIST: No UUID type exists in EIR, or no EIR exists.
   *   - Otherwise, Array of bluetooth::Uuid (Array size inferred from property length).
   */
  BT_PROPERTY_UUIDS_FROM_EXTENDED_INQUIRY_RESPONSE,

  /**
   * Description - Bluetooth Service 128-bit UUIDs in LE Advertising data (AD)
   * Access mode - Only GET.
   * Data type   - The data type should be inferred from the property length:
   *   - If the length is 1, bt_reason_for_no_uuids (uint8_t):
   *     - BT_REASON_FOR_NO_UUIDS_EMPTY_UUID_LIST: UUID type exists, but the UUID list is empty.
   *     - BT_REASON_FOR_NO_UUIDS_NO_UUID_TYPES_EXIST: No UUID type exists in AD, or no AD exists.
   *   - Otherwise, Array of bluetooth::Uuid (Array size inferred from property length).
   */
  BT_PROPERTY_UUIDS_FROM_LE_ADVERTISING_DATA,

  BT_PROPERTY_RESERVED_0x20,

  /**
   * Description - Pairing type of the remote device on BREDR transport. This includes the pairing
   * algorithm and the variant.
   * Access mode - GET.
   * Data Type - PairingType.
   */
  BT_PROPERTY_BREDR_PAIRING_TYPE,

  /**
   * Description - Pairing type of the remote device on LE transport. This includes the pairing
   * algorithm and the variant.
   * Access mode - GET.
   * Data Type - PairingType.
   */
  BT_PROPERTY_LE_PAIRING_TYPE,

  BT_PROPERTY_REMOTE_DEVICE_TIMESTAMP = 0xFF,
} bt_property_type_t;

/** Bluetooth Adapter Property data structure */
typedef struct {
  bt_property_type_t type;
  size_t len;
  void* val;
} bt_property_t;

// OOB_ADDRESS_SIZE is 6 bytes address + 1 byte address type
#define OOB_ADDRESS_SIZE 7
#define OOB_C_SIZE 16
#define OOB_R_SIZE 16
#define OOB_NAME_MAX_SIZE 256
// Classic
#define OOB_DATA_LEN_SIZE 2
#define OOB_COD_SIZE 3
// LE
#define OOB_TK_SIZE 16
#define OOB_LE_FLAG_SIZE 1
#define OOB_LE_ROLE_SIZE 1

constexpr int OOB_LE_APPEARANCE_SIZE = sizeof(LeAppearance);

/** Represents the actual Out of Band data itself */
typedef struct bt_oob_data_s {
  // Both
  bool is_valid = false; /* Default to invalid data; force caller to verify */
  uint8_t address[OOB_ADDRESS_SIZE];
  uint8_t c[OOB_C_SIZE];                  /* Simple Pairing Hash C-192/256 (Classic or LE) */
  uint8_t r[OOB_R_SIZE];                  /* Simple Pairing Randomizer R-192/256 (Classic or LE) */
  uint8_t device_name[OOB_NAME_MAX_SIZE]; /* Name of the device */

  // Classic
  uint8_t oob_data_length[OOB_DATA_LEN_SIZE]; /* Classic only data Length. Value includes this
                                                 in length */
  uint8_t class_of_device[OOB_COD_SIZE];      /* Class of Device (Classic or LE) */

  // LE
  uint8_t le_device_role;                        /* Supported and preferred role of device */
  uint8_t sm_tk[OOB_TK_SIZE];                    /* Security Manager TK Value (LE Only) */
  uint8_t le_flags;                              /* LE Flags for discoverability and features */
  LeAppearance le_appearance;                    /* For the appearance of the device */
} bt_oob_data_t;

/** Bluetooth Device Type */
typedef enum {
  BT_DEVICE_DEVTYPE_BREDR = 0x1,
  BT_DEVICE_DEVTYPE_BLE,
  BT_DEVICE_DEVTYPE_DUAL
} bt_device_type_t;

/** Bluetooth Bond state */
typedef enum { BT_BOND_STATE_NONE, BT_BOND_STATE_BONDING, BT_BOND_STATE_BONDED } bt_bond_state_t;

static inline std::string bt_bond_state_text(const bt_bond_state_t& state) {
  switch (state) {
    CASE_RETURN_STRING(BT_BOND_STATE_NONE);
    CASE_RETURN_STRING(BT_BOND_STATE_BONDING);
    CASE_RETURN_STRING(BT_BOND_STATE_BONDED);
    default:
      RETURN_UNKNOWN_TYPE_STRING(bt_bond_state_t, state);
  }
}

/** Bluetooth Pairing Variant */
enum class PairingVariant : uint8_t {
  PASSKEY_CONFIRMATION,
  PASSKEY_ENTRY,
  CONSENT,
  PASSKEY_NOTIFICATION,
  PARTICIPATION,  // Incoming LE pairing request
  OOB,
};

static inline std::string pairing_variant_text(const PairingVariant& variant) {
  switch (variant) {
    CASE_RETURN_STRING(PairingVariant::PASSKEY_CONFIRMATION);
    CASE_RETURN_STRING(PairingVariant::PASSKEY_ENTRY);
    CASE_RETURN_STRING(PairingVariant::CONSENT);
    CASE_RETURN_STRING(PairingVariant::PASSKEY_NOTIFICATION);
    CASE_RETURN_STRING(PairingVariant::PARTICIPATION);
    CASE_RETURN_STRING(PairingVariant::OOB);
    default:
      RETURN_UNKNOWN_TYPE_STRING(PairingVariant, variant);
  }
}

// This is inline with BluetoothDevice.EncryptionAlgorithm.
enum class EncryptionAlgorithm : uint8_t {
  NONE, /* Indicates encryption information is not available */
  E0,
  AES,
  UNKNOWN, /* Indicates link was encrypted using unknown algorithm */
};

static inline std::string encryption_algorithm_text(
        const EncryptionAlgorithm& encryption_algorithm) {
  switch (encryption_algorithm) {
    CASE_RETURN_STRING(EncryptionAlgorithm::NONE);
    CASE_RETURN_STRING(EncryptionAlgorithm::E0);
    CASE_RETURN_STRING(EncryptionAlgorithm::AES);
    CASE_RETURN_STRING(EncryptionAlgorithm::UNKNOWN);
    default:
      RETURN_UNKNOWN_TYPE_STRING(EncryptionAlgorithm, encryption_algorithm);
  }
}

enum TakState : uint8_t {
  TAK_STATE_NONE = 0,
  TAK_STATE_ENCRYPTING = 1,
  TAK_STATE_WAITING = 2,
  TAK_STATE_ENCRYPTED = 3,
};

inline std::string tak_state_text(const TakState& state) {
  switch (state) {
    CASE_RETURN_STRING(TAK_STATE_NONE);
    CASE_RETURN_STRING(TAK_STATE_ENCRYPTING);
    CASE_RETURN_STRING(TAK_STATE_WAITING);
    CASE_RETURN_STRING(TAK_STATE_ENCRYPTED);
    default:
      return std::format("UNKNOWN[{}]", static_cast<uint8_t>(state));
  }
}

typedef struct {
  RawAddress bd_addr;
  uint8_t status; /* bt_hci_error_code_t */
  bool encr_enable;
  uint8_t key_size;
  tBT_TRANSPORT transport;
  EncryptionAlgorithm encryption_algo;
} bt_encryption_change_evt;

#define BT_MAX_NUM_UUIDS 32

enum class PairingAlgorithm : uint8_t {
  NONE, /* Indicates pairing information is not available */
  LE_LEGACY,
  BREDR_LEGACY,
  SSP, /* Secure Simple Pairing (only used for BR/EDR) */
  SC,  /* Secure Connections (for both BR/EDR and LE) */
};

static inline std::string pairing_algorithm_text(const PairingAlgorithm& pairing_algorithm) {
  switch (pairing_algorithm) {
    CASE_RETURN_STRING(PairingAlgorithm::NONE);
    CASE_RETURN_STRING(PairingAlgorithm::BREDR_LEGACY);
    CASE_RETURN_STRING(PairingAlgorithm::LE_LEGACY);
    CASE_RETURN_STRING(PairingAlgorithm::SC);
    CASE_RETURN_STRING(PairingAlgorithm::SSP);
    default:
      RETURN_UNKNOWN_TYPE_STRING(PairingAlgorithm, pairing_algorithm);
  }
}

enum LegacyPairingVariant : uint8_t {
  PIN,
  PIN_16,
};

static inline std::string legacy_pairing_variant_text(const LegacyPairingVariant& variant) {
  switch (variant) {
    CASE_RETURN_STRING(LegacyPairingVariant::PIN);
    CASE_RETURN_STRING(LegacyPairingVariant::PIN_16);
    default:
      RETURN_UNKNOWN_TYPE_STRING(BredrLegacyPairingVariant, variant);
  }
}

enum class PairingInitiator : uint8_t {
  APP,
  REMOTE_DEVICE,
  SERVICE_ACCESS_REQ,
  CTKD,
  REPAIRING,
};

struct PairingType {
  PairingAlgorithm algorithm;
  union {
    PairingVariant variant;
    LegacyPairingVariant legacy_variant;
  };
};

static inline std::string pairing_type_text(const PairingType& pairing_type) {
  return pairing_algorithm_text(pairing_type.algorithm) + "-" +
         (pairing_type.algorithm == PairingAlgorithm::BREDR_LEGACY
                  ? legacy_pairing_variant_text(pairing_type.legacy_variant)
                  : pairing_variant_text(pairing_type.variant));
}

constexpr PairingType kPairingTypeNone = {.algorithm = PairingAlgorithm::NONE,
                                          .legacy_variant = LegacyPairingVariant::PIN};

enum class BondLossReason : uint8_t {
  kUnknown = 0,           // Not used but required because reserved in API description
  kBredrAuthFailure,      // BREDR authentication failure
  kBredrIncomingPairing,  // BREDR incoming pairing
  kLeEncryptFailure,      // LE encryption failure
  kLeIncomingPairing,     // LE incoming pairing
};

inline std::string bond_loss_reason_text(const BondLossReason& reason) {
  switch (reason) {
    case BondLossReason::kBredrAuthFailure:
      return "BREDR authentication failure";
    case BondLossReason::kBredrIncomingPairing:
      return "BREDR incoming pairing";
    case BondLossReason::kLeEncryptFailure:
      return "LE encryption failure";
    case BondLossReason::kLeIncomingPairing:
      return "LE incoming pairing";
    default:
      return std::format("Unknown bond loss reason: {}", static_cast<uint8_t>(reason));
  }
}

/** Bluetooth Interface callbacks */

/** Bluetooth Enable/Disable Callback. */
typedef void (*adapter_state_changed_callback)(bt_state_t state);

/** GET/SET Adapter Properties callback */
/* TODO: For the GET/SET property APIs/callbacks, we may need a session
 * identifier to associate the call with the callback. This would be needed
 * whenever more than one simultaneous instance of the same adapter_type
 * is get/set.
 *
 * If this is going to be handled in the Java framework, then we do not need
 * to manage sessions here.
 */
typedef void (*adapter_properties_callback)(bt_status_t status, int num_properties,
                                            bt_property_t* properties);

/** GET/SET Remote Device Properties callback */
/** TODO: For remote device properties, do not see a need to get/set
 * multiple properties - num_properties shall be 1
 */
typedef void (*remote_device_properties_callback)(bt_status_t status, RawAddress bd_addr,
                                                  uint8_t address_type, int num_properties,
                                                  bt_property_t* properties);

/** New device discovered callback */
/** If EIR data is not present, then BD_NAME and RSSI shall be NULL and -1
 * respectively */
typedef void (*device_found_callback)(int num_properties, bt_property_t* properties);

/** Discovery state changed callback */
typedef void (*discovery_state_changed_callback)(bt_discovery_state_t state);

/** Bluetooth Legacy PinKey Request callback */
typedef void (*pin_request_callback)(RawAddress remote_bd_addr, bt_bdname_t* bd_name, uint32_t cod,
                                     bool min_16_digit, int pairing_algorithm);

/** Bluetooth SSP Request callback - Just Works & Numeric Comparison*/
/** pass_key - Shall be 0 for BT_SSP_PAIRING_VARIANT_CONSENT &
 *  BT_SSP_PAIRING_PASSKEY_ENTRY */
/* TODO: Passkey request callback shall not be needed for devices with display
 * capability. We still need support this in the stack for completeness */
typedef void (*ssp_request_callback)(RawAddress remote_bd_addr, int transport,
                                     PairingVariant pairing_variant, uint32_t pass_key,
                                     int pairing_algorithm);

/** Bluetooth Bond state changed callback */
/* Invoked in response to create_bond, cancel_bond or remove_bond */
typedef void (*bond_state_changed_callback)(bt_status_t status, RawAddress remote_bd_addr,
                                            tBT_TRANSPORT transport, bt_bond_state_t state,
                                            PairingType pairing_type, int fail_reason,
                                            PairingInitiator pairing_initiator);

/** Bluetooth Address consolidate callback */
/* Callback to inform upper layer that these two addresses come from same
 * bluetooth device (DUAL mode) */
typedef void (*address_consolidate_callback)(RawAddress main_bd_addr, RawAddress secondary_bd_addr);

/** Bluetooth LE Address association callback */
/* Callback for the upper layer to associate the LE-only device's RPA to the
 * identity address and identity address type */
typedef void (*le_address_associate_callback)(RawAddress main_bd_addr, RawAddress secondary_bd_addr,
                                              uint8_t identity_address_type);

/** Bluetooth ACL connection state changed callback */
typedef void (*acl_state_changed_callback)(bt_status_t status, AclLinkSpec& link_spec,
                                           bt_acl_state_t state, bt_hci_error_code_t hci_reason,
                                           bt_conn_direction_t direction, uint16_t acl_handle);

/** Bluetooth link quality report callback */
typedef void (*link_quality_report_callback)(uint64_t timestamp, int report_id, int rssi, int snr,
                                             int retransmission_count,
                                             int packets_not_receive_count,
                                             int negative_acknowledgement_count);

typedef void (*le_rand_callback)(uint64_t random);

typedef enum { ASSOCIATE_JVM, DISASSOCIATE_JVM } bt_cb_thread_evt;

/** Thread Associate/Disassociate JVM Callback */
/* Callback that is invoked by the callback thread to allow upper layer to
 * attach/detach to/from the JVM */
typedef void (*callback_thread_event)(bt_cb_thread_evt evt);

/** Bluetooth Test Mode Callback */
/* Receive any HCI event from controller. Must be in DUT Mode for this callback
 * to be received */
typedef void (*dut_mode_recv_callback)(uint16_t opcode, uint8_t* buf, uint8_t len);

/* LE Test mode callbacks
 * This callback shall be invoked whenever the le_tx_test, le_rx_test or
 * le_test_end is invoked The num_packets is valid only for le_test_end command
 */
typedef void (*le_test_mode_callback)(bt_status_t status, uint16_t num_packets);

/** Callback invoked when energy details are obtained */
/* Ctrl_state-Current controller state-Active-1,scan-2,or idle-3 state as
 * defined by HCI spec. If the ctrl_state value is 0, it means the API call
 * failed Time values-In milliseconds as returned by the controller Energy
 * used-Value as returned by the controller Status-Provides the status of the
 * read_energy_info API call uid_data provides an array of bt_uid_traffic_t,
 * where the array is terminated by an element with app_uid set to -1.
 */
typedef void (*energy_info_callback)(bt_activity_energy_info* energy_info,
                                     bt_uid_traffic_t* uid_data);

/** Callback invoked when OOB data is returned from the controller */
typedef void (*generate_local_oob_data_callback)(tBT_TRANSPORT transport, bt_oob_data_t oob_data);

typedef void (*bond_loss_callback)(const RawAddress bd_addr, uint8_t reason);

typedef void (*encryption_change_callback)(const bt_encryption_change_evt encryption_change);

typedef void (*tak_session_status_change_callback)(const RawAddress bd_addr, TakState state,
                                                   int reason);

/** TODO: Add callbacks for Link Up/Down and other generic
 *  notifications/callbacks */

/** Bluetooth DM callback structure. */
typedef struct {
  /** set to sizeof(bt_callbacks_t) */
  size_t size;
  adapter_properties_callback adapter_properties_cb;
  remote_device_properties_callback remote_device_properties_cb;
  device_found_callback device_found_cb;
  discovery_state_changed_callback discovery_state_changed_cb;
  pin_request_callback pin_request_cb;
  ssp_request_callback ssp_request_cb;
  bond_state_changed_callback bond_state_changed_cb;
  address_consolidate_callback address_consolidate_cb;
  le_address_associate_callback le_address_associate_cb;
  acl_state_changed_callback acl_state_changed_cb;
  callback_thread_event thread_evt_cb;
  dut_mode_recv_callback dut_mode_recv_cb;
  le_test_mode_callback le_test_mode_cb;
  energy_info_callback energy_info_cb;
  link_quality_report_callback link_quality_report_cb;
  generate_local_oob_data_callback generate_local_oob_data_cb;
  le_rand_callback le_rand_cb;
  bond_loss_callback bond_loss_cb;
  encryption_change_callback encryption_change_cb;
  tak_session_status_change_callback tak_session_status_change_cb;
} bt_callbacks_t;

typedef int (*acquire_wake_lock_callout)(const char* lock_name);
typedef int (*release_wake_lock_callout)(const char* lock_name);

/** The set of functions required by bluedroid to set wake alarms and
 * grab wake locks. This struct is passed into the stack through the
 * |set_os_callouts| function on |bt_interface_t|.
 */
typedef struct {
  /* set to sizeof(bt_os_callouts_t) */
  size_t size;

  acquire_wake_lock_callout acquire_wake_lock;
  release_wake_lock_callout release_wake_lock;
} bt_os_callouts_t;

/** NOTE: By default, no profiles are initialized at the time of init/enable.
 *  Whenever the application invokes the 'init' API of a profile, then one of
 *  the following shall occur:
 *
 *    1.) If Bluetooth is not enabled, then the Bluetooth core shall mark the
 *        profile as enabled. Subsequently, when the application invokes the
 *        Bluetooth 'enable', as part of the enable sequence the profile that
 * were marked shall be enabled by calling appropriate stack APIs. The
 *        'adapter_properties_cb' shall return the list of UUIDs of the
 *        enabled profiles.
 *
 *    2.) If Bluetooth is enabled, then the Bluetooth core shall invoke the
 * stack profile API to initialize the profile and trigger a
 *        'adapter_properties_cb' with the current list of UUIDs including the
 *        newly added profile's UUID.
 *
 *   The reverse shall occur whenever the profile 'cleanup' APIs are invoked
 */

/**
 * Opens the interface and provides the callback routines to the implementation of this interface.
 * The |start_restricted| flag inits the adapter in restricted mode. In restricted mode, bonds that
 * are created are marked as restricted in the config file. These devices are deleted upon leaving
 * restricted mode.
 * The |is_common_criteria_mode| flag inits the adapter in common criteria mode.
 * The |config_compare_result| flag show the config checksum check result if is in common criteria
 * mode.
 * The |is_atv| flag indicates whether the local device is an Android TV.
 * The |callouts| sets the OS callbacks functions that the stack needs for alarms and wake locks.
 */
void bluetooth_init(bt_callbacks_t* callbacks, bool guest_mode, bool is_common_criteria_mode,
                    int config_compare_result, bool is_atv, std::string hci_instance_name,
                    bt_os_callouts_t* callouts);

/** Enable Bluetooth. */
void bluetooth_enable(const std::string local_name);

/** Disable Bluetooth. */
void bluetooth_disable();

/** Closes the interface. */
void bluetooth_cleanup();

/** Represents the standard Bluetooth DM interface. */
typedef struct {
  /** set to sizeof(bt_interface_t) */
  size_t size;
#ifdef TARGET_FLOSS
  /** set index of the adapter to use */
  void (*set_adapter_index)(int adapter_index);
#endif

  /** Get Bluetooth Adapter property of 'type' */
  int (*get_adapter_property)(bt_property_type_t type);

  void (*set_scan_mode)(bt_scan_mode_t mode);

  /** Set Bluetooth Adapter property of 'type' */
  /* Based on the type, val shall be one of
   * RawAddress or bt_bdname_t etc
   */
  int (*set_adapter_property)(const bt_property_t* property);

  /** Get all Remote Device properties */
  int (*get_remote_device_properties)(RawAddress remote_addr);

  /** Get Remote Device property of 'type' */
  int (*get_remote_device_property)(RawAddress remote_addr, bt_property_type_t type);

  /** Set Remote Device property of 'type' */
  int (*set_remote_device_property)(RawAddress remote_addr, const bt_property_t* property);

  /** Start service discovery with transport to get remote services */
  int (*get_remote_services)(RawAddress remote_addr, int transport);

  /** Start Discovery */
  int (*start_discovery)(void);

  /** Cancel Discovery */
  int (*cancel_discovery)(void);

  /** Create Bluetooth Bonding */
  int (*create_bond)(RawAddress bd_addr, int transport);

  /** Create Bluetooth Bonding over le transport */
  int (*create_bond_le)(RawAddress bd_addr, uint8_t addr_type);

  /** Create Bluetooth Bond using out of band data */
  int (*create_bond_out_of_band)(RawAddress bd_addr, int transport, const bt_oob_data_t* p192_data,
                                 const bt_oob_data_t* p256_data);

  /** Remove Bond */
  int (*remove_bond)(RawAddress bd_addr);

  /** Cancel Bond */
  int (*cancel_bond)(RawAddress bd_addr);

  bool (*pairing_is_busy)();

#ifdef TARGET_FLOSS
  /**
   * Get the connection status for a given remote device.
   * return value of 0 means the device is not connected,
   * non-zero return status indicates an active connection.
   */
  int (*get_connection_state)(RawAddress bd_addr);
#endif

  /** BT Legacy PinKey Reply */
  /** If accept==FALSE, then pin_len and pin_code shall be 0x0 */
  int (*pin_reply)(RawAddress bd_addr, uint8_t accept, uint8_t pin_len, bt_pin_code_t* pin_code);

  /** BT SSP Reply - Just Works, Numeric Comparison and Passkey
   * passkey shall be zero for PairingVariant::PASSKEY_COMPARISON &
   * PairingVariant::CONSENT
   * For PairingVariant::PASSKEY_ENTRY, if accept==FALSE, then passkey
   * shall be zero */
  int (*ssp_reply)(RawAddress bd_addr, PairingVariant variant, uint8_t accept, uint32_t passkey);

  /** Get Bluetooth profile interface */
  const void* (*get_profile_interface)(const char* profile_id);

  /** BLE Test Mode APIs */
  /* opcode MUST be one of: LE_Receiver_Test, LE_Transmitter_Test, LE_Test_End
   */
  int (*le_test_mode)(uint16_t opcode, uint8_t* buf, uint8_t len);

  /** Read Energy info details - return value indicates BT_STATUS_SUCCESS or
   * BT_STATUS_NOT_READY Success indicates that the VSC command was sent to
   * controller
   */
  int (*read_energy_info)();

  /**
   * Native support for dumpsys function
   * Function is synchronous and |fd| is owned by caller.
   * |arguments| are arguments which may affect the output, encoded as
   * UTF-8 strings.
   */
  void (*dump)(int fd, const char** arguments);

  /**
   * Clear (reset) the dynamic portion of the device interoperability database.
   */
  void (*interop_database_clear)(void);

  /**
   * Add a new device interoperability workaround for a remote device whose
   * first |len| bytes of the its device address match |addr|.
   * NOTE: |feature| has to match an item defined in interop_feature_t
   * (interop.h).
   */
  void (*interop_database_add)(uint16_t feature, RawAddress addr, size_t len);

  /**
   * Get the AvrcpTarget Service interface to interact with the Avrcp Service
   */
  bluetooth::avrcp::ServiceInterface* (*get_avrcp_service)(void);

  /**
   * Obfuscate Bluetooth MAC address into a PII free ID string
   *
   * @param address Bluetooth MAC address to be obfuscated
   * @return a string of uint8_t that is unique to this MAC address
   */
  std::string (*obfuscate_address)(RawAddress address);

  /**
   * Get an incremental id for as primary key for Bluetooth metric and log
   *
   * @param address Bluetooth MAC address of Bluetooth device
   * @return int incremental Bluetooth id
   */
  int (*get_metric_id)(RawAddress address);

  /**
   * Set the dynamic audio buffer size to the Controller
   */
  int (*set_dynamic_audio_buffer_size)(int codec, int size);

  /**
   * Fetches the local Out of Band data.
   */
  int (*generate_local_oob_data)(tBT_TRANSPORT transport);

  /**
   * Allow or disallow audio low latency
   *
   * @param allowed true if allowing audio low latency
   * @param address Bluetooth MAC address of Bluetooth device
   * @return true if audio low latency is successfully allowed or disallowed
   */
  bool (*allow_low_latency_audio)(bool allowed, RawAddress address);

  /**
   * Set the event filter for the controller
   */
  int (*clear_event_filter)();

  /**
   * Call to disconnect all ACL connections
   */
  int (*disconnect_all_acls)();

  /**
   * Call to disconnect ACL connection to device
   */
  int (*disconnect_acl)(RawAddress bd_addr, int transport);

  /**
   *
   * Allow the device to be woken by HID devices
   *
   */
  int (*allow_wake_by_hid)();

  /**
   *
   * Set the suspend state. This information can be used to determine a few things,
   * e.g. the parameter used for scanning.
   *
   */
  int (*set_suspend_state)(bool suspend);

  /**
   *
   * Is wbs supported by the controller
   *
   */
  bool (*get_wbs_supported)();

  /**
   *
   * Is swb supported by the controller
   *
   */
  bool (*get_swb_supported)();

  /**
   *
   * Is the specified coding format supported by the adapter
   *
   */
  bool (*is_coding_format_supported)(uint8_t coding_format);

  /**
   * Data passed from BluetoothDevice.metadata_changed
   *
   * @param remote_bd_addr remote address
   * @param key Metadata key
   * @param value Metadata value
   */
  void (*metadata_changed)(RawAddress remote_bd_addr, int key, std::vector<uint8_t> value);

  /** interop match address */
  bool (*interop_match_addr)(const char* feature_name, RawAddress addr);

  /** interop match name */
  bool (*interop_match_name)(const char* feature_name, const char* name);

  /** interop match address or name */
  bool (*interop_match_addr_or_name)(const char* feature_name, RawAddress addr);

  /** add or remove address entry to interop database */
  void (*interop_database_add_remove_addr)(bool do_add, const char* feature_name, RawAddress addr,
                                           int length);

  /** add or remove name entry to interop database */
  void (*interop_database_add_remove_name)(bool do_add, const char* feature_name, const char* name);

  /** get remote Pbap PCE  version*/
  int (*get_remote_pbap_pce_version)(RawAddress bd_addr);

  /** check if pbap pse dynamic version upgrade is enable */
  bool (*pbap_pse_dynamic_version_upgrade_is_enabled)();

  /** Start the TAK session */
  int (*start_tak_session)(RawAddress bd_addr, Tak tak);
} bt_interface_t;

#define BLUETOOTH_INTERFACE_STRING "bluetoothInterface"

#if __has_include(<bluetooth/log.h>)
#include <bluetooth/log.h>

namespace std {
template <>
struct formatter<bt_status_t> : enum_formatter<bt_status_t> {};
template <>
struct formatter<bt_scan_mode_t> : enum_formatter<bt_scan_mode_t> {};
template <>
struct formatter<bt_bond_state_t> : string_formatter<bt_bond_state_t, &bt_bond_state_text> {};
template <>
struct formatter<bt_property_type_t> : enum_formatter<bt_property_type_t> {};
template <>
struct formatter<PairingVariant> : string_formatter<PairingVariant, &pairing_variant_text> {};
template <>
struct formatter<BtIoCap> : formatter<std::string> {
  template <class Context>
  typename Context::iterator format(const BtIoCap& io_cap, Context& ctx) const {
    return std::formatter<std::string>::format(BtIoCapText(io_cap), ctx);
  }
};
template <>
struct formatter<EncryptionAlgorithm>
    : string_formatter<EncryptionAlgorithm, &encryption_algorithm_text> {};
template <>
struct formatter<PairingAlgorithm> : string_formatter<PairingAlgorithm, &pairing_algorithm_text> {};
template <>
struct formatter<LegacyPairingVariant>
    : string_formatter<LegacyPairingVariant, &legacy_pairing_variant_text> {};
template <>
struct formatter<PairingType> : string_formatter<PairingType, &pairing_type_text> {};
template <>
struct formatter<BondLossReason> : string_formatter<BondLossReason, &bond_loss_reason_text> {};
template <>
struct formatter<TakState> : string_formatter<TakState, &tak_state_text> {};
}  // namespace std

#endif  // __has_include(<bluetooth/log.h>)

#endif /* ANDROID_INCLUDE_BLUETOOTH_H */
