/******************************************************************************
 *
 *  Copyright 2000-2012 Broadcom Corporation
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

/*****************************************************************************
 *
 *  Name:          btm_acl.cc
 *
 *  Description:   This file contains functions that handle ACL connections.
 *                 This includes operations such as active and sniff modes,
 *                 supported packet types.
 *
 *                 This module contains both internal and external (API)
 *                 functions. External (API) functions are distinguishable
 *                 by their names beginning with uppercase BTM.
 *
 *
 *****************************************************************************/

#define LOG_TAG "btm_acl"

#include <bluetooth/log.h>
#include <bluetooth/metrics/os_metrics.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/ble_address_with_type.h>
#include <bluetooth/types/hci_role.h>
#include <com_android_bluetooth_flags.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "bta/gatt/bta_gattc_int.h"
#include "bta/include/bta_dm_acl.h"
#include "bta/sys/bta_sys.h"
#include "device/include/device_iot_config.h"
#include "device/include/interop.h"
#include "hci/controller.h"
#include "hci/hci_packets.h"
#include "include/l2cap_hci_link_interface.h"
#include "internal_include/bt_target.h"
#include "main/shim/acl_api.h"
#include "main/shim/dumpsys.h"
#include "main/shim/entry.h"
#include "main/shim/helpers.h"
#include "os/parameter_provider.h"
#include "osi/include/allocator.h"
#include "stack/acl/acl.h"
#include "stack/acl/peer_packet_types.h"
#include "stack/btm/btm_ble_int.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_device_record.h"
#include "stack/btm/btm_int_types.h"
#include "stack/btm/btm_sco.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_sec_utils.h"
#include "stack/btm/internal/btm_api.h"
#include "stack/include/acl_api.h"
#include "stack/include/acl_api_types.h"
#include "stack/include/acl_hci_link_interface.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_iot_config.h"
#include "stack/include/btm_iso_api.h"
#include "stack/include/btm_status.h"
#include "stack/include/hci_error_code.h"
#include "stack/include/hcimsgs.h"
#include "stack/include/inq_hci_link_interface.h"
#include "stack/include/l2cap_acl_interface.h"
#include "stack/include/l2cdefs.h"
#include "stack/include/main_thread.h"
#include "stack/l2cap/l2c_int.h"

#ifndef PROPERTY_AUTO_FLUSH_TIMEOUT
#define PROPERTY_AUTO_FLUSH_TIMEOUT "bluetooth.core.classic.auto_flush_timeout"
#endif

using namespace bluetooth;
using bluetooth::legacy::hci::GetInterface;

struct StackAclBtmAcl {
  BtmLink* acl_allocate_connection();
  BtmLink* acl_get_connection_from_handle(uint16_t handle);
  BtmLink* btm_bda_to_acl(const RawAddress& bda, tBT_TRANSPORT transport);
  bool change_connection_packet_types(BtmLink& link, const uint16_t new_packet_type_bitmask);
  void btm_establish_continue(BtmLink* link, bool locally_initiated = false);
  void btm_set_default_link_policy();
  void btm_acl_role_changed(tHCI_STATUS hci_status, const RawAddress& bd_addr, tHCI_ROLE new_role);
  void hci_start_role_switch(BtmLink& link);
  void set_default_packet_types_supported(uint16_t packet_types_supported) {
    btm_cb.acl_cb_.btm_acl_pkt_types_supported = packet_types_supported;
  }
  void btm_acl_consolidate(const RawAddress& identity_addr, const RawAddress& rpa);
};

struct RoleChangeView {
  tHCI_ROLE new_role = HCI_ROLE_UNKNOWN;
  RawAddress bd_addr;
};

namespace {
StackAclBtmAcl internal_;
}  // namespace

typedef struct {
  uint16_t handle;
  uint16_t hci_len;
} __attribute__((packed)) acl_header_t;

constexpr uint8_t BTM_MAX_SW_ROLE_FAILED_ATTEMPTS = 3;

/* Define masks for supported and exception 2.0 ACL packet types
 */
constexpr uint16_t BTM_ACL_SUPPORTED_PKTS_MASK =
        (HCI_PKT_TYPES_MASK_DM1 | HCI_PKT_TYPES_MASK_DH1 | HCI_PKT_TYPES_MASK_DM3 |
         HCI_PKT_TYPES_MASK_DH3 | HCI_PKT_TYPES_MASK_DM5 | HCI_PKT_TYPES_MASK_DH5);

constexpr uint16_t BTM_ACL_EXCEPTION_PKTS_MASK =
        (HCI_PKT_TYPES_MASK_NO_2_DH1 | HCI_PKT_TYPES_MASK_NO_3_DH1 | HCI_PKT_TYPES_MASK_NO_2_DH3 |
         HCI_PKT_TYPES_MASK_NO_3_DH3 | HCI_PKT_TYPES_MASK_NO_2_DH5 | HCI_PKT_TYPES_MASK_NO_3_DH5);

static bool IsEprAvailable(const BtmLink& link) {
  if (!link.peer_lmp_feature_valid[0]) {
    log::warn("Checking incomplete feature page read");
    return false;
  }
  return HCI_ATOMIC_ENCRYPT_SUPPORTED(link.peer_lmp_feature_pages[0]) &&
         bluetooth::shim::GetController()->SupportsEncryptionPause();
}

static void acl_write_automatic_flush_timeout(const RawAddress& bd_addr,
                                              uint16_t flush_timeout_in_ticks);
static void btm_process_remote_ext_features(BtmLink* link, uint8_t max_page_number);
static void btm_read_rssi_timeout(void* data);
static void btm_set_link_policy(BtmLink* link, const LinkPolicy& link_policy);
static void btm_apply_link_policy(BtmLink* link);
static void sanitize_link_policy(LinkPolicy& link_policy);

namespace {
void NotifyAclLinkUp(BtmLink& link, bool locally_initiated) {
  if (link.link_up_issued) {
    log::info("Already notified BTA layer that the link is up");
    return;
  }
  link.link_up_issued = true;
  BTA_dm_acl_up(link.link_spec, link.hci_handle, locally_initiated);
}

void NotifyAclLinkDown(BtmLink& link) {
  /* Only notify if link up has had a chance to be issued */
  if (link.link_up_issued) {
    link.link_up_issued = false;
    BTA_dm_acl_down(link.link_spec);
  }
}

void NotifyAclRoleSwitchComplete(const RawAddress& bda, tHCI_ROLE new_role,
                                 tHCI_STATUS hci_status) {
  BTA_dm_report_role_change(bda, new_role, hci_status);
}

void NotifyAclFeaturesReadComplete(BtmLink& link, uint8_t max_page_number) {
  btm_process_remote_ext_features(&link, max_page_number);
  btm_set_link_policy(&link, kLinkPolicyDefault);
  int32_t flush_timeout = bluetooth::os::GetSystemPropertyUint32(PROPERTY_AUTO_FLUSH_TIMEOUT, 0);
  if (bluetooth::shim::GetController()->SupportsNonFlushablePb() && flush_timeout != 0) {
    acl_write_automatic_flush_timeout(link.link_spec.addrt.bda,
                                      static_cast<uint16_t>(flush_timeout));
  }
  BTA_dm_notify_remote_features_complete(link.link_spec.addrt.bda);
}

}  // namespace

static void disconnect_acl(BtmLink& link, tHCI_STATUS reason, std::string comment) {
  log::info("Disconnecting peer:{} reason:{} comment:{}", link.link_spec,
            hci_error_code_text(reason), comment);
  link.disconnect_reason = reason;

  return bluetooth::shim::ACL_Disconnect(link.hci_handle, link.is_transport_br_edr(), reason,
                                         std::move(comment));
}

void StackAclBtmAcl::hci_start_role_switch(BtmLink& link) {
  GetInterface().StartRoleSwitch(link.link_spec.addrt.bda, static_cast<uint8_t>(link.target_role_));
  link.switch_role_state_ = BtmAclSwitchKeyState::kInProgress;
  link.rs_disc_pending = BTM_SEC_RS_PENDING;
}

/* 3 seconds timeout waiting for responses */
#define BTM_DEV_REPLY_TIMEOUT_MS (3 * 1000)

void BTM_acl_after_controller_started() {
  internal_.btm_set_default_link_policy();

  /* Create ACL supported packet types mask */
  uint16_t btm_acl_pkt_types_supported = (HCI_PKT_TYPES_MASK_DH1 + HCI_PKT_TYPES_MASK_DM1);

  if (bluetooth::shim::GetController()->Supports3SlotPackets()) {
    btm_acl_pkt_types_supported |= (HCI_PKT_TYPES_MASK_DH3 + HCI_PKT_TYPES_MASK_DM3);
  }

  if (bluetooth::shim::GetController()->Supports5SlotPackets()) {
    btm_acl_pkt_types_supported |= (HCI_PKT_TYPES_MASK_DH5 + HCI_PKT_TYPES_MASK_DM5);
  }

  /* Add in EDR related ACL types */
  if (!bluetooth::shim::GetController()->SupportsClassic2mPhy()) {
    btm_acl_pkt_types_supported |= (HCI_PKT_TYPES_MASK_NO_2_DH1 + HCI_PKT_TYPES_MASK_NO_2_DH3 +
                                    HCI_PKT_TYPES_MASK_NO_2_DH5);
  }

  if (!bluetooth::shim::GetController()->SupportsClassic3mPhy()) {
    btm_acl_pkt_types_supported |= (HCI_PKT_TYPES_MASK_NO_3_DH1 + HCI_PKT_TYPES_MASK_NO_3_DH3 +
                                    HCI_PKT_TYPES_MASK_NO_3_DH5);
  }

  /* Check to see if 3 and 5 slot packets are available */
  if (bluetooth::shim::GetController()->SupportsClassic2mPhy() ||
      bluetooth::shim::GetController()->SupportsClassic3mPhy()) {
    if (!bluetooth::shim::GetController()->Supports3SlotEdrPackets()) {
      btm_acl_pkt_types_supported |= (HCI_PKT_TYPES_MASK_NO_2_DH3 + HCI_PKT_TYPES_MASK_NO_3_DH3);
    }

    if (!bluetooth::shim::GetController()->Supports5SlotEdrPackets()) {
      btm_acl_pkt_types_supported |= (HCI_PKT_TYPES_MASK_NO_2_DH5 + HCI_PKT_TYPES_MASK_NO_3_DH5);
    }
  }
  internal_.set_default_packet_types_supported(btm_acl_pkt_types_supported);
}

/*******************************************************************************
 *
 * Function        btm_bda_to_acl
 *
 * Description     This function returns the FIRST acl_db entry for the passed
 *                 BDA.
 *
 * Parameters      bda : BD address of the remote device
 *                 transport : Physical transport used for ACL connection
 *                 (BR/EDR or LE)
 *
 * Returns         Returns pointer to the ACL DB for the requested BDA if found.
 *                 nullptr if not found.
 *
 ******************************************************************************/
BtmLink* StackAclBtmAcl::btm_bda_to_acl(const RawAddress& bda, tBT_TRANSPORT transport) {
  BtmLink* link = &btm_cb.acl_cb_.links[0];
  for (uint8_t index = 0; index < MAX_L2CAP_LINKS; index++, link++) {
    if (link->in_use && link->link_spec.addrt.bda == bda &&
        link->link_spec.transport == transport) {
      return link;
    }
  }
  return nullptr;
}

void StackAclBtmAcl::btm_acl_consolidate(const RawAddress& identity_addr, const RawAddress& rpa) {
  BtmLink* link = &btm_cb.acl_cb_.links[0];
  tBLE_BD_ADDR addrt = {.type = BLE_ADDR_RANDOM, .bda = rpa};

  for (uint8_t index = 0; index < MAX_L2CAP_LINKS; index++, link++) {
    if (!link->in_use) {
      continue;
    }

    if (link->link_spec.addrt == addrt) {
      log::info("consolidate {} -> {}", addrt, identity_addr);
      link->link_spec.addrt = {.type = BLE_ADDR_PUBLIC, .bda = identity_addr};
      return;
    }
  }
}

void btm_acl_consolidate(const RawAddress& identity_addr, const RawAddress& rpa) {
  return internal_.btm_acl_consolidate(identity_addr, rpa);
}

/*******************************************************************************
 *
 * Function         btm_handle_to_acl_index
 *
 * Description      This function returns the FIRST links entry for the passed
 *                  hci_handle.
 *
 * Returns          index to the links or MAX_L2CAP_LINKS.
 *
 ******************************************************************************/
uint8_t btm_handle_to_acl_index(uint16_t hci_handle) {
  BtmLink* link = &btm_cb.acl_cb_.links[0];
  uint8_t xx;
  for (xx = 0; xx < MAX_L2CAP_LINKS; xx++, link++) {
    if ((link->in_use) && (link->hci_handle == hci_handle)) {
      break;
    }
  }

  /* If here, no BD Addr found */
  return xx;
}

BtmLink* StackAclBtmAcl::acl_get_connection_from_handle(uint16_t hci_handle) {
  uint8_t index = btm_handle_to_acl_index(hci_handle);
  if (index >= MAX_L2CAP_LINKS) {
    return nullptr;
  }
  return &btm_cb.acl_cb_.links[index];
}

static BtmLink* acl_get_connection_from_handle(uint16_t handle) {
  return internal_.acl_get_connection_from_handle(handle);
}

void btm_acl_process_sca_cmpl_pkt(uint8_t len, uint8_t* data) {
  uint16_t handle;
  uint8_t sca;
  uint8_t status;

  if (len < 4) {
    log::warn("Malformatted packet, not containing enough data");
    return;
  }

  STREAM_TO_UINT8(status, data);

  if (status != HCI_SUCCESS) {
    log::warn("Peer SCA Command complete failed:{}",
              hci_error_code_text(static_cast<tHCI_STATUS>(status)));
    return;
  }

  STREAM_TO_UINT16(handle, data);
  STREAM_TO_UINT8(sca, data);

  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->sca = sca;
}

BtmLink* StackAclBtmAcl::acl_allocate_connection() {
  BtmLink* link = &btm_cb.acl_cb_.links[0];
  for (uint8_t xx = 0; xx < MAX_L2CAP_LINKS; xx++, link++) {
    if (!link->in_use) {
      return link;
    }
  }
  return nullptr;
}

// locally_initiated must be specified only for BR/EDR
void btm_acl_created(const AclLinkSpec& link_spec, uint16_t hci_handle, tHCI_ROLE link_role,
                     bool locally_initiated) {
  BtmLink* link = internal_.btm_bda_to_acl(link_spec.addrt.bda, link_spec.transport);
  if (link) {
    link->hci_handle = hci_handle;
    link->link_role = link_role;
    link->link_spec = link_spec;
    link->peer_le_features = std::nullopt;
    if (link_spec.transport == BT_TRANSPORT_BR_EDR) {
      btm_set_link_policy(link, kLinkPolicyDefault);
    }
    log::warn(
            "Unable to create duplicate acl when one already exists handle:{} role:{} link_spec:{}",
            hci_handle, RoleText(link_role), link_spec);
    return;
  }

  link = internal_.acl_allocate_connection();
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }

  link->in_use = true;
  link->hci_handle = hci_handle;
  link->link_role = link_role;
  link->link_up_issued = false;
  link->link_spec = link_spec;
  link->link_policy = kLinkPolicyDefault;
  link->peer_le_features = std::nullopt;
  link->sca = 0xFF;
  link->switch_role_failed_attempts = 0;
  link->switch_role_state_ = BtmAclSwitchKeyState::kIdle;

  log::info("Created new ACL connection peer:{} role:{} handle:0x{:04x}", link_spec,
            RoleText(link->link_role), hci_handle);

  if (link->is_transport_br_edr()) {
    BTM_PM_OnConnected(hci_handle, link_spec.addrt.bda);
    btm_set_link_policy(link, kLinkPolicyDefault);
  }

  // save remote properties to iot conf file
  btm_iot_save_remote_properties(link);

  /* if BR/EDR do something more */
  if (link_spec.transport == BT_TRANSPORT_BR_EDR) {
    btsnd_hcic_read_rmt_clk_offset(hci_handle);
  }

  if (link_spec.transport == BT_TRANSPORT_LE) {
    btm_ble_get_acl_remote_addr(hci_handle, link->active_addrt.bda, &link->active_addrt.type);

    if (bluetooth::shim::GetController()->SupportsBlePeripheralInitiatedFeaturesExchange() ||
        link_role == HCI_ROLE_CENTRAL) {
      btsnd_hcic_ble_read_remote_feat(link->hci_handle);
    } else {
      internal_.btm_establish_continue(link, locally_initiated);
    }
  }
}

void btm_acl_create_failed(const AclLinkSpec& link_spec, tHCI_STATUS hci_status,
                           bool locally_initiated) {
  BTA_dm_acl_up_failed(link_spec, hci_status, locally_initiated);
}

/*******************************************************************************
 *
 * Function         btm_acl_removed
 *
 * Description      This function is called by L2CAP when an ACL connection
 *                  is removed. Since only L2CAP creates ACL links, we use
 *                  the L2CAP link index as our index into the control blocks.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_acl_removed(uint16_t handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->in_use = false;
  // Satisfy and clear the pending encryption queue for this ACL handle.
  if (com_android_bluetooth_flags_encrypt_post_pairing()) {
    btm_sec_process_pending_enc_reqs(link->active_addrt.bda, link->is_transport_br_edr()
                                                                     ? BT_TRANSPORT_BR_EDR
                                                                     : BT_TRANSPORT_LE);
  }
  NotifyAclLinkDown(*link);
  if (link->is_transport_br_edr()) {
    BTM_PM_OnDisconnected(handle);
  }
  link->Reset();
}

/*******************************************************************************
 *
 * Function         btm_acl_device_down
 *
 * Description      This function is called when the local device is deemed
 *                  to be down. It notifies L2CAP of the failure.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_acl_device_down(void) {
  BtmLink* link = &btm_cb.acl_cb_.links[0];
  uint16_t xx;
  for (xx = 0; xx < MAX_L2CAP_LINKS; xx++, link++) {
    if (link->in_use) {
      l2c_link_hci_disc_comp(link->hci_handle, HCI_ERR_HW_FAILURE);
    }
  }
  BTM_db_reset();
}

tBTM_STATUS BTM_GetRole(const RawAddress& remote_bd_addr, tBT_TRANSPORT transport,
                        tHCI_ROLE* p_role) {
  if (p_role == nullptr) {
    return tBTM_STATUS::BTM_ILLEGAL_VALUE;
  }
  *p_role = HCI_ROLE_UNKNOWN;

  BtmLink* link = internal_.btm_bda_to_acl(remote_bd_addr, transport);
  if (!link) {
    log::warn("Unable to find active acl. bd_addr: {}, transport: {}", remote_bd_addr,
              bt_transport_text(transport));
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  }
  *p_role = link->link_role;

  log::verbose("{} transport: {}, role: {}", remote_bd_addr, bt_transport_text(transport),
               hci_role_text(*p_role));

  return tBTM_STATUS::BTM_SUCCESS;
}

/*******************************************************************************
 *
 * Function         BTM_SwitchRole
 *
 * Description      This function is called to switch role between central and
 *                  peripheral.  If role is already set it will do nothing.
 *
 * Returns          tBTM_STATUS::BTM_SUCCESS if already in specified role.
 *                  tBTM_STATUS::BTM_CMD_STARTED if command issued to controller.
 *                  tBTM_STATUS::BTM_NO_RESOURCES if couldn't allocate memory to issue
 *                                   command
 *                  tBTM_STATUS::BTM_UNKNOWN_ADDR if no active link with bd addr specified
 *                  tBTM_STATUS::BTM_MODE_UNSUPPORTED if local device does not support role
 *                                       switching
 *                  tBTM_STATUS::BTM_BUSY if the previous command is not completed
 *
 ******************************************************************************/
tBTM_STATUS BTM_SwitchRole(const RawAddress& remote_bd_addr, tHCI_ROLE new_role) {
  if (!bluetooth::shim::GetController()->SupportsRoleSwitch()) {
    log::info("Local controller does not support role switching");
    return tBTM_STATUS::BTM_MODE_UNSUPPORTED;
  }

  BtmLink* link = internal_.btm_bda_to_acl(remote_bd_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  }

  if (link->link_role == new_role) {
    log::info("Requested role is already in effect");
    return tBTM_STATUS::BTM_SUCCESS;
  }

  if (interop_match_addr(INTEROP_DISABLE_ROLE_SWITCH, remote_bd_addr)) {
    log::info("Remote device is on list preventing role switch");
    return tBTM_STATUS::BTM_DEV_RESTRICT_LISTED;
  }

  if (get_btm_client_interface().sco.BTM_IsScoActiveByBdaddr(remote_bd_addr)) {
    log::info("An active SCO to device prevents role switch at this time");
    return tBTM_STATUS::BTM_NO_RESOURCES;
  }

  if (link->switch_role_state_ != BtmAclSwitchKeyState::kIdle) {
    log::info("Role switch is already progress");
    return tBTM_STATUS::BTM_BUSY;
  }

  if (interop_match_addr(INTEROP_DYNAMIC_ROLE_SWITCH, remote_bd_addr)) {
    log::info("Device restrict listed under INTEROP_DYNAMIC_ROLE_SWITCH");
    return tBTM_STATUS::BTM_DEV_RESTRICT_LISTED;
  }

  link->target_role_ = new_role;

  tBTM_PM_MODE pwr_mode;
  if (!BTM_ReadPowerMode(link->link_spec.addrt.bda, &pwr_mode)) {
    log::warn("Unable to find device to read current power mode prior to role switch");
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  };

  if (pwr_mode == BTM_PM_MD_SNIFF) {
    if (!BTM_SetLinkPolicyActiveMode(link->link_spec.addrt.bda)) {
      log::warn("Unable to set link policy active before attempting switch");
      return tBTM_STATUS::BTM_WRONG_MODE;
    }
    link->switch_role_state_ = BtmAclSwitchKeyState::kModeChange;
  } else {
    /* some devices do not support switch while encryption is on */
    if (link->is_encrypted && !IsEprAvailable(*link)) {
      /* bypass turning off encryption if change link key is already doing it */
      if (link->encrypt_state_ != BtmAclEncryptState::kEncryptOff) {
        btsnd_hcic_set_conn_encrypt(link->hci_handle, false);
        link->encrypt_state_ = BtmAclEncryptState::kEncryptOff;
      }
      link->switch_role_state_ = BtmAclSwitchKeyState::kEncryptionOff;
    } else {
      internal_.hci_start_role_switch(*link);
    }
  }

  return tBTM_STATUS::BTM_CMD_STARTED;
}

/*******************************************************************************
 *
 * Function         btm_acl_encrypt_change
 *
 * Description      This function is when encryption of the connection is
 *                  completed by the LM.  Checks to see if a role switch or
 *                  change of link key was active and initiates or continues
 *                  process if needed.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_acl_encrypt_change(uint16_t handle, uint8_t /* status */, uint8_t encr_enable) {
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }

  /* Common Criteria mode only: if we are trying to drop encryption on an
   * encrypted connection, drop the connection */
  if (bluetooth::os::ParameterProvider::IsCommonCriteriaMode()) {
    if (link->is_encrypted && !encr_enable) {
      log::error("attempting to decrypt encrypted connection, disconnecting. handle: 0x{:x}",
                 handle);

      acl_disconnect_from_handle(handle, HCI_ERR_HOST_REJECT_SECURITY,
                                 "stack::btu::btu_hcif::read_drop_encryption "
                                 "Connection Already Encrypted");
      return;
    }
  }

  link->is_encrypted = encr_enable;

  /* Process Role Switch if active */
  if (link->switch_role_state_ == BtmAclSwitchKeyState::kEncryptionOff) {
    /* if encryption turn off failed we still will try to switch role */
    if (encr_enable) {
      link->encrypt_state_ = BtmAclEncryptState::kIdle;
      link->switch_role_state_ = BtmAclSwitchKeyState::kIdle;
    } else {
      link->encrypt_state_ = BtmAclEncryptState::kTemporaryOff;
      link->switch_role_state_ = BtmAclSwitchKeyState::kSwitching;
    }
    internal_.hci_start_role_switch(*link);
  } else if (link->switch_role_state_ == BtmAclSwitchKeyState::kEncryptionOn) {
    /* Finished enabling Encryption after role switch */
    link->switch_role_state_ = BtmAclSwitchKeyState::kIdle;
    link->encrypt_state_ = BtmAclEncryptState::kIdle;
    /* Release any SCO requests that arrived during re-encryption */
    btm_sco_chk_pend_rolechange(link->hci_handle);
    NotifyAclRoleSwitchComplete(btm_cb.acl_cb_.switch_role_ref_data.remote_bd_addr,
                                btm_cb.acl_cb_.switch_role_ref_data.role,
                                btm_cb.acl_cb_.switch_role_ref_data.hci_status);

    /* If a disconnect is pending, issue it now that role switch has completed
     */
    if (link->rs_disc_pending == BTM_SEC_DISC_PENDING) {
      disconnect_acl(*link, HCI_ERR_PEER_USER, "stack::acl::btm_acl::encrypt after role switch");
    }
    link->rs_disc_pending = BTM_SEC_RS_NOT_PENDING; /* reset flag */
  }
}

static void sanitize_link_policy(LinkPolicy& link_policy) {
  if (link_policy.role_switch && (!bluetooth::shim::GetController()->SupportsRoleSwitch())) {
    link_policy.role_switch = false;
    log::info("Role switch not supported (link policy: {})", link_policy);
  }
  if (link_policy.sniff_mode && (!bluetooth::shim::GetController()->SupportsSniffMode())) {
    link_policy.sniff_mode = false;
    log::info("Sniff not supported (link policy: {})", link_policy);
  }
}

static void btm_set_link_policy(BtmLink* link, const LinkPolicy& link_policy) {
  link->link_policy = link_policy;
  btm_apply_link_policy(link);
}

static void btm_apply_link_policy(BtmLink* link) {
  sanitize_link_policy(link->link_policy);
  if (link->link_policy.role_switch &&
      interop_match_addr(INTEROP_DISABLE_SNIFF, link->link_spec.addrt.bda)) {
    link->link_policy.sniff_mode = false;
  }
  btsnd_hcic_write_policy_set(link->hci_handle, static_cast<uint16_t>(link->link_policy));
}

bool BTM_is_sniff_allowed_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }
  return link->link_policy.sniff_mode;
}

void BTM_unblock_sniff_mode_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->link_policy.sniff_mode = true;
  btm_apply_link_policy(link);
}

void BTM_block_sniff_mode_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->link_policy.sniff_mode = false;
  btm_apply_link_policy(link);
}

void BTM_unblock_role_switch_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->link_policy.role_switch = true;
  btm_apply_link_policy(link);
}

void BTM_block_role_switch_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->link_policy.role_switch = false;
  btm_apply_link_policy(link);
}

void BTM_unblock_role_switch_and_sniff_mode_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->link_policy.role_switch = true;
  link->link_policy.sniff_mode = true;
  btm_apply_link_policy(link);
}

void BTM_block_role_switch_and_sniff_mode_for(const RawAddress& peer_addr) {
  auto link = internal_.btm_bda_to_acl(peer_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  link->link_policy.role_switch = false;
  link->link_policy.sniff_mode = false;
  btm_apply_link_policy(link);
}

void StackAclBtmAcl::btm_set_default_link_policy() {
  LinkPolicy link_policy = kLinkPolicyDefault;
  sanitize_link_policy(link_policy);
  btsnd_hcic_write_def_policy_set(static_cast<uint16_t>(link_policy));
}

static void maybe_chain_more_commands_after_read_remote_version_complete(uint8_t /* status */,
                                                                         uint16_t handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Received remote version complete for unknown device");
    return;
  }

  switch (link->link_spec.transport) {
    case BT_TRANSPORT_LE:
      l2cble_notify_le_connection(link->link_spec.addrt.bda);
      if (!com_android_bluetooth_flags_fix_ppcp_behavior()) {
        l2cble_use_preferred_conn_params(link->link_spec.addrt.bda);
      }
      bta_gattc_continue_discovery_if_needed(link->link_spec.addrt.bda, link->Handle());
      break;
    case BT_TRANSPORT_BR_EDR:
      /**
       * When running legacy stack continue chain of executing various
       * read commands.  Skip when gd_acl is enabled because that
       * module handles all remote read functionality.
       */
      break;
    default:
      log::error("Unable to determine transport for {}", link->link_spec);
  }

  // save remote versions to iot conf file
  btm_iot_save_remote_versions(link);
}

static void btm_process_remote_version_complete(uint8_t status, uint16_t handle,
                                                uint8_t lmp_version, uint16_t manufacturer,
                                                uint16_t lmp_subversion) {
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Received remote version complete for unknown acl");
    return;
  }
  link->remote_version_received = true;

  if (status == HCI_SUCCESS) {
    link->remote_version_info.lmp_version = lmp_version;
    link->remote_version_info.manufacturer = manufacturer;
    link->remote_version_info.lmp_subversion = lmp_subversion;
    link->remote_version_info.valid = true;
    BTM_update_version_info(link->RemoteAddress(), link->remote_version_info);

    bluetooth::metrics::LogMetricRemoteVersionInfo(handle, status, lmp_version, manufacturer,
                                                   lmp_subversion);
  } else {
    bluetooth::metrics::LogMetricRemoteVersionInfo(handle, status, 0, 0, 0);
  }
}

/*******************************************************************************
 *
 * Function         btm_read_remote_version_complete
 *
 * Description      This function is called when the command complete message
 *                  is received from the HCI for the remote version info.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_read_remote_version_complete(tHCI_STATUS status, uint16_t handle, uint8_t lmp_version,
                                      uint16_t manufacturer, uint16_t lmp_subversion) {
  btm_process_remote_version_complete(status, handle, lmp_version, manufacturer, lmp_subversion);
  maybe_chain_more_commands_after_read_remote_version_complete(status, handle);
}

/*******************************************************************************
 *
 * Function         btm_process_remote_ext_features
 *
 * Description      Local function called to process all extended features pages
 *                  read from a remote device.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_process_remote_ext_features(BtmLink* link, uint8_t max_page_number) {
  log::assert_that(link != nullptr, "assert failed: link != nullptr");
  if (!link->peer_lmp_feature_valid[max_page_number]) {
    log::warn("Checking remote features but remote feature read is incomplete");
  }

  bool ssp_supported = HCI_SSP_HOST_SUPPORTED(link->peer_lmp_feature_pages[1]);
  bool host_secure_connections_supported = HCI_SC_HOST_SUPPORTED(link->peer_lmp_feature_pages[1]);
  bool controller_secure_connections_supported =
          HCI_SC_CTRLR_SUPPORTED(link->peer_lmp_feature_pages[2]);
  bool role_switch_supported = HCI_SWITCH_SUPPORTED(link->peer_lmp_feature_pages[0]);
  bool br_edr_supported = !HCI_BREDR_NOT_SPT_SUPPORTED(link->peer_lmp_feature_pages[0]);
  bool le_supported = HCI_LE_SPT_SUPPORTED(link->peer_lmp_feature_pages[0]) &&
                      HCI_LE_HOST_SUPPORTED(link->peer_lmp_feature_pages[1]);
  btm_sec_set_peer_sec_caps(link->hci_handle, ssp_supported, host_secure_connections_supported,
                            controller_secure_connections_supported, role_switch_supported,
                            br_edr_supported, le_supported);
}

/*******************************************************************************
 *
 * Function         btm_establish_continue
 *
 * Description      This function is called when the command complete message
 *                  is received from the HCI for the read local link policy
 *                  request.
 *
 * Returns          void
 *
 ******************************************************************************/
void StackAclBtmAcl::btm_establish_continue(BtmLink* link, bool locally_initiated) {
  log::assert_that(link != nullptr, "assert failed: link != nullptr");

  if (link->is_transport_br_edr()) {
    /* For now there are a some devices that do not like sending */
    /* commands events and data at the same time. */
    /* Set the packet types to the default allowed by the device */
    const uint16_t default_packet_type_mask = btm_cb.acl_cb_.DefaultPacketTypes();
    if (!internal_.change_connection_packet_types(*link, default_packet_type_mask)) {
      log::error("Unable to change connection packet type types:{:04x} address:{}",
                 default_packet_type_mask, link->RemoteAddress());
    }
    btm_set_link_policy(link, kLinkPolicyDefault);
  } else if (link->is_transport_ble()) {
    btm_ble_connection_established(link->link_spec.addrt.bda);
    locally_initiated = link->link_role == HCI_ROLE_CENTRAL ? true : false;
  }

  NotifyAclLinkUp(*link, locally_initiated);
}

void btm_establish_continue_from_address(const RawAddress& bda, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(bda, transport);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  internal_.btm_establish_continue(link);
}

/*******************************************************************************
 *
 * Function         BTM_GetLinkSuperTout
 *
 * Description      Read the link supervision timeout value of the connection
 *
 * Returns          status of the operation
 *
 ******************************************************************************/
tBTM_STATUS BTM_GetLinkSuperTout(const RawAddress& remote_bda, uint16_t* p_timeout) {
  log::assert_that(p_timeout != nullptr, "assert failed: p_timeout != nullptr");
  const BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  }
  *p_timeout = link->link_super_tout;
  return tBTM_STATUS::BTM_SUCCESS;
}

/*******************************************************************************
 *
 * Function         BTM_SetLinkSuperTout
 *
 * Description      Create and send HCI "Write Link Supervision Timeout" command
 *
 * Returns          status of the operation
 *
 ******************************************************************************/
tBTM_STATUS BTM_SetLinkSuperTout(const RawAddress& remote_bda, uint16_t timeout) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  }

  /* Only send if current role is Central; 2.0 spec requires this */
  if (link->link_role == HCI_ROLE_CENTRAL) {
    if (!bluetooth::shim::GetController()->IsSupported(
                bluetooth::hci::OpCode::WRITE_LINK_SUPERVISION_TIMEOUT)) {
      log::warn("UNSUPPORTED by controller write link supervision timeout:{:.2f}ms bd_addr:{}",
                supervision_timeout_to_seconds(timeout), remote_bda);
      return tBTM_STATUS::BTM_MODE_UNSUPPORTED;
    }
    link->link_super_tout = timeout;
    btsnd_hcic_write_link_super_tout(link->hci_handle, timeout);
    log::debug("Set supervision timeout:{:.2f}ms bd_addr:{}",
               supervision_timeout_to_seconds(timeout), remote_bda);
    return tBTM_STATUS::BTM_CMD_STARTED;
  } else {
    log::warn("Role is peripheral so unable to set supervision timeout:{:.2f}ms bd_addr:{}",
              supervision_timeout_to_seconds(timeout), remote_bda);
    return tBTM_STATUS::BTM_SUCCESS;
  }
}

bool BTM_IsAclConnectionUp(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  return internal_.btm_bda_to_acl(remote_bda, transport) != nullptr;
}

bool BTM_IsAclConnectionUpAndHandleValid(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (!link) {
    return false;
  }
  return link->hci_handle != HCI_INVALID_HANDLE;
}

/*******************************************************************************
 *
 * Function         BTM_GetNumAclLinks
 *
 * Description      This function is called to count the number of
 *                  ACL links that are active.
 *
 * Returns          uint16_t Number of active ACL links
 *
 ******************************************************************************/
uint16_t BTM_GetNumAclLinks(void) {
  return static_cast<uint16_t>(btm_cb.acl_cb_.NumberOfActiveLinks());
}

/*******************************************************************************
 *
 * Function         btm_get_acl_disc_reason_code
 *
 * Description      This function is called to get the disconnection reason code
 *                  returned by the HCI at disconnection complete event.
 *
 * Returns          true if connection is up, else false.
 *
 ******************************************************************************/
tHCI_REASON btm_get_acl_disc_reason_code(void) { return btm_cb.acl_cb_.get_disconnect_reason(); }

/*******************************************************************************
 *
 * Function         BTM_GetHCIConnHandle
 *
 * Description      This function is called to get the handle for an ACL
 *                  connection to a specific remote BD Address.
 *
 * Returns          the handle of the connection, or HCI_INVALID_HANDLE if none.
 *
 ******************************************************************************/
uint16_t BTM_GetHCIConnHandle(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (link) {
    return link->hci_handle;
  }

  /* If here, no BD Addr found */
  return HCI_INVALID_HANDLE;
}

/*******************************************************************************
 *
 * Function         BTM_IsPhy2mSupported
 *
 * Description      This function is called to check PHY 2M support
 *                  from peer device
 * Returns          True when PHY 2M supported false otherwise
 *
 ******************************************************************************/
bool BTM_IsPhy2mSupported(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  log::verbose("BTM_IsPhy2mSupported");
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (!link) {
    log::verbose("BTM_IsPhy2mSupported: no connection");
    return false;
  }

  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_2M_PHY_SUPPORTED(*link->peer_le_features);
}

/*******************************************************************************
 *
 * Function         BTM_IsPhyHDTSupported
 *
 * Description      This function is called to check PHY HDT support
 *                  from peer device
 * Returns          True when PHY HDT supported false otherwise
 *
 ******************************************************************************/
bool BTM_IsPhyHDTSupported(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  log::verbose("BTM_IsPhyHDTSupported");
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (!link) {
    log::verbose("BTM_IsPhyHDTSupported: no connection");
    return false;
  }

  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_HDT_PHY_SUPPORTED(*link->peer_le_features);
}

/*******************************************************************************
 *
 * Function         BTM_RequestPeerSCA
 *
 * Description      This function is called to request sleep clock accuracy
 *                  from peer device
 *
 ******************************************************************************/
void BTM_RequestPeerSCA(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }

  btsnd_hcic_ble_req_peer_sca(link->hci_handle);
}

/*******************************************************************************
 *
 * Function         BTM_GetPeerSCA
 *
 * Description      This function is called to get peer sleep clock accuracy
 *
 * Returns          SCA or 0xFF if SCA was never previously requested, request
 *                  is not supported by peer device or ACL does not exist
 *
 ******************************************************************************/
uint8_t BTM_GetPeerSCA(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (link) {
    return link->sca;
  }
  log::warn("Unable to find active acl");

  /* If here, no BD Addr found */
  return 0xFF;
}

/*******************************************************************************
 *
 * Function         btm_rejectlist_role_change_device
 *
 * Description      This function is used to rejectlist the device if the role
 *                  switch fails for maximum number of times. It also removes
 *                  the device from the black list if the role switch succeeds.
 *
 * Input Parms      bd_addr - remote BD addr
 *                  hci_status - role switch status
 *
 * Returns          void
 *
 *******************************************************************************/
void btm_rejectlist_role_change_device(const RawAddress& bd_addr, uint8_t hci_status) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, BT_TRANSPORT_BR_EDR);

  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  if (hci_status == HCI_SUCCESS) {
    link->switch_role_failed_attempts = 0;
    return;
  }

  /* check for carkits */
  const uint32_t cod_audio_device = (BTM_COD_SERVICE_AUDIO | BTM_COD_MAJOR_AUDIO) << 8;
  DEV_CLASS dev_class = btm_get_dev_class(bd_addr);
  if (dev_class == kDevClassEmpty) {
    return;
  }
  const uint32_t cod = ((dev_class[0] << 16) | (dev_class[1] << 8) | dev_class[2]) & 0xffffff;
  if ((hci_status != HCI_SUCCESS) &&
      (link->switch_role_state_ == BtmAclSwitchKeyState::kSwitching ||
       link->switch_role_state_ == BtmAclSwitchKeyState::kInProgress) &&
      ((cod & cod_audio_device) == cod_audio_device) &&
      (!interop_match_addr(INTEROP_DYNAMIC_ROLE_SWITCH, bd_addr))) {
    link->switch_role_failed_attempts++;
    if (link->switch_role_failed_attempts == BTM_MAX_SW_ROLE_FAILED_ATTEMPTS) {
      log::warn(
              "Device {} rejectlisted for role switching - multiple role switch "
              "failed attempts: {}",
              bd_addr, link->switch_role_failed_attempts);
      interop_database_add(INTEROP_DYNAMIC_ROLE_SWITCH, bd_addr, 3);
    }
  }
}

/*******************************************************************************
 *
 * Function         btm_acl_role_changed
 *
 * Description      This function is called whan a link's central/peripheral
 *role change event or command status event (with error) is received. It updates
 *the link control block, and calls the registered callback with status and role
 *(if registered).
 *
 * Returns          void
 *
 ******************************************************************************/
void StackAclBtmAcl::btm_acl_role_changed(tHCI_STATUS hci_status, const RawAddress& bd_addr,
                                          tHCI_ROLE new_role) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::error("Unable to find active acl for {}", bd_addr);
    return;
  }

  tBTM_ROLE_SWITCH_CMPL* p_switch_role = &btm_cb.acl_cb_.switch_role_ref_data;
  log::info("Role change event received peer:{} hci_status:{} new_role:{}", bd_addr,
            hci_error_code_text(hci_status), RoleText(new_role));

  p_switch_role->hci_status = hci_status;
  if (hci_status == HCI_SUCCESS) {
    p_switch_role->role = new_role;
    p_switch_role->remote_bd_addr = bd_addr;

    /* Update cached value */
    link->link_role = new_role;

    /* Reload LSTO: link supervision timeout is reset in the LM after a role
     * switch */
    if (new_role == HCI_ROLE_CENTRAL) {
      uint16_t link_supervision_timeout =
              android::sysprop::bluetooth::Core::getLinkSupervisionTimeout().value_or(8000);
      BTM_SetLinkSuperTout(bd_addr, link_supervision_timeout);
    }
  } else {
    new_role = link->link_role;
  }

  /* if switching state is switching we need to turn encryption on */
  /* if idle, we did not change encryption */
  if (link->switch_role_state_ == BtmAclSwitchKeyState::kSwitching) {
    if (link->encrypt_state_ != BtmAclEncryptState::kEncryptOn) {
      btsnd_hcic_set_conn_encrypt(link->hci_handle, true);
      link->encrypt_state_ = BtmAclEncryptState::kEncryptOn;
    }
    link->switch_role_state_ = BtmAclSwitchKeyState::kEncryptionOn;
    return;
  }
  /* Check if any SCO req is pending for role change */
  btm_sco_chk_pend_rolechange(link->hci_handle);

  /* Set the switch_role_state to IDLE since the reply received from HCI */
  /* regardless of its result either success or failed. */
  if (link->switch_role_state_ == BtmAclSwitchKeyState::kInProgress) {
    link->encrypt_state_ = BtmAclEncryptState::kIdle;
    link->switch_role_state_ = BtmAclSwitchKeyState::kIdle;
  }

  BTA_dm_report_role_change(bd_addr, new_role, hci_status);
  btm_sec_role_changed(hci_status, bd_addr, new_role);

  /* If a disconnect is pending, issue it now that role switch has completed */
  if (link->rs_disc_pending == BTM_SEC_DISC_PENDING) {
    disconnect_acl(*link, HCI_ERR_PEER_USER, "stack::acl::btm_acl::role after role switch");
  }
  link->rs_disc_pending = BTM_SEC_RS_NOT_PENDING; /* reset flag */
}

void btm_acl_role_changed(tHCI_STATUS hci_status, const RawAddress& bd_addr, tHCI_ROLE new_role) {
  btm_rejectlist_role_change_device(bd_addr, hci_status);

  if (hci_status == HCI_SUCCESS) {
    l2c_link_role_changed(&bd_addr, new_role, hci_status);
  } else {
    l2c_link_role_changed(nullptr, HCI_ROLE_UNKNOWN, HCI_ERR_COMMAND_DISALLOWED);
  }
  internal_.btm_acl_role_changed(hci_status, bd_addr, new_role);
}

/*******************************************************************************
 *
 * Function         change_connection_packet_types
 *
 * Description      This function sets the packet types used for a specific
 *                  ACL connection. It is called internally by btm_acl_created
 *                  or by an application/profile by BTM_SetPacketTypes.
 *
 * Returns          status of the operation
 *
 ******************************************************************************/
bool StackAclBtmAcl::change_connection_packet_types(BtmLink& link,
                                                    const uint16_t new_packet_type_mask) {
  // Start with the default configured packet types
  const uint16_t default_packet_type_mask = btm_cb.acl_cb_.DefaultPacketTypes();

  uint16_t packet_type_mask =
          default_packet_type_mask & (new_packet_type_mask & BTM_ACL_SUPPORTED_PKTS_MASK);

  /* OR in any exception packet types if at least 2.0 version of spec */
  packet_type_mask |= ((new_packet_type_mask & BTM_ACL_EXCEPTION_PKTS_MASK) |
                       (BTM_ACL_EXCEPTION_PKTS_MASK & default_packet_type_mask));

  /* Exclude packet types not supported by the peer */
  if (link.peer_lmp_feature_valid[0]) {
    PeerPacketTypes peer_packet_types(link.peer_lmp_feature_pages[0]);
    packet_type_mask &= peer_packet_types.acl.supported;
    packet_type_mask |= peer_packet_types.acl.unsupported;
  } else {
    log::info("Unable to include remote supported packet types as read feature incomplete");
    log::info("TIP: Maybe wait until read feature complete beforehand");
  }

  if (packet_type_mask == 0) {
    log::warn("Unable to send controller illegal change packet mask:0x{:04x}", packet_type_mask);
    return false;
  }

  link.pkt_types_mask = packet_type_mask;
  GetInterface().ChangeConnectionPacketType(link.Handle(), link.pkt_types_mask);
  log::info("Started change connection packet type:0x{:04x} address:{}", link.pkt_types_mask,
            link.RemoteAddress());
  return true;
}

void btm_set_packet_types_from_address(const RawAddress& bd_addr, uint16_t pkt_types) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }

  if (!internal_.change_connection_packet_types(*link, pkt_types)) {
    log::error("Unable to change connection packet type types:{:04x} address:{}", pkt_types,
               bd_addr);
  }
}

/*******************************************************************************
 *
 * Function         BTM_GetMaxPacketSize
 *
 * Returns          Returns maximum packet size that can be used for current
 *                  connection, 0 if connection is not established
 *
 ******************************************************************************/
uint16_t BTM_GetMaxPacketSize(const RawAddress& addr) {
  BtmLink* link = internal_.btm_bda_to_acl(addr, BT_TRANSPORT_BR_EDR);
  uint16_t pkt_types = 0;
  uint16_t pkt_size = 0;
  if (link) {
    pkt_types = link->pkt_types_mask;
  } else {
    /* Special case for when info for the local device is requested */
    if (addr == bluetooth::ToRawAddress(bluetooth::shim::GetController()->GetMacAddress())) {
      pkt_types = btm_cb.acl_cb_.DefaultPacketTypes();
    }
  }

  if (pkt_types) {
    if (!(pkt_types & HCI_PKT_TYPES_MASK_NO_3_DH5)) {
      pkt_size = HCI_EDR3_DH5_PACKET_SIZE;
    } else if (!(pkt_types & HCI_PKT_TYPES_MASK_NO_2_DH5)) {
      pkt_size = HCI_EDR2_DH5_PACKET_SIZE;
    } else if (!(pkt_types & HCI_PKT_TYPES_MASK_NO_3_DH3)) {
      pkt_size = HCI_EDR3_DH3_PACKET_SIZE;
    } else if (pkt_types & HCI_PKT_TYPES_MASK_DH5) {
      pkt_size = HCI_DH5_PACKET_SIZE;
    } else if (!(pkt_types & HCI_PKT_TYPES_MASK_NO_2_DH3)) {
      pkt_size = HCI_EDR2_DH3_PACKET_SIZE;
    } else if (pkt_types & HCI_PKT_TYPES_MASK_DM5) {
      pkt_size = HCI_DM5_PACKET_SIZE;
    } else if (pkt_types & HCI_PKT_TYPES_MASK_DH3) {
      pkt_size = HCI_DH3_PACKET_SIZE;
    } else if (pkt_types & HCI_PKT_TYPES_MASK_DM3) {
      pkt_size = HCI_DM3_PACKET_SIZE;
    } else if (!(pkt_types & HCI_PKT_TYPES_MASK_NO_3_DH1)) {
      pkt_size = HCI_EDR3_DH1_PACKET_SIZE;
    } else if (!(pkt_types & HCI_PKT_TYPES_MASK_NO_2_DH1)) {
      pkt_size = HCI_EDR2_DH1_PACKET_SIZE;
    } else if (pkt_types & HCI_PKT_TYPES_MASK_DH1) {
      pkt_size = HCI_DH1_PACKET_SIZE;
    } else if (pkt_types & HCI_PKT_TYPES_MASK_DM1) {
      pkt_size = HCI_DM1_PACKET_SIZE;
    }
  }

  return pkt_size;
}

/*******************************************************************************
 *
 * Function         BTM_IsRemoteVersionReceived
 *
 * Returns          Returns true if "LE Read remote version info" was already
 *                  received on LE transport for this device.
 *
 ******************************************************************************/
bool BTM_IsRemoteVersionReceived(const RawAddress& addr) {
  const BtmLink* link = internal_.btm_bda_to_acl(addr, BT_TRANSPORT_LE);
  if (!link) {
    return false;
  }

  return link->remote_version_received;
}

/*******************************************************************************
 *
 * Function         BTM_ReadRemoteVersion
 *
 * Returns          If connected report peer device info
 *
 ******************************************************************************/
bool BTM_ReadRemoteVersion(const RawAddress& addr, uint8_t* lmp_version, uint16_t* manufacturer,
                           uint16_t* lmp_sub_version) {
  const BtmLink* link = internal_.btm_bda_to_acl(addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    link = internal_.btm_bda_to_acl(addr, BT_TRANSPORT_LE);
    if (!link) {
      log::warn("Unable to find active acl");
      return false;
    }
  }

  if (!link->remote_version_info.valid) {
    log::warn("Remote version information is invalid");
    return false;
  }

  if (lmp_version) {
    *lmp_version = link->remote_version_info.lmp_version;
  }

  if (manufacturer) {
    *manufacturer = link->remote_version_info.manufacturer;
  }

  if (lmp_sub_version) {
    *lmp_sub_version = link->remote_version_info.lmp_subversion;
  }

  return true;
}

/*******************************************************************************
 *
 * Function         BTM_ReadRemoteFeatures
 *
 * Returns          pointer to the remote supported features mask (8 bytes)
 *
 ******************************************************************************/
uint8_t* BTM_ReadRemoteFeatures(const RawAddress& addr) {
  BtmLink* link = internal_.btm_bda_to_acl(addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return nullptr;
  }

  return link->peer_lmp_feature_pages[0].data();
}

/*******************************************************************************
 *
 * Function         BTM_ReadRSSI
 *
 * Description      This function is called to read the link policy settings.
 *                  The address of link policy results are returned in the
 *                  callback.
 *                  (tBTM_RSSI_RESULT)
 *
 * Returns          tBTM_STATUS::BTM_CMD_STARTED if successfully initiated or error code
 *
 ******************************************************************************/
tBTM_STATUS BTM_ReadRSSI(const RawAddress& remote_bda, tBTM_READ_RSSI_CB* p_cb) {
  BtmLink* link = nullptr;

  /* If someone already waiting on the version, do not allow another */
  if (btm_cb.devcb.p_rssi_cmpl_cb) {
    return tBTM_STATUS::BTM_BUSY;
  }

  auto dev_info = get_btm_client_interface().peer.BTM_ReadDevInfo(remote_bda);
  if (dev_info.device_type & BT_DEVICE_TYPE_BLE) {
    link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_LE);
  }

  if (!link && dev_info.device_type & BT_DEVICE_TYPE_BREDR) {
    link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_BR_EDR);
  }

  if (link) {
    btm_cb.devcb.p_rssi_cmpl_cb = p_cb;
    alarm_set_on_mloop(btm_cb.devcb.read_rssi_timer, BTM_DEV_REPLY_TIMEOUT_MS,
                       btm_read_rssi_timeout, nullptr);

    btsnd_hcic_read_rssi(link->hci_handle);
    return tBTM_STATUS::BTM_CMD_STARTED;
  }
  log::warn("Unable to find active acl");

  /* If here, no BD Addr found */
  return tBTM_STATUS::BTM_UNKNOWN_ADDR;
}

/*******************************************************************************
 *
 * Function         btm_read_rssi_timeout
 *
 * Description      Callback when reading the RSSI times out.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_read_rssi_timeout(void* /* data */) {
  tBTM_READ_RSSI_CB* p_cb = btm_cb.devcb.p_rssi_cmpl_cb;
  btm_cb.devcb.p_rssi_cmpl_cb = nullptr;
  log::warn("Read RSSI timed out");
  if (p_cb) {
    (*p_cb)(tBTM_STATUS::BTM_DEVICE_TIMEOUT, 0, RawAddress::kEmpty);
  }
}

/*******************************************************************************
 *
 * Function         btm_read_rssi_complete
 *
 * Description      This function is called when the command complete message
 *                  is received from the HCI for the read rssi request.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_read_rssi_complete(bluetooth::hci::CommandCompleteView view) {
  tBTM_READ_RSSI_CB* p_cb = btm_cb.devcb.p_rssi_cmpl_cb;

  alarm_cancel(btm_cb.devcb.read_rssi_timer);
  btm_cb.devcb.p_rssi_cmpl_cb = nullptr;

  /* If there was a registered callback, call it */
  if (p_cb) {
    auto read_rssi_complete = bluetooth::hci::ReadRssiCompleteView::Create(std::move(view));
    RawAddress address = RawAddress::kEmpty;
    tBTM_STATUS status = tBTM_STATUS::BTM_SUCCESS;
    int8_t rssi = 0;

    if (read_rssi_complete.IsValid()) {
      if (read_rssi_complete.GetStatus() == bluetooth::hci::ErrorCode::SUCCESS) {
        uint16_t handle = read_rssi_complete.GetConnectionHandle();
        BtmLink* link = internal_.acl_get_connection_from_handle(handle);
        if (link) {
          address = link->link_spec.addrt.bda;
        }
        rssi = static_cast<int8_t>(read_rssi_complete.GetRssi());
      } else {
        status = tBTM_STATUS::BTM_ERR_PROCESSING;
      }
    } else {
      status = tBTM_STATUS::BTM_ERR_PROCESSING;
    }

    (*p_cb)(status, rssi, address);
  }
}

/*******************************************************************************
 *
 * Function         btm_read_automatic_flush_timeout_complete
 *
 * Description      This function is called when the command complete message
 *                  is received from the HCI for the read automatic flush
 *                  timeout request.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_read_automatic_flush_timeout_complete(bluetooth::hci::CommandCompleteView view) {
  tBTM_READ_AUTOMATIC_FLUSH_TIMEOUT_CB* p_cb = btm_cb.devcb.p_automatic_flush_timeout_cmpl_cb;

  alarm_cancel(btm_cb.devcb.read_automatic_flush_timeout_timer);
  btm_cb.devcb.p_automatic_flush_timeout_cmpl_cb = nullptr;

  /* If there was a registered callback, call it */
  if (p_cb) {
    auto complete = bluetooth::hci::ReadAutomaticFlushTimeoutCompleteView::Create(std::move(view));
    RawAddress address = RawAddress::kEmpty;

    if (complete.IsValid()) {
      if (complete.GetStatus() == bluetooth::hci::ErrorCode::SUCCESS) {
        uint16_t handle = complete.GetConnectionHandle();
        BtmLink* link = internal_.acl_get_connection_from_handle(handle);
        if (link) {
          address = link->link_spec.addrt.bda;
        }
      }
    }
    (*p_cb)(address);
  }
}

/*******************************************************************************
 *
 * Function         btm_remove_acl
 *
 * Description      This function is called to disconnect an ACL connection
 *
 * Returns          tBTM_STATUS::BTM_SUCCESS if successfully initiated, otherwise
 *                  tBTM_STATUS::BTM_UNKNOWN_ADDR.
 *
 ******************************************************************************/
tBTM_STATUS btm_remove_acl(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, transport);
  if (!link) {
    log::warn("Unable to find active acl");
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  }

  if (link->Handle() == HCI_INVALID_HANDLE) {
    log::warn("Cannot remove unknown acl bd_addr:{} transport:{}", bd_addr,
              bt_transport_text(transport));
    return tBTM_STATUS::BTM_UNKNOWN_ADDR;
  }

  if (link->rs_disc_pending == BTM_SEC_RS_PENDING) {
    log::info("Delay disconnect until role switch is complete bd_addr:{} transport:{}", bd_addr,
              bt_transport_text(transport));
    link->rs_disc_pending = BTM_SEC_DISC_PENDING;
    return tBTM_STATUS::BTM_SUCCESS;
  }

  disconnect_acl(*link, HCI_ERR_PEER_USER, "stack::acl::btm_acl::btm_remove_acl");
  return tBTM_STATUS::BTM_SUCCESS;
}

void btm_cont_rswitch_from_handle(uint16_t hci_handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    log::warn("Role switch received but with no active ACL");
    return;
  }

  /* Check to see if encryption needs to be turned off if pending
   change of link key or role switch */
  if (link->switch_role_state_ == BtmAclSwitchKeyState::kModeChange) {
    /* Must turn off Encryption first if necessary */
    /* Some devices do not support switch or change of link key while encryption is on */
    if (link->is_encrypted && !IsEprAvailable(*link)) {
      if (link->encrypt_state_ != BtmAclEncryptState::kEncryptOff) {
        btsnd_hcic_set_conn_encrypt(link->hci_handle, false);
        link->encrypt_state_ = BtmAclEncryptState::kEncryptOff;
      }
      if (link->switch_role_state_ == BtmAclSwitchKeyState::kModeChange) {
        link->switch_role_state_ = BtmAclSwitchKeyState::kEncryptionOff;
      }
    } else {
      /* Encryption not used or EPR supported, continue with switch and/or change of link key */
      if (link->switch_role_state_ == BtmAclSwitchKeyState::kModeChange) {
        internal_.hci_start_role_switch(*link);
      }
    }
  }
}

/*******************************************************************************
 *
 * Function         btm_acl_notif_conn_collision
 *
 * Description      Send connection collision event to upper layer if registered
 *
 *
 ******************************************************************************/
void btm_acl_notif_conn_collision(const RawAddress& bda) {
  do_in_main_thread(base::BindOnce(bta_sys_notify_collision, bda));
}

bool acl_refresh_remote_address(const RawAddress& identity_address,
                                tBLE_ADDR_TYPE identity_address_type, const RawAddress& bda,
                                tBLE_RAND_ADDR_TYPE rra_type, const RawAddress& rpa) {
  BtmLink* link = internal_.btm_bda_to_acl(bda, BT_TRANSPORT_LE);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }

  if (rra_type == BTM_BLE_ADDR_PSEUDO) {
    /* use identity address, resolvable_private_addr is empty */
    if (rpa.IsEmpty()) {
      link->active_addrt = {.type = identity_address_type, .bda = identity_address};
    } else {
      link->active_addrt = {.type = BLE_ADDR_RANDOM, .bda = rpa};
    }
  } else {
    link->active_addrt = {.type = static_cast<tBLE_ADDR_TYPE>(rra_type), .bda = rpa};
  }

  log::info("Active address updated to {} for {}", link->active_addrt, link->link_spec.addrt);
  return true;
}

bool acl_peer_supports_ble_connection_parameters_request(const RawAddress& remote_bda) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_LE);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_CONN_PARAM_REQ_SUPPORTED(*link->peer_le_features);
}

void acl_ble_connection_parameters_request(uint16_t handle, uint16_t conn_int_min,
                                           uint16_t conn_int_max, uint16_t conn_latency,
                                           uint16_t conn_timeout, uint16_t min_ce_len,
                                           uint16_t max_ce_len) {
  bluetooth::shim::ACL_SendConnectionParameterUpdateRequest(
          handle, conn_int_min, conn_int_max, conn_latency, conn_timeout, min_ce_len, max_ce_len);
}

bool acl_peer_supports_sniff_subrating(const RawAddress& remote_bda) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }
  if (!link->peer_lmp_feature_valid[0]) {
    log::warn("Checking remote features but remote feature read is incomplete");
  }
  return HCI_SNIFF_SUB_RATE_SUPPORTED(link->peer_lmp_feature_pages[0]);
}

bool acl_peer_supports_ble_connection_subrating(const RawAddress& remote_bda) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_LE);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_CONN_SUBRATING_SUPPORT(*link->peer_le_features);
}

bool acl_peer_supports_ble_connection_subrating_host(const RawAddress& remote_bda) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_LE);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_CONN_SUBRATING_HOST_SUPPORT(*link->peer_le_features);
}

bool acl_link_is_disconnecting(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, transport);
  if (link && link->InUse() && link->disconnect_reason != 0) {
    log::warn("Link is in disconnecting, disconnect_reason:{}, bd_addr:{}", link->disconnect_reason,
              remote_bda);
    return true;
  }
  return false;
}

std::optional<bool> acl_peer_supports_cis_parameter_update(const RawAddress& remote_bda) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_LE);
  if (!link) {
    log::debug("Unable to find active acl");
    return std::nullopt;
  }
  if (!link->peer_le_features) {
    log::debug("Checking remote features but remote feature read is incomplete");
    return std::nullopt;
  }
  return HCI_LE_CIS_PARAMETER_UPDATE_SUPPORTED(*link->peer_le_features) &&
         HCI_LE_CIS_PARAMETER_UPDATE_HOST_SUPPORTED(*link->peer_le_features);
}

std::optional<bool> acl_peer_supports_cis_transport_latency_change(const RawAddress& remote_bda) {
  BtmLink* link = internal_.btm_bda_to_acl(remote_bda, BT_TRANSPORT_LE);
  if (!link) {
    log::debug("Unable to find active acl");
    return std::nullopt;
  }
  if (!link->peer_le_features) {
    log::debug("Checking remote features but remote feature read is incomplete");
    return std::nullopt;
  }
  return HCI_LE_CIS_TRANSPORT_LATENCY_CHANGE_SUPPORTED(*link->peer_le_features) &&
         HCI_LE_CIS_TRANSPORT_LATENCY_CHANGE_HOST_SUPPORTED(*link->peer_le_features);
}

/*******************************************************************************
 *
 * Function         BTM_ReadConnectionAddr
 *
 * Description      This function is called to get the local LE device address
 *                  information.
 *
 * Returns          void
 *
 ******************************************************************************/
void BTM_ReadConnectionAddr(const RawAddress& remote_bda, RawAddress& local_conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool ota_address) {
  const BtmDevice* p_device = btm_find_dev(remote_bda);
  if (p_device == nullptr) {
    log::warn("No matching known device {} in record", remote_bda);
    return;
  }

  bluetooth::shim::ACL_ReadConnectionAddress(p_device->ble_hci_handle, local_conn_addr, p_addr_type,
                                             ota_address);
}

/*******************************************************************************
 *
 * Function         BTM_IsBleConnection
 *
 * Description      This function is called to check if the connection handle
 *                  for an LE link
 *
 * Returns          true if connection is LE link, otherwise false.
 *
 ******************************************************************************/
bool BTM_IsBleConnection(uint16_t hci_handle) {
  const BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    return false;
  }
  return link->is_transport_ble();
}

const RawAddress acl_address_from_handle(uint16_t handle) {
  BtmLink* link = acl_get_connection_from_handle(handle);
  if (!link) {
    return RawAddress::kEmpty;
  }
  return link->link_spec.addrt.bda;
}

bool acl_is_switch_role_idle(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, transport);
  if (!link) {
    log::warn("Unable to find active acl");
    return false;
  }
  return link->switch_role_state_ == BtmAclSwitchKeyState::kIdle;
}

/*******************************************************************************
 *
 * Function       BTM_ReadRemoteConnectionAddr
 *
 * Description    This function is read the LE remote device address used in
 *                connection establishment
 *
 * Parameters     pseudo_addr: pseudo random address available
 *                conn_addr:connection address used
 *                p_addr_type : BD Address type, Public or Random of the address
 *                              used
 *                ota_address: When use if remote used RPA in OTA it will be
 *returned.
 *
 * Returns        bool, true if connection to remote device exists, else false
 *
 ******************************************************************************/
bool BTM_ReadRemoteConnectionAddr(const RawAddress& pseudo_addr, RawAddress& conn_addr,
                                  tBLE_ADDR_TYPE* p_addr_type, bool ota_address) {
  const BtmDevice* p_device = btm_find_dev(pseudo_addr);
  if (p_device == nullptr) {
    log::warn("No matching known device {} in record", pseudo_addr);
    return false;
  }

  bluetooth::shim::ACL_ReadPeerConnectionAddress(p_device->ble_hci_handle, conn_addr, p_addr_type,
                                                 ota_address);
  return true;
}

uint8_t acl_link_role_from_handle(uint16_t handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    return HCI_ROLE_UNKNOWN;
  }
  return link->link_role;
}

bool acl_peer_supports_ble_packet_extension(uint16_t hci_handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_DATA_LEN_EXT_SUPPORTED(*link->peer_le_features);
}

bool acl_peer_supports_ble_2m_phy(uint16_t hci_handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_2M_PHY_SUPPORTED(*link->peer_le_features);
}

bool acl_peer_supports_ble_coded_phy(uint16_t hci_handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_CODED_PHY_SUPPORTED(*link->peer_le_features);
}

bool acl_peer_supports_ble_hdt_phy(uint16_t hci_handle) {
  BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    return false;
  }
  if (!link->peer_le_features) {
    log::warn("Checking remote features but remote feature read is incomplete");
    return false;
  }
  return HCI_LE_HDT_PHY_SUPPORTED(*link->peer_le_features);
}

void acl_set_disconnect_reason(tHCI_STATUS acl_disc_reason) {
  btm_cb.acl_cb_.set_disconnect_reason(acl_disc_reason);
}

uint16_t acl_get_supported_packet_types() { return btm_cb.acl_cb_.DefaultPacketTypes(); }

bool acl_set_peer_le_features_from_handle(uint16_t hci_handle, const uint8_t* p) {
  BtmLink* link = internal_.acl_get_connection_from_handle(hci_handle);
  if (!link) {
    return false;
  }
  link->peer_le_features = BD_FEATURES();
  STREAM_TO_ARRAY(link->peer_le_features->data(), p, BD_FEATURES_LEN);
  log::debug("Completed le feature read request");

  /* save LE remote supported features to iot conf file */
  std::string key = IOT_CONF_KEY_RT_SUPP_FEATURES "_" + std::to_string(0);

  DEVICE_IOT_CONFIG_ADDR_SET_BIN(link->link_spec.addrt.bda, key, link->peer_le_features->data(),
                                 BD_FEATURES_LEN);
  return true;
}

void on_acl_br_edr_connected(const RawAddress& bda, uint16_t handle, uint8_t enc_mode,
                             bool locally_initiated, tHCI_ROLE role) {
  log::verbose("{}, handle:{}, role:{}, enc_mode:{}, locally_initiated:{}", bda, handle,
               hci_role_text(role), enc_mode, locally_initiated);

  btm_sec_connected(bda, handle, HCI_SUCCESS, enc_mode, locally_initiated, role);
  l2c_link_hci_conn_comp(HCI_SUCCESS, handle, bda);
  uint16_t link_supervision_timeout =
          android::sysprop::bluetooth::Core::getLinkSupervisionTimeout().value_or(8000);
  BTM_SetLinkSuperTout(bda, link_supervision_timeout);

  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }

  link->link_role = role;

  /*
   * The legacy code path informs the upper layer via the BTA
   * layer after all relevant read_remote_ commands are complete.
   * The GD code path has ownership of the read_remote_ commands
   * and thus may inform the upper layers about the connection.
   */
  NotifyAclLinkUp(*link, locally_initiated);
}

void on_acl_br_edr_failed(const RawAddress& bda, tHCI_STATUS status, bool locally_initiated) {
  AclLinkSpec link_spec = {.addrt = {.type = BLE_ADDR_PUBLIC, .bda = bda},
                           .transport = BT_TRANSPORT_BR_EDR};
  log::assert_that(status != HCI_SUCCESS, "Successful connection entering failing code path");
  btm_sec_connected(bda, HCI_INVALID_HANDLE, status, false, locally_initiated);
  l2c_link_hci_conn_comp(status, HCI_INVALID_HANDLE, bda);
  btm_acl_create_failed(link_spec, status, locally_initiated);
}

void btm_acl_disconnected(tHCI_STATUS status, uint16_t handle, tHCI_REASON reason) {
  if (status != HCI_SUCCESS) {
    log::warn("Received disconnect with error:{}", hci_error_code_text(status));
  }

  /* There can be a case when we rejected PIN code authentication */
  /* otherwise save a new reason */
  if (btm_get_acl_disc_reason_code() != HCI_ERR_HOST_REJECT_SECURITY) {
    acl_set_disconnect_reason(static_cast<tHCI_STATUS>(reason));
  }

  /* Let L2CAP know about it */
  l2c_link_hci_disc_comp(handle, reason);

  /* Notify security manager */
  btm_sec_disconnected(handle, reason, "stack::acl::btm_acl::btm_acl_disconnected");
}

void btm_connection_request(const RawAddress& bda, const bluetooth::hci::ClassOfDevice& cod) {
  // Copy Cod information
  DEV_CLASS dc;

  /* Some device may request a connection before we are done with the HCI_Reset
   * sequence */
  if (bluetooth::shim::GetController() == nullptr) {
    log::verbose("Security Manager: connect request when device not ready");
    btsnd_hcic_reject_conn(bda, HCI_ERR_HOST_REJECT_DEVICE);
    return;
  }

  dc[0] = cod.cod[2], dc[1] = cod.cod[1], dc[2] = cod.cod[0];

  btm_sec_conn_req(bda, dc);
}

void acl_disconnect_from_handle(uint16_t handle, tHCI_STATUS reason, std::string comment) {
  acl_disconnect_after_role_switch(handle, reason, std::move(comment));
}

// BLUETOOTH CORE SPECIFICATION Version 5.4 | Vol 4, Part E
// 7.1.6 Disconnect command
// Only a subset of reasons are valid and will be accepted
// by the controller
static bool is_disconnect_reason_valid(const tHCI_REASON& reason) {
  switch (reason) {
    case HCI_ERR_AUTH_FAILURE:
    case HCI_ERR_PEER_USER:
    case HCI_ERR_REMOTE_LOW_RESOURCE:
    case HCI_ERR_REMOTE_POWER_OFF:
    case HCI_ERR_UNSUPPORTED_REM_FEATURE:
    case HCI_ERR_PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED:
    case HCI_ERR_UNACCEPT_CONN_INTERVAL:
      return true;
    default:
      break;
  }
  return false;
}

void acl_disconnect_after_role_switch(uint16_t conn_handle, tHCI_STATUS reason,
                                      std::string comment) {
  if (!is_disconnect_reason_valid(reason)) {
    log::warn("Controller will not accept invalid reason parameter:{} instead sending:{}",
              hci_error_code_text(reason), hci_error_code_text(HCI_ERR_PEER_USER));
    reason = HCI_ERR_PEER_USER;
  }

  BtmLink* link = internal_.acl_get_connection_from_handle(conn_handle);
  if (!link) {
    log::error("Sending disconnect for unknown acl:{} PLEASE FIX", conn_handle);
    GetInterface().Disconnect(conn_handle, reason);
    return;
  }

  /* If a role switch is in progress, delay the HCI Disconnect to avoid
   * controller problem */
  if (link->rs_disc_pending == BTM_SEC_RS_PENDING) {
    log::info(
            "Role switch in progress - Set DISC Pending flag in "
            "btm_sec_send_hci_disconnect to delay disconnect");
    link->rs_disc_pending = BTM_SEC_DISC_PENDING;
  } else {
    log::debug("Sending acl disconnect reason:{} [{}]", hci_error_code_text(reason), reason);
    disconnect_acl(*link, reason, std::move(comment));
  }
}

size_t acl_send_data_packet_br_edr(const RawAddress& bd_addr, BT_HDR* p_buf) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Acl br_edr data write for unknown device:{}", bd_addr);
    osi_free(p_buf);
    return 0;
  }
  return bluetooth::shim::ACL_WriteData(link->hci_handle, p_buf, false);
}

size_t acl_send_data_packet_ble(const RawAddress& bd_addr, BT_HDR* p_buf) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, BT_TRANSPORT_LE);
  if (!link) {
    log::warn("Acl le data write for unknown device:{}", bd_addr);
    osi_free(p_buf);
    return 0;
  }
  return bluetooth::shim::ACL_WriteData(link->hci_handle, p_buf, true);
}

static void acl_write_automatic_flush_timeout(const RawAddress& bd_addr,
                                              uint16_t flush_timeout_in_ticks) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, BT_TRANSPORT_BR_EDR);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  if (link->flush_timeout_in_ticks == flush_timeout_in_ticks) {
    log::info("Ignoring since cached value is same as requested flush_timeout:{}",
              flush_timeout_in_ticks);
    return;
  }
  flush_timeout_in_ticks &= HCI_MAX_AUTOMATIC_FLUSH_TIMEOUT;
  link->flush_timeout_in_ticks = flush_timeout_in_ticks;
  btsnd_hcic_write_auto_flush_tout(link->hci_handle, flush_timeout_in_ticks);
}

void acl_rcv_acl_data(BT_HDR* p_msg) {
  acl_header_t acl_header{
          .handle = HCI_INVALID_HANDLE,
          .hci_len = 0,
  };
  const uint8_t* p = (uint8_t*)(p_msg + 1) + p_msg->offset;

  STREAM_TO_UINT16(acl_header.handle, p);
  acl_header.handle = HCID_GET_HANDLE(acl_header.handle);

  STREAM_TO_UINT16(acl_header.hci_len, p);
  if (acl_header.hci_len < L2CAP_PKT_OVERHEAD ||
      acl_header.hci_len != p_msg->len - sizeof(acl_header)) {
    log::warn("Received mismatched hci header length:{} data_len:{}", acl_header.hci_len,
              p_msg->len - sizeof(acl_header));
    osi_free(p_msg);
    return;
  }
  l2c_rcv_acl_data(p_msg);
}

void acl_packets_completed(uint16_t handle, uint16_t credits) {
  l2c_packets_completed(handle, credits);
  bluetooth::hci::IsoManager::GetInstance()->HandleNumComplDataPkts(handle, credits);
}

void acl_process_supported_features(uint16_t handle, uint64_t features) {
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  const uint8_t current_page_number = 0;

  std::copy_n(reinterpret_cast<const uint8_t*>(&features), sizeof(uint64_t),
              link->peer_lmp_feature_pages[current_page_number].data());
  link->peer_lmp_feature_valid[current_page_number] = true;

  log::info("Copied supported feature pages handle:{} current_page_number:{} features:{}", handle,
            current_page_number,
            bd_features_text(link->peer_lmp_feature_pages[current_page_number]));

  if ((HCI_LMP_EXTENDED_SUPPORTED(link->peer_lmp_feature_pages[0])) &&
      (bluetooth::shim::GetController()->IsSupported(
              bluetooth::hci::OpCode::READ_REMOTE_EXTENDED_FEATURES))) {
    log::info("Waiting for remote extended feature response to arrive");
  } else {
    log::debug("No more remote features outstanding so notify upper layer");
    NotifyAclFeaturesReadComplete(*link, current_page_number);
  }
}

void acl_process_extended_features(uint16_t handle, uint8_t current_page_number,
                                   uint8_t max_page_number, uint64_t features) {
  if (current_page_number > HCI_EXT_FEATURES_PAGE_MAX) {
    log::warn("Unable to process current_page_number:{}", current_page_number);
    return;
  }
  BtmLink* link = internal_.acl_get_connection_from_handle(handle);
  if (!link) {
    log::warn("Unable to find active acl");
    return;
  }
  std::copy_n(reinterpret_cast<const uint8_t*>(&features), sizeof(uint64_t),
              link->peer_lmp_feature_pages[current_page_number].data());
  link->peer_lmp_feature_valid[current_page_number] = true;

  log::info(
          "Copied extended feature pages handle:{} current_page_number:{} "
          "max_page_number:{} features:{}",
          handle, current_page_number, max_page_number,
          bd_features_text(link->peer_lmp_feature_pages[current_page_number]));

  if (max_page_number == 0 || max_page_number == current_page_number) {
    NotifyAclFeaturesReadComplete(*link, max_page_number);
  }
}

void ACL_RegisterClient(struct acl_client_callback_s* /* callbacks */) {
  log::debug("UNIMPLEMENTED");
}

void ACL_UnregisterClient(struct acl_client_callback_s* /* callbacks */) {
  log::debug("UNIMPLEMENTED");
}

BtmLink* btm_acl_for_bda(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  BtmLink* link = internal_.btm_bda_to_acl(bd_addr, transport);
  if (!link) {
    log::warn("Unable to find active acl");
    return nullptr;
  }
  return link;
}

/*******************************************************************************
 *
 * Function         btm_acl_flush
 *
 * Description      This function is called by L2CAP to flush an ACL link.
 *
 * Returns          void
 *
 ******************************************************************************/
void btm_acl_flush(uint16_t handle) { bluetooth::shim::ACL_Flush(handle); }
