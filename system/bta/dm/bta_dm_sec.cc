/*
 * Copyright 2023 The Android Open Source Project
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

#define LOG_TAG "bt_bta_dm_sec"

#include <bluetooth/log.h>
#include <bluetooth/metrics/bluetooth_event.h>
#include <bluetooth/sdk_level.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/bt_transport.h>
#include <com_android_bluetooth_flags.h>
#include <hardware/bluetooth.h>

#include <cstdint>

#include "bta/dm/bta_dm_act.h"
#include "bta/dm/bta_dm_int.h"
#include "bta/dm/bta_dm_sec_int.h"
#include "bta/include/bta_dm_ci.h"  // bta_dm_ci_rmt_oob
#include "btif/include/btif_dm.h"
#include "internal_include/bt_target.h"
#include "internal_include/stack_config.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_sec_utils.h"
#include "stack/include/bt_dev_class.h"
#include "stack/include/btm_ble_sec_api_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_sec_api.h"
#include "stack/include/btm_status.h"
#include "stack/include/gatt_api.h"
#include "stack/include/rnr_interface.h"
#include "stack/include/security_client_callbacks.h"

using namespace bluetooth;

static tBTM_STATUS bta_dm_sp_cback(tBTM_SP_EVT event, tBTM_SP_EVT_DATA* p_data);
static tBTM_STATUS bta_dm_ble_smp_cback(tBTM_LE_EVT event, const RawAddress& bda,
                                        tBTM_LE_EVT_DATA* p_data);
static tBTM_STATUS bta_dm_new_link_key_cback(const RawAddress& bd_addr, const BD_NAME& bd_name,
                                             const LinkKey& key, uint8_t key_type,
                                             std::optional<PairingVariant> pairing_variant);
static tBTM_STATUS bta_dm_pin_cback(const RawAddress& bd_addr, const DEV_CLASS& dev_class,
                                    const BD_NAME& bd_name, bool min_16_digit,
                                    PairingAlgorithm pairing_algorithm);
static tBTM_STATUS bta_dm_sirk_verification_cback(const RawAddress& bd_addr);
static void bta_dm_authentication_complete_cback(const RawAddress& bd_addr, const BD_NAME& bd_name,
                                                 tHCI_REASON result);
static void bta_dm_ble_id_key_cback(uint8_t key_type, tBTM_BLE_LOCAL_KEYS* p_key);
static void bta_dm_bond_cancel_complete_cback(tBTM_STATUS result);
static void bta_dm_tak_cback(const RawAddress& bd_addr, TakState state, tBTM_STATUS status);
static void bta_dm_remove_sec_dev_entry(const RawAddress& remote_bd_addr);
static void bta_dm_reset_sec_dev_pending(const RawAddress& remote_bd_addr);
static BtIoCap bta_dm_le_iocap_from_sysprop();

/* bta security callback */
static const BtmAppReg bta_security = {
        .pin_callback = bta_dm_pin_cback,
        .link_key_callback = bta_dm_new_link_key_cback,
        .auth_complete_callback = bta_dm_authentication_complete_cback,
        .bond_cancel_cmpl_callback = bta_dm_bond_cancel_complete_cback,
        .sp_callback = bta_dm_sp_cback,
        .le_callback = bta_dm_ble_smp_cback,
        .le_key_callback = bta_dm_ble_id_key_cback,
        .sirk_verification_callback = bta_dm_sirk_verification_cback,
        .tak_callback = bta_dm_tak_cback};

void btm_sec_on_hw_on() {
  tBTA_DM_SEC_CBACK temp_sec_cback = bta_dm_sec_cb.sec_cback;
  bta_dm_sec_cb = {};
  bta_dm_sec_cb.sec_cback = std::move(temp_sec_cback);
}

void bta_dm_ble_sirk_sec_cb_register(const tBTA_DM_SEC_CBACK& cback) {
  // Save the callback to be called when a request of member validation will be needed.
  bta_dm_sec_cb.sec_sirk_cback = cback;
}

void bta_dm_ble_sirk_confirm_device_reply(const RawAddress& bd_addr, bool accept) {
  log::debug("addr:{}", bd_addr);
  get_security_client_interface().BTM_BleSirkConfirmDeviceReply(
          bd_addr, accept ? tBTM_STATUS::BTM_SUCCESS : tBTM_STATUS::BTM_NOT_AUTHORIZED);
}

void bta_dm_ble_auth_cmpl_cb_register(const tBTA_DM_SEC_CBACK& cback) {
  bta_dm_sec_cb.ble_auth_cmpl_cback = cback;
}

void bta_dm_consolidate(const RawAddress& identity_addr, const RawAddress& rpa) {
  for (auto i = 0; i < bta_dm_cb.link_db.count; i++) {
    if (bta_dm_cb.link_db.links[i].addr != rpa) {
      continue;
    }

    log::info("consolidating bda_dm_cb record {} -> {}", rpa, identity_addr);
    bta_dm_cb.link_db.links[i].addr = identity_addr;
  }
}

void btm_dm_sec_init() { get_security_client_interface().BTM_SecRegister(bta_security); }

/** Initializes the BT device security manager */
void bta_dm_sec_enable(const tBTA_DM_SEC_CBACK& sec_cback) { bta_dm_sec_cb.sec_cback = sec_cback; }

void bta_dm_on_encryption_change(bt_encryption_change_evt encryption_change) {
  if (bta_dm_sec_cb.sec_cback) {
    tBTA_DM_SEC sec_event;
    sec_event.encryption_change = encryption_change;
    bta_dm_sec_cb.sec_cback(BTA_DM_ENCRYPTION_CHANGE_EVT, &sec_event);
  }
}

void bta_dm_remote_bond_loss(const RawAddress& bd_addr, BondLossReason reason) {
  if (bta_dm_sec_cb.sec_cback) {
    tBTA_DM_SEC sec_event;
    sec_event.bond_loss.bd_addr = bd_addr;
    sec_event.bond_loss.reason = reason;
    bta_dm_sec_cb.sec_cback(BTA_DM_BOND_LOSS_EVT, &sec_event);
  }
}

/** Bonds with peer device */
void bta_dm_bond(const RawAddress& bd_addr, tBLE_ADDR_TYPE addr_type, tBT_TRANSPORT transport) {
  log::debug("Bonding with peer device:{} type:{} transport:{}", bd_addr,
             AddressTypeText(addr_type), bt_transport_text(transport));

  tBTM_STATUS status = get_security_client_interface().BTM_SecBond(bd_addr, addr_type, transport);

  // TODO (b/440298497): If the link exists with the device, disconnect it now, as per status
  if (bta_dm_sec_cb.sec_cback && status != tBTM_STATUS::BTM_CMD_STARTED) {
    tBTA_DM_SEC sec_event = {};
    sec_event.auth_cmpl.bd_addr = bd_addr;
    bd_name_from_char_pointer(sec_event.auth_cmpl.bd_name,
                              get_security_client_interface().BTM_SecReadDevName(bd_addr));

    sec_event.auth_cmpl.fail_reason = HCI_ERR_ILLEGAL_COMMAND;
    metrics::LogPairingBtmStatusEvent(bd_addr, status);
    if (status == tBTM_STATUS::BTM_SUCCESS) {
      sec_event.auth_cmpl.success = true;
    } else {
      // delete this device entry from Sec Dev DB
      bta_dm_remove_sec_dev_entry(bd_addr);
    }
    bta_dm_sec_cb.sec_cback(BTA_DM_AUTH_CMPL_EVT, &sec_event);
  }
}

/** Cancels bonding with a peer device */
void bta_dm_bond_cancel(const RawAddress& bd_addr) {
  log::debug("addr:{}", bd_addr);

  tBTM_STATUS status = get_security_client_interface().BTM_SecBondCancel(bd_addr);

  if (bta_dm_sec_cb.sec_cback &&
      (status != tBTM_STATUS::BTM_CMD_STARTED && status != tBTM_STATUS::BTM_SUCCESS)) {
    tBTA_DM_SEC sec_event = {};
    sec_event.bond_cancel_cmpl.result = BTA_FAILURE;

    bta_dm_sec_cb.sec_cback(BTA_DM_BOND_CANCEL_CMPL_EVT, &sec_event);
  }
}

/** Send the pin_reply to a request from BTM */
void bta_dm_pin_reply(std::unique_ptr<tBTA_DM_API_PIN_REPLY> msg) {
  if (msg->accept) {
    get_security_client_interface().BTM_PINCodeReply(msg->bd_addr, tBTM_STATUS::BTM_SUCCESS,
                                                     msg->pin_len, msg->pin_code);
  } else {
    get_security_client_interface().BTM_PINCodeReply(msg->bd_addr, tBTM_STATUS::BTM_NOT_AUTHORIZED,
                                                     0, PinCode{});
  }
}

/** Send the user confirm request reply in response to a request from BTM */
void bta_dm_confirm(const RawAddress& bd_addr, bool accept) {
  get_security_client_interface().BTM_SecConfirmReqReply(
          accept ? tBTM_STATUS::BTM_SUCCESS : tBTM_STATUS::BTM_NOT_AUTHORIZED, BT_TRANSPORT_BR_EDR,
          bd_addr);
}

/** respond to the OOB data request for the remote device from BTM */
void bta_dm_ci_rmt_oob_act(std::unique_ptr<tBTA_DM_CI_RMT_OOB> msg) {
  get_security_client_interface().BTM_RemoteOobDataReply(
          msg->accept ? tBTM_STATUS::BTM_SUCCESS : tBTM_STATUS::BTM_NOT_AUTHORIZED, msg->bd_addr,
          msg->c, msg->r);
}

/*******************************************************************************
 *
 * Function         bta_dm_pinname_cback
 *
 * Description      Callback requesting pin_key
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_pinname_cback(const tBTM_REMOTE_DEV_NAME* p_data) {
  tBTM_REMOTE_DEV_NAME* p_result = (tBTM_REMOTE_DEV_NAME*)p_data;
  tBTA_DM_SEC sec_event;
  tBTA_DM_SEC_EVT event = bta_dm_sec_cb.pin_evt;

  if (BTA_DM_SP_CFM_REQ_EVT == event) {
    // Retrieved saved device class and bd_addr
    sec_event.cfm_req.bd_addr = bta_dm_sec_cb.pin_bd_addr;
    sec_event.cfm_req.dev_class = bta_dm_sec_cb.pin_dev_class;
    log::info("CoD: sec_event.cfm_req.dev_class = {}", dev_class_text(sec_event.cfm_req.dev_class));

    if (p_result && p_result->btm_status == tBTM_STATUS::BTM_SUCCESS) {
      bd_name_copy(sec_event.cfm_req.bd_name, p_result->remote_bd_name);
    } else {  // No name found
      sec_event.cfm_req.bd_name[0] = 0;
    }

    sec_event.key_notif.passkey = bta_dm_sec_cb.num_val;  // get PIN code numeric number

    // 1 additional event data fields for this event
    sec_event.cfm_req.just_works = bta_dm_sec_cb.just_works;
    // retrieve the loc and rmt caps
    sec_event.cfm_req.loc_io_caps = bta_dm_sec_cb.loc_io_caps;
    sec_event.cfm_req.rmt_io_caps = bta_dm_sec_cb.rmt_io_caps;
    sec_event.cfm_req.loc_auth_req = bta_dm_sec_cb.loc_auth_req;
    sec_event.cfm_req.rmt_auth_req = bta_dm_sec_cb.rmt_auth_req;

  } else {
    // Retrieved saved device class and bd_addr
    sec_event.pin_req.bd_addr = bta_dm_sec_cb.pin_bd_addr;
    sec_event.pin_req.dev_class = bta_dm_sec_cb.pin_dev_class;

    if (p_result && p_result->btm_status == tBTM_STATUS::BTM_SUCCESS) {
      bd_name_copy(sec_event.pin_req.bd_name, p_result->remote_bd_name);
    } else {  // No name found
      sec_event.pin_req.bd_name[0] = 0;
    }

    event = bta_dm_sec_cb.pin_evt;
    sec_event.key_notif.passkey = bta_dm_sec_cb.num_val;  // get PIN code numeric number
  }

  if (bta_dm_sec_cb.sec_cback) {
    bta_dm_sec_cb.sec_cback(event, &sec_event);
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_pin_cback
 *
 * Description      Callback requesting pin_key
 *
 * Returns          void
 *
 ******************************************************************************/
static tBTM_STATUS bta_dm_pin_cback(const RawAddress& bd_addr, const DEV_CLASS& dev_class,
                                    const BD_NAME& bd_name, bool min_16_digit,
                                    PairingAlgorithm pairing_algorithm) {
  if (!bta_dm_sec_cb.sec_cback) {
    return tBTM_STATUS::BTM_NOT_AUTHORIZED;
  }

  // If the device name is not known, save bd_addr and dev_class and initiate a name request
  if (bd_name[0] == 0) {
    bta_dm_sec_cb.pin_evt = BTA_DM_PIN_REQ_EVT;
    bta_dm_sec_cb.pin_bd_addr = bd_addr;
    bta_dm_sec_cb.pin_dev_class = dev_class;
    if ((get_stack_rnr_interface().BTM_ReadRemoteDeviceName(bd_addr, bta_dm_pinname_cback,
                                                            BT_TRANSPORT_BR_EDR)) ==
        tBTM_STATUS::BTM_CMD_STARTED) {
      return tBTM_STATUS::BTM_CMD_STARTED;
    }

    log::warn("Failed to start Remote Name Request, addr:{}", bd_addr);
  }

  tBTA_DM_SEC sec_event = {.pin_req = {
                                   .bd_addr = bd_addr,
                                   .dev_class = dev_class,
                                   .bd_name = "",
                                   .min_16_digit = min_16_digit,
                                   .pairing_algorithm = pairing_algorithm,
                           }};
  bd_name_copy(sec_event.pin_req.bd_name, bd_name);

  bta_dm_sec_cb.sec_cback(BTA_DM_PIN_REQ_EVT, &sec_event);
  return tBTM_STATUS::BTM_CMD_STARTED;
}

/*******************************************************************************
 *
 * Function         bta_dm_new_link_key_cback
 *
 * Description      Callback from BTM to notify new link key
 *
 * Returns          void
 *
 ******************************************************************************/
static tBTM_STATUS bta_dm_new_link_key_cback(const RawAddress& bd_addr, const BD_NAME& bd_name,
                                             const LinkKey& key, uint8_t key_type,
                                             std::optional<PairingVariant> ctkd_pairing_variant) {
  tBTA_DM_SEC sec_event = {};

  tBTA_DM_AUTH_CMPL* p_auth_cmpl = &sec_event.auth_cmpl;

  p_auth_cmpl->bd_addr = bd_addr;

  bd_name_copy(p_auth_cmpl->bd_name, bd_name);
  p_auth_cmpl->key_present = true;
  p_auth_cmpl->key_type = key_type;
  p_auth_cmpl->success = true;
  p_auth_cmpl->key = key;
  if (ctkd_pairing_variant.has_value()) {
    p_auth_cmpl->is_ctkd = true;
    p_auth_cmpl->ctkd_pairing_variant = ctkd_pairing_variant.value();
  }

  sec_event.auth_cmpl.fail_reason = HCI_SUCCESS;

  // Report the BR link key based on the BR/EDR address and type
  auto dev_info = get_btm_client_interface().peer.BTM_ReadDevInfo(bd_addr);
  sec_event.auth_cmpl.dev_type = dev_info.device_type;
  sec_event.auth_cmpl.addr_type = dev_info.addr_type;

  if (bta_dm_sec_cb.sec_cback) {
    bta_dm_sec_cb.sec_cback(BTA_DM_AUTH_CMPL_EVT, &sec_event);
  }

  // Setting remove_dev_pending flag to false, where it will avoid deleting the security device
  // record when the ACL connection link goes down in case of reconnection.
  if (bta_dm_cb.link_db.count) {
    bta_dm_reset_sec_dev_pending(p_auth_cmpl->bd_addr);
  }

  return tBTM_STATUS::BTM_CMD_STARTED;
}

/*******************************************************************************
 *
 * Function         bta_dm_authentication_complete_cback
 *
 * Description      Authentication complete callback from BTM
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_authentication_complete_cback(const RawAddress& bd_addr, const BD_NAME& bd_name,
                                                 tHCI_REASON reason) {
  if (reason != HCI_SUCCESS) {
    if (bta_dm_sec_cb.sec_cback) {
      // Build out the security event data structure
      tBTA_DM_SEC sec_event = {
              .auth_cmpl =
                      {
                              .bd_addr = bd_addr,
                      },
      };
      bd_name_copy(sec_event.auth_cmpl.bd_name, bd_name);

      // Report the BR link key based on the BR/EDR address and type
      auto dev_info = get_btm_client_interface().peer.BTM_ReadDevInfo(bd_addr);
      sec_event.auth_cmpl.dev_type = dev_info.device_type;
      sec_event.auth_cmpl.addr_type = dev_info.addr_type;
      sec_event.auth_cmpl.fail_reason = reason;

      bta_dm_sec_cb.sec_cback(BTA_DM_AUTH_CMPL_EVT, &sec_event);
    }

    switch (reason) {
      case HCI_ERR_AUTH_FAILURE:
      case HCI_ERR_KEY_MISSING:
      case HCI_ERR_HOST_REJECT_SECURITY:
      case HCI_ERR_ENCRY_MODE_NOT_ACCEPTABLE:
        log::warn("authentication failed entry:{}, reason:{}", bd_addr,
                  hci_reason_code_text(reason));
        break;

      default:
        break;
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_sp_cback
 *
 * Description      simple pairing callback from BTM
 *
 * Returns          void
 *
 ******************************************************************************/
static tBTM_STATUS bta_dm_sp_cback(tBTM_SP_EVT event, tBTM_SP_EVT_DATA* p_data) {
  tBTM_STATUS status = tBTM_STATUS::BTM_CMD_STARTED;
  tBTA_DM_SEC sec_event = {};
  tBTA_DM_SEC_EVT pin_evt = BTA_DM_SP_KEY_NOTIF_EVT;

  log::verbose("event:{}", sp_evt_to_text(event));
  if (!bta_dm_sec_cb.sec_cback) {
    return tBTM_STATUS::BTM_NOT_AUTHORIZED;
  }

  bool sp_rmt_result = false;
  // TODO_SP
  switch (event) {
    case BTM_SP_IO_REQ_EVT:
      // translate auth_req
      btif_dm_set_oob_for_io_req(&p_data->io_req.oob_data);
      btif_dm_proc_io_req(&p_data->io_req.auth_req, p_data->io_req.is_orig);
      log::verbose("io mitm: {} oob_data:{}", p_data->io_req.auth_req, p_data->io_req.oob_data);
      break;
    case BTM_SP_IO_RSP_EVT:
      btif_dm_proc_io_rsp(p_data->io_rsp.bd_addr, p_data->io_rsp.io_cap, p_data->io_rsp.oob_data,
                          p_data->io_rsp.auth_req);
      break;

    case BTM_SP_CFM_REQ_EVT:
      pin_evt = BTA_DM_SP_CFM_REQ_EVT;
      bta_dm_sec_cb.just_works = sec_event.cfm_req.just_works = p_data->cfm_req.just_works;
      sec_event.cfm_req.loc_auth_req = p_data->cfm_req.loc_auth_req;
      sec_event.cfm_req.rmt_auth_req = p_data->cfm_req.rmt_auth_req;
      sec_event.cfm_req.loc_io_caps = p_data->cfm_req.loc_io_caps;
      sec_event.cfm_req.rmt_io_caps = p_data->cfm_req.rmt_io_caps;
      sec_event.cfm_req.pairing_algorithm = p_data->cfm_req.pairing_algorithm;
      [[fallthrough]];
    // Passkey entry mode, mobile device with output capability is very unlikely to receive key
    // request, so skip this event
    // case BTM_SP_KEY_REQ_EVT:
    case BTM_SP_KEY_NOTIF_EVT:
      // TODO PleaseFix: This assignment only works with event
      // BTM_SP_KEY_NOTIF_EVT
      bta_dm_sec_cb.num_val = sec_event.key_notif.passkey = p_data->key_notif.passkey;

      if (BTM_SP_CFM_REQ_EVT == event) {
        // Due to the switch case falling through below to BTM_SP_KEY_NOTIF_EVT, copy these values
        // into key_notif from cfm_req
        sec_event.key_notif.bd_addr = p_data->cfm_req.bd_addr;
        sec_event.key_notif.dev_class = p_data->cfm_req.dev_class;
        log::info("CoD: sec_event.key_notif.dev_class = {}",
                  dev_class_text(sec_event.key_notif.dev_class));
        bd_name_copy(sec_event.key_notif.bd_name, p_data->cfm_req.bd_name);
        // Due to the switch case falling through below to BTM_SP_KEY_NOTIF_EVT, call remote name
        // request using values from cfm_req
        if (p_data->cfm_req.bd_name[0] == 0) {
          bta_dm_sec_cb.pin_evt = pin_evt;
          bta_dm_sec_cb.pin_bd_addr = p_data->cfm_req.bd_addr;
          bta_dm_sec_cb.rmt_io_caps = sec_event.cfm_req.rmt_io_caps;
          bta_dm_sec_cb.loc_io_caps = sec_event.cfm_req.loc_io_caps;
          bta_dm_sec_cb.rmt_auth_req = sec_event.cfm_req.rmt_auth_req;
          bta_dm_sec_cb.loc_auth_req = sec_event.cfm_req.loc_auth_req;

          bta_dm_sec_cb.pin_dev_class = p_data->cfm_req.dev_class;
          log::info("CoD: bta_dm_sec_cb.pin_dev_class = {}",
                    dev_class_text(bta_dm_sec_cb.pin_dev_class));
          {
            const tBTM_STATUS btm_status = get_stack_rnr_interface().BTM_ReadRemoteDeviceName(
                    p_data->cfm_req.bd_addr, bta_dm_pinname_cback, BT_TRANSPORT_BR_EDR);
            switch (btm_status) {
              case tBTM_STATUS::BTM_CMD_STARTED:
                return btm_status;
              default:
                // NOTE: This will issue callback on this failure path
                log::warn("Failed to start Remote Name Request btm_status:{}",
                          btm_status_text(btm_status));
            };
          }
        }
      }

      if (BTM_SP_KEY_NOTIF_EVT == event) {
        // If the device name is not known, save bd_addr and dev_class and initiate a name request
        // with values from key_notif
        sec_event.key_notif.pairing_algorithm = p_data->key_notif.pairing_algorithm;
        if (p_data->key_notif.bd_name[0] == 0) {
          bta_dm_sec_cb.pin_evt = pin_evt;
          bta_dm_sec_cb.pin_bd_addr = p_data->key_notif.bd_addr;
          bta_dm_sec_cb.pin_dev_class = p_data->key_notif.dev_class;
          if ((get_stack_rnr_interface().BTM_ReadRemoteDeviceName(
                      p_data->key_notif.bd_addr, bta_dm_pinname_cback, BT_TRANSPORT_BR_EDR)) ==
              tBTM_STATUS::BTM_CMD_STARTED) {
            return tBTM_STATUS::BTM_CMD_STARTED;
          }
          log::warn("Failed to start Remote Name Request, addr:{}", p_data->key_notif.bd_addr);
        } else {
          sec_event.key_notif.bd_addr = p_data->key_notif.bd_addr;
          sec_event.key_notif.dev_class = p_data->key_notif.dev_class;
          bd_name_copy(sec_event.key_notif.bd_name, p_data->key_notif.bd_name);
          sec_event.key_notif.bd_name[BD_NAME_LEN] = 0;
        }
      }

      bta_dm_sec_cb.sec_cback(pin_evt, &sec_event);

      break;

    case BTM_SP_LOC_OOB_EVT:
      // BR/EDR OOB pairing is not supported with Secure Connections
      btif_dm_proc_loc_oob(BT_TRANSPORT_BR_EDR,
                           (bool)(p_data->loc_oob.status == tBTM_STATUS::BTM_SUCCESS),
                           p_data->loc_oob.c_192, p_data->loc_oob.r_192);
      break;

    case BTM_SP_RMT_OOB_EVT: {
      Octet16 c;
      Octet16 r;
      sp_rmt_result = false;
      sp_rmt_result = btif_dm_proc_rmt_oob(p_data->rmt_oob.bd_addr, &c, &r,
                                           p_data->rmt_oob.pairing_algorithm);
      log::verbose("result={}", sp_rmt_result);
      bta_dm_ci_rmt_oob(sp_rmt_result, p_data->rmt_oob.bd_addr, c, r);
      break;
    }

    default:
      status = tBTM_STATUS::BTM_NOT_AUTHORIZED;
      break;
  }
  log::verbose("dm status:{}", status);
  return status;
}

/*******************************************************************************
 *
 * Function         bta_dm_reset_sec_dev_pending
 *
 * Description      Setting the remove device pending status to false from
 *                  security device DB, when the link key notification
 *                  event comes.
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_reset_sec_dev_pending(const RawAddress& remote_bd_addr) {
  for (size_t i = 0; i < bta_dm_cb.link_db.count; i++) {
    auto& link = bta_dm_cb.link_db.links[i];
    if (link.addr == remote_bd_addr) {
      if (link.remove_dev_pending) {
        log::info("Clearing remove_dev_pending for {}", link.addr);
        link.remove_dev_pending = false;
      }
      return;
    }
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_remove_sec_dev_entry
 *
 * Description      Removes device entry from Security device DB if ACL connection with remote
 *                  device does not exist, else schedule for dev entry removal upon ACL close
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_remove_sec_dev_entry(const RawAddress& remote_bd_addr) {
  if (get_btm_client_interface().peer.BTM_IsAclConnectionUp(remote_bd_addr, BT_TRANSPORT_LE) ||
      get_btm_client_interface().peer.BTM_IsAclConnectionUp(remote_bd_addr, BT_TRANSPORT_BR_EDR)) {
    log::debug("ACL is not down. Schedule for Dev Removal when ACL closes:{}", remote_bd_addr);
    get_security_client_interface().BTM_SecClearSecurityFlags(remote_bd_addr);
    for (int i = 0; i < bta_dm_cb.link_db.count; i++) {
      auto& link = bta_dm_cb.link_db.links[i];
      if (link.addr == remote_bd_addr) {
        log::info("Setting remove_dev_pending for {}", link.addr);
        link.remove_dev_pending = TRUE;
        break;
      }
    }
  } else {
    // remote_bd_addr comes from security record, which is removed in BTM_SecDeleteDevice.
    RawAddress addr_copy = remote_bd_addr;
    bta_dm_process_remove_device_no_callback(addr_copy);
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_bond_cancel_complete_cback
 *
 * Description      Authentication complete callback from BTM
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_bond_cancel_complete_cback(tBTM_STATUS result) {
  if (bta_dm_sec_cb.sec_cback) {
    tBTA_DM_SEC sec_event = {};
    sec_event.bond_cancel_cmpl.result =
            (result == tBTM_STATUS::BTM_SUCCESS) ? BTA_SUCCESS : BTA_FAILURE;

    bta_dm_sec_cb.sec_cback(BTA_DM_BOND_CANCEL_CMPL_EVT, &sec_event);
  }
}

static void ble_io_req(const RawAddress& bd_addr, BtIoCap* p_io_cap, tBTM_OOB_DATA* p_oob_data,
                       tBTM_LE_AUTH_REQ* p_auth_req, uint8_t* p_max_key_size,
                       tBTM_LE_KEY_TYPE* p_init_key, tBTM_LE_KEY_TYPE* p_resp_key) {
  // Retrieve the properties from file system if possible
  tBTE_APPL_CFG nv_config;
  if (btif_dm_get_smp_config(&nv_config)) {
    bte_appl_cfg = nv_config;
  }

  // *p_auth_req by default is false for devices with NoInputNoOutput; true for other devices.

  if (bte_appl_cfg.ble_auth_req) {
    *p_auth_req =
            bte_appl_cfg.ble_auth_req | (bte_appl_cfg.ble_auth_req & 0x04) | ((*p_auth_req) & 0x04);
  }

  // If OOB is not supported, this call-out function does not need to do anything. Otherwise, look
  // for the OOB data associated with the address and set *p_oob_data accordingly. If the answer can
  // not be obtained right away, set *p_oob_data to BTA_OOB_UNKNOWN and call bta_dm_ci_io_req() when
  // the answer is available.

  auto auth_req = btif_dm_le_oob_auth_req(bd_addr, *p_auth_req);
  if (auth_req.has_value()) {
    *p_oob_data = true;
    *p_auth_req = auth_req.value();
  }

  // Override priority order:
  //   1. Application config
  //   2. System property
  // The override value must be valid in order to be applied.
  if (bte_appl_cfg.ble_io_cap <= kBtIoCapLeMax) {
    *p_io_cap = static_cast<BtIoCap>(bte_appl_cfg.ble_io_cap);
  } else {
    if (com_android_bluetooth_flags_btm_iocaps_sysprop_override()) {
      *p_io_cap = bta_dm_le_iocap_from_sysprop();
    }
  }

  if (bte_appl_cfg.ble_init_key <= BTM_BLE_INITIATOR_KEY_SIZE) {
    *p_init_key = bte_appl_cfg.ble_init_key;
  }

  if (bte_appl_cfg.ble_resp_key <= BTM_BLE_RESPONDER_KEY_SIZE) {
    *p_resp_key = bte_appl_cfg.ble_resp_key;
  }

  if (bte_appl_cfg.ble_max_key_size > 7 && bte_appl_cfg.ble_max_key_size <= 16) {
    *p_max_key_size = bte_appl_cfg.ble_max_key_size;
  }
}

/**
 * Returns GAP IO capabilities if defined from system property, to be used for LE Pairing.
 *
 * For backwards compatibility, defaults to BtIoCap::KEYBOARD_DISPLAY if the system property value
 * is invalid or undefined.
 */
static BtIoCap bta_dm_le_iocap_from_sysprop() {
  std::optional<android::sysprop::bluetooth::Core::gap_io_capabilities_values> sysprop_value =
          android::sysprop::bluetooth::Core::gap_io_capabilities();
  if (!sysprop_value.has_value()) {
    return BtIoCap::KEYBOARD_DISPLAY;
  }
  switch (sysprop_value.value()) {
    case android::sysprop::bluetooth::Core::gap_io_capabilities_values::NONE:
      return BtIoCap::NO_INPUT_NO_OUTPUT;
    case android::sysprop::bluetooth::Core::gap_io_capabilities_values::DISPLAY_ONLY:
      return BtIoCap::DISPLAY_ONLY;
    case android::sysprop::bluetooth::Core::gap_io_capabilities_values::DISPLAY_YESNO:
      return BtIoCap::DISPLAY_YES_NO;
    case android::sysprop::bluetooth::Core::gap_io_capabilities_values::KEYBOARD_ONLY:
      return BtIoCap::KEYBOARD_ONLY;
    case android::sysprop::bluetooth::Core::gap_io_capabilities_values::KEYBOARD_DISPLAY:
      return BtIoCap::KEYBOARD_DISPLAY;
    default:
      return BtIoCap::KEYBOARD_DISPLAY;
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_ble_smp_cback
 *
 * Description      Callback for BLE SMP
 *
 * Returns          void
 *
 ******************************************************************************/
static tBTM_STATUS bta_dm_ble_smp_cback(tBTM_LE_EVT event, const RawAddress& bda,
                                        tBTM_LE_EVT_DATA* p_data) {
  tBTM_STATUS status = tBTM_STATUS::BTM_SUCCESS;
  tBTA_DM_SEC sec_event = {};

  log::debug("addr:{},event:{}", bda, ble_evt_to_text(event));

  if (!bta_dm_sec_cb.sec_cback) {
    return tBTM_STATUS::BTM_NOT_AUTHORIZED;
  }

  DEV_CLASS dev_class = get_security_client_interface().BTM_SecReadDevClass(bda);

  switch (event) {
    case BTM_LE_IO_REQ_EVT:
      ble_io_req(bda, &p_data->io_req.io_cap, &p_data->io_req.oob_data, &p_data->io_req.auth_req,
                 &p_data->io_req.max_key_size, &p_data->io_req.init_keys,
                 &p_data->io_req.resp_keys);
      log::info("io mitm:{} oob_data:{}", p_data->io_req.auth_req, p_data->io_req.oob_data);
      break;

    case BTM_LE_CONSENT_REQ_EVT:
      sec_event.ble_req.bd_addr = bda;
      bd_name_from_char_pointer(sec_event.ble_req.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));
      sec_event.ble_req.dev_class = dev_class;
      sec_event.ble_req.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_CONSENT_REQ_EVT, &sec_event);
      break;

    case BTM_LE_SEC_REQUEST_EVT:
      sec_event.ble_req.bd_addr = bda;
      bd_name_from_char_pointer(sec_event.ble_req.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));
      sec_event.ble_req.dev_class = dev_class;
      sec_event.ble_req.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_SEC_REQ_EVT, &sec_event);
      break;

    case BTM_LE_KEY_NOTIF_EVT:
      sec_event.key_notif.bd_addr = bda;
      bd_name_from_char_pointer(sec_event.key_notif.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));
      sec_event.key_notif.dev_class = dev_class;
      sec_event.key_notif.passkey = p_data->key_notif;
      sec_event.key_notif.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_PASSKEY_NOTIF_EVT, &sec_event);
      break;

    case BTM_LE_KEY_REQ_EVT:
      sec_event.pin_req.bd_addr = bda;
      bd_name_from_char_pointer(sec_event.pin_req.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));
      sec_event.pin_req.dev_class = dev_class;
      sec_event.pin_req.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_PASSKEY_REQ_EVT, &sec_event);
      break;

    case BTM_LE_OOB_REQ_EVT:
      sec_event.rmt_oob.bd_addr = bda;
      bd_name_from_char_pointer(sec_event.rmt_oob.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));
      sec_event.rmt_oob.dev_class = dev_class;
      sec_event.rmt_oob.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_OOB_REQ_EVT, &sec_event);
      break;

    case BTM_LE_NC_REQ_EVT:
      sec_event.key_notif.bd_addr = bda;
      bd_name_from_char_pointer(sec_event.key_notif.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));
      sec_event.key_notif.dev_class = dev_class;
      sec_event.key_notif.passkey = p_data->key_notif;
      sec_event.key_notif.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_NC_REQ_EVT, &sec_event);
      break;

    case BTM_LE_SC_OOB_REQ_EVT:
      sec_event.rmt_oob.bd_addr = bda;
      sec_event.rmt_oob.pairing_algorithm = p_data->pairing_algorithm;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_SC_OOB_REQ_EVT, &sec_event);
      break;

    case BTM_LE_SC_LOC_OOB_EVT:
      tBTA_DM_LOC_OOB_DATA local_oob_data;
      local_oob_data.local_oob_c = p_data->local_oob_data.commitment;
      local_oob_data.local_oob_r = p_data->local_oob_data.randomizer;
      sec_event.local_oob_data = local_oob_data;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_SC_CR_LOC_OOB_EVT, &sec_event);
      break;

    case BTM_LE_KEY_EVT:
      sec_event.ble_key.bd_addr = bda;
      sec_event.ble_key.key_type = p_data->key.key_type;
      sec_event.ble_key.p_key_value = p_data->key.p_key_value;
      bta_dm_sec_cb.sec_cback(BTA_DM_BLE_KEY_EVT, &sec_event);
      break;

    case BTM_LE_COMPLT_EVT: {
      auto dev_info = get_btm_client_interface().peer.BTM_ReadDevInfo(bda);
      sec_event.auth_cmpl.bd_addr = bda;
      sec_event.auth_cmpl.dev_type = dev_info.device_type;
      sec_event.auth_cmpl.addr_type = dev_info.addr_type;
      bd_name_from_char_pointer(sec_event.auth_cmpl.bd_name,
                                get_security_client_interface().BTM_SecReadDevName(bda));

      sec_event.auth_cmpl.is_ctkd = p_data->complt.smp_over_br;

      if (p_data->complt.reason != SMP_SUCCESS) {
        // TODO This is not a proper use of this type
        sec_event.auth_cmpl.fail_reason = static_cast<tHCI_STATUS>(
                BTA_DM_AUTH_CONVERT_SMP_CODE(static_cast<uint8_t>(p_data->complt.reason)));

        if (get_security_client_interface().BTM_IsBonded(bda, BT_TRANSPORT_AUTO) &&
            p_data->complt.reason == SMP_CONN_TOUT && !p_data->complt.smp_over_br) {
          // Bonded device failed to encrypt - to test this remove battery from HID device right
          // after connection, but before encryption is established
          log::warn("bonded device disconnected when encrypting - no reason to unbond");
        } else {
          // Delete this device entry from Sec Dev DB
          if (!os::sdk_level::IsAtLeastC() || !btm_is_bond_lost(bda)) {
            // DO NOT remove the device entry from DB. Only user should have the option to remove.
            bta_dm_remove_sec_dev_entry(bda);
          }
        }
      } else {
        sec_event.auth_cmpl.success = true;
        if (!stack_config_get_interface()
                     ->get_pts_gatt_use_db_out_of_sync_instead_of_service_changed() &&
            !com_android_bluetooth_flags_gatt_service_changed_subscription() &&
            !p_data->complt.smp_over_br) {
          GATT_LE_ConfigServiceChangeCCC(bda, true);
        }
      }

      if (bta_dm_sec_cb.sec_cback) {
        // bta_dm_sec_cb.p_sec_cback(BTA_DM_AUTH_CMPL_EVT, &sec_event);
        bta_dm_sec_cb.sec_cback(BTA_DM_BLE_AUTH_CMPL_EVT, &sec_event);
      }

      if (bta_dm_sec_cb.ble_auth_cmpl_cback) {
        bta_dm_sec_cb.ble_auth_cmpl_cback(BTA_DM_BLE_AUTH_CMPL_EVT, &sec_event);
      }
    } break;

    case BTM_LE_ADDR_ASSOC_EVT:
      sec_event.proc_id_addr.pairing_bda = bda;
      sec_event.proc_id_addr.id_addr = p_data->id_addr_with_type.bda;
      sec_event.proc_id_addr.id_addr_type = p_data->id_addr_with_type.type;
      bta_dm_sec_cb.sec_cback(BTA_DM_LE_ADDR_ASSOC_EVT, &sec_event);
      break;

    default:
      status = tBTM_STATUS::BTM_NOT_AUTHORIZED;
      break;
  }
  return status;
}

/*******************************************************************************
 *
 * Function         bta_dm_encrypt_cback
 *
 * Description      link encryption complete callback.
 *
 * Returns         None
 *
 ******************************************************************************/
void bta_dm_encrypt_cback(RawAddress bd_addr, tBT_TRANSPORT transport, void* /* p_ref_data */,
                          tBTM_STATUS result) {
  tBTA_DM_ENCRYPT_CBACK* p_callback = nullptr;
  BtaDmLink* p_link = find_link(bd_addr, transport);
  if (p_link != nullptr) {
    p_callback = p_link->p_encrypt_cback;
    p_link->p_encrypt_cback = nullptr;
  }

  log::debug("Encrypted:{:c}, peer:{} transport:{} status:{} callback:{:c}",
             result == tBTM_STATUS::BTM_SUCCESS ? 'T' : 'F', bd_addr, bt_transport_text(transport),
             btm_status_text(result), (p_callback) ? 'T' : 'F');

  tBTA_STATUS bta_status = BTA_SUCCESS;
  switch (result) {
    case tBTM_STATUS::BTM_SUCCESS:
      break;
    case tBTM_STATUS::BTM_WRONG_MODE:
      bta_status = BTA_WRONG_MODE;
      break;
    case tBTM_STATUS::BTM_NO_RESOURCES:
      bta_status = BTA_NO_RESOURCES;
      break;
    case tBTM_STATUS::BTM_BUSY:
      bta_status = BTA_BUSY;
      break;
    default:
      bta_status = BTA_FAILURE;
      break;
  }

  if (p_callback) {
    (*p_callback)(bd_addr, transport, bta_status);
  }
}

/**This function to encrypt the link */
void bta_dm_set_encryption(const RawAddress& bd_addr, tBT_TRANSPORT transport,
                           tBTA_DM_ENCRYPT_CBACK* p_callback, tBTM_BLE_SEC_ACT sec_act) {
  if (p_callback == nullptr) {
    log::error("callback is not provided,addr:{}", bd_addr);
    return;
  }

  BtaDmLink* p_link = find_link(bd_addr, transport);
  if (p_link == nullptr) {
    log::error("Unable to find active ACL connection device:{} transport:{}", bd_addr,
               bt_transport_text(transport));
    return;
  }

  if (p_link->p_encrypt_cback) {
    log::error("Unable to start encryption as already in progress peer:{} transport:{}", bd_addr,
               bt_transport_text(transport));
    (*p_callback)(bd_addr, transport, BTA_BUSY);
    return;
  }

  if (get_security_client_interface().BTM_SetEncryption(bd_addr, transport, bta_dm_encrypt_cback,
                                                        nullptr,
                                                        sec_act) == tBTM_STATUS::BTM_CMD_STARTED) {
    p_link->p_encrypt_cback = p_callback;
    log::debug("Started encryption peer:{} transport:{}", bd_addr, bt_transport_text(transport));
  } else {
    log::error("Unable to start encryption process peer:{} transport:{}", bd_addr,
               bt_transport_text(transport));
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_ble_id_key_cback
 *
 * Description      Callback for BLE local ID keys
 *
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_ble_id_key_cback(uint8_t key_type, tBTM_BLE_LOCAL_KEYS* p_key) {
  switch (key_type) {
    case BTM_BLE_KEY_TYPE_ID:
    case BTM_BLE_KEY_TYPE_ER:
      if (bta_dm_sec_cb.sec_cback) {
        tBTA_DM_SEC dm_key = {
                .ble_id_keys = {},
        };
        memcpy(&dm_key.ble_id_keys, p_key, sizeof(tBTM_BLE_LOCAL_KEYS));

        tBTA_DM_SEC_EVT evt = (key_type == BTM_BLE_KEY_TYPE_ID) ? BTA_DM_BLE_LOCAL_IR_EVT
                                                                : BTA_DM_BLE_LOCAL_ER_EVT;
        bta_dm_sec_cb.sec_cback(evt, &dm_key);
      }
      break;

    default:
      log::verbose("Unknown key type {}", key_type);
      break;
  }
  return;
}

/*******************************************************************************
 *
 * Function         bta_dm_sirk_verification_cback
 *
 * Description      SIRK verification when pairing CSIP set member.
 *
 * Returns          void
 *
 ******************************************************************************/
static tBTM_STATUS bta_dm_sirk_verification_cback(const RawAddress& bd_addr) {
  tBTA_DM_SEC sec_event = {.ble_req = {
                                   .bd_addr = bd_addr,
                           }};

  if (bta_dm_sec_cb.sec_sirk_cback) {
    log::debug("callback called");
    bta_dm_sec_cb.sec_sirk_cback(BTA_DM_SIRK_VERIFICATION_REQ_EVT, &sec_event);
    return tBTM_STATUS::BTM_CMD_STARTED;
  }

  log::debug("no callback registered");

  return tBTM_STATUS::BTM_SUCCESS_NO_SECURITY;
}

/*******************************************************************************
 *
 * Function         bta_dm_tak_cback
 *
 * Description      TAK state change callback.
 *
 * Returns          void
 *
 ******************************************************************************/
static void bta_dm_tak_cback(const RawAddress& bd_addr, TakState state, tBTM_STATUS status) {
  if (!com_android_bluetooth_flags_encryption_using_transient_application_key()) {
    return;
  }
  tBTA_DM_SEC sec_event = {.tak_state_change = {
                                   .bd_addr = bd_addr,
                                   .state = state,
                                   .status = status,
                           }};
  if (bta_dm_sec_cb.sec_cback) {
    bta_dm_sec_cb.sec_cback(BTA_DM_TAK_STATE_CHANGE_EVT, &sec_event);
  }
}

/*******************************************************************************
 *
 * Function         bta_dm_add_blekey
 *
 * Description      This function adds a BLE Key to an security database entry.
 *                  This function shall only be called AFTER BTA_DmAddBleDevice
 *                  has been called.
 *                  It is normally called during host startup to restore all
 *                  required information stored in the NVRAM.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_dm_add_blekey(const RawAddress& bd_addr, const PairingType& pairing_type,
                       tBTM_LE_KEY_TYPE key_type, const tBTA_LE_KEY_VALUE& key) {
  tBTM_LE_KEY_VALUE btm_key = {.pairing_algorithm = pairing_type.algorithm};
  switch (key_type) {
    case BTM_LE_KEY_PENC:
      btm_key.penc_key = key.penc_key;
      break;
    case BTM_LE_KEY_PCSRK:
      btm_key.pcsrk_key = key.pcsrk_key;
      break;
    case BTM_LE_KEY_PID:
      btm_key.pid_key = key.pid_key;
      break;
    case BTM_LE_KEY_LENC:
      btm_key.lenc_key = key.lenc_key;
      break;
    case BTM_LE_KEY_LCSRK:
      btm_key.lcsrk_key = key.lcsrk_key;
      break;
    default:
      log::error("{} Unknown key type {}", bd_addr, key_type);
      return;
  }
  get_security_client_interface().BTM_SecAddBleKey(bd_addr, key_type, btm_key);
}

/*******************************************************************************
 *
 * Function         bta_dm_add_ble_device
 *
 * Description      This function adds a BLE device to an security database
 *                  entry.
 *                  It is normally called during host startup to restore all
 *                  required information stored in the NVRAM.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_dm_add_ble_device(const RawAddress& bd_addr, tBLE_ADDR_TYPE addr_type,
                           tBT_DEVICE_TYPE dev_type) {
  get_security_client_interface().BTM_SecAddBleDevice(bd_addr, dev_type, addr_type);
}

/*******************************************************************************
 *
 * Function         bta_dm_add_ble_device
 *
 * Description      This function adds a BLE device to an security database
 *                  entry.
 *                  It is normally called during host startup to restore all
 *                  required information stored in the NVRAM.
 *
 * Parameters:
 *
 ******************************************************************************/
void bta_dm_ble_passkey_reply(const RawAddress& bd_addr, bool accept, uint32_t passkey) {
  get_security_client_interface().BTM_BlePasskeyReply(
          bd_addr, accept ? tBTM_STATUS::BTM_SUCCESS : tBTM_STATUS::BTM_NOT_AUTHORIZED, passkey);
}

/** This is response to SM numeric comparison request submitted to application. */
void bta_dm_ble_confirm_reply(const RawAddress& bd_addr, bool accept) {
  get_security_client_interface().BTM_SecConfirmReqReply(
          accept ? tBTM_STATUS::BTM_SUCCESS : tBTM_STATUS::BTM_NOT_AUTHORIZED, BT_TRANSPORT_LE,
          bd_addr);
}

/** This function set the local device LE privacy settings. */
void bta_dm_ble_config_local_privacy(bool privacy_enable) { BTM_BleConfigPrivacy(privacy_enable); }

void bta_dm_ble_start_tak(const RawAddress& bd_addr, const Tak& key) {
  get_security_client_interface().BTM_BleStartTak(bd_addr, key);
}

namespace bluetooth {
namespace legacy {
namespace testing {
tBTM_STATUS bta_dm_sp_cback(tBTM_SP_EVT event, tBTM_SP_EVT_DATA* p_data) {
  return ::bta_dm_sp_cback(event, p_data);
}
}  // namespace testing
}  // namespace legacy
}  // namespace bluetooth
