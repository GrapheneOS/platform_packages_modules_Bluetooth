/*
 * Copyright 2026 The Android Open Source Project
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

#define LOG_TAG "BtmServiceAccess"

#include "stack/btm/btm_service_access.h"

#include <bluetooth/log.h>
#include <bluetooth/types/bt_transport.h>
#include <com_android_bluetooth_flags.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <string>

#include "hci/controller.h"
#include "internal_include/bt_target.h"
#include "main/shim/entry.h"
#include "main/shim/helpers.h"
#include "osi/include/allocator.h"
#include "stack/btm/btm_ble_sec.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_device_record.h"
#include "stack/btm/btm_int_types.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_sec_utils.h"
#include "stack/btm/btm_security.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/btm_ble_sec_api_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_status.h"
#include "stack/include/l2cap_interface.h"
#include "stack/include/l2cap_security_interface.h"
#include "stack/include/l2cdefs.h"
#include "stack/l2cap/l2c_int.h"

using namespace bluetooth;

namespace {

uint16_t NormalizeSecurityLevel(bool outgoing, uint16_t sec_level) {
  uint16_t auth_bit = outgoing ? BTM_SEC_OUT_AUTHENTICATE : BTM_SEC_IN_AUTHENTICATE;
  uint16_t mitm_bit = outgoing ? BTM_SEC_OUT_MITM : BTM_SEC_IN_MITM;
  uint16_t enc_bit = outgoing ? BTM_SEC_OUT_ENCRYPT : BTM_SEC_IN_ENCRYPT;

  if ((btm_get_security_mode() == BTM_SEC_MODE_SP || btm_get_security_mode() == BTM_SEC_MODE_SC) &&
      (sec_level & auth_bit)) {
    sec_level |= mitm_bit;
  }
  if (sec_level & enc_bit) {
    sec_level |= auth_bit;
  }
  return sec_level;
}

uint16_t GetLevel4Flags(uint16_t cur_security, bool outgoing) {
  uint16_t sec_level4_flags = outgoing ? BTM_SEC_OUT_LEVEL4_FLAGS : BTM_SEC_IN_LEVEL4_FLAGS;
  return cur_security | sec_level4_flags;
}

bool IsOutgoingSecuritySatisfied(const BtmDevice* p_device, uint16_t requirements) {
  uint16_t out_flags = requirements & BTM_SEC_OUT_FLAGS;
  if (out_flags == 0) {
    return true;
  }
  if (out_flags == BTM_SEC_OUT_AUTHENTICATE) {
    return btm_dev_authenticated(p_device);
  }
  if (out_flags == (BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT)) {
    return btm_dev_encrypted(p_device);
  }
  return false;
}

bool IsIncomingSecuritySatisfied(const BtmDevice* p_device, uint16_t requirements) {
  uint16_t in_flags = requirements & BTM_SEC_IN_FLAGS;
  bool basic_satisfied =
          (in_flags == 0) ||
          (in_flags == BTM_SEC_IN_AUTHENTICATE && btm_dev_authenticated(p_device)) ||
          (in_flags == (BTM_SEC_IN_AUTHENTICATE | BTM_SEC_IN_ENCRYPT) &&
           btm_dev_encrypted(p_device));
  if (!basic_satisfied) {
    return false;
  }
  return !(requirements & BTM_SEC_IN_MIN_16_DIGIT_PIN) || btm_dev_16_digit_authenticated(p_device);
}

bool IsSecuritySatisfied(const BtmDevice* p_device, bool outgoing, uint16_t requirements) {
  return outgoing ? IsOutgoingSecuritySatisfied(p_device, requirements)
                  : IsIncomingSecuritySatisfied(p_device, requirements);
}

bool ScSupported(const BtmDevice* p_device) {
  bool local_supports_sc = bluetooth::shim::GetController()->SupportsSecureConnections();
  if (!local_supports_sc || !p_device->SupportsSecureConnections()) {
    log::warn("Secure Connections not supported (local:{}, remote:{})", local_supports_sc,
              p_device->SupportsSecureConnections());
    return false;
  }
  return true;
}

bool IsSecuritySatisfiedDuringPairing(const BtmDevice* p_device, bool outgoing,
                                       uint16_t requirements) {
  bool can_check =
          BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SERVICE ||
          BTM_SM4_KNOWN == p_device->sm4 ||
          (BTM_SEC_IS_SM4(p_device->sm4) && (!btm_sec_upgrade_possible(p_device, outgoing)));

  if (!can_check || !IsSecuritySatisfied(p_device, outgoing, requirements)) {
    return false;
  }
  if ((requirements & BTM_SEC_MODE4_LEVEL4) &&
      p_device->sec_rec.link_key_type != BTM_LKEY_TYPE_AUTH_COMB_P_256) {
    return false;
  }
  return true;
}

void PrepareSm4LinkKeyUpgrade(BtmDevice* p_device, bool outgoing) {
  if (!BTM_SEC_IS_SM4(p_device->sm4)) {
    return;
  }
  if ((p_device->sec_rec.security_required & BTM_SEC_MODE4_LEVEL4) &&
      (p_device->sec_rec.link_key_type != BTM_LKEY_TYPE_AUTH_COMB_P_256)) {
    if ((p_device->sec_rec.sec_flags & BTM_SEC_LINK_KEY_KNOWN) != 0) {
      p_device->sm4 |= BTM_SM4_UPGRADE;
    }
    p_device->sec_rec.sec_flags &=
            ~(BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_LINK_KEY_AUTHED | BTM_SEC_AUTHENTICATED);
    log::verbose("sec_flags:0x{:x}", p_device->sec_rec.sec_flags);
  } else {
    log::info("Already have link key; checking if link key is sufficient");
    btm_sec_check_upgrade(p_device, outgoing);
  }
}

bool HandleSm4AcceptorAuthCheck(BtmDevice* p_device, const RawAddress& bd_addr,
                                 tBT_TRANSPORT transport, tBTM_SEC_CALLBACK* p_callback,
                                 void* p_ref_data) {
  log::verbose("{} authenticated:x{:x}, enc:x{:x}", bd_addr,
               p_device->sec_rec.sec_flags & BTM_SEC_AUTHENTICATED,
               p_device->sec_rec.sec_flags & BTM_SEC_ENCRYPTED);

  if (com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req()) {
    log::debug("force fallthrough to trigger sec procedure");
    return false;
  }

  if ((0 == (p_device->sec_rec.sec_flags & BTM_SEC_AUTHENTICATED)) ||
      (0 == (p_device->sec_rec.sec_flags & BTM_SEC_ENCRYPTED))) {
    tBTM_STATUS rc = tBTM_STATUS::BTM_DELAY_CHECK;
    log::info("peer should have initiated security process by now (SM4 to SM4)");
    p_device->sec_rec.p_callback = p_callback;
    p_device->sec_rec.classic_link = tSECURITY_STATE::DELAY_FOR_ENC;
    if (p_callback) {
      (*p_callback)(bd_addr, transport, p_ref_data, rc);
    }
    return true;
  }
  return false;
}

tBTM_SEC_ACTION DetermineLeSecurityAction(const RawAddress& bdaddr, bool outgoing,
                                          uint16_t requirements) {
  tBTM_LE_AUTH_REQ auth_req = 0x00;
  uint16_t required_flags = outgoing ? BTM_SEC_OUT_FLAGS : BTM_SEC_IN_FLAGS;
  uint16_t mitm_flag = outgoing ? BTM_SEC_OUT_MITM : BTM_SEC_IN_MITM;

  if ((requirements & required_flags) == 0 && (requirements & mitm_flag) == 0) {
    log::info("No security required for {} connection", outgoing ? "outgoing" : "incoming");
    return tBTM_SEC_ACTION::OK;
  }

  if (requirements & mitm_flag) {
    auth_req |= BTM_LE_AUTH_REQ_MITM;
  }

  tBTM_BLE_SEC_REQ_ACT ble_sec_act = btm_ble_link_sec_check(bdaddr, auth_req);

  log::verbose("bdaddr:{} auth_req:{:#x} ble_sec_act:{}", bdaddr, auth_req, ble_sec_act);

  if (ble_sec_act == BTM_BLE_SEC_REQ_ACT_DISCARD) {
    return tBTM_SEC_ACTION::ENC_PENDING;
  }

  if (ble_sec_act == BTM_BLE_SEC_REQ_ACT_NONE) {
    return tBTM_SEC_ACTION::OK;
  }

  bool is_link_encrypted = get_security_client_interface().BTM_IsEncrypted(bdaddr, BT_TRANSPORT_LE);
  bool is_key_mitm = btm_is_link_key_authed(bdaddr, BT_TRANSPORT_LE);

  if (is_link_encrypted && (!(auth_req & BTM_LE_AUTH_REQ_MITM) || is_key_mitm)) {
    return tBTM_SEC_ACTION::OK;
  }

  if (auth_req & BTM_LE_AUTH_REQ_MITM) {
    return is_key_mitm ? tBTM_SEC_ACTION::ENCRYPT : tBTM_SEC_ACTION::ENCRYPT_MITM;
  }

  return tBTM_SEC_ACTION::ENCRYPT_NO_MITM;
}

}  // namespace

// Implementation of BtmServiceAccess

BtmServiceAccess& BtmServiceAccess::Get() {
  static BtmServiceAccess instance;
  return instance;
}

void BtmServiceAccess::Init() { *this = {}; }

void BtmServiceAccess::Free() { service_access_q_.clear(); }

SecurityServiceRecord* BtmServiceAccess::FindFirstServRec(bool outgoing, uint16_t psm) {
  SecurityServiceRecord* p_serv_rec = &sec_serv_rec_[0];

  if (outgoing && p_out_serv_ && p_out_serv_->psm == psm) {
    /* If this is outgoing connection and the PSM matches p_out_serv_,
     * use it as the current service */
    return p_out_serv_;
  }

  /* otherwise, just find the first record with the specified PSM */
  for (int i = 0; i < BTM_SEC_MAX_SERVICE_RECORDS; i++, p_serv_rec++) {
    if ((p_serv_rec->security_flags & BTM_SEC_IN_USE) && (p_serv_rec->psm == psm)) {
      return p_serv_rec;
    }
  }
  return nullptr;
}

BtmServiceAccess::ServiceRecordAllocResult BtmServiceAccess::FindOrAllocateServiceRecord(
        uint16_t psm, uint32_t mx_proto_id, uint8_t service_id, const char* p_name) {
  uint16_t first_unused_index = BTM_SEC_MAX_SERVICE_RECORDS;

  for (uint16_t i = 0; i < BTM_SEC_MAX_SERVICE_RECORDS; i++) {
    SecurityServiceRecord* p_srec = &sec_serv_rec_[i];
    if (p_srec->security_flags & BTM_SEC_IN_USE) {
      if (p_srec->psm == psm && p_srec->mx_proto_id == mx_proto_id &&
          service_id == p_srec->service_id && p_name &&
          (!strncmp(p_name, (char*)p_srec->orig_service_name, BT_MAX_SERVICE_NAME_LEN - 1) ||
           !strncmp(p_name, (char*)p_srec->term_service_name, BT_MAX_SERVICE_NAME_LEN - 1))) {
        return {.record = p_srec, .index = i};
      }
    } else if (first_unused_index == BTM_SEC_MAX_SERVICE_RECORDS) {
      first_unused_index = i;
    }
  }

  if (first_unused_index < BTM_SEC_MAX_SERVICE_RECORDS) {
    SecurityServiceRecord* p_srec = &sec_serv_rec_[first_unused_index];
    *p_srec = {};
    return {.record = p_srec, .index = first_unused_index};
  }

  return {.record = nullptr, .index = BTM_SEC_MAX_SERVICE_RECORDS};
}

bool BtmServiceAccess::AddService(bool outgoing, const char* p_name, uint8_t service_id,
                                  uint16_t sec_level, uint16_t psm, uint32_t mx_proto_id,
                                  uint32_t mx_chan_id) {
  log::verbose("sec_level:0x{:x}", sec_level);

  auto [p_srec, index] = FindOrAllocateServiceRecord(psm, mx_proto_id, service_id, p_name);
  if (p_srec == nullptr) {
    log::warn("Out of Service Records ({})", BTM_SEC_MAX_SERVICE_RECORDS);
    return false;
  }

  p_srec->psm = psm;
  p_srec->service_id = service_id;
  p_srec->mx_proto_id = mx_proto_id;

  constexpr uint16_t kOutMask = BTM_SEC_OUT_ENCRYPT | BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM;
  constexpr uint16_t kInMask = BTM_SEC_IN_ENCRYPT | BTM_SEC_IN_AUTHENTICATE | BTM_SEC_IN_MITM |
                               BTM_SEC_IN_MIN_16_DIGIT_PIN;

  if (outgoing) {
    p_srec->orig_mx_chan_id = mx_chan_id;
    osi_strlcpy((char*)p_srec->orig_service_name, p_name, BT_MAX_SERVICE_NAME_LEN + 1);
    p_srec->security_flags &= ~kOutMask;
    sec_level &= ~kInMask;
    p_out_serv_ = p_srec;
  } else {
    p_srec->term_mx_chan_id = mx_chan_id;
    osi_strlcpy((char*)p_srec->term_service_name, p_name, BT_MAX_SERVICE_NAME_LEN + 1);
    p_srec->security_flags &= ~kInMask;
    sec_level &= ~kOutMask;
  }

  sec_level = NormalizeSecurityLevel(outgoing, sec_level);
  p_srec->security_flags |= (uint16_t)(sec_level | BTM_SEC_IN_USE);

  log::debug(
          "[{}]: id:{}, is_orig:{} psm:0x{:04x} proto_id:{} chan_id:{}  : "
          "sec:0x{:x} service_name:[{}] (up to {} chars saved)",
          index, service_id, outgoing, psm, mx_proto_id, mx_chan_id, p_srec->security_flags,
          p_name ? p_name : "null", BT_MAX_SERVICE_NAME_LEN);

  return true;
}

uint8_t BtmServiceAccess::RemoveServiceById(uint8_t service_id) {
  return RemoveService([service_id](const SecurityServiceRecord& rec) {
    if (rec.psm != BT_PSM_SDP && (!service_id || service_id == rec.service_id)) {
      log::verbose("id:{}", service_id);
      return true;
    }
    return false;
  });
}

uint8_t BtmServiceAccess::RemoveServiceByPsm(uint16_t psm) {
  uint8_t num_freed = RemoveService([psm](const SecurityServiceRecord& rec) {
    if (rec.psm == psm) {
      log::verbose("id {}", rec.service_id);
      return true;
    }
    return false;
  });
  log::verbose("psm:0x{:x} num_freed:{}", psm, num_freed);
  return num_freed;
}

bool BtmServiceAccess::AccessSecureServiceFromTempBond(const BtmDevice* p_device, bool outgoing,
                                                       uint16_t security_req) {
  return !outgoing && (security_req & BTM_SEC_IN_AUTHENTICATE) &&
         p_device->sec_rec.is_bond_type_temporary();
}

uint8_t BtmServiceAccess::RemoveService(std::function<bool(const SecurityServiceRecord&)> matcher) {
  uint8_t num_freed = 0;
  for (auto& rec : sec_serv_rec_) {
    if ((rec.security_flags & BTM_SEC_IN_USE) && matcher(rec)) {
      rec.security_flags = 0;
      if (&rec == p_out_serv_) {
        p_out_serv_ = nullptr;
      }
      num_freed++;
    }
  }
  return num_freed;
}

bool BtmServiceAccess::QueueServiceAccess(const RawAddress& bd_addr, uint16_t psm, bool is_orig,
                                          uint16_t requirements, tBTM_SEC_CALLBACK* callback,
                                          void* ref) {
  if (callback == nullptr) {
    log::warn("Callback is null, device: {}, psm: 0x{:04x}", bd_addr, psm);
    return false;
  }
  ServiceAccessRequest req = {
          .bd_addr = bd_addr,
          .psm = psm,
          .is_orig = is_orig,
          .rfcomm_security_requirement = requirements,
          .callback = callback,
          .ref = ref,
  };

  auto& q = service_access_q_;
  auto comparator = [req](const ServiceAccessRequest& other) {
    return req.bd_addr == other.bd_addr && req.psm == other.psm && req.is_orig == other.is_orig &&
           req.rfcomm_security_requirement == other.rfcomm_security_requirement &&
           req.callback == other.callback && req.ref == other.ref;
  };
  if (std::find_if(q.begin(), q.end(), comparator) != q.end()) {
    log::verbose("Service access request already present, device: {}, psm: 0x{:04x}", bd_addr, psm);
    return false;
  }

  q.push_back(req);
  return true;
}

// This function needs BtmSecurity elements, so we use BtmSecurity::Get() internally.
tBTM_STATUS BtmServiceAccess::L2capAccessReqByRequirement(const RawAddress& bd_addr,
                                                          uint16_t requirements, bool outgoing,
                                                          tBTM_SEC_CALLBACK* p_callback,
                                                          void* p_ref_data) {
  log::debug("Checking l2cap access requirements peer:{} security:0x{:x} is_initiator:{}", bd_addr,
             requirements, outgoing);

  constexpr tBT_TRANSPORT transport = BT_TRANSPORT_BR_EDR;

  BtmDevice* p_device = btm_find_or_alloc_dev(bd_addr);
  if (p_device == nullptr) {
    log::error("No memory to allocate new p_device");
    return tBTM_STATUS::BTM_NO_RESOURCES;
  }

  p_device->hci_handle =
          get_btm_client_interface().peer.BTM_GetHCIConnHandle(bd_addr, BT_TRANSPORT_BR_EDR);

  if (!outgoing && (requirements & BTM_SEC_MODE4_LEVEL4)) {
    if (!ScSupported(p_device)) {
      if (p_callback) {
        (*p_callback)(bd_addr, transport, (void*)p_ref_data,
                      tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
      }
      return tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED;
    }
  }

  if (p_device->sec_rec.p_callback || BtmSecurity::Get().pairing_state_ != BTM_PAIR_STATE_IDLE) {
    log::debug("security_flags:x{:x}, sec_flags:x{:x}", requirements, p_device->sec_rec.sec_flags);
    tBTM_STATUS rc = IsSecuritySatisfiedDuringPairing(p_device, outgoing, requirements)
                             ? tBTM_STATUS::BTM_SUCCESS
                             : tBTM_STATUS::BTM_CMD_STARTED;

    if (rc == tBTM_STATUS::BTM_SUCCESS) {
      if (AccessSecureServiceFromTempBond(p_device, outgoing, requirements)) {
        log::error("Trying to access a secure service from a temp bonding, rejecting");
        rc = tBTM_STATUS::BTM_FAILED_ON_SECURITY;
      }
      if (p_callback) {
        (*p_callback)(bd_addr, transport, (void*)p_ref_data, rc);
      }
      return rc;
    }

    l2c_service_access_pending_ = true;
    return tBTM_STATUS::BTM_CMD_STARTED;
  }

  p_device->sec_rec.required_security_flags_for_pairing = requirements;
  bool chk_acp_auth_done = false;

  if (BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SP ||
      BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SC) {
    if (BTM_SEC_IS_SM4(p_device->sm4)) {
      if (outgoing) {
        requirements |= BTM_SEC_OUT_ENCRYPT;
      } else {
        chk_acp_auth_done = true;
        requirements |= BTM_SEC_IN_ENCRYPT;
      }
    } else if (!(BTM_SM4_KNOWN & p_device->sm4)) {
      log::info("Remote features have not yet been received sec_flags:0x{:02x} {}",
                p_device->sec_rec.sec_flags, (outgoing) ? "initiator" : "acceptor");
      p_device->sm4 |= BTM_SM4_REQ_PEND;
      return tBTM_STATUS::BTM_CMD_STARTED;
    }
  }

  log::verbose("sm4:0x{:x}, sec_flags:0x{:x}, requirements:0x{:x} chk:{}", p_device->sm4,
               p_device->sec_rec.sec_flags, requirements, chk_acp_auth_done);

  p_device->sec_rec.security_required = requirements;
  p_device->sec_rec.p_ref_data = p_ref_data;
  p_device->outgoing = outgoing;

  if (chk_acp_auth_done &&
      HandleSm4AcceptorAuthCheck(p_device, bd_addr, transport, p_callback, p_ref_data)) {
    return tBTM_STATUS::BTM_SUCCESS;
  }

  p_device->sec_rec.p_callback = p_callback;
  PrepareSm4LinkKeyUpgrade(p_device, outgoing);

  tBTM_STATUS rc = btm_sec_execute_procedure(p_device);
  if (rc != tBTM_STATUS::BTM_CMD_STARTED) {
    log::verbose("p_device={}, clearing callback. old p_callback={}", std::format_ptr(p_device),
                 std::format_ptr(p_device->sec_rec.p_callback));
    p_device->sec_rec.p_callback = nullptr;
    if (p_callback) {
      (*p_callback)(bd_addr, transport, p_device->sec_rec.p_ref_data, rc);
    }
  }

  return rc;
}

tBTM_STATUS BtmServiceAccess::L2capAccessReq(const RawAddress& bd_addr, uint16_t psm, bool outgoing,
                                             tBT_TRANSPORT transport, tBTM_SEC_CALLBACK* p_callback,
                                             void* p_ref_data) {
  log::debug("outgoing:{}, psm=0x{:04x}, transport:{}", outgoing, psm,
             bt_transport_text(transport));

  SecurityServiceRecord* p_serv_rec = FindFirstServRec(outgoing, psm);

  if (!p_serv_rec) {
    log::warn("PSM: 0x{:04x} no application registered", psm);
    if (p_callback) {
      (*p_callback)(bd_addr, transport, p_ref_data, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
    }
    return (transport == BT_TRANSPORT_LE) ? tBTM_STATUS::BTM_ILLEGAL_VALUE
                                          : tBTM_STATUS::BTM_MODE_UNSUPPORTED;
  }

  if (transport == BT_TRANSPORT_BR_EDR) {
    if (psm == BT_PSM_SDP) {
      log::info("No security required for SDP");
      if (p_callback) {
        (*p_callback)(bd_addr, transport, p_ref_data, tBTM_STATUS::BTM_SUCCESS_NO_SECURITY);
      }
      return tBTM_STATUS::BTM_SUCCESS;
    }

    uint16_t requirements;
    if (btm_get_security_mode() == BTM_SEC_MODE_SC) {
      requirements = GetLevel4Flags(p_serv_rec->security_flags, outgoing);
    } else {
      requirements = p_serv_rec->security_flags;
    }

    return L2capAccessReqByRequirement(bd_addr, requirements, outgoing, p_callback, p_ref_data);
  }

  // BT_TRANSPORT_LE
  bool is_encrypted = get_security_client_interface().BTM_IsEncrypted(bd_addr, BT_TRANSPORT_LE);
  bool is_bonded = get_security_client_interface().BTM_IsBonded(bd_addr, BT_TRANSPORT_LE);

  if (!outgoing) {
    uint16_t sec_flags = p_serv_rec->security_flags;
    if ((sec_flags & BTM_SEC_IN_ENCRYPT) && !is_encrypted) {
      log::error("BTM_NOT_ENCRYPTED. service security_flags=0x{:x}", sec_flags);
      return tBTM_STATUS::BTM_NOT_ENCRYPTED;
    }
    if ((sec_flags & BTM_SEC_IN_AUTHENTICATE) && !is_bonded) {
      log::error("tBTM_STATUS::BTM_NOT_AUTHENTICATED. service security_flags=0x{:x}", sec_flags);
      return tBTM_STATUS::BTM_NOT_AUTHENTICATED;
    }
    /* TODO: When security is required, then must check that the key size of our
       service is equal or smaller than the incoming connection key size. */
  }

  tBTM_SEC_ACTION sec_act =
          DetermineLeSecurityAction(bd_addr, outgoing, p_serv_rec->security_flags);

  tBTM_BLE_SEC_ACT ble_sec_act = BTM_BLE_SEC_NONE;

  switch (sec_act) {
    case tBTM_SEC_ACTION::OK:
      log::debug("Security met");
      if (p_callback) {
        p_callback(bd_addr, BT_TRANSPORT_LE, p_ref_data, tBTM_STATUS::BTM_SUCCESS);
      }
      break;

    case tBTM_SEC_ACTION::ENCRYPT:
      log::debug("Encryption needs to be done");
      ble_sec_act = BTM_BLE_SEC_ENCRYPT;
      break;

    case tBTM_SEC_ACTION::ENCRYPT_MITM:
      log::debug("Pairing with MITM needs to be done");
      ble_sec_act = BTM_BLE_SEC_ENCRYPT_MITM;
      break;

    case tBTM_SEC_ACTION::ENCRYPT_NO_MITM:
      log::debug("Pairing with No MITM needs to be done");
      ble_sec_act = BTM_BLE_SEC_ENCRYPT_NO_MITM;
      break;

    case tBTM_SEC_ACTION::ENC_PENDING:
      log::debug("Encryption pending");
      break;
  }

  if (ble_sec_act == BTM_BLE_SEC_NONE && sec_act != tBTM_SEC_ACTION::ENC_PENDING) {
    return tBTM_STATUS::BTM_SUCCESS;
  }

  l2cble_update_sec_act(bd_addr, sec_act);

  get_security_client_interface().BTM_SetEncryption(bd_addr, BT_TRANSPORT_LE, p_callback,
                                                    p_ref_data, ble_sec_act);

  return tBTM_STATUS::BTM_SUCCESS;
}

tBTM_STATUS BtmServiceAccess::RequestServiceAccess(const RawAddress& bd_addr, bool outgoing,
                                                   uint16_t requirements,
                                                   tBTM_SEC_CALLBACK* p_callback,
                                                   void* p_ref_data) {
  BtmDevice* p_device = btm_find_or_alloc_dev(bd_addr);
  if (p_device == nullptr) {
    log::error("No memory to allocate new p_device");
    return tBTM_STATUS::BTM_NO_RESOURCES;
  }

  tBTM_STATUS rc;
  tBT_TRANSPORT transport = BT_TRANSPORT_AUTO;
  log::debug("Multiplex access request device:{}", bd_addr);

  if (p_device->sec_rec.p_callback || BtmSecurity::Get().pairing_state_ != BTM_PAIR_STATE_IDLE) {
    log::info("Pairing in progress pairing_state:{}",
              btm_pair_state_descr(BtmSecurity::Get().pairing_state_));

    rc = IsSecuritySatisfiedDuringPairing(p_device, outgoing, requirements)
                 ? tBTM_STATUS::BTM_SUCCESS
                 : tBTM_STATUS::BTM_CMD_STARTED;

    if (p_device->sec_rec.classic_link != tSECURITY_STATE::IDLE) {
      log::info("A pending security procedure in progress");
      rc = tBTM_STATUS::BTM_CMD_STARTED;
    }
    if (rc == tBTM_STATUS::BTM_CMD_STARTED) {
      QueueServiceAccess(bd_addr, BT_PSM_RFCOMM, outgoing, requirements, p_callback, p_ref_data);
      return tBTM_STATUS::BTM_CMD_STORED;
    } else {
      if (AccessSecureServiceFromTempBond(p_device, outgoing, requirements)) {
        log::error("Trying to access a secure rfcomm service from a temp bonding, rejecting");
        rc = tBTM_STATUS::BTM_FAILED_ON_SECURITY;
      }
      if (p_callback) {
        log::debug("Notifying client that security access has been granted");
        (*p_callback)(bd_addr, transport, p_ref_data, rc);
      }
    }
    return rc;
  }

  if ((!outgoing) &&
      ((requirements & BTM_SEC_MODE4_LEVEL4) || (btm_get_security_mode() == BTM_SEC_MODE_SC))) {
    if (!ScSupported(p_device)) {
      if (p_callback) {
        (*p_callback)(bd_addr, transport, (void*)p_ref_data,
                      tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
      }
      return tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED;
    }
  }

  if (requirements & BTM_SEC_OUT_AUTHENTICATE) {
    requirements |= BTM_SEC_OUT_MITM;
  }
  if (requirements & BTM_SEC_IN_AUTHENTICATE) {
    requirements |= BTM_SEC_IN_MITM;
  }

  p_device->sec_rec.required_security_flags_for_pairing = requirements;
  p_device->sec_rec.security_required = requirements;

  if (btm_get_security_mode() == BTM_SEC_MODE_SP || btm_get_security_mode() == BTM_SEC_MODE_SC) {
    PrepareSm4LinkKeyUpgrade(p_device, outgoing);
  }

  p_device->outgoing = outgoing;
  p_device->sec_rec.p_callback = p_callback;
  p_device->sec_rec.p_ref_data = p_ref_data;

  rc = btm_sec_execute_procedure(p_device);
  log::debug("Started security procedure peer:{} btm_status:{}", p_device->RemoteAddress(),
             btm_status_text(rc));
  if (rc != tBTM_STATUS::BTM_CMD_STARTED) {
    if (p_callback) {
      p_device->sec_rec.p_callback = nullptr;
      (*p_callback)(bd_addr, transport, p_ref_data, rc);
    }
  }

  return rc;
}

void BtmServiceAccess::CheckPendingReqs() {
  if (BtmSecurity::Get().pairing_state_ != BTM_PAIR_STATE_IDLE) {
    log::warn("Busy state {} device {}", btm_pair_state_descr(BtmSecurity::Get().pairing_state_),
              BtmSecurity::Get().link_spec_);
    return;
  }

  if (l2c_service_access_pending_) {
    l2c_service_access_pending_ = false;
    l2cu_resubmit_pending_sec_req(nullptr);
  }

  auto predicate = [](const ServiceAccessRequest& req) {
    if (!get_btm_client_interface().peer.BTM_IsAclConnectionUp(req.bd_addr, BT_TRANSPORT_BR_EDR)) {
      log::debug(
              "Ignoring service access request for disconnected device {} psm:0x{:04x} is_orig:{}",
              req.bd_addr, req.psm, req.is_orig);
      return true;
    }

    if (BtmServiceAccess::Get().RequestServiceAccess(req.bd_addr, req.is_orig,
                                                     req.rfcomm_security_requirement, req.callback,
                                                     req.ref) != tBTM_STATUS::BTM_CMD_STORED) {
      log::debug("Service access request concluded or started for {} psm:0x{:04x} is_orig:{}",
                 req.bd_addr, req.psm, req.is_orig);
      return true;
    }

    return false;
  };
  service_access_q_.remove_if(predicate);
}

void BtmServiceAccess::AbortAccessReq(const RawAddress& bd_addr) {
  BtmDevice* p_device = btm_get_dev(bd_addr);

  if (!p_device) {
    return;
  }

  if (p_device->sec_rec.classic_link != tSECURITY_STATE::AUTHORIZING &&
      p_device->sec_rec.classic_link != tSECURITY_STATE::AUTHENTICATING) {
    return;
  }

  p_device->sec_rec.classic_link = tSECURITY_STATE::IDLE;

  log::verbose("clearing callback. p_device={}, p_callback={}", std::format_ptr(p_device),
               std::format_ptr(p_device->sec_rec.p_callback));
  p_device->sec_rec.p_callback = nullptr;
}

// C-style API wrappers

bool btm_set_security_level(bool outgoing, const char* p_name, uint8_t service_id,
                            uint16_t sec_level, uint16_t psm, uint32_t mx_proto_id,
                            uint32_t mx_chan_id) {
  return BtmServiceAccess::Get().AddService(outgoing, p_name, service_id, sec_level, psm,
                                            mx_proto_id, mx_chan_id);
}

uint8_t btm_sec_clr_service(uint8_t service_id) {
  return BtmServiceAccess::Get().RemoveServiceById(service_id);
}

uint8_t btm_sec_clr_service_by_psm(uint16_t psm) {
  return BtmServiceAccess::Get().RemoveServiceByPsm(psm);
}

tBTM_STATUS btm_sec_l2cap_access_req(const RawAddress& bd_addr, uint16_t psm, bool outgoing,
                                     tBTM_SEC_CALLBACK* p_callback, void* p_ref_data) {
  return BtmServiceAccess::Get().L2capAccessReq(bd_addr, psm, outgoing, BT_TRANSPORT_BR_EDR,
                                                p_callback, p_ref_data);
}

tBTM_STATUS btm_sec_service_access_request(const RawAddress& bd_addr, bool outgoing,
                                           uint16_t requirements, tBTM_SEC_CALLBACK* p_callback,
                                           void* p_ref_data) {
  return BtmServiceAccess::Get().RequestServiceAccess(bd_addr, outgoing, requirements, p_callback,
                                                      p_ref_data);
}

void btm_sec_abort_access_req(const RawAddress& bd_addr) {
  BtmServiceAccess::Get().AbortAccessReq(bd_addr);
}
