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
#include <string>

#include "hci/controller.h"
#include "internal_include/bt_target.h"
#include "main/shim/entry.h"
#include "main/shim/helpers.h"
#include "osi/include/allocator.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_device_record.h"
#include "stack/btm/btm_int_types.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/btm_sec_utils.h"
#include "stack/btm/btm_security.h"
#include "stack/include/bt_psm_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_status.h"
#include "stack/include/l2cap_interface.h"
#include "stack/include/l2cap_security_interface.h"
#include "stack/include/l2cdefs.h"

using namespace bluetooth;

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

bool BtmServiceAccess::AddService(bool outgoing, const char* p_name, uint8_t service_id,
                                  uint16_t sec_level, uint16_t psm, uint32_t mx_proto_id,
                                  uint32_t mx_chan_id) {
  SecurityServiceRecord* p_srec;
  uint16_t index;
  uint16_t first_unused_record =
          BTM_SEC_MAX_SERVICE_RECORDS;  // BTM_NO_AVAIL_SEC_SERVICES in original
  bool record_allocated = false;

  log::verbose("sec_level:0x{:x}", sec_level);

  p_srec = &sec_serv_rec_[0];

  for (index = 0; index < BTM_SEC_MAX_SERVICE_RECORDS; index++, p_srec++) {
    /* Check if there is already a record for this service */
    if (p_srec->security_flags & BTM_SEC_IN_USE) {
      if (p_srec->psm == psm && p_srec->mx_proto_id == mx_proto_id &&
          service_id == p_srec->service_id && p_name &&
          (!strncmp(p_name, (char*)p_srec->orig_service_name, BT_MAX_SERVICE_NAME_LEN - 1) ||
           !strncmp(p_name, (char*)p_srec->term_service_name, BT_MAX_SERVICE_NAME_LEN - 1))) {
        record_allocated = true;
        break;
      }
    } else if (!record_allocated) {
      /* Mark the first available service record */
      *p_srec = {};
      record_allocated = true;
      first_unused_record = index;
    }
  }

  if (!record_allocated) {
    log::warn("Out of Service Records ({})", BTM_SEC_MAX_SERVICE_RECORDS);
    return false;
  }

  if (index >= BTM_SEC_MAX_SERVICE_RECORDS) {
    index = first_unused_record;
    p_srec = &sec_serv_rec_[index];
  }

  p_srec->psm = psm;
  p_srec->service_id = service_id;
  p_srec->mx_proto_id = mx_proto_id;

  if (outgoing) {
    p_srec->orig_mx_chan_id = mx_chan_id;
    osi_strlcpy((char*)p_srec->orig_service_name, p_name, BT_MAX_SERVICE_NAME_LEN + 1);
    p_srec->security_flags &= ~(BTM_SEC_OUT_ENCRYPT | BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM);

    sec_level &= ~(BTM_SEC_IN_ENCRYPT | BTM_SEC_IN_AUTHENTICATE | BTM_SEC_IN_MITM |
                   BTM_SEC_IN_MIN_16_DIGIT_PIN);

    if (btm_get_security_mode() == BTM_SEC_MODE_SP || btm_get_security_mode() == BTM_SEC_MODE_SC) {
      if (sec_level & BTM_SEC_OUT_AUTHENTICATE) {
        sec_level |= BTM_SEC_OUT_MITM;
      }
    }

    if (sec_level & BTM_SEC_OUT_ENCRYPT) {
      sec_level |= BTM_SEC_OUT_AUTHENTICATE;
    }

    p_out_serv_ = p_srec;
  } else {
    p_srec->term_mx_chan_id = mx_chan_id;
    osi_strlcpy((char*)p_srec->term_service_name, p_name, BT_MAX_SERVICE_NAME_LEN + 1);
    p_srec->security_flags &= ~(BTM_SEC_IN_ENCRYPT | BTM_SEC_IN_AUTHENTICATE | BTM_SEC_IN_MITM |
                                BTM_SEC_IN_MIN_16_DIGIT_PIN);

    sec_level &= ~(BTM_SEC_OUT_ENCRYPT | BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_MITM);

    if (btm_get_security_mode() == BTM_SEC_MODE_SP || btm_get_security_mode() == BTM_SEC_MODE_SC) {
      if (sec_level & BTM_SEC_IN_AUTHENTICATE) {
        sec_level |= BTM_SEC_IN_MITM;
      }
    }

    if (sec_level & BTM_SEC_IN_ENCRYPT) {
      sec_level |= BTM_SEC_IN_AUTHENTICATE;
    }
  }

  p_srec->security_flags |= (uint16_t)(sec_level | BTM_SEC_IN_USE);

  log::debug(
          "[{}]: id:{}, is_orig:{} psm:0x{:04x} proto_id:{} chan_id:{}  : "
          "sec:0x{:x} service_name:[{}] (up to {} chars saved)",
          index, service_id, outgoing, psm, mx_proto_id, mx_chan_id, p_srec->security_flags,
          p_name ? p_name : "null", BT_MAX_SERVICE_NAME_LEN);

  return record_allocated;
}

uint8_t BtmServiceAccess::RemoveServiceById(uint8_t service_id) {
  SecurityServiceRecord* p_srec = &sec_serv_rec_[0];
  uint8_t num_freed = 0;

  for (int i = 0; i < BTM_SEC_MAX_SERVICE_RECORDS; i++, p_srec++) {
    if ((p_srec->security_flags & BTM_SEC_IN_USE) && (p_srec->psm != BT_PSM_SDP) &&
        (!service_id || (service_id == p_srec->service_id))) {
      log::verbose("BTM_SEC_CLR[{}]: id:{}", i, service_id);
      p_srec->security_flags = 0;
      if (p_srec == p_out_serv_) {
        p_out_serv_ = nullptr;
      }
      num_freed++;
    }
  }
  return num_freed;
}

uint8_t BtmServiceAccess::RemoveServiceByPsm(uint16_t psm) {
  SecurityServiceRecord* p_srec = &sec_serv_rec_[0];
  uint8_t num_freed = 0;

  for (int i = 0; i < BTM_SEC_MAX_SERVICE_RECORDS; i++, p_srec++) {
    if ((p_srec->security_flags & BTM_SEC_IN_USE) && (p_srec->psm == psm)) {
      log::verbose("BTM_SEC_CLR[{}]: id {}", i, p_srec->service_id);
      p_srec->security_flags = 0;
      if (p_srec == p_out_serv_) {
        p_out_serv_ = nullptr;
      }
      num_freed++;
    }
  }
  log::verbose("psm:0x{:x} num_freed:{}", psm, num_freed);

  return num_freed;
}

bool BtmServiceAccess::AccessSecureServiceFromTempBond(const BtmDevice* p_device, bool outgoing,
                                                       uint16_t security_req) {
  return !outgoing && (security_req & BTM_SEC_IN_AUTHENTICATE) &&
         p_device->sec_rec.is_bond_type_temporary();
}

uint16_t BtmServiceAccess::GetLevel4Flags(uint16_t cur_security, bool outgoing) {
  uint16_t sec_level4_flags = outgoing ? BTM_SEC_OUT_LEVEL4_FLAGS : BTM_SEC_IN_LEVEL4_FLAGS;
  return cur_security | sec_level4_flags;
}

bool BtmServiceAccess::QueueServiceAccess(const RawAddress& bd_addr, uint16_t psm, bool is_orig,
                                          uint16_t security_required, tBTM_SEC_CALLBACK* callback,
                                          void* ref) {
  if (callback == nullptr) {
    log::warn("Callback is null, device: {}, psm: 0x{:04x}", bd_addr, psm);
    return false;
  }
  ServiceAccessRequest req = {
          .bd_addr = bd_addr,
          .psm = psm,
          .is_orig = is_orig,
          .rfcomm_security_requirement = security_required,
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
                                                          uint16_t security_required, bool outgoing,
                                                          tBTM_SEC_CALLBACK* p_callback,
                                                          void* p_ref_data) {
  log::debug("Checking l2cap access requirements peer:{} security:0x{:x} is_initiator:{}", bd_addr,
             security_required, outgoing);

  tBTM_STATUS rc = tBTM_STATUS::BTM_SUCCESS;
  bool chk_acp_auth_done = false;
  constexpr tBT_TRANSPORT transport = BT_TRANSPORT_BR_EDR;

  BtmDevice* p_device = btm_find_or_alloc_dev(bd_addr);

  if (p_device == nullptr) {
    log::error("No memory to allocate new p_device");
    return tBTM_STATUS::BTM_NO_RESOURCES;
  }

  p_device->hci_handle =
          get_btm_client_interface().peer.BTM_GetHCIConnHandle(bd_addr, BT_TRANSPORT_BR_EDR);

  if (!outgoing && (security_required & BTM_SEC_MODE4_LEVEL4)) {
    bool local_supports_sc = bluetooth::shim::GetController()->SupportsSecureConnections();
    if (!local_supports_sc || !p_device->SupportsSecureConnections()) {
      log::warn(
              "Policy requires mode 4 level 4, but local_support_for_sc={}, "
              "rmt_support_for_sc={}, failing connection",
              local_supports_sc, p_device->SupportsSecureConnections());
      if (p_callback) {
        (*p_callback)(bd_addr, transport, (void*)p_ref_data,
                      tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
      }
      return tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED;
    }
  }

  if (p_device->sec_rec.p_callback || BtmSecurity::Get().pairing_state_ != BTM_PAIR_STATE_IDLE) {
    log::debug("security_flags:x{:x}, sec_flags:x{:x}", security_required,
               p_device->sec_rec.sec_flags);
    rc = tBTM_STATUS::BTM_CMD_STARTED;
    if (BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SERVICE ||
        BTM_SM4_KNOWN == p_device->sm4 ||
        (BTM_SEC_IS_SM4(p_device->sm4) && (!btm_sec_upgrade_possible(p_device, outgoing)))) {
      if (outgoing) {
        if (((security_required & BTM_SEC_OUT_FLAGS) == 0) ||
            (((security_required & BTM_SEC_OUT_FLAGS) == BTM_SEC_OUT_AUTHENTICATE) &&
             btm_dev_authenticated(p_device)) ||
            (((security_required & BTM_SEC_OUT_FLAGS) ==
              (BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT)) &&
             btm_dev_encrypted(p_device))) {
          rc = tBTM_STATUS::BTM_SUCCESS;
        }
      } else {
        if (((security_required & BTM_SEC_IN_FLAGS) == 0) ||
            (((security_required & BTM_SEC_IN_FLAGS) == BTM_SEC_IN_AUTHENTICATE) &&
             btm_dev_authenticated(p_device)) ||
            (((security_required & BTM_SEC_IN_FLAGS) ==
              (BTM_SEC_IN_AUTHENTICATE | BTM_SEC_IN_ENCRYPT)) &&
             btm_dev_encrypted(p_device))) {
          if (((security_required & BTM_SEC_IN_MIN_16_DIGIT_PIN) == 0) ||
              (((security_required & BTM_SEC_IN_MIN_16_DIGIT_PIN) == BTM_SEC_IN_MIN_16_DIGIT_PIN) &&
               btm_dev_16_digit_authenticated(p_device))) {
            rc = tBTM_STATUS::BTM_SUCCESS;
          }
        }
      }

      if (rc == tBTM_STATUS::BTM_SUCCESS && (security_required & BTM_SEC_MODE4_LEVEL4) &&
          p_device->sec_rec.link_key_type != BTM_LKEY_TYPE_AUTH_COMB_P_256) {
        rc = tBTM_STATUS::BTM_CMD_STARTED;
      }

      if (rc == tBTM_STATUS::BTM_SUCCESS) {
        if (AccessSecureServiceFromTempBond(p_device, outgoing, security_required)) {
          log::error("Trying to access a secure service from a temp bonding, rejecting");
          rc = tBTM_STATUS::BTM_FAILED_ON_SECURITY;
        }

        if (p_callback) {
          (*p_callback)(bd_addr, transport, (void*)p_ref_data, rc);
        }
        return rc;
      }
    }

    l2c_service_access_pending_ = true;
    return tBTM_STATUS::BTM_CMD_STARTED;
  }

  p_device->sec_rec.required_security_flags_for_pairing = security_required;

  if (BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SP ||
      BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SC) {
    if (BTM_SEC_IS_SM4(p_device->sm4)) {
      if (outgoing) {
        security_required |= BTM_SEC_OUT_ENCRYPT;
      } else {
        chk_acp_auth_done = true;
        security_required |= BTM_SEC_IN_ENCRYPT;
      }
    } else if (!(BTM_SM4_KNOWN & p_device->sm4)) {
      log::info("Remote features have not yet been received sec_flags:0x{:02x} {}",
                p_device->sec_rec.sec_flags, (outgoing) ? "initiator" : "acceptor");

      p_device->sm4 |= BTM_SM4_REQ_PEND;
      return tBTM_STATUS::BTM_CMD_STARTED;
    }
  }

  log::verbose("sm4:0x{:x}, sec_flags:0x{:x}, security_required:0x{:x} chk:{}", p_device->sm4,
               p_device->sec_rec.sec_flags, security_required, chk_acp_auth_done);

  p_device->sec_rec.security_required = security_required;
  p_device->sec_rec.p_ref_data = p_ref_data;
  p_device->outgoing = outgoing;

  if (chk_acp_auth_done) {
    log::verbose("(SM4 to SM4) btm_sec_l2cap_access_req rspd. authenticated: x{:x}, enc: x{:x}",
                 p_device->sec_rec.sec_flags & BTM_SEC_AUTHENTICATED,
                 p_device->sec_rec.sec_flags & BTM_SEC_ENCRYPTED);

    if (!com_android_bluetooth_flags_trigger_sec_proc_on_inc_access_req()) {
      if ((0 == (p_device->sec_rec.sec_flags & BTM_SEC_AUTHENTICATED)) ||
          (0 == (p_device->sec_rec.sec_flags & BTM_SEC_ENCRYPTED))) {
        rc = tBTM_STATUS::BTM_DELAY_CHECK;
        log::info("peer should have initiated security process by now (SM4 to SM4)");
        p_device->sec_rec.p_callback = p_callback;
        p_device->sec_rec.classic_link = tSECURITY_STATE::DELAY_FOR_ENC;
        (*p_callback)(bd_addr, transport, p_ref_data, rc);

        return tBTM_STATUS::BTM_SUCCESS;
      }
    } else {
      log::debug("force fallthrough to trigger sec procedure");
    }
  }

  p_device->sec_rec.p_callback = p_callback;

  if (BTM_SEC_IS_SM4(p_device->sm4)) {
    if ((p_device->sec_rec.security_required & BTM_SEC_MODE4_LEVEL4) &&
        (p_device->sec_rec.link_key_type != BTM_LKEY_TYPE_AUTH_COMB_P_256)) {
      if ((p_device->sec_rec.sec_flags & BTM_SEC_LINK_KEY_KNOWN) != 0) {
        p_device->sm4 |= BTM_SM4_UPGRADE;
      }
      p_device->sec_rec.sec_flags &=
              ~(BTM_SEC_LINK_KEY_KNOWN | BTM_SEC_LINK_KEY_AUTHED | BTM_SEC_AUTHENTICATED);
      log::verbose("sec_flags:0x{:x}", p_device->sec_rec.sec_flags);
    } else {
      btm_sec_check_upgrade(p_device, outgoing);
    }
  }

  rc = btm_sec_execute_procedure(p_device);
  if (rc != tBTM_STATUS::BTM_CMD_STARTED) {
    log::verbose("p_device={}, clearing callback. old p_callback={}", std::format_ptr(p_device),
                 std::format_ptr(p_device->sec_rec.p_callback));
    p_device->sec_rec.p_callback = nullptr;
    (*p_callback)(bd_addr, transport, p_device->sec_rec.p_ref_data, rc);
  }

  return rc;
}

tBTM_STATUS BtmServiceAccess::L2capAccessReq(const RawAddress& bd_addr, uint16_t psm, bool outgoing,
                                             tBTM_SEC_CALLBACK* p_callback, void* p_ref_data) {
  constexpr tBT_TRANSPORT transport = BT_TRANSPORT_BR_EDR;

  log::debug("outgoing:{}, psm=0x{:04x}", outgoing, psm);

  SecurityServiceRecord* p_serv_rec = FindFirstServRec(outgoing, psm);

  if (!p_serv_rec) {
    log::warn("PSM: 0x{:04x} no application registered", psm);
    (*p_callback)(bd_addr, transport, p_ref_data, tBTM_STATUS::BTM_MODE_UNSUPPORTED);
    return tBTM_STATUS::BTM_MODE_UNSUPPORTED;
  }

  if (psm == BT_PSM_SDP) {
    log::info("No security required for SDP");
    (*p_callback)(bd_addr, transport, p_ref_data, tBTM_STATUS::BTM_SUCCESS_NO_SECURITY);
    return tBTM_STATUS::BTM_SUCCESS;
  }

  uint16_t security_required;
  if (btm_get_security_mode() == BTM_SEC_MODE_SC) {
    security_required = GetLevel4Flags(p_serv_rec->security_flags, outgoing);
  } else {
    security_required = p_serv_rec->security_flags;
  }

  return L2capAccessReqByRequirement(bd_addr, security_required, outgoing, p_callback, p_ref_data);
}

tBTM_STATUS BtmServiceAccess::RequestServiceAccess(const RawAddress& bd_addr, bool outgoing,
                                                   uint16_t security_required,
                                                   tBTM_SEC_CALLBACK* p_callback,
                                                   void* p_ref_data) {
  BtmDevice* p_device;
  tBTM_STATUS rc;
  tBT_TRANSPORT transport = BT_TRANSPORT_AUTO;
  log::debug("Multiplex access request device:{}", bd_addr);

  p_device = btm_find_or_alloc_dev(bd_addr);

  if (p_device == nullptr) {
    log::error("No memory to allocate new p_device");
    return tBTM_STATUS::BTM_NO_RESOURCES;
  }

  if (p_device->sec_rec.p_callback || BtmSecurity::Get().pairing_state_ != BTM_PAIR_STATE_IDLE) {
    log::info("Pairing in progress pairing_state:{}",
              btm_pair_state_descr(BtmSecurity::Get().pairing_state_));

    rc = tBTM_STATUS::BTM_CMD_STARTED;

    if ((BtmSecurity::Get().security_mode_ == BTM_SEC_MODE_SERVICE) ||
        (BTM_SM4_KNOWN == p_device->sm4) ||
        (BTM_SEC_IS_SM4(p_device->sm4) && (!btm_sec_upgrade_possible(p_device, outgoing)))) {
      if (outgoing) {
        if (((security_required & BTM_SEC_OUT_FLAGS) == 0) ||
            (((security_required & BTM_SEC_OUT_FLAGS) == BTM_SEC_OUT_AUTHENTICATE) &&
             btm_dev_authenticated(p_device)) ||
            (((security_required & BTM_SEC_OUT_FLAGS) ==
              (BTM_SEC_OUT_AUTHENTICATE | BTM_SEC_OUT_ENCRYPT)) &&
             btm_dev_encrypted(p_device))) {
          rc = tBTM_STATUS::BTM_SUCCESS;
        }
      } else {
        if (((security_required & BTM_SEC_IN_FLAGS) == 0) ||
            (((security_required & BTM_SEC_IN_FLAGS) == BTM_SEC_IN_AUTHENTICATE) &&
             btm_dev_authenticated(p_device)) ||
            (((security_required & BTM_SEC_IN_FLAGS) ==
              (BTM_SEC_IN_AUTHENTICATE | BTM_SEC_IN_ENCRYPT)) &&
             btm_dev_encrypted(p_device))) {
          if (((security_required & BTM_SEC_IN_MIN_16_DIGIT_PIN) == 0) ||
              (((security_required & BTM_SEC_IN_MIN_16_DIGIT_PIN) == BTM_SEC_IN_MIN_16_DIGIT_PIN) &&
               btm_dev_16_digit_authenticated(p_device))) {
            rc = tBTM_STATUS::BTM_SUCCESS;
          }
        }
      }
      if (rc == tBTM_STATUS::BTM_SUCCESS && (security_required & BTM_SEC_MODE4_LEVEL4) &&
          p_device->sec_rec.link_key_type != BTM_LKEY_TYPE_AUTH_COMB_P_256) {
        rc = tBTM_STATUS::BTM_CMD_STARTED;
      }
    }

    if (p_device->sec_rec.classic_link != tSECURITY_STATE::IDLE) {
      log::info("A pending security procedure in progress");
      rc = tBTM_STATUS::BTM_CMD_STARTED;
    }
    if (rc == tBTM_STATUS::BTM_CMD_STARTED) {
      QueueServiceAccess(bd_addr, BT_PSM_RFCOMM, outgoing, security_required, p_callback,
                         p_ref_data);
      return tBTM_STATUS::BTM_CMD_STORED;
    } else {
      if (AccessSecureServiceFromTempBond(p_device, outgoing, security_required)) {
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

  if ((!outgoing) && ((security_required & BTM_SEC_MODE4_LEVEL4) ||
                      (btm_get_security_mode() == BTM_SEC_MODE_SC))) {
    bool local_supports_sc = bluetooth::shim::GetController()->SupportsSecureConnections();
    if (!(local_supports_sc) || !(p_device->SupportsSecureConnections())) {
      log::debug("Secure Connection only mode unsupported local_SC_support:{} remote_SC_support:{}",
                 local_supports_sc, p_device->SupportsSecureConnections());
      if (p_callback) {
        (*p_callback)(bd_addr, transport, (void*)p_ref_data,
                      tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED);
      }
      return tBTM_STATUS::BTM_MODE4_LEVEL4_NOT_SUPPORTED;
    }
  }

  if (security_required & BTM_SEC_OUT_AUTHENTICATE) {
    security_required |= BTM_SEC_OUT_MITM;
  }
  if (security_required & BTM_SEC_IN_AUTHENTICATE) {
    security_required |= BTM_SEC_IN_MITM;
  }

  p_device->sec_rec.required_security_flags_for_pairing = security_required;
  p_device->sec_rec.security_required = security_required;

  if (btm_get_security_mode() == BTM_SEC_MODE_SP || btm_get_security_mode() == BTM_SEC_MODE_SC) {
    if (BTM_SEC_IS_SM4(p_device->sm4)) {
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
  return BtmServiceAccess::Get().L2capAccessReq(bd_addr, psm, outgoing, p_callback, p_ref_data);
}

tBTM_STATUS btm_sec_service_access_request(const RawAddress& bd_addr, bool outgoing,
                                           uint16_t security_required,
                                           tBTM_SEC_CALLBACK* p_callback, void* p_ref_data) {
  return BtmServiceAccess::Get().RequestServiceAccess(bd_addr, outgoing, security_required,
                                                      p_callback, p_ref_data);
}

void btm_sec_abort_access_req(const RawAddress& bd_addr) {
  BtmServiceAccess::Get().AbortAccessReq(bd_addr);
}
