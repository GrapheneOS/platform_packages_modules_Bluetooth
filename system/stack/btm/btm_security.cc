/*
 * Copyright 2023 The Android Open Source Project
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
 */

#define LOG_TAG "BtmSecurity"

#include "stack/btm/btm_security.h"

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <com_android_bluetooth_flags.h>

#include <cstdint>

#include "internal_include/stack_config.h"
#include "osi/include/allocator.h"
#include "osi/include/list.h"
#include "stack/btm/btm_dev.h"
#include "stack/btm/btm_device_record.h"
#include "stack/include/bt_psm_types.h"

using namespace bluetooth;

BtmSecurity& BtmSecurity::Get() {
  static BtmSecurity control_block;
  return control_block;
}

void BtmSecurity::Init() {
  Init(stack_config_get_interface()->get_pts_secure_only_mode() ? BTM_SEC_MODE_SC
                                                                : BTM_SEC_MODE_SP);
}

void BtmSecurity::Init(uint8_t initial_security_mode) {
  *this = {};

  connecting_bda_ = RawAddress::kEmpty;
  connecting_dc_ = kDevClassEmpty;
  sec_collision_timer_ = alarm_new("btm.sec_collision_timer_");
  pairing_timer_ = alarm_new("btm.pairing_timer_");
  security_mode_ = initial_security_mode;
  log::debug("BtmSecurity initialized with mode: {}",
             security_mode_text(static_cast<tSECURITY_MODE>(initial_security_mode)));
  link_spec_.addrt.bda = RawAddress::kAny;
}

void BtmSecurity::Free() {
  enc_request_q_.clear();

  device_records_ = {};

  alarm_free(sec_collision_timer_);
  sec_collision_timer_ = nullptr;

  alarm_free(pairing_timer_);
  pairing_timer_ = nullptr;
}

const BtmSecurityRecord* BtmSecurity::findSecRec(const RawAddress bd_addr) const {
  const BtmDevice* p_device = btm_find_dev(bd_addr);
  if (p_device != nullptr) {
    return &p_device->sec_rec;
  }
  return nullptr;
}

bool BtmSecurity::IsDeviceEncrypted(const RawAddress bd_addr, tBT_TRANSPORT transport) {
  const BtmSecurityRecord* sec_rec = findSecRec(bd_addr);
  if (sec_rec) {
    if (transport == BT_TRANSPORT_BR_EDR) {
      return sec_rec->is_device_encrypted();
    } else if (transport == BT_TRANSPORT_LE) {
      return sec_rec->is_le_device_encrypted();
    }
    log::error("unknown transport:{}", bt_transport_text(transport));
    return false;
  }

  log::error("unknown device:{}", bd_addr);
  return false;
}

bool BtmSecurity::IsTakEncrypted(const RawAddress bd_addr) const {
  const BtmSecurityRecord* sec_rec = findSecRec(bd_addr);
  if (sec_rec == nullptr) {
    log::error("unknown device:{}", bd_addr);
    return false;
  }
  return sec_rec->is_le_tak_encrypted();
}

bool BtmSecurity::IsLinkKeyAuthenticated(const RawAddress bd_addr, tBT_TRANSPORT transport) {
  const BtmSecurityRecord* sec_rec = findSecRec(bd_addr);
  if (sec_rec) {
    if (transport == BT_TRANSPORT_BR_EDR) {
      return sec_rec->is_link_key_authenticated();
    } else if (transport == BT_TRANSPORT_LE) {
      return sec_rec->is_le_link_key_authenticated();
    }
    log::error("unknown transport:{}", bt_transport_text(transport));
    return false;
  }

  log::error("unknown device:{}", bd_addr);
  return false;
}

bool BtmSecurity::IsDeviceAuthenticated(const RawAddress bd_addr, tBT_TRANSPORT transport) {
  const BtmSecurityRecord* sec_rec = findSecRec(bd_addr);
  if (sec_rec) {
    if (transport == BT_TRANSPORT_BR_EDR) {
      return sec_rec->is_device_authenticated();
    } else if (transport == BT_TRANSPORT_LE) {
      return sec_rec->is_le_device_authenticated();
    }
    log::error("unknown transport:{}", bt_transport_text(transport));
    return false;
  }

  log::error("unknown device:{}", bd_addr);
  return false;
}

bool BtmSecurity::IsDeviceBonded(const RawAddress bd_addr, tBT_TRANSPORT transport) {
  const BtmSecurityRecord* sec_rec = findSecRec(bd_addr);
  if (sec_rec == nullptr) {
    log::verbose("No record for {}", bd_addr);
    return false;
  }

  return sec_rec->is_bonded(transport);
}

// TODO: b/502092381 - See if we need to remove this, and replace all the instances with actual
// functionality as the callbacks are invoked only from single place so do that inline.
// This is similar to list_foreach, but for array.
BtmDevice* BtmSecurity::for_each_dev_rec(sec_dev_rec_iter_cb cb, void* context) {
  log::assert_that(cb != nullptr, "assert failed: callback is null.");

  for (BtmDevice& device : device_records_) {
    if (device.IsInitialized() && !cb(&device, context)) {
      return &device;
    }
  }
  return nullptr;
}

bool BtmSecurity::ResetLinkKeyRequestTimer() {
  if (lk_req_timer_ != nullptr) {
    log::debug("Resetting Link Key Request Timer");
    alarm_free(lk_req_timer_);
    lk_req_timer_ = nullptr;
    return true;
  }
  return false;
}
