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

#pragma once

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>

#include <cstdint>
#include <functional>
#include <list>
#include <utility>

#include "internal_include/bt_target.h"

#ifndef BT_MAX_SERVICE_NAME_LEN
#define BT_MAX_SERVICE_NAME_LEN 21
#endif

#include "stack/btm/btm_sec_int_types.h"
#include "stack/btm/btm_security_record.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/btm_status.h"

class BtmDevice;

struct SecurityServiceRecord {
  uint32_t mx_proto_id;     /* Service runs over this multiplexer protocol */
  uint32_t orig_mx_chan_id; /* Channel on the multiplexer protocol */
  uint32_t term_mx_chan_id; /* Channel on the multiplexer protocol */
  uint16_t psm;             /* L2CAP PSM value */
  uint16_t security_flags;  /* Bitmap of required security features */
  uint8_t service_id;       /* Passed in authorization callback */
  uint8_t orig_service_name[BT_MAX_SERVICE_NAME_LEN + 1];
  uint8_t term_service_name[BT_MAX_SERVICE_NAME_LEN + 1];
};

struct ServiceAccessRequest {
  RawAddress bd_addr;
  uint16_t psm;
  bool is_orig;
  uint16_t rfcomm_security_requirement;
  tBTM_SEC_CALLBACK* callback;
  void* ref;
};

// Provides access control for Bluetooth multiplexing protocols.
// Used to manage security service records and authorize connections.

class BtmServiceAccess {
public:
  static BtmServiceAccess& Get();
  static bool AccessSecureServiceFromTempBond(const BtmDevice* p_device, bool outgoing,
                                              uint16_t security_req);

  void Init();
  void Free();

  SecurityServiceRecord* FindFirstServRec(bool outgoing, uint16_t psm);
  bool AddService(bool outgoing, const char* p_name, uint8_t service_id, uint16_t sec_level,
                  uint16_t psm, uint32_t mx_proto_id, uint32_t mx_chan_id);
  uint8_t RemoveServiceById(uint8_t service_id);
  uint8_t RemoveServiceByPsm(uint16_t psm);

  void CheckPendingReqs();
  void AbortAccessReq(const RawAddress& bd_addr);

  tBTM_STATUS L2capAccessReq(const RawAddress& bd_addr, uint16_t psm, bool outgoing,
                             tBT_TRANSPORT transport, tBTM_SEC_CALLBACK* p_callback,
                             void* p_ref_data);

  tBTM_STATUS RequestServiceAccess(const RawAddress& bd_addr, bool outgoing, uint16_t requirements,
                                   tBTM_SEC_CALLBACK* p_callback, void* p_ref_data);

private:
  bool l2c_service_access_pending_{false}; /* If an L2CAP service access request is pending */
  SecurityServiceRecord* p_out_serv_{nullptr};
  std::list<ServiceAccessRequest> service_access_q_ = {};
  SecurityServiceRecord sec_serv_rec_[BTM_SEC_MAX_SERVICE_RECORDS];

  struct ServiceRecordAllocResult {
    SecurityServiceRecord* record;
    uint16_t index;
  };
  ServiceRecordAllocResult FindOrAllocateServiceRecord(uint16_t psm, uint32_t mx_proto_id,
                                                       uint8_t service_id, const char* p_name);
  uint8_t RemoveService(const std::function<bool(const SecurityServiceRecord&)>& matcher);

  tBTM_STATUS L2capAccessReqByRequirement(const RawAddress& bd_addr, uint16_t requirements,
                                          bool outgoing, tBTM_SEC_CALLBACK* p_callback,
                                          void* p_ref_data);

  bool QueueServiceAccess(const RawAddress& bd_addr, uint16_t psm, bool is_orig,
                          uint16_t requirements, tBTM_SEC_CALLBACK* callback, void* ref);
};
