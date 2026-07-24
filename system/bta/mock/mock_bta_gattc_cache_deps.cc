/******************************************************************************
 *
 *  Copyright 2026 The Android Open Source Project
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

#include "bta/gatt/bta_gattc_int.h"

tBTA_GATTC_CLCB* bta_gattc_find_clcb_by_conn_id(tCONN_ID /*conn_id*/) { return nullptr; }
void bta_gattc_op_cmpl(tBTA_GATTC_CLCB* /*p_clcb*/, tGATTC_OPTYPE /*op*/, tGATT_STATUS /*status*/,
                       tGATT_CL_COMPLETE* /*p_data*/) {}
void bta_gattc_reset_discover_st(tBTA_GATTC_SERV* /*p_srcb*/, tGATT_STATUS /*status*/) {}
tBTA_GATTC_SERV* bta_gattc_find_scb_by_cid(tCONN_ID /*conn_id*/) { return nullptr; }
void bta_gattc_sm_execute(tBTA_GATTC_CLCB* /*p_clcb*/, tBTA_GATTC_DATA /*data*/) {}
tBTA_GATTC_SERV* bta_gattc_find_srcb(const RawAddress& /*bda*/) { return nullptr; }
void bta_gattc_server_disconnected(tBTA_GATTC_SERV* /*p_srcb*/) {}
tBTA_GATTC_CLCB* bta_gattc_find_int_disconn_clcb(tCONN_ID /*conn_id*/, AppId /*app_id*/,
                                                 const RawAddress& /*remote_bda*/,
                                                 tBT_TRANSPORT /*transport*/) {
  return nullptr;
}
tBTA_GATTC_RCB* bta_gattc_cl_get_regcb(uint8_t /*client_if*/) { return nullptr; }
void bta_gattc_clcb_dealloc(tBTA_GATTC_CLCB* /*p_clcb*/) {}
tBTA_GATTC_SERV* bta_gattc_srcb_alloc(const RawAddress& /*bda*/) { return nullptr; }
tBTA_GATTC_CLCB* bta_gattc_clcb_alloc(AppId /*app_id*/, const RawAddress& /*remote_bda*/,
                                      tBT_TRANSPORT /*transport*/) {
  return nullptr;
}
