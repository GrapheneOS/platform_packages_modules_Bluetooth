/*
 * Copyright 2020 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

#include <gmock/gmock.h>

#include <cstdint>
#include <vector>

#include "stack/include/btm_iso_api.h"
#include "stack/include/btm_iso_api_types.h"

struct MockIsoManager {
public:
  static MockIsoManager* GetInstance();

  MockIsoManager() = default;
  MockIsoManager(const MockIsoManager&) = delete;
  MockIsoManager& operator=(const MockIsoManager&) = delete;

  virtual ~MockIsoManager() = default;

  // clang-format off
  MOCK_METHOD((bluetooth::hci::iso_manager::IsoClientHandle), RegisterCallbacks,
              (bluetooth::hci::iso_manager::IsoManagerCallbacks callbacks),
              (const));
  MOCK_METHOD((void), DeregisterCallbacks,
              (bluetooth::hci::iso_manager::IsoClientHandle client_handle),
              (const));
  MOCK_METHOD((void), CreateCig,
              (bluetooth::hci::iso_manager::IsoClientHandle client_handle, uint8_t cig_id,
               struct bluetooth::hci::iso_manager::cig_create_params cig_params));
  MOCK_METHOD((void), ReconfigureCig,
              (uint8_t cig_id, struct bluetooth::hci::iso_manager::cig_create_params cig_params));
  MOCK_METHOD((void), RemoveCig, (uint8_t cig_id, bool force));
  MOCK_METHOD((void), EstablishCis,
              (struct bluetooth::hci::iso_manager::cis_establish_params conn_params));
  MOCK_METHOD((void), DisconnectCis, (uint16_t cis_handle, uint8_t reason));
  MOCK_METHOD((int), GetNumberOfActiveIso, ());
  MOCK_METHOD((void), SetupIsoDataPath,
              (uint16_t conn_handle,
               struct bluetooth::hci::iso_manager::iso_data_path_params path_params));
  MOCK_METHOD((void), RemoveIsoDataPath, (uint16_t conn_handle, uint8_t data_path_dir));
  MOCK_METHOD((void), SendIsoData, (uint16_t conn_handle, const uint8_t* data, uint16_t data_len));
  MOCK_METHOD((uint16_t), GetTxNextSeqNb, (uint16_t conn_handle));
  MOCK_METHOD((void), ReadIsoLinkQuality, (uint16_t conn_handle));
  MOCK_METHOD((void), CreateBig,
              (bluetooth::hci::iso_manager::IsoClientHandle client_handle, uint8_t big_handle,
               struct bluetooth::hci::iso_manager::big_create_params big_params));
  MOCK_METHOD((void), TerminateBig, (uint8_t big_handle, uint8_t reason));
  MOCK_METHOD((void), BigCreateSync,
              (bluetooth::hci::iso_manager::IsoClientHandle client_handle,
               struct bluetooth::hci::iso_manager::big_create_sync_params sync_params));
  MOCK_METHOD((void), BigTerminateSync, (uint8_t big_handle));
  MOCK_METHOD((void), SetDefaultCisUpdateOffset, (uint16_t update_offset));
  MOCK_METHOD((void), AddCigConfig,
              (uint8_t cig_id,
               struct bluetooth::hci::iso_manager::cig_config_params cig_cfg_params));
  MOCK_METHOD((void), UpdateCigFromCentral,
              (uint8_t cig_id, uint8_t config_id, uint16_t update_offset));
  MOCK_METHOD((void), UpdateCigRequestReply,
              (uint8_t cig_id, uint8_t config_id, uint16_t conn_handle, uint8_t update_status,
               uint16_t update_offset));
  MOCK_METHOD((void), HandleIsoData, (void* p_msg));
  MOCK_METHOD((void), HandleDisconnect, (uint16_t handle, uint8_t reason));
  MOCK_METHOD((void), HandleNumComplDataPkts, (uint16_t handle, uint16_t credits));
  MOCK_METHOD((void), HandleHciEvent, (uint8_t sub_code, uint8_t* params, uint16_t length));
  MOCK_METHOD((bool), AddIncomingCisEventsListener,
              (bluetooth::hci::iso_manager::IsoClientHandle client_handle,
               const RawAddress& pseudo_address, uint8_t cig_id, uint8_t cis_id));
  MOCK_METHOD((void), RemoveIncomingCisEventsListener,
              (bluetooth::hci::iso_manager::IsoClientHandle client_handle,
               const RawAddress& pseudo_address, uint8_t cig_id, uint8_t cis_id));
  MOCK_METHOD((void), AcceptIncomingCisConnection, (uint16_t conn_handle));
  MOCK_METHOD((void), RejectIncomingCisConnection, (uint16_t conn_handle, uint8_t reason));

  MOCK_METHOD((void), Start, ());
  MOCK_METHOD((void), Stop, ());

  MOCK_METHOD((void), SetBigChannelMapClassificationByConnHandles,
              (uint8_t action, uint8_t big_handle, const std::vector<uint16_t>& handles));
  // clang-format on
};
