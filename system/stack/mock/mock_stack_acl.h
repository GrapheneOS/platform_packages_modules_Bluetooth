/*
 * Copyright 2021 The Android Open Source Project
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

#include <bluetooth/types/acl_link_spec.h>
#include <bluetooth/types/address.h>
#include <gmock/gmock.h>

#include <cstddef>
#include <cstdint>
#include <string>

#include "hci/class_of_device.h"
#include "hci/hci_packets.h"
#include "stack/acl/acl.h"
#include "stack/btm/btm_device_record.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/btm_status.h"

namespace test {
namespace mock {
namespace stack_acl {

class MockStackAcl {
public:
  // clang-format off
  MOCK_METHOD(bool, BTM_IsAclConnectionUp, (const RawAddress& remote_bda, tBT_TRANSPORT transport),
              (const));
  MOCK_METHOD(bool, BTM_IsBleConnection, (uint16_t hci_handle), (const));
  MOCK_METHOD(bool, BTM_ReadRemoteConnectionAddr,
              (const RawAddress& pseudo_addr, RawAddress& conn_addr, tBLE_ADDR_TYPE* p_addr_type,
               bool ota_address), (const));
  MOCK_METHOD(bool, BTM_is_sniff_allowed_for, (const RawAddress& peer_addr), (const));
  MOCK_METHOD(size_t, acl_send_data_packet_br_edr, (const RawAddress& bd_addr, BT_HDR* p_buf));
  MOCK_METHOD(bool, acl_is_switch_role_idle, (const RawAddress& bd_addr, tBT_TRANSPORT transport),
              (const));
  MOCK_METHOD(bool, acl_link_is_disconnecting,
              (const RawAddress& remote_bda, tBT_TRANSPORT transport), (const));
  MOCK_METHOD(bool, acl_peer_supports_ble_2m_phy, (uint16_t hci_handle), (const));
  MOCK_METHOD(bool, acl_peer_supports_ble_coded_phy, (uint16_t hci_handle), (const));
  MOCK_METHOD(bool, acl_peer_supports_ble_hdt_phy, (uint16_t hci_handle), (const));
  MOCK_METHOD(bool, acl_peer_supports_ble_connection_parameters_request,
              (const RawAddress& remote_bda), (const));
  MOCK_METHOD(void, acl_ble_connection_parameters_request,
              (uint16_t handle, uint16_t conn_int_min, uint16_t conn_int_max, uint16_t conn_latency,
               uint16_t conn_timeout, uint16_t min_ce_len, uint16_t max_ce_len));
  MOCK_METHOD(bool, acl_peer_supports_ble_packet_extension, (uint16_t hci_handle), (const));
  MOCK_METHOD(bool, acl_peer_supports_sniff_subrating, (const RawAddress& remote_bda), (const));
  MOCK_METHOD(bool, acl_peer_supports_ble_connection_subrating,
              (const RawAddress& remote_bda), (const));
  MOCK_METHOD(bool, acl_peer_supports_ble_connection_subrating_host,
              (const RawAddress& remote_bda), (const));
  MOCK_METHOD(bool, acl_refresh_remote_address,
              (const RawAddress& identity_address, tBLE_ADDR_TYPE identity_address_type,
               const RawAddress& bda, tBLE_RAND_ADDR_TYPE rra_type, const RawAddress& rpa));
  MOCK_METHOD(bool, acl_set_peer_le_features_from_handle, (uint16_t hci_handle, const uint8_t* p));
  MOCK_METHOD(tACL_CONN*, btm_acl_for_bda, (const RawAddress& bd_addr, tBT_TRANSPORT transport));
  MOCK_METHOD(tBTM_STATUS, BTM_SetLinkSuperTout, (const RawAddress& remote_bda, uint16_t timeout));
  MOCK_METHOD(tBTM_STATUS, btm_remove_acl, (const RawAddress& bd_addr, tBT_TRANSPORT transport));
  MOCK_METHOD(tHCI_REASON, btm_get_acl_disc_reason_code, (), (const));
  MOCK_METHOD(uint16_t, BTM_GetNumAclLinks, (), (const));
  MOCK_METHOD(uint16_t, acl_get_supported_packet_types, (), (const));
  MOCK_METHOD(uint8_t, acl_link_role_from_handle, (uint16_t handle), (const));
  MOCK_METHOD(uint8_t, btm_handle_to_acl_index, (uint16_t hci_handle), (const));
  MOCK_METHOD(void, BTM_ReadConnectionAddr,
              (const RawAddress& remote_bda, RawAddress& local_conn_addr,
               tBLE_ADDR_TYPE* p_addr_type, bool ota_address), (const));
  MOCK_METHOD(void, BTM_acl_after_controller_started, ());
  MOCK_METHOD(void, acl_disconnect_after_role_switch,
              (uint16_t conn_handle, tHCI_STATUS reason, std::string comment));
  MOCK_METHOD(void, acl_disconnect_from_handle,
              (uint16_t handle, tHCI_STATUS reason, std::string comment));
  MOCK_METHOD(void, acl_packets_completed, (uint16_t handle, uint16_t credits));
  MOCK_METHOD(void, acl_process_extended_features,
              (uint16_t handle, uint8_t current_page_number, uint8_t max_page_number,
               uint64_t features));
  MOCK_METHOD(void, acl_process_supported_features,
              (uint16_t handle, uint64_t features));
  MOCK_METHOD(void, acl_rcv_acl_data, (BT_HDR* p_msg));
  MOCK_METHOD(size_t, acl_send_data_packet_ble, (const RawAddress& bd_addr, BT_HDR* p_buf));
  MOCK_METHOD(void, acl_set_disconnect_reason, (tHCI_STATUS acl_disc_reason));
  MOCK_METHOD(void, btm_connection_request,
              (const RawAddress& bda, const bluetooth::hci::ClassOfDevice& cod));
  MOCK_METHOD(void, btm_acl_created,
              (const AclLinkSpec& link_spec, uint16_t hci_handle, tHCI_ROLE link_role,
               bool locally_initiated));
  MOCK_METHOD(void, btm_acl_device_down, ());
  MOCK_METHOD(void, btm_acl_disconnected,
              (tHCI_STATUS status, uint16_t handle, tHCI_REASON reason));
  MOCK_METHOD(void, btm_acl_encrypt_change, (uint16_t handle, uint8_t status, uint8_t encr_enable));
  MOCK_METHOD(void, btm_acl_notif_conn_collision, (const RawAddress& bda));
  MOCK_METHOD(void, btm_acl_process_sca_cmpl_pkt, (uint8_t len, uint8_t* data));
  MOCK_METHOD(void, btm_acl_removed, (uint16_t handle));
  MOCK_METHOD(void, btm_acl_flush, (uint16_t handle));
  MOCK_METHOD(void, btm_acl_role_changed,
              (tHCI_STATUS hci_status, const RawAddress& bd_addr, tHCI_ROLE new_role));
  MOCK_METHOD(void, btm_cont_rswitch_from_handle, (uint16_t hci_handle));
  MOCK_METHOD(void, btm_establish_continue_from_address,
              (const RawAddress& bda, tBT_TRANSPORT transport));
  MOCK_METHOD(void, btm_read_automatic_flush_timeout_complete,
              (bluetooth::hci::CommandCompleteView view));
  MOCK_METHOD(void, btm_read_remote_version_complete,
              (tHCI_STATUS status, uint16_t handle, uint8_t lmp_version, uint16_t manufacturer,
               uint16_t lmp_subversion));
  MOCK_METHOD(void, btm_read_rssi_complete, (bluetooth::hci::CommandCompleteView view));
  MOCK_METHOD(void, btm_rejectlist_role_change_device,
              (const RawAddress& bd_addr, uint8_t hci_status));
  MOCK_METHOD(void, btm_set_packet_types_from_address,
              (const RawAddress& bd_addr, uint16_t pkt_types));
  MOCK_METHOD(void, on_acl_br_edr_connected,
              (const RawAddress& bda, uint16_t handle, uint8_t enc_mode, bool locally_initiated,
               tHCI_ROLE role));
  MOCK_METHOD(void, on_acl_br_edr_failed,
              (const RawAddress& bda, tHCI_STATUS status, bool locally_initiated));
  MOCK_METHOD(void, BTM_unblock_role_switch_and_sniff_mode_for, (const RawAddress& peer_addr));
  MOCK_METHOD(void, BTM_block_role_switch_and_sniff_mode_for, (const RawAddress& peer_addr));
  // clang-format on
};

void SetInstance(MockStackAcl* instance);

}  // namespace stack_acl
}  // namespace mock
}  // namespace test
