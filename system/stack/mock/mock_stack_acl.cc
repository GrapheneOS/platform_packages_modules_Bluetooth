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

#include "stack/mock/mock_stack_acl.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "hci/class_of_device.h"
#include "stack/include/acl_api.h"
#include "stack/include/acl_hci_link_interface.h"
#include "stack/include/bt_hdr.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/inq_hci_link_interface.h"
#include "stack/include/l2cap_acl_interface.h"

namespace {
test::mock::stack_acl::MockStackAcl* mock_stack_acl_instance = nullptr;
}

void test::mock::stack_acl::SetInstance(MockStackAcl* instance) {
  mock_stack_acl_instance = instance;
}

bool BTM_IsAclConnectionUp(const RawAddress& remote_bda, tBT_TRANSPORT transport) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->BTM_IsAclConnectionUp(remote_bda, transport);
  }
  return false;
}
bool BTM_IsBleConnection(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->BTM_IsBleConnection(hci_handle);
  }
  return false;
}
bool BTM_ReadRemoteConnectionAddr(const RawAddress& pseudo_addr, RawAddress& conn_addr,
                                  tBLE_ADDR_TYPE* p_addr_type, bool ota_address) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->BTM_ReadRemoteConnectionAddr(pseudo_addr, conn_addr,
                                                                 p_addr_type, ota_address);
  }
  return false;
}
bool BTM_is_sniff_allowed_for(const RawAddress& peer_addr) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->BTM_is_sniff_allowed_for(peer_addr);
  }
  return false;
}
bool acl_is_switch_role_idle(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_is_switch_role_idle(bd_addr, transport);
  }
  return false;
}
bool acl_link_is_disconnecting(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_link_is_disconnecting(bd_addr, transport);
  }
  return false;
}
bool acl_peer_supports_ble_2m_phy(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_2m_phy(hci_handle);
  }
  return false;
}
bool acl_peer_supports_ble_coded_phy(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_coded_phy(hci_handle);
  }
  return false;
}
bool acl_peer_supports_ble_hdt_phy(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_hdt_phy(hci_handle);
  }
  return false;
}
bool acl_peer_supports_ble_connection_parameters_request(const RawAddress& remote_bda) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_connection_parameters_request(remote_bda);
  }
  return false;
}
void acl_ble_connection_parameters_request(uint16_t handle, uint16_t conn_int_min,
                                           uint16_t conn_int_max, uint16_t conn_latency,
                                           uint16_t conn_timeout, uint16_t min_ce_len,
                                           uint16_t max_ce_len) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_ble_connection_parameters_request(
            handle, conn_int_min, conn_int_max, conn_latency, conn_timeout, min_ce_len, max_ce_len);
  }
}
bool acl_peer_supports_ble_packet_extension(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_packet_extension(hci_handle);
  }
  return false;
}
bool acl_peer_supports_sniff_subrating(const RawAddress& remote_bda) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_sniff_subrating(remote_bda);
  }
  return false;
}
bool acl_peer_supports_ble_connection_subrating(const RawAddress& remote_bda) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_connection_subrating(remote_bda);
  }
  return false;
}
bool acl_peer_supports_ble_connection_subrating_host(const RawAddress& remote_bda) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_peer_supports_ble_connection_subrating_host(remote_bda);
  }
  return false;
}
bool acl_refresh_remote_address(const RawAddress& identity_address,
                                tBLE_ADDR_TYPE identity_address_type, const RawAddress& bda,
                                tBLE_RAND_ADDR_TYPE rra_type, const RawAddress& rpa) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_refresh_remote_address(
            identity_address, identity_address_type, bda, rra_type, rpa);
  }
  return false;
}
bool acl_set_peer_le_features_from_handle(uint16_t hci_handle, const uint8_t* p) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_set_peer_le_features_from_handle(hci_handle, p);
  }
  return false;
}
size_t acl_send_data_packet_br_edr(const RawAddress& bd_addr, BT_HDR* p_buf) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_send_data_packet_br_edr(bd_addr, p_buf);
  }
  return 0;
}
tACL_CONN* btm_acl_for_bda(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->btm_acl_for_bda(bd_addr, transport);
  }
  return nullptr;
}
tBTM_STATUS BTM_SetLinkSuperTout(const RawAddress& remote_bda, uint16_t timeout) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->BTM_SetLinkSuperTout(remote_bda, timeout);
  }
  return tBTM_STATUS::BTM_SUCCESS;
}
tBTM_STATUS btm_remove_acl(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->btm_remove_acl(bd_addr, transport);
  }
  return tBTM_STATUS::BTM_SUCCESS;
}
tHCI_REASON btm_get_acl_disc_reason_code(void) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->btm_get_acl_disc_reason_code();
  }
  return HCI_SUCCESS;
}
uint16_t BTM_GetNumAclLinks(void) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->BTM_GetNumAclLinks();
  }
  return 0;
}
uint16_t acl_get_supported_packet_types() {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_get_supported_packet_types();
  }
  return 0;
}
uint8_t acl_link_role_from_handle(uint16_t handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_link_role_from_handle(handle);
  }
  return 0;
}
uint8_t btm_handle_to_acl_index(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->btm_handle_to_acl_index(hci_handle);
  }
  return 0;
}
void BTM_ReadConnectionAddr(const RawAddress& remote_bda, RawAddress& local_conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool ota_address) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->BTM_ReadConnectionAddr(remote_bda, local_conn_addr, p_addr_type,
                                                    ota_address);
  }
}
void BTM_acl_after_controller_started() {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->BTM_acl_after_controller_started();
  }
}
void acl_disconnect_after_role_switch(uint16_t conn_handle, tHCI_STATUS reason,
                                      std::string comment) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_disconnect_after_role_switch(conn_handle, reason, comment);
  }
}
void acl_disconnect_from_handle(uint16_t handle, tHCI_STATUS reason, std::string comment) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_disconnect_from_handle(handle, reason, comment);
  }
}
void acl_packets_completed(uint16_t handle, uint16_t credits) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_packets_completed(handle, credits);
  }
}
void acl_process_extended_features(uint16_t handle, uint8_t current_page_number,
                                   uint8_t max_page_number, uint64_t features) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_process_extended_features(handle, current_page_number,
                                                           max_page_number, features);
  }
}
void acl_process_supported_features(uint16_t handle, uint64_t features) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_process_supported_features(handle, features);
  }
}
void acl_rcv_acl_data(BT_HDR* p_msg) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_rcv_acl_data(p_msg);
  }
}
size_t acl_send_data_packet_ble(const RawAddress& bd_addr, BT_HDR* p_buf) {
  if (mock_stack_acl_instance) {
    return mock_stack_acl_instance->acl_send_data_packet_ble(bd_addr, p_buf);
  }
  return 0;
}
void acl_set_disconnect_reason(tHCI_STATUS acl_disc_reason) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->acl_set_disconnect_reason(acl_disc_reason);
  }
}
void btm_acl_created(const AclLinkSpec& link_spec, uint16_t hci_handle, tHCI_ROLE link_role,
                     bool locally_initiated) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_created(link_spec, hci_handle, link_role, locally_initiated);
  }
}
void btm_acl_device_down(void) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_device_down();
  }
}
void btm_acl_disconnected(tHCI_STATUS status, uint16_t handle, tHCI_REASON reason) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_disconnected(status, handle, reason);
  }
}
void btm_acl_encrypt_change(uint16_t handle, uint8_t status, uint8_t encr_enable) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_encrypt_change(handle, status, encr_enable);
  }
}
void btm_acl_notif_conn_collision(const RawAddress& bda) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_notif_conn_collision(bda);
  }
}
void btm_acl_process_sca_cmpl_pkt(uint8_t len, uint8_t* data) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_process_sca_cmpl_pkt(len, data);
  }
}
void btm_acl_removed(uint16_t handle) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_removed(handle);
  }
}
void btm_acl_flush(uint16_t handle) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_flush(handle);
  }
}
void btm_acl_role_changed(tHCI_STATUS hci_status, const RawAddress& bd_addr, tHCI_ROLE new_role) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_acl_role_changed(hci_status, bd_addr, new_role);
  }
}
void btm_cont_rswitch_from_handle(uint16_t hci_handle) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_cont_rswitch_from_handle(hci_handle);
  }
}
void btm_establish_continue_from_address(const RawAddress& bda, tBT_TRANSPORT transport) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_establish_continue_from_address(bda, transport);
  }
}
void btm_read_automatic_flush_timeout_complete(bluetooth::hci::CommandCompleteView view) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_read_automatic_flush_timeout_complete(view);
  }
}
void btm_read_remote_version_complete(tHCI_STATUS status, uint16_t handle, uint8_t lmp_version,
                                      uint16_t manufacturer, uint16_t lmp_subversion) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_read_remote_version_complete(status, handle, lmp_version,
                                                              manufacturer, lmp_subversion);
  }
}
void btm_read_rssi_complete(bluetooth::hci::CommandCompleteView view) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_read_rssi_complete(view);
  }
}
void btm_rejectlist_role_change_device(const RawAddress& bd_addr, uint8_t hci_status) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_rejectlist_role_change_device(bd_addr, hci_status);
  }
}
void btm_set_packet_types_from_address(const RawAddress& bd_addr, uint16_t pkt_types) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_set_packet_types_from_address(bd_addr, pkt_types);
  }
}
void btm_connection_request(const RawAddress& bda, const bluetooth::hci::ClassOfDevice& cod) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->btm_connection_request(bda, cod);
  }
}
void on_acl_br_edr_connected(const RawAddress& bda, uint16_t handle, uint8_t enc_mode,
                             bool locally_initiated, tHCI_ROLE role) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->on_acl_br_edr_connected(bda, handle, enc_mode, locally_initiated,
                                                     role);
  }
}
void on_acl_br_edr_failed(const RawAddress& bda, tHCI_STATUS status, bool locally_initiated) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->on_acl_br_edr_failed(bda, status, locally_initiated);
  }
}

void BTM_unblock_role_switch_and_sniff_mode_for(const RawAddress& peer_addr) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->BTM_unblock_role_switch_and_sniff_mode_for(peer_addr);
  }
}

void BTM_block_role_switch_and_sniff_mode_for(const RawAddress& peer_addr) {
  if (mock_stack_acl_instance) {
    mock_stack_acl_instance->BTM_block_role_switch_and_sniff_mode_for(peer_addr);
  }
}
