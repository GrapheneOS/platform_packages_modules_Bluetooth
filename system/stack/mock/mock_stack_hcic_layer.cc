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

#include "mock_stack_hcic_layer.h"

static hcic::MockHcicInterface* hcic_interface = nullptr;

void hcic::SetMockHcicInterface(hcic::MockHcicInterface* interface) { hcic_interface = interface; }

void btsnd_hcic_ble_set_cig_params(uint8_t cig_id, uint32_t sdu_interval_c_to_p,
                                   uint32_t sdu_interval_p_to_c, uint8_t sca, uint8_t packing,
                                   uint8_t framing, uint16_t max_trans_lat_c_to_p,
                                   uint16_t max_trans_lat_p_to_c, uint8_t cis_cnt,
                                   const EXT_CIS_CFG* cis_cfg,
                                   base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  struct bluetooth::hci::iso_manager::cig_create_params cig_params = {
          .sdu_interval_c_to_p = sdu_interval_c_to_p,
          .sdu_interval_p_to_c = sdu_interval_p_to_c,
          .sca = sca,
          .packing = packing,
          .framing = framing,
          .max_trans_lat_c_to_p = max_trans_lat_c_to_p,
          .max_trans_lat_p_to_c = max_trans_lat_p_to_c,
          .cis_cfgs = std::vector(cis_cfg, cis_cfg + cis_cnt),
  };
  hcic_interface->SetCigParams(cig_id, std::move(cig_params), std::move(cb));
}

void btsnd_hcic_ble_remove_cig(uint8_t cig_id, base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->RemoveCig(cig_id, std::move(cb));
}

void btsnd_hcic_ble_create_cis(uint8_t config_id, uint8_t num_cis,
                               const EXT_CIS_CREATE_CFG* cis_cfg,
                               base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->CreateCis(config_id, num_cis, cis_cfg, std::move(cb));
}

void btsnd_hcic_ble_add_cig_configuration(
        uint8_t cig_id, uint8_t config_id, uint8_t config_group_id, uint8_t tl_group_id,
        uint32_t sdu_interval_c_to_p, uint32_t sdu_interval_p_to_c, uint8_t sca, uint8_t packing,
        uint8_t framing, uint16_t max_trans_lat_c_to_p, uint16_t max_trans_lat_p_to_c,
        uint8_t cis_cnt, const EXT_ADD_CIS_CFG* cis_cfg,
        base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->AddCigConfiguration(cig_id, config_id, config_group_id, tl_group_id,
                                      sdu_interval_c_to_p, sdu_interval_p_to_c, sca, packing,
                                      framing, max_trans_lat_c_to_p, max_trans_lat_p_to_c, cis_cnt,
                                      cis_cfg, std::move(cb));
}

void btsnd_hcic_ble_remove_cig_configuration(uint8_t cig_id, uint8_t config_id,
                                             base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->RemoveCigConfiguration(cig_id, config_id, std::move(cb));
}

void btsnd_hcic_ble_update_cig(uint8_t cig_id, uint8_t role, uint16_t conn_handle,
                               uint8_t config_id, uint16_t suggested_update_offset,
                               base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->UpdateCig(cig_id, role, conn_handle, config_id, suggested_update_offset,
                            std::move(cb));
}

void btsnd_hcic_ble_set_default_cis_update_params(uint16_t update_offset,
                                                  base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->SetDefaultCisUpdateParams(update_offset, std::move(cb));
}

void btsnd_hcic_ble_update_cig_peripheral_request_reply(
        uint8_t cig_id, uint8_t config_id, uint16_t conn_handle, uint8_t update_status,
        uint16_t update_offset, base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->UpdateCigPeripheralRequestReply(cig_id, config_id, conn_handle, update_status,
                                                  update_offset, std::move(cb));
}

void btsnd_hcic_ble_setup_iso_data_path(uint16_t iso_handle, uint8_t data_path_dir,
                                        uint8_t data_path_id, uint8_t codec_id_format,
                                        uint16_t codec_id_company, uint16_t codec_id_vendor,
                                        uint32_t controller_delay, std::vector<uint8_t> codec_conf,
                                        base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->SetupIsoDataPath(iso_handle, data_path_dir, data_path_id, codec_id_format,
                                   codec_id_company, codec_id_vendor, controller_delay,
                                   std::move(codec_conf), std::move(cb));
}

void btsnd_hcic_ble_remove_iso_data_path(uint16_t iso_handle, uint8_t data_path_dir,
                                         base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->RemoveIsoDataPath(iso_handle, data_path_dir, std::move(cb));
}

void btsnd_hcic_ble_read_iso_link_quality(uint16_t iso_handle,
                                          base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->ReadIsoLinkQuality(iso_handle, std::move(cb));
}

void btsnd_hcic_ble_create_big(uint8_t big_handle, uint8_t adv_handle, uint8_t num_bis,
                               uint32_t sdu_interval, uint16_t max_sdu_size,
                               uint16_t transport_latency, uint8_t rtn, uint8_t phy,
                               uint8_t packing, uint8_t framing, uint8_t enc,
                               std::array<uint8_t, 16> bcst_code) {
  struct bluetooth::hci::iso_manager::big_create_params big_params = {
          .adv_handle = adv_handle,
          .num_bis = num_bis,
          .sdu_interval = sdu_interval,
          .max_sdu_size = max_sdu_size,
          .max_transport_latency = transport_latency,
          .rtn = rtn,
          .phy = phy,
          .packing = packing,
          .framing = framing,
          .enc = enc,
          .enc_code = std::move(bcst_code),
  };
  hcic_interface->CreateBig(big_handle, std::move(big_params));
}

void btsnd_hcic_ble_term_big(uint8_t big_handle, uint8_t reason) {
  hcic_interface->TerminateBig(big_handle, reason);
}

void btsnd_hcic_ble_set_big_channel_map_classification_vsc(uint8_t action, uint8_t big_handle,
                                                           const std::vector<uint16_t>& handles) {
  hcic_interface->SetBigChannelMapClassificationByConnHandles(action, big_handle, handles);
}

void btsnd_hcic_ble_accept_cis_req(uint16_t cis_conn_handle) {
  hcic_interface->AcceptCis(cis_conn_handle);
}

void btsnd_hcic_ble_reject_cis_req(uint16_t cis_conn_handle, uint8_t reason,
                                   base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->RejectCis(cis_conn_handle, reason, std::move(cb));
}

void btsnd_hcic_ble_big_create_sync(uint8_t big_handle, uint16_t sync_handle, uint8_t encryption,
                                    const std::array<uint8_t, 16>& bcast_code, uint8_t mse,
                                    uint16_t sync_timeout, const std::vector<uint8_t>& bis,
                                    base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->BigCreateSync(big_handle, sync_handle, encryption, bcast_code, mse, sync_timeout,
                                bis, std::move(cb));
}

void btsnd_hcic_ble_big_terminate_sync(uint8_t big_handle,
                                       base::OnceCallback<void(uint8_t*, uint16_t)> cb) {
  hcic_interface->BigTerminateSync(big_handle, std::move(cb));
}

namespace bluetooth::legacy::hci {
const Interface& GetInterface() { return *hcic_interface; }
}  // namespace bluetooth::legacy::hci
