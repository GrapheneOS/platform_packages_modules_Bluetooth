/*
 * Copyright (C) 2022 The Android Open Source Project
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

#include "topshim/gatt/gatt_ble_scanner_shim.h"

#include <base/functional/bind.h>
#include <base/functional/callback.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/uuid.h>

#include <algorithm>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>

#include "include/hardware/bt_common_types.h"
#include "rust/cxx.h"
#include "src/profiles/gatt.rs.h"

namespace bluetooth {
namespace topshim {
namespace rust {

namespace rusty = ::bluetooth::topshim::rust;

namespace internal {
ApcfCommand ConvertApcfFromRust(const RustApcfCommand& command) {
  // Copy vectors + arrays
  std::vector<uint8_t> name, data, data_mask, meta_data;
  std::array<uint8_t, 16> irk;
  std::copy(command.name.begin(), command.name.end(), std::back_inserter(name));
  std::copy(command.data.begin(), command.data.end(), std::back_inserter(data));
  std::copy(command.data_mask.begin(), command.data_mask.end(), std::back_inserter(data_mask));
  std::copy(command.irk.begin(), command.irk.end(), std::begin(irk));
  std::copy(command.meta_data.begin(), command.meta_data.end(), std::back_inserter(meta_data));

  ApcfCommand converted = {
          .type = command.type_,
          .address = command.address,
          .addr_type = command.addr_type,
          .uuid = command.uuid,
          .uuid_mask = command.uuid_mask,
          .name = name,
          .company = command.company,
          .company_mask = command.company_mask,
          .org_id = command.org_id,
          .tds_flags = command.tds_flags,
          .tds_flags_mask = command.tds_flags_mask,
          .meta_data_type = command.meta_data_type,
          .meta_data = meta_data,
          .ad_type = command.ad_type,
          .data = data,
          .data_mask = data_mask,
          .irk = irk,
  };

  return converted;
}

std::vector<ApcfCommand> ConvertApcfVec(const ::rust::Vec<RustApcfCommand>& rustvec) {
  std::vector<ApcfCommand> converted;

  for (const RustApcfCommand& command : rustvec) {
    converted.push_back(ConvertApcfFromRust(command));
  }

  return converted;
}

std::vector<uint8_t> ConvertRustByteArray(const ::rust::Vec<uint8_t>& bytes) {
  std::vector<uint8_t> converted;

  std::copy(bytes.begin(), bytes.end(), std::back_inserter(converted));

  return converted;
}

MsftAdvMonitorPattern ConvertAdvMonitorPattern(const RustMsftAdvMonitorPattern& pattern) {
  MsftAdvMonitorPattern converted = {
          .ad_type = pattern.ad_type,
          .start_byte = pattern.start_byte,
          .pattern = ConvertRustByteArray(pattern.pattern),
  };

  return converted;
}

std::vector<MsftAdvMonitorPattern> ConvertAdvMonitorPatterns(
        const ::rust::Vec<RustMsftAdvMonitorPattern>& patterns) {
  std::vector<MsftAdvMonitorPattern> converted;

  for (const auto& pattern : patterns) {
    converted.push_back(ConvertAdvMonitorPattern(pattern));
  }

  return converted;
}

MsftAdvMonitorAddress ConvertAdvMonitorAddress(RustMsftAdvMonitorAddress rust_addr_info) {
  MsftAdvMonitorAddress addr_info;
  addr_info.addr_type = rust_addr_info.addr_type;
  addr_info.bd_addr = rust_addr_info.bd_addr;
  return addr_info;
}

MsftAdvMonitor ConvertAdvMonitor(const RustMsftAdvMonitor& monitor) {
  MsftAdvMonitor converted = {
          .rssi_threshold_high = monitor.rssi_high_threshold,
          .rssi_threshold_low = monitor.rssi_low_threshold,
          .rssi_threshold_low_time_interval = monitor.rssi_low_timeout,
          .rssi_sampling_period = monitor.rssi_sampling_period,
          .condition_type = monitor.condition_type,
          .patterns = ConvertAdvMonitorPatterns(monitor.patterns),
          .addr_info = ConvertAdvMonitorAddress(monitor.addr_info),
  };
  return converted;
}
}  // namespace internal

// ScanningCallbacks implementations

void BleScannerIntf::OnScannerRegistered(const bluetooth::Uuid app_uuid, uint8_t scannerId,
                                         uint8_t status) {
  rusty::gdscan_on_scanner_registered(reinterpret_cast<const signed char*>(&app_uuid), scannerId,
                                      status);
}

void BleScannerIntf::OnSetScannerParameterComplete(uint8_t scannerId, uint8_t status) {
  rusty::gdscan_on_set_scanner_parameter_complete(scannerId, status);
}

void BleScannerIntf::OnScanResult(uint16_t event_type, uint8_t addr_type, RawAddress addr,
                                  uint8_t primary_phy, uint8_t secondary_phy,
                                  uint8_t advertising_sid, int8_t tx_power, int8_t rssi,
                                  uint16_t periodic_adv_int, std::vector<uint8_t> adv_data) {
  rusty::gdscan_on_scan_result(event_type, addr_type, &addr, primary_phy, secondary_phy,
                               advertising_sid, tx_power, rssi, periodic_adv_int, adv_data.data(),
                               adv_data.size());
}

void BleScannerIntf::OnTrackAdvFoundLost(AdvertisingTrackInfo ati) {
  rusty::RustAdvertisingTrackInfo rust_info = {
          .monitor_handle = ati.monitor_handle,
          .scanner_id = ati.scanner_id,
          .filter_index = ati.filter_index,
          .advertiser_state = ati.advertiser_state,
          .advertiser_info_present = ati.advertiser_info_present,
          .advertiser_address = ati.advertiser_address,
          .advertiser_address_type = ati.advertiser_address_type,
          .tx_power = ati.tx_power,
          .rssi = ati.rssi,
          .timestamp = ati.time_stamp,
          .adv_packet_len = ati.adv_packet_len,
          // .adv_packet is copied below
          .scan_response_len = ati.scan_response_len,
          // .scan_response is copied below
  };

  std::copy(rust_info.adv_packet.begin(), rust_info.adv_packet.end(),
            std::back_inserter(ati.adv_packet));
  std::copy(rust_info.scan_response.begin(), rust_info.scan_response.end(),
            std::back_inserter(ati.scan_response));

  rusty::gdscan_on_track_adv_found_lost(rust_info);
}

void BleScannerIntf::OnBatchScanReports(int app_id, int status, int report_format, int num_records,
                                        std::vector<uint8_t> data) {
  rusty::gdscan_on_batch_scan_reports(app_id, status, report_format, num_records, data.data(),
                                      data.size());
}

void BleScannerIntf::OnBatchScanThresholdCrossed(int app_id) {
  rusty::gdscan_on_batch_scan_threshold_crossed(app_id);
}

// BleScannerInterface implementations

void BleScannerIntf::RegisterScanner(Uuid uuid) { scanner_intf_->RegisterScanner(uuid); }

void BleScannerIntf::Unregister(uint8_t scanner_id) { scanner_intf_->Unregister(scanner_id); }

void BleScannerIntf::Scan(bool start) { scanner_intf_->Scan(start); }

void BleScannerIntf::ScanFilterParamSetup(uint8_t scanner_id, uint8_t action, uint8_t filter_index,
                                          btgatt_filt_param_setup_t filter_param) {
  auto converted = std::make_unique<::btgatt_filt_param_setup_t>(std::move(filter_param));

  scanner_intf_->ScanFilterParamSetup(scanner_id, action, filter_index, std::move(converted),
                                      base::Bind(&BleScannerIntf::OnFilterParamSetupCallback,
                                                 base::Unretained(this), scanner_id));
}

void BleScannerIntf::ScanFilterAdd(uint8_t filter_index, ::rust::Vec<RustApcfCommand> filters) {
  auto converted = internal::ConvertApcfVec(filters);
  scanner_intf_->ScanFilterAdd(filter_index, converted,
                               base::Bind(&BleScannerIntf::OnFilterConfigCallback,
                                          base::Unretained(this), filter_index));
}

void BleScannerIntf::ScanFilterClear(uint8_t filter_index) {
  scanner_intf_->ScanFilterClear(filter_index, base::Bind(&BleScannerIntf::OnFilterConfigCallback,
                                                          base::Unretained(this), filter_index));
}

void BleScannerIntf::ScanFilterEnable(bool enable) {
  scanner_intf_->ScanFilterEnable(
          enable, base::Bind(&BleScannerIntf::OnEnableCallback, base::Unretained(this)));
}

bool BleScannerIntf::IsMsftSupported() { return scanner_intf_->IsMsftSupported(); }

void BleScannerIntf::MsftAdvMonitorAdd(const RustMsftAdvMonitor& monitor) {
  scanner_intf_->MsftAdvMonitorAdd(
          internal::ConvertAdvMonitor(monitor),
          base::Bind(&BleScannerIntf::OnMsftAdvMonitorAddCallback, base::Unretained(this)));
}

void BleScannerIntf::MsftAdvMonitorRemove(uint8_t monitor_handle) {
  scanner_intf_->MsftAdvMonitorRemove(
          monitor_handle,
          base::Bind(&BleScannerIntf::OnMsftAdvMonitorRemoveCallback, base::Unretained(this)));
}

void BleScannerIntf::MsftAdvMonitorEnable(bool enable) {
  scanner_intf_->MsftAdvMonitorEnable(
          enable,
          base::Bind(&BleScannerIntf::OnMsftAdvMonitorEnableCallback, base::Unretained(this)));
}

void BleScannerIntf::SetScanParameters(uint8_t scan_type, uint8_t scanner_id_1m,
                                       uint16_t scan_interval_1m, uint16_t scan_window_1m,
                                       uint8_t scanner_id_coded, uint16_t scan_interval_coded,
                                       uint16_t scan_window_coded, uint8_t scan_phy) {
  scanner_intf_->SetScanParameters(scan_type, scanner_id_1m, scan_interval_1m, scan_window_1m,
                                   scanner_id_coded, scan_interval_coded, scan_window_coded,
                                   scan_phy);
}

void BleScannerIntf::BatchScanConfigStorage(uint8_t scanner_id, int32_t batch_scan_full_max,
                                            int32_t batch_scan_trunc_max,
                                            int32_t batch_scan_notify_threshold) {
  scanner_intf_->BatchScanConfigStorage(
          scanner_id, batch_scan_full_max, batch_scan_trunc_max, batch_scan_notify_threshold,
          base::Bind(&BleScannerIntf::OnStatusCallback, base::Unretained(this), scanner_id));
}

void BleScannerIntf::BatchScanEnable(int32_t scan_mode, uint16_t scan_interval,
                                     uint16_t scan_window, int32_t addr_type,
                                     int32_t discard_rule) {
  scanner_intf_->BatchScanEnable(
          scan_mode, scan_interval, scan_window, addr_type, discard_rule,
          base::Bind(&BleScannerIntf::OnStatusCallback, base::Unretained(this), 0));
}

void BleScannerIntf::BatchScanDisable() {
  scanner_intf_->BatchScanDisable(
          base::Bind(&BleScannerIntf::OnStatusCallback, base::Unretained(this), 0));
}

void BleScannerIntf::BatchScanReadReports(uint8_t scanner_id, int32_t scan_mode) {
  scanner_intf_->BatchScanReadReports(scanner_id, scan_mode);
}

void BleScannerIntf::StartSync(uint8_t sid, RawAddress addr, uint8_t addr_type, uint16_t skip,
                               uint16_t timeout) {
  scanner_intf_->StartSync(sid, addr, addr_type, skip, timeout, 0 /* place holder */);
}

void BleScannerIntf::StopSync(uint16_t handle) { scanner_intf_->StopSync(handle); }

void BleScannerIntf::CancelCreateSync(uint8_t sid, RawAddress addr) {
  scanner_intf_->CancelCreateSync(sid, addr);
}

void BleScannerIntf::TransferSync(RawAddress addr, uint16_t service_data, uint16_t sync_handle) {
  scanner_intf_->TransferSync(addr, service_data, sync_handle, 0 /* place holder */);
}

void BleScannerIntf::TransferSetInfo(RawAddress addr, uint16_t service_data, uint8_t adv_handle) {
  scanner_intf_->TransferSetInfo(addr, service_data, adv_handle, 0 /* place holder */);
}

void BleScannerIntf::SyncTxParameters(RawAddress addr, uint8_t mode, uint16_t skip,
                                      uint16_t timeout) {
  scanner_intf_->SyncTxParameters(addr, mode, skip, timeout, 0 /* place holder */);
}

void BleScannerIntf::OnStatusCallback(uint8_t scanner_id, uint8_t btm_status) {
  rusty::gdscan_status_callback(scanner_id, btm_status);
}

void BleScannerIntf::OnEnableCallback(uint8_t action, uint8_t btm_status) {
  rusty::gdscan_enable_callback(action, btm_status);
}

void BleScannerIntf::OnFilterParamSetupCallback(uint8_t scanner_id, uint8_t avbl_space,
                                                uint8_t action_type, uint8_t btm_status) {
  rusty::gdscan_filter_param_setup_callback(scanner_id, avbl_space, action_type, btm_status);
}

void BleScannerIntf::OnFilterConfigCallback(uint8_t filter_index, uint8_t filt_type,
                                            uint8_t avbl_space, uint8_t action,
                                            uint8_t btm_status) {
  rusty::gdscan_filter_config_callback(filter_index, filt_type, avbl_space, action, btm_status);
}

void BleScannerIntf::OnMsftAdvMonitorAddCallback(uint8_t monitor_handle, uint8_t status) {
  rusty::gdscan_msft_adv_monitor_add_callback(monitor_handle, status);
}

void BleScannerIntf::OnMsftAdvMonitorRemoveCallback(uint8_t status) {
  rusty::gdscan_msft_adv_monitor_remove_callback(status);
}

void BleScannerIntf::OnMsftAdvMonitorEnableCallback(bool /* enable */, uint8_t status) {
  rusty::gdscan_msft_adv_monitor_enable_callback(status);
}

void BleScannerIntf::OnPeriodicSyncStarted(int, uint8_t status, uint16_t sync_handle,
                                           uint8_t advertising_sid, uint8_t address_type,
                                           RawAddress addr, uint8_t phy, uint16_t interval) {
  rusty::gdscan_start_sync_callback(status, sync_handle, advertising_sid, address_type, &addr, phy,
                                    interval);
}

void BleScannerIntf::OnPeriodicSyncReport(uint16_t sync_handle, int8_t tx_power, int8_t rssi,
                                          uint8_t status, std::vector<uint8_t> data) {
  rusty::gdscan_sync_report_callback(sync_handle, tx_power, rssi, status, data.data(), data.size());
}

void BleScannerIntf::OnPeriodicSyncLost(uint16_t sync_handle) {
  rusty::gdscan_sync_lost_callback(sync_handle);
}

void BleScannerIntf::OnPeriodicSyncTransferred(int, uint8_t status, RawAddress addr) {
  rusty::gdscan_sync_transfer_callback(status, &addr);
}

void BleScannerIntf::OnBigInfoReport(uint16_t sync_handle, bool encrypted) {
  rusty::gdscan_biginfo_report_callback(sync_handle, encrypted);
}

void BleScannerIntf::RegisterCallbacks() {
  // Register self as a callback handler. We will dispatch to Rust callbacks.
  scanner_intf_->RegisterCallbacks(this);
}

}  // namespace rust
}  // namespace topshim
}  // namespace bluetooth
