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
