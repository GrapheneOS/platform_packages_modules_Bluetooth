/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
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

#include "btif_storage_mock.h"

#include <bluetooth/log.h>

#include "bta_hearing_aid_api.h"
#include "btif/include/btif_profile_storage.h"
#include "btif/include/btif_storage.h"

using namespace bluetooth;

static bluetooth::storage::MockBtifStorageInterface* btif_storage_interface = nullptr;

void bluetooth::storage::SetMockBtifStorageInterface(
        MockBtifStorageInterface* mock_btif_storage_interface) {
  btif_storage_interface = mock_btif_storage_interface;
}

void btif_storage_set_leaudio_autoconnect(RawAddress const& addr, bool autoconnect) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->AddLeaudioAutoconnect(addr, autoconnect);
}

void btif_storage_leaudio_update_pacs_bin(const RawAddress& addr) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->LeAudioUpdatePacs(addr);
}

/** Store GMAP information */
void btif_storage_leaudio_update_gmap_bin(const RawAddress& addr) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->LeAudioUpdateGmap(addr);
}

void btif_storage_leaudio_update_ase_bin(const RawAddress& addr) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->LeAudioUpdateAses(addr);
}

void btif_storage_leaudio_update_handles_bin(const RawAddress& addr) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->LeAudioUpdateHandles(addr);
}

void btif_storage_set_leaudio_sink_audio_location(const RawAddress& addr, uint32_t sink_location) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeAudioSinkLocations(addr, sink_location);
}

void btif_storage_set_leaudio_source_audio_location(const RawAddress& addr,
                                                    uint32_t source_location) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeAudioSourceLocations(addr, source_location);
}

void btif_storage_set_leaudio_supported_context_types(const RawAddress& addr,
                                                      uint16_t sink_supported_context_type,
                                                      uint16_t source_supported_context_type) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeAudioContexts(addr, sink_supported_context_type,
                                             source_supported_context_type);
}

void btif_storage_set_leaudio_ascs_feature_flags(const RawAddress& addr, uint8_t feature_flags) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeAudioFeatureFlags(addr, feature_flags);
}

void btif_storage_leaudio_clear_service_data(RawAddress const& addr) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->ClearLeAudioServiceData(addr);
}

void btif_storage_remove_leaudio(RawAddress const& addr) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->RemoveLeaudio(addr);
}

void btif_storage_add_leaudio_has_device(const RawAddress& address,
                                         std::vector<uint8_t> presets_bin, uint8_t features,
                                         uint8_t active_preset) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->AddLeaudioHasDevice(address, presets_bin, features, active_preset);
}

bool btif_storage_get_leaudio_has_presets(const RawAddress& address,
                                          std::vector<uint8_t>& presets_bin,
                                          uint8_t& active_preset) {
  if (btif_storage_interface) {
    return btif_storage_interface->GetLeaudioHasPresets(address, presets_bin, active_preset);
  }

  return false;
}

void btif_storage_set_leaudio_has_presets(const RawAddress& address,
                                          std::vector<uint8_t> presets_bin) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeaudioHasPresets(address, presets_bin);
}

bool btif_storage_get_leaudio_has_features(const RawAddress& address, uint8_t& features) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  return btif_storage_interface->GetLeaudioHasFeatures(address, features);
}

void btif_storage_set_leaudio_has_features(const RawAddress& address, uint8_t features) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeaudioHasFeatures(address, features);
}

void btif_storage_set_leaudio_has_active_preset(const RawAddress& address, uint8_t active_preset) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetLeaudioHasActivePreset(address, active_preset);
}

void btif_storage_remove_leaudio_has(const RawAddress& address) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->RemoveLeaudioHas(address);
}

bt_status_t btif_storage_get_remote_device_property(const RawAddress& address,
                                                    bt_property_t* property) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  return btif_storage_interface->GetRemoteDeviceProperty(address, property);
}

/** Get the hearing aid device properties. */
bool btif_storage_get_hearing_aid_prop(const RawAddress& address,
                                       bluetooth::asha::ReadOnlyProperties* properties) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  return btif_storage_interface->GetHearingAidProp(address, properties);
}

void btif_storage_add_hearing_aid(const asha::HearingDevice& dev_info) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  return btif_storage_interface->AddHearingAid(&dev_info);
}

std::optional<bool> btif_storage_get_remote_host_sc_support(const RawAddress& /* address */) {
  return true;
}

std::optional<bool> btif_storage_get_remote_controller_sc_support(const RawAddress& /* address */) {
  return true;
}

void btif_storage_set_vap_server_data(const RawAddress& address,
                                      const std::vector<uint8_t>& data) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetVapServerData(address, data);
}

bool btif_storage_get_vap_server_data(const RawAddress& address,
                                      std::vector<uint8_t>& data) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  return btif_storage_interface->GetVapServerData(address, data);
}

void btif_storage_set_gatt_multi_read_broken(const RawAddress& address) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  btif_storage_interface->SetGattMultiReadBroken(address);
}

bool btif_storage_is_gatt_multi_read_broken(const RawAddress& address) {
  log::assert_that(btif_storage_interface != nullptr, "Mock storage module not set!");
  return btif_storage_interface->IsGattMultiReadBroken(address);
}
