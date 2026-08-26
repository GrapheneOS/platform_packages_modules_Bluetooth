/*
 * Copyright 2023 The Android Open Source Project
 * Copyright 2020 HIMSA II K/S - www.himsa.com. Represented by EHIMA
 * - www.ehima.com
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

#include "device_groups.h"

#include <bluetooth/log.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/bt_transport.h>
#include <bluetooth/types/string_helpers.h>
#include <stdio.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <sstream>
#include <utility>
#include <vector>

#include "audio_context_type_manager.h"
#include "audio_hal_client/audio_hal_client.h"
#include "bta/include/bta_gatt_api.h"
#include "bta/le_audio/gmap_server.h"
#include "bta_csis_api.h"
#include "bta_groups.h"
#include "btif/include/btif_profile_storage.h"
#include "client_parser.h"
#include "com_android_bluetooth_flags.h"
#include "hardware/bt_le_audio.h"
#include "hci/controller.h"
#include "internal_include/bt_trace.h"
#include "le_audio/codec_manager.h"
#include "le_audio/devices.h"
#include "le_audio/le_audio_types.h"
#include "le_audio_utils.h"
#include "main/shim/entry.h"
#include "metrics_collector.h"
#include "stack/include/btm_ble_api_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_iso_api.h"
#include "stack/include/btm_iso_api_types.h"
#include "stack/include/gatt_api.h"
#include "stack/include/hci_error_code.h"

namespace bluetooth::le_audio {

using bluetooth::le_audio::types::ase;
using types::AseState;
using types::AudioContexts;
using types::AudioLocations;
using types::BidirectionalPair;
using types::CigState;
using types::CisState;
using types::CisType;
using types::DataPathState;
using types::LeAudioContextType;

static bool is_ipu_enabled_cached = false;
static bool ipu_enabled_value = false;

/* LeAudioDeviceGroup Class methods implementation */
void LeAudioDeviceGroup::AddNode(const std::shared_ptr<LeAudioDevice>& leAudioDevice) {
  leAudioDevice->group_id_ = group_id_;
  leAudioDevices_.push_back(std::weak_ptr<LeAudioDevice>(leAudioDevice));
  MetricsCollector::Get()->OnGroupSizeUpdate(group_id_, leAudioDevices_.size());
}

void LeAudioDeviceGroup::RemoveNode(const std::shared_ptr<LeAudioDevice>& leAudioDevice) {
  /* Group information cleaning in the device. */
  leAudioDevice->group_id_ = bluetooth::groups::kGroupUnknown;
  for (auto& ase : leAudioDevice->ases_) {
    ase.active = false;
    ase.cis_conn_hdl = kInvalidCisConnHandle;
    ase.cis_state = CisState::IDLE;
    ase.data_path_state = DataPathState::IDLE;
  }

  leAudioDevices_.erase(
          std::remove_if(leAudioDevices_.begin(), leAudioDevices_.end(),
                         [&leAudioDevice](auto& d) { return d.lock() == leAudioDevice; }),
          leAudioDevices_.end());
  MetricsCollector::Get()->OnGroupSizeUpdate(group_id_, leAudioDevices_.size());
}

bool LeAudioDeviceGroup::IsIsoParameterUpdateSupported() const {
  if (!IsIpuEnabled()) {
    return false;
  }
  bool is_supported = false;
  for (const auto& weak_dev : leAudioDevices_) {
    auto dev = weak_dev.lock();
    if (dev && dev->GetConnectionState() == DeviceConnectState::CONNECTED) {
      if (!dev->IsIsoParameterUpdateSupported()) {
        return false;
      }
      is_supported = true;
    }
  }
  return is_supported;
}

uint16_t LeAudioDeviceGroup::GetMaxPendingUpdatePacketSequenceNumber() const {
  if (pending_update_packet_sequence_numbers_.empty()) {
    return kUpdatePacketSequenceNumberUninitialized;
  }
  return *std::max_element(pending_update_packet_sequence_numbers_.begin(),
                           pending_update_packet_sequence_numbers_.end());
}

uint16_t LeAudioDeviceGroup::GetMinPendingUpdatePacketSequenceNumber() const {
  if (pending_update_packet_sequence_numbers_.empty()) {
    return kUpdatePacketSequenceNumberUninitialized;
  }
  return *std::min_element(pending_update_packet_sequence_numbers_.begin(),
                           pending_update_packet_sequence_numbers_.end());
}

bool LeAudioDeviceGroup::IsEmpty(void) const { return leAudioDevices_.size() == 0; }

bool LeAudioDeviceGroup::IsAnyDeviceConnected(void) const { return NumOfConnected() != 0; }
bool LeAudioDeviceGroup::IsAnyDeviceGettingReady(void) const {
  for (const auto& dev : leAudioDevices_) {
    auto dev_ptr = dev.lock();
    if (dev_ptr && dev_ptr->conn_id_ != GATT_INVALID_CONN_ID &&
        (dev_ptr->GetConnectionState() == DeviceConnectState::CONNECTED_AUTOCONNECT_GETTING_READY ||
         dev_ptr->GetConnectionState() == DeviceConnectState::CONNECTED_BY_USER_GETTING_READY)) {
      return true;
    }
  }
  return false;
}

int LeAudioDeviceGroup::Size(void) const { return leAudioDevices_.size(); }

int LeAudioDeviceGroup::DesiredSize(void) const {
  int group_size = 0;
  if (bluetooth::csis::CsisClient::IsCsisClientRunning()) {
    group_size = bluetooth::csis::CsisClient::Get()->GetDesiredSize(group_id_);
  }

  return group_size > 0 ? group_size : leAudioDevices_.size();
}

int LeAudioDeviceGroup::NumOfConnected() const {
  /* return number of connected devices from the set*/
  return std::count_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& iter) {
    auto dev = iter.lock();
    if (dev) {
      return (dev->conn_id_ != GATT_INVALID_CONN_ID) &&
             (dev->GetConnectionState() == DeviceConnectState::CONNECTED);
    }
    return false;
  });
}

int LeAudioDeviceGroup::NumOfAvailableForDirection(int direction) const {
  bool check_ase_count = direction < types::kLeAudioDirectionBoth;

  /* return number of connected devices from the set with supported context */
  return std::count_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&](auto& iter) {
    auto dev = iter.lock();
    if (dev) {
      if (check_ase_count && (dev->GetAseCount(direction) == 0)) {
        return false;
      }
      return (dev->conn_id_ != GATT_INVALID_CONN_ID) &&
             (dev->GetConnectionState() == DeviceConnectState::CONNECTED);
    }
    return false;
  });
}

void LeAudioDeviceGroup::ClearSinksFromConfiguration(void) {
  log::info("Group {}, group_id {}", std::format_ptr(this), group_id_);

  auto direction = types::kLeAudioDirectionSink;
  stream_conf.stream_params.get(direction).clear();
  CodecManager::GetInstance()->ClearCisConfiguration(direction);
}

void LeAudioDeviceGroup::ClearSourcesFromConfiguration(void) {
  log::info("Group {}, group_id {}", std::format_ptr(this), group_id_);

  auto direction = types::kLeAudioDirectionSource;
  stream_conf.stream_params.get(direction).clear();
  CodecManager::GetInstance()->ClearCisConfiguration(direction);
}

void LeAudioDeviceGroup::ClearAllCises(void) {
  log::info("group_id: {}", group_id_);

  cig.UnassignAllCises();
  ClearSinksFromConfiguration();
  ClearSourcesFromConfiguration();
}

void LeAudioDeviceGroup::UpdateCisConfiguration(uint8_t direction) {
  CodecManager::GetInstance()->UpdateCisConfiguration(
          cig.GetCises(), stream_conf.stream_params.get(direction), direction);
}

void LeAudioDeviceGroup::Cleanup(void) {
  /* Bluetooth is off while streaming - disconnect CISes and remove CIG */
  if (GetState() == AseState::BTA_LE_AUDIO_ASE_STATE_STREAMING) {
    auto& sink_stream_locations = stream_conf.stream_params.sink.stream_config.stream_map;
    auto& source_stream_locations = stream_conf.stream_params.source.stream_config.stream_map;

    if (!sink_stream_locations.empty()) {
      for (const auto& info : sink_stream_locations) {
        auto cis_handle = info.stream_handle;
        bluetooth::hci::IsoManager::GetInstance()->DisconnectCis(cis_handle, HCI_ERR_PEER_USER);

        /* Check the other direction if disconnecting bidirectional CIS */
        if (source_stream_locations.empty()) {
          continue;
        }
        source_stream_locations.erase(
                std::remove_if(
                        source_stream_locations.begin(), source_stream_locations.end(),
                        [&cis_handle](auto& inf) { return inf.stream_handle == cis_handle; }),
                source_stream_locations.end());
      }
    }

    /* Take care of the non-bidirectional CISes */
    if (!source_stream_locations.empty()) {
      for (const auto& info : source_stream_locations) {
        bluetooth::hci::IsoManager::GetInstance()->DisconnectCis(info.stream_handle,
                                                                 HCI_ERR_PEER_USER);
      }
    }
  }

  last_active_configuration_ = nullptr;

  /* Note: CIG will stay in the controller. We cannot remove it here, because
   * Cises are not yet disconnected.
   * When user start Bluetooth, HCI Reset should remove it
   */

  leAudioDevices_.clear();
  ClearAllCises();
}

void LeAudioDeviceGroup::Deactivate(void) {
  for (auto* leAudioDevice = GetFirstActiveDevice(); leAudioDevice;
       leAudioDevice = GetNextActiveDevice(leAudioDevice)) {
    for (auto* ase = leAudioDevice->GetFirstActiveAse(); ase;
         ase = leAudioDevice->GetNextActiveAse(ase)) {
      ase->active = false;
      ase->reconfigure = false;
    }
  }
}

bool LeAudioDeviceGroup::Activate(LeAudioContextType context_type,
                                  const BidirectionalPair<AudioContexts>& metadata_context_types,
                                  const BidirectionalPair<std::vector<uint8_t>>& ccid_lists) {
  bool is_activate = false;

  /* This function activates ASEs which are already in Codec Configured for the active
   * configuration. Make sure to activate only ASEs which are a part of the configuration. It is
   * enough to check the supported directions in the active configuration.
   */
  BidirectionalPair<bool> directions_allowed_to_activate = {.sink = true, .source = true};
  if (com_android_bluetooth_flags_leaudio_game_handling_fixes()) {
    auto current_config = GetCachedConfiguration(GetConfigurationContextType());
    if (current_config == nullptr) {
      return false;
    }
    directions_allowed_to_activate = current_config->getDirections();
  }

  for (const auto& leAudioDevice : leAudioDevices_) {
    if (leAudioDevice.expired()) {
      continue;
    }

    bool activated = leAudioDevice.lock()->ActivateConfiguredAses(
            context_type, metadata_context_types, ccid_lists, directions_allowed_to_activate);

    log::info("Device {} is {}", leAudioDevice.lock().get()->address_,
              activated ? "activated" : " not activated");
    if (activated) {
      if (!cig.AssignCisIds(leAudioDevice.lock().get())) {
        return false;
      }
      is_activate = true;
      SetMetadataContexts(metadata_context_types);
    }
  }
  return is_activate;
}

AudioContexts LeAudioDeviceGroup::GetSupportedContexts(int direction) const {
  AudioContexts context;
  for (auto& device : leAudioDevices_) {
    auto shared_dev = device.lock();
    if (shared_dev) {
      context |= shared_dev->GetSupportedContexts(direction);
    }
  }
  return context;
}

LeAudioDevice* LeAudioDeviceGroup::GetFirstDevice(void) const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(),
                           [](auto& iter) { return !iter.expired(); });

  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  return (iter->lock()).get();
}

LeAudioDevice* LeAudioDeviceGroup::GetFirstDeviceWithAvailableContext(
        LeAudioContextType context_type) const {
  auto iter =
          std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&context_type](auto& iter) {
            if (iter.expired()) {
              return false;
            }
            return iter.lock()->GetAvailableContexts().test(context_type);
          });

  if ((iter == leAudioDevices_.end()) || (iter->expired())) {
    return nullptr;
  }

  return (iter->lock()).get();
}

LeAudioDevice* LeAudioDeviceGroup::GetNextDevice(LeAudioDevice* leAudioDevice) const {
  auto iter =
          std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&leAudioDevice](auto& d) {
            if (d.expired()) {
              return false;
            } else {
              return (d.lock()).get() == leAudioDevice;
            }
          });

  /* If reference device not found */
  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  std::advance(iter, 1);
  /* If reference device is last in group */
  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  if (iter->expired()) {
    return nullptr;
  }

  return (iter->lock()).get();
}

LeAudioDevice* LeAudioDeviceGroup::GetNextDeviceWithAvailableContext(
        LeAudioDevice* leAudioDevice, LeAudioContextType context_type) const {
  auto iter =
          std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&leAudioDevice](auto& d) {
            if (d.expired()) {
              return false;
            } else {
              return (d.lock()).get() == leAudioDevice;
            }
          });

  /* If reference device not found */
  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  std::advance(iter, 1);
  /* If reference device is last in group */
  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  iter = std::find_if(iter, leAudioDevices_.end(), [&context_type](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return d.lock()->GetAvailableContexts().test(context_type);
    };
  });

  return (iter == leAudioDevices_.end()) ? nullptr : (iter->lock()).get();
}

bool LeAudioDeviceGroup::IsDeviceInTheGroup(LeAudioDevice* leAudioDevice) const {
  auto iter =
          std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&leAudioDevice](auto& d) {
            if (d.expired()) {
              return false;
            } else {
              return (d.lock()).get() == leAudioDevice;
            }
          });

  if ((iter == leAudioDevices_.end()) || (iter->expired())) {
    return false;
  }

  return true;
}

bool LeAudioDeviceGroup::IsGroupReadyToCreateStream(void) const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return !(((d.lock()).get())->IsReadyToCreateStream());
    }
  });

  return iter == leAudioDevices_.end();
}

bool LeAudioDeviceGroup::IsGroupReadyToSuspendStream(void) const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return !(((d.lock()).get())->IsReadyToSuspendStream());
    }
  });

  return iter == leAudioDevices_.end();
}

bool LeAudioDeviceGroup::IsDirectionAvailableForConfiguration(
        LeAudioContextType configuration_context_type, uint8_t remote_direction) const {
  auto current_config = GetCachedConfiguration(configuration_context_type);
  log::verbose("configuration_context_type_ = {}, group_id: {}, remote_direction: {}",
               common::ToString(configuration_context_type), group_id_,
               remote_direction == types::kLeAudioDirectionSink ? "Sink" : "Source");
  if (current_config) {
    log::verbose("name: {}, size: {}", current_config->name,
                 current_config->confs.get(remote_direction).size());
    return current_config->confs.get(remote_direction).size() != 0;
  }
  log::verbose("no cached configuration");
  return false;
}

bool LeAudioDeviceGroup::HaveAnyActiveDeviceInStreamingState() const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return ((d.lock()).get())->HaveAnyStreamingAses();
    }
  });

  return iter != leAudioDevices_.end();
}

bool LeAudioDeviceGroup::HaveAnyActiveDeviceInUnconfiguredState() const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return ((d.lock()).get())->HaveAnyUnconfiguredAses();
    }
  });

  return iter != leAudioDevices_.end();
}

uint8_t LeAudioDeviceGroup::GetActiveQoSConfiguredDirections(void) {
  if (in_transition_ || GetTargetState() != AseState::BTA_LE_AUDIO_ASE_STATE_STREAMING) {
    log::verbose("group_id: {} is not in Streaming state", group_id_);
    return 0;
  }

  uint8_t enabled_remote_directions = 0;
  for (const auto& dev : leAudioDevices_) {
    auto device = dev.lock();
    if (device == nullptr) {
      continue;
    }
    enabled_remote_directions |= device->GetActiveQoSConfiguredDirections();
  }
  log::verbose("group_id: {}, enabled_remote_directions: {}", group_id_, enabled_remote_directions);
  return enabled_remote_directions;
}

uint8_t LeAudioDeviceGroup::GetActiveEnabledDirections(void) {
  uint8_t enabled_remote_directions = 0;
  for (const auto& dev : leAudioDevices_) {
    auto device = dev.lock();
    if (device == nullptr) {
      continue;
    }
    enabled_remote_directions |= device->GetActiveEnabledDirections();
  }
  log::verbose("group_id: {}, enabled_remote_directions: {}", group_id_, enabled_remote_directions);
  return enabled_remote_directions;
}

bool LeAudioDeviceGroup::HasAllRequiredStreamingAses(void) const {
  for (auto dev = GetFirstActiveDevice(); dev; dev = GetNextActiveDevice(dev)) {
    if (!dev->HasAllRequiredStreamingAses()) {
      return false;
    }
  }
  return true;
}

bool LeAudioDeviceGroup::HaveAllActiveDevicesAsesTheSameState(AseState state) const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&state](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return !(((d.lock()).get())->HaveAllActiveAsesSameState(state));
    }
  });

  return iter == leAudioDevices_.end();
}

LeAudioDevice* LeAudioDeviceGroup::GetFirstConnectedInactiveDevice(void) const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& d) {
    if (auto dev = d.lock()) {
      log::verbose("{}, state: {}, haveActiveAse: {}", dev->address_,
                   common::ToString(dev->GetConnectionState()), dev->HaveActiveAse());
      return dev->GetConnectionState() == DeviceConnectState::CONNECTED && !dev->HaveActiveAse();
    }
    return false;
  });

  if (iter != leAudioDevices_.end()) {
    return (iter->lock()).get();
  }
  return nullptr;
}

LeAudioDevice* LeAudioDeviceGroup::GetFirstActiveDevice(void) const {
  auto iter = std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return ((d.lock()).get())->HaveActiveAse();
    }
  });

  if (iter == leAudioDevices_.end() || iter->expired()) {
    return nullptr;
  }

  return (iter->lock()).get();
}

LeAudioDevice* LeAudioDeviceGroup::GetNextActiveDevice(LeAudioDevice* leAudioDevice) const {
  auto iter =
          std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&leAudioDevice](auto& d) {
            if (d.expired()) {
              return false;
            } else {
              return (d.lock()).get() == leAudioDevice;
            }
          });

  if (iter == leAudioDevices_.end() || std::distance(iter, leAudioDevices_.end()) < 1) {
    return nullptr;
  }

  iter = std::find_if(std::next(iter, 1), leAudioDevices_.end(), [](auto& d) {
    if (d.expired()) {
      return false;
    } else {
      return ((d.lock()).get())->HaveActiveAse();
    }
  });

  return (iter == leAudioDevices_.end()) ? nullptr : (iter->lock()).get();
}

int LeAudioDeviceGroup::GetNumOfActiveDevices(void) const {
  int result = 0;
  for (auto dev = GetFirstActiveDevice(); dev; dev = GetNextActiveDevice(dev)) {
    result++;
  }
  return result;
}

LeAudioDevice* LeAudioDeviceGroup::GetFirstActiveDeviceByCisAndDataPathState(
        CisState cis_state, DataPathState data_path_state) const {
  auto iter = std::find_if(
          leAudioDevices_.begin(), leAudioDevices_.end(), [&data_path_state, &cis_state](auto& d) {
            if (d.expired()) {
              return false;
            }

            return ((d.lock()).get())
                           ->GetFirstActiveAseByCisAndDataPathState(cis_state, data_path_state) !=
                   nullptr;
          });

  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  return iter->lock().get();
}

LeAudioDevice* LeAudioDeviceGroup::GetNextActiveDeviceByCisAndDataPathState(
        LeAudioDevice* leAudioDevice, CisState cis_state, DataPathState data_path_state) const {
  auto iter =
          std::find_if(leAudioDevices_.begin(), leAudioDevices_.end(), [&leAudioDevice](auto& d) {
            if (d.expired()) {
              return false;
            }

            return d.lock().get() == leAudioDevice;
          });

  if (std::distance(iter, leAudioDevices_.end()) < 1) {
    return nullptr;
  }

  iter = std::find_if(
          std::next(iter, 1), leAudioDevices_.end(), [&cis_state, &data_path_state](auto& d) {
            if (d.expired()) {
              return false;
            }

            return ((d.lock()).get())
                           ->GetFirstActiveAseByCisAndDataPathState(cis_state, data_path_state) !=
                   nullptr;
          });

  if (iter == leAudioDevices_.end()) {
    return nullptr;
  }

  return iter->lock().get();
}

static bool isIntervalAndLatencyProperlySet(uint32_t sdu_interval_us, uint16_t max_latency_ms) {
  log::verbose("sdu_interval_us: {}, max_latency_ms: {}", sdu_interval_us, max_latency_ms);

  if (sdu_interval_us == 0) {
    return max_latency_ms == bluetooth::le_audio::types::kMaxTransportLatencyMin;
  }
  return (1000 * max_latency_ms) >= sdu_interval_us;
}

std::optional<types::CigQosConfig> LeAudioDeviceGroup::GetActiveCigQosConfig(void) {
  types::CigQosConfig config{};
  config.sdu_interval_c_to_p = GetSduInterval(bluetooth::le_audio::types::kLeAudioDirectionSink);
  config.sdu_interval_p_to_c = GetSduInterval(bluetooth::le_audio::types::kLeAudioDirectionSource);
  config.sca = GetSCA();
  config.packing = GetPacking();
  config.framing = GetFraming();
  config.max_trans_lat_c_to_p = GetMaxTransportLatencyCToP();
  config.max_trans_lat_p_to_c = GetMaxTransportLatencyPToC();

  if (!isIntervalAndLatencyProperlySet(config.sdu_interval_c_to_p, config.max_trans_lat_c_to_p) ||
      !isIntervalAndLatencyProperlySet(config.sdu_interval_p_to_c, config.max_trans_lat_p_to_c)) {
    log::error("Latency and interval not properly set");
    PrintDebugState();
    return std::nullopt;
  }

  uint8_t sink_phy_bitmask = GetPhyBitmask(bluetooth::le_audio::types::kLeAudioDirectionSink);
  uint8_t source_phy_bitmask = GetPhyBitmask(bluetooth::le_audio::types::kLeAudioDirectionSource);

  config.phy_c_to_p = utils::GetPreferredSinglePhy(sink_phy_bitmask);
  config.phy_p_to_c = utils::GetPreferredSinglePhy(source_phy_bitmask);

  // Use 1M Phy for the ACK packet from remote device to phone for better
  // sensitivity
  if (asymmetric_phy_for_unidirectional_cis_supported && config.sdu_interval_p_to_c == 0 &&
      (source_phy_bitmask & bluetooth::hci::kIsoCigPhy1M) != 0) {
    log::info("Use asymmetric PHY for unidirectional CIS");
    config.phy_p_to_c = bluetooth::hci::kIsoCigPhy1M;
  }

  config.max_sdu_size_c_to_p = 0;
  config.max_sdu_size_p_to_c = 0;
  config.rtn_c_to_p = 0;
  config.rtn_p_to_c = 0;

  /* Currently assumed Sink/Source configuration is same across cis types.
   * If a cis in cises_ is currently associated with active device/ASE(s),
   * use the Sink/Source configuration for the same.
   * If a cis in cises_ is not currently associated with active device/ASE(s),
   * use the Sink/Source configuration for the cis in cises_
   * associated with a active device/ASE(s). When the same cis is associated
   * later, with active device/ASE(s), check if current configuration is
   * supported or not, if not, reconfigure CIG.
   */
  for (const auto& cis : cig.GetCises()) {
    uint16_t max_sdu_size_c_to_p_temp =
            GetMaxSduSize(bluetooth::le_audio::types::kLeAudioDirectionSink, cis.id);
    uint16_t max_sdu_size_p_to_c_temp =
            GetMaxSduSize(bluetooth::le_audio::types::kLeAudioDirectionSource, cis.id);
    uint8_t rtn_c_to_p_temp = GetRtn(bluetooth::le_audio::types::kLeAudioDirectionSink, cis.id);
    uint8_t rtn_p_to_c_temp = GetRtn(bluetooth::le_audio::types::kLeAudioDirectionSource, cis.id);

    config.max_sdu_size_c_to_p =
            max_sdu_size_c_to_p_temp ? max_sdu_size_c_to_p_temp : config.max_sdu_size_c_to_p;
    config.max_sdu_size_p_to_c =
            max_sdu_size_p_to_c_temp ? max_sdu_size_p_to_c_temp : config.max_sdu_size_p_to_c;
    config.rtn_c_to_p = rtn_c_to_p_temp ? rtn_c_to_p_temp : config.rtn_c_to_p;
    config.rtn_p_to_c = rtn_p_to_c_temp ? rtn_p_to_c_temp : config.rtn_p_to_c;
  }

  /* Make sure, the parameters makes sense and CIG which is about to be created is useful in any
   * sense. e.g. Any direction is enabled, there is no logical mistakes in the parameters.
   */
  bool no_direction_enabled_due_to_sdu_interval =
          (config.sdu_interval_c_to_p == 0 && config.sdu_interval_p_to_c == 0);
  bool no_direction_enabled_due_max_latencies_setting =
          (config.max_trans_lat_c_to_p == bluetooth::le_audio::types::kMaxTransportLatencyMin &&
           config.max_trans_lat_p_to_c == bluetooth::le_audio::types::kMaxTransportLatencyMin);
  bool no_direction_enabled_due_max_sdu_sizes_zero =
          (config.max_sdu_size_c_to_p == 0 && config.max_sdu_size_p_to_c == 0);

  /* The mismatch where one of the sdu size or sdu interval is 0 while the other parameter is 0 is
   * a non-sense configuration. We should catch that and avoid creating such a CIG.
   */
  bool is_c_to_p_sdu_config_mismatched =
          ((config.max_sdu_size_c_to_p == 0) != (config.sdu_interval_c_to_p == 0));
  bool is_p_to_c_sdu_config_mismatched =
          ((config.max_sdu_size_p_to_c == 0) != (config.sdu_interval_p_to_c == 0));

  if (no_direction_enabled_due_to_sdu_interval || no_direction_enabled_due_max_latencies_setting ||
      no_direction_enabled_due_max_sdu_sizes_zero ||
      (is_c_to_p_sdu_config_mismatched || is_p_to_c_sdu_config_mismatched)) {
    log::error("Trying to create invalid group");
    PrintDebugState();
    return std::nullopt;
  }

  return config;
}

std::optional<types::AseQosConfiguration> LeAudioDeviceGroup::GetValidatedQosConfig(
        LeAudioContextType context_type, const RawAddress& bd_addr, uint8_t direction) const {
  if (direction != types::kLeAudioDirectionSink && direction != types::kLeAudioDirectionSource) {
    log::error("Invalid direction");
    return std::nullopt;
  }

  auto audio_set_config = GetCachedConfiguration(context_type);
  if (!audio_set_config) {
    return std::nullopt;
  }
  return audio_set_config->getValidatedQosConfig(bd_addr, direction);
}

bool LeAudioDeviceGroup::HasValidatedQosConfig(LeAudioContextType context_type,
                                               const RawAddress& bd_addr) const {
  auto audio_set_config = GetCachedConfiguration(context_type);
  if (!audio_set_config) {
    return false;
  }

  return audio_set_config->hasValidatedQosConfig(bd_addr);
}

void LeAudioDeviceGroup::StoreValidatedQosConfig(LeAudioContextType context_type) {
  std::shared_ptr<types::AudioSetConfiguration> current_config = nullptr;
  auto map_ptr = GetContextToCacheConfigurationsMap();
  if (map_ptr) {
    auto it = map_ptr->find(context_type);
    if (it != map_ptr->end()) {
      current_config = it->second.second;
    }
  }

  if (!current_config) {
    log::warn("No cached configuration for group {} for context_type: {}", group_id_,
              common::ToString(context_type));
    return;
  }

  auto store_validated_qos = [](const RawAddress& bd_addr, const struct ase& ase,
                                std::vector<types::AseConfiguration>& configurations) {
    for (auto& config : configurations) {
      if (config.validated_qos) {
        continue;
      }
      log::info("codec_config: {}, ase_codec_config: {}", common::ToString(config.codec),
                common::ToString(ase.codec_config));

      /* Audio HAL is required to provide channel allocation. Software path is not.
       * If audio allocation is provided then make sure to store qos_config to config where
       * config.codec matches ase.codec_config */
      if (config.codec.GetAudioChannelAllocation() != 0 && config.codec != ase.codec_config) {
        continue;
      }
      config.validated_qos = std::make_pair(bd_addr, ase.qos_config);
      return true;
    }
    return false;
  };

  for (const auto& leAudioDevice : leAudioDevices_) {
    if (auto dev = leAudioDevice.lock()) {
      for (const auto& ase : dev->ases_) {
        if (!ase.active) {
          continue;
        }
        auto result =
                store_validated_qos(dev->address_, ase, current_config->confs.get(ase.direction));
        log::debug("{} QoS config group_id: {}, {}, ase_id: {}",
                   result ? "Stored" : "Could NOT store ", group_id_, dev->address_, ase.id);
      }
    }
  }
}

uint32_t LeAudioDeviceGroup::GetSduInterval(uint8_t direction) const {
  for (LeAudioDevice* leAudioDevice = GetFirstActiveDevice(); leAudioDevice != nullptr;
       leAudioDevice = GetNextActiveDevice(leAudioDevice)) {
    struct ase* ase = leAudioDevice->GetFirstActiveAseByDirection(direction);
    if (!ase) {
      continue;
    }
    return ase->qos_config.sdu_interval;
  }

  return 0;
}

uint8_t LeAudioDeviceGroup::GetSCA(void) const {
  uint8_t sca = bluetooth::hci::iso_manager::kIsoSca0To20Ppm;

  for (const auto& leAudioDevice : leAudioDevices_) {
    uint8_t dev_sca = get_btm_client_interface().peer.BTM_GetPeerSCA(leAudioDevice.lock()->address_,
                                                                     BT_TRANSPORT_LE);

    /* If we could not read SCA from the peer device or sca is 0,
     * then there is no reason to continue.
     */
    if ((dev_sca == 0xFF) || (dev_sca == 0)) {
      return 0;
    }

    /* The Slaves_Clock_Accuracy parameter shall be the worst-case sleep clock
     *accuracy of all the slaves that will participate in the CIG.
     */
    if (dev_sca < sca) {
      sca = dev_sca;
    }
  }

  return sca;
}

uint8_t LeAudioDeviceGroup::GetPacking(void) const {
  auto active_config = GetActiveConfiguration();
  if (active_config) {
    log::info("packing type: {}", active_config->packing == bluetooth::hci::kIsoCigPackingSequential
                                          ? "Sequential"
                                          : "Interleaved");
    return active_config->packing;
  }

  if (android::sysprop::bluetooth::LeAudio::iso_interleaved_packing_enabled()) {
    log::info("No stream configuration has been set, return Interleaved packing type");
    return bluetooth::hci::kIsoCigPackingInterleaved;
  }

  log::info("No stream configuration has been set, return Sequential packing type");
  return bluetooth::hci::kIsoCigPackingSequential;
}

uint8_t LeAudioDeviceGroup::GetFraming(void) const {
  LeAudioDevice* leAudioDevice = GetFirstActiveDevice();
  log::assert_that(leAudioDevice, "Shouldn't be called without an active device.");

  do {
    struct ase* ase = leAudioDevice->GetFirstActiveAse();
    if (!ase) {
      continue;
    }

    do {
      if (ase->qos_preferences.supported_framing == types::kFramingUnframedPduUnsupported) {
        return bluetooth::hci::kIsoCigFramingFramed;
      }
    } while ((ase = leAudioDevice->GetNextActiveAse(ase)));
  } while ((leAudioDevice = GetNextActiveDevice(leAudioDevice)));

  return bluetooth::hci::kIsoCigFramingUnframed;
}

/* TODO: Preferred parameter may be other than minimum */
static uint16_t find_max_transport_latency(const LeAudioDeviceGroup* group, uint8_t direction) {
  uint16_t max_transport_latency = types::kMaxTransportLatencyMin;

  for (LeAudioDevice* leAudioDevice = group->GetFirstActiveDevice(); leAudioDevice != nullptr;
       leAudioDevice = group->GetNextActiveDevice(leAudioDevice)) {
    /* Find the minimum Max_Transport_Latency among all active ASEs */
    for (ase* ase = leAudioDevice->GetFirstActiveAseByDirection(direction); ase != nullptr;
         ase = leAudioDevice->GetNextActiveAseWithSameDirection(ase)) {
      /* The Max_Transport_Latency parameter shall be in the range of 0x0005 to 0x0FA0
       * as defined in the BAP Assigned Numbers.
       */
      if ((ase->qos_config.max_transport_latency <= types::kMaxTransportLatencyMin) ||
          (ase->qos_config.max_transport_latency > types::kMaxTransportLatencyMax)) {
        log::warn("Unexpected Max Transport Latency on {}, active ase_id: {}: Latency: {:#x}",
                  leAudioDevice->address_, ase->id, ase->qos_config.max_transport_latency);
        continue;
      }

      /* Assign new value if this is very first assignment or if new value is smaller than previous
       * one. Note: types::kMaxTransportLatencyMin is special as it is also used as a default value
       * when the direction is not used.
       */
      if (max_transport_latency == types::kMaxTransportLatencyMin ||
          ase->qos_config.max_transport_latency < max_transport_latency) {
        max_transport_latency = ase->qos_config.max_transport_latency;
      }
    }
  }

  return max_transport_latency;
}

uint16_t LeAudioDeviceGroup::GetMaxTransportLatencyPToC(void) const {
  return find_max_transport_latency(this, types::kLeAudioDirectionSource);
}

uint16_t LeAudioDeviceGroup::GetMaxTransportLatencyCToP(void) const {
  return find_max_transport_latency(this, types::kLeAudioDirectionSink);
}

uint32_t LeAudioDeviceGroup::GetTransportLatencyUs(uint8_t direction) const {
  if (direction == types::kLeAudioDirectionSink) {
    return transport_latency_c_to_p_us_;
  } else if (direction == types::kLeAudioDirectionSource) {
    return transport_latency_p_to_c_us_;
  } else {
    log::error("invalid direction");
    return 0;
  }
}

void LeAudioDeviceGroup::SetTransportLatency(uint8_t direction, uint32_t new_transport_latency_us) {
  uint32_t* transport_latency_us;

  if (direction == types::kLeAudioDirectionSink) {
    transport_latency_us = &transport_latency_c_to_p_us_;
  } else if (direction == types::kLeAudioDirectionSource) {
    transport_latency_us = &transport_latency_p_to_c_us_;
  } else {
    log::error("invalid direction");
    return;
  }

  if (*transport_latency_us == new_transport_latency_us) {
    return;
  }

  if ((*transport_latency_us != 0) && (*transport_latency_us != new_transport_latency_us)) {
    log::warn("Different transport latency for group:  old: {} [us], new: {} [us]",
              static_cast<int>(*transport_latency_us), static_cast<int>(new_transport_latency_us));
    return;
  }

  log::info("updated group {} transport latency: {} [us]", static_cast<int>(group_id_),
            static_cast<int>(new_transport_latency_us));
  *transport_latency_us = new_transport_latency_us;
}

uint8_t LeAudioDeviceGroup::GetRtn(uint8_t direction, uint8_t cis_id) const {
  LeAudioDevice* leAudioDevice = GetFirstActiveDevice();
  log::assert_that(leAudioDevice, "Shouldn't be called without an active device.");

  do {
    auto ases_pair = leAudioDevice->GetAsesByCisId(cis_id);

    if (ases_pair.sink && direction == types::kLeAudioDirectionSink) {
      return ases_pair.sink->qos_config.retrans_nb;
    } else if (ases_pair.source && direction == types::kLeAudioDirectionSource) {
      return ases_pair.source->qos_config.retrans_nb;
    }
  } while ((leAudioDevice = GetNextActiveDevice(leAudioDevice)));

  return 0;
}

uint16_t LeAudioDeviceGroup::GetMaxSduSize(uint8_t direction, uint8_t cis_id) const {
  LeAudioDevice* leAudioDevice = GetFirstActiveDevice();
  log::assert_that(leAudioDevice, "Shouldn't be called without an active device.");

  do {
    auto ases_pair = leAudioDevice->GetAsesByCisId(cis_id);

    if (ases_pair.sink && direction == types::kLeAudioDirectionSink) {
      return ases_pair.sink->qos_config.max_sdu_size;
    } else if (ases_pair.source && direction == types::kLeAudioDirectionSource) {
      return ases_pair.source->qos_config.max_sdu_size;
    }
  } while ((leAudioDevice = GetNextActiveDevice(leAudioDevice)));

  return 0;
}

uint8_t LeAudioDeviceGroup::GetPhyBitmask(uint8_t direction) const {
  LeAudioDevice* leAudioDevice = GetFirstActiveDevice();
  log::assert_that(leAudioDevice, "Shouldn't be called without an active device.");

  // local supported PHY's
  uint8_t phy_bitfield = bluetooth::hci::kIsoCigPhy1M;
  auto controller = bluetooth::shim::GetController();
  if (controller && controller->SupportsBle2mPhy()) {
    phy_bitfield |= bluetooth::hci::kIsoCigPhy2M;
  }

  if (controller && controller->IsLeHdtSupported()) {
    log::info("LeAudioDeviceGroup::GetPhyBitmask: add HDT to local supp bitfield");
    phy_bitfield |= bluetooth::hci::kIsoCigPhyHdt;
  }

  if (!leAudioDevice) {
    log::error("No active leaudio device for direction?: {}", direction);
    return phy_bitfield;
  }

  do {
    struct ase* ase = leAudioDevice->GetFirstActiveAseByDirection(direction);
    if (!ase) {
      return phy_bitfield;
    }

    do {
      if (direction == ase->direction) {
        phy_bitfield &= leAudioDevice->GetPhyBitmask();
        log::verbose("ASE server preferred Phy 0x{:02x} ",
                     static_cast<int>(ase->qos_preferences.preferred_phy));

        // A value of 0x00 denotes no preference
        if (ase->qos_preferences.preferred_phy &&
            (phy_bitfield & ase->qos_preferences.preferred_phy)) {
          phy_bitfield &= ase->qos_preferences.preferred_phy;
          log::debug("Using ASE preferred phy 0x{:02x}", static_cast<int>(phy_bitfield));
        } else {
          log::warn("ASE preferred 0x{:02x} has nothing common with phy_bitfield 0x{:02x}",
                    static_cast<int>(ase->qos_preferences.preferred_phy),
                    static_cast<int>(phy_bitfield));
        }
      }
    } while ((ase = leAudioDevice->GetNextActiveAseWithSameDirection(ase)));
  } while ((leAudioDevice = GetNextActiveDevice(leAudioDevice)));

  return phy_bitfield;
}

bool LeAudioDeviceGroup::GetPresentationDelay(uint32_t* delay, uint8_t direction) const {
  uint32_t common_delay_min = 0;
  uint32_t common_delay_max = 0xFFFFFF; /* 3 Octects  */
  uint32_t common_preferred_delay_min = common_delay_min;
  uint32_t common_preferred_delay_max = common_delay_max;

  LeAudioDevice* leAudioDevice = GetFirstActiveDevice();
  log::assert_that(leAudioDevice, "Shouldn't be called without an active device.");

  /* Here we are trying to find a common supported presentation delay range for all active ASEs
   * We are looking in both ranges, the regular one and preferred. This is expected that coordinated
   * set will provide presentation delays ranges which have a common part. */
  for (; leAudioDevice; leAudioDevice = GetNextActiveDevice(leAudioDevice)) {
    for (struct ase* ase = leAudioDevice->GetFirstActiveAseByDirection(direction); ase;
         ase = leAudioDevice->GetNextActiveAseWithSameDirection(ase)) {
      /* Make sure provided presentation delay has a common range. */
      if (ase->qos_preferences.pres_delay_min > common_delay_max ||
          ase->qos_preferences.pres_delay_max < common_delay_min) {
        return false;
      }

      if (ase->qos_preferences.pres_delay_min > common_delay_min) {
        common_delay_min = ase->qos_preferences.pres_delay_min;
      }
      if (ase->qos_preferences.pres_delay_max < common_delay_max) {
        common_delay_max = ase->qos_preferences.pres_delay_max;
      }
      if (ase->qos_preferences.preferred_pres_delay_min > common_preferred_delay_min) {
        common_preferred_delay_min = ase->qos_preferences.preferred_pres_delay_min;
      }
      if (ase->qos_preferences.preferred_pres_delay_max < common_preferred_delay_max &&
          ase->qos_preferences.preferred_pres_delay_max != types::kPresDelayNoPreference) {
        common_preferred_delay_max = ase->qos_preferences.preferred_pres_delay_max;
      }
    }
  }

  if (common_preferred_delay_min <= common_preferred_delay_max &&
      common_preferred_delay_min >= common_delay_min &&
      common_preferred_delay_min <= common_delay_max) {
    log::debug("direction {}, preferred delay: {:#x}  ", direction, common_preferred_delay_min);
    *delay = common_preferred_delay_min;
  } else {
    log::debug("direction {}, delay_min: {:#x}  ", direction, common_delay_min);
    *delay = common_delay_min;
  }

  return true;
}

uint16_t LeAudioDeviceGroup::GetRemoteDelay(uint8_t direction) const {
  uint16_t remote_delay_ms = 0;
  uint32_t presentation_delay;

  if (!GetFirstActiveDevice() || !GetPresentationDelay(&presentation_delay, direction)) {
    /* This should never happens at stream request time but to be safe return
     * some sample value to not break streaming
     */
    log::error("No active device available. Default value used.");
    return 100;
  }

  /* us to ms */
  remote_delay_ms = presentation_delay / 1000;
  remote_delay_ms += GetTransportLatencyUs(direction) / 1000;

  return remote_delay_ms;
}

BidirectionalPair<bool> LeAudioDeviceGroup::GetDirectionSupport(
        types::LeAudioContextType ctx_type) const {
  auto audio_context_type_manager = AudioContextTypeManager::Get();
  if (audio_context_type_manager == nullptr) {
    log::warn("audio_context_type_manager is nullptr");
    return {false, false};
  }

  if (audio_context_type_manager->IsAnyMetadataSet()) {
    /* If current configuration according to context type manager is different than provided ctx
     * type as a parameter, it means, this function is called to build a cache which should not
     * depend on current context configuration
     */
    auto [config_context, remote_contexts] =
            audio_context_type_manager->GetAudioContextsForTheGroup(this);
    if (config_context == ctx_type) {
      return {.sink = remote_contexts.sink.any(), .source = remote_contexts.source.any()};
    }
  }

  return audio_context_type_manager->GetDirectionsForGivenContext(ctx_type, this);
}

BidirectionalPair<bool> LeAudioDeviceGroup::GetConfiguredDirections(void) const {
  auto active_config = GetActiveConfiguration();
  if (active_config == nullptr) {
    log::info("group_id: {} is not configured", group_id_);
    return {false, false};
  }

  auto directions = active_config->getDirections();
  log::info("group_id: {}, sink: {}, source: {}", group_id_, directions.sink, directions.source);
  return directions;
}

CodecManager::UnicastConfigurationRequirements
LeAudioDeviceGroup::GetAudioSetConfigurationRequirements(types::LeAudioContextType ctx_type) const {
  log::debug("context_type: {}", (static_cast<AudioContexts>(ctx_type)).to_string());
  auto new_req = CodecManager::UnicastConfigurationRequirements{
          .audio_context_type = ctx_type,
          .flags = CodecManager::Flags::NONE,
  };

  bool remote_has_gmap = false;
  BidirectionalPair<bool> has_direction = GetDirectionSupport(ctx_type);

  // Define a requirement for each location. Knowing codec specific
  // capabilities (i.e. multiplexing capability) the config provider can
  // determine the number of ASEs to activate.
  for (auto const& weak_dev_ptr : leAudioDevices_) {
    auto device = weak_dev_ptr.lock();
    if (!device) {
      log::warn("Device is not reachable");
      continue;
    }
    BidirectionalPair<bool> has_location = {false, false};

    for (auto remote_direction : {types::kLeAudioDirectionSink, types::kLeAudioDirectionSource}) {
      if (!has_direction.get(remote_direction)) {
        log::info("Skipping {} direction",
                  remote_direction == types::kLeAudioDirectionSource ? "Decoding" : "Encoding");
        continue;
      }

      auto const& dev_locations = device->audio_locations_.get(remote_direction);
      if (dev_locations == std::nullopt) {
        log::debug("Device {} has no audio allocation for direction: {}", device->address_,
                   (int)remote_direction);
        continue;
      }

      if (device->GetAseCount(remote_direction) == 0) {
        log::warn("Device {} has no ASEs for direction: {}", device->address_,
                  (int)remote_direction);
        continue;
      }

      has_location.get(remote_direction) = true;
      auto& direction_req = (remote_direction == types::kLeAudioDirectionSink)
                                    ? new_req.sink_requirements
                                    : new_req.source_requirements;
      if (!direction_req) {
        direction_req = std::vector<
                CodecManager::UnicastConfigurationRequirements::DeviceDirectionRequirements>();
      }

      // Pass the audio channel allocation requirement according to TMAP
      auto locations =
              dev_locations->value.to_ulong() & (codec_spec_conf::kLeAudioLocationFrontLeft |
                                                 codec_spec_conf::kLeAudioLocationFrontRight);
      CodecManager::UnicastConfigurationRequirements::DeviceDirectionRequirements config_req;
      config_req.params.Add(codec_spec_conf::kLeAudioLtvTypeAudioChannelAllocation,
                            (uint32_t)locations);
      if (preferred_config_.get(remote_direction) &&
          preferred_config_.get(remote_direction)->codec_priority != -1) {
        if (preferred_config_.get(remote_direction)->sample_rate !=
            LE_AUDIO_SAMPLE_RATE_INDEX_NONE) {
          config_req.params.Add(
                  codec_spec_conf::kLeAudioLtvTypeSamplingFreq,
                  UINT8_TO_VEC_UINT8(codec_spec_conf::SingleSamplingFreqCapability2Config(
                          preferred_config_.get(remote_direction)->sample_rate)));
        }
        if (preferred_config_.get(remote_direction)->frame_duration !=
            LE_AUDIO_FRAME_DURATION_INDEX_NONE) {
          config_req.params.Add(
                  codec_spec_conf::kLeAudioLtvTypeFrameDuration,
                  UINT8_TO_VEC_UINT8(codec_spec_conf::SingleFrameDurationCapability2Config(
                          preferred_config_.get(remote_direction)->frame_duration)));
        }
        if (preferred_config_.get(remote_direction)->octets_per_frame != 0) {
          config_req.params.Add(
                  codec_spec_conf::kLeAudioLtvTypeOctetsPerCodecFrame,
                  UINT16_TO_VEC_UINT8(preferred_config_.get(remote_direction)->octets_per_frame));
        }
      }
      config_req.target_latency = utils::GetTargetLatencyForAudioContext(ctx_type);
      log::info("Device {} pushes requirement, location: {}, direction: {}", device->address_,
                (int)locations, (int)remote_direction);
      direction_req->push_back(std::move(config_req));
    }

    // Push sink PACs if there are some sink requirements
    if (has_location.sink && !device->snk_pacs_.empty()) {
      if (!new_req.sink_pacs) {
        new_req.sink_pacs = std::vector<types::acs_ac_record>{};
      }
      for (auto const& [_, pac_char] : device->snk_pacs_) {
        for (auto const& pac_record : pac_char) {
          new_req.sink_pacs->push_back(pac_record);
        }
      }
    }

    // Push source PACs if there are some source requirements
    if (has_location.source && !device->src_pacs_.empty()) {
      if (!new_req.source_pacs) {
        new_req.source_pacs = std::vector<types::acs_ac_record>{};
      }
      for (auto& [_, pac_char] : device->src_pacs_) {
        for (auto const& pac_record : pac_char) {
          new_req.source_pacs->push_back(pac_record);
        }
      }
    }

    if (device->gmap_client_) {
      remote_has_gmap = true;
    }
  }

  switch (ctx_type) {
    case ::bluetooth::le_audio::types::LeAudioContextType::GAME:
      if (GmapClient::IsGmapClientEnabled() && GmapServer::IsGmapServerEnabled() &&
          remote_has_gmap) {
        // Allow asymmetric configurations for the low latency GAME scenarios
        new_req.flags = CodecManager::Flags(new_req.flags | CodecManager::Flags::ALLOW_ASYMMETRIC |
                                            CodecManager::Flags::LOW_LATENCY);
        log::debug(
                "GMAP is enabled. Set asymmetric flag for the GAME audio context configuration "
                "requests.");
      } else {
        log::debug(
                "GMAP is disabled, remote_has_gmap: {}, gmap_client_enabled: {}, "
                "gmap_server_enabled: {}",
                remote_has_gmap, GmapClient::IsGmapClientEnabled(),
                GmapServer::IsGmapServerEnabled());
      }
      break;
    case ::bluetooth::le_audio::types::LeAudioContextType::MEDIA:
      if (dsa_.mode == DsaMode::ISO_SW || dsa_.mode == DsaMode::ISO_HW) {
        log::debug("Setting the DSA flag for mode: {}", common::ToString(dsa_.mode));
        // Set the DSA flags
        new_req.flags = CodecManager::Flags(new_req.flags | CodecManager::Flags::SPATIAL_AUDIO);
      }
      break;
    default:
      break;
  }

  // Make sure to provide Headtracking PAC records if DSA back channel is expected
  if ((new_req.flags & CodecManager::Flags::SPATIAL_AUDIO) && !new_req.source_pacs.has_value()) {
    for (auto const& weak_dev_ptr : leAudioDevices_) {
      auto device = weak_dev_ptr.lock();
      if (!device) {
        log::warn("Device is not reachable");
        continue;
      }

      if (!device->src_pacs_.empty()) {
        if (!new_req.source_pacs) {
          new_req.source_pacs = std::vector<types::acs_ac_record>{};
        }
        for (auto& [_, pac_char] : device->src_pacs_) {
          for (auto const& pac_record : pac_char) {
            new_req.source_pacs->push_back(pac_record);
          }
        }
      }
    }
  }

  return new_req;
}

bool LeAudioDeviceGroup::UpdateAudioSetConfigurationCache(LeAudioContextType ctx_type) const {
  auto requirements = GetAudioSetConfigurationRequirements(ctx_type);
  if (!requirements.sink_pacs && !requirements.source_pacs) {
    log::debug("No requirements for context type: {}", common::ToString(ctx_type));
    return false;
  }

  bool use_preference = (preferred_config_.sink && preferred_config_.source &&
                         preferred_config_.sink->codec_priority != -1 &&
                         preferred_config_.source->codec_priority != -1);

  std::unique_ptr<types::AudioSetConfiguration> new_conf = nullptr;
  if (use_preference) {
    new_conf = CodecManager::GetInstance()->GetCodecConfig(
            requirements, [this, use_preference](auto const& arg1, auto const& arg2) {
              return FindFirstSupportedConfiguration(arg1, arg2, use_preference);
            });
  }

  if (!new_conf) {
    if (use_preference) {
      log::info("Preferred config not supported, fallback to default for context type: {}",
                common::ToString(ctx_type));
      use_preference = false;
    }
    new_conf = CodecManager::GetInstance()->GetCodecConfig(
            requirements, [this, use_preference](auto const& arg1, auto const& arg2) {
              return FindFirstSupportedConfiguration(arg1, arg2, use_preference);
            });
  }

  auto old_map = GetContextToCacheConfigurationsMap();

  bool update_config = true;

  auto it = old_map->find(ctx_type);
  if (it != old_map->end()) {
    const auto& [is_preferred, existing_conf] = it->second;
    update_config = (new_conf.get() != existing_conf.get()) || (is_preferred != use_preference);
  }

  if (update_config) {
    log::info("config: {} -> {}, use_preference: {}", common::ToString(ctx_type),
              new_conf ? new_conf->name.c_str() : "(none)", use_preference);

    auto new_map = std::make_shared<CacheMap>(*old_map);

    new_map->erase(ctx_type);

    if (new_conf) {
      new_map->insert({ctx_type, {use_preference, std::move(new_conf)}});
    }

    SetContextToCacheConfigurationsMap(new_map);
  }

  return update_config;
}

bool LeAudioDeviceGroup::SetPreferredAudioSetConfiguration(
        const bluetooth::le_audio::btle_audio_codec_config_t& input_codec_config,
        const bluetooth::le_audio::btle_audio_codec_config_t& output_codec_config) {
  if (input_codec_config.codec_priority == -1 || output_codec_config.codec_priority == -1) {
    log::info("Clear codec config");
    ResetPreferredAudioSetConfiguration();
    return true;
  }

  preferred_config_.sink = std::make_unique<btle_audio_codec_config_t>(output_codec_config);
  preferred_config_.source = std::make_unique<btle_audio_codec_config_t>(input_codec_config);

  bool is_updated = false;

  for (LeAudioContextType ctx_type : types::kLeAudioContextAllTypesArray) {
    is_updated |= UpdateAudioSetConfigurationCache(ctx_type);
  }

  return is_updated;
}

bool LeAudioDeviceGroup::IsUsingPreferredAudioSetConfiguration(
        const LeAudioContextType& context_type) const {
  if (!preferred_config_.sink || !preferred_config_.source) {
    return false;
  }

  if (preferred_config_.sink->codec_priority == -1 ||
      preferred_config_.source->codec_priority == -1) {
    return false;
  }

  auto map_ptr = GetContextToCacheConfigurationsMap();
  if (map_ptr->count(context_type) != 0) {
    return map_ptr->at(context_type).first;
  }

  return false;
}

void LeAudioDeviceGroup::ResetPreferredAudioSetConfiguration(void) const {
  log::info("Reset preferred configuration cached for all cotexts.");
  preferred_config_.sink = nullptr;
  preferred_config_.source = nullptr;
  ClearContextToCacheConfigurationsMap();
}

void LeAudioDeviceGroup::InvalidateCachedConfigurations(void) {
  log::info("Group id: {}", group_id_);
  ClearContextToCacheConfigurationsMap();
}

void LeAudioDeviceGroup::InvalidateCachedConfigurations(LeAudioContextType context_type) {
  log::info("Group id: {} context_type: {}", group_id_, common::ToString(context_type));
  RemoveFromContextToCacheConfigurationsMap(context_type);
}

types::BidirectionalPair<AudioContexts> LeAudioDeviceGroup::GetLatestAvailableContexts() const {
  types::BidirectionalPair<AudioContexts> contexts;
  for (const auto& device : leAudioDevices_) {
    auto shared_ptr = device.lock();
    if (shared_ptr && shared_ptr->GetConnectionState() == DeviceConnectState::CONNECTED) {
      contexts.sink |= shared_ptr->GetAvailableContexts(types::kLeAudioDirectionSink);
      contexts.source |= shared_ptr->GetAvailableContexts(types::kLeAudioDirectionSource);
    }
  }
  return contexts;
}

bool LeAudioDeviceGroup::ReloadAudioLocations(void) {
  types::BidirectionalPair<std::optional<AudioLocations>> updated_audio_locations = {
          .sink = std::nullopt, .source = std::nullopt};

  for (const auto& device_locked : leAudioDevices_) {
    auto device = device_locked.lock();
    if (device && device->GetConnectionState() == DeviceConnectState::CONNECTED) {
      if (device->audio_locations_.sink) {
        updated_audio_locations.sink =
                updated_audio_locations.sink.value_or(0) | device->audio_locations_.sink->value;
      }
      if (device->audio_locations_.source) {
        updated_audio_locations.source =
                updated_audio_locations.source.value_or(0) | device->audio_locations_.source->value;
      }
    }
  }

  /* Nothing has changed */
  if (updated_audio_locations == audio_locations_) {
    return false;
  }

  audio_locations_ = updated_audio_locations;
  return true;
}

bool LeAudioDeviceGroup::ReloadAudioDirections(void) {
  uint8_t updated_audio_directions = 0x00;

  for (const auto& device : leAudioDevices_) {
    if (device.expired() ||
        (device.lock().get()->GetConnectionState() != DeviceConnectState::CONNECTED)) {
      continue;
    }
    updated_audio_directions |= device.lock().get()->audio_directions_;
  }

  /* Nothing has changed */
  if (updated_audio_directions == audio_directions_) {
    return false;
  }

  audio_directions_ = updated_audio_directions;

  return true;
}

AudioContexts LeAudioDeviceGroup::GetAllSupportedBidirectionalContextTypes(void) const {
  auto result = GetSupportedContexts(types::kLeAudioDirectionSink) &
                GetSupportedContexts(types::kLeAudioDirectionSource);

  result &= types::kLeAudioContextAllBidir;

  return result;
}

AudioContexts LeAudioDeviceGroup::GetAllSupportedSingleDirectionOnlyContextTypes(
        uint8_t remote_direction) const {
  AudioContexts result;

  /* Remote device present supported context types on the different directions.
   * It might happen that some "single directional" contexts are exposed on both
   * directions on the remote side.
   * Android takes the decision on the stream configuration based on the contexts therefore
   * there is defined list of host bidirectional and host single directional context
   * types. This function helps to filter out some missconfigurations on the remote side and return
   * single directional context types.
   * One of the use cases we want to handle here is is that usually VoiceAssistant and GAME are
   * bidirectional but some devices might remove it on purpose from one direction.
   */
  auto group_single_dir_only_contexts =
          GetSupportedContexts(remote_direction) & ~GetAllSupportedBidirectionalContextTypes();

  if (remote_direction == types::kLeAudioDirectionSink) {
    auto host_all_sink_contexts =
            types::kLeAudioContextAllRemoteSinkOnly | types::kLeAudioContextAllBidir;
    result = host_all_sink_contexts & group_single_dir_only_contexts;

  } else {
    auto host_all_source_contexts =
            types::kLeAudioContextAllRemoteSource | types::kLeAudioContextAllBidir;
    result = host_all_source_contexts & group_single_dir_only_contexts;
  }

  return result;
}

bool LeAudioDeviceGroup::IsInTransition(void) const { return in_transition_; }

bool LeAudioDeviceGroup::IsStreaming(void) const {
  return current_state_ == AseState::BTA_LE_AUDIO_ASE_STATE_STREAMING;
}

bool LeAudioDeviceGroup::IsReleasingOrIdle(void) const {
  /* If target state is IDLE then for sure group is either releasing or idle.
   * Otherwise, we have "idle states" - Idle or Configured when caching is
   * supported on the remote side. In both cases to check it is to make sure
   * group is not in transition.
   */
  return target_state_ == AseState::BTA_LE_AUDIO_ASE_STATE_IDLE ||
         ((current_state_ == AseState::BTA_LE_AUDIO_ASE_STATE_IDLE ||
           current_state_ == AseState::BTA_LE_AUDIO_ASE_STATE_CODEC_CONFIGURED) &&
          !in_transition_);
}

bool LeAudioDeviceGroup::IsReleasing(void) const {
  return (target_state_ == AseState::BTA_LE_AUDIO_ASE_STATE_IDLE) && in_transition_;
}

bool LeAudioDeviceGroup::IsFastEnablePossible(LeAudioContextType context_type) const {
  /* Fast Enable is only possible if supported on device side and validated QoS settings are
   * available (stored).
   */
  if (!IsFastEnableSupported()) {
    return false;
  }
  if (os::GetSystemPropertyBool(kFastEnableUseDefaultQoSProp, false)) {
    return true;
  }

  return HasValidatedQosConfig(context_type);
}

bool LeAudioDeviceGroup::IsFastEnableSupported(void) const {
  if (!com_android_bluetooth_flags_leaudio_fast_enable_support()) {
    return false;
  }

  if (leAudioDevices_.empty()) {
    return false;
  }

  bool supported = false;
  for (auto& weak : leAudioDevices_) {
    auto dev = weak.lock();
    if (!dev) {
      continue;
    }
    if (!(dev->ascs_feature_flags_ & kAscsFastEnableSupported)) {
      return false;
    }
    supported = true;
  }

  return supported;
}

bool LeAudioDeviceGroup::IsFastEnableWhileStreamingSupported(void) const {
  if (!IsFastEnableSupported()) {
    log::info("Fast enable is not supported for group_id: {}", group_id_);
    return false;
  }

  if (leAudioDevices_.empty()) {
    return false;
  }

  bool supported = false;
  for (auto& weak : leAudioDevices_) {
    auto dev = weak.lock();
    if (!dev) {
      continue;
    }
    if (!(dev->ascs_feature_flags_ & kAscsFastEnableWhileStreamingSupported)) {
      return false;
    }
    supported = true;
  }

  return supported;
}

bool LeAudioDeviceGroup::IsGroupStreamReady(void) const {
  bool is_device_ready = false;

  /* All connected devices must be ready */
  for (auto& weak : leAudioDevices_) {
    auto dev = weak.lock();
    if (!dev) {
      return false;
    }

    /* We are interested here in devices which are connected on profile level
     * and devices which are configured (meaning, have actived ASE(s))*/
    if (dev->GetConnectionState() == DeviceConnectState::CONNECTED && dev->HaveActiveAse()) {
      if (!dev->IsReadyToStream()) {
        return false;
      }
      is_device_ready = true;
    }
  }
  return is_device_ready;
}

bool LeAudioDeviceGroup::HaveAllCisesDisconnected(void) const {
  for (auto const& dev : leAudioDevices_) {
    if (dev.expired()) {
      continue;
    }
    if (dev.lock().get()->HaveAnyCisConnected()) {
      return false;
    }
  }
  return true;
}

uint8_t LeAudioDeviceGroup::CigConfiguration::GetFirstFreeCisId(CisType cis_type) const {
  log::info("Group: {}, group_id: {} cis_type: {}", std::format_ptr(group_), group_->group_id_,
            static_cast<int>(cis_type));
  for (size_t id = 0; id < cises.size(); id++) {
    log::verbose(" {}, id: {} type: {}, handle: {} ", cises[id].addr, id, cises[id].type,
                 cises[id].conn_handle);
    if (cises[id].addr.IsEmpty() && cises[id].type == cis_type) {
      return id;
    }
  }
  return kInvalidCisId;
}

types::LeAudioConfigurationStrategy LeAudioDeviceGroup::GetGroupSinkStrategy() const {
  /* Update the strategy if not set yet or was invalidated */
  if (!strategy_) {
    /* Choose the group configuration strategy based on PAC records */
    auto strategy_selector = [&, this](uint8_t direction) {
      int expected_group_size = Size();

      if (com_android_bluetooth_flags_leaudio_always_use_group_size_to_check_audio_config()) {
        expected_group_size = DesiredSize();
      }

      if (!audio_locations_.get(direction)) {
        log::error("No audio locations for direction: {} available in the group", +direction);
        return types::LeAudioConfigurationStrategy::RFU;
      }

      /* Simple strategy picker */
      log::debug("Group {} size {}", group_id_, expected_group_size);
      if (expected_group_size > 1) {
        return types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE;
      }

      /* Check supported audio locations */
      auto const& locations = audio_locations_.get(direction).value();

      log::verbose("audio location 0x{:04x}", locations.to_ulong());
      if (!(locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyLeft) ||
          !(locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyRight) || locations.none()) {
        return types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE;
      }

      auto device = GetFirstDevice();
      /* Note: Currently, the audio channel counts LTV is only mandatory for
       * LC3. */
      auto channel_count_bitmap = device->GetSupportedAudioChannelCounts(direction);
      log::debug("Supported channel counts for group {} (device {}) is {}", group_id_,
                 device->address_, channel_count_bitmap);
      if (channel_count_bitmap == 1) {
        return types::LeAudioConfigurationStrategy::STEREO_TWO_CISES_PER_DEVICE;
      }

      return types::LeAudioConfigurationStrategy::STEREO_ONE_CIS_PER_DEVICE;
    };
    strategy_ = strategy_selector(types::kLeAudioDirectionSink);
    if (strategy_ == types::LeAudioConfigurationStrategy::RFU) {
      log::warn("Unable to find the proper remote sink strategy. Trying source direction instead");
      strategy_ = strategy_selector(types::kLeAudioDirectionSource);
    }

    log::info("Group strategy set to: {}", [](types::LeAudioConfigurationStrategy strategy) {
      switch (strategy) {
        case types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE:
          return "MONO_ONE_CIS_PER_DEVICE";
        case types::LeAudioConfigurationStrategy::STEREO_TWO_CISES_PER_DEVICE:
          return "STEREO_TWO_CISES_PER_DEVICE";
        case types::LeAudioConfigurationStrategy::STEREO_ONE_CIS_PER_DEVICE:
          return "STEREO_ONE_CIS_PER_DEVICE";
        default:
          return "RFU";
      }
    }(*strategy_));
  }
  return *strategy_;
}

types::LeAudioConfigurationStrategy LeAudioDeviceGroup::FindGroupStrategyForConfig(
        const types::AudioSetConfiguration* audio_set_conf) const {
  auto strategy_selector = [&, this](uint8_t direction) {
    int expected_group_size = Size();

    if (com_android_bluetooth_flags_leaudio_game_handling_fixes()) {
      expected_group_size = DesiredSize();
    }

    if (!audio_locations_.get(direction)) {
      log::error("No audio locations for direction: {} available in the group {}", +direction,
                 group_id_);
      return types::LeAudioConfigurationStrategy::RFU;
    }

    /* Simple strategy picker */
    log::debug("Group {} size {}", group_id_, expected_group_size);
    if (expected_group_size > 1) {
      return types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE;
    }

    /* Check supported audio locations */
    auto const& locations = audio_locations_.get(direction).value();

    log::verbose("audio location 0x{:04x}", locations.to_ulong());
    if (!(locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyLeft) ||
        !(locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyRight) || locations.none()) {
      return types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE;
    }

    // Get the channel count from the provided configuration
    auto const& configs = audio_set_conf->confs.get(direction);
    auto config_element = std::max_element(
            configs.begin(), configs.end(),
            [](types::AseConfiguration const& a, types::AseConfiguration const& b) {
              return a.codec.GetChannelCountPerIsoStream() < b.codec.GetChannelCountPerIsoStream();
            });
    auto max_channel_count = (config_element != configs.end())
                                     ? config_element->codec.GetChannelCountPerIsoStream()
                                     : 1;
    if (max_channel_count == 1) {
      return types::LeAudioConfigurationStrategy::STEREO_TWO_CISES_PER_DEVICE;
    }

    return types::LeAudioConfigurationStrategy::STEREO_ONE_CIS_PER_DEVICE;
  };

  auto strategy = strategy_selector(types::kLeAudioDirectionSink);
  if (strategy == types::LeAudioConfigurationStrategy::RFU) {
    log::warn(
            "Unable to find the proper remote sink strategy for group {}. Trying source direction "
            "instead",
            group_id_);
    strategy = strategy_selector(types::kLeAudioDirectionSource);
  }

  log::info("Group strategy set to: {}", [](types::LeAudioConfigurationStrategy strategy) {
    switch (strategy) {
      case types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE:
        return "MONO_ONE_CIS_PER_DEVICE";
      case types::LeAudioConfigurationStrategy::STEREO_TWO_CISES_PER_DEVICE:
        return "STEREO_TWO_CISES_PER_DEVICE";
      case types::LeAudioConfigurationStrategy::STEREO_ONE_CIS_PER_DEVICE:
        return "STEREO_ONE_CIS_PER_DEVICE";
      default:
        return "RFU";
    }
  }(strategy));

  return strategy;
}

int LeAudioDeviceGroup::GetAseCount(uint8_t direction) const {
  int result = 0;
  for (const auto& device_iter : leAudioDevices_) {
    result += device_iter.lock()->GetAseCount(direction);
  }

  return result;
}

void LeAudioDeviceGroup::CigConfiguration::SetState(CigState state) {
  log::verbose("{} -> {}", bluetooth::common::ToString(state_), bluetooth::common::ToString(state));
  state_ = state;

  if (state_ != CigState::NONE) {
    return;
  }

  auto leAudioDevice = group_->GetFirstDevice();
  while (leAudioDevice != nullptr) {
    leAudioDevice->FreeLinkQualityReports();
    for (auto& ase : leAudioDevice->ases_) {
      ase.cis_state = CisState::IDLE;
      ase.data_path_state = DataPathState::IDLE;
    }
    leAudioDevice = group_->GetNextDevice(leAudioDevice);
  }
}

/* Calculate the total number of sink, source and bidirectional CISes required by the CIG,
 * for the given configuration audio context.
 */
void LeAudioDeviceGroup::CigConfiguration::GetCisCount(LeAudioContextType context_type,
                                                       uint8_t& out_cis_count_bidir,
                                                       uint8_t& out_cis_count_unidir_sink,
                                                       uint8_t& out_cis_count_unidir_source) const {
  auto expected_device_cnt = group_->DesiredSize();
  auto avail_group_ase_snk_cnt = group_->GetAseCount(types::kLeAudioDirectionSink);
  auto avail_group_ase_src_count = group_->GetAseCount(types::kLeAudioDirectionSource);

  auto directions = group_->GetDirectionSupport(context_type);
  bool is_bidirectional = directions.sink && directions.source;
  bool is_source_only = !directions.sink && directions.source;

  auto current_config = group_->GetCachedConfiguration(context_type);
  if (!current_config) {
    log::warn("No valid group configuration is currently available, looking into PAC records.");
  }

  // For non-LC3 codecs like Opus, we should base the strategy calcualation based on the config
  auto strategy = current_config ? group_->FindGroupStrategyForConfig(current_config.get())
                                 : group_->GetGroupSinkStrategy();
  log::debug(
          "{} {}, strategy {}, group avail sink ases: {}, "
          "group avail source ases {} expected_device_count {}",
          bluetooth::common::ToString(context_type),
          is_bidirectional ? "is bidirectional"
                           : (is_source_only ? "is source only" : "is sink only"),
          static_cast<int>(strategy), avail_group_ase_snk_cnt, avail_group_ase_src_count,
          expected_device_cnt);

  switch (strategy) {
    case types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE:
    /* This strategy is for the CSIS topology, e.g. two earbuds which are both
     * connected with a Phone
     */
    case types::LeAudioConfigurationStrategy::STEREO_ONE_CIS_PER_DEVICE:
      /* This strategy is for e.g. the banded headphones */
      if (is_bidirectional) {
        if ((avail_group_ase_snk_cnt > 0) && (avail_group_ase_src_count) > 0) {
          /* Prepare CIG to enable all microphones */
          out_cis_count_bidir = expected_device_cnt;
        } else {
          if (avail_group_ase_snk_cnt > 0) {
            out_cis_count_unidir_sink = expected_device_cnt;
          } else if (avail_group_ase_src_count > 0) {
            out_cis_count_unidir_source = expected_device_cnt;
          }
        }
      } else if (is_source_only) {
        out_cis_count_unidir_source = expected_device_cnt;
      } else {
        out_cis_count_unidir_sink = expected_device_cnt;
      }

      break;
    case types::LeAudioConfigurationStrategy::STEREO_TWO_CISES_PER_DEVICE:
      /* This strategy is for the old TWS topology. e.g. one earbud connected to
       * the Phone but each channel is carried in separate CIS
       */
      if (is_bidirectional) {
        if ((avail_group_ase_snk_cnt > 0) && (avail_group_ase_src_count) > 0) {
          /* Prepare CIG to enable all microphones per device */
          out_cis_count_bidir = expected_device_cnt;
          if (avail_group_ase_src_count > 1) {
            out_cis_count_bidir++;
          } else {
            out_cis_count_unidir_sink = expected_device_cnt;
          }
        } else {
          if (avail_group_ase_snk_cnt > 0) {
            out_cis_count_unidir_sink = 2 * expected_device_cnt;
          } else if (avail_group_ase_src_count > 0) {
            out_cis_count_unidir_source = 2 * expected_device_cnt;
          }
        }
      } else if (is_source_only) {
        out_cis_count_unidir_source = 2 * expected_device_cnt;
      } else {
        out_cis_count_unidir_sink = 2 * expected_device_cnt;
      }
      break;
    case types::LeAudioConfigurationStrategy::RFU:
      log::error("Should not happen;");
      break;
  }

  log::info(
          "Required cis count: Bi-Directional: {}, Uni-Directional Sink: {}, "
          "Uni-Directional Source: {}",
          out_cis_count_bidir, out_cis_count_unidir_sink, out_cis_count_unidir_source);
}

void LeAudioDeviceGroup::CigConfiguration::GenerateCisIds(LeAudioContextType context_type) {
  log::info("Group {}, group_id: {}, context_type: {}", std::format_ptr(group_), group_->group_id_,
            bluetooth::common::ToString(context_type));

  /* Based on the context type and LeAudio group topology (banded headphones/ CSIS set/ TWS Set),
   * list of expected CISes is generated with assigned CIS_IDs and type
   * (direction(sink/source)/(uni/bi)directional). Later this is going to be used as an input to set
   * cig parameter commands.
   */
  auto generate_expected_cis_ids =
          [&](LeAudioContextType context_type) -> std::vector<struct types::cis> {
    uint8_t cis_count_bidir = 0;
    uint8_t cis_count_unidir_sink = 0;
    uint8_t cis_count_unidir_source = 0;
    std::vector<struct types::cis> expected_cises;

    GetCisCount(context_type, cis_count_bidir, cis_count_unidir_sink, cis_count_unidir_source);

    uint8_t idx = 0;
    while (cis_count_bidir > 0) {
      struct bluetooth::le_audio::types::cis cis_entry = {
              .id = idx,
              .type = CisType::CIS_TYPE_BIDIRECTIONAL,
              .conn_handle = 0,
              .addr = RawAddress::kEmpty,
      };
      expected_cises.push_back(cis_entry);
      cis_count_bidir--;
      idx++;
    }

    while (cis_count_unidir_sink > 0) {
      struct bluetooth::le_audio::types::cis cis_entry = {
              .id = idx,
              .type = CisType::CIS_TYPE_UNIDIRECTIONAL_SINK,
              .conn_handle = 0,
              .addr = RawAddress::kEmpty,
      };
      expected_cises.push_back(cis_entry);
      cis_count_unidir_sink--;
      idx++;
    }

    while (cis_count_unidir_source > 0) {
      struct bluetooth::le_audio::types::cis cis_entry = {
              .id = idx,
              .type = CisType::CIS_TYPE_UNIDIRECTIONAL_SOURCE,
              .conn_handle = 0,
              .addr = RawAddress::kEmpty,
      };
      expected_cises.push_back(cis_entry);
      cis_count_unidir_source--;
      idx++;
    }

    return expected_cises;
  };

  if (cises.size() > 0) {
    log::info("CIS IDs already generated, cig state: {}", bluetooth::common::ToString(state_));

    if (state_ != CigState::NONE) {
      return;
    }

    log::info("Clear CIS IDs due to reconfiguration befere even CIG was created");
    ClearCisIds();
  }

  cises = generate_expected_cis_ids(context_type);
}

bool LeAudioDeviceGroup::CigConfiguration::AssignCisIds(LeAudioDevice* leAudioDevice) {
  log::assert_that(leAudioDevice, "invalid device");
  log::info("device: {}", leAudioDevice->address_);

  struct ase* ase = leAudioDevice->GetFirstActiveAse();
  if (!ase) {
    log::error("Device {} shouldn't be called without an active ASE", leAudioDevice->address_);
    return false;
  }

  for (; ase != nullptr; ase = leAudioDevice->GetNextActiveAse(ase)) {
    uint8_t cis_id = kInvalidCisId;
    /* CIS ID already set */
    if (ase->cis_id != kInvalidCisId) {
      log::info("ASE ID: {}, is already assigned CIS ID: {}, type {}, addr: {}", ase->id,
                ase->cis_id, cises[ase->cis_id].type, cises[ase->cis_id].addr);
      log::assert_that(cises[ase->cis_id].addr.IsEmpty() ||
                               cises[ase->cis_id].addr == leAudioDevice->address_,
                       "Misconfiguration:  {} != {} ", cises[ase->cis_id].addr,
                       leAudioDevice->address_);
      if (!cises[ase->cis_id].addr.IsEmpty()) {
        log::info("Bi-Directional CIS already assigned");
        continue;
      }
      /* Reuse existing CIS ID if available*/
      cis_id = ase->cis_id;
    }

    /* First check if we have bidirectional ASEs. If so, assign same CIS ID.*/
    struct ase* matching_bidir_ase = leAudioDevice->GetNextActiveAseWithDifferentDirection(ase);

    for (; matching_bidir_ase != nullptr;
         matching_bidir_ase =
                 leAudioDevice->GetNextActiveAseWithSameDirection(matching_bidir_ase)) {
      if ((matching_bidir_ase->cis_id != kInvalidCisId) && (matching_bidir_ase->cis_id != cis_id)) {
        log::info("Bi-Directional CIS is already used. ASE Id: {} cis_id={}",
                  matching_bidir_ase->id, matching_bidir_ase->cis_id);
        continue;
      }
      break;
    }

    if (matching_bidir_ase) {
      if (cis_id == kInvalidCisId) {
        cis_id = GetFirstFreeCisId(CisType::CIS_TYPE_BIDIRECTIONAL);
      }

      if (cis_id != kInvalidCisId) {
        ase->cis_id = cis_id;
        matching_bidir_ase->cis_id = cis_id;
        cises[cis_id].addr = leAudioDevice->address_;

        log::info(
                "{} (cis_entry.addr: {}), ASE ID: {} and ASE ID: {}, assigned Bi-Directional CIS "
                "ID: {}",
                leAudioDevice->address_, cises[cis_id].addr, ase->id, matching_bidir_ase->id,
                ase->cis_id);
        continue;
      }

      log::warn(
              "ASE ID: {}, unable to get free Bi-Directional CIS ID but maybe "
              "thats fine. Try using unidirectional.",
              ase->id);
    }

    if (ase->direction == types::kLeAudioDirectionSink) {
      if (cis_id == kInvalidCisId) {
        cis_id = GetFirstFreeCisId(CisType::CIS_TYPE_UNIDIRECTIONAL_SINK);
      }

      if (cis_id == kInvalidCisId) {
        log::warn(
                "Unable to get free Uni-Directional Sink CIS ID - maybe there is "
                "bi-directional available");
        /* This could happen when scenarios for given context type allows for
         * Sink and Source configuration but also only Sink configuration.
         */
        cis_id = GetFirstFreeCisId(CisType::CIS_TYPE_BIDIRECTIONAL);
        if (cis_id == kInvalidCisId) {
          log::error("Unable to get free Bi-Directional CIS ID for Sink ASE");
          return false;
        }
        log::info("ASE ID: {}, assigned Bi-Directional CIS ID: {} for Sink ASE", ase->id, cis_id);
      } else {
        log::info("ASE ID: {}, assigned Uni-Directional CIS ID: {} for Sink ASE", ase->id, cis_id);
      }

      ase->cis_id = cis_id;
      cises[cis_id].addr = leAudioDevice->address_;
      log::info("{} (cis_entry.addr: {}) ASE ID: {}, CIS ID: {}", leAudioDevice->address_,
                cises[cis_id].addr, ase->id, cis_id);

      continue;
    }

    /* Source direction */
    log::assert_that(ase->direction == types::kLeAudioDirectionSource,
                     "Expected Source direction, actual={}", ase->direction);

    if (cis_id == kInvalidCisId) {
      cis_id = GetFirstFreeCisId(CisType::CIS_TYPE_UNIDIRECTIONAL_SOURCE);
    }

    if (cis_id == kInvalidCisId) {
      /* This could happen when scenarios for given context type allows for
       * Sink and Source configuration but also only Sink configuration.
       */
      log::warn(
              "Unable to get free Uni-Directional Source CIS ID - maybe there is "
              "bi-directional available");
      cis_id = GetFirstFreeCisId(CisType::CIS_TYPE_BIDIRECTIONAL);
      if (cis_id == kInvalidCisId) {
        log::error("Unable to get free Bi-Directional CIS ID for Source ASE");
        return false;
      }
      log::info("ASE ID: {}, assigned Bi-Directional CIS ID: {} for Source ASE", ase->id, cis_id);
    } else {
      log::info("ASE ID: {}, assigned Uni-Directional CIS ID: {} for Source ASE", ase->id, cis_id);
    }

    ase->cis_id = cis_id;
    cises[cis_id].addr = leAudioDevice->address_;
    log::info("{} (cis_entry.addr: {}) ASE ID: {}, CIS ID: {}", leAudioDevice->address_,
              cises[cis_id].addr, ase->id, cis_id);
  }

  return true;
}

void LeAudioDeviceGroup::CigConfiguration::AssignCisConnHandles(
        const std::vector<uint16_t>& conn_handles) {
  log::info("num of cis handles {}", static_cast<int>(conn_handles.size()));
  for (size_t i = 0; i < cises.size(); i++) {
    cises[i].conn_handle = conn_handles[i];
    log::info("assigning cis[{}] conn_handle: {}", cises[i].id, cises[i].conn_handle);
  }
}

void LeAudioDeviceGroup::AssignCisConnHandlesToAses(LeAudioDevice* leAudioDevice) {
  log::assert_that(leAudioDevice, "Invalid device");
  log::info("group: {}, group_id: {}, device: {}", std::format_ptr(this), group_id_,
            leAudioDevice->address_);

  /* Assign all CIS connection handles to ases */
  struct bluetooth::le_audio::types::ase* ase =
          leAudioDevice->GetFirstActiveAseByCisAndDataPathState(CisState::IDLE,
                                                                DataPathState::IDLE);
  if (!ase) {
    log::warn("No active ASE with Cis and Data path state set to IDLE");
    return;
  }

  auto& cises = cig.GetCises();
  for (; ase != nullptr; ase = leAudioDevice->GetFirstActiveAseByCisAndDataPathState(
                                 CisState::IDLE, DataPathState::IDLE)) {
    auto ases_pair = leAudioDevice->GetAsesByCisId(ase->cis_id);

    if (ases_pair.sink && ases_pair.sink->active) {
      ases_pair.sink->cis_conn_hdl = cises[ase->cis_id].conn_handle;
      ases_pair.sink->cis_state = CisState::ASSIGNED;
    }
    if (ases_pair.source && ases_pair.source->active) {
      ases_pair.source->cis_conn_hdl = cises[ase->cis_id].conn_handle;
      ases_pair.source->cis_state = CisState::ASSIGNED;
    }
  }
}

void LeAudioDeviceGroup::AssignCisConnHandlesToAses(void) {
  LeAudioDevice* leAudioDevice = GetFirstActiveDevice();
  log::assert_that(leAudioDevice, "Shouldn't be called without an active device.");

  log::info("Group {}, group_id {}", std::format_ptr(this), group_id_);

  /* Assign all CIS connection handles to ases */
  for (; leAudioDevice != nullptr; leAudioDevice = GetNextActiveDevice(leAudioDevice)) {
    AssignCisConnHandlesToAses(leAudioDevice);
  }
}

void LeAudioDeviceGroup::CigConfiguration::UnassignAllCises(void) {
  log::info("Group {}, group_id {}", std::format_ptr(group_), group_->group_id_);

  for (struct bluetooth::le_audio::types::cis& cis_entry : cises) {
    cis_entry.addr = RawAddress::kEmpty;
  }
}

void LeAudioDeviceGroup::CigConfiguration::PrintCigState(void) {
  log::verbose("Group {}, group_id {} cig_state: {}", std::format_ptr(group_), group_->group_id_,
               bluetooth::common::ToString(state_));

  for (struct bluetooth::le_audio::types::cis& cis_entry : cises) {
    log::verbose("cis_id: {}, type: {}, conn_handle: {:#x}, assigned_address: {}", cis_entry.id,
                 cis_entry.type, cis_entry.conn_handle, cis_entry.addr);
  }
}

void LeAudioDeviceGroup::CigConfiguration::UnassignCis(LeAudioDevice* leAudioDevice,
                                                       uint16_t conn_handle) {
  log::assert_that(leAudioDevice, "Invalid device");

  log::info("Group {}, group_id {}, device: {}, conn_handle: {:#x}", std::format_ptr(group_),
            group_->group_id_, leAudioDevice->address_, conn_handle);

  for (struct bluetooth::le_audio::types::cis& cis_entry : cises) {
    if (cis_entry.conn_handle == conn_handle && cis_entry.addr == leAudioDevice->address_) {
      cis_entry.addr = RawAddress::kEmpty;
    }
  }
}

void LeAudioDeviceGroup::CigConfiguration::UnassignAllCisesForDevice(LeAudioDevice* leAudioDevice) {
  log::info("Group {}, group_id {}, device: {}", std::format_ptr(group_), group_->group_id_,
            leAudioDevice->address_);
  for (struct bluetooth::le_audio::types::cis& cis_entry : cises) {
    if (cis_entry.addr == leAudioDevice->address_) {
      cis_entry.addr = RawAddress::kEmpty;
    }
  }
}

types::BidirectionalPair<bool> LeAudioDeviceGroup::CigConfiguration::GetConnectedCisDirections(
        void) {
  types::BidirectionalPair<bool> response = {false, false};

  for (struct bluetooth::le_audio::types::cis& cis_entry : cises) {
    if (cis_entry.addr.IsEmpty()) {
      continue;
    }

    switch (cis_entry.type) {
      case CisType::CIS_TYPE_UNIDIRECTIONAL_SINK:
        response.sink = true;
        break;
      case CisType::CIS_TYPE_UNIDIRECTIONAL_SOURCE:
        response.source = true;
        break;
      case CisType::CIS_TYPE_BIDIRECTIONAL:
        response.sink = true;
        response.source = true;
        break;
    }

    if (response.sink && response.source) {
      return response;
    }
  }
  return response;
}

static bool CheckIfStrategySupported(types::LeAudioConfigurationStrategy strategy,
                                     const types::AseConfiguration& conf, uint8_t direction,
                                     const LeAudioDevice& device) {
  if (strategy == types::LeAudioConfigurationStrategy::RFU) {
    log::error("Device {}: No valid strategy for direction: {}", device.address_, +direction);
    return false;
  }

  if (!device.audio_locations_.get(direction)) {
    log::error("Device {}: No valid audio locations for direction: {}", device.address_,
               +direction);
    return false;
  }

  /* Check direction and if audio location allows to create more cises to a
   * single device.
   */
  auto const& audio_locations = device.audio_locations_.get(direction)->value;
  log::debug("Device {}: strategy: {}, locations: {}", device.address_, (int)strategy,
             audio_locations.to_ulong());

  switch (strategy) {
    case types::LeAudioConfigurationStrategy::MONO_ONE_CIS_PER_DEVICE:
      return true;
    case types::LeAudioConfigurationStrategy::STEREO_TWO_CISES_PER_DEVICE:
      if ((audio_locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyLeft) &&
          (audio_locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyRight)) {
        return true;
      } else {
        return false;
      }
    case types::LeAudioConfigurationStrategy::STEREO_ONE_CIS_PER_DEVICE: {
      if (!(audio_locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyLeft) ||
          !(audio_locations.to_ulong() & codec_spec_conf::kLeAudioLocationAnyRight)) {
        return false;
      }

      auto channel_count_mask = device.GetSupportedAudioChannelCounts(direction);
      auto requested_channel_count = conf.codec.GetChannelCountPerIsoStream();
      log::debug("Requested channel count: {}, supp. channel counts: 0x{:x}",
                 requested_channel_count, channel_count_mask);

      /* Return true if requested channel count is set in the supported channel
       * counts. In the channel_count_mask, bit 0 is set when 1 channel is
       * supported.
       */
      return (1 << (requested_channel_count - 1)) & channel_count_mask;
    }
    default:
      return false;
  }

  return false;
}

/* This method check if group support given audio configuration
 * requirement for connected devices in the group and available ASEs
 * (no matter on the ASE state) and for given context type
 */
bool LeAudioDeviceGroup::IsAudioSetConfigurationSupported(
        const CodecManager::UnicastConfigurationRequirements& requirements,
        const types::AudioSetConfiguration* audio_set_conf, bool use_preference) const {
  /* TODO For now: set ase if matching with first pac.
   * 1) We assume as well that devices will match requirements in order
   *    e.g. 1 Device - 1 Requirement, 2 Device - 2 Requirement etc.
   * 2) ASEs should be active only if best (according to priority list) full
   *    scenarion will be covered.
   * 3) ASEs should be filled according to performance profile.
   */
  auto required_snk_strategy = GetGroupSinkStrategy();
  bool status = false;
  for (auto direction : {types::kLeAudioDirectionSink, types::kLeAudioDirectionSource}) {
    log::debug("Looking for configuration: {} - {}", audio_set_conf->name,
               direction == types::kLeAudioDirectionSink ? "Sink" : "Source");
    auto const& ase_confs = audio_set_conf->confs.get(direction);
    if (ase_confs.empty()) {
      if (direction == types::kLeAudioDirectionSource &&
          (requirements.source_requirements.has_value() &&
           requirements.source_requirements->size() > 0)) {
        log::debug("No configurations for Source direction but the requirement was found.");
        return false;
      }
      log::debug("No configurations for direction {}, skip it.", (int)direction);
      continue;
    }

    // Verify the direction requirements.
    if (direction == types::kLeAudioDirectionSink &&
        (!requirements.sink_requirements.has_value() ||
         requirements.sink_requirements->size() == 0)) {
      log::debug("There is no requirement for Sink direction.");
      return false;
    }

    if (direction == types::kLeAudioDirectionSource &&
        (!requirements.source_requirements.has_value() ||
         requirements.source_requirements->size() == 0)) {
      log::debug("There is no requirement for source direction.");
      return false;
    }

    // Match with requirement first if we have
    if (use_preference) {
      auto& direction_req = (direction == types::kLeAudioDirectionSink)
                                    ? requirements.sink_requirements
                                    : requirements.source_requirements;
      if (!direction_req.has_value() || !preferred_config_.get(direction)) {
        return false;
      }
      if (!utils::IsAseConfigMatchedWithPreferredRequirements(
                  ase_confs, direction_req.value(),
                  codec_spec_conf::SingleChannelCountCapability2Config(
                          preferred_config_.get(direction)->channel_count))) {
        return false;
      }
    }

    // In some tests we expect the configuration to be there even when the
    // contexts are not supported. Then we might want to configure the device
    // but use UNSPECIFIED which is always supported (but can be unavailable)
    auto device_cnt = NumOfAvailableForDirection(direction);
    if (device_cnt == 0 ||
        com_android_bluetooth_flags_leaudio_always_use_group_size_to_check_audio_config()) {
      device_cnt = DesiredSize();
      if (device_cnt == 0) {
        log::error("Device count is 0");
        continue;
      }
    }

    auto const ase_cnt = ase_confs.size();
    if (ase_cnt == 0) {
      log::error("ASE count is 0");
      continue;
    }

    uint8_t const max_required_ase_per_dev = ase_cnt / device_cnt + (ase_cnt % device_cnt);

    // Use strategy for the whole group (not only the connected devices)
    auto const strategy = utils::GetStrategyForAseConfig(ase_confs, device_cnt);

    log::debug(
            "Number of devices: {}, number of cfg ASEs: {},  Max req ASE per device: {} "
            "config strategy: {}, group strategy: {}",
            device_cnt, ase_cnt, max_required_ase_per_dev, static_cast<int>(strategy),
            (int)required_snk_strategy);

    if (direction == types::kLeAudioDirectionSink && strategy != required_snk_strategy) {
      log::debug("Sink strategy mismatch group!=cfg.entry ({}!={})",
                 static_cast<int>(required_snk_strategy), static_cast<int>(strategy));
      return false;
    }

    uint8_t required_device_cnt = device_cnt;
    uint8_t active_ase_cnt = 0;
    for (auto* device = GetFirstDevice(); device != nullptr && required_device_cnt > 0;
         device = GetNextDevice(device)) {
      if (device->ases_.empty()) {
        log::error("Device has no ASEs.");
        continue;
      }

      int needed_ase_per_dev = std::min(static_cast<int>(max_required_ase_per_dev),
                                        static_cast<int>(ase_cnt - active_ase_cnt));

      for (auto const& ent : ase_confs) {
        // Verify PACS only if this is transparent LTV format
        auto const& pacs =
                (direction == types::kLeAudioDirectionSink) ? device->snk_pacs_ : device->src_pacs_;
        if (utils::IsCodecUsingLtvFormat(ent.codec.id) &&
            !utils::GetConfigurationSupportedPac(pacs, ent.codec)) {
          log::debug("Insufficient PAC for {}",
                     direction == types::kLeAudioDirectionSink ? "sink" : "source");
          continue;
        }

        if (!CheckIfStrategySupported(strategy, ent, direction, *device)) {
          log::debug("Strategy not supported");
          continue;
        }
        for (auto& ase : device->ases_) {
          if (ase.direction != direction) {
            continue;
          }

          active_ase_cnt++;
          needed_ase_per_dev--;

          if (needed_ase_per_dev == 0) {
            break;
          }
        }
      }

      if (needed_ase_per_dev > 0) {
        log::debug("Not enough ASEs on the device (needs {} more).", needed_ase_per_dev);
        return false;
      }

      required_device_cnt--;
    }

    /* If at least one device got configured we are good to go. */
    if ((!com_android_bluetooth_flags_leaudio_always_use_group_size_to_check_audio_config() &&
         required_device_cnt > 0) ||
        (com_android_bluetooth_flags_leaudio_always_use_group_size_to_check_audio_config() &&
         (required_device_cnt == device_cnt))) {
      log::debug("Could not configure all the devices for direction: {}",
                 direction == types::kLeAudioDirectionSink ? "Sink" : "Source");
      return false;
    }

    // At least one direction can be configured
    status = true;
  }

  /* when disabling 32k dual mic, for later join case, we need to
   * make sure the device is always choosing the config that its
   * sampling rate matches with the sampling rate which is used
   * when all devices in the group are connected.
   */
  bool dual_bidirection_swb_supported_ = CodecManager::GetInstance()->IsDualBiDirSwbSupported();
  if (DesiredSize() > 1 &&
      CodecManager::GetInstance()->CheckCodecConfigIsBiDirSwb(*audio_set_conf)) {
    if (!dual_bidirection_swb_supported_) {
      return false;
    }
  }

  if (status) {
    log::debug("Chosen ASE Configuration for group: {}, configuration: {}", group_id_,
               audio_set_conf->name);
  } else {
    log::error("Could not configure either direction for group {}", group_id_);
  }
  return status;
}

/* This method should choose aproperiate ASEs to be active and set a cached
 * configuration for codec and qos.
 */
bool LeAudioDeviceGroup::ConfigureAses(
        const types::AudioSetConfiguration* audio_set_conf, LeAudioContextType context_type,
        const types::BidirectionalPair<AudioContexts>& metadata_context_types,
        const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists) {
  bool reuse_cis_id = GetState() == AseState::BTA_LE_AUDIO_ASE_STATE_CODEC_CONFIGURED;

  /* TODO For now: set ase if matching with first pac.
   * 1) We assume as well that devices will match requirements in order
   *    e.g. 1 Device - 1 Requirement, 2 Device - 2 Requirement etc.
   * 2) ASEs should be active only if best (according to priority list) full
   *    scenarion will be covered.
   * 3) ASEs should be filled according to performance profile.
   */

  // WARNING: This may look like the results stored here are unused, but it
  //          actually shares the intermediate values between the multiple
  //          configuration calls within the configuration loop.
  BidirectionalPair<types::AudioLocations> group_audio_locations_memo = {.sink = 0, .source = 0};

  for (auto direction : {types::kLeAudioDirectionSink, types::kLeAudioDirectionSource}) {
    auto direction_str = (direction == types::kLeAudioDirectionSink ? "Sink" : "Source");
    log::debug("{}: Looking for requirements: {}", direction_str, audio_set_conf->name);

    // Skip this direction if we have no configurations for it
    auto should_skip = audio_set_conf->confs.get(direction).empty();

    // Even if we have configurations for this direction, we might still want to skip
    // configuring these ASEs if the only configurations on this direction are the vendor specific
    // spatial audio channel (DSA) configurations - for these, we want to create the CISes, but no
    // ASES will be configured.
    if (!should_skip && direction == types::kLeAudioDirectionSource) {
      if (audio_set_conf->countNonDsaBackChannels() == 0) {
        log::debug("Skip configuring DSA data channel ASEs for group {}", group_id_);
        should_skip = true;
      }
    }

    if (should_skip) {
      log::warn("No {} configuration available.", direction_str);
      continue;
    }

    int max_required_device_cnt = 0;
    int required_device_cnt = 0;

    if (com_android_bluetooth_flags_leaudio_always_use_group_size_to_check_audio_config()) {
      max_required_device_cnt = DesiredSize();
      required_device_cnt = NumOfAvailableForDirection(direction);
    } else {
      max_required_device_cnt = required_device_cnt = NumOfAvailableForDirection(direction);
    }

    log::debug("Maximum {} device(s) required for {}", max_required_device_cnt, direction_str);

    uint8_t active_ase_cnt = 0;

    log::debug("Required device count: {}", required_device_cnt);
    if (required_device_cnt == 0) {
      return false;
    }

    std::vector<LeAudioDevice*> configuredDevices;

    auto configuration_closure = [&](LeAudioDevice* dev, LeAudioContextType context_type) -> bool {
      /* For the moment, we configure only connected devices and when it is
       * ready to stream i.e. All ASEs are discovered and dev is reported as
       * connected
       */
      if (dev->GetConnectionState() != DeviceConnectState::CONNECTED) {
        log::warn("Device {}, in the state {}", dev->address_,
                  bluetooth::common::ToString(dev->GetConnectionState()));
        return false;
      }

      if (!dev->GetAvailableContexts().test(context_type)) {
        log::debug("Device {} not available for context {}", dev->address_,
                   bluetooth::common::ToString(context_type));
        return false;
      }

      std::optional<types::BidirectionalPair<uint16_t>> active_sdu = std::nullopt;
      auto current_sdu = GetCurrentActiveSdu();
      if (current_sdu.sink > 0 || current_sdu.source > 0) {
        active_sdu = current_sdu;
      }

      return dev->ConfigureAses(audio_set_conf, max_required_device_cnt, direction, context_type,
                                &active_ase_cnt, group_audio_locations_memo.get(direction),
                                metadata_context_types.get(direction), ccid_lists.get(direction),
                                reuse_cis_id, active_sdu);
    };

    auto group_configuration_closure = [&](LeAudioContextType context_type) -> void {
      for (const auto& dev_iter : leAudioDevices_) {
        auto dev = dev_iter.lock();
        if (dev == nullptr) {
          continue;
        }

        if (std::find(configuredDevices.begin(), configuredDevices.end(), dev.get()) !=
            configuredDevices.end()) {
          continue;
        }

        if (configuration_closure(dev.get(), context_type)) {
          configuredDevices.push_back(dev.get());
          required_device_cnt--;
        }

        if (required_device_cnt == 0) {
          break;
        }
      }
    };

    // First use the devices claiming proper support
    if (required_device_cnt > 0) {
      group_configuration_closure(context_type);
    }
    // In case some devices do not support this scenario - us them anyway if
    // they are required for the scenario - we will not put this context into
    // their metadata anyway
    if (required_device_cnt > 0) {
      group_configuration_closure(LeAudioContextType::UNSPECIFIED);
    }

    if (configuredDevices.empty()) {
      log::error("could not configure any device");
      Deactivate();
      return false;
    }

    log::info("Configured {}/{}", configuredDevices.size(), max_required_device_cnt);
  }

  log::info("Choosed ASE Configuration for group: {}, configuration: {}", group_id_,
            audio_set_conf->name);

  SetConfigurationContextType(context_type);
  SetMetadataContexts(metadata_context_types);
  return true;
}

std::shared_ptr<const types::AudioSetConfiguration> LeAudioDeviceGroup::GetCachedConfiguration(
        LeAudioContextType context_type) const {
  auto map_ptr = GetContextToCacheConfigurationsMap();
  if (map_ptr->count(context_type) != 0) {
    log::verbose("group_id: {} found configuration for {}", group_id_,
                 common::ToString(context_type));
    return map_ptr->at(context_type).second;
  }
  log::verbose("group_id:  {} NO configuration for {}", group_id_, common::ToString(context_type));
  return nullptr;
}

std::shared_ptr<const types::AudioSetConfiguration> LeAudioDeviceGroup::GetActiveConfiguration(
        void) const {
  return stream_conf.conf;
}

std::shared_ptr<const types::AudioSetConfiguration> LeAudioDeviceGroup::GetConfiguration(
        LeAudioContextType context_type) const {
  if (context_type == LeAudioContextType::UNINITIALIZED) {
    log::warn("group_id: {}, called with UNINITIALIZED", group_id_);
    return nullptr;
  }

  const types::AudioSetConfiguration* conf = nullptr;

  /* Refresh the cache if there is no configuration */
  auto map_ptr = GetContextToCacheConfigurationsMap();
  if (map_ptr->count(context_type) != 0) {
    conf = map_ptr->at(context_type).second.get();
  }
  if (conf == nullptr) {
    log::verbose("group_id: {}, {} - need to update configuration cache.", group_id_,
                 common::ToString(context_type));
    UpdateAudioSetConfigurationCache(context_type);
  }

  return GetCachedConfiguration(context_type);
}

void LeAudioDeviceGroup::UpdateMetadataForActiveAndNotStreamingAses(
        const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists) {
  /* Set metadata to all the active ASEs if not in STREAMING State. */
  log::info("group_id: {}", group_id_);

  for (auto& leAudioDevice : leAudioDevices_) {
    if (leAudioDevice.expired()) {
      continue;
    }
    for (auto& ase : leAudioDevice.lock()->ases_) {
      if (!ase.active || ase.state == types::AseState::BTA_LE_AUDIO_ASE_STATE_STREAMING) {
        continue;
      }
      auto contexts = metadata_context_type_.get(ase.direction);
      leAudioDevice.lock()->SetMetadataToAse(&ase, types::LeAudioLtvMap(), contexts,
                                             ccid_lists.get(ase.direction));
    }
  }
}

LeAudioCodecConfiguration LeAudioDeviceGroup::GetAudioSessionCodecConfigForDirection(
        LeAudioContextType context_type, uint8_t direction) const {
  auto audio_set_conf = GetConfiguration(context_type);
  if (!audio_set_conf) {
    return {0, 0, 0, 0};
  }

  auto group_config = utils::GetAudioSessionCodecConfigFromAudioSetConfiguration(
          *audio_set_conf.get(), direction);
  return group_config;
}

bool LeAudioDeviceGroup::HasCodecConfigurationForDirection(types::LeAudioContextType context_type,
                                                           uint8_t direction) const {
  auto audio_set_conf = GetConfiguration(context_type);
  return audio_set_conf ? !audio_set_conf->confs.get(direction).empty() : false;
}

bool LeAudioDeviceGroup::IsAudioSetConfigurationAvailable(LeAudioContextType group_context_type) {
  return GetConfiguration(group_context_type) != nullptr;
}

bool LeAudioDeviceGroup::IsMetadataChanged(
        const BidirectionalPair<AudioContexts>& context_types,
        const BidirectionalPair<std::vector<uint8_t>>& ccid_lists) const {
  for (auto* leAudioDevice = GetFirstActiveDevice(); leAudioDevice;
       leAudioDevice = GetNextActiveDevice(leAudioDevice)) {
    if (leAudioDevice->IsMetadataChanged(context_types, ccid_lists)) {
      return true;
    }
  }

  return false;
}

bool LeAudioDeviceGroup::IsCisPartOfCurrentStream(uint16_t cis_conn_hdl) const {
  auto& sink_stream_locations = stream_conf.stream_params.sink.stream_config.stream_map;
  auto iter =
          std::find_if(sink_stream_locations.begin(), sink_stream_locations.end(),
                       [cis_conn_hdl](auto& info) { return cis_conn_hdl == info.stream_handle; });

  if (iter != sink_stream_locations.end()) {
    return true;
  }

  auto& source_stream_locations = stream_conf.stream_params.source.stream_config.stream_map;
  iter = std::find_if(source_stream_locations.begin(), source_stream_locations.end(),
                      [cis_conn_hdl](auto& info) { return cis_conn_hdl == info.stream_handle; });

  return iter != source_stream_locations.end();
}

void LeAudioDeviceGroup::RemoveCisFromStreamIfNeeded(LeAudioDevice* leAudioDevice,
                                                     uint16_t cis_conn_hdl) {
  log::info("CIS Connection Handle: {}", cis_conn_hdl);

  if (!IsCisPartOfCurrentStream(cis_conn_hdl)) {
    cig.UnassignCis(leAudioDevice, cis_conn_hdl);
    return;
  }

  /* Cache the old values for comparison */
  auto old_sink_channels = stream_conf.stream_params.sink.num_of_channels;
  auto old_source_channels = stream_conf.stream_params.source.num_of_channels;

  for (auto dir : {types::kLeAudioDirectionSink, types::kLeAudioDirectionSource}) {
    auto& params = stream_conf.stream_params.get(dir);
    params.stream_config.stream_map.erase(
            std::remove_if(
                    params.stream_config.stream_map.begin(), params.stream_config.stream_map.end(),
                    [leAudioDevice, &cis_conn_hdl, &params, dir](auto& info) {
                      if (!cis_conn_hdl) {
                        cis_conn_hdl = info.stream_handle;
                      }
                      auto ases_pair = leAudioDevice->GetAsesByCisConnHdl(cis_conn_hdl);
                      if (ases_pair.get(dir) && cis_conn_hdl == info.stream_handle) {
                        params.num_of_devices--;
                        params.num_of_channels -=
                                ases_pair.get(dir)->codec_config.channel_count_per_iso_stream;
                        params.audio_channel_allocation &= ~info.audio_channel_allocation;
                      }
                      return ases_pair.get(dir) && cis_conn_hdl == info.stream_handle;
                    }),
            params.stream_config.stream_map.end());
  }

  log::info(
          "Sink Number Of Devices: {}, Sink Number Of Channels: {}, Source Number "
          "Of Devices: {}, Source Number Of Channels: {}",
          stream_conf.stream_params.sink.num_of_devices,
          stream_conf.stream_params.sink.num_of_channels,
          stream_conf.stream_params.source.num_of_devices,
          stream_conf.stream_params.source.num_of_channels);

  cig.UnassignCis(leAudioDevice, cis_conn_hdl);
  auto& cises = cig.GetCises();

  if (old_sink_channels > 0) {
    if (stream_conf.stream_params.sink.num_of_channels == 0) {
      ClearSinksFromConfiguration();
    } else if (old_sink_channels > stream_conf.stream_params.sink.num_of_channels) {
      CodecManager::GetInstance()->UpdateCisConfiguration(
              cises,
              stream_conf.stream_params.get(bluetooth::le_audio::types::kLeAudioDirectionSink),
              bluetooth::le_audio::types::kLeAudioDirectionSink);
    }
  }

  if (old_source_channels > 0) {
    if (stream_conf.stream_params.source.num_of_channels == 0) {
      ClearSourcesFromConfiguration();
    } else if (old_source_channels > stream_conf.stream_params.source.num_of_channels) {
      CodecManager::GetInstance()->UpdateCisConfiguration(
              cises,
              stream_conf.stream_params.get(bluetooth::le_audio::types::kLeAudioDirectionSource),
              bluetooth::le_audio::types::kLeAudioDirectionSource);
    }
  }
}

bool LeAudioDeviceGroup::IsPendingConfiguration(void) const {
  log::verbose("group {}, is pending: {} ", group_id_, stream_conf.pending_configuration);
  return stream_conf.pending_configuration;
}

void LeAudioDeviceGroup::SetPendingConfiguration(void) {
  log::verbose("group {}, is pending from {} to true", group_id_,
               stream_conf.pending_configuration);
  stream_conf.pending_configuration = true;
}

void LeAudioDeviceGroup::ClearPendingConfiguration(void) {
  log::verbose("group {}, is pending from {} to false", group_id_,
               stream_conf.pending_configuration);
  stream_conf.pending_configuration = false;
}

void LeAudioDeviceGroup::Disable(int app_id) {
  is_enabled_ = false;

  for (auto& device_iter : leAudioDevices_) {
    if (!device_iter.lock()->autoconnect_flag_) {
      continue;
    }

    auto connection_state = device_iter.lock()->GetConnectionState();
    auto address = device_iter.lock()->address_;

    btif_storage_set_leaudio_autoconnect(address, false);
    device_iter.lock()->autoconnect_flag_ = false;

    log::info("Group {} in state {}. Removing {} from background connect", group_id_,
              bluetooth::common::ToString(GetState()), address);

    if (connection_state == DeviceConnectState::CONNECTING_AUTOCONNECT) {
      BTA_GATTC_CancelOpen(app_id, address, false);
      device_iter.lock()->SetConnectionState(DeviceConnectState::DISCONNECTED);
    }
  }
}

void LeAudioDeviceGroup::Enable(int app_id) {
  is_enabled_ = true;
  for (auto& device_iter : leAudioDevices_) {
    if (device_iter.lock()->autoconnect_flag_) {
      continue;
    }

    auto address = device_iter.lock()->address_;
    auto connection_state = device_iter.lock()->GetConnectionState();

    btif_storage_set_leaudio_autoconnect(address, true);
    device_iter.lock()->autoconnect_flag_ = true;

    log::info("Group {} in state {}. Adding {} from background connect", group_id_,
              bluetooth::common::ToString(GetState()), address);

    if (connection_state == DeviceConnectState::DISCONNECTED) {
      BTA_GATTC_Open(app_id, address, BTM_BLE_BKG_CONNECT_TARGETED_ANNOUNCEMENTS);
      device_iter.lock()->SetConnectionState(DeviceConnectState::CONNECTING_AUTOCONNECT);
    }
  }
}

bool LeAudioDeviceGroup::IsEnabled(void) const { return is_enabled_; }

void LeAudioDeviceGroup::AddToAllowListNotConnectedGroupMembers(int app_id) {
  for (const auto& device_iter : leAudioDevices_) {
    auto connection_state = device_iter.lock()->GetConnectionState();
    if (connection_state == DeviceConnectState::CONNECTED ||
        connection_state == DeviceConnectState::CONNECTING_BY_USER ||
        connection_state == DeviceConnectState::CONNECTED_BY_USER_GETTING_READY ||
        connection_state == DeviceConnectState::CONNECTED_AUTOCONNECT_GETTING_READY) {
      continue;
    }

    auto address = device_iter.lock()->address_;
    log::info("Group {} in state {}. Adding {} to allow list", group_id_,
              bluetooth::common::ToString(GetState()), address);

    /* When adding set members to allow list, let use direct connect first.
     * When it fails (i.e. device is not advertising), it will go to background
     * connect. We are doing that because for background connect, stack is using
     * slow scan parameters for connection which might delay connecting
     * available members.
     */
    BTA_GATTC_CancelOpen(app_id, address, false);
    BTA_GATTC_Open(app_id, address, BTM_BLE_DIRECT_CONNECTION);
    device_iter.lock()->SetConnectionState(DeviceConnectState::CONNECTING_AUTOCONNECT);
  }
}

void LeAudioDeviceGroup::ApplyReconnectionMode(int app_id) {
  for (const auto& device_iter : leAudioDevices_) {
    BTA_GATTC_CancelOpen(app_id, device_iter.lock()->address_, false);
    BTA_GATTC_Open(app_id, device_iter.lock()->address_,
                   BTM_BLE_BKG_CONNECT_TARGETED_ANNOUNCEMENTS);
    log::info("Group {} in state {}. Adding {} to default reconnection mode", group_id_,
              bluetooth::common::ToString(GetState()), device_iter.lock()->address_);
    device_iter.lock()->SetConnectionState(DeviceConnectState::CONNECTING_AUTOCONNECT);
  }
}

bool LeAudioDeviceGroup::IsConfiguredForContext(LeAudioContextType context_type) const {
  /* Check if all connected group members are configured */
  if (GetConfigurationContextType() != context_type) {
    return false;
  }

  auto active_config = GetActiveConfiguration();
  if (!active_config) {
    return false;
  }

  /* Check if used configuration is same as the active one.*/
  return active_config.get() == GetCachedConfiguration(GetConfigurationContextType()).get();
}

std::unique_ptr<types::AudioSetConfiguration> LeAudioDeviceGroup::FindFirstSupportedConfiguration(
        const CodecManager::UnicastConfigurationRequirements& requirements,
        const types::AudioSetConfigurations* confs, bool use_preference) const {
  log::assert_that(confs != nullptr, "confs should not be null");

  log::debug("context type: {},  number of connected devices: {}",
             bluetooth::common::ToString(requirements.audio_context_type), NumOfConnected());

  /* Filter out device set for each end every scenario */
  for (const auto& conf : *confs) {
    log::assert_that(conf != nullptr, "confs should not be null");
    if (IsAudioSetConfigurationSupported(requirements, conf, use_preference)) {
      log::debug("found: {}", conf->name);
      return std::make_unique<types::AudioSetConfiguration>(*conf);
    }
  }

  log::error("no supported configuration was found");
  return nullptr;
}

void LeAudioDeviceGroup::StartConnSubrateIfNeeded() {
  for (auto* leAudioDevice = GetFirstDevice(); leAudioDevice;
       leAudioDevice = GetNextDevice(leAudioDevice)) {
    leAudioDevice->StartConnSubrate();
  }
}

void LeAudioDeviceGroup::StopConnSubrateIfNeeded() {
  for (auto* leAudioDevice = GetFirstDevice(); leAudioDevice;
       leAudioDevice = GetNextDevice(leAudioDevice)) {
    leAudioDevice->StopConnSubrate();
  }
}

/* This method should choose aproperiate ASEs to be active and set a cached
 * configuration for codec and qos.
 */
bool LeAudioDeviceGroup::Configure(
        LeAudioContextType context_type,
        const types::BidirectionalPair<AudioContexts>& metadata_context_types,
        const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists) {
  auto conf = GetConfiguration(context_type);
  if (!conf) {
    log::error("Requested context type: {} , is in mismatch with cached available contexts",
               bluetooth::common::ToString(context_type));
    return false;
  }

  log::debug("setting context type: {}", bluetooth::common::ToString(context_type));

  if (!ConfigureAses(conf.get(), context_type, metadata_context_types, ccid_lists)) {
    log::error(", requested context type: {}, is in mismatch with cached available contexts",
               bluetooth::common::ToString(context_type));
    return false;
  }

  /* Store selected configuration at once it is chosen.
   * It might happen it will get unavailable in some point of time
   */
  stream_conf.conf = conf;
  stream_conf.configuration_hash = utils::GetConfigurationHash(*conf);
  return true;
}

LeAudioDeviceGroup::~LeAudioDeviceGroup(void) { this->Cleanup(); }

void LeAudioDeviceGroup::PrintDebugState(void) const {
  auto current_config = GetCachedConfiguration(GetConfigurationContextType());
  std::stringstream debug_str;

  debug_str << "\n Groupd id: " << group_id_ << (is_enabled_ ? " enabled" : " disabled")
            << ", state: " << bluetooth::common::ToString(GetState())
            << ", target state: " << bluetooth::common::ToString(GetTargetState())
            << ", cig state: " << bluetooth::common::ToString(cig.GetState())
            << "\n group supported contexts: "
            << bluetooth::common::ToString(GetSupportedContexts())
            << "\n group available contexts: "
            << bluetooth::common::ToString(GetAvailableContexts())
            << "\n group user allowed contexts: "
            << bluetooth::common::ToString(GetAllowedContextMask())
            << "\n configuration context type: "
            << bluetooth::common::ToString(GetConfigurationContextType())
            << "\n current group config: \"" << (current_config ? current_config->name : " not set")
            << "\"";

  auto& cises = cig.GetCises();
  if (cises.size() > 0) {
    log::info("\n Allocated CISes: {}", static_cast<int>(cises.size()));
    for (auto cis : cises) {
      log::info("\n cis id: {}, type: {}, conn_handle {}, addr: {}", cis.id, cis.type,
                cis.conn_handle, cis.addr.ToString());
    }
  }

  if (GetFirstActiveDevice() != nullptr) {
    uint32_t sink_delay = 0;
    uint32_t source_delay = 0;
    GetPresentationDelay(&sink_delay, bluetooth::le_audio::types::kLeAudioDirectionSink);
    GetPresentationDelay(&source_delay, bluetooth::le_audio::types::kLeAudioDirectionSource);
    auto phy_c_to_p = GetPhyBitmask(bluetooth::le_audio::types::kLeAudioDirectionSink);
    auto phy_p_to_c = GetPhyBitmask(bluetooth::le_audio::types::kLeAudioDirectionSource);
    auto max_transport_latency_c_to_p = GetMaxTransportLatencyCToP();
    auto max_transport_latency_p_to_c = GetMaxTransportLatencyPToC();
    auto sdu_interval_c_to_p = GetSduInterval(bluetooth::le_audio::types::kLeAudioDirectionSink);
    auto sdu_interval_p_to_c = GetSduInterval(bluetooth::le_audio::types::kLeAudioDirectionSource);

    debug_str << "\n presentation_delay for sink (speaker): " << +sink_delay
              << " us, presentation_delay for source (microphone): " << +source_delay
              << "us\n transport latency C to P:  " << +max_transport_latency_c_to_p
              << ", transport latency P to C: " << +max_transport_latency_p_to_c
              << "\n Phy C to P: " << loghex(phy_c_to_p) << ", Phy C to P: " << loghex(phy_p_to_c)
              << "\n sdu interval C to P: " << +sdu_interval_c_to_p
              << ", sdu interval P to C: " << +sdu_interval_p_to_c;
  }

  log::info("{}", debug_str.str());

  for (const auto& device_iter : leAudioDevices_) {
    device_iter.lock()->PrintDebugState();
  }
}

static void dumpAdditionalConfigurationData(
        std::stringstream& stream,
        const std::shared_ptr<const types::AudioSetConfiguration>& configuration) {
  if (configuration == nullptr) {
    return;
  }
  stream << "\tName: " << configuration->name << "\n";

  for (auto dir : {types::kLeAudioDirectionSink, types::kLeAudioDirectionSource}) {
    const auto& conf = configuration->confs.get(dir);
    if (conf.empty()) {
      continue;
    }

    if (dir == types::kLeAudioDirectionSink) {
      stream << "\t\tSink: \n";
    } else {
      stream << "\t\tSource: \n";
    }

    int i = 0;
    for (const auto& cc : conf) {
      stream << "\t\t\t" << i++ << ". codec: " << cc.codec.id.ToString()
             << ", sampleFreq: " << +cc.codec.GetSamplingFrequencyHz();

      if (cc.validated_qos) {
        auto [addr, qos] = *cc.validated_qos;
        stream << ", validated_qos:[ " << addr.ToRedactedStringForLogging()
               << ", p_delay: " << +qos.presentation_delay
               << ", max_tl: " << +qos.max_transport_latency << ", rtn: " << +qos.retrans_nb
               << ", sduInt: " << +qos.sdu_interval << ", maxSdu : " << +qos.max_sdu_size
               << ", phy: " << +qos.phy << "]\n";
      } else {
        stream << ", qos:[ tl: " << +cc.qos.target_latency
               << ", rtn: " << +cc.qos.retransmission_number
               << ", max_tl: " << +cc.qos.max_transport_latency
               << ", sduInt: " << +cc.qos.sduIntervalUs << ", maxSdu : " << +cc.qos.maxSdu
               << ", phy TBD"
               << "]\n";
      }
    }
  }
  stream << "\n";
}

void LeAudioDeviceGroup::DumpCachedConfigurations(std::stringstream& stream) const {
  auto map_ptr = GetContextToCacheConfigurationsMap();
  if (map_ptr->empty()) {
    return;
  }
  auto dev = GetFirstDevice();
  if (dev == nullptr) {
    return;
  }

  BD_NAME dev_name = {};
  BTM_GetRemoteDeviceName(dev->address_, dev_name);

  stream << "■ Cached configuration for Group (gID): " << group_id_ << ", " << dev_name << "\n";
  for (auto& [ctx, conf] : *map_ptr) {
    stream << "\tctx: " << common::ToString(ctx) << " is_valid: " << conf.first << " conf: \n";
    dumpAdditionalConfigurationData(stream, conf.second);
  }
}

void LeAudioDeviceGroup::Dump(std::stringstream& stream, int active_group_id) const {
  bool is_active = (group_id_ == active_group_id);
  auto current_config = GetCachedConfiguration(GetConfigurationContextType());
  auto active_config = GetActiveConfiguration();

  stream << "    ■ Group (gID): " << group_id_ << ", " << (is_enabled_ ? "Enabled" : "Disabled")
         << ", " << (is_active ? "Active (" : "Inactive (")
         << (active_confirmed_ ? "confirmed)\n" : "not confirmed)\n")
         << "      Current state: " << GetState() << ",\ttarget state: " << GetTargetState()
         << ",\tcig state: " << cig.GetState()
         << "\tFastEnable support: " << IsFastEnableSupported()
         << "\tFastEnableWhileStreaming support: " << IsFastEnableWhileStreamingSupported() << "\n"
         << "      Num of devices:\t" << Size() << " (" << NumOfConnected() << " connected)\n"
         << "      Num of sinks:\t" << stream_conf.stream_params.sink.num_of_devices << " ("
         << stream_conf.stream_params.sink.stream_config.stream_map.size() << " connected)\n"
         << "      Num of sources:\t" << stream_conf.stream_params.source.num_of_devices << " ("
         << stream_conf.stream_params.source.stream_config.stream_map.size() << " connected)\n"
         << "      Group sink supported contexts:      "
         << GetSupportedContexts(types::kLeAudioDirectionSink) << "\n"
         << "      Group sink available contexts:      "
         << GetAvailableContexts(types::kLeAudioDirectionSink) << "\n"
         << "      Group sink user allowed contexts:   "
         << GetAllowedContextMask(types::kLeAudioDirectionSink) << "\n"
         << "      Group source supported contexts:    "
         << GetSupportedContexts(types::kLeAudioDirectionSource) << "\n"
         << "      Group source available contexts:    "
         << GetAvailableContexts(types::kLeAudioDirectionSource) << "\n"
         << "      Group source user allowed contexts: "
         << GetAllowedContextMask(types::kLeAudioDirectionSource) << "\n"
         << "      Configuration context type: "
         << bluetooth::common::ToString(GetConfigurationContextType()).c_str() << "\n"
         << "      Current Codec ID: " << +(stream_conf.codec_id.coding_format)
         << ",\tpending reconfiguration: " << stream_conf.pending_configuration << "\n"
         << "      Current group config: \"" << (current_config ? current_config->name : "Not set")
         << "\"\n"
         << "      Stream config: \""
         << (active_config != nullptr ? active_config->name : "Not set") << "\"\n";

  if (GetFirstActiveDevice() != nullptr) {
    uint32_t sink_delay;
    if (GetPresentationDelay(&sink_delay, bluetooth::le_audio::types::kLeAudioDirectionSink)) {
      stream << "      Presentation delay for playback (sink): " << sink_delay << " us\n";
    }

    uint32_t source_delay;
    if (GetPresentationDelay(&source_delay, bluetooth::le_audio::types::kLeAudioDirectionSource)) {
      stream << "      Presentation delay for recording (source): " << source_delay << " us\n";
    }
  }

  stream << std::format("      DSA mode: {}{}, is_active: {}\n", common::ToString(dsa_.mode),
                        (dsa_.mode == DsaMode::DISABLED) ? "" : " (codec extensibility)",
                        dsa_.active);

  auto& cises = cig.GetCises();
  stream << "      == CISes (" << static_cast<int>(cises.size()) << "):";
  if (cises.size() > 0) {
    for (auto cis : cises) {
      stream << "\n\t cis id: " << static_cast<int>(cis.id)
             << ",\ttype: " << static_cast<int>(cis.type)
             << ",\tconn_handle: " << static_cast<int>(cis.conn_handle)
             << ",\taddr: " << cis.addr.ToRedactedStringForLogging();
    }
  }
  stream << "\n";

  for (const auto& device_iter : leAudioDevices_) {
    device_iter.lock()->Dump(stream);
  }

  for (const auto& device_iter : leAudioDevices_) {
    device_iter.lock()->DumpPacsDebugState(stream);
  }
  stream << "\n";
}

LeAudioDeviceGroup* LeAudioDeviceGroups::Add(int group_id) {
  /* Get first free group id */
  if (FindById(group_id)) {
    log::error("group already exists, id: 0x{:x}", group_id);
    return nullptr;
  }

  return (groups_.emplace_back(std::make_unique<LeAudioDeviceGroup>(group_id))).get();
}

void LeAudioDeviceGroups::Remove(int group_id) {
  auto iter = std::find_if(groups_.begin(), groups_.end(),
                           [&group_id](auto const& group) { return group->group_id_ == group_id; });

  if (iter == groups_.end()) {
    log::error("no such group_id: {}", group_id);
    return;
  }

  groups_.erase(iter);
}

LeAudioDeviceGroup* LeAudioDeviceGroups::FindById(int group_id) const {
  auto iter = std::find_if(groups_.begin(), groups_.end(),
                           [&group_id](auto const& group) { return group->group_id_ == group_id; });

  return (iter == groups_.end()) ? nullptr : iter->get();
}

void LeAudioDeviceGroups::Cleanup(void) {
  for (auto& g : groups_) {
    g->Cleanup();
  }

  groups_.clear();
}

void LeAudioDeviceGroups::DumpCachedConfigurations(std::stringstream& stream) const {
  stream << "  == CachedConfigurations Groups:\n";
  for (auto& g : groups_) {
    g->DumpCachedConfigurations(stream);
  }
  stream << "\n";
}

void LeAudioDeviceGroups::Dump(std::stringstream& stream, int active_group_id) const {
  /* Dump first active group */
  stream << "  == Active Groups:\n";
  for (auto& g : groups_) {
    if (g->group_id_ == active_group_id) {
      g->Dump(stream, active_group_id);
      break;
    }
  }

  /* Dump non active group */
  stream << "  == Inactive Groups:\n";
  for (auto& g : groups_) {
    if (g->group_id_ != active_group_id) {
      g->Dump(stream, active_group_id);
    }
  }
}

bool LeAudioDeviceGroups::IsAnyInTransition(void) const {
  for (auto& g : groups_) {
    if (g->IsInTransition()) {
      log::debug("group: {} is in transition", g->group_id_);
      return true;
    }
  }
  return false;
}

size_t LeAudioDeviceGroups::Size() const { return groups_.size(); }

std::vector<int> LeAudioDeviceGroups::GetGroupsIds(void) const {
  std::vector<int> result;

  for (auto const& group : groups_) {
    result.push_back(group->group_id_);
  }

  return result;
}

bool LeAudioDeviceGroup::IsIpuEnabled() {
  if (!is_ipu_enabled_cached) {
    ipu_enabled_value = com_android_bluetooth_flags_core_ipu_support() &&
                        android::sysprop::bluetooth::LeAudio::ipu_enabled();
    is_ipu_enabled_cached = true;
  }
  return ipu_enabled_value;
}
#ifdef UNIT_TESTS
void LeAudioDeviceGroup::ClearIsIpuEnabledCacheForTest() {
  log::warn("Test API is used");
  is_ipu_enabled_cached = false;
}
#endif

}  // namespace bluetooth::le_audio
