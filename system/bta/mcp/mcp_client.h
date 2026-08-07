/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <base/functional/callback.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/string_helpers.h>

#include <cstdint>
#include <memory>
#include <sstream>
#include <vector>

#include "mcp/mcp_types.h"
#include "otp/otp_client.h"
#include "stack/include/gatt_api.h"

namespace bluetooth {
namespace mcp {

struct Mcs {
  int id = 0;
  bool is_gmcs = false;
  uint16_t start_handle = kInvalidGattHandle;
  uint16_t end_handle = kInvalidGattHandle;

  // Attribute handles for the Media Control Service (MCS) characteristics.
  uint16_t media_player_name_handle = kInvalidGattHandle;
  uint16_t media_player_icon_obj_id_handle = kInvalidGattHandle;
  uint16_t track_changed_handle = kInvalidGattHandle;
  uint16_t track_title_handle = kInvalidGattHandle;
  uint16_t track_duration_handle = kInvalidGattHandle;
  uint16_t track_position_handle = kInvalidGattHandle;
  uint16_t playback_speed_handle = kInvalidGattHandle;
  uint16_t playing_order_handle = kInvalidGattHandle;
  uint16_t playing_orders_supported_handle = kInvalidGattHandle;
  uint16_t seeking_speed_handle = kInvalidGattHandle;
  uint16_t segment_obj_id_handle = kInvalidGattHandle;
  uint16_t current_track_obj_id_handle = kInvalidGattHandle;
  uint16_t next_track_obj_id_handle = kInvalidGattHandle;
  uint16_t parent_group_obj_id_handle = kInvalidGattHandle;
  uint16_t current_group_obj_id_handle = kInvalidGattHandle;
  uint16_t media_state_handle = kInvalidGattHandle;
  uint16_t media_control_point_handle = kInvalidGattHandle;
  uint16_t opcodes_supported_handle = kInvalidGattHandle;
  uint16_t content_control_id_handle = kInvalidGattHandle;

  // CCCD descriptor handles for notifying/indicating characteristics.
  uint16_t media_player_name_ccc_handle = kInvalidGattHandle;
  uint16_t track_changed_ccc_handle = kInvalidGattHandle;
  uint16_t track_title_ccc_handle = kInvalidGattHandle;
  uint16_t track_duration_ccc_handle = kInvalidGattHandle;
  uint16_t track_position_ccc_handle = kInvalidGattHandle;
  uint16_t playback_speed_ccc_handle = kInvalidGattHandle;
  uint16_t playing_order_ccc_handle = kInvalidGattHandle;
  uint16_t seeking_speed_ccc_handle = kInvalidGattHandle;
  uint16_t media_state_ccc_handle = kInvalidGattHandle;
  uint16_t media_control_point_ccc_handle = kInvalidGattHandle;
  uint16_t opcodes_supported_ccc_handle = kInvalidGattHandle;
  uint16_t current_track_obj_id_ccc_handle = kInvalidGattHandle;
  uint16_t next_track_obj_id_ccc_handle = kInvalidGattHandle;
  uint16_t parent_group_obj_id_ccc_handle = kInvalidGattHandle;
  uint16_t current_group_obj_id_ccc_handle = kInvalidGattHandle;

  enum class PendingOtsAction : uint8_t {
    NONE = 0x00,
    DISCOVER_ALL_METADATA = 0x02,
    READ_OBJECT = 0x03,
  };
  PendingOtsAction pending_ots_action = PendingOtsAction::NONE;
  uint64_t read_object_id = 0;
  std::vector<bluetooth::otp::ObjectMetadata> discovered_metadata_list;

  // Object Transfer Profile Client for included OTS
  std::shared_ptr<bluetooth::otp::OtpClient> otp_client;
};

// Base class for GATT service devices, holding common connection state.
class GattServiceDevice {
public:
  GattServiceDevice(const RawAddress& address) : addr(address) {}
  virtual ~GattServiceDevice() = default;

  bool IsConnected() const { return conn_id != GATT_INVALID_CONN_ID; }
  const RawAddress& GetAddress() const { return addr; }

  void DebugDump(std::stringstream& stream) const {
    stream << "  Device Address: " << addr.ToRedactedStringForLogging() << ", ConnID: " << conn_id
           << ", Service Found: " << (service_found ? "true" : "false");
  }

  RawAddress addr;
  uint16_t conn_id = GATT_INVALID_CONN_ID;
  bool service_found = false;
};

// Represents the state of a single connected device for the Media Control Profile.
class McpDevice : public GattServiceDevice {
public:
  McpDevice(const RawAddress& address) : GattServiceDevice(address) {}

  struct MatchAddress {
    MatchAddress(const RawAddress& address) : address(address) {}
    bool operator()(const std::shared_ptr<McpDevice>& other) const {
      return address == other->addr;
    }
    RawAddress address;
  };

  struct MatchConnId {
    MatchConnId(uint16_t conn_id) : conn_id(conn_id) {}
    bool operator()(const std::shared_ptr<McpDevice>& other) const {
      return conn_id == other->conn_id;
    }
    uint16_t conn_id;
  };

  void DebugDump(std::stringstream& stream) const {
    GattServiceDevice::DebugDump(stream);

    for (const auto& service : services) {
      stream << "\n    Service ID: " << service.id << (service.is_gmcs ? " (GMCS)" : " (MCS)")
             << "\n      Start Handle: " << bluetooth::common::ToHexString(service.start_handle)
             << "\n      End Handle: " << bluetooth::common::ToHexString(service.end_handle)
             << "\n      Media Player Name Handle: "
             << bluetooth::common::ToHexString(service.media_player_name_handle)
             << "\n      Track Changed Handle: "
             << bluetooth::common::ToHexString(service.track_changed_handle)
             << "\n      Track Title Handle: "
             << bluetooth::common::ToHexString(service.track_title_handle)
             << "\n      Track Duration Handle: "
             << bluetooth::common::ToHexString(service.track_duration_handle)
             << "\n      Track Position Handle: "
             << bluetooth::common::ToHexString(service.track_position_handle)
             << "\n      Playback Speed Handle: "
             << bluetooth::common::ToHexString(service.playback_speed_handle)
             << "\n      Playing Order Handle: "
             << bluetooth::common::ToHexString(service.playing_order_handle)
             << "\n      Playing Order Supported Handle: "
             << bluetooth::common::ToHexString(service.playing_orders_supported_handle)
             << "\n      Seeking Speed Handle: "
             << bluetooth::common::ToHexString(service.seeking_speed_handle)
             << "\n      Media State Handle: "
             << bluetooth::common::ToHexString(service.media_state_handle)
             << "\n      Media Control Point Handle: "
             << bluetooth::common::ToHexString(service.media_control_point_handle)
             << "\n      Opcodes Supported Handle: "
             << bluetooth::common::ToHexString(service.opcodes_supported_handle)
             << "\n      Content Control ID Handle: "
             << bluetooth::common::ToHexString(service.content_control_id_handle) << "\n";
      if (service.otp_client) {
        service.otp_client->DebugDump(stream);
      }
    }
  }

  void ClearHandles() {
    service_found = false;
    active_ots_service_id = -1;
    services.clear();
  }

  Mcs* GetService(int service_id) {
    for (auto& s : services) {
      if (s.id == service_id) {
        return &s;
      }
    }
    return nullptr;
  }

  Mcs* GetServiceByHandle(uint16_t handle) {
    for (auto& s : services) {
      if (handle >= s.start_handle && handle <= s.end_handle) {
        return &s;
      }
      if (s.otp_client && s.otp_client->ContainsHandle(handle)) {
        return &s;
      }
    }
    return nullptr;
  }

  std::vector<Mcs> services;
  int active_ots_service_id = -1;
};

}  // namespace mcp
}  // namespace bluetooth
