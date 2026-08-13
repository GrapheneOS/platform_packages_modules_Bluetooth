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

#include "mcp/mcp_client.h"

#include <base/functional/bind.h>
#include <bluetooth/log.h>
#include <com_android_bluetooth_flags.h>

#include <list>
#include <memory>
#include <mutex>
#include <sstream>

#include "bta/include/bta_gatt_api.h"
#include "bta/include/bta_mcp_client_api.h"
#include "bta_gatt_queue.h"
#include "mcp/mcp_types.h"
#include "otp/otp_types.h"
#include "stack/btm/btm_sec.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_sec_api.h"
#include "stack/include/btm_status.h"
#include "stack/include/gatt_api.h"
#include "stack/include/main_thread.h"

using namespace bluetooth;
using namespace bluetooth::mcp;

namespace {
class McpClientImpl;
extern std::shared_ptr<McpClientImpl> instance;
constexpr int kGmcsServiceId = 0;
constexpr uint32_t kMaxOtsObjectSize = 10 * 1024 * 1024;  // 10 MB
constexpr size_t kMaxDiscoveredObjects = 1000;
std::mutex instance_mutex;

static OtsTransferStatus MapOtsStatus(otp::OtsStatus status) {
  switch (status) {
    case otp::OtsStatus::SUCCESS:
    case otp::OtsStatus::DISCOVERY_COMPLETE:
      return OtsTransferStatus::SUCCESS;
    case otp::OtsStatus::UNSUPPORTED_FEATURES:
      return OtsTransferStatus::UNSUPPORTED_FEATURES;
    case otp::OtsStatus::BUSY:
      return OtsTransferStatus::BUSY;
    default:
      return OtsTransferStatus::READ_FAILED;
  }
}

static std::vector<uint8_t> SerializeMetadataList(
        const std::vector<bluetooth::otp::ObjectMetadata>& list) {
  std::vector<uint8_t> buffer;
  for (const auto& meta : list) {
    // Object ID (uint64_t)
    uint64_t id = meta.object_id;
    for (size_t i = 0; i < sizeof(uint64_t); ++i) {
      buffer.push_back(static_cast<uint8_t>((id >> (i * 8)) & 0xFF));
    }
    // Name Length (uint32_t)
    uint32_t name_len = static_cast<uint32_t>(meta.name.size());
    for (size_t i = 0; i < sizeof(uint32_t); ++i) {
      buffer.push_back(static_cast<uint8_t>((name_len >> (i * 8)) & 0xFF));
    }
    // Name String
    buffer.insert(buffer.end(), meta.name.begin(), meta.name.end());
    // Type UUID (128-bit, 16 bytes LE)
    const auto& uuid_bytes = meta.type.To128BitLE();
    buffer.insert(buffer.end(), uuid_bytes.begin(), uuid_bytes.end());
    // Current Size (uint32_t)
    uint32_t current_size = meta.current_size;
    for (size_t i = 0; i < sizeof(uint32_t); ++i) {
      buffer.push_back(static_cast<uint8_t>((current_size >> (i * 8)) & 0xFF));
    }
    // Properties (uint32_t)
    uint32_t properties = meta.properties;
    for (size_t i = 0; i < sizeof(uint32_t); ++i) {
      buffer.push_back(static_cast<uint8_t>((properties >> (i * 8)) & 0xFF));
    }
  }
  return buffer;
}

extern const tBTA_GATTC_CBACK mcp_callbacks;

/**
 * Overview:
 * This is the Media Control Profile client class. It handles GATT operations and
 * state for multiple connected Media Control Service (MCS) server devices.
 *
 * It is a singleton that registers a single GATT client application interface
 * and manages individual CcpDevice state objects for each connection.
 * All GATT events are received in a central callback and dispatched to the
 * appropriate CcpDevice instance.
 */

class McpClientImpl : public McpClient,
                      public bluetooth::otp::OtpClientCallbacks,
                      public std::enable_shared_from_this<McpClientImpl> {
public:
  McpClientImpl(McpClientCallbacks* callbacks) : callbacks_(callbacks) {
    app_id_ = BTA_GATTC_AppRegister("mcp_client", &mcp_callbacks, true);
    if (app_id_ == stack::APP_ID_INVALID) {
      log::fatal("Failed to register MCP client app");
      return;
    }
  }

  ~McpClientImpl() override = default;

  void Cleanup() {
    if (app_id_ != 0) {
      BTA_GATTC_AppDeregister(app_id_);
    }
    for (auto& device : devices_) {
      if (device->IsConnected()) {
        BTA_GATTC_Close(device->conn_id);
      }
      DoDisconnectCleanup(device);
    }
    devices_.clear();
  }

  void Connect(const RawAddress& address) override {
    log::info("{}", address);
    auto device = FindDevice(address);
    if (device) {
      log::warn("Connect requested for already tracked device {}", address);
      return;
    }
    if (!get_security_client_interface().BTM_IsBonded(address, BT_TRANSPORT_LE)) {
      log::error("Connecting {} when not bonded", address);
      callbacks_->OnConnectionState(address, ConnectionState::DISCONNECTED);
      return;
    }
    if (com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer()) {
      StartOpportunisticConnect(address);
    } else {
      BTA_GATTC_Open(app_id_, address, BTM_BLE_OPPORTUNISTIC);
    }
  }

  void Disconnect(const RawAddress& address) override {
    log::info("{}", address);
    auto device = FindDevice(address);
    if (device == nullptr) {
      log::warn("Device not connected to profile {}", address);
      callbacks_->OnConnectionState(address, ConnectionState::DISCONNECTED);
      return;
    }
    if (device->IsConnected()) {
      BTA_GATTC_Close(device->conn_id);
    } else {
      BTA_GATTC_CancelOpen(app_id_, address, false);
      DoDisconnectCleanup(device);
      callbacks_->OnConnectionState(address, ConnectionState::DISCONNECTED);
    }
  }

  void AddFromStorage(const RawAddress& address) {
    log::info("{}", address);
    StartOpportunisticConnect(address);
  }

  void Play(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodePlay);
  }

  void Pause(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodePause);
  }

  void Stop(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodeStop);
  }

  void NextTrack(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodeNextTrack);
  }

  void PreviousTrack(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodePreviousTrack);
  }

  void FastRewind(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodeFastRewind);
  }

  void FastForward(const RawAddress& address, int service_id) override {
    WriteMediaControlPoint(address, service_id, kMcpOpcodeFastForward);
  }

  void MoveRelative(const RawAddress& address, int service_id, int32_t offset) override {
    std::vector<uint8_t> value(4);
    uint8_t* ptr = value.data();
    UINT32_TO_STREAM(ptr, offset);
    WriteMediaControlPoint(address, service_id, kMcpOpcodeMoveRelative, value);
  }

  void SetTrackPosition(const RawAddress& address, int service_id, int32_t position) override {
    auto device = FindDevice(address);
    if (!device || !device->IsConnected()) {
      log::error("Device not ready for SetTrackPosition: {}", address);
      return;
    }
    auto service = device->GetService(service_id);
    if (!service || service->track_position_handle == kInvalidGattHandle) {
      log::error("Service not ready for SetTrackPosition: {}", address);
      return;
    }
    std::vector<uint8_t> value(kTrackPositionLen);
    uint8_t* ptr = value.data();
    UINT32_TO_STREAM(ptr, position);
    BtaGattQueue::WriteCharacteristic(device->conn_id, service->track_position_handle, value,
                                      GATT_WRITE_NO_RSP, nullptr, nullptr);
  }

  void SetPlaybackSpeed(const RawAddress& address, int service_id, int8_t speed) override {
    auto device = FindDevice(address);
    if (!device || !device->IsConnected()) {
      log::error("Device not ready for SetPlaybackSpeed: {}", address);
      return;
    }
    auto service = device->GetService(service_id);
    if (!service || service->playback_speed_handle == kInvalidGattHandle) {
      log::error("Service not ready for SetPlaybackSpeed: {}", address);
      return;
    }
    std::vector<uint8_t> value(kPlaybackSpeedLen);
    value[kPlaybackSpeedIndex] = static_cast<uint8_t>(speed);
    BtaGattQueue::WriteCharacteristic(device->conn_id, service->playback_speed_handle, value,
                                      GATT_WRITE_NO_RSP, nullptr, nullptr);
  }

  void SetPlayingOrder(const RawAddress& address, int service_id,
                       PlayingOrder playing_order) override {
    auto device = FindDevice(address);
    if (!device || !device->IsConnected()) {
      log::error("Device not ready for SetPlayingOrder: {}", address);
      return;
    }
    auto service = device->GetService(service_id);
    if (!service || service->playing_order_handle == kInvalidGattHandle) {
      log::error("Service not ready for SetPlayingOrder: {}", address);
      return;
    }
    std::vector<uint8_t> value(kPlayingOrderLen);
    value[kPlayingOrderIndex] = static_cast<uint8_t>(playing_order);
    BtaGattQueue::WriteCharacteristic(device->conn_id, service->playing_order_handle, value,
                                      GATT_WRITE_NO_RSP, nullptr, nullptr);
  }

  OtsTransferStatus ValidateOtsAction(const RawAddress& address, int service_id,
                                      std::shared_ptr<McpDevice>& device, Mcs** service) {
    device = FindDevice(address);
    if (!device || !device->IsConnected()) {
      log::error("Device not ready: {}", address);
      return OtsTransferStatus::READ_FAILED;
    }
    *service = device->GetService(service_id);
    if (!*service) {
      log::error("Service not ready: {}, id: {}", address, service_id);
      return OtsTransferStatus::READ_FAILED;
    }
    if (!(*service)->otp_client) {
      log::error("OTP client not present on device: {}, id: {}", address, service_id);
      return OtsTransferStatus::UNSUPPORTED_FEATURES;
    }
    if (device->active_ots_service_id != -1) {
      log::error("Action already pending on device: {}, id: {}", address, service_id);
      return OtsTransferStatus::BUSY;
    }
    return OtsTransferStatus::SUCCESS;
  }

  void DiscoverAllObjectsMetadata(const RawAddress& address, int service_id) override {
    log::info("addr: {}, id: {}", address, service_id);
    std::shared_ptr<McpDevice> device;
    Mcs* service = nullptr;
    OtsTransferStatus status = ValidateOtsAction(address, service_id, device, &service);
    if (status != OtsTransferStatus::SUCCESS) {
      callbacks_->OnObjectDiscoveryComplete(address, service_id, status, {});
      return;
    }

    device->active_ots_service_id = service->id;
    service->pending_ots_action = Mcs::PendingOtsAction::DISCOVER_ALL_METADATA;
    service->discovered_metadata_list.clear();
    service->otp_client->DiscoverAllObjects();
  }

  void ReadObject(const RawAddress& address, int service_id, uint64_t object_id) override {
    log::info("addr: {}, id: {}, object_id: 0x{:012x}", address, service_id, object_id);
    std::shared_ptr<McpDevice> device;
    Mcs* service = nullptr;
    OtsTransferStatus status = ValidateOtsAction(address, service_id, device, &service);
    if (status != OtsTransferStatus::SUCCESS) {
      callbacks_->OnObjectReadResult(address, service_id, status, object_id, "",
                                     bluetooth::Uuid::kEmpty, 0, 0, {});
      return;
    }

    device->active_ots_service_id = service->id;
    service->pending_ots_action = Mcs::PendingOtsAction::READ_OBJECT;
    service->read_object_id = object_id;
    service->otp_client->SelectObjectById(object_id);
  }

  void DebugDump(int fd) {
    std::stringstream stream;
    stream << "McpClient:\n";
    for (const auto& device : devices_) {
      device->DebugDump(stream);
    }
    dprintf(fd, "%s\n", stream.str().c_str());
  }

  // GATT event handlers
  void OnCharacteristicRead(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle, uint16_t len,
                            uint8_t* value, void* /*data*/) {
    auto device = FindDevice(conn_id);
    if (!device) {
      return;
    }

    auto service = device->GetServiceByHandle(handle);
    if (!service) {
      return;
    }

    if (status != GATT_SUCCESS) {
      log::warn("Read failed for handle 0x{:04x}, status {}", handle, gatt_status_text(status));
      return;
    }

    if (handle == service->media_player_name_handle) {
      ParseMediaPlayerNameNotification(device, *service, value, len);
    } else if (handle == service->track_title_handle) {
      ParseTrackTitleNotification(device, *service, value, len);
    } else if (handle == service->track_duration_handle) {
      ParseTrackDurationNotification(device, *service, value, len);
    } else if (handle == service->track_position_handle) {
      ParseTrackPositionNotification(device, *service, value, len);
    } else if (handle == service->media_state_handle) {
      ParseMediaStateNotification(device, *service, value, len);
    } else if (handle == service->opcodes_supported_handle) {
      ParseOpcodesSupported(device, *service, value, len);
    } else if (handle == service->playing_order_handle) {
      ParsePlayingOrderNotification(device, *service, value, len);
    } else if (handle == service->playing_orders_supported_handle) {
      ParsePlayingOrdersSupported(device, *service, value, len);
    } else if (handle == service->playback_speed_handle) {
      ParsePlaybackSpeedNotification(device, *service, value, len);
    } else if (handle == service->seeking_speed_handle) {
      ParseSeekingSpeedNotification(device, *service, value, len);
    } else if (handle == service->media_player_icon_obj_id_handle) {
      ParseMediaPlayerIconObjId(device, *service, value, len);
    } else if (handle == service->segment_obj_id_handle) {
      ParseCurrentTrackSegmentsObjId(device, *service, value, len);
    } else if (handle == service->current_track_obj_id_handle) {
      ParseCurrentTrackObjId(device, *service, value, len);
    } else if (handle == service->next_track_obj_id_handle) {
      ParseNextTrackObjId(device, *service, value, len);
    } else if (handle == service->parent_group_obj_id_handle) {
      ParseParentGroupObjId(device, *service, value, len);
    } else if (handle == service->current_group_obj_id_handle) {
      ParseCurrentGroupObjIdNotification(device, *service, value, len);
    }
  }

  static void OnGattReadStatic(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle, uint16_t len,
                               uint8_t* value, void* data) {
    if (instance) {
      instance->OnCharacteristicRead(conn_id, status, handle, len, value, data);
    }
  }

  static void OnGattWriteCccdStatic(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                                    uint16_t /*len*/, const uint8_t* /*value*/, void* /*data*/) {
    if (status != GATT_SUCCESS) {
      log::error("CCCD descriptor write failed: conn_id={}, handle=0x{:04x}, status={}", conn_id,
                 handle, gatt_status_text(status));
    }
  }

  // OtpClientCallbacks implementations
  void DeregisterAndResetOtpClient(const RawAddress& address, uint16_t service_handle) {
    auto device = FindDevice(address);
    if (!device) {
      return;
    }
    bool deregistered = false;
    for (auto& service : device->services) {
      if (service.otp_client && service.otp_client->GetStartHandle() == service_handle) {
        if (!deregistered) {
          service.otp_client->DeregisterNotifications(app_id_);
          deregistered = true;
        }
        service.otp_client.reset();
      }
    }
  }

  void OnFeaturesRead(const RawAddress& address, uint16_t service_handle, tGATT_STATUS status,
                      uint32_t oacp_features, uint32_t olcp_features) override {
    log::debug(
            "{}, OTS Features (Service Handle 0x{:04x}): status={}, OACP=0x{:08x}, OLCP=0x{:08x}",
            address, service_handle, status, oacp_features, olcp_features);

    auto device = FindDevice(address);
    if (!device) {
      return;
    }

    for (auto& service : device->services) {
      if (service.otp_client && service.otp_client->GetStartHandle() == service_handle) {
        bool should_disable = false;

        if (status != GATT_SUCCESS) {
          log::error("{}, Initial OTS Features read failed with status {}! Disabling OTS client.",
                     address, gatt_status_text(status));
          should_disable = true;
        } else {
          bool oacp_read_supported = (oacp_features & otp::kOacpFeatureReadSupport) != 0;
          bool olcp_goto_supported = (olcp_features & otp::kOlcpFeatureGotoSupport) != 0;
          bool handles_valid = service.otp_client->HasMandatoryMcpCharacteristics();

          if (!oacp_read_supported || !olcp_goto_supported || !handles_valid) {
            log::error(
                    "{}, Remote OTS server is not compliant with Media Control Profile (MCP) "
                    "mandatory procedures! Required support missing (OACP Read={}, OLCP GoTo={}, "
                    "Handles Valid={}). Disabling OTS client.",
                    address, oacp_read_supported, olcp_goto_supported, handles_valid);
            should_disable = true;
          }
        }

        if (should_disable) {
          std::weak_ptr<McpClientImpl> weak_self = shared_from_this();
          do_in_main_thread(base::BindOnce(
                  [](const std::weak_ptr<McpClientImpl>& weak_self, RawAddress address,
                     uint16_t service_handle) {
                    if (auto self = weak_self.lock()) {
                      self->DeregisterAndResetOtpClient(address, service_handle);
                    }
                  },
                  weak_self, address, service_handle));
        } else {
          if (service.media_player_icon_obj_id_handle != kInvalidGattHandle) {
            BtaGattQueue::ReadCharacteristic(device->conn_id,
                                             service.media_player_icon_obj_id_handle,
                                             OnGattReadStatic, nullptr);
          }
          if (service.segment_obj_id_handle != kInvalidGattHandle) {
            BtaGattQueue::ReadCharacteristic(device->conn_id, service.segment_obj_id_handle,
                                             OnGattReadStatic, nullptr);
          }
          if (service.current_track_obj_id_handle != kInvalidGattHandle) {
            BtaGattQueue::ReadCharacteristic(device->conn_id, service.current_track_obj_id_handle,
                                             OnGattReadStatic, nullptr);
          }
          if (service.next_track_obj_id_handle != kInvalidGattHandle) {
            BtaGattQueue::ReadCharacteristic(device->conn_id, service.next_track_obj_id_handle,
                                             OnGattReadStatic, nullptr);
          }
          if (service.parent_group_obj_id_handle != kInvalidGattHandle) {
            BtaGattQueue::ReadCharacteristic(device->conn_id, service.parent_group_obj_id_handle,
                                             OnGattReadStatic, nullptr);
          }
          if (service.current_group_obj_id_handle != kInvalidGattHandle) {
            BtaGattQueue::ReadCharacteristic(device->conn_id, service.current_group_obj_id_handle,
                                             OnGattReadStatic, nullptr);
          }
        }
      }
    }
  }

  void CleanUpPendingOtsAction(const std::shared_ptr<McpDevice>& device, Mcs& service) {
    service.pending_ots_action = Mcs::PendingOtsAction::NONE;
    service.read_object_id = 0;
    service.discovered_metadata_list.clear();
    device->active_ots_service_id = -1;
  }

  void FinishObjectRead(const std::shared_ptr<McpDevice>& device, Mcs& service,
                        OtsTransferStatus status, const otp::ObjectMetadata& metadata,
                        const std::vector<uint8_t>& data) {
    uint64_t read_object_id = service.read_object_id;
    CleanUpPendingOtsAction(device, service);
    callbacks_->OnObjectReadResult(device->addr, service.id, status, read_object_id, metadata.name,
                                   metadata.type, metadata.current_size, metadata.properties, data);
  }

  void OnObjectSelected(const RawAddress& address, otp::OtsStatus status,
                        const otp::ObjectMetadata& metadata) override {
    log::debug("{}, OTS Object Selected: status={:02x}, ID=0x{:012x}, name='{}', size={}", address,
               static_cast<uint8_t>(status), metadata.object_id, metadata.name,
               metadata.current_size);

    auto device = FindDevice(address);
    if (!device || device->active_ots_service_id == -1) {
      return;
    }

    auto service = device->GetService(device->active_ots_service_id);
    if (!service || !service->otp_client ||
        service->pending_ots_action == Mcs::PendingOtsAction::NONE) {
      return;
    }

    if (status != otp::OtsStatus::SUCCESS) {
      log::error("{}, Selection failed for pending action, status={:02x}", address,
                 static_cast<uint8_t>(status));
      FinishObjectRead(device, *service, MapOtsStatus(status), metadata, {});
      return;
    }

    if (metadata.current_size > kMaxOtsObjectSize) {
      log::error("{}, Object size {} exceeds maximum allowed limit {}", address,
                 metadata.current_size, kMaxOtsObjectSize);
      FinishObjectRead(device, *service, OtsTransferStatus::READ_FAILED, metadata, {});
      return;
    }

    log::debug("{}, Selection successful, reading object contents size={}", address,
               metadata.current_size);
    service->otp_client->ReadObject(0, metadata.current_size);
  }

  void OnObjectRead(const RawAddress& address, otp::OtsStatus status,
                    const otp::ObjectMetadata& metadata,
                    const std::vector<uint8_t>& data) override {
    log::debug("{}, OTS Object Read: status={:02x}, size={}", address, static_cast<uint8_t>(status),
               data.size());

    auto device = FindDevice(address);
    if (!device || device->active_ots_service_id == -1) {
      return;
    }

    auto service = device->GetService(device->active_ots_service_id);
    if (!service || !service->otp_client ||
        service->pending_ots_action == Mcs::PendingOtsAction::NONE) {
      return;
    }

    if (status != otp::OtsStatus::SUCCESS) {
      log::error("{}, Download failed for OTS action, status={:02x}", address,
                 static_cast<uint8_t>(status));
      FinishObjectRead(device, *service, MapOtsStatus(status), metadata, data);
    } else {
      FinishObjectRead(device, *service, OtsTransferStatus::SUCCESS, metadata, data);
    }
  }

  void OnObjectAborted(const RawAddress& address, otp::OtsStatus status) override {
    log::debug("{}, OTS Object Aborted: status={:02x}", address, static_cast<uint8_t>(status));

    auto device = FindDevice(address);
    if (!device || device->active_ots_service_id == -1) {
      return;
    }

    auto service = device->GetService(device->active_ots_service_id);
    if (!service || !service->otp_client ||
        service->pending_ots_action == Mcs::PendingOtsAction::NONE) {
      return;
    }

    auto action = service->pending_ots_action;
    OtsTransferStatus ots_status = (status == otp::OtsStatus::SUCCESS)
                                           ? OtsTransferStatus::READ_FAILED
                                           : MapOtsStatus(status);

    CleanUpPendingOtsAction(device, *service);

    if (action == Mcs::PendingOtsAction::READ_OBJECT) {
      callbacks_->OnObjectReadResult(device->addr, service->id, ots_status, service->read_object_id,
                                     "", bluetooth::Uuid::kEmpty, 0, 0, {});
    } else if (action == Mcs::PendingOtsAction::DISCOVER_ALL_METADATA) {
      callbacks_->OnObjectDiscoveryComplete(device->addr, service->id, ots_status, {});
    }
  }

  void OnObjectDiscovered(const RawAddress& address, otp::OtsStatus status,
                          const otp::ObjectMetadata& metadata) override {
    auto device = FindDevice(address);
    if (!device || device->active_ots_service_id == -1) {
      return;
    }

    auto service = device->GetService(device->active_ots_service_id);
    if (!service || service->pending_ots_action != Mcs::PendingOtsAction::DISCOVER_ALL_METADATA) {
      return;
    }

    if (status == otp::OtsStatus::SUCCESS) {
      if (service->discovered_metadata_list.size() >= kMaxDiscoveredObjects) {
        log::error("{}, Number of discovered objects exceeds maximum limit {}", address,
                   kMaxDiscoveredObjects);
        service->otp_client->AbortDiscovery();
        return;
      }
      log::debug("{}, OTS Discovered Object: ID=0x{:012x}, name='{}', type={}, size={}", address,
                 metadata.object_id, metadata.name, metadata.type.ToString(),
                 metadata.current_size);
      service->discovered_metadata_list.push_back(metadata);
    } else {
      log::info("{}, OTS Object Discovery Finished: status={:02x}", address,
                static_cast<uint8_t>(status));
      std::vector<uint8_t> flat_metadata;
      if (status == otp::OtsStatus::DISCOVERY_COMPLETE) {
        flat_metadata = SerializeMetadataList(service->discovered_metadata_list);
      }
      callbacks_->OnObjectDiscoveryComplete(device->addr, service->id, MapOtsStatus(status),
                                            flat_metadata);
      CleanUpPendingOtsAction(device, *service);
    }
  }

  void OnGattConnected(tCONN_ID conn_id, tGATT_STATUS status, [[maybe_unused]] AppId app_id,
                       const RawAddress& remote_bda, [[maybe_unused]] tBT_TRANSPORT transport) {
    log::info("Connected to {}, conn_id {}", remote_bda, conn_id);

    if (status != GATT_SUCCESS) {
      log::error("Connect failed for {}: {}", remote_bda, gatt_status_text(status));
      callbacks_->OnConnectionState(remote_bda, ConnectionState::DISCONNECTED);
      StartOpportunisticConnect(remote_bda);
      return;
    }

    auto device = FindDevice(remote_bda);
    if (device) {
      log::warn("Device {} already tracked, updating conn_id {}", remote_bda, conn_id);
      device->conn_id = conn_id;
    } else {
      log::info("Adding new McpDevice for {}", remote_bda);
      device = std::make_shared<McpDevice>(remote_bda);
      device->conn_id = conn_id;
      devices_.emplace_back(device);
    }
    callbacks_->OnConnectionState(remote_bda, ConnectionState::CONNECTED);

    if (get_security_client_interface().BTM_IsEncrypted(device->addr, BT_TRANSPORT_LE)) {
      OnEncryptionComplete(device->addr, true);
    } else {
      tBTM_STATUS result = get_security_client_interface().BTM_SetEncryption(
              device->addr, BT_TRANSPORT_LE, nullptr, nullptr, BTM_BLE_SEC_ENCRYPT);

      if (result == tBTM_STATUS::BTM_ERR_KEY_MISSING) {
        log::error("Link key unknown for {}, disconnect profile", device->addr);
        BTA_GATTC_Close(device->conn_id);
      }
    }
  }

  void OnGattDisconnected([[maybe_unused]] tCONN_ID conn_id, [[maybe_unused]] tGATT_STATUS status,
                          [[maybe_unused]] AppId app_id, const RawAddress& remote_bda,
                          [[maybe_unused]] tGATT_DISCONN_REASON reason) {
    log::info("Disconnected from {}", remote_bda);
    auto device = FindDevice(remote_bda);
    if (!device) {
      log::warn("Disconnected from untracked device {}", remote_bda);
      return;
    }

    DoDisconnectCleanup(device);
    devices_.remove(device);
    callbacks_->OnConnectionState(remote_bda, ConnectionState::DISCONNECTED);
    StartOpportunisticConnect(remote_bda);
  }

  void OnEncryptionComplete(const RawAddress& bda, bool success) {
    auto device = FindDevice(bda);
    if (!device) {
      log::warn("Unknown device for encryption completion: {}", bda);
      return;
    }

    if (!success) {
      log::error("Encryption failed for {}", device->addr);
      BTA_GATTC_Close(device->conn_id);
      return;
    }

    log::info("Encryption complete for {}", device->addr);
    if (device->service_found) {
      log::debug("Service already discovered, re-registering notifications for {}", device->addr);
      RegisterForNotifications(device);
      if (com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer()) {
        ReadInitialState(device);
      }
    } else {
      log::debug("Initiating service search for {}", device->addr);
      device->ClearHandles();
      BTA_GATTC_ServiceSearchRequest(device->conn_id);
    }
  }

  void OnServiceChangeEvent(const RawAddress& bda) {
    auto device = FindDevice(bda);
    if (!device) {
      return;
    }

    log::info("Service changed for {}", device->addr);
    device->ClearHandles();
    BTA_GATTC_ServiceSearchRequest(device->conn_id);
  }

  void OnServiceDiscoveryDoneEvent(const RawAddress& bda) {
    auto device = FindDevice(bda);
    if (!device) {
      return;
    }

    log::info("Service discovery done for {}", device->addr);
    if (!device->service_found) {
      log::debug("Initiating service search for {}", device->addr);
      device->ClearHandles();
      BTA_GATTC_ServiceSearchRequest(device->conn_id);
    }
  }

  void OnSearchComplete(tCONN_ID conn_id, tGATT_STATUS status) {
    auto device = FindDevice(conn_id);
    if (!device) {
      return;
    }

    if (status != GATT_SUCCESS) {
      log::error("Service search failed for device {}: {}", device->addr, gatt_status_text(status));
      BTA_GATTC_Close(device->conn_id);
      return;
    }

    const std::list<gatt::Service>* services = BTA_GATTC_GetServices(device->conn_id);
    if (!services) {
      log::error("No services found for device {}", device->addr);
      BTA_GATTC_Close(device->conn_id);
      return;
    }

    int mcs_index = 1;
    bool gmcs_found = false;
    for (const auto& service : *services) {
      if (service.uuid == kGenericMediaControlServiceUuid ||
          service.uuid == kMediaControlServiceUuid) {
        Mcs mcs;
        mcs.is_gmcs = (service.uuid == kGenericMediaControlServiceUuid);
        mcs.id = mcs.is_gmcs ? kGmcsServiceId : mcs_index++;
        mcs.start_handle = service.handle;
        mcs.end_handle = service.end_handle;
        if (com_android_bluetooth_flags_leaudio_peripheral_otp_features()) {
          for (const auto& incl : service.included_services) {
            if (incl.uuid == otp::kObjectTransferServiceUuid) {
              const gatt::Service* ots_service =
                      BTA_GATTC_GetOwningService(device->conn_id, incl.start_handle);
              if (ots_service != nullptr) {
                for (const auto& existing_mcs : device->services) {
                  if (existing_mcs.otp_client &&
                      existing_mcs.otp_client->GetStartHandle() == ots_service->handle) {
                    mcs.otp_client = existing_mcs.otp_client;
                    break;
                  }
                }
                if (!mcs.otp_client) {
                  mcs.otp_client = std::make_shared<otp::OtpClient>(
                          device->addr, device->conn_id, *ots_service, shared_from_this());
                }
              }
            }
          }
        }
        device->services.push_back(mcs);
        if (mcs.is_gmcs) {
          gmcs_found = true;
        }
      }
    }

    if (!gmcs_found) {
      log::error("GMCS not found on device {}", device->addr);
      BTA_GATTC_Close(device->conn_id);
      return;
    }

    if (!com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer()) {
      device->service_found = true;
    }

    log::info("Found {} GMCS/MCS services on {}. Discovering characteristics...",
              device->services.size(), device->addr);

    for (const auto& service : *services) {
      auto mcs = device->GetServiceByHandle(service.handle);
      if (!mcs) {
        continue;
      }

      auto get_ccc_handle = [](const gatt::Characteristic& chrc) -> uint16_t {
        for (const auto& desc : chrc.descriptors) {
          if (desc.uuid == kClientCharConfigUuid) {
            return desc.handle;
          }
        }
        return kInvalidGattHandle;
      };

      for (const auto& chrc : service.characteristics) {
        if (chrc.uuid == kMediaPlayerNameUuid) {
          mcs->media_player_name_handle = chrc.value_handle;
          mcs->media_player_name_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kTrackChangedUuid) {
          mcs->track_changed_handle = chrc.value_handle;
          mcs->track_changed_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kTrackTitleUuid) {
          mcs->track_title_handle = chrc.value_handle;
          mcs->track_title_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kTrackDurationUuid) {
          mcs->track_duration_handle = chrc.value_handle;
          mcs->track_duration_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kTrackPositionUuid) {
          mcs->track_position_handle = chrc.value_handle;
          mcs->track_position_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kPlaybackSpeedUuid) {
          mcs->playback_speed_handle = chrc.value_handle;
          mcs->playback_speed_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kPlayingOrderUuid) {
          mcs->playing_order_handle = chrc.value_handle;
          mcs->playing_order_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kPlayingOrderSupportedUuid) {
          mcs->playing_orders_supported_handle = chrc.value_handle;
        } else if (chrc.uuid == kSeekingSpeedUuid) {
          mcs->seeking_speed_handle = chrc.value_handle;
          mcs->seeking_speed_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kMediaStateUuid) {
          mcs->media_state_handle = chrc.value_handle;
          mcs->media_state_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kMediaControlPointUuid) {
          mcs->media_control_point_handle = chrc.value_handle;
          mcs->media_control_point_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kMediaControlPointOpcodesSupportedUuid) {
          mcs->opcodes_supported_handle = chrc.value_handle;
          mcs->opcodes_supported_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kContentControlIdUuid) {
          mcs->content_control_id_handle = chrc.value_handle;
        } else if (chrc.uuid == kMediaPlayerIconObjIdUuid) {
          mcs->media_player_icon_obj_id_handle = chrc.value_handle;
        } else if (chrc.uuid == kSegmentObjIdUuid) {
          mcs->segment_obj_id_handle = chrc.value_handle;
        } else if (chrc.uuid == kCurrentTrackObjIdUuid) {
          mcs->current_track_obj_id_handle = chrc.value_handle;
          mcs->current_track_obj_id_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kNextTrackObjIdUuid) {
          mcs->next_track_obj_id_handle = chrc.value_handle;
          mcs->next_track_obj_id_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kParentGroupObjIdUuid) {
          mcs->parent_group_obj_id_handle = chrc.value_handle;
          mcs->parent_group_obj_id_ccc_handle = get_ccc_handle(chrc);
        } else if (chrc.uuid == kCurrentGroupObjIdUuid) {
          mcs->current_group_obj_id_handle = chrc.value_handle;
          mcs->current_group_obj_id_ccc_handle = get_ccc_handle(chrc);
        }
      }
    }

    for (const auto& service : device->services) {
      if (service.media_player_name_handle == kInvalidGattHandle ||
          service.track_changed_handle == kInvalidGattHandle ||
          service.track_title_handle == kInvalidGattHandle ||
          service.track_duration_handle == kInvalidGattHandle ||
          service.track_position_handle == kInvalidGattHandle ||
          service.media_state_handle == kInvalidGattHandle ||
          service.content_control_id_handle == kInvalidGattHandle ||
          (service.media_control_point_handle != kInvalidGattHandle &&
           service.opcodes_supported_handle == kInvalidGattHandle)) {
        log::error("Mandatory MCS characteristics not found on {} for service {}", device->addr,
                   service.id);
        BTA_GATTC_Close(device->conn_id);
        return;
      }
    }

    callbacks_->OnDiscovered(device->addr);

    if (com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer()) {
      device->service_found = true;

      /* Initial state would be read after encryption complete */
      if (get_security_client_interface().BTM_IsEncrypted(device->addr, BT_TRANSPORT_LE)) {
        RegisterForNotifications(device);
        ReadInitialState(device);
      }
    } else {
      RegisterForNotifications(device);
      ReadInitialState(device);
    }
  }

private:
  void ConfigureNotifications(const std::shared_ptr<McpDevice>& device, uint16_t handle,
                              uint16_t ccc_handle, uint16_t cccd_value, bool subscribe) {
    if (handle == kInvalidGattHandle) {
      return;
    }
    if (subscribe) {
      tGATT_STATUS status = BTA_GATTC_RegisterForNotifications(app_id_, device->addr, handle);
      if (status != GATT_SUCCESS) {
        log::error("{}, Failed to register for notifications on handle 0x{:04x}, status={}",
                   device->addr, handle, gatt_status_text(status));
        return;
      }
    } else {
      BTA_GATTC_DeregisterForNotifications(app_id_, device->addr, handle);
    }

    if (com_android_bluetooth_flags_leaudio_peripheral_mcp_ccd_configuration() &&
        ccc_handle != kInvalidGattHandle) {
      std::vector<uint8_t> value(2);
      uint8_t* ptr = value.data();
      UINT16_TO_STREAM(ptr, cccd_value);
      BtaGattQueue::WriteDescriptor(device->conn_id, ccc_handle, std::move(value), GATT_WRITE,
                                    OnGattWriteCccdStatic, nullptr);
    }
  }

  void StartOpportunisticConnect(const RawAddress& address) {
    if (!com_android_bluetooth_flags_leaudio_peripheral_mcp_link_abstraction_layer()) {
      return;
    }
    log::info("{}", address);
    BTA_GATTC_Open(app_id_, address, BTM_BLE_OPPORTUNISTIC);
  }

  void ParseMcpNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                            uint16_t handle, uint16_t len, const uint8_t* value) {
    if (handle == service.media_control_point_handle) {
      if (len >= kMcpNotificationLen) {
        uint8_t opcode = value[kMcpNotificationOpcodeIndex];
        MediaControlResultCode result =
                static_cast<MediaControlResultCode>(value[kMcpNotificationResultIndex]);
        callbacks_->OnMediaControlResult(device->addr, service.id, opcode, result);
      }
    }
  }

  void ParseMediaPlayerNameNotification(const std::shared_ptr<McpDevice>& device,
                                        const Mcs& service, const uint8_t* value, uint16_t len) {
    std::string name = (len > 0 && value != nullptr)
                               ? std::string(reinterpret_cast<const char*>(value), len)
                               : "";
    callbacks_->OnMediaPlayerNameChanged(device->addr, service.id, name);
    if (service.otp_client && service.otp_client->AreFeaturesLoaded() &&
        service.media_player_icon_obj_id_handle != kInvalidGattHandle) {
      BtaGattQueue::ReadCharacteristic(device->conn_id, service.media_player_icon_obj_id_handle,
                                       OnGattReadStatic, nullptr);
    }
  }

  void ParseTrackChangedNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service) {
    callbacks_->OnTrackChanged(device->addr, service.id);
  }

  void ParseTrackTitleNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                   const uint8_t* value, uint16_t len) {
    std::string title = (len > 0 && value != nullptr)
                                ? std::string(reinterpret_cast<const char*>(value), len)
                                : "";
    callbacks_->OnTrackTitleChanged(device->addr, service.id, title);
  }

  void ParseTrackDurationNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                      const uint8_t* value, uint16_t len) {
    if (len != kTrackDurationLen) {
      log::error("Invalid Track Duration notification from device: {}, len: {}", device->addr, len);
      return;
    }
    int32_t duration;
    const uint8_t* p = value;
    STREAM_TO_UINT32(duration, p);
    callbacks_->OnTrackDurationChanged(device->addr, service.id, duration);
  }

  void ParseTrackPositionNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                      const uint8_t* value, uint16_t len) {
    if (len != kTrackPositionLen) {
      log::error("Invalid Track Position notification from device: {}, len: {}", device->addr, len);
      return;
    }
    int32_t position;
    const uint8_t* p = value;
    STREAM_TO_UINT32(position, p);
    callbacks_->OnTrackPositionChanged(device->addr, service.id, position);
  }

  void ParseMediaStateNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                   const uint8_t* value, uint16_t len) {
    if (len != kMediaStateLen) {
      log::error("Invalid Media State notification from device: {}, len: {}", device->addr, len);
      return;
    }
    callbacks_->OnMediaStateChanged(device->addr, service.id,
                                    static_cast<MediaState>(value[kMediaStateIndex]));
  }

  void ParsePlaybackSpeedNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                      const uint8_t* value, uint16_t len) {
    if (len != kPlaybackSpeedLen) {
      log::error("Invalid Playback Speed notification from device: {}, len: {}", device->addr, len);
      return;
    }
    callbacks_->OnPlaybackSpeedChanged(device->addr, service.id,
                                       static_cast<int8_t>(value[kPlaybackSpeedIndex]));
  }

  void ParsePlayingOrderNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                     const uint8_t* value, uint16_t len) {
    if (len != kPlayingOrderLen) {
      log::error("Invalid Playing Order notification from device: {}, len: {}", device->addr, len);
      return;
    }
    callbacks_->OnPlayingOrderChanged(device->addr, service.id,
                                      static_cast<PlayingOrder>(value[kPlayingOrderIndex]));
  }

  void ParsePlayingOrdersSupported(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                   const uint8_t* value, uint16_t len) {
    if (len != kPlayingOrdersSupportedLen) {
      log::error("Invalid Playing Orders Supported notification from device: {}, len: {}",
                 device->addr, len);
      return;
    }
    uint16_t playing_orders;
    const uint8_t* p = value;
    STREAM_TO_UINT16(playing_orders, p);
    callbacks_->OnPlayingOrdersSupportedChanged(device->addr, service.id, playing_orders);
  }

  void ParseSeekingSpeedNotification(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                                     const uint8_t* value, uint16_t len) {
    if (len != kSeekingSpeedLen) {
      log::error("Invalid Seeking Speed notification from device: {}, len: {}", device->addr, len);
      return;
    }
    callbacks_->OnSeekingSpeedChanged(device->addr, service.id,
                                      static_cast<int8_t>(value[kSeekingSpeedIndex]));
  }

  void ParseOpcodesSupported(const std::shared_ptr<McpDevice>& device, const Mcs& service,
                             const uint8_t* value, uint16_t len) {
    if (len != kOpcodesSupportedLen) {
      log::error("Invalid Opcodes Supported notification from device: {}, len: {}", device->addr,
                 len);
      return;
    }
    uint32_t opcodes;
    const uint8_t* p = value;
    STREAM_TO_UINT32(opcodes, p);
    callbacks_->OnOpcodesSupportedChanged(device->addr, service.id, opcodes);
  }

  bool ParseObjectId(const std::shared_ptr<McpDevice>& device, const char* char_name,
                     const uint8_t* value, uint16_t len, uint64_t& object_id) {
    if (len < kObjectIdLen) {
      log::error("Invalid {} Object ID notification from device: {}, len: {}", char_name,
                 device->addr, len);
      return false;
    }
    const uint8_t* p = value;
    STREAM_TO_UINT48(object_id, p);
    log::debug("Read {} Object ID: 0x{:012x}", char_name, object_id);
    return true;
  }

  void ParseMediaPlayerIconObjId(const std::shared_ptr<McpDevice>& device, Mcs& service,
                                 const uint8_t* value, uint16_t len) {
    uint64_t object_id = 0;
    if (ParseObjectId(device, "MediaPlayerIcon", value, len, object_id)) {
      callbacks_->OnMediaPlayerIconObjectIdChanged(device->addr, service.id, object_id);
    }
  }

  void ParseCurrentTrackSegmentsObjId(const std::shared_ptr<McpDevice>& device, Mcs& service,
                                      const uint8_t* value, uint16_t len) {
    uint64_t object_id = 0;
    if (ParseObjectId(device, "CurrentTrackSegments", value, len, object_id)) {
      callbacks_->OnCurrentTrackSegmentsObjectIdChanged(device->addr, service.id, object_id);
    }
  }

  void ParseCurrentTrackObjId(const std::shared_ptr<McpDevice>& device, Mcs& service,
                              const uint8_t* value, uint16_t len) {
    uint64_t object_id = 0;
    if (ParseObjectId(device, "CurrentTrack", value, len, object_id)) {
      callbacks_->OnCurrentTrackObjectIdChanged(device->addr, service.id, object_id);
    }
  }

  void ParseNextTrackObjId(const std::shared_ptr<McpDevice>& device, Mcs& service,
                           const uint8_t* value, uint16_t len) {
    uint64_t object_id = 0;
    if (ParseObjectId(device, "NextTrack", value, len, object_id)) {
      callbacks_->OnNextTrackObjectIdChanged(device->addr, service.id, object_id);
    }
  }

  void ParseParentGroupObjId(const std::shared_ptr<McpDevice>& device, Mcs& service,
                             const uint8_t* value, uint16_t len) {
    uint64_t object_id = 0;
    if (ParseObjectId(device, "ParentGroup", value, len, object_id)) {
      callbacks_->OnParentGroupObjectIdChanged(device->addr, service.id, object_id);
    }
  }

  void ParseCurrentGroupObjIdNotification(const std::shared_ptr<McpDevice>& device, Mcs& service,
                                          const uint8_t* value, uint16_t len) {
    uint64_t current_group_id = 0;
    if (ParseObjectId(device, "CurrentGroup", value, len, current_group_id)) {
      callbacks_->OnCurrentGroupObjectIdChanged(device->addr, service.id, current_group_id);
    }
  }

public:
  void OnNotification(tCONN_ID conn_id, [[maybe_unused]] const RawAddress& remote_bda,
                      uint16_t handle, uint16_t len, const uint8_t* value, bool is_notify,
                      uint16_t cid, bool maybe_truncated) {
    auto device = FindDevice(conn_id);
    if (!device) {
      return;
    }

    auto service = device->GetServiceByHandle(handle);
    if (!service) {
      return;
    }

    if (service->otp_client && service->otp_client->ContainsHandle(handle)) {
      if (!is_notify) {  // Indication fallback
        BTA_GATTC_SendIndConfirm(conn_id, cid);
      }
      service->otp_client->OnNotification(handle, len, value, is_notify);
      return;
    }

    if (!com_android_bluetooth_flags_leaudio_peripheral_mcp_ccd_configuration()) {
      if (!is_notify) {  // Indication
        BTA_GATTC_SendIndConfirm(conn_id, cid);
        ParseMcpNotification(device, *service, handle, len, value);
        return;
      }
    } else {
      if (!is_notify) {  // Indication fallback
        BTA_GATTC_SendIndConfirm(conn_id, cid);
      }
    }

    if (handle == service->media_player_name_handle || handle == service->track_title_handle) {
      if (maybe_truncated) {
        log::info("Notification for handle 0x{:04x} truncated, initiating ReadCharacteristic",
                  handle);
        BtaGattQueue::ReadCharacteristic(device->conn_id, handle, OnGattReadStatic, nullptr);
        return;
      }
    }

    if (handle == service->media_player_name_handle) {
      ParseMediaPlayerNameNotification(device, *service, value, len);
    } else if (handle == service->track_changed_handle) {
      ParseTrackChangedNotification(device, *service);
    } else if (handle == service->track_title_handle) {
      ParseTrackTitleNotification(device, *service, value, len);
    } else if (handle == service->track_duration_handle) {
      ParseTrackDurationNotification(device, *service, value, len);
    } else if (handle == service->track_position_handle) {
      ParseTrackPositionNotification(device, *service, value, len);
    } else if (handle == service->playback_speed_handle) {
      ParsePlaybackSpeedNotification(device, *service, value, len);
    } else if (handle == service->seeking_speed_handle) {
      ParseSeekingSpeedNotification(device, *service, value, len);
    } else if (handle == service->playing_order_handle) {
      ParsePlayingOrderNotification(device, *service, value, len);
    } else if (handle == service->media_state_handle) {
      ParseMediaStateNotification(device, *service, value, len);
    } else if (handle == service->current_track_obj_id_handle) {
      ParseCurrentTrackObjId(device, *service, value, len);
    } else if (handle == service->next_track_obj_id_handle) {
      ParseNextTrackObjId(device, *service, value, len);
    } else if (handle == service->parent_group_obj_id_handle) {
      ParseParentGroupObjId(device, *service, value, len);
    } else if (handle == service->current_group_obj_id_handle) {
      ParseCurrentGroupObjIdNotification(device, *service, value, len);
    } else if (com_android_bluetooth_flags_leaudio_peripheral_mcp_ccd_configuration() &&
               handle == service->opcodes_supported_handle) {
      ParseOpcodesSupported(device, *service, value, len);
    } else if (com_android_bluetooth_flags_leaudio_peripheral_mcp_ccd_configuration() &&
               handle == service->media_control_point_handle) {
      ParseMcpNotification(device, *service, handle, len, value);
    } else {
      log::warn("Unhandled notification on handle 0x{:04x}", handle);
    }
  }

  void ReadInitialState(std::shared_ptr<McpDevice>& device) {
    std::set<otp::OtpClient*> initialized_otp_clients;
    for (const auto& service : device->services) {
      if (service.media_player_name_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.media_player_name_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.media_state_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.media_state_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.opcodes_supported_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.opcodes_supported_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.track_title_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.track_title_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.track_duration_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.track_duration_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.track_position_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.track_position_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.playing_order_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.playing_order_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.playing_orders_supported_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.playing_orders_supported_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.playback_speed_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.playback_speed_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.seeking_speed_handle != kInvalidGattHandle) {
        BtaGattQueue::ReadCharacteristic(device->conn_id, service.seeking_speed_handle,
                                         OnGattReadStatic, nullptr);
      }
      if (service.otp_client && initialized_otp_clients.insert(service.otp_client.get()).second) {
        service.otp_client->InitializeState();
      }
    }
  }

  void DeregisterNotifications(const std::shared_ptr<McpDevice>& device) {
    std::set<otp::OtpClient*> deregistered_otp_clients;
    for (const auto& service : device->services) {
      ConfigureNotifications(device, service.media_player_name_handle,
                             service.media_player_name_ccc_handle, 0, false);
      ConfigureNotifications(device, service.track_changed_handle, service.track_changed_ccc_handle,
                             0, false);
      ConfigureNotifications(device, service.track_title_handle, service.track_title_ccc_handle, 0,
                             false);
      ConfigureNotifications(device, service.track_duration_handle,
                             service.track_duration_ccc_handle, 0, false);
      ConfigureNotifications(device, service.track_position_handle,
                             service.track_position_ccc_handle, 0, false);
      ConfigureNotifications(device, service.playback_speed_handle,
                             service.playback_speed_ccc_handle, 0, false);
      ConfigureNotifications(device, service.playing_order_handle, service.playing_order_ccc_handle,
                             0, false);
      ConfigureNotifications(device, service.seeking_speed_handle, service.seeking_speed_ccc_handle,
                             0, false);
      ConfigureNotifications(device, service.media_state_handle, service.media_state_ccc_handle, 0,
                             false);
      ConfigureNotifications(device, service.media_control_point_handle,
                             service.media_control_point_ccc_handle, 0, false);
      ConfigureNotifications(device, service.opcodes_supported_handle,
                             service.opcodes_supported_ccc_handle, 0, false);
      ConfigureNotifications(device, service.current_track_obj_id_handle,
                             service.current_track_obj_id_ccc_handle, 0, false);
      ConfigureNotifications(device, service.next_track_obj_id_handle,
                             service.next_track_obj_id_ccc_handle, 0, false);
      ConfigureNotifications(device, service.parent_group_obj_id_handle,
                             service.parent_group_obj_id_ccc_handle, 0, false);
      ConfigureNotifications(device, service.current_group_obj_id_handle,
                             service.current_group_obj_id_ccc_handle, 0, false);
      if (service.otp_client && deregistered_otp_clients.insert(service.otp_client.get()).second) {
        service.otp_client->DeregisterNotifications(app_id_);
      }
    }
  }

  void DoDisconnectCleanup(const std::shared_ptr<McpDevice>& device) {
    log::debug("{}", device->addr);

    DeregisterNotifications(device);

    if (device->IsConnected()) {
      BtaGattQueue::Clean(device->conn_id);
    }
    device->conn_id = GATT_INVALID_CONN_ID;
  }

  void RegisterForNotifications(const std::shared_ptr<McpDevice>& device) {
    std::set<otp::OtpClient*> registered_otp_clients;
    for (const auto& service : device->services) {
      ConfigureNotifications(device, service.media_player_name_handle,
                             service.media_player_name_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.track_changed_handle, service.track_changed_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.track_title_handle, service.track_title_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.track_duration_handle,
                             service.track_duration_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.track_position_handle,
                             service.track_position_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.playback_speed_handle,
                             service.playback_speed_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.playing_order_handle, service.playing_order_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.seeking_speed_handle, service.seeking_speed_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.media_state_handle, service.media_state_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.media_control_point_handle,
                             service.media_control_point_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.opcodes_supported_handle,
                             service.opcodes_supported_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.current_track_obj_id_handle,
                             service.current_track_obj_id_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.next_track_obj_id_handle,
                             service.next_track_obj_id_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.parent_group_obj_id_handle,
                             service.parent_group_obj_id_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      ConfigureNotifications(device, service.current_group_obj_id_handle,
                             service.current_group_obj_id_ccc_handle,
                             GATT_CHAR_CLIENT_CONFIG_NOTIFICATION, true);
      if (service.otp_client && registered_otp_clients.insert(service.otp_client.get()).second) {
        service.otp_client->RegisterNotifications(app_id_);
      }
    }
  }

  void WriteMediaControlPoint(const RawAddress& address, int service_id, uint8_t opcode) {
    WriteMediaControlPoint(address, service_id, opcode, {});
  }

  void WriteMediaControlPoint(const RawAddress& address, int service_id, uint8_t opcode,
                              const std::vector<uint8_t>& params) {
    auto device = FindDevice(address);
    if (!device || !device->IsConnected()) {
      log::error("Device not ready for MCP command: {}", address);
      return;
    }
    auto service = device->GetService(service_id);
    if (!service || service->media_control_point_handle == kInvalidGattHandle) {
      log::error("Service not ready for MCP command: {}", address);
      return;
    }
    std::vector<uint8_t> value_to_write;
    value_to_write.push_back(opcode);
    value_to_write.insert(value_to_write.end(), params.begin(), params.end());
    BtaGattQueue::WriteCharacteristic(device->conn_id, service->media_control_point_handle,
                                      value_to_write, GATT_WRITE_NO_RSP, nullptr, nullptr);
  }

  std::shared_ptr<McpDevice> FindDevice(const RawAddress& address) {
    auto it = std::find_if(devices_.begin(), devices_.end(), McpDevice::MatchAddress(address));
    return (it == devices_.end()) ? nullptr : *it;
  }

  std::shared_ptr<McpDevice> FindDevice(uint16_t conn_id) {
    auto it = std::find_if(devices_.begin(), devices_.end(), McpDevice::MatchConnId(conn_id));
    return (it == devices_.end()) ? nullptr : *it;
  }

private:
  McpClientCallbacks* callbacks_;
  AppId app_id_ = 0;
  std::list<std::shared_ptr<McpDevice>> devices_;
};

const tBTA_GATTC_CBACK mcp_callbacks = {
        .p_open_cb =
                [](tCONN_ID conn_id, tGATT_STATUS status, AppId app_id,
                   const RawAddress& remote_bda, tBT_TRANSPORT transport) {
                  if (instance) {
                    instance->OnGattConnected(conn_id, status, app_id, remote_bda, transport);
                  }
                },
        .p_close_cb =
                [](tCONN_ID conn_id, tGATT_STATUS status, AppId app_id,
                   const RawAddress& remote_bda, tBT_TRANSPORT /*transport*/,
                   tGATT_DISCONN_REASON reason) {
                  if (instance) {
                    instance->OnGattDisconnected(conn_id, status, app_id, remote_bda, reason);
                  }
                },
        .p_search_cmpl_cb =
                [](tCONN_ID conn_id, tGATT_STATUS status) {
                  if (instance) {
                    instance->OnSearchComplete(conn_id, status);
                  }
                },
        .p_srvc_disc_done_cb =
                [](const RawAddress& remote_bda) {
                  if (instance) {
                    instance->OnServiceDiscoveryDoneEvent(remote_bda);
                  }
                },
        .p_notif_cb =
                [](tCONN_ID conn_id, const RawAddress& remote_bda, uint16_t handle, uint16_t len,
                   const uint8_t* value, bool is_notify, uint16_t cid, bool maybe_truncated) {
                  if (instance) {
                    instance->OnNotification(conn_id, remote_bda, handle, len, value, is_notify,
                                             cid, maybe_truncated);
                  }
                },
        .p_srvc_chg_cb =
                [](const RawAddress& remote_bda, tCONN_ID /*conn_id*/) {
                  if (instance) {
                    instance->OnServiceChangeEvent(remote_bda);
                  }
                },
        .p_enc_cmpl_cb =
                [](AppId /*app_id*/, const RawAddress& remote_bda) {
                  if (instance) {
                    instance->OnEncryptionComplete(remote_bda,
                                                   get_security_client_interface().BTM_IsEncrypted(
                                                           remote_bda, BT_TRANSPORT_LE));
                  }
                },
};

std::shared_ptr<McpClientImpl> instance = nullptr;

}  // namespace

// --- McpClient static methods ---
void McpClient::Initialize(McpClientCallbacks* callbacks) {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  if (instance) {
    log::error("Already initialized");
    return;
  }
  instance = std::make_shared<McpClientImpl>(callbacks);
}

void McpClient::Cleanup() {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  if (!instance) {
    return;
  }
  instance->Cleanup();
  instance = nullptr;
}

McpClient* McpClient::Get() { return instance.get(); }

void McpClient::AddFromStorage(const RawAddress& address) {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  if (instance) {
    instance->AddFromStorage(address);
  }
}

void McpClient::DebugDump(int fd) {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  if (instance) {
    instance->DebugDump(fd);
  }
}
