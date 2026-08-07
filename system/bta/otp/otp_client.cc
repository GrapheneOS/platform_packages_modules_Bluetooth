/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include "otp/otp_client.h"

#include <bluetooth/types/string_helpers.h>

#include <algorithm>
#include <compare>
#include <iomanip>
#include <map>
#include <utility>

#include "bta_gatt_queue.h"
#include "otp/otp_l2cap_channel.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_sec_api_types.h"
#include "stack/include/gap_api.h"

namespace bluetooth {
namespace otp {

namespace {
struct ClientKey {
  tCONN_ID conn_id;
  uint16_t start_handle;

  auto operator<=>(const ClientKey&) const = default;
};

std::map<ClientKey, bluetooth::otp::OtpClient*> active_clients;
}  // namespace

OtpClient::OtpClient(const RawAddress& addr, uint16_t conn_id, const gatt::Service& service,
                     std::weak_ptr<OtpClientCallbacks> callbacks)
    : addr_(addr),
      conn_id_(conn_id),
      start_handle_(service.handle),
      end_handle_(service.end_handle),
      callbacks_(std::move(callbacks)) {
  auto get_ccc_handle = [](const gatt::Characteristic& chrc) -> uint16_t {
    for (const auto& desc : chrc.descriptors) {
      if (desc.uuid == kClientCharConfigUuid) {
        return desc.handle;
      }
    }
    return kInvalidGattHandle;
  };

  for (const auto& chrc : service.characteristics) {
    if (chrc.uuid == kOtsFeatureUuid) {
      features_handle_ = chrc.value_handle;
    } else if (chrc.uuid == kObjectNameUuid) {
      object_name_handle_ = chrc.value_handle;
    } else if (chrc.uuid == kObjectTypeUuid) {
      object_type_handle_ = chrc.value_handle;
    } else if (chrc.uuid == kObjectSizeUuid) {
      object_size_handle_ = chrc.value_handle;
    } else if (chrc.uuid == kObjectIdUuid) {
      object_id_handle_ = chrc.value_handle;
    } else if (chrc.uuid == kObjectPropertiesUuid) {
      object_properties_handle_ = chrc.value_handle;
    } else if (chrc.uuid == kObjectActionControlPointUuid) {
      oacp_handle_ = chrc.value_handle;
      oacp_ccc_handle_ = get_ccc_handle(chrc);
    } else if (chrc.uuid == kObjectListControlPointUuid) {
      olcp_handle_ = chrc.value_handle;
      olcp_ccc_handle_ = get_ccc_handle(chrc);
    } else if (chrc.uuid == kObjectListFilterUuid) {
      filter_handles_.push_back(chrc.value_handle);
    } else if (chrc.uuid == kObjectChangedUuid) {
      object_changed_handle_ = chrc.value_handle;
      object_changed_ccc_handle_ = get_ccc_handle(chrc);
    }
  }
  active_clients[{conn_id_, start_handle_}] = this;

  l2cap_channel_ = SharedL2capChannel::GetOrCreate(addr_);
  log::info("{}, OtpClient initialized: start_handle=0x{:04x}, end_handle=0x{:04x}", addr_,
            start_handle_, end_handle_);
}

OtpClient::~OtpClient() {
  active_clients.erase({conn_id_, start_handle_});
  if (active_procedure_ == ActiveProcedure::OACP_READ) {
    log::warn("{}, Force closing L2CAP channel because read was in flight during destruction",
              addr_);
    CloseL2cap();
  }
  if (l2cap_channel_) {
    l2cap_channel_->DeregisterClient(this);
  }
}

static void OnGattReadStatic(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle, uint16_t len,
                             uint8_t* value, void* /*data*/) {
  const gatt::Service* service = BTA_GATTC_GetOwningService(conn_id, handle);
  if (!service) {
    log::error("No owning service found for handle 0x{:04x}", handle);
    return;
  }
  auto it = active_clients.find({conn_id, service->handle});
  if (it != active_clients.end()) {
    it->second->OnCharacteristicRead(status, handle, len, value);
  } else {
    log::warn("OtpClient instance for conn_id={}, start_handle=0x{:04x} was destroyed.", conn_id,
              service->handle);
  }
}

static void OnGattWriteStatic(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle, uint16_t len,
                              const uint8_t* value, void* /*data*/) {
  if (status == GATT_SUCCESS) {
    return;
  }
  const gatt::Service* service = BTA_GATTC_GetOwningService(conn_id, handle);
  if (!service) {
    log::error("No owning service found for write failure handle 0x{:04x}", handle);
    return;
  }
  auto it = active_clients.find({conn_id, service->handle});
  if (it != active_clients.end()) {
    uint8_t opcode = 0;
    if (len > 0 && value != nullptr) {
      opcode = value[0];
    }
    it->second->OnControlPointWriteFailed(status, handle, opcode);
  } else {
    log::warn("OtpClient instance for conn_id={}, start_handle=0x{:04x} was destroyed.", conn_id,
              service->handle);
  }
}

static void OnGattWriteCccdStatic(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                                  uint16_t /*len*/, const uint8_t* /*value*/, void* /*data*/) {
  if (status != GATT_SUCCESS) {
    log::error("CCCD descriptor write failed: conn_id={}, handle=0x{:04x}, status={}", conn_id,
               handle, gatt_status_text(status));
  }
}

bool OtpClient::ContainsHandle(uint16_t handle) const {
  return handle >= start_handle_ && handle <= end_handle_;
}

void OtpClient::OnCharacteristicRead(tGATT_STATUS status, uint16_t handle, uint16_t len,
                                     uint8_t* value) {
  if (handle == features_handle_) {
    if (active_procedure_ != ActiveProcedure::GETTING_FEATURES) {
      log::warn("{}, Ignored features read callback because active procedure is {}", addr_,
                ProcedureToString(active_procedure_));
      return;
    }
  } else if (ContainsHandle(handle)) {
    if (active_procedure_ != ActiveProcedure::OLCP_SELECTION &&
        active_procedure_ != ActiveProcedure::OLCP_DISCOVERY) {
      log::warn(
              "{}, Ignored metadata read callback for handle 0x{:04x} because active procedure is "
              "{}",
              addr_, handle, ProcedureToString(active_procedure_));
      return;
    }
  } else {
    log::warn("{}, Ignored read callback for unknown handle 0x{:04x}", addr_, handle);
    return;
  }

  if (status != GATT_SUCCESS) {
    log::error("{}, Read failed: handle 0x{:04x}, status {}", addr_, handle,
               gatt_status_text(status));
    if (handle == features_handle_) {
      active_procedure_ = ActiveProcedure::NONE;
      if (auto cb = callbacks_.lock()) {
        cb->OnFeaturesRead(addr_, start_handle_, status, 0, 0);
      }
    } else if (ContainsHandle(handle)) {
      NotifyObjectSelected(OtsStatus::METADATA_READ_FAILED);
    }
    return;
  }

  if (handle == features_handle_) {
    active_procedure_ = ActiveProcedure::NONE;
    tGATT_STATUS parse_status = ParseFeatures(len, value);
    if (auto cb = callbacks_.lock()) {
      cb->OnFeaturesRead(addr_, start_handle_, parse_status, oacp_features_, olcp_features_);
    }
    return;
  }

  tGATT_STATUS parse_status = ParseMetadataCharacteristic(handle, len, value);
  if (parse_status != GATT_SUCCESS) {
    NotifyObjectSelected(OtsStatus::METADATA_READ_FAILED);
    return;
  }
  TriggerNextMetadataRead(handle);
}

tGATT_STATUS OtpClient::ParseFeatures(uint16_t len, const uint8_t* value) {
  if (len < kOtsFeaturesLen) {
    log::error("{}, Invalid OTS Features length {}", addr_, len);
    return GATT_INVALID_PDU;
  }
  const uint8_t* p = value;
  STREAM_TO_UINT32(oacp_features_, p);
  STREAM_TO_UINT32(olcp_features_, p);
  features_loaded_ = true;
  log::debug("{}, Parsed OTS Features: OACP=0x{:08x}, OLCP=0x{:08x}", addr_, oacp_features_,
             olcp_features_);
  return GATT_SUCCESS;
}

tGATT_STATUS OtpClient::ParseMetadataCharacteristic(uint16_t handle, uint16_t len,
                                                    const uint8_t* value) {
  const uint8_t* p = value;
  if (handle == object_name_handle_) {
    if (len > 0 && value != nullptr) {
      metadata_.name = std::string(reinterpret_cast<const char*>(value), len);
    } else {
      metadata_.name.clear();
    }
    log::debug("{}, Parsed Object Name: '{}'", addr_, metadata_.name);
    return GATT_SUCCESS;
  }

  if (handle == object_type_handle_) {
    if (len == kUuid16Len) {
      uint16_t uuid16;
      STREAM_TO_UINT16(uuid16, p);
      metadata_.type = bluetooth::Uuid::From16Bit(uuid16);
    } else if (len == kUuid128Len) {
      metadata_.type = bluetooth::Uuid::From128BitLE(value);
    } else {
      log::error("{}, Invalid Object Type UUID length {}", addr_, len);
      return GATT_INVALID_PDU;
    }
    log::debug("{}, Parsed Object Type: {}", addr_, metadata_.type.ToString());
    return GATT_SUCCESS;
  }

  if (handle == object_size_handle_) {
    if (len < kObjectSizeLen) {
      log::error("{}, Invalid Object Size length {}", addr_, len);
      return GATT_INVALID_PDU;
    }
    STREAM_TO_UINT32(metadata_.current_size, p);
    STREAM_TO_UINT32(metadata_.allocated_size, p);
    log::debug("{}, Parsed Object Size: current={}, allocated={}", addr_, metadata_.current_size,
               metadata_.allocated_size);
    return GATT_SUCCESS;
  }

  if (handle == object_id_handle_) {
    if (len < kObjectIdLen) {
      log::error("{}, Invalid Object ID length {}", addr_, len);
      return GATT_INVALID_PDU;
    }
    STREAM_TO_UINT48(object_id_, p);
    metadata_.object_id = object_id_;
    log::debug("{}, Parsed Object ID: 0x{:012x}", addr_, metadata_.object_id);
    return GATT_SUCCESS;
  }

  if (handle == object_properties_handle_) {
    if (len < kObjectPropertiesLen) {
      log::error("{}, Invalid Object Properties length {}", addr_, len);
      return GATT_INVALID_PDU;
    }
    STREAM_TO_UINT32(metadata_.properties, p);
    log::debug("{}, Parsed Object Properties: 0x{:08x}", addr_, metadata_.properties);
    return GATT_SUCCESS;
  }

  return GATT_READ_NOT_PERMIT;
}

void OtpClient::TriggerNextMetadataRead(uint16_t current_handle) {
  if (current_handle == object_name_handle_) {
    ReadCharacteristic(object_type_handle_);
  } else if (current_handle == object_type_handle_) {
    ReadCharacteristic(object_size_handle_);
  } else if (current_handle == object_size_handle_) {
    ReadCharacteristic(object_id_handle_);
  } else if (current_handle == object_id_handle_) {
    ReadCharacteristic(object_properties_handle_);
  } else if (current_handle == object_properties_handle_) {
    NotifyObjectSelected(OtsStatus::SUCCESS);
  }
}

void OtpClient::OnNotification(uint16_t handle, uint16_t len, const uint8_t* value,
                               [[maybe_unused]] bool is_notify) {
  if (handle == oacp_handle_) {
    OnOacpIndication(len, value);
  } else if (handle == olcp_handle_) {
    OnOlcpIndication(len, value);
  } else if (handle == object_changed_handle_) {
    OnObjectChangedIndication(len, value);
  }
}

void OtpClient::OnOacpIndication(uint16_t len, const uint8_t* value) {
  if (active_procedure_ != ActiveProcedure::OACP_READ &&
      active_procedure_ != ActiveProcedure::OACP_ABORT) {
    log::warn("{}, Ignored OACP indication because active procedure is {}", addr_,
              ProcedureToString(active_procedure_));
    return;
  }
  if (len < kOacpIndicationMinLen) {
    log::error("{}, Invalid OACP Indication length {}", addr_, len);
    return;
  }
  const uint8_t* p = value;
  uint8_t op_code;
  uint8_t req_op_code;
  uint8_t result_code_raw;
  STREAM_TO_UINT8(op_code, p);
  STREAM_TO_UINT8(req_op_code, p);
  STREAM_TO_UINT8(result_code_raw, p);

  if (op_code != kOacpOpcodeResponseCode) {
    log::error("{}, Invalid OACP Indication opcode 0x{:02x}", addr_, op_code);
    return;
  }

  log::debug("{}, Received OACP Indication: Req Opcode=0x{:02x}, Result Code=0x{:02x}", addr_,
             req_op_code, result_code_raw);
  if (req_op_code == kOacpOpcodeRead) {
    if (active_procedure_ != ActiveProcedure::OACP_READ) {
      log::warn("{}, Received OACP Read Indication while not reading, ignoring", addr_);
      return;
    }
    if (result_code_raw != static_cast<uint8_t>(OacpResultCode::SUCCESS)) {
      active_procedure_ = ActiveProcedure::NONE;
      ScheduleL2capInactivityClose();
      if (auto cb = callbacks_.lock()) {
        cb->OnObjectRead(addr_, OtsStatus::READ_FAILED, metadata_, {});
      }
    }
  } else if (req_op_code == kOacpOpcodeAbort) {
    if (active_procedure_ != ActiveProcedure::OACP_ABORT) {
      log::warn("{}, Received OACP Abort Indication while not aborting, ignoring", addr_);
      return;
    }
    active_procedure_ = ActiveProcedure::NONE;
    CloseL2cap();
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectAborted(addr_, result_code_raw == static_cast<uint8_t>(OacpResultCode::SUCCESS)
                                         ? OtsStatus::SUCCESS
                                         : OtsStatus::ABORT_FAILED);
    }
  }
}

void OtpClient::OnOlcpIndication(uint16_t len, const uint8_t* value) {
  if (active_procedure_ != ActiveProcedure::OLCP_SELECTION &&
      active_procedure_ != ActiveProcedure::OLCP_DISCOVERY) {
    log::warn("{}, Ignored OLCP indication because active procedure is {}", addr_,
              ProcedureToString(active_procedure_));
    return;
  }
  if (len < kOlcpIndicationMinLen) {
    log::error("{}, Invalid OLCP Indication length {}", addr_, len);
    NotifyObjectSelected(OtsStatus::SELECTION_FAILED);
    return;
  }
  const uint8_t* p = value;
  uint8_t op_code;
  uint8_t req_op_code;
  uint8_t result_code_raw;
  STREAM_TO_UINT8(op_code, p);
  STREAM_TO_UINT8(req_op_code, p);
  STREAM_TO_UINT8(result_code_raw, p);

  if (op_code != kOlcpOpcodeResponseCode) {
    log::error("{}, Invalid OLCP Indication opcode 0x{:02x}", addr_, op_code);
    NotifyObjectSelected(OtsStatus::SELECTION_FAILED);
    return;
  }

  OlcpResultCode result_code = static_cast<OlcpResultCode>(result_code_raw);
  log::debug("{}, Received OLCP Indication: Req Opcode=0x{:02x}, Result Code=0x{:02x}", addr_,
             req_op_code, result_code_raw);
  if (req_op_code == kOlcpOpcodeGoto || req_op_code == kOlcpOpcodeFirst ||
      req_op_code == kOlcpOpcodeLast || req_op_code == kOlcpOpcodeNext ||
      req_op_code == kOlcpOpcodePrevious) {
    if (result_code == OlcpResultCode::SUCCESS) {
      ReadCharacteristic(object_name_handle_);
    } else {
      if (active_procedure_ == ActiveProcedure::OLCP_DISCOVERY &&
          (result_code == OlcpResultCode::OUT_OF_BOUNDS ||
           result_code == OlcpResultCode::NO_OBJECT)) {
        NotifyObjectSelected(OtsStatus::DISCOVERY_COMPLETE);
      } else {
        NotifyObjectSelected(OtsStatus::SELECTION_FAILED);
      }
    }
  }
}

void OtpClient::OnObjectChangedIndication(uint16_t len, const uint8_t* value) {
  if (len < kObjectChangedNotificationLen) {
    log::error("{}, Invalid Object Changed Indication length {}", addr_, len);
    return;
  }
  const uint8_t* p = value;
  uint8_t flags;
  uint64_t obj_id;
  STREAM_TO_UINT8(flags, p);
  STREAM_TO_UINT48(obj_id, p);

  bool source_client = (flags & kObjectChangedFlagSourceClient) != 0;
  bool contents_changed = (flags & kObjectChangedFlagContentsChanged) != 0;
  bool metadata_changed = (flags & kObjectChangedFlagMetadataChanged) != 0;
  bool object_created = (flags & kObjectChangedFlagObjectCreated) != 0;
  bool object_deleted = (flags & kObjectChangedFlagObjectDeleted) != 0;

  log::debug(
          "{}, Received Object Changed Indication: Object ID=0x{:012x}, Source={}, "
          "Contents={}, Metadata={}, Created={}, Deleted={}",
          addr_, obj_id, source_client ? "Client" : "Server", contents_changed, metadata_changed,
          object_created, object_deleted);
}

void OtpClient::InitializeState() {
  features_loaded_ = false;
  active_procedure_ = ActiveProcedure::GETTING_FEATURES;
  metadata_ = {};
  if (features_handle_ == kInvalidGattHandle) {
    log::error("{}, OTS Features characteristic is missing!", addr_);
    active_procedure_ = ActiveProcedure::NONE;
    if (auto cb = callbacks_.lock()) {
      cb->OnFeaturesRead(addr_, start_handle_, GATT_ERROR, 0, 0);
    }
    return;
  }
  BtaGattQueue::ReadCharacteristic(conn_id_, features_handle_, OnGattReadStatic, nullptr);
}

void OtpClient::ReadCharacteristic(uint16_t handle) {
  if (handle == kInvalidGattHandle) {
    log::error("{}, OTS characteristic handle is missing!", addr_);
    NotifyObjectSelected(OtsStatus::METADATA_READ_FAILED);
    return;
  }
  BtaGattQueue::ReadCharacteristic(conn_id_, handle, OnGattReadStatic, nullptr);
}

void OtpClient::NotifyObjectSelected(OtsStatus status) {
  if (active_procedure_ == ActiveProcedure::NONE) {
    return;
  }
  if (status == OtsStatus::BUSY) {
    log::warn("{}, Procedure already in flight ({}). Rejecting concurrent selection request.",
              addr_, ProcedureToString(active_procedure_));
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectSelected(addr_, status, {});
    }
    return;
  }

  if (active_procedure_ == ActiveProcedure::OLCP_DISCOVERY) {
    if (status == OtsStatus::SUCCESS) {
      if (auto cb = callbacks_.lock()) {
        cb->OnObjectDiscovered(addr_, OtsStatus::SUCCESS, metadata_);
      }
      if (active_procedure_ == ActiveProcedure::OLCP_DISCOVERY) {
        WriteOlcp({kOlcpOpcodeNext});
      }
    } else {
      active_procedure_ = ActiveProcedure::NONE;
      metadata_ = {};
      if (auto cb = callbacks_.lock()) {
        cb->OnObjectDiscovered(addr_, status, {});
      }
    }
    return;
  }

  active_procedure_ = ActiveProcedure::NONE;
  if (status != OtsStatus::SUCCESS) {
    metadata_ = {};
  }
  if (auto cb = callbacks_.lock()) {
    cb->OnObjectSelected(addr_, status, metadata_);
  }
}

void OtpClient::OnControlPointWriteFailed(tGATT_STATUS status, uint16_t handle, uint8_t opcode) {
  log::error("{}, Write failed for handle 0x{:04x}, status {}", addr_, handle,
             gatt_status_text(status));
  if (handle == oacp_handle_) {
    if (active_procedure_ == ActiveProcedure::OACP_READ ||
        active_procedure_ == ActiveProcedure::OACP_ABORT) {
      active_procedure_ = ActiveProcedure::NONE;
      if (opcode == kOacpOpcodeRead) {
        ScheduleL2capInactivityClose();
        if (auto cb = callbacks_.lock()) {
          cb->OnObjectRead(addr_, OtsStatus::READ_FAILED, metadata_, {});
        }
      } else if (opcode == kOacpOpcodeAbort) {
        CloseL2cap();
        if (auto cb = callbacks_.lock()) {
          cb->OnObjectAborted(addr_, OtsStatus::ABORT_FAILED);
        }
      }
    }
  } else if (handle == olcp_handle_) {
    if (active_procedure_ == ActiveProcedure::OLCP_SELECTION ||
        active_procedure_ == ActiveProcedure::OLCP_DISCOVERY) {
      NotifyObjectSelected(OtsStatus::SELECTION_FAILED);
    }
  }
}

bool OtpClient::StartOlcpProcedure(const std::vector<uint8_t>& command) {
  if (active_procedure_ != ActiveProcedure::NONE) {
    NotifyObjectSelected(OtsStatus::BUSY);
    return false;
  }
  active_procedure_ = ActiveProcedure::OLCP_SELECTION;
  if (olcp_handle_ == kInvalidGattHandle) {
    log::error("{}, OLCP/Navigation not supported", addr_);
    NotifyObjectSelected(OtsStatus::UNSUPPORTED_FEATURES);
    return false;
  }
  WriteOlcp(command);
  return true;
}

void OtpClient::SelectFirstObject() { StartOlcpProcedure({kOlcpOpcodeFirst}); }

void OtpClient::SelectLastObject() { StartOlcpProcedure({kOlcpOpcodeLast}); }

void OtpClient::SelectNextObject() { StartOlcpProcedure({kOlcpOpcodeNext}); }

void OtpClient::SelectPreviousObject() { StartOlcpProcedure({kOlcpOpcodePrevious}); }

void OtpClient::SelectObjectById(uint64_t object_id) {
  if (active_procedure_ != ActiveProcedure::NONE) {
    NotifyObjectSelected(OtsStatus::BUSY);
    return;
  }
  active_procedure_ = ActiveProcedure::OLCP_SELECTION;
  if (olcp_handle_ == kInvalidGattHandle) {
    log::error("{}, OLCP/Navigation not supported", addr_);
    NotifyObjectSelected(OtsStatus::UNSUPPORTED_FEATURES);
    return;
  }
  if (features_loaded_ && !(olcp_features_ & kOlcpFeatureGotoSupport)) {
    log::error("{}, Remote OTS does not support Goto navigation", addr_);
    NotifyObjectSelected(OtsStatus::UNSUPPORTED_FEATURES);
    return;
  }
  std::vector<uint8_t> value(kOlcpGotoLen);
  uint8_t* p = value.data();
  UINT8_TO_STREAM(p, kOlcpOpcodeGoto);
  UINT48_TO_STREAM(p, object_id);
  WriteOlcp(value);
}

void OtpClient::DiscoverAllObjects() {
  if (active_procedure_ != ActiveProcedure::NONE) {
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectDiscovered(addr_, OtsStatus::BUSY, {});
    }
    return;
  }
  active_procedure_ = ActiveProcedure::OLCP_DISCOVERY;
  if (olcp_handle_ == kInvalidGattHandle) {
    log::error("{}, OLCP/Navigation not supported for discovery", addr_);
    NotifyObjectSelected(OtsStatus::UNSUPPORTED_FEATURES);
    return;
  }
  SetNoFilter();
  WriteOlcp({kOlcpOpcodeFirst});
}

void OtpClient::AbortDiscovery() {
  if (active_procedure_ == ActiveProcedure::OLCP_DISCOVERY) {
    NotifyObjectSelected(OtsStatus::DISCOVERY_ABORTED);
  }
}

void OtpClient::ReadObject(uint32_t offset, uint32_t length) {
  if (active_procedure_ != ActiveProcedure::NONE) {
    log::warn("{}, Procedure already in flight ({}). Rejecting concurrent ReadObject request.",
              addr_, ProcedureToString(active_procedure_));
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::BUSY, metadata_, {});
    }
    return;
  }
  if (oacp_handle_ == kInvalidGattHandle) {
    log::error("{}, OACP actions not supported", addr_);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::UNSUPPORTED_FEATURES, metadata_, {});
    }
    return;
  }
  if (features_loaded_ && !(oacp_features_ & kOacpFeatureReadSupport)) {
    log::error("{}, Remote OTS does not support Read actions", addr_);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::UNSUPPORTED_FEATURES, metadata_, {});
    }
    return;
  }
  if (!(metadata_.properties & kObjectPropertyReadSupport)) {
    log::error("{}, Selected object does not support Read operations (properties=0x{:08x})", addr_,
               metadata_.properties);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::UNSUPPORTED_FEATURES, metadata_, {});
    }
    return;
  }
  active_procedure_ = ActiveProcedure::OACP_READ;
  expected_rx_size_ = length;
  read_offset_ = offset;
  rx_buffer_.clear();

  if (!l2cap_channel_->Connect(this)) {
    active_procedure_ = ActiveProcedure::NONE;
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::BUSY, metadata_, {});
    }
    return;
  }
}

void OtpClient::AbortObject() {
  if (active_procedure_ != ActiveProcedure::NONE &&
      active_procedure_ != ActiveProcedure::OACP_READ) {
    log::warn("{}, Cannot abort when active procedure is not OACP_READ.", addr_);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectAborted(addr_, OtsStatus::ABORT_FAILED);
    }
    return;
  }
  if (oacp_handle_ == kInvalidGattHandle) {
    log::error("{}, OACP actions not supported", addr_);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectAborted(addr_, OtsStatus::UNSUPPORTED_FEATURES);
    }
    return;
  }
  if (features_loaded_ && !(oacp_features_ & kOacpFeatureAbortSupport)) {
    log::error("{}, Remote OTS does not support Abort actions", addr_);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectAborted(addr_, OtsStatus::UNSUPPORTED_FEATURES);
    }
    return;
  }
  active_procedure_ = ActiveProcedure::OACP_ABORT;
  WriteOacp({kOacpOpcodeAbort});
}

void OtpClient::ConfigureNotifications(AppId app_id, uint16_t handle, uint16_t ccc_handle,
                                       uint16_t cccd_value, bool subscribe) {
  if (handle == kInvalidGattHandle) {
    return;
  }
  if (subscribe) {
    tGATT_STATUS status = BTA_GATTC_RegisterForNotifications(app_id, addr_, handle);
    if (status != GATT_SUCCESS) {
      log::error("{}, Failed to register for notifications on handle 0x{:04x}, status={}", addr_,
                 handle, gatt_status_text(status));
      return;
    }
  } else {
    BTA_GATTC_DeregisterForNotifications(app_id, addr_, handle);
  }

  if (ccc_handle != kInvalidGattHandle) {
    std::vector<uint8_t> value(2);
    uint8_t* ptr = value.data();
    UINT16_TO_STREAM(ptr, cccd_value);
    BtaGattQueue::WriteDescriptor(conn_id_, ccc_handle, std::move(value), GATT_WRITE,
                                  OnGattWriteCccdStatic, nullptr);
  }
}

void OtpClient::RegisterNotifications(AppId app_id) {
  ConfigureNotifications(app_id, oacp_handle_, oacp_ccc_handle_, GATT_CHAR_CLIENT_CONFIG_INDICATION,
                         true);
  ConfigureNotifications(app_id, olcp_handle_, olcp_ccc_handle_, GATT_CHAR_CLIENT_CONFIG_INDICATION,
                         true);
  ConfigureNotifications(app_id, object_changed_handle_, object_changed_ccc_handle_,
                         GATT_CHAR_CLIENT_CONFIG_INDICATION, true);
}

void OtpClient::DeregisterNotifications(AppId app_id) {
  ConfigureNotifications(app_id, oacp_handle_, oacp_ccc_handle_, 0, false);
  ConfigureNotifications(app_id, olcp_handle_, olcp_ccc_handle_, 0, false);
  ConfigureNotifications(app_id, object_changed_handle_, object_changed_ccc_handle_, 0, false);
}

void OtpClient::WriteOacp(const std::vector<uint8_t>& value) {
  if (oacp_handle_ != kInvalidGattHandle) {
    BtaGattQueue::WriteCharacteristic(conn_id_, oacp_handle_, value, GATT_WRITE, OnGattWriteStatic,
                                      nullptr);
  }
}

void OtpClient::WriteOlcp(const std::vector<uint8_t>& value) {
  if (olcp_handle_ != kInvalidGattHandle) {
    BtaGattQueue::WriteCharacteristic(conn_id_, olcp_handle_, value, GATT_WRITE, OnGattWriteStatic,
                                      nullptr);
  }
}

void OtpClient::SetNoFilter() {
  for (uint16_t handle : filter_handles_) {
    BtaGattQueue::WriteCharacteristic(conn_id_, handle, {kObjectListFilterNoFilter},
                                      GATT_WRITE_NO_RSP, nullptr, nullptr);
  }
}

void OtpClient::DebugDump(std::stringstream& stream) const {
  stream << "      OTS Client:\n";
  stream << "        Start Handle: " << bluetooth::common::ToHexString(start_handle_) << "\n";
  stream << "        End Handle: " << bluetooth::common::ToHexString(end_handle_) << "\n";
  stream << "        Active Procedure: " << ProcedureToString(active_procedure_) << "\n";
  stream << "        OACP Features: " << bluetooth::common::ToHexString(oacp_features_) << "\n";
  stream << "        OLCP Features: " << bluetooth::common::ToHexString(olcp_features_) << "\n";
  stream << "        Object ID: 0x" << std::hex << std::setfill('0') << std::setw(12)
         << metadata_.object_id << std::dec << std::setfill(' ') << "\n";
  stream << "        Object Name: '" << metadata_.name << "'\n";
  stream << "        Object Type: " << metadata_.type.ToString() << "\n";
  stream << "        Object Properties: " << bluetooth::common::ToHexString(metadata_.properties)
         << "\n";
  stream << "        Current Size: " << metadata_.current_size << "\n";
  stream << "        Allocated Size: " << metadata_.allocated_size << "\n";
}

void OtpClient::CloseL2cap() {
  if (l2cap_channel_) {
    l2cap_channel_->Close();
  }
}

void OtpClient::ScheduleL2capInactivityClose() {
  if (l2cap_channel_) {
    l2cap_channel_->ScheduleInactivityClose();
  }
}

void OtpClient::OnL2capConnected() {
  if (active_procedure_ != ActiveProcedure::OACP_READ) {
    log::warn("{}, L2CAP CoC connected, but active procedure is not OACP_READ ({})", addr_,
              ProcedureToString(active_procedure_));
    ScheduleL2capInactivityClose();
    return;
  }

  log::info("{}, L2CAP CoC connected, sending OACP Read command", addr_);
  std::vector<uint8_t> value(kOacpReadLen);
  uint8_t* p = value.data();
  UINT8_TO_STREAM(p, kOacpOpcodeRead);
  UINT32_TO_STREAM(p, read_offset_);
  UINT32_TO_STREAM(p, expected_rx_size_);
  WriteOacp(value);
}

void OtpClient::OnL2capDisconnected() {
  if (active_procedure_ == ActiveProcedure::OACP_READ) {
    active_procedure_ = ActiveProcedure::NONE;
    log::error("{}, Connection closed before full object was read", addr_);
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::READ_FAILED, metadata_, {});
    }
  }
}

void OtpClient::OnL2capConnectFailed() {
  active_procedure_ = ActiveProcedure::NONE;
  if (auto cb = callbacks_.lock()) {
    cb->OnObjectRead(addr_, OtsStatus::READ_FAILED, metadata_, {});
  }
}

void OtpClient::OnL2capDataAvailable(uint16_t gap_handle) {
  uint32_t bytes_to_read = 0;
  GAP_GetRxQueueCnt(gap_handle, &bytes_to_read);
  if (bytes_to_read == 0) {
    return;
  }

  if (active_procedure_ != ActiveProcedure::OACP_READ) {
    log::warn("{}, Received L2CAP data while not reading, force closing channel", addr_);
    CloseL2cap();
    return;
  }

  uint32_t current_size = rx_buffer_.size();
  uint32_t remaining = expected_rx_size_ - current_size;
  bool extra_data = bytes_to_read > remaining;
  uint32_t to_read = std::min(bytes_to_read, remaining);

  while (to_read > 0) {
    uint16_t chunk_size = static_cast<uint16_t>(std::min<uint32_t>(to_read, 0xFFFF));
    std::vector<uint8_t> temp_buf(chunk_size);
    uint16_t bytes_read = 0;
    uint16_t result = GAP_ConnReadData(gap_handle, temp_buf.data(), chunk_size, &bytes_read);

    if (result != BT_PASS) {
      log::error("{}, GAP_ConnReadData failed with result 0x{:04x}", addr_, result);
      active_procedure_ = ActiveProcedure::NONE;
      CloseL2cap();
      if (auto cb = callbacks_.lock()) {
        cb->OnObjectRead(addr_, OtsStatus::READ_FAILED, metadata_, {});
      }
      return;
    }

    rx_buffer_.insert(rx_buffer_.end(), temp_buf.begin(), temp_buf.begin() + bytes_read);
    to_read -= bytes_read;

    if (bytes_read == 0) {
      break;
    }
  }

  if (rx_buffer_.size() >= expected_rx_size_) {
    log::info("{}, Completed reading OTS object of size {}", addr_, expected_rx_size_);
    active_procedure_ = ActiveProcedure::NONE;
    if (extra_data) {
      log::warn("{}, Server sent more data than expected, force closing L2CAP channel", addr_);
      CloseL2cap();
    } else {
      ScheduleL2capInactivityClose();
    }
    if (auto cb = callbacks_.lock()) {
      cb->OnObjectRead(addr_, OtsStatus::SUCCESS, metadata_, rx_buffer_);
    }
  }
}

}  // namespace otp
}  // namespace bluetooth
