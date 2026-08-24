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

#pragma once

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>

#include <cstdint>
#include <memory>
#include <sstream>
#include <vector>

#include "bta/include/bta_gatt_api.h"
#include "otp/otp_l2cap_channel.h"
#include "otp/otp_types.h"
#include "stack/include/gatt_api.h"

namespace bluetooth {
namespace otp {

class OtpClientCallbacks {
public:
  virtual ~OtpClientCallbacks() = default;
  virtual void OnFeaturesRead(const RawAddress& address, uint16_t service_handle,
                              tGATT_STATUS status, uint32_t oacp_features,
                              uint32_t olcp_features) = 0;
  virtual void OnObjectSelected(const RawAddress& address, OtsStatus status,
                                const ObjectMetadata& metadata) = 0;
  virtual void OnObjectRead(const RawAddress& address, OtsStatus status,
                            const ObjectMetadata& metadata, const std::vector<uint8_t>& data) = 0;
  virtual void OnObjectAborted(const RawAddress& address, OtsStatus status) = 0;
  virtual void OnObjectDiscovered(const RawAddress& address, OtsStatus status,
                                  const ObjectMetadata& metadata) = 0;
};

class OtpClient : public OtpL2capClientInterface {
public:
  OtpClient(const RawAddress& addr, uint16_t conn_id, const gatt::Service& service,
            std::weak_ptr<OtpClientCallbacks> callbacks);
  ~OtpClient() override;

  // Check if the given GATT handle belongs to this OTS instance
  bool ContainsHandle(uint16_t handle) const;

  // Callback dispatchers
  void OnCharacteristicRead(tGATT_STATUS status, uint16_t handle, uint16_t len, uint8_t* value);
  void OnNotification(uint16_t handle, uint16_t len, const uint8_t* value, bool is_notify);
  void OnControlPointWriteFailed(tGATT_STATUS status, uint16_t handle, uint8_t opcode);

  // OTS Operations
  void InitializeState();

  // OLCP navigation methods
  void SelectFirstObject();
  void SelectLastObject();
  void SelectNextObject();
  void SelectPreviousObject();
  void SelectObjectById(uint64_t object_id);

  // Automated multi-object discovery loop (Discover All Objects)
  void DiscoverAllObjects();
  void AbortDiscovery();

  // OACP transfer methods
  void ReadObject(uint32_t offset, uint32_t length);
  void AbortObject();

  // Clear all instances of Object List Filter characteristic ("No Filter")
  void SetNoFilter();

  // Register/Deregister notifications/indications for OTS characteristics
  void RegisterNotifications(AppId app_id);
  void DeregisterNotifications(AppId app_id);

  void DebugDump(std::stringstream& stream) const;

  // Verify that all mandatory characteristics under MCP profile are present
  bool HasMandatoryMcpCharacteristics() const {
    return (features_handle_ != kInvalidGattHandle) &&
           (object_name_handle_ != kInvalidGattHandle) &&
           (object_type_handle_ != kInvalidGattHandle) &&
           (object_size_handle_ != kInvalidGattHandle) &&
           (object_id_handle_ != kInvalidGattHandle) &&
           (object_properties_handle_ != kInvalidGattHandle) &&
           (oacp_handle_ != kInvalidGattHandle) && (olcp_handle_ != kInvalidGattHandle) &&
           (!filter_handles_.empty());
  }

  // Getters for parsed OTS values
  bool AreFeaturesLoaded() const { return features_loaded_; }
  uint16_t GetStartHandle() const { return start_handle_; }
  uint32_t GetOacpFeatures() const { return oacp_features_; }
  uint32_t GetOlcpFeatures() const { return olcp_features_; }
  uint32_t GetCurrentSize() const { return metadata_.current_size; }
  uint32_t GetAllocatedSize() const { return metadata_.allocated_size; }
  uint32_t GetObjectProperties() const { return metadata_.properties; }
  uint64_t GetObjectId() const { return metadata_.object_id; }
  std::string GetObjectName() const { return metadata_.name; }
  bluetooth::Uuid GetObjectType() const { return metadata_.type; }
  const ObjectMetadata& GetObjectMetadata() const { return metadata_; }

  // OtpL2capClientInterface overrides
  void OnL2capConnected() override;
  void OnL2capDisconnected() override;
  void OnL2capConnectFailed() override;
  void OnL2capDataAvailable(uint16_t gap_handle) override;

private:
  enum class ActiveProcedure {
    NONE,
    GETTING_FEATURES,
    OLCP_SELECTION,
    OLCP_DISCOVERY,
    OACP_READ,
    OACP_ABORT
  };

  static std::string ProcedureToString(ActiveProcedure proc) {
    switch (proc) {
      case ActiveProcedure::NONE:
        return "NONE";
      case ActiveProcedure::GETTING_FEATURES:
        return "GETTING_FEATURES";
      case ActiveProcedure::OLCP_SELECTION:
        return "OLCP_SELECTION";
      case ActiveProcedure::OLCP_DISCOVERY:
        return "OLCP_DISCOVERY";
      case ActiveProcedure::OACP_READ:
        return "OACP_READ";
      case ActiveProcedure::OACP_ABORT:
        return "OACP_ABORT";
    }
    return "UNKNOWN";
  }

  RawAddress addr_;
  uint16_t conn_id_;
  uint16_t start_handle_;
  uint16_t end_handle_;

  // Parsed OTS state variables
  uint32_t oacp_features_ = 0;
  uint32_t olcp_features_ = 0;
  uint64_t object_id_ = 0;
  ObjectMetadata metadata_;
  bool features_loaded_ = false;
  ActiveProcedure active_procedure_ = ActiveProcedure::NONE;

  // Handle variables discovered from the service
  uint16_t features_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t object_name_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t object_type_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t object_size_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t object_id_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t object_properties_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t oacp_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t olcp_handle_ = bluetooth::otp::kInvalidGattHandle;
  std::vector<uint16_t> filter_handles_;
  uint16_t object_changed_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t oacp_ccc_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t olcp_ccc_handle_ = bluetooth::otp::kInvalidGattHandle;
  uint16_t object_changed_ccc_handle_ = bluetooth::otp::kInvalidGattHandle;

  // Internal helpers
  tGATT_STATUS ParseFeatures(uint16_t len, const uint8_t* value);
  tGATT_STATUS ParseMetadataCharacteristic(uint16_t handle, uint16_t len, const uint8_t* value);
  void TriggerNextMetadataRead(uint16_t current_handle);
  bool StartOlcpProcedure(const std::vector<uint8_t>& command);
  void OnOacpIndication(uint16_t len, const uint8_t* value);
  void OnOlcpIndication(uint16_t len, const uint8_t* value);
  void OnObjectChangedIndication(uint16_t len, const uint8_t* value);
  void WriteOacp(const std::vector<uint8_t>& value);
  void WriteOlcp(const std::vector<uint8_t>& value);
  void ReadCharacteristic(uint16_t handle);
  void NotifyObjectSelected(OtsStatus status);
  void ConfigureNotifications(AppId app_id, uint16_t handle, uint16_t ccc_handle,
                              uint16_t cccd_value, bool subscribe);

  // L2CAP CoC members
  std::shared_ptr<SharedL2capChannel> l2cap_channel_;
  std::vector<uint8_t> rx_buffer_;
  uint32_t expected_rx_size_ = 0;
  uint32_t read_offset_ = 0;

  void CloseL2cap();
  void ScheduleL2capInactivityClose();

  std::weak_ptr<OtpClientCallbacks> callbacks_;
};

}  // namespace otp
}  // namespace bluetooth
