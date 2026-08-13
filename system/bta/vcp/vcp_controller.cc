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

#include <aics/api.h>
#include <base/functional/bind.h>
#include <base/strings/string_number_conversions.h>
#include <base/strings/string_util.h>
#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <bluetooth/types/bt_transport.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>
#include <hardware/bt_gatt_types.h>
#include <hardware/bt_vcp_controller.h>
#include <stdio.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <variant>
#include <vector>

#include "base/functional/callback.h"
#include "bta/include/bta_gatt_api.h"
#include "bta/include/bta_gatt_queue.h"
#include "bta/include/bta_vcp_controller_api.h"
#include "bta/le_audio/le_audio_types.h"
#include "bta/vcp/vcp_controller_devices.h"
#include "bta_groups.h"
#include "gd/common/utils.h"
#include "osi/include/alarm.h"
#include "osi/include/osi.h"
#include "stack/btm/btm_sec.h"
#include "stack/include/bt_types.h"
#include "stack/include/btm_ble_api_types.h"
#include "stack/include/btm_client_interface.h"
#include "stack/include/btm_status.h"
#include "stack/include/gatt_api.h"
#include "stack/include/gatt_database.h"
#include "vcp/vcp_controller_types.h"

using bluetooth::groups::DeviceGroups;
using bluetooth::groups::DeviceGroupsCallbacks;
using bluetooth::stack::APP_ID_INVALID;
using bluetooth::vcp::ConnectionState;
using bluetooth::vcp::VolumeInputStatus;
using bluetooth::vcp::VolumeInputType;
using bluetooth::vcp::internal::kControlPointOpcodeMute;
using bluetooth::vcp::internal::kControlPointOpcodeRelativeVolumeDown;
using bluetooth::vcp::internal::kControlPointOpcodeRelativeVolumeUp;
using bluetooth::vcp::internal::kControlPointOpcodeSetAbsoluteVolume;
using bluetooth::vcp::internal::kControlPointOpcodeUnmute;
using bluetooth::vcp::internal::kVolumeInputControlPointOpcodeMute;
using bluetooth::vcp::internal::kVolumeInputControlPointOpcodeSetAutoGainMode;
using bluetooth::vcp::internal::kVolumeInputControlPointOpcodeSetGain;
using bluetooth::vcp::internal::kVolumeInputControlPointOpcodeSetManualGainMode;
using bluetooth::vcp::internal::kVolumeInputControlPointOpcodeUnmute;
using bluetooth::vcp::internal::kVolumeOffsetControlPointOpcodeSet;
using bluetooth::vcp::internal::VolumeAudioInput;
using bluetooth::vcp::internal::VolumeControllerDevice;
using bluetooth::vcp::internal::VolumeControllerDevices;
using bluetooth::vcp::internal::VolumeOffset;
using bluetooth::vcp::internal::VolumeOperation;

namespace {
class VolumeControllerImpl;
VolumeControllerImpl* instance;
std::mutex instance_mutex;
DeviceGroupsCallbacks* device_group_callbacks;

extern const tBTA_GATTC_CBACK vcp_callbacks;

/**
 * Overview:
 *
 * This is Volume Control Implementation class which realize Volume Control
 * Profile (VCP)
 *
 * Each connected peer device supporting Volume Control Service (VCS) is on the
 * list of devices (volume_control_devices_). When VCS is discovered on the peer
 * device, Android does search for all the instances Volume Offset Service
 * (VOCS). Note that AIS and VOCS are optional.
 *
 * Once all the mandatory characteristis for all the services are discovered,
 * Fluoride calls ON_CONNECTED callback.
 *
 * It is assumed that whenever application changes general audio options in this
 * profile e.g. Volume up/down, mute/unmute etc, profile configures all the
 * devices which are active Le Audio devices.
 *
 * Peer devices has at maximum one instance of VCS and 0 or more instance of
 * VOCS. Android gets access to External Audio Outputs using appropriate ID.
 * Also each of the External Device has description
 * characteristic and Type which gives the application hint what it is a device.
 * Examples of such devices:
 *   External Output: 1 instance to controller balance between set of devices
 *   External Output: each of 5.1 speaker set etc.
 */
class VolumeControllerImpl : public VolumeController {
public:
  ~VolumeControllerImpl() override = default;

  VolumeControllerImpl(bluetooth::vcp::VolumeControllerCallbacks* callbacks)
      : app_id_(0), callbacks_(callbacks), latest_operation_id_(0) {
    app_id_ = BTA_GATTC_AppRegister("volume_control", &vcp_callbacks, true);

    if (app_id_ == APP_ID_INVALID) {
      bluetooth::log::fatal("Can't start Volume Control profile - no gatt clients left!");
      return;
    }
    DeviceGroups::Initialize(device_group_callbacks);
  }

  void StartOpportunisticConnect(const RawAddress& address) {
    /* Opportunistic works only for direct connect,
     * but in fact this is background connect
     */
    bluetooth::log::debug(": {}", address);
    BTA_GATTC_Open(app_id_, address, BTM_BLE_OPPORTUNISTIC);
  }

  void Connect(const RawAddress& address) override {
    bluetooth::log::debug(": {}", address);

    auto device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      if (!get_security_client_interface().BTM_IsBonded(address, BT_TRANSPORT_LE)) {
        bluetooth::log::error("Connecting  {} when not bonded", address);
        callbacks_->OnConnectionState(ConnectionState::DISCONNECTED, address);
        return;
      }
      volume_control_devices_.Add(address, true);
    } else {
      if (!com_android_bluetooth_flags_vcp_handle_redundant_disconnects()) {
        device->connecting_actively = true;
      }

      if (device->IsConnected()) {
        bluetooth::log::warn("address={}, connection_id={} already connected.", address,
                             device->connection_id);

        if (device->IsReady()) {
          callbacks_->OnConnectionState(ConnectionState::CONNECTED, device->address);
        } else {
          device->connecting_actively = true;
          OnGattConnected(GATT_SUCCESS, device->connection_id, app_id_, device->address,
                          BT_TRANSPORT_LE);
        }
        return;
      }

      device->connecting_actively = true;
    }

    StartOpportunisticConnect(address);
  }

  void AddFromStorage(const RawAddress& address) {
    bluetooth::log::debug("{}", address);
    volume_control_devices_.Add(address, false);
    StartOpportunisticConnect(address);
  }

  void OnGattConnected(tGATT_STATUS status, tCONN_ID connection_id, AppId /*app_id*/,
                       RawAddress address, tBT_TRANSPORT transport) {
    bluetooth::log::debug("{}, conn_id=0x{:04x}, transport={}, status={}(0x{:02x})", address,
                          connection_id, bt_transport_text(transport), gatt_status_text(status),
                          status);

    if (transport != BT_TRANSPORT_LE) {
      bluetooth::log::warn("Only LE connection is allowed (transport {})",
                           bt_transport_text(transport));
      BTA_GATTC_Close(connection_id);
      return;
    }

    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("Skipping unknown device, address={}", address);
      return;
    }

    if (status != GATT_SUCCESS) {
      bluetooth::log::info("Failed to connect to Volume Control device");
      device_cleanup_helper(device, device->connecting_actively);
      StartOpportunisticConnect(address);
      return;
    }

    device->connection_id = connection_id;

    /* Make sure to remove device from background connect.
     * It will be added back if needed, when device got disconnected
     */
    BTA_GATTC_CancelOpen(app_id_, address, true);

    if (device->IsEncryptionEnabled()) {
      OnEncryptionComplete(address, tBTM_STATUS::BTM_SUCCESS);
      return;
    }

    if (!device->EnableEncryption()) {
      bluetooth::log::error("Link key is not known for {}, disconnect profile", address);
      device->Disconnect(app_id_);
    }
  }

  void OnEncryptionComplete(const RawAddress& address, tBTM_STATUS success) {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("Skipping unknown device {}", address);
      return;
    }

    if (success != tBTM_STATUS::BTM_SUCCESS) {
      bluetooth::log::error("encryption failed status: {}", btm_status_text(success));
      // If the encryption failed, do not remove the device.
      // Disconnect only, since the Android will try to re-enable encryption
      // after disconnection
      device_cleanup_helper(device, device->connecting_actively);
      return;
    }

    bluetooth::log::debug("{} status: {}", address, success);

    if (device->HasHandles()) {
      device->EnqueueInitialRequests(app_id_, chrc_read_callback_static, OnGattWriteCccStatic);

    } else {
      BTA_GATTC_ServiceSearchRequest(device->connection_id);
    }
  }

  void ClearDeviceInformationAndStartSearch(VolumeControllerDevice* device,
                                            bool search_request = true) {
    if (!device) {
      bluetooth::log::error("Device is null");
      return;
    }

    bluetooth::log::debug("address={}", device->address);
    if (device->known_service_handles_ == false) {
      bluetooth::log::info("Device already is waiting for new services");
      return;
    }

    std::vector<RawAddress> devices = {device->address};
    device->DeregisterNotifications(app_id_);

    RemoveNotStartedPendingOperations(devices, bluetooth::groups::kGroupUnknown, {});

    device->ResetHandles();
    if (search_request) {
      BTA_GATTC_ServiceSearchRequest(device->connection_id);
    }
  }

  void OnServiceChangeEvent(const RawAddress& address) {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("Skipping unknown device {}", address);
      return;
    }

    ClearDeviceInformationAndStartSearch(device, false /* search_request */);
  }

  void OnMtuChanged(tCONN_ID conn_id, uint16_t mtu) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(conn_id);
    if (!device) {
      bluetooth::log::error("Skipping unknown device conn_id: {}", conn_id);
      return;
    }
    device->mtu_ = mtu;
  }

  void OnServiceDiscDoneEvent(const RawAddress& address) {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("Skipping unknown device {}", address);
      return;
    }

    if (device->known_service_handles_ == false) {
      BTA_GATTC_ServiceSearchRequest(device->connection_id);
    }
  }

  void OnServiceSearchComplete(tCONN_ID connection_id, tGATT_STATUS status) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(connection_id);
    if (!device) {
      bluetooth::log::error("Skipping unknown device, connection_id={:#x}", connection_id);
      return;
    }

    /* Known device, nothing to do */
    if (device->IsReady()) {
      return;
    }

    if (status != GATT_SUCCESS) {
      /* close connection and report service discovery complete with error */
      bluetooth::log::error("Service discovery failed");
      device_cleanup_helper(device, device->connecting_actively);
      return;
    }

    if (!device->IsEncryptionEnabled()) {
      bluetooth::log::warn("Device not yet bonded - waiting for encryption");
      return;
    }

    bool success = device->UpdateHandles();
    if (!success) {
      bluetooth::log::error("Incomplete service database");
      device_cleanup_helper(device, device->connecting_actively);
      return;
    }

    device->EnqueueInitialRequests(app_id_, chrc_read_callback_static, OnGattWriteCccStatic);
  }

  void OnCharacteristicValueChanged(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                                    uint16_t len, uint8_t* value, void* /*data*/,
                                    bool is_notification) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(conn_id);
    if (!device) {
      bluetooth::log::error("unknown conn_id={:#x}", conn_id);
      return;
    }

    if (status != GATT_SUCCESS) {
      bluetooth::log::debug("status=0x{:02x}", static_cast<int>(status));
      if (status == GATT_DATABASE_OUT_OF_SYNC) {
        bluetooth::log::info("Database out of sync for {}", device->address);
        ClearDeviceInformationAndStartSearch(device);
      }
      return;
    }

    if (handle == device->volume_state_handle) {
      OnVolumeControlStateReadOrNotified(device, len, value, is_notification);
      verify_device_ready(device, handle);
      return;
    }
    if (handle == device->volume_flags_handle) {
      OnVolumeControlFlagsChanged(device, len, value);
      verify_device_ready(device, handle);
      return;
    }

    const gatt::Service* service = BTA_GATTC_GetOwningService(conn_id, handle);
    if (service == nullptr) {
      return;
    }

    VolumeAudioInput* input = device->audio_inputs.FindByServiceHandle(service->handle);
    if (input != nullptr) {
      if (handle == input->state_handle) {
        OnExtAudioInputStateChanged(device, input, len, value);
      } else if (handle == input->type_handle) {
        OnExtAudioInTypeChanged(device, input, len, value);
      } else if (handle == input->status_handle) {
        OnExtAudioInputStatusChanged(device, input, len, value);
      } else if (handle == input->description_handle) {
        OnExtAudioInDescChanged(device, input, len, value);
      } else if (handle == input->gain_setting_handle) {
        OnExtAudioInGainSettingChanged(device, input, len, value);
      } else {
        bluetooth::log::error("{} unknown input handle={:#x}", device->address, handle);
        return;
      }

      verify_device_ready(device, handle);
      return;
    }

    VolumeOffset* offset = device->audio_offsets.FindByServiceHandle(service->handle);
    if (offset != nullptr) {
      if (handle == offset->state_handle) {
        OnExtAudioOutStateChanged(device, offset, len, value);
      } else if (handle == offset->audio_location_handle) {
        OnExtAudioOutLocationChanged(device, offset, len, value);
      } else if (handle == offset->audio_descr_handle) {
        OnOffsetOutputDescChanged(device, offset, len, value);
      } else {
        bluetooth::log::error("{} unknown offset handle={:#x}", device->address, handle);
        return;
      }

      verify_device_ready(device, handle);
      return;
    }

    bluetooth::log::error("{}, unknown handle={:#x}", device->address, handle);
  }

  void OnNotificationEvent(tCONN_ID conn_id, uint16_t handle, uint16_t len, uint8_t* value) {
    bluetooth::log::debug("connection_id={:#x}, handle={:#x}", conn_id, handle);
    OnCharacteristicValueChanged(conn_id, GATT_SUCCESS, handle, len, value, nullptr, true);
  }

  void VolumeControlReadCommon(tCONN_ID conn_id, uint16_t handle) {
    BtaGattQueue::ReadCharacteristic(conn_id, handle, chrc_read_callback_static, nullptr);
  }

  void HandleAutonomousVolumeChange(VolumeControllerDevice* device, bool is_volume_change,
                                    bool is_mute_change) {
    bluetooth::log::debug("{}, is volume change: {}, is mute change: {}", device->address,
                          is_volume_change, is_mute_change);

    if (!is_volume_change && !is_mute_change) {
      bluetooth::log::warn("Autonomous change but volume and mute did not changed.");
      return;
    }

    int group_id = device->group_id;
    if (group_id == bluetooth::groups::kGroupUnknown) {
      bluetooth::log::warn("No group for device {}", device->address);
      callbacks_->OnVolumeStateChanged(device->address, device->volume, device->mute, device->flags,
                                       true);
      return;
    }

    std::vector<RawAddress> devices_for_volume_remove;
    std::vector<RawAddress> devices_for_volume_change;
    std::vector<RawAddress> devices_for_mute_remove;
    std::vector<RawAddress> devices_for_mute_change;
    for (auto groupDevice : volume_control_devices_.getGroupDevices(group_id)) {
      if (groupDevice->address == device->address) {
        continue;
      }
      if (is_volume_change) {
        devices_for_volume_remove.push_back(groupDevice->address);
        if (IsSetAbsoluteVolumeRequired(groupDevice, device->volume)) {
          devices_for_volume_change.push_back(groupDevice->address);
        }
      }
      if (is_mute_change) {
        devices_for_mute_remove.push_back(groupDevice->address);
        if (IsMuteOrUnmuteRequired(groupDevice, device->mute)) {
          devices_for_mute_change.push_back(groupDevice->address);
        }
      }
    }

    if (!devices_for_volume_remove.empty()) {
      RemoveNotStartedPendingOperations(
              devices_for_volume_remove, bluetooth::groups::kGroupUnknown,
              {kControlPointOpcodeRelativeVolumeDown, kControlPointOpcodeRelativeVolumeUp,
               kControlPointOpcodeSetAbsoluteVolume});
    }

    if (!devices_for_mute_remove.empty()) {
      RemoveNotStartedPendingOperations(devices_for_mute_remove, bluetooth::groups::kGroupUnknown,
                                        {kControlPointOpcodeMute, kControlPointOpcodeUnmute});
    }

    if (devices_for_volume_change.empty() && devices_for_mute_change.empty()) {
      bluetooth::log::info("No more devices in the group right now");
      callbacks_->OnGroupVolumeStateChanged(group_id, device->volume, device->mute, true);
      return;
    }

    if (!devices_for_volume_change.empty()) {
      std::vector<uint8_t> arg({device->volume});
      PrepareVolumeControlOperation(devices_for_volume_change, group_id, true,
                                    kControlPointOpcodeSetAbsoluteVolume, arg);
    }

    if (!devices_for_mute_change.empty()) {
      std::vector<uint8_t> arg;
      uint8_t opcode = device->mute ? kControlPointOpcodeMute : kControlPointOpcodeUnmute;
      PrepareVolumeControlOperation(devices_for_mute_change, group_id, true, opcode, arg);
    }

    StartQueueOperation();
  }

  void OnVolumeControlStateReadOrNotified(VolumeControllerDevice* device, uint16_t len,
                                          uint8_t* value, bool is_notification) {
    if (len != 3) {
      bluetooth::log::error("{}, malformed len={:#x}", device->address, len);
      return;
    }

    uint8_t vol;
    uint8_t mute;
    uint8_t* pp = value;
    STREAM_TO_UINT8(vol, pp);
    STREAM_TO_UINT8(mute, pp);
    STREAM_TO_UINT8(device->change_counter, pp);

    bool is_volume_change = (device->volume != vol);
    device->volume = vol;

    bool is_mute_change = (device->mute != mute);
    device->mute = mute;

    bluetooth::log::info("{}, volume {:#x} mute {:#x} change_counter {:#x}", device->address,
                         device->volume, device->mute, device->change_counter);

    if (!device->IsReady()) {
      bluetooth::log::debug("Device: {} is not ready yet.", device->address);
      return;
    }

    /* This is just a read, send single notification */
    if (!is_notification) {
      callbacks_->OnVolumeStateChanged(device->address, device->volume, device->mute, device->flags,
                                       false);
      return;
    }

    auto addr = device->address;
    bool active_operation_handled = false;
    std::vector<uint8_t> arg({device->volume});

    for (auto op = ongoing_operations_.begin(); op != ongoing_operations_.end();) {
      auto dev = std::find(op->devices_.begin(), op->devices_.end(), addr);
      if (dev == op->devices_.end()) {
        op++;
        continue;
      }

      /* Check if the new state already satisfies the operation's goal */
      bool state_matches = false;
      if ((op->opcode_ == kControlPointOpcodeMute && device->mute) ||
          (op->opcode_ == kControlPointOpcodeUnmute && !device->mute) ||
          (op->opcode_ == kControlPointOpcodeSetAbsoluteVolume &&
           std::equal(op->arguments_.begin(), op->arguments_.end(), arg.begin()))) {
        state_matches = true;
      }

      /* Consider started operation */
      if (!active_operation_handled && op->IsStarted()) {
        active_operation_handled = true;
        op->devices_.erase(dev);
        if (!op->devices_.empty()) {
          bluetooth::log::debug("wait for more responses for operation_id: {}", op->operation_id_);
          return;
        }

        if (op->IsGroupOperation()) {
          callbacks_->OnGroupVolumeStateChanged(op->group_id_, device->volume, device->mute,
                                                op->is_autonomous_);
        } else {
          /* op->is_autonomous_ will always be false,
            since we only make it true for group operations */
          callbacks_->OnVolumeStateChanged(device->address, device->volume, device->mute,
                                           device->flags, false);
        }

        op = ongoing_operations_.erase(op);
        continue;
      }

      /* Queued operation optimization - if state already matches queued op, remove it */
      if (state_matches && !op->IsStarted()) {
        bluetooth::log::debug("Skip queued operation {} for device {}", op->operation_id_, *dev);
        op->devices_.erase(dev);
      }
      if (op->devices_.empty()) {
        op = ongoing_operations_.erase(op);
      } else {
        op++;
      }
    }

    /* Consider autonomous change if op doesn't meet current or queued op */
    if (!active_operation_handled) {
      bluetooth::log::debug("Could not find started operation for device: {}. Autonomous change",
                            device->address);
      HandleAutonomousVolumeChange(device, is_volume_change, is_mute_change);
      return;
    }

    StartQueueOperation();
  }

  void OnVolumeControlFlagsChanged(VolumeControllerDevice* device, uint16_t /*len*/,
                                   uint8_t* value) {
    device->flags = *value;

    bluetooth::log::debug("{}, flags {:#x}", device->address, device->flags);
  }

  void OnExtAudioOutStateChanged(VolumeControllerDevice* device, VolumeOffset* offset, uint16_t len,
                                 uint8_t* value) {
    if (len != 3) {
      bluetooth::log::error("{}, id={:#x}, malformed len={:#x}", device->address, offset->id, len);
      return;
    }

    uint8_t* pp = value;
    STREAM_TO_UINT16(offset->offset, pp);
    STREAM_TO_UINT8(offset->change_counter, pp);

    bluetooth::log::verbose("{}, len:{}", device->address, base::HexEncode(value, len));
    bluetooth::log::debug("{} id={:#x} offset: {:#x} counter: {:#x}", device->address, offset->id,
                          offset->offset, offset->change_counter);

    if (!device->IsReady()) {
      bluetooth::log::debug("Device: {} is not ready yet.", device->address);
      return;
    }

    callbacks_->OnExtAudioOutVolumeOffsetChanged(device->address, offset->id, offset->offset);
  }

  void OnExtAudioOutLocationChanged(VolumeControllerDevice* device, VolumeOffset* offset,
                                    uint16_t len, uint8_t* value) {
    if (len != 4) {
      bluetooth::log::error("{}, id={:#x}, malformed len={:#x}", device->address, offset->id, len);
      return;
    }

    uint8_t* pp = value;
    STREAM_TO_UINT32(offset->location, pp);

    bluetooth::log::verbose("{}, data :{}", device->address, base::HexEncode(value, len));
    bluetooth::log::debug("{} id={:#x}, location={:#x}", device->address, offset->id,
                          offset->location);

    if (!device->IsReady()) {
      bluetooth::log::debug("Device: {} is not ready yet.", device->address);
      return;
    }

    callbacks_->OnExtAudioOutLocationChanged(device->address, offset->id, offset->location);
  }

  void OnExtAudioInputStateChanged(VolumeControllerDevice* device, VolumeAudioInput* input,
                                   uint16_t len, uint8_t* value) {
    if (len != 4) {
      bluetooth::log::error("{}, id={}, malformed len={:#x}", device->address, input->id, len);
      return;
    }

    uint8_t* pp = value;
    int8_t gain;
    STREAM_TO_INT8(gain, pp);
    if (gain < input->gain_settings.min || gain > input->gain_settings.max) {
      bluetooth::log::error("{} Gain outside of range: {:#x} (min: {:#x} max {:#x})",
                            device->address, gain, input->gain_settings.min,
                            input->gain_settings.max);
      return;
    }
    input->gain_setting = gain;

    uint8_t mute;
    STREAM_TO_UINT8(mute, pp);
    if (!bluetooth::aics::isValidAudioInputMuteValue(mute)) {
      bluetooth::log::error("{} Invalid mute value: {:#x}", device->address, mute);
      return;
    }
    input->mute = bluetooth::aics::parseMuteField(mute);

    uint8_t gain_mode;
    STREAM_TO_UINT8(gain_mode, pp);
    if (!bluetooth::aics::isValidAudioInputGainModeValue(gain_mode)) {
      bluetooth::log::error("{} Invalid GainMode value: {:#x}", device->address, gain_mode);
      return;
    }
    input->gain_mode = bluetooth::aics::parseGainModeField(gain_mode);
    STREAM_TO_UINT8(input->change_counter, pp);

    bluetooth::log::verbose("{}, data:{}", device->address, base::HexEncode(value, len));
    bluetooth::log::debug(
            "{} id={:#x} gain_setting={:#x}, mute={:#x}, mode={:#x}, change_counter={}",
            device->address, input->id, input->gain_setting, input->mute, input->gain_mode,
            input->change_counter);

    if (!device->IsReady()) {
      return;
    }

    callbacks_->OnExtAudioInStateChanged(device->address, input->id, input->gain_setting,
                                         input->mute, input->gain_mode);
  }

  void OnExtAudioInTypeChanged(VolumeControllerDevice* device, VolumeAudioInput* input,
                               uint16_t len, uint8_t* value) {
    if (len != 1) {
      bluetooth::log::error("{}, id={}, malformed len={:#x}", device->address, input->id, len);
      return;
    }

    if (*value >= static_cast<uint8_t>(VolumeInputType::RFU)) {
      bluetooth::log::error("Invalid type {} for {} id={}", device->address, *value, input->id);
      return;
    }

    input->type = static_cast<VolumeInputType>(*value);

    bluetooth::log::debug("{}, id={:#x} type={}", device->address, input->id, input->type);

    if (!device->IsReady()) {
      return;
    }

    callbacks_->OnExtAudioInTypeChanged(device->address, input->id, input->type);
  }

  void OnExtAudioInputStatusChanged(VolumeControllerDevice* device, VolumeAudioInput* input,
                                    uint16_t len, uint8_t* value) {
    if (len != 1) {
      bluetooth::log::error("{}, id={}, malformed len={:#x}", device->address, input->id, len);
      return;
    }

    if (*value >= static_cast<uint8_t>(VolumeInputStatus::RFU)) {
      bluetooth::log::error("Invalid status {:#x} received from {} on id={:#x}", *value,
                            device->address, input->id);
      return;
    }

    input->status = static_cast<VolumeInputStatus>(*value);

    bluetooth::log::debug("{}, id={:#x} status {}", device->address, input->id, input->status);

    if (!device->IsReady()) {
      return;
    }

    callbacks_->OnExtAudioInStatusChanged(device->address, input->id, input->status);
  }

  void OnExtAudioInDescChanged(VolumeControllerDevice* device, VolumeAudioInput* input,
                               uint16_t len, uint8_t* value) {
    std::string description = std::string(value, value + len);
    if (!base::IsStringUTF8(description)) {
      bluetooth::log::error("Received description is no utf8 string for {}, input id={:#x}",
                            device->address, input->id);
    } else {
      input->description = description;
    }

    bluetooth::log::debug("{}, id={:#x}, descriptor: {}", device->address, input->id,
                          input->description);

    if (!device->IsReady()) {
      return;
    }

    callbacks_->OnExtAudioInDescriptionChanged(device->address, input->id, input->description,
                                               input->description_writable);
  }

  void OnExtAudioInCPWrite(uint16_t connection_id, tGATT_STATUS status, uint16_t handle,
                           uint8_t opcode, uint8_t id) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(connection_id);
    if (!device) {
      bluetooth::log::info("Skipping unknown device disconnect, connection_id={:#x}",
                           connection_id);
      return;
    }

    bluetooth::log::debug("{}, Input Control Point write response handle {:#x}, status {:#x}",
                          device->address, handle, status);
    if (status == GATT_SUCCESS) {
      return;
    }

    switch (opcode) {
      case kVolumeInputControlPointOpcodeSetGain:
        callbacks_->OnExtAudioInSetGainSettingFailed(device->address, id);
        break;
      case kVolumeInputControlPointOpcodeMute:
      case kVolumeInputControlPointOpcodeUnmute:
        callbacks_->OnExtAudioInSetMuteFailed(device->address, id);
        break;
      case kVolumeInputControlPointOpcodeSetAutoGainMode:
      case kVolumeInputControlPointOpcodeSetManualGainMode:
        callbacks_->OnExtAudioInSetGainModeFailed(device->address, id);
        break;
      default:
        bluetooth::log::error("{} Not a valid opcode", opcode);
    }
  }

  void OnExtAudioInGainSettingChanged(VolumeControllerDevice* device, VolumeAudioInput* input,
                                      uint16_t len, uint8_t* value) {
    if (len != 3) {
      bluetooth::log::error("{}, id={}, malformed len={:#x}", device->address, input->id, len);
      return;
    }

    uint8_t* pp = value;
    STREAM_TO_UINT8(input->gain_settings.unit, pp);
    STREAM_TO_INT8(input->gain_settings.min, pp);
    STREAM_TO_INT8(input->gain_settings.max, pp);

    bluetooth::log::verbose("{}, len:{}", device->address, base::HexEncode(value, len));
    bluetooth::log::debug("{}, id={:#x} gain unit {:#x} gain min {:#x} gain max {:#x}",
                          device->address, input->id, input->gain_settings.unit,
                          input->gain_settings.min, input->gain_settings.max);
    if (!device->IsReady()) {
      return;
    }

    callbacks_->OnExtAudioInGainSettingPropertiesChanged(
            device->address, input->id, input->gain_settings.unit, input->gain_settings.min,
            input->gain_settings.max);
  }

  void OnExtAudioOutCPWrite(tCONN_ID connection_id, tGATT_STATUS status, uint16_t handle,
                            void* /*data*/) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(connection_id);
    if (!device) {
      bluetooth::log::error("Skipping unknown device disconnect, connection_id={:#x}",
                            connection_id);
      return;
    }

    bluetooth::log::debug("Offset Control Point write response handle {:#x} status: {:#x}", handle,
                          static_cast<int>(status));

    /* TODO Design callback API to notify about changes */
  }

  void OnOffsetOutputDescChanged(VolumeControllerDevice* device, VolumeOffset* offset, uint16_t len,
                                 uint8_t* value) {
    std::string description = std::string(value, value + len);
    if (!base::IsStringUTF8(description)) {
      bluetooth::log::error(" Received description is no utf8 string for {}, offset id={:#x}",
                            device->address, offset->id);
    } else {
      offset->description = description;
    }

    bluetooth::log::debug("{}, {}", device->address, description);

    if (!device->IsReady()) {
      bluetooth::log::debug("Device: {} is not ready yet.", device->address);
      return;
    }

    callbacks_->OnExtAudioOutDescriptionChanged(device->address, offset->id, offset->description);
  }

  void OnGattWriteCcc(tCONN_ID connection_id, tGATT_STATUS status, uint16_t handle,
                      uint16_t /*len*/, const uint8_t* /*value*/, void* /*data*/) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(connection_id);
    if (!device) {
      bluetooth::log::error("unknown connection_id={:#x}", connection_id);
      BtaGattQueue::Clean(connection_id);
      return;
    }

    if (status != GATT_SUCCESS) {
      if (status == GATT_DATABASE_OUT_OF_SYNC) {
        bluetooth::log::info("Database out of sync for {}, conn_id: 0x{:04x}", device->address,
                             connection_id);
        ClearDeviceInformationAndStartSearch(device);
      } else {
        bluetooth::log::error("Failed to register for notification: 0x{:04x}, status 0x{:02x}",
                              handle, status);
        device_cleanup_helper(device, true);
      }
      return;
    }

    bluetooth::log::debug("Successfully registered on ccc: 0x{:04x}, device: {}", handle,
                          device->address);

    verify_device_ready(device, handle);
  }

  static void OnGattWriteCccStatic(tCONN_ID connection_id, tGATT_STATUS status, uint16_t handle,
                                   uint16_t len, const uint8_t* value, void* data) {
    if (!instance) {
      bluetooth::log::error("connection_id={:#x}, no instance. Handle to write={:#x}",
                            connection_id, handle);
      return;
    }

    instance->OnGattWriteCcc(connection_id, status, handle, len, value, data);
  }

  void Dump(int fd) {
    dprintf(fd, "APP ID: %d\n", app_id_);
    volume_control_devices_.DebugDump(fd);
  }

  void Disconnect(const RawAddress& address) override {
    bluetooth::log::debug("{}", address);

    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::warn("Device not connected to profile {}", address);
      callbacks_->OnConnectionState(ConnectionState::DISCONNECTED, address);
      return;
    }

    bluetooth::log::info("GAP_EVT_CONN_CLOSED: {}", device->address);
    device->connecting_actively = false;
    device_cleanup_helper(device, true);
  }

  void Remove(const RawAddress& address) override {
    bluetooth::log::debug("{}", address);

    /* Removes all registrations for connection. */
    BTA_GATTC_CancelOpen(app_id_, address, true);

    Disconnect(address);
    volume_control_devices_.Remove(address);
  }

  void OnGattDisconnected(tCONN_ID connection_id, AppId /*app_id*/, RawAddress remote_bda,
                          tGATT_DISCONN_REASON /*reason*/) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(connection_id);
    if (!device) {
      bluetooth::log::warn("Skipping unknown device disconnect, connection_id={:#x}, address={}",
                           connection_id, remote_bda);
      return;
    }

    if (!com_android_bluetooth_flags_vcp_handle_redundant_disconnects() && !device->IsConnected()) {
      bluetooth::log::warn(
              "Skipping disconnect of the already disconnected device, connection_id={:#x}, "
              "address={}",
              connection_id, remote_bda);
      return;
    }

    bluetooth::log::debug("{}", remote_bda);

    bool notify = device->IsReady() || device->connecting_actively;
    device_cleanup_helper(device, notify);

    StartOpportunisticConnect(remote_bda);
  }

  void RemoveDeviceFromOperationList(const RawAddress& addr) {
    if (ongoing_operations_.empty()) {
      return;
    }

    for (auto& op : ongoing_operations_) {
      auto it = find(op.devices_.begin(), op.devices_.end(), addr);
      if (it == op.devices_.end()) {
        continue;
      }
      op.devices_.erase(it);
    }

    // Remove operations with no devices
    auto it = ongoing_operations_.begin();
    while (it != ongoing_operations_.end()) {
      if (it->devices_.empty()) {
        it = ongoing_operations_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void RemoveDeviceFromOperationList(const RawAddress& addr, int operation_id) {
    auto op = find_if(
            ongoing_operations_.begin(), ongoing_operations_.end(),
            [operation_id](auto& operation) { return operation.operation_id_ == operation_id; });

    if (op == ongoing_operations_.end()) {
      bluetooth::log::warn("Could not find operation id: {}", operation_id);
      return;
    }

    auto it = find(op->devices_.begin(), op->devices_.end(), addr);
    if (it != op->devices_.end()) {
      op->devices_.erase(it);
      if (op->devices_.empty()) {
        ongoing_operations_.erase(op);
        StartQueueOperation();
      }
      return;
    }
  }

  bool IsMuteOrUnmuteRequired(VolumeControllerDevice* dev, bool mute) {
    if (!dev->IsReady()) {
      return false;
    }

    // Check if the mute status differs on the remote
    if (dev->mute != mute) {
      return true;
    }

    if (ongoing_operations_.empty()) {
      return false;
    }

    // Check if the mute status differs in the currently executing request
    uint8_t oppositeOpcode = mute ? kControlPointOpcodeUnmute : kControlPointOpcodeMute;
    const auto op = &ongoing_operations_.front();
    if (op->IsStarted() && (op->opcode_ == oppositeOpcode) &&
        (std::find(op->devices_.begin(), op->devices_.end(), dev->address) != op->devices_.end())) {
      return true;
    }

    return false;
  }

  bool IsSetAbsoluteVolumeRequired(VolumeControllerDevice* dev, uint8_t volume) {
    if (!dev->IsReady()) {
      return false;
    }

    // Check if the volume differs on the remote
    if (dev->volume != volume) {
      return true;
    }

    if (ongoing_operations_.empty()) {
      return false;
    }

    // Check if the volume differs in the currently executing request
    const auto op = &ongoing_operations_.front();
    std::vector<uint8_t> arg({volume});
    if (op->IsStarted() && (op->opcode_ == kControlPointOpcodeSetAbsoluteVolume) &&
        (std::find(op->devices_.begin(), op->devices_.end(), dev->address) != op->devices_.end()) &&
        !std::equal(op->arguments_.begin(), op->arguments_.end(), arg.begin())) {
      return true;
    }

    return false;
  }

  void RemoveNotStartedPendingOperations(const std::vector<RawAddress>& devices, int group_id,
                                         std::vector<uint8_t> opcodes) {
    bluetooth::log::debug("");
    for (auto op = ongoing_operations_.begin(); op != ongoing_operations_.end();) {
      if (op->IsStarted() || (!opcodes.empty() && std::find(opcodes.begin(), opcodes.end(),
                                                            op->opcode_) == opcodes.end())) {
        op++;
        continue;
      }
      if (group_id != bluetooth::groups::kGroupUnknown && op->group_id_ == group_id) {
        bluetooth::log::debug("Removing operation {}", op->operation_id_);
        op = ongoing_operations_.erase(op);
        continue;
      }
      for (auto const& addr : devices) {
        auto it = find(op->devices_.begin(), op->devices_.end(), addr);
        if (it != op->devices_.end()) {
          bluetooth::log::debug("Removing {} from operation", *it);
          op->devices_.erase(it);
        }
      }
      if (op->devices_.empty()) {
        bluetooth::log::debug("Removing operation {}", op->operation_id_);
        op = ongoing_operations_.erase(op);
      } else {
        op++;
      }
    }
  }

  void OnWriteControlResponse(tCONN_ID connection_id, tGATT_STATUS status, uint16_t handle,
                              void* data) {
    VolumeControllerDevice* device = volume_control_devices_.FindByConnId(connection_id);
    if (!device) {
      bluetooth::log::error("Skipping unknown device disconnect, connection_id={:#x}",
                            connection_id);
      return;
    }

    bluetooth::log::info("Write response handle: {:#x} status: {:#x} connection id: {:#x}", handle,
                         static_cast<int>(status), connection_id);

    if (status == GATT_SUCCESS) {
      return;
    }

    /* In case of error, remove device from the tracking operation list */
    RemoveDeviceFromOperationList(device->address, PTR_TO_INT(data));

    if (status == GATT_DATABASE_OUT_OF_SYNC) {
      bluetooth::log::info("Database out of sync for {}", device->address);
      ClearDeviceInformationAndStartSearch(device);
    }
  }

  static void operation_timeout_callback(void* data) {
    if (!instance) {
      bluetooth::log::warn("There is no instance.");
      return;
    }
    instance->OperationMonitorTimeoutFired(PTR_TO_INT(data));
  }

  void OperationMonitorTimeoutFired(int operation_id) {
    auto op = find_if(ongoing_operations_.begin(), ongoing_operations_.end(),
                      [operation_id](auto& it) { return it.operation_id_ == operation_id; });

    if (op == ongoing_operations_.end()) {
      bluetooth::log::error("Could not find operation_id: {}", operation_id);
      return;
    }

    bluetooth::log::warn("Operation {} is taking too long for devices:", operation_id);
    for (const auto& addr : op->devices_) {
      bluetooth::log::warn("{},", addr);
    }
    alarm_set_on_mloop(op->operation_timeout_, kOperationMonitorTimeoutMs,
                       operation_timeout_callback, INT_TO_PTR(operation_id));
  }

  void StartQueueOperation(void) {
    bluetooth::log::debug("");
    if (ongoing_operations_.empty()) {
      return;
    }

    auto op = &ongoing_operations_.front();

    bluetooth::log::info("Current operation_id: {}", op->operation_id_);

    if (op->IsStarted()) {
      bluetooth::log::info("Operation {} is started, wait until it is complete", op->operation_id_);
      return;
    }

    op->Start();

    alarm_set_on_mloop(op->operation_timeout_, kOperationMonitorTimeoutMs,
                       operation_timeout_callback, INT_TO_PTR(op->operation_id_));
    devices_control_point_helper(op->devices_, op->opcode_,
                                 op->arguments_.size() == 0 ? nullptr : &(op->arguments_),
                                 op->operation_id_);
  }

  void PrepareVolumeControlOperation(std::vector<RawAddress> devices, int group_id,
                                     bool is_autonomous, uint8_t opcode,
                                     const std::vector<uint8_t>& arguments) {
    bluetooth::log::debug(
            "num of devices: {}, group_id: {}, is_autonomous: {}  opcode: {}, arg size: {}",
            devices.size(), group_id, is_autonomous, opcode, arguments.size());

    if (std::find_if(
                ongoing_operations_.begin(), ongoing_operations_.end(),
                [opcode, &devices, &arguments](const VolumeOperation& op) {
                  if (op.opcode_ != opcode) {
                    return false;
                  }
                  if (!std::equal(op.arguments_.begin(), op.arguments_.end(), arguments.begin())) {
                    return false;
                  }
                  // Filter out all devices which have the exact operation
                  // already scheduled
                  devices.erase(std::remove_if(devices.begin(), devices.end(),
                                               [&op](auto d) {
                                                 return find(op.devices_.begin(), op.devices_.end(),
                                                             d) != op.devices_.end();
                                               }),
                                devices.end());
                  return devices.empty();
                }) == ongoing_operations_.end()) {
      bluetooth::log::debug("New operation id {} added", latest_operation_id_);
      ongoing_operations_.emplace_back(latest_operation_id_++, group_id, is_autonomous, opcode,
                                       arguments, devices);
    }
  }

  void MuteUnmute(std::variant<RawAddress, int> addr_or_group_id, bool mute) {
    std::vector<uint8_t> arg;

    uint8_t opcode = mute ? kControlPointOpcodeMute : kControlPointOpcodeUnmute;

    if (std::holds_alternative<RawAddress>(addr_or_group_id)) {
      VolumeControllerDevice* dev =
              volume_control_devices_.FindByAddress(std::get<RawAddress>(addr_or_group_id));
      if (dev != nullptr) {
        bluetooth::log::debug("Address: {}: isReady: {}", dev->address, dev->IsReady());
        std::vector<RawAddress> devices = {dev->address};
        RemoveNotStartedPendingOperations(devices, bluetooth::groups::kGroupUnknown,
                                          {kControlPointOpcodeMute, kControlPointOpcodeUnmute});
        if (IsMuteOrUnmuteRequired(dev, mute)) {
          PrepareVolumeControlOperation(devices, bluetooth::groups::kGroupUnknown, false, opcode,
                                        arg);
        }
      }
    } else {
      /* Handle group change */
      auto group_id = std::get<int>(addr_or_group_id);
      bluetooth::log::debug("group: {}", group_id);
      std::vector<RawAddress> devices = volume_control_devices_.getGroupDevicesAddresses(group_id);
      if (devices.empty()) {
        bluetooth::log::error("group id: {} has no devices", group_id);
        return;
      }

      RemoveNotStartedPendingOperations(devices, group_id,
                                        {kControlPointOpcodeMute, kControlPointOpcodeUnmute});

      bool muteNotChanged = false;
      bool deviceNotReady = false;
      devices.clear();
      for (auto groupDevice : volume_control_devices_.getGroupDevices(group_id)) {
        if (IsMuteOrUnmuteRequired(groupDevice, mute)) {
          devices.push_back(groupDevice->address);
        } else {
          muteNotChanged = muteNotChanged ? muteNotChanged : (groupDevice->mute == mute);
          deviceNotReady = deviceNotReady ? deviceNotReady : !groupDevice->IsReady();
        }
      }

      if (devices.empty()) {
        bluetooth::log::debug(
                "No need to update mute for group id: {} . muteNotChanged: {}, deviceNotReady: {}",
                group_id, muteNotChanged, deviceNotReady);
        return;
      }

      PrepareVolumeControlOperation(devices, group_id, false, opcode, arg);
    }

    StartQueueOperation();
  }

  void Mute(std::variant<RawAddress, int> addr_or_group_id) override {
    bluetooth::log::debug("");
    MuteUnmute(addr_or_group_id, true /* mute */);
  }

  void UnMute(std::variant<RawAddress, int> addr_or_group_id) override {
    bluetooth::log::debug("");
    MuteUnmute(addr_or_group_id, false /* mute */);
  }

  void SetVolume(std::variant<RawAddress, int> addr_or_group_id, uint8_t volume) override {
    std::vector<uint8_t> arg({volume});
    uint8_t opcode = kControlPointOpcodeSetAbsoluteVolume;

    if (std::holds_alternative<RawAddress>(addr_or_group_id)) {
      bluetooth::log::debug("Address: {}:", std::get<RawAddress>(addr_or_group_id));
      VolumeControllerDevice* dev =
              volume_control_devices_.FindByAddress(std::get<RawAddress>(addr_or_group_id));
      if (dev != nullptr) {
        bluetooth::log::debug("Address: {}: isReady: {}", dev->address, dev->IsReady());
        std::vector<RawAddress> devices = {dev->address};
        RemoveNotStartedPendingOperations(
                devices, bluetooth::groups::kGroupUnknown,
                {kControlPointOpcodeRelativeVolumeDown, kControlPointOpcodeRelativeVolumeUp,
                 kControlPointOpcodeSetAbsoluteVolume});
        if (IsSetAbsoluteVolumeRequired(dev, volume)) {
          PrepareVolumeControlOperation(devices, bluetooth::groups::kGroupUnknown, false, opcode,
                                        arg);
        }
      }
    } else {
      /* Handle group change */
      auto group_id = std::get<int>(addr_or_group_id);
      bluetooth::log::debug("group_id: {}, vol: {}", group_id, volume);
      std::vector<RawAddress> devices = volume_control_devices_.getGroupDevicesAddresses(group_id);
      if (devices.empty()) {
        bluetooth::log::error("group id: {} has no devices", group_id);
        return;
      }

      RemoveNotStartedPendingOperations(
              devices, group_id,
              {kControlPointOpcodeRelativeVolumeDown, kControlPointOpcodeRelativeVolumeUp,
               kControlPointOpcodeSetAbsoluteVolume});

      bool volumeNotChanged = false;
      bool deviceNotReady = false;
      devices.clear();
      for (auto groupDevice : volume_control_devices_.getGroupDevices(group_id)) {
        if (IsSetAbsoluteVolumeRequired(groupDevice, volume)) {
          devices.push_back(groupDevice->address);
        } else {
          volumeNotChanged = volumeNotChanged ? volumeNotChanged : (groupDevice->volume == volume);
          deviceNotReady = deviceNotReady ? deviceNotReady : !groupDevice->IsReady();
        }
      }

      if (devices.empty()) {
        bluetooth::log::debug(
                "No need to update volume for group id: {} . volumeNotChanged: {}, "
                "deviceNotReady: {}",
                group_id, volumeNotChanged, deviceNotReady);
        return;
      }

      PrepareVolumeControlOperation(devices, group_id, false, opcode, arg);
    }

    StartQueueOperation();
  }

  /* Methods to operate on Volume Control Offset Service (VOCS) */
  void GetExtAudioOutVolumeOffset(const RawAddress& address, uint8_t ext_output_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("no such device!");
      return;
    }

    device->GetExtAudioOutVolumeOffset(ext_output_id, chrc_read_callback_static, nullptr);
  }

  void SetExtAudioOutVolumeOffset(const RawAddress& address, uint8_t ext_output_id,
                                  int16_t offset_val) override {
    std::vector<uint8_t> arg(2);
    uint8_t* ptr = arg.data();
    UINT16_TO_STREAM(ptr, offset_val);
    ext_audio_out_control_point_helper(address, ext_output_id, kVolumeOffsetControlPointOpcodeSet,
                                       &arg);
  }

  void GetExtAudioOutLocation(const RawAddress& address, uint8_t ext_output_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("no such device!");
      return;
    }

    device->GetExtAudioOutLocation(ext_output_id, chrc_read_callback_static, nullptr);
  }

  void SetExtAudioOutLocation(const RawAddress& address, uint8_t ext_output_id,
                              uint32_t location) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("no such device!");
      return;
    }

    device->SetExtAudioOutLocation(ext_output_id, location);
  }

  void GetExtAudioOutDescription(const RawAddress& address, uint8_t ext_output_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("no such device!");
      return;
    }

    device->GetExtAudioOutDescription(ext_output_id, chrc_read_callback_static, nullptr);
  }

  void SetExtAudioOutDescription(const RawAddress& address, uint8_t ext_output_id,
                                 std::string descr) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("no such device!");
      return;
    }

    device->SetExtAudioOutDescription(ext_output_id, descr);
  }

  /* Methods to operate on Audio Input Service (AIS) */
  void GetExtAudioInState(const RawAddress& address, uint8_t ext_input_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      return;
    }

    device->GetExtAudioInState(ext_input_id, chrc_read_callback_static, nullptr);
  }

  void GetExtAudioInStatus(const RawAddress& address, uint8_t ext_input_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      return;
    }

    device->GetExtAudioInStatus(ext_input_id, chrc_read_callback_static, nullptr);
  }

  void GetExtAudioInType(const RawAddress& address, uint8_t ext_input_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      return;
    }

    device->GetExtAudioInType(ext_input_id, chrc_read_callback_static, nullptr);
  }

  void GetExtAudioInGainProps(const RawAddress& address, uint8_t ext_input_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      return;
    }

    device->GetExtAudioInGainProps(ext_input_id, chrc_read_callback_static, nullptr);
  }

  void GetExtAudioInDescription(const RawAddress& address, uint8_t ext_input_id) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      return;
    }

    device->GetExtAudioInDescription(ext_input_id, chrc_read_callback_static, nullptr);
  }

  void SetExtAudioInDescription(const RawAddress& address, uint8_t ext_input_id,
                                std::string descr) override {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      return;
    }

    device->SetExtAudioInDescription(ext_input_id, descr);
  }

  void SetExtAudioInGainSetting(const RawAddress& address, uint8_t ext_input_id,
                                int8_t gain_setting) override {
    std::vector<uint8_t> arg({(uint8_t)gain_setting});
    bluetooth::log::info("{}, input_id={:#x} gain_setting={:#x}", address, ext_input_id,
                         gain_setting);

    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      callbacks_->OnExtAudioInSetGainSettingFailed(address, ext_input_id);
      return;
    }

    if (!device->ExtAudioInControlPointOperation(
                ext_input_id, kVolumeInputControlPointOpcodeSetGain, &arg,
                [](uint16_t connection_id, tGATT_STATUS status, uint16_t handle, uint16_t /*len*/,
                   const uint8_t* /*value*/, void* data) {
                  if (instance) {
                    instance->OnExtAudioInCPWrite(connection_id, status, handle,
                                                  kVolumeInputControlPointOpcodeSetGain,
                                                  PTR_TO_INT(data));
                  }
                },
                INT_TO_PTR(ext_input_id))) {
      callbacks_->OnExtAudioInSetGainSettingFailed(address, ext_input_id);
    }
  }

  void SetExtAudioInGainMode(const RawAddress& address, uint8_t ext_input_id,
                             bluetooth::aics::GainMode gain_mode) override {
    bluetooth::log::info("{}, input_id={:#x} gain_mode={:#x}", address, ext_input_id, gain_mode);

    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      callbacks_->OnExtAudioInSetGainModeFailed(address, ext_input_id);
      return;
    }

    if (!device->ExtAudioInControlPointOperation(
                ext_input_id,
                gain_mode == bluetooth::aics::GainMode::AUTOMATIC
                        ? kVolumeInputControlPointOpcodeSetAutoGainMode
                        : kVolumeInputControlPointOpcodeSetManualGainMode,
                nullptr,
                [](uint16_t connection_id, tGATT_STATUS status, uint16_t handle, uint16_t /*len*/,
                   const uint8_t* /*value*/, void* data) {
                  if (instance) {
                    instance->OnExtAudioInCPWrite(connection_id, status, handle,
                                                  kVolumeInputControlPointOpcodeSetAutoGainMode,
                                                  PTR_TO_INT(data));
                  }
                },
                INT_TO_PTR(ext_input_id))) {
      callbacks_->OnExtAudioInSetGainModeFailed(address, ext_input_id);
    }
  }

  void SetExtAudioInMute(const RawAddress& address, uint8_t ext_input_id,
                         bluetooth::aics::Mute mute) override {
    bluetooth::log::info("{}, input_id={:#x}, mute={:#x}", address, ext_input_id, mute);

    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("{}, no such device!", address);
      callbacks_->OnExtAudioInSetMuteFailed(address, ext_input_id);
      return;
    }

    if (!device->ExtAudioInControlPointOperation(
                ext_input_id,
                mute == bluetooth::aics::Mute::MUTED ? kVolumeInputControlPointOpcodeMute
                                                     : kVolumeInputControlPointOpcodeUnmute,
                nullptr,
                [](uint16_t connection_id, tGATT_STATUS status, uint16_t handle, uint16_t /*len*/,
                   const uint8_t* /*value*/, void* data) {
                  if (instance) {
                    instance->OnExtAudioInCPWrite(connection_id, status, handle,
                                                  kVolumeInputControlPointOpcodeMute,
                                                  PTR_TO_INT(data));
                  }
                },
                INT_TO_PTR(ext_input_id))) {
      callbacks_->OnExtAudioInSetMuteFailed(address, ext_input_id);
    }
  }

  void CleanUp() {
    bluetooth::log::debug("");
    volume_control_devices_.Disconnect(app_id_);
    volume_control_devices_.Clear();
    ongoing_operations_.clear();
    BTA_GATTC_AppDeregister(app_id_);
  }

  void OnGroupAddedCb(const RawAddress& address, const bluetooth::Uuid& uuid, int group_id) {
    bluetooth::log::debug("address: {}, uuid: {}, group_id: {}", address, uuid.ToString(),
                          group_id);
    /* We are interested in the groups which are in the context of CAP */
    if (uuid != bluetooth::le_audio::uuid::kCapServiceUuid) {
      return;
    }

    verify_device_ready(address, group_id);
  }

  void OnGroupMemberAddedCb(const RawAddress& address, int group_id) {
    bluetooth::log::debug("address: {}, group_id: {}", address, group_id);
    verify_device_ready(address, group_id);
  }

private:
  AppId app_id_;
  bluetooth::vcp::VolumeControllerCallbacks* callbacks_;
  VolumeControllerDevices volume_control_devices_;

  /* Used to track volume control operations */
  std::list<VolumeOperation> ongoing_operations_;
  int latest_operation_id_;

  static constexpr uint64_t kOperationMonitorTimeoutMs = 3000;

  void verify_device_ready(const RawAddress& address, int group_id) {
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("Skipping unknown device {}", address);
      return;
    }

    bluetooth::log::debug("{}, isReady {}", device->address, device->IsReady());
    if (device->IsReady()) {
      return;
    }

    device->group_id = group_id;
    // VerifyReady sets the device_ready flag if all remaining GATT operations
    // are completed and group id is known
    if (device->VerifyReady()) {
      device_ready(device);
    }
  }

  void verify_device_ready(VolumeControllerDevice* device, uint16_t handle) {
    bluetooth::log::debug("{}, isReady {}", device->address, device->IsReady());
    if (device->IsReady()) {
      return;
    }

    device->group_id = DeviceGroups::Get()->GetGroupId(device->address,
                                                       bluetooth::le_audio::uuid::kCapServiceUuid);

    if (device->group_id == bluetooth::groups::kGroupUnknown &&
        bluetooth::common::IsPtsTestMode()) {
      // Fix PTS VCP/VC tests by adding device to DeviceGroups, normally added by CSIS or LeAudio
      DeviceGroups::Get()->AddDevice(device->address, bluetooth::le_audio::uuid::kCapServiceUuid);
    }

    // VerifyReady sets the device_ready flag if all remaining GATT operations
    // are completed and group id is known
    if (device->VerifyReady(handle)) {
      device_ready(device);
    }
  }

  void device_ready(VolumeControllerDevice* device) {
    bluetooth::log::info("Outstanding reads completed and group id is known");

    if (com_android_bluetooth_flags_vcp_handle_redundant_disconnects()) {
      device->connecting_actively = false;
    }

    callbacks_->OnDeviceAvailable(device->address, device->group_id, device->audio_offsets.Size(),
                                  device->audio_inputs.Size());
    callbacks_->OnConnectionState(ConnectionState::CONNECTED, device->address);

    // once profile connected we can notify current states
    callbacks_->OnVolumeStateChanged(device->address, device->volume, device->mute, device->flags,
                                     true);

    device->EnqueueRemainingRequests(app_id_, chrc_read_callback_static,
                                     chrc_multi_read_callback_static, OnGattWriteCccStatic);
  }

  void device_cleanup_helper(VolumeControllerDevice* device, bool notify) {
    device->Disconnect(app_id_);

    RemoveDeviceFromOperationList(device->address);
    device->mtu_ = GATT_DEF_BLE_MTU_SIZE;

    if (notify) {
      callbacks_->OnConnectionState(ConnectionState::DISCONNECTED, device->address);
    }
  }

  void devices_control_point_helper(const std::vector<RawAddress>& devices, uint8_t opcode,
                                    const std::vector<uint8_t>* arg, int operation_id = -1) {
    volume_control_devices_.ControlPointOperation(
            devices, opcode, arg,
            [](tCONN_ID connection_id, tGATT_STATUS status, uint16_t handle, uint16_t /*len*/,
               const uint8_t* /*value*/, void* data) {
              if (instance) {
                instance->OnWriteControlResponse(connection_id, status, handle, data);
              }
            },
            INT_TO_PTR(operation_id));
  }

  void ext_audio_out_control_point_helper(const RawAddress& address, uint8_t ext_output_id,
                                          uint8_t opcode, const std::vector<uint8_t>* arg) {
    bluetooth::log::info("{} id={:#x} op={:#x}", address, ext_output_id, opcode);
    VolumeControllerDevice* device = volume_control_devices_.FindByAddress(address);
    if (!device) {
      bluetooth::log::error("no such device!");
      return;
    }
    device->ExtAudioOutControlPointOperation(
            ext_output_id, opcode, arg,
            [](tCONN_ID connection_id, tGATT_STATUS status, uint16_t handle, uint16_t /*len*/,
               const uint8_t* /*value*/, void* data) {
              if (instance) {
                instance->OnExtAudioOutCPWrite(connection_id, status, handle, data);
              }
            },
            nullptr);
  }

  static void chrc_read_callback_static(tCONN_ID conn_id, tGATT_STATUS status, uint16_t handle,
                                        uint16_t len, uint8_t* value, void* data) {
    if (instance) {
      instance->OnCharacteristicValueChanged(conn_id, status, handle, len, value, data, false);
    }
  }

  static void chrc_multi_read_callback_static(uint16_t conn_id, tGATT_STATUS status,
                                              tBTA_GATTC_MULTI& handles, uint16_t total_len,
                                              uint8_t* value, void* data) {
    if (!instance) {
      return;
    }

    if (status != GATT_SUCCESS) {
      bluetooth::log::error("conn_id={:#} multi read failed {:#x}", conn_id, status);
      instance->OnCharacteristicValueChanged(conn_id, status, 0, 0, nullptr, nullptr, false);
      return;
    }

    size_t position = 0;
    int index = 0;
    while (position < total_len) {
      if (index >= handles.num_attr || index >= GATT_MAX_READ_MULTI_HANDLES) {
        bluetooth::log::error("Received more values than requested attributes");
        break;
      }
      if (position + 2 > total_len) {
        bluetooth::log::warn("Multi read was too long, length truncated conn_id: {:#x}", conn_id);
        break;
      }
      uint8_t* ptr = value + position;
      uint16_t len;
      STREAM_TO_UINT16(len, ptr);
      uint16_t hdl = handles.handles[index];

      if (position + 2 + len > total_len) {
        bluetooth::log::warn(
                "Multi read was too long, value truncated conn_id: {:#x} handle: {:#x}, position: "
                "{:#x}, len: {:#x}, total_len: {:#x}, data: {}",
                conn_id, hdl, position, len, total_len, base::HexEncode(value, total_len));
        break;
      }

      instance->OnCharacteristicValueChanged(conn_id, status, hdl, len, ptr,
                                             (index == (handles.num_attr - 1)) ? data : nullptr,
                                             false);
      position += len + 2; /* skip the length of data */
      index++;
    }

    if (handles.num_attr != index) {
      bluetooth::log::warn("Attempted to read {} handles, but received just {} values",
                           +handles.num_attr, index);
    }
  }
};

class DeviceGroupsCallbacksImpl : public DeviceGroupsCallbacks {
public:
  void OnGroupAdded(const RawAddress& address, const bluetooth::Uuid& uuid, int group_id) override {
    if (instance) {
      instance->OnGroupAddedCb(address, uuid, group_id);
    }
  }

  void OnGroupMemberAdded(const RawAddress& address, int group_id) override {
    if (instance) {
      instance->OnGroupMemberAddedCb(address, group_id);
    }
  }

  void OnGroupRemoved(const bluetooth::Uuid& /*uuid*/, int /*group_id*/) override {}

  void OnGroupMemberRemoved(const RawAddress& /*address*/, int /*group_id*/) override {}

  void OnGroupAddFromStorage(const RawAddress& /*address*/, const bluetooth::Uuid& /*uuid*/,
                             int /*group_id*/) override {}
};

class DeviceGroupsCallbacksImpl;
DeviceGroupsCallbacksImpl deviceGroupsCallbacksImpl;

const tBTA_GATTC_CBACK vcp_callbacks = {
        .p_open_cb =
                [](tCONN_ID conn_id, tGATT_STATUS status, AppId app_id,
                   const RawAddress& remote_bda, tBT_TRANSPORT transport) {
                  if (instance) {
                    instance->OnGattConnected(status, conn_id, app_id, remote_bda, transport);
                  }
                },
        .p_close_cb =
                [](tCONN_ID conn_id, tGATT_STATUS /*status*/, AppId app_id,
                   const RawAddress& remote_bda, tBT_TRANSPORT /*transport*/,
                   tGATT_DISCONN_REASON reason) {
                  if (instance) {
                    instance->OnGattDisconnected(conn_id, app_id, remote_bda, reason);
                  }
                },
        .p_search_cmpl_cb =
                [](tCONN_ID conn_id, tGATT_STATUS status) {
                  if (instance) {
                    instance->OnServiceSearchComplete(conn_id, status);
                  }
                },
        .p_srvc_disc_done_cb =
                [](const RawAddress& remote_bda) {
                  if (instance) {
                    instance->OnServiceDiscDoneEvent(remote_bda);
                  }
                },
        .p_notif_cb =
                [](tCONN_ID conn_id, const RawAddress& /*remote_bda*/, uint16_t handle,
                   uint16_t len, const uint8_t* value, bool is_notify, uint16_t /*cid*/,
                   bool /*maybe_truncated*/) {
                  if (instance) {
                    if (!is_notify || len > GATT_MAX_ATTR_LEN) {
                      bluetooth::log::error("rejected p_notif_cb is_notify={}, len={}", is_notify,
                                            static_cast<int>(len));
                      return;
                    }
                    instance->OnNotificationEvent(conn_id, handle, len,
                                                  const_cast<uint8_t*>(value));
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
                    tBTM_STATUS encryption_status;
                    if (get_security_client_interface().BTM_IsEncrypted(remote_bda,
                                                                        BT_TRANSPORT_LE)) {
                      encryption_status = tBTM_STATUS::BTM_SUCCESS;
                    } else {
                      encryption_status = tBTM_STATUS::BTM_FAILED_ON_SECURITY;
                    }
                    instance->OnEncryptionComplete(remote_bda, encryption_status);
                  }
                },
        .p_cfg_mtu_cb =
                [](tCONN_ID conn_id, uint16_t mtu, tGATT_STATUS /*status*/) {
                  if (instance) {
                    instance->OnMtuChanged(conn_id, mtu);
                  }
                },
};

}  // namespace

void VolumeController::Initialize(bluetooth::vcp::VolumeControllerCallbacks* callbacks) {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  if (instance) {
    bluetooth::log::error("Already initialized!");
    return;
  }

  device_group_callbacks = &deviceGroupsCallbacksImpl;
  instance = new VolumeControllerImpl(callbacks);
}

bool VolumeController::IsRunning() { return instance; }

VolumeController* VolumeController::Get(void) {
  bluetooth::log::assert_that(instance != nullptr, "assert failed: instance != nullptr");
  return instance;
}

void VolumeController::AddFromStorage(const RawAddress& address) {
  if (!instance) {
    bluetooth::log::error("Not initialized yet");
    return;
  }

  instance->AddFromStorage(address);
}

void VolumeController::CleanUp() {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  if (!instance) {
    bluetooth::log::error("Not initialized!");
    return;
  }

  VolumeControllerImpl* ptr = instance;
  instance = nullptr;

  ptr->CleanUp();

  delete ptr;
}

void VolumeController::DebugDump(int fd) {
  std::scoped_lock<std::mutex> lock(instance_mutex);
  dprintf(fd, "Volume Control Manager:\n");
  if (instance) {
    instance->Dump(fd);
  }
  dprintf(fd, "\n");
}
