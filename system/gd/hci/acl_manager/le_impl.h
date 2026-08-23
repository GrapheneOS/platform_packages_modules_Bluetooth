/*
 * Copyright (C) 2020 The Android Open Source Project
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
#include <bluetooth/metrics/bluetooth_event.h>
#include <bluetooth/metrics/os_metrics.h>
#include <bluetooth/storage/config_keys.h>
#include <bluetooth/storage/storage_module.h>
#include <bluetooth/sysprop.h>
#include <bluetooth/types/uuid.h>
#include <com_android_bluetooth_flags.h>

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "common/bind.h"
#include "common/le_conn_params.h"
#include "hci/acl_manager/assembler.h"
#include "hci/acl_manager/classic_acl_count_provider.h"
#include "hci/acl_manager/le_acl_connection.h"
#include "hci/acl_manager/le_connection_callbacks.h"
#include "hci/acl_manager/le_connection_management_callbacks.h"
#include "hci/acl_manager/round_robin_scheduler.h"
#include "hci/controller.h"
#include "hci/hci_interface.h"
#include "hci/hci_packets.h"
#include "hci/le_address_manager.h"
#include "macros.h"
#include "main/shim/helpers.h"
#include "os/alarm.h"
#include "os/handler.h"
#include "stack/include/btm_ble_api_types.h"

extern bool btm_random_pseudo_to_identity_addr(RawAddress* random_pseudo,
                                               tBLE_ADDR_TYPE* p_identity_addr_type);

extern bool btm_identity_addr_to_random_pseudo(RawAddress* bd_addr, tBLE_ADDR_TYPE* p_addr_type,
                                               bool refresh);

namespace bluetooth {
namespace hci {
namespace acl_manager {

using common::BindOnce;

constexpr uint16_t kConnIntervalMin = 0x0018;
constexpr uint16_t kConnIntervalMax = 0x0028;
constexpr uint16_t kConnLatency = 0x0000;
constexpr uint16_t kSupervisionTimeout = 0x01f4;
constexpr uint16_t kScanIntervalFast = 0x0060;          /* 30 ~ 60 ms (use 60)  = 96 *0.625 */
constexpr uint16_t kScanWindowFast = 0x0030;            /* 30 ms = 48 *0.625 */
constexpr uint16_t kScanWindow2mFast = 0x0018;          /* 15 ms = 24 *0.625 */
constexpr uint16_t kScanWindowCodedFast = 0x0018;       /* 15 ms = 24 *0.625 */
constexpr uint16_t kScanIntervalSlow = 0x0800;          /* 1.28 s = 2048 *0.625 */
constexpr uint16_t kScanWindowSlow = 0x00C0;            /* 120 ms = 192 *0.625 */
constexpr uint16_t kScanIntervalSystemSuspend = 0x0400; /* 640 ms = 1024 * 0.625 */
constexpr uint16_t kScanWindowSystemSuspend = 0x0012;   /* 11.25ms = 18 * 0.625 */
constexpr uint8_t kDefaultPhys = 0x00; /* All GFSK PHYs */
constexpr uint8_t PHY_LE_NO_PACKET = 0x00;
constexpr uint8_t PHY_LE_1M = 0x01;
constexpr uint8_t PHY_LE_2M = 0x02;
constexpr uint8_t PHY_LE_CODED = 0x04;
constexpr bool kEnableBlePrivacy = true;
constexpr bool kEnableBleOnlyInit1mPhy = false;

static const std::string kPropertyMinConnInterval = "bluetooth.core.le.min_connection_interval";
static const std::string kPropertyMaxConnInterval = "bluetooth.core.le.max_connection_interval";
static const std::string kPropertyConnLatency = "bluetooth.core.le.connection_latency";
static const std::string kPropertyConnSupervisionTimeout =
        "bluetooth.core.le.connection_supervision_timeout";
static const std::string kPropertyConnScanIntervalSystemSuspend =
        "bluetooth.core.le.connection_scan_interval_system_suspend";
static const std::string kPropertyConnScanWindowSystemSuspend =
        "bluetooth.core.le.connection_scan_window_system_suspend";
static const std::string kPropertyEnableBlePrivacy = "bluetooth.core.gap.le.privacy.enabled";

constexpr Uuid UUID_ASCS("184E");
constexpr Uuid UUID_BASS("184F");

enum class ConnectabilityState {
  DISARMED = 0,
  ARMING = 1,
  ARMED = 2,
  DISARMING = 3,
};

enum class ConnectionMode { RELAXED = 0, AGGRESSIVE = 1, AGGRESSIVE_ISO = 2 };

inline std::string connectability_state_machine_text(const ConnectabilityState& state) {
  switch (state) {
    CASE_RETURN_TEXT(ConnectabilityState::DISARMED);
    CASE_RETURN_TEXT(ConnectabilityState::ARMING);
    CASE_RETURN_TEXT(ConnectabilityState::ARMED);
    CASE_RETURN_TEXT(ConnectabilityState::DISARMING);
  }
}

struct le_acl_connection {
  le_acl_connection(AddressWithType remote_address,
                    std::unique_ptr<LeAclConnection> pending_connection,
                    AclConnection::QueueDownEnd* queue_down_end, os::Handler* handler)
      : remote_address_(remote_address),
        pending_connection_(std::move(pending_connection)),
        assembler_(new acl_manager::assembler(remote_address, queue_down_end, handler)) {}
  ~le_acl_connection() { delete assembler_; }
  AddressWithType remote_address_;
  std::unique_ptr<LeAclConnection> pending_connection_;
  acl_manager::assembler* assembler_;
  LeConnectionManagementCallbacks* le_connection_management_callbacks_ = nullptr;
};

struct le_impl : public bluetooth::hci::LeAddressManagerCallback {
  struct ProximityThresholds {
    int8_t path_loss_threshold;
    int8_t rssi_threshold;

    bool IsFiltering() const {
      return path_loss_threshold != kPathLossThresholdNoFiltering ||
             rssi_threshold != kRssiThresholdNoFiltering;
    }
  };

  le_impl(HciInterface& hci_layer, Controller& controller, os::Handler* handler,
          RoundRobinScheduler& round_robin_scheduler, storage::StorageModule& storage_module,
          bool crash_on_unknown_handle,
          acl_manager::ClassicAclCountProvider& classic_acl_count_provider)
      : hci_layer_(hci_layer),
        controller_(controller),
        round_robin_scheduler_(round_robin_scheduler),
        storage_module_(storage_module),
        classic_acl_count_provider_(classic_acl_count_provider) {
    handler_ = handler;
    connections.crash_on_unknown_handle_ = crash_on_unknown_handle;
    le_acl_connection_interface_ = hci_layer_.GetLeAclConnectionInterface(
            handler_->BindOn(this, &le_impl::on_le_event),
            handler_->BindOn(this, &le_impl::on_le_disconnect),
            handler_->BindOn(this, &le_impl::on_le_read_remote_version_information));
    le_address_manager_ = new LeAddressManager(
            common::Bind(&le_impl::enqueue_command, common::Unretained(this)), handler_,
            controller.GetMacAddress(), controller.GetLeFilterAcceptListSize(),
            controller.GetLeResolvingListSize(), &controller_);
  }

  ~le_impl() override {
    if (address_manager_registered) {
      le_address_manager_->UnregisterSync(this);
    }
    delete le_address_manager_;
    hci_layer_.PutLeAclConnectionInterface();
    connections.reset();
  }

  void on_le_event(const LeMetaEventView& event_packet) {
    SubeventCode code = event_packet.GetSubeventCode();
    switch (code) {
      case SubeventCode::CONNECTION_COMPLETE:
      case SubeventCode::ENHANCED_CONNECTION_COMPLETE: {
        uint16_t handle = kIllegalConnectionHandle;
        ErrorCode status = ErrorCode::SUCCESS;
        if (code == SubeventCode::CONNECTION_COMPLETE) {
          auto connection_complete = LeConnectionCompleteView::Create(event_packet);
          log::assert_that(connection_complete.IsValid(),
                           "assert failed: connection_complete.IsValid()");
          handle = connection_complete.GetConnectionHandle();
          status = connection_complete.GetStatus();
        } else {  // code == SubeventCode::ENHANCED_CONNECTION_COMPLETE
          auto enhanced_conn_complete = LeEnhancedConnectionCompleteView::Create(event_packet);
          log::assert_that(enhanced_conn_complete.IsValid(),
                           "assert failed: enhanced_conn_complete.IsValid()");
          handle = enhanced_conn_complete.GetConnectionHandle();
          status = enhanced_conn_complete.GetStatus();
        }

        if (status == ErrorCode::SUCCESS && round_robin_scheduler_.IsRegistered(handle)) {
          /**
           * There is already an ACL connection with the same handle, so this either could be a
           * dupe, or a disconnection is in progress. So, it is wise to wait for the disconnection
           * to complete before proceeding.
           */
          log::warn(
                  "Connection already exists with the same handle ({}), waiting for "
                  "disconnection to complete before proceeding, event: {}",
                  handle, SubeventCodeText(code));

          // Push to be handled later
          if (pending_connection_complete_events_.find(handle) !=
              pending_connection_complete_events_.end()) {
            log::warn("Event already pending for handle: {}.", handle);
          }
          pending_connection_complete_events_.emplace(handle, event_packet);
          return;  // our work here is done, the event will be processed later
        }

        on_le_connection_complete(event_packet);
        break;
      }
      case SubeventCode::CONNECTION_UPDATE_COMPLETE:
        on_le_connection_update_complete(event_packet);
        break;
      case SubeventCode::PHY_UPDATE_COMPLETE:
        on_le_phy_update_complete(event_packet);
        break;
      case SubeventCode::DATA_LENGTH_CHANGE:
        on_data_length_change(event_packet);
        break;
      case SubeventCode::DATA_LENGTH_CHANGE_V2:
        on_data_length_change_v2(event_packet);
        break;
      case SubeventCode::REMOTE_CONNECTION_PARAMETER_REQUEST:
        on_remote_connection_parameter_request(event_packet);
        break;
      case SubeventCode::LE_SUBRATE_CHANGE:
        on_le_subrate_change(event_packet);
        break;
      default:
        log::fatal("Unhandled event code {}", SubeventCodeText(code));
    }
  }

private:
  static constexpr uint16_t kIllegalConnectionHandle = 0xffff;
  // Stores the connection_complete events which are not processed immediately because another
  // connection with same handle is already available, suspecting a disconnection is in progress.
  std::map<uint16_t, LeMetaEventView> pending_connection_complete_events_;
  struct {
  private:
    std::map<uint16_t, le_acl_connection> le_acl_connections_;
    mutable std::mutex le_acl_connections_guard_;
    LeConnectionManagementCallbacks* find_callbacks(uint16_t handle) {
      auto connection = le_acl_connections_.find(handle);
      if (connection == le_acl_connections_.end()) {
        return nullptr;
      }
      return connection->second.le_connection_management_callbacks_;
    }
    void remove(uint16_t handle) {
      auto connection = le_acl_connections_.find(handle);
      if (connection != le_acl_connections_.end()) {
        if (connection->second.pending_connection_) {
          connection->second.pending_connection_->ClearEventCallbacks();
        }
        connection->second.le_connection_management_callbacks_ = nullptr;
        le_acl_connections_.erase(handle);
      }
    }

  public:
    bool crash_on_unknown_handle_ = false;
    size_t size() const {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      return le_acl_connections_.size();
    }
    bool is_empty() const {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      return le_acl_connections_.empty();
    }
    void reset() {
      std::map<uint16_t, le_acl_connection> le_acl_connections{};
      {
        std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
        le_acl_connections = std::move(le_acl_connections_);
      }
      le_acl_connections.clear();
    }
    void invalidate(uint16_t handle) {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      remove(handle);
    }
    void execute(uint16_t handle,
                 const std::function<void(LeConnectionManagementCallbacks* callbacks)>& execute,
                 bool remove_afterwards = false) {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      auto callbacks = find_callbacks(handle);
      if (callbacks != nullptr) {
        execute(callbacks);
      } else {
        log::assert_that(!crash_on_unknown_handle_, "Received command for unknown handle:0x{:x}",
                         handle);
      }
      if (remove_afterwards) {
        remove(handle);
      }
    }
    bool send_packet_upward(
            uint16_t handle,
            const std::function<void(struct acl_manager::assembler* assembler)>& cb) {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      auto connection = le_acl_connections_.find(handle);
      if (connection != le_acl_connections_.end()) {
        cb(connection->second.assembler_);
      }
      return connection != le_acl_connections_.end();
    }
    void add(uint16_t handle, const AddressWithType& remote_address,
             std::unique_ptr<LeAclConnection> pending_connection,
             AclConnection::QueueDownEnd* queue_end, os::Handler* handler,
             LeConnectionManagementCallbacks* le_connection_management_callbacks) {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      auto emplace_pair = le_acl_connections_.emplace(
              std::piecewise_construct, std::forward_as_tuple(handle),
              std::forward_as_tuple(remote_address, std::move(pending_connection), queue_end,
                                    handler));
      log::assert_that(emplace_pair.second,
                       "assert failed: emplace_pair.second");  // Make sure the connection is unique
      emplace_pair.first->second.le_connection_management_callbacks_ =
              le_connection_management_callbacks;
    }

    std::unique_ptr<LeAclConnection> record_peripheral_data_and_extract_pending_connection(
            uint16_t handle, DataAsPeripheral data) {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      auto connection = le_acl_connections_.find(handle);
      if (connection != le_acl_connections_.end() && connection->second.pending_connection_.get()) {
        connection->second.pending_connection_->UpdateRoleSpecificData(data);
        return std::move(connection->second.pending_connection_);
      } else {
        return nullptr;
      }
    }

    uint16_t HACK_get_handle(Address address) const {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      for (auto it = le_acl_connections_.begin(); it != le_acl_connections_.end(); it++) {
        if (it->second.remote_address_.GetAddress() == address) {
          return it->first;
        }
      }
      return kIllegalConnectionHandle;
    }

    AddressWithType getAddressWithType(uint16_t handle) {
      std::unique_lock<std::mutex> lock(le_acl_connections_guard_);
      auto it = le_acl_connections_.find(handle);
      if (it != le_acl_connections_.end()) {
        return it->second.remote_address_;
      }
      AddressWithType empty(Address::kEmpty, AddressType::RANDOM_DEVICE_ADDRESS);
      return empty;
    }

    bool alreadyConnected(AddressWithType address_with_type) {
      for (auto it = le_acl_connections_.begin(); it != le_acl_connections_.end(); it++) {
        if (it->second.remote_address_ == address_with_type) {
          return true;
        }
      }
      return false;
    }
  } connections;

  std::string connection_mode_to_string(ConnectionMode connection_mode) {
    switch (connection_mode) {
      case ConnectionMode::RELAXED:
        return "RELAXED";
      case ConnectionMode::AGGRESSIVE:
        return "AGGRESSIVE";
      case ConnectionMode::AGGRESSIVE_ISO:
        return "AGGRESSIVE_ISO";
      default:
        return "UNKNOWN";
    }
  }

public:
  void enqueue_command(std::unique_ptr<CommandBuilder> command_packet) {
    hci_layer_.EnqueueCommand(std::move(command_packet),
                              handler_->BindOnce(&LeAddressManager::OnCommandComplete,
                                                 common::Unretained(le_address_manager_)));
  }

  bool send_packet_upward(uint16_t handle,
                          const std::function<void(struct acl_manager::assembler* assembler)>& cb) {
    return connections.send_packet_upward(handle, cb);
  }

  void report_le_connection_failure(AddressWithType address, ErrorCode status) {
    le_client_handler_->Post(common::BindOnce(&LeConnectionCallbacks::OnLeConnectFail,
                                              common::Unretained(le_client_callbacks_), address,
                                              status));
  }

  void set_connectability_state(ConnectabilityState state) {
    log::debug("{} --> {}", connectability_state_machine_text(connectability_state_),
               connectability_state_machine_text(state));
    connectability_state_ = state;
    if (state == ConnectabilityState::DISARMED && pause_connection) {
      le_address_manager_->AckPause(this);
    }
  }

  // connection canceled by LeAddressManager.OnPause(), will auto reconnect by
  // LeAddressManager.OnResume()
  void on_le_connection_canceled_on_pause() {
    log::assert_that(pause_connection, "Connection must be paused to ack the le address manager");
    arm_on_resume_ = true;
    set_connectability_state(ConnectabilityState::DISARMED);
  }

  void on_common_le_connection_complete(AddressWithType address_with_type) {
    auto connecting_addr_with_type = connecting_le_.find(address_with_type);
    if (connecting_addr_with_type == connecting_le_.end()) {
      log::warn("No prior connection request for {}", address_with_type);
    }
    connecting_le_.clear();

    direct_connect_remove(address_with_type);
  }

  void on_le_connection_complete(const LeMetaEventView& packet) {
    ErrorCode status;
    Address address;
    AddressType peer_address_type;
    Role role;
    AddressWithType remote_address;
    uint16_t handle, conn_interval, conn_latency, supervision_timeout;

    if (packet.GetSubeventCode() == SubeventCode::CONNECTION_COMPLETE) {
      LeConnectionCompleteView connection_complete = LeConnectionCompleteView::Create(packet);
      log::assert_that(connection_complete.IsValid(),
                       "assert failed: connection_complete.IsValid()");
      status = connection_complete.GetStatus();
      address = connection_complete.GetPeerAddress();
      peer_address_type = connection_complete.GetPeerAddressType();
      role = connection_complete.GetRole();
      handle = connection_complete.GetConnectionHandle();
      conn_interval = connection_complete.GetConnInterval();
      conn_latency = connection_complete.GetConnLatency();
      supervision_timeout = connection_complete.GetSupervisionTimeout();
      remote_address = AddressWithType(address, peer_address_type);
    } else if (packet.GetSubeventCode() == SubeventCode::ENHANCED_CONNECTION_COMPLETE) {
      LeEnhancedConnectionCompleteView connection_complete =
              LeEnhancedConnectionCompleteView::Create(packet);
      log::assert_that(connection_complete.IsValid(),
                       "assert failed: connection_complete.IsValid()");
      status = connection_complete.GetStatus();
      address = connection_complete.GetPeerAddress();
      peer_address_type = connection_complete.GetPeerAddressType();
      role = connection_complete.GetRole();
      handle = connection_complete.GetConnectionHandle();
      conn_interval = connection_complete.GetConnInterval();
      conn_latency = connection_complete.GetConnLatency();
      supervision_timeout = connection_complete.GetSupervisionTimeout();
      AddressType remote_address_type;
      switch (peer_address_type) {
        case AddressType::PUBLIC_DEVICE_ADDRESS:
        case AddressType::PUBLIC_IDENTITY_ADDRESS:
          remote_address_type = AddressType::PUBLIC_DEVICE_ADDRESS;
          break;
        case AddressType::RANDOM_DEVICE_ADDRESS:
        case AddressType::RANDOM_IDENTITY_ADDRESS:
          remote_address_type = AddressType::RANDOM_DEVICE_ADDRESS;
          break;
      }
      remote_address = AddressWithType(address, remote_address_type);
    } else {
      log::fatal("Bad subevent code:{:02x}", packet.GetSubeventCode());
      return;
    }

    bluetooth::metrics::LogMetricLeConnectionStatus(address, true /* is_connect */, status);

    const bool in_filter_accept_list = is_device_in_accept_list(remote_address);

    if (role == hci::Role::CENTRAL) {
      set_connectability_state(ConnectabilityState::DISARMED);
      if (status == ErrorCode::UNKNOWN_CONNECTION && pause_connection) {
        on_le_connection_canceled_on_pause();
        return;
      }
      if (status == ErrorCode::UNKNOWN_CONNECTION && arm_on_disarm_) {
        arm_on_disarm_ = false;
        arm_connectability();
        return;
      }
      on_common_le_connection_complete(remote_address);
      if (status == ErrorCode::UNKNOWN_CONNECTION) {
        if (remote_address.GetAddress() != Address::kEmpty) {
          log::info("Controller send non-empty address field:{}", remote_address.GetAddress());
        }
        // direct connect canceled due to connection timeout, start background connect
        create_le_connection(remote_address, false, false, false);
        return;
      }

      arm_on_resume_ = false;
      ready_to_unregister = true;
      remove_device_from_accept_list(remote_address);

      if (!accept_list.empty()) {
        AddressWithType empty(Address::kEmpty, AddressType::RANDOM_DEVICE_ADDRESS);
        handler_->Post(common::BindOnce(&le_impl::create_le_connection, common::Unretained(this),
                                        empty, false, false, false, kPathLossThresholdNoFiltering,
                                        kRssiThresholdNoFiltering));
      }

      if (le_client_handler_ == nullptr) {
        log::error("No callbacks to call");
        return;
      }

      if (status != ErrorCode::SUCCESS) {
        report_le_connection_failure(remote_address, status);
        return;
      }
    } else {
      log::info("Received connection complete with Peripheral role");
      if (le_client_handler_ == nullptr) {
        log::error("No callbacks to call");
        return;
      }

      if (status != ErrorCode::SUCCESS) {
        std::string error_code = ErrorCodeText(status);
        log::warn("Received on_le_connection_complete with error code {}", error_code);
        report_le_connection_failure(remote_address, status);
        return;
      }

      if (in_filter_accept_list) {
        log::info("Received incoming connection of device in filter accept_list, {}",
                  remote_address);
        direct_connect_remove(remote_address);
        remove_device_from_accept_list(remote_address);
      }
    }

    if (!check_connection_parameters(conn_interval, conn_interval, conn_latency,
                                     supervision_timeout)) {
      log::error("Receive connection complete with invalid connection parameters");
      return;
    }
    auto role_specific_data = initialize_role_specific_data(role);
    auto queue = std::make_shared<AclConnection::Queue>(10);
    auto queue_down_end = queue->GetDownEnd();
    round_robin_scheduler_.Register(RoundRobinScheduler::ConnectionType::LE, handle, queue);
    std::unique_ptr<LeAclConnection> connection(
            new LeAclConnection(std::move(queue), le_acl_connection_interface_, handle,
                                role_specific_data, remote_address));
    connection->peer_address_with_type_ = AddressWithType(address, peer_address_type);
    connection->interval_ = conn_interval;
    connection->latency_ = conn_latency;
    connection->supervision_timeout_ = supervision_timeout;
    connection->in_filter_accept_list_ = in_filter_accept_list;
    connection->locally_initiated_ = (role == hci::Role::CENTRAL);

    log::info("addr={}, conn_interval={}", remote_address, conn_interval);

    if (packet.GetSubeventCode() == SubeventCode::ENHANCED_CONNECTION_COMPLETE) {
      LeEnhancedConnectionCompleteView connection_complete =
              LeEnhancedConnectionCompleteView::Create(packet);
      log::assert_that(connection_complete.IsValid(),
                       "assert failed: connection_complete.IsValid()");

      connection->local_resolvable_private_address_ =
              connection_complete.GetLocalResolvablePrivateAddress();
      connection->peer_resolvable_private_address_ =
              connection_complete.GetPeerResolvablePrivateAddress();
    }

    auto connection_callbacks = connection->GetEventCallbacks([this](uint16_t handle) {
      this->connections.invalidate(handle);
      if (round_robin_scheduler_.IsRegistered(handle)) {
        log::warn("Unregistering scheduler for invalidated handle {}", handle);
        round_robin_scheduler_.Unregister(handle);
      }
    });

    if (std::holds_alternative<DataAsUninitializedPeripheral>(role_specific_data)) {
      // the OnLeConnectSuccess event will be sent after receiving the On Advertising Set Terminated
      // event, since we need it to know what local_address / advertising set the peer connected to.
      // In the meantime, we store it as a pending_connection.
      connections.add(handle, remote_address, std::move(connection), queue_down_end, handler_,
                      connection_callbacks);
    } else {
      connections.add(handle, remote_address, nullptr, queue_down_end, handler_,
                      connection_callbacks);
      le_client_handler_->Post(common::BindOnce(&LeConnectionCallbacks::OnLeConnectSuccess,
                                                common::Unretained(le_client_callbacks_),
                                                remote_address, std::move(connection)));
    }
    if (le_address_manager_->RotatingAddress() && !controller_.IsRpaGenerationSupported() &&
        role == hci::Role::CENTRAL) {
      le_address_manager_->PrepareToRotateAddress();
    }
  }

  RoleSpecificData initialize_role_specific_data(Role role) {
    if (role == hci::Role::CENTRAL) {
      return DataAsCentral{le_address_manager_->GetInitiatorAddress()};
    } else if (controller_.SupportsBleExtendedAdvertising() ||
               controller_.IsSupported(hci::OpCode::LE_MULTI_ADVT)) {
      // when accepting connection, we must obtain the address from the advertiser.
      // When we receive "set terminated event", we associate connection handle with advertiser
      // address
      return DataAsUninitializedPeripheral{};
    } else {
      // the exception is if we only support legacy advertising - here, our current address is also
      // our advertised address
      return DataAsPeripheral{
              le_address_manager_->GetInitiatorAddress(),
              {},
              true /* For now, ignore non-discoverable legacy advertising TODO(b/254314964) */};
    }
  }

  static constexpr bool kRemoveConnectionAfterwards = true;
  void on_le_disconnect(uint16_t handle, ErrorCode reason) {
    AddressWithType remote_address = connections.getAddressWithType(handle);
    bool event_also_routes_to_other_receivers = connections.crash_on_unknown_handle_;
    connections.crash_on_unknown_handle_ = false;
    connections.execute(
            handle,
            [=, this](LeConnectionManagementCallbacks* callbacks) {
              round_robin_scheduler_.Unregister(handle);
              callbacks->OnDisconnection(reason);
            },
            kRemoveConnectionAfterwards);
    connections.crash_on_unknown_handle_ = event_also_routes_to_other_receivers;

    if (background_connections_.count(remote_address) == 1) {
      log::info("re-add device to accept list");
      arm_on_resume_ = true;
      auto thresholds = background_connections_[remote_address];
      add_device_to_accept_list(remote_address, thresholds.path_loss_threshold,
                                thresholds.rssi_threshold);
    }

    bluetooth::metrics::LogMetricLeConnectionStatus(remote_address.GetAddress(),
                                                    false /* is_connect */, reason);

    tBLE_BD_ADDR legacy_addr = ToLegacyAddressWithType(remote_address);
    if (remote_address.IsRpa() &&
        btm_random_pseudo_to_identity_addr(&legacy_addr.bda, &legacy_addr.type)) {
      log::info("connection with pseudo address is disconnected");

      legacy_addr.type &= ~BLE_ADDR_TYPE_ID_BIT;
      AddressWithType identity_addr = ToAddressWithTypeFromLegacy(legacy_addr);

      if (background_connections_.contains(identity_addr)) {
        log::info("re-add device to accept list with identity address");
        arm_on_resume_ = true;
        auto thresholds = background_connections_[identity_addr];
        add_device_to_accept_list(identity_addr, thresholds.path_loss_threshold,
                                  thresholds.rssi_threshold);
      }
    }

    // Check & process if there is any pending connection_complete event for this handle.
    auto it = pending_connection_complete_events_.find(handle);
    if (it != pending_connection_complete_events_.end()) {
      LeMetaEventView event_view = std::move(it->second);
      pending_connection_complete_events_.erase(it);
      handler_->Post(common::BindOnce(&le_impl::on_le_connection_complete, common::Unretained(this),
                                      std::move(event_view)));
    }
  }

  void on_le_connection_update_complete(const LeMetaEventView& view) {
    auto complete_view = LeConnectionUpdateCompleteView::Create(view);
    if (!complete_view.IsValid()) {
      log::error("Received on_le_connection_update_complete with invalid packet");
      return;
    }
    auto handle = complete_view.GetConnectionHandle();
    if (!round_robin_scheduler_.IsRegistered(handle)) {
      log::error("This LE link has not existed");
      return;
    }
    connections.execute(handle, [=](LeConnectionManagementCallbacks* callbacks) {
      callbacks->OnConnectionUpdate(complete_view.GetStatus(), complete_view.GetConnInterval(),
                                    complete_view.GetConnLatency(),
                                    complete_view.GetSupervisionTimeout());
    });
  }

  void on_le_phy_update_complete(const LeMetaEventView& view) {
    auto complete_view = LePhyUpdateCompleteView::Create(view);
    if (!complete_view.IsValid()) {
      log::error("Received on_le_phy_update_complete with invalid packet");
      return;
    }

    if (complete_view.GetStatus() == hci::ErrorCode::LINK_LAYER_COLLISION) {
      log::info("PHY update procedure collided (0x23), waiting for peer's PHY update to complete");
      return;
    }

    auto handle = complete_view.GetConnectionHandle();
    if (!round_robin_scheduler_.IsRegistered(handle)) {
      log::error("This LE link has not existed");
      return;
    }
    connections.execute(handle, [=](LeConnectionManagementCallbacks* callbacks) {
      callbacks->OnPhyUpdate(complete_view.GetStatus(), complete_view.GetTxPhy(),
                             complete_view.GetRxPhy());
    });
  }

  void on_le_read_remote_version_information(hci::ErrorCode hci_status, uint16_t handle,
                                             uint8_t version, uint16_t manufacturer_name,
                                             uint16_t sub_version) {
    if (!round_robin_scheduler_.IsRegistered(handle)) {
      log::error("This LE link has not existed");
      return;
    }
    connections.execute(handle, [=](LeConnectionManagementCallbacks* callbacks) {
      callbacks->OnReadRemoteVersionInformationComplete(hci_status, version, manufacturer_name,
                                                        sub_version);
    });
  }

  void on_data_length_change(const LeMetaEventView& view) {
    auto data_length_view = LeDataLengthChangeView::Create(view);
    if (!data_length_view.IsValid()) {
      log::error("Invalid packet");
      return;
    }
    auto handle = data_length_view.GetConnectionHandle();
    if (!round_robin_scheduler_.IsRegistered(handle)) {
      log::error("This LE link has not existed");
      return;
    }
    connections.execute(handle, [=](LeConnectionManagementCallbacks* callbacks) {
      callbacks->OnDataLengthChange(
              data_length_view.GetMaxTxOctets(), data_length_view.GetMaxTxTime(),
              data_length_view.GetMaxRxOctets(), data_length_view.GetMaxRxTime(), kDefaultPhys);
    });
  }

  void on_data_length_change_v2(const LeMetaEventView& view) {
    auto data_length_v2_view = LeDataLengthChangeV2View::Create(view);
    if (!data_length_v2_view.IsValid()) {
      log::error("Invalid packet");
      return;
    }
    auto handle = data_length_v2_view.GetConnectionHandle();
    connections.execute(handle, [=](LeConnectionManagementCallbacks* callbacks) {
      callbacks->OnDataLengthChange(
              data_length_v2_view.GetMaxTxOctets(), data_length_v2_view.GetMaxTxTime(),
              data_length_v2_view.GetMaxRxOctets(), data_length_v2_view.GetMaxRxTime(),
              data_length_v2_view.GetPhys());
    });
  }

  void on_remote_connection_parameter_request(const LeMetaEventView& view) {
    auto request_view = LeRemoteConnectionParameterRequestView::Create(view);
    if (!request_view.IsValid()) {
      log::error("Invalid packet");
      return;
    }
    auto handle = request_view.GetConnectionHandle();
    if (!round_robin_scheduler_.IsRegistered(handle)) {
      log::error("This LE link has not existed");
      return;
    }
    connections.execute(handle,
                        [request_view](LeConnectionManagementCallbacks* callbacks) {
                          callbacks->OnParameterUpdateRequest(
                                  request_view.GetIntervalMin(), request_view.GetIntervalMax(),
                                  request_view.GetLatency(), request_view.GetTimeout());
                        });
  }

  void on_le_subrate_change(const LeMetaEventView& view) {
    auto subrate_change_view = LeSubrateChangeView::Create(view);
    if (!subrate_change_view.IsValid()) {
      log::error("Invalid packet");
      return;
    }
    auto handle = subrate_change_view.GetConnectionHandle();
    if (!round_robin_scheduler_.IsRegistered(handle)) {
      log::error("This LE link has not existed");
      return;
    }
    connections.execute(handle, [=](LeConnectionManagementCallbacks* callbacks) {
      callbacks->OnLeSubrateChange(subrate_change_view.GetStatus(),
                                   subrate_change_view.GetSubrateFactor(),
                                   subrate_change_view.GetPeripheralLatency(),
                                   subrate_change_view.GetContinuationNumber(),
                                   subrate_change_view.GetSupervisionTimeout());
    });
  }

  uint16_t HACK_get_handle(Address address) { return connections.HACK_get_handle(address); }

  Address HACK_get_address(uint16_t connection_handle) {
    return connections.getAddressWithType(connection_handle).GetAddress();
  }

  void OnAdvertisingSetTerminated(uint16_t conn_handle, uint8_t adv_set_id,
                                  hci::AddressWithType adv_set_address, bool is_discoverable) {
    auto connection = connections.record_peripheral_data_and_extract_pending_connection(
            conn_handle, DataAsPeripheral{adv_set_address, adv_set_id, is_discoverable});

    if (connection != nullptr) {
      hci::AddressWithType remote_address = connection->GetRemoteAddress();
      if (com_android_bluetooth_flags_private_gatt_peer_address() && adv_set_address.IsNrpa() &&
          !remote_address.IsNrpa()) {
        hci::AddressWithType new_address = le_address_manager_->NewNonResolvableAddress();
        log::warn("Assigning arbitrary address {} to {} since we are using NRPA", new_address,
                  remote_address);
        remote_address = new_address;
        connection->SetAssignedAddress(new_address);
      }

      // Remove one hop from the handling of LE Advertising Set Terminated event.
      // Serialize the OnLeConnectSuccess call as these are on the same thread and handler.
      // This is added to handle the LTK and LE Advertising Set Terminated events in the same
      // order in cases where LTK comes very close to LE Advertising Set Terminated event.
      le_client_callbacks_->OnLeConnectSuccess(remote_address, std::move(connection));
    }
  }

  void direct_connect_add(AddressWithType address_with_type, bool prefer_relax_mode) {
    log::debug("{}, {}", address_with_type, prefer_relax_mode);
    if (prefer_relax_mode) {
      relaxed_direct_connections_.insert(address_with_type);
    }
    if (direct_connections_.find(address_with_type) != direct_connections_.end()) {
      log::verbose("Direct connect already in progress for {}", address_with_type);
      return;
    }
    direct_connections_.insert(address_with_type);
  }

  void cancel_direct_connect(AddressWithType address_with_type) {
    direct_connect_remove(address_with_type);

    if (!background_connections_.contains(address_with_type)) {
      // Upper layers call this method only if they believe there are some background connections
      log::warn("{} no more background connection attempts", address_with_type);
      remove_device_from_accept_list(address_with_type);
      return;
    }

    if (!com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl()) {
      disarm_connectability();
      return;
    }

    auto thresholds = background_connections_[address_with_type];
    auto it = accept_list.find(address_with_type);
    if (it == accept_list.end() ||
        it->second.path_loss_threshold != thresholds.path_loss_threshold ||
        it->second.rssi_threshold != thresholds.rssi_threshold) {
      log::info(
              "Direct connect cancelled, restoring background thresholds for {}: pl={}, "
              "rssi={}",
              address_with_type, thresholds.path_loss_threshold, thresholds.rssi_threshold);
      // Note: add_device_to_accept_list will asynchronously trigger disarm/re-arm
      //       via LeAddressManager to avoid double-cancel races.
      add_device_to_accept_list(address_with_type, thresholds.path_loss_threshold,
                                thresholds.rssi_threshold);
    } else {
      log::info(
              "Direct connect cancelled, thresholds didn't change for {}. Disarming to update "
              "scan parameters.",
              address_with_type);
      disarm_connectability();
    }
  }

  void direct_connect_remove(AddressWithType address_with_type) {
    log::debug("{}", address_with_type);
    direct_connections_.erase(address_with_type);
    relaxed_direct_connections_.erase(address_with_type);
  }

  void add_device_to_accept_list(AddressWithType address_with_type,
                                 int8_t path_loss_threshold = kPathLossThresholdNoFiltering,
                                 int8_t rssi_threshold = kRssiThresholdNoFiltering) {
    metrics::LogMetricLeDeviceInAcceptList(address_with_type.GetAddress(), true /* is_add */);

    if (address_with_type.GetAddress().IsEmpty()) {
      log::warn("Address is empty, return");
      return;
    }

    if (connections.alreadyConnected(address_with_type)) {
      log::info("Device already connected, return");
      return;
    }

    if (!com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl()) {
      if (accept_list.find(address_with_type) != accept_list.end()) {
        log::warn("Device already exists in acceptlist and cannot be added: {}", address_with_type);
        return;
      }

      log::debug("Adding device to accept list {}", address_with_type);
      accept_list[address_with_type] = {path_loss_threshold, rssi_threshold};
      register_with_address_manager();
      le_address_manager_->AddDeviceToFilterAcceptList(
              address_with_type.ToFilterAcceptListAddressType(), address_with_type.GetAddress(),
              kPathLossThresholdNoFiltering, kRssiThresholdNoFiltering);
    } else {
      bool already_in_accept_list = accept_list.find(address_with_type) != accept_list.end();

      if (!already_in_accept_list) {
        log::debug("Adding device to accept list {}", address_with_type);
        accept_list[address_with_type] = {path_loss_threshold, rssi_threshold};
        register_with_address_manager();
        le_address_manager_->AddDeviceToFilterAcceptList(
                address_with_type.ToFilterAcceptListAddressType(), address_with_type.GetAddress(),
                path_loss_threshold, rssi_threshold);
      } else {
        ProximityThresholds old_thresholds = accept_list[address_with_type];

        if (old_thresholds.path_loss_threshold != path_loss_threshold ||
            old_thresholds.rssi_threshold != rssi_threshold) {
          log::info(
                  "Thresholds changed for {}, updating accept list: old(pl={}, rssi={}), "
                  "new(pl={}, "
                  "rssi={})",
                  address_with_type, old_thresholds.path_loss_threshold,
                  old_thresholds.rssi_threshold, path_loss_threshold, rssi_threshold);
          accept_list[address_with_type] = {path_loss_threshold, rssi_threshold};
          le_address_manager_->RemoveDeviceFromFilterAcceptList(
                  address_with_type.ToFilterAcceptListAddressType(),
                  address_with_type.GetAddress());
          le_address_manager_->AddDeviceToFilterAcceptList(
                  address_with_type.ToFilterAcceptListAddressType(), address_with_type.GetAddress(),
                  path_loss_threshold, rssi_threshold);
        }
      }
    }
  }

  bool is_device_in_accept_list(AddressWithType address_with_type) {
    return accept_list.find(address_with_type) != accept_list.end();
  }

  void remove_device_from_accept_list(AddressWithType address_with_type) {
    metrics::LogMetricLeDeviceInAcceptList(address_with_type.GetAddress(), false /* is_add */);
    if (accept_list.find(address_with_type) == accept_list.end()) {
      log::warn("Device not in acceptlist and cannot be removed: {}", address_with_type);
      return;
    }
    accept_list.erase(address_with_type);
    connecting_le_.erase(address_with_type);
    register_with_address_manager();
    le_address_manager_->RemoveDeviceFromFilterAcceptList(
            address_with_type.ToFilterAcceptListAddressType(), address_with_type.GetAddress());
  }

  void clear_filter_accept_list() {
    accept_list.clear();
    register_with_address_manager();
    le_address_manager_->ClearFilterAcceptList();
  }

  void add_device_to_resolving_list(AddressWithType address_with_type,
                                    const std::array<uint8_t, 16>& peer_irk,
                                    const std::array<uint8_t, 16>& local_irk) {
    register_with_address_manager();
    le_address_manager_->AddDeviceToResolvingList(address_with_type.ToPeerAddressType(),
                                                  address_with_type.GetAddress(), peer_irk,
                                                  local_irk);
  }

  void remove_device_from_resolving_list(AddressWithType address_with_type) {
    register_with_address_manager();
    le_address_manager_->RemoveDeviceFromResolvingList(address_with_type.ToPeerAddressType(),
                                                       address_with_type.GetAddress());
  }

  void clear_resolving_list() { le_address_manager_->ClearResolvingList(); }

  void update_connectability_state_after_armed(const ErrorCode& status) {
    switch (connectability_state_) {
      case ConnectabilityState::DISARMED:
      case ConnectabilityState::ARMED:
      case ConnectabilityState::DISARMING:
        log::error("Received connectability arm notification for unexpected state:{} status:{}",
                   connectability_state_machine_text(connectability_state_), ErrorCodeText(status));
        break;
      case ConnectabilityState::ARMING:
        if (status != ErrorCode::SUCCESS) {
          log::error("Le connection state machine armed failed status:{}", ErrorCodeText(status));
        }
        set_connectability_state((status == ErrorCode::SUCCESS) ? ConnectabilityState::ARMED
                                                                : ConnectabilityState::DISARMED);
        log::info("Le connection state machine armed state:{} status:{}",
                  connectability_state_machine_text(connectability_state_), ErrorCodeText(status));
        if (disarmed_while_arming_) {
          disarmed_while_arming_ = false;
          disarm_connectability();
        }
    }
  }

  void on_extended_create_connection(const CommandStatusView& status) {
    log::assert_that(status.IsValid(), "assert failed: status.IsValid()");
    log::assert_that(
            status.GetCommandOpCode() == OpCode::LE_EXTENDED_CREATE_CONNECTION,
            "assert failed: status.GetCommandOpCode() == OpCode::LE_EXTENDED_CREATE_CONNECTION");
    update_connectability_state_after_armed(status.GetStatus());
  }

  void on_create_connection(const CommandStatusView& status) {
    log::assert_that(status.IsValid(), "assert failed: status.IsValid()");
    log::assert_that(status.GetCommandOpCode() == OpCode::LE_CREATE_CONNECTION,
                     "assert failed: status.GetCommandOpCode() == OpCode::LE_CREATE_CONNECTION");
    update_connectability_state_after_armed(status.GetStatus());
  }

  void arm_connectability() {
    if (connectability_state_ != ConnectabilityState::DISARMED) {
      log::error("Attempting to re-arm le connection state machine in unexpected state:{}",
                 connectability_state_machine_text(connectability_state_));
      return;
    }
    if (accept_list.empty()) {
      log::info(
              "Ignored request to re-arm le connection state machine when filter accept list is "
              "empty");
      return;
    }
    AddressWithType empty(Address::kEmpty, AddressType::RANDOM_DEVICE_ADDRESS);
    set_connectability_state(ConnectabilityState::ARMING);
    connecting_le_.clear();
    for (const auto& [address, _] : accept_list) {
      connecting_le_.insert(address);
    }

    uint16_t le_scan_interval =
            android::sysprop::bluetooth::Core::getLeConnectionScanIntervalSlow().value_or(
                    kScanIntervalSlow);
    uint16_t le_scan_window =
            android::sysprop::bluetooth::Core::getLeConnectionScanWindowSlow().value_or(
                    kScanWindowSlow);
    uint16_t le_scan_window_2m = le_scan_window;
    uint16_t le_scan_window_coded = le_scan_window;
    // If there is any direct connection in the connection list, use the fast parameter
    if (!direct_connections_.empty()) {
      le_scan_interval =
              android::sysprop::bluetooth::Core::getLeConnectionScanIntervalFast().value_or(
                      kScanIntervalFast);
      le_scan_window = android::sysprop::bluetooth::Core::getLeConnectionScanWindowFast().value_or(
              kScanWindowFast);
      le_scan_window_2m =
              android::sysprop::bluetooth::Core::getLeConnectionScanWindow2mFast().value_or(
                      kScanWindow2mFast);
      le_scan_window_coded =
              android::sysprop::bluetooth::Core::getLeConnectionScanWindowCodedFast().value_or(
                      kScanWindowCodedFast);
    }
    // Use specific parameters when in system suspend.
    if (system_suspend_) {
      le_scan_interval = os::GetSystemPropertyUint32(kPropertyConnScanIntervalSystemSuspend,
                                                     kScanIntervalSystemSuspend);
      le_scan_window = os::GetSystemPropertyUint32(kPropertyConnScanWindowSystemSuspend,
                                                   kScanWindowSystemSuspend);
      le_scan_window_2m = le_scan_window;
      le_scan_window_coded = le_scan_window;
    }
    is_using_system_suspend_scan_params_ = system_suspend_;

    InitiatorFilterPolicy initiator_filter_policy = InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST;
    OwnAddressType own_address_type = static_cast<OwnAddressType>(
            le_address_manager_->GetInitiatorAddress().GetAddressType());

    uint16_t conn_interval_min;
    uint16_t conn_interval_max;

    bool prefer_relaxed_connection_interval = false;
    for (const auto& address_with_type : direct_connections_) {
      if (relaxed_direct_connections_.count(address_with_type) > 0) {
        log::info(
                "Found device {} in direct connection list that prefers using the relaxed "
                "connection interval",
                address_with_type);
        prefer_relaxed_connection_interval = true;
        break;
      }
    }

    if (prefer_relaxed_connection_interval) {
      conn_interval_min = LeConnectionParameters::GetMinConnIntervalRelaxed();
      conn_interval_max = LeConnectionParameters::GetMaxConnIntervalRelaxed();
      log::debug("conn_interval_min={}, conn_interval_max={}", conn_interval_min,
                 conn_interval_max);
    } else {
      size_t num_classic_acl_connections = classic_acl_count_provider_.GetAclCount();
      size_t num_acl_connections = connections.size();

      log::debug("ACL connection count: Classic={}, LE={}", num_classic_acl_connections,
                 num_acl_connections);

      choose_connection_mode(num_classic_acl_connections + num_acl_connections, &conn_interval_min,
                             &conn_interval_max);
    }

    uint16_t conn_latency = os::GetSystemPropertyUint32(kPropertyConnLatency, kConnLatency);
    uint16_t supervision_timeout =
            os::GetSystemPropertyUint32(kPropertyConnSupervisionTimeout, kSupervisionTimeout);

    log::assert_that(
            check_connection_parameters(conn_interval_min, conn_interval_max, conn_latency,
                                        supervision_timeout),
            "assert failed: check_connection_parameters(conn_interval_min, conn_interval_max, "
            "conn_latency, supervision_timeout)");

    AddressWithType address_with_type = connection_peer_address_with_type_;
    if (initiator_filter_policy == InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST) {
      address_with_type = AddressWithType();
    }

    if (controller_.IsRpaGenerationSupported() &&
        own_address_type != OwnAddressType::PUBLIC_DEVICE_ADDRESS) {
      log::info("Support RPA offload, set own address type RESOLVABLE_OR_RANDOM_ADDRESS");
      own_address_type = OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS;
    }

    if (controller_.IsSupported(OpCode::LE_EXTENDED_CREATE_CONNECTION)) {
      bool only_init_1m_phy =
              android::sysprop::bluetooth::Core::isGapLeConnOnlyInit1mPhyEnabled().value_or(
                      kEnableBleOnlyInit1mPhy);

      uint8_t initiating_phys = PHY_LE_1M;
      std::vector<LeCreateConnPhyScanParameters> parameters = {};
      LeCreateConnPhyScanParameters scan_parameters;
      scan_parameters.scan_interval_ = le_scan_interval;
      scan_parameters.scan_window_ = le_scan_window;
      scan_parameters.conn_interval_min_ = conn_interval_min;
      scan_parameters.conn_interval_max_ = conn_interval_max;
      scan_parameters.conn_latency_ = conn_latency;
      scan_parameters.supervision_timeout_ = supervision_timeout;
      scan_parameters.min_ce_length_ = 0x00;
      scan_parameters.max_ce_length_ = 0x00;
      parameters.push_back(scan_parameters);

      if (controller_.SupportsBle2mPhy() && !only_init_1m_phy) {
        LeCreateConnPhyScanParameters scan_parameters_2m;
        scan_parameters_2m.scan_interval_ = le_scan_interval;
        scan_parameters_2m.scan_window_ = le_scan_window_2m;
        scan_parameters_2m.conn_interval_min_ = conn_interval_min;
        scan_parameters_2m.conn_interval_max_ = conn_interval_max;
        scan_parameters_2m.conn_latency_ = conn_latency;
        scan_parameters_2m.supervision_timeout_ = supervision_timeout;
        scan_parameters_2m.min_ce_length_ = 0x00;
        scan_parameters_2m.max_ce_length_ = 0x00;
        parameters.push_back(scan_parameters_2m);
        initiating_phys |= PHY_LE_2M;
      }
      if (controller_.SupportsBleCodedPhy() && !only_init_1m_phy) {
        LeCreateConnPhyScanParameters scan_parameters_coded;
        scan_parameters_coded.scan_interval_ = le_scan_interval;
        scan_parameters_coded.scan_window_ = le_scan_window_coded;
        scan_parameters_coded.conn_interval_min_ = conn_interval_min;
        scan_parameters_coded.conn_interval_max_ = conn_interval_max;
        scan_parameters_coded.conn_latency_ = conn_latency;
        scan_parameters_coded.supervision_timeout_ = supervision_timeout;
        scan_parameters_coded.min_ce_length_ = 0x00;
        scan_parameters_coded.max_ce_length_ = 0x00;
        parameters.push_back(scan_parameters_coded);
        initiating_phys |= PHY_LE_CODED;
      }

      le_acl_connection_interface_->EnqueueCommand(
              LeExtendedCreateConnectionBuilder::Create(
                      initiator_filter_policy, own_address_type, address_with_type.GetAddressType(),
                      address_with_type.GetAddress(), initiating_phys, parameters),
              handler_->BindOnce(&le_impl::on_extended_create_connection,
                                 common::Unretained(this)));
    } else {
      le_acl_connection_interface_->EnqueueCommand(
              LeCreateConnectionBuilder::Create(
                      le_scan_interval, le_scan_window, initiator_filter_policy,
                      address_with_type.GetAddressType(), address_with_type.GetAddress(),
                      own_address_type, conn_interval_min, conn_interval_max, conn_latency,
                      supervision_timeout, 0x00, 0x00),
              handler_->BindOnce(&le_impl::on_create_connection, common::Unretained(this)));
    }
  }

  bool accept_list_contains_only_le_audio_devices() {
    if (accept_list.empty()) {
      return false;
    }

    // If found ASCS/BASS UUID in database cache, it is a lea device and reconnection scenario
    for (const auto& [address, _] : accept_list) {
      std::optional<std::vector<Uuid>> uuids =
              storage_module_.GetDeviceByLegacyKey(address.GetAddress()).GetServiceUuidsLe();
      if (!uuids.has_value() || std::find_if(uuids->begin(), uuids->end(), [](const Uuid& uuid) {
                                  return (uuid == UUID_ASCS) || (uuid == UUID_BASS);
                                }) == uuids->end()) {
        log::verbose("{} does not support LE audio", address.GetAddress());
        return false;
      } else {
        log::verbose("{} support LE audio", address.GetAddress());
      }
    }
    return true;
  }

  // Choose which connection mode should be used based on the number of ongoing ACL connections.
  // According to the connection mode, connection interval min/max values are set.
  void choose_connection_mode(size_t num_acl_connections, uint16_t* conn_interval_min,
                              uint16_t* conn_interval_max) {
    ConnectionMode connection_mode = ConnectionMode::RELAXED;

    uint32_t aggressive_connection_threshold = LeConnectionParameters::GetAggressiveConnThreshold();
    uint32_t iso_aggressive_connection_threshold =
            LeConnectionParameters::GetLeIsoAggressiveConnThreshold();

    log::debug(
            "num_acl_connections={}, aggressive_connection_threshold={}, "
            "iso_aggressive_connection_threshold={}",
            num_acl_connections, aggressive_connection_threshold,
            iso_aggressive_connection_threshold);

    if (num_acl_connections < aggressive_connection_threshold) {
      connection_mode = ConnectionMode::AGGRESSIVE;
    }

    if (num_acl_connections < iso_aggressive_connection_threshold &&
        accept_list_contains_only_le_audio_devices()) {
      connection_mode = ConnectionMode::AGGRESSIVE_ISO;
    }

    switch (connection_mode) {
      case ConnectionMode::AGGRESSIVE_ISO:
        *conn_interval_min = LeConnectionParameters::GetMinConnIntervalLeIsoAggressive();
        *conn_interval_max = LeConnectionParameters::GetMaxConnIntervalLeIsoAggressive();
        break;
      case ConnectionMode::AGGRESSIVE:
        *conn_interval_min = LeConnectionParameters::GetMinConnIntervalAggressive();
        *conn_interval_max = LeConnectionParameters::GetMaxConnIntervalAggressive();
        break;
      case ConnectionMode::RELAXED:
      default:
        *conn_interval_min = LeConnectionParameters::GetMinConnIntervalRelaxed();
        *conn_interval_max = LeConnectionParameters::GetMaxConnIntervalRelaxed();
        break;
    }
    log::info("Connection mode: {}", connection_mode_to_string(connection_mode));
    log::debug("conn_interval_min={}, conn_interval_max={}", *conn_interval_min,
               *conn_interval_max);
  }

  void disarm_connectability() {
    switch (connectability_state_) {
      case ConnectabilityState::ARMED:
        log::info("Disarming LE connection state machine with create connection cancel");
        set_connectability_state(ConnectabilityState::DISARMING);
        le_acl_connection_interface_->EnqueueCommand(
                LeCreateConnectionCancelBuilder::Create(),
                handler_->BindOnce(&le_impl::on_create_connection_cancel_complete,
                                   common::Unretained(this)));
        break;

      case ConnectabilityState::ARMING:
        log::info("Queueing cancel connect until after connection state machine is armed");
        disarmed_while_arming_ = true;
        break;
      case ConnectabilityState::DISARMING:
      case ConnectabilityState::DISARMED:
        log::error("Attempting to disarm le connection state machine in unexpected state:{}",
                   connectability_state_machine_text(connectability_state_));
        break;
    }
  }

  void create_le_connection(AddressWithType address_with_type, bool add_to_accept_list,
                            bool is_direct, bool prefer_relax_mode,
                            int8_t path_loss_threshold = kPathLossThresholdNoFiltering,
                            int8_t rssi_threshold = kRssiThresholdNoFiltering) {
    if (le_client_callbacks_ == nullptr) {
      log::error("No callbacks to call");
      return;
    }

    if (connections.alreadyConnected(address_with_type)) {
      log::info("Device already connected, return");
      return;
    }

    tBLE_BD_ADDR legacy_addr = ToLegacyAddressWithType(address_with_type);
    if (address_with_type.GetAddress() != Address::kEmpty &&
        btm_identity_addr_to_random_pseudo(&legacy_addr.bda, &legacy_addr.type, false)) {
      AddressWithType pseudo_addr = ToAddressWithTypeFromLegacy(legacy_addr);
      if (connections.alreadyConnected(pseudo_addr)) {
        log::info(
                "Device already connected as pseudo address. Skip adding public addr to "
                "accept list");
        return;
      }
    }

    bool already_in_accept_list = accept_list.find(address_with_type) != accept_list.end();
    // TODO: Configure default LE connection parameters?
    if (add_to_accept_list) {
      bool in_accept_list_due_to_direct_connect =
              direct_connections_.find(address_with_type) != direct_connections_.end();

      if (!already_in_accept_list ||
          com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl()) {
        int8_t target_path_loss = path_loss_threshold;
        int8_t target_rssi = rssi_threshold;
        if (com_android_bluetooth_flags_rssi_threshold_for_le_conn_impl() &&
            in_accept_list_due_to_direct_connect) {
          target_path_loss = kPathLossThresholdNoFiltering;
          target_rssi = kRssiThresholdNoFiltering;
        }
        add_device_to_accept_list(address_with_type, target_path_loss, target_rssi);
      }

      if (already_in_accept_list && (in_accept_list_due_to_direct_connect || !is_direct) &&
          is_using_system_suspend_scan_params_ == system_suspend_) {
        log::info("Device {} already in accept list. Stop here.", address_with_type);
        return;
      }

      if (is_direct) {
        direct_connect_add(address_with_type, prefer_relax_mode);
      }
    }

    if (!address_manager_registered) {
      auto policy = le_address_manager_->Register(this);
      address_manager_registered = true;

      // Pause connection, wait for set random address complete
      if (policy == LeAddressManager::AddressPolicy::USE_RESOLVABLE_ADDRESS ||
          policy == LeAddressManager::AddressPolicy::USE_NON_RESOLVABLE_ADDRESS) {
        pause_connection = true;
      }
    }

    if (pause_connection) {
      arm_on_resume_ = true;
      return;
    }

    log::verbose("{}, already_in_accept_list: {}, pause_connection {}, state: {}",
                 address_with_type, already_in_accept_list, pause_connection,
                 connectability_state_machine_text(connectability_state_));

    switch (connectability_state_) {
      case ConnectabilityState::ARMED:
      case ConnectabilityState::ARMING:
        if (already_in_accept_list) {
          arm_on_disarm_ = true;
          disarm_connectability();
        } else {
          // Ignored, if we add new device to the filter accept list, create connection command will
          // be sent by OnResume.
          log::debug("Deferred until filter accept list updated create connection state {}",
                     connectability_state_machine_text(connectability_state_));
        }
        break;
      default:
        // If we added to filter accept list then the arming of the le state machine
        // must wait until the filter accept list command has completed
        if (add_to_accept_list) {
          arm_on_resume_ = true;
          log::debug("Deferred until filter accept list has completed");
        } else {
          handler_->CallOn(this, &le_impl::arm_connectability);
        }
        break;
    }
  }

  void cancel_connect(AddressWithType address_with_type) {
    direct_connect_remove(address_with_type);
    // the connection will be canceled by LeAddressManager.OnPause()
    remove_device_from_accept_list(address_with_type);
  }

  void set_privacy_policy_for_initiator_address(LeAddressManager::AddressPolicy address_policy,
                                                AddressWithType fixed_address, Octet16 rotation_irk,
                                                std::chrono::milliseconds minimum_rotation_time,
                                                std::chrono::milliseconds maximum_rotation_time) {
    le_address_manager_->SetPrivacyPolicyForInitiatorAddress(
            address_policy, fixed_address, rotation_irk,
            controller_.SupportsBlePrivacy() &&
                    os::GetSystemPropertyBool(kPropertyEnableBlePrivacy, kEnableBlePrivacy),
            minimum_rotation_time, maximum_rotation_time);
  }

  // TODO(jpawlowski): remove once we have config file abstraction in cert tests
  void set_privacy_policy_for_initiator_address_for_test(
          LeAddressManager::AddressPolicy address_policy, AddressWithType fixed_address,
          Octet16 rotation_irk, std::chrono::milliseconds minimum_rotation_time,
          std::chrono::milliseconds maximum_rotation_time) {
    le_address_manager_->SetPrivacyPolicyForInitiatorAddressForTest(
            address_policy, fixed_address, rotation_irk, minimum_rotation_time,
            maximum_rotation_time);
  }

  void handle_register_le_callbacks(LeConnectionCallbacks* callbacks, os::Handler* handler) {
    log::assert_that(le_client_callbacks_ == nullptr,
                     "assert failed: le_client_callbacks_ == nullptr");
    log::assert_that(le_client_handler_ == nullptr, "assert failed: le_client_handler_ == nullptr");
    le_client_callbacks_ = callbacks;
    le_client_handler_ = handler;
  }

  void handle_unregister_le_callbacks(LeConnectionCallbacks* callbacks,
                                      std::promise<void> promise) {
    log::assert_that(le_client_callbacks_ == callbacks,
                     "Registered le callback entity is different then unregister request");
    le_client_callbacks_ = nullptr;
    le_client_handler_ = nullptr;
    promise.set_value();
  }

  bool check_connection_parameters(uint16_t conn_interval_min, uint16_t conn_interval_max,
                                   uint16_t conn_latency, uint16_t supervision_timeout) {
    if (conn_interval_min < 0x0006 || conn_interval_min > 0x0C80 || conn_interval_max < 0x0006 ||
        conn_interval_max > 0x0C80 || conn_latency > 0x01F3 || supervision_timeout < 0x000A ||
        supervision_timeout > 0x0C80) {
      log::error("Invalid parameter");
      return false;
    }

    // The Maximum interval in milliseconds will be conn_interval_max * 1.25 ms
    // The Timeout in milliseconds will be expected_supervision_timeout * 10 ms
    // The Timeout in milliseconds shall be larger than (1 + Latency) * Interval_Max * 2, where
    // Interval_Max is given in milliseconds.
    uint32_t supervision_timeout_min = (uint32_t)(1 + conn_latency) * conn_interval_max * 2 + 1;
    if (supervision_timeout * 8 < supervision_timeout_min ||
        conn_interval_max < conn_interval_min) {
      log::error("Invalid parameter");
      return false;
    }

    return true;
  }

  void add_device_to_background_connection_list(
          AddressWithType address_with_type,
          int8_t path_loss_threshold = kPathLossThresholdNoFiltering,
          int8_t rssi_threshold = kRssiThresholdNoFiltering) {
    background_connections_[address_with_type] = {path_loss_threshold, rssi_threshold};
  }

  void remove_device_from_background_connection_list(AddressWithType address_with_type) {
    background_connections_.erase(address_with_type);
  }

  void OnPause() override {  // bluetooth::hci::LeAddressManagerCallback
    if (!address_manager_registered) {
      log::warn("Unregistered!");
      return;
    }
    pause_connection = true;
    if (connectability_state_ == ConnectabilityState::DISARMED) {
      le_address_manager_->AckPause(this);
      return;
    }
    arm_on_resume_ = !connecting_le_.empty();
    disarm_connectability();
  }

  void OnResume() override {  // bluetooth::hci::LeAddressManagerCallback
    if (!address_manager_registered) {
      log::warn("Unregistered!");
      return;
    }
    pause_connection = false;
    if (arm_on_resume_) {
      arm_connectability();
    }
    arm_on_resume_ = false;
    le_address_manager_->AckResume(this);
    check_for_unregister();
  }

  void on_create_connection_cancel_complete(const CommandCompleteView& view) {
    auto complete_view = LeCreateConnectionCancelCompleteView::Create(view);
    log::assert_that(complete_view.IsValid(), "assert failed: complete_view.IsValid()");
    if (complete_view.GetStatus() != ErrorCode::SUCCESS) {
      auto status = complete_view.GetStatus();
      std::string error_code = ErrorCodeText(status);
      log::warn("Received on_create_connection_cancel_complete with error code {}", error_code);
      if (pause_connection) {
        log::warn("AckPause");
        le_address_manager_->AckPause(this);
        return;
      }
    }
    if (connectability_state_ != ConnectabilityState::DISARMING) {
      log::error("Attempting to disarm le connection state machine in unexpected state:{}",
                 connectability_state_machine_text(connectability_state_));
    }
  }

  void register_with_address_manager() {
    if (!address_manager_registered) {
      le_address_manager_->Register(this);
      address_manager_registered = true;
      pause_connection = true;
    }
  }

  void check_for_unregister() {
    if (connections.is_empty() && connecting_le_.empty() && address_manager_registered &&
        ready_to_unregister) {
      le_address_manager_->Unregister(this);
      address_manager_registered = false;
      pause_connection = false;
      ready_to_unregister = false;
    }
  }

  void refresh_connection_parameters() {
    if (accept_list.empty()) {
      return;
    }

    // refreshing the connection parameters is done by disarming and re-arming connectability.
    switch (connectability_state_) {
      case ConnectabilityState::ARMED:
      case ConnectabilityState::ARMING:
        arm_on_disarm_ = true;
        disarm_connectability();
        break;
      case ConnectabilityState::DISARMING:
        arm_on_disarm_ = true;
        break;
      case ConnectabilityState::DISARMED:
        arm_connectability();
        break;
    }
  }

  void set_system_suspend_state(bool suspended, std::promise<void> promise) {
    if (system_suspend_ != suspended) {
      system_suspend_ = suspended;
      refresh_connection_parameters();
    }
    promise.set_value();
  }

  void set_default_subrate(uint16_t subrate_min, uint16_t subrate_max, uint16_t max_latency,
                           uint16_t cont_num, uint16_t sup_tout) {
    auto command = LeSetDefaultSubrateBuilder::Create(subrate_min, subrate_max, max_latency,
                                                      cont_num, sup_tout);
    hci_layer_.EnqueueCommand(std::move(command),
                              handler_->BindOnceOn(this,
                                                   &le_impl::on_set_default_subrate_complete));
  }

  void on_set_default_subrate_complete(const CommandCompleteView& view) {
    auto complete_view = LeSetDefaultSubrateCompleteView::Create(view);
    log::assert_that(complete_view.IsValid(), "assert failed: complete_view.IsValid()");
    ErrorCode status = complete_view.GetStatus();
    if (status != ErrorCode::SUCCESS) {
      log::error("Set default subrate failed, status: {}", ErrorCodeText(status));
    }
  }

  HciInterface& hci_layer_;
  Controller& controller_;
  os::Handler* handler_ = nullptr;
  RoundRobinScheduler& round_robin_scheduler_;
  storage::StorageModule& storage_module_;
  LeAddressManager* le_address_manager_ = nullptr;
  LeAclConnectionInterface* le_acl_connection_interface_ = nullptr;
  ClassicAclCountProvider& classic_acl_count_provider_;
  LeConnectionCallbacks* le_client_callbacks_ = nullptr;
  os::Handler* le_client_handler_ = nullptr;
  std::unordered_set<AddressWithType> connecting_le_{};
  bool arm_on_resume_{};
  bool arm_on_disarm_{};
  std::unordered_set<AddressWithType> direct_connections_{};
  std::unordered_set<AddressWithType> relaxed_direct_connections_{};
  // Map of devices that will not be removed from accept list after direct connect timeout
  // to their proximity thresholds
  std::unordered_map<AddressWithType, ProximityThresholds> background_connections_;
  // Map of devices in accept list and their proximity thresholds
  std::unordered_map<AddressWithType, ProximityThresholds> accept_list;
  AddressWithType connection_peer_address_with_type_;  // Direct peer address UNSUPPORTED
  bool address_manager_registered = false;
  bool ready_to_unregister = false;
  bool pause_connection = false;
  bool disarmed_while_arming_ = false;
  bool system_suspend_ = false;
  bool is_using_system_suspend_scan_params_ = false;
  ConnectabilityState connectability_state_{ConnectabilityState::DISARMED};
};

}  // namespace acl_manager
}  // namespace hci
}  // namespace bluetooth
