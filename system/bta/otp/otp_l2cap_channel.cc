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

#include "otp/otp_l2cap_channel.h"

#include <bluetooth/log.h>

#include <map>
#include <utility>

#include "otp/otp_types.h"
#include "stack/include/btm_sec_api_types.h"

namespace bluetooth {
namespace otp {

namespace {
std::map<RawAddress, std::weak_ptr<SharedL2capChannel>> device_l2cap_channels;
std::map<uint16_t, std::weak_ptr<SharedL2capChannel>> handle_to_channel;
// Maintain active L2CAP Connection-oriented Channel for 3 seconds after object read finishes
static constexpr uint64_t kL2capInactivityCloseTimeoutMs = 3000;
}  // namespace

SharedL2capChannel::SharedL2capChannel(const RawAddress& address, ConstructorPasskey /*passkey*/)
    : addr_(address) {
  l2cap_close_alarm_ = alarm_new("OtpClientL2capClose");
}

SharedL2capChannel::~SharedL2capChannel() {
  if (l2cap_close_alarm_ != nullptr) {
    alarm_free(l2cap_close_alarm_);
    l2cap_close_alarm_ = nullptr;
  }
  if (gap_handle_ != GAP_INVALID_HANDLE) {
    handle_to_channel.erase(gap_handle_);
    GAP_ConnClose(gap_handle_);
    gap_handle_ = GAP_INVALID_HANDLE;
  }
  device_l2cap_channels.erase(addr_);
}

std::shared_ptr<SharedL2capChannel> SharedL2capChannel::GetOrCreate(const RawAddress& address) {
  auto it = device_l2cap_channels.find(address);
  if (it != device_l2cap_channels.end() && !it->second.expired()) {
    return it->second.lock();
  }
  auto channel = std::make_shared<SharedL2capChannel>(address, ConstructorPasskey{});
  device_l2cap_channels[address] = channel;
  return channel;
}

bool SharedL2capChannel::Connect(OtpL2capClientInterface* client) {
  if (active_client_ != nullptr && active_client_ != client) {
    log::warn("{}, L2CAP CoC channel is currently active with another client", addr_);
    return false;
  }
  active_client_ = client;
  if (alarm_is_scheduled(l2cap_close_alarm_)) {
    alarm_cancel(l2cap_close_alarm_);
  }

  if (gap_handle_ != GAP_INVALID_HANDLE && is_connected_) {
    log::info("{}, Reusing active L2CAP CoC connection, gap_handle={}", addr_, gap_handle_);
    if (client != nullptr) {
      client->OnL2capConnected();
    }
    return true;
  }

  if (gap_handle_ != GAP_INVALID_HANDLE) {
    // Currently connecting
    return true;
  }

  log::info("{}, Connecting L2CAP CoC for OTS, PSM=0x{:04x}", addr_, kOtsL2capPsm);
  tL2CAP_CFG_INFO cfg_info = tL2CAP_CFG_INFO{.mtu = 512};

  gap_handle_ = GAP_ConnOpen("OTS", false, &addr_, kOtsL2capPsm, 514 /* MPS */, cfg_info, nullptr,
                             BTM_SEC_IN_ENCRYPT | BTM_SEC_OUT_ENCRYPT, GapCallbackStatic,
                             BT_TRANSPORT_LE);

  if (gap_handle_ == GAP_INVALID_HANDLE) {
    log::error("{}, Failed to open L2CAP CoC connection", addr_);
    active_client_ = nullptr;
    if (client != nullptr) {
      client->OnL2capConnectFailed();
    }
  } else {
    is_connected_ = false;
    handle_to_channel[gap_handle_] = shared_from_this();
    log::info("{}, L2CAP CoC connection initiated, gap_handle={}", addr_, gap_handle_);
  }
  return true;
}

void SharedL2capChannel::Close(bool closed_by_gap) {
  if (alarm_is_scheduled(l2cap_close_alarm_)) {
    alarm_cancel(l2cap_close_alarm_);
  }
  if (gap_handle_ != GAP_INVALID_HANDLE) {
    log::info("{}, Closing L2CAP CoC, gap_handle={}, closed_by_gap={}", addr_, gap_handle_,
              closed_by_gap);
    uint16_t handle = gap_handle_;
    gap_handle_ = GAP_INVALID_HANDLE;
    is_connected_ = false;
    active_client_ = nullptr;
    handle_to_channel.erase(handle);
    if (!closed_by_gap) {
      GAP_ConnClose(handle);
    }
  }
}

void SharedL2capChannel::ScheduleInactivityClose() {
  active_client_ = nullptr;
  alarm_set_on_mloop(l2cap_close_alarm_, kL2capInactivityCloseTimeoutMs, CloseL2capStatic, this);
}

void SharedL2capChannel::DeregisterClient(OtpL2capClientInterface* client) {
  if (active_client_ == client) {
    ScheduleInactivityClose();
  }
}

void SharedL2capChannel::GapCallbackStatic(uint16_t gap_handle, uint16_t event,
                                           [[maybe_unused]] tGAP_CB_DATA* data) {
  auto it = handle_to_channel.find(gap_handle);
  if (it != handle_to_channel.end()) {
    if (auto channel = it->second.lock()) {
      switch (event) {
        case GAP_EVT_CONN_OPENED: {
          log::info("{}, GAP_EVT_CONN_OPENED: L2CAP CoC connected", channel->addr_);
          channel->is_connected_ = true;
          if (channel->active_client_) {
            channel->active_client_->OnL2capConnected();
          }
          break;
        }

        case GAP_EVT_CONN_CLOSED: {
          log::info("{}, GAP_EVT_CONN_CLOSED: L2CAP CoC connection closed", channel->addr_);
          auto client = channel->active_client_;
          channel->Close(true /* closed_by_gap */);
          if (client) {
            client->OnL2capDisconnected();
          }
          break;
        }

        case GAP_EVT_CONN_DATA_AVAIL: {
          if (channel->active_client_) {
            channel->active_client_->OnL2capDataAvailable(gap_handle);
          }
          break;
        }

        default:
          break;
      }
    } else {
      handle_to_channel.erase(gap_handle);
    }
  }
}

void SharedL2capChannel::CloseL2capStatic(void* data) {
  if (data != nullptr) {
    static_cast<SharedL2capChannel*>(data)->Close();
  }
}

}  // namespace otp
}  // namespace bluetooth
