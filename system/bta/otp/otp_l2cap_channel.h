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

#include <bluetooth/types/address.h>

#include <memory>

#include "osi/include/alarm.h"
#include "stack/include/gap_api.h"

namespace bluetooth {
namespace otp {

class OtpL2capClientInterface {
public:
  virtual ~OtpL2capClientInterface() = default;
  virtual void OnL2capConnected() = 0;
  virtual void OnL2capDisconnected() = 0;
  virtual void OnL2capConnectFailed() = 0;
  virtual void OnL2capDataAvailable(uint16_t gap_handle) = 0;
};

class SharedL2capChannel : public std::enable_shared_from_this<SharedL2capChannel> {
  struct ConstructorPasskey {
    explicit ConstructorPasskey() = default;
  };

public:
  SharedL2capChannel(const RawAddress& address, ConstructorPasskey);
  ~SharedL2capChannel();

  // Find or create a shared L2CAP channel for the given device address
  static std::shared_ptr<SharedL2capChannel> GetOrCreate(const RawAddress& address);

  // Connect or reuse the L2CAP Connection-oriented Channel
  bool Connect(OtpL2capClientInterface* client);

  // Immediately close the L2CAP channel
  void Close(bool closed_by_gap = false);

  // Release active client and schedule inactivity timer to close the channel
  void ScheduleInactivityClose();

  // Detach a client if it is currently active (called during client destruction)
  void DeregisterClient(OtpL2capClientInterface* client);

  // Dispatch callbacks from GAP
  static void GapCallbackStatic(uint16_t gap_handle, uint16_t event, tGAP_CB_DATA* data);
  static void CloseL2capStatic(void* data);

private:
  RawAddress addr_;
  uint16_t gap_handle_ = GAP_INVALID_HANDLE;
  alarm_t* l2cap_close_alarm_ = nullptr;
  bool is_connected_ = false;
  OtpL2capClientInterface* active_client_ = nullptr;
};

}  // namespace otp
}  // namespace bluetooth
