/*
 * Copyright (C) 2024 The Android Open Source Project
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
#include <hardware/bt_vcp_controller.h>

#include <memory>

#include "rust/cxx.h"
#include "topshim/btif/btif_shim.h"

namespace bluetooth {
namespace topshim {
namespace rust {

class VolumeControlIntf {
public:
  VolumeControlIntf(vcp::VolumeControllerInterface* intf) : intf_(intf) {}

  void init(/*VolumeControlCallbacks* callbacks*/);
  void cleanup();
  void connect(RawAddress addr);
  void disconnect(RawAddress addr);
  void remove_device(RawAddress addr);
  void set_volume(int group_id, uint8_t volume);

private:
  vcp::VolumeControllerInterface* intf_;
};

std::unique_ptr<VolumeControlIntf> GetVolumeControlProfile(const BtIntf& intf);

}  // namespace rust
}  // namespace topshim
}  // namespace bluetooth
