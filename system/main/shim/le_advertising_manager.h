/*
 * Copyright 2020 The Android Open Source Project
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

/**
 * Gd shim layer to legacy le advertiser
 */
#pragma once

#include "include/hardware/ble_advertiser.h"

namespace bluetooth {
namespace hci {
class LeAdvertisingManager;
}
namespace os {
class Handler;
}

namespace shim {

::BleAdvertiserInterface* get_ble_advertiser_instance();
void init_advertising_manager(hci::LeAdvertisingManager* le_advertising_manager,
                              os::Handler* handler);

}  // namespace shim
}  // namespace bluetooth
