/*
 * Copyright 2019 The Android Open Source Project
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

#include <vector>

#include "base/functional/callback.h"
#include "stack/include/btm_status.h"

namespace bluetooth {
namespace shim {

/*******************************************************************************
 *
 * Function         BTM_ClearEventFilter
 *
 * Description      Clears the event filter in the controller
 *
 * Returns          Return btm status
 *
 ******************************************************************************/
tBTM_STATUS BTM_ClearEventFilter(void);

/*******************************************************************************
 *
 * Function         BTM_DisconnectAllAcls
 *
 * Description      Disconnects all of the ACL connections
 *
 * Returns          Return btm status
 *
 ******************************************************************************/
tBTM_STATUS BTM_DisconnectAllAcls(void);

/*******************************************************************************
 *
 * Function        BTM_AllowWakeByHid
 *
 * Description     Allow the device to be woken by HID devices
 *
 * Parameters      std::vector of RawAddress
 *
 *******************************************************************************/
tBTM_STATUS BTM_AllowWakeByHid(const std::vector<RawAddress>& classic_hid_devices,
                               const std::vector<std::pair<RawAddress, uint8_t>>& le_hid_devices);

/*******************************************************************************
 *
 * Function         BTM_SetSuspendState
 *
 * Description      Set the suspend state
 *
 * Parameters       whether we're suspending or not
 *
 *******************************************************************************/
tBTM_STATUS BTM_SetSuspendState(bool suspend);

/*******************************************************************************
 *
 * Function         BTM_BleResetId
 *
 * Description      Resets the local BLE keys
 *
 *******************************************************************************/
tBTM_STATUS BTM_BleResetId(void);

/*******************************************************************************
 *
 * Function         BTM_BleGetNumberOfAdvertisingInstancesInUse
 *
 * Description      Obtains the number of BLE advertising instances in use
 *
 * Returns          Return the number of BLE advertising instances in use
 *******************************************************************************/
size_t BTM_BleGetNumberOfAdvertisingInstancesInUse(void);

}  // namespace shim
}  // namespace bluetooth
