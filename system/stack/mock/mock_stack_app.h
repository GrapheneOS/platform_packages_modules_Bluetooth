/*
 * Copyright 2026 The Android Open Source Project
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

/*
 * Generated mock file from original source file
 *   Functions generated:26
 *
 *  mockcify.pl ver 0.5.0
 */

#include <cstdint>
#include <functional>
#include <string>

// Original included files, if any

#include <bluetooth/types/address.h>
#include <bluetooth/types/bt_transport.h>
#include <bluetooth/types/uuid.h>

#include "stack/include/stack_app.h"

// Original usings
using bluetooth::Uuid;

using namespace bluetooth;

// Mocked compile conditionals, if any

namespace test {
namespace mock {
namespace stack_app {

// Name: appRegister
// Params: const Uuid& app_uuid128, std::string name, stack::AppCallbacks* p_cb_info,
// bool eatt_support Return: AppId
struct appRegister {
  static AppId return_value;
  std::function<AppId(const Uuid& app_uuid128, const std::string& name,
                      const stack::AppCallbacks* p_cb_info, bool eatt_support)>
          body{[](const Uuid& /* app_uuid128 */, const std::string& /* name */,
                  const stack::AppCallbacks* /* p_cb_info */,
                  bool /* eatt_support */) { return return_value; }};
  AppId operator()(const Uuid& app_uuid128, const std::string& name,
                   const stack::AppCallbacks* p_cb_info, bool eatt_support) {
    return body(app_uuid128, name, p_cb_info, eatt_support);
  }
};
extern struct appRegister appRegister;

// Name: appDeregister
// Params: AppId app_id
// Return: void
struct appDeregister {
  std::function<void(AppId app_id)> body{[](AppId /* app_id */) {}};
  void operator()(AppId app_id) { body(app_id); }
};
extern struct appDeregister appDeregister;

}  // namespace stack_app
}  // namespace mock
}  // namespace test

// END mockcify generation
