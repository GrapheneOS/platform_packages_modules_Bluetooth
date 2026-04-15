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

#include "topshim/sysprop/sysprop_shim.h"

#include <bluetooth/sysprop_utils.h>

#include <string>

#include "src/sysprop.rs.h"

namespace bluetooth {
namespace topshim {
namespace rust {

int32_t get_system_property_int32(const ::rust::String& property_name, int32_t default_value) {
  std::string name{property_name};
  std::optional<std::string> result = bluetooth::os::GetSystemProperty(name);
  if (result) {
    return stoi(*result, nullptr);
  } else {
    return default_value;
  }
}

bool get_system_property_bool(const ::rust::String& property_name, bool default_value) {
  return bluetooth::os::GetSystemPropertyBool(std::string(property_name), default_value);
}

}  // namespace rust
}  // namespace topshim
}  // namespace bluetooth
