/*
 * Copyright (C) 2019 The Android Open Source Project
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

#include <android-base/properties.h>
#include <bluetooth/sysprop_utils.h>

namespace bluetooth::os {

std::optional<std::string> GetSystemProperty(const std::string& key) {
  std::string value = android::base::GetProperty(key, "");
  return value.empty() ? std::nullopt : std::optional<std::string>(std::move(value));
}

bool SetSystemProperty(const std::string& key, const std::string& value) {
  return android::base::SetProperty(key, value);
}

}  // namespace bluetooth::os
