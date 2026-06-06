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

// Implement a fake backend for system properties.
// Mocking the system properties is not very straightforward because
// application can depend either on the root APIs defined in bionic libc, or wrapper definitions
// in libbase. Bionic is not enabled for host platforms, libbase provides a fake host backend
// using the same APIs in this case. Luckily all symbols are defined weak.

#include <cstring>
#include <mutex>
#include <set>
#include <string>

#define PROP_VALUE_MAX 92

struct prop_info {
  std::string key;
  mutable std::string value;
  mutable uint32_t serial;

  prop_info(char const* key, char const* value) : key(key), value(value), serial(0) {}
};

struct prop_info_cmp {
  using is_transparent = void;
  bool operator()(const prop_info& lhs, const prop_info& rhs) const { return lhs.key < rhs.key; }
  bool operator()(std::string_view lhs, const prop_info& rhs) const { return lhs < rhs.key; }
  bool operator()(const prop_info& lhs, std::string_view rhs) const { return lhs.key < rhs; }
};

static std::set<prop_info, prop_info_cmp> g_properties;
static std::mutex g_properties_mutex;

extern "C" {

const prop_info* __system_property_find(const char* key);
void __system_property_read_callback(const prop_info* pi,
                                     void (*callback)(void* cookie, const char* key,
                                                      const char* value, uint32_t serial),
                                     void* cookie);
int __system_property_get(const char* key, char* value);
int __system_property_set(const char* key, const char* value);

const prop_info* __system_property_find(const char* key) {
  std::lock_guard<std::mutex> lock(g_properties_mutex);
  auto it = g_properties.find(key);
  if (it != g_properties.end()) {
    return &*it;
  }
  return nullptr;
}

void __system_property_read_callback(const prop_info* pi,
                                     void (*callback)(void* cookie, const char* key,
                                                      const char* value, uint32_t serial),
                                     void* cookie) {
  std::lock_guard<std::mutex> lock(g_properties_mutex);
  callback(cookie, pi->key.c_str(), pi->value.c_str(), pi->serial);
}

int __system_property_get(const char* key, char* value) {
  std::lock_guard<std::mutex> lock(g_properties_mutex);
  auto it = g_properties.find(key);

  if (it == g_properties.end()) {
    *value = '\0';
    return 0;
  }

  snprintf(value, PROP_VALUE_MAX, "%s", it->value.c_str());
  return strlen(value);
}

int __system_property_set(const char* key, const char* value) {
  if (key == nullptr || *key == '\0') {
    return -1;
  }
  if (value == nullptr) {
    value = "";
  }
  if (strlen(value) >= PROP_VALUE_MAX) {
    return -1;
  }

  // This implementation intentionally does not check the 'ro.' prefix for read only properties.
  // The same method will be used to set the prop_info value for tests.

  std::lock_guard<std::mutex> lock(g_properties_mutex);
  auto [it, success] = g_properties.emplace(key, value);

  if (!success) {
    it->value = value;
    it->serial++;
  }

  return 0;
}

}  // extern "C"
