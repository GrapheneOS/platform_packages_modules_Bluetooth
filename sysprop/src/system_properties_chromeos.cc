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

#include <bluetooth/sysprop_utils.h>
#include <bluetooth/types/string_helpers.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace bluetooth::os {

namespace {

constexpr char kDefaultSyspropsFilePath[] = "/var/lib/bluetooth/sysprops.conf";
constexpr char kAflagSection[] = "Aflags";
constexpr char kSyspropsSection[] = "Sysprops";
constexpr std::string_view kAflagPrefix = "persist.device_config.aconfig_flags.bluetooth.";

std::mutex properties_mutex;
std::once_flag init_flag;

// Default property values for Floss.
std::unordered_map<std::string, std::string> properties = {
        {"bluetooth.profile.avrcp.target.enabled", "true"},
        {"bluetooth.gd.start_timeout", "12000"},
        {"bluetooth.gd.stop_timeout", "12000"},
        /* HCI Reset timeout: 10s + Default cleanup timeout: 1s = 11s */
        {"bluetooth.cleanup_timeout", "11000"},
};

void ParseConfigFile(const std::string& file_path) {
  std::ifstream config_file(file_path);
  if (!config_file.is_open()) {
    return;
  }

  std::string line;
  std::string section;
  while (std::getline(config_file, line)) {
    line = common::StringTrim(std::move(line));
    if (line.empty() || line.front() == '#' || line.front() == '\0') {
      continue;
    }

    if (line.front() == '[') {
      // Matched a section header.
      if (line.back() == ']') {
        section = line.substr(1, line.size() - 2);
      }
    } else {
      // Matched a key=value binding.
      auto tokens = common::StringSplit(line, "=", 2);
      if (tokens.size() != 2) {
        continue;
      }

      std::string key = common::StringTrim(std::move(tokens[0]));
      std::string value = common::StringTrim(std::move(tokens[1]));

      if (section == kSyspropsSection) {
        properties.insert_or_assign(key, value);
      }

      if (section == kAflagSection && key.starts_with(kAflagPrefix)) {
        properties.insert_or_assign(key, value);
      }
    }
  }
}

void LoadSystemProperties(const std::string& file_path) {
  if (file_path.empty()) {
    return;
  }

  ParseConfigFile(file_path);

  std::string override_dir = file_path + ".d";
  std::error_code ec;
  if (std::filesystem::exists(override_dir, ec) &&
      std::filesystem::is_directory(override_dir, ec)) {
    std::vector<std::filesystem::path> override_files;
    for (const auto& entry : std::filesystem::directory_iterator(override_dir, ec)) {
      ParseConfigFile(entry.path().string());
    }
  }
}

void EnsureInitialized() {
  std::call_once(init_flag, []() {
    std::lock_guard<std::mutex> lock(properties_mutex);
    LoadSystemProperties(kDefaultSyspropsFilePath);
  });
}

}  // namespace

std::optional<std::string> GetSystemProperty(const std::string& property) {
  EnsureInitialized();
  std::lock_guard<std::mutex> lock(properties_mutex);
  auto iter = properties.find(property);
  if (iter == properties.end()) {
    return std::nullopt;
  }
  return iter->second;
}

bool SetSystemProperty(const std::string& property, const std::string& value) {
  EnsureInitialized();
  std::lock_guard<std::mutex> lock(properties_mutex);
  properties.insert_or_assign(property, value);
  return true;
}

}  // namespace bluetooth::os
