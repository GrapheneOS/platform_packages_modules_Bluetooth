/******************************************************************************
 *
 *  Copyright 2014 Google, Inc.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at:
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

#pragma once

#include <bluetooth/types/address.h>

#include <cstddef>
#include <list>
#include <string>
#include <vector>

#include "os/handler.h"

void btif_config_init(bluetooth::os::Handler* handler);
void btif_config_clean_up();

bool btif_config_exist(const std::string& section, const std::string& key);
bool btif_config_get_int(const std::string& section, const std::string& key, int* value);
bool btif_config_set_int(const std::string& section, const std::string& key, int value);
bool btif_config_get_uint64(const std::string& section, const std::string& key, uint64_t* value);
bool btif_config_set_uint64(const std::string& section, const std::string& key, uint64_t value);
bool btif_config_get_str(const std::string& section, const std::string& key, char* value,
                         size_t* size_bytes);
bool btif_config_set_str(const std::string& section, const std::string& key,
                         const std::string& value);
bool btif_config_get_bin(const std::string& section, const std::string& key, uint8_t* value,
                         size_t* length);
bool btif_config_set_bin(const std::string& section, const std::string& key, const uint8_t* value,
                         size_t length);
bool btif_config_remove(const std::string& section, const std::string& key);

void btif_config_remove_device(const std::string& section);

void btif_config_remove_device_with_key(const std::string& key);

size_t btif_config_get_bin_length(const std::string& section, const std::string& key);

std::vector<RawAddress> btif_config_get_paired_devices();

void btif_config_convert_encrypt_or_decrypt_key_if_needed();
bool btif_config_clear(void);
bool btif_get_device_clockoffset(const RawAddress& bda, int* p_clock_offset);
bool btif_set_device_clockoffset(const RawAddress& bda, int clock_offset);
