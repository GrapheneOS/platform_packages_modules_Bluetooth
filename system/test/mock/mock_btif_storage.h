/*
 * Copyright 2023 The Android Open Source Project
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
 *   Functions generated:41
 *
 *  mockcify.pl ver 0.7.0
 */

#include <cstdint>
#include <functional>

// Original included files, if any
// NOTE: Since this is a mock file with mock definitions some number of
//       include files may not be required.  The include-what-you-use
//       still applies, but crafting proper inclusion is out of scope
//       for this effort.  This compilation unit may compile as-is, or
//       may need attention to prune from (or add to ) the inclusion set.

#include <bluetooth/types/address.h>
#include <bluetooth/types/bt_octets.h>
#include <bluetooth/types/uuid.h>

#include "btif/include/btif_storage.h"
// Original usings

// Mocked compile conditionals, if any

namespace test {
namespace mock {
namespace btif_storage {

// Shared state between mocked functions and tests
// Name: btif_debug_linkkey_type_dump
// Params: int fd
// Return: void
struct btif_debug_linkkey_type_dump {
  std::function<void(int fd)> body{[](int /* fd */) {}};
  void operator()(int fd) { body(fd); }
};
extern struct btif_debug_linkkey_type_dump btif_debug_linkkey_type_dump;

// Name: btif_in_fetch_bonded_ble_device
// Params: const std::string& remote_bd_addr, int add, btif_bonded_devices_t*
// p_bonded_devices Return: bt_status_t
struct btif_in_fetch_bonded_ble_device {
  static bt_status_t return_value;
  std::function<bt_status_t(const std::string& remote_bd_addr, int add,
                            btif_bonded_devices_t* p_bonded_devices)>
          body{[](const std::string& /* remote_bd_addr */, int /* add */,
                  btif_bonded_devices_t* /* p_bonded_devices */) { return return_value; }};
  bt_status_t operator()(const std::string& remote_bd_addr, int add,
                         btif_bonded_devices_t* p_bonded_devices) {
    return body(remote_bd_addr, add, p_bonded_devices);
  }
};
extern struct btif_in_fetch_bonded_ble_device btif_in_fetch_bonded_ble_device;

// Name: btif_in_fetch_bonded_device
// Params: const std::string& bdstr
// Return: bt_status_t
struct btif_in_fetch_bonded_device {
  static bt_status_t return_value;
  std::function<bt_status_t(const std::string& bdstr)> body{
          [](const std::string& /* bdstr */) { return return_value; }};
  bt_status_t operator()(const std::string& bdstr) { return body(bdstr); }
};
extern struct btif_in_fetch_bonded_device btif_in_fetch_bonded_device;

// Name: btif_split_uuids_string
// Params: const char* str, bluetooth::Uuid* p_uuid, size_t max_uuids
// Return: size_t
struct btif_split_uuids_string {
  static size_t return_value;
  std::function<size_t(const char* str, bluetooth::Uuid* p_uuid, size_t max_uuids)> body{
          [](const char* /* str */, bluetooth::Uuid* /* p_uuid */, size_t /* max_uuids */) {
            return return_value;
          }};
  size_t operator()(const char* str, bluetooth::Uuid* p_uuid, size_t max_uuids) {
    return body(str, p_uuid, max_uuids);
  }
};
extern struct btif_split_uuids_string btif_split_uuids_string;

// Name: btif_storage_add_ble_keys
// Params: const RawAddress& remote_bd_addr, const uint8_t* key_value, uint8_t
// key_type, uint8_t key_length
// Return: bt_status_t
struct btif_storage_add_ble_keys {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& remote_bd_addr, const uint8_t* key_value,
                            uint8_t key_type, uint8_t key_length)>
          body{[](const RawAddress& /* remote_bd_addr */, const uint8_t* /* key_value */,
                  uint8_t /* key_type */, uint8_t /* key_length */) { return return_value; }};
  bt_status_t operator()(const RawAddress& remote_bd_addr, const uint8_t* key_value,
                         uint8_t key_type, uint8_t key_length) {
    return body(remote_bd_addr, key_value, key_type, key_length);
  }
};
extern struct btif_storage_add_ble_keys btif_storage_add_ble_keys;

// Name: btif_storage_set_ble_pairing_type
// Params: const RawAddress& addr, const PairingType& pairing_type
// Return: bt_status_t
struct btif_storage_set_ble_pairing_type {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& addr, const PairingType& pairing_type)> body{
          [](const RawAddress& /* addr */, const PairingType& /* pairing_type */) {
            return return_value;
          }};
  bt_status_t operator()(const RawAddress& addr, const PairingType& pairing_type) {
    return body(addr, pairing_type);
  }
};
extern struct btif_storage_set_ble_pairing_type btif_storage_set_ble_pairing_type;

// Name: btif_storage_add_ble_local_key
// Params: const Octet16& key_value, uint8_t key_type
// Return: bt_status_t
struct btif_storage_add_ble_local_key {
  static bt_status_t return_value;
  std::function<bt_status_t(const Octet16& key_value, uint8_t key_type)> body{
          [](const Octet16& /* key_value */, uint8_t /* key_type */) { return return_value; }};
  bt_status_t operator()(const Octet16& key_value, uint8_t key_type) {
    return body(key_value, key_type);
  }
};
extern struct btif_storage_add_ble_local_key btif_storage_add_ble_local_key;

// Name: btif_storage_add_bredr_keys
// Params: const RawAddress& remote_bd_addr, const PairingType& pairing_type, const LinkKey&
// link_key, uint8_t key_type, uint8_t pin_length
// Return: bt_status_t
struct btif_storage_add_bredr_keys {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& remote_bd_addr, const PairingType& pairing_type,
                            const LinkKey& link_key, uint8_t key_type, uint8_t pin_length)>
          body{[](RawAddress /* remote_bd_addr */, const PairingType& /* pairing_type */,
                  LinkKey /* link_key */, uint8_t /* key_type */,
                  uint8_t /* pin_length */) { return return_value; }};
  bt_status_t operator()(const RawAddress& remote_bd_addr, const PairingType& pairing_type,
                         const LinkKey& link_key, uint8_t key_type, uint8_t pin_length) {
    return body(remote_bd_addr, pairing_type, link_key, key_type, pin_length);
  }
};
extern struct btif_storage_add_bredr_keys btif_storage_add_bredr_keys;

// Name: btif_storage_add_remote_device
// Params: RawAddress remote_bd_addr, uint32_t num_properties,
// bt_property_t* properties Return: bt_status_t
struct btif_storage_add_remote_device {
  static bt_status_t return_value;
  std::function<bt_status_t(RawAddress remote_bd_addr, uint32_t num_properties,
                            bt_property_t* properties)>
          body{[](RawAddress /* remote_bd_addr */, uint32_t /* num_properties */,
                  bt_property_t* /* properties */) { return return_value; }};
  bt_status_t operator()(RawAddress remote_bd_addr, uint32_t num_properties,
                         bt_property_t* properties) {
    return body(remote_bd_addr, num_properties, properties);
  }
};
extern struct btif_storage_add_remote_device btif_storage_add_remote_device;

// Name: btif_storage_get_adapter_property
// Params: bt_property_t* property
// Return: bt_status_t
struct btif_storage_get_adapter_property {
  static bt_status_t return_value;
  std::function<bt_status_t(bt_property_t* property)> body{
          [](bt_property_t* /* property */) { return return_value; }};
  bt_status_t operator()(bt_property_t* property) { return body(property); }
};
extern struct btif_storage_get_adapter_property btif_storage_get_adapter_property;

// Name: btif_storage_get_ble_bonding_key
// Params: const RawAddress& remote_bd_addr, uint8_t key_type, uint8_t*
// key_value, int key_length Return: bt_status_t
struct btif_storage_get_ble_bonding_key {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& remote_bd_addr, uint8_t key_type, uint8_t* key_value,
                            int key_length)>
          body{[](const RawAddress& /* remote_bd_addr */, uint8_t /* key_type */,
                  uint8_t* /* key_value */, int /* key_length */) { return return_value; }};
  bt_status_t operator()(const RawAddress& remote_bd_addr, uint8_t key_type, uint8_t* key_value,
                         int key_length) {
    return body(remote_bd_addr, key_type, key_value, key_length);
  }
};
extern struct btif_storage_get_ble_bonding_key btif_storage_get_ble_bonding_key;

// Name: btif_storage_get_ble_pairing_type
// Params: const RawAddress& bd_addr
// Return: std::optional<PairingType>
struct btif_storage_get_ble_pairing_type {
  static std::optional<PairingType> return_value;
  std::function<std::optional<PairingType>(const RawAddress& bd_addr)> body{
          [](const RawAddress& /* bd_addr */) { return return_value; }};
  std::optional<PairingType> operator()(const RawAddress& bd_addr) { return body(bd_addr); }
};
extern struct btif_storage_get_ble_pairing_type btif_storage_get_ble_pairing_type;

// Name: btif_storage_get_bredr_pairing_type
// Params: const RawAddress& bd_addr
// Return: std::optional<PairingType>
struct btif_storage_get_bredr_pairing_type {
  static std::optional<PairingType> return_value;
  std::function<std::optional<PairingType>(const RawAddress& bd_addr)> body{
          [](const RawAddress& /* bd_addr */) { return return_value; }};
  std::optional<PairingType> operator()(const RawAddress& bd_addr) { return body(bd_addr); }
};
extern struct btif_storage_get_bredr_pairing_type btif_storage_get_bredr_pairing_type;

// Name: btif_storage_get_ble_local_key
// Params: uint8_t key_type, Octet16* key_value
// Return: bt_status_t
struct btif_storage_get_ble_local_key {
  static bt_status_t return_value;
  std::function<bt_status_t(uint8_t key_type, Octet16* key_value)> body{
          [](uint8_t /* key_type */, Octet16* /* key_value */) { return return_value; }};
  bt_status_t operator()(uint8_t key_type, Octet16* key_value) { return body(key_type, key_value); }
};
extern struct btif_storage_get_ble_local_key btif_storage_get_ble_local_key;

// Name: btif_storage_get_gatt_cl_db_hash
// Params: const RawAddress& bd_addr
// Return: Octet16
struct btif_storage_get_gatt_cl_db_hash {
  static Octet16 return_value;
  std::function<Octet16(const RawAddress& bd_addr)> body{
          [](const RawAddress& /* bd_addr */) { return return_value; }};
  Octet16 operator()(const RawAddress& bd_addr) { return body(bd_addr); }
};
extern struct btif_storage_get_gatt_cl_db_hash btif_storage_get_gatt_cl_db_hash;

// Name: btif_storage_get_gatt_cl_supp_feat
// Params: const RawAddress& bd_addr
// Return: uint8_t
struct btif_storage_get_gatt_cl_supp_feat {
  static uint8_t return_value;
  std::function<uint8_t(const RawAddress& bd_addr)> body{
          [](const RawAddress& /* bd_addr */) { return return_value; }};
  uint8_t operator()(const RawAddress& bd_addr) { return body(bd_addr); }
};
extern struct btif_storage_get_gatt_cl_supp_feat btif_storage_get_gatt_cl_supp_feat;

// Name: btif_storage_get_remote_addr_type
// Params: RawAddress remote_bd_addr, tBLE_ADDR_TYPE addr_type
// Return: bt_status_t
struct btif_storage_get_remote_addr_type {
  static bt_status_t return_value;
  std::function<bt_status_t(RawAddress remote_bd_addr, tBLE_ADDR_TYPE* addr_type)> body{
          [](RawAddress /* remote_bd_addr */, tBLE_ADDR_TYPE* /* addr_type */) -> bt_status_t {
            return return_value;
          }};
  bt_status_t operator()(RawAddress remote_bd_addr, tBLE_ADDR_TYPE* addr_type) {
    return body(remote_bd_addr, addr_type);
  }
};
extern struct btif_storage_get_remote_addr_type btif_storage_get_remote_addr_type;

// Name: btif_storage_get_remote_device_property
// Params: RawAddress remote_bd_addr, bt_property_t* property
// Return: bt_status_t
struct btif_storage_get_remote_device_property {
  static bt_status_t return_value;
  std::function<bt_status_t(RawAddress remote_bd_addr, bt_property_t* property)> body{
          [](RawAddress /* remote_bd_addr */, bt_property_t* /* property */) {
            return return_value;
          }};
  bt_status_t operator()(RawAddress remote_bd_addr, bt_property_t* property) {
    return body(remote_bd_addr, property);
  }
};
extern struct btif_storage_get_remote_device_property btif_storage_get_remote_device_property;

// Name: btif_storage_get_sr_supp_feat
// Params: const RawAddress& bd_addr
// Return: uint8_t
struct btif_storage_get_sr_supp_feat {
  static uint8_t return_value;
  std::function<uint8_t(const RawAddress& bd_addr)> body{
          [](const RawAddress& /* bd_addr */) { return return_value; }};
  uint8_t operator()(const RawAddress& bd_addr) { return body(bd_addr); }
};
extern struct btif_storage_get_sr_supp_feat btif_storage_get_sr_supp_feat;

// Name: btif_storage_get_stored_remote_name
// Params: const RawAddress& bd_addr, char* name
// Return: bool
struct btif_storage_get_stored_remote_name {
  static bool return_value;
  std::function<bool(const RawAddress& bd_addr, char* name)> body{
          [](const RawAddress& /* bd_addr */, char* /* name */) { return return_value; }};
  bool operator()(const RawAddress& bd_addr, char* name) { return body(bd_addr, name); }
};
extern struct btif_storage_get_stored_remote_name btif_storage_get_stored_remote_name;

// Name: btif_storage_get_cod
// Params: const RawAddress& bd_addr, uint32_t* cod
// Return: bool
struct btif_storage_get_cod {
  static bool return_value;
  std::function<bool(const RawAddress& bd_addr, uint32_t* cod)> body{
          [](const RawAddress& /* bd_addr */, uint32_t* /* cod */) { return return_value; }};
  bool operator()(const RawAddress& bd_addr, uint32_t* cod) { return body(bd_addr, cod); }
};
extern struct btif_storage_get_cod btif_storage_get_cod;

// Name: btif_storage_get_appearance
// Params: const RawAddress& bd_addr, LeAppearance* appearance
// Return: bool
struct btif_storage_get_appearance {
  static bool return_value;
  std::function<bool(const RawAddress& bd_addr, LeAppearance* appearance)> body{
          [](const RawAddress& /* bd_addr */, LeAppearance* /* appearance */) {
            return return_value;
          }};
  bool operator()(const RawAddress& bd_addr, LeAppearance* appearance) {
    return body(bd_addr, appearance);
  }
};
extern struct btif_storage_get_appearance btif_storage_get_appearance;

// Name: btif_storage_is_restricted_device
// Params: RawAddress remote_bd_addr
// Return: bool
struct btif_storage_is_restricted_device {
  static bool return_value;
  std::function<bool(RawAddress remote_bd_addr)> body{
          [](RawAddress /* remote_bd_addr */) { return return_value; }};
  bool operator()(RawAddress remote_bd_addr) { return body(remote_bd_addr); }
};
extern struct btif_storage_is_restricted_device btif_storage_is_restricted_device;

// Name: btif_storage_is_gatt_multi_read_broken
// Params: const RawAddress& address
// Return: bool
struct btif_storage_is_gatt_multi_read_broken {
  static bool return_value;
  std::function<bool(const RawAddress& address)> body{
          [](const RawAddress& /* address */) { return return_value; }};
  bool operator()(const RawAddress& address) { return body(address); }
};
extern struct btif_storage_is_gatt_multi_read_broken btif_storage_is_gatt_multi_read_broken;

// Name: btif_storage_load_bonded_devices
// Params: void
// Return: bt_status_t
struct btif_storage_load_bonded_devices {
  static bt_status_t return_value;
  std::function<bt_status_t(void)> body{[](void) { return return_value; }};
  bt_status_t operator()(void) { return body(); }
};
extern struct btif_storage_load_bonded_devices btif_storage_load_bonded_devices;

// Name: btif_storage_load_le_devices
// Params: void
// Return: void
struct btif_storage_load_le_devices {
  std::function<void(void)> body{[](void) {}};
  void operator()(void) { body(); }
};
extern struct btif_storage_load_le_devices btif_storage_load_le_devices;

// Name: btif_storage_remove_ble_bonding_keys
// Params: RawAddress remote_bd_addr
// Return: bt_status_t
struct btif_storage_remove_ble_bonding_keys {
  static bt_status_t return_value;
  std::function<bt_status_t(RawAddress remote_bd_addr)> body{
          [](RawAddress /* remote_bd_addr */) { return return_value; }};
  bt_status_t operator()(RawAddress remote_bd_addr) { return body(remote_bd_addr); }
};
extern struct btif_storage_remove_ble_bonding_keys btif_storage_remove_ble_bonding_keys;

// Name: btif_storage_remove_ble_local_keys
// Params: void
// Return: bt_status_t
struct btif_storage_remove_ble_local_keys {
  static bt_status_t return_value;
  std::function<bt_status_t(void)> body{[](void) { return return_value; }};
  bt_status_t operator()(void) { return body(); }
};
extern struct btif_storage_remove_ble_local_keys btif_storage_remove_ble_local_keys;

// Name: btif_storage_remove_bonded_device
// Params: RawAddress remote_bd_addr
// Return: bt_status_t
struct btif_storage_remove_bonded_device {
  static bt_status_t return_value;
  std::function<bt_status_t(RawAddress remote_bd_addr)> body{
          [](RawAddress /* remote_bd_addr */) { return return_value; }};
  bt_status_t operator()(RawAddress remote_bd_addr) { return body(remote_bd_addr); }
};
extern struct btif_storage_remove_bonded_device btif_storage_remove_bonded_device;

// Name: btif_storage_remove_gatt_cl_db_hash
// Params: const RawAddress& bd_addr
// Return: void
struct btif_storage_remove_gatt_cl_db_hash {
  std::function<void(const RawAddress& bd_addr)> body{[](const RawAddress& /* bd_addr */) {}};
  void operator()(const RawAddress& bd_addr) { body(bd_addr); }
};
extern struct btif_storage_remove_gatt_cl_db_hash btif_storage_remove_gatt_cl_db_hash;

// Name: btif_storage_remove_gatt_cl_supp_feat
// Params: const RawAddress& bd_addr
// Return: void
struct btif_storage_remove_gatt_cl_supp_feat {
  std::function<void(const RawAddress& bd_addr)> body{[](const RawAddress& /* bd_addr */) {}};
  void operator()(const RawAddress& bd_addr) { body(bd_addr); }
};
extern struct btif_storage_remove_gatt_cl_supp_feat btif_storage_remove_gatt_cl_supp_feat;

// Name: btif_storage_set_adapter_property
// Params: bt_property_t* property
// Return: bt_status_t
struct btif_storage_set_adapter_property {
  static bt_status_t return_value;
  std::function<bt_status_t(bt_property_t* property)> body{
          [](bt_property_t* /* property */) { return return_value; }};
  bt_status_t operator()(bt_property_t* property) { return body(property); }
};
extern struct btif_storage_set_adapter_property btif_storage_set_adapter_property;

// Name: btif_storage_set_gatt_cl_db_hash
// Params: const RawAddress& bd_addr, Octet16 hash
// Return: void
struct btif_storage_set_gatt_cl_db_hash {
  std::function<void(const RawAddress& bd_addr, Octet16 hash)> body{
          [](const RawAddress& /* bd_addr */, Octet16 /* hash */) {}};
  void operator()(const RawAddress& bd_addr, Octet16 hash) { body(bd_addr, hash); }
};
extern struct btif_storage_set_gatt_cl_db_hash btif_storage_set_gatt_cl_db_hash;

// Name: btif_storage_set_gatt_cl_supp_feat
// Params: const RawAddress& bd_addr, uint8_t feat
// Return: void
struct btif_storage_set_gatt_cl_supp_feat {
  std::function<void(const RawAddress& bd_addr, uint8_t feat)> body{
          [](const RawAddress& /* bd_addr */, uint8_t /* feat */) {}};
  void operator()(const RawAddress& bd_addr, uint8_t feat) { body(bd_addr, feat); }
};
extern struct btif_storage_set_gatt_cl_supp_feat btif_storage_set_gatt_cl_supp_feat;

// Name: btif_storage_set_gatt_sr_supp_feat
// Params: const RawAddress& addr, uint8_t feat
// Return: void
struct btif_storage_set_gatt_sr_supp_feat {
  std::function<void(const RawAddress& addr, uint8_t feat)> body{
          [](const RawAddress& /* addr */, uint8_t /* feat */) {}};
  void operator()(const RawAddress& addr, uint8_t feat) { body(addr, feat); }
};
extern struct btif_storage_set_gatt_sr_supp_feat btif_storage_set_gatt_sr_supp_feat;

// Name: btif_storage_set_remote_addr_type
// Params: const RawAddress& remote_bd_addr, const tBLE_ADDR_TYPE& addr_type
// Return: void
struct btif_storage_set_remote_addr_type {
  std::function<bt_status_t(RawAddress remote_bd_addr, const tBLE_ADDR_TYPE addr_type)> body{
          [](RawAddress /* remote_bd_addr */, const tBLE_ADDR_TYPE /* addr_type */) {
            return BT_STATUS_SUCCESS;
          }};
  bt_status_t operator()(RawAddress remote_bd_addr, const tBLE_ADDR_TYPE addr_type) {
    return body(remote_bd_addr, addr_type);
  }
};
extern struct btif_storage_set_remote_addr_type btif_storage_set_remote_addr_type;

// Name: btif_storage_set_remote_controller_sc_support
// Params: const RawAddress& addr, bool supported
// Return: bt_status_t
struct btif_storage_set_remote_controller_sc_support {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& addr, bool supported)> body{
          [](const RawAddress& /* addr */, bool /* supported */) { return return_value; }};
  bt_status_t operator()(const RawAddress& addr, bool supported) { return body(addr, supported); }
};
extern struct btif_storage_set_remote_controller_sc_support
        btif_storage_set_remote_controller_sc_support;

// Name: btif_storage_set_remote_host_sc_support
// Params: const RawAddress& addr, bool supported
// Return: bt_status_t
struct btif_storage_set_remote_host_sc_support {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& addr, bool supported)> body{
          [](const RawAddress& /* addr */, bool /* supported */) { return return_value; }};
  bt_status_t operator()(const RawAddress& addr, bool supported) { return body(addr, supported); }
};
extern struct btif_storage_set_remote_host_sc_support btif_storage_set_remote_host_sc_support;

// Name: btif_storage_set_remote_device_property
// Params: RawAddress remote_bd_addr, bt_property_t* property
// Return: bt_status_t
struct btif_storage_set_remote_device_property {
  static bt_status_t return_value;
  std::function<bt_status_t(RawAddress remote_bd_addr, bt_property_t* property)> body{
          [](RawAddress /* remote_bd_addr */, bt_property_t* /* property */) {
            return return_value;
          }};
  bt_status_t operator()(RawAddress remote_bd_addr, bt_property_t* property) {
    return body(remote_bd_addr, property);
  }
};
extern struct btif_storage_set_remote_device_property btif_storage_set_remote_device_property;

// Name: btif_storage_get_remote_controller_sc_support
// Params: const RawAddress& addr
// Return: std::optional<bool>
struct btif_storage_get_remote_controller_sc_support {
  static std::optional<bool> return_value;
  std::function<std::optional<bool>(const RawAddress& addr)> body{
          [](const RawAddress& /* addr */) { return return_value; }};
  std::optional<bool> operator()(const RawAddress& addr) { return body(addr); }
};
extern struct btif_storage_get_remote_controller_sc_support
        btif_storage_get_remote_controller_sc_support;

// Name: btif_storage_get_remote_host_sc_support
// Params: const RawAddress& addr
// Return: std::optional<bool>
struct btif_storage_get_remote_host_sc_support {
  static std::optional<bool> return_value;
  std::function<std::optional<bool>(const RawAddress& addr)> body{
          [](const RawAddress& /* addr */) { return return_value; }};
  std::optional<bool> operator()(const RawAddress& addr) { return body(addr); }
};
extern struct btif_storage_get_remote_host_sc_support btif_storage_get_remote_host_sc_support;

// Name: btif_storage_get_services
// Params: const RawAddress& bd_addr, tBT_TRANSPORT transport
// Return: std::vector<bluetooth::Uuid>
struct btif_storage_get_services {
  static std::vector<bluetooth::Uuid> return_value;
  std::function<std::vector<bluetooth::Uuid>(const RawAddress& bd_addr, tBT_TRANSPORT transport)>
          body{[](const RawAddress& /* bd_addr */, tBT_TRANSPORT /* transport */) {
            return return_value;
          }};
  std::vector<bluetooth::Uuid> operator()(const RawAddress& bd_addr, tBT_TRANSPORT transport) {
    return body(bd_addr, transport);
  }
};
extern struct btif_storage_get_services btif_storage_get_services;

// Name: btif_storage_set_ble_ppcp
// Params: const RawAddress& addr, uint16_t min_conn_int, uint16_t max_conn_int, uint16_t
// peripheral_latency, uint16_t supervision_tout Return: bt_status_t
struct btif_storage_set_ble_ppcp {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& addr, uint16_t min_conn_int, uint16_t max_conn_int,
                            uint16_t peripheral_latency, uint16_t supervision_tout)>
          body{[](const RawAddress& /* addr */, uint16_t /* min_conn_int */,
                  uint16_t /* max_conn_int */, uint16_t /* peripheral_latency */,
                  uint16_t /* supervision_tout */) { return return_value; }};
  bt_status_t operator()(const RawAddress& addr, uint16_t min_conn_int, uint16_t max_conn_int,
                         uint16_t peripheral_latency, uint16_t supervision_tout) {
    return body(addr, min_conn_int, max_conn_int, peripheral_latency, supervision_tout);
  }
};
extern struct btif_storage_set_ble_ppcp btif_storage_set_ble_ppcp;

// Name: btif_storage_get_ble_ppcp
// Params: const RawAddress& addr, uint16_t* min_conn_int, uint16_t* max_conn_int, uint16_t*
// peripheral_latency, uint16_t* supervision_tout Return: bt_status_t
struct btif_storage_get_ble_ppcp {
  static bt_status_t return_value;
  std::function<bt_status_t(const RawAddress& addr, uint16_t* min_conn_int, uint16_t* max_conn_int,
                            uint16_t* peripheral_latency, uint16_t* supervision_tout)>
          body{[](const RawAddress& /* addr */, uint16_t* /* min_conn_int */,
                  uint16_t* /* max_conn_int */, uint16_t* /* peripheral_latency */,
                  uint16_t* /* supervision_tout */) { return return_value; }};
  bt_status_t operator()(const RawAddress& addr, uint16_t* min_conn_int, uint16_t* max_conn_int,
                         uint16_t* peripheral_latency, uint16_t* supervision_tout) {
    return body(addr, min_conn_int, max_conn_int, peripheral_latency, supervision_tout);
  }
};
extern struct btif_storage_get_ble_ppcp btif_storage_get_ble_ppcp;

}  // namespace btif_storage
}  // namespace mock
}  // namespace test

// END mockcify generation
