/******************************************************************************
 *
 *  Copyright (C) 2022 Google, Inc.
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

#include "device/include/device_iot_config.h"

#include <fcntl.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "btcore/include/module.h"
#include "btif/include/btif_common.h"
#include "btif_status.h"
#include "device/src/device_iot_config_int.h"
#include "osi/include/alarm.h"
#include "osi/include/config.h"
#include "osi/include/future.h"

using namespace bluetooth;
using namespace testing;

extern module_t device_iot_config_module;

BtStatus btif_transfer_context(tBTIF_CBACK* p_cback, uint16_t event, char* p_params,
                               int /*param_len*/, tBTIF_COPY_CBACK* /*p_copy_cback*/) {
  if (p_cback) {
    p_cback(event, p_params);
  }
  return BtifStatus();
}

static void remove_test_files() {
  remove(IOT_CONFIG_FILE_PATH);
  remove(IOT_CONFIG_BACKUP_PATH);
}

class DeviceIotConfigModuleTest : public testing::Test {
protected:
  void SetUp() override { remove_test_files(); }

  void TearDown() override {
    device_iot_config_module_clean_up();
    alarm_cleanup();
    remove_test_files();
  }
};

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_init_no_config) {
  remove_test_files();

  future_t* future = device_iot_config_module_init();
  EXPECT_NE(future, nullptr);
  EXPECT_EQ(device_iot_config_source, NEW_FILE);
  EXPECT_NE(config, nullptr);
  EXPECT_NE(config_timer, nullptr);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_init_original) {
  remove_test_files();

  // Create an original config file
  auto original_config = config_new_empty();
  config_set_int(original_config.get(), INFO_SECTION, VERSION_KEY, DEVICE_IOT_INFO_CURRENT_VERSION);
  config_set_string(original_config.get(), INFO_SECTION, FILE_CREATED_TIMESTAMP,
                    "2026-01-01 00:00:00");
  EXPECT_TRUE(config_save(*original_config, IOT_CONFIG_FILE_PATH));

  future_t* future = device_iot_config_module_init();
  EXPECT_NE(future, nullptr);
  EXPECT_EQ(device_iot_config_source, ORIGINAL);
  EXPECT_NE(config, nullptr);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_init_backup) {
  remove_test_files();

  // Create only a backup config file
  auto backup_config = config_new_empty();
  config_set_int(backup_config.get(), INFO_SECTION, VERSION_KEY, DEVICE_IOT_INFO_CURRENT_VERSION);
  config_set_string(backup_config.get(), INFO_SECTION, FILE_CREATED_TIMESTAMP,
                    "2026-01-01 00:00:00");
  EXPECT_TRUE(config_save(*backup_config, IOT_CONFIG_BACKUP_PATH));

  future_t* future = device_iot_config_module_init();
  EXPECT_NE(future, nullptr);
  EXPECT_EQ(device_iot_config_source, BACKUP);
  EXPECT_NE(config, nullptr);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_init_new_file) {
  remove_test_files();

  future_t* future = device_iot_config_module_init();
  EXPECT_NE(future, nullptr);
  EXPECT_EQ(device_iot_config_source, NEW_FILE);
  EXPECT_NE(config, nullptr);
  EXPECT_EQ(config_get_int(*config, INFO_SECTION, VERSION_KEY, -1),
            DEVICE_IOT_INFO_CURRENT_VERSION);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_init_version_invalid) {
  remove_test_files();

  // Create an invalid version config file
  auto original_config = config_new_empty();
  config_set_int(original_config.get(), INFO_SECTION, VERSION_KEY, 9999);
  EXPECT_TRUE(config_save(*original_config, IOT_CONFIG_FILE_PATH));

  future_t* future = device_iot_config_module_init();
  EXPECT_NE(future, nullptr);
  EXPECT_EQ(device_iot_config_source, NEW_FILE);
  EXPECT_NE(config, nullptr);
  EXPECT_EQ(config_get_int(*config, INFO_SECTION, VERSION_KEY, -1),
            DEVICE_IOT_INFO_CURRENT_VERSION);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_start_up) {
  device_iot_config_module_init();
  future_t* future = device_iot_config_module_start_up();
  EXPECT_NE(future, nullptr);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_shutdown) {
  device_iot_config_module_init();
  device_iot_config_module_start_up();
  future_t* future = device_iot_config_module_shut_down();
  EXPECT_NE(future, nullptr);
}

TEST_F(DeviceIotConfigModuleTest, test_device_iot_config_module_clean_up) {
  device_iot_config_module_init();
  device_iot_config_module_start_up();
  future_t* future = device_iot_config_module_clean_up();
  EXPECT_NE(future, nullptr);
  EXPECT_EQ(config, nullptr);
  EXPECT_EQ(config_timer, nullptr);
}

class DeviceIotConfigTest : public testing::Test {
protected:
  void SetUp() override {
    remove_test_files();
    device_iot_config_module_init();
    device_iot_config_module_start_up();
  }

  void TearDown() override {
    device_iot_config_module_clean_up();
    alarm_cleanup();
    remove_test_files();
  }
};

TEST_F(DeviceIotConfigTest, test_device_iot_config_sections_sort_by_entry_key) {
  {
    config_t conf;
    device_iot_config_sections_sort_by_entry_key(conf, NULL);
  }

  {
    config_t conf;
    conf.sections = {
            section_t{.entries =
                              {
                                      entry_t{.key = "a"},
                                      entry_t{.key = "b"},
                                      entry_t{.key = "c"},
                                      entry_t{.key = "d"},
                              }},

            section_t{.entries =
                              {
                                      entry_t{.key = "d"},
                                      entry_t{.key = "c"},
                                      entry_t{.key = "b"},
                                      entry_t{.key = "a"},
                              }},
    };
    device_iot_config_sections_sort_by_entry_key(conf,
                                                 [](const entry_t& first, const entry_t& second) {
                                                   return first.key.compare(second.key) >= 0;
                                                 });

    auto& sec1 = conf.sections.front();
    auto& sec2 = conf.sections.back();

    for (auto i = 0; i < 4; ++i) {
      EXPECT_EQ(sec1.entries.front().key, sec2.entries.front().key);
      sec1.entries.pop_front();
      sec2.entries.pop_front();
    }
  }
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_has_section) {
  std::string section = "abc";

  EXPECT_FALSE(device_iot_config_has_section(section));

  device_iot_config_set_int(section, "key", 1);
  EXPECT_TRUE(device_iot_config_has_section(section));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_exist) {
  std::string section = "abc", key = "def";

  EXPECT_FALSE(device_iot_config_exist(section, key));

  device_iot_config_set_int(section, key, 1);
  EXPECT_TRUE(device_iot_config_exist(section, key));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_has_key_value) {
  std::string section = "abc", key = "def";
  std::string expected_value_str = "xyz";

  EXPECT_FALSE(device_iot_config_has_key_value(section, key, expected_value_str));

  device_iot_config_set_str(section, key, "xyy");
  EXPECT_FALSE(device_iot_config_has_key_value(section, key, expected_value_str));

  device_iot_config_set_str(section, key, expected_value_str);
  EXPECT_TRUE(device_iot_config_has_key_value(section, key, expected_value_str));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_get_int) {
  std::string section = "abc", key = "def";
  int value = 0;

  EXPECT_FALSE(device_iot_config_get_int(section, key, value));

  device_iot_config_set_int(section, key, 12345);
  EXPECT_TRUE(device_iot_config_get_int(section, key, value));
  EXPECT_EQ(value, 12345);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_get_int) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";
  int value = 0;

  EXPECT_FALSE(DEVICE_IOT_CONFIG_ADDR_GET_INT(addr, key, value));

  DEVICE_IOT_CONFIG_ADDR_SET_INT(addr, key, 54321);
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_INT(addr, key, value));
  EXPECT_EQ(value, 54321);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_set_int) {
  std::string section = "abc", key = "def";
  int value = 42;

  EXPECT_TRUE(device_iot_config_set_int(section, key, value));
  int retrieved = 0;
  EXPECT_TRUE(device_iot_config_get_int(section, key, retrieved));
  EXPECT_EQ(retrieved, value);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_set_int) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";
  int value = 99;

  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_SET_INT(addr, key, value));
  int retrieved = 0;
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_INT(addr, key, retrieved));
  EXPECT_EQ(retrieved, value);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_int_add_one) {
  std::string section = "abc", key = "def";
  int value = -1;

  EXPECT_TRUE(device_iot_config_int_add_one(section, key));
  EXPECT_TRUE(device_iot_config_get_int(section, key, value));
  EXPECT_EQ(value, 1);

  EXPECT_TRUE(device_iot_config_int_add_one(section, key));
  EXPECT_TRUE(device_iot_config_get_int(section, key, value));
  EXPECT_EQ(value, 2);

  EXPECT_TRUE(device_iot_config_int_add_one(section, key));
  EXPECT_TRUE(device_iot_config_get_int(section, key, value));
  EXPECT_EQ(value, 3);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_int_add_one) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";
  int value = -1;

  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_INT_ADD_ONE(addr, key));
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_INT(addr, key, value));
  EXPECT_EQ(value, 1);

  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_INT_ADD_ONE(addr, key));
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_INT(addr, key, value));
  EXPECT_EQ(value, 2);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_get_hex) {
  std::string section = "abc", key = "def";
  int value = 0;

  EXPECT_FALSE(device_iot_config_get_hex(section, key, value));

  device_iot_config_set_hex(section, key, 0xab, 1);
  EXPECT_TRUE(device_iot_config_get_hex(section, key, value));
  EXPECT_EQ(value, 0xab);

  device_iot_config_set_hex(section, key, 0xabcd, 2);
  EXPECT_TRUE(device_iot_config_get_hex(section, key, value));
  EXPECT_EQ(value, 0xabcd);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_get_hex) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";
  int value = 0;

  EXPECT_FALSE(DEVICE_IOT_CONFIG_ADDR_GET_HEX(addr, key, value));

  DEVICE_IOT_CONFIG_ADDR_SET_HEX(addr, key, 0x1234, 2);
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_HEX(addr, key, value));
  EXPECT_EQ(value, 0x1234);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_set_hex) {
  std::string section = "abc", key = "def";

  EXPECT_TRUE(device_iot_config_set_hex(section, key, 0x01, 1));
  int value = 0;
  EXPECT_TRUE(device_iot_config_get_hex(section, key, value));
  EXPECT_EQ(value, 0x01);

  EXPECT_TRUE(device_iot_config_set_hex(section, key, 0x0102, 2));
  EXPECT_TRUE(device_iot_config_get_hex(section, key, value));
  EXPECT_EQ(value, 0x0102);

  EXPECT_TRUE(device_iot_config_set_hex(section, key, 0x010203, 3));
  EXPECT_TRUE(device_iot_config_get_hex(section, key, value));
  EXPECT_EQ(value, 0x010203);

  EXPECT_TRUE(device_iot_config_set_hex(section, key, 0x01020304, 4));
  EXPECT_TRUE(device_iot_config_get_hex(section, key, value));
  EXPECT_EQ(value, 0x01020304);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_set_hex) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";

  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_SET_HEX(addr, key, 0x56, 1));
  int value = 0;
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_HEX(addr, key, value));
  EXPECT_EQ(value, 0x56);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_set_hex_if_greater) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";
  int value = 0;

  DEVICE_IOT_CONFIG_ADDR_SET_HEX(addr, key, 0x10, 1);

  // Smaller value -> should not update
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_SET_HEX_IF_GREATER(addr, key, 0x05, 1));
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_HEX(addr, key, value));
  EXPECT_EQ(value, 0x10);

  // Greater value -> should update
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_SET_HEX_IF_GREATER(addr, key, 0x20, 1));
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_HEX(addr, key, value));
  EXPECT_EQ(value, 0x20);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_get_str) {
  std::string section = "abc", key = "def";
  char buf[64] = {0};
  int size = sizeof(buf);

  EXPECT_FALSE(device_iot_config_get_str(section, key, buf, &size));

  device_iot_config_set_str(section, key, "hello_world");
  size = sizeof(buf);
  EXPECT_TRUE(device_iot_config_get_str(section, key, buf, &size));
  EXPECT_STREQ(buf, "hello_world");
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_set_str) {
  std::string section = "abc", key = "def";

  EXPECT_TRUE(device_iot_config_set_str(section, key, "testing"));
  char buf[64] = {0};
  int size = sizeof(buf);
  EXPECT_TRUE(device_iot_config_get_str(section, key, buf, &size));
  EXPECT_STREQ(buf, "testing");
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_set_str) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";

  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_SET_STR(addr, key, "addr_test"));
  char buf[64] = {0};
  int size = sizeof(buf);
  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_GET_STR(addr, key, buf, &size));
  EXPECT_STREQ(buf, "addr_test");
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_get_bin) {
  std::string section = "abc", key = "def";
  uint8_t bin_data[] = {0x01, 0x02, 0x03, 0x04};
  uint8_t read_data[4] = {0};
  size_t length = sizeof(read_data);

  EXPECT_FALSE(device_iot_config_get_bin(section, key, read_data, &length));

  device_iot_config_set_bin(section, key, bin_data, sizeof(bin_data));
  length = sizeof(read_data);
  EXPECT_TRUE(device_iot_config_get_bin(section, key, read_data, &length));
  EXPECT_EQ(length, sizeof(bin_data));
  EXPECT_EQ(memcmp(bin_data, read_data, sizeof(bin_data)), 0);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_get_bin_length) {
  std::string section = "abc", key = "def";
  uint8_t bin_data[] = {0x01, 0x02, 0x03, 0x04, 0x05};

  EXPECT_EQ(device_iot_config_get_bin_length(section, key), 0u);

  device_iot_config_set_bin(section, key, bin_data, sizeof(bin_data));
  EXPECT_EQ(device_iot_config_get_bin_length(section, key), sizeof(bin_data));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_set_bin) {
  std::string section = "abc", key = "def";
  uint8_t bin_data[] = {0xaa, 0xbb, 0xcc};

  EXPECT_TRUE(device_iot_config_set_bin(section, key, bin_data, sizeof(bin_data)));
  EXPECT_EQ(device_iot_config_get_bin_length(section, key), sizeof(bin_data));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_addr_set_bin) {
  RawAddress addr = RawAddress::kEmpty;
  std::string key = "def";
  uint8_t bin_data[] = {0x11, 0x22, 0x33};

  EXPECT_TRUE(DEVICE_IOT_CONFIG_ADDR_SET_BIN(addr, key, bin_data, sizeof(bin_data)));
  EXPECT_EQ(DEVICE_IOT_CONFIG_ADDR_GET_BIN_LENGTH(addr, key), sizeof(bin_data));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_remove) {
  std::string section = "abc", key = "def";

  EXPECT_FALSE(device_iot_config_remove(section, key));

  device_iot_config_set_int(section, key, 1);
  EXPECT_TRUE(device_iot_config_exist(section, key));

  EXPECT_TRUE(device_iot_config_remove(section, key));
  EXPECT_FALSE(device_iot_config_exist(section, key));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_save_async) {
  device_iot_config_save_async();
  EXPECT_TRUE(alarm_is_scheduled(config_timer));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_flush) {
  device_iot_config_set_int("abc", "def", 1);
  device_iot_config_save_async();
  EXPECT_TRUE(alarm_is_scheduled(config_timer));

  device_iot_config_flush();
  EXPECT_FALSE(alarm_is_scheduled(config_timer));
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_timer_save_cb) {
  device_iot_config_timer_save_cb(NULL);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_set_modified_time) {
  device_iot_config_set_modified_time();
  const std::string* time_str =
          config_get_string(*config, INFO_SECTION, FILE_MODIFIED_TIMESTAMP, NULL);
  EXPECT_NE(time_str, nullptr);
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_get_device_num) {
  {
    config_t test_config;
    EXPECT_EQ(device_iot_config_get_device_num(test_config), 0);
  }

  {
    section_t section1 = {.name = "00:01:02:03:04:05"};
    section_t section2 = {.name = "01:01:01:01:01:01"};
    section_t section3 = {.name = "00:00:00:00:00:00"};
    section_t section4 = {.name = ""};
    config_t test_config;
    test_config.sections.push_back(section1);
    test_config.sections.push_back(section2);
    test_config.sections.push_back(section3);
    test_config.sections.push_back(section4);
    EXPECT_EQ(device_iot_config_get_device_num(test_config), 3);
  }
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_restrict_device_num) {
  section_t section = {.name = "00:01:02:03:04:05"};

  {
    config_t test_config;
    EXPECT_EQ(device_iot_config_get_device_num(test_config), 0);
    device_iot_config_restrict_device_num(test_config);
    EXPECT_EQ(device_iot_config_get_device_num(test_config), 0);
  }

  {
    int section_count = DEVICES_MAX_NUM_IN_IOT_INFO_FILE;
    int expected_count = section_count;
    config_t test_config;
    for (int i = 0; i < section_count; ++i) {
      test_config.sections.push_back(section);
    }

    EXPECT_EQ(device_iot_config_get_device_num(test_config), section_count);
    device_iot_config_restrict_device_num(test_config);
    EXPECT_EQ(device_iot_config_get_device_num(test_config), expected_count);
  }

  {
    int section_count = DEVICES_MAX_NUM_IN_IOT_INFO_FILE + 1;
    int expected_count = DEVICES_MAX_NUM_IN_IOT_INFO_FILE - DEVICES_NUM_MARGIN;
    config_t test_config;
    for (int i = 0; i < section_count; ++i) {
      test_config.sections.push_back(section);
    }

    EXPECT_EQ(device_iot_config_get_device_num(test_config), section_count);
    device_iot_config_restrict_device_num(test_config);
    EXPECT_EQ(device_iot_config_get_device_num(test_config), expected_count);
  }

  {
    int section_count = 2 * DEVICES_MAX_NUM_IN_IOT_INFO_FILE;
    int expected_count = DEVICES_MAX_NUM_IN_IOT_INFO_FILE - DEVICES_NUM_MARGIN;
    config_t test_config;
    for (int i = 0; i < section_count; ++i) {
      test_config.sections.push_back(section);
    }

    EXPECT_EQ(device_iot_config_get_device_num(test_config), section_count);
    device_iot_config_restrict_device_num(test_config);
    EXPECT_EQ(device_iot_config_get_device_num(test_config), expected_count);
  }
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_compare_key) {
  {
    entry_t first = {.key = "NotProfile/a"};
    entry_t second = {.key = "NotProfile/b"};
    EXPECT_TRUE(device_iot_config_compare_key(first, second));
  }

  {
    entry_t first = {.key = "Profile/a"};
    entry_t second = {.key = "Profile/b"};
    EXPECT_TRUE(device_iot_config_compare_key(first, second));
  }

  {
    entry_t first = {.key = "Profile/b"};
    entry_t second = {.key = "Profile/a"};
    EXPECT_FALSE(device_iot_config_compare_key(first, second));
  }

  {
    entry_t first = {.key = "Profile/b"};
    entry_t second = {.key = "NotProfile/a"};
    EXPECT_FALSE(device_iot_config_compare_key(first, second));
  }

  {
    entry_t first = {.key = "NotProfile/b"};
    entry_t second = {.key = "Profile/a"};
    EXPECT_TRUE(device_iot_config_compare_key(first, second));
  }
}

TEST_F(DeviceIotConfigTest, test_device_iot_config_write) {
  int event = IOT_CONFIG_FLUSH_EVT;
  device_iot_config_write(event, NULL);
  EXPECT_EQ(access(IOT_CONFIG_FILE_PATH, F_OK), 0);

  event = IOT_CONFIG_SAVE_TIMER_FIRED_EVT;
  device_iot_config_write(event, NULL);
  EXPECT_EQ(access(IOT_CONFIG_FILE_PATH, F_OK), 0);
  EXPECT_EQ(access(IOT_CONFIG_BACKUP_PATH, F_OK), 0);
}

TEST_F(DeviceIotConfigTest, test_device_debug_iot_config_dump) {
  int fds[2];
  ASSERT_EQ(pipe(fds), 0);

  device_debug_iot_config_dump(fds[1]);
  close(fds[1]);

  const int BUF_SIZE = 256;
  char buf[BUF_SIZE] = {0};
  auto bytes_read = read(fds[0], buf, BUF_SIZE - 1);
  close(fds[0]);

  EXPECT_GT(bytes_read, 0);
}

TEST_F(DeviceIotConfigTest, test_device_debug_iot_config_delete_files) {
  int file_fd =
          open(IOT_CONFIG_FILE_PATH, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
  EXPECT_GT(file_fd, 0);
  close(file_fd);

  int backup_fd =
          open(IOT_CONFIG_BACKUP_PATH, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
  EXPECT_GT(backup_fd, 0);
  close(backup_fd);

  EXPECT_EQ(access(IOT_CONFIG_FILE_PATH, F_OK), 0);
  EXPECT_EQ(access(IOT_CONFIG_BACKUP_PATH, F_OK), 0);

  remove_test_files();

  EXPECT_EQ(access(IOT_CONFIG_FILE_PATH, F_OK), -1);
  EXPECT_EQ(access(IOT_CONFIG_BACKUP_PATH, F_OK), -1);
}
