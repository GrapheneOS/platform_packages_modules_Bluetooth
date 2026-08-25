/******************************************************************************
 *
 *  Copyright 2016 The Android Open Source Project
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
#include <bluetooth/types/address.h>
#include <bluetooth/types/hci_role.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <stdarg.h>

#include <string>

#include "btm_sec_api_types.h"
#include "crypto_toolbox/crypto_toolbox.h"
#include "hci/include/packet_fragmenter.h"
#include "internal_include/stack_config.h"
#include "stack/btm/btm_int_types.h"
#include "stack/btm/btm_sec.h"
#include "stack/btm/internal/btm_api.h"
#include "stack/include/acl_api.h"
#include "stack/include/btm_ble_api.h"
#include "stack/include/smp_api.h"
#include "stack/include/smp_status.h"
#include "stack/mock/mock_stack_acl.h"
#include "stack/mock/mock_stack_btm_dev.h"
#include "stack/mock/mock_stack_btm_sec.h"
#include "stack/smp/p_256_ecc_pp.h"
#include "stack/smp/smp_int.h"

using ::testing::_;
using testing::StrEq;

tBTM_CB btm_cb;

const std::string kSmpOptions("mock smp options");
const std::string kBroadcastAudioConfigOptions("mock broadcast audio config options");
static bool get_pts_avrcp_test(void) { return false; }
static bool get_pts_secure_only_mode(void) { return false; }
static bool get_pts_conn_updates_disabled(void) { return false; }
static bool get_pts_crosskey_sdp_disable(void) { return false; }
static const std::string* get_pts_smp_options(void) { return &kSmpOptions; }
static int get_pts_smp_failure_case(void) { return 123; }
static bool get_pts_force_eatt_for_notifications(void) { return false; }
static bool get_pts_connect_eatt_unconditionally(void) { return false; }
static bool get_pts_connect_eatt_before_encryption(void) { return false; }
static bool get_pts_unencrypt_broadcast(void) { return false; }
static bool get_pts_use_eatt_for_all_services(void) { return false; }
static bool get_pts_force_le_audio_multiple_contexts_metadata(void) { return false; }
static bool get_pts_l2cap_ecoc_upper_tester(void) { return false; }
static int get_pts_l2cap_ecoc_min_key_size(void) { return -1; }
static int get_pts_l2cap_ecoc_initial_chan_cnt(void) { return -1; }
static bool get_pts_l2cap_ecoc_connect_remaining(void) { return false; }
static int get_pts_l2cap_ecoc_send_num_of_sdu(void) { return -1; }
static bool get_pts_l2cap_ecoc_reconfigure(void) { return false; }
static const std::string* get_pts_broadcast_audio_config_options(void) {
  return &kBroadcastAudioConfigOptions;
}
static bool get_pts_le_audio_disable_ases_before_stopping(void) { return false; }
const packet_fragmenter_t* packet_fragmenter_get_interface() { return nullptr; }

stack_config_t mock_stack_config{
        .get_pts_avrcp_test = get_pts_avrcp_test,
        .get_pts_secure_only_mode = get_pts_secure_only_mode,
        .get_pts_conn_updates_disabled = get_pts_conn_updates_disabled,
        .get_pts_crosskey_sdp_disable = get_pts_crosskey_sdp_disable,
        .get_pts_smp_options = get_pts_smp_options,
        .get_pts_smp_failure_case = get_pts_smp_failure_case,
        .get_pts_force_eatt_for_notifications = get_pts_force_eatt_for_notifications,
        .get_pts_connect_eatt_unconditionally = get_pts_connect_eatt_unconditionally,
        .get_pts_connect_eatt_before_encryption = get_pts_connect_eatt_before_encryption,
        .get_pts_unencrypt_broadcast = get_pts_unencrypt_broadcast,
        .get_pts_use_eatt_for_all_services = get_pts_use_eatt_for_all_services,
        .get_pts_force_le_audio_multiple_contexts_metadata =
                get_pts_force_le_audio_multiple_contexts_metadata,
        .get_pts_l2cap_ecoc_upper_tester = get_pts_l2cap_ecoc_upper_tester,
        .get_pts_l2cap_ecoc_min_key_size = get_pts_l2cap_ecoc_min_key_size,
        .get_pts_l2cap_ecoc_initial_chan_cnt = get_pts_l2cap_ecoc_initial_chan_cnt,
        .get_pts_l2cap_ecoc_connect_remaining = get_pts_l2cap_ecoc_connect_remaining,
        .get_pts_l2cap_ecoc_send_num_of_sdu = get_pts_l2cap_ecoc_send_num_of_sdu,
        .get_pts_l2cap_ecoc_reconfigure = get_pts_l2cap_ecoc_reconfigure,
        .get_pts_broadcast_audio_config_options = get_pts_broadcast_audio_config_options,
        .get_pts_le_audio_disable_ases_before_stopping =
                get_pts_le_audio_disable_ases_before_stopping,
};
const stack_config_t* stack_config_get_interface(void) { return &mock_stack_config; }

/*
 * This test verifies various key distribution methods in SMP works using the
 * following parameter set:
 *
 * When testing target as Central (Initiator is local, Responder is remote)
 *
 * Initiator's Pairing Request: 0x070710000001(01)
 * Responder's Pairing Response: 0x050008000003(02)
 * Initiator's Bluetooth Address: 0xA1A2A3A4A5A6
 * Initiator's Bluetooth Address Type: 0x01
 * Responder's Bluetooth Address: 0xB1B2B3B4B5B6
 * Responder's Bluetooth Address Type: 0x00
 * Initiator's Random Number: 0x5783D52156AD6F0E6388274EC6702EE0
 * TK Encryption Key: 0x0
 *
 * Correct values:
 *
 * p1: 0x05000800000302070710000001010001
 * p1 XOR r: 0x5283dd2156ae6d096498274ec7712ee1
 * p1 prime: 0x02c7aa2a9857ac866ff91232df0e3c95
 * p2: 0x00000000a1a2a3a4a5a6b1b2b3b4b5b6
 * MConfirm (c1): 0x1e1e3fef878988ead2a74dc5bef13b86
 *
 * NOTE: All these values are presented in mathematical reasonable canonical
 * form that has MSB on the left and LSB on the right. In Bluetooth packets,
 * they are mostly reversed to be Little Endian which have LSB on the left and
 * MSB on the right.
 */

static void dump_uint128_reverse(const Octet16& a, char* buffer) {
  for (int i = (int)(kOctet16Length - 1); i >= 0; --i) {
    snprintf(buffer, 3, "%02x", a[i]);  // NOLINT(runtime/printf)
    buffer += 2;
  }
  *buffer = '\0';
}

class SmpCalculateConfirmTest : public testing::Test {
protected:
  tSMP_CB p_cb_;
  // Set random to 0x5783D52156AD6F0E6388274EC6702EE0
  Octet16 rand_{0x57, 0x83, 0xD5, 0x21, 0x56, 0xAD, 0x6F, 0x0E,
                0x63, 0x88, 0x27, 0x4E, 0xC6, 0x70, 0x2E, 0xE0};

  void SetUp() override {
    test::mock::stack_acl::SetInstance(&mock_stack_acl_);
    p_cb_.tk = {0};
    // Set pairing request packet to 0x070710000001(01)
    p_cb_.local_io_capability = BtIoCap::DISPLAY_YES_NO;  // 0x01
    p_cb_.loc_oob_flag = 0x00;
    p_cb_.loc_auth_req = 0x00;
    p_cb_.loc_enc_size = 0x10;
    p_cb_.local_i_key = 0x07;
    p_cb_.local_r_key = 0x07;
    // Set pairing response packet to 0x050008000003(02)
    p_cb_.peer_io_caps = BtIoCap::NO_INPUT_NO_OUTPUT;  // 0x03;
    p_cb_.peer_oob_flag = 0x00;
    p_cb_.peer_auth_req = 0x00;
    p_cb_.peer_enc_size = 0x08;
    p_cb_.peer_i_key = 0x00;
    p_cb_.peer_r_key = 0x05;
    // Set role to central
    p_cb_.role = HCI_ROLE_CENTRAL;
    std::reverse(rand_.begin(), rand_.end());
  }
  void TearDown() override { test::mock::stack_acl::SetInstance(nullptr); }

public:
  test::mock::stack_acl::MockStackAcl mock_stack_acl_;
};

// Test smp_gen_p2_4_confirm function implementation
TEST_F(SmpCalculateConfirmTest, test_smp_gen_p2_4_confirm_as_central) {
  // Set local_bda to 0xA1A2A3A4A5A6
  ON_CALL(mock_stack_acl_, BTM_ReadConnectionAddr(_, _, _, _))
          .WillByDefault([](const RawAddress& /*remote_bda*/, RawAddress& local_conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool /*ota_address*/) {
            local_conn_addr = RawAddress("A1:A2:A3:A4:A5:A6");
            *p_addr_type = BLE_ADDR_RANDOM;
          });

  // Set remote bda to 0xB1B2B3B4B5B6
  ON_CALL(mock_stack_acl_, BTM_ReadRemoteConnectionAddr(_, _, _, _))
          .WillByDefault([](const RawAddress& /*pseudo_addr*/, RawAddress& conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool /*ota_address*/) {
            conn_addr = RawAddress("B1:B2:B3:B4:B5:B6");
            *p_addr_type = BLE_ADDR_PUBLIC;
            return true;
          });

  RawAddress remote_bda;
  tBLE_ADDR_TYPE remote_bd_addr_type = BLE_ADDR_PUBLIC;
  BTM_ReadRemoteConnectionAddr(p_cb_.pairing_bda, remote_bda, &remote_bd_addr_type, true);
  BTM_ReadConnectionAddr(p_cb_.pairing_bda, p_cb_.local_bda, &p_cb_.addr_type, true);
  Octet16 p2 = smp_gen_p2_4_confirm(&p_cb_, remote_bda);
  // Correct p2 is 0x00000000a1a2a3a4a5a6b1b2b3b4b5b6
  const char expected_p2_str[] = "00000000a1a2a3a4a5a6b1b2b3b4b5b6";
  char p2_str[2 * kOctet16Length + 1];
  dump_uint128_reverse(p2, p2_str);
  ASSERT_THAT(p2_str, StrEq(expected_p2_str));
}

// Test smp_gen_p1_4_confirm and aes_128 function implementation
TEST_F(SmpCalculateConfirmTest, test_aes_128_as_central) {
  // Set local_bda to 0xA1A2A3A4A5A6
  ON_CALL(mock_stack_acl_, BTM_ReadConnectionAddr(_, _, _, _))
          .WillByDefault([](const RawAddress& /*remote_bda*/, RawAddress& local_conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool /*ota_address*/) {
            local_conn_addr = RawAddress("A1:A2:A3:A4:A5:A6");
            *p_addr_type = BLE_ADDR_RANDOM;
          });

  // Set remote bda to 0xB1B2B3B4B5B6
  ON_CALL(mock_stack_acl_, BTM_ReadRemoteConnectionAddr(_, _, _, _))
          .WillByDefault([](const RawAddress& /*pseudo_addr*/, RawAddress& conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool /*ota_address*/) {
            conn_addr = RawAddress("B1:B2:B3:B4:B5:B6");
            *p_addr_type = BLE_ADDR_PUBLIC;
            return true;
          });

  RawAddress remote_bda;
  tBLE_ADDR_TYPE remote_bd_addr_type = BLE_ADDR_PUBLIC;
  BTM_ReadRemoteConnectionAddr(p_cb_.pairing_bda, remote_bda, &remote_bd_addr_type, true);
  BTM_ReadConnectionAddr(p_cb_.pairing_bda, p_cb_.local_bda, &p_cb_.addr_type, true);
  Octet16 p1 = smp_gen_p1_4_confirm(&p_cb_, remote_bd_addr_type);
  // Correct p1 is 0x05000800000302070710000001010001
  const char expected_p1_str[] = "05000800000302070710000001010001";
  char p1_str[2 * kOctet16Length + 1];
  dump_uint128_reverse(p1, p1_str);
  ASSERT_THAT(p1_str, StrEq(expected_p1_str));
  smp_xor_128(&p1, rand_);
  // Correct p1 xor r is 0x5283dd2156ae6d096498274ec7712ee1
  const char expected_p1_xor_r_str[] = "5283dd2156ae6d096498274ec7712ee1";
  char p1_xor_r_str[2 * kOctet16Length + 1];
  dump_uint128_reverse(p1, p1_xor_r_str);
  ASSERT_THAT(p1_xor_r_str, StrEq(expected_p1_xor_r_str));
  Octet16 output = crypto_toolbox::aes_128(p_cb_.tk, p1);
  const char expected_p1_prime_str[] = "02c7aa2a9857ac866ff91232df0e3c95";
  char p1_prime_str[2 * kOctet16Length + 1];
  dump_uint128_reverse(output, p1_prime_str);
  ASSERT_THAT(p1_prime_str, StrEq(expected_p1_prime_str));
}

// Test smp_calculate_confirm function implementation
TEST_F(SmpCalculateConfirmTest, test_smp_calculate_confirm_as_central) {
  // Set local_bda to 0xA1A2A3A4A5A6
  ON_CALL(mock_stack_acl_, BTM_ReadConnectionAddr(_, _, _, _))
          .WillByDefault([](const RawAddress& /*remote_bda*/, RawAddress& local_conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool /*ota_address*/) {
            local_conn_addr = RawAddress("A1:A2:A3:A4:A5:A6");
            *p_addr_type = BLE_ADDR_RANDOM;
          });

  // Set remote bda to 0xB1B2B3B4B5B6
  ON_CALL(mock_stack_acl_, BTM_ReadRemoteConnectionAddr(_, _, _, _))
          .WillByDefault([](const RawAddress& /*pseudo_addr*/, RawAddress& conn_addr,
                            tBLE_ADDR_TYPE* p_addr_type, bool /*ota_address*/) {
            conn_addr = RawAddress("B1:B2:B3:B4:B5:B6");
            *p_addr_type = BLE_ADDR_PUBLIC;
            return true;
          });

  Octet16 output;
  tSMP_STATUS status = smp_calculate_confirm(&p_cb_, rand_, &output);
  EXPECT_EQ(status, SMP_SUCCESS);
  // Correct MConfirm is 0x1e1e3fef878988ead2a74dc5bef13b86
  const char expected_confirm_str[] = "1e1e3fef878988ead2a74dc5bef13b86";
  char confirm_str[2 * kOctet16Length + 1];
  dump_uint128_reverse(output, confirm_str);
  ASSERT_THAT(confirm_str, StrEq(expected_confirm_str));
}

// Test ECC point validation
TEST(SmpEccValidationTest, test_valid_points) {
  Point p;

  // Test data from Bluetooth Core Specification
  // Version 5.0 | Vol 2, Part G | 7.1.2

  // Sample 1
  p.x[7] = 0x20b003d2;
  p.x[6] = 0xf297be2c;
  p.x[5] = 0x5e2c83a7;
  p.x[4] = 0xe9f9a5b9;
  p.x[3] = 0xeff49111;
  p.x[2] = 0xacf4fddb;
  p.x[1] = 0xcc030148;
  p.x[0] = 0x0e359de6;

  p.y[7] = 0xdc809c49;
  p.y[6] = 0x652aeb6d;
  p.y[5] = 0x63329abf;
  p.y[4] = 0x5a52155c;
  p.y[3] = 0x766345c2;
  p.y[2] = 0x8fed3024;
  p.y[1] = 0x741c8ed0;
  p.y[0] = 0x1589d28b;

  EXPECT_TRUE(ECC_ValidatePoint(p));

  // Sample 2
  p.x[7] = 0x2c31a47b;
  p.x[6] = 0x5779809e;
  p.x[5] = 0xf44cb5ea;
  p.x[4] = 0xaf5c3e43;
  p.x[3] = 0xd5f8faad;
  p.x[2] = 0x4a8794cb;
  p.x[1] = 0x987e9b03;
  p.x[0] = 0x745c78dd;

  p.y[7] = 0x91951218;
  p.y[6] = 0x3898dfbe;
  p.y[5] = 0xcd52e240;
  p.y[4] = 0x8e43871f;
  p.y[3] = 0xd0211091;
  p.y[2] = 0x17bd3ed4;
  p.y[1] = 0xeaf84377;
  p.y[0] = 0x43715d4f;

  EXPECT_TRUE(ECC_ValidatePoint(p));
}

TEST(SmpEccValidationTest, test_invalid_points) {
  Point p;
  multiprecision_init(p.x);
  multiprecision_init(p.y);

  EXPECT_FALSE(ECC_ValidatePoint(p));

  // Sample 1
  p.x[7] = 0x20b003d2;
  p.x[6] = 0xf297be2c;
  p.x[5] = 0x5e2c83a7;
  p.x[4] = 0xe9f9a5b9;
  p.x[3] = 0xeff49111;
  p.x[2] = 0xacf4fddb;
  p.x[1] = 0xcc030148;
  p.x[0] = 0x0e359de6;

  EXPECT_FALSE(ECC_ValidatePoint(p));

  p.y[7] = 0xdc809c49;
  p.y[6] = 0x652aeb6d;
  p.y[5] = 0x63329abf;
  p.y[4] = 0x5a52155c;
  p.y[3] = 0x766345c2;
  p.y[2] = 0x8fed3024;
  p.y[1] = 0x741c8ed0;
  p.y[0] = 0x1589d28b;

  p.y[0]--;

  EXPECT_FALSE(ECC_ValidatePoint(p));

  // Buganizer b/522373484: Invalid point with lower 128 bits of x-coordinate zeroed
  // which triggers the carry-sign bug in multprecision.
  Point p2 = {};
  p2.x[7] = 0x6513270e;
  p2.x[6] = 0x269e0d37;
  p2.x[5] = 0xf2a74de4;
  p2.x[4] = 0x52e6b439;
  p2.x[3] = 0x00000000;
  p2.x[2] = 0x00000000;
  p2.x[1] = 0x00000000;
  p2.x[0] = 0x00000000;

  p2.y[7] = 0x3a5b0aee;
  p2.y[6] = 0x6fe2703c;
  p2.y[5] = 0xbf1357ba;
  p2.y[4] = 0xd319f001;
  p2.y[3] = 0x731dd974;
  p2.y[2] = 0x23b3cd13;
  p2.y[1] = 0x8d1bea60;
  p2.y[0] = 0x3dc5d450;

  EXPECT_FALSE(ECC_ValidatePoint(p2));
}

TEST(SmpStatusText, smp_status_text) {
  std::vector<std::pair<tSMP_STATUS, std::string>> status = {
          std::make_pair(SMP_SUCCESS, "SMP_SUCCESS"),
          std::make_pair(SMP_PASSKEY_ENTRY_FAIL, "SMP_PASSKEY_ENTRY_FAIL"),
          std::make_pair(SMP_OOB_FAIL, "SMP_OOB_FAIL"),
          std::make_pair(SMP_PAIR_AUTH_FAIL, "SMP_PAIR_AUTH_FAIL"),
          std::make_pair(SMP_CONFIRM_VALUE_ERR, "SMP_CONFIRM_VALUE_ERR"),
          std::make_pair(SMP_PAIR_NOT_SUPPORT, "SMP_PAIR_NOT_SUPPORT"),
          std::make_pair(SMP_ENC_KEY_SIZE, "SMP_ENC_KEY_SIZE"),
          std::make_pair(SMP_INVALID_CMD, "SMP_INVALID_CMD"),
          std::make_pair(SMP_PAIR_FAIL_UNKNOWN, "SMP_PAIR_FAIL_UNKNOWN"),
          std::make_pair(SMP_REPEATED_ATTEMPTS, "SMP_REPEATED_ATTEMPTS"),
          std::make_pair(SMP_INVALID_PARAMETERS, "SMP_INVALID_PARAMETERS"),
          std::make_pair(SMP_DHKEY_CHK_FAIL, "SMP_DHKEY_CHK_FAIL"),
          std::make_pair(SMP_NUMERIC_COMPAR_FAIL, "SMP_NUMERIC_COMPAR_FAIL"),
          std::make_pair(SMP_BR_PARING_IN_PROGR, "SMP_BR_PARING_IN_PROGR"),
          std::make_pair(SMP_XTRANS_DERIVE_NOT_ALLOW, "SMP_XTRANS_DERIVE_NOT_ALLOW"),
          std::make_pair(SMP_KEY_REJECTED, "SMP_KEY_REJECTED"),
          std::make_pair(SMP_BUSY, "SMP_BUSY"),
          std::make_pair(SMP_MAX_FAIL_RSN_PER_SPEC,
                         "SMP_BUSY"),  // NOTE: Dup
          std::make_pair(SMP_PAIR_INTERNAL_ERR, "SMP_PAIR_INTERNAL_ERR"),
          std::make_pair(SMP_UNKNOWN_IO_CAP, "SMP_UNKNOWN_IO_CAP"),
          std::make_pair(SMP_IMPL_BUSY, "SMP_IMPL_BUSY"),
          std::make_pair(SMP_ENC_FAIL, "SMP_ENC_FAIL"),
          std::make_pair(SMP_STARTED, "SMP_STARTED"),
          std::make_pair(SMP_RSP_TIMEOUT, "SMP_RSP_TIMEOUT"),
          std::make_pair(SMP_FAIL, "SMP_FAIL"),
          std::make_pair(SMP_CONN_TOUT, "SMP_CONN_TOUT"),
  };
  for (const auto& stat : status) {
    ASSERT_STREQ(stat.second.c_str(), smp_status_text(stat.first).c_str());
  }
  auto unknown = std::format("UNKNOWN[{}]", std::numeric_limits<uint8_t>::max());
  ASSERT_STREQ(
          unknown.c_str(),
          smp_status_text(static_cast<tSMP_STATUS>(std::numeric_limits<uint8_t>::max())).c_str());
}

class SmpBrProcessPairingCommandTest : public testing::Test {
public:
  static constexpr uint8_t SMP_PAIRING_REQ_SIZE = 7;

protected:
  tSMP_CB cb_;
  BtmDevice* p_device_;
  const RawAddress pairing_bda_ = RawAddress("11:22:33:44:55:66");

  void SetUp() override {
    test::mock::stack_btm_sec::btm_sec_get_min_enc_key_size.body = [](void) {
      return MIN_KEY_SIZE_DEFAULT;
    };

    test::mock::stack_btm_dev::btm_get_dev.body = [this](const RawAddress& bd_addr) {
      if (bd_addr == pairing_bda_) {
        return p_device_;
      }
      return static_cast<BtmDevice*>(nullptr);
    };

    cb_ = {};
    cb_.smp_rsp_timer_ent = alarm_new("smp_rsp_timer");
    cb_.rcvd_cmd_len = SmpBrProcessPairingCommandTest::SMP_PAIRING_REQ_SIZE;
    cb_.pairing_bda = pairing_bda_;
    cb_.role = HCI_ROLE_CENTRAL;
    p_device_ = new BtmDevice();
    p_device_->bd_addr = pairing_bda_;
  }

  void TearDown() override {
    test::mock::stack_btm_sec::btm_sec_get_min_enc_key_size.body = {};
    test::mock::stack_btm_dev::btm_get_dev.body = {};
    if (cb_.smp_rsp_timer_ent) {
      alarm_free(cb_.smp_rsp_timer_ent);
      cb_.smp_rsp_timer_ent = nullptr;
    }
    delete p_device_;
    p_device_ = nullptr;
  }

  void CallProcessPairingCommand() {
    tSMP_INT_DATA data = {};
    uint8_t pkt[6] = {0};
    pkt[0] = static_cast<uint8_t>(cb_.peer_io_caps);
    pkt[1] = cb_.peer_oob_flag;
    pkt[2] = cb_.peer_auth_req;
    pkt[3] = cb_.peer_enc_size;
    pkt[4] = cb_.peer_i_key;
    pkt[5] = cb_.peer_r_key;
    data.p_data = pkt;

    cb_.rcvd_cmd_code = SMP_OPCODE_PAIRING_REQ;
    cb_.total_tx_unacked = 1;  // Prevent smp_proc_pairing_cmpl from resetting cb_

    // Set state so SMP_BR_AUTH_CMPL_EVT isn't ignored
    cb_.br_state = SMP_BR_STATE_PAIR_REQ_RSP;
    smp_br_process_pairing_command(&cb_, &data);
  }
};

TEST_F(SmpBrProcessPairingCommandTest, test_invalid_command_length) {
  cb_.rcvd_cmd_len = SmpBrProcessPairingCommandTest::SMP_PAIRING_REQ_SIZE - 1;  // Invalid length

  CallProcessPairingCommand();

  EXPECT_EQ(cb_.status, SMP_INVALID_PARAMETERS);
}

TEST_F(SmpBrProcessPairingCommandTest, test_device_not_found) {
  cb_.pairing_bda = RawAddress("00:00:00:00:00:00");

  CallProcessPairingCommand();

  EXPECT_EQ(cb_.status, SMP_SUCCESS);
  EXPECT_EQ(cb_.flags, 0);
  EXPECT_EQ(cb_.peer_auth_req, 0);
  EXPECT_EQ(cb_.loc_auth_req, 0);
  EXPECT_EQ(cb_.cb_evt, SMP_EVT_NONE);
}

TEST_F(SmpBrProcessPairingCommandTest, test_ctkd_not_bonded_br_edr) {
  // Not bonded
  p_device_->sec_rec.persistent = false;
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_XTRANS_DERIVE_NOT_ALLOW);
}

TEST_F(SmpBrProcessPairingCommandTest, test_ctkd_temp_paired) {
  // Temporarily paired
  p_device_->sec_rec.persistent = false;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;
  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_XTRANS_DERIVE_NOT_ALLOW);
}

TEST_F(SmpBrProcessPairingCommandTest, test_ctkd_no_sc) {
  // Bonded but no SC
  cb_.status = SMP_SUCCESS;
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::BREDR_LEGACY;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;
  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_XTRANS_DERIVE_NOT_ALLOW);
}

TEST_F(SmpBrProcessPairingCommandTest, test_ctkd_device_not_encrypted) {
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags &= ~BTM_SEC_ENCRYPTED;  // Not encrypted

  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_XTRANS_DERIVE_NOT_ALLOW);
}

TEST_F(SmpBrProcessPairingCommandTest, test_ctkd_already_bonded_le_higher_security) {
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;

  // LE link key is authed
  p_device_->sec_rec.sec_flags |= BTM_SEC_LE_LINK_KEY_AUTHED;
  // BR link key is NOT authed
  p_device_->sec_rec.sec_flags &= ~BTM_SEC_LINK_KEY_AUTHED;

  // Setup BLE keys so is_bonded(LE) logic passes
  p_device_->sec_rec.set_le_link_key_known();
  p_device_->sec_rec.ble_keys.key_type = BTM_LE_KEY_PENC;

  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_XTRANS_DERIVE_NOT_ALLOW);
}

TEST_F(SmpBrProcessPairingCommandTest, test_encryption_key_size_too_small) {
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;
  p_device_->sec_rec.sec_flags |= BTM_SEC_LINK_KEY_AUTHED;

  cb_.peer_enc_size = MIN_KEY_SIZE_DEFAULT - 1;  // Key size smaller than minimum required

  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_ENC_KEY_SIZE);
}

TEST_F(SmpBrProcessPairingCommandTest, test_invalid_parameters) {
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;
  p_device_->sec_rec.sec_flags |= BTM_SEC_LINK_KEY_AUTHED;

  cb_.peer_enc_size = 16;
  cb_.peer_io_caps = static_cast<BtIoCap>(0xFF);

  CallProcessPairingCommand();
  EXPECT_EQ(cb_.status, SMP_INVALID_PARAMETERS);
}

TEST_F(SmpBrProcessPairingCommandTest, test_success_as_peripheral) {
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;
  p_device_->sec_rec.sec_flags |= BTM_SEC_LINK_KEY_AUTHED;

  cb_.peer_enc_size = 16;
  cb_.peer_io_caps = BtIoCap::NO_INPUT_NO_OUTPUT;  // Valid
  cb_.role = HCI_ROLE_PERIPHERAL;

  CallProcessPairingCommand();

  EXPECT_EQ(cb_.status, SMP_SUCCESS);
  EXPECT_EQ(cb_.cb_evt, SMP_BR_KEYS_REQ_EVT);
  EXPECT_TRUE(cb_.flags & SMP_PAIR_FLAG_ENC_AFTER_PAIR);
  EXPECT_TRUE(cb_.peer_auth_req & SMP_AUTH_BOND);
  EXPECT_TRUE(cb_.loc_auth_req & SMP_AUTH_BOND);
  EXPECT_EQ(p_device_->sec_rec.bredr_sc_enc_reason, BtmSecurityRecord::BrEdrScEncReason::OTHER);
}

TEST_F(SmpBrProcessPairingCommandTest, test_success_as_central) {
  p_device_->sec_rec.persistent = true;
  p_device_->sec_rec.set_link_key_known();
  p_device_->sec_rec.pairing_algorithm = PairingAlgorithm::SC;
  p_device_->sec_rec.sec_flags |= BTM_SEC_ENCRYPTED;
  p_device_->sec_rec.sec_flags |= BTM_SEC_LINK_KEY_AUTHED;

  cb_.peer_enc_size = 16;
  cb_.peer_io_caps = BtIoCap::NO_INPUT_NO_OUTPUT;  // Valid
  cb_.peer_i_key = 0x01;
  cb_.peer_r_key = 0x02;
  cb_.role = HCI_ROLE_CENTRAL;
  cb_.cb_evt = SMP_EVT_NONE;

  CallProcessPairingCommand();

  EXPECT_EQ(cb_.status, SMP_SUCCESS);
  // cb_evt should not be changed to SMP_BR_KEYS_REQ_EVT
  EXPECT_NE(cb_.cb_evt, SMP_BR_KEYS_REQ_EVT);
  EXPECT_EQ(cb_.local_i_key, cb_.peer_i_key);
  EXPECT_EQ(cb_.local_r_key, cb_.peer_r_key);
  EXPECT_TRUE(cb_.flags & SMP_PAIR_FLAG_ENC_AFTER_PAIR);
  EXPECT_TRUE(cb_.peer_auth_req & SMP_AUTH_BOND);
  EXPECT_TRUE(cb_.loc_auth_req & SMP_AUTH_BOND);
  EXPECT_EQ(p_device_->sec_rec.bredr_sc_enc_reason, BtmSecurityRecord::BrEdrScEncReason::OTHER);
}

class MockSmpCallback {
public:
  MOCK_METHOD(tBTM_STATUS, Callback,
              (tSMP_EVT event, const RawAddress& bd_addr, tSMP_EVT_DATA* p_data));
};

static MockSmpCallback* p_mock_smp_callback = nullptr;

static tBTM_STATUS StaticSmpCallback(tSMP_EVT event, const RawAddress& bd_addr,
                                     tSMP_EVT_DATA* p_data) {
  if (p_mock_smp_callback) {
    return p_mock_smp_callback->Callback(event, bd_addr, p_data);
  }
  return tBTM_STATUS::BTM_SUCCESS;
}

class SmpProcPairingCmplTest : public testing::Test {
protected:
  tSMP_CB cb_;
  MockSmpCallback mock_smp_callback_;

  void SetUp() override {
    cb_ = {};
    cb_.pairing_bda = RawAddress("11:22:33:44:55:66");
    p_mock_smp_callback = &mock_smp_callback_;
    cb_.p_callback = StaticSmpCallback;
    cb_.smp_rsp_timer_ent = alarm_new("smp_rsp_timer");
  }

  void TearDown() override {
    test::mock::stack_acl::SetInstance(nullptr);
    if (cb_.smp_rsp_timer_ent) {
      alarm_free(cb_.smp_rsp_timer_ent);
      cb_.smp_rsp_timer_ent = nullptr;
    }
    p_mock_smp_callback = nullptr;
  }
};

TEST_F(SmpProcPairingCmplTest, test_encryption_request_peripheral_role_separate_smp_req_true) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  cb_.flags |= SMP_PAIR_FLAGS_ENCRYPTION_REQUEST;
  cb_.status = SMP_SUCCESS;
  cb_.sec_level = SMP_SEC_AUTHENTICATED;

  EXPECT_CALL(mock_smp_callback_,
              Callback(static_cast<tSMP_EVT>(SMP_ENCRYPT_REQ_CMPLT_EVT), cb_.pairing_bda, _))
          .WillOnce(testing::Return(tBTM_STATUS::BTM_SUCCESS));
  EXPECT_CALL(mock_smp_callback_, Callback(static_cast<tSMP_EVT>(SMP_COMPLT_EVT), _, _)).Times(0);

  smp_proc_pairing_cmpl(&cb_);
}

TEST_F(SmpProcPairingCmplTest, test_regular_pairing_complete) {
  set_com_android_bluetooth_flags_separate_smp_encryption_request(true);

  cb_.flags = 0;
  cb_.status = SMP_SUCCESS;
  cb_.sec_level = SMP_SEC_AUTHENTICATED;

  EXPECT_CALL(mock_smp_callback_,
              Callback(static_cast<tSMP_EVT>(SMP_COMPLT_EVT), cb_.pairing_bda, _))
          .WillOnce(testing::Return(tBTM_STATUS::BTM_SUCCESS));
  EXPECT_CALL(mock_smp_callback_, Callback(static_cast<tSMP_EVT>(SMP_ENCRYPT_REQ_CMPLT_EVT), _, _))
          .Times(0);

  smp_proc_pairing_cmpl(&cb_);
}

class SmpPairCancelTest : public testing::Test {
protected:
  MockSmpCallback mock_smp_callback_;
  const RawAddress kTestAddress = RawAddress("11:22:33:44:55:66");

  void SetUp() override {
    com_android_bluetooth_flags_reset_flags();
    smp_cb = {};
    smp_cb.pairing_bda = kTestAddress;
    p_mock_smp_callback = &mock_smp_callback_;
    smp_cb.p_callback = StaticSmpCallback;
    smp_cb.smp_rsp_timer_ent = alarm_new("smp_rsp_timer");
  }

  void TearDown() override {
    test::mock::stack_acl::SetInstance(nullptr);
    if (smp_cb.smp_rsp_timer_ent) {
      alarm_free(smp_cb.smp_rsp_timer_ent);
      smp_cb.smp_rsp_timer_ent = nullptr;
    }
    p_mock_smp_callback = nullptr;
    com_android_bluetooth_flags_reset_flags();
  }
};

TEST_F(SmpPairCancelTest, test_pair_cancel_during_connection_flag_enabled) {
  set_com_android_bluetooth_flags_cancel_le_pairing_during_connection(true);

  smp_cb.state = SMP_STATE_IDLE;
  smp_cb.flags = SMP_PAIR_FLAGS_WE_STARTED_DD;

  EXPECT_CALL(mock_smp_callback_, Callback(static_cast<tSMP_EVT>(SMP_COMPLT_EVT), kTestAddress, _))
          .WillOnce(testing::Return(tBTM_STATUS::BTM_SUCCESS));

  EXPECT_TRUE(SMP_PairCancel(kTestAddress));
}

TEST_F(SmpPairCancelTest, test_pair_cancel_during_connection_flag_disabled) {
  set_com_android_bluetooth_flags_cancel_le_pairing_during_connection(false);

  smp_cb.state = SMP_STATE_IDLE;
  smp_cb.flags = SMP_PAIR_FLAGS_WE_STARTED_DD;

  EXPECT_CALL(mock_smp_callback_, Callback(_, _, _)).Times(0);

  EXPECT_FALSE(SMP_PairCancel(kTestAddress));
}

TEST_F(SmpPairCancelTest, test_pair_cancel_in_idle_state_without_started_dd) {
  set_com_android_bluetooth_flags_cancel_le_pairing_during_connection(true);

  smp_cb.state = SMP_STATE_IDLE;
  smp_cb.flags = 0;

  EXPECT_CALL(mock_smp_callback_, Callback(_, _, _)).Times(0);

  EXPECT_FALSE(SMP_PairCancel(kTestAddress));
}

TEST_F(SmpPairCancelTest, test_pair_cancel_wrong_address) {
  set_com_android_bluetooth_flags_cancel_le_pairing_during_connection(true);

  smp_cb.state = SMP_STATE_IDLE;
  smp_cb.flags = SMP_PAIR_FLAGS_WE_STARTED_DD;

  const RawAddress kWrongAddress = RawAddress("AA:BB:CC:DD:EE:FF");
  EXPECT_CALL(mock_smp_callback_, Callback(_, _, _)).Times(0);

  EXPECT_FALSE(SMP_PairCancel(kWrongAddress));
}

TEST(SmpEccMulOverflowTest, test_ecc_naf_overflow) {
  p_256_init_curve();
  Point p = curve_p256.G;
  Point q;
  uint32_t n[KEY_LENGTH_DWORDS_P256];
  for (int i = 0; i < KEY_LENGTH_DWORDS_P256; i++) {
    n[i] = 0xFFFFFFFF;
  }
  ECC_PointMult(&q, &p, n);

  EXPECT_TRUE(ECC_ValidatePoint(q));

  // Verify coordinates
  EXPECT_EQ(q.x[7], 0xf72cbd24U);
  EXPECT_EQ(q.x[6], 0x0e26c0d2U);
  EXPECT_EQ(q.x[5], 0x1b102317U);
  EXPECT_EQ(q.x[4], 0x9586eb53U);
  EXPECT_EQ(q.x[3], 0x2c6102c4U);
  EXPECT_EQ(q.x[2], 0x9c3677ccU);
  EXPECT_EQ(q.x[1], 0x1a3d132bU);
  EXPECT_EQ(q.x[0], 0x9db9d31aU);

  EXPECT_EQ(q.y[7], 0x43e4ca77U);
  EXPECT_EQ(q.y[6], 0xe2a36621U);
  EXPECT_EQ(q.y[5], 0xdc0dbd91U);
  EXPECT_EQ(q.y[4], 0xbfe7a5d2U);
  EXPECT_EQ(q.y[3], 0x23250ef0U);
  EXPECT_EQ(q.y[2], 0xcdca831eU);
  EXPECT_EQ(q.y[1], 0xe453d93fU);
  EXPECT_EQ(q.y[0], 0xa83408a7U);
}
