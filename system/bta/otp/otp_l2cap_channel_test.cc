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

#include "otp/otp_l2cap_channel.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <type_traits>

#include "osi/test/alarm_mock.h"
#include "stack/mock/mock_stack_gap_conn_interface.h"

struct alarm_t {
  alarm_callback_t cb = nullptr;
  void* data = nullptr;
  bool on_main_loop = false;
};

using namespace bluetooth;
using namespace bluetooth::otp;

using ::testing::_;
using ::testing::DoAll;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::SaveArg;

class MockOtpL2capClient : public OtpL2capClientInterface {
public:
  // clang-format off
  MOCK_METHOD((void), OnL2capConnected, (), (override));
  MOCK_METHOD((void), OnL2capDisconnected, (), (override));
  MOCK_METHOD((void), OnL2capConnectFailed, (), (override));
  MOCK_METHOD((void), OnL2capDataAvailable, (uint16_t gap_handle), (override));
  // clang-format on
};

class OtpL2capChannelTest : public ::testing::Test {
protected:
  void SetUp() override {
    test_address_ = RawAddress("11:22:33:44:55:66");
    gap_callback_ = nullptr;
    AlarmMock::Reset();

    bluetooth::testing::stack::gap_conn::set_interface(&gap_conn_mock_);

    auto mock_alarm = AlarmMock::Get();
    ON_CALL(*mock_alarm, AlarmNew(_)).WillByDefault(Invoke([](const char* /*name*/) {
      return new alarm_t();
    }));
    ON_CALL(*mock_alarm, AlarmFree(_)).WillByDefault(Invoke([](alarm_t* alarm) {
      if (alarm) {
        delete alarm;
      }
    }));
    ON_CALL(*mock_alarm, AlarmCancel(_)).WillByDefault(Invoke([](alarm_t* alarm) {
      if (alarm) {
        alarm->cb = nullptr;
        alarm->data = nullptr;
        alarm->on_main_loop = false;
      }
    }));
    ON_CALL(*mock_alarm, AlarmIsScheduled(_)).WillByDefault(Invoke([](const alarm_t* alarm) {
      if (alarm) {
        return alarm->cb != nullptr;
      }
      return false;
    }));
    ON_CALL(*mock_alarm, AlarmSetOnMloop(_, _, _, _))
            .WillByDefault(Invoke(
                    [](alarm_t* alarm, uint64_t /*interval_ms*/, alarm_callback_t cb, void* data) {
                      if (alarm) {
                        alarm->on_main_loop = true;
                        alarm->data = data;
                        alarm->cb = cb;
                      }
                    }));
  }

  void TearDown() override { bluetooth::testing::stack::gap_conn::reset_interface(); }

  RawAddress test_address_;
  tGAP_CONN_CALLBACK* gap_callback_ = nullptr;
  NiceMock<bluetooth::testing::stack::gap_conn::Mock> gap_conn_mock_;

  uint16_t MockConnOpen(uint16_t handle_to_return) {
    EXPECT_CALL(gap_conn_mock_, GAP_ConnOpen(_, _, _, _, _, _, _, _, _, _))
            .WillOnce(Invoke([this, handle_to_return](const char*, bool, const RawAddress*,
                                                      uint16_t, uint16_t, const tL2CAP_CFG_INFO&,
                                                      tL2CAP_ERTM_INFO*, uint16_t,
                                                      tGAP_CONN_CALLBACK* p_cb, tBT_TRANSPORT) {
              gap_callback_ = p_cb;
              return handle_to_return;
            }));
    return handle_to_return;
  }
};

TEST_F(OtpL2capChannelTest, GetOrCreate_SameAddressReturnsSameInstance) {
  auto channel1 = SharedL2capChannel::GetOrCreate(test_address_);
  auto channel2 = SharedL2capChannel::GetOrCreate(test_address_);
  ASSERT_EQ(channel1, channel2);
}

TEST_F(OtpL2capChannelTest, DirectInstantiation_PreventedByPasskeyPattern) {
  // Outside code should not be able to construct SharedL2capChannel directly
  static_assert(!std::is_constructible_v<SharedL2capChannel, RawAddress>,
                "SharedL2capChannel should not be directly constructible from RawAddress");
}

TEST_F(OtpL2capChannelTest, Connect_SuccessfulOpenTriggersConnectedCallback) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = MockConnOpen(0x0042);

  channel->Connect(&client);

  ASSERT_NE(gap_callback_, nullptr);

  EXPECT_CALL(client, OnL2capConnected());
  gap_callback_(dummy_gap_handle, GAP_EVT_CONN_OPENED, nullptr);
}

TEST_F(OtpL2capChannelTest, Connect_FailedOpenTriggersConnectFailedCallback) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  EXPECT_CALL(gap_conn_mock_, GAP_ConnOpen(_, _, _, _, _, _, _, _, _, _))
          .WillOnce(Return(GAP_INVALID_HANDLE));

  EXPECT_CALL(client, OnL2capConnectFailed());

  channel->Connect(&client);
}

TEST_F(OtpL2capChannelTest, Disconnect_RemoteClosedTriggersDisconnectedCallback) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = MockConnOpen(0x0043);

  channel->Connect(&client);
  ASSERT_NE(gap_callback_, nullptr);

  EXPECT_CALL(client, OnL2capDisconnected());
  gap_callback_(dummy_gap_handle, GAP_EVT_CONN_CLOSED, nullptr);
}

TEST_F(OtpL2capChannelTest, DataAvailable_TriggersDataAvailableCallback) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = MockConnOpen(0x0044);

  channel->Connect(&client);
  ASSERT_NE(gap_callback_, nullptr);

  EXPECT_CALL(client, OnL2capDataAvailable(dummy_gap_handle));
  gap_callback_(dummy_gap_handle, GAP_EVT_CONN_DATA_AVAIL, nullptr);
}

TEST_F(OtpL2capChannelTest, Close_TerminatesActiveConnection) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = 0x0045;
  EXPECT_CALL(gap_conn_mock_, GAP_ConnOpen(_, _, _, _, _, _, _, _, _, _))
          .WillOnce(Return(dummy_gap_handle));

  channel->Connect(&client);

  EXPECT_CALL(gap_conn_mock_, GAP_ConnClose(dummy_gap_handle));
  channel->Close();
}

TEST_F(OtpL2capChannelTest, ScheduleInactivityClose_SchedulesAlarm) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = MockConnOpen(0x0046);
  channel->Connect(&client);

  EXPECT_CALL(*AlarmMock::Get(), AlarmSetOnMloop(_, 3000, _, _));
  channel->ScheduleInactivityClose();
}

TEST_F(OtpL2capChannelTest, InactivityCloseAlarmExecution_ClosesGapConnection) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = MockConnOpen(0x0047);
  channel->Connect(&client);

  alarm_callback_t executed_cb = nullptr;
  void* executed_data = nullptr;
  EXPECT_CALL(*AlarmMock::Get(), AlarmSetOnMloop(_, 3000, _, _))
          .WillOnce(Invoke([&](alarm_t* /*alarm*/, uint64_t, alarm_callback_t cb, void* data) {
            executed_cb = cb;
            executed_data = data;
          }));

  channel->ScheduleInactivityClose();

  ASSERT_NE(executed_cb, nullptr);

  EXPECT_CALL(gap_conn_mock_, GAP_ConnClose(dummy_gap_handle));
  executed_cb(executed_data);
}

TEST_F(OtpL2capChannelTest, Connect_ConcurrentClientTriggersBusyRejection) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client1;
  NiceMock<MockOtpL2capClient> client2;

  uint16_t dummy_gap_handle = MockConnOpen(0x0048);

  bool result1 = channel->Connect(&client1);
  ASSERT_TRUE(result1);

  bool result2 = channel->Connect(&client2);
  ASSERT_FALSE(result2);
}

TEST_F(OtpL2capChannelTest, LinkLossDuringInactivityWindow_CleanTeardown) {
  auto channel = SharedL2capChannel::GetOrCreate(test_address_);
  NiceMock<MockOtpL2capClient> client;

  uint16_t dummy_gap_handle = MockConnOpen(0x0049);
  channel->Connect(&client);

  channel->ScheduleInactivityClose();
  ASSERT_NE(gap_callback_, nullptr);

  // During GAP_EVT_CONN_CLOSED initiated by stack/remote, GAP_ConnClose should NOT be called
  EXPECT_CALL(gap_conn_mock_, GAP_ConnClose(_)).Times(0);
  gap_callback_(dummy_gap_handle, GAP_EVT_CONN_CLOSED, nullptr);
}
