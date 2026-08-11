/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "TestHfpTransport"

#include <bluetooth/log.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "aidl/hfp_client_interface_aidl.h"
#include "aidl/provider_info.h"
#include "bt_status.h"
#include "bta/ag/bta_ag_int.h"
#include "btif/include/btif_hf.h"
#include "btif_status.h"
#include "hardware/bluetooth_headset_interface.h"

using ::bluetooth::audio::aidl::BluetoothAudioCtrlAck;
using ::aidl::android::hardware::bluetooth::audio::LatencyMode;
using ::aidl::android::hardware::bluetooth::audio::SessionType;
using ::testing::_;
using ::testing::Return;
using ::testing::Test;

namespace bluetooth::audio::aidl {
std::ostream& operator<<(std::ostream& os, const BluetoothAudioCtrlAck& /*ack*/) { return os; }

static const std::unordered_map<tBTA_AG_UUID_CODEC, ::hfp::sco_config> empty_sco_config_map;

std::unique_ptr<ProviderInfo> ProviderInfo::GetProviderInfo(SessionType sessionType) {
  return std::make_unique<ProviderInfo>(
          sessionType, std::vector<::aidl::android::hardware::bluetooth::audio::CodecInfo>{});
}

ProviderInfo::ProviderInfo(
        SessionType /*sessionType*/,
        std::vector<::aidl::android::hardware::bluetooth::audio::CodecInfo> codecs)
    : codecInfos(std::move(codecs)) {}

const std::unordered_map<tBTA_AG_UUID_CODEC, ::hfp::sco_config>& ProviderInfo::GetHfpScoConfig() {
  return empty_sco_config_map;
}
}  // namespace bluetooth::audio::aidl

namespace {
const RawAddress kTestAddress = "11:22:33:44:55:66";

RawAddress active_device_ = RawAddress::kEmpty;
bool sco_managed_by_audio_ = false;
bool during_vr_ = false;
bool sco_is_open_ = false;
tBTA_AG_SCB mock_scb_;
}  // namespace

namespace bluetooth::headset {

class MockHeadsetInterface : public Interface {
public:
  MOCK_METHOD(BtStatus, ConnectAudio, (RawAddress bd_addr, int disabled_codecs), (override));
  MOCK_METHOD(BtStatus, DisconnectAudio, (RawAddress bd_addr), (override));

  BtStatus Init(Callbacks*, int, bool) override { return BtifStatus(); }
  BtStatus Connect(RawAddress) override { return BtifStatus(); }
  BtStatus Disconnect(RawAddress) override { return BtifStatus(); }
  BtStatus isNoiseReductionSupported(RawAddress) override { return BtifStatus(); }
  BtStatus isVoiceRecognitionSupported(RawAddress) override { return BtifStatus(); }
  BtStatus StartVoiceRecognition(RawAddress, bool) override { return BtifStatus(); }
  BtStatus StopVoiceRecognition(RawAddress) override { return BtifStatus(); }
  BtStatus VolumeControl(bthf_volume_type_t, int, RawAddress) override { return BtifStatus(); }
  BtStatus DeviceStatusNotification(bthf_network_state_t, bthf_service_type_t, int, int,
                                    const RawAddress) override {
    return BtifStatus();
  }
  BtStatus CopsResponse(const char*, RawAddress) override { return BtifStatus(); }
  BtStatus CindResponse(int, int, int, bthf_call_state_t, int, int, int,
                        const RawAddress) override {
    return BtifStatus();
  }
  BtStatus FormattedAtResponse(const char*, RawAddress) override { return BtifStatus(); }
  BtStatus AtResponse(bthf_at_response_t, int, RawAddress) override { return BtifStatus(); }
  BtStatus ClccResponse(int, bthf_call_direction_t, bthf_call_state_t, bthf_call_mode_t,
                        bthf_call_mpty_type_t, const char*, bthf_call_addrtype_t,
                        const RawAddress) override {
    return BtifStatus();
  }
  BtStatus PhoneStateChange(int, int, bthf_call_state_t, const char*, bthf_call_addrtype_t,
                            const char*, const RawAddress) override {
    return BtifStatus();
  }
  BtStatus EnableSwb(bthf_swb_codec_t, bool, RawAddress) override { return BtifStatus(); }
  BtStatus SilenceRinger(const RawAddress) override { return BtifStatus(); }
  void Cleanup() override {}
  BtStatus SetScoOffloadEnabled(bool) override { return BtifStatus(); }
  BtStatus SetScoAllowed(bool) override { return BtifStatus(); }
  BtStatus SendBsir(bool, RawAddress) override { return BtifStatus(); }
  BtStatus SetActiveDevice(RawAddress) override { return BtifStatus(); }
  BtStatus SetIsScoManagedByAudio(bool) override { return BtifStatus(); }
  BtStatus DebugDump() override { return BtifStatus(); }
};

static MockHeadsetInterface* mock_headset_interface_ = nullptr;
Interface* GetInterface() { return mock_headset_interface_; }
bool IsDuringVoiceRecognition(RawAddress) { return during_vr_; }

}  // namespace bluetooth::headset

// Global mock stubs for bta_ag
const RawAddress bta_ag_get_active_device() { return active_device_; }
bool bta_ag_is_sco_managed_by_audio() { return sco_managed_by_audio_; }
uint16_t bta_ag_idx_by_bdaddr(const RawAddress* p_bda) {
  if (p_bda == nullptr || p_bda->IsEmpty()) {
    return 0;
  }
  return 1;
}
tBTA_AG_SCB* bta_ag_scb_by_idx(uint16_t idx) {
  if (idx == 0) {
    return nullptr;
  }
  mock_scb_.peer_addr = active_device_;
  return &mock_scb_;
}
bool bta_ag_sco_is_open(tBTA_AG_SCB* /*p_scb*/) { return sco_is_open_; }

namespace bluetooth::audio::aidl::hfp {

class HfpTransportTest : public Test {
protected:
  HfpTransport* transport_ = nullptr;
  std::unique_ptr<bluetooth::headset::MockHeadsetInterface> headset_interface_;

  void SetUp() override {
    com_android_bluetooth_flags_reset_flags();
    active_device_ = kTestAddress;
    sco_managed_by_audio_ = false;
    during_vr_ = false;
    sco_is_open_ = false;
    headset_interface_ = std::make_unique<bluetooth::headset::MockHeadsetInterface>();
    bluetooth::headset::mock_headset_interface_ = headset_interface_.get();
    transport_ = new HfpTransport();
  }

  void TearDown() override {
    delete transport_;
    transport_ = nullptr;
    bluetooth::headset::mock_headset_interface_ = nullptr;
    headset_interface_.reset();
    com_android_bluetooth_flags_reset_flags();
  }
};

// =============================================================================
// SuspendRequest Tests
// =============================================================================

TEST_F(HfpTransportTest, SuspendRequest_NoActiveDevice) {
  active_device_ = RawAddress::kEmpty;
  EXPECT_EQ(BluetoothAudioCtrlAck::SUCCESS_FINISHED, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_VoiceRecognitionActive) {
  set_com_android_bluetooth_flags_donot_drop_sco_on_suspend_req_on_active_vr(true);
  sco_managed_by_audio_ = true;
  during_vr_ = true;
  EXPECT_EQ(BluetoothAudioCtrlAck::SUCCESS_FINISHED, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_NullHeadsetInterface) {
  bluetooth::headset::mock_headset_interface_ = nullptr;
  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagDisabled_Success) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(false);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::SUCCESS_FINISHED, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagDisabled_Failure) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(false);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus(FAIL)));

  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagEnabled_ReturnsPendingOnSuccess) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagEnabled_ReturnsFailureBusyWhenNotReady) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus(NOT_READY)));

  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE_BUSY, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagEnabled_ReturnsFailureBusyWhenBusy) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus(BUSY)));

  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE_BUSY, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagEnabled_ReturnsFailureOnFailStatus) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus(FAIL)));

  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_FlagEnabled_ReturnsFailureUnsupported) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus(UNSUPPORTED)));

  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE_UNSUPPORTED, transport_->SuspendRequest());
}

TEST_F(HfpTransportTest, SuspendRequest_BusyWhenPendingCmdAlreadySet) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, transport_->SuspendRequest());
  // Second call while pending should return FAILURE_BUSY
  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE_BUSY, transport_->SuspendRequest());
}

// =============================================================================
// StartRequest Tests
// =============================================================================

TEST_F(HfpTransportTest, StartRequest_NoActiveDevice) {
  active_device_ = RawAddress::kEmpty;
  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE, transport_->StartRequest());
}

TEST_F(HfpTransportTest, StartRequest_ScoAlreadyOpen) {
  sco_is_open_ = true;
  EXPECT_EQ(BluetoothAudioCtrlAck::SUCCESS_FINISHED, transport_->StartRequest());
  EXPECT_TRUE(transport_->IsStreamActive());
}

TEST_F(HfpTransportTest, StartRequest_ConnectAudioSuccess) {
  EXPECT_CALL(*headset_interface_, ConnectAudio(kTestAddress, 0))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, transport_->StartRequest());
  EXPECT_TRUE(transport_->IsStreamActive());
}

TEST_F(HfpTransportTest, StartRequest_ConnectAudioFailure) {
  EXPECT_CALL(*headset_interface_, ConnectAudio(kTestAddress, 0))
          .WillOnce(Return(BtifStatus(FAIL)));

  EXPECT_EQ(BluetoothAudioCtrlAck::FAILURE, transport_->StartRequest());
}

TEST_F(HfpTransportTest, StartRequest_AlreadyInProgress) {
  EXPECT_CALL(*headset_interface_, ConnectAudio(kTestAddress, 0))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, transport_->StartRequest());
  // Second start request while START is pending
  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, transport_->StartRequest());
}

// =============================================================================
// StopRequest & Utility Tests
// =============================================================================

TEST_F(HfpTransportTest, StopRequest_WithActiveDevice) {
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));

  transport_->SetStreamActive(true);
  transport_->StopRequest();
  EXPECT_FALSE(transport_->IsStreamActive());
  EXPECT_EQ(HFP_CTRL_CMD_NONE, transport_->GetPendingCmd());
}

TEST_F(HfpTransportTest, StopRequest_NoActiveDevice) {
  active_device_ = RawAddress::kEmpty;
  transport_->SetStreamActive(true);
  transport_->StopRequest();
  EXPECT_FALSE(transport_->IsStreamActive());
}

TEST_F(HfpTransportTest, ResetPendingCmd) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, transport_->SuspendRequest());
  EXPECT_EQ(HFP_CTRL_CMD_SUSPEND, transport_->GetPendingCmd());
  transport_->ResetPendingCmd();
  EXPECT_EQ(HFP_CTRL_CMD_NONE, transport_->GetPendingCmd());
}

TEST_F(HfpTransportTest, GetHfpScoConfig) {
  auto config_map = transport_->GetHfpScoConfig(SessionType::HFP_HARDWARE_OFFLOAD_DATAPATH);
  EXPECT_TRUE(config_map.empty());
}

// =============================================================================
// Decoding & Encoding Transport Wrapper Tests
// =============================================================================

TEST_F(HfpTransportTest, DecodingTransport_SuspendRequest_EncodingInactive) {
  set_com_android_bluetooth_flags_hfp_aidl_suspend_pending_ack(true);
  auto decoding_transport = std::make_unique<HfpDecodingTransport>(
          SessionType::HFP_SOFTWARE_DECODING_DATAPATH);

  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));

  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, decoding_transport->SuspendRequest());
}

TEST_F(HfpTransportTest, DecodingTransport_SuspendRequest_EncodingActive) {
  auto decoding_transport = std::make_unique<HfpDecodingTransport>(
          SessionType::HFP_SOFTWARE_DECODING_DATAPATH);
  auto encoding_transport = std::make_unique<HfpEncodingTransport>(
          SessionType::HFP_SOFTWARE_ENCODING_DATAPATH);

  HfpEncodingTransport::instance_ = encoding_transport.get();
  EXPECT_CALL(*headset_interface_, ConnectAudio(kTestAddress, 0))
          .WillOnce(Return(BtifStatus()));
  encoding_transport->StartRequest(false);

  // When encoding is active, decoding suspend should ACK immediately
  EXPECT_EQ(BluetoothAudioCtrlAck::SUCCESS_FINISHED, decoding_transport->SuspendRequest());

  HfpEncodingTransport::instance_ = nullptr;
}

TEST_F(HfpTransportTest, EncodingTransport_SuspendRequest_DecodingActive) {
  auto decoding_transport = std::make_unique<HfpDecodingTransport>(
          SessionType::HFP_SOFTWARE_DECODING_DATAPATH);
  auto encoding_transport = std::make_unique<HfpEncodingTransport>(
          SessionType::HFP_SOFTWARE_ENCODING_DATAPATH);

  HfpDecodingTransport::instance_ = decoding_transport.get();
  EXPECT_CALL(*headset_interface_, ConnectAudio(kTestAddress, 0))
          .WillOnce(Return(BtifStatus()));
  decoding_transport->StartRequest(false);

  // When decoding is active, encoding suspend should ACK immediately
  EXPECT_EQ(BluetoothAudioCtrlAck::SUCCESS_FINISHED, encoding_transport->SuspendRequest());

  HfpDecodingTransport::instance_ = nullptr;
}

TEST_F(HfpTransportTest, EncodingTransport_StartAndStop) {
  auto encoding_transport = std::make_unique<HfpEncodingTransport>(
          SessionType::HFP_SOFTWARE_ENCODING_DATAPATH);

  EXPECT_CALL(*headset_interface_, ConnectAudio(kTestAddress, 0))
          .WillOnce(Return(BtifStatus()));
  EXPECT_EQ(BluetoothAudioCtrlAck::PENDING, encoding_transport->StartRequest(false));
  EXPECT_TRUE(encoding_transport->IsStreamActive());

  EXPECT_CALL(*headset_interface_, DisconnectAudio(kTestAddress))
          .WillOnce(Return(BtifStatus()));
  encoding_transport->StopRequest();
  EXPECT_FALSE(encoding_transport->IsStreamActive());
}

}  // namespace bluetooth::audio::aidl::hfp
