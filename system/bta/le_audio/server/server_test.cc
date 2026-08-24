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

#include <base/test/bind_test_util.h>
#include <bluetooth/log.h>
#include <bluetooth/storage/btif_config.h>
#include <com_android_bluetooth_flags.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "bta/le_audio/audio_hal_client/mock_peripheral_audio_hal.h"
#include "bta/le_audio/common/mock_iso_app_proxy.h"
#include "bta/le_audio/test/mock_ascs.h"
#include "bta/le_audio/test/mock_ase_manager.h"
#include "bta/le_audio/test/mock_le_audio_server_config_manager.h"
#include "bta/le_audio/test/mock_pacs.h"
#include "bta/mock/bta_gatt_api_mock.h"
#include "bta_le_audio_api.h"
#include "bta_le_audio_server_api.h"
#include "hardware/bt_le_audio.h"
#include "hardware/bt_le_audio_server.h"
#include "hci/controller_mock.h"
#include "main/shim/entry.h"
#include "main/shim/le_advertising_manager.h"
#include "mock_btif_config.h"
#include "stack/include/btm_client_interface.h"
#include "stack/mock/mock_stack_btm_interface.h"
#include "stack/mock/mock_stack_security_client_interface.h"
#include "test/mock/mock_btif_profile_storage.h"
#include "test/mock/mock_main_shim_entry.h"

using testing::_;
using testing::DoAll;
using testing::Return;
using testing::Test;

// FAKE DEPENDENCIES
namespace bluetooth {
namespace audio {
namespace le_audio {
// This is a fake implementation to resolve linker errors in tests.
LeAudioClientInterface* LeAudioClientInterface::Get() { return nullptr; }

std::optional<bluetooth::le_audio::ProviderInfo> LeAudioClientInterface::GetCodecConfigProviderInfo(
        void) const {
  return std::nullopt;
}
}  // namespace le_audio
}  // namespace audio

namespace le_audio {
std::ostream& operator<<(std::ostream& os, const CodecManager::UnicastConfigurationRequirements&) {
  return os;
}
namespace broadcaster {
std::ostream& operator<<(std::ostream& os, const BroadcastConfiguration&) { return os; }
}  // namespace broadcaster

static bool operator==(const AseEnableRequest& a, const AseEnableRequest& b) {
  return a.ase_id == b.ase_id && a.direction == b.direction &&
         a.audio_context_type == b.audio_context_type &&
         a.codec_id.coding_format == b.codec_id.coding_format &&
         a.codec_id.vendor_company_id == b.codec_id.vendor_company_id &&
         a.codec_id.vendor_codec_id == b.codec_id.vendor_codec_id;
}

}  // namespace le_audio

namespace shim {
class MockBleAdvertiserInterface : public BleAdvertiserInterface {
public:
  MOCK_METHOD(void, RegisterAdvertiser, (AdvertiserStatusCallback cb));
  MOCK_METHOD(void, GetOwnAddress, (uint8_t advertiser_id, GetAddressCallback cb));
  MOCK_METHOD(void, SetParameters,
              (uint8_t advertiser_id, AdvertiseParameters params, SetParametersCallback cb));
  MOCK_METHOD(void, SetData,
              (int advertiser_id, bool set_scan_rsp, std::vector<uint8_t> data, StatusCallback cb));
  MOCK_METHOD(void, Enable,
              (uint8_t advertiser_id, bool enable, StatusCallback cb, uint16_t duration,
               uint8_t maxExtAdvEvents, StatusCallback timeout_cb));
  MOCK_METHOD(void, Unregister, (uint8_t advertiser_id));
  MOCK_METHOD(void, StartAdvertising,
              (uint8_t advertiser_id, StatusCallback cb, AdvertiseParameters params,
               std::vector<uint8_t> advertise_data, std::vector<uint8_t> scan_response_data,
               int timeout_s, StatusCallback timeout_cb));
  MOCK_METHOD(void, StartAdvertisingSet,
              (uint8_t, int, AdvertisingSetStartedCallback, AdvertiseParameters,
               std::vector<uint8_t>, std::vector<uint8_t>, PeriodicAdvertisingParameters,
               std::vector<uint8_t>, uint16_t, uint8_t, AdvertiserStatusCallback));
  MOCK_METHOD(void, SetPeriodicAdvertisingParameters,
              (int advertiser_id, PeriodicAdvertisingParameters periodic_params,
               StatusCallback cb));
  MOCK_METHOD(void, SetPeriodicAdvertisingData,
              (int advertiser_id, std::vector<uint8_t> data, StatusCallback cb));
  MOCK_METHOD(void, SetPeriodicAdvertisingEnable,
              (int advertiser_id, bool enable, bool include_adi, StatusCallback cb));
  MOCK_METHOD(void, RegisterCallbacks, (AdvertisingCallbacks * callbacks));
  MOCK_METHOD((void), RegisterCallbacksNative, (AdvertisingCallbacks * callbacks, uint8_t app_id));
};
MockBleAdvertiserInterface* mock_ble_advertiser_interface_;
BleAdvertiserInterface* get_ble_advertiser_instance() { return mock_ble_advertiser_interface_; }
}  // namespace shim

namespace le_audio {
namespace {
class MockAscsAseStateMachine : public AscsAseStateMachine {
public:
  MockAscsAseStateMachine(bool is_source_ase, uint8_t ase_id, const RawAddress& peer,
                          ServiceCallbacks* callbacks)
      : AscsAseStateMachine(is_source_ase, ase_id, peer, callbacks) {}
  MOCK_METHOD(bool, ProcessEvent, (Events event, void* p_data), (override));
};
}  // namespace
}  // namespace le_audio
}  // namespace bluetooth

namespace {
// TEST CODE
using namespace bluetooth;

class LeAudioServerConfigManagerTest : public Test {
protected:
  void SetUp() override {
    com_android_bluetooth_flags_reset_flags();
    set_com_android_bluetooth_flags_leaudio_peripheral_use_dedicated_hal_client(true);
    config_manager_ = std::make_unique<le_audio::LeAudioServerConfigManager>();
  }
  void TearDown() override { config_manager_.reset(); }
  std::unique_ptr<le_audio::LeAudioServerConfigManager> config_manager_;
};

TEST_F(LeAudioServerConfigManagerTest, VerifyQosParameters_Success) {
  std::map<uint8_t, std::tuple<le_audio::types::LeAudioCodecId, std::vector<uint8_t>,
                               le_audio::ascs::AseStateQosConfiguration,
                               std::optional<le_audio::ascs::AseStateCodecConfiguration>>>
          params;

  le_audio::ascs::AseStateQosConfiguration qos = {
          .cig_id = 1,
          .cis_id = 1,
          .sdu_interval = 10000,
          .framing = 0x00,
          .phy = 0x02,
          .max_sdu = 100,
          .retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay = 40000,
  };

  le_audio::ascs::AseStateCodecConfiguration cached = {
          .framing = 0x00,
          .preferred_phy = 0x02,
          .preferred_retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay_min = 10000,
          .pres_delay_max = 50000,
          .preferred_pres_delay_min = 10000,
          .preferred_pres_delay_max = 50000,
          .codec_id = le_audio::types::LeAudioCodecIdLc3,
          .codec_spec_conf = {},
  };

  params[1] =
          std::make_tuple(le_audio::types::LeAudioCodecIdLc3, std::vector<uint8_t>{}, qos, cached);

  auto result = config_manager_->VerifyQosParameters(params);
  ASSERT_EQ(result.size(), 1u);
  ASSERT_EQ(result[1].first, le_audio::ascs::AseCtpResponseCode::SUCCESS);
}

TEST_F(LeAudioServerConfigManagerTest, VerifyQosParameters_FramingMismatch) {
  std::map<uint8_t, std::tuple<le_audio::types::LeAudioCodecId, std::vector<uint8_t>,
                               le_audio::ascs::AseStateQosConfiguration,
                               std::optional<le_audio::ascs::AseStateCodecConfiguration>>>
          params;

  le_audio::ascs::AseStateQosConfiguration qos = {
          .cig_id = 1,
          .cis_id = 1,
          .sdu_interval = 10000,
          .framing = 0x00, /* Unframed */
          .phy = 0x02,
          .max_sdu = 100,
          .retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay = 40000,
  };

  le_audio::ascs::AseStateCodecConfiguration cached = {
          .framing = 0x01, /* Unframed not supported */
          .preferred_phy = 0x02,
          .preferred_retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay_min = 10000,
          .pres_delay_max = 50000,
          .preferred_pres_delay_min = 10000,
          .preferred_pres_delay_max = 50000,
          .codec_id = le_audio::types::LeAudioCodecIdLc3,
          .codec_spec_conf = {},
  };

  params[1] =
          std::make_tuple(le_audio::types::LeAudioCodecIdLc3, std::vector<uint8_t>{}, qos, cached);

  auto result = config_manager_->VerifyQosParameters(params);
  ASSERT_EQ(result.size(), 1u);
  ASSERT_EQ(result[1].first,
            le_audio::ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE);
  ASSERT_EQ(result[1].second, le_audio::ascs::AseCtpResponseReason::FRAMING);
}

TEST_F(LeAudioServerConfigManagerTest, VerifyQosParameters_LatencyMismatch) {
  std::map<uint8_t, std::tuple<le_audio::types::LeAudioCodecId, std::vector<uint8_t>,
                               le_audio::ascs::AseStateQosConfiguration,
                               std::optional<le_audio::ascs::AseStateCodecConfiguration>>>
          params;

  le_audio::ascs::AseStateQosConfiguration qos = {
          .cig_id = 1,
          .cis_id = 1,
          .sdu_interval = 10000,
          .framing = 0x00,
          .phy = 0x02,
          .max_sdu = 100,
          .retrans_nb = 2,
          .max_transport_latency = 80, /* Violates cached 40ms */
          .pres_delay = 40000,
  };

  le_audio::ascs::AseStateCodecConfiguration cached = {
          .framing = 0x00,
          .preferred_phy = 0x02,
          .preferred_retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay_min = 10000,
          .pres_delay_max = 50000,
          .preferred_pres_delay_min = 10000,
          .preferred_pres_delay_max = 50000,
          .codec_id = le_audio::types::LeAudioCodecIdLc3,
          .codec_spec_conf = {},
  };

  params[1] =
          std::make_tuple(le_audio::types::LeAudioCodecIdLc3, std::vector<uint8_t>{}, qos, cached);

  auto result = config_manager_->VerifyQosParameters(params);
  ASSERT_EQ(result.size(), 1u);
  ASSERT_EQ(result[1].first,
            le_audio::ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE);
  ASSERT_EQ(result[1].second, le_audio::ascs::AseCtpResponseReason::MAX_TRANSPORT_LATENCY);
}

TEST_F(LeAudioServerConfigManagerTest, VerifyQosParameters_PresDelayNoPreference) {
  std::map<uint8_t, std::tuple<le_audio::types::LeAudioCodecId, std::vector<uint8_t>,
                               le_audio::ascs::AseStateQosConfiguration,
                               std::optional<le_audio::ascs::AseStateCodecConfiguration>>>
          params;

  le_audio::ascs::AseStateQosConfiguration qos = {
          .cig_id = 1,
          .cis_id = 1,
          .sdu_interval = 10000,
          .framing = 0x00,
          .phy = 0x02,
          .max_sdu = 100,
          .retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay = 0, /* 0 indicates no preference from Central */
  };

  le_audio::ascs::AseStateCodecConfiguration cached = {
          .framing = 0x00,
          .preferred_phy = 0x02,
          .preferred_retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay_min = 10000,
          .pres_delay_max = 50000,
          .preferred_pres_delay_min = 10000,
          .preferred_pres_delay_max = 50000,
          .codec_id = le_audio::types::LeAudioCodecIdLc3,
          .codec_spec_conf = {},
  };

  params[1] =
          std::make_tuple(le_audio::types::LeAudioCodecIdLc3, std::vector<uint8_t>{}, qos, cached);

  auto result = config_manager_->VerifyQosParameters(params);
  ASSERT_EQ(result.size(), 1u);
  ASSERT_EQ(result[1].first, le_audio::ascs::AseCtpResponseCode::SUCCESS);
}

TEST_F(LeAudioServerConfigManagerTest, VerifyQosParameters_PresDelayMismatch) {
  std::map<uint8_t, std::tuple<le_audio::types::LeAudioCodecId, std::vector<uint8_t>,
                               le_audio::ascs::AseStateQosConfiguration,
                               std::optional<le_audio::ascs::AseStateCodecConfiguration>>>
          params;

  le_audio::ascs::AseStateQosConfiguration qos = {
          .cig_id = 1,
          .cis_id = 1,
          .sdu_interval = 10000,
          .framing = 0x00,
          .phy = 0x02,
          .max_sdu = 100,
          .retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay = 5000, /* 5000us violates cached min of 10000us */
  };

  le_audio::ascs::AseStateCodecConfiguration cached = {
          .framing = 0x00,
          .preferred_phy = 0x02,
          .preferred_retrans_nb = 2,
          .max_transport_latency = 40,
          .pres_delay_min = 10000,
          .pres_delay_max = 50000,
          .preferred_pres_delay_min = 10000,
          .preferred_pres_delay_max = 50000,
          .codec_id = le_audio::types::LeAudioCodecIdLc3,
          .codec_spec_conf = {},
  };

  params[1] =
          std::make_tuple(le_audio::types::LeAudioCodecIdLc3, std::vector<uint8_t>{}, qos, cached);

  auto result = config_manager_->VerifyQosParameters(params);
  ASSERT_EQ(result.size(), 1u);
  ASSERT_EQ(result[1].first,
            le_audio::ascs::AseCtpResponseCode::INVALID_CONFIGURATION_PARAMETER_VALUE);
  ASSERT_EQ(result[1].second, le_audio::ascs::AseCtpResponseReason::PRESENTATION_DELAY);
}

static MockBtmClientInterface* btm_client_interface_mock_ptr = nullptr;

class MockLeAudioServerCallbacks : public le_audio::LeAudioServerCallbacks {
public:
  MOCK_METHOD(void, OnInitialized, (), (override));
  MOCK_METHOD(void, OnConnectionStateChanged,
              (const RawAddress& address, le_audio::GattConnectionState state), (override));
  MOCK_METHOD(void, OnDeviceRemoved, (const RawAddress& address), (override));
  MOCK_METHOD(void, OnStreamStartRequest,
              (const RawAddress& address, const std::vector<le_audio::AseEnableRequest>& requests),
              (override));
  MOCK_METHOD(void, OnStreamStarted,
              (const RawAddress& address, uint8_t stream_id, uint32_t audio_context_type),
              (override));
  MOCK_METHOD(void, OnRestoreAvailableAudioContexts,
              (const RawAddress& address, uint32_t sink_audio_context_type,
               uint32_t source_audio_context_type),
              (override));
  MOCK_METHOD(void, OnStreamMetadataUpdated,
              (const RawAddress& address, uint8_t stream_id, uint32_t audio_context_type),
              (override));
  MOCK_METHOD(void, OnSinkStreamReady, (const RawAddress& address), (override));
  MOCK_METHOD(void, OnSourceStreamReady, (const RawAddress& address), (override));
  MOCK_METHOD(void, OnStreamStopped, (const RawAddress& address, uint8_t stream_id), (override));
};

class LeAudioServerTest : public Test {
protected:
  void SetUp() override {
    com_android_bluetooth_flags_reset_flags();
    mock_pacs_ = std::make_shared<le_audio::MockPacs>();
    mock_ascs_ = std::make_shared<le_audio::MockAscs>();

    auto sm_factory = [](bool, uint8_t, const RawAddress&,
                         le_audio::AscsAseStateMachine::ServiceCallbacks*)
            -> std::unique_ptr<le_audio::AscsAseStateMachine> {
      return std::make_unique<le_audio::MockAscsAseStateMachine>(false, 0, RawAddress(), nullptr);
    };

    auto iso_app_factory =
            [](hci::iso_manager::CigCallbacks*) -> std::unique_ptr<bluetooth::IsoAppProxy> {
      return std::make_unique<bluetooth::MockIsoAppProxy>(nullptr, nullptr, nullptr);
    };

    mock_ase_manager_ = std::make_shared<le_audio::MockAseManager>(
            mock_ascs_, base::BindLambdaForTesting(sm_factory),
            base::BindLambdaForTesting(iso_app_factory));
    mock_config_manager_ = std::make_shared<le_audio::MockLeAudioServerConfigManager>();
    shim::mock_ble_advertiser_interface_ = new shim::MockBleAdvertiserInterface();
    hci::testing::mock_controller_ =
            std::make_unique<testing::NiceMock<hci::testing::MockController>>();
    btm_client_interface_mock_ptr = &mock_btm_interface_;
    set_mock_btm_client_interface(btm_client_interface_mock_ptr);
    get_btm_client_interface().link_policy.BTM_GetRole =
            [](const RawAddress& addr, tBT_TRANSPORT transport, tHCI_ROLE* role) {
              return btm_client_interface_mock_ptr->BTM_GetRole(addr, transport, role);
            };
    gatt::SetMockBtaGattServerInterface(&mock_gatt_server_if_);

    // New mock setup
    mock_audio_factory_ = new MockPeripheralAudioSessionFactory();
    mock_audio_provider_factory_ = new MockPeripheralAudioProviderFactory();
    mock_audio_out_ = new MockPeripheralAudioOut();
    mock_audio_in_ = new MockPeripheralAudioIn();

    ON_CALL(*mock_audio_provider_factory_, GetPlaybackSessionAudioProvider).WillByDefault([]() {
      auto mock_provider = std::make_unique<MockPeripheralAudioProvider>();
      ON_CALL(*mock_provider, GetProviderCapabilities)
              .WillByDefault(Return(std::vector<audio::le_audio::AudioHalCapability>()));
      return mock_provider;
    });
    ON_CALL(*mock_audio_provider_factory_, GetRecordingSessionAudioProvider).WillByDefault([]() {
      auto mock_provider = std::make_unique<MockPeripheralAudioProvider>();
      ON_CALL(*mock_provider, GetProviderCapabilities)
              .WillByDefault(Return(std::vector<audio::le_audio::AudioHalCapability>()));
      return mock_provider;
    });
    ON_CALL(*mock_audio_factory_, AcquirePlaybackSession)
            .WillByDefault(
                    [this](const audio::le_audio::PeripheralStreamCallbacks& callbacks, auto*) {
                      playback_callbacks_ = callbacks;
                      return std::unique_ptr<MockPeripheralAudioOut>(mock_audio_out_);
                    });
    ON_CALL(*mock_audio_factory_, AcquireRecordingSession)
            .WillByDefault(
                    [this](const audio::le_audio::PeripheralStreamCallbacks& callbacks, auto*) {
                      recording_callbacks_ = callbacks;
                      return std::unique_ptr<MockPeripheralAudioIn>(mock_audio_in_);
                    });
    ON_CALL(*mock_audio_factory_, ReleasePlaybackSession)
            .WillByDefault([this](std::unique_ptr<audio::le_audio::IPeripheralAudioOut> session) {
              session.release();
              mock_audio_out_ = nullptr;
            });
    ON_CALL(*mock_audio_factory_, ReleaseRecordingSession)
            .WillByDefault([this](std::unique_ptr<audio::le_audio::IPeripheralAudioIn> session) {
              session.release();
              mock_audio_in_ = nullptr;
            });
  }

  void Initialize() {
    auto dependencies = std::make_unique<le_audio::LeAudioServerDependencies>();
    dependencies->config_manager_factory = [this]() { return mock_config_manager_; };
    dependencies->pacs_factory = [this]() { return mock_pacs_; };
    dependencies->ascs_factory = [this]() { return mock_ascs_; };
    dependencies->ase_manager_factory = [this](auto) { return mock_ase_manager_; };
    dependencies->peripheral_audio_session_factory = [this]() { return mock_audio_factory_; };
    dependencies->peripheral_audio_provider_factory = [this]() {
      return mock_audio_provider_factory_;
    };

    ON_CALL(*hci::testing::mock_controller_, SupportsBleConnectedIsochronousStreamCentral)
            .WillByDefault(Return(true));
    ON_CALL(*hci::testing::mock_controller_, SupportsBleConnectedIsochronousStreamPeripheral)
            .WillByDefault(Return(true));

    EXPECT_CALL(*mock_pacs_, RegisterGattService(_, _))
            .WillOnce(testing::SaveArg<1>(&pacs_callbacks_));
    EXPECT_CALL(*mock_audio_provider_factory_, GetPlaybackSessionAudioProvider());
    EXPECT_CALL(*mock_audio_provider_factory_, GetRecordingSessionAudioProvider());
    EXPECT_CALL(*mock_ase_manager_, Initialize(_, _))
            .WillOnce(testing::DoAll(testing::SaveArg<0>(&asc_svc_descriptor_),
                                     testing::SaveArg<1>(&ase_manager_callbacks_)));
    EXPECT_CALL(mock_callbacks_, OnInitialized());
    ON_CALL(*mock_config_manager_, GetAscsDescriptor())
            .WillByDefault(Return(le_audio::Ascs::ServiceDescriptor()));
    ON_CALL(*mock_config_manager_, GetPacsDescriptor(_, _))
            .WillByDefault(Return(le_audio::Pacs::ServiceDescriptor()));

    server_instance_ =
            le_audio::LeAudioServer::Initialize(&mock_callbacks_, std::move(dependencies));
    ASSERT_NE(server_instance_, nullptr);
    ASSERT_NE(ase_manager_callbacks_, nullptr);
  }

  void TearDown() override {
    server_instance_.reset();
    delete shim::mock_ble_advertiser_interface_;
    delete mock_audio_factory_;
    delete mock_audio_provider_factory_;
    delete mock_audio_out_;
    delete mock_audio_in_;
    mock_audio_factory_ = nullptr;
    mock_audio_in_ = nullptr;
    mock_audio_out_ = nullptr;
    hci::testing::mock_controller_.reset();
    reset_mock_btm_client_interface();
    btm_client_interface_mock_ptr = nullptr;
    gatt::SetMockBtaGattServerInterface(nullptr);
  }

  std::unique_ptr<le_audio::LeAudioServer> server_instance_;
  testing::NiceMock<MockBtmClientInterface> mock_btm_interface_;
  testing::NiceMock<gatt::MockBtaGattServerInterface> mock_gatt_server_if_;
  MockLeAudioServerCallbacks mock_callbacks_;
  std::shared_ptr<le_audio::MockLeAudioServerConfigManager> mock_config_manager_;
  std::shared_ptr<le_audio::MockPacs> mock_pacs_;
  std::shared_ptr<le_audio::MockAscs> mock_ascs_;
  std::shared_ptr<le_audio::MockAseManager> mock_ase_manager_;
  le_audio::AseManager::Callbacks* ase_manager_callbacks_ = nullptr;
  le_audio::Pacs::Callbacks* pacs_callbacks_ = nullptr;
  le_audio::Ascs::ServiceDescriptor asc_svc_descriptor_;
  MockPeripheralAudioSessionFactory* mock_audio_factory_;
  MockPeripheralAudioProviderFactory* mock_audio_provider_factory_;
  MockPeripheralAudioOut* mock_audio_out_;
  MockPeripheralAudioIn* mock_audio_in_;
  audio::le_audio::PeripheralStreamCallbacks playback_callbacks_;
  audio::le_audio::PeripheralStreamCallbacks recording_callbacks_;
};

TEST_F(LeAudioServerTest, DecodingSessionResumeConfirmsStreaming) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;

  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = stream_id, .codec_configuration = {.codec_id = {.coding_format = 1}}}};
  ON_CALL(*mock_ase_manager_, IsSinkAse(stream_id)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[stream_id] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                                  le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // We expect 0 manual calls here because the server now relies on the adapter's
  // auto-confirmation mechanism when returning SUCCESS.
  EXPECT_CALL(*mock_audio_out_, ConfirmStreamingRequest()).Times(0);

  ASSERT_TRUE(playback_callbacks_.OnStartRequest);
  EXPECT_EQ(playback_callbacks_.OnStartRequest(), audio::le_audio::BluetoothAudioStatus::SUCCESS);

  testing::Mock::VerifyAndClearExpectations(mock_audio_out_);
}

TEST_F(LeAudioServerTest, EncodingSessionResumeConfirmsStreaming) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;

  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = stream_id, .codec_configuration = {.codec_id = {.coding_format = 1}}}};
  ON_CALL(*mock_ase_manager_, IsSinkAse(stream_id)).WillByDefault(Return(false));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[stream_id] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                                  le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_in_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // We expect 0 manual calls here because the server now relies on the adapter's
  // auto-confirmation mechanism when returning SUCCESS.
  EXPECT_CALL(*mock_audio_in_, ConfirmStreamingRequest()).Times(0);

  ASSERT_TRUE(recording_callbacks_.OnStartRequest);
  EXPECT_EQ(recording_callbacks_.OnStartRequest(), audio::le_audio::BluetoothAudioStatus::SUCCESS);

  testing::Mock::VerifyAndClearExpectations(mock_audio_in_);
}

TEST_F(LeAudioServerTest, DecodingSessionSuspendReturnsSuccess) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;

  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = stream_id, .codec_configuration = {.codec_id = {.coding_format = 1}}}};
  ON_CALL(*mock_ase_manager_, IsSinkAse(stream_id)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[stream_id] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                                  le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // We expect 0 manual calls here because the server now relies on the adapter's
  // auto-confirmation mechanism when returning SUCCESS.
  EXPECT_CALL(*mock_audio_out_, ConfirmStreamingRequest()).Times(0);
  ASSERT_TRUE(playback_callbacks_.OnStartRequest);
  EXPECT_EQ(playback_callbacks_.OnStartRequest(), audio::le_audio::BluetoothAudioStatus::SUCCESS);

  ASSERT_TRUE(playback_callbacks_.OnSuspendRequest);
  EXPECT_EQ(playback_callbacks_.OnSuspendRequest(), audio::le_audio::BluetoothAudioStatus::SUCCESS);
}

TEST_F(LeAudioServerTest, EncodingSessionSuspendReturnsSuccess) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;

  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = stream_id, .codec_configuration = {.codec_id = {.coding_format = 1}}}};
  ON_CALL(*mock_ase_manager_, IsSinkAse(stream_id)).WillByDefault(Return(false));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[stream_id] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                                  le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_in_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // We expect 0 manual calls here because the server now relies on the adapter's
  // auto-confirmation mechanism when returning SUCCESS.
  EXPECT_CALL(*mock_audio_in_, ConfirmStreamingRequest()).Times(0);
  ASSERT_TRUE(recording_callbacks_.OnStartRequest);
  EXPECT_EQ(recording_callbacks_.OnStartRequest(), audio::le_audio::BluetoothAudioStatus::SUCCESS);

  ASSERT_TRUE(recording_callbacks_.OnSuspendRequest);
  EXPECT_EQ(recording_callbacks_.OnSuspendRequest(),
            audio::le_audio::BluetoothAudioStatus::SUCCESS);
}

TEST_F(LeAudioServerTest, Initialize) { Initialize(); }

TEST_F(LeAudioServerTest, InitializeFailsIfNoIsoSupport) {
  auto dependencies = std::make_unique<le_audio::LeAudioServerDependencies>();
  dependencies->config_manager_factory = [this]() { return mock_config_manager_; };
  dependencies->pacs_factory = [this]() { return mock_pacs_; };
  dependencies->ascs_factory = [this]() { return mock_ascs_; };
  dependencies->ase_manager_factory = [this](auto) { return mock_ase_manager_; };
  dependencies->peripheral_audio_session_factory = []() { return nullptr; };
  dependencies->peripheral_audio_provider_factory = []() { return nullptr; };

  ON_CALL(*hci::testing::mock_controller_, SupportsBleConnectedIsochronousStreamCentral)
          .WillByDefault(Return(false));
  ON_CALL(*hci::testing::mock_controller_, SupportsBleConnectedIsochronousStreamPeripheral)
          .WillByDefault(Return(false));

  EXPECT_CALL(mock_callbacks_, OnInitialized()).Times(0);
  server_instance_ = le_audio::LeAudioServer::Initialize(&mock_callbacks_, std::move(dependencies));
  ASSERT_EQ(server_instance_, nullptr);
}

TEST_F(LeAudioServerTest, OnClientDisconnected) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::DISCONNECTED));
  ase_manager_callbacks_->OnClientDisconnected(addr);
}

TEST_F(LeAudioServerTest, OnClientConnected_AsPeripheral) {
  set_com_android_bluetooth_flags_leaudio_peripheral_api_impl_improvement(true);
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  EXPECT_CALL(mock_btm_interface_, BTM_GetRole(_, _, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(*mock_ase_manager_, IsKnownPeerDevice(addr)).WillOnce(Return(true));
  ON_CALL(*mock_ascs_, GetConnectionId(addr)).WillByDefault(Return(1));
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::CONNECTED));

  pacs_callbacks_->OnDeviceConnected(addr);
  ase_manager_callbacks_->OnClientConnected(addr);
}

TEST_F(LeAudioServerTest, OnClientConnected_AsCentralFails) {
  set_com_android_bluetooth_flags_leaudio_peripheral_api_impl_improvement(true);
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  EXPECT_CALL(mock_btm_interface_, BTM_GetRole(_, _, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_CENTRAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(*mock_ase_manager_, IsKnownPeerDevice(addr)).WillOnce(Return(true));
  ON_CALL(*mock_ascs_, GetConnectionId(addr)).WillByDefault(Return(1));
  EXPECT_CALL(mock_callbacks_, OnConnectionStateChanged(addr, _)).Times(0);

  pacs_callbacks_->OnDeviceConnected(addr);
  ase_manager_callbacks_->OnClientConnected(addr);
}

TEST_F(LeAudioServerTest, ConfirmStreamStartRequest_Allowed) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  EXPECT_CALL(*mock_ase_manager_, ConfirmAseEnableRequest(addr, true));
  server_instance_->ConfirmStreamStartRequest(addr, true);
}

TEST_F(LeAudioServerTest, ConfirmStreamStartRequest_Denied) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  EXPECT_CALL(*mock_ase_manager_, ConfirmAseEnableRequest(addr, false));
  server_instance_->ConfirmStreamStartRequest(addr, false);
}

TEST_F(LeAudioServerTest, StopStream) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;

  EXPECT_CALL(*mock_ase_manager_, ReleaseAse(addr, stream_id));
  server_instance_->StopStream(addr, stream_id);
}

TEST_F(LeAudioServerTest, OnAseEnableRequest) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<le_audio::AseEnableRequest> requests = {le_audio::AseEnableRequest{
          .ase_id = 1, .direction = le_audio::types::kLeAudioDirectionSink}};

  EXPECT_CALL(mock_callbacks_, OnStreamStartRequest(addr, requests));
  ase_manager_callbacks_->OnAseEnableRequest(addr, requests);
}

TEST_F(LeAudioServerTest, StreamStartSequence_ForSink) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;
  uint32_t audio_context_type = static_cast<uint32_t>(le_audio::types::LeAudioContextType::MEDIA);

  // Setup for OnDecodingIsoChannelParametersUpdated
  tBLE_BD_ADDR addr_with_type = {};
  addr_with_type.bda = addr;
  addr_with_type.type = BLE_ADDR_RANDOM;
  uint16_t cis_conn_hdl = 1234;
  std::optional<le_audio::ascs::AseStateCodecConfiguration> codec_config =
          std::make_optional<le_audio::ascs::AseStateCodecConfiguration>();
  std::optional<le_audio::ascs::AseStateQosConfiguration> qos_config =
          std::make_optional<le_audio::ascs::AseStateQosConfiguration>();
  uint8_t target_latency = 0;
  std::optional<std::vector<uint8_t>> metadata = std::make_optional<std::vector<uint8_t>>();

  // To call OnSinkStreamReady, is_decoding_session_started_ must be true.
  // This is set in StartDecodingAudioSession, which is called from OnCodecConfigRequest.
  // So we need to call OnCodecConfigRequest first to start the decoding session.
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = stream_id, .codec_configuration = {.codec_id = {.coding_format = 1}}}};
  ON_CALL(*mock_ase_manager_, IsSinkAse(stream_id)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[stream_id] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                                  le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Expectations
  EXPECT_CALL(mock_callbacks_, OnSinkStreamReady(addr));
  EXPECT_CALL(mock_callbacks_, OnStreamStarted(addr, stream_id, audio_context_type));

  // Call sequence
  ase_manager_callbacks_->OnDecodingIsoChannelParametersUpdated(
          addr, addr_with_type, stream_id, cis_conn_hdl, codec_config, qos_config, target_latency,
          metadata);
  ase_manager_callbacks_->OnAseStreamStarted(addr, stream_id, audio_context_type);
}

TEST_F(LeAudioServerTest, StreamStartSequence_ForSource) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;
  uint32_t audio_context_type = static_cast<uint32_t>(le_audio::types::LeAudioContextType::MEDIA);

  ON_CALL(*mock_ase_manager_, IsSourceAse(stream_id)).WillByDefault(Return(true));

  // Setup for OnEncodingIsoChannelParametersUpdated
  tBLE_BD_ADDR addr_with_type = {};
  addr_with_type.bda = addr;
  addr_with_type.type = BLE_ADDR_RANDOM;
  uint16_t cis_conn_hdl = 1234;
  std::optional<le_audio::ascs::AseStateCodecConfiguration> codec_config =
          std::make_optional<le_audio::ascs::AseStateCodecConfiguration>();
  std::optional<le_audio::ascs::AseStateQosConfiguration> qos_config =
          std::make_optional<le_audio::ascs::AseStateQosConfiguration>();
  uint8_t target_latency = 0;
  std::optional<std::vector<uint8_t>> metadata = std::make_optional<std::vector<uint8_t>>();

  // To call OnEncodingIsoChannelParametersUpdated, encoding_session_ must exist.
  // This is created in StartEncodingAudioSession, which is called from OnCodecConfigRequest.
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = stream_id, .codec_configuration = {.codec_id = {.coding_format = 1}}}};
  ON_CALL(*mock_ase_manager_, IsSinkAse(stream_id)).WillByDefault(Return(false));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[stream_id] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                                  le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_in_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Expectations
  EXPECT_CALL(mock_callbacks_, OnStreamStarted(addr, stream_id, audio_context_type));
  EXPECT_CALL(mock_callbacks_, OnSourceStreamReady(addr));

  // Call sequence
  ase_manager_callbacks_->OnEncodingIsoChannelParametersUpdated(
          cis_conn_hdl, addr, addr_with_type, codec_config, qos_config, target_latency, metadata);
  ase_manager_callbacks_->OnAseStreamStarted(addr, stream_id, audio_context_type);
}

TEST_F(LeAudioServerTest, OnAseStopped) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;

  EXPECT_CALL(mock_callbacks_, OnStreamStopped(addr, stream_id));

  ase_manager_callbacks_->OnAseStopped(addr, stream_id);
}

TEST_F(LeAudioServerTest, OnAseMetadataUpdated) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t stream_id = 1;
  uint32_t audio_context_type =
          static_cast<uint32_t>(le_audio::types::LeAudioContextType::CONVERSATIONAL);

  EXPECT_CALL(mock_callbacks_, OnStreamMetadataUpdated(addr, stream_id, audio_context_type));

  ase_manager_callbacks_->OnAseMetadataUpdated(addr, stream_id, audio_context_type);
}

TEST_F(LeAudioServerTest, OnCodecConfigRequestConfiguresAses) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = 1, .codec_configuration = {.codec_id = {.coding_format = 1}}}};

  ON_CALL(*mock_ase_manager_, IsSinkAse(1)).WillByDefault(Return(true));

  audio::le_audio::endpoint_config_rsp rsp;
  rsp[1] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});

  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));

  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);
}

TEST_F(LeAudioServerTest, OnAllSinkAsesInIdleStopsDecodingSession) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = 1, .codec_configuration = {.codec_id = {.coding_format = 1}}}};

  ON_CALL(*mock_ase_manager_, IsSinkAse(1)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[1] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));

  // Start the session
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Now set expectation on the created mock
  EXPECT_CALL(*mock_audio_out_, Stop());
  EXPECT_CALL(*mock_ase_manager_, GetNonIdlePeerDevices()).WillOnce(Return(std::set<RawAddress>()));

  // Trigger idle
  ase_manager_callbacks_->OnAllSinkAsesInIdle(addr);
}

TEST_F(LeAudioServerTest, OnAllSinkAsesInIdleButOneIsStillActive) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  RawAddress other_addr = RawAddress::FromString("AA:BB:CC:DD:EE:FF").value();
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = 1, .codec_configuration = {.codec_id = {.coding_format = 1}}}};

  ON_CALL(*mock_ase_manager_, IsSinkAse(1)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[1] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));

  // Start the session
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Now set expectation on the created mock
  EXPECT_CALL(*mock_audio_out_, Stop()).Times(0);
  EXPECT_CALL(*mock_ase_manager_, GetNonIdlePeerDevices())
          .WillOnce(Return(std::set<RawAddress>({other_addr})));
  EXPECT_CALL(*mock_ase_manager_, IsActiveSinkStream(other_addr)).WillOnce(Return(true));

  // Trigger idle for the first device
  ase_manager_callbacks_->OnAllSinkAsesInIdle(addr);
}

TEST_F(LeAudioServerTest, OnAllSourceAsesInIdleStopsEncodingSession) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = 1, .codec_configuration = {.codec_id = {.coding_format = 1}}}};

  ON_CALL(*mock_ase_manager_, IsSourceAse(1)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[1] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_in_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));

  // Start the session
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Now set expectation on the created mock
  EXPECT_CALL(*mock_audio_in_, Stop());
  EXPECT_CALL(*mock_ase_manager_, GetNonIdlePeerDevices()).WillOnce(Return(std::set<RawAddress>()));

  // Trigger idle
  ase_manager_callbacks_->OnAllSourceAsesInIdle(addr);
}

TEST_F(LeAudioServerTest, OnSinkAsesInIdleDoesNotStopEncodingSession) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = 1, .codec_configuration = {.codec_id = {.coding_format = 1}}}};

  ON_CALL(*mock_ase_manager_, IsSinkAse(1)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[1] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));

  // Start the session
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Now set expectation on the created mock
  EXPECT_CALL(*mock_audio_out_, Stop());
  EXPECT_CALL(*mock_audio_in_, Stop()).Times(0);
  EXPECT_CALL(*mock_ase_manager_, GetNonIdlePeerDevices()).WillOnce(Return(std::set<RawAddress>()));

  // Trigger idle for sink ases
  ase_manager_callbacks_->OnAllSinkAsesInIdle(addr);
}

TEST_F(LeAudioServerTest, OnAllAsesInIdleStopsBothSessions_ForCall) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<le_audio::ascs::AseCodecConfigurationReq> reqs = {
          {.ase_id = 1, .codec_configuration = {.codec_id = {.coding_format = 1}}},
          {.ase_id = 2, .codec_configuration = {.codec_id = {.coding_format = 1}}}};

  ON_CALL(*mock_ase_manager_, IsSinkAse(1)).WillByDefault(Return(true));
  ON_CALL(*mock_ase_manager_, IsSourceAse(2)).WillByDefault(Return(true));
  audio::le_audio::endpoint_config_rsp rsp;
  rsp[1] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});
  rsp[2] = std::make_pair(le_audio::ascs::AseStateCodecConfiguration{},
                          le_audio::ascs::DataPathConfiguration{});
  EXPECT_CALL(*mock_audio_out_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));
  EXPECT_CALL(*mock_audio_in_, RequestAseConfigurations(_, _)).WillOnce(Return(rsp));

  // Start the session
  ase_manager_callbacks_->OnCodecConfigRequest(addr, reqs);

  // Now set expectation on the created mock
  EXPECT_CALL(*mock_audio_out_, Stop());
  EXPECT_CALL(*mock_audio_in_, Stop());
  EXPECT_CALL(*mock_ase_manager_, GetNonIdlePeerDevices())
          .WillRepeatedly(Return(std::set<RawAddress>()));

  // Trigger idle for all ases
  ase_manager_callbacks_->OnAllSinkAsesInIdle(addr);
  ase_manager_callbacks_->OnAllSourceAsesInIdle(addr);
}

TEST_F(LeAudioServerTest, OnGetAvailableAudioContexts) {
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  auto contexts = le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>({
          .sink = le_audio::types::AudioContexts(0x0004),
          .source = le_audio::types::AudioContexts(0x0004),
  });

  EXPECT_CALL(*mock_config_manager_, GetAvailableAudioContexts(addr)).WillOnce(Return(contexts));

  auto result = pacs_callbacks_->OnGetAvailableAudioContexts(addr);
  EXPECT_EQ(result, contexts);
}

TEST_F(LeAudioServerTest, SetAvailableAudioContexts) {
  set_com_android_bluetooth_flags_leaudio_peripheral_persistent_storage(true);
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint16_t context_type = 0x0004;  // MEDIA
  auto contexts = le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>({
          .sink = le_audio::types::AudioContexts(context_type),
          .source = le_audio::types::AudioContexts(context_type),
  });

  bool storage_sink_set = false;
  bool storage_source_set = false;
  test::mock::btif_profile_storage::btif_storage_set_leaudio_peripheral_sink_available_context_types
          .body = [&](const RawAddress& a, uint16_t c) {
    if (a == addr && c == context_type) {
      storage_sink_set = true;
    }
  };
  test::mock::btif_profile_storage::
          btif_storage_set_leaudio_peripheral_source_available_context_types.body =
          [&](const RawAddress& a, uint16_t c) {
            if (a == addr && c == context_type) {
              storage_source_set = true;
            }
          };

  EXPECT_CALL(*mock_config_manager_, SetAvailableAudioContexts(addr, contexts));
  EXPECT_CALL(*mock_pacs_, UpdateAvailableAudioContexts(addr, contexts)).WillOnce(Return(true));

  server_instance_->SetAvailableAudioContexts(addr, context_type);
  EXPECT_TRUE(storage_sink_set);
  EXPECT_TRUE(storage_source_set);
}

TEST_F(LeAudioServerTest, RemoveDevice) {
  set_com_android_bluetooth_flags_leaudio_peripheral_persistent_storage(true);
  Initialize();
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  bool storage_erased = false;
  test::mock::btif_profile_storage::
          btif_storage_erase_all_leaudio_peripheral_available_context_types.body =
          [&](const RawAddress& a) {
            if (a == addr) {
              storage_erased = true;
            }
          };

  EXPECT_CALL(*mock_config_manager_, EraseAvailableAudioContexts(addr));
  EXPECT_CALL(mock_callbacks_, OnDeviceRemoved(addr));

  server_instance_->RemoveDevice(addr);
  EXPECT_TRUE(storage_erased);
}

TEST_F(LeAudioServerTest, RestoreAvailableAudioContexts) {
  set_com_android_bluetooth_flags_leaudio_peripheral_persistent_storage(true);
  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint16_t sink_context = 0x0001;  // CONVERSATIONAL
  uint16_t source_context = 0x0001;
  auto contexts = le_audio::types::BidirectionalPair<le_audio::types::AudioContexts>({
          .sink = le_audio::types::AudioContexts(sink_context),
          .source = le_audio::types::AudioContexts(source_context),
  });

  // Setup storage to return values
  test::mock::btif_profile_storage::btif_storage_get_leaudio_peripheral_sink_available_context_types
          .body = [&](const RawAddress& a, uint16_t& out) {
    if (a == addr) {
      out = sink_context;
      return true;
    }
    return false;
  };
  test::mock::btif_profile_storage::
          btif_storage_get_leaudio_peripheral_source_available_context_types.body =
          [&](const RawAddress& a, uint16_t& out) {
            if (a == addr) {
              out = source_context;
              return true;
            }
            return false;
          };
  // Notified values same as current to avoid PACS update
  test::mock::btif_profile_storage::
          btif_storage_get_leaudio_peripheral_sink_available_context_types_notified.body =
          [&](const RawAddress& a, uint16_t& out) {
            if (a == addr) {
              out = sink_context;
              return true;
            }
            return false;
          };
  test::mock::btif_profile_storage::
          btif_storage_get_leaudio_peripheral_source_available_context_types_notified.body =
          [&](const RawAddress& a, uint16_t& out) {
            if (a == addr) {
              out = source_context;
              return true;
            }
            return false;
          };

  // Mock bonded client
  test::mock::btif_config::btif_config_get_paired_devices.body = [&]() {
    return std::vector<RawAddress>{addr};
  };

  EXPECT_CALL(*mock_config_manager_, SetAvailableAudioContexts(addr, contexts));
  EXPECT_CALL(mock_callbacks_, OnRestoreAvailableAudioContexts(addr, sink_context, source_context));

  Initialize();
}

TEST_F(LeAudioServerTest, RendezvousConnectionPattern) {
  set_com_android_bluetooth_flags_leaudio_peripheral_api_impl_improvement(true);

  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  Initialize();

  EXPECT_CALL(mock_btm_interface_, BTM_GetRole(_, _, _))
          .WillRepeatedly([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(*mock_ase_manager_, IsKnownPeerDevice(addr)).WillRepeatedly(Return(true));
  ON_CALL(*mock_ascs_, GetConnectionId(addr)).WillByDefault(Return(1));

  // 1. PACS connects alone -> no OnConnectionStateChanged callback
  EXPECT_CALL(mock_callbacks_, OnConnectionStateChanged(addr, _)).Times(0);
  pacs_callbacks_->OnDeviceConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // Disconnect PACS to test ASCS alone
  pacs_callbacks_->OnDeviceDisconnected(addr);

  // 2. ASCS connects alone -> no OnConnectionStateChanged callback
  EXPECT_CALL(mock_callbacks_, OnConnectionStateChanged(addr, _)).Times(0);
  ase_manager_callbacks_->OnClientConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 3. PACS connects while ASCS is connected -> fires GattConnectionState::CONNECTED
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::CONNECTED))
          .Times(1);
  pacs_callbacks_->OnDeviceConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 4. ASCS disconnects -> fires GattConnectionState::DISCONNECTED
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::DISCONNECTED))
          .Times(1);
  ase_manager_callbacks_->OnClientDisconnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);
}

TEST_F(LeAudioServerTest, LegacyConnectionPatternWithoutRendezvous) {
  set_com_android_bluetooth_flags_leaudio_peripheral_api_impl_improvement(false);

  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  Initialize();

  EXPECT_CALL(mock_btm_interface_, BTM_GetRole(_, _, _))
          .WillOnce([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(*mock_ase_manager_, IsKnownPeerDevice(addr)).WillOnce(Return(true));
  ON_CALL(*mock_ascs_, GetConnectionId(addr)).WillByDefault(Return(1));

  // Legacy connection fires CONNECTED immediately on ASCS connection without PACS
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::CONNECTED))
          .Times(1);
  ase_manager_callbacks_->OnClientConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);
}

TEST_F(LeAudioServerTest, RendezvousNoDuplicateConnectedOnPacsDropAndRestore) {
  set_com_android_bluetooth_flags_leaudio_peripheral_api_impl_improvement(true);

  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  Initialize();

  EXPECT_CALL(mock_btm_interface_, BTM_GetRole(_, _, _))
          .WillRepeatedly([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(*mock_ase_manager_, IsKnownPeerDevice(addr)).WillRepeatedly(Return(true));
  ON_CALL(*mock_ascs_, GetConnectionId(addr)).WillByDefault(Return(1));

  // 1. PACS & ASCS both connect -> fires CONNECTED once
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::CONNECTED))
          .Times(1);
  pacs_callbacks_->OnDeviceConnected(addr);
  ase_manager_callbacks_->OnClientConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 2. PACS disconnects -> no callback is fired
  EXPECT_CALL(mock_callbacks_, OnConnectionStateChanged(addr, _)).Times(0);
  pacs_callbacks_->OnDeviceDisconnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 3. PACS reconnects -> no duplicate CONNECTED callback is fired
  EXPECT_CALL(mock_callbacks_, OnConnectionStateChanged(addr, _)).Times(0);
  pacs_callbacks_->OnDeviceConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 4. ASCS disconnects -> fires DISCONNECTED
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::DISCONNECTED))
          .Times(1);
  ase_manager_callbacks_->OnClientDisconnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);
}

TEST_F(LeAudioServerTest, RendezvousSymmetricOnAscsDropAndRestore) {
  set_com_android_bluetooth_flags_leaudio_peripheral_api_impl_improvement(true);

  RawAddress addr = std::array<uint8_t, 6>{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

  Initialize();

  EXPECT_CALL(mock_btm_interface_, BTM_GetRole(_, _, _))
          .WillRepeatedly([](const RawAddress&, tBT_TRANSPORT, tHCI_ROLE* p_role) {
            *p_role = HCI_ROLE_PERIPHERAL;
            return tBTM_STATUS::BTM_SUCCESS;
          });

  EXPECT_CALL(*mock_ase_manager_, IsKnownPeerDevice(addr)).WillRepeatedly(Return(true));
  ON_CALL(*mock_ascs_, GetConnectionId(addr)).WillByDefault(Return(1));

  // 1. PACS & ASCS both connect -> fires CONNECTED once
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::CONNECTED))
          .Times(1);
  pacs_callbacks_->OnDeviceConnected(addr);
  ase_manager_callbacks_->OnClientConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 2. ASCS disconnects -> fires DISCONNECTED immediately
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::DISCONNECTED))
          .Times(1);
  ase_manager_callbacks_->OnClientDisconnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 3. ASCS reconnects -> fires CONNECTED again (PACS was still connected)
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::CONNECTED))
          .Times(1);
  ase_manager_callbacks_->OnClientConnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);

  // 4. ASCS disconnects again -> fires DISCONNECTED again
  EXPECT_CALL(mock_callbacks_,
              OnConnectionStateChanged(addr, le_audio::GattConnectionState::DISCONNECTED))
          .Times(1);
  ase_manager_callbacks_->OnClientDisconnected(addr);
  testing::Mock::VerifyAndClearExpectations(&mock_callbacks_);
}

}  // namespace
