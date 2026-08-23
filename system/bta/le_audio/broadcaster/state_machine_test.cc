/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

#include "state_machine.h"

#include <com_android_bluetooth_flags.h>
#include <flag_macros.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <future>

#include "../le_audio_types.h"
#include "broadcast_configuration_provider.h"
#include "mock_codec_manager.h"
#include "stack/include/btm_ble_api_types.h"
#include "stack/include/btm_iso_api.h"
#include "stack/include/btm_iso_api_types.h"
#include "stack/mock/mock_stack_btm_iso.h"
#include "test/common/mock_functions.h"
#include "test/mock/mock_main_shim_le_advertising_manager.h"

using namespace bluetooth::hci::iso_manager;

using bluetooth::hci::IsoManager;
using bluetooth::le_audio::BasicAudioAnnouncementData;
using testing::_;
using testing::Mock;
using testing::Return;
using testing::SaveArg;
using testing::Test;

// Disables most likely false-positives from base::SplitString()
extern "C" const char* __asan_default_options();
extern "C" const char* __asan_default_options() { return "detect_container_overflow=0"; }

void btsnd_hcic_ble_rand(base::OnceCallback<void(Octet8)> /*cb*/) {}

namespace bluetooth::le_audio {
namespace broadcaster {
namespace {
// bit 0: encrypted, bit 1: standard quality present
static const uint8_t test_public_broadcast_features = 0x3;
static const std::string test_broadcast_name = "Test";
static const std::vector<uint8_t> default_public_metadata = {
        5, bluetooth::le_audio::types::kLeAudioMetadataTypeProgramInfo, 0x1, 0x2, 0x3, 0x4};

class MockBroadcastStatMachineCallbacks : public IBroadcastStateMachineCallbacks {
public:
  MockBroadcastStatMachineCallbacks() = default;
  MockBroadcastStatMachineCallbacks(const MockBroadcastStatMachineCallbacks&) = delete;
  MockBroadcastStatMachineCallbacks& operator=(const MockBroadcastStatMachineCallbacks&) = delete;

  ~MockBroadcastStatMachineCallbacks() override = default;

  MOCK_METHOD((void), OnStateMachineCreateStatus, (uint32_t broadcast_id, bool initialized),
              (override));
  MOCK_METHOD((void), OnStateMachineDestroyed, (uint32_t broadcast_id), (override));
  MOCK_METHOD((void), OnStateMachineEvent,
              (uint32_t broadcast_id, BroadcastStateMachine::State state, const void* data),
              (override));
  MOCK_METHOD((void), OnOwnAddressResponse,
              (uint32_t broadcast_id, uint8_t addr_type, RawAddress addr), (override));
  MOCK_METHOD((void), OnBigCreated, (const std::vector<uint16_t>& conn_handle), (override));
  MOCK_METHOD((void), OnAnnouncementUpdated, (uint32_t broadcast_id), (override));
};

class MockBroadcastAdvertisingCallbacks : public AdvertisingCallbacks {
public:
  MockBroadcastAdvertisingCallbacks() = default;
  MockBroadcastAdvertisingCallbacks(const MockBroadcastAdvertisingCallbacks&) = delete;
  MockBroadcastAdvertisingCallbacks& operator=(const MockBroadcastAdvertisingCallbacks&) = delete;

  ~MockBroadcastAdvertisingCallbacks() override = default;

  MOCK_METHOD((void), OnAdvertisingSetStarted,
              (int reg_id, uint8_t advertiser_id, int8_t tx_power, uint8_t status), (override));
  MOCK_METHOD((void), OnAdvertisingEnabled, (uint8_t advertiser_id, bool enable, uint8_t status),
              (override));
  MOCK_METHOD((void), OnAdvertisingDataSet, (uint8_t advertiser_id, uint8_t status), (override));
  MOCK_METHOD((void), OnScanResponseDataSet, (uint8_t advertiser_id, uint8_t status), (override));
  MOCK_METHOD((void), OnAdvertisingParametersUpdated,
              (uint8_t advertiser_id, int8_t tx_power, uint8_t status), (override));
  MOCK_METHOD((void), OnPeriodicAdvertisingParametersUpdated,
              (uint8_t advertiser_id, uint8_t status), (override));
  MOCK_METHOD((void), OnPeriodicAdvertisingDataSet, (uint8_t advertiser_id, uint8_t status),
              (override));
  MOCK_METHOD((void), OnPeriodicAdvertisingEnabled,
              (uint8_t advertiser_id, bool enable, uint8_t status), (override));
  MOCK_METHOD((void), OnOwnAddressRead,
              (uint8_t advertiser_id, uint8_t address_type, RawAddress address), (override));
};

class StateMachineTest : public Test {
protected:
  void SetUp() override {
    reset_mock_function_count_map();
    set_com_android_bluetooth_flags_leaudio_broadcast_announcement_no_fragment(true);
    MockBleAdvertisingManager::Initialize();

    mock_ble_advertising_manager_ = MockBleAdvertisingManager::Get();

    codec_manager_ = bluetooth::le_audio::CodecManager::GetInstance();
    ASSERT_NE(codec_manager_, nullptr);
    std::vector<bluetooth::le_audio::btle_audio_codec_config_t> mock_offloading_preference(0);
    codec_manager_->Start(mock_offloading_preference);
    mock_codec_manager_ = MockCodecManager::GetInstance();
    ASSERT_NE(mock_codec_manager_, nullptr);

    sm_callbacks_.reset(new MockBroadcastStatMachineCallbacks());
    adv_callbacks_.reset(new MockBroadcastAdvertisingCallbacks());
    constexpr bluetooth::hci::iso_manager::IsoClientHandle kClientHandle = 1;
    BroadcastStateMachine::Initialize(sm_callbacks_.get(), adv_callbacks_.get(), kClientHandle);

    ON_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
            .WillByDefault(
                    [this](uint8_t /*app_id*/, int /*reg_id*/,
                           ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                           ::AdvertiseParameters /*params*/,
                           std::vector<uint8_t> /*advertise_data*/,
                           std::vector<uint8_t> /*scan_response_data*/,
                           ::PeriodicAdvertisingParameters /*periodic_params*/,
                           std::vector<uint8_t> /*periodic_data*/, uint16_t /*duration*/,
                           uint8_t /*maxExtAdvEvents*/,
                           ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
                      static uint8_t advertiser_id = 1;
                      int8_t tx_power = 20;
                      uint8_t status = 0;
                      this->adv_callbacks_->OnAdvertisingSetStarted(
                              BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id++,
                              tx_power, status);
                    });

    ON_CALL(*mock_ble_advertising_manager_, Enable)
            .WillByDefault([this](uint8_t advertiser_id, bool enable,
                                  ::BleAdvertiserInterface::StatusCallback /*cb*/,
                                  uint16_t /*duration*/, uint8_t /*maxExtAdvEvents*/,
                                  ::BleAdvertiserInterface::StatusCallback /*timeout_cb*/) {
              uint8_t status = 0;
              this->adv_callbacks_->OnAdvertisingEnabled(advertiser_id, enable, status);
            });

    ON_CALL(*mock_ble_advertising_manager_, GetOwnAddress)
            .WillByDefault(
                    [](uint8_t /*inst_id*/, ::BleAdvertiserInterface::GetAddressCallback cb) {
                      uint8_t address_type = 0x02;
                      std::move(cb).Run(address_type, "11:22:33:44:55:66");
                    });

    ON_CALL(*mock_ble_advertising_manager_, SetData)
            .WillByDefault([this](int advertiser_id, bool /*set_scan_rsp*/,
                                  std::vector<uint8_t> /*data*/,
                                  ::BleAdvertiserInterface::StatusCallback /*cb*/) {
              uint8_t status = 0;
              this->adv_callbacks_->OnAdvertisingDataSet(advertiser_id, status);
            });

    ON_CALL(*mock_ble_advertising_manager_, SetPeriodicAdvertisingData)
            .WillByDefault([this](int advertiser_id, std::vector<uint8_t> /*data*/,
                                  ::BleAdvertiserInterface::StatusCallback /*cb*/) {
              uint8_t status = 0;
              this->adv_callbacks_->OnPeriodicAdvertisingDataSet(advertiser_id, status);
            });

    ON_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus)
            .WillByDefault([this](uint32_t broadcast_id, bool initialized) {
              auto instance_it = std::find_if(
                      pending_broadcasts_.begin(), pending_broadcasts_.end(),
                      [broadcast_id](auto& up) { return up->GetBroadcastId() == broadcast_id; });
              if (instance_it != pending_broadcasts_.end()) {
                if (initialized) {
                  broadcasts_[broadcast_id] = std::move(*instance_it);
                }
                pending_broadcasts_.erase(instance_it);
              }
              instance_creation_promise_.set_value(broadcast_id);
            });

    ON_CALL(*(sm_callbacks_.get()), OnStateMachineDestroyed)
            .WillByDefault([this](uint32_t broadcast_id) {
              if (broadcasts_.count(broadcast_id)) {
                instance_destruction_promise_.set_value(broadcast_id);
              }
            });

    ON_CALL(*(adv_callbacks_.get()), OnAdvertisingSetStarted)
            .WillByDefault([this](int /*reg_id*/, uint8_t advertiser_id, int8_t tx_power,
                                  uint8_t status) {
              pending_broadcasts_.back()->OnCreateAnnouncement(advertiser_id, tx_power, status);
            });

    ON_CALL(*(adv_callbacks_.get()), OnAdvertisingEnabled)
            .WillByDefault([this](uint8_t advertiser_id, bool enable, uint8_t status) {
              auto const& iter = std::find_if(
                      broadcasts_.cbegin(), broadcasts_.cend(), [advertiser_id](auto const& sm) {
                        return sm.second->GetAdvertisingSid() == advertiser_id;
                      });
              if (iter != broadcasts_.cend()) {
                iter->second->OnEnableAnnouncement(enable, status);
              }
            });

    ON_CALL(*(adv_callbacks_.get()), OnAdvertisingDataSet)
            .WillByDefault([this](uint8_t advertiser_id, uint8_t status) {
              auto const& iter = std::find_if(
                      broadcasts_.cbegin(), broadcasts_.cend(), [advertiser_id](auto const& sm) {
                        return sm.second->GetAdvertisingSid() == advertiser_id;
                      });
              if (iter != broadcasts_.cend()) {
                iter->second->OnUpdateAnnouncement(status);
              }
            });

    ON_CALL(*(adv_callbacks_.get()), OnPeriodicAdvertisingDataSet)
            .WillByDefault([this](uint8_t advertiser_id, uint8_t status) {
              auto const& iter = std::find_if(
                      broadcasts_.cbegin(), broadcasts_.cend(), [advertiser_id](auto const& sm) {
                        return sm.second->GetAdvertisingSid() == advertiser_id;
                      });
              if (iter != broadcasts_.cend()) {
                iter->second->OnUpdateAnnouncement(status);
              }
            });

    ConfigureIsoManagerMock();
  }

  void ConfigureIsoManagerMock() {
    iso_manager_ = IsoManager::GetInstance();
    ASSERT_NE(iso_manager_, nullptr);
    iso_manager_->Start();

    mock_iso_manager_ = MockIsoManager::GetInstance();
    ASSERT_NE(mock_iso_manager_, nullptr);

    ON_CALL(*mock_iso_manager_, CreateBig)
            .WillByDefault([this](bluetooth::hci::iso_manager::IsoClientHandle /*client_handle*/,
                                  uint8_t big_handle, big_create_params p) {
              auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                      [big_handle](auto const& entry) {
                                        return entry.second->GetAdvertisingSid() == big_handle;
                                      });
              if (bit == broadcasts_.end()) {
                return;
              }

              big_create_cmpl_evt evt;
              evt.big_handle = big_handle;

              // For test convenience lets encode big_handle into conn_hdl MSB.
              // NOTE: In current implementation big_handle is equal to advertising SID.
              //       This is an important detail exploited by the IsoManager mock
              static uint8_t conn_lsb = 1;
              uint16_t conn_msb = ((uint16_t)big_handle) << 8;
              for (auto i = 0; i < p.num_bis; ++i) {
                evt.conn_handles.push_back(conn_msb | conn_lsb++);
              }

              bit->second->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);
            });

    ON_CALL(*mock_iso_manager_, SetupIsoDataPath)
            .WillByDefault([this](uint16_t conn_handle, iso_data_path_params /*p*/) {
              // Get the big_handle encoded in conn_handle's MSB
              uint8_t big_handle = conn_handle >> 8;
              auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                      [big_handle](auto const& entry) {
                                        return entry.second->GetAdvertisingSid() == big_handle;
                                      });
              if (bit == broadcasts_.end()) {
                return;
              }
              bit->second->OnSetupIsoDataPath(0, conn_handle);
            });

    ON_CALL(*mock_iso_manager_, RemoveIsoDataPath)
            .WillByDefault([this](uint16_t conn_handle, uint8_t /*iso_direction*/) {
              // Get the big_handle encoded in conn_handle's MSB
              uint8_t big_handle = conn_handle >> 8;
              auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                      [big_handle](auto const& entry) {
                                        return entry.second->GetAdvertisingSid() == big_handle;
                                      });
              if (bit == broadcasts_.end()) {
                return;
              }
              bit->second->OnRemoveIsoDataPath(0, conn_handle);
            });

    ON_CALL(*mock_iso_manager_, TerminateBig)
            .WillByDefault([this](uint8_t big_handle, uint8_t reason) {
              // Get the big_handle encoded in conn_handle's MSB
              auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                      [big_handle](auto const& entry) {
                                        return entry.second->GetAdvertisingSid() == big_handle;
                                      });
              if (bit == broadcasts_.end()) {
                return;
              }

              big_terminate_cmpl_evt evt;
              evt.big_handle = big_handle;
              evt.reason = reason;

              bit->second->HandleHciEvent(HCI_BLE_TERM_BIG_CPL_EVT, &evt);
            });
  }

  void TearDown() override {
    com_android_bluetooth_flags_reset_flags();
    iso_manager_->Stop();
    mock_iso_manager_ = nullptr;
    Mock::VerifyAndClearExpectations(sm_callbacks_.get());
    Mock::VerifyAndClearExpectations(adv_callbacks_.get());

    pending_broadcasts_.clear();
    broadcasts_.clear();
    sm_callbacks_.reset();
    adv_callbacks_.reset();

    MockBleAdvertisingManager::CleanUp();
    mock_ble_advertising_manager_ = nullptr;

    codec_manager_->Stop();
    mock_codec_manager_ = nullptr;
  }

  uint32_t InstantiateStateMachine(
          bluetooth::le_audio::types::LeAudioContextType context =
                  bluetooth::le_audio::types::LeAudioContextType::UNSPECIFIED) {
    // We will get the state machine create status update in an async callback
    // so let's wait for it here.
    instance_creation_promise_ = std::promise<uint32_t>();
    std::future<uint32_t> instance_future = instance_creation_promise_.get_future();

    static uint8_t broadcast_id_lsb = 1;

    const std::vector<std::pair<types::LeAudioContextType, uint8_t>>& subgroup_quality = {
            {context, 1}};
    auto config = GetBroadcastConfig(subgroup_quality);
    auto broadcast_id = broadcast_id_lsb++;
    pending_broadcasts_.push_back(BroadcastStateMachine::CreateInstance({
            .is_public = true,
            .broadcast_id = broadcast_id,
            .broadcast_name = test_broadcast_name,
            .config = config,
            // .announcement = ,
            // .broadcast_code = ,
    }));
    pending_broadcasts_.back()->Initialize();
    return instance_future.get();
  }

  uint32_t InstantiateStateMachine(
          bluetooth::le_audio::BasicAudioAnnouncementData announcement,
          bluetooth::le_audio::types::LeAudioContextType context =
                  bluetooth::le_audio::types::LeAudioContextType::UNSPECIFIED) {
    instance_creation_promise_ = std::promise<uint32_t>();
    std::future<uint32_t> instance_future = instance_creation_promise_.get_future();

    static uint8_t broadcast_id_lsb = 1;

    const std::vector<std::pair<types::LeAudioContextType, uint8_t>>& subgroup_quality = {
            {context, 1}};
    auto config = GetBroadcastConfig(subgroup_quality);
    auto broadcast_id = broadcast_id_lsb++;
    pending_broadcasts_.push_back(BroadcastStateMachine::CreateInstance({
            .is_public = true,
            .broadcast_id = broadcast_id,
            .broadcast_name = test_broadcast_name,
            .config = config,
            .announcement = announcement,
    }));
    pending_broadcasts_.back()->Initialize();
    return instance_future.get();
  }

  uint32_t InstantiateStateMachine(
          bluetooth::le_audio::PublicBroadcastAnnouncementData public_announcement,
          bluetooth::le_audio::BasicAudioAnnouncementData announcement,
          bluetooth::le_audio::types::LeAudioContextType context =
                  bluetooth::le_audio::types::LeAudioContextType::UNSPECIFIED) {
    instance_creation_promise_ = std::promise<uint32_t>();
    std::future<uint32_t> instance_future = instance_creation_promise_.get_future();

    static uint8_t broadcast_id_lsb = 1;

    const std::vector<std::pair<types::LeAudioContextType, uint8_t>>& subgroup_quality = {
            {context, 1}};
    auto config = GetBroadcastConfig(subgroup_quality);
    auto broadcast_id = broadcast_id_lsb++;
    pending_broadcasts_.push_back(BroadcastStateMachine::CreateInstance({
            .is_public = true,
            .broadcast_id = broadcast_id,
            .broadcast_name = test_broadcast_name,
            .config = config,
            .public_announcement = public_announcement,
            .announcement = announcement,
    }));
    pending_broadcasts_.back()->Initialize();
    return instance_future.get();
  }

  MockBleAdvertisingManager* mock_ble_advertising_manager_;
  IsoManager* iso_manager_;
  MockIsoManager* mock_iso_manager_;
  bluetooth::le_audio::CodecManager* codec_manager_;
  MockCodecManager* mock_codec_manager_;

  std::map<uint32_t, std::unique_ptr<BroadcastStateMachine>> broadcasts_;
  std::vector<std::unique_ptr<BroadcastStateMachine>> pending_broadcasts_;
  std::unique_ptr<MockBroadcastStatMachineCallbacks> sm_callbacks_;
  std::unique_ptr<MockBroadcastAdvertisingCallbacks> adv_callbacks_;
  std::promise<uint32_t> instance_creation_promise_;
  std::promise<uint8_t> instance_destruction_promise_;
};

TEST_F(StateMachineTest, CreateInstanceFailed) {
  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this](uint8_t /*app_id*/, int /*reg_id*/,
                           ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                           ::AdvertiseParameters /*params*/,
                           std::vector<uint8_t> /*advertise_data*/,
                           std::vector<uint8_t> /*scan_response_data*/,
                           ::PeriodicAdvertisingParameters /*periodic_params*/,
                           std::vector<uint8_t> /*periodic_data*/, uint16_t /*duration*/,
                           uint8_t /*maxExtAdvEvents*/,
                           ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 1;
            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, false)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);
  ASSERT_TRUE(pending_broadcasts_.empty());
  ASSERT_TRUE(broadcasts_.empty());
}

TEST_F(StateMachineTest, CreateInstanceSuccess) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);
  ASSERT_TRUE(pending_broadcasts_.empty());
  ASSERT_FALSE(broadcasts_.empty());
  ASSERT_EQ(broadcasts_[broadcast_id]->GetBroadcastId(), broadcast_id);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
}

TEST_F(StateMachineTest, DestroyInstanceSuccess) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);
  ASSERT_FALSE(broadcasts_.empty());

  instance_destruction_promise_ = std::promise<uint8_t>();
  std::future<uint8_t> instance_future = instance_destruction_promise_.get_future();

  broadcasts_.clear();
  EXPECT_EQ(instance_future.get(), broadcast_id);
}

TEST_F(StateMachineTest, GetAdvertisingAddress) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  EXPECT_CALL(*(sm_callbacks_.get()), OnOwnAddressResponse(broadcast_id, _, _)).Times(1);
  broadcasts_[broadcast_id]->RequestOwnAddress();
}

TEST_F(StateMachineTest, RequestOwnAddressWithCallback) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);
  ASSERT_FALSE(broadcasts_.empty());

  std::promise<std::pair<uint8_t, RawAddress>> promise;
  auto future = promise.get_future();

  auto cb = base::BindOnce(
          [](std::promise<std::pair<uint8_t, RawAddress>> p, uint8_t address_type,
             RawAddress address) { p.set_value({address_type, address}); },
          std::move(promise));

  EXPECT_CALL(*mock_ble_advertising_manager_, GetOwnAddress)
          .WillOnce(
                  [](uint8_t /*inst_id*/, ::BleAdvertiserInterface::GetAddressCallback cb) {
                    uint8_t address_type = 0x02;
                    std::move(cb).Run(address_type, "11:22:33:44:55:66");
                  });

  broadcasts_[broadcast_id]->RequestOwnAddress(std::move(cb));

  auto result = future.get();
  EXPECT_EQ(result.first, 0x02);
  EXPECT_EQ(result.second, RawAddress::FromString("11:22:33:44:55:66"));
}

TEST_F(StateMachineTest, Mute) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_TRUE(pending_broadcasts_.empty());
  ASSERT_FALSE(broadcasts_.empty());

  ASSERT_FALSE(broadcasts_[broadcast_id]->IsMuted());
  broadcasts_[broadcast_id]->SetMuted(true);
  ASSERT_TRUE(broadcasts_[broadcast_id]->IsMuted());
  broadcasts_[broadcast_id]->SetMuted(false);
  ASSERT_FALSE(broadcasts_[broadcast_id]->IsMuted());
}

static BasicAudioAnnouncementData prepareAnnouncement(
        const BroadcastSubgroupCodecConfig& codec_config,
        std::map<uint8_t, std::vector<uint8_t>> metadata) {
  BasicAudioAnnouncementData announcement;

  announcement.presentation_delay_us = 40000;
  auto const& codec_id = codec_config.GetLeAudioCodecId();
  auto const subgroup_codec_spec = codec_config.GetCommonBisCodecSpecData();

  announcement.subgroup_configs = {{
          .codec_config =
                  {
                          .codec_id = codec_id.coding_format,
                          .vendor_company_id = codec_id.vendor_company_id,
                          .vendor_codec_id = codec_id.vendor_codec_id,
                          .codec_specific_params = subgroup_codec_spec.Values(),
                  },
          .metadata = std::move(metadata),
          .bis_configs = {},
  }};

  uint8_t bis_count = 0;
  for (uint8_t bis_idx = 0; bis_idx < codec_config.GetAllBisConfigCount(); ++bis_idx) {
    for (uint8_t bis_num = 0; bis_num < codec_config.GetNumBis(bis_idx); ++bis_num) {
      ++bis_count;

      // Check for vendor byte array
      bluetooth::le_audio::BasicAudioAnnouncementBisConfig bis_config;
      auto vendor_config = codec_config.GetBisVendorCodecSpecData(bis_idx);
      if (vendor_config) {
        bis_config.vendor_codec_specific_params = vendor_config.value();
      }

      // Check for non vendor LTVs
      auto config_ltv = codec_config.GetBisCodecSpecData(bis_num, bis_idx);
      if (config_ltv) {
        bis_config.codec_specific_params = config_ltv->Values();
      }

      // Internally BISes are indexed from 0 in each subgroup, but the BT spec
      // requires the indices to be indexed from 1 in the entire BIG.
      bis_config.bis_index = bis_count;
      announcement.subgroup_configs[0].bis_configs.push_back(std::move(bis_config));
    }
  }

  return announcement;
}

TEST_F(StateMachineTest, UpdateAnnouncement) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  auto adv_sid = broadcasts_[broadcast_id]->GetAdvertisingSid();
  std::vector<uint8_t> first_data;
  std::vector<uint8_t> second_data;
  EXPECT_CALL(*mock_ble_advertising_manager_, SetPeriodicAdvertisingData(adv_sid, _, _))
          .Times(2)
          .WillOnce(SaveArg<1>(&first_data))
          .WillOnce(SaveArg<1>(&second_data));
  EXPECT_CALL(*mock_ble_advertising_manager_, SetData(adv_sid, _, _, _))
          .Times(testing::AnyNumber());

  std::map<uint8_t, std::vector<uint8_t>> metadata = {};
  auto codec_config = lc3_mono_16_2;
  auto broadcast_announcement = prepareAnnouncement(codec_config, metadata);
  broadcasts_[broadcast_id]->UpdateBroadcastInfo(
          broadcasts_[broadcast_id]->GetBroadcastName(), broadcast_announcement,
          broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement());

  uint8_t first_len = first_data.size();
  ASSERT_GT(first_len, 0);
  ASSERT_LT(first_len, kMaxPeriodicAdvertisingDataSize);
  ASSERT_EQ(first_data[1], BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE);
  ASSERT_EQ(first_data[2], (kBasicAudioAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(first_data[3], ((kBasicAudioAnnouncementServiceUuid >> 8) & 0x00FF));

  // Verify that changes in the announcement makes a difference
  metadata = {{0x01, {0x03}}};
  broadcast_announcement = prepareAnnouncement(codec_config, metadata);
  broadcasts_[broadcast_id]->UpdateBroadcastInfo(
          broadcasts_[broadcast_id]->GetBroadcastName(), broadcast_announcement,
          broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement());
  uint8_t second_len = second_data.size();

  ASSERT_GT(second_len, 0);
  ASSERT_LT(second_len, kMaxPeriodicAdvertisingDataSize);
  ASSERT_EQ(first_len + types::LeAudioLtvMap(metadata).RawPacketSize(), second_len);
}

TEST_F(StateMachineTest, TruncateLongProgramInfoTest) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  std::vector<uint8_t> advertise_data;
  std::vector<uint8_t> periodic_data;
  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &periodic_data, &advertise_data](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters /*params*/, std::vector<uint8_t> adv_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> p_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;
            advertise_data = std::move(adv_data);
            periodic_data = std::move(p_data);
            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  std::string long_title(300, 'a');
  std::map<uint8_t, std::vector<uint8_t>> metadata = {
          {types::kLeAudioMetadataTypeStreamingAudioContext, {0x01, 0x00}},
          {types::kLeAudioMetadataTypeLanguage, {'e', 'n', 'g'}},
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(long_title.begin(), long_title.end())}};
  auto codec_config = lc3_mono_16_2;
  auto announcement = prepareAnnouncement(codec_config, metadata);

  std::map<uint8_t, std::vector<uint8_t>> pub_metadata = {
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(long_title.begin(), long_title.end())}};
  PublicBroadcastAnnouncementData public_announcement = {.features = test_public_broadcast_features,
                                                         .metadata = pub_metadata};

  auto broadcast_id = InstantiateStateMachine(public_announcement, announcement);
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);

  ASSERT_LE(advertise_data.size(), kMaxExtendedAdvertisingDataSize);
  ASSERT_EQ(periodic_data.size(), kMaxPeriodicAdvertisingDataSize);

  auto saved_announcement = broadcasts_[broadcast_id]->GetBroadcastAnnouncement();
  auto const& subgroup = saved_announcement.subgroup_configs[0];
  auto it = subgroup.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it, subgroup.metadata.end());
  std::string truncated_title(it->second.begin(), it->second.end());

  auto saved_public = broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement();
  auto it_pub = saved_public.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it_pub, saved_public.metadata.end());
  std::string truncated_pub_title(it_pub->second.begin(), it_pub->second.end());

  ASSERT_EQ(truncated_title, truncated_pub_title);
  ASSERT_GE(truncated_title.length(), 3U);
  ASSERT_EQ(truncated_title.substr(truncated_title.length() - 3), "...");

  auto it_context = subgroup.metadata.find(types::kLeAudioMetadataTypeStreamingAudioContext);
  ASSERT_NE(it_context, subgroup.metadata.end());
  ASSERT_EQ(it_context->second, std::vector<uint8_t>({0x01, 0x00}));

  auto it_lang = subgroup.metadata.find(types::kLeAudioMetadataTypeLanguage);
  ASSERT_NE(it_lang, subgroup.metadata.end());
  ASSERT_EQ(it_lang->second, std::vector<uint8_t>({'e', 'n', 'g'}));

  ASSERT_EQ(saved_announcement.presentation_delay_us, announcement.presentation_delay_us);
}

TEST_F(StateMachineTest, TruncateLongProgramInfoTest_FlagOff) {
  set_com_android_bluetooth_flags_leaudio_broadcast_announcement_no_fragment(false);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  std::vector<uint8_t> advertise_data;
  std::vector<uint8_t> periodic_data;
  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &periodic_data, &advertise_data](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters /*params*/, std::vector<uint8_t> adv_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> p_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;
            advertise_data = std::move(adv_data);
            periodic_data = std::move(p_data);
            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  std::string long_title(300, 'a');
  std::map<uint8_t, std::vector<uint8_t>> metadata = {
          {types::kLeAudioMetadataTypeStreamingAudioContext, {0x01, 0x00}},
          {types::kLeAudioMetadataTypeLanguage, {'e', 'n', 'g'}},
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(long_title.begin(), long_title.end())}};
  auto codec_config = lc3_mono_16_2;
  auto announcement = prepareAnnouncement(codec_config, metadata);

  std::map<uint8_t, std::vector<uint8_t>> pub_metadata = {
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(long_title.begin(), long_title.end())}};
  PublicBroadcastAnnouncementData public_announcement = {.features = test_public_broadcast_features,
                                                         .metadata = pub_metadata};

  auto broadcast_id = InstantiateStateMachine(public_announcement, announcement);
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);

  ASSERT_GT(advertise_data.size(), kMaxExtendedAdvertisingDataSize);

  auto saved_announcement = broadcasts_[broadcast_id]->GetBroadcastAnnouncement();
  auto const& subgroup = saved_announcement.subgroup_configs[0];
  auto it = subgroup.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it, subgroup.metadata.end());
  std::string saved_title(it->second.begin(), it->second.end());

  auto saved_public = broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement();
  auto it_pub = saved_public.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it_pub, saved_public.metadata.end());
  std::string saved_pub_title(it_pub->second.begin(), it_pub->second.end());

  ASSERT_EQ(saved_title, long_title);
  ASSERT_EQ(saved_pub_title, long_title);
}

TEST_F(StateMachineTest, TruncateLongProgramInfoUtf8Test) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  std::vector<uint8_t> advertise_data;
  std::vector<uint8_t> periodic_data;
  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &periodic_data, &advertise_data](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters /*params*/, std::vector<uint8_t> adv_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> p_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;
            advertise_data = std::move(adv_data);
            periodic_data = std::move(p_data);
            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  // Multi-byte UTF-8 character sequence (6 bytes total, 3 bytes per character)
  std::string long_title_utf8 = "";
  for (int i = 0; i < 50; ++i) {
    long_title_utf8 += "\xe6\xb8\xac\xe8\xa9\xa6";
  }
  std::map<uint8_t, std::vector<uint8_t>> metadata = {
          {types::kLeAudioMetadataTypeStreamingAudioContext, {0x01, 0x00}},
          {types::kLeAudioMetadataTypeLanguage, {'e', 'n', 'g'}},
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(long_title_utf8.begin(), long_title_utf8.end())}};
  auto codec_config = lc3_mono_16_2;
  auto announcement = prepareAnnouncement(codec_config, metadata);

  std::map<uint8_t, std::vector<uint8_t>> pub_metadata = {
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(long_title_utf8.begin(), long_title_utf8.end())}};
  PublicBroadcastAnnouncementData public_announcement = {.features = test_public_broadcast_features,
                                                         .metadata = pub_metadata};

  auto broadcast_id = InstantiateStateMachine(public_announcement, announcement);
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);

  ASSERT_LE(advertise_data.size(), kMaxExtendedAdvertisingDataSize);
  ASSERT_EQ(periodic_data.size(), kMaxPeriodicAdvertisingDataSize);

  auto saved_announcement = broadcasts_[broadcast_id]->GetBroadcastAnnouncement();
  auto const& subgroup = saved_announcement.subgroup_configs[0];
  auto it = subgroup.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it, subgroup.metadata.end());
  std::string truncated_title(it->second.begin(), it->second.end());

  auto saved_public = broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement();
  auto it_pub = saved_public.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it_pub, saved_public.metadata.end());
  std::string truncated_pub_title(it_pub->second.begin(), it_pub->second.end());

  ASSERT_EQ(truncated_title, truncated_pub_title);
  ASSERT_GE(truncated_title.length(), 3U);
  ASSERT_EQ(truncated_title.substr(truncated_title.length() - 3), "...");

  std::string prefix = truncated_title.substr(0, truncated_title.length() - 3);
  // Each UTF-8 character in "測試" is 3 bytes, so the prefix length must be a multiple of 3
  // to ensure no character is split.
  ASSERT_EQ(prefix.length() % 3, 0U);

  // Verify that the prefix is indeed a prefix of the original string (i.e. no corruption)
  ASSERT_EQ(prefix, long_title_utf8.substr(0, prefix.length()));
}

TEST_F(StateMachineTest, RemoveProgramInfoIfTooShortTest) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  std::vector<uint8_t> advertise_data;
  std::vector<uint8_t> periodic_data;
  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &periodic_data, &advertise_data](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters /*params*/, std::vector<uint8_t> adv_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> p_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;
            advertise_data = std::move(adv_data);
            periodic_data = std::move(p_data);
            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  std::vector<uint8_t> large_vendor_data(204, 0x01);

  std::map<uint8_t, std::vector<uint8_t>> metadata = {
          {types::kLeAudioMetadataTypeVendorSpecific, large_vendor_data},
          {types::kLeAudioMetadataTypeProgramInfo, {'h', 'e', 'l', 'l', 'o'}}};
  auto codec_config = lc3_mono_16_2;
  auto announcement = prepareAnnouncement(codec_config, metadata);

  std::map<uint8_t, std::vector<uint8_t>> pub_metadata = {
          {types::kLeAudioMetadataTypeProgramInfo, {'h', 'e', 'l', 'l', 'o'}}};
  PublicBroadcastAnnouncementData public_announcement = {.features = test_public_broadcast_features,
                                                         .metadata = pub_metadata};

  auto broadcast_id = InstantiateStateMachine(public_announcement, announcement);
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);

  ASSERT_EQ(periodic_data.size(), kMaxPeriodicAdvertisingDataSize);
  ASSERT_LE(advertise_data.size(), kMaxExtendedAdvertisingDataSize);

  auto saved_announcement = broadcasts_[broadcast_id]->GetBroadcastAnnouncement();
  auto const& subgroup = saved_announcement.subgroup_configs[0];
  auto it = subgroup.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_EQ(it, subgroup.metadata.end());

  auto saved_public = broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement();
  auto it_pub = saved_public.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_EQ(it_pub, saved_public.metadata.end());

  auto it_vendor = subgroup.metadata.find(types::kLeAudioMetadataTypeVendorSpecific);
  ASSERT_NE(it_vendor, subgroup.metadata.end());
  ASSERT_EQ(it_vendor->second, large_vendor_data);
}

TEST_F(StateMachineTest, TruncatePublicProgramInfoForcesBasicProgramInfoTruncationTest) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  std::vector<uint8_t> advertise_data;
  std::vector<uint8_t> periodic_data;
  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &periodic_data, &advertise_data](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters /*params*/, std::vector<uint8_t> adv_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> p_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;
            advertise_data = std::move(adv_data);
            periodic_data = std::move(p_data);
            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  std::string long_broadcast_name(180, 'b');

  std::string title = "This is a test title that is not too long but might be truncated";

  std::map<uint8_t, std::vector<uint8_t>> metadata = {
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(title.begin(), title.end())}};
  auto codec_config = lc3_mono_16_2;
  auto announcement = prepareAnnouncement(codec_config, metadata);

  std::map<uint8_t, std::vector<uint8_t>> pub_metadata = {
          {types::kLeAudioMetadataTypeProgramInfo,
           std::vector<uint8_t>(title.begin(), title.end())}};
  PublicBroadcastAnnouncementData public_announcement = {.features = test_public_broadcast_features,
                                                         .metadata = pub_metadata};

  instance_creation_promise_ = std::promise<uint32_t>();
  std::future<uint32_t> instance_future = instance_creation_promise_.get_future();
  auto config = GetBroadcastConfig({{types::LeAudioContextType::MEDIA, 1}});
  uint32_t broadcast_id = 1;
  pending_broadcasts_.push_back(BroadcastStateMachine::CreateInstance({
          .is_public = true,
          .broadcast_id = broadcast_id,
          .broadcast_name = long_broadcast_name,
          .config = config,
          .public_announcement = public_announcement,
          .announcement = announcement,
  }));
  pending_broadcasts_.back()->Initialize();
  ASSERT_EQ(instance_future.get(), broadcast_id);

  ASSERT_LE(advertise_data.size(), kMaxExtendedAdvertisingDataSize);
  ASSERT_EQ(periodic_data.size(), kMaxPeriodicAdvertisingDataSize);

  auto saved_public = broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement();
  auto it_pub = saved_public.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it_pub, saved_public.metadata.end());
  std::string truncated_pub_title(it_pub->second.begin(), it_pub->second.end());
  ASSERT_EQ(truncated_pub_title.substr(truncated_pub_title.length() - 3), "...");

  auto saved_announcement = broadcasts_[broadcast_id]->GetBroadcastAnnouncement();
  auto const& subgroup = saved_announcement.subgroup_configs[0];
  auto it = subgroup.metadata.find(types::kLeAudioMetadataTypeProgramInfo);
  ASSERT_NE(it, subgroup.metadata.end());
  std::string truncated_title(it->second.begin(), it->second.end());

  ASSERT_EQ(truncated_title, truncated_pub_title);
}

TEST_F(StateMachineTest, UpdateBroadcastInfoWithCallback) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  auto adv_sid = broadcasts_[broadcast_id]->GetAdvertisingSid();

  EXPECT_CALL(*mock_ble_advertising_manager_, SetPeriodicAdvertisingData(adv_sid, _, _))
          .Times(1)
          .WillRepeatedly(testing::DoDefault());
  EXPECT_CALL(*mock_ble_advertising_manager_, SetData(adv_sid, _, _, _))
          .Times(1)
          .WillRepeatedly(testing::DoDefault());

  EXPECT_CALL(*(sm_callbacks_.get()), OnAnnouncementUpdated(broadcast_id)).Times(2);

  std::map<uint8_t, std::vector<uint8_t>> metadata = {};
  auto codec_config = lc3_mono_16_2;
  auto broadcast_announcement = prepareAnnouncement(codec_config, metadata);

  bool is_public_metadata_valid;
  types::LeAudioLtvMap public_ltv = types::LeAudioLtvMap::Parse(
          default_public_metadata.data(), default_public_metadata.size(), is_public_metadata_valid);
  bluetooth::le_audio::PublicBroadcastAnnouncementData pb_announcement = {
          .features = test_public_broadcast_features, .metadata = public_ltv.Values()};

  broadcasts_[broadcast_id]->UpdateBroadcastInfo(test_broadcast_name, broadcast_announcement,
                                                 pb_announcement);

  ASSERT_EQ(broadcast_announcement, broadcasts_[broadcast_id]->GetBroadcastAnnouncement());
  ASSERT_EQ(pb_announcement, broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement());
}

TEST_F(StateMachineTest, ProcessMessageStartWhenConfigured) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto sound_context = bluetooth::le_audio::types::LeAudioContextType::MEDIA;
  uint8_t num_channels = 2;

  auto broadcast_id = InstantiateStateMachine(sound_context);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  uint8_t num_bises = 0;
  EXPECT_CALL(*mock_iso_manager_, CreateBig)
          .WillOnce([this, &num_bises](
                            bluetooth::hci::iso_manager::IsoClientHandle /*client_handle*/,
                            uint8_t big_handle, big_create_params p) {
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }

            num_bises = p.num_bis;

            big_create_cmpl_evt evt;
            evt.big_handle = big_handle;

            // For test convenience lets encode big_handle into conn_hdl's
            // MSB
            static uint8_t conn_lsb = 1;
            uint16_t conn_msb = ((uint16_t)big_handle) << 8;
            for (auto i = 0; i < p.num_bis; ++i) {
              evt.conn_handles.push_back(conn_msb | conn_lsb++);
            }

            bit->second->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);
          });

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(num_channels);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STREAMING, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  // Verify the right number of BISes in the BIG being created
  ASSERT_EQ(num_bises, num_channels);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

TEST_F(StateMachineTest, ProcessMessageStopWhenConfigured) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPING, _))
          .Times(1);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPED, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);
}

TEST_F(StateMachineTest, ProcessMessageSuspendWhenConfigured) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);
  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
}

TEST_F(StateMachineTest, ProcessMessageSuspendWhenConfiguredLateBigCreateCompleteEvent) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on BIG create */
  EXPECT_CALL(*mock_iso_manager_, CreateBig(_, _, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);

  EXPECT_CALL(*mock_iso_manager_, TerminateBig(_, _)).Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);

  /* Inject late BIG create complete event */
  big_create_cmpl_evt evt;
  evt.big_handle = broadcasts_[broadcast_id]->GetAdvertisingSid();
  broadcasts_[broadcast_id]->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);
  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
}

TEST_F(StateMachineTest, ProcessMessageStopWhenEnablingLateBigCreateCompleteEvent) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on BIG create */
  EXPECT_CALL(*mock_iso_manager_, CreateBig(_, _, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPING, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPING);

  /* Inject late BIG create complete event */
  big_create_cmpl_evt evt;
  evt.big_handle = broadcasts_[broadcast_id]->GetAdvertisingSid();
  EXPECT_CALL(*mock_iso_manager_, TerminateBig(_, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);

  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPING);
}

TEST_F(StateMachineTest, ProcessMessageStartWhenConfiguredBigCreateFailed) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on BIG create */
  EXPECT_CALL(*mock_iso_manager_, CreateBig(_, _, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);

  /* Inject failed BIG create complete event */
  big_create_cmpl_evt evt;
  evt.status = 0x07;  // Memory Capacity Exceeded
  evt.big_handle = broadcasts_[broadcast_id]->GetAdvertisingSid();

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::CONFIGURED, &evt))
          .Times(1);
  broadcasts_[broadcast_id]->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetBigConfig(), std::nullopt);
}

TEST_F(StateMachineTest, ProcessMessageStopWhenEnablingBigCreateFailed) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on BIG create */
  EXPECT_CALL(*mock_iso_manager_, CreateBig(_, _, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPING, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPING);

  /* Inject failed BIG create complete event */
  big_create_cmpl_evt evt;
  evt.status = 0x07;  // Memory Capacity Exceeded
  evt.big_handle = broadcasts_[broadcast_id]->GetAdvertisingSid();

  EXPECT_CALL(*mock_iso_manager_, TerminateBig(_, _)).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPED, _))
          .Times(1);
  broadcasts_[broadcast_id]->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);
}

TEST_F(StateMachineTest, ProcessMessageStopWhenEnablingLateIsoSetupEvent) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on Setup Iso Data Path BIG create */
  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath(_, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);

  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPING, _))
          .Times(1);
  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath(_, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPING);

  std::optional<BigConfig> const& big_cfg = broadcasts_[broadcast_id]->GetBigConfig();
  broadcasts_[broadcast_id]->OnSetupIsoDataPath(0, big_cfg->connection_handles[0]);

  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPING);
}

TEST_F(StateMachineTest, ProcessMessageSuspendWhenConfiguredLateIsoDataPathSetUp) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on Setup Iso Data Path BIG create */
  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath(_, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);

  EXPECT_CALL(*mock_iso_manager_, TerminateBig(_, _)).Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);
  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
}

TEST_F(StateMachineTest, ProcessMessageDoubleResumeWhenConfiguredLateBigCreateCompleteEvent) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  /* Hold start process on BIG create */
  EXPECT_CALL(*mock_iso_manager_, CreateBig(_, _, _)).WillOnce(Return());
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::ENABLING);

  EXPECT_CALL(*mock_iso_manager_, TerminateBig(_, _)).Times(0);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);

  /* Broadcast is resumed again before getting BIG created event */
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STREAMING, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  /* Inject late BIG create complete event */
  // For test convenience lets encode big_handle into conn_hdl MSB.
  // NOTE: In current implementation big_handle is equal to advertising SID.
  //       This is an important detail exploited by the IsoManager mock
  static uint8_t conn_lsb = 1;
  uint16_t conn_msb = ((uint16_t)broadcasts_[broadcast_id]->GetAdvertisingSid()) << 8;

  big_create_cmpl_evt evt;
  evt.big_handle = broadcasts_[broadcast_id]->GetAdvertisingSid();
  evt.conn_handles.push_back(conn_msb | conn_lsb++);
  broadcasts_[broadcast_id]->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

TEST_F(StateMachineTest, ProcessMessageStartWhenStreaming) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

TEST_F(StateMachineTest, ProcessMessageStopWhenStreaming) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(2);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPING, _))
          .Times(1);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STOPPED, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);
}

TEST_F(StateMachineTest, ProcessMessageSuspendWhenStreaming) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(2);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::CONFIGURED, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
}

TEST_F(StateMachineTest, ProcessMessageStartWhenStopped) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(2);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::CONFIGURING, _))
          .Times(1);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STREAMING, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

TEST_F(StateMachineTest, ProcessMessageStopWhenStopped) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);

  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);
}

TEST_F(StateMachineTest, ProcessMessageSuspendWhenStopped) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::STOP);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(0);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineEvent(broadcast_id, _, _)).Times(0);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);

  // There shall be no change in state
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STOPPED);
}

TEST_F(StateMachineTest, OnSetupIsoDataPathError) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath)
          .WillOnce([this](uint16_t conn_handle, iso_data_path_params /*p*/) {
            // Get the big_handle encoded in conn_handle's MSB
            uint8_t big_handle = conn_handle >> 8;
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }
            bit->second->OnSetupIsoDataPath(0, conn_handle);
          })
          .WillOnce([this](uint16_t conn_handle, iso_data_path_params /*p*/) {
            // Get the big_handle encoded in conn_handle's MSB
            uint8_t big_handle = conn_handle >> 8;
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }
            bit->second->OnSetupIsoDataPath(1, conn_handle);
          })
          .RetiresOnSaturation();
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  // On datapath setup failure we should go back to configured with BIG being
  // destroyed. Maybe it will work out next time for the new BIG.
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  // And still be able to start again
  ON_CALL(*mock_iso_manager_, SetupIsoDataPath)
          .WillByDefault([this](uint16_t conn_handle, iso_data_path_params /*p*/) {
            // Get the big_handle encoded in conn_handle's MSB
            uint8_t big_handle = conn_handle >> 8;
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }
            bit->second->OnSetupIsoDataPath(0, conn_handle);
          });
  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(2);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

TEST_F(StateMachineTest, OnRemoveIsoDataPathError) {
  auto broadcast_id =
          InstantiateStateMachine(bluetooth::le_audio::types::LeAudioContextType::MEDIA);

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);

  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath)
          .WillOnce([this](uint16_t conn_handle, uint8_t /*iso_direction*/) {
            // Get the big_handle encoded in conn_handle's MSB
            uint8_t big_handle = conn_handle >> 8;
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }
            bit->second->OnRemoveIsoDataPath(0, conn_handle);
          })
          .WillOnce([this](uint16_t conn_handle, uint8_t /*iso_direction*/) {
            // Get the big_handle encoded in conn_handle's MSB
            uint8_t big_handle = conn_handle >> 8;
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }
            bit->second->OnRemoveIsoDataPath(1, conn_handle);
          })
          .RetiresOnSaturation();
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::SUSPEND);

  // On datapath teardown failure we should stay in CONFIGURED with BIG being
  // destroyed.
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  // And still be able to start again
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

TEST_F(StateMachineTest, GetConfig) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto sound_context = bluetooth::le_audio::types::LeAudioContextType::MEDIA;
  uint8_t num_channels = 2;

  auto broadcast_id = InstantiateStateMachine(sound_context);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  std::optional<BigConfig> const& big_cfg = broadcasts_[broadcast_id]->GetBigConfig();
  ASSERT_FALSE(big_cfg.has_value());

  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);

  ASSERT_TRUE(big_cfg.has_value());
  ASSERT_EQ(big_cfg->status, 0);
  // This is an implementation specific thing
  ASSERT_EQ(big_cfg->big_handle, broadcasts_[broadcast_id]->GetAdvertisingSid());
  ASSERT_EQ(big_cfg->connection_handles.size(), num_channels);
}

TEST_F(StateMachineTest, GetBroadcastId) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(bluetooth::le_audio::kBroadcastIdInvalid, broadcast_id);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);
}

TEST_F(StateMachineTest, IsPublicBroadcast) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_EQ(broadcasts_[broadcast_id]->IsPublicBroadcast(), true);
}

TEST_F(StateMachineTest, GetBroadcastName) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_EQ(broadcasts_[broadcast_id]->GetBroadcastName(), test_broadcast_name);
}

TEST_F(StateMachineTest, GetBroadcastAnnouncement) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  std::map<uint8_t, std::vector<uint8_t>> metadata = {};
  auto codec_config = lc3_mono_16_2;
  auto broadcast_announcement = prepareAnnouncement(codec_config, metadata);
  broadcasts_[broadcast_id]->UpdateBroadcastInfo(
          broadcasts_[broadcast_id]->GetBroadcastName(), broadcast_announcement,
          broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement());

  ASSERT_EQ(broadcast_announcement, broadcasts_[broadcast_id]->GetBroadcastAnnouncement());
}

TEST_F(StateMachineTest, GetPublicBroadcastAnnouncement) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  bool is_public_metadata_valid;
  types::LeAudioLtvMap public_ltv = types::LeAudioLtvMap::Parse(
          default_public_metadata.data(), default_public_metadata.size(), is_public_metadata_valid);
  bluetooth::le_audio::PublicBroadcastAnnouncementData pb_announcement = {
          .features = test_public_broadcast_features, .metadata = public_ltv.Values()};

  broadcasts_[broadcast_id]->UpdateBroadcastInfo(
          test_broadcast_name, broadcasts_[broadcast_id]->GetBroadcastAnnouncement(),
          pb_announcement);

  ASSERT_EQ(pb_announcement, broadcasts_[broadcast_id]->GetPublicBroadcastAnnouncement());
}

TEST_F(StateMachineTest, AnnouncementTest) {
  ::AdvertiseParameters adv_params;
  std::vector<uint8_t> a_data;
  std::vector<uint8_t> p_data;

  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &p_data, &a_data, &adv_params](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters params, std::vector<uint8_t> advertise_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> periodic_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;

            // Since we are not using these buffers in this callback it is safe to
            // move them.
            a_data = std::move(advertise_data);
            p_data = std::move(periodic_data);

            adv_params = params;

            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);

  // Check ext. advertising data for Broadcast Announcement UUID
  ASSERT_NE(a_data[0], 0);     // size
  ASSERT_EQ(a_data[1], 0x16);  // BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE
  ASSERT_EQ(a_data[2], (kBroadcastAudioAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(a_data[3], ((kBroadcastAudioAnnouncementServiceUuid >> 8) & 0x00FF));
  ASSERT_EQ(a_data[4], (broadcast_id & 0x0000FF));
  ASSERT_EQ(a_data[5], ((broadcast_id >> 8) & 0x0000FF));
  ASSERT_EQ(a_data[6], ((broadcast_id >> 16) & 0x0000FF));

  ASSERT_NE(a_data[7], 0);     // size
  ASSERT_EQ(a_data[8], 0x16);  // BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE
  ASSERT_EQ(a_data[9], (kPublicBroadcastAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(a_data[10], ((kPublicBroadcastAnnouncementServiceUuid >> 8) & 0x00FF));

  // Check periodic data for Basic Announcement UUID
  ASSERT_EQ(p_data.size(), kMaxPeriodicAdvertisingDataSize);
  ASSERT_NE(p_data[0], 0);     // size
  ASSERT_EQ(p_data[1], 0x16);  // BTM_BLE_AD_TYPE_SERVICE_DATA_TYPE
  ASSERT_EQ(p_data[2], (kBasicAudioAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(p_data[3], ((kBasicAudioAnnouncementServiceUuid >> 8) & 0x00FF));

  // Check advertising parameters
  ASSERT_EQ(adv_params.own_address_type, BroadcastStateMachine::kBroadcastAdvertisingType);
}

TEST_F(StateMachineTest, AnnouncementTest_FlagOff) {
  set_com_android_bluetooth_flags_leaudio_broadcast_announcement_no_fragment(false);
  ::AdvertiseParameters adv_params;
  std::vector<uint8_t> a_data;
  std::vector<uint8_t> p_data;

  EXPECT_CALL(*mock_ble_advertising_manager_, StartAdvertisingSet)
          .WillOnce([this, &p_data, &a_data, &adv_params](
                            uint8_t /*app_id*/, int /*reg_id*/,
                            ::BleAdvertiserInterface::AdvertisingSetStartedCallback /*register_cb*/,
                            ::AdvertiseParameters params, std::vector<uint8_t> advertise_data,
                            std::vector<uint8_t> /*scan_response_data*/,
                            ::PeriodicAdvertisingParameters /*periodic_params*/,
                            std::vector<uint8_t> periodic_data, uint16_t /*duration*/,
                            uint8_t /*maxExtAdvEvents*/,
                            ::BleAdvertiserInterface::AdvertiserStatusCallback /*timeout_cb*/) {
            uint8_t advertiser_id = 1;
            int8_t tx_power = 0;
            uint8_t status = 0;

            a_data = std::move(advertise_data);
            p_data = std::move(periodic_data);

            adv_params = params;

            this->adv_callbacks_->OnAdvertisingSetStarted(
                    BroadcastStateMachine::kLeAudioBroadcastRegId, advertiser_id, tx_power, status);
          });

  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, BroadcastStateMachine::kAdvSidUndefined);

  ASSERT_NE(a_data[0], 0);
  ASSERT_EQ(a_data[1], 0x16);
  ASSERT_EQ(a_data[2], (kBroadcastAudioAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(a_data[3], ((kBroadcastAudioAnnouncementServiceUuid >> 8) & 0x00FF));
  ASSERT_EQ(a_data[4], (broadcast_id & 0x0000FF));
  ASSERT_EQ(a_data[5], ((broadcast_id >> 8) & 0x0000FF));
  ASSERT_EQ(a_data[6], ((broadcast_id >> 16) & 0x0000FF));

  ASSERT_NE(a_data[7], 0);
  ASSERT_EQ(a_data[8], 0x16);
  ASSERT_EQ(a_data[9], (kPublicBroadcastAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(a_data[10], ((kPublicBroadcastAnnouncementServiceUuid >> 8) & 0x00FF));

  ASSERT_EQ(p_data.size(), 8U);
  ASSERT_NE(p_data[0], 0);
  ASSERT_EQ(p_data[1], 0x16);
  ASSERT_EQ(p_data[2], (kBasicAudioAnnouncementServiceUuid & 0x00FF));
  ASSERT_EQ(p_data[3], ((kBasicAudioAnnouncementServiceUuid >> 8) & 0x00FF));

  ASSERT_EQ(adv_params.own_address_type, BroadcastStateMachine::kBroadcastAdvertisingType);
}

TEST_F(StateMachineTest, GetMetadataBeforeGettingAddress) {
  unsigned int broadcast_id = 0;

  ::BleAdvertiserInterface::GetAddressCallback cb;

  /* Address should be already known after notifying callback recipients */
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(_, BroadcastStateMachine::State::CONFIGURED, _))
          .WillOnce([this](uint32_t broadcast_id, BroadcastStateMachine::State /*state*/,
                           const void* /*data*/) {
            ASSERT_NE(RawAddress::kEmpty, this->broadcasts_[broadcast_id]->GetOwnAddress());
          });

  broadcast_id = InstantiateStateMachine();
  ASSERT_NE(broadcast_id, 0u);
  ASSERT_TRUE(pending_broadcasts_.empty());
  ASSERT_FALSE(broadcasts_.empty());
  ASSERT_TRUE(broadcasts_[broadcast_id]->GetBroadcastId() == broadcast_id);
}

TEST_F(StateMachineTest, ConfigureDataPathBeforeSetIsoDataPath) {
  EXPECT_CALL(*(sm_callbacks_.get()), OnStateMachineCreateStatus(_, true)).Times(1);

  auto sound_context = bluetooth::le_audio::types::LeAudioContextType::MEDIA;
  uint8_t num_channels = 2;

  auto broadcast_id = InstantiateStateMachine(sound_context);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::CONFIGURED);

  uint8_t num_bises = 0;
  EXPECT_CALL(*mock_iso_manager_, CreateBig)
          .WillOnce([this, &num_bises](
                            bluetooth::hci::iso_manager::IsoClientHandle /*client_handle*/,
                            uint8_t big_handle, big_create_params p) {
            auto bit = std::find_if(broadcasts_.begin(), broadcasts_.end(),
                                    [big_handle](auto const& entry) {
                                      return entry.second->GetAdvertisingSid() == big_handle;
                                    });
            if (bit == broadcasts_.end()) {
              return;
            }

            num_bises = p.num_bis;

            big_create_cmpl_evt evt;
            evt.big_handle = big_handle;

            // For test convenience lets encode big_handle into conn_hdl's
            // MSB
            static uint8_t conn_lsb = 1;
            uint16_t conn_msb = ((uint16_t)big_handle) << 8;
            for (auto i = 0; i < p.num_bis; ++i) {
              evt.conn_handles.push_back(conn_msb | conn_lsb++);
            }

            bit->second->HandleHciEvent(HCI_BLE_CREATE_BIG_CPL_EVT, &evt);
          });

  EXPECT_CALL(*mock_codec_manager_, ConfigureDataPath(_, _, _)).Times(num_channels);
  EXPECT_CALL(*mock_iso_manager_, SetupIsoDataPath).Times(num_channels);
  EXPECT_CALL(*mock_iso_manager_, RemoveIsoDataPath).Times(0);
  EXPECT_CALL(*(sm_callbacks_.get()),
              OnStateMachineEvent(broadcast_id, BroadcastStateMachine::State::STREAMING, _))
          .Times(1);
  broadcasts_[broadcast_id]->ProcessMessage(BroadcastStateMachine::Message::START);

  // Verify the right number of BISes in the BIG being created
  ASSERT_EQ(num_bises, num_channels);
  ASSERT_EQ(broadcasts_[broadcast_id]->GetState(), BroadcastStateMachine::State::STREAMING);
}

}  // namespace
}  // namespace broadcaster
}  // namespace bluetooth::le_audio
