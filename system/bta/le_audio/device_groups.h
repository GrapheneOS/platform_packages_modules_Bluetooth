/*
 * Copyright 2023 The Android Open Source Project
 * Copyright 2020 HIMSA II K/S - www.himsa.com. Represented by EHIMA
 * - www.ehima.com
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

/* LeAudioDeviceGroup class represents group of LeAudioDevices and allows to
 * perform operations on them. Group states are ASE states due to nature of
 * group which operates finally of ASEs.
 *
 * Group is created after adding a node to new group id (which is not on list).
 */

#pragma once

#include <map>
#include <memory>
#include <optional>
#include <utility>  // for std::pair
#include <vector>

#include "hardware/bt_le_audio.h"

#ifdef __ANDROID__
#include <android/sysprop/BluetoothProperties.sysprop.h>
#endif

#include <bluetooth/log.h>
#include <bluetooth/types/string_helpers.h>
#include <com_android_bluetooth_flags.h>

#include "audio_hal_client/audio_hal_client.h"
#include "devices.h"
#include "le_audio_log_history.h"
#include "le_audio_types.h"

namespace bluetooth::le_audio {

class LeAudioDeviceGroup {
public:
  const int group_id_;

  class CigConfiguration {
  public:
    CigConfiguration() = delete;
    CigConfiguration(LeAudioDeviceGroup* group) : group_(group), state_(types::CigState::NONE) {}

    types::CigState GetState(void) const { return state_; }
    void SetState(bluetooth::le_audio::types::CigState state);
    void GenerateCisIds(types::LeAudioContextType context_type);
    void ClearCisIds(void) { cises.clear(); }
    bool AssignCisIds(LeAudioDevice* leAudioDevice);
    void AssignCisConnHandles(const std::vector<uint16_t>& conn_handles);
    void UnassignCis(LeAudioDevice* leAudioDevice, uint16_t conn_handle);
    void UnassignAllCisesForDevice(LeAudioDevice* leAudioDevice);
    void UnassignAllCises(void);
    void PrintCigState(void);
    const std::vector<struct types::cis>& GetCises(void) const { return cises; }

    types::BidirectionalPair<bool> GetConnectedCisDirections(void);

  private:
    void GetCisCount(types::LeAudioContextType context_type, uint8_t& out_cis_count_bidir,
                     uint8_t& out_cis_count_unidir_sink,
                     uint8_t& out_cis_count_unidir_source) const;
    uint8_t GetFirstFreeCisId(types::CisType cis_type) const;

    LeAudioDeviceGroup* group_;
    types::CigState state_;

    /* Life time of cises is from GenerateCisIds() up to when CIG is removed.
     * Note in case of stream being reconfigured before CIG is created, cises might be
     * regenerated (i.e. cleared and generated)
     */
    std::vector<struct types::cis> cises;
  } cig;

  bool IsGroupConfiguredTo(const types::AudioSetConfiguration& cfg) {
    auto active_config = GetActiveConfiguration();
    if (!active_config) {
      return false;
    }
    return cfg == *active_config;
  }

  /* Current configuration strategy - recalculated on demand */
  mutable std::optional<types::LeAudioConfigurationStrategy> strategy_ = std::nullopt;

  /* Current audio stream configuration */
  struct stream_configuration stream_conf;
  bool notify_streaming_when_cises_are_ready_;
  bool notify_streaming_when_cis_update_completed_;

  uint8_t audio_directions_;
  types::BidirectionalPair<std::optional<types::AudioLocations>> audio_locations_;

  /* Whether LE Audio is preferred for OUTPUT_ONLY and DUPLEX cases */
  bool is_output_preference_le_audio;
  bool is_duplex_preference_le_audio;

  struct {
    DsaMode mode;
    bool active;
  } dsa_;
  bool asymmetric_phy_for_unidirectional_cis_supported;

  explicit LeAudioDeviceGroup(const int group_id)
      : group_id_(group_id),
        cig(this),
        stream_conf({}),
        notify_streaming_when_cises_are_ready_(false),
        notify_streaming_when_cis_update_completed_(false),
        audio_directions_(0),
        dsa_({DsaMode::DISABLED, false}),
        asymmetric_phy_for_unidirectional_cis_supported(true),
        is_enabled_(true),
        transport_latency_c_to_p_us_(0),
        transport_latency_p_to_c_us_(0),
        configuration_context_type_(types::LeAudioContextType::UNINITIALIZED),
        metadata_context_type_(
                {.sink = types::AudioContexts(types::LeAudioContextType::UNINITIALIZED),
                 .source = types::AudioContexts(types::LeAudioContextType::UNINITIALIZED)}),
        streaming_metadata_context_type_(
                {.sink = types::AudioContexts(types::LeAudioContextType::UNINITIALIZED),
                 .source = types::AudioContexts(types::LeAudioContextType::UNINITIALIZED)}),
        group_user_allowed_context_mask_(
                {.sink = types::AudioContexts(types::kLeAudioContextAllTypes),
                 .source = types::AudioContexts(types::kLeAudioContextAllTypes)}),
        preferred_config_({.sink = nullptr, .source = nullptr}),
        target_state_(types::AseState::BTA_LE_AUDIO_ASE_STATE_IDLE),
        current_state_(types::AseState::BTA_LE_AUDIO_ASE_STATE_IDLE),
        in_transition_(false),
        active_confirmed_(false),
        abr_pending_(false) {
#ifdef __ANDROID__
    // 22 maps to BluetoothProfile#LE_AUDIO
    is_output_preference_le_audio =
            android::sysprop::BluetoothProperties::getDefaultOutputOnlyAudioProfile() ==
            LE_AUDIO_PROFILE_CONSTANT;
    is_duplex_preference_le_audio =
            android::sysprop::BluetoothProperties::getDefaultDuplexAudioProfile() ==
            LE_AUDIO_PROFILE_CONSTANT;
#else
    is_output_preference_le_audio = true;
    is_duplex_preference_le_audio = true;
#endif
  }
  ~LeAudioDeviceGroup(void);

  void AddNode(const std::shared_ptr<LeAudioDevice>& leAudioDevice);
  void RemoveNode(const std::shared_ptr<LeAudioDevice>& leAudioDevice);
  bool IsEmpty(void) const;
  bool IsAnyDeviceConnected(void) const;
  bool IsAnyDeviceGettingReady(void) const;
  int Size(void) const;
  int DesiredSize(void) const;
  int NumOfConnected() const;
  int NumOfAvailableForDirection(int direction) const;
  bool Activate(types::LeAudioContextType context_type,
                const types::BidirectionalPair<types::AudioContexts>& metadata_context_types,
                const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists);
  void Deactivate(void);
  void ClearSinksFromConfiguration(void);
  void ClearSourcesFromConfiguration(void);
  void Cleanup(void);
  LeAudioDevice* GetFirstDevice(void) const;
  LeAudioDevice* GetFirstDeviceWithAvailableContext(types::LeAudioContextType context_type) const;
  types::LeAudioConfigurationStrategy GetGroupSinkStrategy(void) const;
  types::LeAudioConfigurationStrategy FindGroupStrategyForConfig(
          const types::AudioSetConfiguration* audio_set_conf) const;
  inline void InvalidateGroupStrategy(void) { strategy_ = std::nullopt; }
  int GetAseCount(uint8_t direction) const;
  LeAudioDevice* GetNextDevice(LeAudioDevice* leAudioDevice) const;
  LeAudioDevice* GetNextDeviceWithAvailableContext(LeAudioDevice* leAudioDevice,
                                                   types::LeAudioContextType context_type) const;
  LeAudioDevice* GetFirstConnectedInactiveDevice(void) const;
  LeAudioDevice* GetFirstActiveDevice(void) const;
  LeAudioDevice* GetNextActiveDevice(LeAudioDevice* leAudioDevice) const;
  LeAudioDevice* GetFirstActiveDeviceByCisAndDataPathState(
          types::CisState cis_state, types::DataPathState data_path_state) const;
  LeAudioDevice* GetNextActiveDeviceByCisAndDataPathState(
          LeAudioDevice* leAudioDevice, types::CisState cis_state,
          types::DataPathState data_path_state) const;
  int GetNumOfActiveDevices(void) const;
  bool IsDeviceInTheGroup(LeAudioDevice* leAudioDevice) const;
  uint8_t GetActiveEnabledDirections(void);
  uint8_t GetActiveQoSConfiguredDirections(void);
  bool HasAllRequiredStreamingAses(void) const;
  bool HaveAllActiveDevicesAsesTheSameState(types::AseState state) const;
  bool HaveAnyActiveDeviceInStreamingState() const;
  bool HaveAnyActiveDeviceInUnconfiguredState() const;
  bool IsFastEnableSupported(void) const;
  bool IsFastEnableWhileStreamingSupported(void) const;
  bool IsGroupStreamReady(void) const;
  bool IsGroupReadyToCreateStream(void) const;
  bool IsGroupReadyToSuspendStream(void) const;
  bool IsDirectionAvailableForConfiguration(types::LeAudioContextType configuration_contex_type,
                                            uint8_t remote_direction) const;
  bool HaveAllCisesDisconnected(void) const;
  void ClearAllCises(void);
  void UpdateCisConfiguration(uint8_t direction);
  void AssignCisConnHandlesToAses(LeAudioDevice* leAudioDevice);
  void AssignCisConnHandlesToAses(void);
  bool Configure(types::LeAudioContextType context_type,
                 const types::BidirectionalPair<types::AudioContexts>& metadata_context_types,
                 const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists = {.sink = {},
                                                                                     .source = {}});
  std::optional<types::CigQosConfig> GetActiveCigQosConfig(void);
  std::optional<types::AseQosConfiguration> GetValidatedQosConfig(
          types::LeAudioContextType context_type, const RawAddress& bd_addr,
          uint8_t direction) const;
  void StoreValidatedQosConfig(types::LeAudioContextType context_type);
  bool HasValidatedQosConfig(types::LeAudioContextType context_type,
                             const RawAddress& bd_addr = RawAddress::kEmpty) const;
  bool IsFastEnablePossible(types::LeAudioContextType context_type) const;
  uint32_t GetSduInterval(uint8_t direction) const;
  uint8_t GetSCA(void) const;
  uint8_t GetPacking(void) const;
  uint8_t GetFraming(void) const;
  uint16_t GetMaxTransportLatencyPToC(void) const;
  uint16_t GetMaxTransportLatencyCToP(void) const;
  void SetTransportLatency(uint8_t direction, uint32_t transport_latency_us);
  uint8_t GetRtn(uint8_t direction, uint8_t cis_id) const;
  uint16_t GetMaxSduSize(uint8_t direction, uint8_t cis_id) const;
  uint8_t GetPhyBitmask(uint8_t direction) const;
  bool GetPresentationDelay(uint32_t* delay, uint8_t direction) const;
  uint16_t GetRemoteDelay(uint8_t direction) const;
  bool UpdateAudioSetConfigurationCache(types::LeAudioContextType ctx_type) const;
  CodecManager::UnicastConfigurationRequirements GetAudioSetConfigurationRequirements(
          types::LeAudioContextType ctx_type) const;
  types::BidirectionalPair<bool> GetDirectionSupport(types::LeAudioContextType ctx_type) const;
  types::BidirectionalPair<bool> GetConfiguredDirections(void) const;
  bool SetPreferredAudioSetConfiguration(
          const bluetooth::le_audio::btle_audio_codec_config_t& input_codec_config,
          const bluetooth::le_audio::btle_audio_codec_config_t& output_codec_config);
  bool IsUsingPreferredAudioSetConfiguration(const types::LeAudioContextType& context_type) const;
  void ResetPreferredAudioSetConfiguration(void) const;
  const types::BidirectionalPair<
          std::unique_ptr<const bluetooth::le_audio::btle_audio_codec_config_t>>&
  GetPreferredAudioSetConfiguration(void) const {
    return preferred_config_;
  }
  bool ReloadAudioLocations(void);
  bool ReloadAudioDirections(void);
  types::AudioContexts GetAllSupportedBidirectionalContextTypes(void) const;
  types::AudioContexts GetAllSupportedSingleDirectionOnlyContextTypes(uint8_t direction) const;
  std::shared_ptr<const types::AudioSetConfiguration> GetActiveConfiguration(void) const;
  std::shared_ptr<const types::AudioSetConfiguration> GetLastActiveConfiguration(void) const {
    return last_active_configuration_;
  }
  bool IsPendingConfiguration(void) const;
  std::shared_ptr<const types::AudioSetConfiguration> GetConfiguration(
          types::LeAudioContextType ctx_type) const;
  std::shared_ptr<const types::AudioSetConfiguration> GetCachedConfiguration(
          types::LeAudioContextType ctx_type) const;
  void InvalidateCachedConfigurations(void);
  void InvalidateCachedConfigurations(types::LeAudioContextType context_type);
  void SetPendingConfiguration(void);
  void ClearPendingConfiguration(void);
  void SetPendingUpdateConfigId(uint8_t config_id) { pending_update_config_id_ = config_id; }
  std::optional<uint8_t> GetPendingUpdateConfigId() const { return pending_update_config_id_; }
  void ClearPendingUpdateConfigId() { pending_update_config_id_ = std::nullopt; }
  void AddToAllowListNotConnectedGroupMembers(int app_id);
  void ApplyReconnectionMode(int app_id);
  void Disable(int app_id);
  void Enable(int app_id);
  bool IsEnabled(void) const;
  void UpdateMetadataForActiveAndNotStreamingAses(
          const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists);
  LeAudioCodecConfiguration GetAudioSessionCodecConfigForDirection(
          types::LeAudioContextType group_context_type, uint8_t direction) const;
  bool HasCodecConfigurationForDirection(types::LeAudioContextType group_context_type,
                                         uint8_t direction) const;
  bool IsAudioSetConfigurationAvailable(types::LeAudioContextType group_context_type);
  bool IsMetadataChanged(const types::BidirectionalPair<types::AudioContexts>& context_types,
                         const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists) const;
  bool IsConfiguredForContext(types::LeAudioContextType context_type) const;
  void RemoveCisFromStreamIfNeeded(LeAudioDevice* leAudioDevice, uint16_t cis_conn_hdl);

  inline types::AseState GetState(void) const { return current_state_; }
  void SetState(types::AseState state) {
    log::info("group_id: {} current state: {}, new state {}, in_transition_ {}", group_id_,
              bluetooth::common::ToString(current_state_), bluetooth::common::ToString(state),
              in_transition_);
    LeAudioLogHistory::Get()->AddLogHistory(kLogStateMachineTag, group_id_, RawAddress::kEmpty,
                                            kLogStateChangedOp,
                                            bluetooth::common::ToString(current_state_) + "->" +
                                                    bluetooth::common::ToString(state));
    current_state_ = state;

    if (target_state_ == current_state_) {
      in_transition_ = false;
      log::info("In transition flag cleared");
    }
  }

  inline void SetActiveConfirmed(bool value) {
    log::debug("group_id: {}, active_confirmed_ -> {}", group_id_, value);
    active_confirmed_ = value;
  }
  bool IsActiveConfirmed(void) const {
    log::debug("group_id: {}, active_confirmed_ -> {}", group_id_, active_confirmed_);
    return active_confirmed_;
  }

  inline types::AseState GetTargetState(void) const { return target_state_; }
  inline void SetNotifyStreamingWhenCisesAreReadyFlag(bool value) {
    notify_streaming_when_cises_are_ready_ = value;
  }
  inline bool GetNotifyStreamingWhenCisesAreReadyFlag(void) {
    return notify_streaming_when_cises_are_ready_;
  }
  inline void SetNotifyStreamingWhenCisUpdateCompleted(bool value) {
    notify_streaming_when_cis_update_completed_ = value;
  }
  inline bool GetNotifyStreamingWhenCisUpdateCompleted() const {
    return notify_streaming_when_cis_update_completed_;
  }
  void SetTargetState(types::AseState state) {
    log::info("group_id: {} target state: {}, new target state: {}, in_transition_ {}", group_id_,
              bluetooth::common::ToString(target_state_), bluetooth::common::ToString(state),
              in_transition_);
    LeAudioLogHistory::Get()->AddLogHistory(
            kLogStateMachineTag, group_id_, RawAddress::kEmpty, kLogTargetStateChangedOp,
            bluetooth::common::ToString(target_state_) + "->" + bluetooth::common::ToString(state));

    target_state_ = state;

    in_transition_ = target_state_ != current_state_;
    log::info("In transition flag  = {}", in_transition_);
  }

  inline void SetConfigurationContextType(types::LeAudioContextType context_type) {
    log::debug("group_id: {}, {} -> {}", group_id_, common::ToString(configuration_context_type_),
               common::ToString(context_type));
    if (configuration_context_type_ != context_type) {
      last_active_configuration_ = GetActiveConfiguration();
      configuration_context_type_ = context_type;
      current_active_sdu_ = {0, 0};
      pending_update_config_id_ = std::nullopt;
      last_active_sdu_ = {0, 0};
    }
  }

  inline types::LeAudioContextType GetConfigurationContextType(void) const {
    log::debug("group_id: {}, {}", group_id_, common::ToString(configuration_context_type_));
    return configuration_context_type_;
  }

  inline void SetMetadataContexts(const types::BidirectionalPair<types::AudioContexts>& metadata) {
    log::debug("group_id: {}, sink: {}, source: {}", group_id_, common::ToString(metadata.sink),
               common::ToString(metadata.source));
    metadata_context_type_ = metadata;
  }

  inline types::BidirectionalPair<types::AudioContexts> GetMetadataContexts() const {
    return metadata_context_type_;
  }

  inline void SetStreamingMetadataContexts(types::AudioContexts& metadata, int remote_direction) {
    log::debug("group_id: {}, direction: {}, metadata: {}", group_id_,
               remote_direction == types::kLeAudioDirectionSink ? "sink" : "source",
               common::ToString(metadata));
    streaming_metadata_context_type_.get(remote_direction) = metadata;
  }

  inline types::BidirectionalPair<types::AudioContexts> GetStreamingMetadataContexts() const {
    log::debug("group_id: {}, sink: {}, source: {}", group_id_,
               common::ToString(streaming_metadata_context_type_.sink),
               common::ToString(streaming_metadata_context_type_.source));
    return streaming_metadata_context_type_;
  }

  inline void ClearStreamingMetadataContexts() {
    log::debug("group_id: {}", group_id_);
    streaming_metadata_context_type_.sink.clear();
    streaming_metadata_context_type_.source.clear();
  }

  types::AudioContexts GetAvailableContexts(int direction = types::kLeAudioDirectionBoth) const {
    log::assert_that(direction <= (types::kLeAudioDirectionBoth), "Invalid direction used.");

    auto streaming_metadata = GetStreamingMetadataContexts();
    types::BidirectionalPair<types::AudioContexts> available_contexts =
            GetLatestAvailableContexts();

    log::debug(
            "group id: {}, streaming contexts sink: {}, streaming contexts source: {}, available "
            "contexts sink: {}, available contexts source: {}",
            group_id_, streaming_metadata.sink.to_string(), streaming_metadata.source.to_string(),
            available_contexts.sink.to_string(), available_contexts.source.to_string());

    available_contexts.sink |= streaming_metadata.sink;
    available_contexts.source |= streaming_metadata.source;

    if (direction < types::kLeAudioDirectionBoth) {
      return available_contexts.get(direction);
    } else {
      return types::get_bidirectional(available_contexts);
    }
  }

  inline void SetAllowedContextMask(types::BidirectionalPair<types::AudioContexts>& context_types) {
    group_user_allowed_context_mask_ = context_types;
    log::debug("group id: {}, allowed contexts sink: {}, allowed contexts source: {}", group_id_,
               group_user_allowed_context_mask_.sink.to_string(),
               group_user_allowed_context_mask_.source.to_string());
  }

  types::AudioContexts GetAllowedContextMask(int direction = types::kLeAudioDirectionBoth) const {
    log::assert_that(direction <= (types::kLeAudioDirectionBoth), "Invalid direction used.");
    if (direction < types::kLeAudioDirectionBoth) {
      log::debug("group id: {}, allowed contexts sink: {}, allowed contexts source: {}", group_id_,
                 group_user_allowed_context_mask_.sink.to_string(),
                 group_user_allowed_context_mask_.source.to_string());
      return group_user_allowed_context_mask_.get(direction);
    } else {
      return types::get_bidirectional(group_user_allowed_context_mask_);
    }
  }

  types::AudioContexts GetSupportedContexts(int direction = types::kLeAudioDirectionBoth) const;

  DsaModes GetAllowedDsaModes() {
    DsaModes dsa_modes{};
    std::set<DsaMode> dsa_mode_set{};

    for (const auto& leAudioDevice : leAudioDevices_) {
      if (leAudioDevice.expired()) {
        continue;
      }

      auto device_dsa_modes = leAudioDevice.lock()->GetDsaModes();

      dsa_mode_set.insert(device_dsa_modes.begin(), device_dsa_modes.end());
    }

    dsa_modes.assign(dsa_mode_set.begin(), dsa_mode_set.end());

    return dsa_modes;
  }

  std::vector<DsaModes> GetAllowedDsaModesList() {
    std::vector<DsaModes> dsa_modes_list = {};
    for (const auto& leAudioDevice : leAudioDevices_) {
      DsaModes dsa_modes = {};

      if (!leAudioDevice.expired()) {
        dsa_modes = leAudioDevice.lock()->GetDsaModes();
      }
      dsa_modes_list.push_back(dsa_modes);
    }
    return dsa_modes_list;
  }

  bool DsaReducedSduSizeSupported() {
    bool reduced_sdu = false;
    for (const auto& leAudioDevice : leAudioDevices_) {
      if (!leAudioDevice.expired()) {
        reduced_sdu |= leAudioDevice.lock()->DsaReducedSduSizeSupported();
      }
    }
    return reduced_sdu;
  }

  types::BidirectionalPair<types::AudioContexts> GetLatestAvailableContexts(void) const;

  bool IsInTransition(void) const;
  bool IsInTransitionTo(types::AseState state) const {
    return (GetTargetState() == state) && IsInTransition();
  }
  bool IsStreaming(void) const;
  bool IsReleasingOrIdle(void) const;
  bool IsReleasing(void) const;

  void PrintDebugState(void) const;
  void DumpCachedConfigurations(std::stringstream& stream) const;
  void Dump(std::stringstream& stream, int active_group_id) const;

  /* Codec configuration matcher supporting the legacy configuration provider
   * mechanism for the non-vendor and software codecs. Only if the codec
   * parameters are using the common LTV data format, the BT stack can verify
   * them against the remote device capabilities and find the best possible
   * configurations. This will not be used for finding best possible vendor
   * codec configuration.
   */
  std::unique_ptr<types::AudioSetConfiguration> FindFirstSupportedConfiguration(
          const CodecManager::UnicastConfigurationRequirements& requirements,
          const types::AudioSetConfigurations* confs, bool use_preferred) const;

  bool IsGmapEnabled() const {
    for (auto const& device_weak : leAudioDevices_) {
      auto device = device_weak.lock();
      if (device && device->IsGmapEnabled()) {
        return true;
      }
    }
    return false;
  }

  void StartConnSubrateIfNeeded();
  void StopConnSubrateIfNeeded();
  bool IsIsoParameterUpdateSupported() const;
  static bool IsIpuEnabled();
#ifdef UNIT_TESTS
  // For unit tests only
  static void ClearIsIpuEnabledCacheForTest();
#endif

  void SetTargetUpdatePacketSequenceNumber(uint16_t update_packet_sequence_number) {
    target_update_packet_sequence_number_ = update_packet_sequence_number;
  }
  uint16_t GetTargetUpdatePacketSequenceNumber() const {
    return target_update_packet_sequence_number_;
  }
  void AddPendingUpdatePacketSequenceNumber(uint16_t update_packet_sequence_number) {
    pending_update_packet_sequence_numbers_.push_back(update_packet_sequence_number);
  }
  uint16_t GetMaxPendingUpdatePacketSequenceNumber() const;
  uint16_t GetMinPendingUpdatePacketSequenceNumber() const;
  void ClearPendingUpdatePacketSequenceNumbers() {
    pending_update_packet_sequence_numbers_.clear();
  }
  void SetAbrPending() { abr_pending_ = true; }
  bool IsAbrPending() const { return abr_pending_; }
  void ClearAbrPending() { abr_pending_ = false; }
  void SetCurrentActiveSdu(const types::BidirectionalPair<uint16_t>& sdu) {
    current_active_sdu_ = sdu;
  }
  types::BidirectionalPair<uint16_t> GetCurrentActiveSdu() const { return current_active_sdu_; }
  void SetLastActiveSdu(const types::BidirectionalPair<uint16_t>& sdu) { last_active_sdu_ = sdu; }
  types::BidirectionalPair<uint16_t> GetLastActiveSdu() const { return last_active_sdu_; }
  types::BidirectionalPair<uint16_t> GetCurrentActiveSduOrDefault(
          const types::AudioSetConfiguration* audio_set_conf) const {
    auto current_sdu = GetCurrentActiveSdu();
    if (current_sdu.sink == 0 && current_sdu.source == 0) {
      current_sdu = audio_set_conf->getDefaultSdu();
    }
    return current_sdu;
  }

private:
  bool is_enabled_;
  uint16_t target_update_packet_sequence_number_ =
          kUpdatePacketSequenceNumberUninitialized;
  std::vector<uint16_t> pending_update_packet_sequence_numbers_;
  std::optional<uint8_t> pending_update_config_id_ = std::nullopt;
  uint32_t transport_latency_c_to_p_us_;
  uint32_t transport_latency_p_to_c_us_;

  bool ConfigureAses(const types::AudioSetConfiguration* audio_set_conf,
                     types::LeAudioContextType context_type,
                     const types::BidirectionalPair<types::AudioContexts>& metadata_context_types,
                     const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists);
  bool IsAudioSetConfigurationSupported(
          const CodecManager::UnicastConfigurationRequirements& requirements,
          const types::AudioSetConfiguration* audio_set_configuratio,
          bool use_preferred = false) const;
  uint32_t GetTransportLatencyUs(uint8_t direction) const;
  bool IsCisPartOfCurrentStream(uint16_t cis_conn_hdl) const;

  /* Current configuration and metadata context types */
  types::LeAudioContextType configuration_context_type_;
  types::BidirectionalPair<types::AudioContexts> metadata_context_type_;
  types::BidirectionalPair<types::AudioContexts> streaming_metadata_context_type_;

  /* Mask of currently allowed context types. Not set a value not set will
   * result in streaming rejection.
   */
  types::BidirectionalPair<types::AudioContexts> group_user_allowed_context_mask_;

  /* Possible configuration cache - refreshed on each group context availability
   * change. Stored as a pair of (is_preferred, configuration*). `pair.first`
   * being `false` means that the cached value should be refreshed.
   */
  using CacheMap = std::map<types::LeAudioContextType,
                            std::pair<bool, const std::shared_ptr<types::AudioSetConfiguration>>>;

  std::shared_ptr<const CacheMap> GetContextToCacheConfigurationsMap() const {
    return std::atomic_load(&context_to_configuration_cache_map_);
  }

  void SetContextToCacheConfigurationsMap(std::shared_ptr<CacheMap> new_map) const {
    std::atomic_store(&context_to_configuration_cache_map_,
                      std::const_pointer_cast<const CacheMap>(std::move(new_map)));
  }

  void ClearContextToCacheConfigurationsMap() const {
    auto new_map = std::make_shared<CacheMap>();
    SetContextToCacheConfigurationsMap(new_map);
  }

  void RemoveFromContextToCacheConfigurationsMap(types::LeAudioContextType context_type) {
    auto old_map = GetContextToCacheConfigurationsMap();
    auto new_map = std::make_shared<CacheMap>(*old_map);
    new_map->erase(context_type);
    SetContextToCacheConfigurationsMap(new_map);
  }

  mutable std::shared_ptr<const CacheMap> context_to_configuration_cache_map_ =
          std::make_shared<CacheMap>();

  mutable types::BidirectionalPair<
          std::unique_ptr<const bluetooth::le_audio::btle_audio_codec_config_t>>
          preferred_config_;

  types::AseState target_state_;
  types::AseState current_state_;
  bool in_transition_;
  std::vector<std::weak_ptr<LeAudioDevice>> leAudioDevices_;
  bool active_confirmed_;
  std::shared_ptr<const types::AudioSetConfiguration> last_active_configuration_;
  types::BidirectionalPair<uint16_t> current_active_sdu_ = {0, 0};
  types::BidirectionalPair<uint16_t> last_active_sdu_ = {0, 0};
  bool abr_pending_;
};

/* LeAudioDeviceGroup class represents a wraper helper over all device groups in
 * le audio implementation. It allows to operate on device group from a list
 * (vector container) using determinants like id.
 */
class LeAudioDeviceGroups {
public:
  LeAudioDeviceGroup* Add(int group_id);
  void Remove(const int group_id);
  LeAudioDeviceGroup* FindById(int group_id) const;
  std::vector<int> GetGroupsIds(void) const;
  size_t Size() const;
  bool IsAnyInTransition() const;
  void Cleanup(void);
  void Dump(std::stringstream& stream, int active_group_id) const;
  void DumpCachedConfigurations(std::stringstream& stream) const;

private:
  std::vector<std::unique_ptr<LeAudioDeviceGroup>> groups_;
};

}  // namespace bluetooth::le_audio
