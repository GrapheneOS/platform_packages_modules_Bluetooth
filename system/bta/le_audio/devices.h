/*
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

#pragma once

#include <bluetooth/types/address.h>

#include <memory>
#include <optional>
#include <vector>

#include "bta_groups.h"
#include "gmap_client.h"
#include "le_audio_types.h"
#include "osi/include/alarm.h"
#include "stack/btm/btm_dev.h"
#include "stack/include/gatt_api.h"

namespace bluetooth::le_audio {

// Maps to BluetoothProfile#LE_AUDIO
#define LE_AUDIO_PROFILE_CONSTANT 22
#define LE_AUDIO_INVALID_CIS_HANDLE 0xFFFF

/* Enums */
enum class DeviceConnectState : uint8_t {
  /* Initial state */
  DISCONNECTED,
  /* When ACL connected, encrypted, CCC registered and initial characteristics
     read is completed */
  CONNECTED,
  /* Used when device is unbonding (RemoveDevice() API is called) */
  REMOVING,
  /* Disconnecting */
  DISCONNECTING,
  /* Disconnecting for recover - after that we want direct connect to be
     initiated */
  DISCONNECTING_AND_RECOVER,
  /* 2 states below are used when user creates connection. Connect API is
     called. */
  CONNECTING_BY_USER,
  /* Always used after CONNECTING_BY_USER */
  CONNECTED_BY_USER_GETTING_READY,
  /* 2 states are used when autoconnect was used for the connection.*/
  CONNECTING_AUTOCONNECT,
  /* Always used after CONNECTING_AUTOCONNECT */
  CONNECTED_AUTOCONNECT_GETTING_READY,
};

enum class SubrateState : uint8_t {
  /* Initial state*/
  DISABLED,
  /* Pending on the LE Audio aggressive connection parameter update */
  PENDING_ENABLING_CONN_UPDATE,
  /* Pending on the LE Audio aggressive connection parameter update complete */
  PENDING_ENABLING_CONN_UPDATE_COMPLETE,
  /* Pending on the subrate update procedure complete */
  PENDING_ENABLING_SUBRATE_UPDATE,
  /* When the host receive the subrate change event with success */
  ENABLED,
};

static constexpr uint16_t kDefaultSubrateLeAudioModeMaxSubrate = 2;
static constexpr uint16_t kDefaultSubrateLeAudioModeMinSubrate = 1;
static constexpr uint16_t kDefaultSubrateLeAudioModeContNumber = 1;

std::ostream& operator<<(std::ostream& os, const DeviceConnectState& state);
std::ostream& operator<<(std::ostream& os, const SubrateState& state);

/* Class definitions */

/* LeAudioDevice class represents GATT server device with ASCS, PAC services as
 * mandatory. Device may contain multiple ASEs, PACs, audio locations. ASEs from
 * multiple devices may be formed in group.
 *
 * Device is created after connection or after storage restoration.
 *
 * Active device means that device has at least one ASE which will participate
 * in any state transition of state machine. ASEs and devices will be activated
 * according to requested by upper context type.
 */
class LeAudioDevice {
public:
  RawAddress address_;

  DeviceConnectState connection_state_;
  bool known_service_handles_and_capa_;
  bool notify_connected_after_read_;
  bool closing_stream_for_disconnection_;
  bool autoconnect_flag_;
  bool service_changed_proc_;
  AppId client_if_;
  tCONN_ID conn_id_;
  uint16_t mtu_;
  bool encrypted_;
  int group_id_;
  int cis_failed_to_be_established_retry_cnt_;
  std::bitset<16> tmap_role_;

  uint8_t audio_directions_;
  types::BidirectionalPair<std::optional<types::hdl_pair_wrapper<types::AudioLocations>>>
          audio_locations_;

  types::PublishedAudioCapabilities snk_pacs_;
  types::PublishedAudioCapabilities src_pacs_;

  struct types::hdl_pair audio_avail_hdls_;
  struct types::hdl_pair audio_supp_cont_hdls_;
  std::vector<struct types::ase> ases_;
  struct types::hdl_pair ctp_hdls_;
  uint16_t tmap_role_hdl_;
  std::string model_name_;
  bool allowlist_flag_;
  bool acl_asymmetric_;
  bool acl_phy_update_done_;
  std::unique_ptr<GmapClient> gmap_client_;
  SubrateState subrate_state_;

  alarm_t* link_quality_timer;
  uint16_t link_quality_timer_data;

  uint8_t last_ase_ctp_command_sent;
  alarm_t* update_to_relaxed_conn_interval_timer;

  LeAudioDevice(const RawAddress& address, DeviceConnectState state,
                int group_id = bluetooth::groups::kGroupUnknown)
      : address_(address),
        connection_state_(state),
        known_service_handles_and_capa_(false),
        notify_connected_after_read_(false),
        closing_stream_for_disconnection_(false),
        autoconnect_flag_(false),
        service_changed_proc_(false),
        client_if_(0),
        conn_id_(GATT_INVALID_CONN_ID),
        mtu_(0),
        encrypted_(false),
        group_id_(group_id),
        cis_failed_to_be_established_retry_cnt_(0),
        audio_directions_(0),
        model_name_(""),
        allowlist_flag_(false),
        acl_asymmetric_(false),
        acl_phy_update_done_(false),
        subrate_state_(SubrateState::DISABLED),
        link_quality_timer(nullptr),
        last_ase_ctp_command_sent(0x00),
        update_to_relaxed_conn_interval_timer(
                alarm_new((std::string("update_to_relaxed_conn_interval_timer_") +
                           address.ToString().substr(10, 4))
                                  .c_str())),
        dsa_({{DsaMode::DISABLED},
              types::DataPathState::IDLE,
              LE_AUDIO_INVALID_CIS_HANDLE,
              false}) {}
  ~LeAudioDevice(void);
  inline tBLE_BD_ADDR GetAddressWithType() const { return BTM_Sec_GetAddressWithType(address_); }

  void SetConnectionState(DeviceConnectState state);
  DeviceConnectState GetConnectionState(void);
  void SetSubrateState(SubrateState state);
  SubrateState GetSubrateState(void);
  void ClearPACs(void);
  void RegisterPACs(std::vector<struct types::acs_ac_record>* apr_db,
                    std::vector<struct types::acs_ac_record>* apr);
  struct types::ase* GetAseByValHandle(uint16_t val_hdl);
  int GetAseCount(uint8_t direction);
  struct types::ase* GetFirstActiveAse(void);
  struct types::ase* GetFirstActiveAseByDirection(uint8_t direction);
  struct types::ase* GetNextActiveAseWithSameDirection(struct types::ase* base_ase);
  struct types::ase* GetNextActiveAseWithDifferentDirection(struct types::ase* base_ase);
  struct types::ase* GetFirstActiveAseByCisAndDataPathState(types::CisState cis_state,
                                                            types::DataPathState data_path_state);
  struct types::ase* GetFirstInactiveAse(uint8_t direction, bool reconnect = false);
  struct types::ase* GetFirstAseWithState(uint8_t direction, types::AseState state);
  struct types::ase* GetAseWaitingForDataPathByConnHandle(uint16_t conn_handle);
  struct types::ase* GetNextActiveAse(struct types::ase* ase);
  struct types::ase* GetAseToMatchBidirectionCis(struct types::ase* ase);
  types::BidirectionalPair<struct types::ase*> GetAsesByCisConnHdl(uint16_t conn_hdl);
  types::BidirectionalPair<struct types::ase*> GetAsesByCisId(uint8_t cis_id);
  uint8_t GetActiveEnabledDirections(void);
  uint8_t GetActiveQoSConfiguredDirections(void);
  bool HaveActiveAse(void);
  bool HasAllRequiredStreamingAses(void);
  bool HaveAllActiveAsesSameState(types::AseState state);
  bool IsAttachingTheStream(void);
  bool HaveAllActiveAsesSameDataPathState(types::DataPathState state) const;
  bool HaveAnyUnconfiguredAses(void);
  bool HaveAnyStreamingAses(void);
  bool IsReadyToCreateStream(void);
  bool IsReadyToStream(void) const {
    return HaveAllActiveAsesCisEst() &&
           HaveAllActiveAsesSameDataPathState(types::DataPathState::CONFIGURED);
  }
  bool IsReadyToSuspendStream(void);
  bool HaveAllActiveAsesCisEst(void) const;
  bool HaveAnyCisConnected(void);
  uint8_t GetSupportedAudioChannelCounts(uint8_t direction) const;
  uint8_t GetPhyBitmask(void) const;
  uint8_t GetPreferredPhyBitmask(uint8_t preferred_phy) const;
  uint8_t GetPreferredSinglePhy(uint8_t preferred_phy) const;
  bool IsAudioSetConfigurationSupported(const types::AudioSetConfiguration* audio_set_conf) const;
  bool ConfigureAses(const types::AudioSetConfiguration* audio_set_conf, uint8_t group_size,
                     uint8_t direction, types::LeAudioContextType context_type,
                     uint8_t* number_of_already_active_group_ase,
                     types::AudioLocations& group_audio_locations_out,
                     const types::AudioContexts& metadata_context_types,
                     const std::vector<uint8_t>& ccid_lists, bool reuse_cis_id,
                     std::optional<types::BidirectionalPair<uint16_t>> active_sdu = std::nullopt);

  inline types::AudioContexts GetSupportedContexts(
          int direction = types::kLeAudioDirectionBoth) const {
    log::assert_that(direction <= (types::kLeAudioDirectionBoth), "Invalid direction used.");

    if (direction < types::kLeAudioDirectionBoth) {
      return supp_contexts_.get(direction);
    } else {
      return types::get_bidirectional(supp_contexts_);
    }
  }
  inline void SetSupportedContexts(types::BidirectionalPair<types::AudioContexts> contexts) {
    supp_contexts_ = contexts;
  }

  inline types::AudioContexts GetAvailableContexts(
          int direction = types::kLeAudioDirectionBoth) const {
    log::assert_that(direction <= (types::kLeAudioDirectionBoth), "Invalid direction used.");

    if (direction < types::kLeAudioDirectionBoth) {
      return avail_contexts_.get(direction);
    } else {
      return types::get_bidirectional(avail_contexts_);
    }
  }
  void SetAvailableContexts(types::BidirectionalPair<types::AudioContexts> cont_val);

  void DeactivateAllAses(void);
  bool ActivateConfiguredAses(
          types::LeAudioContextType context_type,
          const types::BidirectionalPair<types::AudioContexts>& metadata_context_types,
          types::BidirectionalPair<std::vector<uint8_t>> ccid_lists,
          types::BidirectionalPair<bool> directions_allowed_to_activate);
  void SetMetadataToAse(struct types::ase* ase, const types::LeAudioLtvMap& base_metadata,
                        const types::AudioContexts& metadata_context_types,
                        const std::vector<uint8_t>& ccid_lists);

  void PrintDebugState(void);
  void DumpPacsDebugState(std::stringstream& stream);
  void Dump(std::stringstream& stream);

  void DisconnectAcl(void);
  types::LeAudioLtvMap GetMetadata(types::AudioContexts context_type,
                                   const std::vector<uint8_t>& ccid_list);
  bool IsMetadataChanged(const types::BidirectionalPair<types::AudioContexts>& context_types,
                         const types::BidirectionalPair<std::vector<uint8_t>>& ccid_lists);

  // TODO: will remove when Flags.leaudioAllowlistRefactor() publish
  void GetDeviceModelName(void);
  // TODO: will remove when Flags.leaudioAllowlistRefactor() publish
  void UpdateDeviceAllowlistFlag(void);
  DsaModes GetDsaModes(void);
  bool DsaReducedSduSizeSupported();
  types::DataPathState GetDsaDataPathState(void);
  void SetDsaDataPathState(types::DataPathState state);
  uint16_t GetDsaCisHandle(void);
  void SetDsaCisHandle(uint16_t cis_handle);

  bool IsGmapEnabled() const {
    if (!gmap_client_) {
      return false;
    }
    return gmap_client_->IsGmapClientEnabled();
  }
  void StartConnSubrate();
  void StopConnSubrate();
  void OnConnParameterUpdate(tGATT_STATUS status);
  void OnSubrateChanged(tGATT_STATUS status);

  void StartLinkQualityReports(uint16_t cis_handle);
  void FreeLinkQualityReports(void);
  bool IsIsoParameterUpdateSupported() const;

private:
  types::BidirectionalPair<types::AudioContexts> avail_contexts_;
  types::BidirectionalPair<types::AudioContexts> supp_contexts_;
  struct {
    DsaModes modes;
    types::DataPathState state;
    uint16_t cis_handle;
    bool reduced_sdu;  // TODO: Remove when earbud implementations move to approved DSA 2.0 standard
  } dsa_;

  static constexpr int linkQualityCheckInterval = 4000;
  static constexpr char kLeAudioDeviceAllowListProp[] = "persist.bluetooth.leaudio.allow_list";

  void DumpPacsDebugState(std::stringstream& stream, types::PublishedAudioCapabilities pacs);
  void ParseHeadtrackingCodec(const struct types::acs_ac_record& pac);

  mutable std::optional<bool> local_ipu_supported_;
  mutable std::optional<bool> peer_supports_cis_parameter_update_;
  mutable std::optional<bool> peer_supports_cis_transport_latency_change_;
};

/* LeAudioDevices class represents a wraper helper over all devices in le audio
 * implementation. It allows to operate on device from a list (vector container)
 * using determinants like address, connection id etc.
 */
class LeAudioDevices {
public:
  void Add(const RawAddress& address, bluetooth::le_audio::DeviceConnectState state,
           int group_id = bluetooth::groups::kGroupUnknown);
  void Remove(const RawAddress& address);
  LeAudioDevice* FindByAddress(const RawAddress& address) const;
  std::shared_ptr<LeAudioDevice> GetByAddress(const RawAddress& address) const;
  LeAudioDevice* FindByConnId(tCONN_ID conn_id) const;
  LeAudioDevice* FindByCisConnHdl(uint8_t cig_id, uint16_t conn_hdl) const;
  void SetInitialGroupAutoconnectState(int group_id, int app_id, bool current_dev_autoconnect_flag);
  size_t Size(void) const;
  void Dump(std::stringstream& stream, int group_id) const;
  void Cleanup(AppId app_id);

private:
  std::vector<std::shared_ptr<LeAudioDevice>> leAudioDevices_;
};

}  // namespace bluetooth::le_audio
