/*
 * Copyright 2018 The Android Open Source Project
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

#define LOG_TAG "avrcp"

#include "device.h"

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <com_android_bluetooth_flags.h>

#include <algorithm>
#include <utility>

#include "abstract_message_loop.h"
#include "array_utils.h"
#include "avrcp_common.h"
#include "btif/include/btif_av.h"
#include "internal_include/stack_config.h"
#include "packet/avrcp/avrcp_frag_abort.h"
#include "packet/avrcp/avrcp_reject_packet.h"
#include "packet/avrcp/general_reject_packet.h"
#include "packet/avrcp/get_current_player_application_setting_value.h"
#include "packet/avrcp/get_play_status_packet.h"
#include "packet/avrcp/list_player_application_setting_attributes.h"
#include "packet/avrcp/list_player_application_setting_values.h"
#include "packet/avrcp/pass_through_packet.h"
#include "packet/avrcp/set_absolute_volume.h"
#include "packet/avrcp/set_addressed_player.h"
#include "packet/avrcp/set_player_application_setting_value.h"
#include "stack/include/avrc_defs.h"
#include "stack/include/main_thread.h"

template <>
struct std::formatter<bluetooth::avrcp::PlayState> : enum_formatter<bluetooth::avrcp::PlayState> {};

namespace bluetooth {
namespace avrcp {

#define VOL_NOT_SUPPORTED -1
#define VOL_REGISTRATION_FAILED -2

Device::Device(const RawAddress& bdaddr, bool avrcp13_compatibility,
               base::RepeatingCallback<void(uint8_t label, bool browse,
                                            std::unique_ptr<::bluetooth::PacketBuilder> message)>
                       send_msg_cb,
               uint16_t ctrl_mtu, uint16_t browse_mtu)
    : address_(bdaddr),
      avrcp13_compatibility_(avrcp13_compatibility),
      send_message_cb_(std::move(send_msg_cb)),
      ctrl_mtu_(ctrl_mtu),
      browse_mtu_(browse_mtu),
      has_bip_client_(false) {}

void Device::RegisterInterfaces(MediaInterface* media_interface, A2dpInterface* a2dp_interface,
                                VolumeInterface* volume_interface,
                                PlayerSettingsInterface* player_settings_interface) {
  log::assert_that(media_interface != nullptr, "assert failed: media_interface != nullptr");
  log::assert_that(a2dp_interface != nullptr, "assert failed: a2dp_interface != nullptr");
  a2dp_interface_ = a2dp_interface;
  media_interface_ = media_interface;
  volume_interface_ = volume_interface;
  player_settings_interface_ = player_settings_interface;
}

base::WeakPtr<Device> Device::Get() { return weak_ptr_factory_.GetWeakPtr(); }

void Device::SetBrowseMtu(uint16_t browse_mtu) {
  log::verbose("{}: browse_mtu = {}", address_, browse_mtu);
  browse_mtu_ = browse_mtu;
}

void Device::SetBipClientStatus(bool connected) {
  log::verbose("{}: connected = {}", address_, connected);
  has_bip_client_ = connected;
}

bool Device::HasBipClient() const { return has_bip_client_; }

static void filter_cover_art(SongInfo& s) {
  for (auto it = s.attributes.begin(); it != s.attributes.end(); it++) {
    if (it->attribute() == Attribute::DEFAULT_COVER_ART) {
      s.attributes.erase(it);
      break;
    }
  }
}

bool Device::IsActive() const { return address_ == a2dp_interface_->active_peer(); }

bool Device::IsInSilenceMode() const { return a2dp_interface_->is_peer_in_silence_mode(address_); }

void Device::VendorPacketHandler(uint8_t label, const std::shared_ptr<VendorPacket>& pkt) {
  log::assert_that(media_interface_ != nullptr, "assert failed: media_interface_ != nullptr");
  log::verbose("pdu={}", pkt->GetCommandPdu());

  if (!pkt->IsValid()) {
    log::warn("{}: Request packet is not valid", address_);
    auto response = RejectBuilder::MakeBuilder(static_cast<CommandPdu>(0), Status::INVALID_COMMAND);
    send_message(label, false, std::move(response));
    return;
  }

  // All CTypes at and above NOT_IMPLEMENTED are all response types.
  if (pkt->GetCType() >= CType::NOT_IMPLEMENTED) {
    switch (pkt->GetCommandPdu()) {
      // VOLUME_CHANGED is the only notification we register for while target.
      case CommandPdu::REGISTER_NOTIFICATION: {
        auto register_notification = Packet::Specialize<RegisterNotificationResponse>(pkt);

        if ((!btif_av_src_sink_coexist_enabled() ||
             (btif_av_src_sink_coexist_enabled() &&
              register_notification->GetEvent() == Event::VOLUME_CHANGED)) &&
            !register_notification->IsValid()) {
          log::warn("{}: Request packet is not valid", address_);
          auto response =
                  RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
          send_message(label, false, std::move(response));
          active_labels_.erase(label);
          if (com_android_bluetooth_flags_avrcp_volumechanged_wait_for_interim()) {
            pending_interim_labels_.erase(label);
          }
          volume_interface_ = nullptr;
          volume_ = VOL_REGISTRATION_FAILED;
          return;
        }

        // A Rejected or Not Implemented packet doesn't have an event field, so we just have to
        // assume it is indeed for the Volume Changed event since that's the only one we possibly
        // register.
        if (pkt->GetCType() == CType::REJECTED || pkt->GetCType() == CType::NOT_IMPLEMENTED ||
            register_notification->GetEvent() == Event::VOLUME_CHANGED) {
          HandleVolumeChanged(label, register_notification);
        } else {
          log::warn("{}: Unhandled register notification received: {}", address_,
                    register_notification->GetEvent());
        }
        break;
      }
      case CommandPdu::SET_ABSOLUTE_VOLUME: {
        // TODO (apanicke): Add a retry mechanism if the response has a
        // different volume than the one we set. For now, we don't care
        // about the response to this message.
        active_labels_.erase(label);

        if (!com_android_bluetooth_flags_use_returned_absolute_volume()) {
          break;
        }

        set_vol_cmd_in_progress_ = false;

        if (pkt->GetCType() == CType::REJECTED || pkt->GetCType() == CType::NOT_IMPLEMENTED) {
          log::warn("{}: SET_ABSOLUTE_VOLUME was rejected or not implemented", address_);
          pending_volume_.reset();
          return;
        }
        auto set_vol = Packet::Specialize<SetAbsoluteVolumeResponse>(pkt);
        int8_t vol = set_vol->GetVolume();
        vol &= ~0x80;  // remove RFA bit
        log::info("SET_ABSOLUTE_VOLUME label: {}, volume_: {}, volume from packet: {}", label,
                  volume_, vol);
        if (volume_ != vol) {
          volume_ = vol;
          if (pending_volume_.has_value()) {
            log::info(
                    "Ignoring volume from packet. Sending new SET_ABSOLUTE_VOLUME command with "
                    "pending volume: {}",
                    pending_volume_.value());
            SetVolume(pending_volume_.value());
          } else if (volume_interface_ != nullptr) {
            // Use packet's volume
            volume_interface_->SetVolume(volume_);
          }
        }
        pending_volume_.reset();
        break;
      }
      default:
        log::warn("{}: Unhandled Response: pdu={}", address_, pkt->GetCommandPdu());
        break;
    }
    return;
  }

  switch (pkt->GetCommandPdu()) {
    case CommandPdu::GET_CAPABILITIES: {
      HandleGetCapabilities(label, Packet::Specialize<GetCapabilitiesRequest>(pkt));
    } break;

    case CommandPdu::REGISTER_NOTIFICATION: {
      HandleNotification(label, Packet::Specialize<RegisterNotificationRequest>(pkt));
    } break;

    case CommandPdu::GET_ELEMENT_ATTRIBUTES: {
      auto get_element_attributes_request_pkt =
              Packet::Specialize<GetElementAttributesRequest>(pkt);

      if (!get_element_attributes_request_pkt->IsValid()) {
        log::warn("{}: Request packet is not valid", address_);
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }
      media_interface_->GetSongInfo("", base::BindOnce(&Device::GetElementAttributesResponse,
                                                       weak_ptr_factory_.GetWeakPtr(), label,
                                                       get_element_attributes_request_pkt));
    } break;

    case CommandPdu::GET_PLAY_STATUS: {
      media_interface_->GetPlayStatus(
              base::Bind(&Device::GetPlayStatusResponse, weak_ptr_factory_.GetWeakPtr(), label));
    } break;

    case CommandPdu::PLAY_ITEM: {
      HandlePlayItem(label, Packet::Specialize<PlayItemRequest>(pkt));
    } break;

    case CommandPdu::SET_ADDRESSED_PLAYER: {
      auto set_addressed_player_request = Packet::Specialize<SetAddressedPlayerRequest>(pkt);

      if (!set_addressed_player_request->IsValid()) {
        log::warn("{}: Request packet is not valid", address_);
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }

      media_interface_->SetAddressedPlayer(
              set_addressed_player_request->GetPlayerId(),
              base::Bind(&Device::HandleSetAddressedPlayer, weak_ptr_factory_.GetWeakPtr(), label,
                         set_addressed_player_request));
    } break;

    case CommandPdu::PACKET_CONTINUE: {
      log::info("PACKET_CONTINUE frag_attr_cnt_: {}", frag_attr_cnt_);
      size_t attr_size = 0;
      if (last_attributes_requested_.size() != 0) {
        for (int i = 0; const auto& attribute : last_attributes_requested_) {
          if (last_song_info_.attributes.find(attribute) != last_song_info_.attributes.end()) {
            i++;
            if (frag_attr_cnt_ >= i) {
              continue;
            }
            attr_size += last_song_info_.attributes.find(attribute)->size();
          }
        }
      } else {
        for (int i = 0; const auto& attribute : last_song_info_.attributes) {
          i++;
          if (frag_attr_cnt_ >= i) {
            continue;
          }
          attr_size += attribute.size();
        }
      }
      PacketType type = PacketType::END;
      if (attr_size > (ctrl_mtu_ - 11)) {  // VendorPacket::kMinSize(10) + num_of_attr(1)
        type = PacketType::CONTINUE;
      }
      log::info("PACKET_CONTINUE attr_size: {}", attr_size);

      auto response = GetElementAttributesResponseBuilder::MakeBuilder(ctrl_mtu_, type);
      if (last_attributes_requested_.size() != 0) {
        for (int i = 0; const auto& attribute : last_attributes_requested_) {
          i++;
          if (frag_attr_cnt_ >= i) {
            continue;
          }
          if (last_song_info_.attributes.find(attribute) != last_song_info_.attributes.end()) {
            if (!response->AddAttributeEntry(*last_song_info_.attributes.find(attribute))) {
              frag_attr_cnt_ = i - 1;
              break;
            }
          }
        }
      } else {
        for (int i = 0; const auto& attribute : last_song_info_.attributes) {
          i++;
          if (frag_attr_cnt_ >= i) {
            continue;
          }
          if (!response->AddAttributeEntry(attribute)) {
            frag_attr_cnt_ = i - 1;
            break;
          }
        }
      }
      send_message(label, false, std::move(response));
    } break;
    // Fragmented attributes will be replaced by nex attributes, no need to reset them.
    case CommandPdu::PACKET_CONTINUE_ABORT: {
      log::info("PACKET_CONTINUE_ABORT");
      auto response = FragAbortBuilder::MakeBuilder((CommandPdu)pkt->GetCommandPdu());
      send_message(label, false, std::move(response));
    } break;

    case CommandPdu::LIST_PLAYER_APPLICATION_SETTING_ATTRIBUTES: {
      if (player_settings_interface_ == nullptr) {
        log::error("Player Settings Interface not initialized.");
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_COMMAND);
        send_message(label, false, std::move(response));
        return;
      }

      player_settings_interface_->ListPlayerSettings(
              base::Bind(&Device::ListPlayerApplicationSettingAttributesResponse,
                         weak_ptr_factory_.GetWeakPtr(), label));
    } break;

    case CommandPdu::LIST_PLAYER_APPLICATION_SETTING_VALUES: {
      if (player_settings_interface_ == nullptr) {
        log::error("Player Settings Interface not initialized.");
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_COMMAND);
        send_message(label, false, std::move(response));
        return;
      }
      auto list_player_setting_values_request =
              Packet::Specialize<ListPlayerApplicationSettingValuesRequest>(pkt);

      if (!list_player_setting_values_request->IsValid()) {
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }

      PlayerAttribute attribute = list_player_setting_values_request->GetRequestedAttribute();
      if (attribute < PlayerAttribute::REPEAT || attribute > PlayerAttribute::SHUFFLE) {
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }

      player_settings_interface_->ListPlayerSettingValues(
              attribute, base::Bind(&Device::ListPlayerApplicationSettingValuesResponse,
                                    weak_ptr_factory_.GetWeakPtr(), label));
    } break;

    case CommandPdu::GET_CURRENT_PLAYER_APPLICATION_SETTING_VALUE: {
      log::verbose("{}: Command PDU: {}", address_, pkt->GetCommandPdu());
      if (player_settings_interface_ == nullptr) {
        log::error("Player Settings Interface not initialized.");
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_COMMAND);
        send_message(label, false, std::move(response));
        return;
      }
      auto get_current_player_setting_value_request =
              Packet::Specialize<GetCurrentPlayerApplicationSettingValueRequest>(pkt);

      if (!get_current_player_setting_value_request->IsValid()) {
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }

      std::vector<PlayerAttribute> attributes =
              get_current_player_setting_value_request->GetRequestedAttributes();
      for (auto attribute : attributes) {
        if (attribute < PlayerAttribute::REPEAT || attribute > PlayerAttribute::SHUFFLE) {
          auto response =
                  RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
          send_message(label, false, std::move(response));
          return;
        }
      }

      log::verbose("{}: Get current player setting value", address_);
      player_settings_interface_->GetCurrentPlayerSettingValue(
              attributes, base::Bind(&Device::GetPlayerApplicationSettingValueResponse,
                                     weak_ptr_factory_.GetWeakPtr(), label));
    } break;

    case CommandPdu::SET_PLAYER_APPLICATION_SETTING_VALUE: {
      log::verbose("{}: Command PDU: {}", address_, pkt->GetCommandPdu());
      if (player_settings_interface_ == nullptr) {
        log::error("Player Settings Interface not initialized.");
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_COMMAND);
        send_message(label, false, std::move(response));
        return;
      }
      auto set_player_setting_value_request =
              Packet::Specialize<SetPlayerApplicationSettingValueRequest>(pkt);

      if (!set_player_setting_value_request->IsValid()) {
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }

      std::vector<PlayerAttribute> attributes =
              set_player_setting_value_request->GetRequestedAttributes();
      std::vector<uint8_t> values = set_player_setting_value_request->GetRequestedValues();

      bool invalid_request = false;
      for (size_t i = 0; i < attributes.size(); i++) {
        if (attributes[i] < PlayerAttribute::REPEAT || attributes[i] > PlayerAttribute::SHUFFLE) {
          invalid_request = true;
          break;
        }

        if (attributes[i] == PlayerAttribute::REPEAT) {
          PlayerRepeatValue value = static_cast<PlayerRepeatValue>(values[i]);
          if (value < PlayerRepeatValue::OFF || value > PlayerRepeatValue::GROUP) {
            invalid_request = true;
            break;
          }
        } else if (attributes[i] == PlayerAttribute::SHUFFLE) {
          PlayerShuffleValue value = static_cast<PlayerShuffleValue>(values[i]);
          if (value < PlayerShuffleValue::OFF || value > PlayerShuffleValue::GROUP) {
            invalid_request = true;
            break;
          }
        }
      }

      if (invalid_request) {
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
        send_message(label, false, std::move(response));
        return;
      }

      log::info("{}: Set player settings", address_);
      player_settings_interface_->SetPlayerSettings(
              attributes, values,
              base::Bind(&Device::SetPlayerApplicationSettingValueResponse,
                         weak_ptr_factory_.GetWeakPtr(), label, pkt->GetCommandPdu()));
    } break;

    default: {
      log::error("{}: Unhandled Vendor Packet: {}", address_, pkt->ToString());
      auto response =
              RejectBuilder::MakeBuilder((CommandPdu)pkt->GetCommandPdu(), Status::INVALID_COMMAND);
      send_message(label, false, std::move(response));
    } break;
  }
}

void Device::HandleGetCapabilities(uint8_t label,
                                   const std::shared_ptr<GetCapabilitiesRequest>& pkt) {
  if (!pkt->IsValid()) {
    auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
    send_message(label, false, std::move(response));
    return;
  }

  log::verbose("capability={}", pkt->GetCapabilityRequested());

  switch (pkt->GetCapabilityRequested()) {
    case Capability::COMPANY_ID: {
      auto response = GetCapabilitiesResponseBuilder::MakeCompanyIdBuilder(0x001958);
      response->AddCompanyId(0x002345);
      send_message_cb_.Run(label, false, std::move(response));
    } break;

    case Capability::EVENTS_SUPPORTED: {
      auto response = GetCapabilitiesResponseBuilder::MakeEventsSupportedBuilder(
              Event::PLAYBACK_STATUS_CHANGED);
      response->AddEvent(Event::TRACK_CHANGED);
      response->AddEvent(Event::PLAYBACK_POS_CHANGED);
      if (player_settings_interface_ != nullptr) {
        response->AddEvent(Event::PLAYER_APPLICATION_SETTING_CHANGED);
      }

      if (!avrcp13_compatibility_) {
        response->AddEvent(Event::AVAILABLE_PLAYERS_CHANGED);
        response->AddEvent(Event::ADDRESSED_PLAYER_CHANGED);
        response->AddEvent(Event::UIDS_CHANGED);
        response->AddEvent(Event::NOW_PLAYING_CONTENT_CHANGED);
      }

      send_message(label, false, std::move(response));
    } break;

    default: {
      auto response =
              RejectBuilder::MakeBuilder(CommandPdu::GET_CAPABILITIES, Status::INVALID_PARAMETER);
      send_message(label, false, std::move(response));
    } break;
  }
}

void Device::SetRcFeatures(RcFeature feature) {
  log::verbose("feature={}", static_cast<std::underlying_type_t<RcFeature>>(feature));
  peer_feature_ = feature;
}

void Device::HandleNotification(uint8_t label,
                                const std::shared_ptr<RegisterNotificationRequest>& pkt) {
  if (pkt->GetLength() == 0) {
    auto response =
            RejectBuilder::MakeBuilder((CommandPdu)pkt->GetCommandPdu(), Status::INTERNAL_ERROR);
    send_message(label, false, std::move(response));
    return;
  }
  if (!pkt->IsValid()) {
    auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
    send_message(label, false, std::move(response));
    return;
  }

  log::verbose("event={}", pkt->GetEventRegistered());

  switch (pkt->GetEventRegistered()) {
    case Event::TRACK_CHANGED: {
      media_interface_->GetNowPlayingList(base::Bind(&Device::TrackChangedNotificationResponse,
                                                     weak_ptr_factory_.GetWeakPtr(), label, true));
    } break;

    case Event::PLAYBACK_STATUS_CHANGED: {
      media_interface_->GetPlayStatus(base::Bind(&Device::PlaybackStatusNotificationResponse,
                                                 weak_ptr_factory_.GetWeakPtr(), label, true));
    } break;

    case Event::PLAYBACK_POS_CHANGED: {
      play_pos_interval_ = pkt->GetInterval();
      media_interface_->GetPlayStatus(base::Bind(&Device::PlaybackPosNotificationResponse,
                                                 weak_ptr_factory_.GetWeakPtr(), label, true));
    } break;

    case Event::PLAYER_APPLICATION_SETTING_CHANGED: {
      if (player_settings_interface_ == nullptr) {
        log::error("Player Settings Interface not initialized.");
        auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_COMMAND);
        send_message(label, false, std::move(response));
        return;
      }
      std::vector<PlayerAttribute> attributes = {PlayerAttribute::REPEAT, PlayerAttribute::SHUFFLE};
      player_settings_interface_->GetCurrentPlayerSettingValue(
              attributes, base::Bind(&Device::PlayerSettingChangedNotificationResponse,
                                     weak_ptr_factory_.GetWeakPtr(), label, true));
    } break;

    case Event::NOW_PLAYING_CONTENT_CHANGED: {
      media_interface_->GetNowPlayingList(base::Bind(&Device::HandleNowPlayingNotificationResponse,
                                                     weak_ptr_factory_.GetWeakPtr(), label, true));
    } break;

    case Event::AVAILABLE_PLAYERS_CHANGED: {
      // TODO (apanicke): If we make a separate handler function for this, make
      // sure to register the notification in the interim response.

      // Respond immediately since this notification doesn't require any info
      avail_players_changed_ = Notification(true, label);
      auto response = RegisterNotificationResponseBuilder::MakeAvailablePlayersBuilder(true);
      send_message(label, false, std::move(response));
    } break;

    case Event::ADDRESSED_PLAYER_CHANGED: {
      media_interface_->GetAddressedPlayer(base::Bind(&Device::AddressedPlayerNotificationResponse,
                                                      weak_ptr_factory_.GetWeakPtr(), label, true));
    } break;

    case Event::UIDS_CHANGED: {
      // TODO (apanicke): If we make a separate handler function for this, make
      // sure to register the notification in the interim response.

      // Respond immediately since this notification doesn't require any info
      uids_changed_ = Notification(true, label);
      auto response = RegisterNotificationResponseBuilder::MakeUidsChangedBuilder(true, 0);
      send_message(label, false, std::move(response));
    } break;

    default: {
      log::error("{}: Unknown event registered. Event ID={}", address_, pkt->GetEventRegistered());
      auto response = RejectBuilder::MakeBuilder((CommandPdu)pkt->GetCommandPdu(),
                                                 Status::INVALID_PARAMETER);
      send_message(label, false, std::move(response));
    } break;
  }
}

void Device::RegisterVolumeChanged() {
  log::verbose("");
  if (volume_interface_ == nullptr) {
    return;
  }

  auto request = RegisterNotificationRequestBuilder::MakeBuilder(Event::VOLUME_CHANGED, 0);

  // Find an open transaction label to prevent conflicts with other commands
  // that are in flight. We can not use the reserved label while the
  // notification hasn't been completed.
  uint8_t label = MAX_TRANSACTION_LABEL;
  for (uint8_t i = 0; i < MAX_TRANSACTION_LABEL; i++) {
    if (active_labels_.find(i) == active_labels_.end()) {
      active_labels_.insert(i);
      label = i;
      if (com_android_bluetooth_flags_avrcp_volumechanged_wait_for_interim()) {
        pending_interim_labels_.insert(i);
      }
      break;
    }
  }

  if (label == MAX_TRANSACTION_LABEL) {
    log::error("{}: No available transaction labels, dropping volume change registration",
               address_);
    return;
  }

  send_message_cb_.Run(label, false, std::move(request));
}

void Device::HandleVolumeChanged(uint8_t label,
                                 const std::shared_ptr<RegisterNotificationResponse>& pkt) {
  log::verbose("interim={}", pkt->IsInterim());

  pending_volume_.reset();

  if (volume_interface_ == nullptr) {
    return;
  }

  if (pkt->GetCType() == CType::REJECTED || pkt->GetCType() == CType::NOT_IMPLEMENTED) {
    // Disable Absolute Volume
    log::warn(
            "{}: REGISTER_NOTIFICATION was rejected or not implemented. Disabling absolute volume.",
            address_);
    active_labels_.erase(label);
    if (com_android_bluetooth_flags_avrcp_volumechanged_wait_for_interim()) {
      pending_interim_labels_.erase(label);
    }
    volume_ = VOL_REGISTRATION_FAILED;
    volume_interface_->DeviceConnected(GetAddress());
    return;
  }

  // We only update on interim and just re-register on changes.
  if (!pkt->IsInterim()) {
    if (com_android_bluetooth_flags_avrcp_volumechanged_wait_for_interim() &&
        pending_interim_labels_.find(label) != pending_interim_labels_.end()) {
      log::warn("{}: received Changed event before Interim", address_);
      return;
    }

    active_labels_.erase(label);
    RegisterVolumeChanged();
    return;
  }

  // Remove label from pending_interim_labels_
  if (com_android_bluetooth_flags_avrcp_volumechanged_wait_for_interim()) {
    pending_interim_labels_.erase(label);
  }

  // Handle the first volume update.
  if (volume_ == VOL_NOT_SUPPORTED) {
    volume_ = pkt->GetVolume();
    volume_ &= ~0x80;  // remove RFA bit
    volume_interface_->DeviceConnected(
            GetAddress(), base::Bind(&Device::SetVolume, weak_ptr_factory_.GetWeakPtr()));

    // Ignore the returned volume in favor of the volume returned
    // by the volume interface.
    return;
  }

  if (!IsActive()) {
    log::verbose("Ignoring volume changes from non active device");
    return;
  }

  int8_t vol = pkt->GetVolume();
  vol &= ~0x80;  // remove RFA bit

  bool use_returned_volume_flag = com_android_bluetooth_flags_use_returned_absolute_volume();

  if (!use_returned_volume_flag || (use_returned_volume_flag && volume_ != vol)) {
    // This was the pre-flag behavior. Disregard the fact that `!use_returned_volume_flag` enters
    // the code path that "uses returned volume".
    // The name of the flag refers to SET_ABSOLUTE_VOLUME response packets. The intention for
    // REGISTER_NOTIFICATION packets is to prevent unnecessary updates to the app layer.
    log::verbose("Volume has changed from {} to {}", (uint32_t)volume_, (uint32_t)vol);
    volume_ = vol;
    volume_interface_->SetVolume(volume_);
  } else {
    log::verbose("ignore same volume {}", (uint32_t)volume_);
  }
}

void Device::SetVolume(int8_t volume) {
  // TODO (apanicke): Implement logic for Multi-AVRCP
  log::verbose("volume={}", (int)volume);
  if (volume == volume_) {
    log::verbose("{}: Ignoring volume change same as current volume level", address_);
    return;
  }

  volume_ = volume;

  bool use_returned_volume_flag = com_android_bluetooth_flags_use_returned_absolute_volume();

  if (use_returned_volume_flag) {
    if (set_vol_cmd_in_progress_) {
      log::verbose("There is already a volume command in progress");
      pending_volume_ = std::make_optional(volume);
      return;
    }

    set_vol_cmd_in_progress_ = true;
  }

  auto request = SetAbsoluteVolumeRequestBuilder::MakeBuilder(volume);

  uint8_t label = MAX_TRANSACTION_LABEL;
  for (uint8_t i = 0; i < MAX_TRANSACTION_LABEL; i++) {
    if (active_labels_.find(i) == active_labels_.end()) {
      active_labels_.insert(i);
      label = i;
      break;
    }
  }

  send_message_cb_.Run(label, false, std::move(request));
}

void Device::TrackChangedNotificationResponse(uint8_t label, bool interim,
                                              const std::string& curr_song_id,
                                              const std::vector<SongInfo>& song_list) {
  log::verbose("");

  if (interim) {
    track_changed_ = Notification(true, label);
  } else if (!track_changed_.first) {
    log::verbose("Device not registered for update");
    return;
  }

  if (!interim) {
    if (curr_song_id.empty()) {
      // CHANGED response is only defined when there is media selected
      // for playing.
      return;
    }
    active_labels_.erase(label);
    track_changed_ = Notification(false, 0);
  }

  // Case for browsing not supported;
  // PTS BV-04-C and BV-5-C assume browsing not supported
  if (stack_config_get_interface()->get_pts_avrcp_test()) {
    log::verbose("{}: pts test mode", address_);
    uint64_t uid =
            (curr_song_id.empty() || curr_song_id == "Not Provided") ? 0xffffffffffffffff : 0;
    auto response = RegisterNotificationResponseBuilder::MakeTrackChangedBuilder(interim, uid);
    send_message_cb_.Run(label, false, std::move(response));
    return;
  }

  // Anytime we use the now playing list, update our map so that its always
  // current
  now_playing_ids_.clear();
  uint64_t uid = 0;
  for (const SongInfo& song : song_list) {
    now_playing_ids_.insert(song.media_id);
    if (curr_song_id == song.media_id) {
      log::verbose("Found media ID match for {}", song.media_id);
      uid = now_playing_ids_.get_uid(curr_song_id);
    }
  }

  if (uid == 0) {
    // uid 0 is not valid here when browsing is supported
    log::error("{}: No match for media ID found", address_);
  }

  auto response = RegisterNotificationResponseBuilder::MakeTrackChangedBuilder(interim, uid);
  send_message_cb_.Run(label, false, std::move(response));

  // Send pending track changed Changed notification
  if (interim && pending_track_changed_) {
    log::verbose("{}: Sending pending TrackChange notification", address_);
    HandleTrackUpdate();
  }
}

void Device::PlaybackStatusNotificationResponse(uint8_t label, bool interim, PlayStatus status) {
  log::verbose("");
  auto weak_ptr = Get();
  if (status.state == PlayState::PAUSED) {
    play_pos_update_cb_.Cancel();
  }

  if (interim) {
    play_status_changed_ = Notification(true, label);
  } else if (!play_status_changed_.first) {
    log::info("Device not registered for update");
    return;
  }

  auto state_to_send = status.state;
  if (!IsActive()) {
    state_to_send = PlayState::PAUSED;
  }

  last_media_player_status_ = status.state;

  if (!interim && state_to_send == last_play_status_.state) {
    log::verbose("Not sending notification due to no state update {}", address_);
    return;
  }

  log::verbose("last playstate: {}, new playstate: {}, interim: {}", last_play_status_.state,
               state_to_send, interim);

  // If the state has changed after the last changed event and before the interim, send the last
  // state as interim and the new state as changed.
  if (interim && last_play_status_.state != state_to_send &&
      (last_play_status_.state == PlayState::PAUSED ||
       last_play_status_.state == PlayState::PLAYING)) {
    log::verbose("Sending interim with last state and changed with new state");
    auto lastresponse = RegisterNotificationResponseBuilder::MakePlaybackStatusBuilder(
            interim, last_play_status_.state);
    send_message_cb_.Run(label, false, std::move(lastresponse));
    if (!weak_ptr) {
      return;
    }
    interim = false;
  }

  last_play_status_.state = state_to_send;

  auto response = RegisterNotificationResponseBuilder::MakePlaybackStatusBuilder(
          interim, IsActive() ? state_to_send : PlayState::PAUSED);
  send_message_cb_.Run(label, false, std::move(response));

  if (!weak_ptr) {
    return;
  }
  if (!interim) {
    active_labels_.erase(label);
    play_status_changed_ = Notification(false, 0);
  }
}

void Device::PlaybackPosNotificationResponse(uint8_t label, bool interim, PlayStatus status) {
  log::verbose("");

  if (interim) {
    play_pos_changed_ = Notification(true, label);
  } else if (!play_pos_changed_.first) {
    log::verbose("Device not registered for update");
    return;
  }

  if (!interim && last_play_status_.position == status.position) {
    log::verbose("{}: No update to play position", address_);
    return;
  }

  auto response = RegisterNotificationResponseBuilder::MakePlaybackPositionBuilder(interim,
                                                                                   status.position);
  send_message_cb_.Run(label, false, std::move(response));

  last_play_status_.position = status.position;

  if (!interim) {
    active_labels_.erase(label);
    play_pos_changed_ = Notification(false, 0);
  }

  // We still try to send updates while music is playing to the non active
  // device even though the device thinks the music is paused. This makes
  // the status bar on the remote device move.
  if (status.state == PlayState::PLAYING && !IsInSilenceMode()) {
    log::verbose("Queue next play position update");
    play_pos_update_cb_.Reset(
            base::Bind(&Device::HandlePlayPosUpdate, weak_ptr_factory_.GetWeakPtr()));
    /**
     * The `replace_message_loop_thread_with_gd_handler` flag converts libchrome `base::Thread`
     * usage to `GdThread`. This makes `btbase::AbstractMessageLoop::current_task_runner()` return
     * `NULL`, so we must post delayed tasks directly to the main thread.
     *
     * Considering `play_pos_interval_` is in `seconds` unit.
     */
    do_in_main_thread_delayed(play_pos_update_cb_.callback(),
                              std::chrono::seconds(play_pos_interval_));
  }
}

void Device::AddressedPlayerNotificationResponse(uint8_t label, bool interim,
                                                 uint16_t curr_player) {
  log::verbose("curr_player_id={}", (unsigned int)curr_player);

  if (interim) {
    addr_player_changed_ = Notification(true, label);
  } else if (!addr_player_changed_.first) {
    log::verbose("Device not registered for update");
    return;
  }

  // If there is no set browsed player, use the current addressed player as the
  // default NOTE: Using any browsing commands before the browsed player is set
  // is a violation of the AVRCP Spec but there are some carkits that try too
  // anyways
  if (curr_browsed_player_id_ == -1) {
    curr_browsed_player_id_ = curr_player;
  }
  curr_addressed_player_id_ = curr_player;

  auto response = RegisterNotificationResponseBuilder::MakeAddressedPlayerBuilder(
          interim, curr_player, 0x0000);
  send_message_cb_.Run(label, false, std::move(response));

  if (!interim) {
    active_labels_.erase(label);
    addr_player_changed_ = Notification(false, 0);
    RejectNotification();
  }
}

void Device::RejectNotification() {
  log::verbose("");
  Notification* rejectNotification[] = {&play_status_changed_, &track_changed_, &play_pos_changed_,
                                        &now_playing_changed_, &player_setting_changed_};
  for (uint8_t i = 0; i < ARRAY_SIZE(rejectNotification); i++) {
    uint8_t label = rejectNotification[i]->second;
    auto response = RejectBuilder::MakeBuilder(CommandPdu::REGISTER_NOTIFICATION,
                                               Status::ADDRESSED_PLAYER_CHANGED);
    send_message_cb_.Run(label, false, std::move(response));
    active_labels_.erase(label);
    rejectNotification[i] = new Notification(false, 0);
  }
}

void Device::GetPlayStatusResponse(uint8_t label, PlayStatus status) {
  log::verbose("position={} duration={} state={}", status.position, status.duration, status.state);
  auto response = GetPlayStatusResponseBuilder::MakeBuilder(
          status.duration, status.position, IsActive() ? status.state : PlayState::PAUSED);
  send_message(label, false, std::move(response));
}

void Device::GetElementAttributesResponse(uint8_t label,
                                          const std::shared_ptr<GetElementAttributesRequest>& pkt,
                                          const SongInfo& original_info) {
  std::vector<Attribute> all_attributes = {Attribute::TITLE,
                                           Attribute::ARTIST_NAME,
                                           Attribute::ALBUM_NAME,
                                           Attribute::TRACK_NUMBER,
                                           Attribute::TOTAL_NUMBER_OF_TRACKS,
                                           Attribute::GENRE,
                                           Attribute::PLAYING_TIME,
                                           Attribute::DEFAULT_COVER_ART};

  auto attributes_requested = pkt->GetAttributesRequested();
  bool all_attributes_flag = com_android_bluetooth_flags_get_all_element_attributes_empty();

  // If the remote requested all attributes, and we return even the empty ones,
  // we need to use the all_attributes list instead.
  if (attributes_requested.size() == 0 && all_attributes_flag) {
    attributes_requested = all_attributes;
  }

  SongInfo info = original_info;  // Manual copy because of filter_cover_art
  // Filter out DEFAULT_COVER_ART handle if this device has no client
  if (!HasBipClient()) {
    filter_cover_art(info);
  }

  last_song_info_ = info;

  size_t attr_size = 0;

  if (attributes_requested.size() > 0) {
    for (const auto& attribute : attributes_requested) {
      auto it = info.attributes.find(attribute);
      if (it != info.attributes.end()) {
        attr_size += it->size();
      } else if (all_attributes_flag) {
        // Return empty requested attributes
        auto empty_attribute = AttributeEntry(attribute, std::string());
        attr_size += empty_attribute.size();
      }
    }
  } else {
    for (const auto& attribute : info.attributes) {
      attr_size += attribute.size();
    }
  }

  // VendorPacket::kMinSize(10) + num_of_attr(1)
  PacketType type = (attr_size > (ctrl_mtu_ - 11)) ? PacketType::START : PacketType::SINGLE;
  auto response = GetElementAttributesResponseBuilder::MakeBuilder(ctrl_mtu_, type);

  last_song_info_ = info;
  last_attributes_requested_ = attributes_requested;

  if (attributes_requested.size() > 0) {
    for (int i = 0; const auto& attribute : attributes_requested) {
      if (info.attributes.find(attribute) != info.attributes.end()) {
        if (response->AddAttributeEntry(*info.attributes.find(attribute))) {
          i++;
        } else {
          frag_attr_cnt_ = i;
          break;
        }
      } else if (all_attributes_flag) {
        if (response->AddAttributeEntry(attribute, std::string())) {
          i++;
        } else {
          frag_attr_cnt_ = i;
          break;
        }
      }
    }
  } else {  // zero attributes requested which means all attributes requested
    for (int i = 0; const auto& attribute : info.attributes) {
      if (response->AddAttributeEntry(attribute)) {
        i++;
      } else {
        frag_attr_cnt_ = i;
        break;
      }
    }
  }

  send_message(label, false, std::move(response));
}

void Device::MessageReceived(uint8_t label, const std::shared_ptr<Packet>& pkt) {
  if (!pkt->IsValid()) {
    log::warn("{}: Request packet is not valid", address_);
    auto response = RejectBuilder::MakeBuilder(static_cast<CommandPdu>(0), Status::INVALID_COMMAND);
    send_message(label, false, std::move(response));
    return;
  }

  log::verbose("opcode={}", pkt->GetOpcode());
  active_labels_.insert(label);
  switch (pkt->GetOpcode()) {
    // TODO (apanicke): Remove handling of UNIT_INFO and SUBUNIT_INFO from
    // the AVRC_API and instead handle it here to reduce fragmentation.
    case Opcode::UNIT_INFO: {
    } break;
    case Opcode::SUBUNIT_INFO: {
    } break;
    case Opcode::PASS_THROUGH: {
      /** Newavrcp not passthrough response pkt. @{ */
      if (pkt->GetCType() == CType::ACCEPTED || pkt->GetCType() == CType::REJECTED ||
          pkt->GetCType() == CType::NOT_IMPLEMENTED) {
        break;
      }
      /** @} */
      auto pass_through_packet = Packet::Specialize<PassThroughPacket>(pkt);

      if (!pass_through_packet->IsValid()) {
        auto response =
                RejectBuilder::MakeBuilder(static_cast<CommandPdu>(0), Status::INVALID_COMMAND);
        send_message(label, false, std::move(response));
        return;
      }

      auto response = PassThroughPacketBuilder::MakeBuilder(
              true, pass_through_packet->GetKeyState() == KeyState::PUSHED,
              pass_through_packet->GetOperationId());
      send_message(label, false, std::move(response));

      if (pass_through_packet->GetOperationId() == AVRC_ID_PLAY &&
          pass_through_packet->GetKeyState() == KeyState::PUSHED) {
        // We need to get the play status since we need to know
        // what the actual playstate is without being modified
        // by whether the device is active.
        media_interface_->GetPlayStatus(base::Bind(
                [](const base::WeakPtr<Device>& d, PlayStatus s) {
                  if (!d) {
                    return;
                  }

                  if (!d->IsActive()) {
                    log::verbose("Setting {} to be the active device", d->address_);
                    d->media_interface_->SetActiveDevice(d->address_);

                    if (s.state == PlayState::PLAYING) {
                      log::verbose("Skipping sendKeyEvent since music is already playing");
                      return;
                    }
                  }

                  d->media_interface_->SendKeyEvent(d->address_, AVRC_ID_PLAY, KeyState::PUSHED);
                },
                weak_ptr_factory_.GetWeakPtr()));
        return;
      }

      if (IsActive()) {
        media_interface_->SendKeyEvent(address_, pass_through_packet->GetOperationId(),
                                       pass_through_packet->GetKeyState());
      }
    } break;
    case Opcode::VENDOR: {
      auto vendor_pkt = Packet::Specialize<VendorPacket>(pkt);
      VendorPacketHandler(label, vendor_pkt);
    } break;
  }
}

void Device::HandlePlayItem(uint8_t label, const std::shared_ptr<PlayItemRequest>& pkt) {
  if (!pkt->IsValid()) {
    auto response = RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::INVALID_PARAMETER);
    send_message(label, false, std::move(response));
    return;
  }

  if (com_android_bluetooth_flags_fix_play_item_non_playable_folder() &&
      pkt->GetScope() == Scope::VFS &&
      non_playable_vfs_uids_.find(pkt->GetUid()) != non_playable_vfs_uids_.end()) {
    log::warn("{}: Request to play non-playable folder", address_);
    auto response =
            RejectBuilder::MakeBuilder(pkt->GetCommandPdu(), Status::FOLDER_ITEM_NOT_PLAYABLE);
    send_message(label, false, std::move(response));
    return;
  }

  log::verbose("scope={} uid={}", pkt->GetScope(), pkt->GetUid());

  std::string media_id = "";
  switch (pkt->GetScope()) {
    case Scope::NOW_PLAYING:
      media_id = now_playing_ids_.get_media_id(pkt->GetUid());
      break;
    case Scope::VFS:
      media_id = vfs_ids_.get_media_id(pkt->GetUid());
      break;
    default:
      log::warn("{}: Unknown scope for play item", address_);
  }

  if (media_id == "") {
    log::verbose("Could not find item");
    auto response = RejectBuilder::MakeBuilder(CommandPdu::PLAY_ITEM, Status::DOES_NOT_EXIST);
    send_message(label, false, std::move(response));
    return;
  }

  media_interface_->PlayItem(curr_browsed_player_id_, pkt->GetScope() == Scope::NOW_PLAYING,
                             media_id);

  auto response = PlayItemResponseBuilder::MakeBuilder(Status::NO_ERROR);
  send_message(label, false, std::move(response));
}

void Device::HandleSetAddressedPlayer(uint8_t label,
                                      const std::shared_ptr<SetAddressedPlayerRequest>& pkt,
                                      uint16_t curr_player) {
  log::verbose("PlayerId={}", pkt->GetPlayerId());
  log::verbose("curr_player={}", curr_player);

  if (curr_player != pkt->GetPlayerId()) {
    log::verbose("Reject invalid addressed player ID");
    auto response =
            RejectBuilder::MakeBuilder(CommandPdu::SET_ADDRESSED_PLAYER, Status::INVALID_PLAYER_ID);
    send_message(label, false, std::move(response));
    return;
  }

  curr_addressed_player_id_ = curr_player;

  auto response = SetAddressedPlayerResponseBuilder::MakeBuilder(Status::NO_ERROR);
  send_message(label, false, std::move(response));
}

void Device::ListPlayerApplicationSettingAttributesResponse(
        uint8_t label, std::vector<PlayerAttribute> attributes) {
  uint8_t num_of_attributes = attributes.size();
  log::verbose("num_of_attributes={}", num_of_attributes);
  if (num_of_attributes > 0) {
    for (auto attribute : attributes) {
      log::verbose("attribute={}", attribute);
    }
  }
  auto response =
          ListPlayerApplicationSettingAttributesResponseBuilder::MakeBuilder(std::move(attributes));
  send_message(label, false, std::move(response));
}

void Device::ListPlayerApplicationSettingValuesResponse(uint8_t label, PlayerAttribute attribute,
                                                        std::vector<uint8_t> values) {
  uint8_t number_of_values = values.size();
  log::verbose("attribute={}, number_of_values={}", attribute, number_of_values);

  if (number_of_values > 0) {
    if (attribute == PlayerAttribute::REPEAT) {
      for (auto value : values) {
        log::verbose("value={}", static_cast<PlayerRepeatValue>(value));
      }
    } else if (attribute == PlayerAttribute::SHUFFLE) {
      for (auto value : values) {
        log::verbose("value={}", static_cast<PlayerShuffleValue>(value));
      }
    } else {
      log::verbose("value=0x{:x}", values.at(0));
    }
  }

  auto response = ListPlayerApplicationSettingValuesResponseBuilder::MakeBuilder(std::move(values));
  send_message(label, false, std::move(response));
}

void Device::GetPlayerApplicationSettingValueResponse(uint8_t label,
                                                      std::vector<PlayerAttribute> attributes,
                                                      std::vector<uint8_t> values) {
  for (size_t i = 0; i < attributes.size(); i++) {
    log::verbose("attribute={}", static_cast<PlayerAttribute>(attributes[i]));
    if (attributes[i] == PlayerAttribute::REPEAT) {
      log::verbose("value={}", static_cast<PlayerRepeatValue>(values[i]));
    } else if (attributes[i] == PlayerAttribute::SHUFFLE) {
      log::verbose("value={}", static_cast<PlayerShuffleValue>(values[i]));
    } else {
      log::verbose("value=0x{:x}", values.at(0));
    }
  }

  auto response = GetCurrentPlayerApplicationSettingValueResponseBuilder::MakeBuilder(
          std::move(attributes), std::move(values));
  send_message(label, false, std::move(response));
}

void Device::SetPlayerApplicationSettingValueResponse(uint8_t label, CommandPdu pdu, bool success) {
  if (!success) {
    auto response = RejectBuilder::MakeBuilder(pdu, Status::INVALID_PARAMETER);
    send_message(label, false, std::move(response));
    return;
  }

  auto response = SetPlayerApplicationSettingValueResponseBuilder::MakeBuilder();
  send_message(label, false, std::move(response));
}

void Device::BrowseMessageReceived(uint8_t label, const std::shared_ptr<BrowsePacket>& pkt) {
  if (!pkt->IsValid()) {
    auto response = GeneralRejectBuilder::MakeBuilder(Status::INVALID_COMMAND);
    send_message(label, false, std::move(response));
    return;
  }

  log::verbose("pdu={}", pkt->GetPdu());

  switch (pkt->GetPdu()) {
    case BrowsePdu::SET_BROWSED_PLAYER:
      HandleSetBrowsedPlayer(label, Packet::Specialize<SetBrowsedPlayerRequest>(pkt));
      break;
    case BrowsePdu::GET_FOLDER_ITEMS:
      HandleGetFolderItems(label, Packet::Specialize<GetFolderItemsRequest>(pkt));
      break;
    case BrowsePdu::CHANGE_PATH:
      HandleChangePath(label, Packet::Specialize<ChangePathRequest>(pkt));
      break;
    case BrowsePdu::GET_ITEM_ATTRIBUTES:
      HandleGetItemAttributes(label, Packet::Specialize<GetItemAttributesRequest>(pkt));
      break;
    case BrowsePdu::GET_TOTAL_NUMBER_OF_ITEMS:
      HandleGetTotalNumberOfItems(label, Packet::Specialize<GetTotalNumberOfItemsRequest>(pkt));
      break;
    default:
      auto response = GeneralRejectBuilder::MakeBuilder(Status::INVALID_COMMAND);
      send_message(label, true, std::move(response));

      break;
  }
}

void Device::HandleGetFolderItems(uint8_t label,
                                  const std::shared_ptr<GetFolderItemsRequest>& pkt) {
  if (!pkt->IsValid()) {
    // The specific get folder items builder is unimportant on failure.
    auto response = GetFolderItemsResponseBuilder::MakePlayerListBuilder(Status::INVALID_PARAMETER,
                                                                         0x0000, browse_mtu_);
    send_message(label, true, std::move(response));
    return;
  }

  log::verbose("scope={}", pkt->GetScope());

  switch (pkt->GetScope()) {
    case Scope::MEDIA_PLAYER_LIST:
      media_interface_->GetMediaPlayerList(base::BindOnce(
              &Device::GetMediaPlayerListResponse, weak_ptr_factory_.GetWeakPtr(), label, pkt));
      break;
    case Scope::VFS:
      media_interface_->GetFolderItems(
              curr_browsed_player_id_, CurrentFolder(),
              base::Bind(&Device::GetVFSListResponse, weak_ptr_factory_.GetWeakPtr(), label, pkt));
      break;
    case Scope::NOW_PLAYING:
      media_interface_->GetNowPlayingList(base::BindOnce(
              &Device::GetNowPlayingListResponse, weak_ptr_factory_.GetWeakPtr(), label, pkt));
      break;
    default:
      auto response = GetFolderItemsResponseBuilder::MakePlayerListBuilder(
              Status::INVALID_PARAMETER, 0, browse_mtu_);
      send_message(label, true, std::move(response));
      break;
  }
}

void Device::HandleGetTotalNumberOfItems(uint8_t label,
                                         const std::shared_ptr<GetTotalNumberOfItemsRequest>& pkt) {
  if (!pkt->IsValid()) {
    auto response =
            GetTotalNumberOfItemsResponseBuilder::MakeBuilder(Status::INVALID_PARAMETER, 0x0000, 0);
    send_message(label, true, std::move(response));
    return;
  }

  log::verbose("scope={}", pkt->GetScope());

  switch (pkt->GetScope()) {
    case Scope::MEDIA_PLAYER_LIST: {
      media_interface_->GetMediaPlayerList(
              base::BindOnce(&Device::GetTotalNumberOfItemsMediaPlayersResponse,
                             weak_ptr_factory_.GetWeakPtr(), label));
      break;
    }
    case Scope::VFS:
      media_interface_->GetFolderItems(curr_browsed_player_id_, CurrentFolder(),
                                       base::Bind(&Device::GetTotalNumberOfItemsVFSResponse,
                                                  weak_ptr_factory_.GetWeakPtr(), label));
      break;
    case Scope::NOW_PLAYING: {
      auto builder = GetTotalNumberOfItemsResponseBuilder::MakeBuilder(Status::NO_ERROR, 0x0000,
                                                                       now_playing_ids_.size());
      send_message(label, true, std::move(builder));
      break;
    }
    default:
      log::error("{}: scope={}", address_, pkt->GetScope());
      break;
  }
}

void Device::GetTotalNumberOfItemsMediaPlayersResponse(uint8_t label, uint16_t /*curr_player*/,
                                                       const std::vector<MediaPlayerInfo>& list) {
  log::verbose("num_items={}", list.size());

  auto builder =
          GetTotalNumberOfItemsResponseBuilder::MakeBuilder(Status::NO_ERROR, 0x0000, list.size());
  send_message(label, true, std::move(builder));
}

void Device::GetTotalNumberOfItemsVFSResponse(uint8_t label, const std::vector<ListItem>& list) {
  log::verbose("num_items={}", list.size());

  if (curr_browsed_player_id_ == -1) {
    auto response = GetTotalNumberOfItemsResponseBuilder::MakeBuilder(Status::NO_AVAILABLE_PLAYERS,
                                                                      0x0000, 0);
    send_message(label, true, std::move(response));
    return;
  }

  auto builder =
          GetTotalNumberOfItemsResponseBuilder::MakeBuilder(Status::NO_ERROR, 0x0000, list.size());
  send_message(label, true, std::move(builder));
}

void Device::HandleChangePath(uint8_t label, const std::shared_ptr<ChangePathRequest>& pkt) {
  if (!pkt->IsValid()) {
    auto response = ChangePathResponseBuilder::MakeBuilder(Status::INVALID_PARAMETER, 0);
    send_message(label, true, std::move(response));
    return;
  }

  log::verbose("direction={} uid=0x{:x}", pkt->GetDirection(), pkt->GetUid());

  if (pkt->GetDirection() == Direction::DOWN) {
    std::string media_id = vfs_ids_.get_media_id(pkt->GetUid());
    if (media_id.empty()) {
      log::error("{}: No item found for UID={}", address_, pkt->GetUid());
      auto builder = ChangePathResponseBuilder::MakeBuilder(Status::DOES_NOT_EXIST, 0);
      send_message(label, true, std::move(builder));
      return;
    } else if (com_android_bluetooth_flags_fix_play_item_non_playable_folder() &&
               non_playable_vfs_uids_.find(pkt->GetUid()) == non_playable_vfs_uids_.end()) {
      log::error("invalid folder");
      auto builder = ChangePathResponseBuilder::MakeBuilder(Status::NOT_A_DIRECTORY, 0);
      send_message(label, true, std::move(builder));
      return;
    }
    current_path_.push(vfs_ids_.get_media_id(pkt->GetUid()));
    log::verbose("Pushing Path to stack: \"{}\"", CurrentFolder());
  } else {
    // Don't pop the root id off the stack
    if (current_path_.size() > 1) {
      current_path_.pop();
    } else {
      log::error("{}: Trying to change directory up past root.", address_);
      auto builder = ChangePathResponseBuilder::MakeBuilder(Status::DOES_NOT_EXIST, 0);
      send_message(label, true, std::move(builder));
      return;
    }

    log::verbose("Popping Path from stack: new path=\"{}\"", CurrentFolder());
  }

  media_interface_->GetFolderItems(
          curr_browsed_player_id_, CurrentFolder(),
          base::Bind(&Device::ChangePathResponse, weak_ptr_factory_.GetWeakPtr(), label, pkt));
}

void Device::ChangePathResponse(uint8_t label, const std::shared_ptr<ChangePathRequest>& /*pkt*/,
                                const std::vector<ListItem>& list) {
  for (const auto& item : list) {
    if (item.type == ListItem::FOLDER) {
      uint64_t item_uid = vfs_ids_.insert(item.folder.media_id);
      if (com_android_bluetooth_flags_fix_play_item_non_playable_folder() &&
          !item.folder.is_playable) {
        non_playable_vfs_uids_.insert(item_uid);
      }
    } else if (item.type == ListItem::SONG) {
      vfs_ids_.insert(item.song.media_id);
    }
  }

  auto builder = ChangePathResponseBuilder::MakeBuilder(Status::NO_ERROR, list.size());
  send_message(label, true, std::move(builder));
}

void Device::HandleGetItemAttributes(uint8_t label,
                                     const std::shared_ptr<GetItemAttributesRequest>& pkt) {
  if (!pkt->IsValid()) {
    auto builder =
            GetItemAttributesResponseBuilder::MakeBuilder(Status::INVALID_PARAMETER, browse_mtu_);
    send_message(label, true, std::move(builder));
    return;
  }

  log::verbose("scope={} uid=0x{:x} uid counter=0x{:x}", pkt->GetScope(), pkt->GetUid(),
               pkt->GetUidCounter());
  if (pkt->GetUidCounter() != 0x0000) {  // For database unaware player, use 0
    auto builder = GetItemAttributesResponseBuilder::MakeBuilder(Status::UIDS_CHANGED, browse_mtu_);
    send_message(label, true, std::move(builder));
    return;
  }

  switch (pkt->GetScope()) {
    case Scope::NOW_PLAYING: {
      auto media_id = now_playing_ids_.get_media_id(pkt->GetUid());
      media_interface_->GetSongInfo(media_id,
                                    base::Bind(&Device::GetItemAttributesNowPlayingResponse,
                                               weak_ptr_factory_.GetWeakPtr(), label, pkt));
    } break;
    case Scope::VFS:
      // TODO (apanicke): Check the vfs_ids_ here. If the item doesn't exist
      // then we can auto send the error without calling up. We do this check
      // later right now though in order to prevent race conditions with updates
      // on the media layer.
      media_interface_->GetFolderItems(curr_browsed_player_id_, CurrentFolder(),
                                       base::Bind(&Device::GetItemAttributesVFSResponse,
                                                  weak_ptr_factory_.GetWeakPtr(), label, pkt));
      break;
    default:
      log::error("{}: UNKNOWN SCOPE FOR HANDLE GET ITEM ATTRIBUTES", address_);
      break;
  }
}

void Device::GetItemAttributesNowPlayingResponse(
        uint8_t label, const std::shared_ptr<GetItemAttributesRequest>& pkt,
        const SongInfo& original_info) {
  log::verbose("uid=0x{:x}", pkt->GetUid());
  auto builder = GetItemAttributesResponseBuilder::MakeBuilder(Status::NO_ERROR, browse_mtu_);

  SongInfo info = original_info;  // Manual copy because of filter_cover_art
  // Filter out DEFAULT_COVER_ART handle if this device has no client
  if (!HasBipClient()) {
    filter_cover_art(info);
  }

  auto attributes_requested = pkt->GetAttributesRequested();
  bool all_attributes_flag = com_android_bluetooth_flags_get_all_element_attributes_empty();

  if (attributes_requested.size() != 0) {
    for (const auto& attribute : attributes_requested) {
      if (info.attributes.find(attribute) != info.attributes.end()) {
        builder->AddAttributeEntry(*info.attributes.find(attribute));
      } else if (all_attributes_flag) {
        builder->AddAttributeEntry(attribute, std::string());
      }
    }
  } else {
    // If zero attributes were requested, that means all attributes were
    // requested
    if (!all_attributes_flag) {
      for (const auto& attribute : info.attributes) {
        builder->AddAttributeEntry(attribute);
      }
    } else {
      std::vector<Attribute> all_attributes = {Attribute::TITLE,
                                               Attribute::ARTIST_NAME,
                                               Attribute::ALBUM_NAME,
                                               Attribute::TRACK_NUMBER,
                                               Attribute::TOTAL_NUMBER_OF_TRACKS,
                                               Attribute::GENRE,
                                               Attribute::PLAYING_TIME,
                                               Attribute::DEFAULT_COVER_ART};
      for (const auto& attribute : all_attributes) {
        if (info.attributes.find(attribute) != info.attributes.end()) {
          builder->AddAttributeEntry(*info.attributes.find(attribute));
        } else {
          // As all attributes were requested, we send a response even for attributes that we don't
          // have a value for.
          builder->AddAttributeEntry(attribute, std::string());
        }
      }
    }
  }

  send_message(label, true, std::move(builder));
}

void Device::GetItemAttributesVFSResponse(uint8_t label,
                                          const std::shared_ptr<GetItemAttributesRequest>& pkt,
                                          const std::vector<ListItem>& item_list) {
  log::verbose("uid=0x{:x}", pkt->GetUid());

  auto media_id = vfs_ids_.get_media_id(pkt->GetUid());
  if (media_id == "") {
    auto builder =
            GetItemAttributesResponseBuilder::MakeBuilder(Status::DOES_NOT_EXIST, browse_mtu_);
    send_message(label, true, std::move(builder));
    return;
  }

  auto builder = GetItemAttributesResponseBuilder::MakeBuilder(Status::NO_ERROR, browse_mtu_);

  ListItem item_requested;
  item_requested.type = ListItem::SONG;

  for (const auto& temp : item_list) {
    if ((temp.type == ListItem::FOLDER && temp.folder.media_id == media_id) ||
        (temp.type == ListItem::SONG && temp.song.media_id == media_id)) {
      item_requested = temp;
    }
  }

  // Filter out DEFAULT_COVER_ART handle if this device has no client
  if (item_requested.type == ListItem::SONG && !HasBipClient()) {
    filter_cover_art(item_requested.song);
  }

  // TODO (apanicke): Add a helper function or allow adding a map
  // of attributes to GetItemAttributesResponseBuilder
  auto attributes_requested = pkt->GetAttributesRequested();
  if (item_requested.type == ListItem::FOLDER) {
    if (attributes_requested.size() == 0) {
      builder->AddAttributeEntry(Attribute::TITLE, item_requested.folder.name);
    } else {
      for (auto& attr : attributes_requested) {
        if (attr == Attribute::TITLE) {
          builder->AddAttributeEntry(Attribute::TITLE, item_requested.folder.name);
        }
      }
    }
  } else {
    if (attributes_requested.size() != 0) {
      for (const auto& attribute : attributes_requested) {
        if (item_requested.song.attributes.find(attribute) !=
            item_requested.song.attributes.end()) {
          builder->AddAttributeEntry(*item_requested.song.attributes.find(attribute));
        }
      }
    } else {
      // If zero attributes were requested, that means all attributes were
      // requested
      for (const auto& attribute : item_requested.song.attributes) {
        builder->AddAttributeEntry(attribute);
      }
    }
  }

  send_message(label, true, std::move(builder));
}

void Device::GetMediaPlayerListResponse(uint8_t label,
                                        const std::shared_ptr<GetFolderItemsRequest>& pkt,
                                        uint16_t curr_player,
                                        const std::vector<MediaPlayerInfo>& original_players) {
  log::info("");

  if (original_players.size() == 0) {
    auto no_items_rsp = GetFolderItemsResponseBuilder::MakePlayerListBuilder(
            Status::NO_AVAILABLE_PLAYERS, 0x0000, browse_mtu_);
    send_message(label, true, std::move(no_items_rsp));
    return;
  } else if (pkt->GetStartItem() >= original_players.size()) {
    auto no_items_rsp = GetFolderItemsResponseBuilder::MakePlayerListBuilder(
            Status::RANGE_OUT_OF_BOUNDS, 0x0000, browse_mtu_);
    send_message(label, true, std::move(no_items_rsp));
    return;
  }

  if (RcFeature::RC_FEAT_UNDEFINED != peer_feature_ &&
      RcFeature::RC_FEAT_NONE == (peer_feature_ & RcFeature::RC_FEAT_BROWSE)) {
    log::warn("Browsing is not supported, respond with No Available Players.");
    auto no_items_rsp = GetFolderItemsResponseBuilder::MakePlayerListBuilder(
            Status::NO_AVAILABLE_PLAYERS, 0x0000, browse_mtu_);
    send_message(label, true, std::move(no_items_rsp));
    return;
  }

  auto builder = GetFolderItemsResponseBuilder::MakePlayerListBuilder(Status::NO_ERROR, 0x0000,
                                                                      browse_mtu_);

  std::vector<MediaPlayerInfo> players = original_players;  // Manual copy for re-ordering
  // Move the current player to the first slot due to some carkits always
  // connecting to the first listed player rather than using the ID
  // returned by Addressed Player Changed
  auto it = std::find_if(players.begin(), players.end(),
                         [curr_player](const auto& player) { return player.id == curr_player; });

  if (it != players.end()) {
    log::verbose("Adding player to first spot: {}", it->name);
    std::rotate(players.begin(), it, it + 1);
  }

  for (size_t i = pkt->GetStartItem(); i <= pkt->GetEndItem() && i < players.size(); i++) {
    MediaPlayerItem item(players[i].id, players[i].name, players[i].browsing_supported,
                         static_cast<uint8_t>(last_media_player_status_));
    builder->AddMediaPlayer(item);
  }

  send_message(label, true, std::move(builder));
}

static std::set<AttributeEntry> filter_attributes_requested(const SongInfo& song,
                                                            const std::vector<Attribute>& attrs) {
  std::set<AttributeEntry> result;
  for (const auto& attr : attrs) {
    if (song.attributes.find(attr) != song.attributes.end()) {
      result.insert(*song.attributes.find(attr));
    }
  }

  return result;
}

void Device::GetVFSListResponse(uint8_t label, const std::shared_ptr<GetFolderItemsRequest>& pkt,
                                const std::vector<ListItem>& items) {
  log::verbose("start_item={} end_item={}", pkt->GetStartItem(), pkt->GetEndItem());

  // The builder will automatically correct the status if there are zero items
  auto builder =
          GetFolderItemsResponseBuilder::MakeVFSBuilder(Status::NO_ERROR, 0x0000, browse_mtu_);

  // TODO (apanicke): Add test that checks if vfs_ids_ is the correct size after
  // an operation.
  for (const auto& item : items) {
    if (item.type == ListItem::FOLDER) {
      uint64_t item_uid = vfs_ids_.insert(item.folder.media_id);
      if (com_android_bluetooth_flags_fix_play_item_non_playable_folder() &&
          !item.folder.is_playable) {
        non_playable_vfs_uids_.insert(item_uid);
      }
    } else if (item.type == ListItem::SONG) {
      vfs_ids_.insert(item.song.media_id);
    }
  }

  // Add the elements retrieved in the last get folder items request and map
  // them to UIDs The maps will be cleared every time a directory change
  // happens. These items do not need to correspond with the now playing list as
  // the UID's only need to be unique in the context of the current scope and
  // the current folder
  for (auto i = pkt->GetStartItem(); i <= pkt->GetEndItem() && i < items.size(); i++) {
    if (items[i].type == ListItem::FOLDER) {
      auto folder = items[i].folder;
      FolderItem folder_item(vfs_ids_.get_uid(folder.media_id), folder.folderType,
                             folder.is_playable, folder.name);
      if (!builder->AddFolder(folder_item)) {
        break;
      }
    } else if (items[i].type == ListItem::SONG) {
      auto song = items[i].song;

      // Filter out DEFAULT_COVER_ART handle if this device has no client
      if (!HasBipClient()) {
        filter_cover_art(song);
      }

      auto title = song.attributes.find(Attribute::TITLE) != song.attributes.end()
                           ? song.attributes.find(Attribute::TITLE)->value()
                           : std::string();
      MediaElementItem song_item(vfs_ids_.get_uid(song.media_id), title,
                                 std::set<AttributeEntry>());

      if (pkt->GetNumAttributes() == 0x00) {  // All attributes requested
        song_item.attributes_ = std::move(song.attributes);
      } else {
        song_item.attributes_ = filter_attributes_requested(song, pkt->GetAttributesRequested());
      }

      // If we fail to add a song, don't accidentally add one later that might
      // fit.
      if (!builder->AddSong(song_item)) {
        break;
      }
    }
  }

  send_message(label, true, std::move(builder));
}

void Device::GetNowPlayingListResponse(uint8_t label,
                                       const std::shared_ptr<GetFolderItemsRequest>& pkt,
                                       const std::string& /* unused curr_song_id */,
                                       const std::vector<SongInfo>& original_song_list) {
  log::verbose("");
  auto builder = GetFolderItemsResponseBuilder::MakeNowPlayingBuilder(Status::NO_ERROR, 0x0000,
                                                                      browse_mtu_);

  std::vector<SongInfo> song_list = original_song_list;  // Manual copy because of filter_cover_art
  now_playing_ids_.clear();
  for (const SongInfo& song : song_list) {
    now_playing_ids_.insert(song.media_id);
  }

  for (size_t i = pkt->GetStartItem(); i <= pkt->GetEndItem() && i < song_list.size(); i++) {
    auto song = song_list[i];

    // Filter out DEFAULT_COVER_ART handle if this device has no client
    if (!HasBipClient()) {
      filter_cover_art(song);
    }

    auto title = song.attributes.find(Attribute::TITLE) != song.attributes.end()
                         ? song.attributes.find(Attribute::TITLE)->value()
                         : std::string();

    MediaElementItem item(i + 1, title, std::set<AttributeEntry>());
    if (pkt->GetNumAttributes() == 0x00) {
      item.attributes_ = std::move(song.attributes);
    } else {
      item.attributes_ = filter_attributes_requested(song, pkt->GetAttributesRequested());
    }

    // If we fail to add a song, don't accidentally add one later that might
    // fit.
    if (!builder->AddSong(item)) {
      break;
    }
  }

  send_message(label, true, std::move(builder));
}

void Device::HandleSetBrowsedPlayer(uint8_t label,
                                    const std::shared_ptr<SetBrowsedPlayerRequest>& pkt) {
  if (!pkt->IsValid()) {
    auto response = SetBrowsedPlayerResponseBuilder::MakeBuilder(Status::INVALID_PARAMETER, 0x0000,
                                                                 0, 0, "");
    send_message(label, true, std::move(response));
    return;
  }

  uint16_t player_id = pkt->GetPlayerId();
  log::verbose("player_id={}", player_id);

  media_interface_->SetBrowsedPlayer(player_id, CurrentFolder(),
                                     base::BindOnce(&Device::SetBrowsedPlayerResponse,
                                                    weak_ptr_factory_.GetWeakPtr(), label, pkt));
}

void Device::SetBrowsedPlayerResponse(uint8_t label,
                                      const std::shared_ptr<SetBrowsedPlayerRequest>& pkt,
                                      bool success, const std::string& current_path,
                                      uint32_t num_items) {
  log::verbose("success={} current_path=\"{}\" num_items={}", success, current_path, num_items);

  if (!success) {
    auto response = SetBrowsedPlayerResponseBuilder::MakeBuilder(Status::INVALID_PLAYER_ID, 0x0000,
                                                                 num_items, 0, "");
    send_message(label, true, std::move(response));
    return;
  }

  if (pkt->GetPlayerId() == 0 && num_items == 0) {
    // Response fail if no browsable player in Bluetooth Player
    auto response = SetBrowsedPlayerResponseBuilder::MakeBuilder(Status::PLAYER_NOT_BROWSABLE,
                                                                 0x0000, num_items, 0, "");
    send_message(label, true, std::move(response));
    return;
  }

  curr_browsed_player_id_ = pkt->GetPlayerId();

  // Clear the path and push the new root or current path.
  current_path_ = std::stack<std::string>();
  current_path_.push(current_path);

  uint8_t folder_depth = std::max<uint8_t>(current_path_.size() - 1, 0);

  auto response = SetBrowsedPlayerResponseBuilder::MakeBuilder(Status::NO_ERROR, 0x0000, num_items,
                                                               folder_depth, current_path);
  send_message(label, true, std::move(response));
}

void Device::SendMediaUpdate(bool metadata, bool play_status, bool queue) {
  bool is_silence = IsInSilenceMode();

  log::assert_that(media_interface_ != nullptr, "assert failed: media_interface_ != nullptr");
  log::verbose("Metadata={} : play_status= {} : queue={} : is_silence={}", metadata, play_status,
               queue, is_silence);

  if (queue) {
    HandleNowPlayingUpdate();
  }

  if (play_status) {
    HandlePlayStatusUpdate();
    if (!is_silence) {
      HandlePlayPosUpdate();
    }
  }

  if (metadata) {
    HandleTrackUpdate();
  }
}

void Device::SendFolderUpdate(bool available_players, bool addressed_player, bool /*uids*/) {
  log::assert_that(media_interface_ != nullptr, "assert failed: media_interface_ != nullptr");
  log::verbose("");

  if (available_players) {
    HandleAvailablePlayerUpdate();
  }

  if (addressed_player) {
    HandleAddressedPlayerUpdate();
  }
}

void Device::HandleTrackUpdate() {
  log::verbose("");
  if (!track_changed_.first) {
    log::warn("Device is not registered for track changed updates");
    pending_track_changed_ = true;
    return;
  }

  pending_track_changed_ = false;
  media_interface_->GetNowPlayingList(base::Bind(&Device::TrackChangedNotificationResponse,
                                                 weak_ptr_factory_.GetWeakPtr(),
                                                 track_changed_.second, false));
}

void Device::HandlePlayStatusUpdate() {
  log::verbose("");
  if (!play_status_changed_.first) {
    log::warn("Device is not registered for play status updates");
    return;
  }

  media_interface_->GetPlayStatus(base::Bind(&Device::PlaybackStatusNotificationResponse,
                                             weak_ptr_factory_.GetWeakPtr(),
                                             play_status_changed_.second, false));
}

void Device::HandleNowPlayingUpdate() {
  log::verbose("");

  if (!now_playing_changed_.first) {
    log::warn("Device is not registered for now playing updates");
    return;
  }

  media_interface_->GetNowPlayingList(base::Bind(&Device::HandleNowPlayingNotificationResponse,
                                                 weak_ptr_factory_.GetWeakPtr(),
                                                 now_playing_changed_.second, false));
}

void Device::HandlePlayerSettingChanged(std::vector<PlayerAttribute> attributes,
                                        std::vector<uint8_t> values) {
  log::verbose("");
  if (!player_setting_changed_.first) {
    log::warn("Device is not registered for player settings updates");
    return;
  }

  for (size_t i = 0; i < attributes.size(); i++) {
    log::verbose("attribute: {}", attributes[i]);
    if (attributes[i] == PlayerAttribute::SHUFFLE) {
      log::verbose("value: {}", (PlayerShuffleValue)values[i]);
    } else if (attributes[i] == PlayerAttribute::REPEAT) {
      log::verbose("value: {}", (PlayerRepeatValue)values[i]);
    } else {
      log::verbose("value: {}", values[i]);
    }
  }

  auto response = RegisterNotificationResponseBuilder::MakePlayerSettingChangedBuilder(
          false, attributes, values);
  send_message(player_setting_changed_.second, false, std::move(response));
}

void Device::PlayerSettingChangedNotificationResponse(uint8_t label, bool interim,
                                                      std::vector<PlayerAttribute> attributes,
                                                      std::vector<uint8_t> values) {
  log::verbose("interim: {}", interim);
  for (size_t i = 0; i < attributes.size(); i++) {
    log::verbose("attribute: {}", attributes[i]);
    if (attributes[i] == PlayerAttribute::SHUFFLE) {
      log::verbose("value: {}", (PlayerShuffleValue)values[i]);
    } else if (attributes[i] == PlayerAttribute::REPEAT) {
      log::verbose("value: {}", (PlayerRepeatValue)values[i]);
    } else {
      log::verbose("value: {}", values[i]);
    }
  }

  if (interim) {
    player_setting_changed_ = Notification(true, label);
  } else if (!player_setting_changed_.first) {
    log::warn("Device is not registered for now playing updates");
    return;
  }

  auto response = RegisterNotificationResponseBuilder::MakePlayerSettingChangedBuilder(
          interim, attributes, values);
  send_message(player_setting_changed_.second, false, std::move(response));

  if (!interim) {
    active_labels_.erase(label);
    player_setting_changed_ = Notification(false, 0);
  }
}

void Device::HandleNowPlayingNotificationResponse(uint8_t label, bool interim,
                                                  const std::string& /*curr_song_id*/,
                                                  const std::vector<SongInfo>& song_list) {
  if (interim) {
    now_playing_changed_ = Notification(true, label);
  } else if (!now_playing_changed_.first) {
    log::warn("Device is not registered for now playing updates");
    return;
  }

  now_playing_ids_.clear();
  for (const SongInfo& song : song_list) {
    now_playing_ids_.insert(song.media_id);
  }

  auto response = RegisterNotificationResponseBuilder::MakeNowPlayingBuilder(interim);
  send_message(now_playing_changed_.second, false, std::move(response));

  if (!interim) {
    active_labels_.erase(label);
    now_playing_changed_ = Notification(false, 0);
  }
}

void Device::HandlePlayPosUpdate() {
  log::verbose("");
  if (!play_pos_changed_.first) {
    log::warn("Device is not registered for play position updates");
    return;
  }

  media_interface_->GetPlayStatus(base::Bind(&Device::PlaybackPosNotificationResponse,
                                             weak_ptr_factory_.GetWeakPtr(),
                                             play_pos_changed_.second, false));
}

void Device::HandleAvailablePlayerUpdate() {
  log::verbose("");

  if (!avail_players_changed_.first) {
    log::warn("Device is not registered for available player updates");
    return;
  }

  auto response = RegisterNotificationResponseBuilder::MakeAvailablePlayersBuilder(false);
  send_message_cb_.Run(avail_players_changed_.second, false, std::move(response));

  if (!avail_players_changed_.first) {
    active_labels_.erase(avail_players_changed_.second);
    avail_players_changed_ = Notification(false, 0);
  }
}

void Device::HandleAddressedPlayerUpdate() {
  log::verbose("");
  if (!addr_player_changed_.first) {
    log::warn("{}: Device is not registered for addressed player updates", address_);
    return;
  }
  media_interface_->GetAddressedPlayer(base::Bind(&Device::AddressedPlayerNotificationResponse,
                                                  weak_ptr_factory_.GetWeakPtr(),
                                                  addr_player_changed_.second, false));
}

void Device::DeviceDisconnected() {
  log::info("{} : Device was disconnected", address_);
  play_pos_update_cb_.Cancel();

  set_vol_cmd_in_progress_ = false;
  pending_volume_.reset();

  // TODO (apanicke): Once the interfaces are set in the Device construction,
  // remove these conditionals.
  if (volume_interface_ != nullptr) {
    volume_interface_->DeviceDisconnected(GetAddress());
  }
  // The volume at connection is set by the remote device when indicating
  // that it supports absolute volume, in case it's not, we need
  // to reset the local volume var to be sure we send the correct value
  // to the remote device on the next connection.
  volume_ = VOL_NOT_SUPPORTED;

  pending_track_changed_ = false;
}

static std::string volumeToStr(int8_t volume) {
  if (volume == VOL_NOT_SUPPORTED) {
    return "Absolute Volume not supported";
  }
  if (volume == VOL_REGISTRATION_FAILED) {
    return "Volume changed notification was rejected";
  }
  return std::to_string(volume);
}

std::ostream& operator<<(std::ostream& out, const Device& d) {
  // TODO: whether this should be turned into LOGGABLE STRING?
  out << "  " << d.address_.ToRedactedStringForLogging();
  if (d.IsActive()) {
    out << " <Active>";
  }
  out << std::endl;
  out << "    Current Volume: " << volumeToStr(d.volume_) << std::endl;
  out << "    Current Browsed Player ID: " << d.curr_browsed_player_id_ << std::endl;
  out << "    Registered Notifications:\n";
  if (d.track_changed_.first) {
    out << "        Track Changed\n";
  }
  if (d.play_status_changed_.first) {
    out << "        Play Status\n";
  }
  if (d.play_pos_changed_.first) {
    out << "        Play Position\n";
  }
  if (d.player_setting_changed_.first) {
    out << "        Player Setting Changed\n";
  }
  if (d.now_playing_changed_.first) {
    out << "        Now Playing\n";
  }
  if (d.addr_player_changed_.first) {
    out << "        Addressed Player\n";
  }
  if (d.avail_players_changed_.first) {
    out << "        Available Players\n";
  }
  if (d.uids_changed_.first) {
    out << "        UIDs Changed\n";
  }
  out << "    Last Play State: " << static_cast<int>(d.last_play_status_.state) << std::endl;
  out << "    Last Song Sent ID: \"" << d.last_song_info_.media_id << "\"\n";
  out << "    Current Folder: \"" << d.CurrentFolder() << "\"\n";
  out << "    MTU Sizes: CTRL=" << d.ctrl_mtu_ << " BROWSE=" << d.browse_mtu_ << std::endl;
  // TODO (apanicke): Add supported features as well as media keys
  return out;
}

}  // namespace avrcp
}  // namespace bluetooth
