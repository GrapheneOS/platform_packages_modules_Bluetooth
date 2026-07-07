/*
 * Copyright 2026 The Android Open Source Project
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

#include "iso_update_policy.h"

#include <bluetooth/log.h>

#include <algorithm>

#include "audio_context_type_manager.h"
#include "stack/include/btm_iso_api.h"

namespace bluetooth::le_audio {

namespace {
uint32_t GetAseConfigChangeFlags(const std::vector<types::AseConfiguration>& current_confs,
                                 const std::vector<types::AseConfiguration>& other_confs) {
  uint32_t flags = 0;
  if (current_confs.size() != other_confs.size()) {
    flags |= types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
            kWithConfigParametersChange;
  } else {
    for (size_t i = 0; i < current_confs.size(); ++i) {
      if (current_confs[i].codec.id != other_confs[i].codec.id) {
        return types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::kWithCodecTypeChange;
      }

      // TODO(b/524102896): Check other codec parameters like SDU interval and max SDU size.
      if (current_confs[i].codec.GetSamplingFrequencyHz() !=
          other_confs[i].codec.GetSamplingFrequencyHz()) {
        flags |= types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
                kWithConfigParametersChange;
      }
      if (current_confs[i].qos.max_transport_latency != other_confs[i].qos.max_transport_latency) {
        flags |= types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
                kWithTransportLatencyChange;
      }
    }
  }
  return flags;
}

uint32_t GetConfigChangeConditionFlags(const LeAudioDeviceGroup& group) {
  uint32_t flags = 0;

  const auto& current = group.GetActiveConfiguration();
  const auto& last = group.GetLastActiveConfiguration();

  if (!current || !last) {
    return flags;
  }

  if (current->getDirections() != last->getDirections()) {
    flags |= types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
            kWithCisDirectionsChange;
  }

  /* Compare sink ASEs */
  flags |= GetAseConfigChangeFlags(current->confs.sink, last->confs.sink);

  /* Compare source ASEs */
  flags |= GetAseConfigChangeFlags(current->confs.source, last->confs.source);

  return flags;
}

bool IsIsoUpdateSupportedContextSwitch(
        const LeAudioDeviceGroup& group, types::LeAudioContextType target_context,
        const types::BidirectionalPair<types::AudioContexts>& remote_contexts) {
  auto current_context = group.GetConfigurationContextType();
  auto current_direction = group.GetConfiguredDirections();

  auto is_supported = [](types::LeAudioContextType ctx) {
    return ctx == types::LeAudioContextType::MEDIA || ctx == types::LeAudioContextType::GAME;
  };
  bool is_context_in_whitelist = is_supported(current_context) && is_supported(target_context);

  bool is_sink_only_path = !remote_contexts.source.any() && !current_direction.source;

  bool is_switch_supported = is_context_in_whitelist && is_sink_only_path;
  log::debug(
          "group_id={}, current={}, target={}, remote_source={}, current_source={}, supported={}",
          group.group_id_, common::ToString(current_context), common::ToString(target_context),
          remote_contexts.source.any(), current_direction.source, is_switch_supported);
  return is_switch_supported;
}
}  // namespace

bool IsoUpdatePolicy::IsTeardownCisRequired(const LeAudioDeviceGroup& group) {
  if (!group.IsIsoParameterUpdateSupported()) {
    return true;
  }

  if (group.IsInTransitionTo(types::AseState::BTA_LE_AUDIO_ASE_STATE_IDLE)) {
    log::info("group_id={}: transition to IDLE, requiring CIG teardown", group.group_id_);
    return true;
  }

  if (group.IsAbrPending()) {
    log::info("group_id={}: ABR pending, bypassing CIG teardown", group.group_id_);
    return false;
  }

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  log::assert_that(audio_context_type_manager != nullptr,
                   "audio_context_type_manager must not be null");

  auto [target_context, remote_contexts] =
          audio_context_type_manager->GetAudioContextsForTheGroup(&group);

  if (!remote_contexts.sink.any() && !remote_contexts.source.any()) {
    log::debug("group_id={}: New context type is not available on the remote side",
               group.group_id_);
    return true;
  }

  if (!IsIsoUpdateSupportedContextSwitch(group, target_context, remote_contexts)) {
    log::info("group_id={}: context switch not in IPU whitelist, requiring CIG teardown",
              group.group_id_);
    return true;
  }

  bool is_pending_config = group.IsPendingConfiguration();

  log::info("group_id={}, is_pending_config={}", group.group_id_, is_pending_config);

  return !is_pending_config;
}

bool IsoUpdatePolicy::IsSuspensionRequired(const LeAudioDeviceGroup& group) {
  if (!group.IsIsoParameterUpdateSupported()) {
    return true;
  }

  if (group.IsAbrPending()) {
    log::info("group_id={}: ABR pending, bypassing suspension", group.group_id_);
    return false;
  }

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  log::assert_that(audio_context_type_manager != nullptr,
                   "audio_context_type_manager must not be null");

  auto [target_context, remote_contexts] =
          audio_context_type_manager->GetAudioContextsForTheGroup(&group);

  if (!remote_contexts.sink.any() && !remote_contexts.source.any()) {
    log::debug("group_id={}: New context type is not available on the remote side",
               group.group_id_);
    return true;
  }

  if (!IsIsoUpdateSupportedContextSwitch(group, target_context, remote_contexts)) {
    log::info("group_id={}: context switch not in IPU whitelist, requiring suspension",
              group.group_id_);
    return true;
  }
  auto current_direction = group.GetConfiguredDirections();

  if ((remote_contexts.sink.any() != current_direction.sink) ||
      (remote_contexts.source.any() != current_direction.source)) {
    log::info(
            "direction change. remote sink: {}, current sink: {}, remote "
            "source: {}, current source: {}",
            remote_contexts.sink.any(), current_direction.sink, remote_contexts.source.any(),
            current_direction.source);
    return true;
  }

  auto target_config = group.GetConfiguration(target_context);
  auto current_config = group.GetActiveConfiguration();

  if (!target_config || !current_config) {
    log::info("missing config. target: {}, current: {}", target_config ? "yes" : "no",
              current_config ? "yes" : "no");
    return true;
  }

  // TODO(b/524102896): Check other codec parameters like SDU interval and max SDU size.
  if (target_config->getSamplingFrequencyHz().sink !=
              current_config->getSamplingFrequencyHz().sink ||
      target_config->getSamplingFrequencyHz().source !=
              current_config->getSamplingFrequencyHz().source) {
    log::info(
            "sampling frequency change. target sink: {}, current sink: {}, "
            "target source: {}, current source: {}",
            target_config->getSamplingFrequencyHz().sink,
            current_config->getSamplingFrequencyHz().sink,
            target_config->getSamplingFrequencyHz().source,
            current_config->getSamplingFrequencyHz().source);
    return true;
  }

  return false;
}

bool IsoUpdatePolicy::IsTargetUpdatePacketSequenceNumberReached(
        const LeAudioDeviceGroup& group) {
  if (group.GetTargetUpdatePacketSequenceNumber() ==
      kUpdatePacketSequenceNumberUninitialized) {
    return false;
  }

  if (group.stream_conf.stream_params.sink.stream_config.stream_map.empty()) {
    return false;
  }

  /* The stream handle from the front of the stream map remains stable for querying
   * sequence numbers during dynamic ISO parameter updates.
   */
  uint16_t handle =
          group.stream_conf.stream_params.sink.stream_config.stream_map.front().stream_handle;
  uint16_t next_seq = bluetooth::hci::IsoManager::GetInstance()->GetTxNextSeqNb(handle);

  /* Standard 16-bit unsigned sequence number wraparound distance checking.
   * Modulo 65536 arithmetic distance: if (next_seq - target) < 32768 (0x8000), next_seq
   * has reached or passed the target sequence number.
   */
  bool reached = ((uint16_t)(next_seq - group.GetTargetUpdatePacketSequenceNumber()) < 0x8000);

  if (reached) {
    log::info("Target sequence number {} reached (next_seq {}).",
              group.GetTargetUpdatePacketSequenceNumber(), next_seq);
  } else {
    log::debug("IPU transition - target sequence number not reached (next_seq {}, target {})",
               next_seq, group.GetTargetUpdatePacketSequenceNumber());
  }

  return reached;
}

uint16_t IsoUpdatePolicy::GetUpdateOffsetFromHalLatencySetting(const LeAudioDeviceGroup& group) {
  auto current_config = group.GetActiveConfiguration();
  if (!current_config) {
    return 0;
  }

  uint32_t flags = GetConfigChangeConditionFlags(group);
  if (!current_config->latency_setting.has_value()) {
    return 0;
  }

  uint32_t latency_ms = current_config->latency_setting->default_suggested_latency_ms;
  if (flags != 0) {
    for (auto const& rule : current_config->latency_setting->suggested_latency_rules) {
      if (rule.config_change_condition_flags != 0) {
        if ((rule.config_change_condition_flags &
             types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
                     kWithCisDirectionsChange) &&
            (flags & types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
                             kWithCisDirectionsChange)) {
          latency_ms = rule.suggested_latency_ms;
          break;
        }

        if ((rule.config_change_condition_flags &
             types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
                     kWithCodecTypeChange) &&
            (flags & types::LeAudioUpdateLatencySetting::ConfigChangeConditionFlags::
                             kWithCodecTypeChange)) {
          latency_ms = rule.suggested_latency_ms;
          break;
        }

        /* Priority 1 & 2 (CIS direction change and Codec type change) require longer latency
         * buffers and are evaluated individually by bitwise presence.
         * All other general compound rules enforce strict subset matching ((rule & flags) == rule)
         * to verify that all compound conditions required by the rule are fully satisfied.
         * If a compound rule is not satisfied, the loop continues checking subsequent rules,
         * falling back to default_suggested_latency_ms if no rules match.
         */
        if ((rule.config_change_condition_flags & flags) == rule.config_change_condition_flags) {
          latency_ms = rule.suggested_latency_ms;
          break;
        }
      }
    }
  }
  /* Convert suggested latency (ms) to 1.25ms (1250 us) units per Core Spec CR26.
   * Apply std::min clamping against 65535 to prevent 16-bit integer truncation overflow.
   */
  return static_cast<uint16_t>(std::min<uint32_t>((latency_ms * 1000) / 1250, 65535u));
}

bool IsoUpdatePolicy::IsAbrSduUpdateAllowed(const LeAudioDeviceGroup& group) {
  // ABR SDU updates are currently only supported for sink-only streams.
  auto current_direction = group.GetConfiguredDirections();
  bool is_sink_only = current_direction.sink && !current_direction.source;
  if (!is_sink_only) {
    return false;
  }

  if (group.IsAbrPending()) {
    return false;
  }

  if (group.GetTargetUpdatePacketSequenceNumber() == kUpdatePacketSequenceNumberUninitialized) {
    return false;
  }

  auto current_sdu = group.GetCurrentActiveSdu();
  auto last_sdu = group.GetLastActiveSdu();

  bool is_smaller = (current_sdu.sink <= last_sdu.sink) && (current_sdu.source <= last_sdu.source);
  if (is_smaller) {
    log::info(
            "ABR SDU update allowed: SDU size decreased or stayed same (sink: {} -> {}, source: "
            "{} -> {}).",
            last_sdu.sink, current_sdu.sink, last_sdu.source, current_sdu.source);
    return true;
  }

  bool target_reached = IsTargetUpdatePacketSequenceNumberReached(group);
  if (target_reached) {
    log::info("ABR SDU update allowed: target sequence number reached.");
    return true;
  }
  return false;
}
}  // namespace bluetooth::le_audio
