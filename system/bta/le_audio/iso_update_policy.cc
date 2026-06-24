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

#include "audio_context_type_manager.h"
#include "stack/include/btm_iso_api.h"

namespace bluetooth::le_audio {

bool IsoUpdatePolicy::IsTeardownCisRequired(const LeAudioDeviceGroup& group) {
  if (!group.IsIsoParameterUpdateSupported()) {
    return true;
  }

  bool is_transition_to_idle = group.IsInTransitionTo(types::AseState::BTA_LE_AUDIO_ASE_STATE_IDLE);
  bool is_pending_config = group.IsPendingConfiguration();

  log::info("group_id={}, is_transition_to_idle={}, is_pending_config={}", group.group_id_,
            is_transition_to_idle, is_pending_config);

  if (is_transition_to_idle) {
    return true;
  }

  return !is_pending_config;
}

bool IsoUpdatePolicy::IsSuspensionRequired(const LeAudioDeviceGroup& group) {
  if (!group.IsIsoParameterUpdateSupported()) {
    return true;
  }

  auto audio_context_type_manager = AudioContextTypeManager::Get();
  log::assert_that(audio_context_type_manager != nullptr,
                   "audio_context_type_manager must not be null");

  auto [config_context, remote_contexts] =
          audio_context_type_manager->GetAudioContextsForTheGroup(&group);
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

  auto target_config = group.GetConfiguration(config_context);
  auto current_config = group.GetActiveConfiguration();

  if (!target_config || !current_config) {
    log::info("missing config. target: {}, current: {}", target_config ? "yes" : "no",
              current_config ? "yes" : "no");
    return target_config != current_config;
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

}  // namespace bluetooth::le_audio
