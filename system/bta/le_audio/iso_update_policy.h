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

#pragma once

#include "device_groups.h"

namespace bluetooth::le_audio {

class IsoUpdatePolicy {
public:
  /**
   * Check if CIG/CIS teardown is required to apply the new configuration.
   * If true, the entire CIG and its CISes will be removed and recreated.
   */
  static bool IsTeardownCisRequired(const LeAudioDeviceGroup& group);

  /**
   * Check if stream suspension (pausing audio without tearing down CIG)
   * is required to apply the new configuration.
   * Suspension is required when the audio path needs to be reinitialized,
   * e.g., due to sampling rate or streaming direction changes.
   */
  static bool IsSuspensionRequired(const LeAudioDeviceGroup& group);

  /**
   * Check if the target update packet sequence number has been reached.
   */
  static bool IsTargetUpdatePacketSequenceNumberReached(const LeAudioDeviceGroup& group);

  /**
   * Calculate suggested update offset in 1.25ms units based on HAL latency rules
   * and configuration change conditions.
   */
  static uint16_t GetUpdateOffsetFromHalLatencySetting(const LeAudioDeviceGroup& group);
  /**
   * Check if ABR SDU size update is allowed based on pacing policy.
   * Down-scaling is allowed immediately, while up-scaling is delayed
   * until the target update packet sequence number has passed.
   */
  static bool IsAbrSduUpdateAllowed(const LeAudioDeviceGroup& group);
};

}  // namespace bluetooth::le_audio
