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

#pragma once

#include <bluetooth/sysprop_utils.h>

#ifdef __ANDROID__
#include <android/api-level.h>
#endif

namespace bluetooth::os::sdk_level {

// Returns the device API level, or -1 if unknown.
// TODO: Extract all the system properties (used in native code) at init time, and store them in
// static variables to be used later throughout the stack.
inline int GetDeviceApiLevel() {
#ifdef __ANDROID__
  return android_get_device_api_level();
#else
  return GetSystemPropertyUint32("ro.build.version.sdk", -1);
#endif
}

/**
 * @brief Utilities to check the Android SDK level on the device.
 *
 * This is a native Bluetooth equivalent of the standard Android SDK level checker:
 * frameworks/libs/modules-utils/java/com/android/modules/utils/build/SdkLevel.java
 */
inline bool IsAtLeastU() { return GetDeviceApiLevel() >= 34; }

inline bool IsAtLeastV() { return GetDeviceApiLevel() >= 35; }

inline bool IsAtLeastB() { return GetDeviceApiLevel() >= 36; }

inline bool IsAtLeastC() { return GetDeviceApiLevel() >= 37; }

// Note: DO NOT add any API level check until the SDK is released, and use platform flags instead.

}  // namespace bluetooth::os::sdk_level
