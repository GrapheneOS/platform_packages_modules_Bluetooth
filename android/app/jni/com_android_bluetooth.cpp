/*
 * Copyright (C) 2025 The Android Open Source Project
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

#define LOG_TAG "bluetooth-jni"

#include "com_android_bluetooth.h"

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <jni.h>
#include <nativehelper/JNIHelp.h>
#include <nativehelper/ScopedLocalRef.h>
#include <nativehelper/scoped_local_ref.h>

namespace android {

RawAddress addressFromJByteArray(JNIEnv* env, jbyteArray object) {
  jbyte* address_bytes = env->GetByteArrayElements(object, nullptr);
  log::assert_that(address_bytes != nullptr, "null byte address");
  RawAddress address =
          RawAddress::FromBigEndianOctets(reinterpret_cast<const uint8_t*>(address_bytes));
  env->ReleaseByteArrayElements(object, address_bytes, 0);
  return address;
}

ScopedLocalRef<jbyteArray> addressToJByteArray(const CallbackEnv& env, RawAddress address) {
  ScopedLocalRef<jbyteArray> object(env.get(), env->NewByteArray(RawAddress::kLength));
  log::assert_that(object.get() != nullptr, "null jbyte array allocation");
  // SetByteArrayRegion performs a copy of the original buffer and is safe
  // to use with a local reference to the address data.
  env->SetByteArrayRegion(object.get(), 0, RawAddress::kLength,
                          reinterpret_cast<jbyte*>(address.address.data()));
  return object;
}

ScopedLocalRef<jstring> addressToJString(const CallbackEnv& env, RawAddress address) {
  char address_cstr[32];
  snprintf(address_cstr, sizeof(address_cstr), "%02X:%02X:%02X:%02X:%02X:%02X", address.address[0],
           address.address[1], address.address[2], address.address[3], address.address[4],
           address.address[5]);
  // NewStringUTF performs a copy of the original buffer and is safe to use with
  // a local reference to the address string.
  ScopedLocalRef<jstring> object(env.get(), env->NewStringUTF(address_cstr));
  log::assert_that(object.get() != nullptr, "null jstring allocation");
  return object;
}

std::string stringFromJstring(JNIEnv* env, const jstring object) {
  const char* string_char = env->GetStringUTFChars(object, nullptr);
  log::assert_that(string_char != nullptr, "null string");
  std::string cpp_string = std::string(string_char);
  env->ReleaseStringUTFChars(object, string_char);
  return cpp_string;
}

std::vector<RawAddress> addressListFromJByteArray(JNIEnv* env, jbyteArray flattenedAddresses) {
  std::vector<RawAddress> addresses;

  if (flattenedAddresses == nullptr) {
    return addresses;
  }

  jsize array_length = env->GetArrayLength(flattenedAddresses);
  if (array_length == 0) {
    return addresses;
  }

  if (array_length % 6 != 0) {
    log::error("invalid array length {}", array_length);
    return addresses;
  }

  int address_count = array_length / 6;
  addresses.reserve(address_count);

  jbyte* buffer = env->GetByteArrayElements(flattenedAddresses, nullptr);

  for (size_t i = 0; i < static_cast<size_t>(address_count); i++) {
    addresses.push_back(
            RawAddress::FromBigEndianOctets(reinterpret_cast<const uint8_t*>(&buffer[i * 6])));
  }

  env->ReleaseByteArrayElements(flattenedAddresses, buffer, JNI_ABORT);

  return addresses;
}

static jclass class_UUID;
static jmethodID method_UUID_init;
static jmethodID method_UUID_getMostSignificantBits;
static jmethodID method_UUID_getLeastSignificantBits;

int register_com_android_bluetooth(JNIEnv* env) {
  jclass local_class_UUID = env->FindClass("java/util/UUID");
  if (local_class_UUID == nullptr) {
    log::error("Could not find class java/util/UUID");
    return JNI_ERR;
  }
  class_UUID = (jclass)env->NewGlobalRef(local_class_UUID);
  env->DeleteLocalRef(local_class_UUID);

  method_UUID_init = env->GetMethodID(class_UUID, "<init>", "(JJ)V");
  method_UUID_getMostSignificantBits =
          env->GetMethodID(class_UUID, "getMostSignificantBits", "()J");
  method_UUID_getLeastSignificantBits =
          env->GetMethodID(class_UUID, "getLeastSignificantBits", "()J");

  if (method_UUID_init == nullptr || method_UUID_getMostSignificantBits == nullptr ||
      method_UUID_getLeastSignificantBits == nullptr) {
    log::error("Could not find methods on java/util/UUID");
    return JNI_ERR;
  }

  return 0;
}

bluetooth::Uuid uuidFromJUuid(JNIEnv* env, jobject uuid_obj) {
  if (uuid_obj == nullptr) {
    return bluetooth::Uuid::kEmpty;
  }
  jlong msb = env->CallLongMethod(uuid_obj, method_UUID_getMostSignificantBits);
  jlong lsb = env->CallLongMethod(uuid_obj, method_UUID_getLeastSignificantBits);
  return bluetooth::Uuid(msb, lsb);
}

ScopedLocalRef<jobject> uuidToJUuid(const CallbackEnv& env, const bluetooth::Uuid& uuid) {
  jobject uuid_obj = env->NewObject(class_UUID, method_UUID_init, uuid.msb(), uuid.lsb());
  return ScopedLocalRef<jobject>(env.get(), uuid_obj);
}

}  // namespace android
