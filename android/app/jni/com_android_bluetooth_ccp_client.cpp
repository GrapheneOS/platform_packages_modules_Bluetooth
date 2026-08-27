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

#define LOG_TAG "BluetoothCcpClientServiceJni"

#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <jni.h>
#include <nativehelper/JNIHelp.h>
#include <nativehelper/scoped_local_ref.h>

#include <cstdint>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

#include "bta/ccp/ccp_client.h"
#include "bta/ccp/ccp_types.h"
#include "com_android_bluetooth.h"
#include "hardware/bt_le_audio.h"

using bluetooth::ccp::Call;
using bluetooth::ccp::CallControlResultCode;
using bluetooth::ccp::CcpClient;
using bluetooth::ccp::CcpClientCallbacks;
using bluetooth::ccp::TerminationReasonCode;
using bluetooth::le_audio::ConnectionState;

namespace android {
static jmethodID method_onConnectionStateChanged;
static jmethodID method_onDiscovered;
static jmethodID method_onCallState;
static jmethodID method_onCallControlResult;
static jmethodID method_onStatusFlags;
static jmethodID method_onBearerProviderName;
static jmethodID method_onBearerTechnology;
static jmethodID method_onOpcodesSupportedChanged;
static jmethodID method_onBearerUriSchemesSupportedChanged;
static jmethodID method_onTerminationReason;
static jmethodID method_onIncomingCall;
static jmethodID method_onIncomingCallTarget;
static jmethodID method_onCallFriendlyName;
static jmethodID method_onBearerSignalStrength;

static std::shared_timed_mutex interface_mutex;

static jobject mCallbacksObj = nullptr;
static std::shared_timed_mutex callbacks_mutex;

static jfieldID sCallbacksField;
static jclass callClass;
static jmethodID callConstructor;

class CcpClientCallbacksImpl : public CcpClientCallbacks {
public:
  ~CcpClientCallbacksImpl() override = default;

  void OnConnectionState(const RawAddress& address, ConnectionState state) override {
    log::info("state:{}, addr: {}", static_cast<int>(state), address);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onConnectionStateChanged, addr.get(),
                                 (jint)state);
  }

  void OnDiscovered(const RawAddress& address) override {
    log::info("addr: {}", address);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onDiscovered, addr.get());
  }

  void OnCallState(const RawAddress& address, const std::vector<Call>& calls) override {
    log::info("addr: {}, calls count: {}", address, calls.size());

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);

    if (callClass == nullptr) {
      log::error("callClass is null");
      return;
    }

    ScopedLocalRef<jobjectArray> callArray(
            sCallbackEnv.get(), sCallbackEnv->NewObjectArray(calls.size(), callClass, nullptr));
    if (callArray.get() == nullptr) {
      log::error("Failed to allocate callArray");
      return;
    }
    for (size_t i = 0; i < calls.size(); ++i) {
      const auto& call = calls[i];
      ScopedLocalRef<jstring> j_uri(sCallbackEnv.get(),
                                    sCallbackEnv->NewStringUTF(call.uri.c_str()));
      ScopedLocalRef<jstring> j_name(
              sCallbackEnv.get(), call.friendly_name
                                          ? sCallbackEnv->NewStringUTF(call.friendly_name->c_str())
                                          : nullptr);

      ScopedLocalRef<jobject> callObj(
              sCallbackEnv.get(),
              sCallbackEnv->NewObject(callClass, callConstructor, (jint)call.index,
                                      (jint)call.state, (jint)call.flags, j_uri.get(),
                                      j_name.get()));
      sCallbackEnv->SetObjectArrayElement(callArray.get(), i, callObj.get());
    }

    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onCallState, addr.get(), callArray.get());
  }

  void OnCallControlResult(const RawAddress& address, uint8_t opcode, uint8_t call_index,
                           CallControlResultCode result) override {
    log::info("addr: {}, opcode: {}, call_index: {}, result: {}", address, opcode, call_index,
              static_cast<int>(result));

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onCallControlResult, addr.get(),
                                 (jint)opcode, (jint)call_index, (jint)result);
  }

  void OnStatusFlags(const RawAddress& address, uint8_t flags) override {
    log::info("addr: {}, flags: {}", address, flags);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onStatusFlags, addr.get(), (jint)flags);
  }

  void OnBearerProviderName(const RawAddress& address, const std::string& name) override {
    log::info("addr: {}, name: {}", address, name);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    ScopedLocalRef<jstring> j_name(sCallbackEnv.get(), sCallbackEnv->NewStringUTF(name.c_str()));
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onBearerProviderName, addr.get(),
                                 j_name.get());
  }

  void OnBearerTechnology(const RawAddress& address, uint8_t technology) override {
    log::info("addr: {}, technology: {}", address, technology);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onBearerTechnology, addr.get(),
                                 (jint)technology);
  }

  void OnOpcodesSupportedChanged(const RawAddress& address, uint32_t opcodes) override {
    log::info("addr: {}, opcodes: {}", address, opcodes);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onOpcodesSupportedChanged, addr.get(),
                                 (jint)opcodes);
  }

  void OnBearerUriSchemesSupportedChanged(const RawAddress& address,
                                          const std::string& schemes) override {
    log::info("addr: {}, schemes: {}", address, schemes);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    ScopedLocalRef<jstring> j_schemes(sCallbackEnv.get(),
                                      sCallbackEnv->NewStringUTF(schemes.c_str()));
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onBearerUriSchemesSupportedChanged,
                                 addr.get(), j_schemes.get());
  }

  void OnTerminationReason(const RawAddress& address, uint8_t call_index,
                           TerminationReasonCode reason_code) override {
    log::info("addr: {}, call_index: {}, reason_code: {}", address, call_index,
              static_cast<int>(reason_code));

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onTerminationReason, addr.get(),
                                 (jint)call_index, (jint)reason_code);
  }

  void OnIncomingCall(const RawAddress& address, uint8_t call_index,
                      const std::string& uri) override {
    log::info("addr: {}, call_index: {}", address, call_index);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    ScopedLocalRef<jstring> j_uri(sCallbackEnv.get(), sCallbackEnv->NewStringUTF(uri.c_str()));
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onIncomingCall, addr.get(), (jint)call_index,
                                 j_uri.get());
  }

  void OnIncomingCallTarget(const RawAddress& address, uint8_t call_index,
                            const std::string& uri) override {
    log::info("addr: {}, call_index: {}", address, call_index);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    ScopedLocalRef<jstring> j_uri(sCallbackEnv.get(), sCallbackEnv->NewStringUTF(uri.c_str()));
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onIncomingCallTarget, addr.get(),
                                 (jint)call_index, j_uri.get());
  }

  void OnCallFriendlyName(const RawAddress& address, uint8_t call_index,
                          const std::string& name) override {
    log::info("addr: {}, call_index: {}", address, call_index);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    ScopedLocalRef<jstring> j_name(sCallbackEnv.get(), sCallbackEnv->NewStringUTF(name.c_str()));
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onCallFriendlyName, addr.get(),
                                 (jint)call_index, j_name.get());
  }

  void OnBearerSignalStrength(const RawAddress& address, uint8_t strength) override {
    log::info("addr: {}, strength: {}", address, strength);

    std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
    CallbackEnv sCallbackEnv(__func__);
    log::assert_that(sCallbackEnv.valid(), "CallbackEnv is not valid");
    if (mCallbacksObj == nullptr) {
      return;
    }

    ScopedLocalRef<jbyteArray> addr = addressToJByteArray(sCallbackEnv, address);
    sCallbackEnv->CallVoidMethod(mCallbacksObj, method_onBearerSignalStrength, addr.get(),
                                 (jint)strength);
  }
};

static CcpClientCallbacksImpl sCcpClientCallbacks;

static void initNative(JNIEnv* env, jobject object) {
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  std::unique_lock<std::shared_timed_mutex> callbacks_lock(callbacks_mutex);

  if (mCallbacksObj != nullptr) {
    log::info("Cleaning up CcpClient callback object");
    env->DeleteGlobalRef(mCallbacksObj);
    mCallbacksObj = nullptr;
  }

  ScopedLocalRef<jobject> callbacks(env, env->GetObjectField(object, sCallbacksField));
  if (callbacks.get() == nullptr) {
    log::fatal("Failed to get CcpClient Callbacks field");
  }

  if ((mCallbacksObj = env->NewGlobalRef(callbacks.get())) == nullptr) {
    log::fatal("Failed to allocate Global Ref for CcpClient Callbacks");
  }

  CcpClient::Initialize(&sCcpClientCallbacks);

  if (callClass != nullptr) {
    env->DeleteGlobalRef(callClass);
    callClass = nullptr;
  }

  ScopedLocalRef<jclass> localCallClass(env, env->FindClass("com/android/bluetooth/ccp/CcpCall"));
  if (localCallClass.get() == nullptr) {
    log::fatal("Failed to find class com/android/bluetooth/ccp/CcpCall");
  }

  callClass = static_cast<jclass>(env->NewGlobalRef(localCallClass.get()));
  if (callClass == nullptr) {
    log::fatal("Failed to allocate Global Ref for CcpCall class");
  }

  callConstructor =
          env->GetMethodID(callClass, "<init>", "(IIILjava/lang/String;Ljava/lang/String;)V");
  if (callConstructor == nullptr) {
    log::fatal("Failed to get constructor method ID for CcpCall");
  }
}

static void cleanupNative(JNIEnv* env, jobject /* object */) {
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  std::unique_lock<std::shared_timed_mutex> callbacks_lock(callbacks_mutex);

  CcpClient::Cleanup();

  if (mCallbacksObj != nullptr) {
    env->DeleteGlobalRef(mCallbacksObj);
    mCallbacksObj = nullptr;
  }
  if (callClass != nullptr) {
    env->DeleteGlobalRef(callClass);
    callClass = nullptr;
  }
}

static void connectNative(JNIEnv* env, jobject /* object */, jbyteArray address) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr) {
    log::error("address is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  CcpClient::Get()->Connect(bd_addr);
}

static void disconnectNative(JNIEnv* env, jobject /* object */, jbyteArray address) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr) {
    log::error("address is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  CcpClient::Get()->Disconnect(bd_addr);
}

static void acceptCallNative(JNIEnv* env, jobject /* object */, jbyteArray address,
                             jint call_index) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr) {
    log::error("address is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  CcpClient::Get()->AcceptCall(bd_addr, (uint8_t)call_index);
}

static void terminateCallNative(JNIEnv* env, jobject /* object */, jbyteArray address,
                                jint call_index) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr) {
    log::error("address is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  CcpClient::Get()->TerminateCall(bd_addr, (uint8_t)call_index);
}

static void holdCallNative(JNIEnv* env, jobject /* object */, jbyteArray address, jint call_index) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr) {
    log::error("address is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  CcpClient::Get()->HoldCall(bd_addr, (uint8_t)call_index);
}

static void retrieveCallNative(JNIEnv* env, jobject /* object */, jbyteArray address,
                               jint call_index) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr) {
    log::error("address is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  CcpClient::Get()->RetrieveCall(bd_addr, (uint8_t)call_index);
}

static void placeCallNative(JNIEnv* env, jobject /* object */, jbyteArray address, jstring uri) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr || uri == nullptr) {
    log::error("address or uri is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);
  std::string cpp_uri = stringFromJstring(env, uri);
  CcpClient::Get()->PlaceCall(bd_addr, cpp_uri);
}

static void joinCallsNative(JNIEnv* env, jobject /* object */, jbyteArray address,
                            jintArray call_indexes) {
  log::info("");
  std::shared_lock<std::shared_timed_mutex> lock(interface_mutex);
  if (!CcpClient::Get()) {
    log::error("CcpClient is null");
    return;
  }
  if (address == nullptr || call_indexes == nullptr) {
    log::error("address or call_indexes is null");
    return;
  }
  RawAddress bd_addr = addressFromJByteArray(env, address);

  jsize len = env->GetArrayLength(call_indexes);
  jint* indices = env->GetIntArrayElements(call_indexes, nullptr);
  if (indices == nullptr) {
    log::error("Failed to get int array elements for call_indexes");
    return;
  }
  std::vector<uint8_t> cpp_call_indexes;
  for (int i = 0; i < len; ++i) {
    cpp_call_indexes.push_back((uint8_t)indices[i]);
  }
  env->ReleaseIntArrayElements(call_indexes, indices, JNI_ABORT);

  CcpClient::Get()->JoinCalls(bd_addr, cpp_call_indexes);
}

int register_com_android_bluetooth_ccp_client(JNIEnv* env) {
  const JNINativeMethod methods[] = {
          {"initNative", "()V", reinterpret_cast<void*>(initNative)},
          {"cleanupNative", "()V", reinterpret_cast<void*>(cleanupNative)},
          {"connectNative", "([B)V", reinterpret_cast<void*>(connectNative)},
          {"disconnectNative", "([B)V", reinterpret_cast<void*>(disconnectNative)},
          {"acceptCallNative", "([BI)V", reinterpret_cast<void*>(acceptCallNative)},
          {"terminateCallNative", "([BI)V", reinterpret_cast<void*>(terminateCallNative)},
          {"holdCallNative", "([BI)V", reinterpret_cast<void*>(holdCallNative)},
          {"retrieveCallNative", "([BI)V", reinterpret_cast<void*>(retrieveCallNative)},
          {"placeCallNative", "([BLjava/lang/String;)V", reinterpret_cast<void*>(placeCallNative)},
          {"joinCallsNative", "([B[I)V", reinterpret_cast<void*>(joinCallsNative)},
  };
  const char* jniNativeInterfaceClass = "com/android/bluetooth/ccp/CcpClientNativeInterface";
  const int result = REGISTER_NATIVE_METHODS(env, jniNativeInterfaceClass, methods);
  if (result != 0) {
    return result;
  }

  sCallbacksField = getNativeCallbackField(env, jniNativeInterfaceClass);

  const JNIJavaMethod javaMethods[] = {
          {"onConnectionStateChanged", "([BI)V", &method_onConnectionStateChanged},
          {"onDiscovered", "([B)V", &method_onDiscovered},
          {"onCallState", "([B[Lcom/android/bluetooth/ccp/CcpCall;)V", &method_onCallState},
          {"onCallControlResult", "([BIII)V", &method_onCallControlResult},
          {"onStatusFlags", "([BI)V", &method_onStatusFlags},
          {"onBearerProviderName", "([BLjava/lang/String;)V", &method_onBearerProviderName},
          {"onBearerTechnology", "([BI)V", &method_onBearerTechnology},
          {"onOpcodesSupportedChanged", "([BI)V", &method_onOpcodesSupportedChanged},
          {"onBearerUriSchemesSupportedChanged", "([BLjava/lang/String;)V",
           &method_onBearerUriSchemesSupportedChanged},
          {"onTerminationReason", "([BII)V", &method_onTerminationReason},
          {"onIncomingCall", "([BILjava/lang/String;)V", &method_onIncomingCall},
          {"onIncomingCallTarget", "([BILjava/lang/String;)V", &method_onIncomingCallTarget},
          {"onCallFriendlyName", "([BILjava/lang/String;)V", &method_onCallFriendlyName},
          {"onBearerSignalStrength", "([BI)V", &method_onBearerSignalStrength},
  };
  GET_JAVA_METHODS(env, "com/android/bluetooth/ccp/CcpClientNativeCallback", javaMethods);

  return 0;
}
}  // namespace android
