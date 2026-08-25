/*
 * Copyright (C) 2018 The Android Open Source Project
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

#define LOG_TAG "AvrcpTargetJni"

#include <base/functional/bind.h>
#include <base/functional/callback.h>
#include <bluetooth/log.h>
#include <bluetooth/types/address.h>
#include <com_android_bluetooth_flags.h>
#include <jni.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

#include "com_android_bluetooth.h"
#include "hardware/avrcp/avrcp.h"
#include "hardware/avrcp/avrcp_common.h"
#include "hardware/bluetooth.h"

using bluetooth::avrcp::Attribute;
using bluetooth::avrcp::AttributeEntry;
using bluetooth::avrcp::FolderInfo;
using bluetooth::avrcp::KeyState;
using bluetooth::avrcp::ListItem;
using bluetooth::avrcp::MediaCallbacks;
using bluetooth::avrcp::MediaInterface;
using bluetooth::avrcp::MediaPlayerInfo;
using bluetooth::avrcp::PlayerAttribute;
using bluetooth::avrcp::PlayerSettingsInterface;
using bluetooth::avrcp::PlayState;
using bluetooth::avrcp::PlayStatus;
using bluetooth::avrcp::ServiceInterface;
using bluetooth::avrcp::SongInfo;
using bluetooth::avrcp::VolumeInterface;

namespace android {

namespace {
// Lifecycle variables
MediaCallbacks* mServiceCallbacks;
ServiceInterface* sServiceInterface;
jobject mCallbacksObj;
std::shared_timed_mutex interface_mutex;
std::shared_timed_mutex callbacks_mutex;

static struct {
  jfieldID mNativeCallback;
} android_bluetooth_AvrcpNativeInterface;

// Forward Declarations
void sendMediaKeyEvent(const RawAddress& address, int, KeyState);
std::string getCurrentMediaId();
SongInfo getSongInfo(const std::string& media_id);
PlayStatus getCurrentPlayStatus();
std::vector<SongInfo> getNowPlayingList();
uint16_t getCurrentPlayerId();
std::vector<MediaPlayerInfo> getMediaPlayerList();
using SetBrowsedPlayerCb = MediaInterface::SetBrowsedPlayerCallback;
void setBrowsedPlayer(uint16_t player_id, const std::string& current_path, SetBrowsedPlayerCb);
uint16_t setAddressedPlayer(uint16_t player_id);
using GetFolderItemsCb = MediaInterface::FolderItemsCallback;
void getFolderItems(uint16_t player_id, std::string media_id, GetFolderItemsCb cb);
void playItem(uint16_t player_id, bool now_playing, const std::string& media_id);
void setActiveDevice(const RawAddress& address);

void volumeDeviceConnected(const RawAddress& address);
void volumeDeviceConnected(const RawAddress& address,
                           ::bluetooth::avrcp::VolumeInterface::VolumeChangedCb cb);
void volumeDeviceDisconnected(const RawAddress& address);
void setVolume(int8_t volume);

using ListPlayerSettingsCb = PlayerSettingsInterface::ListPlayerSettingsCallback;
void listPlayerSettings(ListPlayerSettingsCb cb);

using ListPlayerSettingValuesCb = PlayerSettingsInterface::ListPlayerSettingValuesCallback;
void listPlayerSettingValues(PlayerAttribute setting, ListPlayerSettingValuesCb cb);

using GetCurrentPlayerSettingValueCb =
        PlayerSettingsInterface::GetCurrentPlayerSettingValueCallback;
void getPlayerSettings(std::vector<PlayerAttribute> attributes, GetCurrentPlayerSettingValueCb cb);

using SetPlayerSettingValueCb = PlayerSettingsInterface::SetPlayerSettingValueCallback;
void setPlayerSettings(std::vector<PlayerAttribute> attributes, std::vector<uint8_t> values,
                       SetPlayerSettingValueCb cb);

// Runtime singleton callback variables
ListPlayerSettingsCb list_player_settings_cb;
ListPlayerSettingValuesCb list_player_setting_values_cb;
GetCurrentPlayerSettingValueCb get_current_player_setting_value_cb;
SetPlayerSettingValueCb set_player_setting_value_cb;
// TODO(apanicke): Use a map here to store the callback in order to
// support multi-browsing
SetBrowsedPlayerCb set_browsed_player_cb;

std::map<std::string, GetFolderItemsCb> get_folder_items_cb_map;
// Use map of vectors instead of multi-map to send response as per requests order
std::map<std::string, std::vector<GetFolderItemsCb>> get_folder_item_cb_list_map;
std::map<RawAddress, ::bluetooth::avrcp::VolumeInterface::VolumeChangedCb> volumeCallbackMap;

template <typename T>
void copyJavaArraytoCppVector(JNIEnv* env, const jbyteArray& jArray, std::vector<T>* cVec) {
  log::assert_that(cVec != nullptr, "cVec is never null");

  size_t len = static_cast<size_t>(env->GetArrayLength(jArray));
  if (len == 0) {
    return;
  }
  jbyte* elements = env->GetByteArrayElements(jArray, nullptr);
  T* array = reinterpret_cast<T*>(elements);
  cVec->reserve(len);
  std::copy(array, array + len, std::back_inserter(*cVec));
  env->ReleaseByteArrayElements(jArray, elements, 0);
}

// TODO(apanicke): In the future, this interface should guarantee that
// all calls happen on the JNI Thread. Right now this is very difficult
// as it is hard to get a handle on the JNI thread from here.
class AvrcpMediaInterfaceImpl : public MediaInterface {
public:
  void SendKeyEvent(const RawAddress& bdaddr, uint8_t key, KeyState state) override {
    sendMediaKeyEvent(bdaddr, key, state);
  }

  void GetSongInfo(std::string media_id, SongInfoCallback cb) override {
    auto info = getSongInfo(media_id);
    std::move(cb).Run(info);
  }

  void GetPlayStatus(PlayStatusCallback cb) override {
    auto status = getCurrentPlayStatus();
    std::move(cb).Run(status);
  }

  void GetNowPlayingList(NowPlayingCallback cb) override {
    auto curr_song_id = getCurrentMediaId();
    auto now_playing_list = getNowPlayingList();
    std::move(cb).Run(curr_song_id, now_playing_list);
  }

  void GetMediaPlayerList(MediaListCallback cb) override {
    uint16_t current_player = getCurrentPlayerId();
    auto player_list = getMediaPlayerList();
    std::move(cb).Run(current_player, player_list);
  }

  void GetFolderItems(uint16_t player_id, std::string media_id,
                      FolderItemsCallback folder_cb) override {
    getFolderItems(player_id, media_id, std::move(folder_cb));
  }

  void GetAddressedPlayer(GetAddressedPlayerCallback cb) override {
    uint16_t current_player = getCurrentPlayerId();
    std::move(cb).Run(current_player);
  }

  void SetBrowsedPlayer(uint16_t player_id, const std::string& current_path,
                        SetBrowsedPlayerCallback browse_cb) override {
    setBrowsedPlayer(player_id, current_path, std::move(browse_cb));
  }

  void SetAddressedPlayer(uint16_t player_id, SetAddressedPlayerCallback addressed_cb) override {
    std::move(addressed_cb).Run(setAddressedPlayer(player_id));
  }

  void RegisterUpdateCallback(MediaCallbacks* callback) override {
    // TODO(apanicke): Allow multiple registrations in the future
    mServiceCallbacks = callback;
  }

  void UnregisterUpdateCallback(MediaCallbacks* /* callback */) override {
    mServiceCallbacks = nullptr;
  }

  void PlayItem(uint16_t player_id, bool now_playing, std::string media_id) override {
    playItem(player_id, now_playing, media_id);
  }

  void SetActiveDevice(const RawAddress& address) override { setActiveDevice(address); }
};
AvrcpMediaInterfaceImpl mAvrcpInterface;

class VolumeInterfaceImpl : public VolumeInterface {
public:
  void DeviceConnected(const RawAddress& bdaddr) override { volumeDeviceConnected(bdaddr); }

  void DeviceConnected(const RawAddress& bdaddr, VolumeChangedCb cb) override {
    volumeDeviceConnected(bdaddr, std::move(cb));
  }

  void DeviceDisconnected(const RawAddress& bdaddr) override { volumeDeviceDisconnected(bdaddr); }

  void SetVolume(int8_t volume) override { setVolume(volume); }
};
VolumeInterfaceImpl mVolumeInterface;

class PlayerSettingsInterfaceImpl : public PlayerSettingsInterface {
public:
  void ListPlayerSettings(ListPlayerSettingsCallback cb) override {
    listPlayerSettings(std::move(cb));
  }

  void ListPlayerSettingValues(PlayerAttribute setting,
                               ListPlayerSettingValuesCallback cb) override {
    listPlayerSettingValues(setting, std::move(cb));
  }

  void GetCurrentPlayerSettingValue(std::vector<PlayerAttribute> attributes,
                                    GetCurrentPlayerSettingValueCallback cb) override {
    getPlayerSettings(attributes, std::move(cb));
  }

  void SetPlayerSettings(std::vector<PlayerAttribute> attributes, std::vector<uint8_t> values,
                         SetPlayerSettingValueCallback cb) override {
    setPlayerSettings(attributes, values, std::move(cb));
  }
};
PlayerSettingsInterfaceImpl mPlayerSettingsInterface;

jmethodID method_getSongInfo;
jmethodID method_getPlaybackStatus;
jmethodID method_sendMediaKeyEvent;

jmethodID method_getCurrentMediaId;
jmethodID method_getNowPlayingList;

jmethodID method_setBrowsedPlayer;
jmethodID method_setAddressedPlayer;
jmethodID method_getCurrentPlayerId;
jmethodID method_getMediaPlayerList;
jmethodID method_getFolderItemsRequest;
jmethodID method_playItem;

jmethodID method_setActiveDevice;

jmethodID method_volumeDeviceConnected;
jmethodID method_volumeDeviceDisconnected;

jmethodID method_setVolume;

jmethodID method_listPlayerSettings;
jmethodID method_listPlayerSettingValues;
jmethodID method_getPlayerSettings;
jmethodID method_setPlayerSettings;

void initNative(JNIEnv* env, jobject object) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  std::unique_lock<std::shared_timed_mutex> callbacks_lock(callbacks_mutex);

  if (mCallbacksObj != nullptr) {
    log::warn("Cleaning up AVRCP callback object");
    env->DeleteGlobalRef(mCallbacksObj);
    mCallbacksObj = nullptr;
  }

  if ((mCallbacksObj = env->NewGlobalRef(env->GetObjectField(
               object, android_bluetooth_AvrcpNativeInterface.mNativeCallback))) == nullptr) {
    log::fatal("Failed to allocate Global Ref for AVRCP Callbacks");
  }

  sServiceInterface = getBluetoothInterface()->get_avrcp_service();
  sServiceInterface->Init(&mAvrcpInterface, &mVolumeInterface, &mPlayerSettingsInterface);
}

void registerBipServerNative(JNIEnv* /* env */, jobject /* object */, jint l2cap_psm) {
  log::debug("l2cap_psm={}", l2cap_psm);
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (sServiceInterface == nullptr) {
    log::warn("Service not loaded.");
    return;
  }
  sServiceInterface->RegisterBipServer(static_cast<int>(l2cap_psm));
}

void unregisterBipServerNative(JNIEnv* /* env */, jobject /* object */) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (sServiceInterface == nullptr) {
    log::warn("Service not loaded.");
    return;
  }
  sServiceInterface->UnregisterBipServer();
}

void sendMediaUpdateNative(JNIEnv* /* env */, jobject /* object */, jboolean metadata,
                           jboolean state, jboolean queue) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (mServiceCallbacks == nullptr) {
    log::warn("Service not loaded.");
    return;
  }

  mServiceCallbacks->SendMediaUpdate(metadata == JNI_TRUE, state == JNI_TRUE, queue == JNI_TRUE);
}

void sendFolderUpdateNative(JNIEnv* /* env */, jobject /* object */, jboolean available_players,
                            jboolean addressed_player, jboolean uids) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (mServiceCallbacks == nullptr) {
    log::warn("Service not loaded.");
    return;
  }

  mServiceCallbacks->SendFolderUpdate(available_players == JNI_TRUE, addressed_player == JNI_TRUE,
                                      uids == JNI_TRUE);
}

void cleanupNative(JNIEnv* env, jobject /* object */) {
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  std::unique_lock<std::shared_timed_mutex> callbacks_lock(callbacks_mutex);

  get_folder_items_cb_map.clear();
  get_folder_item_cb_list_map.clear();
  volumeCallbackMap.clear();

  list_player_settings_cb.Reset();
  list_player_setting_values_cb.Reset();
  get_current_player_setting_value_cb.Reset();
  set_player_setting_value_cb.Reset();
  set_browsed_player_cb.Reset();

  if (sServiceInterface != nullptr) {
    sServiceInterface->Cleanup();
  }
  if (mCallbacksObj != nullptr) {
    env->DeleteGlobalRef(mCallbacksObj);
    mCallbacksObj = nullptr;
  }
  mServiceCallbacks = nullptr;
  sServiceInterface = nullptr;
}

jboolean connectDeviceNative(JNIEnv* env, jobject /* object */, jstring address) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (mServiceCallbacks == nullptr) {
    log::warn("Service not loaded.");
    return JNI_FALSE;
  }

  const char* tmp_addr = env->GetStringUTFChars(address, nullptr);
  auto bdaddr = RawAddress::FromString(tmp_addr);
  env->ReleaseStringUTFChars(address, tmp_addr);

  if (!bdaddr.has_value()) {
    return JNI_FALSE;
  }

  return sServiceInterface->ConnectDevice(bdaddr.value()) == true ? JNI_TRUE : JNI_FALSE;
}

jboolean disconnectDeviceNative(JNIEnv* env, jobject /* object */, jstring address) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (mServiceCallbacks == nullptr) {
    log::warn("Service not loaded.");
    return JNI_FALSE;
  }

  const char* tmp_addr = env->GetStringUTFChars(address, nullptr);
  auto bdaddr = RawAddress::FromString(tmp_addr);
  env->ReleaseStringUTFChars(address, tmp_addr);

  if (!bdaddr.has_value()) {
    return JNI_FALSE;
  }

  return sServiceInterface->DisconnectDevice(bdaddr.value()) == true ? JNI_TRUE : JNI_FALSE;
}

void sendMediaKeyEvent(const RawAddress& address, int key, KeyState state) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }
  jstring j_bdaddr = sCallbackEnv->NewStringUTF(address.ToString().c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_sendMediaKeyEvent, j_bdaddr, key,
                               state == KeyState::PUSHED ? JNI_TRUE : JNI_FALSE);
}

std::string getImageHandleFromJavaObj(JNIEnv* env, jobject image) {
  std::string handle;

  if (image == nullptr) {
    return handle;
  }

  jclass class_image = env->GetObjectClass(image);
  jmethodID method_getImageHandle =
          env->GetMethodID(class_image, "getImageHandle", "()Ljava/lang/String;");
  jstring imageHandle = (jstring)env->CallObjectMethod(image, method_getImageHandle);
  if (imageHandle == nullptr) {
    env->DeleteLocalRef(class_image);
    return handle;
  }

  const char* value = env->GetStringUTFChars(imageHandle, nullptr);
  handle = std::string(value);
  env->ReleaseStringUTFChars(imageHandle, value);
  env->DeleteLocalRef(imageHandle);
  env->DeleteLocalRef(class_image);
  return handle;
}

SongInfo getSongInfoFromJavaObj(JNIEnv* env, jobject metadata) {
  if (metadata == nullptr) {
    log::error("Got a null metadata");
    return SongInfo();
  }

  jclass class_metadata = env->GetObjectClass(metadata);
  jfieldID field_mediaId = env->GetFieldID(class_metadata, "mediaId", "Ljava/lang/String;");
  jfieldID field_title = env->GetFieldID(class_metadata, "title", "Ljava/lang/String;");
  jfieldID field_artist = env->GetFieldID(class_metadata, "artist", "Ljava/lang/String;");
  jfieldID field_album = env->GetFieldID(class_metadata, "album", "Ljava/lang/String;");
  jfieldID field_trackNum = env->GetFieldID(class_metadata, "trackNum", "Ljava/lang/String;");
  jfieldID field_numTracks = env->GetFieldID(class_metadata, "numTracks", "Ljava/lang/String;");
  jfieldID field_genre = env->GetFieldID(class_metadata, "genre", "Ljava/lang/String;");
  jfieldID field_playingTime = env->GetFieldID(class_metadata, "duration", "Ljava/lang/String;");
  jfieldID field_image =
          env->GetFieldID(class_metadata, "image", "Lcom/android/bluetooth/audio_util/Image;");

  SongInfo info;

  jstring jstr = (jstring)env->GetObjectField(metadata, field_mediaId);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.media_id = std::string(value);
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_title);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::TITLE, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_artist);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::ARTIST_NAME, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_album);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::ALBUM_NAME, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_trackNum);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::TRACK_NUMBER, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_numTracks);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::TOTAL_NUMBER_OF_TRACKS, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_genre);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::GENRE, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jstr = (jstring)env->GetObjectField(metadata, field_playingTime);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.attributes.insert(AttributeEntry(Attribute::PLAYING_TIME, std::string(value)));
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  jobject object_image = env->GetObjectField(metadata, field_image);
  if (object_image != nullptr) {
    std::string imageHandle = getImageHandleFromJavaObj(env, object_image);
    if (!imageHandle.empty()) {
      info.attributes.insert(AttributeEntry(Attribute::DEFAULT_COVER_ART, imageHandle));
    }
    env->DeleteLocalRef(object_image);
  }

  env->DeleteLocalRef(class_metadata);
  return info;
}

FolderInfo getFolderInfoFromJavaObj(JNIEnv* env, jobject folder) {
  FolderInfo info;

  jclass class_folder = env->GetObjectClass(folder);
  jfieldID field_mediaId = env->GetFieldID(class_folder, "mediaId", "Ljava/lang/String;");
  jfieldID field_isPlayable = env->GetFieldID(class_folder, "isPlayable", "Z");
  jfieldID field_name = env->GetFieldID(class_folder, "title", "Ljava/lang/String;");
  jfieldID field_folderType = env->GetFieldID(class_folder, "folderType", "I");

  jstring jstr = (jstring)env->GetObjectField(folder, field_mediaId);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.media_id = std::string(value);
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }

  info.is_playable = env->GetBooleanField(folder, field_isPlayable) == JNI_TRUE;

  jstr = (jstring)env->GetObjectField(folder, field_name);
  if (jstr != nullptr) {
    const char* value = env->GetStringUTFChars(jstr, nullptr);
    info.name = std::string(value);
    env->ReleaseStringUTFChars(jstr, value);
    env->DeleteLocalRef(jstr);
  }
  info.folderType = env->GetIntField(folder, field_folderType);

  env->DeleteLocalRef(class_folder);
  return info;
}

SongInfo getSongInfo(const std::string& media_id) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return SongInfo();
  }

  jstring j_media_id = sCallbackEnv->NewStringUTF(media_id.c_str());
  jobject metadata = sCallbackEnv->CallObjectMethod(mCallbacksObj, method_getSongInfo, j_media_id);
  SongInfo info = getSongInfoFromJavaObj(sCallbackEnv.get(), metadata);
  sCallbackEnv->DeleteLocalRef(metadata);
  return info;
}

PlayStatus getCurrentPlayStatus() {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return PlayStatus();
  }

  jobject playStatus = sCallbackEnv->CallObjectMethod(mCallbacksObj, method_getPlaybackStatus);

  if (playStatus == nullptr) {
    log::error("Got a null play status");
    return PlayStatus();
  }

  jclass class_playStatus = sCallbackEnv->GetObjectClass(playStatus);
  jfieldID field_position = sCallbackEnv->GetFieldID(class_playStatus, "position", "J");
  jfieldID field_duration = sCallbackEnv->GetFieldID(class_playStatus, "duration", "J");
  jfieldID field_state = sCallbackEnv->GetFieldID(class_playStatus, "state", "B");

  PlayStatus status = {
          .position = static_cast<uint32_t>(sCallbackEnv->GetLongField(playStatus, field_position)),
          .duration = static_cast<uint32_t>(sCallbackEnv->GetLongField(playStatus, field_duration)),
          .state = (PlayState)sCallbackEnv->GetByteField(playStatus, field_state),
  };

  sCallbackEnv->DeleteLocalRef(playStatus);

  return status;
}

std::string getCurrentMediaId() {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return "";
  }

  jstring media_id =
          (jstring)sCallbackEnv->CallObjectMethod(mCallbacksObj, method_getCurrentMediaId);
  if (media_id == nullptr) {
    log::error("Got a null media ID");
    return "";
  }

  const char* value = sCallbackEnv->GetStringUTFChars(media_id, nullptr);
  std::string ret(value);
  sCallbackEnv->ReleaseStringUTFChars(media_id, value);
  sCallbackEnv->DeleteLocalRef(media_id);
  return ret;
}

std::vector<SongInfo> getNowPlayingList() {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return std::vector<SongInfo>();
  }

  jobject song_list = sCallbackEnv->CallObjectMethod(mCallbacksObj, method_getNowPlayingList);
  if (song_list == nullptr) {
    log::error("Got a null now playing list");
    return std::vector<SongInfo>();
  }

  jclass class_list = sCallbackEnv->GetObjectClass(song_list);
  jmethodID method_get = sCallbackEnv->GetMethodID(class_list, "get", "(I)Ljava/lang/Object;");
  jmethodID method_size = sCallbackEnv->GetMethodID(class_list, "size", "()I");

  auto size = sCallbackEnv->CallIntMethod(song_list, method_size);
  if (size == 0) {
    sCallbackEnv->DeleteLocalRef(song_list);
    return std::vector<SongInfo>();
  }
  std::vector<SongInfo> ret;
  for (int i = 0; i < size; i++) {
    jobject song = sCallbackEnv->CallObjectMethod(song_list, method_get, i);
    ret.push_back(getSongInfoFromJavaObj(sCallbackEnv.get(), song));
    sCallbackEnv->DeleteLocalRef(song);
  }

  sCallbackEnv->DeleteLocalRef(song_list);

  return ret;
}

uint16_t getCurrentPlayerId() {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return 0u;
  }

  jint id = sCallbackEnv->CallIntMethod(mCallbacksObj, method_getCurrentPlayerId);

  return static_cast<int>(id) & 0xFFFF;
}

std::vector<MediaPlayerInfo> getMediaPlayerList() {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return std::vector<MediaPlayerInfo>();
  }

  jobject player_list =
          (jobject)sCallbackEnv->CallObjectMethod(mCallbacksObj, method_getMediaPlayerList);

  if (player_list == nullptr) {
    log::error("Got a null media player list");
    return std::vector<MediaPlayerInfo>();
  }

  jclass class_list = sCallbackEnv->GetObjectClass(player_list);
  jmethodID method_get = sCallbackEnv->GetMethodID(class_list, "get", "(I)Ljava/lang/Object;");
  jmethodID method_size = sCallbackEnv->GetMethodID(class_list, "size", "()I");

  jint list_size = sCallbackEnv->CallIntMethod(player_list, method_size);
  if (list_size == 0) {
    sCallbackEnv->DeleteLocalRef(player_list);
    return std::vector<MediaPlayerInfo>();
  }

  jobject player_info = sCallbackEnv->CallObjectMethod(player_list, method_get, 0);
  jclass class_playerInfo = sCallbackEnv->GetObjectClass(player_info);
  jfieldID field_playerId = sCallbackEnv->GetFieldID(class_playerInfo, "id", "I");
  jfieldID field_name = sCallbackEnv->GetFieldID(class_playerInfo, "name", "Ljava/lang/String;");
  jfieldID field_browsable = sCallbackEnv->GetFieldID(class_playerInfo, "browsable", "Z");

  std::vector<MediaPlayerInfo> ret_list;
  for (jsize i = 0; i < list_size; i++) {
    jobject player = sCallbackEnv->CallObjectMethod(player_list, method_get, i);

    MediaPlayerInfo temp;
    temp.id = sCallbackEnv->GetIntField(player, field_playerId);

    jstring jstr = (jstring)sCallbackEnv->GetObjectField(player, field_name);
    if (jstr != nullptr) {
      const char* value = sCallbackEnv->GetStringUTFChars(jstr, nullptr);
      temp.name = std::string(value);
      sCallbackEnv->ReleaseStringUTFChars(jstr, value);
      sCallbackEnv->DeleteLocalRef(jstr);
    }

    temp.browsing_supported =
            sCallbackEnv->GetBooleanField(player, field_browsable) == JNI_TRUE ? true : false;

    ret_list.push_back(std::move(temp));
    sCallbackEnv->DeleteLocalRef(player);
  }

  sCallbackEnv->DeleteLocalRef(player_info);
  sCallbackEnv->DeleteLocalRef(player_list);

  return ret_list;
}

void setBrowsedPlayer(uint16_t player_id, const std::string& current_path, SetBrowsedPlayerCb cb) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  set_browsed_player_cb = std::move(cb);
  jstring j_current_path = sCallbackEnv->NewStringUTF(current_path.c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_setBrowsedPlayer, player_id, j_current_path);
}

void setBrowsedPlayerResponseNative(JNIEnv* env, jobject /* object */, jint /* player_id */,
                                    jboolean success, jstring current_path, jint num_items) {
  log::debug("");

  std::string path;
  if (current_path != nullptr) {
    const char* value = env->GetStringUTFChars(current_path, nullptr);
    path = std::string(value);
    env->ReleaseStringUTFChars(current_path, value);
  }

  // If everything works correctly, the callback will be set and it will only be called once,
  // checking is for extra safety.
  if (set_browsed_player_cb) {
    std::move(set_browsed_player_cb).Run(success == JNI_TRUE, path, num_items);
  } else {
    log::error("set_browsed_player_cb is not set");
  }
}

uint16_t setAddressedPlayer(uint16_t player_id) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return 0u;
  }

  jint new_player =
          sCallbackEnv->CallIntMethod(mCallbacksObj, method_setAddressedPlayer, player_id);
  return static_cast<int>(new_player) & 0xFFFF;
}

void getFolderItemsResponseNative(JNIEnv* env, jobject /* object */, jstring parent_id,
                                  jobject list) {
  log::debug("");

  std::string id;
  if (parent_id != nullptr) {
    const char* value = env->GetStringUTFChars(parent_id, nullptr);
    id = std::string(value);
    env->ReleaseStringUTFChars(parent_id, value);
  }

  std::vector<GetFolderItemsCb> pending_cb_list;
  GetFolderItemsCb callback;
  if (com_android_bluetooth_flags_fix_multiple_browse_requests()) {
    auto iterator = get_folder_item_cb_list_map.find(id);
    if (iterator == get_folder_item_cb_list_map.end()) {
      log::error("Could not find any response callbacks for the request of \"{}\"", id);
      return;
    }

    pending_cb_list = std::move(iterator->second);
    get_folder_item_cb_list_map.erase(id);
  } else {
    if (get_folder_items_cb_map.find(id) == get_folder_items_cb_map.end()) {
      log::error("Could not find response callback for the request of \"{}\"", id);
      return;
    }

    callback = std::move(get_folder_items_cb_map.find(id)->second);
    get_folder_items_cb_map.erase(id);
  }

  if (list == nullptr) {
    log::error("Got a null get folder items response list");
    if (com_android_bluetooth_flags_fix_multiple_browse_requests()) {
      for (auto& cb : pending_cb_list) {
        std::move(cb).Run(std::vector<ListItem>());
      }
    } else {
      std::move(callback).Run(std::vector<ListItem>());
    }
    return;
  }

  jclass class_list = env->GetObjectClass(list);
  jmethodID method_get = env->GetMethodID(class_list, "get", "(I)Ljava/lang/Object;");
  jmethodID method_size = env->GetMethodID(class_list, "size", "()I");

  jint list_size = env->CallIntMethod(list, method_size);
  if (list_size == 0) {
    if (com_android_bluetooth_flags_fix_multiple_browse_requests()) {
      for (auto& cb : pending_cb_list) {
        std::move(cb).Run(std::vector<ListItem>());
      }
    } else {
      std::move(callback).Run(std::vector<ListItem>());
    }
    return;
  }

  jobject list_item = env->CallObjectMethod(list, method_get, 0);
  jclass class_listItem = env->GetObjectClass(list_item);
  jfieldID field_isFolder = env->GetFieldID(class_listItem, "isFolder", "Z");
  jfieldID field_folder =
          env->GetFieldID(class_listItem, "folder", "Lcom/android/bluetooth/audio_util/Folder;");
  jfieldID field_song =
          env->GetFieldID(class_listItem, "song", "Lcom/android/bluetooth/audio_util/Metadata;");

  std::vector<ListItem> ret_list;
  for (jsize i = 0; i < list_size; i++) {
    jobject item = env->CallObjectMethod(list, method_get, i);

    bool is_folder = env->GetBooleanField(item, field_isFolder) == JNI_TRUE;

    if (is_folder) {
      jobject folder = env->GetObjectField(item, field_folder);
      ListItem temp = {ListItem::FOLDER, getFolderInfoFromJavaObj(env, folder), SongInfo()};
      ret_list.push_back(temp);
      env->DeleteLocalRef(folder);
    } else {
      jobject song = env->GetObjectField(item, field_song);
      ListItem temp = {ListItem::SONG, FolderInfo(), getSongInfoFromJavaObj(env, song)};
      ret_list.push_back(temp);
      env->DeleteLocalRef(song);
    }
    env->DeleteLocalRef(item);
  }

  env->DeleteLocalRef(list_item);

  if (com_android_bluetooth_flags_fix_multiple_browse_requests()) {
    for (auto& cb : pending_cb_list) {
      std::move(cb).Run(ret_list);
    }
  } else {
    std::move(callback).Run(ret_list);
  }
}

void getFolderItems(uint16_t player_id, std::string media_id, GetFolderItemsCb cb) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  // TODO(apanicke): Fix a potential media_id collision if two media players
  // use the same media_id scheme or two devices browse the same content.
  if (com_android_bluetooth_flags_fix_multiple_browse_requests()) {
    auto iterator = get_folder_item_cb_list_map.find(media_id);
    if (iterator != get_folder_item_cb_list_map.end()) {
      log::debug("Queuing browsing request for \"{}\"", media_id);
      iterator->second.push_back(std::move(cb));
      return;
    }

    std::vector<GetFolderItemsCb> callbacks;
    callbacks.push_back(std::move(cb));
    get_folder_item_cb_list_map[media_id] = std::move(callbacks);
  } else {
    get_folder_items_cb_map[media_id] = std::move(cb);
  }

  jstring j_media_id = sCallbackEnv->NewStringUTF(media_id.c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_getFolderItemsRequest, player_id, j_media_id);
}

void playItem(uint16_t player_id, bool now_playing, const std::string& media_id) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  jstring j_media_id = sCallbackEnv->NewStringUTF(media_id.c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_playItem, player_id,
                               now_playing ? JNI_TRUE : JNI_FALSE, j_media_id);
}

void setActiveDevice(const RawAddress& address) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  jstring j_bdaddr = sCallbackEnv->NewStringUTF(address.ToString().c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_setActiveDevice, j_bdaddr);
}

void volumeDeviceConnected(const RawAddress& address) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  volumeCallbackMap.erase(address);

  jstring j_bdaddr = sCallbackEnv->NewStringUTF(address.ToString().c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_volumeDeviceConnected, j_bdaddr, JNI_FALSE);
}

void volumeDeviceConnected(const RawAddress& address,
                           ::bluetooth::avrcp::VolumeInterface::VolumeChangedCb cb) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  volumeCallbackMap.emplace(address, cb);

  jstring j_bdaddr = sCallbackEnv->NewStringUTF(address.ToString().c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_volumeDeviceConnected, j_bdaddr, JNI_TRUE);
}

void volumeDeviceDisconnected(const RawAddress& address) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  volumeCallbackMap.erase(address);

  jstring j_bdaddr = sCallbackEnv->NewStringUTF(address.ToString().c_str());
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_volumeDeviceDisconnected, j_bdaddr);
}

void sendVolumeChangedNative(JNIEnv* env, jobject /* object */, jstring address, jint volume) {
  const char* tmp_addr = env->GetStringUTFChars(address, nullptr);
  auto bdaddr = RawAddress::FromString(tmp_addr);
  env->ReleaseStringUTFChars(address, tmp_addr);

  if (!bdaddr.has_value()) {
    return;
  }

  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  if (volumeCallbackMap.find(bdaddr.value()) != volumeCallbackMap.end()) {
    volumeCallbackMap.find(bdaddr.value())->second.Run(volume & 0x7F);
  }
}

void setVolume(int8_t volume) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_setVolume, volume);
}

void setBipClientStatusNative(JNIEnv* env, jobject /* object */, jstring address,
                              jboolean connected) {
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (mServiceCallbacks == nullptr) {
    log::warn("Service not loaded.");
    return;
  }

  const char* tmp_addr = env->GetStringUTFChars(address, nullptr);
  auto bdaddr = RawAddress::FromString(tmp_addr);
  env->ReleaseStringUTFChars(address, tmp_addr);

  if (!bdaddr.has_value()) {
    return;
  }

  bool status = (connected == JNI_TRUE);
  sServiceInterface->SetBipClientStatus(bdaddr.value(), status);
}

// Called from native to list available player settings
void listPlayerSettings(ListPlayerSettingsCb cb) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  list_player_settings_cb = std::move(cb);
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_listPlayerSettings);
}

void listPlayerSettingsResponseNative(JNIEnv* env, jobject /* object */, jbyteArray attributes) {
  log::debug("");

  std::vector<PlayerAttribute> attributes_vector;
  copyJavaArraytoCppVector(env, attributes, &attributes_vector);

  // If everything works correctly, the callback will be set and it will only be called once,
  // checking is for extra safety.
  if (list_player_settings_cb) {
    std::move(list_player_settings_cb).Run(std::move(attributes_vector));
  } else {
    log::error("list_player_settings_cb is not set");
  }
}

// Called from native to list available values for player setting
void listPlayerSettingValues(PlayerAttribute attribute, ListPlayerSettingValuesCb cb) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  list_player_setting_values_cb = std::move(cb);
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_listPlayerSettingValues, (jbyte)attribute);
}

void listPlayerSettingValuesResponseNative(JNIEnv* env, jobject /* object */, jbyte attribute,
                                           jbyteArray values) {
  log::debug("");
  PlayerAttribute player_attribute = static_cast<PlayerAttribute>(attribute);
  std::vector<uint8_t> values_vector;
  copyJavaArraytoCppVector(env, values, &values_vector);

  // If everything works correctly, the callback will be set and it will only be called once,
  // checking is for extra safety.
  if (list_player_setting_values_cb) {
    std::move(list_player_setting_values_cb).Run(player_attribute, std::move(values_vector));
  } else {
    log::error("list_player_setting_values_cb is not set");
  }
}

// Called from native to get current player settings
void getPlayerSettings(std::vector<PlayerAttribute> attributes, GetCurrentPlayerSettingValueCb cb) {
  log::debug("");
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  jbyteArray attributes_array = sCallbackEnv->NewByteArray(attributes.size());
  sCallbackEnv->SetByteArrayRegion(attributes_array, 0, attributes.size(),
                                   reinterpret_cast<const jbyte*>(attributes.data()));

  get_current_player_setting_value_cb = std::move(cb);
  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_getPlayerSettings, attributes_array);
}

void getPlayerSettingsResponseNative(JNIEnv* env, jobject /* object */, jbyteArray attributes,
                                     jbyteArray values) {
  log::debug("");
  std::vector<PlayerAttribute> attributes_vector;
  std::vector<uint8_t> values_vector;
  copyJavaArraytoCppVector(env, attributes, &attributes_vector);
  copyJavaArraytoCppVector(env, values, &values_vector);

  // If everything works correctly, the callback will be set and it will only be called once,
  // checking is for extra safety.
  if (get_current_player_setting_value_cb) {
    std::move(get_current_player_setting_value_cb)
            .Run(std::move(attributes_vector), std::move(values_vector));
  } else {
    log::error("get_current_player_setting_value_cb is not set");
  }
}

// Called from native to set current player settings
void setPlayerSettings(std::vector<PlayerAttribute> attributes, std::vector<uint8_t> values,
                       SetPlayerSettingValueCb cb) {
  log::debug("");
  for (size_t i = 0; i < attributes.size(); i++) {
    log::debug("attributes[{}]: {}", i, (int)attributes[i]);
  }
  for (size_t i = 0; i < values.size(); i++) {
    log::debug("values[{}]: {}", i, (int)values[i]);
  }
  std::shared_lock<std::shared_timed_mutex> lock(callbacks_mutex);
  CallbackEnv sCallbackEnv(__func__);
  if (!sCallbackEnv.valid() || !mCallbacksObj) {
    return;
  }

  jbyteArray attributes_array = sCallbackEnv->NewByteArray(attributes.size());
  sCallbackEnv->SetByteArrayRegion(attributes_array, 0, attributes.size(),
                                   reinterpret_cast<const jbyte*>(attributes.data()));

  jbyteArray values_array = sCallbackEnv->NewByteArray(values.size());
  sCallbackEnv->SetByteArrayRegion(values_array, 0, values.size(),
                                   reinterpret_cast<const jbyte*>(values.data()));

  set_player_setting_value_cb = std::move(cb);

  sCallbackEnv->CallVoidMethod(mCallbacksObj, method_setPlayerSettings, attributes_array,
                               values_array);
}

void setPlayerSettingsResponseNative(JNIEnv* /* env */, jobject /* object */, jboolean success) {
  log::debug("");
  // If everything works correctly, the callback will be set and it will only be called once,
  // checking is for extra safety.
  if (set_player_setting_value_cb) {
    std::move(set_player_setting_value_cb).Run(success);
  } else {
    log::error("set_player_setting_value_cb is not set");
  }
}

void sendPlayerSettingsNative(JNIEnv* env, jobject /* object */, jbyteArray attributes,
                              jbyteArray values) {
  log::debug("");
  std::unique_lock<std::shared_timed_mutex> interface_lock(interface_mutex);
  if (mServiceCallbacks == nullptr) {
    log::warn("Service not loaded.");
    return;
  }
  std::vector<PlayerAttribute> attributes_vector;
  std::vector<uint8_t> values_vector;
  copyJavaArraytoCppVector(env, attributes, &attributes_vector);
  copyJavaArraytoCppVector(env, values, &values_vector);
  mServiceCallbacks->SendPlayerSettingsChanged(attributes_vector, values_vector);
}

}  // namespace

int register_com_android_bluetooth_avrcp_target(JNIEnv* env) {
  const JNINativeMethod methods[] = {
          {"initNative", "()V", reinterpret_cast<void*>(initNative)},
          {"registerBipServerNative", "(I)V", reinterpret_cast<void*>(registerBipServerNative)},
          {"unregisterBipServerNative", "()V", reinterpret_cast<void*>(unregisterBipServerNative)},
          {"sendMediaUpdateNative", "(ZZZ)V", reinterpret_cast<void*>(sendMediaUpdateNative)},
          {"sendFolderUpdateNative", "(ZZZ)V", reinterpret_cast<void*>(sendFolderUpdateNative)},
          {"setBrowsedPlayerResponseNative", "(IZLjava/lang/String;I)V",
           reinterpret_cast<void*>(setBrowsedPlayerResponseNative)},
          {"getFolderItemsResponseNative", "(Ljava/lang/String;Ljava/util/List;)V",
           reinterpret_cast<void*>(getFolderItemsResponseNative)},
          {"cleanupNative", "()V", reinterpret_cast<void*>(cleanupNative)},
          {"connectDeviceNative", "(Ljava/lang/String;)Z",
           reinterpret_cast<void*>(connectDeviceNative)},
          {"disconnectDeviceNative", "(Ljava/lang/String;)Z",
           reinterpret_cast<void*>(disconnectDeviceNative)},
          {"sendVolumeChangedNative", "(Ljava/lang/String;I)V",
           reinterpret_cast<void*>(sendVolumeChangedNative)},
          {"setBipClientStatusNative", "(Ljava/lang/String;Z)V",
           reinterpret_cast<void*>(setBipClientStatusNative)},
          {"listPlayerSettingsResponseNative", "([B)V",
           reinterpret_cast<void*>(listPlayerSettingsResponseNative)},
          {"listPlayerSettingValuesResponseNative", "(B[B)V",
           reinterpret_cast<void*>(listPlayerSettingValuesResponseNative)},
          {"getPlayerSettingsResponseNative", "([B[B)V",
           reinterpret_cast<void*>(getPlayerSettingsResponseNative)},
          {"setPlayerSettingsResponseNative", "(Z)V",
           reinterpret_cast<void*>(setPlayerSettingsResponseNative)},
          {"sendPlayerSettingsNative", "([B[B)V",
           reinterpret_cast<void*>(sendPlayerSettingsNative)},
  };
  const int result =
          REGISTER_NATIVE_METHODS(env, "com/android/bluetooth/avrcp/AvrcpNativeInterface", methods);
  if (result != 0) {
    return result;
  }

  const JNIJavaMethod javaMethods[] = {
          {"getSongInfo", "(Ljava/lang/String;)Lcom/android/bluetooth/audio_util/Metadata;",
           &method_getSongInfo},
          {"getPlayStatus", "()Lcom/android/bluetooth/audio_util/PlayStatus;",
           &method_getPlaybackStatus},
          {"sendMediaKeyEvent", "(Ljava/lang/String;IZ)V", &method_sendMediaKeyEvent},
          {"getCurrentMediaId", "()Ljava/lang/String;", &method_getCurrentMediaId},
          {"getNowPlayingList", "()Ljava/util/List;", &method_getNowPlayingList},
          {"getCurrentPlayerId", "()I", &method_getCurrentPlayerId},
          {"getMediaPlayerList", "()Ljava/util/List;", &method_getMediaPlayerList},
          {"setBrowsedPlayer", "(ILjava/lang/String;)V", &method_setBrowsedPlayer},
          {"setAddressedPlayer", "(I)I", &method_setAddressedPlayer},
          {"getFolderItemsRequest", "(ILjava/lang/String;)V", &method_getFolderItemsRequest},
          {"playItem", "(IZLjava/lang/String;)V", &method_playItem},
          {"setActiveDevice", "(Ljava/lang/String;)V", &method_setActiveDevice},
          {"deviceConnected", "(Ljava/lang/String;Z)V", &method_volumeDeviceConnected},
          {"deviceDisconnected", "(Ljava/lang/String;)V", &method_volumeDeviceDisconnected},
          {"setVolume", "(I)V", &method_setVolume},
          {"listPlayerSettingsRequest", "()V", &method_listPlayerSettings},
          {"listPlayerSettingValuesRequest", "(B)V", &method_listPlayerSettingValues},
          {"getCurrentPlayerSettingValuesRequest", "([B)V", &method_getPlayerSettings},
          {"setPlayerSettingsRequest", "([B[B)V", &method_setPlayerSettings},
  };
  GET_JAVA_METHODS(env, "com/android/bluetooth/avrcp/AvrcpNativeCallback", javaMethods);

  jclass jniAvrcpNativeInterfaceClass =
          env->FindClass("com/android/bluetooth/avrcp/AvrcpNativeInterface");
  android_bluetooth_AvrcpNativeInterface.mNativeCallback =
          env->GetFieldID(jniAvrcpNativeInterfaceClass, "nativeCallback",
                          "Lcom/android/bluetooth/profile/NativeCallback;");
  env->DeleteLocalRef(jniAvrcpNativeInterfaceClass);

  return 0;
}

}  // namespace android
