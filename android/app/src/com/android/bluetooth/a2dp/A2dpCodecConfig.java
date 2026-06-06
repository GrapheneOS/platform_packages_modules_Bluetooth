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

package com.android.bluetooth.a2dp;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothCodecConfig;
import android.bluetooth.BluetoothCodecConfig.CodecPriority;
import android.bluetooth.BluetoothCodecStatus;
import android.bluetooth.BluetoothCodecType;
import android.bluetooth.BluetoothDevice;
import android.content.Context;
import android.content.res.Resources;
import android.content.res.Resources.NotFoundException;
import android.media.AudioManager;
import android.os.SystemProperties;
import android.util.Log;

import com.android.bluetooth.R;
import com.android.bluetooth.flags.Flags;
import com.android.modules.utils.build.SdkLevel;

import java.util.List;
import java.util.Objects;

/*
 * A2DP Codec Configuration setup.
 */
class A2dpCodecConfig {
    private static final String TAG = A2dpCodecConfig.class.getSimpleName();

    private final Context mContext;
    private final A2dpNativeInterface mA2dpNativeInterface;

    private final BluetoothCodecConfig[] mCodecConfigPriorities;
    private @CodecPriority int mA2dpSourceCodecPrioritySbc =
            BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
    private @CodecPriority int mA2dpSourceCodecPriorityAac =
            BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
    private @CodecPriority int mA2dpSourceCodecPriorityAptx =
            BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
    private @CodecPriority int mA2dpSourceCodecPriorityAptxHd =
            BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
    private @CodecPriority int mA2dpSourceCodecPriorityLdac =
            BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
    private @CodecPriority int mA2dpSourceCodecPriorityOpus =
            BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
    private @CodecPriority int mA2dpSourceCodecPriorityLhdcv5 =
            BluetoothCodecConfig.CODEC_PRIORITY_DISABLED;

    private BluetoothCodecConfig[] mCodecConfigOffloading = new BluetoothCodecConfig[0];

    A2dpCodecConfig(
            Context context, A2dpNativeInterface a2dpNativeInterface, AudioManager audioManager) {
        mContext = context;
        mA2dpNativeInterface = a2dpNativeInterface;
        mCodecConfigPriorities = assignCodecConfigPriorities();
        mCodecConfigOffloading =
                audioManager.getHwOffloadFormatsSupportedForA2dp().toArray(mCodecConfigOffloading);
    }

    BluetoothCodecConfig[] codecConfigPriorities() {
        return mCodecConfigPriorities;
    }

    BluetoothCodecConfig[] codecConfigOffloading() {
        return mCodecConfigOffloading;
    }

    void setCodecConfigPreference(
            BluetoothDevice device,
            BluetoothCodecStatus codecStatus,
            BluetoothCodecConfig newCodecConfig) {
        requireNonNull(codecStatus);

        // Check whether the codecConfig is selectable for this Bluetooth device.
        List<BluetoothCodecConfig> selectableCodecs = codecStatus.getCodecsSelectableCapabilities();
        if (!selectableCodecs.stream().anyMatch(codec -> codec.isMandatoryCodec())) {
            // Do not set codec preference to native if the selectableCodecs not contain mandatory
            // codec. The reason could be remote codec negotiation is not completed yet.
            Log.w(TAG, "setCodecConfigPreference: must have mandatory codec before changing.");
            return;
        }
        if (!codecStatus.isCodecConfigSelectable(newCodecConfig)) {
            Log.w(
                    TAG,
                    "setCodecConfigPreference: invalid codec " + Objects.toString(newCodecConfig));
            return;
        }

        // Check whether the codecConfig would change current codec config.
        int prioritizedCodecType = getPrioritizedCodecType(newCodecConfig, selectableCodecs);
        BluetoothCodecConfig currentCodecConfig = codecStatus.getCodecConfig();
        if (prioritizedCodecType == currentCodecConfig.getCodecType()
                && (prioritizedCodecType != newCodecConfig.getCodecType()
                        || (currentCodecConfig.similarCodecFeedingParameters(newCodecConfig)
                                && currentCodecConfig.sameCodecSpecificParameters(
                                        newCodecConfig)))) {
            // Same codec with same parameters, no need to send this request to native.
            Log.w(TAG, "setCodecConfigPreference: codec not changed.");
            return;
        }

        BluetoothCodecConfig[] codecConfigArray = new BluetoothCodecConfig[1];
        codecConfigArray[0] = newCodecConfig;
        mA2dpNativeInterface.setCodecConfigPreference(device, codecConfigArray);
    }

    void enableOptionalCodecs(BluetoothDevice device, BluetoothCodecStatus currentCodecStatus) {
        if (Flags.a2dpStoreOptionalCodecsDisabledDevicesInNative()) {
            throw new IllegalStateException("a2dpStoreOptionalCodecsDisabledDevicesInNative");
        }
        if (currentCodecStatus != null && !currentCodecStatus.getCodecConfig().isMandatoryCodec()) {
            Log.i(
                    TAG,
                    "enableOptionalCodecs: already using optional codec "
                            + BluetoothCodecConfig.getCodecName(
                                    currentCodecStatus.getCodecConfig().getCodecType()));
            if (!Flags.synchronizeCodecPreferencesAndPriority()) {
                return;
            }

            // Check if the priority of the mandatory codec is set to default.
            for (BluetoothCodecConfig codecConfig :
                    currentCodecStatus.getCodecsSelectableCapabilities()) {
                if (codecConfig.isMandatoryCodec()
                        && codecConfig.getCodecPriority()
                                != BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST) {
                    Log.i(
                            TAG,
                            "enableOptionalCodecs: mandatory codec priority already set to"
                                    + " default.");
                    return;
                }
            }
            Log.i(
                    TAG,
                    "enableOptionalCodecs: incorrect mandatory codec priority, set codec"
                            + " again");
        }

        BluetoothCodecConfig[] codecConfigArray = assignCodecConfigPriorities();
        if (codecConfigArray == null) {
            return;
        }

        // Set the mandatory codec's priority to default, and remove the rest
        for (int i = 0; i < codecConfigArray.length; i++) {
            BluetoothCodecConfig codecConfig = codecConfigArray[i];
            if (!codecConfig.isMandatoryCodec()) {
                codecConfigArray[i] = null;
            }
        }

        mA2dpNativeInterface.setCodecConfigPreference(device, codecConfigArray);
    }

    void disableOptionalCodecs(BluetoothDevice device, BluetoothCodecConfig currentCodecConfig) {
        if (Flags.a2dpStoreOptionalCodecsDisabledDevicesInNative()) {
            throw new IllegalStateException("a2dpStoreOptionalCodecsDisabledDevicesInNative");
        }
        if (currentCodecConfig != null && currentCodecConfig.isMandatoryCodec()) {
            Log.i(TAG, "disableOptionalCodecs: already using mandatory codec.");
            if (!Flags.synchronizeCodecPreferencesAndPriority()) {
                return;
            }

            // Check if the mandatory codec has the highest priority
            if (currentCodecConfig.getCodecPriority()
                    == BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST) {
                Log.i(
                        TAG,
                        "disableOptionalCodecs: mandatory codec priority already set to"
                                + " highest.");
                return;
            }
            Log.i(
                    TAG,
                    "disableOptionalCodecs: incorrect mandatory codec priority, set codec"
                            + " again");
        }

        BluetoothCodecConfig[] codecConfigArray = assignCodecConfigPriorities();
        if (codecConfigArray == null) {
            return;
        }
        // Set the mandatory codec's priority to highest, and remove the rest
        for (int i = 0; i < codecConfigArray.length; i++) {
            BluetoothCodecConfig codecConfig = codecConfigArray[i];
            if (codecConfig.isMandatoryCodec()) {
                codecConfig.setCodecPriority(BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST);
            } else {
                codecConfigArray[i] = null;
            }
        }
        mA2dpNativeInterface.setCodecConfigPreference(device, codecConfigArray);
    }

    // Get the codec type of the highest priority of selectableCodecs and codecConfig.
    private static int getPrioritizedCodecType(
            BluetoothCodecConfig codecConfig, List<BluetoothCodecConfig> selectableCodecs) {
        BluetoothCodecConfig prioritizedCodecConfig = codecConfig;
        for (BluetoothCodecConfig config : selectableCodecs) {
            if (prioritizedCodecConfig == null) {
                prioritizedCodecConfig = config;
            }
            if (config.getCodecPriority() > prioritizedCodecConfig.getCodecPriority()) {
                prioritizedCodecConfig = config;
            }
        }
        return prioritizedCodecConfig.getCodecType();
    }

    // Assign the A2DP Source codec config priorities
    private BluetoothCodecConfig[] assignCodecConfigPriorities() {
        Resources resources = mContext.getResources();
        if (resources == null) {
            return null;
        }

        int value;
        try {
            value =
                    SystemProperties.getInt(
                            "bluetooth.a2dp.source.sbc_priority.config",
                            resources.getInteger(R.integer.a2dp_source_codec_priority_sbc));
        } catch (NotFoundException e) {
            value = BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
        }
        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPrioritySbc = value;
        }

        try {
            value =
                    SystemProperties.getInt(
                            "bluetooth.a2dp.source.aac_priority.config",
                            resources.getInteger(R.integer.a2dp_source_codec_priority_aac));
        } catch (NotFoundException e) {
            value = BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
        }
        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPriorityAac = value;
        }

        try {
            value =
                    SystemProperties.getInt(
                            "bluetooth.a2dp.source.aptx_priority.config",
                            resources.getInteger(R.integer.a2dp_source_codec_priority_aptx));
        } catch (NotFoundException e) {
            value = BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
        }
        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPriorityAptx = value;
        }

        try {
            value =
                    SystemProperties.getInt(
                            "bluetooth.a2dp.source.aptx_hd_priority.config",
                            resources.getInteger(R.integer.a2dp_source_codec_priority_aptx_hd));
        } catch (NotFoundException e) {
            value = BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
        }
        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPriorityAptxHd = value;
        }

        try {
            value =
                    SystemProperties.getInt(
                            "bluetooth.a2dp.source.ldac_priority.config",
                            resources.getInteger(R.integer.a2dp_source_codec_priority_ldac));
        } catch (NotFoundException e) {
            value = BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
        }
        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPriorityLdac = value;
        }

        try {
            value =
                    SystemProperties.getInt(
                            "bluetooth.a2dp.source.opus_priority.config",
                            resources.getInteger(R.integer.a2dp_source_codec_priority_opus));
        } catch (NotFoundException e) {
            value = BluetoothCodecConfig.CODEC_PRIORITY_DEFAULT;
        }
        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPriorityOpus = value;
        }

        // LHDCv5 codec is not supported on Android 16 Baklava, the audio framework
        // will not recognize the codec type and default to SBC as default
        // configuration, which is often offloaded. This configuration can be overridden
        // by setting the system property for LHDCv5 codec priority, e.g. in case SBC
        // is not offloaded on the platform.
        value =
                SystemProperties.getInt(
                        "bluetooth.a2dp.source.lhdcv5_priority.config",
                        SdkLevel.isAtLeastC()
                                ? 5002
                                : BluetoothCodecConfig.CODEC_PRIORITY_DISABLED);

        if ((value >= BluetoothCodecConfig.CODEC_PRIORITY_DISABLED)
                && (value < BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST)) {
            mA2dpSourceCodecPriorityLhdcv5 = value;
        }

        BluetoothCodecConfig codecConfig;
        BluetoothCodecConfig[] codecConfigArray = new BluetoothCodecConfig[7];
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setCodecType(BluetoothCodecConfig.SOURCE_CODEC_TYPE_SBC)
                        .setCodecPriority(mA2dpSourceCodecPrioritySbc)
                        .build();
        codecConfigArray[0] = codecConfig;
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setCodecType(BluetoothCodecConfig.SOURCE_CODEC_TYPE_AAC)
                        .setCodecPriority(mA2dpSourceCodecPriorityAac)
                        .build();
        codecConfigArray[1] = codecConfig;
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setCodecType(BluetoothCodecConfig.SOURCE_CODEC_TYPE_APTX)
                        .setCodecPriority(mA2dpSourceCodecPriorityAptx)
                        .build();
        codecConfigArray[2] = codecConfig;
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setCodecType(BluetoothCodecConfig.SOURCE_CODEC_TYPE_APTX_HD)
                        .setCodecPriority(mA2dpSourceCodecPriorityAptxHd)
                        .build();
        codecConfigArray[3] = codecConfig;
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setCodecType(BluetoothCodecConfig.SOURCE_CODEC_TYPE_LDAC)
                        .setCodecPriority(mA2dpSourceCodecPriorityLdac)
                        .build();
        codecConfigArray[4] = codecConfig;
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setCodecType(BluetoothCodecConfig.SOURCE_CODEC_TYPE_OPUS)
                        .setCodecPriority(mA2dpSourceCodecPriorityOpus)
                        .build();
        codecConfigArray[5] = codecConfig;
        codecConfig =
                new BluetoothCodecConfig.Builder()
                        .setExtendedCodecType(
                                new BluetoothCodecType(
                                        7, BluetoothCodecType.CODEC_ID_LHDCV5, "LHDCV5"))
                        .setCodecPriority(mA2dpSourceCodecPriorityLhdcv5)
                        .build();
        codecConfigArray[6] = codecConfig;

        return codecConfigArray;
    }

    public void switchCodecByBufferSize(
            BluetoothDevice device, boolean isLowLatency, int currentCodecType) {
        if (Flags.a2dpHandleSaReconfigInNative()) {
            throw new IllegalStateException("Reconfig is in native");
        }
        if ((isLowLatency && currentCodecType == BluetoothCodecConfig.SOURCE_CODEC_TYPE_OPUS)
                || (!isLowLatency
                        && currentCodecType != BluetoothCodecConfig.SOURCE_CODEC_TYPE_OPUS)) {
            return;
        }
        BluetoothCodecConfig[] codecConfigArray = assignCodecConfigPriorities();
        for (int i = 0; i < codecConfigArray.length; i++) {
            BluetoothCodecConfig codecConfig = codecConfigArray[i];
            if (codecConfig.getCodecType() == BluetoothCodecConfig.SOURCE_CODEC_TYPE_OPUS) {
                if (isLowLatency) {
                    codecConfig.setCodecPriority(BluetoothCodecConfig.CODEC_PRIORITY_HIGHEST);
                } else {
                    codecConfig.setCodecPriority(BluetoothCodecConfig.CODEC_PRIORITY_DISABLED);
                }
            } else {
                codecConfigArray[i] = null;
            }
        }
        mA2dpNativeInterface.setCodecConfigPreference(device, codecConfigArray);
    }
}
