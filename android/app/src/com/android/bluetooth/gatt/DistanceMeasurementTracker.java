/*
 * Copyright (C) 2022 The Android Open Source Project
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

package com.android.bluetooth.gatt;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.le.ChannelSoundingParams;
import android.bluetooth.le.DistanceMeasurementMethod;
import android.bluetooth.le.DistanceMeasurementParams;
import android.bluetooth.le.DistanceMeasurementResult;
import android.bluetooth.le.IDistanceMeasurementCallback;
import android.os.Handler;
import android.os.Looper;

import com.android.bluetooth.flags.Flags;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Objects;
import java.util.UUID;

/** Manages information of apps that registered distance measurement */
class DistanceMeasurementTracker {
    private static final String TAG =
            GattUtil.TAG_PREFIX + DistanceMeasurementTracker.class.getSimpleName();

    final int mAppUid;
    final BluetoothDevice mDevice;
    final String mIdentityAddress;
    final int mInterval; // Report interval in ms
    final int mSightType;
    final int mLocationType;
    final int mRole;
    final boolean mRangingDataAccessibleToResponder;
    final boolean mMovingAverageFilterEnabled;
    final IDistanceMeasurementCallback mCallback;
    private final DistanceMeasurementManager mManager;
    private final UUID mUuid;
    private final int mDuration; // Report duration in s
    private final int mMethod;

    boolean mStarted = false;
    private Handler mHandler;

    private final Deque<Double> mDistanceBuffer = new ArrayDeque<>();
    private static final int MAX_BUFFER_SIZE = 10;
    private static final double TEMPORAL_WEIGHT = 0.9;

    DistanceMeasurementTracker(
            DistanceMeasurementManager manager,
            int appUid,
            DistanceMeasurementParams params,
            String identityAddress,
            UUID uuid,
            int interval,
            IDistanceMeasurementCallback callback) {
        mManager = manager;
        mAppUid = appUid;
        mDevice = params.getDevice();
        mIdentityAddress = identityAddress;
        mUuid = uuid;
        mInterval = interval;
        mDuration = params.getDurationSeconds();
        mMethod = params.getMethodId();
        ChannelSoundingParams csParams = params.getChannelSoundingParams();
        if (csParams != null) {
            mSightType = csParams.getSightType();
            mLocationType = csParams.getLocationType();
            if (Flags.channelSoundingApiEnhancements()) {
                mRole = csParams.getRole();
                mRangingDataAccessibleToResponder = csParams.isRangingDataAccessibleToResponder();
                mMovingAverageFilterEnabled = csParams.isMovingAverageFilterEnabled();
            } else {
                mRole = ChannelSoundingParams.ROLE_INITIATOR;
                mRangingDataAccessibleToResponder = false;
                mMovingAverageFilterEnabled = false;
            }
        } else {
            mSightType = ChannelSoundingParams.SIGHT_TYPE_UNKNOWN;
            mLocationType = ChannelSoundingParams.LOCATION_TYPE_UNKNOWN;
            mRole = ChannelSoundingParams.ROLE_INITIATOR;
            mRangingDataAccessibleToResponder = false;
            mMovingAverageFilterEnabled = false;
        }
        mCallback = callback;
    }

    void startTimer(Looper looper) {
        mHandler = new Handler(looper);
        mHandler.postDelayed(
                () -> mManager.stopDistanceMeasurement(mUuid, mDevice, mMethod, true),
                mDuration * 1000L);
    }

    void cancelTimer() {
        if (mHandler != null) {
            mHandler.removeCallbacksAndMessages(null);
        }
    }

    public boolean equals(UUID uuid, String identityAddress) {
        if (!Objects.equals(mUuid, uuid)) {
            return false;
        }
        if (!Objects.equals(mIdentityAddress, identityAddress)) {
            return false;
        }
        return true;
    }

    @Override
    public boolean equals(Object o) {
        if (o == null) return false;
        if (!(o instanceof DistanceMeasurementTracker)) return false;

        final DistanceMeasurementTracker u = (DistanceMeasurementTracker) o;
        if (!Objects.equals(mIdentityAddress, u.mIdentityAddress)) {
            return false;
        }
        if (!Objects.equals(mUuid, u.mUuid)) {
            return false;
        }
        return true;
    }

    @Override
    public int hashCode() {
        return Objects.hash(mIdentityAddress, mUuid);
    }

    DistanceMeasurementResult filterResult(DistanceMeasurementResult result) {
        if (!Flags.channelSoundingApiEnhancements()
                || !mMovingAverageFilterEnabled
                || mMethod
                        != DistanceMeasurementMethod.DISTANCE_MEASUREMENT_METHOD_CHANNEL_SOUNDING) {
            return result;
        }
        if (Double.isNaN(result.getConfidenceLevel()) || result.getConfidenceLevel() == 0.0) {
            return result;
        }

        double distanceMeters = result.getResultMeters();
        double filteredDistanceMeters = movingAverage(distanceMeters);

        DistanceMeasurementResult.Builder builder =
                new DistanceMeasurementResult.Builder(
                                filteredDistanceMeters, result.getErrorMeters())
                        .setMeasurementTimestampNanos(result.getMeasurementTimestampNanos())
                        .setConfidenceLevel(result.getConfidenceLevel())
                        .setDetectedAttackLevel(result.getDetectedAttackLevel())
                        .setVelocityMetersPerSecond(result.getVelocityMetersPerSecond());

        if (Flags.includePowerAndRssiInDistanceMeasurementResult()) {
            builder.setRemoteTxPowerDbm(result.getRemoteTxPowerDbm());
            builder.setRssiDbm(result.getRssiDbm());
        }
        if (!Double.isNaN(result.getAzimuthAngle())) {
            builder.setAzimuthAngle(result.getAzimuthAngle());
            builder.setErrorAzimuthAngle(result.getErrorAzimuthAngle());
        }
        if (!Double.isNaN(result.getAltitudeAngle())) {
            builder.setAltitudeAngle(result.getAltitudeAngle());
            builder.setErrorAltitudeAngle(result.getErrorAltitudeAngle());
        }
        if (result.getDelaySpreadMeters() >= 0) {
            builder.setDelaySpreadMeters(result.getDelaySpreadMeters());
        }
        return builder.build();
    }

    private double movingAverage(double newDistance) {
        mDistanceBuffer.addLast(newDistance);
        if (mDistanceBuffer.size() > MAX_BUFFER_SIZE) {
            mDistanceBuffer.removeFirst();
        }

        double weightedSum = 0.0;
        double totalWeight = 0.0;
        int currentBufferSize = mDistanceBuffer.size();
        int index = 0;
        for (double distance : mDistanceBuffer) {
            double weight = Math.pow(TEMPORAL_WEIGHT, currentBufferSize - index - 1);
            weightedSum += distance * weight;
            totalWeight += weight;
            index++;
        }

        if (totalWeight == 0) {
            return 0.0;
        }

        double result = weightedSum / totalWeight;
        return Math.round(result * 100.0) / 100.0;
    }
}
