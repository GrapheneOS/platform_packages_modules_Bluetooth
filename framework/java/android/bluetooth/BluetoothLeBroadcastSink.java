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

package android.bluetooth;

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.Manifest.permission.BLUETOOTH_PRIVILEGED;
import static android.Manifest.permission.BLUETOOTH_SCAN;
import static android.bluetooth.BluetoothUtils.enforcePermissionInFramework;

import static java.util.Objects.requireNonNull;

import android.annotation.CallbackExecutor;
import android.annotation.FlaggedApi;
import android.annotation.Hide;
import android.annotation.IntDef;
import android.annotation.NonNull;
import android.annotation.Nullable;
import android.annotation.RequiresNoPermission;
import android.annotation.RequiresPermission;
import android.annotation.SuppressLint;
import android.annotation.SystemApi;
import android.bluetooth.annotations.RequiresBluetoothConnectPermission;
import android.bluetooth.annotations.RequiresBluetoothScanPermission;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanSettings;
import android.content.AttributionSource;
import android.content.Context;
import android.os.IBinder;
import android.os.RemoteException;
import android.util.Log;

import com.android.bluetooth.flags.Flags;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.function.Consumer;

/**
 * This class provides the public APIs to utilize the LE Audio Broadcast Sink profile.
 *
 * <p>The LE Audio broadcast sink feature allows a device to receive and decode LE Audio broadcast
 * streams. This involves interactions between the Bluetooth stack, the Audio HAL, and the framework
 * layer which exposes the functionality to applications.
 *
 * <p>The framework API provides methods for applications to discover, connect to, and control LE
 * Audio broadcast streams. This includes functionality for:
 *
 * <ul>
 *   <li>Searching for nearby Broadcast Sources.
 *   <li>Synchronizing with Periodic Advertisements (PA) to retrieve detailed subgroup information
 *       and metadata.
 *   <li>Synchronizing to the Broadcast Isochronous Group (BIG) to start receiving broadcast audio.
 *   <li>Retrieving the current synchronization state and metadata for all tracked broadcast
 *       sources.
 * </ul>
 */
@SystemApi
@FlaggedApi(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
public final class BluetoothLeBroadcastSink implements AutoCloseable, BluetoothProfile {
    private static final String TAG = "BluetoothLeBroadcastSink";

    private static final boolean DBG = Log.isLoggable("bluetooth", Log.DEBUG);

    @Hide
    @Retention(RetentionPolicy.SOURCE)
    @IntDef(
            value = {
                BluetoothStatusCodes.SUCCESS,
                BluetoothStatusCodes.ERROR_UNKNOWN,
                BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND,
                BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED,
                BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE,
            })
    public @interface SearchStartReturnValues {}

    @Hide
    @Retention(RetentionPolicy.SOURCE)
    @IntDef(
            value = {
                BluetoothStatusCodes.SUCCESS,
                BluetoothStatusCodes.ERROR_UNKNOWN,
                BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND,
                BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED,
                BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE,
            })
    public @interface SearchStopReturnValues {}

    @Hide
    @Retention(RetentionPolicy.SOURCE)
    @IntDef(
            value = {
                BluetoothStatusCodes.SUCCESS,
                BluetoothStatusCodes.ERROR_UNKNOWN,
                BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND,
                BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED,
                BluetoothStatusCodes.ERROR_BAD_PARAMETERS,
                BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE,
                BluetoothStatusCodes.ERROR_LE_BROADCAST_DUPLICATE_SYNC_STREAM_REQUEST,
                BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST,
                BluetoothStatusCodes.ERROR_LE_BROADCAST_CODE_REQUIRED,
                BluetoothStatusCodes.ERROR_LE_BROADCAST_INVALID_BROADCAST_ID,
            })
    public @interface SyncSourceStreamReturnValues {}

    @Hide
    @Retention(RetentionPolicy.SOURCE)
    @IntDef(
            value = {
                BluetoothStatusCodes.SUCCESS,
                BluetoothStatusCodes.ERROR_UNKNOWN,
                BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND,
                BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED,
                BluetoothStatusCodes.ERROR_BAD_PARAMETERS,
                BluetoothStatusCodes.ERROR_ALREADY_IN_TARGET_STATE,
                BluetoothStatusCodes.ERROR_ANOTHER_ACTIVE_REQUEST,
            })
    public @interface UnsyncSourceStreamReturnValues {}

    private final Context mContext;
    private final BluetoothAdapter mAdapter;
    private final AttributionSource mAttributionSource;

    private IBluetoothLeBroadcastSink mService;

    private final CallbackWrapper<Callback, IBluetoothLeBroadcastSink> mCallbackWrapper;

    private final IBluetoothLeBroadcastSinkCallback mCallback = new LeBroadcastSinkNotifyCallback();

    private class LeBroadcastSinkNotifyCallback extends IBluetoothLeBroadcastSinkCallback.Stub {
        @Override
        public void onSearchStarted() {
            mCallbackWrapper.forEach((cb) -> cb.onSearchStarted());
        }

        @Override
        public void onSearchStopped(int reason) {
            mCallbackWrapper.forEach((cb) -> cb.onSearchStopped(reason));
        }

        @Override
        public void onSourceFound(@NonNull BluetoothLeBroadcastMetadata metadata) {
            if (metadata == null) {
                Log.e(TAG, "onSourceFound with null metadata");
                return;
            }
            mCallbackWrapper.forEach((cb) -> cb.onSourceFound(metadata));
        }

        @Override
        public void onSourceLost(int broadcastId) {
            mCallbackWrapper.forEach((cb) -> cb.onSourceLost(broadcastId));
        }

        @Override
        public void onSourceStreamSynced(int broadcastId, int reason) {
            mCallbackWrapper.forEach((cb) -> cb.onSourceStreamSynced(broadcastId, reason));
        }

        @Override
        public void onSourceStreamSyncFailed(int broadcastId, int reason) {
            mCallbackWrapper.forEach((cb) -> cb.onSourceStreamSyncFailed(broadcastId, reason));
        }

        @Override
        public void onSourceStreamUnsynced(int broadcastId, int reason) {
            mCallbackWrapper.forEach((cb) -> cb.onSourceStreamUnsynced(broadcastId, reason));
        }

        @Override
        public void onSourceStreamUnsyncFailed(int broadcastId, int reason) {
            mCallbackWrapper.forEach((cb) -> cb.onSourceStreamUnsyncFailed(broadcastId, reason));
        }

        @Override
        public void onSourceMetadataChanged(
                int broadcastId, BluetoothLeBroadcastMetadata metadata) {
            mCallbackWrapper.forEach((cb) -> cb.onSourceMetadataChanged(broadcastId, metadata));
        }
    }

    @SuppressWarnings("IncorrectRequiresPermissionPropagation")
    /*package*/ BluetoothLeBroadcastSink(Context context, BluetoothAdapter adapter) {
        mContext = requireNonNull(context);
        mAdapter = adapter;
        mAttributionSource = adapter.getAttributionSource();
        mService = null;

        Consumer<IBluetoothLeBroadcastSink> registerConsumer =
                (IBluetoothLeBroadcastSink service) -> {
                    try {
                        service.registerCallback(mCallback, mAttributionSource);
                    } catch (RemoteException e) {
                        Log.e(TAG, e + "\n" + Log.getStackTraceString(new Throwable()));
                    }
                };
        Consumer<IBluetoothLeBroadcastSink> unregisterConsumer =
                (IBluetoothLeBroadcastSink service) -> {
                    try {
                        service.unregisterCallback(mCallback, mAttributionSource);
                    } catch (RemoteException e) {
                        Log.e(TAG, e + "\n" + Log.getStackTraceString(new Throwable()));
                    }
                };

        mCallbackWrapper = new CallbackWrapper<>(registerConsumer, unregisterConsumer);
    }

    /**
     * Registers a callback to receive event notifications from the service.
     *
     * @param executor The executor to run the callback on.
     * @param callback The callback interface to register.
     */
    @RequiresBluetoothConnectPermission
    @RequiresPermission(allOf = {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED})
    public void registerCallback(
            @NonNull @CallbackExecutor Executor executor, @NonNull Callback callback) {
        requireNonNull(executor);
        requireNonNull(callback);
        if (DBG) Log.d(TAG, "registerCallback()");

        enforcePermissionInFramework(mContext, BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED);

        mCallbackWrapper.registerCallback(getService(), callback, executor);
    }

    /**
     * Unregisters a previously registered callback.
     *
     * @param callback The callback interface to unregister.
     */
    @RequiresBluetoothConnectPermission
    @RequiresPermission(allOf = {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED})
    public void unregisterCallback(@NonNull Callback callback) {
        requireNonNull(callback);
        if (DBG) Log.d(TAG, "unregisterCallback()");

        enforcePermissionInFramework(mContext, BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED);

        mCallbackWrapper.unregisterCallback(getService(), callback);
    }

    /**
     * Searches for LE Audio Broadcast Sources that match the given filters using default low
     * latency scan settings. This performs an Extended Advertising (EA) LE scan and will also
     * synchronize with the Periodic Advertisements.
     *
     * <p>Success will be reported through {@link Callback#onSearchStarted}. Failure detected
     * synchronously will be reported through the return value. Other errors that occur during the
     * search will be reported through {@link Callback#onSearchStopped(int)} with the corresponding
     * reason code.
     *
     * <p>Upon discovering matching sources, the detailed {@link BluetoothLeBroadcastMetadata} will
     * be reported back asynchronously through {@link
     * Callback#onSourceFound(BluetoothLeBroadcastMetadata)}.
     *
     * @param filters A list of filters to apply to the scan results.
     * @throws IllegalStateException if no callback was registered
     * @return The error code in BluetoothStatusCodes for immediate failures. Otherwise, {@link
     *     BluetoothStatusCodes#SUCCESS} when the start search request is successfully executed.
     */
    @RequiresBluetoothScanPermission
    @RequiresPermission(allOf = {BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED})
    public @SearchStartReturnValues int startSearchingForSources(
            @NonNull List<ScanFilter> filters) {
        requireNonNull(filters);
        if (mCallbackWrapper.isEmpty()) {
            throw new IllegalStateException("No callback was registered");
        }

        if (DBG) Log.d(TAG, "startSearchingForSources()");

        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND;
        }
        if (!isEnabled()) {
            return BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED;
        }
        try {
            return service.startSearchingForSources(filters, null, mAttributionSource);
        } catch (RemoteException e) {
            Log.e(TAG, e.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_UNKNOWN;
        }
    }

    /**
     * Searches for LE Audio Broadcast Sources that match the given filters with custom preferred
     * scan settings. This performs an Extended Advertising (EA) LE scan and will also synchronize
     * with the Periodic Advertisements.
     *
     * <p>Success will be reported through {@link Callback#onSearchStarted}. Failure detected
     * synchronously will be reported through the return value. Other errors that occur during the
     * search will be reported through {@link Callback#onSearchStopped(int)} with the corresponding
     * reason code.
     *
     * <p>Upon discovering matching sources, the detailed {@link BluetoothLeBroadcastMetadata} will
     * be reported back asynchronously through {@link
     * Callback#onSourceFound(BluetoothLeBroadcastMetadata)}.
     *
     * @param filters A list of filters to apply to the scan results.
     * @param preferredScanSettings The desired scan settings (from {@link ScanSettings}).
     * @throws IllegalStateException if no callback was registered
     * @return The error code in BluetoothStatusCodes for immediate failures. Otherwise, {@link
     *     BluetoothStatusCodes#SUCCESS} when the start search request is successfully executed.
     */
    @RequiresBluetoothScanPermission
    @RequiresPermission(allOf = {BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED})
    public @SearchStartReturnValues int startSearchingForSources(
            @NonNull List<ScanFilter> filters, @NonNull ScanSettings preferredScanSettings) {
        requireNonNull(filters);
        requireNonNull(preferredScanSettings);
        if (mCallbackWrapper.isEmpty()) {
            throw new IllegalStateException("No callback was registered");
        }

        if (DBG) Log.d(TAG, "startSearchingForSources()");

        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND;
        }
        if (!isEnabled()) {
            return BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED;
        }
        try {
            return service.startSearchingForSources(
                    filters, preferredScanSettings, mAttributionSource);
        } catch (RemoteException e) {
            Log.e(TAG, e.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_UNKNOWN;
        }
    }

    /**
     * Stops an ongoing active search for nearby Broadcast Sources. This effectively ceases the scan
     * started via {@link #startSearchingForSources(List)} or {@link #startSearchingForSources(List,
     * ScanSettings)}.
     *
     * <p>Success will be reported through {@link Callback#onSearchStopped(int)} with the reason
     * code {@link BluetoothStatusCodes#REASON_LOCAL_APP_REQUEST}. Failure will be detected
     * synchronously and reported through the return value.
     *
     * @throws IllegalStateException if no callback was registered
     * @return The error code in BluetoothStatusCodes for immediate failures. Otherwise, {@link
     *     BluetoothStatusCodes#SUCCESS} when the stop search request is successfully executed.
     */
    @RequiresBluetoothScanPermission
    @RequiresPermission(allOf = {BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED})
    public @SearchStopReturnValues int stopSearchingForSources() {
        if (mCallbackWrapper.isEmpty()) {
            throw new IllegalStateException("No callback was registered");
        }
        if (DBG) Log.d(TAG, "stopSearchingForSources()");

        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND;
        }
        if (!isEnabled()) {
            return BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED;
        }
        try {
            return service.stopSearchingForSources(mAttributionSource);
        } catch (RemoteException e) {
            Log.e(TAG, e.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_UNKNOWN;
        }
    }

    /**
     * Queries whether any search for nearby Broadcast Sources is currently active.
     *
     * @return true if a search is in progress, false otherwise.
     */
    @RequiresBluetoothScanPermission
    @RequiresPermission(allOf = {BLUETOOTH_SCAN, BLUETOOTH_PRIVILEGED})
    public boolean isSearchInProgress() {
        if (DBG) Log.d(TAG, "isSearchInProgress()");

        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
        } else if (isEnabled()) {
            try {
                return service.isSearchInProgress(mAttributionSource);
            } catch (RemoteException e) {
                Log.e(TAG, e.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            }
        }
        return false;
    }

    /**
     * Starts receiving the broadcast audio from the specified source by synchronizing to the
     * Broadcast Isochronous Group (BIG). This method uses the {@code broadcastId} contained within
     * the {@link BluetoothLeBroadcastSinkSettings} to identify the target source.
     *
     * <p>The behavior depends on the current state of the sink:
     *
     * <ol>
     *   <li>If the {@code broadcastId} is invalid, the call will return {@link
     *       BluetoothStatusCodes#ERROR_BAD_PARAMETERS}.
     *   <li>If the sink is already synchronized with the BIG of the **same** source, the call will
     *       return {@link BluetoothStatusCodes#ERROR_ALREADY_IN_TARGET_STATE}.
     *   <li>If the sink is already in the process of syncing with the BIG of the **same** source,
     *       or if a duplicate sync request for the same source is already pending, the call will
     *       return {@link BluetoothStatusCodes#ERROR_LE_BROADCAST_DUPLICATE_SYNC_STREAM_REQUEST}.
     *   <li>If the sink already has an active BIG operation (synchronized, syncing, leaving, or
     *       updating) or a pending sync request for a **different** source, the call will return
     *       {@link BluetoothStatusCodes#ERROR_ANOTHER_ACTIVE_REQUEST}.
     *   <li>If the target source is encrypted but the provided settings do not contain a valid
     *       Broadcast Code, the call will return {@link
     *       BluetoothStatusCodes#ERROR_LE_BROADCAST_CODE_REQUIRED}.
     *   <li>If the target source's Periodic Advertising (PA) is queued for synchronization or
     *       currently syncing, the call will queue the BIG sync settings as a pending request and
     *       execute it once the PA synchronization is successfully established, returning {@link
     *       BluetoothStatusCodes#SUCCESS}.
     *   <li>If the target source is already PA synced and the BIG is currently idle (i.e., in state
     *       {@link BluetoothLeBroadcastSinkSyncStatus#SINK_PA_STATE_SYNCED} and {@link
     *       BluetoothLeBroadcastSinkSyncStatus#SINK_BIG_STATE_IDLE}), the device will proceed to
     *       synchronize with the BIG directly and return {@link BluetoothStatusCodes#SUCCESS}.
     *   <li>If the target source's PA is idle but a cached scan result is available, the call will
     *       automatically trigger PA synchronization and queue the BIG sync request to execute once
     *       PA sync completes, returning {@link BluetoothStatusCodes#SUCCESS}.
     *   <li>If the target source is not tracked or is in the PA idle state with no cached scan
     *       result, the call will return {@link
     *       BluetoothStatusCodes#ERROR_LE_BROADCAST_INVALID_BROADCAST_ID}.
     * </ol>
     *
     * <p>Success or failure of the sync attempt (BIG Sync) will be reported through {@link
     * Callback#onSourceStreamSynced} or {@link Callback#onSourceStreamSyncFailed}. Upon success,
     * the {@link Callback#onSourceMetadataChanged} will be invoked with the updated metadata after
     * {@link Callback#onSourceStreamSynced} is called.
     *
     * @param settings The settings for the broadcast to sync.
     * @throws IllegalStateException if no callback was registered.
     * @return The error code of BluetoothStatusCodes for immediate failure. Otherwise, {@link
     *     BluetoothStatusCodes#SUCCESS} when the sync stream request is accepted (either
     *     immediately or queued).
     */
    @RequiresBluetoothConnectPermission
    @RequiresPermission(allOf = {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED})
    public @SyncSourceStreamReturnValues int syncSourceStream(
            @NonNull BluetoothLeBroadcastSinkSettings settings) {
        requireNonNull(settings);
        if (mCallbackWrapper.isEmpty()) {
            throw new IllegalStateException("No callback was registered");
        }
        if (DBG) Log.d(TAG, "syncSourceStream()");

        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND;
        }
        if (!isEnabled()) {
            return BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED;
        }
        try {
            return service.syncSourceStream(settings.getParcel(), mAttributionSource);
        } catch (RemoteException e) {
            Log.e(TAG, e.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_UNKNOWN;
        }
    }

    /**
     * Stops receiving broadcast audio from the given broadcastId. This will stop both the PA and
     * their BIG sync.
     *
     * <p>The behavior depends on the current state of the sink:
     *
     * <ol>
     *   <li>If the {@code broadcastId} is invalid, the call will return {@link
     *       BluetoothStatusCodes#ERROR_BAD_PARAMETERS}.
     *   <li>If a pending BIG sync request exists for the same {@code broadcastId}, it is canceled
     *       along with any pending PA sync requests, and the call will return {@link
     *       BluetoothStatusCodes#SUCCESS}.
     *   <li>If the BIG stream is already idle (i.e. not syncing or synced) and PA sync is active,
     *       the PA sync is unsynced and the call will return {@link BluetoothStatusCodes#SUCCESS}.
     *   <li>If the BIG stream is already idle and PA sync is not active, the call will return
     *       {@link BluetoothStatusCodes#ERROR_ALREADY_IN_TARGET_STATE}.
     *   <li>If the BIG stream is currently leaving or updating, the call will return {@link
     *       BluetoothStatusCodes#ERROR_ANOTHER_ACTIVE_REQUEST}.
     *   <li>Otherwise, it initiates the BIG sync teardown and returns {@link
     *       BluetoothStatusCodes#SUCCESS}.
     * </ol>
     *
     * <p>Success or failure of the unsync stream request will be reported through {@link
     * Callback#onSourceStreamUnsynced} or {@link Callback#onSourceStreamUnsyncFailed}. Upon
     * success, the {@link Callback#onSourceMetadataChanged} will be invoked with the updated
     * metadata after {@link Callback#onSourceStreamUnsynced} is called.
     *
     * @param broadcastId The id of the broadcast source to stop stream syncing.
     * @throws IllegalStateException if no callback was registered.
     * @return The error code of BluetoothStatusCodes for immediate failure. Otherwise, {@link
     *     BluetoothStatusCodes#SUCCESS} when the unsync stream request is accepted.
     */
    @RequiresBluetoothConnectPermission
    @RequiresPermission(allOf = {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED})
    public @UnsyncSourceStreamReturnValues int unsyncSourceStream(int broadcastId) {
        if (broadcastId < 0 || broadcastId > 0xFFFFFF) {
            return BluetoothStatusCodes.ERROR_BAD_PARAMETERS;
        }
        if (mCallbackWrapper.isEmpty()) {
            throw new IllegalStateException("No callback was registered");
        }
        if (DBG) Log.d(TAG, "unsyncSourceStream() broadcastId: " + broadcastId);

        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_PROFILE_SERVICE_NOT_BOUND;
        }
        if (!isEnabled()) {
            return BluetoothStatusCodes.ERROR_BLUETOOTH_NOT_ENABLED;
        }
        try {
            return service.unsyncSourceStream(broadcastId, mAttributionSource);
        } catch (RemoteException e) {
            Log.e(TAG, e.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            return BluetoothStatusCodes.ERROR_UNKNOWN;
        }
    }

    /**
     * Get all broadcast sources whose PA state or BIG state is not idle.
     *
     * @return list of {@link BluetoothLeBroadcastSinkSyncStatus}
     */
    @RequiresBluetoothConnectPermission
    @RequiresPermission(allOf = {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED})
    public @NonNull List<BluetoothLeBroadcastSinkSyncStatus> getSyncedSources() {
        if (DBG) Log.d(TAG, "getSyncedSources()");
        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
        } else if (isEnabled()) {
            try {
                BluetoothLeBroadcastSinkSyncStatus.InnerParcel[] parcelList =
                        service.getSyncedSources(mAttributionSource);
                List<BluetoothLeBroadcastSinkSyncStatus> syncedSources =
                        new ArrayList<>(parcelList.length);
                for (BluetoothLeBroadcastSinkSyncStatus.InnerParcel parcel : parcelList) {
                    BluetoothLeBroadcastSinkSyncStatus status =
                            BluetoothLeBroadcastSinkSyncStatus.fromParcel(parcel);
                    if (status != null) {
                        syncedSources.add(status);
                    }
                }
                return Collections.unmodifiableList(syncedSources);
            } catch (RemoteException exception) {
                Log.e(TAG, exception.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            }
        }
        return Collections.emptyList();
    }

    /**
     * Get the metadata of the given broadcastId.
     *
     * @param broadcastId the 3-byte broadcast ID
     * @return the broadcast metadata, or {@code null} if not found
     * @throws IllegalArgumentException if the broadcastId is not a 3-byte value
     */
    @RequiresBluetoothConnectPermission
    @RequiresPermission(allOf = {BLUETOOTH_CONNECT, BLUETOOTH_PRIVILEGED})
    public @Nullable BluetoothLeBroadcastMetadata getSourceMetadata(int broadcastId) {
        if (broadcastId < 0 || broadcastId > 0xFFFFFF) {
            throw new IllegalArgumentException("broadcastId is not a 3-byte value");
        }
        if (DBG) Log.d(TAG, "getSourceMetadata(" + broadcastId + ")");
        final IBluetoothLeBroadcastSink service = getService();
        if (service == null) {
            Log.w(TAG, "Proxy not attached to service");
            if (DBG) Log.d(TAG, Log.getStackTraceString(new Throwable()));
        } else if (isEnabled()) {
            try {
                return service.getSourceMetadata(broadcastId, mAttributionSource);
            } catch (RemoteException exception) {
                Log.e(TAG, exception.toString() + "\n" + Log.getStackTraceString(new Throwable()));
            }
        }
        return null;
    }

    /** {@inheritDoc} */
    @Override
    public void close() {
        if (DBG) Log.d(TAG, "close()");

        mAdapter.closeProfileProxy(this);
    }

    /**
     * This profile does not support connection states as LE Audio Broadcasts are connectionless.
     *
     * @throws UnsupportedOperationException always
     */
    @Override
    @RequiresNoPermission
    public @BluetoothProfile.BtProfileState int getConnectionState(
            @SuppressLint("InvalidNullabilityOverride") @NonNull BluetoothDevice device) {
        throw new UnsupportedOperationException("LE Audio Broadcasts are not connection-oriented.");
    }

    /**
     * This profile does not support connection states as LE Audio Broadcasts are connectionless.
     *
     * @throws UnsupportedOperationException always
     */
    @NonNull
    @Override
    @RequiresNoPermission
    public List<BluetoothDevice> getConnectedDevices() {
        throw new UnsupportedOperationException("LE Audio Broadcasts are not connection-oriented.");
    }

    /**
     * This profile does not support connection states as LE Audio Broadcasts are connectionless.
     *
     * @throws UnsupportedOperationException always
     */
    @NonNull
    @Override
    @RequiresNoPermission
    public List<BluetoothDevice> getDevicesMatchingConnectionStates(
            @SuppressLint("InvalidNullabilityOverride") @NonNull int[] states) {
        throw new UnsupportedOperationException("LE Audio Broadcasts are not connection-oriented.");
    }

    private boolean isEnabled() {
        return mAdapter.getState() == BluetoothAdapter.STATE_ON;
    }

    @Hide
    @Override
    @RequiresNoPermission
    public void onServiceConnected(IBinder service) {
        mService = IBluetoothLeBroadcastSink.Stub.asInterface(service);
        if (mService == null) {
            Log.w(TAG, "onServiceConnected: service binder interface is null");
            return;
        }
        mCallbackWrapper.registerToNewService(mService);
    }

    @Hide
    @Override
    @RequiresNoPermission
    public void onServiceDisconnected() {
        mService = null;
    }

    private IBluetoothLeBroadcastSink getService() {
        return mService;
    }

    @Hide
    @Override
    @RequiresNoPermission
    public BluetoothAdapter getAdapter() {
        return mAdapter;
    }

    /** Interface to receive updates on the status of the broadcast sink operations. */
    public interface Callback {
        @Hide
        @Retention(RetentionPolicy.SOURCE)
        @IntDef(
                value = {
                    BluetoothStatusCodes.ERROR_UNKNOWN,
                    BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
                })
        @interface SearchStopReason {}

        /**
         * Callback invoked when the implementation started searching for nearby Broadcast Sources.
         * Corresponds to a successful call to {@link #startSearchingForSources(List,
         * ScanSettings)}.
         */
        default void onSearchStarted() {}

        /**
         * Callback invoked when the implementation stopped searching for nearby Broadcast Sources.
         * Corresponds to {@link #stopSearchingForSources()}.
         *
         * @param reason The stop reason code indicating why the search has terminated.
         */
        default void onSearchStopped(@SearchStopReason int reason) {}

        /**
         * Callback invoked when a new Broadcast Source is discovered during scanning and
         * successfully synchronized with the Periodic Advertisements. Provides the complete {@link
         * BluetoothLeBroadcastMetadata} context.
         *
         * @param metadata The metadata of the newly found broadcast source.
         */
        default void onSourceFound(@NonNull BluetoothLeBroadcastMetadata metadata) {}

        /**
         * Callback invoked when a previously discovered Broadcast Source loses the Periodic
         * Advertisements synchronization, making it unavailable for connection.
         *
         * @param broadcastId The unique ID of the broadcast source that was lost.
         */
        default void onSourceLost(int broadcastId) {}

        /** Reason code indicating why the broadcast is joined. */
        @Hide
        @Retention(RetentionPolicy.SOURCE)
        @IntDef(
                value = {
                    BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
                })
        @interface SourceStreamSyncReason {}

        /**
         * Callback invoked when a broadcast is received and the audio is rendering. Corresponds to
         * {@link #syncSourceStream(BluetoothLeBroadcastSinkSettings)}.
         *
         * @param broadcastId The id of the received broadcast source.
         * @param reason The reason why the broadcast is joined.
         */
        default void onSourceStreamSynced(int broadcastId, @SourceStreamSyncReason int reason) {}

        /** Reason code indicating why joining the broadcast failed. */
        @Hide
        @Retention(RetentionPolicy.SOURCE)
        @IntDef(
                value = {
                    BluetoothStatusCodes.ERROR_UNKNOWN,
                    BluetoothStatusCodes.ERROR_TIMEOUT,
                    BluetoothStatusCodes.ERROR_LE_BROADCAST_CODE_REQUIRED,
                    BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
                })
        @interface SourceStreamSyncFailureReason {}

        /**
         * Callback invoked when a broadcast failed to be received. Corresponds to {@link
         * #syncSourceStream(BluetoothLeBroadcastSinkSettings)}.
         *
         * @param broadcastId The id of the broadcast source to be joined.
         * @param reason The reason why failed to start.
         */
        default void onSourceStreamSyncFailed(
                int broadcastId, @SourceStreamSyncFailureReason int reason) {}

        /** Reason code indicating why the broadcast receiving stopped. */
        @Hide
        @Retention(RetentionPolicy.SOURCE)
        @IntDef(
                value = {
                    BluetoothStatusCodes.ERROR_UNKNOWN,
                    BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
                    BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
                })
        @interface SourceStreamUnsyncReason {}

        /**
         * Callback invoked when Broadcast stream is stopped for a source (BIG Sync terminated).
         * Corresponds to {@link #unsyncSourceStream(int)}.
         *
         * @param broadcastId The id of the stopped broadcast source.
         * @param reason The reason why the broadcast receiving stopped.
         */
        default void onSourceStreamUnsynced(
                int broadcastId, @SourceStreamUnsyncReason int reason) {}

        /** Reason code indicating why stopping the broadcast receiving has failed. */
        @Hide
        @Retention(RetentionPolicy.SOURCE)
        @IntDef(
                value = {
                    BluetoothStatusCodes.ERROR_UNKNOWN,
                    BluetoothStatusCodes.REASON_LOCAL_APP_REQUEST,
                    BluetoothStatusCodes.ERROR_HARDWARE_GENERIC,
                })
        @interface SourceStreamUnsyncFailureReason {}

        /**
         * Callback invoked when stopping the broadcast receiving has failed. Corresponds to {@link
         * #unsyncSourceStream(int)}.
         *
         * @param broadcastId The id of the broadcast source intended to be stopped.
         * @param reason The reason why failed to stop.
         */
        default void onSourceStreamUnsyncFailed(
                int broadcastId, @SourceStreamUnsyncFailureReason int reason) {}

        /**
         * Invoked when the sink's view of the Broadcast Source's metadata has been updated.
         *
         * <p>This callback can be triggered by several events:
         *
         * <ol>
         *   <li><b>Source-Initiated Changes:</b> The Broadcast Source itself has updated its
         *       advertised metadata (e.g., Program Info, available streams). This is detected by
         *       the sink while it is synchronized with the Periodic Advertisements (PA).
         *   <li><b>Sink-Initiated Join or Leave:</b> After a successful call to {@link
         *       BluetoothLeBroadcastSink#syncSourceStream(BluetoothLeBroadcastSinkSettings)}, this
         *       callback will be invoked after {@link Callback#onSourceStreamSynced(int, int)}.
         *       Same for calling {@link BluetoothLeBroadcastSink#unsyncSourceStream(int)} and
         *       {@link Callback#onSourceStreamUnsynced(int, int)}. The provided {@code metadata}
         *       will reflect the new BIS selections (i.e., the {@code isSelected} flags within the
         *       channels will be updated).
         * </ol>
         *
         * The {@link BluetoothLeBroadcastMetadata} object passed to this callback represents the
         * most current state of the broadcast source known to the sink, including which Broadcast
         * Isochronous Streams (BIS) are currently selected by the sink. Applications should use
         * this callback to refresh their UI or internal state related to the broadcast's properties
         * and stream selections.
         *
         * <p><b>Note on Operation Results:</b> While this callback indicates a change in the
         * metadata view, applications should rely on the specific callbacks associated with sink
         * operations for success/failure confirmation:
         *
         * <ul>
         *   <li>{@link Callback#onSourceStreamSynced(int, int)} or {@link
         *       Callback#onSourceStreamSyncFailed(int, int)} for {@code syncSourceStream}.
         * </ul>
         *
         * @param broadcastId The ID of the Broadcast Source whose metadata has been updated.
         * @param metadata The complete, updated metadata for the source, including the sink's
         *     current BIS selections.
         */
        default void onSourceMetadataChanged(
                int broadcastId, @NonNull BluetoothLeBroadcastMetadata metadata) {}
    }
}
