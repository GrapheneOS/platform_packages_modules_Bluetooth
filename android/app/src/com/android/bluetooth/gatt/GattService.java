/*
 * Copyright (C) 2017 The Android Open Source Project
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

import static android.bluetooth.BluetoothDevice.TRANSPORT_BREDR;
import static android.bluetooth.BluetoothGatt.GATT_CONNECTION_TIMEOUT;
import static android.bluetooth.BluetoothGatt.GATT_FAILURE;
import static android.bluetooth.BluetoothGatt.GATT_SUCCESS;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_ALLOWED;
import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static com.android.bluetooth.ChangeIds.DONOT_STEAL_AUDIO_ON_GATT_CONN;
import static com.android.bluetooth.Util.callbackToApp;
import static com.android.bluetooth.Util.transportToString;
import static com.android.bluetooth.gatt.ContextMap.RemoveReason.REASON_BINDER_DIED;
import static com.android.bluetooth.gatt.GattUtil.GATT_CLIENTS_PREFER_RELAX_MODE;
import static com.android.bluetooth.gatt.GattUtil.isAndroidHeadtrackerSrvcUuid;
import static com.android.bluetooth.gatt.GattUtil.isAndroidTvRemoteSrvcUuid;
import static com.android.bluetooth.gatt.GattUtil.isAppleNotificationCenterSrvcUuid;
import static com.android.bluetooth.gatt.GattUtil.isFidoSrvcUuid;
import static com.android.bluetooth.gatt.GattUtil.isHidCharUuid;
import static com.android.bluetooth.gatt.GattUtil.isHidSrvcUuid;
import static com.android.bluetooth.gatt.GattUtil.isLeAudioSrvcUuid;
import static com.android.bluetooth.gatt.GattUtil.statusToString;
import static com.android.bluetooth.util.AttributionSourceUtils.getLastAttributionTag;

import static java.util.Objects.requireNonNull;
import static java.util.Objects.requireNonNullElseGet;

import android.annotation.Nullable;
import android.app.compat.CompatChanges;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattConnectionSettings;
import android.bluetooth.BluetoothGattDatabase;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothProtoEnums;
import android.bluetooth.BluetoothStatusCodes;
import android.bluetooth.IBluetoothGattCallback;
import android.bluetooth.IBluetoothGattDatabaseCallback;
import android.bluetooth.IBluetoothGattServerCallback;
import android.bluetooth.ILeConnectionCallback;
import android.companion.CompanionDeviceManager;
import android.content.AttributionSource;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;
import android.provider.Settings;
import android.sysprop.BluetoothProperties;
import android.util.Log;

import com.android.bluetooth.ActionOnDeathRecipient;
import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AbstractionLayer;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.profile.ProfileService;
import com.android.bluetooth.util.Text;
import com.android.internal.annotations.GuardedBy;
import com.android.internal.annotations.VisibleForTesting;
import com.android.modules.utils.build.SdkLevel;

import com.google.protobuf.ByteString;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/** Provides Bluetooth Gatt profile, as a service in the Bluetooth application. */
public class GattService extends ProfileService {
    private static final String TAG = GattUtil.TAG_PREFIX + GattService.class.getSimpleName();

    private static final long RUN_SYNC_WAIT_TIME_MS = 2000L;

    @VisibleForTesting static final int GATT_CLIENT_LIMIT_PER_APP = 32;

    /** List of our registered clients. */
    private final ContextMap<IBluetoothGattCallback> mClientMap;

    /** Reliable write queue */
    private final Set<BluetoothDevice> mReliableQueue;

    static final int MAX_PENDING_NO_RESPONSE_WRITES = 10;
    @VisibleForTesting static final int PENDING_WRITE_CONN_ID_NONE = -1;

    /**
     * Set of restricted (which require a BLUETOOTH_PRIVILEGED permission) handles per connectionId.
     */
    private final Map<Integer, Set<Integer>> mRestrictedHandles = new HashMap<>();

    /**
     * HashMap used to synchronize writeCharacteristic calls mapping remote device to active
     * connection ID (connectId or PENDING_WRITE_CONN_ID_NONE).
     */
    private final HashMap<BluetoothDevice, Integer> mPendingWriteConnId = new HashMap<>();

    private final HashMap<BluetoothDevice, Integer> mPendingNoResponseWriteCounts = new HashMap<>();

    private final Map<BluetoothDevice, Integer> mCachedPeripheralLatency = new HashMap<>();

    private final CompanionDeviceManager mCompanionDeviceManager;

    /** Record data class for GATT database preloading requests */
    private static final class PreloadRequest {
        final IBluetoothGattDatabaseCallback mCallback;

        PreloadRequest(IBluetoothGattDatabaseCallback callback) {
            mCallback = callback;
        }
    }

    private final Object mPreloadLock = new Object();

    @GuardedBy("mPreloadLock")
    @Nullable
    private PreloadRequest mActivePreloadRequest = null;

    private final GattServerManager mServerManager;
    private final GattNativeInterface mNativeInterface;
    private final LeConnectionManager mLeConnectionManager;
    private final HandlerThread mGattThread;
    private final Looper mGattLooper;
    private final Handler mGattHandler;
    private final AdvertiseManager mAdvertiseManager;
    private final DistanceMeasurementManager mDistanceMeasurementManager;
    private final GattMetricsReporter mMetricsReporter;

    public GattService(
            AdapterService adapterService,
            GattNativeInterface nativeInterface,
            AdvertiseManagerNativeInterface advertiseManagerNativeInterface,
            DistanceMeasurementNativeInterface distanceMeasurementNativeInterface,
            CompanionDeviceManager companionDeviceManager) {
        this(
                adapterService,
                nativeInterface,
                advertiseManagerNativeInterface,
                distanceMeasurementNativeInterface,
                new ContextMap<>() /* mClientMap */,
                new HashSet<>() /* mReliableQueue */,
                companionDeviceManager,
                null);
    }

    @VisibleForTesting
    GattService(
            AdapterService adapterService,
            GattNativeInterface nativeInterface,
            AdvertiseManagerNativeInterface advertiseManagerNativeInterface,
            DistanceMeasurementNativeInterface distanceMeasurementNativeInterface,
            ContextMap<IBluetoothGattCallback> clientMap,
            Set<BluetoothDevice> reliableQueue,
            CompanionDeviceManager companionDeviceManager,
            @Nullable Looper gattLooper) {
        super(BluetoothProfile.GATT, adapterService);
        mClientMap = requireNonNull(clientMap);
        mReliableQueue = requireNonNull(reliableQueue);
        mCompanionDeviceManager = companionDeviceManager;
        mMetricsReporter = new GattMetricsReporter(getProfileId(), adapterService);

        Settings.Global.putInt(
                getContentResolver(), "bluetooth_sanitized_exposure_notification_supported", 1);

        mServerManager = new GattServerManager(getAdapterService(), this, mMetricsReporter);
        mLeConnectionManager = new LeConnectionManager(getAdapterService(), this, mServerManager);

        var nativeCallback =
                new GattNativeCallback(
                        getAdapterService(), this, mServerManager, mLeConnectionManager);
        mNativeInterface =
                requireNonNullElseGet(
                        nativeInterface, () -> new GattNativeInterface(nativeCallback));
        mNativeInterface.init();

        mGattThread = new HandlerThread("bluetooth-gatt");
        mGattThread.start();
        mGattLooper = requireNonNullElseGet(gattLooper, mGattThread::getLooper);
        mGattHandler = new Handler(mGattLooper);

        mAdvertiseManager =
                new AdvertiseManager(
                        getAdapterService(), this, advertiseManagerNativeInterface, mGattLooper);

        mDistanceMeasurementManager =
                new DistanceMeasurementManager(
                        getAdapterService(), this, distanceMeasurementNativeInterface, mGattLooper);
    }

    public static boolean isEnabled() {
        return BluetoothProperties.isProfileGattEnabled().orElse(true);
    }

    @Override
    protected IProfileServiceBinder initBinder() {
        return new GattServiceBinder(this);
    }

    @Override
    public void cleanup() {
        Log.i(TAG, "cleanup()");
        mGattHandler.removeCallbacksAndMessages(null);
        forceRunSyncOnGattThread(
                () -> {
                    mClientMap.clear();
                    mRestrictedHandles.clear();
                    mServerManager.cleanup();
                    mLeConnectionManager.cleanup();
                    mReliableQueue.clear();
                    mNativeInterface.cleanup();
                    mAdvertiseManager.cleanup();
                    mDistanceMeasurementManager.cleanup();
                    mGattThread.quitSafely();
                });
    }

    @Override
    public void dump(StringBuilder sb) {
        super.dump(sb);
        sb.append(Text.indent(GattUtil.dump(mAdvertiseManager, mClientMap, mServerManager), "  "));
    }

    public IBinder getBluetoothAdvertise() {
        return mAdvertiseManager.getBinder();
    }

    public IBinder getDistanceMeasurement() {
        return mDistanceMeasurementManager.getBinder();
    }

    public AdvertiseManager getAdvertiseManager() {
        return mAdvertiseManager;
    }

    CompanionDeviceManager getCompanionDeviceManager() {
        return mCompanionDeviceManager;
    }

    GattServerManager getServerManager() {
        return mServerManager;
    }

    ContextMap<IBluetoothGattCallback> getClientMap() {
        enforceGattThread();
        return mClientMap;
    }

    ContextMap<IBluetoothGattServerCallback> getServerMap() {
        enforceGattThread();
        return mServerManager.getServerMap();
    }

    Map<Integer, Set<Integer>> getRestrictedHandles() {
        enforceGattThread();
        return mRestrictedHandles;
    }

    Map<BluetoothDevice, Integer> getCachedPeripheralLatency() {
        enforceGattThread();
        return mCachedPeripheralLatency;
    }

    GattNativeInterface getNativeInterface() {
        return mNativeInterface;
    }

    public LeConnectionManager getLeConnectionManager() {
        return mLeConnectionManager;
    }

    /**************************************************************************
     * Callback functions - CLIENT
     *************************************************************************/

    void onClientRegisteredFromNative(int status, int clientIf, UUID uuid) {
        enforceGattThread();
        Log.d(
                TAG,
                ("onClientRegistered(" + statusToString(status))
                        + (", clientIf=" + clientIf + ", UUID=" + uuid + ")"));
        var app = mClientMap.getByUuid(uuid);
        if (app == null) {
            return;
        }
        var callback = app.getCallback();
        if (status != BluetoothGatt.GATT_SUCCESS) {
            mClientMap.remove(uuid, ContextMap.RemoveReason.REASON_REGISTER_FAILED);
        } else {
            app.setId(clientIf);
            var message = "Unregistering client " + app + ", callback=" + callback;
            var source = getAttributionSource();
            var died = REASON_BINDER_DIED;
            Runnable action = () -> doOnGattThread(() -> unregisterClient(callback, source, died));
            app.linkToDeath(new ActionOnDeathRecipient(TAG, message, action));
        }
        callbackToApp(() -> callback.onClientRegistered(status));
    }

    void onConnectedFromNative(
            int appId, int connId, int transport, int status, BluetoothDevice device) {
        enforceGattThread();
        Log.d(
                TAG,
                ("onConnected(): appId=" + appId + " connId=" + connId)
                        + (" transport=" + transportToString(transport))
                        + (" status=" + statusToString(status) + " device=" + device));
        int connectionState = BluetoothProtoEnums.CONNECTION_STATE_DISCONNECTED;
        if (status != BluetoothGatt.GATT_SUCCESS) {
            getAdapterService().notifyGattClientConnectFailed(appId, device);
        } else {
            mClientMap.addConnection(appId, connId, transport, device);

            // Allow one writeCharacteristic operation at a time for each connected remote device.
            synchronized (mPendingWriteConnId) {
                mPendingWriteConnId.putIfAbsent(device, PENDING_WRITE_CONN_ID_NONE);
            }
            connectionState = BluetoothProtoEnums.CONNECTION_STATE_CONNECTED;
        }

        var app = mClientMap.getById(appId);
        mMetricsReporter.logConnectionStateChange(device, appId, connectionState, status);
        if (app == null) {
            return;
        }
        final var connected = status == BluetoothGatt.GATT_SUCCESS;
        callbackToApp(
                () -> app.getLeConnectionCallback().onConnectionState(status, connected, device));
        mMetricsReporter.logConnectStatus(device, status, app.getUid());
    }

    void onDisconnectedFromNative(
            int appId, int connId, int transport, int status, BluetoothDevice device) {
        enforceGattThread();
        Log.d(
                TAG,
                ("onDisconnected(): appId=" + appId + ", connId=" + connId)
                        + (", transport=" + transportToString(transport) + ", device=" + device));
        mClientMap.removeConnection(appId, connId);
        getAdapterService().notifyGattClientDisconnect(appId, device);
        var app = mClientMap.getById(appId);
        mRestrictedHandles.remove(connId);

        // Remove the pending write connection ID and no-response write counts if no other
        // connections rely on this remote device.
        if (!mClientMap.getConnectedDevices().contains(device)) {
            synchronized (mPendingWriteConnId) {
                mPendingWriteConnId.remove(device);
                if (Flags.gattConcurrentNoResponseWrites()) {
                    mPendingNoResponseWriteCounts.remove(device);
                }
            }
        } else {
            synchronized (mPendingWriteConnId) {
                if (mPendingWriteConnId.get(device) == connId) {
                    Log.d(TAG, "onDisconnected(): Reset pendingWriteConnId for device=" + device);
                    mPendingWriteConnId.put(device, PENDING_WRITE_CONN_ID_NONE);
                }
            }
        }

        mMetricsReporter.logConnectionStateChange(
                device, appId, BluetoothProtoEnums.CONNECTION_STATE_DISCONNECTED, status);
        if (app == null) {
            return;
        }
        switch (status) {
            case 0x00 -> { // HCI_SUCCESS
                status = GATT_SUCCESS;
            }
            case 0x08 -> { // HCI_ERR_CONNECTION_TOUT
                if (Flags.correctGattErrorCode()) {
                    status = GATT_CONNECTION_TIMEOUT;
                }
            }
            case 0x16 -> { // HCI_ERR_CONN_CAUSE_LOCAL_HOST
                if (getAdapterService().getKeyMissingCount(device) > 0) {
                    Log.d(
                            TAG,
                            "onDisconnected(): disconnected due to bond loss for device=" + device);
                    status = 0x05 /* HCI_ERR_AUTH_FAILURE */;
                }
            }
            default -> {
                if (Flags.correctGattErrorCode()) {
                    Log.w(TAG, "GATT disconnected reason=" + status);
                    status = GATT_FAILURE;
                }
            }
        }
        final int disconnectStatus = status;
        callbackToApp(
                () ->
                        app.getLeConnectionCallback()
                                .onConnectionState(disconnectStatus, false, device));
        mMetricsReporter.logDisconnectSuccess(device, app.getUid());
    }

    void onServiceChangedFromNative(int connId) {
        enforceGattThread();
        Log.d(TAG, "onServiceChanged(): connId=" + connId);

        final var device = mClientMap.deviceByConnId(connId);
        if (device == null) {
            return;
        }

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }

        callbackToApp(() -> app.getCallback().onServiceChanged(device));
    }

    void onGetGattDbFromNative(int connId, List<GattDbElement> db) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.d(TAG, "onGetGattDb(): device=" + device);

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            Log.e(TAG, "onGetGattDb(): App is null");
            return;
        }

        final List<BluetoothGattService> dbOut = new ArrayList<>();
        final Set<Integer> restrictedIds = new HashSet<>();

        BluetoothGattService currSrvc = null;
        BluetoothGattCharacteristic currChar = null;
        boolean isRestrictedSrvc = false;
        boolean isHidSrvc = false;
        boolean isRestrictedChar = false;

        for (GattDbElement el : db) {
            switch (el.type) {
                case GattDbElement.TYPE_PRIMARY_SERVICE, GattDbElement.TYPE_SECONDARY_SERVICE -> {
                    Log.d(TAG, "Got service with UUID=" + el.uuid + " id=" + el.id);

                    currSrvc = new BluetoothGattService(el.uuid, el.id, el.type);
                    dbOut.add(currSrvc);
                    isRestrictedSrvc = isRestrictedSrvcUuid(el.uuid, device);
                    isHidSrvc = isHidSrvcUuid(el.uuid);
                    if (isRestrictedSrvc) {
                        restrictedIds.add(el.id);
                    }
                }
                case GattDbElement.TYPE_CHARACTERISTIC -> {
                    Log.d(TAG, "Got characteristic with UUID=" + el.uuid + " id=" + el.id);

                    currChar = new BluetoothGattCharacteristic(el.uuid, el.id, el.properties, 0);
                    currSrvc.addCharacteristic(currChar);
                    isRestrictedChar = isRestrictedSrvc || (isHidSrvc && isHidCharUuid(el.uuid));
                    if (isRestrictedChar) {
                        restrictedIds.add(el.id);
                    }
                }
                case GattDbElement.TYPE_DESCRIPTOR -> {
                    Log.d(TAG, "Got descriptor with UUID=" + el.uuid + " id=" + el.id);

                    currChar.addDescriptor(new BluetoothGattDescriptor(el.uuid, el.id, 0));
                    if (isRestrictedChar) {
                        restrictedIds.add(el.id);
                    }
                }
                case GattDbElement.TYPE_INCLUDED_SERVICE -> {
                    Log.d(
                            TAG,
                            ("Got included service with UUID=" + el.uuid)
                                    + (" id=" + el.id + " startHandle=" + el.startHandle));
                    currSrvc.addIncludedService(
                            new BluetoothGattService(el.uuid, el.startHandle, el.type));
                }
                default -> {
                    Log.e(
                            TAG,
                            ("Got unknown element with type=" + el.type)
                                    + (" and UUID=" + el.uuid + " id=" + el.id));
                }
            }
        }

        if (!restrictedIds.isEmpty()) {
            mRestrictedHandles.put(connId, restrictedIds);
        }
        // Search is complete when there was error, or nothing more to process
        callbackToApp(() -> app.getCallback().onSearchComplete(device, dbOut, 0 /* status */));
    }

    void onRegisterForNotificationsFromNative(int connId, int status, int registered, int handle) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.d(
                TAG,
                ("onRegisterForNotifications(): device=" + device)
                        + (", status=" + statusToString(status))
                        + (", registered=" + registered + ", handle=" + handle));
    }

    void onNotifyFromNative(
            int connId, BluetoothDevice device, int handle, boolean isNotify, byte[] data) {
        enforceGattThread();
        Log.v(
                TAG,
                "onNotify(): device=" + device + ", handle=" + handle + ", length=" + data.length);

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        callbackToApp(() -> app.getCallback().onNotify(device, handle, data));
    }

    void onReadCharacteristicFromNative(int connId, int status, int handle, byte[] data) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.v(
                TAG,
                ("onReadCharacteristic(): device=" + device)
                        + (", status=" + statusToString(status) + ", length=" + data.length));

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        callbackToApp(() -> app.getCallback().onCharacteristicRead(device, status, handle, data));
    }

    void onWriteCharacteristicFromNative(int connId, int status, int handle, byte[] data) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        synchronized (mPendingWriteConnId) {
            if (Flags.gattConcurrentNoResponseWrites()) {
                int noRespCount = mPendingNoResponseWriteCounts.getOrDefault(device, 0);
                if (noRespCount > 0) {
                    mPendingNoResponseWriteCounts.put(device, noRespCount - 1);
                } else {
                    Log.d(
                            TAG,
                            "onWriteCharacteristic(): Reset pendingWriteConnId for device="
                                    + device);
                    mPendingWriteConnId.put(device, PENDING_WRITE_CONN_ID_NONE);
                }
            } else {
                Log.d(
                        TAG,
                        "onWriteCharacteristic(): Reset pendingWriteConnId for device=" + device);
                mPendingWriteConnId.put(device, PENDING_WRITE_CONN_ID_NONE);
            }
        }

        Log.v(
                TAG,
                ("onWriteCharacteristic(): device=" + device)
                        + (", status=" + statusToString(status) + ", length=" + data.length));

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }

        if (!app.isCongested()) {
            callbackToApp(
                    () -> app.getCallback().onCharacteristicWrite(device, status, handle, data));
        } else {
            int queuedStatus = status;
            if (queuedStatus == BluetoothGatt.GATT_CONNECTION_CONGESTED) {
                queuedStatus = BluetoothGatt.GATT_SUCCESS;
            }
            var value = ByteString.copyFrom(data);
            app.queueCallback(new ContextApp.CallbackInfo(device, queuedStatus, handle, value));
        }
    }

    void onExecuteCompletedFromNative(int connId, int status) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.v(TAG, "onExecuteCompleted(): device=" + device + ", status=" + statusToString(status));

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        callbackToApp(() -> app.getCallback().onExecuteWrite(device, status));
    }

    void onReadDescriptorFromNative(int connId, int status, int handle, byte[] data) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.v(
                TAG,
                ("onReadDescriptor(): device=" + device)
                        + (", status=" + statusToString(status) + ", length=" + data.length));

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        callbackToApp(() -> app.getCallback().onDescriptorRead(device, status, handle, data));
    }

    void onWriteDescriptorFromNative(int connId, int status, int handle, byte[] data) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.v(
                TAG,
                ("onWriteDescriptor(): device=" + device)
                        + (", status=" + statusToString(status) + ", length=" + data.length));

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        callbackToApp(() -> app.getCallback().onDescriptorWrite(device, status, handle, data));
    }

    void onConfigureMTUFromNative(int connId, int status, int mtu) {
        enforceGattThread();
        final var device = mClientMap.deviceByConnId(connId);
        Log.d(
                TAG,
                ("onConfigureMTU(): device=" + device)
                        + (", status=" + statusToString(status) + ", mtu=" + mtu));

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        callbackToApp(() -> app.getCallback().onConfigureMTU(device, mtu, status));
    }

    void onClientCongestionFromNative(int connId, boolean congested) {
        enforceGattThread();
        Log.v(TAG, "onClientCongestion(): connId=" + connId + ", congested=" + congested);
        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }
        app.setCongested(congested);
        while (!app.isCongested()) {
            final var callbackInfo = app.popQueuedCallback();
            if (callbackInfo == null) {
                return;
            }
            callbackToApp(
                    () ->
                            app.getCallback()
                                    .onCharacteristicWrite(
                                            callbackInfo.getDevice(),
                                            callbackInfo.getStatus(),
                                            callbackInfo.getHandle(),
                                            callbackInfo.valueByteArray()));
        }
    }

    void onClientCharacteristicsUnoffloadedFromNative(int connId, int sessionId, int status) {
        enforceGattThread();
        Log.d(
                TAG,
                ("onClientCharacteristicsUnoffloadedFromNative(): connId=" + connId)
                        + (", sessionId=" + sessionId + ", status=" + status));

        BluetoothDevice device = mClientMap.deviceByConnId(connId);
        if (device == null) {
            return;
        }

        var app = mClientMap.getByConnId(connId);
        if (app == null) {
            return;
        }

        callbackToApp(
                () -> app.getCallback().onCharacteristicsUnoffloaded(device, sessionId, status));
    }

    /**************************************************************************
     * GATT Service functions - Shared CLIENT/SERVER
     *************************************************************************/

    List<BluetoothDevice> getDevicesMatchingConnectionStates(int[] states) {
        enforceGattThread();
        final Map<BluetoothDevice, Integer> deviceStates = new HashMap<>();

        // Add paired LE devices
        for (BluetoothDevice device : getAdapterService().getBondedDevices()) {
            if (getDeviceType(device) != AbstractionLayer.BT_DEVICE_TYPE_BREDR) {
                deviceStates.put(device, STATE_DISCONNECTED);
            }
        }

        // Add connected deviceStates
        final Set<BluetoothDevice> connectedDevices = new HashSet<>();
        connectedDevices.addAll(mClientMap.getConnectedDevices());
        connectedDevices.addAll(getServerMap().getConnectedDevices());

        for (BluetoothDevice device : connectedDevices) {
            if (device != null) {
                deviceStates.put(device, STATE_CONNECTED);
            }
        }

        // Create matching device sub-set
        return deviceStates.entrySet().stream()
                .filter(e -> Arrays.stream(states).anyMatch(s -> s == e.getValue()))
                .map(Map.Entry::getKey)
                .collect(Collectors.toList());
    }

    /**************************************************************************
     * GATT Service functions - CLIENT
     *************************************************************************/

    /**
     * Returns the first connection ID with a device for a particular app, if that device has a
     * bearer.
     *
     * <p>While the specifications allow for multiple bearers, and our native stack strictly can
     * allow for it, clients *try* to have a limit of one bearer with a remote device. In the case
     * there's multiple connection IDs with a device for a client app, this utility will grab the
     * first connection ID found with that device.
     */
    Integer getFirstConnectionIdForDevice(int clientIf, BluetoothDevice device) {
        final List<ContextMap.Connection> connections =
                mClientMap.getConnectionsByDevice(clientIf, device);
        return connections.isEmpty() ? null : connections.get(0).getConnId();
    }

    void registerClient(
            IBluetoothGattCallback callback,
            ILeConnectionCallback leConnectionCallback,
            boolean eattSupport,
            int transport,
            AttributionSource source) {
        enforceGattThread();
        int uid = source.getUid();
        if (mClientMap.countByAppUid(uid) >= GATT_CLIENT_LIMIT_PER_APP) {
            Log.w(TAG, "registerClient(): Failed due to too many clients");
            callbackToApp(() -> callback.onClientRegistered(BluetoothGatt.GATT_FAILURE));
            return;
        }

        String name = source.getPackageName();
        String tag = getLastAttributionTag(source);
        String myPackage = AttributionSource.myAttributionSource().getPackageName();
        if (myPackage.equals(name) && tag != null) {
            /* For clients created by Bluetooth stack, use just tag as name */
            name = tag;
        } else if (tag != null) {
            name = name + "[" + tag + "]";
        }

        final var uuid = UUID.randomUUID();
        Log.d(
                TAG,
                ("registerClient(): UUID=" + uuid + " name=" + name)
                        + (" transport=" + transportToString(transport)));
        var appName = Util.appNameOrUnknown(getAdapterService(), uid);
        mClientMap.add(uid, appName, uuid, callback, leConnectionCallback, transport, tag);
        mNativeInterface.gattClientRegisterApp(uuid, name, eattSupport);
    }

    void unregisterClient(
            IBluetoothGattCallback callback,
            AttributionSource source,
            ContextMap.RemoveReason reason) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "unregisterClient(" + callback + "): Already unregistered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.d(TAG, "unregisterClient(" + callback + "): clientIf=" + clientIf);
        for (ContextMap.Connection conn : mClientMap.getConnectionByApp(clientIf)) {
            mMetricsReporter.logDisconnectEnd(conn.getDevice(), source.getUid());
        }
        if (mClientMap.remove(clientIf, reason) == null) {
            Log.w(TAG, "Failed to remove client: clientIf=" + clientIf);
            return;
        }
        mNativeInterface.gattClientUnregisterApp(clientIf);
    }

    void clientConnect(
            IBluetoothGattCallback callback,
            BluetoothDevice device,
            BluetoothGattConnectionSettings.InnerParcel innerParcel,
            AttributionSource source) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "clientConnect(" + callback + "): App not registered");
            return;
        }
        final var tag = getLastAttributionTag(source);
        final var preferRelaxMode =
                tag != null && GATT_CLIENTS_PREFER_RELAX_MODE.stream().anyMatch(tag::endsWith);
        Log.d(
                TAG,
                ("clientConnect(): device=" + device)
                        + ("Gatt Connection Settings: " + innerParcel)
                        + (", tag=" + tag)
                        + (", preferRelaxMode=" + preferRelaxMode));
        final var clientIf = clientApp.getId();
        boolean isDirect = innerParcel.isDirectConnection();
        boolean opportunistic = innerParcel.isOpportunistic();
        int transport = innerParcel.getTransport();
        mMetricsReporter.logAppPackage(clientIf, device, source.getUid());
        mMetricsReporter.logClientForegroundInfo(source.getUid(), isDirect);
        mMetricsReporter.logConnectionStateChange(
                device, clientIf, BluetoothProtoEnums.CONNECTION_STATE_CONNECTING, -1);
        mMetricsReporter.logConnect(device, isDirect, source.getUid());
        final var packageName = source.getPackageName();
        if (packageName != null) {
            getAdapterService().addAssociatedPackage(device, packageName);
        }

        if (transport != TRANSPORT_BREDR && isDirect && !opportunistic) {
            // This logic prevents app-initiated GATT connections from hijacking an active LE
            // Audio stream, controlled by the DONOT_STEAL_AUDIO_ON_GATT_CONN compatibility flag.
            boolean disableLeAudio =
                    CompatChanges.isChangeEnabled(DONOT_STEAL_AUDIO_ON_GATT_CONN, source.getUid())
                            && SdkLevel.isAtLeastC();
            if (disableLeAudio) {
                // Notify gatt connection trigger from connectGatt to LeAudio so that It will
                // mark the device as not available for LeAudio
                Log.i(TAG, "clientConnect(): notifyDirectLeGattClientConnect");
                getAdapterService().notifyDirectLeGattClientConnect(clientIf, device);
            }
        }

        int pathlossThreshold =
                Flags.rssiThresholdForLeConnImpl()
                        ? innerParcel.getPathlossThresholdDb()
                        : BluetoothGattConnectionSettings.PATHLOSS_THRESHOLD_NOT_SET;
        int rssiThreshold =
                Flags.rssiThresholdForLeConnImpl()
                        ? innerParcel.getRssiThresholdDbm()
                        : BluetoothGattConnectionSettings.RSSI_THRESHOLD_NOT_SET;

        mNativeInterface.gattClientConnect(
                clientIf,
                device,
                device.getAddressType(),
                isDirect,
                transport,
                opportunistic,
                preferRelaxMode,
                innerParcel.isAutoMtuEnabled(),
                pathlossThreshold,
                rssiThreshold);
    }

    void preloadGattDatabase(
            BluetoothGattDatabase db,
            IBluetoothGattDatabaseCallback callback,
            AttributionSource source) {
        int uid = source.getUid();
        Log.d(TAG, "preloadGattDatabase(): db size=" + db.getElements().size() + ", uid=" + uid);

        synchronized (mPreloadLock) {
            if (mActivePreloadRequest != null) {
                Log.e(TAG, "preloadGattDatabase(): preload already in progress globally");
                try {
                    callback.onError(BluetoothGatt.GATT_FAILURE);
                } catch (RemoteException e) {
                    Log.e(TAG, "Failed to call onError", e);
                }
                return;
            }

            List<GattDbElement> elements;
            try {
                elements = GattDbUtils.toNativeElements(db.getElements());
            } catch (RuntimeException e) {
                Log.e(TAG, "Failed to map db elements", e);
                try {
                    callback.onError(BluetoothGatt.GATT_FAILURE);
                } catch (RemoteException ex) {
                    Log.e(TAG, "Failed to call onError", ex);
                }
                return;
            }

            mActivePreloadRequest = new PreloadRequest(callback);
            mNativeInterface.gattClientPreload(elements);
        }
    }

    void onGattDatabasePreloadedFromNative(int status, byte[] hash) {
        Log.d(TAG, "onGattDatabasePreloadedFromNative(): status=" + status);
        PreloadRequest request;
        synchronized (mPreloadLock) {
            request = mActivePreloadRequest;
            mActivePreloadRequest = null;
        }

        if (request != null) {
            try {
                if (status == BluetoothGatt.GATT_SUCCESS && hash != null && hash.length == 16) {
                    // The native stack returns the hash in Little Endian.
                    // We reverse it to Big Endian to match the Bluetooth Core Specification
                    // representation.
                    for (int i = 0; i < 8; i++) {
                        byte temp = hash[i];
                        hash[i] = hash[15 - i];
                        hash[15 - i] = temp;
                    }
                    request.mCallback.onGattDatabasePreloaded(hash);
                } else {
                    request.mCallback.onError(
                            status == BluetoothGatt.GATT_SUCCESS
                                    ? BluetoothGatt.GATT_FAILURE
                                    : status);
                }
            } catch (RemoteException e) {
                Log.e(TAG, "onGattDatabasePreloadedFromNative: RemoteException", e);
            }
        }
    }

    void clientDisconnect(
            IBluetoothGattCallback callback, BluetoothDevice device, AttributionSource source) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "clientDisconnect(" + callback + "): App not registered");
            return;
        }
        clientDisconnectInternal(clientApp.getId(), device, source);
    }

    private void clientDisconnectInternal(
            int clientIf, BluetoothDevice device, AttributionSource source) {
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        Log.d(TAG, "clientDisconnectInternal(): device=" + device + ", connId=" + connId);
        mMetricsReporter.logConnectionStateChange(
                device, clientIf, BluetoothProtoEnums.CONNECTION_STATE_DISCONNECTING, -1);
        mMetricsReporter.logDisconnectStart(device, source.getUid());
        getAdapterService().notifyGattClientDisconnect(clientIf, device);
        mNativeInterface.gattClientDisconnect(clientIf, device, connId != null ? connId : 0);
    }

    void refreshDevice(IBluetoothGattCallback callback, BluetoothDevice device) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "refreshDevice(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.d(TAG, "refreshDevice(): device=" + device);
        mNativeInterface.gattClientRefresh(clientIf, device);
    }

    void discoverServices(IBluetoothGattCallback callback, BluetoothDevice device) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "discoverServices(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        Log.d(TAG, "discoverServices(): device=" + device + ", connId=" + connId);

        if (connId != null) {
            mNativeInterface.gattClientSearchService(connId, true, new UUID(0, 0));
        } else {
            Log.e(TAG, "discoverServices(): No connection for " + device);
        }
    }

    void discoverServiceByUuid(IBluetoothGattCallback callback, BluetoothDevice device, UUID uuid) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "discoverServiceByUuid(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId != null) {
            mNativeInterface.gattClientDiscoverServiceByUuid(connId, uuid);
        } else {
            Log.e(TAG, "discoverServiceByUuid(): No connection for " + device);
        }
    }

    void readCharacteristic(
            IBluetoothGattCallback callback, BluetoothDevice device, int handle, int authReq) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "readCharacteristic(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.v(TAG, "readCharacteristic(" + device + ")");
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId == null) {
            Log.e(TAG, "readCharacteristic(" + device + "): No connection");
            return;
        }

        mNativeInterface.gattClientReadCharacteristic(connId, handle, authReq);
    }

    void readUsingCharacteristicUuid(
            IBluetoothGattCallback callback,
            BluetoothDevice device,
            UUID uuid,
            int startHandle,
            int endHandle,
            int authReq) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "readUsingCharacteristicUuid(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.v(TAG, "readUsingCharacteristicUuid(): device=" + device);
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId == null) {
            Log.e(TAG, "readUsingCharacteristicUuid(): No connection for " + device);
            return;
        }

        mNativeInterface.gattClientReadUsingCharacteristicUuid(
                connId, uuid, startHandle, endHandle, authReq);
    }

    int writeCharacteristic(
            IBluetoothGattCallback callback,
            BluetoothDevice device,
            int handle,
            int writeType,
            int authReq,
            byte[] value) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "writeCharacteristic(" + callback + "): App not registered");
            return BluetoothStatusCodes.ERROR_CALLBACK_NOT_REGISTERED;
        }
        final var clientIf = clientApp.getId();
        Log.v(TAG, "writeCharacteristic(" + device + ")");
        if (Flags.fixGattSignedWrite()) {
            // Native layer does not accept WRITE_TYPE_SIGNED, map to WRITE_TYPE_NO_RESPONSE
            if (writeType == BluetoothGattCharacteristic.WRITE_TYPE_SIGNED) {
                if (authReq == 0) {
                    authReq = 1; // BluetoothGatt.AUTHENTICATION_NO_MITM
                }
                writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE;
            }
        }
        if (mReliableQueue.contains(device)) {
            writeType = 3; // Prepared write
        }
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId == null) {
            Log.e(TAG, "writeCharacteristic(" + device + "): No connection");
            return BluetoothStatusCodes.ERROR_DEVICE_NOT_CONNECTED;
        }

        if (!Flags.gattConcurrentNoResponseWrites()) {
            Log.d(TAG, "writeCharacteristic(): Trying to acquire permit");
        }
        // Lock the thread until onCharacteristicWrite callback comes back.
        synchronized (mPendingWriteConnId) {
            final var pendingWriteConnId = mPendingWriteConnId.get(device);
            if (pendingWriteConnId == null) {
                Log.e(TAG, "writeCharacteristic(): Client pendingWriteConnId missed!");
                return BluetoothStatusCodes.ERROR_DEVICE_NOT_CONNECTED;
            }

            if (Flags.gattConcurrentNoResponseWrites()) {
                Log.d(TAG, "writeCharacteristic(): Checking pendingWriteConnId");
                int noRespCount = mPendingNoResponseWriteCounts.getOrDefault(device, 0);
                boolean isDeviceBusy = (pendingWriteConnId != PENDING_WRITE_CONN_ID_NONE);

                if (writeType == BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) {
                    if (isDeviceBusy || noRespCount >= MAX_PENDING_NO_RESPONSE_WRITES) {
                        Log.d(TAG, "writeCharacteristic(): No response write blocked");
                        return BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY;
                    }
                    mPendingNoResponseWriteCounts.put(device, noRespCount + 1);
                } else {
                    if (isDeviceBusy || noRespCount > 0) {
                        Log.d(TAG, "writeCharacteristic(): No pendingWriteConnId available");
                        return BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY;
                    }
                    mPendingWriteConnId.put(device, connId);
                }
            } else {
                final var success = (pendingWriteConnId == PENDING_WRITE_CONN_ID_NONE);
                if (!success) {
                    Log.d(TAG, "writeCharacteristic(): No pendingWriteConnId available");
                    return BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY;
                }
                mPendingWriteConnId.put(device, connId);
            }
        }

        mNativeInterface.gattClientWriteCharacteristic(connId, handle, writeType, authReq, value);
        return BluetoothStatusCodes.SUCCESS;
    }

    void readDescriptor(
            IBluetoothGattCallback callback, BluetoothDevice device, int handle, int authReq) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "readDescriptor(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.v(TAG, "readDescriptor(): device=" + device);

        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId == null) {
            Log.e(TAG, "readDescriptor(): No connection for " + device);
            return;
        }

        mNativeInterface.gattClientReadDescriptor(connId, handle, authReq);
    }

    int writeDescriptor(
            IBluetoothGattCallback callback,
            BluetoothDevice device,
            int handle,
            int authReq,
            byte[] value) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "writeDescriptor(" + callback + "): App not registered");
            return BluetoothStatusCodes.ERROR_CALLBACK_NOT_REGISTERED;
        }
        final var clientIf = clientApp.getId();
        Log.v(TAG, "writeDescriptor(): device=" + device);

        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId == null) {
            Log.e(TAG, "writeDescriptor(): No connection for " + device);
            return BluetoothStatusCodes.ERROR_DEVICE_NOT_CONNECTED;
        }

        mNativeInterface.gattClientWriteDescriptor(connId, handle, authReq, value);
        return BluetoothStatusCodes.SUCCESS;
    }

    void beginReliableWrite(BluetoothDevice device) {
        enforceGattThread();
        Log.d(TAG, "beginReliableWrite(): device=" + device);
        mReliableQueue.add(device);
    }

    void endReliableWrite(
            IBluetoothGattCallback callback, BluetoothDevice device, boolean execute) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "endReliableWrite(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.d(TAG, "endReliableWrite(): device=" + device + " execute=" + execute);
        mReliableQueue.remove(device);

        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId != null) {
            mNativeInterface.gattClientExecuteWrite(connId, execute);
        }
    }

    void registerForNotification(
            IBluetoothGattCallback callback, BluetoothDevice device, int handle, boolean enable) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "writeDescriptor(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.d(TAG, "registerForNotification(): device=" + device + " enable: " + enable);
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId == null) {
            Log.e(TAG, "registerForNotification(): No connection for " + device);
            return;
        }

        mNativeInterface.gattClientRegisterForNotifications(clientIf, device, handle, enable);
    }

    void configureMTU(IBluetoothGattCallback callback, BluetoothDevice device, int mtu) {
        enforceGattThread();
        var clientApp = mClientMap.getByCallbackId(callback);
        if (clientApp == null) {
            Log.w(TAG, "configureMTU(" + callback + "): App not registered");
            return;
        }
        final var clientIf = clientApp.getId();
        Log.d(TAG, "configureMTU(): device=" + device + " mtu=" + mtu);
        final var connId = getFirstConnectionIdForDevice(clientIf, device);
        if (connId != null) {
            mNativeInterface.gattClientConfigureMTU(connId, mtu);
        } else {
            Log.e(TAG, "configureMTU(): No connection for " + device);
        }
    }

    private boolean shouldBlockMessaging(BluetoothDevice device) {
        return getAdapterService()
                .getProfileManager()
                .getMapClient()
                .map(
                        mapClientService ->
                                mapClientService.getConnectionPolicy(device)
                                        != CONNECTION_POLICY_ALLOWED)
                .orElse(false);
    }

    private boolean isRestrictedSrvcUuid(final UUID uuid, BluetoothDevice device) {
        return isFidoSrvcUuid(uuid)
                || isAndroidTvRemoteSrvcUuid(uuid)
                || isLeAudioSrvcUuid(uuid)
                || isAndroidHeadtrackerSrvcUuid(uuid)
                || (isAppleNotificationCenterSrvcUuid(uuid) && shouldBlockMessaging(device));
    }

    private int getDeviceType(BluetoothDevice device) {
        int type = mNativeInterface.getDeviceType(device);
        Log.d(TAG, "getDeviceType(): device=" + device + ", type=" + type);
        return type;
    }

    void doOnGattThread(Runnable r) {
        enforceGattThreadIsNotUsed();
        if (!isAvailable()) return;
        var posted =
                mGattHandler.post(
                        () -> {
                            if (isAvailable()) {
                                r.run();
                            }
                        });
        if (!posted) {
            Log.w(TAG, "Failed to post async task\n" + Log.getStackTraceString(new Throwable()));
        }
    }

    private void forceRunSyncOnGattThread(Runnable r) {
        if (Util.isInstrumentationTestMode()) {
            r.run();
            return;
        }
        enforceGattThreadIsNotUsed();
        var future = new CompletableFuture<>();
        var posted =
                mGattHandler.postAtFrontOfQueue(
                        () -> {
                            r.run();
                            future.complete(null);
                        });
        if (!posted) {
            Log.w(TAG, "Failed to post sync task\n" + Log.getStackTraceString(new Throwable()));
            return;
        }
        try {
            future.get(RUN_SYNC_WAIT_TIME_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException | TimeoutException | ExecutionException e) {
            Log.w(TAG, "Failed to complete sync task: " + e);
        }
    }

    <T> T fetchOnGattThread(Supplier<T> supplier, T defaultValue) {
        enforceGattThreadIsNotUsed();
        if (!isAvailable()) return defaultValue;
        final var task =
                new FutureTask<>(
                        () -> {
                            if (!isAvailable()) {
                                return defaultValue;
                            }
                            return supplier.get();
                        });
        if (!mGattHandler.post(task)) {
            Log.w(TAG, "Failed to post async task\n" + Log.getStackTraceString(new Throwable()));
            return defaultValue;
        }
        try {
            return task.get(RUN_SYNC_WAIT_TIME_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException | ExecutionException | TimeoutException e) {
            Log.w(TAG, "Failed to complete fetch sync task: " + e);
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            task.cancel(true);
        }
        return defaultValue;
    }

    // TODO(b/377424060) Remove when "use internal APIs instead of framework APIs" is fixed
    boolean isOnGattThread() {
        if (Util.isInstrumentationTestMode()) return false;
        return mGattHandler.getLooper().isCurrentThread();
    }

    void enforceGattThread() {
        if (Util.isInstrumentationTestMode()) return;

        if (!mGattHandler.getLooper().isCurrentThread()) {
            throw new IllegalStateException("Not on gatt thread");
        }
    }

    private void enforceGattThreadIsNotUsed() {
        if (Util.isInstrumentationTestMode()) return;

        if (mGattHandler.getLooper().isCurrentThread()) {
            throw new IllegalStateException("Must NOT be on gatt thread");
        }
    }
}
