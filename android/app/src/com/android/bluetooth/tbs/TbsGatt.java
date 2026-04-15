/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

package com.android.bluetooth.tbs;

import static android.bluetooth.BluetoothDevice.METADATA_GTBS_CCCD;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static java.util.Objects.requireNonNull;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattServerCallback;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.State;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelUuid;
import android.util.Log;

import com.android.bluetooth.BluetoothEventLogger;
import com.android.bluetooth.Util;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.mcp.GattOpContext;
import com.android.internal.annotations.GuardedBy;
import com.android.internal.annotations.VisibleForTesting;

import com.google.protobuf.ByteString;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class TbsGatt {
    private static final String TAG = TbsGatt.class.getSimpleName();

    private static final String UUID_PREFIX = "0000";
    private static final String UUID_SUFFIX = "-0000-1000-8000-00805f9b34fb";

    /* TBS assigned uuid's */
    @VisibleForTesting static final UUID UUID_TBS = makeUuid("184B");
    public static final UUID UUID_GTBS = makeUuid("184C");
    @VisibleForTesting static final UUID UUID_BEARER_PROVIDER_NAME = makeUuid("2BB3");
    @VisibleForTesting static final UUID UUID_BEARER_UCI = makeUuid("2BB4");
    @VisibleForTesting static final UUID UUID_BEARER_TECHNOLOGY = makeUuid("2BB5");
    @VisibleForTesting static final UUID UUID_BEARER_URI_SCHEMES_SUPPORTED_LIST = makeUuid("2BB6");
    @VisibleForTesting static final UUID UUID_BEARER_LIST_CURRENT_CALLS = makeUuid("2BB9");
    private static final UUID UUID_CONTENT_CONTROL_ID = makeUuid("2BBA");
    @VisibleForTesting static final UUID UUID_STATUS_FLAGS = makeUuid("2BBB");
    @VisibleForTesting static final UUID UUID_CALL_STATE = makeUuid("2BBD");
    @VisibleForTesting static final UUID UUID_CALL_CONTROL_POINT = makeUuid("2BBE");
    private static final UUID UUID_CALL_CONTROL_POINT_OPTIONAL_OPCODES = makeUuid("2BBF");
    @VisibleForTesting static final UUID UUID_TERMINATION_REASON = makeUuid("2BC0");
    @VisibleForTesting static final UUID UUID_INCOMING_CALL = makeUuid("2BC1");
    @VisibleForTesting static final UUID UUID_CALL_FRIENDLY_NAME = makeUuid("2BC2");

    @VisibleForTesting
    static final UUID UUID_CLIENT_CHARACTERISTIC_CONFIGURATION = makeUuid("2902");

    @VisibleForTesting static final int STATUS_FLAG_INBAND_RINGTONE_ENABLED = 0x0001;
    @VisibleForTesting static final int STATUS_FLAG_SILENT_MODE_ENABLED = 0x0002;

    private static final int CALL_CONTROL_POINT_OPTIONAL_OPCODE_LOCAL_HOLD = 0x0001;
    private static final int CALL_CONTROL_POINT_OPTIONAL_OPCODE_JOIN = 0x0002;

    static final int CALL_CONTROL_POINT_OPCODE_ACCEPT = 0x00;
    static final int CALL_CONTROL_POINT_OPCODE_TERMINATE = 0x01;
    static final int CALL_CONTROL_POINT_OPCODE_LOCAL_HOLD = 0x02;
    static final int CALL_CONTROL_POINT_OPCODE_LOCAL_RETRIEVE = 0x03;
    static final int CALL_CONTROL_POINT_OPCODE_ORIGINATE = 0x04;
    static final int CALL_CONTROL_POINT_OPCODE_JOIN = 0x05;

    static final int CALL_CONTROL_POINT_RESULT_SUCCESS = 0x00;
    static final int CALL_CONTROL_POINT_RESULT_OPCODE_NOT_SUPPORTED = 0x01;
    static final int CALL_CONTROL_POINT_RESULT_OPERATION_NOT_POSSIBLE = 0x02;
    static final int CALL_CONTROL_POINT_RESULT_INVALID_CALL_INDEX = 0x03;
    static final int CALL_CONTROL_POINT_RESULT_STATE_MISMATCH = 0x04;
    static final int CALL_CONTROL_POINT_RESULT_INVALID_OUTGOING_URI = 0x06;

    private static final int LOG_NB_EVENTS = 200;

    private final Object mPendingGattOperationsLock = new Object();
    private final Map<BluetoothDevice, Integer> mStatusFlagValue = new HashMap<>();

    @GuardedBy("mPendingGattOperationsLock")
    private final Map<BluetoothDevice, List<GattOpContext>> mPendingGattOperations =
            new HashMap<>();

    private final Map<BluetoothDevice, HashMap<UUID, Short>> mCccDescriptorValues = new HashMap<>();

    private final AdapterService mAdapterService;
    private final TbsService mTbsService;
    private final Handler mHandler;
    private final BluetoothGattServerProxy mBluetoothGattServer;
    private final GattCharacteristic mBearerProviderNameCharacteristic;
    private final GattCharacteristic mBearerUciCharacteristic;
    private final GattCharacteristic mBearerTechnologyCharacteristic;
    private final GattCharacteristic mBearerUriSchemesSupportedListCharacteristic;
    private final GattCharacteristic mBearerListCurrentCallsCharacteristic;
    private final GattCharacteristic mContentControlIdCharacteristic;
    private final GattCharacteristic mStatusFlagsCharacteristic;
    private final GattCharacteristic mCallStateCharacteristic;
    private final CallControlPointCharacteristic mCallControlPointCharacteristic;
    private final GattCharacteristic mCallControlPointOptionalOpcodesCharacteristic;
    private final GattCharacteristic mTerminationReasonCharacteristic;
    private final GattCharacteristic mIncomingCallCharacteristic;
    private final GattCharacteristic mCallFriendlyNameCharacteristic;

    private Callback mCallback;
    private boolean mSilentMode = false;
    private BluetoothEventLogger mEventLogger = null;

    public abstract static class Callback {

        public abstract void onServiceAdded(boolean success);

        public abstract void onCallControlPointRequest(
                BluetoothDevice device, int opcode, byte[] args);

        /**
         * Check if device has enabled inband ringtone
         *
         * @param device device which is checked for inband ringtone availability
         * @return {@code true} if enabled, {@code false} otherwise
         */
        public abstract boolean isInbandRingtoneEnabled(BluetoothDevice device);
    }

    TbsGatt(AdapterService adapterService, TbsService tbsService) {
        this(adapterService, tbsService, new BluetoothGattServerProxy(adapterService));
    }

    @VisibleForTesting
    TbsGatt(
            AdapterService adapterService,
            TbsService tbsService,
            BluetoothGattServerProxy gattServerProxy) {
        mAdapterService = requireNonNull(adapterService);
        mTbsService = requireNonNull(tbsService);
        mBluetoothGattServer = requireNonNull(gattServerProxy);
        mHandler = new Handler(Looper.getMainLooper());

        mBearerProviderNameCharacteristic =
                new GattCharacteristic(
                        UUID_BEARER_PROVIDER_NAME,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mBearerUciCharacteristic =
                new GattCharacteristic(
                        UUID_BEARER_UCI,
                        BluetoothGattCharacteristic.PROPERTY_READ,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mBearerTechnologyCharacteristic =
                new GattCharacteristic(
                        UUID_BEARER_TECHNOLOGY,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mBearerUriSchemesSupportedListCharacteristic =
                new GattCharacteristic(
                        UUID_BEARER_URI_SCHEMES_SUPPORTED_LIST,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mBearerListCurrentCallsCharacteristic =
                new GattCharacteristic(
                        UUID_BEARER_LIST_CURRENT_CALLS,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mContentControlIdCharacteristic =
                new GattCharacteristic(
                        UUID_CONTENT_CONTROL_ID,
                        BluetoothGattCharacteristic.PROPERTY_READ,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mStatusFlagsCharacteristic =
                new GattCharacteristic(
                        UUID_STATUS_FLAGS,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mCallStateCharacteristic =
                new GattCharacteristic(
                        UUID_CALL_STATE,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mCallControlPointCharacteristic = new CallControlPointCharacteristic();
        mCallControlPointOptionalOpcodesCharacteristic =
                new GattCharacteristic(
                        UUID_CALL_CONTROL_POINT_OPTIONAL_OPCODES,
                        BluetoothGattCharacteristic.PROPERTY_READ,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mCallControlPointOptionalOpcodesCharacteristic.setValue(new byte[] {0, 0});
        mTerminationReasonCharacteristic =
                new GattCharacteristic(
                        UUID_TERMINATION_REASON, BluetoothGattCharacteristic.PROPERTY_NOTIFY, 0);
        mIncomingCallCharacteristic =
                new GattCharacteristic(
                        UUID_INCOMING_CALL,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
        mCallFriendlyNameCharacteristic =
                new GattCharacteristic(
                        UUID_CALL_FRIENDLY_NAME,
                        BluetoothGattCharacteristic.PROPERTY_READ
                                | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                        BluetoothGattCharacteristic.PERMISSION_READ_ENCRYPTED);
    }

    public boolean init(
            int ccid,
            String uci,
            List<String> uriSchemes,
            boolean isLocalHoldOpcodeSupported,
            boolean isJoinOpcodeSupported,
            String providerName,
            int technology,
            Callback callback) {
        mBearerProviderNameCharacteristic.setValue(providerName);
        mBearerTechnologyCharacteristic.setValue(new byte[] {(byte) (technology & 0xFF)});
        mBearerUciCharacteristic.setValue(uci);
        setBearerUriSchemesSupportedList(uriSchemes);
        mContentControlIdCharacteristic.setValue(ccid, BluetoothGattCharacteristic.FORMAT_UINT8, 0);
        setCallControlPointOptionalOpcodes(isLocalHoldOpcodeSupported, isJoinOpcodeSupported);
        mStatusFlagsCharacteristic.setValue(0, BluetoothGattCharacteristic.FORMAT_UINT16, 0);
        mCallback = callback;

        if (!mBluetoothGattServer.open(mGattServerCallback)) {
            Log.e(TAG, " Could not open Gatt server");
            return false;
        }

        BluetoothGattService gattService =
                new BluetoothGattService(UUID_GTBS, BluetoothGattService.SERVICE_TYPE_PRIMARY);
        gattService.addCharacteristic(mBearerProviderNameCharacteristic);
        gattService.addCharacteristic(mBearerUciCharacteristic);
        gattService.addCharacteristic(mBearerTechnologyCharacteristic);
        gattService.addCharacteristic(mBearerUriSchemesSupportedListCharacteristic);
        gattService.addCharacteristic(mBearerListCurrentCallsCharacteristic);
        gattService.addCharacteristic(mContentControlIdCharacteristic);
        gattService.addCharacteristic(mStatusFlagsCharacteristic);
        gattService.addCharacteristic(mCallStateCharacteristic);
        gattService.addCharacteristic(mCallControlPointCharacteristic);
        gattService.addCharacteristic(mCallControlPointOptionalOpcodesCharacteristic);
        gattService.addCharacteristic(mTerminationReasonCharacteristic);
        gattService.addCharacteristic(mIncomingCallCharacteristic);
        gattService.addCharacteristic(mCallFriendlyNameCharacteristic);

        mEventLogger =
                new BluetoothEventLogger(
                        LOG_NB_EVENTS, TAG + " instance (CCID= " + ccid + ") event log");
        if (!mBluetoothGattServer.addService(gattService)) {
            mEventLogger.add("Initialization failed");
            return false;
        }

        mEventLogger.add("Initialized");
        mAdapterService.registerBluetoothStateCallback(
                mAdapterService.getMainExecutor(), mBluetoothStateChangeCallback);
        return true;
    }

    public void cleanup() {
        mHandler.removeCallbacksAndMessages(null);
        mAdapterService.unregisterBluetoothStateCallback(mBluetoothStateChangeCallback);
        mBluetoothGattServer.close();
    }

    private static String tbsUuidToString(UUID uuid) {
        if (uuid.equals(UUID_BEARER_PROVIDER_NAME)) {
            return "BEARER_PROVIDER_NAME";
        } else if (uuid.equals(UUID_BEARER_UCI)) {
            return "BEARER_UCI";
        } else if (uuid.equals(UUID_BEARER_TECHNOLOGY)) {
            return "BEARER_TECHNOLOGY";
        } else if (uuid.equals(UUID_BEARER_URI_SCHEMES_SUPPORTED_LIST)) {
            return "BEARER_URI_SCHEMES_SUPPORTED_LIST";
        } else if (uuid.equals(UUID_BEARER_LIST_CURRENT_CALLS)) {
            return "BEARER_LIST_CURRENT_CALLS";
        } else if (uuid.equals(UUID_CONTENT_CONTROL_ID)) {
            return "CONTENT_CONTROL_ID";
        } else if (uuid.equals(UUID_STATUS_FLAGS)) {
            return "STATUS_FLAGS";
        } else if (uuid.equals(UUID_CALL_STATE)) {
            return "CALL_STATE";
        } else if (uuid.equals(UUID_CALL_CONTROL_POINT)) {
            return "CALL_CONTROL_POINT";
        } else if (uuid.equals(UUID_CALL_CONTROL_POINT_OPTIONAL_OPCODES)) {
            return "CALL_CONTROL_POINT_OPTIONAL_OPCODES";
        } else if (uuid.equals(UUID_TERMINATION_REASON)) {
            return "TERMINATION_REASON";
        } else if (uuid.equals(UUID_INCOMING_CALL)) {
            return "INCOMING_CALL";
        } else if (uuid.equals(UUID_CALL_FRIENDLY_NAME)) {
            return "CALL_FRIENDLY_NAME";
        } else if (uuid.equals(UUID_CLIENT_CHARACTERISTIC_CONFIGURATION)) {
            return "CLIENT_CHARACTERISTIC_CONFIGURATION";
        } else {
            return "UNKNOWN(" + uuid + ")";
        }
    }

    private void removeUuidFromMetadata(ParcelUuid charUuid, BluetoothDevice device) {
        if (Flags.tbsImproveCccHandling()) {
            throw new IllegalStateException("tbsImproveCccHandling");
        }

        final List<ParcelUuid> uuidList;
        byte[] gtbs_cccd = mAdapterService.getMetadata(device, METADATA_GTBS_CCCD);

        if ((gtbs_cccd == null) || (gtbs_cccd.length == 0)) {
            uuidList = new ArrayList<>();
        } else {
            uuidList = new ArrayList<>(Arrays.asList(Util.byteArrayToUuid(gtbs_cccd)));

            if (!uuidList.contains(charUuid)) {
                Log.v(TAG, "Characteristic CCCD already removed: " + charUuid.toString());
                return;
            }
        }

        uuidList.remove(charUuid);

        if (!mAdapterService.setMetadata(
                device,
                METADATA_GTBS_CCCD,
                Util.uuidsToByteArray(uuidList.toArray(new ParcelUuid[0])))) {
            Log.e(TAG, "Can't set CCCD for GTBS characteristic UUID: " + charUuid + ", (remove)");
        }
    }

    private void addUuidToMetadata(ParcelUuid charUuid, BluetoothDevice device) {
        if (Flags.tbsImproveCccHandling()) {
            throw new IllegalStateException("tbsImproveCccHandling");
        }

        final List<ParcelUuid> uuidList;
        byte[] gtbs_cccd = mAdapterService.getMetadata(device, METADATA_GTBS_CCCD);

        if ((gtbs_cccd == null) || (gtbs_cccd.length == 0)) {
            uuidList = new ArrayList<>();
        } else {
            uuidList = new ArrayList<>(Arrays.asList(Util.byteArrayToUuid(gtbs_cccd)));

            if (uuidList.contains(charUuid)) {
                Log.v(TAG, "Characteristic CCCD already added: " + charUuid.toString());
                return;
            }
        }

        uuidList.add(charUuid);

        if (!mAdapterService.setMetadata(
                device,
                METADATA_GTBS_CCCD,
                Util.uuidsToByteArray(uuidList.toArray(new ParcelUuid[0])))) {
            Log.e(TAG, "Can't set CCCD for GTBS characteristic UUID: " + charUuid + ", (add)");
        }
    }

    private void updateCccStorageMetadata(BluetoothDevice device) {
        HashMap<UUID, Short> characteristicsCcc = mCccDescriptorValues.get(device);
        if (characteristicsCcc == null) {
            return;
        }

        List<ParcelUuid> uuidList = new ArrayList<>();
        for (Map.Entry<UUID, Short> entry : characteristicsCcc.entrySet()) {
            if (entry.getValue() != 0) {
                uuidList.add(new ParcelUuid(entry.getKey()));
            }
        }

        if (!mAdapterService.setMetadata(
                device,
                METADATA_GTBS_CCCD,
                Util.uuidsToByteArray(uuidList.toArray(new ParcelUuid[0])))) {
            Log.e(TAG, "Can't update CCCD for " + device);
        }
    }

    @VisibleForTesting
    void setCcc(BluetoothDevice device, UUID charUuid, byte[] value) {
        HashMap<UUID, Short> characteristicCcc = mCccDescriptorValues.get(device);
        boolean updateStorage = false;
        Short newValue = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).getShort();

        if (characteristicCcc == null) {
            characteristicCcc = new HashMap<>();
            mCccDescriptorValues.put(device, characteristicCcc);
        }

        if (!characteristicCcc.containsKey(charUuid)
                || !newValue.equals(characteristicCcc.get(charUuid))) {
            characteristicCcc.put(charUuid, newValue);
            updateStorage = true;
        }

        Log.d(
                TAG,
                "setCcc, device: "
                        + device.getAddress()
                        + ", UUID: "
                        + charUuid
                        + ", value: "
                        + characteristicCcc.get(charUuid)
                        + ", updateStorage: "
                        + updateStorage);

        if (updateStorage && Flags.tbsImproveCccHandling()) {
            updateCccStorageMetadata(device);
        }
    }

    private byte[] getCccBytes(BluetoothDevice device, UUID charUuid) {
        Map<UUID, Short> characteristicCcc = mCccDescriptorValues.get(device);
        if (characteristicCcc != null) {
            ByteBuffer bb = ByteBuffer.allocate(Short.BYTES).order(ByteOrder.LITTLE_ENDIAN);
            Short ccc = characteristicCcc.get(charUuid);
            if (ccc != null) {
                bb.putShort(characteristicCcc.get(charUuid));
                return bb.array();
            }
        }

        return BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE;
    }

    /** Class that handles GATT characteristic notifications */
    private class BluetoothGattCharacteristicNotifier {
        int setSubscriptionConfiguration(BluetoothDevice device, UUID uuid, byte[] configuration) {
            setCcc(device, uuid, configuration);

            return BluetoothGatt.GATT_SUCCESS;
        }

        byte[] getSubscriptionConfiguration(BluetoothDevice device, UUID uuid) {
            return getCccBytes(device, uuid);
        }

        boolean isSubscribed(BluetoothDevice device, UUID uuid) {
            return Arrays.equals(
                    getCccBytes(device, uuid), BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);
        }

        private void notifyCharacteristicChanged(
                BluetoothDevice device, BluetoothGattCharacteristic characteristic, byte[] value) {
            if (getDeviceAuthorization(device) != BluetoothDevice.ACCESS_ALLOWED) return;
            if (value == null) return;
            mBluetoothGattServer.notifyCharacteristicChanged(device, characteristic, false, value);
        }

        private void notifyCharacteristicChanged(
                BluetoothDevice device, BluetoothGattCharacteristic characteristic) {
            if (getDeviceAuthorization(device) != BluetoothDevice.ACCESS_ALLOWED) return;

            mBluetoothGattServer.notifyCharacteristicChanged(device, characteristic, false);
        }

        void notifyWithValue(
                BluetoothDevice device, BluetoothGattCharacteristic characteristic, byte[] value) {
            if (isSubscribed(device, characteristic.getUuid())) {
                notifyCharacteristicChanged(device, characteristic, value);
            }
        }

        void notify(BluetoothDevice device, BluetoothGattCharacteristic characteristic) {
            if (isSubscribed(device, characteristic.getUuid())) {
                notifyCharacteristicChanged(device, characteristic);
            }
        }

        void notifyAll(BluetoothGattCharacteristic characteristic) {
            for (BluetoothDevice device : mCccDescriptorValues.keySet()) {
                notify(device, characteristic);
            }
        }
    }

    /** Wrapper class for BluetoothGattCharacteristic */
    private class GattCharacteristic extends BluetoothGattCharacteristic {

        final BluetoothGattCharacteristicNotifier mNotifier;

        GattCharacteristic(UUID uuid, int properties, int permissions) {
            super(uuid, properties, permissions);
            if ((properties & BluetoothGattCharacteristic.PROPERTY_NOTIFY) != 0) {
                mNotifier = new BluetoothGattCharacteristicNotifier();
                addDescriptor(new ClientCharacteristicConfigurationDescriptor());
            } else {
                mNotifier = null;
            }
        }

        byte[] getSubscriptionConfiguration(BluetoothDevice device, UUID uuid) {
            return mNotifier.getSubscriptionConfiguration(device, uuid);
        }

        int setSubscriptionConfiguration(BluetoothDevice device, UUID uuid, byte[] configuration) {
            return mNotifier.setSubscriptionConfiguration(device, uuid, configuration);
        }

        private boolean isNotifiable() {
            return mNotifier != null;
        }

        @Override
        public boolean setValue(byte[] value) {
            boolean success = super.setValue(value);
            if (success && isNotifiable()) {
                mNotifier.notifyAll(this);
            }

            return success;
        }

        @Override
        public boolean setValue(int value, int formatType, int offset) {
            boolean success = super.setValue(value, formatType, offset);
            if (success && isNotifiable()) {
                mNotifier.notifyAll(this);
            }

            return success;
        }

        @Override
        public boolean setValue(String value) {
            boolean success = super.setValue(value);
            if (success && isNotifiable()) {
                mNotifier.notifyAll(this);
            }

            return success;
        }

        boolean setValueNoNotify(byte[] value) {
            return super.setValue(value);
        }

        boolean notifyWithValue(BluetoothDevice device, byte[] value) {
            if (isNotifiable()) {
                mNotifier.notifyWithValue(device, this, value);
                return true;
            }
            return false;
        }

        void notify(BluetoothDevice device) {
            if (isNotifiable() && super.getValue() != null) {
                mNotifier.notify(device, this);
            }
        }

        boolean clearValue(boolean notify) {
            boolean success = super.setValue(new byte[0]);
            if (success && notify && isNotifiable()) {
                mNotifier.notifyAll(this);
            }

            return success;
        }

        void handleWriteRequest(
                BluetoothDevice device, int requestId, boolean responseNeeded, byte[] value) {
            if (responseNeeded) {
                mBluetoothGattServer.sendResponse(
                        device, requestId, BluetoothGatt.GATT_FAILURE, 0, value);
            }
        }
    }

    private class CallControlPointCharacteristic extends GattCharacteristic {

        CallControlPointCharacteristic() {
            super(
                    UUID_CALL_CONTROL_POINT,
                    PROPERTY_WRITE | PROPERTY_WRITE_NO_RESPONSE | PROPERTY_NOTIFY,
                    PERMISSION_WRITE_ENCRYPTED);
        }

        @Override
        public void handleWriteRequest(
                BluetoothDevice device, int requestId, boolean responseNeeded, byte[] value) {
            int status;
            if (value.length < 2) {
                // at least opcode is required and value is at least 1 byte
                status = BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH;
            } else {
                status = BluetoothGatt.GATT_SUCCESS;
            }

            if (responseNeeded) {
                mBluetoothGattServer.sendResponse(device, requestId, status, 0, value);
            }

            if (status != BluetoothGatt.GATT_SUCCESS) {
                return;
            }

            int opcode = (int) value[0];
            mCallback.onCallControlPointRequest(
                    device, opcode, Arrays.copyOfRange(value, 1, value.length));
        }

        void setResult(
                BluetoothDevice device, int requestedOpcode, int callIndex, int requestResult) {
            byte[] value = new byte[3];
            value[0] = (byte) (requestedOpcode);
            value[1] = (byte) (callIndex);
            value[2] = (byte) (requestResult);

            super.setValueNoNotify(value);

            // to avoid sending control point notification before write response
            mHandler.post(() -> mNotifier.notify(device, this));
        }
    }

    private class ClientCharacteristicConfigurationDescriptor extends BluetoothGattDescriptor {

        ClientCharacteristicConfigurationDescriptor() {
            super(
                    UUID_CLIENT_CHARACTERISTIC_CONFIGURATION,
                    PERMISSION_WRITE_ENCRYPTED | PERMISSION_READ_ENCRYPTED);
        }

        byte[] getValue(BluetoothDevice device) {
            GattCharacteristic characteristic = (GattCharacteristic) getCharacteristic();
            byte[] value =
                    characteristic.getSubscriptionConfiguration(device, characteristic.getUuid());
            if (value == null) {
                return BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE;
            }

            return value;
        }

        int setValue(BluetoothDevice device, byte[] value) {
            GattCharacteristic characteristic = (GattCharacteristic) getCharacteristic();
            int properties = characteristic.getProperties();

            if (value.length != 2) {
                return BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH;

            } else if ((!Arrays.equals(value, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                            && !Arrays.equals(
                                    value, BluetoothGattDescriptor.ENABLE_INDICATION_VALUE)
                            && !Arrays.equals(
                                    value, BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE))
                    || ((properties & BluetoothGattCharacteristic.PROPERTY_NOTIFY) == 0
                            && Arrays.equals(
                                    value, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE))
                    || ((properties & BluetoothGattCharacteristic.PROPERTY_INDICATE) == 0
                            && Arrays.equals(
                                    value, BluetoothGattDescriptor.ENABLE_INDICATION_VALUE))) {
                return BluetoothGatt.GATT_FAILURE;
            }

            if (!Flags.tbsImproveCccHandling()) {
                if (Arrays.equals(value, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)) {
                    addUuidToMetadata(new ParcelUuid(characteristic.getUuid()), device);
                } else if (Arrays.equals(
                        value, BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)) {
                    removeUuidFromMetadata(new ParcelUuid(characteristic.getUuid()), device);
                } else {
                    Log.e(TAG, "Not handled CCC value: " + Arrays.toString(value));
                }
            }

            return characteristic.setSubscriptionConfiguration(
                    device, characteristic.getUuid(), value);
        }
    }

    public boolean setBearerProviderName(String providerName) {
        return mBearerProviderNameCharacteristic.setValue(providerName);
    }

    public boolean setBearerTechnology(int technology) {
        return mBearerTechnologyCharacteristic.setValue(
                technology, BluetoothGattCharacteristic.FORMAT_UINT8, 0);
    }

    public boolean setBearerUriSchemesSupportedList(List<String> bearerUriSchemesSupportedList) {
        return mBearerUriSchemesSupportedListCharacteristic.setValue(
                String.join(",", bearerUriSchemesSupportedList));
    }

    public boolean setCallState(Map<Integer, TbsCall> callsList) {
        Log.d(TAG, "setCallState: callsList=" + callsList);
        int i = 0;
        byte[] value = new byte[callsList.size() * 3];
        for (Map.Entry<Integer, TbsCall> entry : callsList.entrySet()) {
            TbsCall call = entry.getValue();
            value[i++] = (byte) (entry.getKey() & 0xff);
            value[i++] = (byte) (call.getState() & 0xff);
            value[i++] = (byte) (call.getFlags() & 0xff);
        }

        return mCallStateCharacteristic.setValue(value);
    }

    public boolean setBearerListCurrentCalls(Map<Integer, TbsCall> callsList) {
        Log.d(TAG, "setBearerListCurrentCalls: callsList=" + callsList);
        final int listItemLengthMax = Byte.MAX_VALUE;

        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        for (Map.Entry<Integer, TbsCall> entry : callsList.entrySet()) {
            TbsCall call = entry.getValue();
            if (call == null) {
                Log.w(TAG, "setBearerListCurrentCalls: call is null");
                continue;
            }

            int uri_len = 0;
            if (call.getUri() != null) {
                uri_len = call.getUri().getBytes().length;
            }

            int listItemLength = Math.min(listItemLengthMax, 3 + uri_len);
            stream.write((byte) (listItemLength & 0xff));
            stream.write((byte) (entry.getKey() & 0xff));
            stream.write((byte) (call.getState() & 0xff));
            stream.write((byte) (call.getFlags() & 0xff));
            if (uri_len > 0) {
                stream.write(call.getUri().getBytes(), 0, listItemLength - 3);
            }
        }

        return mBearerListCurrentCallsCharacteristic.setValue(stream.toByteArray());
    }

    private boolean updateStatusFlags(BluetoothDevice device, int valueInt) {
        /* uint16_t */
        byte[] value = new byte[2];
        value[0] = (byte) (valueInt & 0xFF);
        value[1] = (byte) ((valueInt >> 8) & 0xFF);
        return mStatusFlagsCharacteristic.notifyWithValue(device, value);
    }

    private boolean updateStatusFlagsInbandRingtone(BluetoothDevice device, boolean set) {
        boolean entryExist = mStatusFlagValue.containsKey(device);
        if (entryExist
                && (((mStatusFlagValue.get(device) & STATUS_FLAG_INBAND_RINGTONE_ENABLED) != 0)
                        == set)) {
            Log.i(TAG, "Inband ringtone mode already set for " + device);
            return false;
        }

        Integer valueInt = entryExist ? mStatusFlagValue.get(device) : 0;

        if (set) {
            valueInt |= STATUS_FLAG_INBAND_RINGTONE_ENABLED;
        } else {
            valueInt &= ~STATUS_FLAG_INBAND_RINGTONE_ENABLED;
        }

        if (entryExist) {
            mStatusFlagValue.replace(device, valueInt);
        } else {
            mStatusFlagValue.put(device, valueInt);
        }
        return updateStatusFlags(device, valueInt);
    }

    private boolean updateStatusFlagsSilentMode(boolean set) {
        mSilentMode = set;
        for (BluetoothDevice device : mCccDescriptorValues.keySet()) {
            boolean entryExist = mStatusFlagValue.containsKey(device);
            if (entryExist
                    && (((mStatusFlagValue.get(device) & STATUS_FLAG_SILENT_MODE_ENABLED) != 0)
                            == set)) {
                Log.i(TAG, "Silent mode already set for " + device);
                continue;
            }

            Integer valueInt = entryExist ? mStatusFlagValue.get(device) : 0;

            if (set) {
                valueInt |= STATUS_FLAG_SILENT_MODE_ENABLED;
            } else {
                valueInt &= ~STATUS_FLAG_SILENT_MODE_ENABLED;
            }

            if (entryExist) {
                mStatusFlagValue.replace(device, valueInt);
            } else {
                mStatusFlagValue.put(device, valueInt);
            }
            updateStatusFlags(device, valueInt);
        }
        return true;
    }

    /**
     * Set inband ringtone for the device. When set, notification will be sent to given device.
     *
     * @param device device for which inband ringtone has been set
     * @return true, when notification has been sent, false otherwise
     */
    public boolean setInbandRingtoneFlag(BluetoothDevice device) {
        return updateStatusFlagsInbandRingtone(device, true);
    }

    /**
     * Clear inband ringtone for the device. When set, notification will be sent to given device.
     *
     * @param device device for which inband ringtone has been cleared
     * @return true, when notification has been sent, false otherwise
     */
    public boolean clearInbandRingtoneFlag(BluetoothDevice device) {
        return updateStatusFlagsInbandRingtone(device, false);
    }

    public boolean setSilentModeFlag() {
        return updateStatusFlagsSilentMode(true);
    }

    public boolean clearSilentModeFlag() {
        return updateStatusFlagsSilentMode(false);
    }

    private void setCallControlPointOptionalOpcodes(
            boolean isLocalHoldOpcodeSupported, boolean isJoinOpcodeSupported) {
        int valueInt = 0;
        if (isLocalHoldOpcodeSupported) {
            valueInt |= CALL_CONTROL_POINT_OPTIONAL_OPCODE_LOCAL_HOLD;
        }
        if (isJoinOpcodeSupported) {
            valueInt |= CALL_CONTROL_POINT_OPTIONAL_OPCODE_JOIN;
        }

        mCallControlPointOptionalOpcodesCharacteristic.setValue(
                valueInt, BluetoothGattCharacteristic.FORMAT_UINT16, 0);
    }

    public boolean setTerminationReason(int callIndex, int terminationReason) {
        Log.d(
                TAG,
                "setTerminationReason: callIndex="
                        + callIndex
                        + " terminationReason="
                        + terminationReason);
        byte[] value = new byte[2];
        value[0] = (byte) (callIndex & 0xff);
        value[1] = (byte) (terminationReason & 0xff);

        return mTerminationReasonCharacteristic.setValue(value);
    }

    public Integer getIncomingCallIndex() {
        byte[] value = mIncomingCallCharacteristic.getValue();
        if (value == null || value.length == 0) {
            return null;
        }

        return (int) value[0];
    }

    public boolean setIncomingCall(int callIndex, String uri) {
        Log.d(
                TAG,
                ("setIncomingCall: callIndex=" + callIndex)
                        + (" uri=" + (uri == null ? "null" : Uri.parse(uri).toSafeString())));
        int uri_len = 0;
        if (uri != null) {
            uri_len = uri.length();
            if (uri_len >= bluetooth.constants.Core.GATT_MAX_ATTR_LEN) {
                uri_len = bluetooth.constants.Core.GATT_MAX_ATTR_LEN - 1;
            }
        }

        byte[] value = new byte[uri_len + 1];
        value[0] = (byte) (callIndex & 0xff);

        if (uri_len > 0) {
            System.arraycopy(uri.getBytes(), 0, value, 1, uri_len);
        }

        return mIncomingCallCharacteristic.setValue(value);
    }

    public boolean clearIncomingCall() {
        Log.d(TAG, "clearIncomingCall");
        return mIncomingCallCharacteristic.clearValue(false);
    }

    public boolean setCallFriendlyName(int callIndex, String callFriendlyName) {
        Log.d(
                TAG,
                "setCallFriendlyName: callIndex="
                        + callIndex
                        + "callFriendlyName="
                        + callFriendlyName);
        int name_len = callFriendlyName.length();
        if (name_len >= bluetooth.constants.Core.GATT_MAX_ATTR_LEN) {
            name_len = bluetooth.constants.Core.GATT_MAX_ATTR_LEN - 1;
        }
        byte[] value = new byte[name_len + 1];
        value[0] = (byte) (callIndex & 0xff);
        System.arraycopy(callFriendlyName.getBytes(), 0, value, 1, name_len);

        return mCallFriendlyNameCharacteristic.setValue(value);
    }

    public Integer getCallFriendlyNameIndex() {
        byte[] value = mCallFriendlyNameCharacteristic.getValue();
        if (value == null || value.length == 0) {
            return null;
        }

        return (int) value[0];
    }

    public boolean clearFriendlyName() {
        Log.d(TAG, "clearFriendlyName");
        return mCallFriendlyNameCharacteristic.clearValue(false);
    }

    public void setCallControlPointResult(
            BluetoothDevice device, int requestedOpcode, int callIndex, int requestResult) {
        Log.d(
                TAG,
                "setCallControlPointResult: device="
                        + device
                        + " requestedOpcode="
                        + requestedOpcode
                        + " callIndex="
                        + callIndex
                        + " requestResult="
                        + requestResult);
        mCallControlPointCharacteristic.setResult(
                device, requestedOpcode, callIndex, requestResult);
    }

    private static UUID makeUuid(String uuid16) {
        return UUID.fromString(UUID_PREFIX + uuid16 + UUID_SUFFIX);
    }

    private void restoreCccValuesForStoredDevices() {
        BluetoothGattService gattService = mBluetoothGattServer.getService(UUID_GTBS);
        if (gattService == null) {
            Log.e(TAG, "gattService is null, return");
            return;
        }

        for (BluetoothDevice device : mAdapterService.getBondedDevices()) {
            byte[] gtbs_cccd = mAdapterService.getMetadata(device, METADATA_GTBS_CCCD);

            if ((gtbs_cccd == null) || (gtbs_cccd.length == 0)) {
                Log.v(TAG, "restoreCccValuesForStoredDevices:  no stored CCC for " + device);
                continue;
            }

            List<ParcelUuid> uuidList = Arrays.asList(Util.byteArrayToUuid(gtbs_cccd));

            /* Restore CCCD values for device */
            for (ParcelUuid uuid : uuidList) {
                BluetoothGattCharacteristic characteristic =
                        gattService.getCharacteristic(uuid.getUuid());
                if (characteristic == null) {
                    Log.e(TAG, "Invalid UUID stored in metadata: " + uuid.toString());
                    continue;
                }

                BluetoothGattDescriptor descriptor =
                        characteristic.getDescriptor(UUID_CLIENT_CHARACTERISTIC_CONFIGURATION);
                if (descriptor == null) {
                    Log.e(TAG, "Invalid characteristic, does not include CCCD");
                    continue;
                }

                descriptor.setValue(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);

                if (Flags.tbsImproveCccHandling()) {
                    HashMap<UUID, Short> characteristicsCcc = mCccDescriptorValues.get(device);
                    if (characteristicsCcc == null) {
                        characteristicsCcc = new HashMap<>();
                        mCccDescriptorValues.put(device, characteristicsCcc);
                    }
                    characteristicsCcc.put(uuid.getUuid(), (short) 1);
                }
            }
        }
    }

    private final AdapterService.BluetoothStateCallback mBluetoothStateChangeCallback =
            (prevState, newState) -> {
                Log.v(
                        TAG,
                        "onBluetoothStateChange: state=" + BluetoothAdapter.nameForState(newState));
                if (newState == State.ON) {
                    restoreCccValuesForStoredDevices();
                }
            };

    private int getDeviceAuthorization(BluetoothDevice device) {
        return mTbsService.getDeviceAuthorization(device);
    }

    @SuppressWarnings("EnumOrdinal")
    private void onRejectedAuthorizationGattOperation(BluetoothDevice device, GattOpContext op) {
        final UUID charUuid =
                (op.characteristic() != null
                        ? op.characteristic().getUuid()
                        : (op.descriptor() != null
                                ? op.descriptor().getCharacteristic().getUuid()
                                : null));
        mEventLogger.logw(
                TAG,
                "onRejectedAuthorizationGattOperation device: "
                        + device
                        + ", opcode= "
                        + op.operation()
                        + ", characteristic= "
                        + (charUuid != null ? tbsUuidToString(charUuid) : "UNKNOWN"));

        switch (op.operation()) {
            case READ_CHARACTERISTIC, READ_DESCRIPTOR -> {
                mBluetoothGattServer.sendResponse(
                        device,
                        op.requestId(),
                        BluetoothGatt.GATT_INSUFFICIENT_AUTHORIZATION,
                        op.offset(),
                        null);
            }
            case WRITE_CHARACTERISTIC -> {
                if (op.responseNeeded()) {
                    mBluetoothGattServer.sendResponse(
                            device,
                            op.requestId(),
                            BluetoothGatt.GATT_INSUFFICIENT_AUTHORIZATION,
                            op.offset(),
                            null);
                } else {
                    // In case of control point operations we can send an application error code
                    if (op.characteristic().getUuid().equals(UUID_CALL_CONTROL_POINT)) {
                        setCallControlPointResult(
                                device,
                                op.operation().ordinal(),
                                0,
                                TbsGatt.CALL_CONTROL_POINT_RESULT_OPERATION_NOT_POSSIBLE);
                    }
                }
            }
            case WRITE_DESCRIPTOR -> {
                if (op.responseNeeded()) {
                    mBluetoothGattServer.sendResponse(
                            device,
                            op.requestId(),
                            BluetoothGatt.GATT_INSUFFICIENT_AUTHORIZATION,
                            op.offset(),
                            null);
                }
            }
        }
    }

    private void onUnauthorizedCharRead(BluetoothDevice device, GattOpContext op) {
        final UUID charUuid = op.characteristic().getUuid();
        boolean allowToReadRealValue = false;
        byte[] buffer = null;

        /* Allow only some information to be disclosed at this stage. */
        if (charUuid.equals(UUID_BEARER_PROVIDER_NAME)) {
            ByteBuffer bb = ByteBuffer.allocate(0).order(ByteOrder.LITTLE_ENDIAN);
            bb.put("".getBytes());
            buffer = bb.array();

        } else if (charUuid.equals(UUID_BEARER_UCI)) {
            buffer = "E.164".getBytes();

        } else if (charUuid.equals(UUID_BEARER_TECHNOLOGY)) {
            allowToReadRealValue = true;

        } else if (charUuid.equals(UUID_BEARER_URI_SCHEMES_SUPPORTED_LIST)) {
            ByteBuffer bb = ByteBuffer.allocate(0).order(ByteOrder.LITTLE_ENDIAN);
            bb.put("".getBytes());
            buffer = bb.array();

        } else if (charUuid.equals(UUID_BEARER_LIST_CURRENT_CALLS)) {
            ByteBuffer bb = ByteBuffer.allocate(0).order(ByteOrder.LITTLE_ENDIAN);
            bb.put("".getBytes());
            buffer = bb.array();

        } else if (charUuid.equals(UUID_CONTENT_CONTROL_ID)) {
            allowToReadRealValue = true;

        } else if (charUuid.equals(UUID_STATUS_FLAGS)) {
            allowToReadRealValue = true;

        } else if (charUuid.equals(UUID_CALL_STATE)) {
            ByteBuffer bb = ByteBuffer.allocate(0).order(ByteOrder.LITTLE_ENDIAN);
            bb.put("".getBytes());
            buffer = bb.array();

        } else if (charUuid.equals(UUID_CALL_CONTROL_POINT)) {
            // No read is available on this characteristic

        } else if (charUuid.equals(UUID_CALL_CONTROL_POINT_OPTIONAL_OPCODES)) {
            ByteBuffer bb = ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN);
            bb.putShort((short) 0x0000);
            buffer = bb.array();

        } else if (charUuid.equals(UUID_TERMINATION_REASON)) {
            // No read is available on this characteristic

        } else if (charUuid.equals(UUID_INCOMING_CALL)) {
            ByteBuffer bb = ByteBuffer.allocate(0).order(ByteOrder.LITTLE_ENDIAN);
            bb.put("".getBytes());
            buffer = bb.array();

        } else if (charUuid.equals(UUID_CALL_FRIENDLY_NAME)) {
            ByteBuffer bb = ByteBuffer.allocate(1).order(ByteOrder.LITTLE_ENDIAN);
            bb.put((byte) 0x00);
            buffer = bb.array();
        }

        if (allowToReadRealValue) {
            if (op.characteristic().getValue() != null) {
                buffer =
                        Arrays.copyOfRange(
                                op.characteristic().getValue(),
                                op.offset(),
                                op.characteristic().getValue().length);
            }
        }

        if (buffer != null) {
            mBluetoothGattServer.sendResponse(
                    device, op.requestId(), BluetoothGatt.GATT_SUCCESS, op.offset(), buffer);
        } else {
            mEventLogger.loge(
                    TAG, "Missing characteristic value for char: " + tbsUuidToString(charUuid));
            mBluetoothGattServer.sendResponse(
                    device,
                    op.requestId(),
                    BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH,
                    op.offset(),
                    buffer);
        }
    }

    private void onUnauthorizedGattOperation(BluetoothDevice device, GattOpContext op) {
        final UUID charUuid =
                (op.characteristic() != null
                        ? op.characteristic().getUuid()
                        : (op.descriptor() != null
                                ? op.descriptor().getCharacteristic().getUuid()
                                : null));
        mEventLogger.logw(
                TAG,
                "onUnauthorizedGattOperation device: "
                        + device
                        + ", opcode= "
                        + op.operation()
                        + ", characteristic= "
                        + (charUuid != null ? tbsUuidToString(charUuid) : "UNKNOWN"));

        switch (op.operation()) {
            /* Allow not yet authorized devices to subscribe for notifications */
            case READ_DESCRIPTOR -> {
                byte[] value = getCccBytes(device, op.descriptor().getCharacteristic().getUuid());
                final int status;

                if (value.length < op.offset()) {
                    Log.e(
                            TAG,
                            ("Wrong offset read for: "
                                            + op.descriptor().getCharacteristic().getUuid())
                                    + (": offset " + op.offset())
                                    + (", total len: " + value.length));
                    status = BluetoothGatt.GATT_INVALID_OFFSET;
                    value = new byte[] {};
                } else {
                    value = Arrays.copyOfRange(value, op.offset(), value.length);
                    status = BluetoothGatt.GATT_SUCCESS;
                }

                mBluetoothGattServer.sendResponse(
                        device, op.requestId(), status, op.offset(), value);
            }
            case WRITE_DESCRIPTOR -> {
                final int status;

                if (op.preparedWrite()) {
                    status = BluetoothGatt.GATT_FAILURE;
                } else if (op.offset() > 0) {
                    status = BluetoothGatt.GATT_INVALID_OFFSET;
                } else if (op.value().toByteArray().length != 2) {
                    status = BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH;
                } else {
                    status = BluetoothGatt.GATT_SUCCESS;
                    setCcc(
                            device,
                            op.descriptor().getCharacteristic().getUuid(),
                            op.value().toByteArray());
                }

                if (op.responseNeeded()) {
                    mBluetoothGattServer.sendResponse(
                            device, op.requestId(), status, op.offset(), op.value().toByteArray());
                }
            }
            case READ_CHARACTERISTIC -> {
                onUnauthorizedCharRead(device, op);
            }
            case WRITE_CHARACTERISTIC -> {
                synchronized (mPendingGattOperationsLock) {
                    List<GattOpContext> operations = mPendingGattOperations.get(device);
                    if (operations == null) {
                        operations = new ArrayList<>();
                        mPendingGattOperations.put(device, operations);
                    }

                    operations.add(op);
                    // Send authorization request for each device only for it's first GATT request
                    if (operations.size() == 1) {
                        mTbsService.onDeviceUnauthorized(device);
                    }
                }
            }
        }
    }

    private void onAuthorizedGattOperation(BluetoothDevice device, GattOpContext op) {
        final UUID charUuid =
                (op.characteristic() != null
                        ? op.characteristic().getUuid()
                        : (op.descriptor() != null
                                ? op.descriptor().getCharacteristic().getUuid()
                                : null));
        mEventLogger.logd(
                TAG,
                "onAuthorizedGattOperation device: "
                        + device
                        + ", opcode= "
                        + op.operation()
                        + ", characteristic= "
                        + (charUuid != null ? tbsUuidToString(charUuid) : "UNKNOWN"));

        ClientCharacteristicConfigurationDescriptor cccd;
        byte[] value;

        switch (op.operation()) {
            case READ_CHARACTERISTIC -> {
                Log.v(TAG, "onCharacteristicReadRequest: device=" + device);

                if (getDeviceAuthorization(device) != BluetoothDevice.ACCESS_ALLOWED) {
                    onRejectedAuthorizationGattOperation(device, op);
                    return;
                }

                if (op.characteristic().getUuid().equals(UUID_STATUS_FLAGS)) {
                    value = new byte[2];
                    int valueInt = mSilentMode ? STATUS_FLAG_SILENT_MODE_ENABLED : 0;
                    if (mStatusFlagValue.containsKey(device)) {
                        valueInt = mStatusFlagValue.get(device);
                    } else if (mCallback.isInbandRingtoneEnabled(device)) {
                        valueInt |= STATUS_FLAG_INBAND_RINGTONE_ENABLED;
                    }
                    value[0] = (byte) (valueInt & 0xFF);
                    value[1] = (byte) ((valueInt >> 8) & 0xFF);
                } else {
                    GattCharacteristic gattCharacteristic =
                            (GattCharacteristic) op.characteristic();
                    value = gattCharacteristic.getValue();
                    if (value == null) {
                        value = new byte[0];
                    }
                }

                final int status;
                if (value.length < op.offset()) {
                    status = BluetoothGatt.GATT_INVALID_OFFSET;
                    Log.e(
                            TAG,
                            ("Wrong offset read for: " + op.characteristic().getUuid())
                                    + (": offset " + op.offset())
                                    + (", total len: " + value.length));
                    value = new byte[] {};
                } else {
                    value = Arrays.copyOfRange(value, op.offset(), value.length);
                    status = BluetoothGatt.GATT_SUCCESS;
                }

                mBluetoothGattServer.sendResponse(
                        device, op.requestId(), status, op.offset(), value);
            }
            case WRITE_CHARACTERISTIC -> {
                Log.v(TAG, "onCharacteristicWriteRequest: device=" + device);

                if (getDeviceAuthorization(device) != BluetoothDevice.ACCESS_ALLOWED) {
                    onRejectedAuthorizationGattOperation(device, op);
                    return;
                }

                GattCharacteristic gattCharacteristic = (GattCharacteristic) op.characteristic();
                final int status;
                if (op.preparedWrite()) {
                    status = BluetoothGatt.GATT_FAILURE;
                } else if (op.offset() > 0) {
                    status = BluetoothGatt.GATT_INVALID_OFFSET;
                } else {
                    gattCharacteristic.handleWriteRequest(
                            device, op.requestId(), op.responseNeeded(), op.value().toByteArray());
                    return;
                }

                if (op.responseNeeded()) {
                    mBluetoothGattServer.sendResponse(
                            device, op.requestId(), status, op.offset(), op.value().toByteArray());
                }
            }
            case READ_DESCRIPTOR -> {
                Log.v(TAG, "onDescriptorReadRequest: device=" + device);

                if (getDeviceAuthorization(device) != BluetoothDevice.ACCESS_ALLOWED) {
                    onRejectedAuthorizationGattOperation(device, op);
                    return;
                }

                cccd = (ClientCharacteristicConfigurationDescriptor) op.descriptor();
                value = cccd.getValue(device);
                final int status;
                if (value.length < op.offset()) {
                    status = BluetoothGatt.GATT_INVALID_OFFSET;
                    value = new byte[] {};
                } else {
                    value = Arrays.copyOfRange(value, op.offset(), value.length);
                    status = BluetoothGatt.GATT_SUCCESS;
                }

                mBluetoothGattServer.sendResponse(
                        device, op.requestId(), status, op.offset(), value);
            }
            case WRITE_DESCRIPTOR -> {
                Log.v(TAG, "onDescriptorWriteRequest: device=" + device);

                if (getDeviceAuthorization(device) != BluetoothDevice.ACCESS_ALLOWED) {
                    onRejectedAuthorizationGattOperation(device, op);
                    return;
                }

                cccd = (ClientCharacteristicConfigurationDescriptor) op.descriptor();
                final int status;
                if (op.preparedWrite()) {
                    // TODO: handle prepareWrite
                    status = BluetoothGatt.GATT_FAILURE;
                } else if (op.offset() > 0) {
                    status = BluetoothGatt.GATT_INVALID_OFFSET;
                } else if (op.value().toByteArray().length != 2) {
                    status = BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH;
                } else {
                    status = cccd.setValue(device, op.value().toByteArray());
                }

                if (op.responseNeeded()) {
                    mBluetoothGattServer.sendResponse(
                            device, op.requestId(), status, op.offset(), op.value().toByteArray());
                }
            }
        }
    }

    private GattCharacteristic getLocalCharacteristicWrapper(UUID uuid) {
        if (uuid.equals(UUID_BEARER_PROVIDER_NAME)) {
            return mBearerProviderNameCharacteristic;
        } else if (uuid.equals(UUID_BEARER_UCI)) {
            return mBearerUciCharacteristic;
        } else if (uuid.equals(UUID_BEARER_TECHNOLOGY)) {
            return mBearerTechnologyCharacteristic;
        } else if (uuid.equals(UUID_BEARER_URI_SCHEMES_SUPPORTED_LIST)) {
            return mBearerUriSchemesSupportedListCharacteristic;
        } else if (uuid.equals(UUID_BEARER_LIST_CURRENT_CALLS)) {
            return mBearerListCurrentCallsCharacteristic;
        } else if (uuid.equals(UUID_CONTENT_CONTROL_ID)) {
            return mContentControlIdCharacteristic;
        } else if (uuid.equals(UUID_STATUS_FLAGS)) {
            return mStatusFlagsCharacteristic;
        } else if (uuid.equals(UUID_CALL_STATE)) {
            return mCallStateCharacteristic;
        } else if (uuid.equals(UUID_CALL_CONTROL_POINT)) {
            return mCallControlPointCharacteristic;
        } else if (uuid.equals(UUID_CALL_CONTROL_POINT_OPTIONAL_OPCODES)) {
            return mCallControlPointOptionalOpcodesCharacteristic;
        } else if (uuid.equals(UUID_TERMINATION_REASON)) {
            return mTerminationReasonCharacteristic;
        } else if (uuid.equals(UUID_INCOMING_CALL)) {
            return mIncomingCallCharacteristic;
        } else if (uuid.equals(UUID_CALL_FRIENDLY_NAME)) {
            return mCallFriendlyNameCharacteristic;
        }

        return null;
    }

    /**
     * Callback for TBS GATT instance about authorization change for device.
     *
     * @param device device for which authorization is changed
     */
    public void onDeviceAuthorizationSet(BluetoothDevice device) {
        int auth = getDeviceAuthorization(device);
        mEventLogger.logd(
                TAG,
                "onDeviceAuthorizationSet: device= "
                        + device
                        + ", authorization= "
                        + (auth == BluetoothDevice.ACCESS_ALLOWED
                                ? "ALLOWED"
                                : (auth == BluetoothDevice.ACCESS_REJECTED
                                        ? "REJECTED"
                                        : "UNKNOWN")));
        processPendingGattOperations(device);

        if (auth != BluetoothDevice.ACCESS_ALLOWED) {
            return;
        }

        BluetoothGattService gattService = mBluetoothGattServer.getService(UUID_GTBS);
        if (gattService != null) {
            List<BluetoothGattCharacteristic> characteristics = gattService.getCharacteristics();
            for (BluetoothGattCharacteristic characteristic : characteristics) {
                GattCharacteristic wrapper =
                        getLocalCharacteristicWrapper(characteristic.getUuid());
                if (wrapper != null) {
                    /* Value of status flags is not keep in the characteristic but in the
                     * mStatusFlagValue
                     */
                    if (characteristic.getUuid().equals(UUID_STATUS_FLAGS)) {
                        if (mStatusFlagValue.containsKey(device)) {
                            updateStatusFlags(device, mStatusFlagValue.get(device));
                        }
                    } else {
                        wrapper.notify(device);
                    }
                }
            }
        }
    }

    private void clearUnauthorizedGattOperations(BluetoothDevice device) {
        Log.v(TAG, "clearUnauthorizedGattOperations device: " + device);

        synchronized (mPendingGattOperationsLock) {
            mPendingGattOperations.remove(device);
        }
    }

    private void processPendingGattOperations(BluetoothDevice device) {
        Log.v(TAG, "processPendingGattOperations device: " + device);

        synchronized (mPendingGattOperationsLock) {
            if (mPendingGattOperations.containsKey(device)) {
                if (getDeviceAuthorization(device) == BluetoothDevice.ACCESS_ALLOWED) {
                    for (GattOpContext op : mPendingGattOperations.get(device)) {
                        onAuthorizedGattOperation(device, op);
                    }
                } else {
                    for (GattOpContext op : mPendingGattOperations.get(device)) {
                        onRejectedAuthorizationGattOperation(device, op);
                    }
                }
                clearUnauthorizedGattOperations(device);
            }
        }
    }

    /**
     * Callback to handle incoming requests to the GATT server. All read/write requests for
     * characteristics and descriptors are handled here.
     */
    @VisibleForTesting
    final BluetoothGattServerCallback mGattServerCallback =
            new BluetoothGattServerCallback() {
                @Override
                public void onConnectionStateChange(
                        BluetoothDevice device, int status, int newState) {
                    super.onConnectionStateChange(device, status, newState);
                    Log.d(TAG, "BluetoothGattServerCallback: onConnectionStateChange");
                    if (newState == STATE_DISCONNECTED) {
                        clearUnauthorizedGattOperations(device);
                    }
                }

                @Override
                public void onServiceAdded(int status, BluetoothGattService service) {
                    Log.d(TAG, "onServiceAdded: status=" + status);
                    if (mCallback != null) {
                        mCallback.onServiceAdded(status == BluetoothGatt.GATT_SUCCESS);
                    }

                    restoreCccValuesForStoredDevices();
                }

                @Override
                public void onCharacteristicReadRequest(
                        BluetoothDevice device,
                        int requestId,
                        int offset,
                        BluetoothGattCharacteristic characteristic) {
                    super.onCharacteristicReadRequest(device, requestId, offset, characteristic);
                    Log.d(
                            TAG,
                            "BluetoothGattServerCallback: onCharacteristicReadRequest offset= "
                                    + offset
                                    + " entire value= "
                                    + Arrays.toString(characteristic.getValue()));

                    if ((characteristic.getProperties() & BluetoothGattCharacteristic.PROPERTY_READ)
                            == 0) {
                        mBluetoothGattServer.sendResponse(
                                device,
                                requestId,
                                BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED,
                                offset,
                                null);
                        return;
                    }

                    GattOpContext op =
                            new GattOpContext(
                                    GattOpContext.Operation.READ_CHARACTERISTIC,
                                    requestId,
                                    characteristic,
                                    null,
                                    offset);
                    switch (getDeviceAuthorization(device)) {
                        case BluetoothDevice.ACCESS_REJECTED ->
                                onRejectedAuthorizationGattOperation(device, op);
                        case BluetoothDevice.ACCESS_UNKNOWN ->
                                onUnauthorizedGattOperation(device, op);
                        default -> onAuthorizedGattOperation(device, op);
                    }
                }

                @Override
                public void onCharacteristicWriteRequest(
                        BluetoothDevice device,
                        int requestId,
                        BluetoothGattCharacteristic characteristic,
                        boolean preparedWrite,
                        boolean responseNeeded,
                        int offset,
                        byte[] value) {
                    super.onCharacteristicWriteRequest(
                            device,
                            requestId,
                            characteristic,
                            preparedWrite,
                            responseNeeded,
                            offset,
                            value);
                    Log.d(TAG, "BluetoothGattServerCallback: onCharacteristicWriteRequest");

                    if ((characteristic.getProperties()
                                    & BluetoothGattCharacteristic.PROPERTY_WRITE)
                            == 0) {
                        mBluetoothGattServer.sendResponse(
                                device,
                                requestId,
                                BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED,
                                offset,
                                value);
                        return;
                    }

                    GattOpContext op =
                            new GattOpContext(
                                    GattOpContext.Operation.WRITE_CHARACTERISTIC,
                                    requestId,
                                    characteristic,
                                    null,
                                    preparedWrite,
                                    responseNeeded,
                                    offset,
                                    ByteString.copyFrom(value));
                    switch (getDeviceAuthorization(device)) {
                        case BluetoothDevice.ACCESS_REJECTED ->
                                onRejectedAuthorizationGattOperation(device, op);
                        case BluetoothDevice.ACCESS_UNKNOWN ->
                                onUnauthorizedGattOperation(device, op);
                        default -> onAuthorizedGattOperation(device, op);
                    }
                }

                @Override
                public void onDescriptorReadRequest(
                        BluetoothDevice device,
                        int requestId,
                        int offset,
                        BluetoothGattDescriptor descriptor) {
                    super.onDescriptorReadRequest(device, requestId, offset, descriptor);
                    Log.d(TAG, "BluetoothGattServerCallback: onDescriptorReadRequest");

                    if ((descriptor.getPermissions()
                                    & BluetoothGattDescriptor.PERMISSION_READ_ENCRYPTED)
                            == 0) {
                        mBluetoothGattServer.sendResponse(
                                device,
                                requestId,
                                BluetoothGatt.GATT_READ_NOT_PERMITTED,
                                offset,
                                null);
                        return;
                    }

                    GattOpContext op =
                            new GattOpContext(
                                    GattOpContext.Operation.READ_DESCRIPTOR,
                                    requestId,
                                    null,
                                    descriptor,
                                    offset);
                    switch (getDeviceAuthorization(device)) {
                        case BluetoothDevice.ACCESS_REJECTED ->
                                onRejectedAuthorizationGattOperation(device, op);
                        case BluetoothDevice.ACCESS_UNKNOWN ->
                                onUnauthorizedGattOperation(device, op);
                        default -> onAuthorizedGattOperation(device, op);
                    }
                }

                @Override
                public void onDescriptorWriteRequest(
                        BluetoothDevice device,
                        int requestId,
                        BluetoothGattDescriptor descriptor,
                        boolean preparedWrite,
                        boolean responseNeeded,
                        int offset,
                        byte[] value) {
                    super.onDescriptorWriteRequest(
                            device,
                            requestId,
                            descriptor,
                            preparedWrite,
                            responseNeeded,
                            offset,
                            value);
                    Log.d(TAG, "BluetoothGattServerCallback: onDescriptorWriteRequest");

                    if ((descriptor.getPermissions()
                                    & BluetoothGattDescriptor.PERMISSION_WRITE_ENCRYPTED)
                            == 0) {
                        mBluetoothGattServer.sendResponse(
                                device,
                                requestId,
                                BluetoothGatt.GATT_WRITE_NOT_PERMITTED,
                                offset,
                                value);
                        return;
                    }

                    GattOpContext op =
                            new GattOpContext(
                                    GattOpContext.Operation.WRITE_DESCRIPTOR,
                                    requestId,
                                    null,
                                    descriptor,
                                    preparedWrite,
                                    responseNeeded,
                                    offset,
                                    ByteString.copyFrom(value));
                    switch (getDeviceAuthorization(device)) {
                        case BluetoothDevice.ACCESS_REJECTED ->
                                onRejectedAuthorizationGattOperation(device, op);
                        case BluetoothDevice.ACCESS_UNKNOWN ->
                                onUnauthorizedGattOperation(device, op);
                        default -> onAuthorizedGattOperation(device, op);
                    }
                }
            };

    public void dump(StringBuilder sb) {
        sb.append("\n    Silent mode: ").append(mSilentMode);

        for (Map.Entry<BluetoothDevice, HashMap<UUID, Short>> deviceEntry :
                mCccDescriptorValues.entrySet()) {
            sb.append("\n    CCC states for device: ").append(deviceEntry.getKey());
            for (Map.Entry<UUID, Short> entry : deviceEntry.getValue().entrySet()) {
                sb.append("\n      Characteristic: ")
                        .append(tbsUuidToString(entry.getKey()))
                        .append(", value: ")
                        .append(Util.cccIntToStr(entry.getValue()));
            }
        }

        if (mEventLogger != null) {
            sb.append("\n\n");
            mEventLogger.dump(sb);
        }
    }
}
