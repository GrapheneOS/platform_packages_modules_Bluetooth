/*
 * Copyright (C) 2012 The Android Open Source Project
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

package com.android.bluetooth.btservice;

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN;

import static com.android.bluetooth.BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__BOND_RETRY;
import static com.android.bluetooth.BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL;

import static java.util.Objects.requireNonNull;

import android.annotation.NonNull;
import android.app.Activity;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothClass;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProtoEnums;
import android.bluetooth.OobData;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.Message;
import android.os.UserManager;
import android.util.Log;

import com.android.bluetooth.BluetoothStatsLog;
import com.android.bluetooth.Util;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.metrics.MetricsLogger;
import com.android.bluetooth.profile.ConnectableProfile;
import com.android.internal.annotations.VisibleForTesting;
import com.android.internal.util.State;
import com.android.internal.util.StateMachine;
import com.android.modules.utils.build.SdkLevel;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * This state machine handles the bond process in the Java layer part of the Bluetooth stack.
 *
 * <p>{@link StateIdle} : No device is in bonding / unbonding state. {@link StateBonding} : Some
 * device is in bonding / unbonding state.
 */
public final class BondStateMachine extends StateMachine {
    private static final String TAG = Util.BT_PREFIX + BondStateMachine.class.getSimpleName();

    // State machine command messages (Java -> Native)
    static final int MESSAGE_CREATE_BOND = 1;
    static final int MESSAGE_CANCEL_BOND = 2;
    static final int MESSAGE_REMOVE_BOND = 3;

    // State machine native callback messages (Native -> Java)
    static final int MESSAGE_BOND_STATE_CHANGE = 4;
    static final int MESSAGE_PAIRING_REQUEST = 5;
    static final int MESSAGE_PIN_REQUEST = 6;

    // State machine UUIDs update messages
    static final int MESSAGE_UUID_UPDATE = 7;
    static final int MESSAGE_SERVICE_DISCOVERY_TIMEOUT = 8;

    // Message value keys
    static final String KEY_OOBDATAP192 = "oobdatap192";
    static final String KEY_OOBDATAP256 = "oobdatap256";
    static final String KEY_DISPLAY_PASSKEY = "display_passkey";
    static final String KEY_DELAY_RETRY_COUNT = "delay_retry_count";
    static final String KEY_BOND_TRANSPORT = "bond_transport";
    static final String KEY_PAIRING_ALGORITHM = "pairing_algorithm";
    static final String KEY_PAIRING_VARIANT = "pairing_variant";
    static final String KEY_PAIRING_CONTEXT = "pairing_context";
    static final String KEY_PAIRING_INITIATOR = "pairing_initiator";
    static final String KEY_HCI_REASON = "hci_reason";
    static final String KEY_CLASS_OF_DEVICE = "class_of_device";

    // Bond retry values
    private static final int BOND_MAX_RETRIES = 30;
    private static final int BOND_RETRY_DELAY_MS = 500;

    // In some cases, the UUIDs are not retrieved before the remote is bonded so we wait for the
    // UUIDs callback from native before sending the bonded intent. If no UUIDs were received at
    // the end of the timeout, we send the bonded intent.
    private static final int SERVICE_DISCOVERY_TIMEOUT_MS = 3000;

    // List of devices that are bonded and waiting for UUIDs before Intent broadcast.
    @VisibleForTesting final Set<BluetoothDevice> mDevicesWaitingForUuids = new HashSet<>();

    // State when a bond change is being processed.
    private final StateBonding mStateBonding = new StateBonding();
    // State when no bond changes are ongoing.
    private final StateIdle mStateIdle = new StateIdle();

    private final AdapterService mAdapterService;
    private final AdapterProperties mAdapterProperties;
    private final RemoteDevices mRemoteDevices;
    private final BluetoothAdapter mAdapter;

    BondStateMachine(
            AdapterService service,
            Looper looper,
            AdapterProperties prop,
            RemoteDevices remoteDevices) {
        super("BondStateMachine:", looper);

        addState(mStateIdle);
        addState(mStateBonding);
        mAdapterService = service;
        mRemoteDevices = remoteDevices;
        mAdapterProperties = prop;
        mAdapter = mAdapterService.getSystemService(BluetoothManager.class).getAdapter();
        setInitialState(mStateIdle);

        start(false);
    }

    public synchronized void doQuit() {
        quitNow(false);
    }

    private class StateIdle extends State {
        @Override
        public void enter() {
            logD("Entering StateIdle");
        }

        @Override
        public synchronized boolean processMessage(Message msg) {
            BluetoothDevice dev = (BluetoothDevice) msg.obj;

            switch (msg.what) {
                case MESSAGE_CREATE_BOND:
                    // Native is using bonding control blocks until service discovery is finished
                    // so we delay the new bond start if that's the case.
                    if (mAdapterService.getNative().pairingIsBusy()) {
                        // getData() auto creates Bundle, getInt() defaults to 0 if no value.
                        int retryCount = msg.getData().getInt(KEY_DELAY_RETRY_COUNT);
                        logD("StateIdle: Create bond - Native is busy, attempt:" + retryCount);
                        if (retryCount < BOND_MAX_RETRIES) {
                            Message retryMsg = obtainMessage();
                            retryMsg.copyFrom(msg);
                            retryMsg.getData().putInt(KEY_DELAY_RETRY_COUNT, retryCount + 1);
                            sendMessageDelayed(retryMsg, BOND_RETRY_DELAY_MS);
                            return true;
                        } else {
                            MetricsLogger.getInstance()
                                    .logBluetoothEvent(
                                            dev,
                                            BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__BOND_RETRY,
                                            BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL,
                                            0);
                            logW("StateIdle: Create bond - Stop retrying, bonding will fail!");
                        }
                    }
                    // getParcelable() defaults to null if no value.
                    OobData p192Data = msg.getData().getParcelable(KEY_OOBDATAP192);
                    OobData p256Data = msg.getData().getParcelable(KEY_OOBDATAP256);
                    createBond(dev, msg.arg1, p192Data, p256Data, true);
                    break;
                case MESSAGE_REMOVE_BOND:
                    removeBond(dev, true);
                    break;
                case MESSAGE_BOND_STATE_CHANGE:
                    int newState = msg.arg1;
                    int hciReason = msg.getData().getInt(KEY_HCI_REASON, 0);
                    int pairingInitiator = msg.getData().getInt(KEY_PAIRING_INITIATOR);

                    logI("StateIdle: Bond state change - To " + bondStateToString(newState));
                    // Incoming pairing, transition to bonding state
                    if (newState == BluetoothDevice.BOND_BONDING) {
                        deferMessage(msg);
                        transitionTo(mStateBonding);
                    } else if (newState == BluetoothDevice.BOND_NONE) {
                        int transport = BluetoothDevice.TRANSPORT_AUTO;
                        int reason = 0;
                        if (Flags.removeBondInIdleState()) {
                            reason = convertBondStateChangeReason(msg.arg2);
                            if (reason == BluetoothDevice.BOND_SUCCESS) {
                                reason = BluetoothDevice.UNBOND_REASON_REMOVED;
                            }
                            transport = msg.getData().getInt(KEY_BOND_TRANSPORT);
                            if (!Flags.protectPoliciesDuringRepairSuccess()
                                    || pairingInitiator
                                            != AbstractionLayer.BT_PAIRING_INITIATOR_REPAIRING) {
                                clearPermissionsAndPolicies(dev, transport);
                            }
                        }

                        handleBondStateChanged(
                                dev,
                                transport,
                                newState,
                                null,
                                null,
                                pairingInitiator,
                                reason,
                                hciReason);
                    } else {
                        logW("StateIdle: Bond state change - Invalid state, ignoring.");
                    }
                    break;
                case MESSAGE_SERVICE_DISCOVERY_TIMEOUT:
                case MESSAGE_UUID_UPDATE:
                    if (mDevicesWaitingForUuids.contains(dev)) {
                        // Device is waiting for UUIDs, update & send Intent
                        handlePendingUuids(dev);
                    }
                    break;
                case MESSAGE_CANCEL_BOND:
                default:
                    logE("StateIdle: Received unhandled message: " + msg.what);
                    return false;
            }
            return true;
        }
    }

    private class StateBonding extends State {
        private final Set<BluetoothDevice> mDevices = new HashSet<>();

        @Override
        public void enter() {
            logD("Entering StateBonding");
        }

        @Override
        public synchronized boolean processMessage(Message msg) {
            BluetoothDevice dev = (BluetoothDevice) msg.obj;
            DeviceProperties devProp = mRemoteDevices.getDeviceProperties(dev);
            boolean result = false;

            if ((mDevices.contains(dev) || mDevicesWaitingForUuids.contains(dev))
                    && msg.what != MESSAGE_REMOVE_BOND
                    && msg.what != MESSAGE_CANCEL_BOND
                    && msg.what != MESSAGE_BOND_STATE_CHANGE
                    && msg.what != MESSAGE_PAIRING_REQUEST
                    && msg.what != MESSAGE_PIN_REQUEST) {
                logD("StateBonding: Deferring message: " + msg.what);
                deferMessage(msg);
                return true;
            }

            switch (msg.what) {
                case MESSAGE_CREATE_BOND:
                    // /!\ Bond can't be created as native is busy.
                    // We are calling it anyway to log the event and broadcast the unbond Intent.
                    OobData p192Data = msg.getData().getParcelable(KEY_OOBDATAP192);
                    OobData p256Data = msg.getData().getParcelable(KEY_OOBDATAP256);
                    result = createBond(dev, msg.arg1, p192Data, p256Data, false);
                    break;
                case MESSAGE_REMOVE_BOND:
                    if (!Flags.removeBondInIdleState()) {
                        result = removeBond(dev, false);
                        break;
                    }
                    removeBond(dev, false);
                    break;
                case MESSAGE_CANCEL_BOND:
                    result = cancelBond(dev);
                    break;
                case MESSAGE_BOND_STATE_CHANGE:
                    int newState = msg.arg1;
                    int reason = convertBondStateChangeReason(msg.arg2);
                    int transport = msg.getData().getInt(KEY_BOND_TRANSPORT);

                    Integer pairingAlgorithm = null;
                    Integer pairingVariant = null;
                    if (msg.getData().containsKey(KEY_PAIRING_ALGORITHM)
                            && msg.getData().containsKey(KEY_PAIRING_VARIANT)) {
                        pairingAlgorithm = msg.getData().getInt(KEY_PAIRING_ALGORITHM);
                        pairingVariant = msg.getData().getInt(KEY_PAIRING_VARIANT);
                    }

                    int pairingInitiator = msg.getData().getInt(KEY_PAIRING_INITIATOR);
                    int bondingHciReason = msg.getData().getInt(KEY_HCI_REASON, 0);

                    if (newState != BluetoothDevice.BOND_BONDING) {
                        mDevices.remove(dev);
                        if (newState == BluetoothDevice.BOND_NONE) {
                            if (reason == BluetoothDevice.BOND_SUCCESS) {
                                reason = BluetoothDevice.UNBOND_REASON_REMOVED;
                            }
                            if (!Flags.protectPoliciesDuringRepairSuccess()
                                    || pairingInitiator
                                            != AbstractionLayer.BT_PAIRING_INITIATOR_REPAIRING) {
                                clearPermissionsAndPolicies(dev, transport);
                            }
                        }
                        if (mDevices.isEmpty()) {
                            transitionTo(mStateIdle);
                        } else {
                            logD("Can't transition to idle, pending devices: " + mDevices);
                        }
                    } else if (!mDevices.contains(dev)) {
                        result = true;
                    }
                    handleBondStateChanged(
                            dev,
                            transport,
                            newState,
                            pairingAlgorithm,
                            pairingVariant,
                            pairingInitiator,
                            reason,
                            bondingHciReason);
                    break;
                case MESSAGE_PAIRING_REQUEST:
                    if (devProp == null) {
                        logW("StateBonding: Pairing request - no device properties for" + dev);
                        break;
                    }

                    int passkey = msg.arg1;
                    int variant = msg.arg2;
                    boolean displayPasskey = msg.getData().getByte(KEY_DISPLAY_PASSKEY) == 1;
                    sendPairingRequestIntent(
                            devProp.getDevice(),
                            displayPasskey ? Optional.of(passkey) : Optional.empty(),
                            variant,
                            msg.getData().getInt(KEY_PAIRING_CONTEXT),
                            msg.getData().getInt(KEY_PAIRING_ALGORITHM));
                    break;
                case MESSAGE_PIN_REQUEST:
                    if (devProp == null) {
                        logW("StateBonding: Pin request - no device properties for" + dev);
                        break;
                    }
                    int btDeviceClass =
                            new BluetoothClass(
                                            msg.getData()
                                                    .getInt(
                                                            KEY_CLASS_OF_DEVICE,
                                                            mRemoteDevices.getBluetoothClass(dev)))
                                    .getDeviceClass();
                    if (btDeviceClass == BluetoothClass.Device.PERIPHERAL_KEYBOARD
                            || btDeviceClass
                                    == BluetoothClass.Device.PERIPHERAL_KEYBOARD_POINTING) {
                        // Its a keyboard. Follow the HID spec recommendation of creating the
                        // passkey and displaying it to the user. If the keyboard doesn't follow
                        // the spec recommendation, check if the keyboard has a fixed PIN zero
                        // and pair.
                        // TODO: Maintain list of devices that have fixed pin
                        // Generate a variable 6-digit PIN in range of 100000-999999
                        // This is not truly random but good enough.
                        int pin = 100000 + (int) Math.floor((Math.random() * (999999 - 100000)));
                        sendPairingRequestIntent(
                                devProp.getDevice(),
                                Optional.of(pin),
                                BluetoothDevice.PAIRING_VARIANT_DISPLAY_PIN,
                                msg.getData().getInt(KEY_PAIRING_CONTEXT),
                                msg.getData().getInt(KEY_PAIRING_ALGORITHM));
                        break;
                    }

                    sendPairingRequestIntent(
                            devProp.getDevice(),
                            Optional.empty(),
                            (msg.arg2 == 1)
                                    ? BluetoothDevice.PAIRING_VARIANT_PIN_16_DIGITS
                                    : BluetoothDevice.PAIRING_VARIANT_PIN,
                            msg.getData().getInt(KEY_PAIRING_CONTEXT),
                            msg.getData().getInt(KEY_PAIRING_ALGORITHM));
                    break;
                case MESSAGE_UUID_UPDATE:
                case MESSAGE_SERVICE_DISCOVERY_TIMEOUT:
                default:
                    logE("StateBonding: Received unhandled message:" + msg.what);
                    return false;
            }
            if (result) {
                if (mDevices.add(dev)) {
                    logD("StateBonding: Updated tracked devices list:" + mDevices);
                }
            }
            return true;
        }
    }

    /** Check whether has the specific message in message queue */
    @VisibleForTesting
    public boolean hasMessage(int what) {
        return hasMessages(what);
    }

    /** Remove the specific message from message queue */
    @VisibleForTesting
    public void removeMessage(int what) {
        removeMessages(what);
    }

    private boolean cancelBond(BluetoothDevice dev) {
        if (mRemoteDevices.getBondState(dev) != BluetoothDevice.BOND_BONDING) {
            logW(
                    "cancelBond: "
                            + dev
                            + " is not in bonding state, state: "
                            + bondStateToString(mRemoteDevices.getBondState(dev)));
            return false;
        }

        if (!mAdapterService.getNative().cancelBond(dev)) {
            logW("cancelBond: Unexpected error while cancelling bond:" + dev);
            return false;
        }

        return true;
    }

    // TODO (b/489217572): Change function signature once the flag remove_bond_in_idle_state is
    // shipped
    /** Removes bond, transition to bonding state if needed */
    private boolean removeBond(BluetoothDevice dev, boolean transition) {
        DeviceProperties devProp = mRemoteDevices.getDeviceProperties(dev);
        if (devProp == null) {
            logW("removeBond: " + dev + " is unknown device");
            return false;
        }

        if (devProp.getBondState() == BluetoothDevice.BOND_NONE) {
            logW("removeBond: " + dev + " is not bonded");
            return false;
        }

        int status = mAdapterService.getNative().removeBond(dev);
        if (status != AbstractionLayer.BT_STATUS_SUCCESS) {
            if (Flags.guestModeRemoveBondHandling()
                    && status == AbstractionLayer.BT_STATUS_UNSUPPORTED) {
                logW("removeBond: Device can't be removed by this user");
                // Removes user storage for this device
                mAdapterService.handleBondStateChanged(
                        dev,
                        BluetoothDevice.BOND_BONDED,
                        BluetoothDevice.BOND_NONE,
                        BluetoothDevice.TRANSPORT_AUTO);
                return false;
            }

            logW("removeBond: Error (" + status + ") while removing " + dev);
            return false;
        }

        // Reset the bond-loss state when the bond is removed.
        mAdapterService.updateKeyMissingCount(dev, false);

        if (!Flags.removeBondInIdleState() && transition) {
            transitionTo(mStateBonding);
        }
        return true;
    }

    /** Create bond, log and transition to bonding state */
    private boolean createBond(
            BluetoothDevice dev,
            int transport,
            OobData remoteP192Data,
            OobData remoteP256Data,
            boolean transition) {
        int bondState = mRemoteDevices.getBondState(dev);
        if (bondState != BluetoothDevice.BOND_NONE
                && !(SdkLevel.isAtLeastC() && mAdapterService.isBondLost(dev))) {
            logW("createBond: " + dev + " already in " + bondStateToString(bondState) + " state");
            return false;
        }

        logD("createBond: " + dev + ", transport: " + transport);
        boolean initiated;

        if (remoteP192Data != null || remoteP256Data != null) {
            BluetoothStatsLog.write(
                    BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                    mAdapterService.obfuscateAddress(dev),
                    transport,
                    mRemoteDevices.getType(dev),
                    BluetoothDevice.BOND_BONDING,
                    BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_START_PAIRING_OOB,
                    BluetoothProtoEnums.UNBOND_REASON_UNKNOWN,
                    mAdapterService.getMetricId(dev));

            initiated =
                    mAdapterService
                            .getNative()
                            .createBondOutOfBand(dev, transport, remoteP192Data, remoteP256Data);
        } else {
            BluetoothStatsLog.write(
                    BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                    mAdapterService.obfuscateAddress(dev),
                    transport,
                    mRemoteDevices.getType(dev),
                    BluetoothDevice.BOND_BONDING,
                    BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_START_PAIRING,
                    BluetoothProtoEnums.UNBOND_REASON_UNKNOWN,
                    mAdapterService.getMetricId(dev));

            initiated = mAdapterService.getNative().createBond(dev, transport);
        }

        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_DEVICE_NAME_REPORTED,
                mAdapterService.getMetricId(dev),
                mRemoteDevices.getName(dev));
        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                mAdapterService.obfuscateAddress(dev),
                transport,
                mRemoteDevices.getType(dev),
                BluetoothDevice.BOND_BONDING,
                remoteP192Data == null && remoteP256Data == null
                        ? BluetoothProtoEnums.BOND_SUB_STATE_UNKNOWN
                        : BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_OOB_DATA_PROVIDED,
                BluetoothProtoEnums.UNBOND_REASON_UNKNOWN);

        if (!initiated) {
            logW("createBond: Failed to initiate pairing for " + dev);

            if (SdkLevel.isAtLeastC() && mAdapterService.isBondLost(dev)) {
                // If it's a bond-loss scenario, disconnect the ACL.
                // TODO (b/440298497): It is possible that createBond() is called on the device by
                // any 1P/3P app and the bond loss was already detected. In this case, we should not
                // disconnect the ACL, fix this.
                logD("createBond: Disconnecting ACL for " + dev + " due to re-pairing failure");
                mAdapterService.getNative().disconnectAcl(dev, transport);
            } else {
                // Note: Do not change the state for if we are re-pairing.
                BluetoothStatsLog.write(
                        BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                        mAdapterService.obfuscateAddress(dev),
                        transport,
                        mRemoteDevices.getType(dev),
                        BluetoothDevice.BOND_NONE,
                        BluetoothProtoEnums.BOND_SUB_STATE_UNKNOWN,
                        BluetoothDevice.UNBOND_REASON_REPEATED_ATTEMPTS);

                // Using UNBOND_REASON_REMOVED for legacy reason
                handleBondStateChanged(
                        dev,
                        BluetoothDevice.TRANSPORT_AUTO,
                        BluetoothDevice.BOND_NONE,
                        null,
                        null,
                        AbstractionLayer.BT_PAIRING_INITIATOR_APP /* default */,
                        BluetoothDevice.UNBOND_REASON_REMOVED,
                        -1);
            }

            return false;
        }

        if (transition) {
            transitionTo(mStateBonding);
        }
        return true;
    }

    private void sendPairingRequestIntent(
            BluetoothDevice device,
            Optional<Integer> maybePin,
            int variant,
            int pairingContext,
            int pairingAlgo) {
        Intent intent = new Intent(BluetoothDevice.ACTION_PAIRING_REQUEST);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        maybePin.ifPresent(pin -> intent.putExtra(BluetoothDevice.EXTRA_PAIRING_KEY, pin));
        intent.putExtra(BluetoothDevice.EXTRA_PAIRING_VARIANT, variant);
        if (SdkLevel.isAtLeastC()) {
            intent.putExtra(BluetoothDevice.EXTRA_PAIRING_CONTEXT, pairingContext);
        }
        intent.putExtra(BluetoothDevice.EXTRA_PAIRING_ALGORITHM, pairingAlgo);
        intent.setFlags(Intent.FLAG_RECEIVER_FOREGROUND);
        // Workaround for Android Auto until pre-accepting pairing requests is added.
        intent.addFlags(Intent.FLAG_RECEIVER_INCLUDE_BACKGROUND);
        mAdapterService
                .getBondingLogger()
                .logi(
                        TAG,
                        device,
                        "sendPairingRequestIntent: ACTION_PAIRING_REQUEST, variant="
                                + Util.pairingVariantToString(variant)
                                + ", pairingContext="
                                + Util.pairingContextToString(pairingContext)
                                + ", pairingAlgo="
                                + Util.pairingAlgorithmToString(pairingAlgo));

        mAdapterService.sendOrderedBroadcast(
                intent,
                BLUETOOTH_CONNECT,
                Util.getTempBroadcastBundle(),
                null /* resultReceiver */,
                null /* scheduler */,
                Activity.RESULT_OK /* initialCode */,
                null /* initialData */,
                null /* initialExtras */);
    }

    /**
     * Ensures everything is correct before broadcasting the new state
     *
     * <p>This verifies the new and old states and checks if the service discovery is done or if we
     * should wait before broadcasting the new state. This also logs the bond state changes.
     */
    @VisibleForTesting
    void handleBondStateChanged_(
            BluetoothDevice device,
            int transport,
            int newState,
            Integer pairingAlgorithm,
            Integer pairingVariant,
            int pairingInitiator,
            int reason,
            int hciReason) {
        // If new bond state is invalid, immediately return.
        if (newState < BluetoothDevice.BOND_NONE || newState > BluetoothDevice.BOND_BONDED) {
            logE("handleBondStateChanged: Invalid new state: " + newState);
            return;
        }

        // Retrieve the previous state.
        DeviceProperties devProp = mRemoteDevices.getDeviceProperties(device);
        int oldState = devProp != null ? devProp.getBondState() : BluetoothDevice.BOND_NONE;
        boolean repairing = SdkLevel.isAtLeastC() && mAdapterService.isBondLost(device);

        logD(
                "handleBondStateChanged: "
                        + device
                        + " "
                        + bondStateToString(oldState)
                        + " => "
                        + bondStateToString(newState)
                        + " transport: "
                        + Util.transportToString(transport)
                        + " repairing: "
                        + repairing);

        // Skip updating the bond state to RemoteDevices to protect updating the bonded devices
        // list.
        if (!repairing) {
            // Internal bond state update.
            mRemoteDevices.onBondStateChange(
                    device, transport, newState, pairingAlgorithm, pairingVariant);
        }

        if (newState == BluetoothDevice.BOND_BONDED && devProp.getLastBondedInitiator().isEmpty()) {
            // save the pairing initiator, because this may not be broadcasted if UUIDs are missing.
            devProp.setLastBondedInitiator(Optional.of(pairingInitiator));
        } else if (newState == BluetoothDevice.BOND_NONE
                && oldState == BluetoothDevice.BOND_BONDING) {
            // BOND_NONE will be received in 2 scenarios here:
            // 1. Bond creation failed.
            // 2. Bond lost and now repairing succeeded. In this case, the BOND_NONE will come only
            // once. Since Native also resets the bond lost state, so the same needs to be done
            // in Java, as the 2nd transport (if bonded) will not go through the same flow.
            // Keeping 1 bond-lost state for both transports works for both CTKD and non-CTKD cases.
            mAdapterService.updateKeyMissingCount(device, false);
            repairing = false;
        }

        // If the device is waiting for UUIDs the last state was bonded.
        // As the state is now different, stop waiting.
        if (mDevicesWaitingForUuids.contains(device)) {
            mDevicesWaitingForUuids.remove(device);
            // This should never happen.
            // A device is only waiting for UUIDs when the state changed to bonded.
            if (oldState != BluetoothDevice.BOND_BONDED) {
                throw new IllegalArgumentException(
                        "handleBondStateChanged: Invalid old state " + oldState);
            }
            // Previous state is bonded and device was waiting for UUIDs.
            // The last intent sent was bonding, so if the new state is bonding
            // it'll get caught in the state comparison under this.
            oldState = BluetoothDevice.BOND_BONDING;
        }

        // Internal bond state update.
        mAdapterProperties.onBondStateChanged(device, newState);

        // No state update, return.
        if (oldState == newState) {
            return;
        }

        int deviceType = mRemoteDevices.getType(device);
        int deviceClass = mRemoteDevices.getBluetoothClass(device);

        MetricsLogger.getInstance().logBondStateMachineEvent(device, newState, reason, hciReason);
        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                mAdapterService.obfuscateAddress(device),
                0,
                deviceType,
                newState,
                BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_BOND_STATE_INTENT_SENT,
                reason,
                mAdapterService.getMetricId(device));
        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_CLASS_OF_DEVICE_REPORTED,
                mAdapterService.obfuscateAddress(device),
                deviceClass,
                mAdapterService.getMetricId(device));

        // Check if we should wait for service discovery UUIDs or not.
        boolean skipWaitingForServiceUUIDs = false;
        if (Flags.immediateSdpResultsLe()) {
            skipWaitingForServiceUUIDs =
                    isLeOnlyDeviceWithoutAudioSupport(device, deviceType, deviceClass);
        }

        // Bonded but UUIDs are missing, wait for them if needed.
        if (newState == BluetoothDevice.BOND_BONDED
                && devProp != null
                && devProp.getUuids() == null
                && !skipWaitingForServiceUUIDs
                && !repairing) {
            logD(
                    "handleBondStateChanged: "
                            + device
                            + " is bonded, wait for service discovery UUIDs");

            mDevicesWaitingForUuids.add(device);

            Message msg = obtainMessage(MESSAGE_SERVICE_DISCOVERY_TIMEOUT);
            msg.obj = device;
            sendMessageDelayed(msg, SERVICE_DISCOVERY_TIMEOUT_MS);

            if (oldState == BluetoothDevice.BOND_NONE) {
                // Broadcast NONE->BONDING for NONE->BONDED case, as we wouldn't broadcast
                // bonded now anyway.
                newState = BluetoothDevice.BOND_BONDING;
            } else {
                return;
            }
        }

        // Inform AdapterService of the state change & send Intent (skip for repairing BOND_NONE as
        // it's a part of success sequence)
        if (!Flags.protectPoliciesDuringRepairSuccess()
                || pairingInitiator != AbstractionLayer.BT_PAIRING_INITIATOR_REPAIRING
                || newState != BluetoothDevice.BOND_NONE) {
            mAdapterService.handleBondStateChanged(device, oldState, newState, transport);
        }

        // Skip broadcasting the bond state changed if the device is in bond-loss state.
        if (!repairing) {
            broadcastBondStateChangeIntent(
                    device, oldState, newState, reason, pairingInitiator, transport);
        }
    }

    /**
     * Ensures everything is correct before broadcasting the new state
     *
     * <p>This verifies the new and old states. This also logs the bond state changes.
     */
    @VisibleForTesting
    void handleBondStateChanged(
            BluetoothDevice device,
            int transport,
            int newState,
            Integer pairingAlgorithm,
            Integer pairingVariant,
            int pairingInitiator,
            int reason,
            int hciReason) {
        if (!Flags.pairingDecoupled()) {
            handleBondStateChanged_(
                    device,
                    transport,
                    newState,
                    pairingAlgorithm,
                    pairingVariant,
                    pairingInitiator,
                    reason,
                    hciReason);
            return;
        }

        // Retrieve the previous state.
        DeviceProperties devProp = mRemoteDevices.getDeviceProperties(device);
        int oldState = devProp != null ? devProp.getBondState() : BluetoothDevice.BOND_NONE;

        if (newState == BluetoothDevice.BOND_BONDED
                && devProp != null
                && devProp.getLastBondedInitiator().isEmpty()) {
            devProp.setLastBondedInitiator(Optional.of(pairingInitiator));
        } else if (newState == BluetoothDevice.BOND_NONE
                && oldState == BluetoothDevice.BOND_BONDING) {
            // BOND_NONE will be received in 2 scenarios here:
            // 1. Bond creation failed.
            // 2. Bond lost and now repairing succeeded. In this case, the BOND_NONE will come only
            // once. Since Native also resets the bond lost state, so the same needs to be done
            // in Java, as the 2nd transport (if bonded) will not go through the same flow.
            // Keeping 1 bond-lost state for both transports works for both CTKD and non-CTKD cases.
            mAdapterService.updateKeyMissingCount(device, false);
        }

        // Internal bond state update.
        mAdapterProperties.onBondStateChanged(device, newState);

        // Skip updating the bond state to RemoteDevices to protect updating the bonded devices
        // list.
        if (!(SdkLevel.isAtLeastC() && mAdapterService.isBondLost(device))) {
            mRemoteDevices.onBondStateChange(
                    device, transport, newState, pairingAlgorithm, pairingVariant);
        }

        // No state update, return.
        if (oldState == newState) {
            return;
        }

        int deviceType = mRemoteDevices.getType(device);
        int deviceClass = mRemoteDevices.getBluetoothClass(device);

        MetricsLogger.getInstance().logBondStateMachineEvent(device, newState, reason, hciReason);
        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                mAdapterService.obfuscateAddress(device),
                0,
                deviceType,
                newState,
                BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_BOND_STATE_INTENT_SENT,
                reason,
                mAdapterService.getMetricId(device));
        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_CLASS_OF_DEVICE_REPORTED,
                mAdapterService.obfuscateAddress(device),
                deviceClass,
                mAdapterService.getMetricId(device));

        // Inform AdapterService of the state change & send Intent (skip for repairing BOND_NONE as
        // it's a part of success sequence)
        if (!Flags.protectPoliciesDuringRepairSuccess()
                || pairingInitiator != AbstractionLayer.BT_PAIRING_INITIATOR_REPAIRING
                || newState != BluetoothDevice.BOND_NONE) {
            mAdapterService.handleBondStateChanged(device, oldState, newState, transport);
        }

        // Skip broadcasting the bond state changed if the device is in bond-loss state.
        if (!(SdkLevel.isAtLeastC() && mAdapterService.isBondLost(device))) {
            broadcastBondStateChangeIntent(
                    device, oldState, newState, reason, pairingInitiator, transport);
        }
    }

    /** UUIDs received or timeout, send bonded intent */
    void handlePendingUuids(BluetoothDevice device) {
        int pairingInitiator = AbstractionLayer.BT_PAIRING_INITIATOR_APP; /* default */
        if (!mDevicesWaitingForUuids.contains(device)) {
            logW("handlePendingUuids: " + device + " was not waiting for UUIDs, abort.");
            return;
        }

        // Done waiting for UUIDs whether we send the change or not.
        mDevicesWaitingForUuids.remove(device);

        // Retrieve the previous state.
        DeviceProperties devProp = mRemoteDevices.getDeviceProperties(device);
        int oldState = devProp != null ? devProp.getBondState() : BluetoothDevice.BOND_NONE;

        // Ensure device is still bonded.
        if (oldState != BluetoothDevice.BOND_BONDED) {
            logW("handlePendingUuids: Device bond state was changed before update, abort.");
            return;
        }

        // Inform AdapterService of the state change & send Intent.
        // Sending TRANSPORT_AUTO for now, as this part of the code is going to be removed with the
        // SDP refactoring (separating pairing and service discovery), to avoid relaying transport.
        // Also, for BOND_BONDED profile ignores this transport parameter.
        mAdapterService.handleBondStateChanged(
                device, BluetoothDevice.BOND_BONDING, oldState, BluetoothDevice.TRANSPORT_AUTO);

        if (devProp != null && devProp.getLastBondedInitiator().isPresent()) {
            pairingInitiator = devProp.getLastBondedInitiator().get();
        }
        boolean isBondedOnBdr =
                mAdapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_BREDR) != null;
        boolean isBondedOnLe =
                mAdapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_LE) != null;

        // If the device is bonded on both transports or none (indicating that the updates haven't
        // reached Java yet), return TRANSPORT_AUTO, or else, return the transport that is bonded.
        int transport =
                isBondedOnBdr == isBondedOnLe
                        ? BluetoothDevice.TRANSPORT_AUTO
                        : isBondedOnBdr
                                ? BluetoothDevice.TRANSPORT_BREDR
                                : BluetoothDevice.TRANSPORT_LE;
        broadcastBondStateChangeIntent(
                device, BluetoothDevice.BOND_BONDING, oldState, 0, pairingInitiator, transport);
    }

    /** Broadcasts the bond state change Intent */
    private void broadcastBondStateChangeIntent(
            BluetoothDevice device,
            int oldState,
            int newState,
            int reason,
            int pairingInitiator,
            int transport) {
        logD(
                "broadcastBondStateChangeIntent: "
                        + device
                        + " "
                        + bondStateToString(oldState)
                        + " => "
                        + bondStateToString(newState)
                        + " transport: "
                        + Util.transportToString(transport));

        Intent intent = new Intent(BluetoothDevice.ACTION_BOND_STATE_CHANGED);
        intent.putExtra(BluetoothDevice.EXTRA_DEVICE, device);
        intent.putExtra(BluetoothDevice.EXTRA_BOND_STATE, newState);
        intent.putExtra(BluetoothDevice.EXTRA_PREVIOUS_BOND_STATE, oldState);
        if (newState == BluetoothDevice.BOND_NONE) {
            intent.putExtra(BluetoothDevice.EXTRA_UNBOND_REASON, reason);
        } else if (newState == BluetoothDevice.BOND_BONDED) {
            DeviceProperties devProp = mRemoteDevices.getDeviceProperties(device);
            if (devProp != null) {
                // reset the last bonded initiator once it's broadcasted.
                devProp.setLastBondedInitiator(Optional.empty());
            }
        }

        if (pairingInitiator == AbstractionLayer.BT_PAIRING_INITIATOR_REPAIRING) {
            // As per design, only provide EXTRA_PAIRING_CONTEXT when the device is re-pairing.
            intent.putExtra(
                    BluetoothDevice.EXTRA_PAIRING_CONTEXT,
                    BluetoothDevice.PAIRING_CONTEXT_REPAIRING);
        }

        if (Flags.manageBondsByTransport()) {
            if (newState == BluetoothDevice.BOND_BONDED
                    && mAdapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_BREDR)
                            != null
                    && mAdapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_LE)
                            != null) {
                transport = BluetoothDevice.TRANSPORT_AUTO;
            }
            intent.putExtra(BluetoothDevice.EXTRA_TRANSPORT, transport);
        }

        for (var userProfile :
                mAdapterService.getSystemService(UserManager.class).getUserProfiles()) {
            mAdapterService.sendBroadcastAsUser(
                    intent, userProfile, BLUETOOTH_CONNECT, Util.getTempBroadcastBundle());
        }
    }

    /** Callback from native indicating a bond state change */
    void bondStateChangeCallback(
            int status,
            byte[] address,
            int transport,
            int newState,
            int nativePairingAlgorithm,
            int nativePairingVariant,
            int pairingInitiator,
            int hciReason) {
        BluetoothDevice device = mRemoteDevices.getDevice(address);

        if (device == null) {
            // This device will be added before sending ACTION_BOND_STATE_CHANGE intent
            device = mAdapter.getRemoteDevice(Util.getAddressStringFromByte(address));
            logD("bondStateChangeCallback: Unknown device:" + device);
        }

        Integer pairingAlgorithm = null;
        Integer pairingVariant = null;
        Message msg = obtainMessage(MESSAGE_BOND_STATE_CHANGE);
        msg.obj = device;

        // Convert from native bond state to Java bond state
        if (newState == AbstractionLayer.BT_BOND_STATE_BONDED) {
            msg.arg1 = BluetoothDevice.BOND_BONDED;
            pairingAlgorithm = getPairingAlgorithm(transport, nativePairingAlgorithm);
            pairingVariant = getPairingVariant(transport, pairingAlgorithm, nativePairingVariant);
        } else if (newState == AbstractionLayer.BT_BOND_STATE_BONDING) {
            msg.arg1 = BluetoothDevice.BOND_BONDING;
            pairingAlgorithm = convertNativePairingAlgorithm(transport, nativePairingAlgorithm);
            if (pairingAlgorithm != null) {
                pairingVariant =
                        convertNativePairingVariant(
                                transport, pairingAlgorithm, nativePairingVariant);
            }
        } else {
            msg.arg1 = BluetoothDevice.BOND_NONE;
        }
        msg.arg2 = status;
        msg.getData().putInt(KEY_BOND_TRANSPORT, transport);
        if (pairingAlgorithm != null && pairingVariant != null) {
            msg.getData().putInt(KEY_PAIRING_ALGORITHM, pairingAlgorithm);
            msg.getData().putInt(KEY_PAIRING_VARIANT, pairingVariant);
        }
        msg.getData().putInt(KEY_PAIRING_INITIATOR, pairingInitiator);
        msg.getData().putInt(KEY_HCI_REASON, hciReason);

        mAdapterService
                .getBondingLogger()
                .logi(
                        TAG,
                        device,
                        "bondStateChangeCallback: Status:"
                                + status
                                + " Transport:"
                                + Util.transportToString(transport)
                                + " State:"
                                + bondStateToString(msg.arg1)
                                + " pairingAlgorithm:"
                                + (pairingAlgorithm != null
                                        ? Util.pairingAlgorithmToString(pairingAlgorithm)
                                        : "N/A")
                                + " pairingVariant:"
                                + (pairingVariant != null
                                        ? Util.pairingVariantToString(pairingVariant)
                                        : "N/A")
                                + " hciReason:"
                                + hciReason
                                + " pairingInitiator:"
                                + pairingInitiator);

        sendMessage(msg);
    }

    /** Callback from native indicating an incoming pairing request */
    void sspRequestCallback(
            byte[] address,
            int transport,
            int pairingVariant,
            int passkey,
            int nativePairingAlgorithm) {
        int variant;
        boolean displayPasskey = false;
        int context = BluetoothDevice.PAIRING_CONTEXT_USER_APPROVAL_REQUESTED;
        int pairingAlgorithm = getPairingAlgorithm(transport, nativePairingAlgorithm);
        switch (pairingVariant) {
            case AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_CONFIRMATION -> {
                variant = BluetoothDevice.PAIRING_VARIANT_PASSKEY_CONFIRMATION;
                displayPasskey = true;
            }

            case AbstractionLayer.BT_PAIRING_VARIANT_CONSENT ->
                    variant = BluetoothDevice.PAIRING_VARIANT_CONSENT;

            case AbstractionLayer.BT_PAIRING_VARIANT_PARTICIPATION -> {
                variant = BluetoothDevice.PAIRING_VARIANT_CONSENT;
                context = BluetoothDevice.PAIRING_CONTEXT_USER_PARTICIPATION_REQUESTED;
            }

            case AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_ENTRY ->
                    variant = BluetoothDevice.PAIRING_VARIANT_PASSKEY;

            case AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_NOTIFICATION -> {
                variant = BluetoothDevice.PAIRING_VARIANT_DISPLAY_PASSKEY;
                displayPasskey = true;
            }

            default -> {
                logE(
                        "sspRequestCallback: Unknown pairing variant("
                                + pairingVariant
                                + ") for "
                                + Util.getRedactedAddressStringFromByte(address));
                return;
            }
        }

        logD(
                "sspRequestCallback: "
                        + Util.getRedactedAddressStringFromByte(address)
                        + " pairingVariant "
                        + Util.pairingVariantToString(pairingVariant)
                        + " passkey: "
                        + (Build.isDebuggable() ? passkey : "******")
                        + "pairingAlgorithm: "
                        + Util.pairingAlgorithmToString(pairingAlgorithm));

        BluetoothDevice device = mRemoteDevices.getDevice(address);
        if (device == null) {
            mRemoteDevices.addDeviceProperties(address);
            device = requireNonNull(mRemoteDevices.getDevice(address));
            logW("sspRequestCallback: Unknown device:" + device);
        }

        if (context == BluetoothDevice.PAIRING_CONTEXT_USER_APPROVAL_REQUESTED) {
            // Identify whether its re-pairing or pairing
            if (device != null && SdkLevel.isAtLeastC() && mAdapterService.isBondLost(device)) {
                context = BluetoothDevice.PAIRING_CONTEXT_REPAIRING;
            }
        }

        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                mAdapterService.obfuscateAddress(device),
                0,
                mRemoteDevices.getType(device),
                BluetoothDevice.BOND_BONDING,
                BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_SSP_REQUESTED,
                0);

        Message msg = obtainMessage(MESSAGE_PAIRING_REQUEST);
        msg.obj = device;
        Bundle bundle = new Bundle();
        bundle.putInt(KEY_PAIRING_CONTEXT, context);
        bundle.putInt(KEY_PAIRING_ALGORITHM, pairingAlgorithm);
        if (displayPasskey) {
            msg.arg1 = passkey;
            bundle.putByte(KEY_DISPLAY_PASSKEY, (byte) 1 /* true */);
        }
        msg.setData(bundle);
        msg.arg2 = variant;
        sendMessage(msg);
    }

    /** Callback from native indicating a pin confirmation request is needed */
    void pinRequestCallback(
            byte[] address,
            byte[] name,
            int deviceClass,
            boolean min16Digits,
            int nativePairingAlgorithm) {
        // TODO(BT): Get wakelock and update name and class of device

        BluetoothDevice bdDevice = mRemoteDevices.getDevice(address);
        int pairingAlgorithm =
                getPairingAlgorithm(BluetoothDevice.TRANSPORT_BREDR, nativePairingAlgorithm);
        if (bdDevice == null) {
            mRemoteDevices.addDeviceProperties(address);
            bdDevice = requireNonNull(mRemoteDevices.getDevice(address));
        }

        BluetoothStatsLog.write(
                BluetoothStatsLog.BLUETOOTH_BOND_STATE_CHANGED,
                mAdapterService.obfuscateAddress(bdDevice),
                0,
                mRemoteDevices.getType(bdDevice),
                BluetoothDevice.BOND_BONDING,
                BluetoothProtoEnums.BOND_SUB_STATE_LOCAL_PIN_REQUESTED,
                0);

        logD(
                "pinRequestCallback: "
                        + bdDevice
                        + " deviceClass:"
                        + new BluetoothClass(deviceClass)
                        + " pairingAlgorithm: "
                        + pairingAlgorithm);

        Message msg = obtainMessage(MESSAGE_PIN_REQUEST);
        msg.obj = bdDevice;
        Bundle bundle = new Bundle();
        bundle.putInt(
                KEY_PAIRING_CONTEXT,
                (SdkLevel.isAtLeastC() && mAdapterService.isBondLost(bdDevice))
                        ? BluetoothDevice.PAIRING_CONTEXT_REPAIRING
                        : BluetoothDevice.PAIRING_CONTEXT_USER_APPROVAL_REQUESTED);
        bundle.putInt(KEY_PAIRING_ALGORITHM, pairingAlgorithm);
        bundle.putInt(KEY_CLASS_OF_DEVICE, deviceClass);
        msg.setData(bundle);
        msg.arg2 = min16Digits ? 1 : 0; // Use arg2 to pass the min16Digit boolean

        sendMessage(msg);
    }

    // TODO: (b/511161360) - Remove this once the flag `manage_bonds_by_transport` is shipped.
    private void clearPermissionsAndPoliciesLegacy(BluetoothDevice device) {
        // Clear access permissions
        mAdapterService.setPhonebookAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN);
        mAdapterService.setMessageAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN);
        mAdapterService.setSimAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN);

        // Clear profile policies
        Stream.of(
                        mAdapterService.getProfileManager().getHidHost(),
                        mAdapterService.getProfileManager().getA2dp(),
                        mAdapterService.getProfileManager().getHeadset(),
                        mAdapterService.getProfileManager().getHeadsetClient(),
                        mAdapterService.getProfileManager().getA2dpSink(),
                        mAdapterService.getProfileManager().getPbapClient(),
                        mAdapterService.getProfileManager().getLeAudio(),
                        mAdapterService.getProfileManager().getCsipSetCoordinator(),
                        mAdapterService.getProfileManager().getVolumeControl(),
                        mAdapterService.getProfileManager().getHapClient())
                .flatMap(Optional::stream)
                .forEach(profile -> profile.setConnectionPolicy(device, CONNECTION_POLICY_UNKNOWN));
    }

    /**
     * Reset the connection policy for the given device related to the unbonded transport.
     *
     * <p>This is used when the bond is removed.
     *
     * @param device The device to clear permissions and policies for.
     * @param transport The transport to clear permissions and policies for.
     */
    @VisibleForTesting
    void clearPermissionsAndPolicies(@NonNull BluetoothDevice device, int transport) {
        if (!Flags.manageBondsByTransport()) {
            clearPermissionsAndPoliciesLegacy(device);
            return;
        }

        List<Optional<? extends ConnectableProfile>> connectableProfiles = new ArrayList<>();
        boolean bredrBondRemoved =
                transport == BluetoothDevice.TRANSPORT_BREDR
                        || transport == BluetoothDevice.TRANSPORT_AUTO
                        || mAdapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_BREDR)
                                == null;
        boolean leBondRemoved =
                transport == BluetoothDevice.TRANSPORT_LE
                        || transport == BluetoothDevice.TRANSPORT_AUTO
                        || mAdapterService.getBondStatus(device, BluetoothDevice.TRANSPORT_LE)
                                == null;

        if (bredrBondRemoved) {
            // Clear access permissions, if BREDR bond is not present.
            mAdapterService.setPhonebookAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN);
            mAdapterService.setMessageAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN);
            mAdapterService.setSimAccessPermission(device, BluetoothDevice.ACCESS_UNKNOWN);
            connectableProfiles.add(mAdapterService.getProfileManager().getA2dp());
            connectableProfiles.add(mAdapterService.getProfileManager().getHeadset());
            connectableProfiles.add(mAdapterService.getProfileManager().getHeadsetClient());
            connectableProfiles.add(mAdapterService.getProfileManager().getA2dpSink());
            connectableProfiles.add(mAdapterService.getProfileManager().getPbapClient());
        }

        if (leBondRemoved) {
            connectableProfiles.add(mAdapterService.getProfileManager().getLeAudio());
            connectableProfiles.add(mAdapterService.getProfileManager().getCsipSetCoordinator());
            connectableProfiles.add(mAdapterService.getProfileManager().getVolumeControl());
            connectableProfiles.add(mAdapterService.getProfileManager().getHapClient());
        }

        if (bredrBondRemoved && leBondRemoved) {
            connectableProfiles.add(mAdapterService.getProfileManager().getHidHost());
        }

        connectableProfiles.stream()
                .flatMap(Optional::stream)
                .forEach(profile -> profile.setConnectionPolicy(device, CONNECTION_POLICY_UNKNOWN));
    }

    /**
     * Checks for device type, class and transport used to determine if device is LE without Audio
     * support.
     */
    private boolean isLeOnlyDeviceWithoutAudioSupport(
            BluetoothDevice device, int deviceType, int deviceClass) {
        return (deviceType == BluetoothDevice.DEVICE_TYPE_LE
                && mAdapterService.getConnectionHandle(device, BluetoothDevice.TRANSPORT_LE)
                        != BluetoothDevice.ERROR
                && ((deviceClass & BluetoothClass.Service.LE_AUDIO) == 0));
    }

    /** Converts HAL bond change reason to Java reason */
    private static int convertBondStateChangeReason(int reason) {
        if (reason == AbstractionLayer.BT_STATUS_SUCCESS) {
            return BluetoothDevice.BOND_SUCCESS;
        } else if (reason == AbstractionLayer.BT_STATUS_RMT_DEV_DOWN) {
            return BluetoothDevice.UNBOND_REASON_REMOTE_DEVICE_DOWN;
        } else if (reason == AbstractionLayer.BT_STATUS_AUTH_FAILURE) {
            return BluetoothDevice.UNBOND_REASON_AUTH_FAILED;
        } else if (reason == AbstractionLayer.BT_STATUS_AUTH_REJECTED) {
            return BluetoothDevice.UNBOND_REASON_AUTH_REJECTED;
        } else if (reason == AbstractionLayer.BT_STATUS_AUTH_TIMEOUT) {
            return BluetoothDevice.UNBOND_REASON_AUTH_TIMEOUT;
        }

        /* default */
        return BluetoothDevice.UNBOND_REASON_REMOVED;
    }

    /** Bond states as string */
    public static String bondStateToString(int state) {
        if (state == BluetoothDevice.BOND_NONE) {
            return "BOND_NONE";
        } else if (state == BluetoothDevice.BOND_BONDING) {
            return "BOND_BONDING";
        } else if (state == BluetoothDevice.BOND_BONDED) {
            return "BOND_BONDED";
        } else return "UNKNOWN(" + state + ")";
    }

    /** Converts native pairing variant to Java pairing variant */
    static Integer convertNativePairingVariant(
            int transport, int pairingAlgorithm, int nativePairingVariant) {
        if (transport == BluetoothDevice.TRANSPORT_BREDR
                && pairingAlgorithm == BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY) {
            return switch (nativePairingVariant) {
                case AbstractionLayer.BT_LEGACY_PAIRING_VARIANT_PIN ->
                        BluetoothDevice.PAIRING_VARIANT_DISPLAY_PIN;
                case AbstractionLayer.BT_LEGACY_PAIRING_VARIANT_PIN_16 ->
                        BluetoothDevice.PAIRING_VARIANT_PIN_16_DIGITS;
                default -> null;
            };
        }

        return switch (nativePairingVariant) {
            case AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_CONFIRMATION ->
                    BluetoothDevice.PAIRING_VARIANT_PASSKEY_CONFIRMATION;
            case AbstractionLayer.BT_PAIRING_VARIANT_CONSENT ->
                    BluetoothDevice.PAIRING_VARIANT_CONSENT;
            case AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_ENTRY ->
                    BluetoothDevice.PAIRING_VARIANT_PASSKEY;
            case AbstractionLayer.BT_PAIRING_VARIANT_PASSKEY_NOTIFICATION ->
                    BluetoothDevice.PAIRING_VARIANT_DISPLAY_PASSKEY;
            case AbstractionLayer.BT_PAIRING_VARIANT_OOB ->
                    BluetoothDevice.PAIRING_VARIANT_OOB_CONSENT;
            default -> null;
        };
    }

    /** Converts native pairing variant to Java pairing variant */
    public static int getPairingVariant(
            int transport, int pairingAlgorithm, int nativePairingVariant) {
        Integer variant =
                convertNativePairingVariant(transport, pairingAlgorithm, nativePairingVariant);
        if (variant != null) {
            return variant;
        }

        logW(
                "getPairingVariant: Unknown pairing variant("
                        + nativePairingVariant
                        + ") for "
                        + transport
                        + " "
                        + Util.pairingAlgorithmToString(pairingAlgorithm));
        if (transport == BluetoothDevice.TRANSPORT_BREDR
                && pairingAlgorithm == BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY) {
            return BluetoothDevice.PAIRING_VARIANT_DISPLAY_PIN;
        }
        return BluetoothDevice.PAIRING_VARIANT_CONSENT;
    }

    /** Converts native pairing algorithm to Java pairing algorithm */
    static Integer convertNativePairingAlgorithm(int transport, int nativePairingAlgorithm) {
        if (transport == BluetoothDevice.TRANSPORT_LE) {
            return switch (nativePairingAlgorithm) {
                case AbstractionLayer.BT_PAIRING_ALGORITHM_LE_LEGACY ->
                        BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY;
                case AbstractionLayer.BT_PAIRING_ALGORITHM_SC ->
                        BluetoothDevice.PAIRING_ALGORITHM_SC;
                default -> null;
            };
        } else if (transport == BluetoothDevice.TRANSPORT_BREDR) {
            return switch (nativePairingAlgorithm) {
                case AbstractionLayer.BT_PAIRING_ALGORITHM_BREDR_LEGACY ->
                        BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY;
                case AbstractionLayer.BT_PAIRING_ALGORITHM_SSP ->
                        BluetoothDevice.PAIRING_ALGORITHM_BREDR_SSP;
                case AbstractionLayer.BT_PAIRING_ALGORITHM_SC ->
                        BluetoothDevice.PAIRING_ALGORITHM_SC;
                default -> null;
            };
        }

        return null;
    }

    /** Gets the pairing algorithm for the given transport and native pairing algorithm. */
    public static int getPairingAlgorithm(int transport, int nativePairingAlgorithm) {
        Integer algorithm = convertNativePairingAlgorithm(transport, nativePairingAlgorithm);

        if (algorithm != null) {
            return algorithm;
        }
        logW(
                "getPairingAlgorithm: Incorrect transport or (native)pairing algorithm, transport: "
                        + transport
                        + " nativePairingAlgorithm: "
                        + nativePairingAlgorithm);

        return (transport == BluetoothDevice.TRANSPORT_LE)
                ? BluetoothDevice.PAIRING_ALGORITHM_LE_LEGACY
                : BluetoothDevice.PAIRING_ALGORITHM_BREDR_LEGACY;
    }

    private static void logI(String log) {
        Log.i(TAG, log);
    }

    private static void logD(String log) {
        Log.d(TAG, log);
    }

    private static void logW(String log) {
        Log.w(TAG, log);
    }

    private static void logE(String log) {
        Log.e(TAG, log);
    }
}
